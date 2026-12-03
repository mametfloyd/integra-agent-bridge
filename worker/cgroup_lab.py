#!/usr/bin/python3
"""Fixed transient systemd fixtures. Administrator lab only; no dispatch API."""
import fcntl
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
from uuid import uuid4

CG = Path('/sys/fs/cgroup')
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}
CTL = '/usr/bin/systemctl'
RUN = '/usr/bin/systemd-run'
MEMORY = 96 * 1024 * 1024
PROPS = {
    'DynamicUser': 'yes', 'Type': 'exec', 'Restart': 'no', 'Delegate': 'no',
    'KillMode': 'control-group', 'SendSIGKILL': 'yes', 'TimeoutStopSec': '1s',
    'RuntimeMaxSec': '12s', 'MemoryAccounting': 'yes', 'CPUAccounting': 'yes',
    'TasksAccounting': 'yes', 'MemoryMax': str(MEMORY), 'MemorySwapMax': '0',
    'CPUQuota': '40%', 'TasksMax': '16', 'NoNewPrivileges': 'yes',
    'CapabilityBoundingSet': '', 'PrivateNetwork': 'yes', 'PrivateDevices': 'yes',
    'PrivateTmp': 'yes', 'ProtectHome': 'yes', 'ProtectSystem': 'strict',
    'ProtectControlGroups': 'yes', 'RestrictAddressFamilies': 'AF_UNIX',
}
# The grandchild creates a different session and ignores SIGTERM. Both have a
# fixed 60-second fallback lifetime; no user-supplied code or arguments.
CHILD = 'import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); time.sleep(60)'
FIXTURE = ('import subprocess,sys,time; subprocess.Popen([sys.executable,"-I","-B","-c",'
           + repr(CHILD) + '],start_new_session=True,env={},close_fds=True); time.sleep(60)')
SHOW = ('ActiveState', 'Result', 'MainPID', 'ControlGroup', 'KillMode', 'SendSIGKILL',
        'Delegate', 'DynamicUser', 'NoNewPrivileges', 'PrivateNetwork', 'ProtectControlGroups')


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def command(*args, timeout=25, check=True):
    p = subprocess.run(args, env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, text=True, timeout=timeout)
    if check:
        require(p.returncode == 0, 'SYSTEMD_COMMAND_FAILED:' + args[1] + ':' + p.stderr[:300].strip())
    return p


def unit_path(unit):
    require(re.fullmatch(r'integra-cgroup-lab-[0-9a-f]{32}\.service', unit), 'INVALID_UNIT')
    return CG / 'system.slice' / unit


def launch_args(unit, wait=False):
    unit_path(unit)
    return [RUN, '--quiet', '--unit='+unit, '--slice=system.slice',
            *(['--wait'] if wait else []),
            '--property=User=ilab-'+unit.split('-')[-1][:20],
            *['--property='+k+'='+v for k, v in PROPS.items()],
            '/usr/bin/python3', '-I', '-B', '-c', FIXTURE]


def fields(text, separator='='):
    out = {}
    for line in text.splitlines():
        k, v = line.split(separator, 1)
        require(k not in out, 'DUPLICATE_FIELD')
        out[k] = v.strip()
    return out


def show(unit):
    unit_path(unit)
    p = command(CTL, 'show', '--no-pager', *['--property='+k for k in SHOW], unit, check=False)
    result = fields(p.stdout)
    require('ActiveState' in result, 'UNIT_STATUS_UNAVAILABLE')
    return result


def limits(path):
    memory = (path/'memory.max').read_text().strip()
    swap = (path/'memory.swap.max').read_text().strip()
    pids = (path/'pids.max').read_text().strip()
    quota, period = (path/'cpu.max').read_text().split()
    require(memory == str(MEMORY) and swap == '0' and pids == '16', 'RESOURCE_LIMIT_MISMATCH')
    require(quota.isdecimal() and period.isdecimal() and int(period)>0 and
            int(quota)*5 == int(period)*2, 'CPU_LIMIT_MISMATCH')


def identity(pid):
    try:
        # Field 22 (starttime), after the final ')' delimiting comm.
        return (Path('/proc')/str(pid)/'stat').read_text().rsplit(')', 1)[1].split()[19]
    except (FileNotFoundError, ProcessLookupError):
        return None


def verify_member(pid, group):
    proc = Path('/proc')/str(pid)
    status = fields((proc/'status').read_text(), ':')
    uid = [int(x) for x in status['Uid'].split()]
    require(len(uid)==4 and len(set(uid))==1 and uid[0] not in (0, 988, 1000, 1001), 'FIXTURE_UID_INVALID')
    require(status['NoNewPrivs']=='1' and int(status['CapEff'],16)==0, 'FIXTURE_PRIVILEGES_INVALID')
    require((proc/'cgroup').read_text().strip() == '0::'+group, 'MEMBER_CGROUP_MISMATCH')
    start = identity(pid)
    require(start is not None, 'MEMBER_DISAPPEARED')
    return start, uid[0]


def ready(unit):
    path = unit_path(unit)
    group = '/system.slice/'+unit
    deadline = time.monotonic()+6
    while time.monotonic() < deadline:
        s = show(unit)
        if s.get('ActiveState') == 'active' and s.get('ControlGroup') == group:
            try:
                pids = [int(p) for p in (path/'cgroup.procs').read_text().split()]
                main = int(s['MainPID'])
                if len(pids)==2 and main in pids:
                    child = next(p for p in pids if p!=main)
                    if os.getsid(child)==child and os.getsid(main)!=child:
                        # Linux SigIgn bit 14 = SIGTERM (15), confirms fixture readiness.
                        child_status = fields((Path('/proc')/str(child)/'status').read_text(), ':')
                        if int(child_status['SigIgn'],16) & (1 << 14):
                            for k in ('KillMode','SendSIGKILL','Delegate','DynamicUser','NoNewPrivileges',
                                      'PrivateNetwork','ProtectControlGroups'):
                                require(s.get(k)==PROPS[k], 'PROPERTY_MISMATCH:'+k)
                            limits(path)
                            a, u = verify_member(main, group)
                            b, v = verify_member(child, group)
                            require(u==v, 'FIXTURE_UID_MISMATCH')
                            return {main:a, child:b}
            except (FileNotFoundError, ProcessLookupError):
                pass
        time.sleep(.05)
    raise RuntimeError('FIXTURE_NOT_READY')


def empty(path):
    try:
        return fields((path/'cgroup.events').read_text(), ' ').get('populated')=='0'
    except FileNotFoundError:
        return not path.exists()


def gone(unit, members, runtime_timeout=False, wait_seconds=20):
    path = unit_path(unit)
    deadline = time.monotonic()+wait_seconds
    while time.monotonic() < deadline:
        s = show(unit)
        if (s['ActiveState'] in ('inactive','failed') and empty(path) and
                all(identity(pid)!=start for pid,start in members.items())):
            if runtime_timeout:
                require(s.get('Result')=='timeout', 'RUNTIME_TIMEOUT_NOT_OBSERVED')
            return
        time.sleep(.1)
    raise RuntimeError('CGROUP_CLEANUP_UNCONFIRMED')


def scenario(profile):
    require(profile in ('cancel','timeout','launcher-crash'), 'PROFILE_DENIED')
    unit = 'integra-cgroup-lab-'+uuid4().hex+'.service'
    print('CGROUP_CASE_START='+profile, flush=True)
    members = {}
    client = None
    try:
        args = launch_args(unit, wait=profile=='launcher-crash')
        if profile=='launcher-crash':
            client = subprocess.Popen(args, env=ENV, stdin=subprocess.DEVNULL,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            command(*args)
        members = ready(unit)
        if profile=='cancel':
            command(CTL, 'stop', unit)
        elif profile=='launcher-crash':
            require(client.poll() is None, 'LAUNCHER_EXITED_EARLY')
            client.kill()
            require(client.wait(timeout=3)==-9, 'LAUNCHER_CRASH_NOT_OBSERVED')
            require(show(unit)['ActiveState']=='active' and all(identity(p)==s for p,s in members.items()),
                    'SERVICE_DID_NOT_SURVIVE_LAUNCHER_CRASH')
        gone(unit, members, runtime_timeout=profile!='cancel')
    except Exception as exc:
        print('CGROUP_CASE_FAILED='+profile+':'+str(exc), file=sys.stderr, flush=True)
        raise
    finally:
        if client is not None and client.poll() is None:
            client.kill()
            client.wait(timeout=3)
        # Stop only the randomly named fixture, never a caller-supplied unit/PID.
        command(CTL, 'stop', unit, check=False)
        gone(unit, members, wait_seconds=5)
        command(CTL, 'reset-failed', unit, check=False)
    print('CGROUP_CASE_PASS='+profile+' (two sessions; limits verified; cgroup empty; original PIDs gone)', flush=True)


def main():
    require(len(sys.argv)==1, 'ARGUMENT_DENIED')
    require(os.geteuid()==0, 'ADMIN_SUDO_REQUIRED')
    require(Path('/proc/1/comm').read_text().strip()=='systemd', 'SYSTEMD_PID1_REQUIRED')
    require(Path('/proc/sys/kernel/hostname').read_text().strip()=='integra-worker-01', 'WRONG_WORKER')
    require({'cpu','memory','pids'} <= set((CG/'cgroup.controllers').read_text().split()), 'CGROUP_V2_CONTROLLERS_REQUIRED')
    fd = os.open('/run/integra-cgroup-lab.lock', os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC, 0o600)
    try:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and not st.st_mode&0o077,'UNSAFE_LOCK')
        fcntl.flock(fd, fcntl.LOCK_EX|fcntl.LOCK_NB)
        for p in ('cancel','timeout','launcher-crash'):
            scenario(p)
        print('CGROUP_LIVE_PASS 3/3', flush=True)
    finally:
        os.close(fd)


if __name__=='__main__':
    try:
        main()
    except Exception as exc:
        print('CGROUP_LAB_FAILED='+str(exc), file=sys.stderr, flush=True)
        raise SystemExit(1)
