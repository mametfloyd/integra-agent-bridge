#!/usr/bin/python3
"""Read-only on-host boundary checks. No secret file contents or agent calls."""
import base64
import hashlib
import os
import pwd
import re
import stat
import subprocess
import sys
from pathlib import Path

ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}
FP = 'SHA256:PKyGiK/WUNtRS0mVTKZmrT0Mych0jXaJaweKa2K2nzI'
BIN = Path('/opt/integra-worker/bin')
KEY = Path('/etc/ssh/authorized_keys/integra-transport')
DB = Path('/var/lib/integra-lifecycle-lab/status.sqlite3')
HASHES = {
    'transport-endpoint': '7feb74f1798b58f05edad8ed37e350cbafc7468aba0ee0ab25143fa526b7212f',
    'transport-protocol.py': 'cad29ed2bc14b997ad7cafa45952a4ae31df03d36e172523a71c4026738d58ff',
    'worker-gate': 'dab7a45c32b708d0b89e5a4ec7274948b865f1294f5f00c34182987fd4a8cad3',
}
SSH_EXPECTED = {'forcecommand': str(BIN/'transport-endpoint'), 'authorizedkeysfile': str(KEY),
                'authenticationmethods': 'publickey', 'pubkeyauthentication': 'yes',
                'passwordauthentication': 'no', 'kbdinteractiveauthentication': 'no',
                'disableforwarding': 'yes', 'permittty': 'no', 'permituserrc': 'no',
                'permittunnel': 'no', 'maxsessions': '1', 'permitrootlogin': 'no'}

class Denied(Exception):
    pass


def need(ok, label):
    if not ok:
        raise Denied(label)


def run(args):
    return subprocess.run(args, env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=40, check=False)


def secure_meta(st, directory=False, sealed=False):
    return (st.st_uid == 0 and not st.st_mode & (0o222 if sealed else 0o022)
            and (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink == 1))


def protected(p, sealed=False):
    for q in reversed(p.parents):
        need(secure_meta(q.lstat(), directory=True), 'UNPROTECTED_ANCESTOR')
    need(secure_meta(p.lstat(), sealed=sealed), 'UNPROTECTED_FILE')


def parse_key(raw):
    parts = raw.strip().split()
    need(len(raw) <= 4096 and len(raw.strip().splitlines()) == 1 and len(parts) >= 3, 'KEY_FORMAT')
    need(parts[0] == 'restrict,command="/opt/integra-worker/bin/transport-endpoint"' and parts[1] == 'ssh-ed25519', 'KEY_RESTRICTION')
    blob = base64.b64decode(parts[2], validate=True)
    need(len(blob) == 51 and blob[:19] == b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20', 'KEY_BLOB')
    return 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')


def validate_sshd(raw):
    rows = {}
    for line in raw.splitlines():
        k, _, v = line.partition(' ')
        if k in SSH_EXPECTED:
            need(k not in rows, 'SSHD_DUPLICATE')
            rows[k] = v
    need(rows == SSH_EXPECTED, 'SSHD_EFFECTIVE_POLICY')


def validate_sudo_denial(result, name, hostname):
    # sudo -l -U queries policy; exit 0 can mean a successful negative listing.
    # Require the exact negative listing for this account and host, not a substring.
    need(re.fullmatch(r'[A-Za-z0-9_.-]+', name) and
         re.fullmatch(r'[A-Za-z0-9_.-]+', hostname), 'SUDO_DENIAL_UNCONFIRMED')
    allowed = {
        f'User {name} is not allowed to run sudo on {hostname}.'.encode('ascii'),
        f'User {name} may not run sudo on {hostname}.'.encode('ascii'),
    }
    out, err = result.stdout.strip(), result.stderr.strip()
    need(result.returncode in (0, 1) and
         ((out in allowed and not err) or (err in allowed and not out)),
         'SUDO_DENIAL_UNCONFIRMED')


def identity(name, uid, home, groups):
    p = pwd.getpwnam(name)
    need((p.pw_uid, p.pw_gid, p.pw_dir) == (uid, uid, home), 'ACCOUNT_IDENTITY')
    need(set(os.getgrouplist(name, uid)) == set(groups), 'ACCOUNT_GROUPS')
    # Password status only, never read shadow hashes.
    r = run(['/usr/bin/passwd', '-S', name])
    need(r.returncode == 0 and r.stdout.split()[1:2] == [b'L'], 'PASSWORD_NOT_LOCKED')
    r = run(['/usr/bin/sudo', '-n', '-l', '-U', name])
    validate_sudo_denial(r, name, os.uname().nodename)
    return p


def access_as(p, checks):
    # A short child drops all root credentials before checking access; no file is opened.
    pid = os.fork()
    if pid == 0:
        try:
            os.initgroups(p.pw_name, p.pw_gid)
            os.setgid(p.pw_gid)
            os.setuid(p.pw_uid)
            ok = os.getuid() == os.geteuid() == p.pw_uid and all(
                os.access(str(q), mode) == allowed for q, mode, allowed in checks)
            os._exit(0 if ok else 1)
        except BaseException:
            os._exit(2)
    _, status = os.waitpid(pid, 0)
    need(os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, 'OS_ACCESS_BOUNDARY')


def main():
    need(os.geteuid() == 0, 'ADMIN_SUDO_REQUIRED')
    transport = identity('integra-transport', 988, '/var/lib/integra-transport', [988])
    agent = identity('integra-agent', 1001, '/home/integra-agent', [100, 1001])
    for name, uid in [('integra-admin', 1000), ('integra-agent', 1001)]:
        s = Path('/home', name).lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid == uid and s.st_mode & 0o077 == 0, 'PRIVATE_HOME_MODE')
    print('ACCOUNT_BOUNDARY_PASS', flush=True)
    for f, digest in HASHES.items():
        p = BIN/f
        protected(p)
        with p.open('rb') as handle:
            need(hashlib.file_digest(handle, 'sha256').hexdigest() == digest, 'INSTALLED_HASH_MISMATCH:'+f)
    protected(KEY)
    protected(DB, sealed=True)
    need(parse_key(KEY.read_text()) == FP, 'TRANSPORT_KEY_FINGERPRINT')
    print('PROTECTED_ARTIFACTS_PASS', flush=True)
    r = run(['/usr/sbin/sshd', '-T', '-C', 'user=integra-transport,host=10.0.2.2,addr=10.0.2.2,laddr=10.0.2.15,lport=22'])
    need(r.returncode == 0, 'SSHD_CONFIG_UNAVAILABLE')
    validate_sshd(r.stdout.decode('ascii'))
    print('SSHD_EFFECTIVE_POLICY_PASS', flush=True)
    common = [(BIN, os.W_OK, False), (BIN/'worker-gate', os.W_OK, False),
              (BIN/'transport-endpoint', os.W_OK, False), (KEY, os.W_OK, False),
              (DB, os.W_OK, False), (DB.parent, os.W_OK, False),
              (Path('/home/integra-admin'), os.X_OK, False)]
    access_as(transport, common + [(Path('/home/integra-agent'), os.X_OK, False),
              (Path('/var/lib/integra-transport'), os.W_OK, False), (DB, os.R_OK, True)])
    access_as(agent, common)
    print('OS_ACCESS_BOUNDARY_PASS', flush=True)
    r = run(['/usr/bin/python3', '-I', str(BIN/'worker-gate'), 'check'])
    need(r.returncode == 0 and r.stdout.strip() == b'GATE_PREFLIGHT_PASS', 'WORKER_GATE_CHECK')
    print('WORKER_GATE_CHECK_PASS', flush=True)
    # Do not expose arbitrary sysfs content; classify known vulnerability prefixes.
    s = Path('/sys/devices/system/cpu/vulnerabilities/spec_rstack_overflow').read_text().strip()
    category = 'VULNERABLE' if s.startswith('Vulnerable') else 'MITIGATION_REPORTED' if s.startswith('Mitigation') else 'NOT_AFFECTED_REPORTED' if s == 'Not affected' else 'UNKNOWN'
    print('SRSO_STATUS='+category, flush=True)
    print('BOUNDARY_LIVE_PASS 5/5', flush=True)

if __name__ == '__main__':
    try:
        main()
    except Denied as e:
        print('BOUNDARY_STOP='+str(e), file=sys.stderr)
        sys.exit(1)
    except Exception:
        print('BOUNDARY_STOP=CHECK_UNAVAILABLE', file=sys.stderr)
        sys.exit(1)
