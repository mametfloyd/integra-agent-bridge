"""Fixed non-root SSH disconnect lab; no remote dispatch or production changes."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit_lab import AuditLabStore
from integration_lab import audited_reconcile, local_reply
from job_store import StoreError, require_uuid

# Child has an independent deadline even if the supervisor dies. No commands,
# PIDs, paths or deadlines received from the SSH controller.
HOLD = '''import os,sys,time
from pathlib import Path
p=Path('release')
end=time.monotonic()+90
while time.monotonic()<end:
    if p.is_file():
        sys.exit(0)
    time.sleep(.05)
sys.exit(8)
'''
ROOT = Path(__file__).resolve().parent


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def raw(value):
    return (json.dumps(value, separators=(',', ':'))+'\n').encode('ascii')


def digest(value):
    return hashlib.sha256(raw(value)).hexdigest()


def publish(path, data):
    # Exclusive temporary file, fsync, atomic publication; never overwrite.
    temp = path.with_suffix('.tmp')
    with temp.open('xb') as f:
        f.write(raw(data))
        f.flush()
        os.fsync(f.fileno())
    os.link(temp, path)
    temp.unlink()
    fd = os.open(path.parent, os.O_RDONLY|os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def load(path):
    with path.open('rb') as f:
        data = f.read(4097)
    require(len(data)<=4096, 'INVALID_RECORD_SIZE')
    return json.loads(data)


def identity(pid):
    require(type(pid) is int and pid>1, 'INVALID_PID')
    try:
        return (Path('/proc')/str(pid)/'stat').read_text().rsplit(')',1)[1].split()[19]
    except (FileNotFoundError, ProcessLookupError):
        return None


def meta(root):
    m=load(root/'meta.json')
    require(set(m)=={'jobId','requestId'}, 'INVALID_META')
    require_uuid(m['jobId']); require_uuid(m['requestId'])
    return m


def supervisor(root):
    m=meta(root); job=m['jobId']
    store=AuditLabStore(root/'jobs.db')
    store.transition(job,1,'RUNNING')  # replay rejected before spawn
    child=subprocess.Popen([sys.executable,'-I','-B','-c',HOLD],cwd=root,env={},
                           stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL,close_fds=True)
    try:
        start=identity(child.pid)
        require(start is not None, 'CHILD_NOT_RUNNING')
        ready={**m,'pid':child.pid,'start':start,'checkpoint':store.verify()}
        publish(root/'ready.json',ready)
        try:
            code=child.wait(timeout=94)
        except subprocess.TimeoutExpired:
            child.kill(); code=child.wait(timeout=2)
        require(identity(child.pid)!=start,'CHILD_NOT_REAPED')
        evidence={**m,'pid':child.pid,'start':start,'exitCode':code,
                  'childReaped':True,'syntheticOnly':True}
        publish(root/'evidence.json',evidence)
        store.transition(job,2,'SUCCEEDED' if code==0 else 'FAILED',digest(evidence))
    finally:
        if child.poll() is None:
            child.kill(); child.wait(timeout=2)


def start(root):
    m={'jobId':str(uuid4()),'requestId':str(uuid4())}
    publish(root/'meta.json',m)
    store=AuditLabStore.initialize(root/'jobs.db')
    require(store.admit(m['requestId'],m['jobId'])['created'],'ADMISSION_FAILED')
    with (root/'supervisor.log').open('xb') as log:
        child=subprocess.Popen([sys.executable,'-I','-B',str(root/'disconnect_lab.py'),'supervise'],
            cwd=root,env={},start_new_session=True,stdin=subprocess.DEVNULL,stdout=log,stderr=log,close_fds=True)
    end=time.monotonic()+8
    while time.monotonic()<end:
        if (root/'ready.json').is_file():
            r=load(root/'ready.json')
            require(identity(r['pid'])==r['start'],'FIXTURE_NOT_LIVE')
            print('DISCONNECT_READY '+raw(r).decode().strip(),flush=True)
            # Remain connected until client actually terminates. No release here.
            try:
                child.wait(timeout=100)
            except subprocess.TimeoutExpired:
                raise RuntimeError('SUPERVISOR_TIMEOUT')
            raise RuntimeError('CLIENT_DID_NOT_DISCONNECT')
        if child.poll() is not None:
            raise RuntimeError('SUPERVISOR_EXITED_EARLY')
        time.sleep(.05)
    raise RuntimeError('READY_TIMEOUT')


def recover(root, expected):
    m=meta(root); job=m['jobId']; req=m['requestId']
    r=load(root/'ready.json')
    require(r==expected and r['jobId']==job and r['requestId']==req,'READY_MISMATCH')
    db=root/'jobs.db'; anchor=r['checkpoint']
    before=audited_reconcile(db,job,anchor)
    require(before['recovery']['snapshot']=={'state':'RUNNING','revision':2,'evidenceDigest':None}
            and before['audit']==anchor and anchor['count']==2,'NOT_RUNNING_AT_RECONNECT')
    require(identity(r['pid'])==r['start'],'CHILD_NOT_LIVE_AT_RECONNECT')
    print('RECONNECTED_RUNNING_PASS',flush=True)
    # Same admission must not create another job, and stale claim must fail.
    store=AuditLabStore(db)
    require(store.admit(req,job)=={'created':False,'snapshot':before['recovery']['snapshot']},'REPLAY_ADMITTED')
    try:
        store.transition(job,1,'RUNNING')
    except StoreError as e:
        require(str(e)=='REVISION_CONFLICT','UNEXPECTED_CLAIM_ERROR')
    else:
        raise RuntimeError('DUPLICATE_CLAIM')
    require(store.verify()==anchor,'REPLAY_MUTATED_AUDIT')
    print('REPLAY_DENIED_PASS',flush=True)
    publish(root/'release',{'jobId':job})
    end=time.monotonic()+8
    while time.monotonic()<end:
        after=audited_reconcile(db,job,anchor)
        s=after['recovery']['snapshot']
        if s['revision']==3:
            break
        time.sleep(.05)
    else:
        raise RuntimeError('TERMINAL_TIMEOUT')
    evidence=load(root/'evidence.json')
    require(evidence=={**m,'pid':r['pid'],'start':r['start'],'exitCode':0,
                       'childReaped':True,'syntheticOnly':True},'EVIDENCE_MISMATCH')
    require(s=={'state':'SUCCEEDED','revision':3,'evidenceDigest':digest(evidence)}
            and after['audit']['count']==3,'TERMINAL_MISMATCH')
    require(identity(r['pid'])!=r['start'],'ORIGINAL_CHILD_STILL_LIVE')
    frame={'version':1,'kind':'request','requestId':str(uuid4()),'jobId':job,'operation':'status'}
    reply=json.loads(local_reply(raw(frame),db,anchor))
    require(reply['requestId']==frame['requestId'] and reply['jobId']==job and reply['snapshot']==s,'PROTOCOL_MISMATCH')
    require(store.verify()==after['audit'],'STATUS_MUTATED_AUDIT')
    print('DISCONNECT_LIVE_PASS 3/3',flush=True)


if __name__=='__main__':
    os.umask(0o077)
    if os.geteuid()==0 or sys.platform!='linux':
        raise SystemExit('NON_ROOT_LINUX_REQUIRED')
    if sys.argv[1:]==['start']:
        start(ROOT)
    elif sys.argv[1:]==['supervise']:
        supervisor(ROOT)
    elif len(sys.argv)==3 and sys.argv[1]=='recover' and len(sys.argv[2])<=4096:
        recover(ROOT,json.loads(sys.argv[2]))
    else:
        raise SystemExit('LAB_ARGUMENTS_DENIED')
