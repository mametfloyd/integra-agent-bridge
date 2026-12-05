"""Fixed Linux process-group fixtures; standalone supervisor, not a remote API."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import time
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parent))
from process_lab import ProcessLabStore

# No arbitrary commands, PIDs, directories, or deadlines from callers.
# A single grandchild stays in the new session and reports readiness after
# installing SIGTERM ignore. Natural-exit fixture leaves that child behind.
_GRANDCHILD = "import os,signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); os.write(1,b'READY\\n'); time.sleep(15)"
_LEADER = "import subprocess,sys,time; subprocess.Popen([sys.executable,'-I','-B','-c'," + repr(_GRANDCHILD) + "],env={},close_fds=True); "
_PROFILES = {'timeout': _LEADER+'time.sleep(15)', 'cancel': _LEADER+'time.sleep(15)',
             'orphan': _LEADER+'raise SystemExit(0)', 'pre-cancel': '',
             'success': "import os; os.write(1,b'READY\\n')"}


def _subreaper():
    if sys.platform != 'linux' or not os.path.isabs(sys.executable):
        raise RuntimeError('LINUX_REQUIRED')
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        raise OSError(ctypes.get_errno(), 'SUBREAPER_FAILED')


def _exit_observed(pid):
    return os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None


def _cleanup(child):
    # Never poll/wait on the leader before sending all signals. Its unreaped
    # PID pins the process-group identity; never signal a persisted/reaped PID.
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(child.pid, sig)
        except ProcessLookupError:
            pass
        if sig == signal.SIGTERM:
            time.sleep(0.10)
    code = child.wait(timeout=2)
    reaped = []
    deadline = time.monotonic()+2
    while True:
        try:
            pid, status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return code, reaped
        if pid:
            reaped.append(os.waitstatus_to_exitcode(status))
        elif time.monotonic() >= deadline:
            raise RuntimeError('DESCENDANT_CLEANUP_UNCONFIRMED')
        else:
            time.sleep(0.01)


def _ready(child):
    # Exact bounded readiness marker. Fixed fixtures only.
    data = b''
    deadline = time.monotonic()+3
    while len(data) < 6:
        remaining = deadline-time.monotonic()
        if remaining <= 0 or not select.select([child.stdout], [], [], remaining)[0]:
            raise RuntimeError('FIXTURE_NOT_READY')
        chunk = os.read(child.stdout.fileno(), 6-len(data))
        if not chunk:
            raise RuntimeError('FIXTURE_EOF')
        data += chunk
    if data != b'READY\n':
        raise RuntimeError('FIXTURE_INVALID')


def run(profile):
    if profile not in _PROFILES:
        raise ValueError('PROFILE_DENIED')
    with tempfile.TemporaryDirectory(prefix='integra-tree-') as tmp:
        store = ProcessLabStore.initialize(Path(tmp)/'tree.sqlite3')
        job = str(uuid4())
        store.admit(str(uuid4()), job)
        return run_admitted_fixture(store, job, profile)


def run_admitted_fixture(store, job, profile):
    """Internal fixed fixture; invoke only in a dedicated standalone supervisor."""
    if profile not in _PROFILES:
        raise ValueError('PROFILE_DENIED')
    # Lazy import avoids changing the legacy store and prevents arbitrary subclasses.
    from audit_lab import AuditLabStore
    if type(store) not in (ProcessLabStore, AuditLabStore):
        raise ValueError('STORE_DENIED')
    _subreaper()
    store.transition(job, 1, 'RUNNING')
    if profile == 'pre-cancel':
        state, reason, code, descendants = 'CANCELLED', 'PRE_SPAWN_CANCEL', None, []
    else:
        child = subprocess.Popen([sys.executable, '-I', '-B', '-c', _PROFILES[profile]],
                                 start_new_session=True, env={}, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True)
        try:
            _ready(child)
            # Natural-exit fixtures need a scheduling allowance on a loaded 1-vCPU VM.
            # The timeout/cancel profiles retain the original short deadline.
            deadline = time.monotonic()+(2.0 if profile in ('success', 'orphan') else 0.25)
            while not _exit_observed(child.pid) and time.monotonic() < deadline:
                if profile == 'cancel':
                    break  # fixed synthetic cancellation after readiness
                time.sleep(0.01)
            natural = _exit_observed(child.pid)
        finally:
            try:
                code, descendants = _cleanup(child)
            finally:
                child.stdout.close()
        if profile == 'success':
            if not natural or code != 0 or descendants:
                raise RuntimeError('UNEXPECTED_SUCCESS_FIXTURE')
            state, reason = 'SUCCEEDED', 'NO_DESCENDANTS'
        else:
            if descendants != [-signal.SIGKILL]:
                raise RuntimeError('EXPECTED_DESCENDANT_NOT_REAPED')
            if profile == 'orphan':
                if not natural or code != 0:
                    raise RuntimeError('EXPECTED_LEADER_EXIT')
                state, reason = 'FAILED', 'DESCENDANT_AFTER_LEADER_EXIT'
            elif natural:
                raise RuntimeError('UNEXPECTED_LEADER_EXIT')
            else:
                state, reason = ('CANCELLED', 'SYNTHETIC_CANCEL') if profile == 'cancel' else ('TIMED_OUT', 'DEADLINE_REACHED')
    evidence = {'syntheticOnly': True, 'jobId': job, 'profile': profile, 'state': state,
                'reason': reason, 'leaderExit': code, 'descendantExits': descendants,
                'allChildrenReaped': True, 'childSpawned': profile != 'pre-cancel'}
    digest = hashlib.sha256((json.dumps(evidence,separators=(',',':'))+'\n').encode('ascii')).hexdigest()
    snapshot = store.transition(job, 2, state, digest)
    if type(store)(store.path).status(job) != snapshot:
        raise RuntimeError('SNAPSHOT_MISMATCH')
    return {'snapshot': snapshot, 'evidence': evidence}

if __name__ == '__main__':
    if len(sys.argv) != 2 or sys.argv[1] not in _PROFILES:
        raise SystemExit('PROFILE_DENIED')
    print(json.dumps(run(sys.argv[1]),separators=(',',':')))
