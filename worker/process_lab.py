"""Local synthetic direct-child supervisor. Not wired to SSH or Antigravity."""
import hashlib
import json
import math
import os
import subprocess
import sys
import time
from threading import Event

from job_store import JobStore, SCHEMA, SCHEMA_VERSION

# Separate schema; old sealed fixture remains schema 1 and is never migrated here.
class ProcessLabStore(JobStore):
    schema_version = 2
    terminal_states = ('SUCCEEDED', 'FAILED', 'CANCELLED', 'TIMED_OUT')
    schema = SCHEMA.replace("state IN ('SUCCEEDED', 'FAILED')",
                            "state IN ('SUCCEEDED', 'FAILED', 'CANCELLED', 'TIMED_OUT')").replace(
                            f'PRAGMA user_version = {SCHEMA_VERSION};', 'PRAGMA user_version = 2;')


# No caller-supplied command, shell, arguments or environment.
_PROFILES = {'success': 'raise SystemExit(0)', 'failure': 'raise SystemExit(7)',
             'hold': 'import time; time.sleep(60)'}


def _finish(store, job_id, state, reason, code, spawned):
    evidence = {'schemaVersion': 1, 'syntheticOnly': True, 'jobId': job_id,
                'state': state, 'reason': reason, 'exitCode': code,
                'childSpawned': spawned, 'childReaped': spawned}
    digest = hashlib.sha256((json.dumps(evidence, separators=(',', ':'))+'\n').encode('ascii')).hexdigest()
    return {'snapshot': store.transition(job_id, 2, state, digest), 'evidence': evidence}


def _stop(child):
    # Direct child only. Never signal a PID from a request or persisted state.
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=1.0)
    return child.wait(timeout=1.0)


def run_synthetic(store, job_id, profile, timeout_seconds, cancel):
    """Internal lab API. Caller must first admit a job into a fresh schema-2 store.

    CAS claims the job before spawn. Unexpected errors leave RUNNING for later
    recovery, never silently retry or report a terminal state without evidence.
    """
    if type(store) is not ProcessLabStore or type(profile) is not str or profile not in _PROFILES:
        raise ValueError('LAB_PROFILE_DENIED')
    if type(timeout_seconds) not in (int, float) or not math.isfinite(timeout_seconds) or not 0.05 <= timeout_seconds <= 5:
        raise ValueError('LAB_TIMEOUT_DENIED')
    if type(cancel) is not Event:
        raise ValueError('LAB_CANCEL_DENIED')
    if os.name != 'posix' or not os.path.isabs(sys.executable):
        raise ValueError('LAB_PLATFORM_DENIED')
    store.transition(job_id, 1, 'RUNNING')  # atomic claim; replay fails before launch
    deadline = time.monotonic() + timeout_seconds
    if cancel.is_set():
        return _finish(store, job_id, 'CANCELLED', 'PRE_SPAWN_CANCEL', None, False)
    if time.monotonic() >= deadline:
        return _finish(store, job_id, 'TIMED_OUT', 'PRE_SPAWN_TIMEOUT', None, False)
    try:
        child = subprocess.Popen([sys.executable, '-I', '-B', '-c', _PROFILES[profile]],
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, env={}, shell=False,
                                 close_fds=True)
    except OSError:
        # Popen reports creation failure, not a successful process exit.
        return _finish(store, job_id, 'FAILED', 'SPAWN_FAILED', None, False)
    try:
        while True:
            code = child.poll()
            # An observed exit wins over a concurrently observed cancel/deadline.
            if code is not None:
                child.wait(timeout=1)
                return _finish(store, job_id, 'SUCCEEDED' if code == 0 else 'FAILED',
                               'CHILD_EXIT', code, True)
            if cancel.is_set():
                code = _stop(child)
                return _finish(store, job_id, 'CANCELLED', 'CANCEL_REQUESTED', code, True)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                code = _stop(child)
                return _finish(store, job_id, 'TIMED_OUT', 'DEADLINE_REACHED', code, True)
            cancel.wait(min(0.02, remaining))
    finally:
        # On unexpected errors try to reap; do not forge terminal evidence.
        if child.poll() is None:
            _stop(child)
