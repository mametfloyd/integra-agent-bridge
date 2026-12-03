"""Crash/restart fixtures; all subprocesses run fixed synthetic code only."""
from contextlib import closing
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from threading import Event
import unittest
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parent))
from job_store import JobStore, StoreError
from process_lab import ProcessLabStore, run_synthetic
from process_tree_lab import _subreaper
from recovery_lab import reconcile

SCRIPT = Path(__file__).resolve()
POINTS = ('accepted', 'claimed', 'spawned', 'reaped', 'committed')


def crash_fixture(path, job, point):
    store = ProcessLabStore(path)
    if point == 'committed':
        run_synthetic(store, job, 'success', 2, Event())
    elif point != 'accepted':
        store.transition(job, 1, 'RUNNING')
        if point == 'spawned':
            # Fixture exits on supervisor pipe EOF, with a bounded fallback.
            # This is fixture-specific, not a general worker cleanup guarantee.
            code = "import os,select; os.write(1,b'READY\\n'); ready,_,_=select.select([0],[],[],3); raise SystemExit(0 if ready and os.read(0,1)==b'' else 8)"
            child = subprocess.Popen([sys.executable, '-I', '-B', '-c', code],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, env={})
            import select
            if not select.select([child.stdout], [], [], 2)[0] or child.stdout.readline() != b'READY\n':
                child.stdin.close()
                child.wait(timeout=4)
                raise RuntimeError('FIXTURE_NOT_READY')
            print('CHILD_READY', flush=True)
        elif point == 'reaped':
            subprocess.run([sys.executable, '-I', '-B', '-c', 'raise SystemExit(0)'],
                           env={}, stdin=subprocess.DEVNULL, check=True, timeout=3)
            print('CHILD_REAPED', flush=True)
    # Real abrupt death: no finally, atexit, or response to the caller.
    os.kill(os.getpid(), signal.SIGKILL)


def witness(path, job, point):
    # Isolate subreaper from the unittest runner, reap only our own adopted children.
    _subreaper()
    result = subprocess.run([sys.executable, '-I', '-B', str(SCRIPT), 'crash', path, job, point],
                            env={}, stdin=subprocess.DEVNULL, capture_output=True, timeout=8)
    if result.returncode != -signal.SIGKILL or result.stderr:
        raise RuntimeError('EXPECTED_ABRUPT_DEATH')
    expected = {'spawned': b'CHILD_READY\n', 'reaped': b'CHILD_REAPED\n'}.get(point, b'')
    if result.stdout != expected:
        raise RuntimeError('CRASH_POINT_NOT_CONFIRMED')
    reaped = []
    deadline = time.monotonic() + 5
    while True:
        try:
            pid, status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            break
        if pid:
            reaped.append(os.waitstatus_to_exitcode(status))
        elif time.monotonic() >= deadline:
            raise RuntimeError('FIXTURE_CLEANUP_UNCONFIRMED')
        else:
            time.sleep(0.01)
    if reaped != ([0] if point == 'spawned' else []):
        raise RuntimeError('UNEXPECTED_ADOPTED_CHILD_RESULT')
    print('CRASH_WITNESS_PASS')


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'lab.sqlite3'
        self.store = ProcessLabStore.initialize(self.path)
        self.job, self.req = str(uuid4()), str(uuid4())
        self.store.admit(self.req, self.job)

    def decision(self, disposition, state, job=None):
        job = job or self.job
        before = self.path.read_bytes()
        d = reconcile(self.path, job)
        self.assertEqual(d['jobId'], job)
        self.assertEqual(d['disposition'], disposition)
        self.assertEqual(d['snapshot'], self.store.status(job))
        self.assertEqual(d['snapshot']['state'] if d['snapshot'] else None, state)
        for key in ('automaticReplayAllowed', 'processLivenessVerified', 'terminalEvidenceVerified'):
            self.assertIs(d[key], False)
        self.assertEqual(self.path.read_bytes(), before)
        return d

    def crash(self, point):
        result = subprocess.run([sys.executable, '-I', '-B', str(SCRIPT), 'witness',
                                 str(self.path), self.job, point], capture_output=True,
                                env={}, check=True, timeout=15)
        self.assertEqual(result.stdout, b'CRASH_WITNESS_PASS\n')
        self.assertEqual(result.stderr, b'')

    def test_crash_before_claim(self):
        self.crash('accepted')
        self.decision('PENDING_REVIEW', 'ACCEPTED')

    def test_crash_after_claim_before_spawn(self):
        self.crash('claimed')
        self.decision('INDETERMINATE_RUNNING', 'RUNNING')

    def test_crash_after_spawn(self):
        self.crash('spawned')
        self.decision('INDETERMINATE_RUNNING', 'RUNNING')

    def test_crash_after_reap_before_commit(self):
        self.crash('reaped')
        self.decision('INDETERMINATE_RUNNING', 'RUNNING')

    def test_crash_after_commit_before_reply(self):
        self.crash('committed')
        d = self.decision('TERMINAL_RECORDED', 'SUCCEEDED')
        self.assertRegex(d['snapshot']['evidenceDigest'], r'^[0-9a-f]{64}$')
        self.assertEqual(self.store.admit(self.req, self.job), {'created':False, 'snapshot':d['snapshot']})

    def test_running_replay_cannot_spawn(self):
        self.crash('claimed')
        self.assertFalse(self.store.admit(self.req, self.job)['created'])
        with patch('process_lab.subprocess.Popen') as spawn:
            with self.assertRaisesRegex(StoreError, 'REVISION_CONFLICT'):
                run_synthetic(self.store, self.job, 'success', 2, Event())
            spawn.assert_not_called()
        self.decision('INDETERMINATE_RUNNING', 'RUNNING')

    def test_terminal_replay_cannot_spawn(self):
        self.crash('committed')
        with patch('process_lab.subprocess.Popen') as spawn:
            with self.assertRaisesRegex(StoreError, 'REVISION_CONFLICT'):
                run_synthetic(self.store, self.job, 'success', 2, Event())
            spawn.assert_not_called()
        self.decision('TERMINAL_RECORDED', 'SUCCEEDED')

    def test_unknown_is_not_replay_authority(self):
        self.decision('JOB_UNKNOWN', None, str(uuid4()))

    def test_missing_database_never_created(self):
        missing = self.path.with_name('missing.sqlite3')
        with self.assertRaisesRegex(StoreError, 'STORE_NOT_REGULAR_FILE'):
            reconcile(missing, self.job)
        self.assertFalse(missing.exists())

    def test_schema_one_rejected(self):
        old = JobStore.initialize(self.path.with_name('old.sqlite3'))
        with self.assertRaisesRegex(StoreError, 'STORE_VERSION_MISMATCH'):
            reconcile(old.path, self.job)

    def test_invalid_admission_fails_closed(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('UPDATE admissions SET request_digest=?', ('0'*64,))
        with self.assertRaisesRegex(StoreError, 'STORE_INCONSISTENT'):
            reconcile(self.path, self.job)

    def test_locked_store_is_not_unknown(self):
        db = sqlite3.connect(self.path, isolation_level=None)
        try:
            db.execute('BEGIN EXCLUSIVE')
            with self.assertRaises(sqlite3.OperationalError):
                reconcile(self.path, self.job)
        finally:
            db.close()


if __name__ == '__main__':
    if len(sys.argv) != 5 or sys.argv[1] not in ('witness','crash') or sys.argv[4] not in POINTS:
        raise SystemExit('FIXTURE_DENIED')
    (witness if sys.argv[1] == 'witness' else crash_fixture)(*sys.argv[2:])
