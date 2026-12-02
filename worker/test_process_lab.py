import hashlib
import json
import sqlite3
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from job_store import JobStore, StoreError
from process_lab import ProcessLabStore, run_synthetic


class ProcessLabTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'process-lab.sqlite3'
        self.store = ProcessLabStore.initialize(self.path)
        self.job, self.req = str(uuid4()), str(uuid4())
        self.store.admit(self.req, self.job)
        self.cancel = threading.Event()

    def verify(self, result, state, spawned=True):
        evidence = result['evidence']
        self.assertTrue(evidence['syntheticOnly'])
        self.assertEqual(evidence['childSpawned'], spawned)
        self.assertEqual(evidence['childReaped'], spawned)
        self.assertEqual(evidence['state'], state)
        self.assertEqual(result['snapshot']['state'], state)
        self.assertEqual(result['snapshot']['revision'], 3)
        digest = hashlib.sha256((json.dumps(evidence, separators=(',', ':'))+'\n').encode('ascii')).hexdigest()
        self.assertEqual(result['snapshot']['evidenceDigest'], digest)
        self.assertEqual(ProcessLabStore(self.path).status(self.job), result['snapshot'])

    def run_lab(self, profile='success', timeout=2):
        return run_synthetic(self.store, self.job, profile, timeout, self.cancel)

    def test_success(self):
        r = self.run_lab()
        self.verify(r, 'SUCCEEDED')
        self.assertEqual(r['evidence']['exitCode'], 0)

    def test_nonzero_exit(self):
        r = self.run_lab('failure')
        self.verify(r, 'FAILED')
        self.assertEqual(r['evidence']['exitCode'], 7)

    def test_timeout_reaps_real_child(self):
        start = time.monotonic()
        r = self.run_lab('hold', 0.15)
        self.verify(r, 'TIMED_OUT')
        self.assertLess(time.monotonic()-start, 4)
        self.assertIsNotNone(r['evidence']['exitCode'])

    def test_cancel_reaps_real_child(self):
        # Wait until real Popen has returned, then notify the supervisor.
        import subprocess
        real = subprocess.Popen
        started = threading.Event()
        children = []
        def capture(*a, **kw):
            c = real(*a, **kw); children.append(c); started.set(); return c
        with patch('process_lab.subprocess.Popen', side_effect=capture):
            with ThreadPoolExecutor(max_workers=1) as pool:
                f = pool.submit(self.run_lab, 'hold', 4)
                self.assertTrue(started.wait(3))
                self.cancel.set()
                r = f.result(timeout=5)
        self.verify(r, 'CANCELLED')
        self.assertIsNotNone(children[0].returncode)
        self.assertEqual(children[0].wait(timeout=0.1), r['evidence']['exitCode'])

    def test_pre_cancel_no_spawn(self):
        self.cancel.set()
        with patch('process_lab.subprocess.Popen') as p:
            r = self.run_lab('hold')
            p.assert_not_called()
        self.verify(r, 'CANCELLED', False)

    def test_replay_cannot_spawn(self):
        self.run_lab()
        with patch('process_lab.subprocess.Popen') as p:
            with self.assertRaises(StoreError): self.run_lab()
            p.assert_not_called()

    def test_invalid_profile_or_timeout_no_claim(self):
        with patch('process_lab.subprocess.Popen') as p:
            for profile, timeout in [('arbitrary', 1), ('success', 0), ('success', True), ('success', float('nan')), ('success', 6)]:
                with self.assertRaises(ValueError): self.run_lab(profile, timeout)
            p.assert_not_called()
        self.assertEqual(self.store.status(self.job)['state'], 'ACCEPTED')

    def test_spawn_error(self):
        with patch('process_lab.subprocess.Popen', side_effect=OSError('synthetic')):
            r = self.run_lab()
        self.verify(r, 'FAILED', False)
        self.assertEqual(r['evidence']['reason'], 'SPAWN_FAILED')

    def test_concurrent_claim(self):
        barrier = threading.Barrier(2)
        def run():
            barrier.wait(timeout=3)
            try: return self.run_lab('hold', 0.15)['snapshot']['state']
            except StoreError as e: return str(e)
        with ThreadPoolExecutor(max_workers=2) as pool:
            f = [pool.submit(run) for _ in range(2)]
            self.assertEqual(sorted(x.result(timeout=5) for x in f), ['REVISION_CONFLICT','TIMED_OUT'])

    def test_schema_isolation(self):
        with sqlite3.connect(self.path) as db:
            self.assertEqual(db.execute('PRAGMA user_version').fetchone()[0], 2)
        with self.assertRaisesRegex(StoreError, 'STORE_VERSION_MISMATCH'):
            JobStore(self.path).status(self.job)
        old = JobStore.initialize(self.path.with_name('old.sqlite3'))
        old.admit(self.req, self.job)
        with self.assertRaisesRegex(StoreError, 'STORE_VERSION_MISMATCH'):
            ProcessLabStore(old.path).status(self.job)
        with self.assertRaises(ValueError):
            run_synthetic(old, self.job, 'hold', 1, self.cancel)

    def test_uncertain_stop_never_terminal(self):
        # Simulate loss of stop evidence. The real child is cleaned up in finally.
        import subprocess
        from process_lab import _stop
        calls = 0
        def stop(child):
            nonlocal calls
            calls += 1
            if calls == 1: raise subprocess.TimeoutExpired('synthetic', 1)
            return _stop(child)
        with patch('process_lab._stop', side_effect=stop):
            with self.assertRaises(subprocess.TimeoutExpired): self.run_lab('hold', 0.15)
        self.assertEqual(self.store.status(self.job)['state'], 'RUNNING')
        self.assertIsNone(self.store.status(self.job)['evidenceDigest'])

    def test_terminal_write_failure_no_retry(self):
        with sqlite3.connect(self.path) as db:
            db.execute("CREATE TRIGGER fail_finish BEFORE UPDATE ON jobs WHEN NEW.revision=3 BEGIN SELECT RAISE(ABORT,'fixture'); END")
        with self.assertRaises(sqlite3.IntegrityError): self.run_lab()
        self.assertEqual(self.store.status(self.job)['state'], 'RUNNING')
        with patch('process_lab.subprocess.Popen') as p:
            with self.assertRaises(StoreError): self.run_lab()
            p.assert_not_called()
