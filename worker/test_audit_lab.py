import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from audit_lab import AuditLabStore, GENESIS
from job_store import StoreError
from process_lab import ProcessLabStore


def uid():
    return str(uuid4())


class AuditTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'audit.db'
        self.store = AuditLabStore.initialize(self.path)
        self.req, self.job = uid(), uid()

    def sql(self, command, args=()):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(command, args)

    def admit(self):
        return self.store.admit(self.req, self.job)

    def test_empty(self):
        self.assertEqual(self.store.verify(), {'count': 0, 'head': GENESIS})

    def test_lifecycle_reopen_checkpoint(self):
        self.admit()
        cp = self.store.verify()
        self.store.transition(self.job, 1, 'RUNNING')
        self.store.transition(self.job, 2, 'SUCCEEDED', 'a'*64)
        self.assertEqual(AuditLabStore(self.path).verify(cp)['count'], 3)

    def test_replay_no_duplicate(self):
        self.admit()
        cp = self.store.verify()
        self.assertFalse(self.admit()['created'])
        self.assertEqual(self.store.verify(), cp)

    def test_rejected_transition_no_event(self):
        self.admit()
        cp = self.store.verify()
        with self.assertRaises(StoreError):
            self.store.transition(self.job, 2, 'FAILED', 'a'*64)
        self.assertEqual(self.store.verify(), cp)

    def test_admission_audit_failure_rolls_back(self):
        self.sql("CREATE TRIGGER reject_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'fixture'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            self.admit()
        self.assertIsNone(self.store.status(self.job))
        self.assertEqual(self.store.verify()['count'], 0)

    def test_transition_audit_failure_rolls_back(self):
        self.admit()
        cp = self.store.verify()
        self.sql("CREATE TRIGGER reject_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'fixture'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.transition(self.job, 1, 'RUNNING')
        self.assertEqual(self.store.status(self.job)['state'], 'ACCEPTED')
        self.assertEqual(self.store.verify(), cp)

    def test_tamper_refuses_write(self):
        self.admit()
        self.sql('UPDATE audit_events SET time_ns=time_ns+1')
        with self.assertRaisesRegex(StoreError, 'AUDIT_INTEGRITY'):
            self.store.verify()
        with self.assertRaisesRegex(StoreError, 'AUDIT_INTEGRITY'):
            self.store.transition(self.job, 1, 'RUNNING')

    def test_deleted_event(self):
        self.admit()
        self.sql('DELETE FROM audit_events')
        with self.assertRaisesRegex(StoreError, 'AUDIT_PROJECTION'):
            self.store.verify()

    def test_consistent_tail_truncation_requires_anchor(self):
        self.admit()
        self.store.transition(self.job, 1, 'RUNNING')
        cp = self.store.verify()
        self.sql('DELETE FROM audit_events WHERE seq=2')
        self.sql("UPDATE jobs SET state='ACCEPTED', revision=1")
        self.assertEqual(self.store.verify()['count'], 1)
        with self.assertRaisesRegex(StoreError, 'AUDIT_CHECKPOINT_MISMATCH'):
            self.store.verify(cp)

    def test_projection_tampering(self):
        self.admit()
        self.sql("UPDATE jobs SET state='RUNNING',revision=2")
        with self.assertRaisesRegex(StoreError, 'AUDIT_PROJECTION'):
            self.store.verify()

    def test_checkpoint_validation(self):
        for bad in ({}, {'count':True,'head':GENESIS}, {'count':0,'head':'a'*64}):
            with self.assertRaises(StoreError):
                self.store.verify(bad)

    def test_concurrent_admissions(self):
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: self.store.admit(uid(), uid()), range(12)))
        self.assertTrue(all(r['created'] for r in results))
        self.assertEqual(self.store.verify()['count'], 12)

    def test_capacity_fail_closed(self):
        self.admit()
        with patch('audit_lab.MAX_EVENTS', 1):
            with self.assertRaisesRegex(StoreError, 'AUDIT_CAPACITY'):
                self.store.transition(self.job, 1, 'RUNNING')
        self.assertEqual(self.store.status(self.job)['revision'], 1)

    def test_legacy_schema_unchanged(self):
        p = self.path.with_name('old.db')
        old = ProcessLabStore.initialize(p)
        old.admit(uid(),uid())
        with self.assertRaisesRegex(StoreError, 'STORE_VERSION_MISMATCH'):
            AuditLabStore(p).verify()
        with self.assertRaisesRegex(StoreError, 'STORE_VERSION_MISMATCH'):
            ProcessLabStore(self.path).status(self.job)

    def test_no_freeform_payload(self):
        with self.assertRaises(StoreError):
            self.store.admit('secret-token-not-uuid', self.job)
        self.admit()
        with self.assertRaises(StoreError):
            self.store.transition(self.job, 1, 'secret-free-text')
        self.assertNotIn(b'secret-', self.path.read_bytes())
        self.assertEqual(self.store.verify()['count'], 1)
