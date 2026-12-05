import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4
from audit_lab import AuditLabStore
from audit_evidence import verify_evidence
from job_store import StoreError


def uid(): return str(uuid4())


class CapacityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/'audit.db'
        self.store = AuditLabStore.initialize(self.path)

    def admit(self):
        req, job = uid(), uid(); self.store.admit(req, job); return req, job

    def complete(self, job, state='SUCCEEDED'):
        self.store.transition(job,1,'RUNNING')
        self.store.transition(job,2,state,'a'*64)

    def test_insufficient_initial_reservation(self):
        with patch('audit_lab.MAX_EVENTS',2):
            with self.assertRaisesRegex(StoreError,'AUDIT_CAPACITY_RESERVED'): self.admit()
            self.assertEqual(self.store.verify()['count'],0)

    def test_exact_capacity(self):
        with patch('audit_lab.MAX_EVENTS',3):
            req, job = self.admit()
            with self.assertRaisesRegex(StoreError,'AUDIT_CAPACITY_RESERVED'): self.admit()
            self.complete(job)
            self.assertEqual(self.store.verify()['count'],3)
            self.assertFalse(self.store.admit(req,job)['created'])

    def test_multiple_open_jobs(self):
        with patch('audit_lab.MAX_EVENTS',7):
            _, a = self.admit(); _, b = self.admit()
            self.store.transition(a,1,'RUNNING')
            with self.assertRaisesRegex(StoreError,'AUDIT_CAPACITY_RESERVED'): self.admit()
            self.complete(b,'TIMED_OUT')
            self.store.transition(a,2,'CANCELLED','b'*64)
            self.assertEqual(self.store.verify()['count'],6)

    def test_concurrent_admission_reserves_atomically(self):
        def try_admit(_):
            try: return self.admit()
            except StoreError as e:
                if str(e) != 'AUDIT_CAPACITY_RESERVED': raise
                return None
        with patch('audit_lab.MAX_EVENTS',9):
            with ThreadPoolExecutor(max_workers=5) as pool:
                accepted = [x for x in pool.map(try_admit,range(12)) if x]
            self.assertEqual(len(accepted),3)
            for _, job in accepted: self.complete(job)
            self.assertEqual(self.store.verify()['count'],9)

    def test_reopen_reservation(self):
        with patch('audit_lab.MAX_EVENTS',3):
            _, job = self.admit(); self.store = AuditLabStore(self.path)
            with self.assertRaisesRegex(StoreError,'AUDIT_CAPACITY_RESERVED'): self.admit()
            self.complete(job)

    def test_legacy_overcommit_no_new_admission(self):
        _, a = self.admit(); _, b = self.admit()
        with patch('audit_lab.MAX_EVENTS',5):
            with self.assertRaisesRegex(StoreError,'AUDIT_CAPACITY_RESERVED'): self.admit()
            self.complete(a)
            self.store.transition(b,1,'RUNNING')
            with self.assertRaisesRegex(StoreError,'AUDIT_CAPACITY'):
                self.store.transition(b,2,'FAILED','a'*64)
            self.assertEqual(self.store.status(b)['state'],'RUNNING')

    def fixture(self, profile='success'):
        _, job = self.admit(); cp = self.store.verify()
        script = Path(__file__).with_name('integration_lab.py')
        result = json.loads(subprocess.check_output([sys.executable,'-I','-B',str(script),str(self.path),job,profile],env={},timeout=12))
        return job, cp, result['evidence']

    def test_actual_evidence_profiles(self):
        for profile in ('success','cancel','timeout','orphan','pre-cancel'):
            job, cp, evidence = self.fixture(profile)
            self.assertTrue(verify_evidence(self.path,job,cp,evidence)['evidenceDigestVerified'])

    def test_evidence_wrong_job_or_order(self):
        job, cp, evidence = self.fixture()
        with self.assertRaises(StoreError): verify_evidence(self.path,uid(),cp,evidence)
        with self.assertRaises(StoreError): verify_evidence(self.path,job,cp,dict(reversed(list(evidence.items()))))

    def test_evidence_modified(self):
        job, cp, evidence = self.fixture('cancel')
        evidence['leaderExit'] = -9 if evidence['leaderExit']==-15 else -15
        with self.assertRaisesRegex(StoreError,'EVIDENCE_MISMATCH'): verify_evidence(self.path,job,cp,evidence)

    def test_evidence_requires_checkpoint(self):
        job, cp, evidence = self.fixture()
        with self.assertRaisesRegex(StoreError,'EVIDENCE_CHECKPOINT_REQUIRED'): verify_evidence(self.path,job,None,evidence)
        with self.assertRaisesRegex(StoreError,'AUDIT_CHECKPOINT_MISMATCH'): verify_evidence(self.path,job,{'count':cp['count'],'head':'f'*64},evidence)

    def test_external_anchor_detects_coherent_rollback(self):
        _, job = self.admit(); self.store.transition(job,1,'RUNNING')
        cp = self.store.verify()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('DELETE FROM audit_events WHERE seq=2')
            db.execute("UPDATE jobs SET state='ACCEPTED',revision=1")
        self.assertEqual(self.store.verify()['count'],1)
        with self.assertRaisesRegex(StoreError,'AUDIT_CHECKPOINT_MISMATCH'): self.store.verify(cp)
