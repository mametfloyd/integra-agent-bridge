import hashlib
import json
from pathlib import Path
import sqlite3
from contextlib import closing
import subprocess
import sys
import tempfile
import unittest
from uuid import uuid4
from audit_lab import AuditLabStore
from integration_lab import audited_reconcile, local_reply
from job_store import StoreError
from process_lab import ProcessLabStore

SCRIPT = Path(__file__).with_name('integration_lab.py').resolve()

class IntegrationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/'audit.db'
        self.store = AuditLabStore.initialize(self.path)
        self.req, self.job = str(uuid4()), str(uuid4())
        self.store.admit(self.req, self.job)
        self.anchor = self.store.verify()

    def frame(self, op='status', job=None):
        return (json.dumps(dict(version=1,kind='request',requestId=str(uuid4()),jobId=job or self.job,operation=op),separators=(',',':'))+'\n').encode('ascii')

    def run_fixture(self, profile, check=True):
        return subprocess.run([sys.executable,'-I','-B',str(SCRIPT),str(self.path),self.job,profile],env={},capture_output=True,timeout=12,check=check)

    def fixture(self, profile, expected):
        r = self.run_fixture(profile)
        self.assertEqual(r.stderr,b'')
        result = json.loads(r.stdout)
        evidence = result['evidence']
        self.assertTrue(evidence['allChildrenReaped'])
        self.assertEqual(evidence['state'],expected)
        snapshot = result['snapshot']
        self.assertEqual(snapshot['evidenceDigest'],hashlib.sha256((json.dumps(evidence,separators=(',',':'))+'\n').encode('ascii')).hexdigest())
        after = audited_reconcile(self.path,self.job,self.anchor)
        self.assertEqual(after['audit']['count'],3)
        self.assertEqual(after['recovery']['disposition'],'TERMINAL_RECORDED')
        self.assertEqual(after['recovery']['snapshot'],snapshot)
        self.assertFalse(after['recovery']['terminalEvidenceVerified'])
        # Discard the first response to model lost delivery, then query with fresh ID.
        local_reply(self.frame(),self.path,self.anchor)
        request = self.frame()
        response = json.loads(local_reply(request,self.path,self.anchor))
        self.assertEqual(response['requestId'],json.loads(request)['requestId'])
        self.assertEqual(response['snapshot'],snapshot)
        self.assertFalse(self.store.admit(self.req,self.job)['created'])
        self.assertNotEqual(self.run_fixture(profile,False).returncode,0)
        self.assertEqual(self.store.verify(),after['audit'])

    def test_success(self): self.fixture('success','SUCCEEDED')
    def test_timeout(self): self.fixture('timeout','TIMED_OUT')
    def test_cancel(self): self.fixture('cancel','CANCELLED')
    def test_orphan(self): self.fixture('orphan','FAILED')
    def test_pre_cancel(self): self.fixture('pre-cancel','CANCELLED')

    def test_crash_after_claim(self):
        code = 'import sys,os;sys.path.insert(0,sys.argv[1]);from audit_lab import AuditLabStore;AuditLabStore(sys.argv[2]).transition(sys.argv[3],1,"RUNNING");os._exit(17)'
        r = subprocess.run([sys.executable,'-I','-B','-c',code,str(SCRIPT.parent),str(self.path),self.job],env={},timeout=8)
        self.assertEqual(r.returncode,17)
        result=audited_reconcile(self.path,self.job,self.anchor)
        self.assertEqual(result['audit']['count'],2)
        self.assertEqual(result['recovery']['disposition'],'INDETERMINATE_RUNNING')
        self.assertFalse(result['recovery']['automaticReplayAllowed'])
        self.assertFalse(result['recovery']['processLivenessVerified'])
        self.assertNotEqual(self.run_fixture('success',False).returncode,0)
        self.assertEqual(self.store.verify(),result['audit'])

    def test_read_only_and_policy(self):
        before=self.path.read_bytes()
        for op in ('start-smoke','cancel'):
            self.assertEqual(json.loads(local_reply(self.frame(op),self.path))['reason'],'POLICY_BLOCKED')
        self.assertEqual(json.loads(local_reply(self.frame(job=str(uuid4())),self.path))['reason'],'JOB_UNKNOWN')
        self.assertEqual(audited_reconcile(self.path,self.job)['recovery']['disposition'],'PENDING_REVIEW')
        self.assertEqual(self.path.read_bytes(),before)

    def test_tampering_not_unknown(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('UPDATE audit_events SET time_ns=time_ns+1')
        with self.assertRaisesRegex(StoreError,'AUDIT_INTEGRITY'):
            local_reply(self.frame(job=str(uuid4())),self.path)
        self.assertNotEqual(self.run_fixture('success',False).returncode,0)

    def test_wrong_schema_and_bad_checkpoint(self):
        legacy=ProcessLabStore.initialize(self.path.with_name('legacy.db'))
        with self.assertRaisesRegex(StoreError,'STORE_VERSION_MISMATCH'):
            audited_reconcile(legacy.path,self.job)
        with self.assertRaisesRegex(StoreError,'AUDIT_CHECKPOINT_MISMATCH'):
            local_reply(self.frame(),self.path,{'count':1,'head':'f'*64})

    def test_terminal_audit_rollback(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("CREATE TRIGGER fail_terminal BEFORE INSERT ON audit_events WHEN NEW.revision=3 BEGIN SELECT RAISE(ABORT,'fixture'); END")
        self.assertNotEqual(self.run_fixture('success',False).returncode,0)
        result=audited_reconcile(self.path,self.job,self.anchor)
        self.assertEqual(result['audit']['count'],2)
        self.assertEqual(result['recovery']['disposition'],'INDETERMINATE_RUNNING')
