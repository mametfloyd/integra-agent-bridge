import hashlib
import importlib.util
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from seed_lifecycle_lab import seed, FIXTURES
spec=importlib.util.spec_from_file_location('protocol', Path(__file__).with_name('transport-protocol.py'))
p=importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)

class StatusTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db=Path(self.tmp.name)/'status.sqlite3'
        seed(self.db)
    def response(self,job,op='status'):
        q={'version':1,'kind':'request','requestId':'30000000-0000-4000-8000-000000000001','jobId':job,'operation':op}
        return json.loads(p.respond(p.encode(q),lambda job:p.read_snapshot(self.db,job)))
    def test_all_snapshots(self):
        before=self.db.read_bytes()
        for i,(job,state) in enumerate(FIXTURES):
            r=self.response(job)
            self.assertEqual(r['outcome'],'snapshot')
            self.assertEqual(r['snapshot'],{'state':state,'revision':min(i+1,3),'evidenceDigest':None if i<2 else hashlib.sha256(('synthetic:'+state).encode()).hexdigest()})
            self.assertEqual(r['jobId'],job)
        self.assertEqual(before,self.db.read_bytes())
    def test_unknown(self):
        self.assertEqual(self.response('40000000-0000-4000-8000-000000000001')['reason'],'JOB_UNKNOWN')
    def test_denial_no_lookup(self):
        for op in ('start-smoke','cancel'):
            self.assertEqual(self.response(FIXTURES[0][0],op)['reason'],'POLICY_BLOCKED')
        self.db.unlink()
        self.assertEqual(self.response(FIXTURES[0][0],'cancel')['reason'],'POLICY_BLOCKED')
    def test_missing_or_wrong_database(self):
        self.db.unlink()
        with self.assertRaises(sqlite3.Error): self.response(FIXTURES[0][0])
        db=sqlite3.connect(self.db); db.close()
        with self.assertRaises(ValueError): self.response(FIXTURES[0][0])
    def test_reject_unsealed(self):
        with self.assertRaises(ValueError): p.check_sealed(self.db)
