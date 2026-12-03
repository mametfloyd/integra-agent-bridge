import hashlib
import json
from pathlib import Path
import signal
import subprocess
import sys
import unittest

SCRIPT = Path(__file__).with_name('process_tree_lab.py').resolve()


class ProcessTreeTests(unittest.TestCase):
    def fixture(self, profile, state, descendants, spawned=True):
        r = subprocess.run([sys.executable,'-I','-B',str(SCRIPT),profile],
                           capture_output=True, timeout=12, env={}, check=True)
        self.assertEqual(r.stderr,b'')
        data=json.loads(r.stdout); e=data['evidence']; s=data['snapshot']
        self.assertEqual(e['state'],state)
        self.assertEqual(e['descendantExits'],descendants)
        self.assertTrue(e['allChildrenReaped'])
        self.assertEqual(e['childSpawned'],spawned)
        self.assertTrue(e['syntheticOnly'])
        self.assertEqual(s['state'],state)
        self.assertEqual(s['revision'],3)
        self.assertEqual(s['evidenceDigest'],hashlib.sha256((json.dumps(e,separators=(',',':'))+'\n').encode('ascii')).hexdigest())
        return e

    def test_timeout_descendant_escalation(self):
        self.fixture('timeout','TIMED_OUT',[-signal.SIGKILL])

    def test_cancel_descendant_escalation(self):
        self.fixture('cancel','CANCELLED',[-signal.SIGKILL])

    def test_orphan_after_natural_exit_is_not_success(self):
        e=self.fixture('orphan','FAILED',[-signal.SIGKILL])
        self.assertEqual(e['leaderExit'],0)

    def test_success_without_descendants(self):
        self.fixture('success','SUCCEEDED',[])

    def test_pre_cancel(self):
        self.fixture('pre-cancel','CANCELLED',[],False)

    def test_unknown_profile_denied(self):
        r=subprocess.run([sys.executable,'-I','-B',str(SCRIPT),'invalid'],capture_output=True,timeout=3,env={})
        self.assertNotEqual(r.returncode,0)
        self.assertEqual(r.stdout,b'')
        self.assertIn(b'PROFILE_DENIED',r.stderr)
