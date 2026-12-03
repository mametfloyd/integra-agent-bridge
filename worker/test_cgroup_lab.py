"""Offline validation; these are not live cgroup tests."""
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
import cgroup_lab as lab

UNIT = 'integra-cgroup-lab-'+'a'*32+'.service'

class CgroupValidation(unittest.TestCase):
    def test_unit_path(self):
        self.assertEqual(lab.unit_path(UNIT), lab.CG/'system.slice'/UNIT)

    def test_arbitrary_unit_denied(self):
        for u in ('ssh.service', '../ssh.service', UNIT+'/../../ssh.service'):
            with self.assertRaisesRegex(RuntimeError, 'INVALID_UNIT'):
                lab.launch_args(u)

    def test_fixed_properties(self):
        args=lab.launch_args(UNIT, True)
        self.assertIn('--wait',args)
        for prop in ('DynamicUser=yes','Delegate=no','KillMode=control-group','SendSIGKILL=yes',
                     'ProtectControlGroups=yes','RuntimeMaxSec=12s','MemorySwapMax=0',
                     'PrivateNetwork=yes','NoNewPrivileges=yes','CapabilityBoundingSet='):
            self.assertIn('--property='+prop,args)
        self.assertEqual(args[-5:],['/usr/bin/python3','-I','-B','-c',lab.FIXTURE])
        compile(lab.FIXTURE,'fixture','exec')
        compile(lab.CHILD,'child','exec')

    def test_duplicate_field_denied(self):
        with self.assertRaisesRegex(RuntimeError,'DUPLICATE_FIELD'):
            lab.fields('ActiveState=active\nActiveState=failed')

    def fixture_limits(self, p):
        for key,val in {'memory.max':str(lab.MEMORY),'memory.swap.max':'0','pids.max':'16','cpu.max':'40000 100000'}.items():
            (p/key).write_text(val+'\n')

    def test_limits_exact(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); self.fixture_limits(p); lab.limits(p)
            (p/'cpu.max').write_text('20000 50000\n'); lab.limits(p)

    def test_limits_denied(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            for key,val in {'memory.max':'max','memory.swap.max':'max','pids.max':'17','cpu.max':'max 100000'}.items():
                self.fixture_limits(p); (p/key).write_text(val)
                with self.assertRaisesRegex(RuntimeError,'LIMIT_MISMATCH'):
                    lab.limits(p)

    def test_empty(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            self.assertFalse(lab.empty(p))
            (p/'cgroup.events').write_text('populated 1\nfrozen 0\n'); self.assertFalse(lab.empty(p))
            (p/'cgroup.events').write_text('populated 0\nfrozen 0\n'); self.assertTrue(lab.empty(p))
            self.assertTrue(lab.empty(p/'absent'))

    def test_gone_checks_identity(self):
        with patch.object(lab,'show',return_value={'ActiveState':'failed','Result':'timeout'}), \
             patch.object(lab,'empty',return_value=True), patch.object(lab,'identity',return_value='new'):
            lab.gone(UNIT,{123:'old'},True)

    def test_timeout_result_required(self):
        with patch.object(lab,'show',return_value={'ActiveState':'failed','Result':'exit-code'}), \
             patch.object(lab,'empty',return_value=True), patch.object(lab,'identity',return_value=None):
            with self.assertRaisesRegex(RuntimeError,'RUNTIME_TIMEOUT_NOT_OBSERVED'):
                lab.gone(UNIT,{123:'old'},True)

    def test_live_identity_denied(self):
        with patch.object(lab,'show',return_value={'ActiveState':'inactive'}), \
             patch.object(lab,'empty',return_value=True), patch.object(lab,'identity',return_value='old'), \
             patch.object(lab.time,'monotonic',side_effect=[0,0,2]), patch.object(lab.time,'sleep'):
            with self.assertRaisesRegex(RuntimeError,'CGROUP_CLEANUP_UNCONFIRMED'):
                lab.gone(UNIT,{123:'old'},wait_seconds=1)

    def test_unknown_profile_denied(self):
        with self.assertRaisesRegex(RuntimeError,'PROFILE_DENIED'):
            lab.scenario('arbitrary')

    def test_non_root_refuses(self):
        with patch.object(lab.sys,'argv',['lab']),patch.object(lab.os,'geteuid',return_value=1000):
            with self.assertRaisesRegex(RuntimeError,'ADMIN_SUDO_REQUIRED'):
                lab.main()
