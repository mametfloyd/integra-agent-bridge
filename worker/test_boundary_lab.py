import base64
import hashlib
import stat
import types
import unittest
from boundary_lab import Denied, SSH_EXPECTED, parse_key, secure_meta, validate_sshd, validate_sudo_denial

class BoundaryTests(unittest.TestCase):
    def key(self):
        blob = b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20' + bytes(32)
        raw = 'restrict,command="/opt/integra-worker/bin/transport-endpoint" ssh-ed25519 '+base64.b64encode(blob).decode()+' fixture'
        return raw, 'SHA256:'+base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
    def test_key(self):
        raw, fp = self.key()
        self.assertEqual(parse_key(raw), fp)
    def test_key_no_restrict(self):
        with self.assertRaises(Denied): parse_key(self.key()[0].replace('restrict,',''))
    def test_key_extra_line(self):
        with self.assertRaises(Denied): parse_key(self.key()[0]+'\n'+self.key()[0])
    def test_key_wrong_type(self):
        with self.assertRaises(Denied): parse_key(self.key()[0].replace('ssh-ed25519','ssh-rsa'))
    def config(self):
        return '\n'.join(k+' '+v for k,v in SSH_EXPECTED.items())
    def test_sshd(self): validate_sshd(self.config())
    def test_sshd_changed(self):
        with self.assertRaises(Denied): validate_sshd(self.config().replace('disableforwarding yes','disableforwarding no'))
    def test_sshd_duplicate(self):
        with self.assertRaises(Denied): validate_sshd(self.config()+'\npermittty yes')
    def test_sshd_missing(self):
        with self.assertRaises(Denied): validate_sshd(self.config().replace('permittty no',''))
    def meta(self, mode=stat.S_IFREG|0o644, uid=0, nlink=1):
        return types.SimpleNamespace(st_mode=mode,st_uid=uid,st_nlink=nlink)
    def test_meta(self): self.assertTrue(secure_meta(self.meta()))
    def test_meta_unsafe(self):
        for s in [self.meta(uid=988),self.meta(nlink=2),self.meta(stat.S_IFLNK|0o777),self.meta(stat.S_IFREG|0o664)]:
            self.assertFalse(secure_meta(s))
    def test_sealed(self):
        self.assertFalse(secure_meta(self.meta(),sealed=True))
        self.assertTrue(secure_meta(self.meta(stat.S_IFREG|0o444),sealed=True))
    def test_directory(self): self.assertTrue(secure_meta(self.meta(stat.S_IFDIR|0o755,nlink=3),directory=True))

    def sudo_result(self, code, out=b'', err=b''):
        return types.SimpleNamespace(returncode=code, stdout=out, stderr=err)
    def sudo_message(self, name='integra-transport', host='integra-worker-01'):
        return f'User {name} is not allowed to run sudo on {host}.\n'.encode('ascii')
    def sudo_check(self, result):
        validate_sudo_denial(result, 'integra-transport', 'integra-worker-01')
    def test_sudo_exit_zero_negative_listing(self):
        self.sudo_check(self.sudo_result(0, self.sudo_message()))
    def test_sudo_exit_one_negative_listing(self):
        self.sudo_check(self.sudo_result(1, err=self.sudo_message()))
    def test_sudo_empty(self):
        with self.assertRaises(Denied): self.sudo_check(self.sudo_result(0))
    def test_sudo_grant(self):
        with self.assertRaises(Denied): self.sudo_check(self.sudo_result(0, b'(ALL) ALL\n'))
    def test_sudo_wrong_account_or_host(self):
        for msg in [self.sudo_message('integra-agent'), self.sudo_message(host='other-host')]:
            with self.assertRaises(Denied): self.sudo_check(self.sudo_result(0, msg))
    def test_sudo_conflicting_or_extra_output(self):
        for r in [self.sudo_result(0, self.sudo_message()+b'(ALL) ALL\n'),
                  self.sudo_result(0, self.sudo_message(), b'warning'),
                  self.sudo_result(0, self.sudo_message(), self.sudo_message())]:
            with self.assertRaises(Denied): self.sudo_check(r)
    def test_sudo_unexpected_exit(self):
        for code in [-9, 2, 255]:
            with self.assertRaises(Denied): self.sudo_check(self.sudo_result(code, self.sudo_message()))
