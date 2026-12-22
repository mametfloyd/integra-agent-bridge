"""Reproducible bridge source candidate from the checked Git index. No deployment."""
from hashlib import sha256
from pathlib import Path
import re
import subprocess
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT)


def package(dest, tree=None):
    if tree is None:
        tree = git('write-tree').decode().strip()
    if not re.fullmatch('[a-f0-9]{40}', tree):
        raise RuntimeError('INVALID_TREE')
    entries = git('ls-tree', '-rz', tree).split(b'\0')
    with zipfile.ZipFile(dest, 'x') as archive:
        for entry in entries:
            if not entry:
                continue
            meta, name = entry.decode().split('\t', 1)
            mode, kind, oid = meta.split()
            if mode != '100644' or kind != 'blob' or not re.fullmatch(r'[a-zA-Z0-9._/-]+', name):
                raise RuntimeError('UNEXPECTED_ENTRY')
            if name.startswith('/') or '..' in name.split('/') or any(
                    p in ('.git', '.local', 'node_modules') or p.startswith('.env') for p in name.split('/')):
                raise RuntimeError('PRIVATE_PATH')
            info = zipfile.ZipInfo('integra-agent-bridge/' + name)
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, git('cat-file', 'blob', oid))
    with zipfile.ZipFile(dest) as archive:
        if archive.testzip() is not None:
            raise RuntimeError('CORRUPT_PACKAGE')
    print('SOURCE_CANDIDATE', tree, sha256(dest.read_bytes()).hexdigest())


if __name__ == '__main__':
    package(Path(sys.argv[1]))
