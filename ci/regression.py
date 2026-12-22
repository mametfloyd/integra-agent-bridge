"""Linux smoke and regression suite. This filter is not a hostile-code sandbox."""
import ctypes
import errno
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def deny_sockets():
    lib = ctypes.CDLL('libseccomp.so.2')
    lib.seccomp_init.restype = ctypes.c_void_p
    ctx = ctypes.c_void_p(lib.seccomp_init(0x7fff0000))
    if not ctx:
        raise RuntimeError('seccomp initialization failed')
    try:
        calls = ('socket connect bind listen accept accept4 sendto sendmsg '
                 'sendmmsg io_uring_setup io_uring_enter io_uring_register')
        for name in calls.split():
            nr = lib.seccomp_syscall_resolve_name(name.encode())
            if nr < 0 or lib.seccomp_rule_add(ctx, 0x50000 | errno.EPERM, nr, 0):
                raise RuntimeError('cannot filter ' + name)
        if lib.seccomp_load(ctx):
            raise RuntimeError('cannot install filter')
    finally:
        lib.seccomp_release(ctx)


def probe():
    for family in (socket.AF_INET, socket.AF_INET6, socket.AF_UNIX):
        try:
            with socket.socket(family):
                raise RuntimeError('unexpected socket access')
        except PermissionError as exc:
            if exc.errno != errno.EPERM:
                raise


def report_failure(output):
    if output:
        with open(output, 'a', encoding='utf-8') as stream:
            stream.write('failure_class=test\n')


def run():
    output = os.environ.get('GITHUB_OUTPUT')
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(PATH=os.environ['PATH'], HOME=tmp, TMPDIR=tmp, LC_ALL='C',
                   GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null',
                   GIT_TERMINAL_PROMPT='0', GIT_ALLOW_PROTOCOL='file')
        os.environ.clear()
        os.environ.update(env)
        deny_sockets()
        probe()
        child = [sys.executable, '-I', '-B', str(Path(__file__).resolve())]
        subprocess.run(child + ['probe'], check=True, timeout=10)
        print('Socket checks passed in parent and child', flush=True)
        tests = sorted(str(f.relative_to(ROOT)) for f in (ROOT / 'tests').glob('*.test.cjs'))
        if len(tests) < 21:
            raise RuntimeError('incomplete Node suite')
        proc = subprocess.run(['node', '--test', '--test-concurrency=3', '--test-reporter=tap',
                               *tests], cwd=ROOT, capture_output=True, timeout=320)
        tap = proc.stdout.decode('utf-8', 'replace')
        stats = dict(re.findall(r'^# (tests|pass|fail|skipped|cancelled|todo) (\d+)$', tap, re.M))
        print('Node', stats, flush=True)
        if (proc.returncode or int(stats.get('pass', '0')) < 241 or
                stats['pass'] != stats.get('tests') or
                any(stats.get(k) != '0' for k in ('fail', 'skipped', 'cancelled', 'todo'))):
            if int(stats.get('fail', '0')) > 0:
                report_failure(output)
            for line in tap.splitlines():
                if line.startswith('not ok '):
                    print(ascii(line[:180]), flush=True)
            raise RuntimeError('Node suite failed or incomplete')
        worker = subprocess.run(child + ['worker'], cwd=ROOT / 'worker', timeout=90)
        if worker.returncode == 12:
            report_failure(output)
        worker.check_returncode()


if __name__ == '__main__':
    if sys.argv[1:] == ['probe']:
        probe()
    elif sys.argv[1:] == ['worker']:
        probe()
        sys.path.insert(0, str(ROOT / 'worker'))
        suite = unittest.defaultTestLoader.loadTestsFromNames(['test_job_store', 'test_lifecycle_status'])
        result = unittest.TextTestRunner().run(suite)
        if result.failures or result.errors:
            raise SystemExit(12)
        if result.testsRun < 19 or not result.wasSuccessful() or result.skipped:
            raise SystemExit('worker tests failed or incomplete')
    elif len(sys.argv) == 1:
        run()
    else:
        raise SystemExit('unexpected arguments')
