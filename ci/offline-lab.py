"""Disposable fixed-worker check on a trusted GitHub-hosted Linux runner only."""
from pathlib import Path
import hashlib
import io
import json
import os
import re
import select
import shutil
import socket
import subprocess
import tarfile
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ('implementation', 'artifact-copy', 'artifact-recovery', 'github-observation',
           'github-readonly', 'tasks', 'workspaces', 'projects', 'pair-check')
PAIR_PIN = '4b4ee49aa087113de235974d0a29234193dd938e8cd33b3654013a48c1ff5b34'
PAIR_NAMES = ('index.html', 'styles.css')


def decode_pair(raw, pin):
    require(len(raw) <= 131072 and hashlib.sha256(raw).hexdigest() == pin, 'UNAPPROVED_PACKAGE')
    package = json.loads(raw.decode('utf-8'))
    require(package['schema'] == 1 and package['production'] == 'BLOCKED'
            and all(package[k] is False for k in ('mergeAuthorized', 'dispatchAuthorized', 'retryAuthorized'))
            and package['source']['testsExecuted'] is False
            and package['source']['project'] == 'integra-agent-bridge'
            and set(package['files']) == set(PAIR_NAMES), 'PACKAGE_SCOPE')
    result = {}
    for name in PAIR_NAMES:
        record = package['files'][name]
        data = record['text'].encode('utf-8')
        require(0 < len(data) <= 16384 and len(data) == record['bytes']
                and hashlib.sha256(data).hexdigest() == record['sha256'], 'PACKAGE_FILE')
        result[name] = data
    return result


def approved_pair():
    path = ROOT / 'ci' / 'review-pair.json'
    require(path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1, 'PACKAGE_PATH')
    with path.open('rb') as stream:
        return decode_pair(stream.read(131073), PAIR_PIN)


def require(ok, code):
    if not ok:
        raise RuntimeError(code)


def docker(*args, stdin=None):
    return subprocess.run(['docker', *args], stdin=stdin, stdout=subprocess.PIPE,
                          text=True, timeout=45, check=True).stdout.strip()


def build(stream, pair):
    # Import an explicit allowlist. No base image pull, Dockerfile, host mount or checkout history.
    node = Path(shutil.which('node')).resolve()
    require(subprocess.check_output([node, '-v']).startswith(b'v24.'), 'NODE')
    deps = subprocess.check_output(['ldd', node], text=True)
    libs = sorted(set(re.findall(r'(/[^\s]+)\s+\(0x', deps)))
    require('not found' not in deps and libs and all(
        p.startswith(('/lib/', '/lib64/', '/usr/lib/')) for p in libs), 'LIBS')
    with tarfile.open(fileobj=stream, mode='w') as tar:
        def put(name, data, mode=0o444):
            item = tarfile.TarInfo(name)
            item.size, item.mode = len(data), mode
            tar.addfile(item, io.BytesIO(data))
        put('node', node.read_bytes(), 0o555)
        with tempfile.TemporaryDirectory() as build_dir:
            guard = Path(build_dir) / 'guard'
            subprocess.run(['cc', '-Wall', '-Wextra', '-Werror', '-O2', '-static',
                            str(ROOT / 'ci/offline-guard.c'), '-o', str(guard)], check=True, timeout=30)
            put('guard', guard.read_bytes(), 0o555)
        for lib in libs:
            put(lib[1:], Path(lib).read_bytes(), 0o555)
        for name in SOURCES:
            rel = 'src/' + name + '.cjs'
            put('lab/' + rel, (ROOT / rel).read_bytes())
        put('lab/probe.cjs', (ROOT / 'ci/offline-probe.cjs').read_bytes())
        put('controller/synthetic', os.urandom(32), 0o600)
        for name, data in pair.items():
            put('fixture/' + name, data)
    stream.seek(0)


def policy(obj):
    h, c = obj['HostConfig'], obj['Config']
    require(c['User'] == '65532:65532' and h['ReadonlyRootfs'] and h['NetworkMode'] == 'none'
            and not h['Privileged'] and not h['Binds'] and not h['CapAdd']
            and not h['PidMode'] and not h['Devices'] and not h['PortBindings']
            and all(x['Type'] == 'tmpfs' and x['Destination'] == '/work' for x in obj['Mounts'])
            and set(h['Tmpfs']) == {'/work'}
            and any(x in ('no-new-privileges', 'no-new-privileges=true') for x in h['SecurityOpt'])
            and 'ALL' in h['CapDrop'] and h['PidsLimit'] == 48
            and h['Memory'] == 256 * 1024**2, 'CONTAINER_POLICY')


def exercise(image, listener, pair):
    port = listener.getsockname()[1]
    cid = docker('create', '--network=none', '--read-only', '--cap-drop=ALL',
                 '--security-opt=no-new-privileges', '--user=65532:65532',
                 '--tmpfs=/work:rw,noexec,nosuid,nodev,size=8m,mode=0700,uid=65532,gid=65532',
                 '--pids-limit=48', '--memory=256m', '--cpus=1',
                 '--env=HOME=/work', '--env=PATH=/', image, '/node', '/lab/probe.cjs', str(port))
    require(re.fullmatch('[0-9a-f]{64}', cid), 'CONTAINER_ID')
    handles = []
    try:
        policy(json.loads(docker('inspect', cid))[0])
        docker('start', cid)
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            data = docker('logs', cid)
            if data:
                break
            require(docker('inspect', '-f', '{{.State.Running}}', cid) == 'true', 'WORKER_EXIT')
            time.sleep(.2)
        require(data and len(data) < 1024, 'NO_EVIDENCE')
        msg = json.loads(data)
        require(msg['state'] == 'GUARDED_PAIR_PASS' and msg['loopback'] == 'EPERM' and msg['parent'] == 1 and msg['child'] > 1
                and msg['digests'] == [hashlib.sha256(x).hexdigest() for x in pair.values()], 'PAIR')
        require(not select.select([listener], [], [], 0)[0], 'HOST_CONNECTION')
        rows = docker('top', cid, '-eo', 'pid,ppid').splitlines()[1:]
        pairs = [tuple(map(int, row.split())) for row in rows]
        pid = int(docker('inspect', '-f', '{{.State.Pid}}', cid))
        require(len(pairs) == 2 and pid > 1 and pid in dict(pairs)
                and sum(ppid == pid for _, ppid in pairs) == 1, 'TREE')
        for n, _ in pairs:
            handles.append(os.pidfd_open(n))
        require(not select.select(handles, [], [], 0)[0], 'EARLY_EXIT')
        docker('kill', '--signal=KILL', cid)
        require(docker('wait', cid) == '137', 'EXIT')
        for fd in handles:
            require(select.select([fd], [], [], 5)[0], 'SURVIVING_PROCESS')
    finally:
        for fd in handles:
            os.close(fd)
        docker('rm', '-f', cid)


def run():
    require(os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted'
            and os.environ.get('GITHUB_REPOSITORY_ID') == '1506872652'
            and os.environ.get('RUNNER_OS') == 'Linux', 'RUNNER_SCOPE')
    with socket.socket() as listener, tempfile.TemporaryFile() as stream:
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        listener.settimeout(3)
        with socket.create_connection(listener.getsockname(), 3):
            listener.accept()[0].close()
        pair = approved_pair()
        build(stream, pair)
        image = docker('import', '-', stdin=stream)
        require(re.fullmatch('sha256:[0-9a-f]{64}', image), 'IMAGE_ID')
        try:
            exercise(image, listener, pair)
        finally:
            docker('image', 'rm', image)
    print('VALIDATOR_GUARD_PASS internal_listener=reachable validator_connect=EPERM')
    print('AUDITED_PAIR_PASS', PAIR_PIN)
    print('OFFLINE_LAB_PASS synthetic_denial link_denial readonly_code network_none '
          'host_loopback_separate pair_hashes two_pids_exited cleanup_complete '
          'live_agent=false production=BLOCKED')


if __name__ == '__main__':
    run()
