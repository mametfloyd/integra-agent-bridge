"""Only temporary CLI slots. No installation, services, credentials or network."""
from pathlib import Path
import hashlib
import json
import os
import runpy
import shutil
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent
package = runpy.run_path(str(ROOT / 'production-stage.py'))['package']
SLOTS = {
    'RC17.5': ('e6df6be7ede70f1fe6e20096f7f34fbdd7e645ed',
               'cd1a8e88b75249adce8304f667f7690334b5b720a860ded257ff4bc5af1699b3'),
    'RC18': ('28fd3e967082b93f76781f129e2a6a43e3373843',
             'f84e26ff9c005d2bcec4b79d3805f34c098dc23c70acc13484f44d19433fc706')
}
NODE = shutil.which('node')


def require(ok, label):
    if not ok:
        raise RuntimeError(label)


def check(root, slot, install=False):
    tree, digest = SLOTS[slot]
    archive = root / (slot + '.zip')
    target = root / slot
    if install:
        package(archive, tree)
    require(hashlib.sha256(archive.read_bytes()).hexdigest() == digest, 'ARCHIVE_MISMATCH')
    with zipfile.ZipFile(archive) as z:
        if install:
            target.mkdir()
            z.extractall(target)
        actual = {p.relative_to(target).as_posix() for p in target.rglob('*') if p.is_file()}
        require(actual == set(z.namelist()), 'UNEXPECTED_FILE_SET')
        for name in actual:
            p = target / name
            require(not p.is_symlink() and p.stat().st_nlink == 1 and
                    p.read_bytes() == z.read(name), 'CHANGED_FILE')
    return target / 'integra-agent-bridge'


def select(root, slot):
    check(root, slot)
    tmp = root / 'next'
    with tmp.open('x', encoding='ascii') as f:
        f.write(slot)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, root / 'active')


def smoke(root, expected):
    name = (root / 'active').read_text(encoding='ascii')
    require(name == expected, 'WRONG_SLOT')
    cwd = check(root, name)
    env = {k: v for k, v in os.environ.items() if k.upper() in ('SYSTEMROOT', 'WINDIR')}
    env.update(HOME=str(root), USERPROFILE=str(root), TEMP=str(root), TMP=str(root))
    def invoke(*args):
        return subprocess.run([NODE, '--permission', '--allow-fs-read=' + str(cwd), *args],
                              cwd=cwd, env=env, stdin=subprocess.DEVNULL, timeout=15,
                              capture_output=True, text=True)
    result = invoke('src/cli.cjs', 'task', 'list')
    require(result.returncode == 0 and json.loads(result.stdout) == [], 'CLI_START')
    blocked = invoke('src/cli.cjs', 'task', 'implement', 'fixture', '0'*64,
                     '--approve-lab-implementation')
    require(blocked.returncode == 1 and blocked.stderr.strip() == 'LIVE_EXECUTION_DISABLED',
            'LIVE_GATE')
    js = """const fs=require('node:fs');
    const x=require('./ci/review-pair.json');
    const assert=require('node:assert/strict');
    assert.equal(x.production,'BLOCKED');
    assert.equal(x.dispatchAuthorized,false);
    for(const name of ['index.html','styles.css']){
        const f=x.files[name];
        assert.equal(require('node:crypto').createHash('sha256').update(f.text).digest('hex'),f.sha256);
    }
    if(process.argv[1]==='RC18'){
        require('./ci/repair-mcp.cjs').runCurrent(()=>assert.fail('unexpected call')).then(r=>{
            assert.equal(r.status,'NO_REPAIR');
            assert.equal(r.attempts.length,0);
            console.log('RC18');
        });
    }else{
        assert.equal(fs.existsSync('ci/repair-mcp.cjs'),false);
        console.log('RC17.5');
    }"""
    result = invoke('-e', js, name)
    require(result.returncode == 0 and result.stdout.strip() == name, 'SLOT_PROBE')
    print('STAGE_SMOKE_PASS', name, 'live_disabled')


def run():
    with tempfile.TemporaryDirectory(prefix='integra-stage-') as temp:
        root = Path(temp).resolve()
        for name in SLOTS:
            check(root, name, True)
        select(root, 'RC17.5')
        smoke(root, 'RC17.5')
        try:
            select(root, 'RC18')
            smoke(root, 'RC18')
            # Inject drift into a disposable copy only, before any subsequent execution.
            with (root / 'RC18/integra-agent-bridge/ci/review-pair.json').open('ab') as f:
                f.write(b' ')
            try:
                check(root, 'RC18')
            except RuntimeError as exc:
                if str(exc) != 'CHANGED_FILE':
                    raise
                print('STAGE_DRIFT_REJECTED')
            else:
                raise RuntimeError('DRIFT_ACCEPTED')
        finally:
            select(root, 'RC17.5')
            smoke(root, 'RC17.5')
            check(root, 'RC17.5')
    require(not root.exists(), 'CLEANUP_FAILED')
    print('STAGE_ROLLBACK_PASS previous=RC17.5 target=RC18 scope=temp-cli cleanup=ok production=BLOCKED')


if __name__ == '__main__':
    run()
