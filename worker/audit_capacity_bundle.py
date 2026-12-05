"""Fixed non-root audit capacity and cross-host checkpoint lab entry point."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from uuid import uuid4

BUNDLE = None  # replaced with exact manifest-verified source bytes by the runner
TESTS = 97


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def emit(obj):
    print(json.dumps(obj, separators=(',', ':')), flush=True)


def main():
    require(sys.platform == 'linux' and os.geteuid() != 0, 'NON_ROOT_LAB_ONLY')
    require(len(sys.argv) in (3, 4), 'LAB_ARGUMENTS_DENIED')
    mode, nonce = sys.argv[1:3]
    require(re.fullmatch('[0-9a-f]{32}', nonce) is not None, 'NONCE_INVALID')
    require((mode == 'start' and len(sys.argv) == 3) or
            (mode == 'finish' and len(sys.argv) == 4), 'LAB_ARGUMENTS_DENIED')
    lab = Path.home() / ('integra-v0418-audit-' + nonce)
    with tempfile.TemporaryDirectory(prefix='integra-audit-capacity-') as tmp:
        worker = Path(tmp)
        for name, (encoded, digest) in BUNDLE.items():
            require(re.fullmatch('[a-zA-Z0-9_-]+\\.py', name) is not None, 'BUNDLE_NAME_INVALID')
            raw = base64.b64decode(encoded, validate=True)
            require(hashlib.sha256(raw).hexdigest() == digest, 'BUNDLE_INTEGRITY_FAILED: '+name)
            (worker/name).write_bytes(raw)
        sys.path.insert(0, str(worker))
        from audit_lab import AuditLabStore
        from audit_evidence import verify_evidence
        from job_store import require_uuid
        if mode == 'start':
            lab.mkdir(mode=0o700)  # no reuse, no automatic retry of this fixture
            suite = unittest.defaultTestLoader.discover(str(worker), pattern='test_*.py')
            with (lab/'tests.log').open('x', encoding='utf-8') as log:
                result = unittest.TextTestRunner(stream=log, verbosity=2).run(suite)
            require(result.wasSuccessful() and result.testsRun == TESTS and not result.skipped
                    and not result.expectedFailures and not result.unexpectedSuccesses,
                    'DEBIAN_LAB_FAILED LOG='+str(lab/'tests.log'))
            store = AuditLabStore.initialize(lab/'audit.db')
            job, request = str(uuid4()), str(uuid4())
            store.admit(request, job)
            emit(dict(nonce=nonce, jobId=job, requestId=request, checkpoint=store.verify(), pythonTests=TESTS))
        else:
            s = lab.lstat()
            require(stat.S_ISDIR(s.st_mode) and s.st_uid == os.geteuid() and s.st_mode & 0o077 == 0, 'LAB_DIRECTORY_INVALID')
            anchor = json.loads(sys.argv[3]); require(type(anchor) is dict and set(anchor)=={'nonce','jobId','requestId','checkpoint','pythonTests'}, 'ANCHOR_INVALID')
            require(anchor['nonce']==nonce and anchor['pythonTests']==TESTS, 'ANCHOR_INVALID')
            job, req, cp = anchor['jobId'], anchor['requestId'], anchor['checkpoint']
            require_uuid(job); require_uuid(req)
            store = AuditLabStore(lab/'audit.db')
            require(cp['count']==1 and store.verify(cp)==cp, 'ANCHOR_MISMATCH_OR_ALREADY_ADVANCED')
            require(store.admit(req,job)=={'created':False,'snapshot':{'state':'ACCEPTED','revision':1,'evidenceDigest':None}}, 'ANCHOR_JOB_MISMATCH')
            raw = subprocess.check_output([sys.executable,'-I','-B',str(worker/'integration_lab.py'),str(store.path),job,'success'],env={},timeout=12)
            result = json.loads(raw)
            proof = verify_evidence(store.path,job,cp,result['evidence'])
            require(proof['audit']['count']==3 and proof['snapshot']==result['snapshot'], 'TERMINAL_PROOF_MISMATCH')
            # Persist fixed fixture evidence; no user prompts, arbitrary stdout or secrets.
            with (lab/'evidence.json').open('x', encoding='ascii') as f:
                json.dump(result['evidence'],f,separators=(',', ':')); f.write('\n'); f.flush(); os.fsync(f.fileno())
            emit(dict(nonce=nonce, jobId=job, audit=proof['audit'], snapshot=proof['snapshot'], evidence=result['evidence']))


if __name__ == '__main__':
    main()
