"""Local-only synthetic composition. No changes to the installed SSH endpoint."""
import importlib.util
import json
from pathlib import Path
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit_lab import AuditLabStore, _verify
from job_store import APP_ID, StoreError, require_uuid
from process_tree_lab import run_admitted_fixture
from recovery_lab import classify_snapshot

_spec = importlib.util.spec_from_file_location('local_protocol', Path(__file__).with_name('transport-protocol.py'))
_protocol = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_protocol)


def audited_reconcile(path, job_id, checkpoint=None):
    require_uuid(job_id)
    path = Path(path).absolute()
    if path.is_symlink() or not path.is_file():
        raise StoreError('STORE_NOT_REGULAR_FILE')
    db = sqlite3.connect(path.as_uri()+'?mode=ro', uri=True, timeout=2, isolation_level=None)
    try:
        db.execute('PRAGMA query_only=ON')
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('BEGIN')
        if (db.execute('PRAGMA application_id').fetchone()[0] != APP_ID or
                db.execute('PRAGMA user_version').fetchone()[0] != AuditLabStore.schema_version):
            raise StoreError('STORE_VERSION_MISMATCH')
        head = _verify(db, checkpoint)
        result = classify_snapshot(db, job_id)
        db.execute('COMMIT')
        return {'recovery': result, 'audit': head}
    finally:
        db.close()


def local_reply(raw, path, checkpoint=None):
    """Use the existing codec only; start/cancel stay denied, not dispatched."""
    return _protocol.respond(raw, lambda job: audited_reconcile(path, job, checkpoint)['recovery']['snapshot'])


if __name__ == '__main__':
    # Dedicated process, local trusted test arguments; never exposed to SSH transport.
    if len(sys.argv) != 4:
        raise SystemExit('LAB_ARGUMENTS_DENIED')
    store = AuditLabStore(Path(sys.argv[1]))
    result = run_admitted_fixture(store, sys.argv[2], sys.argv[3])
    print(json.dumps(result, separators=(',', ':')))
