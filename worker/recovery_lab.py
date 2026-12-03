"""Read-only restart reconciliation for local schema-2 synthetic jobs.

Not a dispatcher, process inspector, recovery authority, or SSH endpoint.
"""
import sqlite3
from pathlib import Path

from job_store import APP_ID, SHA, StoreError, require_uuid, start_digest
from process_lab import ProcessLabStore


def reconcile(path, job_id):
    """Classify one known job from a consistent read-only database snapshot.

    A RUNNING row cannot distinguish a live supervisor from a crashed one.
    Never signal a persisted PID, change the row, or permit automatic replay.
    A terminal digest is a recorded claim, not independently verified evidence.
    A missing/locked/corrupt database raises rather than implying JOB_UNKNOWN.
    """
    require_uuid(job_id)
    path = Path(path).absolute()
    if path.is_symlink() or not path.is_file():
        raise StoreError('STORE_NOT_REGULAR_FILE')
    db = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True,
                         timeout=2.0, isolation_level=None)
    try:
        db.execute('PRAGMA query_only = ON')
        db.execute('BEGIN')
        if (db.execute('PRAGMA application_id').fetchone()[0] != APP_ID or
                db.execute('PRAGMA user_version').fetchone()[0] != ProcessLabStore.schema_version):
            raise StoreError('STORE_VERSION_MISMATCH')
        result = classify_snapshot(db, job_id)
        db.execute('COMMIT')
        return result
    finally:
        db.close()


def classify_snapshot(db, job_id):
    """Internal helper; caller establishes a verified read transaction."""
    snapshot = ProcessLabStore._snapshot(db, job_id)
    admission = db.execute('SELECT request_id, request_digest FROM admissions WHERE job_id=?',
                           (job_id,)).fetchone()
    if snapshot is None:
        if admission is not None:
            raise StoreError('STORE_INCONSISTENT')
        disposition = 'JOB_UNKNOWN'
    else:
        if admission is None or start_digest(admission[0], job_id) != admission[1]:
            raise StoreError('STORE_INCONSISTENT')
        state, revision, digest = (snapshot[k] for k in ('state', 'revision', 'evidenceDigest'))
        if (state, revision, digest) == ('ACCEPTED', 1, None):
            disposition = 'PENDING_REVIEW'
        elif (state, revision, digest) == ('RUNNING', 2, None):
            disposition = 'INDETERMINATE_RUNNING'
        elif (state in ProcessLabStore.terminal_states and revision == 3 and
              type(digest) is str and SHA.fullmatch(digest)):
            disposition = 'TERMINAL_RECORDED'
        else:
            raise StoreError('STORE_INCONSISTENT')
    return {'jobId': job_id, 'snapshot': snapshot, 'disposition': disposition,
            'automaticReplayAllowed': False, 'processLivenessVerified': False,
            'terminalEvidenceVerified': False}
