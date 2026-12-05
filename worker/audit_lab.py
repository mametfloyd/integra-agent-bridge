"""Schema-3 synthetic audit store. No transport, process dispatch or secrets."""
import hashlib
import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from job_store import APP_ID, SHA, StoreError, require_uuid, start_digest
from process_lab import ProcessLabStore

GENESIS = '0' * 64
MAX_EVENTS = 4096
FIELDS = ('seq', 'timeNs', 'requestId', 'jobId', 'requestDigest', 'state',
          'revision', 'evidenceDigest', 'previousDigest')
AUDIT_SCHEMA = '''CREATE TABLE audit_events (
 seq INTEGER PRIMARY KEY, time_ns INTEGER NOT NULL,
 request_id TEXT NOT NULL, job_id TEXT NOT NULL REFERENCES jobs(job_id),
 request_digest TEXT NOT NULL, state TEXT NOT NULL, revision INTEGER NOT NULL,
 evidence_digest TEXT, previous_digest TEXT NOT NULL, event_digest TEXT NOT NULL,
 UNIQUE(job_id, revision)
) STRICT;
'''


def _digest(row):
    return hashlib.sha256((json.dumps(dict(zip(FIELDS, row)), separators=(',', ':'),
                                      ensure_ascii=True) + '\n').encode('ascii')).hexdigest()


def _verify(db, checkpoint=None):
    """Verify ordered rows and job/admission projection in one transaction."""
    head, count, projected, admissions = GENESIS, 0, {}, {}
    anchor = None
    if checkpoint is not None:
        if (type(checkpoint) is not dict or set(checkpoint) != {'count', 'head'} or
                type(checkpoint['count']) is not int or not 0 <= checkpoint['count'] <= MAX_EVENTS or
                type(checkpoint['head']) is not str or not SHA.fullmatch(checkpoint['head'])):
            raise StoreError('AUDIT_CHECKPOINT_INVALID')
        if checkpoint['count'] == 0:
            anchor = GENESIS
    for row in db.execute('SELECT * FROM audit_events ORDER BY seq LIMIT ?', (MAX_EVENTS + 1,)):
        seq, ts, req, job, rd, state, rev, evidence, previous, digest = row
        count += 1
        if count > MAX_EVENTS:
            raise StoreError('AUDIT_CAPACITY')
        require_uuid(req)
        require_uuid(job)
        if (seq != count or type(ts) is not int or ts < 0 or rd != start_digest(req, job)
                or previous != head or digest != _digest(row[:-1])):
            raise StoreError('AUDIT_INTEGRITY')
        old = projected.get(job)
        if old is None:
            valid = (state, rev, evidence) == ('ACCEPTED', 1, None) and req not in admissions
            admissions[req] = (job, rd)
        else:
            valid = (admissions.get(req) == (job, rd) and
                     ((old == ('ACCEPTED', 1, None) and (state, rev, evidence) == ('RUNNING', 2, None)) or
                      (old == ('RUNNING', 2, None) and state in ProcessLabStore.terminal_states and
                       rev == 3 and type(evidence) is str and SHA.fullmatch(evidence))))
        if not valid:
            raise StoreError('AUDIT_TRANSITION')
        projected[job] = (state, rev, evidence)
        head = digest
        if checkpoint is not None and count == checkpoint['count']:
            anchor = head
    if checkpoint is not None and anchor != checkpoint['head']:
        raise StoreError('AUDIT_CHECKPOINT_MISMATCH')
    jobs = db.execute('SELECT job_id,state,revision,evidence_digest FROM jobs LIMIT ?', (MAX_EVENTS+1,)).fetchall()
    admitted = db.execute('SELECT request_id,job_id,request_digest FROM admissions LIMIT ?', (MAX_EVENTS+1,)).fetchall()
    if ({r[0]: r[1:] for r in jobs} != projected or
            {r[0]: r[1:] for r in admitted} != admissions):
        raise StoreError('AUDIT_PROJECTION_MISMATCH')
    return {'count': count, 'head': head}


class AuditLabStore(ProcessLabStore):
    schema_version = 3
    schema = ProcessLabStore.schema.replace('PRAGMA user_version = 2;',
                                            AUDIT_SCHEMA + 'PRAGMA user_version = 3;')

    @contextmanager
    def _write(self):
        with super()._write() as db:
            _verify(db)
            yield db
            _verify(db)

    def _record_event(self, db, job_id):
        tail = db.execute('SELECT seq,event_digest FROM audit_events ORDER BY seq DESC LIMIT 1').fetchone()
        seq, previous = (1, GENESIS) if tail is None else (tail[0]+1, tail[1])
        if seq > MAX_EVENTS:
            raise StoreError('AUDIT_CAPACITY')
        req, rd = db.execute('SELECT request_id,request_digest FROM admissions WHERE job_id=?', (job_id,)).fetchone()
        s = self._snapshot(db, job_id)
        # Admission reserves every future revision, under the same BEGIN IMMEDIATE
        # as the job and event. Existing jobs never compete with new admissions.
        if s['revision'] == 1:
            remaining = db.execute(
                'SELECT COALESCE(SUM(3 - revision), 0) FROM jobs').fetchone()[0]
            if seq + remaining > MAX_EVENTS:
                raise StoreError('AUDIT_CAPACITY_RESERVED')
        row = (seq, time.time_ns(), req, job_id, rd, s['state'], s['revision'], s['evidenceDigest'], previous)
        db.execute('INSERT INTO audit_events VALUES (?,?,?,?,?,?,?,?,?,?)', (*row, _digest(row)))

    def verify(self, checkpoint=None):
        """Read-only verification; checkpoint must come from independent trusted storage."""
        path = Path(self.path)
        if path.is_symlink() or not path.is_file():
            raise StoreError('STORE_NOT_REGULAR_FILE')
        db = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=2, isolation_level=None)
        try:
            db.execute('PRAGMA query_only=ON')
            db.execute('BEGIN')
            if (db.execute('PRAGMA application_id').fetchone()[0] != APP_ID or
                    db.execute('PRAGMA user_version').fetchone()[0] != self.schema_version):
                raise StoreError('STORE_VERSION_MISMATCH')
            result = _verify(db, checkpoint)
            db.execute('COMMIT')
            return result
        finally:
            db.close()
