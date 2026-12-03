"""Offline synthetic lifecycle store. Not imported by the SSH endpoint or runner."""
import hashlib
import json
import os
import re
import sqlite3
from contextlib import contextmanager
from pathlib import Path

UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}')
SHA = re.compile(r'[0-9a-f]{64}')
APP_ID = 0x494E5447
SCHEMA_VERSION = 1
TERMINAL = ('SUCCEEDED', 'FAILED')
SCHEMA = f"""
BEGIN IMMEDIATE;
CREATE TABLE jobs (
    job_id TEXT PRIMARY KEY NOT NULL,
    state TEXT NOT NULL,
    revision INTEGER NOT NULL,
    evidence_digest TEXT,
    CHECK ((state = 'ACCEPTED' AND revision = 1 AND evidence_digest IS NULL)
        OR (state = 'RUNNING' AND revision = 2 AND evidence_digest IS NULL)
        OR (state IN ('SUCCEEDED', 'FAILED') AND revision = 3
            AND evidence_digest IS NOT NULL AND length(evidence_digest) = 64
            AND evidence_digest NOT GLOB '*[^0-9a-f]*'))
) STRICT;
CREATE TABLE admissions (
    request_id TEXT PRIMARY KEY NOT NULL,
    job_id TEXT NOT NULL UNIQUE REFERENCES jobs(job_id),
    request_digest TEXT NOT NULL CHECK(length(request_digest) = 64
        AND request_digest NOT GLOB '*[^0-9a-f]*')
) STRICT;
PRAGMA application_id = {APP_ID};
PRAGMA user_version = {SCHEMA_VERSION};
COMMIT;
"""


class StoreError(ValueError):
    pass


def require_uuid(value):
    if type(value) is not str or UUID.fullmatch(value) is None:
        raise StoreError('INVALID_ID')


def start_digest(request_id, job_id):
    require_uuid(request_id)
    require_uuid(job_id)
    frame = {'version': 1, 'kind': 'request', 'requestId': request_id,
             'jobId': job_id, 'operation': 'start-smoke'}
    raw = (json.dumps(frame, separators=(',', ':')) + '\n').encode('ascii')
    return hashlib.sha256(raw).hexdigest()


class JobStore:
    """Trusted local API only. Opening never creates a missing database."""

    schema = SCHEMA
    schema_version = SCHEMA_VERSION
    terminal_states = TERMINAL

    def __init__(self, path):
        self.path = Path(path).absolute()

    @classmethod
    def initialize(cls, path):
        store = cls(path)
        # Exclusive creation; no overwrite of an existing database or symlink.
        fd = os.open(store.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        # On failure retain the incomplete file for manual inspection; never silently reset.
        with store._connection(validate=False) as db:
            db.executescript(store.schema)
        return store

    @contextmanager
    def _connection(self, validate=True):
        # The path is trusted local configuration, never supplied by a wire request.
        if self.path.is_symlink() or not self.path.is_file():
            raise StoreError('STORE_NOT_REGULAR_FILE')
        db = sqlite3.connect(self.path.as_uri() + '?mode=rw', uri=True,
                             timeout=2.0, isolation_level=None)
        try:
            db.execute('PRAGMA foreign_keys = ON')
            db.execute('PRAGMA synchronous = FULL')
            if validate and (db.execute('PRAGMA application_id').fetchone()[0] != APP_ID
                             or db.execute('PRAGMA user_version').fetchone()[0] != self.schema_version):
                raise StoreError('STORE_VERSION_MISMATCH')
            yield db
        finally:
            db.close()

    @contextmanager
    def _write(self):
        with self._connection() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                yield db
                db.execute('COMMIT')
            except BaseException:
                if db.in_transaction:
                    db.execute('ROLLBACK')
                raise

    @staticmethod
    def _snapshot(db, job_id):
        row = db.execute('SELECT state, revision, evidence_digest FROM jobs WHERE job_id = ?',
                         (job_id,)).fetchone()
        return None if row is None else dict(zip(('state', 'revision', 'evidenceDigest'), row))

    def status(self, job_id):
        require_uuid(job_id)
        with self._connection() as db:
            return self._snapshot(db, job_id)

    def _record_event(self, db, job_id):
        """Optional transactional hook for the isolated audit lab."""

    def admit(self, request_id, job_id):
        """Admit a synthetic job once; identical replay returns its current snapshot."""
        digest = start_digest(request_id, job_id)
        with self._write() as db:
            existing = db.execute('SELECT job_id, request_digest FROM admissions WHERE request_id = ?',
                                  (request_id,)).fetchone()
            if existing is not None:
                if existing != (job_id, digest):
                    raise StoreError('REQUEST_ID_CONFLICT')
                snapshot = self._snapshot(db, job_id)
                if snapshot is None:
                    raise StoreError('STORE_INCONSISTENT')
                return {'created': False, 'snapshot': snapshot}
            if self._snapshot(db, job_id) is not None:
                raise StoreError('JOB_ID_CONFLICT')
            db.execute("INSERT INTO jobs VALUES (?, 'ACCEPTED', 1, NULL)", (job_id,))
            db.execute('INSERT INTO admissions VALUES (?, ?, ?)', (request_id, job_id, digest))
            self._record_event(db, job_id)
            return {'created': True, 'snapshot': self._snapshot(db, job_id)}

    def transition(self, job_id, expected_revision, target, evidence_digest=None):
        """Synthetic internal CAS only; no SSH, process dispatch, cancel or timeout."""
        require_uuid(job_id)
        if type(expected_revision) is not int or expected_revision not in (1, 2):
            raise StoreError('INVALID_EXPECTED_REVISION')
        if target == 'RUNNING':
            if evidence_digest is not None:
                raise StoreError('INVALID_EVIDENCE')
        elif target in self.terminal_states:
            if type(evidence_digest) is not str or SHA.fullmatch(evidence_digest) is None:
                raise StoreError('INVALID_EVIDENCE')
        else:
            raise StoreError('INVALID_TRANSITION')
        with self._write() as db:
            current = self._snapshot(db, job_id)
            if current is None:
                raise StoreError('JOB_UNKNOWN')
            if current['revision'] != expected_revision:
                raise StoreError('REVISION_CONFLICT')
            if not ((current['state'] == 'ACCEPTED' and target == 'RUNNING')
                    or (current['state'] == 'RUNNING' and target in self.terminal_states)):
                raise StoreError('INVALID_TRANSITION')
            updated = db.execute('UPDATE jobs SET state=?, revision=revision+1, evidence_digest=? '
                                 'WHERE job_id=? AND revision=?',
                                 (target, evidence_digest, job_id, expected_revision))
            if updated.rowcount != 1:
                raise StoreError('REVISION_CONFLICT')
            self._record_event(db, job_id)
            return self._snapshot(db, job_id)
