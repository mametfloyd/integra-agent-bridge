#!/usr/bin/python3
"""Read-only protocol; optionally expose a sealed synthetic SQLite fixture."""
import json
import re
import sys
import os
import stat
import sqlite3
from pathlib import Path

LIMIT = 4096
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
FIELDS = ("version", "kind", "requestId", "jobId", "operation")
OPS = ("status", "start-smoke", "cancel")


def encode(obj):
    return (json.dumps(obj, ensure_ascii=True, separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")


def decode_request(raw):
    if not 0 < len(raw) <= LIMIT or not raw.endswith(b"\n") or raw.count(b"\n") != 1:
        raise ValueError("frame")
    obj = json.loads(raw.decode("utf-8", errors="strict"))
    if type(obj) is not dict or tuple(obj) != FIELDS:
        raise ValueError("fields")
    if type(obj["version"]) is not int or obj["version"] != 1 or obj["kind"] != "request":
        raise ValueError("version")
    for key in ("requestId", "jobId"):
        if type(obj[key]) is not str or UUID.fullmatch(obj[key]) is None:
            raise ValueError("uuid")
    if obj["operation"] not in OPS or encode(obj) != raw:
        raise ValueError("canonical")
    return obj


LAB_DB = Path("/var/lib/integra-lifecycle-lab/status.sqlite3")
APP_ID = 0x494E5447


def check_sealed(path):
    # Root-owned, non-writable path and file. Immutable is safe only for a sealed fixture.
    for parent in reversed(path.parents):
        st = parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            raise ValueError("unsafe directory")
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o222 or st.st_nlink != 1:
        raise ValueError("unsafe database")
    for suffix in ("-wal", "-shm", "-journal"):
        if os.path.lexists(str(path) + suffix):
            raise ValueError("unsealed database")


def read_snapshot(path, job_id):
    if type(job_id) is not str or UUID.fullmatch(job_id) is None:
        raise ValueError("uuid")
    db = sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True, timeout=1)
    try:
        db.execute("PRAGMA query_only = ON")
        db.execute("PRAGMA trusted_schema = OFF")
        if db.execute("PRAGMA application_id").fetchone()[0] != APP_ID or db.execute("PRAGMA user_version").fetchone()[0] != 1:
            raise ValueError("schema")
        row = db.execute("SELECT state, revision, evidence_digest FROM jobs WHERE job_id=?", (job_id,)).fetchone()
        if row is None:
            return None
        state, revision, digest = row
        if not ((state == "ACCEPTED" and revision == 1 and digest is None) or
                (state == "RUNNING" and revision == 2 and digest is None) or
                (state in ("SUCCEEDED", "FAILED") and revision == 3 and type(digest) is str and re.fullmatch(r"[0-9a-f]{64}", digest))):
            raise ValueError("snapshot")
        return {"state": state, "revision": revision, "evidenceDigest": digest}
    finally:
        db.close()


def sealed_status(job_id):
    check_sealed(LAB_DB)
    return read_snapshot(LAB_DB, job_id)


def respond(raw, lookup=None):
    obj = decode_request(raw)
    status = obj["operation"] == "status"
    snapshot = lookup(obj["jobId"]) if status and lookup is not None else None
    return encode({"version": 1, "kind": "reply", "requestId": obj["requestId"],
                   "jobId": obj["jobId"], "operation": obj["operation"],
                   "outcome": "snapshot" if snapshot is not None else "unknown" if status else "rejected", "snapshot": snapshot,
                   "reason": None if snapshot is not None else "JOB_UNKNOWN" if status else "POLICY_BLOCKED"})


def main():
    if sys.argv[1:] not in ([], ["--sealed-lab"]):
        return 64
    try:
        output = respond(sys.stdin.buffer.read(LIMIT + 1), sealed_status if sys.argv[1:] else None)
    except (ValueError, UnicodeError, RecursionError):
        sys.stderr.write("PROTOCOL_FRAME_DENIED\n")
        return 64
    except (OSError, sqlite3.Error):
        sys.stderr.write("PROTOCOL_STORE_UNAVAILABLE\n")
        return 65
    sys.stdout.buffer.write(output)
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
