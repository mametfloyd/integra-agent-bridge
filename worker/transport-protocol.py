#!/usr/bin/python3
"""Read-only wire compatibility endpoint. No state, jobs, subprocess or AI."""
import json
import re
import sys

LIMIT = 4096
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
FIELDS = ("version", "kind", "requestId", "jobId", "operation")
OPS = ("status", "start-smoke", "cancel")


def encode(obj):
    return (json.dumps(obj, ensure_ascii=True, separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")


def respond(raw):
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
    status = obj["operation"] == "status"
    return encode({"version": 1, "kind": "reply", "requestId": obj["requestId"],
                   "jobId": obj["jobId"], "operation": obj["operation"],
                   "outcome": "unknown" if status else "rejected", "snapshot": None,
                   "reason": "JOB_UNKNOWN" if status else "POLICY_BLOCKED"})


def main():
    if len(sys.argv) != 1:
        return 64
    try:
        output = respond(sys.stdin.buffer.read(LIMIT + 1))
    except (ValueError, UnicodeError, RecursionError):
        sys.stderr.write("PROTOCOL_FRAME_DENIED\n")
        return 64
    sys.stdout.buffer.write(output)
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
