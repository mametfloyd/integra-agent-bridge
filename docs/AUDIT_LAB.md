# Phase 4C.6a — transactional synthetic audit lab

`AuditLabStore` is a new, local schema-3 database. No migration of schema 1/2,
SSH endpoint changes, supervisor integration, or AI dispatch. The base store
has a no-op transactional hook, overridden only by schema 3. Each successful
admission or revision transition inserts an event atomically. Replays, rejected
requests and read-only operations do not insert events; this is a mutation log,
not a complete security audit. The request ID refers to the original admission,
not a separate cancellation or status request.

Rows contain a sequence, untrusted wall-clock nanoseconds, validated UUIDs,
canonical admission digest, state/revision, optional evidence digest, previous
hash and event hash. No raw prompts, stdout, credentials, or free text. SHA256
covers fixed-order compact JSON with LF. Verification checks chain, transitions
and current jobs/admissions in one snapshot; writes verify before and after.
An audit failure rolls back the whole transaction. The lab caps events at 4096;
no automatic truncation/rotation. Trusted private database path is required.

`verify()` uses read-only SQLite, returning `{count, head}`. An independently
stored trusted checkpoint can be passed to `verify(checkpoint)` to verify the
historical prefix, including detection of truncation below that point. Without
an external checkpoint, a coherent rewrite or rollback of both jobs and audit
rows may pass; SHA256 is not a signature, timestamp authority, or attestation.
External anchor storage, retention, audit of denied requests and actual process
execution remain future work. No automatic replay, live production gate BLOCKED.
