# Phase 4D.4a — audit capacity and external checkpoint lab

Schema 3 retains the existing layout and hash format. A new admission now checks
`event count after admission + SUM(3 - revision)` within the same immediate
transaction as the job, admission and event. Since each future revision consumes
one event and reduces outstanding obligations by one, valid new admissions cannot
exhaust the terminal event reservation. Concurrent admissions serialize; replay
consumes no slot. At 4096 events, at most 1365 full three-event jobs fit. No automatic
rotation or deletion. This is logical capacity, not a physical disk reservation;
I/O failures and pre-existing overcommitted databases still require reconciliation.
Existing database formats are not migrated; no installed database is modified.

The fixed non-root two-stage lab runs Python regressions, admits one synthetic job,
and returns a checkpoint. The Windows runner exclusively creates a checkpoint file
in Downloads and fsyncs it before sending that exact checkpoint back through SSH.
The worker verifies the historical prefix, performs the fixed success fixture,
and checks the resulting terminal evidence digest, job ID, state and shape. The
controller independently recomputes the digest of the received evidence and saves
a final report. Remote lab files are retained in a unique private directory. No
automatic retry of the same fixture, no sudo or installed endpoint changes.

The controller checkpoint is independent of the worker SQLite file, but the
controller filesystem is not immutable or cryptographically signed. A compromised
worker can fabricate evidence after the checkpoint; a compromised controller can
replace its anchor. This is digest binding and rollback detection, not attestation,
trusted timestamps or independent proof that the OS performed reported actions.
The fixed process-tree evidence verifier supports the five existing fixture profiles
only. Full production retention, externally managed trust anchors, cgroup evidence,
physical disk quota, and recovery for historical overcommit remain open.

The success/orphan fixtures have a bounded 2-second natural-exit observation
window rather than 250 ms to reduce scheduler-related false failures. Timeout
and cancellation profiles retain their original deadlines.
