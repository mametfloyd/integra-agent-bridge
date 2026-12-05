# Phase 4D.6a — bounded performance baseline

Measure the existing synthetic schema-3 audit store without weakening transaction,
checkpoint or evidence checks. Fixed sequential cohorts of 8, 64 and 256 jobs use
separate temporary databases under the non-root user's home filesystem; each job
has exactly three audited revisions. Terminal digests are synthetic data, not
proof of a launched process. Databases are removed after each completed cohort.
Measure combined transaction time per job, 32 status lookups, five checkpoint
verifications, database size, total process CPU time and peak RSS (Linux KiB).
Nearest-rank p95; medians are descriptive, not a production SLO. First/last quarter
job latencies help identify growth as history increases.

The controller uses a checksum-verified fixed bundle via administrator SSH as
non-root (no sudo) and saves the JSON report separately from the source archive.
No live endpoint, database schema, firewall, credentials or agent is changed.
A passing lab means correctness checks and bounded benchmark execution succeeded,
not that performance is adequate. The full audit scan before and after each write
is intentionally retained; do not replace it with an untrusted cached checkpoint.
Do not extrapolate to 4096 events, concurrency, cgroup memory use, real AI jobs,
production throughput or Windows host load. Results depend on filesystem and VM
scheduling. No optimization until live data is reviewed. Production stays BLOCKED.
