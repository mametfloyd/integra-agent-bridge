# Phase 4C.5a - read-only crash reconciliation

`worker/recovery_lab.py` reads one job and its admission in one SQLite read transaction (`mode=ro`, `query_only`). It accepts only a trusted local schema-2 lab path and UUID. It never changes job state or executes a process. A missing, locked, inconsistent or wrong-version store is an error, not `JOB_UNKNOWN`.

| Stored state | Disposition | Action |
| --- | --- | --- |
| no row | JOB_UNKNOWN | No automatic retry |
| ACCEPTED | PENDING_REVIEW | No automatic dispatch |
| RUNNING | INDETERMINATE_RUNNING | Manual reconciliation; no automatic retry or signal |
| terminal | TERMINAL_RECORDED | Preserve recorded snapshot; evidence not independently verified |

`INDETERMINATE_RUNNING` is a derived disposition, not a persisted lifecycle state. A live and a crashed supervisor are indistinguishable from the row alone. The existing revision CAS blocks another claim of a RUNNING or terminal job. It does not promise exactly-once external side effects. ACCEPTED is not automatically resumed by this module. No persisted PID is signaled. The module does not verify liveness or reconstruct lost terminal evidence.

The tests kill a separate synthetic supervisor with SIGKILL at five boundaries: before claim, after claim before spawn, after a fixed child reports readiness, after observed child exit before commit, and after terminal commit before reply. A separate subreaper witness reaps the adopted child in the after-spawn fixture; the child is designed to exit on pipe EOF with a bounded fallback. This is not a generic supervisor-death cleanup mechanism. Tests also check replay rejection, missing and locked stores, wrong schema, and admission consistency. No real SSH disconnect/reconnect, cgroup recovery, reboot, arbitrary workloads, or durable evidence attestation is claimed. Endpoint and installed worker remain unchanged; production remains BLOCKED.
