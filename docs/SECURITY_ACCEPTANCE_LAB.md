# Phase 4D.7a — restricted lab acceptance, not production authorization

Baseline v0.4.20: `fc534b641049dbc858e5169c851e1ec4fef6721c`. Archive SHA256 `ed5325c94288513d38a4e1c06af137ad620b0e0eec0af3ca07f3f01e689cd3bb`; all 82 files match the v0.4.20 runner manifest. Benchmark report SHA256 `f5270f367ba13b9b0951ad516807004f6c3e12412526ad4b55e3f692e0631b14`. Archive metadata and local receipts are not signed attestations.

## Performance decision (2026-12-06 WIB)

Keep full audit verification before and after writes. The uploaded non-root Debian benchmark (Python 3.13.5, SQLite 3.46.1, sequential synthetic jobs) reports 20.393 s elapsed, 13.398 s CPU, 24,812 KiB peak RSS. For 8/64/256 jobs, lifecycle median is 30.719/40.285/68.758 ms and p95 is 35.766/49.530/102.361 ms. Status median remains 0.191/0.191/0.196 ms. Full audit verify median is 0.631/3.325/12.992 ms. At 256 jobs the first/last quarter medians are 39.386/95.461 ms; DB size is 446,464 bytes. Growth is real; no claim about full capacity, concurrency, production SLO, actual agent memory, or whole-host resource usage. Do not weaken validation for speculative optimization. Rebenchmark when workload or storage changes.

## Evidence and unresolved gates

- 4D.1: bundled legacy live Windows entrypoints disabled; no OS-wide execution restriction. User terminal report: 97 Node tests and sealed status probes passed.
- 4D.2a: user terminal report of 3/3 transient cgroup synthetic cases (cancel, timeout, launcher death), with two sessions, verified limits and cleanup. Actual agent supervisor/cgroup composition remains open.
- 4D.3a: user terminal report of 3/3 controlled SSH disconnect cases; same synthetic job recovered, duplicate claim denied. Not a network partition, OS crash, or live dispatch recovery guarantee.
- 4D.4a: admission capacity reservation and controller checkpoint lab implemented; v0.4.18 archive received. Independent immutable anchor, physical quota, retention, crash-consistent real evidence remain open.
- 4D.5a: both accounts' sudo negative policy listings directly supplied; v0.4.19 archive matches final runner. Full live boundary output not supplied in this exchange; do not infer new SRSO or IPC results from archive alone. Windows ACL, OAuth and IPC isolation remain incompletely verified.
- 4D.6a: benchmark report supplied, source archive verified; no algorithm change.

## Acceptance procedure

The runner checks the exact source manifest and expected Git ancestry, executes all 101 Node tests, checks transport-only ssh-agent inventory, checks local security preflight remains BLOCKED/disabled, runs sealed SSH status/unknown probes, transfers the fixed hash-verified non-root Python bundle and runs all 120 Python tests, repeats sealed status/unknown probes, then commits only the acceptance documentation and version bump and creates a source archive. No sudo, AI invocation, network policy edits, remote dispatch, database migration, or live endpoint changes. Offline cgroup and boundary validation tests do not replace live host tests. Earlier live results are historical observations, not repeated by this runner. Success means a reproducible restricted lab regression baseline; it is not production acceptance.

## Gate decision

Production remains BLOCKED. Before even a controlled real-agent pilot: integrate a fixed, scoped, explicitly authorized dispatch into the actual cgroup-managed supervisor; bind and enforce approval on the worker side; ensure credential/IPC/network restrictions and verified cleanup/recovery on that path; persist evidence and trustworthy external anchors; assess SRSO residual; independently review and test the composed system. No arbitrary shell, general repository access, auto-replay, merge or deployment. Phase 5 can start as read-only GitHub metadata/review planning, with no production execution permission or automatic write operations. Do not treat phase completion as permission to enable execution.
