# Phase 4C.7a — local synthetic integration

Schema 3 combines the fixed process-group fixture, lifecycle CAS and transactional
hash-chain audit. A dedicated standalone supervisor accepts only fixed profiles;
never expose its trusted local arguments to an SSH command or network API.
The schema-1 sealed endpoint and schema-2 labs remain unchanged in behavior.

`audited_reconcile` checks the audit projection and optional trusted checkpoint
and classifies the job in the same read transaction. `local_reply` uses the
existing protocol codec with that lookup. It is an in-process test adapter, not a
server. Start/cancel protocol operations still return POLICY_BLOCKED. Cancellation
in the fixture is synthetic, not a remote cancellation request.

Tests exercise success, timeout, cancellation, orphan cleanup, pre-cancellation,
replay refusal, lost-response simulation, abrupt exit after claim before spawn,
read-only queries, unknown jobs, invalid checkpoint/schema, audit corruption and
terminal audit rollback. A terminal digest remains a recorded claim; fixture
evidence is compared by tests but not stored independently. RUNNING after a crash
is indeterminate and cannot be automatically restarted. No persisted PID is
signalled. A separate external checkpoint service, cgroup escape containment,
actual SSH disconnect during execution, crash with live descendants in schema 3,
and production integration remain open. Do not activate live Antigravity execution.

Tests: `python3 -I -B -m unittest discover -s worker -p 'test_*.py' -v`.
