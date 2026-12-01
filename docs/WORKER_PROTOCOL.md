# Phase 4C.1a — Worker protocol v1 (offline only)

## Scope and boundary

The controller and future worker use a bounded request/reply contract for a fixed synthetic smoke task only. No live adapter or worker endpoint exists in this release. The old Windows runner is unchanged. No SSH administrator key is authorized for automation. The production execution policy stays disabled. Do not run live tasks using this module.

## Wire contract

One canonical UTF-8 JSON object followed by a single LF per frame, maximum 4096 bytes including LF. No BOM, CRLF, extra lines, duplicate keys, unknown fields, or noncanonical representation. The encoder uses the fixed field order below; a future cross-language endpoint must produce identical bytes (compact JSON, fixed field order). Frames are only accepted as Buffers by the decoder. Request and reply UUIDs must be lowercase UUIDv4; digests must be lowercase 64-character SHA-256 hex strings.

Request fields in order: `version` (1), `kind` (`request`), `requestId`, `jobId`, `operation` (`start-smoke`, `status`, `cancel`). There are no user-provided prompts, filenames, shell commands, model flags or environment overrides. `start-smoke` is a protocol intent, NOT authorization to execute.

Reply fields in order: `version` (1), `kind` (`reply`), `requestId`, `jobId`, `operation`, `outcome`, `snapshot`, `reason`. The IDs and operation must match the outstanding request. Outcomes:

- `snapshot`: `reason` is null. Snapshot fields in order: `state`, `revision` (positive safe integer), `evidenceDigest`. State is `ACCEPTED`, `RUNNING`, `SUCCEEDED`, `FAILED`, `CANCELLED` or `TIMED_OUT`. Nonterminal snapshots have a null digest; terminal snapshots require a syntactically valid digest of a future evidence record.
- `unknown`: snapshot null, reason `JOB_UNKNOWN`. This does not prove that an earlier start was never executed.
- `rejected`: snapshot null, reason `REQUEST_REJECTED`, `BUSY` or `POLICY_BLOCKED`. This describes a request, not the job's execution state.

The SHA-256 request digest is over the canonical request bytes including LF. Hashes are not signatures or authentication. A valid terminal frame alone is not verified success; the future controller must independently validate evidence, tool events, termination and artifacts. A cancel request is not a cancellation acknowledgement; only independently verified termination may yield a final CANCELLED record.

## Next implementation gates

- Define a dedicated restricted SSH transport identity and forced command; no admin SSH automation, no arbitrary shell, no forwarding. Verify host key and explicitly scope invocation. Separate approval for every real start. Do not weaken the existing worker network or filesystem controls.
- Implement the matching worker endpoint with request replay protection, durable job records and locking; enforce monotonic revisions and legal state transitions. This codec does not implement replay checks or lifecycle transitions.
- Handle ambiguous delivery and SSH loss as unknown, not failed or safe to retry. Query the same job ID before deciding on recovery. Implement systemd unit termination, timeout and process-tree verification; no automatic replay after disconnect.
- Bound and retain restricted audit logs. Validate Antigravity's actual event aliases, tool ACTIVE/DONE/ERROR, final `denied_actions`, and empty output. Use Linux path semantics for Linux targets, not the Windows controller's default path module. Validate artifacts independently.
- Repeat the missing controlled-coding event audit; keep SRSO guest and broad public HTTPS egress as open findings. Existing lab evidence is limited to tested scenarios. Production remains blocked pending an independent review and acceptance.

## Tests

`node --test tests/worker-protocol.test.cjs` uses only synthetic request/reply objects. `npm test` runs it with the existing suite. No tests in this module launch a process or use the network. Windows-specific runtime compatibility and actual Debian interoperability remain unverified.
