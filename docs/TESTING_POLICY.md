# Testing policy

Run regression tests before each baseline commit. Mock tests verify bridge behavior but not live vendor integration. Historical event replay verifies observed event compatibility. Live tests must be explicitly approved and scoped to disposable lab tasks. Avoid consuming AI quota to repeat already-established tests.

Independent review should record actual artifact hashes and measured results. For static websites check source, local dependencies, responsive layouts, keyboard navigation and visual quality. Clearly mark untested criteria. No acceptance solely from agent exit code or self-report.

Before production use, require negative filesystem and network isolation tests, credential protection, bounded process handling and cancellation, authenticated approvals, audit integrity and an explicitly authorized staging pilot. These policies are documentation, not automatic enforcement.

## Phase 5b — GitHub observation reconciliation (v0.4.23)

`node --test tests/github-observation.test.cjs` and `npm test` test synthetic local repositories, including diverged base, renames, path mismatches, malformed observations, time limits, and non-correlated workflow runs. Actual connector metadata is separate from local clone validation. Windows and the real registered clone must be tested by the operator; a passing fixture is not a live integration acceptance. Production remains BLOCKED.

## Phase 5c — review evidence binding (v0.4.24 candidate)

Run `node --test tests/github-review-evidence.test.cjs` and `npm test`. Test digest and scope changes, criterion order, incomplete reports, negative authorization fields, stale observations, bounded inputs and CLI argument checks. Fixture tests establish consistency only; an operator-supplied live-clone review and Windows regression are separate acceptance steps. No worker changes or production approval.

## Phase 5d.1 — offline dispatch draft (v0.4.25 candidate)

Run `node --test tests/github-dispatch-draft.test.cjs` and `npm test`. Verify deterministic evidence binding, exact scope, ordered unresolved criteria, refusal of malformed/all-PASS proposals and stale inputs, byte changes, CLI grammar and absence of authorization/state writes. Actual registered-clone draft and negative tests are separate acceptance steps. No agent invocation or worker changes.

### Phase 5d.2a synthetic approval lab
Run `node --test --test-concurrency=1 tests/github-approval-lab.test.cjs`, then full regression. Disposable key pair and synthetic repository only; no real private keys, operational approvals, SSH, agent calls or app modifications. Verify signature, pin, exact envelope, time window, malformed input, replay including partial marker and competing processes, linked state and explicit CLI flag. Tests cannot establish Windows ACL isolation, durable rollback protection or real operator identity; production remains blocked.
