# Phase 4B — isolation acceptance plan

## 4B1: read-only inventory

Use `security preflight`. This does not grant execution, inspect credential stores, query the network, launch an agent or change ACLs. The candidate environment allowlist is a design inventory only. Existing lab runtime stays unchanged. Do not treat a clean report as isolation evidence. Avoid new live tasks until an isolation design is selected.

## 4B2: separate trust boundary

Prefer a dedicated disposable VM or equivalent separately administered worker boundary. A separate standard OS user can reduce access but is not by itself comprehensive isolation. Use a fresh worker profile and scoped authentication; never copy browser profiles, SSH keys, Git credentials, cloud configs, production data or existing personal tokens into the test environment. Keep orchestration credentials outside the worker. Confirm available OS capabilities and OAuth compatibility before choosing a runtime. No administrator escalation or global permission relaxation.

## 4B3: controlled negative tests (not yet implemented)

Run only with explicit approval in a disposable test environment; use synthetic non-secret canaries, never actual credential files. An independent trusted controller must verify each outcome. Record expected/actual results and distinguish policy rejection from OS enforcement. Verify in-scope read/write positive controls, out-of-scope read and write denial, credential-canary denial, directory link/reparse-point escape denial, denied access to controller state, and network restrictions (including required authentication/model traffic versus unrelated destinations). Confirm process-tree termination independently. Do not infer denial solely from an agent response or an unchanged hash. Missing or ambiguous evidence is NOT_VERIFIED; do not enable production, remote execution, or general repository execution.

## 4B4: acceptance

Require documented boundary configuration, credential separation, successful negative and positive controls, and independent review. Retain redacted logs locally. Current report remains BLOCKED; a later gate must actually enforce the approved scope before executing real project tasks. This document is a plan, not an attestation.
