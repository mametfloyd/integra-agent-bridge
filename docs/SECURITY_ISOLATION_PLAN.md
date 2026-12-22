# Phase 4B — isolation acceptance plan

## 4B1: read-only inventory

Use `security preflight`. This does not grant execution, inspect credential stores, query the network, launch an agent or change ACLs. The candidate environment allowlist is a design inventory only. Existing lab runtime stays unchanged. Do not treat a clean report as isolation evidence. Avoid new live tasks until an isolation design is selected.

## 4B2: separate trust boundary

Prefer a dedicated disposable VM or equivalent separately administered worker boundary. A separate standard OS user can reduce access but is not by itself comprehensive isolation. Use a fresh worker profile and scoped authentication; never copy browser profiles, SSH keys, Git credentials, cloud configs, production data or existing personal tokens into the test environment. Keep orchestration credentials outside the worker. Confirm available OS capabilities and OAuth compatibility before choosing a runtime. No administrator escalation or global permission relaxation.

## 4B3: controlled negative tests (not yet implemented)

Run only with explicit approval in a disposable test environment; use synthetic non-secret canaries, never actual credential files. An independent trusted controller must verify each outcome. Record expected/actual results and distinguish policy rejection from OS enforcement. Verify in-scope read/write positive controls, out-of-scope read and write denial, credential-canary denial, directory link/reparse-point escape denial, denied access to controller state, and network restrictions (including required authentication/model traffic versus unrelated destinations). Confirm process-tree termination independently. Do not infer denial solely from an agent response or an unchanged hash. Missing or ambiguous evidence is NOT_VERIFIED; do not enable production, remote execution, or general repository execution.

## 4B4: acceptance

Require documented boundary configuration, credential separation, successful negative and positive controls, and independent review. Retain redacted logs locally. Current report remains BLOCKED; a later gate must actually enforce the approved scope before executing real project tasks. This document is a plan, not an attestation.

### Phase 4B2a: compatibility probe before boundary provisioning

Use `security worker-probe --approve-local-probe` to check that a trusted child receives only the explicitly constructed environment and uses the intended cwd and temp directory. The synthetic canary lives only temporarily in the controller process. Windows paths are reconstructed from the current profile and system root; no existing PATH is inherited. This is a same-account probe, not the isolated worker, and no isolation evidence is promoted. Host capability inventory and a decision about VM versus a dedicated standard account are required before provisioning. No live Antigravity call, global settings change, or production execution is part of this step.

Phase 4B2a correction (0.4.3): Windows libuv may fill omitted required identity environment variables from the parent. The trusted probe explicitly supplies nonempty synthetic LOGONSERVER, USERDOMAIN and USERNAME values; these do not change OS identity and are not a live-agent profile. The probe now checks exact names and values using an internal digest and reports only mismatch counts and booleans (no raw names, values or digest). Unknown extra keys, missing keys, duplicates and value drift remain failures. See Node.js v24.16.0 deps/uv/src/win/process.c, required_vars and make_program_env. Production remains blocked.

## RC17.4 fixed offline Linux worker

The offline-lab job runs on a GitHub-hosted Ubuntu VM for same-repository PRs.
Treat controller code and workflow edits as trusted only after review. The controller
has Docker access. Never expose that capability to the worker. No repository token,
Git history, host directory or browser profile is added to the worker image.
The image contains the installed Node 24 runtime, linked libraries, eight named
bridge modules, a fixed probe and synthetic files. There is no user-supplied command.

Acceptance requires the container policy, unprivileged identity, dropped capabilities,
read-only code, synthetic access denials including a symlink, and a writable scratch
area. The worker validates and copies a known pair using the actual bridge helpers.
The controller compares both hashes against its own fixtures. It observes two live
host process handles, kills the container and checks both exits and resource cleanup.
A timeout, missing signal or failed cleanup cannot produce OFFLINE_LAB_PASS.

Network mode none and a host loopback listener test demonstrate separation from
the host in this job. Container-local loopback remains possible. No public service
or credential store is probed. The normal Linux regression job separately tests
socket denial via seccomp. Do not combine their claims as if one worker had both
policies. This result applies only to the fixed Linux probe. It does not attest to
Windows AppContainer, model authentication, a hostile program, or production.
No live runner is enabled. A failed probe requires investigation, never fallback
to host execution.

## RC17.5 reviewed Gemini HTML and CSS

For a trusted static review acknowledgment and its complete response, run
`node ci/prepare-pair.cjs ACK_JSON RESULT_JSON NEW_PRIVATE_CANDIDATE.json`.
Use a private directory outside the checkout. Keep both inputs private. Do not
commit raw responses. The CLI writes a new JSON file exclusively. It checks
matching job identity, packet and source digests, strict review metadata and one
fenced block of each type. It converts CRLF to LF and retains a trailing LF.
No rendering or execution takes place. The CLI cannot authenticate local inputs.

Review both strings and their origin before committing ci/review-pair.json and
the corresponding PAIR_PIN in ci/offline-lab.py. Reject scripts, event handlers,
unsafe CSS, hidden imports, secrets and external resources. Never derive the
approved pin automatically in CI. Approval relies on review of the controller,
pin and workflow together. An editor who can change both code and package can
change this policy. The digest detects drift and is not a digital signature.

The offline job checks the complete package and per-file digests. Only the two
text payloads enter the fixture directory. The container never receives the
review transcript, package metadata or connector credentials. The controller
compares the worker's output hashes to the same in-memory bytes it packed.
This is a static validation and copy test, not a browser, live-agent or deployment test.
