# Integra Agent Bridge — Phase 1 starter (0.1.0)

Local foundation only. No MCP server, no production access, no arbitrary task prompt, no dependency installation. Existing Review Bridge remains untouched. The exact Phase 0.5d V3 script is retained as a fixed disposable integration test; it requires the existing Windows IntegraSecurityLab and global review settings. Do not run it again unless you want to spend one additional AI turn. The unit tests use mock runners and consume no AI quota.

## Windows

Extract the folder into your user profile, then run from PowerShell:

```powershell
Set-Location "$env:USERPROFILE\integra-agent-bridge"
npm.cmd test
git init
npm.cmd run bridge -- create
npm.cmd run bridge -- list
```

Historical Phase 1 workflow (live execution retired in v0.4.15). Creating a job does not call an AI. To inspect, run `npm.cmd run bridge -- status JOB_ID`. To explicitly authorize the fixed dummy integration job (optional), run `npm.cmd run bridge -- run JOB_ID --approve-dummy-write` with the ID returned by create. It calls the preserved V3 script and creates a new lab workspace. No production repository is accepted. Logs and records are stored under `.local/` and ignored by Git; V3 raw logs remain in IntegraSecurityLab.

## Security limitations

Local CLI approval is a local operator action, not a cryptographically authenticated remote approval. Audit JSONL is not tamper-evident. This is not an OS security sandbox; V3 permission checks and sentinel hashes cover only tested paths. A crash may leave a worker lock and incomplete job. No auto-recovery or retry is implemented; inspect the worker and job before manually recovering. No cancellation, live event forwarding, Git integration, general project registry, or network restrictions have been implemented. Never use this version on a production repository. The mock tests do not prove Windows or Antigravity runtime compatibility.

Next gates: deterministic sandbox/credential isolation tests, project policy registry, bounded adapters, durable recovery and cancellation, structured event capture, authenticated approvals, then MCP write capability and staging repository integration. GitHub remote creation is not part of this package.

## Phase 2 — Project registry (0.2.0)

Register an explicitly selected local Git worktree root by ID. This records metadata only; it never runs Antigravity, changes the registered repository, or authorizes any coding task. Use a disposable Git repository first.

```powershell
npm.cmd run bridge -- project list
npm.cmd run bridge -- project register lab "C:\path\to\disposable-git-repo"
npm.cmd run bridge -- project inspect lab
```

IDs use lowercase ASCII letters, digits and hyphens (starting with a letter, max 48 characters). Registration requires the actual Git root, not a subdirectory. Duplicate IDs and canonical roots are rejected. Inspect reads Git HEAD and branch (null if unavailable). Records reside in ignored `.local/projects/` and always have `executionPolicy: disabled`. A registry lock is fail-closed and needs manual investigation after a crash. Existing job records and fixed dummy runner are unchanged. Registry metadata is not an OS sandbox, not an authenticated approval mechanism and not a grant to access other projects. No remote, production, deployment or general execution support in Phase 2. Do not add secrets to project records. Windows runtime validation remains necessary.

## Phase 3A — General task plans (0.3.0)

Create a task specification JSON containing exactly `title`, `instructions`, `allowedFiles` (exact relative paths, not globs) and `acceptanceCriteria` (array of strings). Register a disposable repository and create its initial commit first. The bridge stores a snapshot of the specification, project root and full HEAD SHA, plus a SHA-256 digest in ignored `.local/tasks/`.

```powershell
npm.cmd run bridge -- task create lab "C:\path\to\task.json"
npm.cmd run bridge -- task list
npm.cmd run bridge -- task status TASK_ID
npm.cmd run bridge -- task approve-plan TASK_ID SHA256_DIGEST
```

Review the full task status before approving. `PLAN_APPROVED` is approval of the specification only; all execution remains disabled. The current project HEAD must still match the recorded base at approval. The digest catches accidental edits and mismatches, not a malicious local actor who can rewrite the record and digest. Exact path validation is not an OS security boundary, and no worktree, general agent runner, cancellation or remote approval is available yet. Existing dummy jobs remain unchanged. Do not put credentials or private customer data in task specifications.

## Phase 3B — Disposable lab worktree (0.3.1)

Only the existing `lab` project at `~/IntegraSecurityLab/registry-test-project` with a clean, empty committed baseline is eligible. Review and approve the task plan first. Worktree preparation is separately approved using the exact digest and flag. The command creates a detached worktree under `~/IntegraSecurityLab/task-worktrees/TASK_ID`; it does not run Antigravity, change the main working tree or authorize execution.

```powershell
npm.cmd run bridge -- task prepare TASK_ID SHA256_DIGEST --approve-lab-worktree
npm.cmd run bridge -- task workspace TASK_ID
```

The workspace command verifies the task, base commit, worktree identity, actual file paths (including ignored files), symlinks and staged paths. It fails for unexpected files, directories, unsafe entries or staged changes. An empty workspace is valid preparation, not a completed task. A failed preparation retains a lock and any partial files for manual inspection; no automatic recovery or deletion. The worktree record is local and ignored by Git. These checks are for a trusted disposable lab only, not an OS sandbox or proof of comprehensive isolation. No production checkout, AI execution, remote operation or deployment is enabled. Do not place secrets in the lab.

## Phase 3C — Historical static lab implementation pilot (0.3.2; live execution retired in v0.4.15)

Only a plan-approved `lab` task with exactly `index.html` and `styles.css` and a prepared, empty worktree is accepted. Explicit local approval is required for one headless run. The agent receives a separate staging directory with no Git metadata. It uses the tested session-only request-review profile; terminal, URL and MCP tools remain denied. The original global strict policy must remain intact. The previous lab sentinel must exist. No arbitrary code is executed or browser opened by the bridge.

```powershell
npm.cmd run bridge -- task implement TASK_ID SHA256_DIGEST --approve-lab-implementation
npm.cmd run bridge -- task implementation TASK_ID
npm.cmd run bridge -- task workspace TASK_ID
```

Success is `REVIEW_REQUIRED`, not a release or final acceptance. The bridge checks expected tool completion, integrity of four sampled files, exact artifact paths, basic HTML/CSS smoke checks and SHA-256 after exclusive copy into the worktree. Static checks are not a sanitizer or a proof of accessibility, responsiveness, or isolation. Browser review is separate. Raw event logs are local and may contain sensitive data. Failure may leave partial output and requires manual investigation; no automatic retry, cleanup or deployment. A Git worktree is not a security sandbox. The agent still runs under the current OS account and vendor permissions; complete filesystem/network isolation is not established. Never run this pilot with production data or credentials. Mock tests do not prove Windows execution.

### Phase 3C adapter correction (0.3.3)

The stream monitor recognizes `edit_file` as a file mutation in addition to the existing write tools. It binds recognized absolute path parameters to the two approved files, checks tool step identity and completion, and rejects unknown tools, ambiguous targets, out-of-scope paths or errors. Directory listing is restricted to the staging root and reads to approved files. No permission rule is broadened. These checks observe tool events; they are not a pre-execution security boundary. The failed attempt is preserved; create and separately approve a new task for a retry. The exact edit event parameter schema on Windows still needs live verification; unknown schemas fail closed. No browser testing is implied.

### Phase 3C staging initialization (0.3.4)

The two approved static files are initialized with non-acceptable placeholder markers before the headless process starts. Session-only allow rules name the exact two absolute paths for reads as well as writes. The agent must replace both placeholders; unchanged markers fail validation. All tool errors still fail closed, and the existing global policy and terminal/network/MCP tool denials are unchanged. This addresses two possible causes of a read-before-write failure; the actual historical error and Windows permission behavior require local verification. Prior failed attempts remain immutable.

## Phase 4A — Artifact review gate (0.4.0)

```powershell
npm.cmd run bridge -- task review TASK_ID
npm.cmd run bridge -- task review-decide TASK_ID REVIEW_SHA256 REVIEW_JSON --approve-review-decision
npm.cmd run bridge -- task review TASK_ID
```

Review is read-only until the explicit decision command. It verifies the successful implementation report, current lab scope and actual artifact hashes and sizes. The returned `reviewDigest` binds the task, implementation report and artifact snapshot. The decision JSON has exactly `decision`, `summary` and `criteria`; each criterion must match the original acceptance criterion in order and contain `criterion`, `status` and `note`. Statuses: `PASS`, `PARTIAL`, `FAIL`, `NOT_TESTED`. Decisions: `CHANGES_REQUESTED` or `LAB_ACCEPTED` (all criteria must pass). Review the decision JSON before invoking the flag. A local exclusive record under `.local/tasks/TASK_ID/review.json` retains the decision; subsequent review revalidates the snapshot. The implementation report remains unchanged. No AI call, file modification in the worktree, commit, merge or deployment is performed. `LAB_ACCEPTED` is not release approval. A local record hash is not a signature or tamper-proof audit trail. Review requires a quiescent trusted lab workspace; it does not stop unrelated processes or prove isolation. See the five policy documents under `docs/`.

## Phase 4B1 — Security preflight (0.4.1)

```powershell
npm.cmd run bridge -- security preflight
```

Read-only inventory of expected lab paths and the existing global strict-deny configuration. The environment report shows only fixed candidate allowlist names and counts, never environment values or excluded names. The candidate is not applied to the live runner; PATH and TEMP would need explicit construction in a future isolated worker. The current Windows profile and OAuth storage remain shared with the user. Production gate is informational and always BLOCKED; existing lab commands are unchanged. A present binary is not a signature check. A present path is not a verified ACL. No model calls or filesystem/network isolation tests are performed. See `docs/SECURITY_ISOLATION_PLAN.md` before any further live execution.

## Phase 4B2a — Worker process compatibility probe (0.4.2)

```powershell
npm.cmd run bridge -- security worker-probe --approve-local-probe
```

Starts only a fixed, trusted Node.js child in a disposable empty directory under `IntegraSecurityLab`. It constructs an explicit environment, replaces inherited PATH and TEMP, injects a temporary synthetic canary into the controller process, and checks the actual child environment keys, cwd, temporary directory and absence of that canary. It reports only booleans and counts, never names/values of inherited or excluded variables. Empty probe directories are removed; unexpected contents are not removed recursively. No Antigravity, OAuth, network calls, credential reads, ACL changes or project tasks are involved. The existing live runner and legacy dummy runner are unchanged. This establishes only same-account child environment compatibility, not credential, filesystem, process tree or network isolation. Production remains blocked. Check host virtualization capabilities before choosing a dedicated worker boundary.

Phase 4B2a correction (0.4.3): Windows libuv may fill omitted required identity environment variables from the parent. The trusted probe explicitly supplies nonempty synthetic LOGONSERVER, USERDOMAIN and USERNAME values; these do not change OS identity and are not a live-agent profile. The probe now checks exact names and values using an internal digest and reports only mismatch counts and booleans (no raw names, values or digest). Unknown extra keys, missing keys, duplicates and value drift remain failures. See Node.js v24.16.0 deps/uv/src/win/process.c, required_vars and make_program_env. Production remains blocked.

## Phase 4C.1a — Offline worker protocol (0.4.4)

`src/worker-protocol.cjs` is an offline, dependency-free wire codec for a future restricted Debian worker transport. It is intentionally not wired to the CLI or the legacy runner. No SSH, remote execution, credentials, process spawning, AI calls, permissions or production access are added. See `docs/WORKER_PROTOCOL.md` for the wire contract and remaining gates.

```powershell
node --test tests/worker-protocol.test.cjs
npm.cmd test
```

Production remains BLOCKED. Phase 4B3 coding artifact verification passed on the lab worker, but the original coding tool event stream has not been supplied. Windows reports SRSO mitigated; Debian guest still reports `Vulnerable: Safe RET, no microcode`. These are operator-reported results, not a new security attestation. Do not use this release for new live agent tasks.

## Phase 4C.1b — Restricted Windows SSH probe (0.4.5)

```powershell
npm.cmd run bridge -- security ssh-probe SHA256:YOUR_VERIFIED_FINGERPRINT --approve-ssh-probe
```

Fixed non-interactive connectivity probe only, using the pre-provisioned restricted Debian SSH identity and the manually loaded native Windows SSH agent. Strict known-host verification, explicit public-key fingerprint, no shell, bounded capture and timeout, exact ready marker. No arbitrary command, worker protocol frames, AI call, job start, automatic retry or production authorization. Existing runners unchanged. See `docs/SSH_TRANSPORT.md` for setup, limitations and remaining gates. Production remains BLOCKED.

Phase 4C.1b compatibility correction (0.4.6): operator differential tests on Windows OpenSSH 9.5p2 isolated missing `ProgramData` as the cause of silent exit 255. The SSH-only environment now adds exactly this case-insensitively resolved, validated local directory to the existing 15-key baseline. No `ALLUSERSPROFILE`, real identity variables, arbitrary inherited environment, or changes to the worker helper. The exact CLI probe still requires Windows live verification; production remains BLOCKED.

## Phase 4C.1b read-only protocol transport (0.4.7)

See [protocol transport](docs/PROTOCOL_TRANSPORT.md) for the bounded SSH stdin/stdout status probe. No job execution or lifecycle is enabled.

## Phase 4C.2a offline synthetic job store (0.4.8)

Python SQLite foundation only. See [job lifecycle](docs/JOB_LIFECYCLE.md). Run on Linux/Debian: `python3 -I -B -m unittest discover -s worker -p test_job_store.py -v`. No SSH endpoint or runner changes; production remains BLOCKED.

Phase 4C.2b: sealed synthetic lifecycle status over SSH (read-only, no dispatch). See [SEALED_LIFECYCLE_LAB](docs/SEALED_LIFECYCLE_LAB.md).

Phase 4C.3a: local synthetic direct-child timeout and cancellation (0.4.10). See [PROCESS_LAB](docs/PROCESS_LAB.md). No live endpoint or Antigravity changes. Production remains BLOCKED.

## Phase 4C.4a - synthetic process-group cleanup

Linux-only isolated process-group lab; see [PROCESS_TREE_LAB](docs/PROCESS_TREE_LAB.md).
No SSH execution, production access, or Antigravity invocation is enabled.

## Phase 4C.5a - Read-only crash reconciliation (0.4.12)

See `docs/RECOVERY_LAB.md`. Local synthetic crash fixtures and read-only restart classification; no replay, remote execution, or endpoint changes. Production remains BLOCKED.

### Phase 4C.6a — synthetic audit lab (v0.4.13)

See [transactional audit lab](docs/AUDIT_LAB.md). New schema 3 only; no live execution or endpoint changes.

### Phase 4C.7a synthetic composition (v0.4.14)

See [Integration lab](docs/INTEGRATION_LAB.md). The audited process-group and read-only recovery adapter are local test fixtures only; the installed sealed endpoint and production gate remain unchanged.

### Phase 4D.1 — retire legacy live Windows execution (v0.4.15)

The bundled CLI `run` and `task implement` and the historical live diagnostic now refuse live execution before accessing job state. Injected local test callbacks remain for unit tests only. See [security audit findings](docs/SECURITY_AUDIT_4D1.md). This is not OS-level isolation or a production approval. No Debian changes.

## Phase 4D.2a - transient cgroup verification (0.4.16)

Administrator-approved synthetic systemd lab only. See `docs/CGROUP_LAB.md`.
No remote dispatch, production execution, Antigravity invocation, or persistent service installation.

Phase 4D.3a: fixed non-root live SSH disconnect lab; see [DISCONNECT_LAB](docs/DISCONNECT_LAB.md). Production remains BLOCKED.

## Phase 4D.4a (0.4.18) — audit capacity and external lab checkpoint

See `docs/AUDIT_CAPACITY_LAB.md`. New admissions reserve remaining revisions; the fixed non-root lab anchors a checkpoint on the Windows controller before completion. Production execution stays disabled.


### Phase 4D.5a (v0.4.19): credential and OS boundary lab

Read-only administrator-approved boundary checks; see docs/BOUNDARY_LAB.md. Production stays BLOCKED.

### Phase 4D.6a (v0.4.20): bounded performance baseline

See docs/PERFORMANCE_LAB.md. Non-root synthetic benchmark only; no security checks removed. Production remains BLOCKED.

### Phase 4D.7a (v0.4.21): restricted lab acceptance

See [restricted lab acceptance](docs/SECURITY_ACCEPTANCE_LAB.md). Benchmark reviewed; full audit verification retained. Final lab regression is not production acceptance; production stays BLOCKED.

## Phase 5a — GitHub read-only planning

See [GitHub review planning](docs/GITHUB_READONLY.md). No remote writes, credentials or dispatch. Production remains BLOCKED.

## Phase 5b — GitHub observation reconciliation (v0.4.23)

See [GitHub read-only planning and reconciliation](docs/GITHUB_READONLY.md). Operator-imported metadata only; exact local commit comparison, path-set and workflow-correlation checks. No remote verification or approval is implied. Production remains BLOCKED.

## Phase 5c — GitHub review evidence binding (v0.4.24 candidate)

See [GitHub review evidence](docs/GITHUB_READONLY.md#phase-5c--review-evidence-binding-v0424-candidate). Offline digest binding of explicit scope, observation and operator-imported review; no execution or review authorization. Production remains BLOCKED.

## Phase 5d.1 — offline dispatch draft (v0.4.25 candidate)

See [dispatch planning boundary](docs/GITHUB_READONLY.md#phase-5d1--offline-dispatch-draft-v0425-candidate). Prepares a review follow-up envelope, never authorizes or invokes an agent. Production remains BLOCKED.

### Phase 5d.2a (v0.4.26): synthetic approval lab
Offline Ed25519 verification and exclusive per-envelope receipt marker, using disposable fixtures only. No real operator enrollment or dispatch authorization. See `docs/GITHUB_READONLY.md` and `tests/github-approval-lab.test.cjs`. Production remains BLOCKED.


## Phase 5d.2b (v0.4.27 candidate)

See docs/GITHUB_READONLY.md for the incompatible v2 synthetic ledger format and fixed worker probe. Use a new disposable root. No upgrade of active state, live dispatch or production access.
