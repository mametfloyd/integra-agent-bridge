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

Creating a job does not call an AI. To inspect, run `npm.cmd run bridge -- status JOB_ID`. To explicitly authorize the fixed dummy integration job (optional), run `npm.cmd run bridge -- run JOB_ID --approve-dummy-write` with the ID returned by create. It calls the preserved V3 script and creates a new lab workspace. No production repository is accepted. Logs and records are stored under `.local/` and ignored by Git; V3 raw logs remain in IntegraSecurityLab.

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
