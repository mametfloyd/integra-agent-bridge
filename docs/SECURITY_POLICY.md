# Security policy — Phase 4A

Current scope: disposable empty lab repository, two static files, local operator only. `executionPolicy: disabled` remains the default and is not changed by a review decision. The existing narrow lab pilot requires separate approval; production and remote execution are unsupported.

Plan approval, worktree preparation, implementation approval, and artifact review are distinct actions. Review binds task digest, base commit, implementation report digest, exact file hashes and acceptance criteria. Changes require new reviewable evidence. The current implementation preserves one decision per task and does not support re-review in place.

Never place secrets or real customer data in lab inputs, logs, or specifications. Raw logs are sensitive. Keep `.local` outside Git. Do not share unrestricted raw logs.

Tool event checking is observational, not preventive. Git worktrees and staging are not security boundaries. File hashes and exclusive local records detect inconsistencies, not a malicious administrator or an attacker with write access who can recompute hashes. File checks are subject to races with other processes; review requires a quiescent workspace and a trusted local operator. No OS-level isolation, authenticated remote approval, signed audit trail, process-tree cancellation or verified network isolation is claimed. These are future gates; no permission changes or live agent calls are added by Phase 4A.

Phase 4B1 adds a read-only inventory and a proposed environment allowlist summary, not enforcement. The existing lab runner is unchanged. A production gate reported as BLOCKED is informational; no real-project execution path is added. See SECURITY_ISOLATION_PLAN.md for the future acceptance requirements.
