# Security policy — Phase 4A

Current scope: disposable empty lab repository, two static files, local operator only. `executionPolicy: disabled` remains the default and is not changed by a review decision. The existing narrow lab pilot requires separate approval; production and remote execution are unsupported.

Plan approval, worktree preparation, implementation approval, and artifact review are distinct actions. Review binds task digest, base commit, implementation report digest, exact file hashes and acceptance criteria. Changes require new reviewable evidence. The current implementation preserves one decision per task and does not support re-review in place.

Never place secrets or real customer data in lab inputs, logs, or specifications. Raw logs are sensitive. Keep `.local` outside Git. Do not share unrestricted raw logs.

Tool event checking is observational, not preventive. Git worktrees and staging are not security boundaries. File hashes and exclusive local records detect inconsistencies, not a malicious administrator or an attacker with write access who can recompute hashes. File checks are subject to races with other processes; review requires a quiescent workspace and a trusted local operator. No OS-level isolation, authenticated remote approval, signed audit trail, process-tree cancellation or verified network isolation is claimed. These are future gates; no permission changes or live agent calls are added by Phase 4A.

Phase 4B1 adds a read-only inventory and a proposed environment allowlist summary, not enforcement. The existing lab runner is unchanged. A production gate reported as BLOCKED is informational; no real-project execution path is added. See SECURITY_ISOLATION_PLAN.md for the future acceptance requirements.

Phase 4B2a adds an explicitly approved same-account trusted Node process probe with a constructed environment, fixed PATH and private-for-this-probe temporary directory (not a private OS ACL). It does not apply the environment to Antigravity or change the legacy runner. Do not run new live agent tasks while worker isolation is being designed. The probe is not an OS boundary or evidence of OAuth compatibility; production stays blocked.

Phase 4B2a correction (0.4.3): Windows libuv may fill omitted required identity environment variables from the parent. The trusted probe explicitly supplies nonempty synthetic LOGONSERVER, USERDOMAIN and USERNAME values; these do not change OS identity and are not a live-agent profile. The probe now checks exact names and values using an internal digest and reports only mismatch counts and booleans (no raw names, values or digest). Unknown extra keys, missing keys, duplicates and value drift remain failures. See Node.js v24.16.0 deps/uv/src/win/process.c, required_vars and make_program_env. Production remains blocked.

Phase 4D.1 (v0.4.15): the old Windows live execution paths are retired, including direct diagnostic invocation. The earlier pilot descriptions are historical. The bundled CLI denies the two live commands before accessing state. Library defaults also deny; injected test callbacks are trusted local code, not an authentication boundary. Production remains blocked.
