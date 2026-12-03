# Phase 4D.1 — source audit and legacy execution retirement

Baseline: v0.4.14, commit 1e8667d228d70821821b4abb4318f6f407069a8e (archive metadata). SHA-256: 5c22fe7065c38b75e3ce9cb084ed5568e1cb4ae7a563f5afa8887838d5cc14c5.

## Findings and scope

- HIGH — `src/cli.cjs`, `src/jobs.cjs`, `src/implementation.cjs`, `diagnostics/phase0-headless-v3.cjs`: the old approved Windows pilots could still launch a same-account agent while the report showed BLOCKED. This was a documented legacy capability, not demonstrated remote exploitation. Retire bundled launch paths and deny before mutating state. Local injected test callbacks are retained. No assertion about arbitrary programs or older copies outside this checkout.
- HIGH — `worker/process_tree_lab.py`: process-group signals and subreaping are not cgroup containment. Supervisor death or descendants outside the group are unresolved. Do not expose dispatch remotely. Require an OS-managed per-job cgroup, bounded resources, independently verified emptiness, and a crash test in the Debian lab.
- HIGH — `worker/recovery_lab.py`, `worker/integration_lab.py`: RUNNING is intentionally indeterminate; no automatic replay. The local adapter is not a live SSH service. Test real disconnect/reconnect and independent recovery before remote dispatch.
- HIGH — `worker/audit_lab.py`: a consistent tail truncation can pass absent a trusted external checkpoint (existing test documents this). Terminal evidence digest does not persist its underlying evidence. Require independently retained checkpoint and verified evidence, including crash windows. Hash chain is not a signature.
- MEDIUM — `worker/audit_lab.py`: verification scans all events before and after writes; 4096-event hard cap can strand in-progress jobs if capacity is reached between transitions. Reserve terminal event capacity, bound admission, and benchmark on actual 1.5 GiB VM before enabling dispatch.
- MEDIUM — `src/security.cjs`: inventory is not attestation; policy summary checks required denies, not complete policy or OS access. No changes to Debian configuration or credential stores in this patch.
- OPEN — live VM cgroup delegation, SSH policy, egress, IPC, SRSO residual, resource budget and current installed binary identity require on-host evidence. Prior synthetic receipts are not independent attestations.

## Verification and limits

New tests deny both approved legacy CLI calls, direct diagnostic, and direct library default without creating state. Existing mock runner tests remain supported. Run Node regression and sealed status probe; Python worker source is unchanged. Keep all production actions blocked. This change is not a general OS execution restriction and does not change manually invoked worker-gate or Antigravity installations. No credentials, firewall, systemd, VM or database changes.
