# Phase 5a — local GitHub identity and review planning

Restricted lab acceptance v0.4.21 is not production authorization. The existing ChatGPT GitHub connector returned metadata for private `mametfloyd/lala-integra` (repository ID 1435381177, default branch main). The returned permission flags include admin and push; this is **not** evidence of a least-privilege credential. No write action was requested or performed. The local bridge does not receive that credential or call the connector itself.

Commands, from the bridge repository, using an already registered trusted local clone:

```
npm.cmd run bridge -- github inspect PROJECT_ID
npm.cmd run bridge -- github review-plan PROJECT_ID BASE_SHA HEAD_SHA
```

The project registry remains execution-disabled. The new module checks the canonical local repository root, reads exactly one raw local origin URL (no includes), accepts only the explicitly scoped GitHub repository, validates full 40-character commit IDs and ancestor relation, and returns at most 100 changed paths from committed trees. It does not read file bodies or working changes. It deliberately does not resolve URL rewrites or establish remote identity: a local origin can be configured to any name, and local refs can be stale or fabricated. `remoteVerified:false` is mandatory. Git protocol access is disabled, lazy fetch and replacement objects are disabled. Local Git and trusted local repository configuration are prerequisites, not a sandbox against malicious local users.

A later connector review must independently verify the repository ID and both full commit SHAs against GitHub, explicitly scope permitted paths, and correlate CI results. A plan does not authorize a job, merge, write, or deployment. No worker, firewall, endpoint, OAuth, or database changes in this phase. Production remains BLOCKED.
