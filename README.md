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
