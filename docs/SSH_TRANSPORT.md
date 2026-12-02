# Phase 4C.1b — Windows SSH probe adapter (0.4.6)

This is a connectivity probe only, separate from the offline Worker Protocol v1. The existing lab runner is unchanged. It sends only `probe-v1` to `integra-transport@127.0.0.1:2222`, expecting the exact LF-terminated ready marker and a zero exit status with empty stderr. It never sends a start, cancel, prompt, arbitrary command or protocol frame. No automatic retry. A probe failure is not a job outcome. Production remains BLOCKED.

## Prerequisites and explicit approval

- Windows native OpenSSH client at `%SystemRoot%\System32\OpenSSH\ssh.exe`, a trusted Windows controller, and the already provisioned Debian restricted endpoint.
- Existing `.ssh/known_hosts` with the host key independently verified at provisioning. The adapter uses strict host verification and does not add or replace keys. It ignores SSH configuration files (`-F none`) and system known-hosts. The host file is trusted local input, not an independently pinned server fingerprint.
- Existing `.ssh/integra_worker_transport.pub`; supply the independently checked SHA256 fingerprint as an argument. No machine-specific fingerprint is committed. Only the public key is read by Node. Use native Windows ssh-agent with the dedicated passphrase-protected private key loaded manually; no admin key is selected. `BatchMode` prevents interaction. The adapter does not enable, start, load, clear or otherwise manage the agent service. Windows agent storage may persist keys; remove this key specifically when no longer needed (`ssh-add -d <public-key-path>`). Never load an administrator key for this probe.
- The adapter constructs a narrow child environment using the existing compatibility-probe helper (including synthetic identity environment strings), plus exactly one SSH-only variable: `ProgramData`. The controller value is resolved case-insensitively, missing or duplicate keys and unsafe paths are rejected, and the actual directory is checked by the existing canonical-path/type check before spawning. No `ALLUSERSPROFILE` fallback or full environment inheritance. This assumes a trusted local controller; the path check is not an ACL check. This is not a verified SSH environment isolation boundary. No inherited SSH_AUTH_SOCK or askpass settings. Operator differential tests on Windows OpenSSH 9.5p2: original restricted environment failed with exit 255; adding only `ProgramData` succeeded with exact ready marker and empty stderr; adding only `ALLUSERSPROFILE` failed. The worker environment helper remains unchanged. The revised CLI path and its new validation still require live Windows verification.

```powershell
npm.cmd run bridge -- security ssh-probe SHA256:YOUR_VERIFIED_FINGERPRINT --approve-ssh-probe
```

Expected `TRANSPORT_PROBE_PASS`, `workerProtocolConnected:false`, `agentInvoked:false`, `productionGate:BLOCKED`. Missing/changed inputs, nonzero exit, stderr, unexpected bytes, timeout or excess output fail closed. No raw SSH output is printed. Spawn uses a fixed executable, no shell, ignored stdin, 12-second timeout and 4096-byte capture cap per stream. This is a local SSH-client bound, not proof of remote job termination. Path checks are not ACL or signature checks and assume no concurrent changes by a trusted controller. The adapter is Windows-only; the offline tests run on Linux and Windows.

## Remaining gates

Verify cold-boot firewall persistence (fresh boot ID), native Windows agent and actual SSH exchange, then implement a separate bounded protocol endpoint with durable lifecycle and replay protection. No changes to Debian, SSH keys, firewall, OAuth, existing runners or production permissions are included in this patch. Guest SRSO, broader IPC/egress risks and missing coding tool events remain open. Do not treat probe success as worker execution authorization.
