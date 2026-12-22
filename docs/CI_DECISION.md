# Bridge regression decisions

The PR job classifies the local test step. It does not certify the final workflow or authenticate GitHub data. The report is advisory and never grants permission to rerun, dispatch, merge, or deploy. Manual workflow runs skip the PR adapter.

## Offline adapter

Run `node src/cli.cjs github ci-decision pin.json observation.json history.json`. Use a trusted caller to obtain the current private repo and PR state and the matching Actions run. Supply three regular UTF-8 JSON files. Do not pass tokens, logs or credentials.

- Pin fields are repo (mametfloyd/integra-agent-bridge), repoId (1506872652), workflowId (463692864), pr, base, head, run and attempt. IDs and attempts are positive integers. Base and head are distinct lowercase 40-digit SHA strings.
- Observation repeats those fields and adds headRepoId, event (pull_request), state (open), baseRef (main), observedAt (Unix milliseconds, at most 15 minutes old), status, conclusion and failureClass. Use null for missing conclusions and classes.
- History is a required array of at most 500 prior pin records, each with observedAt and boolean retried. Supply the complete applicable history. See tests/ci-decision.test.cjs for examples.

SUCCESS returns exit code 0. PENDING, REPAIR_REVIEW, RETRY_ELIGIBLE, BLOCKED and input errors return a nonzero code. A confirmed test failure suggests human or static repair review. Only a trusted independent infrastructure classification may produce a single retry proposal. The caller must atomically reserve its key, recheck the latest run and exact SHAs, and reject duplicate requests before any external action. This module has no durable storage or execution capability. A repeated call with the same empty history can return the same proposal.

## Hosted checks

The workflow supplies its event, run ID, attempt and test step outcome. The adapter uses the known workflow ID as configuration, not independent attestation. It does not consult external run history and never assigns an infrastructure classification. Only an explicit test failure marker from the regression runner requests repair review. Unknown failures remain blocked. An unavailable report must never override a failed job. Do not execute PR text, log content or suggested repairs on the operator machine.

## RC11 local reservation

Run `node src/cli.cjs github ci-reserve PIN_JSON OBSERVATION_JSON HISTORY_JSON LATEST_JSON SOURCE_OR_DASH` from a trusted checkout. Use the same three files as ci-decision plus a fresh, independently collected observation in the same format. The final argument is a single allowlisted source for static review or a dash for an infrastructure retry proposal. The CLI rejects observations more than 60 seconds old at reservation time and changes to the PR, revision, run, attempt or failure classification.

A trusted operator must verify the latest run and the selected changed path through GitHub, ensure both commits are locally available and check the bridge allowlist. Input files are local claims. This command does not authenticate them, call GitHub, submit to Antigravity or run generated code. Do not use PR-controlled input as automatic authorization. Keep receipts on one trusted operator host outside ephemeral CI runners.

A successful reservation returns RESERVED and a ticket. Only the first publisher receives the ticket. Each PR/head has separate static review and infrastructure retry budgets, shared across run IDs and base changes. The key excludes the chosen path so competing requests cannot spend the same budget twice. A published ticket records a proposal, not execution. The static request uses fixed text, one path, full SHAs and a generated request_id. Reuse that exact request_id on transport retries. Recheck live state before any external action. Never forward raw logs, PR descriptions or credentials.

Receipts live under ~/.integra-ci-receipts-v1 on a local filesystem supporting hard links. A private temporary file is synced before an exclusive hard link publishes the final JSON. The directory is synced on POSIX. Windows directory durability and cross-host locking are not guaranteed. A crash can leave a temporary file. Never promote it. An existing final path, even if corrupt, blocks retries. After a store error inspect the final receipt and reconcile its ID with the bridge before resuming. Do not delete receipts to reset the budget. Protect this folder with operator-only permissions. No automatic cleanup or recovery runs.
