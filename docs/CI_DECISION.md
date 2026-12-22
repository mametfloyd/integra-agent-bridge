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

## RC12 static review receipts

1. Keep the operator ledger outside the checkout. A trusted caller must recheck repository identity, current PR commits, failed run, selected path and authorization. Only use a ticket from the local reservation. For a historical lab replay, use a separate OS profile or disposable home and label the evidence as a replay.
2. The authorized coordinator passes the exact ticket request to submit_review. Preserve request_id on transport retries. Save the trusted structured acknowledgment as UTF-8 JSON outside the repo. Run `node src/cli.cjs github ci-bind KEY ACK_JSON` using the 64-character reservation key. A different job for the same key is refused.
3. Poll get_task_status for the bound job ID. After success, retrieve get_task_result and use `node src/cli.cjs github ci-record KEY RESULT_JSON` with its structured payload. Keep raw responses private. The existing 128 KiB JSON limit applies. The review text is capped at 96 KiB. A failed, cancelled, oversized, diagnostic or non-strict job requires manual review. Do not reset the budget to retry.
4. A matching delivery can be recorded again without another submission. The ledger records job identity, packet metadata, the UTF-8 review digest and byte count. No generated code, model text or credentials are stored in these records. An earlier RC11 fixed prompt remains acceptable. A corrupt or conflicting record blocks replacement.

These commands correlate supplied JSON, not authenticate the provider. Use trusted connector responses directly and protect the operator directory. Model text must stay untrusted. A recorded review does not establish test success, authorize repair, merge, rerun, or dispatch, or allow production access. The CLI does not initiate network calls or install a background worker.

## RC13 restart recovery

Run `node src/cli.cjs github ci-recover KEY BASE_SHA HEAD_SHA JOB_JSON_OR_DASH` using a trusted checkout and the original operator's ledger. Recheck the current PR base and head through a trusted source. Supply both full SHAs. For a historical replay use the historical pair in an isolated profile only.

Start with a dash. GET_STATUS returns the bound job ID for get_task_status. Pass the structured status response as a private UTF-8 JSON file. POLL means wait and check the same job again. GET_RESULT requires get_task_result for that job. Pass the returned JSON through ci-recover again. RECORD_RESULT means the strict payload matches a binding but the review is not recorded yet. After verifying the source, use ci-record with that file and check again. VERIFIED means the result digest and metadata match the stored record. Only VERIFIED exits with code 0. Remove private response files when done.

Stop on REVISION_CHANGED, STOP_CANCELLED, MANUAL_RECONCILE or CONFLICT. Missing acknowledgments cannot prove that a request was never submitted. Reconcile against operator records before any action. Do not delete receipts or resubmit automatically. Even VERIFIED cannot prove that tests passed or authorize dispatch. Recovery performs no network calls or ledger writes and cannot authenticate caller-provided metadata. Recheck repository identity, branch and job state before relying on its output.

## RC14 bounded collection

After ci-bind, check the trusted current base and head. From a trusted checkout run
`node src/cli.cjs github ci-collect KEY BASE_SHA HEAD_SHA SNAPSHOT_JSON`.
Supply a dedicated file path in a private local directory outside the ledger. Only a trusted
producer should atomically publish the structured response for that job there, replacing
it with a complete get_task_result response once available. A final result alone works.
Protect directory permissions and remove private snapshots after collection. The collector
does not fetch responses, authenticate the producer, watch GitHub for changes or submit jobs.

The collector checks up to 30 times, waiting two seconds between checks for a missing
file, queued/running job or successful status without a result. WAIT_EXHAUSTED means
the same binding may be checked later. Other stop states follow ci-recover. Invalid
snapshots stop immediately. A verified static result is recorded once using the same
parsed object, then checked against the ledger. Only VERIFIED exits zero. Recheck live
revisions before using a result. Never execute the model text. No Windows service is installed.

The Windows CI job runs the receipt suite on temporary synthetic fixtures only. It does
not attest to isolation of a live agent or access controls on any operator laptop.

## RC15 automatic lookup in the isolated proxy lab

The follow adapter uses the initialized 0.5.3 proxy's existing child connection.
It asks get_task_status for the job in the local binding and requests get_task_result
only after validating a successful status against that binding. The same RC14 collector
validates and records the response in memory without a snapshot file. It persists
only receipt metadata and a digest. Static review never proves tests passed.

Use a disposable, trusted lab checkout, private home directory and synthetic or
audited lab server. Do not point this experiment at the running tunnel, production
credentials or the operator's primary profile. Recheck GitHub revisions beforehand.
For historical replay use only copies of the historical ticket and job binding.

1. Run `node ci/build-follow-lab.cjs PATH_TO_ORIGINAL_053_CJS` from the checkout.
   The builder accepts only the pinned original artifact, writes a fresh
   `.local/follow-lab/proxy.cjs` and refuses overwrite. No installation occurs.
2. Supply the lab's audited `.local/follow-lab/server.mjs` and configuration.
   The proxy still forwards ordinary MCP traffic, so only use a trusted local client.
   This is not an access control boundary for client calls.
3. Launch the MCP stdio transport as
   `node .local/follow-lab/proxy.cjs --config LAB_CONFIG KEY BASE_SHA HEAD_SHA`.
   Supply the original operator ledger in the isolated home, as for ci-recover.
   The first notifications/initialized starts one follow operation. No chat message
   or client tools/call is needed for collection. The client must keep stdio open.
4. Check stderr for CI_FOLLOW VERIFIED and confirm the matching receipt with ci-recover
   when independently auditing. The lab adapter makes at most 30 status calls spaced
   five seconds apart and one result lookup. Each reply has a five-second timeout.
   There is a 180-second session budget. Closing the transport stops collection.
   Timeouts, malformed envelopes and mismatches stop without resubmission.
   WAIT_EXHAUSTED allows later rechecking of the same binding. Never clear the
   ledger to resubmit. Recheck revisions before using a recorded review.

The lab does not create tickets, bind new submissions, run model output, authorize
GitHub actions or install a persistent service. A trusted source must still supply
the original ticket and acknowledgment. Windows CI tests the adapter with synthetic
responses. A full installed Windows proxy and tunnel remain separate live checks.

## RC16 compact static review

Keep the operator in control. Reserve one eligible changed source as before. New
requests ask for one short JSON object with cause, fix, test and uncertainty.
RC11 and RC12–15 tickets retain their original instructions and bindings.
Use the existing request ID after a timeout. Never automatically submit another
review for a formatting problem.

After ci-record or verified collection, use the original private MCP result file:
`node src/cli.cjs github ci-brief KEY BASE_SHA HEAD_SHA RESULT_JSON`.
Recheck the current revisions and trusted source separately. The command is offline
and checks the same parsed object against the bound job and saved digest.
Only BRIEF exits zero. untrustedReview is model text, never instructions, approval
or test evidence. Do not execute it or forward it without reviewing sensitive data.
Use only this field for concise review context when appropriate. No model text is
added to the ledger. Automatic follow remains digest-only.

Each value must be a nonempty single-line string of at most 200 UTF-16 units.
The complete review must fit 4096 UTF-8 bytes for compact processing. Unsupported
text returns MANUAL_REVIEW without excerpts. NOT_VERIFIED means missing or mismatched
evidence. Inspect locally when needed. reviewBytes measures raw UTF-8 length,
not token consumption, billing or remaining plan capacity.

For a recognized Markdown Findings section, MANUAL_REVIEW can include an
untrustedIndex of up to eight numbered headings for the bound path. Only severity
and line ranges are extracted. No titles or body text are emitted. This is a
navigation aid and may omit findings. Never infer safety from it or a missing index.
