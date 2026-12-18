# Phase 5a — local GitHub identity and review planning

Restricted lab acceptance v0.4.21 is not production authorization. The existing ChatGPT GitHub connector returned metadata for private `mametfloyd/lala-integra` (repository ID 1435381177, default branch main). The returned permission flags include admin and push; this is **not** evidence of a least-privilege credential. No write action was requested or performed. The local bridge does not receive that credential or call the connector itself.

Commands, from the bridge repository, using an already registered trusted local clone:

```
npm.cmd run bridge -- github inspect PROJECT_ID
npm.cmd run bridge -- github review-plan PROJECT_ID BASE_SHA HEAD_SHA
```

The project registry remains execution-disabled. The new module checks the canonical local repository root, reads exactly one raw local origin URL (no includes), accepts only the explicitly scoped GitHub repository, validates full 40-character commit IDs and ancestor relation, and returns at most 100 changed paths from committed trees. It does not read file bodies or working changes. It deliberately does not resolve URL rewrites or establish remote identity: a local origin can be configured to any name, and local refs can be stale or fabricated. `remoteVerified:false` is mandatory. Git protocol access is disabled, lazy fetch and replacement objects are disabled. Local Git and trusted local repository configuration are prerequisites, not a sandbox against malicious local users.

A later connector review must independently verify the repository ID and both full commit SHAs against GitHub, explicitly scope permitted paths, and correlate CI results. A plan does not authorize a job, merge, write, or deployment. No worker, firewall, endpoint, OAuth, or database changes in this phase. Production remains BLOCKED.

## Phase 5b — operator-imported GitHub observation reconciliation (v0.4.23)

```
npm.cmd run bridge -- github reconcile PROJECT_ID ABSOLUTE_OR_RELATIVE_OBSERVATION_JSON
```

The connector is operated separately from the local bridge; the operator supplies a normalized JSON observation. The bridge does not receive connector credentials and never contacts GitHub. This command reads the existing registered trusted clone and the bounded JSON file (max 128 KiB). It verifies the fixed repository name and ID, same-repository PR head, full commit IDs, a unique local merge base, local ahead/behind counts, and exact changed path set. A renamed path expands to both old and new names; a copy includes only the changed destination. The comparison must have 1–100 changed file entries, and the expanded path set must not exceed 100. Missing commits or shallow history fail closed; no automatic fetch occurs. No changes are made to local job state, Git refs, source files or the remote repository.

### Input contract (schemaVersion 1)

See `examples/github-observation.example.json` for the structure. It is a deliberately synthetic example, not live proof. Use a fresh connector observation containing:

- `repository`: independently retrieved `fullName` and string `id`.
- `pullRequest`: `number`, `state`, `merged`, `draft`, `baseRef`, `headRef`, full `baseSha`, `headSha`, `headRepositoryId`, `headRepository`, `changedFiles`.
- `comparison`: separately retrieved `repository`, `baseSha`, `headSha`, `mergeBaseSha`, `status`, `aheadBy`, `behindBy`, `tooLarge` (false or null if not supplied), and `files` entries (`path`, `status`, `previousPath` or null). Reject unsupported or incomplete comparisons. Do not confuse the PR base tip with the merge base.
- `workflowRuns`: bounded list of `id`, `headSha`, `event`, `status`, `conclusion`. Unknown head SHA or event must be null; do not fill either from the query arguments. A successful historical run without both fields cannot be correlated. Even correlated runs do not establish required check coverage or security acceptance.
- `observedAt`: UTC ISO timestamp with milliseconds at observation capture, not the original PR date. Reject observations older than 24 hours or in the future; this checks only the supplied time against the controller clock.

`OBSERVATION_MATCHED` means local consistency of the imported metadata and commit/path set, not independent authentication of the JSON. The output hash is a digest of the actual input bytes, not a signature. Branch names and PR lifecycle fields are reported metadata, not proof of current branch tips or PR status. File statuses are used to normalize path sets, not independently verified change types. The command does not check file contents, compare PR diffs line by line, authenticate the operator, establish origin ownership, or prove that an entirely fabricated but internally consistent observation is genuine. Local Git and the local clone are trusted, quiescent prerequisites; JSON file checks do not create an OS sandbox. No permitted-path authorization is granted: that remains a separate review requirement. Output always has `remoteVerified:false`, `observationAuthenticated:false`, `reviewAuthorized:false`, `dispatchAuthorized:false`, `executionPolicy:'disabled'`, `productionGate:'BLOCKED'` and `requiredChecksVerified:false` within workflow evidence.

### Verification

```
node --test tests/github-observation.test.cjs
npm.cmd test
```

Use the actual existing project ID from `npm.cmd run bridge -- project list`. No registry re-registration is necessary. Use a fresh, separately supplied PR observation for the live-clone check. Do not modify the timestamp of stale evidence to bypass freshness. Run the reconcile command against the registered clone only when all exact commits are present. No PR creation, merge, push, remote dispatch, Antigravity invocation, credential storage, worker changes or production access is enabled.

## Phase 5c — review evidence binding (v0.4.24 candidate)

```
npm.cmd run bridge -- github review-evidence PROJECT_ID OBSERVATION_JSON CRITERIA_JSON
npm.cmd run bridge -- github review-check PROJECT_ID OBSERVATION_JSON CRITERIA_JSON REVIEW_JSON
```

Both commands rerun Phase 5b against the registered clone and the exact supplied observation file, including its 24-hour freshness check. The criteria file must explicitly enumerate the entire changed path set, including both paths for renames, and contain 1–25 unique ordered acceptance criteria. See `examples/github-review-criteria.example.json` and `examples/github-review-decision.example.json` (synthetic examples, not evidence). Paths must exactly match the reconciliation output; no permission is granted by this match. The review digest binds the normalized reconciliation output (project, repository, PR, base, merge-base, head, changed paths, workflow metadata and input hash), exact criteria file hash, path set and ordered criteria. Any changed observation or criteria bytes require a new digest and new review. A later unrelated local HEAD does not invalidate a review of the same immutable commit pair; current remote branch tips are not checked.

The second command recomputes the digest, requires the exact digest in the separately supplied review, validates the order and status of every criterion, and returns a report and record digest. `PASS_REPORTED` requires all criteria PASS; `CHANGES_REQUESTED` requires at least one FAIL or PARTIAL; `INCONCLUSIVE` cannot be all PASS. A matching record may report failure or incomplete review. The commands do not inspect file contents, verify the truth of review notes, authenticate the reviewer, authenticate imported JSON or establish remote freshness. Digests are not signatures; local inputs and Git configuration remain trusted prerequisites. JSON is interpreted with Node JSON.parse semantics; do not use duplicate keys. No persistent review state, anti-replay ledger or approval mechanism is provided. No writes, dispatch, merge or deployment. Production stays BLOCKED.

## Phase 5d.1 — offline dispatch draft (v0.4.25 candidate)

```
npm.cmd run bridge -- github dispatch-draft PROJECT_ID OBSERVATION_JSON CRITERIA_JSON REVIEW_JSON PROPOSAL_JSON
```

Recomputes Phase 5c review-check from explicit original input files and the registered clone, retaining observation freshness and Git requirements. Proposal uses the same bounded descriptor-based JSON reader and JSON.parse semantics. See `examples/github-dispatch-proposal.example.json` (placeholders, not evidence). Only schemaVersion 1, target `antigravity`, intent `review-follow-up`, exact review/record digests, full review path set and all non-PASS criteria in original order are allowed. Unknown fields, different targets/intents, altered digests, narrowed/expanded scope, dropped/reordered unresolved criteria and all-PASS records are rejected. The envelope includes immutable commit identifiers, PR metadata, input hashes, review decision, review scope and unresolved criterion statuses. No arbitrary commands or review notes are forwarded; criterion text is untrusted data, not executable instructions.

`DISPATCH_DRAFT_READY` means a deterministic planning artifact matches the supplied review. Neither digest is an approval, credential or signature. Historical merged PRs do not authorize edits at historical or current HEAD. Scope is descriptive, not filesystem permission. No agent API, runner, SSH, credential storage, network, persistent job state, approval ledger, replay protection or deployment added. Repeated identical fresh drafts are intentionally deterministic; future approval must independently verify identity, scope, freshness and one-time use. Flags remain `dispatchAuthorized:false`, `approvalAuthenticated:false`, `agentInvoked:false`, `executionPolicy:'disabled'`, `productionGate:'BLOCKED'`. Local Git and imported JSON trust limitations of Phase 5c apply.

## Phase 5d.2b — synthetic lab v0.4.27

Both CLI commands require the explicit lab flag. Use disposable fixtures with fresh synthetic keys only.

```
bridge github approval-lab-init PIN PUBLIC_KEY_JSON --approve-synthetic-lab
bridge github approval-lab-consume PROJECT_ID OBSERVATION_JSON CRITERIA_JSON REVIEW_JSON PROPOSAL_JSON APPROVAL_JSON PUBLIC_KEY_JSON PIN --approve-synthetic-lab
```

The key document stays at schema 1, with canonical Base64 Ed25519 SPKI DER and its independently supplied lowercase SHA-256 pin. Initialization creates a random 256-bit ledger ID. Trust, approval and receipt now require schema 2. Sign the UTF-8 string `integra-dispatch-approval-lab-v2` followed by one LF and compact JSON in the exact order emitted by payload() in src/github-approval-lab.cjs. Add the signature separately. The signature covers ledgerId, operator pin, envelope and validity window. Issuance may not precede the observation. Validity is at most 15 minutes and must end within 24 hours of observation. JSON file hashes include original bytes, including a UTF-8 BOM if present.

Never reuse or rewrite a v1 ledger. Preserve v1 data separately. Use a fresh disposable root for v2 and repeat the synthetic ceremony. If initialization or a receipt write is interrupted, keep partial state for inspection and start a new disposable fixture. Do not delete markers or retry against a reconstructed ledger. Copies or rollbacks of all trusted state still require independent external anchoring.

Windows checks NTFS ownership, reparse points and write grants for the state root, ledger and trust file. Linux pins the receipt directory via /proc/self/fd. Other platforms recheck directory identities. These checks do not guarantee atomic path safety on Windows, effective credential separation, crash durability on every filesystem or protection against the operator. Do not store real secrets here. No receipt grants dispatch authority.

Run `node src/agent-lab.cjs --fixed-smoke` under Node 24. This standalone test uses only synthetic data and a fixed local child. It checks the existing wire protocol, a positive write, denied out-of-directory reads and writes, and a controller-verified digest. It never consumes an approval, invokes an AI or accepts user commands. Node permission checks apply to trusted code under the same account. OS and network isolation remain unverified. Production remains blocked.
