'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { sha256 } = require('../src/service-recovery.cjs');
const {
    HARD_LIMITS,
    POLICY_INVARIANTS,
    validateDelegationPath,
    assertNoPathCollisions,
    validateUtf8TextContent,
    screenContentForSecrets,
    computeSourceDigest,
    validateCodingResult,
    generateUnifiedPatch,
    storeDraftArtifact,
    verifyStoredDraft
} = require('../src/multifile-artifacts.cjs');
const {
    PROPOSED_MCP_TOOLS,
    EXISTING_PROXY_TOOLS,
    STATES,
    SAFETY_POLICY_DEFAULTS,
    assertTransition,
    validateTaskSpec,
    TaskLedger,
    createMcpCodingAdapter,
    createMockMcpTransport,
    runDelegationTask
} = require('../src/multifile-delegation.cjs');
const { runSyntheticDemo } = require('../ci/Integra-RC21-Delegation.cjs');

const BASE_COMMIT = '1738ae2cb429613a907757db5f94613ff6b95a4c';
const PROJECT = 'integra-agent-bridge';

function makeTempEnv(t) {
    const base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'integra-rc21-test-')));
    const stateRoot = path.join(base, 'state');
    const storageRoot = path.join(base, 'artifacts');
    fs.mkdirSync(stateRoot, { mode: 0o700 });
    fs.mkdirSync(storageRoot, { mode: 0o700 });
    t.after(() => fs.rmSync(base, { recursive: true, force: true }));
    return { base, stateRoot, storageRoot };
}

function makeFileEntry(relPath, operation, originalContent, proposedContent) {
    const bytes = Buffer.from(proposedContent, 'utf8');
    return {
        path: relPath,
        operation,
        originalSha256: operation === 'modify' ? sha256(Buffer.from(originalContent, 'utf8')) : null,
        content: proposedContent,
        sha256: sha256(bytes),
        bytes: bytes.length
    };
}

function makeFixture(overrides = {}) {
    const requestId = overrides.requestId || randomUUID();
    const originalFiles = overrides.originalFiles || {
        'src/a.cjs': "'use strict';\nmodule.exports = { v: 1 };\n",
        'src/b.cjs': "'use strict';\nmodule.exports = { name: 'b' };\n"
    };
    const sourceDigest = computeSourceDigest(originalFiles);
    const specInput = {
        schemaVersion: 1,
        requestId,
        project: PROJECT,
        baseCommit: BASE_COMMIT,
        approvedSourcePaths: Object.keys(originalFiles),
        approvedOutputPaths: ['src/a.cjs', 'src/b.cjs', 'src/c.cjs'],
        objective: 'Update a.cjs and b.cjs and create c.cjs for bounded RC21 testing.',
        acceptanceCriteria: [
            'Modify src/a.cjs',
            'Modify src/b.cjs',
            'Create src/c.cjs'
        ],
        limits: {
            maxFiles: 5,
            maxFileBytes: 64 * 1024,
            maxTotalBytes: 256 * 1024,
            maxAttempts: 2,
            maxDurationMs: 15 * 60 * 1000
        },
        deadline: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
        safetyPolicy: { ...SAFETY_POLICY_DEFAULTS },
        ...(overrides.spec || {})
    };
    const proposedFiles = overrides.proposedFiles || [
        makeFileEntry('src/a.cjs', 'modify', originalFiles['src/a.cjs'], "'use strict';\nmodule.exports = { v: 2 };\n"),
        makeFileEntry('src/b.cjs', 'modify', originalFiles['src/b.cjs'], "'use strict';\nmodule.exports = { name: 'b-updated' };\n"),
        makeFileEntry('src/c.cjs', 'create', null, "'use strict';\nmodule.exports = { created: true };\n")
    ];
    const buildResult = job => ({
        requestId: job.requestId,
        jobId: job.jobId,
        project: specInput.project,
        baseCommit: specInput.baseCommit,
        sourceDigest,
        summary: 'Prepared 3-file bounded draft.',
        files: proposedFiles,
        proposedTests: ['Run unit checks in isolated CI'],
        implementationNotes: 'No dependencies added.',
        limitations: ['Unverified until independent CI execution.']
    });
    return { requestId, originalFiles, sourceDigest, specInput, proposedFiles, buildResult };
}

function assertInvariants(summary) {
    assert.equal(summary.policyInvariants.production, 'BLOCKED');
    assert.equal(summary.policyInvariants.dispatchAuthorized, false);
    assert.equal(summary.policyInvariants.liveAgent, false);
    assert.equal(summary.policyInvariants.serviceChanged, false);
    assert.equal(summary.policyInvariants.realCredentialAccess, 'NOT_TESTED');
    assert.equal(summary.policyInvariants.generatedCodeExecuted, false);
    assert.equal(summary.policyInvariants.autoMerge, false);
    assert.equal(summary.policyInvariants.autoDeploy, false);
}

test('valid multi-file draft creation (2 modifies + 1 create) reaches AUDIT_REQUIRED', async t => {
    const { stateRoot, storageRoot } = makeTempEnv(t);
    const fx = makeFixture();
    const mock = createMockMcpTransport({
        authorizedProjects: [PROJECT],
        readyAtPoll: 2,
        buildResult: fx.buildResult
    });
    const adapter = createMcpCodingAdapter(mock.call);
    const summary = await runDelegationTask({
        specInput: fx.specInput,
        originalFiles: fx.originalFiles,
        stateRoot,
        storageRoot,
        forbiddenRoots: [path.resolve(__dirname, '..')],
        authorizedProjects: [PROJECT],
        adapter,
        maxPolls: 5
    });

    assert.equal(summary.status, STATES.AUDIT_REQUIRED);
    assert.equal(summary.reviewRequired, true);
    assert.deepEqual(summary.changedPaths, ['src/a.cjs', 'src/b.cjs', 'src/c.cjs']);
    assert.equal(summary.diffStats.filesChanged, 3);
    assert.equal(summary.modelSubmissionCount, 1);
    assert.equal(summary.remainingAttemptBudget, 1);
    assert.equal(summary.tokenUsage, 'UNKNOWN');
    assert.equal('content' in summary, false);
    assert.equal('files' in summary, false);
    assertInvariants(summary);

    const verified = verifyStoredDraft(storageRoot, fx.requestId, summary.artifactDigest);
    assert.equal(verified.verified, true);
});

test('multiple file modifications only', async t => {
    const { stateRoot, storageRoot } = makeTempEnv(t);
    const originalFiles = {
        'src/m1.cjs': 'const x = 1;\n',
        'src/m2.cjs': 'const y = 2;\n'
    };
    const proposedFiles = [
        makeFileEntry('src/m1.cjs', 'modify', originalFiles['src/m1.cjs'], 'const x = 10;\n'),
        makeFileEntry('src/m2.cjs', 'modify', originalFiles['src/m2.cjs'], 'const y = 20;\n')
    ];
    const fx = makeFixture({
        originalFiles,
        spec: { approvedOutputPaths: ['src/m1.cjs', 'src/m2.cjs'] },
        proposedFiles
    });
    const mock = createMockMcpTransport({ authorizedProjects: [PROJECT], readyAtPoll: 1, buildResult: fx.buildResult });
    const summary = await runDelegationTask({
        specInput: fx.specInput,
        originalFiles,
        stateRoot,
        storageRoot,
        authorizedProjects: [PROJECT],
        adapter: createMcpCodingAdapter(mock.call)
    });
    assert.equal(summary.status, STATES.AUDIT_REQUIRED);
    assert.deepEqual(summary.changedPaths, ['src/m1.cjs', 'src/m2.cjs']);
    assertInvariants(summary);
});

test('new file proposals only', async t => {
    const { stateRoot, storageRoot } = makeTempEnv(t);
    const fx = makeFixture({
        spec: { approvedOutputPaths: ['src/new-1.cjs', 'src/new-2.cjs'] },
        proposedFiles: [
            makeFileEntry('src/new-1.cjs', 'create', null, "'use strict';\nmodule.exports = 1;\n"),
            makeFileEntry('src/new-2.cjs', 'create', null, "'use strict';\nmodule.exports = 2;\n")
        ]
    });
    const mock = createMockMcpTransport({ authorizedProjects: [PROJECT], readyAtPoll: 1, buildResult: fx.buildResult });
    const summary = await runDelegationTask({
        specInput: fx.specInput,
        originalFiles: fx.originalFiles,
        stateRoot,
        storageRoot,
        authorizedProjects: [PROJECT],
        adapter: createMcpCodingAdapter(mock.call)
    });
    assert.equal(summary.status, STATES.AUDIT_REQUIRED);
    assert.deepEqual(summary.changedPaths, ['src/new-1.cjs', 'src/new-2.cjs']);
});

test('invalid request schema and hard-limit escalation rejected', async t => {
    const { stateRoot, storageRoot } = makeTempEnv(t);
    const fx = makeFixture({ spec: { schemaVersion: 2 } });
    const mock = createMockMcpTransport({ authorizedProjects: [PROJECT], buildResult: fx.buildResult });
    const s1 = await runDelegationTask({
        specInput: fx.specInput,
        originalFiles: fx.originalFiles,
        stateRoot,
        storageRoot,
        authorizedProjects: [PROJECT],
        adapter: createMcpCodingAdapter(mock.call)
    });
    assert.equal(s1.status, STATES.REJECTED);
    assert.equal(mock.calls.length, 0);

    const fxOver = makeFixture({
        spec: {
            limits: {
                maxFiles: HARD_LIMITS.maxFiles + 1,
                maxFileBytes: HARD_LIMITS.maxFileBytes,
                maxTotalBytes: HARD_LIMITS.maxTotalBytes,
                maxAttempts: HARD_LIMITS.maxAttempts,
                maxDurationMs: HARD_LIMITS.maxDurationMs
            }
        }
    });
    assert.throws(() => validateTaskSpec(fxOver.specInput, { authorizedProjects: [PROJECT] }), /HARD_LIMIT_EXCEEDED/);
});

test('unauthorized project rejected before any MCP call', async t => {
    const { stateRoot, storageRoot } = makeTempEnv(t);
    const fx = makeFixture({ spec: { project: 'unknown-project' } });
    const mock = createMockMcpTransport({ authorizedProjects: [PROJECT], buildResult: fx.buildResult });
    const summary = await runDelegationTask({
        specInput: fx.specInput,
        originalFiles: fx.originalFiles,
        stateRoot,
        storageRoot,
        authorizedProjects: [PROJECT],
        adapter: createMcpCodingAdapter(mock.call)
    });
    assert.equal(summary.status, STATES.REJECTED);
    assert.equal(summary.lastError, 'UNAUTHORIZED_PROJECT');
    assert.equal(mock.calls.length, 0);
});

test('wrong base commit, wrong source digest, and stale original hash rejected', () => {
    const fx = makeFixture();
    const { spec } = validateTaskSpec(fx.specInput, { authorizedProjects: [PROJECT] });
    const baseResult = fx.buildResult({ requestId: fx.requestId, jobId: 'job-1' });

    assert.throws(
        () => validateCodingResult({ ...baseResult, baseCommit: '0'.repeat(40) }, spec, { sourceDigest: fx.sourceDigest, originalFiles: fx.originalFiles }),
        /RESULT_BASE_COMMIT_MISMATCH/
    );
    assert.throws(
        () => validateCodingResult({ ...baseResult, sourceDigest: 'f'.repeat(64) }, spec, { sourceDigest: fx.sourceDigest, originalFiles: fx.originalFiles }),
        /RESULT_SOURCE_DIGEST_MISMATCH/
    );
    const staleFiles = [...baseResult.files];
    staleFiles[0] = { ...staleFiles[0], originalSha256: 'a'.repeat(64) };
    assert.throws(
        () => validateCodingResult({ ...baseResult, files: staleFiles }, spec, { sourceDigest: fx.sourceDigest, originalFiles: fx.originalFiles }),
        /STALE_BASELINE_ORIGINAL_HASH/
    );
});

test('unapproved path, unexpected file, duplicate path, and Windows case collision rejected', () => {
    const fx = makeFixture();
    const { spec } = validateTaskSpec(fx.specInput, { authorizedProjects: [PROJECT] });
    const baseResult = fx.buildResult({ requestId: fx.requestId, jobId: 'job-1' });

    const unapproved = [...baseResult.files, makeFileEntry('src/evil.cjs', 'create', null, 'x')];
    assert.throws(
        () => validateCodingResult({ ...baseResult, files: unapproved }, spec, { sourceDigest: fx.sourceDigest, originalFiles: fx.originalFiles }),
        /UNAPPROVED_OUTPUT_PATH/
    );

    assert.throws(() => assertNoPathCollisions(['src/a.cjs', 'src/a.cjs']), /DUPLICATE_PATH/);
    assert.throws(() => assertNoPathCollisions(['src/File.cjs', 'src/file.cjs']), /CASE_COLLISION_PATH/);
});

test('traversal, absolute, UNC, backslash, and sensitive paths rejected', () => {
    for (const bad of [
        '../secret.txt',
        'src/../../etc/passwd',
        '/etc/passwd',
        'C:/Windows/win.ini',
        '\\\\server\\share\\file.txt',
        'src\\a.cjs',
        '.env',
        '.env.local',
        '.git/config',
        '.github/workflows/ci.yml',
        'keys/id_rsa',
        'certs/server.pem',
        'config/credentials.json',
        'deploy/prod.yml',
        'infra/main.tf',
        'src/security-policy.md',
        'src/bridge-auth.json',
        'CON.txt'
    ]) {
        assert.throws(() => validateDelegationPath(bad), /INVALID_PATH|SENSITIVE_PATH_FORBIDDEN/, `Expected rejection for ${bad}`);
    }
});

test('symlink and Windows junction inside draft storage are rejected', t => {
    const { base, storageRoot } = makeTempEnv(t);
    const fx = makeFixture();
    const { spec } = validateTaskSpec(fx.specInput, { authorizedProjects: [PROJECT] });
    const validated = validateCodingResult(fx.buildResult({ requestId: fx.requestId, jobId: 'job-1' }), spec, {
        sourceDigest: fx.sourceDigest,
        originalFiles: fx.originalFiles
    });
    const patchInfo = generateUnifiedPatch(validated.files, fx.originalFiles);
    const stored = storeDraftArtifact(storageRoot, validated, patchInfo);

    const outside = path.join(base, 'outside');
    fs.mkdirSync(outside);
    fs.writeFileSync(path.join(outside, 'leak.txt'), 'secret');
    const linkPath = path.join(stored.draftDir, 'files', 'linked-dir');
    fs.symlinkSync(outside, linkPath, process.platform === 'win32' ? 'junction' : 'dir');
    assert.throws(() => verifyStoredDraft(storageRoot, fx.requestId), /UNSAFE_ARTIFACT_LINK|UNSAFE_PATH/);
});

test('oversized file, oversized total payload, binary, and malformed UTF-8 rejected', () => {
    const bigContent = 'x'.repeat(HARD_LIMITS.maxFileBytes + 10);
    const fx = makeFixture({
        spec: {
            limits: {
                maxFiles: 5,
                maxFileBytes: HARD_LIMITS.maxFileBytes,
                maxTotalBytes: HARD_LIMITS.maxTotalBytes,
                maxAttempts: 2,
                maxDurationMs: HARD_LIMITS.maxDurationMs
            }
        }
    });
    const { spec } = validateTaskSpec(fx.specInput, { authorizedProjects: [PROJECT] });
    const baseResult = fx.buildResult({ requestId: fx.requestId, jobId: 'job-1' });
    assert.throws(
        () => validateCodingResult(
            { ...baseResult, files: [makeFileEntry('src/c.cjs', 'create', null, bigContent)] },
            spec,
            { sourceDigest: fx.sourceDigest, originalFiles: fx.originalFiles }
        ),
        /MAX_FILE_BYTES_EXCEEDED/
    );

    const strictTotalSpec = validateTaskSpec(
        makeFixture({
            requestId: fx.requestId,
            spec: {
                deadline: new Date(Date.now() + 30000).toISOString(),
                limits: { maxFiles: 5, maxFileBytes: 1000, maxTotalBytes: 20, maxAttempts: 1, maxDurationMs: 60000 }
            }
        }).specInput,
        { authorizedProjects: [PROJECT] }
    ).spec;
    assert.throws(
        () => validateCodingResult(
            { ...baseResult, files: [makeFileEntry('src/c.cjs', 'create', null, 'a'.repeat(25))] },
            strictTotalSpec,
            { sourceDigest: fx.sourceDigest, originalFiles: fx.originalFiles }
        ),
        /MAX_TOTAL_BYTES_EXCEEDED/
    );

    assert.throws(() => validateUtf8TextContent('hello\u0000world'), /BINARY_CONTENT_FORBIDDEN/);
    assert.throws(() => validateUtf8TextContent('bad\u0007bell'), /BINARY_CONTENT_FORBIDDEN/);
});

test('secret pattern screening rejects embedded credentials', () => {
    const key = 'sk-' + 'proj-' + 'A'.repeat(24);
    const res = screenContentForSecrets(`const token = "${key}";`, 'src/c.cjs');
    assert.equal(res.clean, false);
    assert.ok(res.findings.length > 0);
});

test('invalid and truncated model results rejected', () => {
    const fx = makeFixture();
    const { spec } = validateTaskSpec(fx.specInput, { authorizedProjects: [PROJECT] });
    const baseResult = fx.buildResult({ requestId: fx.requestId, jobId: 'job-1' });

    assert.throws(
        () => validateCodingResult({ ...baseResult, truncated: true }, spec, { sourceDigest: fx.sourceDigest, originalFiles: fx.originalFiles }),
        /TRUNCATED_MODEL_RESULT/
    );
    assert.throws(
        () => validateCodingResult({ summary: 'incomplete' }, spec, { sourceDigest: fx.sourceDigest, originalFiles: fx.originalFiles }),
        /INVALID_MODEL_RESULT_SCHEMA/
    );
    assert.throws(
        () => validateCodingResult(null, spec, { sourceDigest: fx.sourceDigest, originalFiles: fx.originalFiles }),
        /MALFORMED_MODEL_RESULT/
    );
});

test('duplicate request ID conflict and idempotent repeated submission', async t => {
    const { stateRoot, storageRoot } = makeTempEnv(t);
    const fx = makeFixture();
    const mock = createMockMcpTransport({ authorizedProjects: [PROJECT], readyAtPoll: 1, buildResult: fx.buildResult });
    const adapter = createMcpCodingAdapter(mock.call);

    const first = await runDelegationTask({
        specInput: fx.specInput,
        originalFiles: fx.originalFiles,
        stateRoot,
        storageRoot,
        authorizedProjects: [PROJECT],
        adapter
    });
    assert.equal(first.status, STATES.AUDIT_REQUIRED);
    const callsAfterFirst = mock.calls.length;

    const second = await runDelegationTask({
        specInput: fx.specInput,
        originalFiles: fx.originalFiles,
        stateRoot,
        storageRoot,
        authorizedProjects: [PROJECT],
        adapter
    });
    assert.equal(second.status, STATES.AUDIT_REQUIRED);
    assert.equal(second.artifactDigest, first.artifactDigest);
    assert.equal(mock.calls.length, callsAfterFirst);

    const conflicting = makeFixture({ requestId: fx.requestId, spec: { objective: 'Different objective!' } });
    await assert.rejects(
        () => runDelegationTask({
            specInput: conflicting.specInput,
            originalFiles: conflicting.originalFiles,
            stateRoot,
            storageRoot,
            authorizedProjects: [PROJECT],
            adapter
        }),
        /DUPLICATE_REQUEST_ID_CONFLICT/
    );
});

test('duplicate result delivery is idempotent and conflicts fail closed', t => {
    const { storageRoot } = makeTempEnv(t);
    const fx = makeFixture();
    const { spec } = validateTaskSpec(fx.specInput, { authorizedProjects: [PROJECT] });
    const validated = validateCodingResult(fx.buildResult({ requestId: fx.requestId, jobId: 'job-1' }), spec, {
        sourceDigest: fx.sourceDigest,
        originalFiles: fx.originalFiles
    });
    const patchInfo = generateUnifiedPatch(validated.files, fx.originalFiles);

    const first = storeDraftArtifact(storageRoot, validated, patchInfo);
    const second = storeDraftArtifact(storageRoot, validated, patchInfo);
    assert.equal(second.idempotentReuse, true);
    assert.equal(second.artifactDigest, first.artifactDigest);

    const modified = {
        ...validated,
        files: [makeFileEntry('src/c.cjs', 'create', null, "'use strict';\nmodule.exports = { changed: true };\n")]
    };
    const modPatch = generateUnifiedPatch(modified.files, fx.originalFiles);
    assert.throws(() => storeDraftArtifact(storageRoot, modified, modPatch), /DUPLICATE_ARTIFACT_CONFLICT/);
});

test('cancellation before and during polling', async t => {
    const { stateRoot, storageRoot } = makeTempEnv(t);
    const fx1 = makeFixture();
    const ac1 = new AbortController();
    ac1.abort();
    const mock1 = createMockMcpTransport({ authorizedProjects: [PROJECT], buildResult: fx1.buildResult });
    const s1 = await runDelegationTask({
        specInput: fx1.specInput,
        originalFiles: fx1.originalFiles,
        stateRoot,
        storageRoot,
        authorizedProjects: [PROJECT],
        adapter: createMcpCodingAdapter(mock1.call),
        signal: ac1.signal
    });
    assert.equal(s1.status, STATES.CANCELLED);

    const fx2 = makeFixture();
    const ac2 = new AbortController();
    const mock2 = createMockMcpTransport({
        authorizedProjects: [PROJECT],
        readyAtPoll: 5,
        buildResult: fx2.buildResult,
        onCall: async name => {
            if (name === 'get_integra_coding_status') {
                ac2.abort();
                return undefined;
            }
        }
    });
    const s2 = await runDelegationTask({
        specInput: fx2.specInput,
        originalFiles: fx2.originalFiles,
        stateRoot,
        storageRoot,
        authorizedProjects: [PROJECT],
        adapter: createMcpCodingAdapter(mock2.call),
        signal: ac2.signal
    });
    assert.equal(s2.status, STATES.CANCELLED);
});

test('timeout and bounded polling limit stop safely', async t => {
    const { stateRoot, storageRoot } = makeTempEnv(t);
    const fxPoll = makeFixture();
    const mockPoll = createMockMcpTransport({ authorizedProjects: [PROJECT], readyAtPoll: 100, buildResult: fxPoll.buildResult });
    const sPoll = await runDelegationTask({
        specInput: fxPoll.specInput,
        originalFiles: fxPoll.originalFiles,
        stateRoot,
        storageRoot,
        authorizedProjects: [PROJECT],
        adapter: createMcpCodingAdapter(mockPoll.call),
        maxPolls: 3
    });
    assert.equal(sPoll.status, STATES.TIMED_OUT);
    assert.equal(sPoll.lastError, 'POLL_LIMIT_EXCEEDED');

    const fxTime = makeFixture();
    let clock = Date.now();
    const mockTime = createMockMcpTransport({
        authorizedProjects: [PROJECT],
        readyAtPoll: 5,
        buildResult: fxTime.buildResult,
        onCall: async name => {
            if (name === 'submit_integra_coding') clock += 20 * 60 * 1000;
            return undefined;
        }
    });
    const sTime = await runDelegationTask({
        specInput: fxTime.specInput,
        originalFiles: fxTime.originalFiles,
        stateRoot,
        storageRoot,
        authorizedProjects: [PROJECT],
        adapter: createMcpCodingAdapter(mockTime.call),
        nowMs: () => clock
    });
    assert.equal(sTime.status, STATES.TIMED_OUT);
});

test('quota exhaustion, interrupted recovery, and lost submission ack', async t => {
    const { stateRoot, storageRoot } = makeTempEnv(t);
    const fxLost = makeFixture();
    const mockLost = createMockMcpTransport({
        authorizedProjects: [PROJECT],
        submitBehavior: () => { throw Error('NETWORK_DROP_AFTER_SEND'); }
    });
    const sLost = await runDelegationTask({
        specInput: fxLost.specInput,
        originalFiles: fxLost.originalFiles,
        stateRoot,
        storageRoot,
        authorizedProjects: [PROJECT],
        adapter: createMcpCodingAdapter(mockLost.call)
    });
    assert.equal(sLost.status, STATES.RECONCILE_REQUIRED);
    assert.equal(sLost.modelSubmissionCount, 1);

    const fxQuota = makeFixture({ spec: { deadline: new Date(Date.now() + 30000).toISOString(), limits: { maxFiles: 5, maxFileBytes: 65536, maxTotalBytes: 262144, maxAttempts: 1, maxDurationMs: 60000 } } });
    const { spec, specDigest } = validateTaskSpec(fxQuota.specInput, { authorizedProjects: [PROJECT] });
    const ledger = new TaskLedger(stateRoot);
    ledger.initTask(spec, specDigest, fxQuota.sourceDigest);
    ledger.transition(fxQuota.requestId, STATES.VALIDATED);
    ledger.reserveQuota(fxQuota.requestId, 1, 1);
    assert.throws(() => ledger.reserveQuota(fxQuota.requestId, 2, 1), /QUOTA_EXHAUSTED/);

    const recovered = ledger.recoverTask(fxQuota.requestId);
    assert.equal(recovered.recovered, true);
    assert.equal(recovered.state.status, STATES.RECONCILE_REQUIRED);
});

test('unavailable MCP capabilities return CAPABILITY_UNAVAILABLE without using submit_review', async t => {
    const { stateRoot, storageRoot } = makeTempEnv(t);
    const fx = makeFixture();
    const mock = createMockMcpTransport({
        authorizedProjects: [PROJECT],
        advertisedTools: [...EXISTING_PROXY_TOOLS]
    });
    const summary = await runDelegationTask({
        specInput: fx.specInput,
        originalFiles: fx.originalFiles,
        stateRoot,
        storageRoot,
        authorizedProjects: [PROJECT],
        adapter: createMcpCodingAdapter(mock.call)
    });
    assert.equal(summary.status, STATES.CAPABILITY_UNAVAILABLE);
    assert.equal(summary.modelSubmissionCount, 0);
    assert.equal(mock.calls.some(c => c.name === 'submit_review'), false);
    assert.equal(mock.calls.some(c => PROPOSED_MCP_TOOLS.includes(c.name)), false);
});

test('deterministic patch generation and tamper detection', t => {
    const { storageRoot } = makeTempEnv(t);
    const fx = makeFixture();
    const { spec } = validateTaskSpec(fx.specInput, { authorizedProjects: [PROJECT] });
    const validated = validateCodingResult(fx.buildResult({ requestId: fx.requestId, jobId: 'job-1' }), spec, {
        sourceDigest: fx.sourceDigest,
        originalFiles: fx.originalFiles
    });
    const p1 = generateUnifiedPatch(validated.files, fx.originalFiles);
    const p2 = generateUnifiedPatch([...validated.files].reverse(), fx.originalFiles);
    assert.equal(p1.patchText, p2.patchText);
    assert.equal(p1.patchSha256, p2.patchSha256);

    const stored = storeDraftArtifact(storageRoot, validated, p1);
    const patchFile = path.join(stored.draftDir, 'draft.patch');
    fs.appendFileSync(patchFile, '\n# tampered\n');
    assert.throws(() => verifyStoredDraft(storageRoot, fx.requestId), /ARTIFACT_PATCH_TAMPERED/);

    const fx2 = makeFixture();
    const spec2 = validateTaskSpec(fx2.specInput, { authorizedProjects: [PROJECT] }).spec;
    const v2 = validateCodingResult(fx2.buildResult({ requestId: fx2.requestId, jobId: 'job-2' }), spec2, {
        sourceDigest: fx2.sourceDigest,
        originalFiles: fx2.originalFiles
    });
    const stored2 = storeDraftArtifact(storageRoot, v2, generateUnifiedPatch(v2.files, fx2.originalFiles));
    fs.writeFileSync(path.join(stored2.draftDir, 'files', 'extra.cjs'), 'unexpected');
    assert.throws(() => verifyStoredDraft(storageRoot, fx2.requestId), /ARTIFACT_FILE_SET_MISMATCH/);
});

test('illegal state transitions are rejected', () => {
    assert.throws(() => assertTransition(STATES.CREATED, STATES.AUDIT_REQUIRED), /ILLEGAL_STATE_TRANSITION/);
    assert.throws(() => assertTransition(STATES.AUDIT_REQUIRED, STATES.SUBMITTED), /ILLEGAL_STATE_TRANSITION/);
    assert.throws(() => assertTransition(STATES.REJECTED, STATES.RESERVED), /ILLEGAL_STATE_TRANSITION/);
});

test('end-to-end synthetic 3-file delegation demo passes with zero code execution', async () => {
    const result = await runSyntheticDemo();
    assert.equal(result.status, 'RC21_SYNTHETIC_DEMO_PASS');
    assert.equal(result.taskStatus, STATES.AUDIT_REQUIRED);
    assert.equal(result.changedPaths.length, 3);
    assert.equal(result.artifactVerified, true);
    assert.equal(result.checkoutModified, false);
    assert.equal(result.generatedCodeExecuted, false);
    assert.equal(result.production, POLICY_INVARIANTS.production);
    assert.equal(result.dispatchAuthorized, false);
    assert.equal(result.liveAgent, false);
    assert.equal(result.autoMerge, false);
    assert.equal(result.autoDeploy, false);
});

function auditedScenario(t, onCall) {
    const {stateRoot,storageRoot} = makeTempEnv(t);
    const fx = makeFixture();
    const mock = createMockMcpTransport({authorizedProjects:[PROJECT],buildResult:fx.buildResult,onCall});
    const args = {stateRoot, storageRoot, specInput:fx.specInput, originalFiles:fx.originalFiles,
        authorizedProjects:[PROJECT],adapter:createMcpCodingAdapter(mock.call)};
    return {args,mock,fx};
}

test('source and storage checks precede any quota use', async t => {
    const {args,mock} = auditedScenario(t);
    const bad = await runDelegationTask({...args, originalFiles:{}});
    assert.equal(bad.lastError, 'SOURCE_PATH_MISMATCH');
    const blocked = await runDelegationTask({...args, stateRoot:path.resolve(__dirname,'..')});
    assert.equal(blocked.lastError, 'STORAGE_INSIDE_FORBIDDEN_ROOT');
    assert.equal(mock.calls.length,0);
});

test('missing proxy authorization fails before submission', async t => {
    const {args,mock} = auditedScenario(t, name => name === 'bridge_health' ?
        {readyForLiveProbe:true,reviewPolicyPresent:true,tools:PROPOSED_MCP_TOOLS} : undefined);
    assert.equal((await runDelegationTask(args)).status,STATES.CAPABILITY_UNAVAILABLE);
    assert.deepEqual(mock.calls.map(c=>c.name),['bridge_health']);
});

test('expired result delivery never commits a draft', async t => {
    let now = Date.now();
    const {args} = auditedScenario(t, name => {
        if (name === 'get_integra_coding_result') now += 900001;
    });
    const summary = await runDelegationTask({...args,nowMs:()=>now});
    assert.equal(summary.status,STATES.TIMED_OUT);
    assert.deepEqual(fs.readdirSync(args.storageRoot),[]);
});

test('cached audit receipt revalidates bytes without billing another attempt', async t => {
    const {args,mock,fx} = auditedScenario(t);
    assert.equal((await runDelegationTask(args)).status, STATES.AUDIT_REQUIRED);
    const dir = path.join(args.storageRoot, 'drafts', fx.requestId);
    fs.appendFileSync(path.join(dir,'draft.patch'),'tamper');
    await assert.rejects(runDelegationTask(args), /ARTIFACT_PATCH_TAMPERED/);
    assert.equal(mock.calls.filter(c=>c.name==='submit_integra_coding').length,1);
});

test('Git patch preserves CRLF and missing final newline markers', () => {
    const before = 'a\r\nbefore';
    const after = 'a\r\nafter';
    const file = makeFileEntry('example.txt','modify',before,after);
    const {patchText} = generateUnifiedPatch([file],{'example.txt':before});
    assert.ok(patchText.includes(' a\r\n'));
    assert.equal(patchText.split('\\ No newline at end of file').length,3);
});
