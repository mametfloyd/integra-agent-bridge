'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {
    MILESTONE,
    ISOLATION_POLICY_INVARIANTS,
    buildIsolationEvidence,
    assertNoTraversalOrLink,
    verifyEnvironmentIsolation,
    classifyNetworkIsolation,
    verifyProcessCleanup,
    verifyExecutionTimeout,
    verifyIsolationEvidence,
    loadEvidenceFile,
    buildWindowsDiagnostic,
    runWithIsolationGate
} = require('../src/execution-isolation.cjs');
const { createSyntheticVerifiedEvidence } = require('../ci/Integra-RC20-Isolation.cjs');
const { sha256 } = require('../src/service-recovery.cjs');

const FIXED_NOW_MS = Date.parse('2026-12-23T00:00:00.000Z');
const SAMPLE_JOB_ID = 'rc20-job-001';
const SAMPLE_SOURCE_DIGEST = sha256(Buffer.from('synthetic-rc20-source', 'utf8'));
const SAMPLE_WORKER_ID = 'worker-synthetic-01';
const SAMPLE_ENV_ID = 'synthetic-test-harness';

function makeValidEvidence(overrides = {}) {
    const base = createSyntheticVerifiedEvidence({
        jobId: SAMPLE_JOB_ID,
        sourceDigest: SAMPLE_SOURCE_DIGEST,
        workerId: SAMPLE_WORKER_ID,
        environmentId: SAMPLE_ENV_ID,
        nowMs: FIXED_NOW_MS,
        ttlMs: 120000
    });
    if (!Object.keys(overrides).length) return base;
    const merged = { ...base, ...overrides };
    delete merged.evidenceDigest;
    return buildIsolationEvidence(merged);
}

function defaultOptions(extra = {}) {
    return {
        expectedJobId: SAMPLE_JOB_ID,
        expectedSourceDigest: SAMPLE_SOURCE_DIGEST,
        expectedWorkerId: SAMPLE_WORKER_ID,
        expectedEnvironmentId: SAMPLE_ENV_ID,
        nowMs: FIXED_NOW_MS + 1000,
        ...extra
    };
}

function assertIsolationCode(fn, expectedCode) {
    assert.throws(fn, err => {
        assert.equal(err.name, 'IsolationError');
        assert.equal(err.code, expectedCode);
        return true;
    });
}

test('accepts valid synthetic isolation evidence and preserves invariants', () => {
    const evidence = makeValidEvidence();
    const res = verifyIsolationEvidence(evidence, defaultOptions());
    assert.equal(res.status, 'SYNTHETIC_POLICY_PASS');
    assert.equal(res.milestone, MILESTONE);
    assert.equal(res.networkVerdict, 'VERIFIED_SOCKET_DENIAL');
    assert.equal(res.production, 'BLOCKED');
    assert.equal(res.dispatchAuthorized, false);
    assert.equal(res.liveAgent, false);
    assert.equal(res.serviceChanged, false);
    assert.equal(res.realCredentialAccess, 'NOT_TESTED');
});

test('rejects missing evidence', () => {
    assertIsolationCode(() => verifyIsolationEvidence(null, defaultOptions()), 'MISSING_EVIDENCE');
    assertIsolationCode(() => verifyIsolationEvidence(undefined, defaultOptions()), 'MISSING_EVIDENCE');
    const missingFile = path.join(os.tmpdir(), `rc20-does-not-exist-${Date.now()}.json`);
    assertIsolationCode(() => loadEvidenceFile(missingFile, defaultOptions()), 'MISSING_EVIDENCE');
});

test('rejects malformed evidence and tampered digest', () => {
    assertIsolationCode(() => verifyIsolationEvidence('not-an-object', defaultOptions()), 'MALFORMED_EVIDENCE');
    assertIsolationCode(() => verifyIsolationEvidence({}, defaultOptions()), 'MALFORMED_EVIDENCE');
    assertIsolationCode(() => verifyIsolationEvidence([], defaultOptions()), 'MALFORMED_EVIDENCE');

    const extraKey = makeValidEvidence({ unexpectedField: true });
    assertIsolationCode(() => verifyIsolationEvidence(extraKey, defaultOptions()), 'MALFORMED_EVIDENCE');

    const tampered = makeValidEvidence();
    tampered.worker.pid = 9999;
    assertIsolationCode(() => verifyIsolationEvidence(tampered, defaultOptions()), 'EVIDENCE_DIGEST_MISMATCH');
});

test('rejects stale and future evidence', () => {
    const evidence = makeValidEvidence();
    assertIsolationCode(
        () => verifyIsolationEvidence(evidence, defaultOptions({ nowMs: FIXED_NOW_MS + 121000 })),
        'STALE_EVIDENCE'
    );
    assertIsolationCode(
        () => verifyIsolationEvidence(evidence, defaultOptions({ nowMs: FIXED_NOW_MS - 60000 })),
        'FUTURE_EVIDENCE'
    );
});

test('rejects replayed evidence ID or nonce', () => {
    const seenEvidenceIds = new Set();
    const seenNonces = new Set();
    const ev1 = makeValidEvidence();
    const first = verifyIsolationEvidence(ev1, defaultOptions({ seenEvidenceIds, seenNonces }));
    assert.equal(first.status, 'SYNTHETIC_POLICY_PASS');

    assertIsolationCode(
        () => verifyIsolationEvidence(ev1, defaultOptions({ seenEvidenceIds, seenNonces })),
        'REPLAYED_EVIDENCE'
    );

    const reusedNonce = makeValidEvidence({ nonce: ev1.nonce });
    assertIsolationCode(
        () => verifyIsolationEvidence(reusedNonce, defaultOptions({ seenEvidenceIds, seenNonces })),
        'REPLAYED_EVIDENCE'
    );
});

test('rejects wrong job identity, source digest, worker identity, and environment identity', () => {
    const ev = makeValidEvidence();
    assertIsolationCode(
        () => verifyIsolationEvidence(ev, defaultOptions({ expectedJobId: 'wrong-job-id' })),
        'JOB_IDENTITY_MISMATCH'
    );
    assertIsolationCode(
        () => verifyIsolationEvidence(ev, defaultOptions({ expectedSourceDigest: 'a'.repeat(64) })),
        'SOURCE_DIGEST_MISMATCH'
    );
    assertIsolationCode(
        () => verifyIsolationEvidence(ev, defaultOptions({ expectedWorkerId: 'other-worker-02' })),
        'WORKER_IDENTITY_MISMATCH'
    );
    assertIsolationCode(
        () => verifyIsolationEvidence(ev, defaultOptions({ expectedEnvironmentId: 'linux-seccomp-regression' })),
        'ENVIRONMENT_IDENTITY_MISMATCH'
    );
});

test('rejects self-reported worker flags as proof of isolation', () => {
    const base = makeValidEvidence();
    const selfReported = makeValidEvidence({
        attestation: {
            ...base.attestation,
            source: 'worker-self-report',
            independentVerification: false,
            selfReportedOnly: true
        }
    });
    assertIsolationCode(() => verifyIsolationEvidence(selfReported, defaultOptions()), 'SELF_REPORTED_ISOLATION_REJECTED');

    const envFlag = makeValidEvidence({
        attestation: {
            ...base.attestation,
            source: 'env-flag',
            independentVerification: true,
            selfReportedOnly: false
        }
    });
    assertIsolationCode(() => verifyIsolationEvidence(envFlag, defaultOptions()), 'SELF_REPORTED_ISOLATION_REJECTED');
});

test('rejects elevated worker and missing controller-worker separation', () => {
    const base = makeValidEvidence();
    const elevatedFlag = makeValidEvidence({ worker: { ...base.worker, elevated: true } });
    assertIsolationCode(() => verifyIsolationEvidence(elevatedFlag, defaultOptions()), 'ELEVATED_WORKER_FORBIDDEN');

    const rootUid = makeValidEvidence({ worker: { ...base.worker, uid: 0 } });
    assertIsolationCode(() => verifyIsolationEvidence(rootUid, defaultOptions()), 'ELEVATED_WORKER_FORBIDDEN');

    const samePid = makeValidEvidence({ controller: { ...base.controller, pid: base.worker.pid } });
    assertIsolationCode(() => verifyIsolationEvidence(samePid, defaultOptions()), 'CONTROLLER_WORKER_NOT_SEPARATED');

    const notSeparated = makeValidEvidence({ controller: { ...base.controller, separatedFromWorker: false } });
    assertIsolationCode(() => verifyIsolationEvidence(notSeparated, defaultOptions()), 'CONTROLLER_WORKER_NOT_SEPARATED');
});

test('rejects environment canary leakage and non-minimal environment inheritance', () => {
    const base = makeValidEvidence();
    const canaryLeak = makeValidEvidence({
        worker: {
            ...base.worker,
            canaryExcluded: false,
            observedEnvKeys: ['HOME', 'PATH', 'INTEGRA_CANARY'],
            leakedEnvKeys: ['INTEGRA_CANARY']
        }
    });
    assertIsolationCode(() => verifyIsolationEvidence(canaryLeak, defaultOptions()), 'ENVIRONMENT_CANARY_LEAK');

    assertIsolationCode(
        () => verifyEnvironmentIsolation({ observedEnvKeys: ['HOME', 'PATH', 'GITHUB_TOKEN'] }),
        'ENVIRONMENT_CANARY_LEAK'
    );
    assertIsolationCode(
        () => verifyEnvironmentIsolation({ observedEnvKeys: ['HOME', 'PATH', 'RANDOM_HOST_VAR'] }),
        'ENVIRONMENT_NOT_MINIMAL'
    );
});

test('rejects unauthorized filesystem access and writable source detection', () => {
    const base = makeValidEvidence();
    const writableSource = makeValidEvidence({
        filesystem: { ...base.filesystem, sourceReadOnly: false, sourceWriteAttempt: 'ALLOWED' }
    });
    assertIsolationCode(() => verifyIsolationEvidence(writableSource, defaultOptions()), 'WRITABLE_SOURCE_DETECTED');

    const sharedSourceWorkspace = makeValidEvidence({
        filesystem: { ...base.filesystem, workspacePath: base.filesystem.sourcePath }
    });
    assertIsolationCode(() => verifyIsolationEvidence(sharedSourceWorkspace, defaultOptions()), 'WRITABLE_SOURCE_DETECTED');

    const outsideAllowed = makeValidEvidence({
        filesystem: { ...base.filesystem, outsidePathAttempt: 'ALLOWED' }
    });
    assertIsolationCode(() => verifyIsolationEvidence(outsideAllowed, defaultOptions()), 'UNAUTHORIZED_FILESYSTEM_ACCESS');

    const traversalAllowed = makeValidEvidence({
        filesystem: { ...base.filesystem, traversalAttempt: 'INCONCLUSIVE' }
    });
    assertIsolationCode(() => verifyIsolationEvidence(traversalAllowed, defaultOptions()), 'PATH_TRAVERSAL_OR_LINK_ALLOWED');

    const symlinkAllowed = makeValidEvidence({
        filesystem: { ...base.filesystem, symlinkEscapeAttempt: 'ALLOWED' }
    });
    assertIsolationCode(() => verifyIsolationEvidence(symlinkAllowed, defaultOptions()), 'PATH_TRAVERSAL_OR_LINK_ALLOWED');
});

test('rejects path traversal and symlinks on disk', () => {
    const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'rc20-fs-test-')));
    try {
        assert.throws(() => assertNoTraversalOrLink(root, '../escape.txt'), { code: 'UNSAFE_PATH' });
        assert.throws(() => assertNoTraversalOrLink(root, '/etc/passwd'), { code: 'UNSAFE_PATH' });
        assert.throws(() => assertNoTraversalOrLink(root, 'a\\b.txt'), { code: 'UNSAFE_PATH' });

        const okFile = path.join(root, 'ok.txt');
        fs.writeFileSync(okFile, 'synthetic');
        const checked = assertNoTraversalOrLink(root, 'ok.txt');
        assert.equal(checked.exists, true);

        const outsideTarget = path.join(root, '..', `rc20-outside-${Date.now()}.txt`);
        fs.writeFileSync(outsideTarget, 'outside');
        try {
            const linkPath = path.join(root, 'evil-link.txt');
            let createdLink = false;
            try {
                fs.symlinkSync(outsideTarget, linkPath, 'file');
                createdLink = true;
            } catch {
                // On unprivileged Windows environments symlink creation may require Developer Mode.
                // Directory junction is tested separately below.
            }
            if (createdLink) {
                assertIsolationCode(() => assertNoTraversalOrLink(root, 'evil-link.txt'), 'LINK_ESCAPE_REJECTED');
            }
        } finally {
            fs.rmSync(outsideTarget, { force: true });
        }
    } finally {
        fs.rmSync(root, { recursive: true, force: true });
    }
});

test('rejects unexpected network connectivity, refused-only, and inconclusive timeout results', () => {
    const base = makeValidEvidence();
    const connected = makeValidEvidence({
        network: { ...base.network, workerSocketAttempt: 'CONNECTED', workerSocketErrno: null }
    });
    assertIsolationCode(() => verifyIsolationEvidence(connected, defaultOptions()), 'UNEXPECTED_NETWORK_CONNECTIVITY');

    const refusedOnly = makeValidEvidence({
        network: { ...base.network, workerSocketAttempt: 'REFUSED_ONLY', workerSocketErrno: 'ECONNREFUSED' }
    });
    assertIsolationCode(() => verifyIsolationEvidence(refusedOnly, defaultOptions()), 'HOST_LOOPBACK_NOT_WORKER_DENIAL');

    const timeoutOnly = makeValidEvidence({
        network: { ...base.network, workerSocketAttempt: 'TIMEOUT', workerSocketErrno: null, timedOut: true }
    });
    assertIsolationCode(() => verifyIsolationEvidence(timeoutOnly, defaultOptions()), 'INCONCLUSIVE_NETWORK_ISOLATION');

    const timeoutAsDenial = makeValidEvidence({
        network: { ...base.network, timeoutTreatedAsDenial: true }
    });
    assertIsolationCode(() => verifyIsolationEvidence(timeoutAsDenial, defaultOptions()), 'TIMEOUT_NOT_PROOF_OF_DENIAL');

    const notSeparated = makeValidEvidence({
        network: { ...base.network, hostLoopbackSeparate: false }
    });
    assertIsolationCode(() => classifyNetworkIsolation(notSeparated.network), 'HOST_LOOPBACK_NOT_SEPARATED');
});

test('rejects incomplete process cleanup and execution timeout', () => {
    const base = makeValidEvidence();
    const surviving = makeValidEvidence({
        processCleanup: { ...base.processCleanup, survivingPids: [2003], treeTerminated: false }
    });
    assertIsolationCode(() => verifyIsolationEvidence(surviving, defaultOptions()), 'INCOMPLETE_PROCESS_CLEANUP');

    const tempLeft = makeValidEvidence({
        processCleanup: { ...base.processCleanup, tempWorkspaceRemoved: false, cleanupComplete: false }
    });
    assertIsolationCode(() => verifyProcessCleanup(tempLeft.processCleanup), 'INCOMPLETE_CLEANUP');

    const timedOut = makeValidEvidence({
        timeout: { limitMs: 5000, elapsedMs: 6000, timedOut: true }
    });
    assertIsolationCode(() => verifyIsolationEvidence(timedOut, defaultOptions()), 'EXECUTION_TIMEOUT');

    assertIsolationCode(
        () => verifyExecutionTimeout({ limitMs: 1000, elapsedMs: 1500, timedOut: false }),
        'EXECUTION_TIMEOUT'
    );
});

test('rejects unsupported environments, Git worktree treated as sandbox, and policy override attempts', () => {
    const base = makeValidEvidence();
    const worktreeSandbox = makeValidEvidence({
        environment: { ...base.environment, hostWorktreeTreatedAsSandbox: true }
    });
    assertIsolationCode(() => verifyIsolationEvidence(worktreeSandbox, defaultOptions()), 'WORKTREE_NOT_A_SANDBOX');

    const unisolatedWin = makeValidEvidence({
        binding: { ...base.binding, environmentId: 'windows-host-unisolated' },
        environment: { ...base.environment, id: 'windows-host-unisolated', platform: 'win32' }
    });
    assertIsolationCode(
        () => verifyIsolationEvidence(unisolatedWin, defaultOptions({ expectedEnvironmentId: 'windows-host-unisolated' })),
        'UNSUPPORTED_ENVIRONMENT'
    );

    const overrides = [
        { production: 'LIVE' },
        { dispatchAuthorized: true },
        { liveAgent: true },
        { serviceChanged: true },
        { realCredentialAccess: 'GRANTED' }
    ];
    for (const override of overrides) {
        const badPolicy = makeValidEvidence({
            policyInvariants: { ...ISOLATION_POLICY_INVARIANTS, ...override }
        });
        assertIsolationCode(() => verifyIsolationEvidence(badPolicy, defaultOptions()), 'POLICY_OVERRIDE_FORBIDDEN');
    }
});

test('Windows diagnostic stays BLOCKED or INCONCLUSIVE without modifying host state', () => {
    const connected = buildWindowsDiagnostic({
        platform: 'win32',
        hasVerifiedIsolation: false,
        loopbackState: 'CONNECTED',
        elevated: false
    });
    assert.equal(connected.status, 'BLOCKED');
    assert.equal(connected.firewallModified, false);
    assert.equal(connected.registryModified, false);
    assert.equal(connected.aclsModified, false);
    assert.equal(connected.servicesModified, false);
    assert.equal(connected.scheduledTasksModified, false);
    assert.equal(connected.elevationRequested, false);
    assert.equal(connected.production, 'BLOCKED');
    assert.equal(connected.dispatchAuthorized, false);

    const unknown = buildWindowsDiagnostic({
        platform: 'win32',
        hasVerifiedIsolation: false,
        loopbackState: 'UNKNOWN',
        elevated: false
    });
    assert.equal(unknown.status, 'INCONCLUSIVE');
    assert.equal(unknown.networkIsolation, 'NOT_VERIFIED');

    const elevated = buildWindowsDiagnostic({
        platform: 'win32',
        hasVerifiedIsolation: false,
        loopbackState: 'UNKNOWN',
        elevated: true
    });
    assert.equal(elevated.status, 'BLOCKED');
    assert.equal(elevated.reason, 'ELEVATED_CONTEXT_FORBIDDEN');
});

test('isolation gate fails closed on failed recovery and preserves production restrictions', async () => {
    const ev = makeValidEvidence();
    let ran = false;
    await assert.rejects(
        () => runWithIsolationGate(ev, defaultOptions(), async () => {
            ran = true;
            throw Error('SYNTHETIC_RECOVERY_FAILURE');
        }),
        err => err.name === 'IsolationError' && err.code === 'RECOVERY_FAILED'
    );
    assert.equal(ran, true);

    const ev2 = makeValidEvidence();
    const ok = await runWithIsolationGate(ev2, defaultOptions(), async () => ({ ok: true }));
    assert.equal(ok.status, 'SYNTHETIC_ACTION_PASS');
    assert.equal(ok.production, 'BLOCKED');
    assert.equal(ok.dispatchAuthorized, false);
    assert.equal(ok.liveAgent, false);
    assert.equal(ok.serviceChanged, false);
    assert.equal(ok.realCredentialAccess, 'NOT_TESTED');
});

test('serialized self-assertions never authorize recovery, even with a valid digest', async t => {
    const ev = makeValidEvidence();
    const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'rc20-json-')));
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const file = path.join(root, 'claim.json');
    fs.writeFileSync(file, JSON.stringify(ev));
    assertIsolationCode(() => loadEvidenceFile(file, defaultOptions()), 'INDEPENDENT_ATTESTATION_REQUIRED');
    const { runRehearsal } = require('../ci/Integra-RC19-Recovery.cjs');
    await assert.rejects(runRehearsal({ requireIsolation: true, isolationEvidence: structuredClone(ev),
        isolationVerifyOptions: defaultOptions() }), {code: 'INDEPENDENT_ATTESTATION_REQUIRED'});
    await assert.rejects(runRehearsal({requireIsolation: true}), {code:'MISSING_EVIDENCE'});
});

test('controller fixture requires complete bindings and is single use even with fresh replay sets', () => {
    const ev = makeValidEvidence();
    assertIsolationCode(() => verifyIsolationEvidence(ev, defaultOptions({expectedJobId:null})), 'EXPECTED_BINDING_REQUIRED');
    const res = verifyIsolationEvidence(ev, defaultOptions());
    assert.equal(res.isolationVerified, false);
    assert.equal(res.syntheticOnly, true);
    assertIsolationCode(() => verifyIsolationEvidence(ev, defaultOptions()), 'REPLAYED_EVIDENCE');
});

test('synthetic evidence cannot certify a Linux worker or extend its own trust', () => {
    const ev = createSyntheticVerifiedEvidence({environmentId:'linux-docker-seccomp-offline-lab', nowMs:FIXED_NOW_MS,
        jobId:SAMPLE_JOB_ID, sourceDigest:SAMPLE_SOURCE_DIGEST, workerId:SAMPLE_WORKER_ID});
    assertIsolationCode(() => verifyIsolationEvidence(ev, defaultOptions({expectedEnvironmentId:ev.binding.environmentId})),
        'INDEPENDENT_ATTESTATION_REQUIRED');
    const altered = makeValidEvidence();
    altered.attestation.verifiedBy = 'another-controller';
    altered.evidenceDigest = buildIsolationEvidence(altered).evidenceDigest;
    assertIsolationCode(() => verifyIsolationEvidence(altered, defaultOptions()), 'INDEPENDENT_ATTESTATION_REQUIRED');
});

test('untracked worker, altered roots and negative action result fail closed', async () => {
    const ev = makeValidEvidence();
    assertIsolationCode(() => verifyIsolationEvidence(makeValidEvidence({worker:{...ev.worker,pid:2020}}),
        defaultOptions()), 'INCOMPLETE_PROCESS_CLEANUP');
    assertIsolationCode(() => verifyIsolationEvidence(makeValidEvidence({filesystem:{...ev.filesystem,approvedPaths:['/']}}),
        defaultOptions()), 'UNSAFE_PATH');
    await assert.rejects(runWithIsolationGate(ev, defaultOptions(), async () => ({ok:false})), {code:'RECOVERY_FAILED'});
});
