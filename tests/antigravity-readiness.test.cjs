'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { sha256 } = require('../src/service-recovery.cjs');
const { buildIsolationEvidence } = require('../src/execution-isolation.cjs');
const {
    READINESS_POLICY_INVARIANTS,
    ReadinessError,
    computeProviderPolicyDigest,
    buildReadinessEvidence,
    classifyReadinessEnvironment,
    verifyProviderReadinessEvidence,
    loadReadinessEvidenceFile,
    createSyntheticReadinessEvidence,
    evaluateProviderReadiness,
    evaluateShortestPathToProposalGeneration,
    buildMinimalRealProbeProtocol
} = require('../src/antigravity-readiness.cjs');
const { runRehearsal } = require('../ci/Integra-RC24-Readiness.cjs');

const NOW = Date.parse('2026-12-23T04:00:00.000Z');
const EXEC_HASH = sha256(Buffer.from('rc24-synthetic-agy-1.6.2-binary', 'utf8'));
const SOURCE_DIGEST = sha256(Buffer.from('rc24-synthetic-source-fixture', 'utf8'));

function makeFixture(overrides = {}) {
    return createSyntheticReadinessEvidence({
        jobId: 'rc24-test-job',
        executablePath: 'agy',
        executableSha256: EXEC_HASH,
        cliVersion: '1.6.2',
        sourceDigest: SOURCE_DIGEST,
        workerId: 'worker-synthetic-01',
        environmentId: 'synthetic-test-harness',
        nowMs: NOW,
        ttlMs: 120000,
        ...overrides
    });
}

function makeExpected(evidence, overrides = {}) {
    return {
        expectedJobId: evidence.binding.jobId,
        expectedExecutablePath: evidence.binding.executablePath,
        expectedNonce: evidence.nonce,
        expectedExecutableSha256: evidence.binding.executableSha256,
        expectedCliVersion: evidence.binding.cliVersion,
        expectedSourceDigest: evidence.binding.sourceDigest,
        expectedPolicyDigest: evidence.binding.policyDigest,
        expectedWorkerId: evidence.binding.workerId,
        expectedEnvironmentId: evidence.binding.environmentId,
        nowMs: NOW + 1000,
        seenEvidenceIds: new Set(),
        seenNonces: new Set(),
        ...overrides
    };
}

function assertRejectsCode(fn, expectedCode) {
    assert.throws(fn, err => {
        assert.ok(err && err.code === expectedCode, `Expected error code ${expectedCode}, got ${err && err.code}`);
        return true;
    });
}

test('positive: fresh synthetic readiness evidence passes with synthetic-only boundaries', () => {
    const evidence = makeFixture();
    const result = verifyProviderReadinessEvidence(evidence, makeExpected(evidence));

    assert.equal(result.status, 'SYNTHETIC_READINESS_PASS');
    assert.equal(result.syntheticOnly, true);
    assert.equal(result.isolationVerified, false);
    assert.equal(result.windowsIsolationVerified, false);
    assert.equal(result.preventiveToolRestrictionsVerified, false);
    assert.equal(result.realInvocationAuthorized, false);
    assert.equal(result.realInvocationEnabled, false);
    assert.equal(result.production, 'BLOCKED');
    assert.equal(result.dispatchAuthorized, false);
    assert.equal(result.liveAgent, false);
    assert.equal(result.paidFallbackAllowed, false);
    assert.equal(result.isolationStatus, 'SYNTHETIC_POLICY_PASS');
});

test('negative: missing and malformed evidence are rejected', () => {
    const sample = makeFixture();
    const expected = makeExpected(sample);
    assertRejectsCode(() => verifyProviderReadinessEvidence(null, expected), 'MISSING_EVIDENCE');
    assertRejectsCode(() => verifyProviderReadinessEvidence(undefined, expected), 'MISSING_EVIDENCE');
    assertRejectsCode(() => verifyProviderReadinessEvidence('bad', expected), 'MALFORMED_EVIDENCE');
    assertRejectsCode(() => verifyProviderReadinessEvidence([], expected), 'MALFORMED_EVIDENCE');
    assertRejectsCode(() => verifyProviderReadinessEvidence({ extra: true }, expected), 'MALFORMED_EVIDENCE');
});

test('negative: unsafe JSON keys (__proto__) are rejected', () => {
    const sample = makeFixture();
    const malicious = JSON.parse(`{"__proto__": {"polluted": true}}`);
    assertRejectsCode(() => verifyProviderReadinessEvidence(malicious, makeExpected(sample)), 'UNSAFE_JSON_KEY');
});

test('negative: forged evidence with valid schema and recomputed digest fails closed', () => {
    const sample = makeFixture();
    const forged = buildReadinessEvidence(structuredClone(sample));
    assertRejectsCode(
        () => verifyProviderReadinessEvidence(forged, makeExpected(sample)),
        'INDEPENDENT_ATTESTATION_REQUIRED'
    );
});

test('negative: external evidence JSON file always fails closed with INDEPENDENT_ATTESTATION_REQUIRED', () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'integra-rc24-test-'));
    try {
        const sample = makeFixture();
        const filePath = path.join(tempDir, 'evidence.json');
        fs.writeFileSync(filePath, JSON.stringify(sample, null, 2), 'utf8');
        assertRejectsCode(
            () => loadReadinessEvidenceFile(filePath, makeExpected(sample)),
            'INDEPENDENT_ATTESTATION_REQUIRED'
        );
    } finally {
        fs.rmSync(tempDir, { recursive: true, force: true });
    }
});

test('negative: replay of same object, evidenceId, or nonce is rejected', () => {
    const evidence = makeFixture();
    const expected = makeExpected(evidence);
    verifyProviderReadinessEvidence(evidence, expected);
    assertRejectsCode(() => verifyProviderReadinessEvidence(evidence, expected), 'REPLAYED_EVIDENCE');

    const second = makeFixture();
    assertRejectsCode(
        () => verifyProviderReadinessEvidence(second, makeExpected(second, {
            seenEvidenceIds: new Set([second.evidenceId])
        })),
        'REPLAYED_EVIDENCE'
    );
    assertRejectsCode(
        () => verifyProviderReadinessEvidence(second, makeExpected(second, {
            seenNonces: new Set([second.nonce])
        })),
        'REPLAYED_EVIDENCE'
    );
});

test('negative: stale, future, and excessive-TTL evidence are rejected', () => {
    const evidence = makeFixture();
    assertRejectsCode(
        () => verifyProviderReadinessEvidence(evidence, makeExpected(evidence, { nowMs: NOW + 120001 })),
        'STALE_EVIDENCE'
    );
    assertRejectsCode(
        () => verifyProviderReadinessEvidence(evidence, makeExpected(evidence, { nowMs: NOW - 31000 })),
        'FUTURE_EVIDENCE'
    );
    const longTtl = makeFixture({ ttlMs: 10 * 60 * 1000 });
    assertRejectsCode(
        () => verifyProviderReadinessEvidence(longTtl, makeExpected(longTtl)),
        'INVALID_TIME_POLICY'
    );
});

test('negative: client, model, and worker self-attestation sources are rejected', () => {
    const sources = [
        'client-self-attestation',
        'model-self-attestation',
        'worker-self-report',
        'provider-self-report',
        'mcp-request-flag',
        'help-output-only'
    ];
    for (const source of sources) {
        const sample = makeFixture();
        const cloned = structuredClone(sample);
        cloned.attestation.source = source;
        const tampered = buildReadinessEvidence(cloned);
        assertRejectsCode(
            () => verifyProviderReadinessEvidence(tampered, makeExpected(sample)),
            'CLIENT_SELF_ATTESTATION_REJECTED'
        );
    }

    const sample2 = makeFixture();
    const cloned2 = structuredClone(sample2);
    cloned2.attestation.selfReportedOnly = true;
    const tampered2 = buildReadinessEvidence(cloned2);
    assertRejectsCode(
        () => verifyProviderReadinessEvidence(tampered2, makeExpected(sample2)),
        'CLIENT_SELF_ATTESTATION_REJECTED'
    );
});

test('negative: changed executable hash and changed/unsupported CLI version are rejected', () => {
    const evidence = makeFixture();
    const otherHash = sha256(Buffer.from('different-binary', 'utf8'));
    assertRejectsCode(
        () => verifyProviderReadinessEvidence(evidence, makeExpected(evidence, {
            expectedExecutableSha256: otherHash
        })),
        'EXECUTABLE_HASH_MISMATCH'
    );
    assertRejectsCode(
        () => verifyProviderReadinessEvidence(evidence, makeExpected(evidence, {
            expectedCliVersion: '1.6.3'
        })),
        'CLI_VERSION_MISMATCH'
    );

    const oldCli = makeFixture({ cliVersion: '1.5.0' });
    assertRejectsCode(
        () => verifyProviderReadinessEvidence(oldCli, makeExpected(oldCli)),
        'UNSUPPORTED_CLI_VERSION'
    );
});

test('negative: changed source digest and changed worker identity are rejected', () => {
    const evidence = makeFixture();
    const otherSource = sha256(Buffer.from('modified-source', 'utf8'));
    assertRejectsCode(
        () => verifyProviderReadinessEvidence(evidence, makeExpected(evidence, {
            expectedSourceDigest: otherSource
        })),
        'SOURCE_DIGEST_MISMATCH'
    );
    assertRejectsCode(
        () => verifyProviderReadinessEvidence(evidence, makeExpected(evidence, {
            expectedWorkerId: 'worker-other-99'
        })),
        'WORKER_IDENTITY_MISMATCH'
    );
});

test('negative: changed environment and blocked Windows/worktree environments are rejected', () => {
    const evidence = makeFixture();
    assertRejectsCode(
        () => verifyProviderReadinessEvidence(evidence, makeExpected(evidence, {
            expectedEnvironmentId: 'windows-host-unisolated'
        })),
        'ENVIRONMENT_IDENTITY_MISMATCH'
    );

    const winFixture = makeFixture({ environmentId: 'windows-host-unisolated' });
    assertRejectsCode(
        () => verifyProviderReadinessEvidence(winFixture, makeExpected(winFixture)),
        'UNSUPPORTED_ENVIRONMENT'
    );

    const worktreeFixture = makeFixture({ environmentId: 'git-worktree-only' });
    assertRejectsCode(
        () => verifyProviderReadinessEvidence(worktreeFixture, makeExpected(worktreeFixture)),
        'UNSUPPORTED_ENVIRONMENT'
    );
});

test('negative: changed policy, policy digest mismatch, and policy invariant overrides are rejected', () => {
    const evidence = makeFixture();
    const otherPolicyDigest = sha256(Buffer.from('other-policy', 'utf8'));
    assertRejectsCode(
        () => verifyProviderReadinessEvidence(evidence, makeExpected(evidence, {
            expectedPolicyDigest: otherPolicyDigest
        })),
        'POLICY_DIGEST_MISMATCH'
    );

    // Tampered policy field with recomputed evidenceDigest (but mismatched policyDigest).
    const cloned = structuredClone(evidence);
    cloned.providerPolicy.sandboxEnabled = false;
    const tamperedDigest = buildReadinessEvidence(cloned);
    assertRejectsCode(
        () => verifyProviderReadinessEvidence(tamperedDigest, makeExpected(evidence)),
        'POLICY_DIGEST_MISMATCH'
    );

    // Tampered policy field with recomputed policyDigest and binding.policyDigest.
    const cloned2 = structuredClone(evidence);
    cloned2.providerPolicy.executionMode = 'auto';
    cloned2.providerPolicy.policyDigest = computeProviderPolicyDigest(cloned2.providerPolicy);
    cloned2.binding.policyDigest = cloned2.providerPolicy.policyDigest;
    const tamperedPolicy = buildReadinessEvidence(cloned2);
    assertRejectsCode(
        () => verifyProviderReadinessEvidence(tamperedPolicy, makeExpected(tamperedPolicy)),
        'PROVIDER_POLICY_VIOLATION'
    );

    // Policy invariant override attempts.
    for (const override of [
        { realInvocationEnabled: true },
        { dispatchAuthorized: true },
        { production: 'READY' },
        { liveAgent: true }
    ]) {
        const cloned3 = structuredClone(evidence);
        Object.assign(cloned3.policyInvariants, override);
        const tamperedInv = buildReadinessEvidence(cloned3);
        assertRejectsCode(
            () => verifyProviderReadinessEvidence(tamperedInv, makeExpected(evidence)),
            'POLICY_OVERRIDE_FORBIDDEN'
        );
    }
});

test('negative: paid API fallback attempts are rejected', () => {
    const evidence = makeFixture();
    const cloned = structuredClone(evidence);
    cloned.providerPolicy.paidFallbackAllowed = true;
    cloned.providerPolicy.policyDigest = computeProviderPolicyDigest(cloned.providerPolicy);
    cloned.binding.policyDigest = cloned.providerPolicy.policyDigest;
    const paid = buildReadinessEvidence(cloned);
    assertRejectsCode(
        () => verifyProviderReadinessEvidence(paid, makeExpected(paid)),
        'PAID_FALLBACK_FORBIDDEN'
    );

    const cloned2 = structuredClone(evidence);
    cloned2.providerPolicy.quotaMode = 'PAID_API';
    cloned2.providerPolicy.policyDigest = computeProviderPolicyDigest(cloned2.providerPolicy);
    cloned2.binding.policyDigest = cloned2.providerPolicy.policyDigest;
    const badQuota = buildReadinessEvidence(cloned2);
    assertRejectsCode(
        () => verifyProviderReadinessEvidence(badQuota, makeExpected(badQuota)),
        'PAID_FALLBACK_FORBIDDEN'
    );
});

test('negative: missing expected bindings fail closed', () => {
    const evidence = makeFixture();
    assertRejectsCode(
        () => verifyProviderReadinessEvidence(evidence, makeExpected(evidence, { expectedExecutableSha256: null })),
        'EXPECTED_BINDING_REQUIRED'
    );
    assertRejectsCode(
        () => verifyProviderReadinessEvidence(evidence, makeExpected(evidence, { expectedPolicyDigest: null })),
        'EXPECTED_BINDING_REQUIRED'
    );
});

test('negative: nested RC20 isolation evidence tampering is rejected', () => {
    const evidence = makeFixture();
    const cloned = structuredClone(evidence);
    cloned.isolationEvidence.network.workerSocketAttempt = 'REFUSED_ONLY';
    cloned.isolationEvidence.network.workerSocketErrno = null;
    cloned.isolationEvidence = buildIsolationEvidence(cloned.isolationEvidence);
    const badNet = buildReadinessEvidence(cloned);
    assertRejectsCode(
        () => verifyProviderReadinessEvidence(badNet, makeExpected(evidence)),
        'INDEPENDENT_ATTESTATION_REQUIRED'
    );
});

test('negative: realInvocation and requireWindowsIsolation always fail closed in RC24', () => {
    const evidence = makeFixture();
    assertRejectsCode(
        () => verifyProviderReadinessEvidence(evidence, makeExpected(evidence, { realInvocation: true })),
        'REAL_INVOCATION_DISABLED'
    );
    assertRejectsCode(
        () => verifyProviderReadinessEvidence(evidence, makeExpected(evidence, { requireWindowsIsolation: true })),
        'WINDOWS_ISOLATION_UNVERIFIED'
    );
});

test('environment classification distinguishes synthetic verification from Windows isolation', () => {
    const synthetic = classifyReadinessEnvironment({ environmentId: 'synthetic-test-harness' });
    assert.equal(synthetic.environmentClass, 'SYNTHETIC_ONLY');
    assert.equal(synthetic.syntheticOnly, true);
    assert.equal(synthetic.windowsIsolationVerified, false);

    const winHost = classifyReadinessEnvironment({
        platform: 'win32',
        environmentId: 'windows-host-unisolated',
        hasIndependentWindowsAttestation: true
    });
    assert.equal(winHost.environmentClass, 'BLOCKED_OR_UNVERIFIED');
    assert.equal(winHost.windowsIsolationVerified, false);
    assert.equal(winHost.realInvocationPermitted, false);

    const winOther = classifyReadinessEnvironment({
        platform: 'win32',
        environmentId: 'custom-windows-sandbox',
        hasIndependentWindowsAttestation: true
    });
    assert.equal(winOther.environmentClass, 'WINDOWS_ISOLATION_UNVERIFIED');
    assert.equal(winOther.windowsIsolationVerified, false);
});

test('controller readiness view, shortest path, probe protocol, and CLI rehearsal preserve invariants', () => {
    const view = evaluateProviderReadiness({ platform: 'win32' });
    assert.equal(view.status, 'BLOCKED');
    assert.equal(view.windowsIsolationVerified, false);
    assert.equal(view.realInvocationAuthorized, false);
    assert.equal(view.realInvocationEnabled, false);
    assert.equal(view.paidFallbackAllowed, false);

    const shortest = evaluateShortestPathToProposalGeneration();
    assert.equal(shortest.status, 'BLOCKED');
    assert.equal(shortest.paidFallbackAllowed, false);
    assert.equal(shortest.quotaMode, 'ANTIGRAVITY_SUBSCRIPTION');
    assert.ok(shortest.shortestSupportedPath.length >= 4);

    const probe = buildMinimalRealProbeProtocol();
    assert.equal(probe.status, 'BLOCKED');
    assert.equal(probe.realInvocationEnabled, false);
    assert.equal(probe.paidFallbackAllowed, false);
    assert.equal(probe.hardLimits.maxAttempts, 1);
    assert.equal(probe.invocationContract.permissionBypassAllowed, false);
    assert.equal(probe.invocationContract.shell, false);

    const rehearsal = runRehearsal();
    assert.equal(rehearsal.status, 'RC24_SYNTHETIC_READINESS_REHEARSAL_PASS');
    assert.equal(rehearsal.syntheticOnly, true);
    assert.equal(rehearsal.isolationVerified, false);
    assert.equal(rehearsal.windowsIsolationVerified, false);
    assert.equal(rehearsal.replayRejected, true);
    for (const [k, v] of Object.entries(READINESS_POLICY_INVARIANTS)) {
        assert.equal(rehearsal[k], v);
    }
    assert.ok(ReadinessError);
});


test('rejects changed executable path or controller nonce', () => {
    const evidence = makeFixture();
    assertRejectsCode(() => verifyProviderReadinessEvidence(evidence, makeExpected(evidence, {
        expectedExecutablePath: 'another-agy'
    })), 'EXECUTABLE_PATH_MISMATCH');
    assertRejectsCode(() => verifyProviderReadinessEvidence(evidence, makeExpected(evidence, {
        expectedNonce: 'f'.repeat(32)
    })), 'NONCE_MISMATCH');
});

test('outer envelope forgery does not consume a genuine nested fixture', () => {
    const evidence = makeFixture();
    const expected = makeExpected(evidence);
    assertRejectsCode(() => verifyProviderReadinessEvidence({ ...evidence }, expected),
        'INDEPENDENT_ATTESTATION_REQUIRED');
    assert.equal(expected.seenNonces.size, 0);
    assert.equal(expected.seenEvidenceIds.size, 0);
    assert.equal(verifyProviderReadinessEvidence(evidence, expected).status, 'SYNTHETIC_READINESS_PASS');
});

test('does not read arbitrary external file paths or report synthetic quota as actual', () => {
    assertRejectsCode(() => loadReadinessEvidenceFile('not-an-existing-evidence-file.json'),
        'INDEPENDENT_ATTESTATION_REQUIRED');
    const fixture = makeFixture({ quotaMode: 'ANTIGRAVITY_SUBSCRIPTION' });
    assertRejectsCode(() => verifyProviderReadinessEvidence(fixture, makeExpected(fixture)),
        'SYNTHETIC_QUOTA_MODE_REQUIRED');
    const genuine = makeFixture();
    const result = verifyProviderReadinessEvidence(genuine, makeExpected(genuine));
    assert.equal(result.syntheticNetworkVerdict, 'VERIFIED_SOCKET_DENIAL');
    assert.equal(result.realBoundaries.network, 'UNKNOWN');
    assert.equal(result.realBoundaries.externalMcp, 'UNKNOWN');
    assert.equal(result.realBoundaries.credentialAccess, 'NOT_TESTED');
    assert.equal(Object.hasOwn(result.binding, 'executablePath'), false);
});
