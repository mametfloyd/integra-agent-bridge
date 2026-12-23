'use strict';
/**
 * RC24 controller-side Antigravity provider readiness CLI.
 *
 * Non-destructive, offline-only. Never invokes agy or Gemini, never reads
 * credentials or private files, and never modifies system state.
 */
const { randomBytes } = require('node:crypto');
const {
    MILESTONE,
    READINESS_POLICY_INVARIANTS,
    createSyntheticReadinessEvidence,
    verifyProviderReadinessEvidence,
    loadReadinessEvidenceFile,
    evaluateProviderReadiness,
    evaluateShortestPathToProposalGeneration,
    buildMinimalRealProbeProtocol
} = require('../src/antigravity-readiness.cjs');
const { sha256 } = require('../src/service-recovery.cjs');

function runRehearsal() {
    const jobId = 'rc24-synthetic-readiness';
    const executableSha256 = sha256(Buffer.from('rc24-synthetic-agy-1.6.2-binary', 'utf8'));
    const cliVersion = '1.6.2';
    const sourceDigest = sha256(Buffer.from('rc24-synthetic-source-fixture', 'utf8'));
    const workerId = 'worker-synthetic-01';
    const environmentId = 'synthetic-test-harness';

    const nonce = randomBytes(16).toString('hex');
    const evidence = createSyntheticReadinessEvidence({
        jobId,
        executableSha256,
        cliVersion,
        sourceDigest,
        workerId,
        environmentId,
        nonce
    });
    const expected = {
        expectedJobId: jobId,
        expectedExecutablePath: 'agy',
        expectedNonce: nonce,
        expectedExecutableSha256: executableSha256,
        expectedCliVersion: cliVersion,
        expectedSourceDigest: sourceDigest,
        expectedPolicyDigest: evidence.binding.policyDigest,
        expectedWorkerId: workerId,
        expectedEnvironmentId: environmentId,
        seenEvidenceIds: new Set(),
        seenNonces: new Set()
    };

    const result = verifyProviderReadinessEvidence(evidence, expected);

    // Confirm one-use replay protection.
    let replayRejected = false;
    try {
        verifyProviderReadinessEvidence(evidence, expected);
    } catch (err) {
        replayRejected = err && err.code === 'REPLAYED_EVIDENCE';
    }
    if (!replayRejected) {
        throw Error('REPLAY_NOT_REJECTED');
    }

    return {
        milestone: MILESTONE,
        status: 'RC24_SYNTHETIC_READINESS_REHEARSAL_PASS',
        readinessStatus: result.status,
        syntheticOnly: result.syntheticOnly,
        isolationVerified: result.isolationVerified,
        windowsIsolationVerified: result.windowsIsolationVerified,
        preventiveToolRestrictionsVerified: result.preventiveToolRestrictionsVerified,
        realInvocationAuthorized: result.realInvocationAuthorized,
        replayRejected: true,
        ...READINESS_POLICY_INVARIANTS
    };
}

function parseVerifyArgs(args) {
    const file = args[0];
    const options = {};
    for (let i = 1; i < args.length; i += 2) {
        const flag = args[i];
        const value = args[i + 1];
        if (!value) throw Error('MISSING_FLAG_VALUE');
        if (flag === '--expected-job-id') options.expectedJobId = value;
        else if (flag === '--expected-executable-sha256') options.expectedExecutableSha256 = value;
        else if (flag === '--expected-cli-version') options.expectedCliVersion = value;
        else if (flag === '--expected-source-digest') options.expectedSourceDigest = value;
        else if (flag === '--expected-policy-digest') options.expectedPolicyDigest = value;
        else if (flag === '--expected-worker-id') options.expectedWorkerId = value;
        else if (flag === '--expected-environment-id') options.expectedEnvironmentId = value;
        else throw Error('UNKNOWN_FLAG');
    }
    return { file, options };
}

function main() {
    const args = process.argv.slice(2);
    if (args.length === 1 && args[0] === '--rehearsal') {
        console.log(JSON.stringify(runRehearsal()));
        return;
    }
    if (args.length === 1 && args[0] === '--diagnose-readiness') {
        console.log(JSON.stringify(evaluateProviderReadiness()));
        return;
    }
    if (args.length === 1 && args[0] === '--probe-protocol') {
        console.log(JSON.stringify(buildMinimalRealProbeProtocol(), null, 2));
        return;
    }
    if (args.length === 1 && args[0] === '--shortest-path') {
        console.log(JSON.stringify(evaluateShortestPathToProposalGeneration(), null, 2));
        return;
    }
    if (args.length >= 2 && args[0] === '--verify-evidence') {
        const { file, options } = parseVerifyArgs(args.slice(1));
        console.log(JSON.stringify(loadReadinessEvidenceFile(file, options)));
        return;
    }
    throw Error(
        'Usage: node ci/Integra-RC24-Readiness.cjs --rehearsal | --diagnose-readiness | ' +
        '--probe-protocol | --shortest-path | --verify-evidence <path> [expected flags...]'
    );
}

if (require.main === module) {
    try {
        main();
    } catch (err) {
        console.error(JSON.stringify({
            milestone: MILESTONE,
            status: 'BLOCKED',
            error: err.code || err.message,
            ...READINESS_POLICY_INVARIANTS
        }));
        process.exitCode = 1;
    }
}

module.exports = {
    runRehearsal
};
