'use strict';
/**
 * RC20 execution isolation verifier, Windows non-destructive diagnostic,
 * and RC19 synthetic recovery rehearsal integration CLI.
 *
 * Operates strictly on synthetic fixtures or explicit evidence JSON files.
 * Never modifies firewall, registry, ACLs, services, scheduled tasks,
 * credentials, or active bridge processes. Never requests elevation.
 */
const path = require('node:path');
const {
    MILESTONE,
    ISOLATION_POLICY_INVARIANTS,
    createSyntheticVerifiedEvidence,
    loadEvidenceFile,
    buildWindowsDiagnostic,
    runWithIsolationGate
} = require('../src/execution-isolation.cjs');
const { sha256 } = require('../src/service-recovery.cjs');
const { runRehearsal } = require('./Integra-RC19-Recovery.cjs');

async function runIsolatedRehearsal() {
    const jobId = 'rc20-synthetic-rehearsal';
    const sourceDigest = sha256(Buffer.from('rc20-synthetic-source-fixture', 'utf8'));
    const workerId = 'worker-synthetic-01';
    const environmentId = 'synthetic-test-harness';
    const evidence = createSyntheticVerifiedEvidence({
        jobId,
        sourceDigest,
        workerId,
        environmentId
    });
    const seenEvidenceIds = new Set();
    const seenNonces = new Set();

    const gated = await runWithIsolationGate(
        evidence,
        {
            expectedJobId: jobId,
            expectedSourceDigest: sourceDigest,
            expectedWorkerId: workerId,
            expectedEnvironmentId: environmentId,
            seenEvidenceIds,
            seenNonces
        },
        async () => runRehearsal()
    );

    if (!gated.action || gated.action.status !== 'RC19_REHEARSAL_PASS' || gated.action.fixtureTools !== 9) {
        throw Error('ISOLATED_REHEARSAL_FAILED');
    }

    return {
        milestone: MILESTONE,
        status: 'RC20_SYNTHETIC_REHEARSAL_PASS',
        syntheticOnly: true,
        isolationVerified: false,
        realServiceRecoveryVerified: false,
        isolationStatus: gated.isolation.status,
        rc19Status: gated.action.status,
        fixtureTools: gated.action.fixtureTools,
        rollbackVerified: gated.action.rollbackVerified,
        ...ISOLATION_POLICY_INVARIANTS
    };
}

function parseVerifyArgs(args) {
    const file = path.resolve(args[0]);
    const options = {};
    for (let i = 1; i < args.length; i += 2) {
        const flag = args[i];
        const value = args[i + 1];
        if (!value) throw Error('MISSING_FLAG_VALUE');
        if (flag === '--expected-job-id') options.expectedJobId = value;
        else if (flag === '--expected-source-digest') options.expectedSourceDigest = value;
        else if (flag === '--expected-worker-id') options.expectedWorkerId = value;
        else if (flag === '--expected-environment-id') options.expectedEnvironmentId = value;
        else throw Error('UNKNOWN_FLAG');
    }
    return { file, options };
}

async function main() {
    const args = process.argv.slice(2);
    if (args.length === 1 && args[0] === '--diagnose-windows') {
        const diag = buildWindowsDiagnostic({
            platform: process.platform,
            hasVerifiedIsolation: false,
            loopbackState: 'UNKNOWN',
            elevated: null
        });
        console.log(JSON.stringify(diag));
        return;
    }
    if (args.length === 1 && args[0] === '--rehearsal') {
        const result = await runIsolatedRehearsal();
        console.log(JSON.stringify(result));
        return;
    }
    if (args.length >= 2 && args[0] === '--verify-evidence') {
        const { file, options } = parseVerifyArgs(args.slice(1));
        const result = loadEvidenceFile(file, options);
        console.log(JSON.stringify(result));
        return;
    }
    throw Error(
        'Usage: node ci/Integra-RC20-Isolation.cjs --diagnose-windows | --rehearsal | ' +
        '--verify-evidence <path> [--expected-job-id ID] [--expected-source-digest HEX] ' +
        '[--expected-worker-id ID] [--expected-environment-id ID]'
    );
}

if (require.main === module) {
    main().catch(err => {
        console.error(JSON.stringify({
            milestone: MILESTONE,
            status: 'BLOCKED',
            error: err.code || err.message,
            ...ISOLATION_POLICY_INVARIANTS
        }));
        process.exitCode = 1;
    });
}

module.exports = {
    createSyntheticVerifiedEvidence,
    runIsolatedRehearsal
};
