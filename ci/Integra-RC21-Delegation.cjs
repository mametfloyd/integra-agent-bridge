'use strict';
/**
 * RC21 multi-file coding delegation synthetic demo, schema inspector,
 * and isolated draft verifier CLI.
 *
 * Operates strictly on synthetic fixtures and isolated OS temporary directories.
 * Never writes into the active repository checkout, never executes generated
 * code, and never accesses real credentials or live MCP proxies.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { sha256 } = require('../src/service-recovery.cjs');
const {
    MILESTONE,
    HARD_LIMITS,
    POLICY_INVARIANTS,
    PROPOSED_MCP_TOOLS,
    TOOL_SCHEMAS,
    SAFETY_POLICY_DEFAULTS,
    createMcpCodingAdapter,
    createMockMcpTransport,
    runDelegationTask,
    verifyStoredDraft
} = require('../src/multifile-delegation.cjs');
const { computeSourceDigest } = require('../src/multifile-artifacts.cjs');

function makeFileEntry(relPath, operation, originalContent, proposedContent) {
    const buf = Buffer.from(proposedContent, 'utf8');
    return {
        path: relPath,
        operation,
        originalSha256: operation === 'modify' ? sha256(Buffer.from(originalContent, 'utf8')) : null,
        content: proposedContent,
        sha256: sha256(buf),
        bytes: buf.length
    };
}

async function runSyntheticDemo() {
    const tempBase = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'integra-rc21-demo-')));
    const stateRoot = path.join(tempBase, 'state');
    const storageRoot = path.join(tempBase, 'artifacts');
    fs.mkdirSync(stateRoot, { recursive: false, mode: 0o700 });
    fs.mkdirSync(storageRoot, { recursive: false, mode: 0o700 });

    const repoRoot = path.resolve(__dirname, '..');
    const requestId = randomUUID();
    const project = 'integra-agent-bridge';
    const baseCommit = '1738ae2cb429613a907757db5f94613ff6b95a4c';
    const deadline = new Date(Date.now() + 10 * 60 * 1000).toISOString();

    const originalFiles = {
        'src/demo-math.cjs': "'use strict';\nfunction add(a, b) { return a + b; }\nmodule.exports = { add };\n",
        'src/demo-format.cjs': "'use strict';\nfunction fmt(n) { return String(n); }\nmodule.exports = { fmt };\n"
    };
    const sourceDigest = computeSourceDigest(originalFiles);

    const specInput = {
        schemaVersion: 1,
        requestId,
        project,
        baseCommit,
        approvedSourcePaths: Object.keys(originalFiles),
        approvedOutputPaths: [
            'src/demo-math.cjs',
            'src/demo-format.cjs',
            'src/demo-summary.cjs'
        ],
        objective: 'Add multiply helper, format with label, and create summary helper module.',
        acceptanceCriteria: [
            'Modify src/demo-math.cjs to export add and multiply',
            'Modify src/demo-format.cjs to accept optional label prefix',
            'Create src/demo-summary.cjs combining math and format helpers'
        ],
        limits: {
            maxFiles: 5,
            maxFileBytes: 64 * 1024,
            maxTotalBytes: 256 * 1024,
            maxAttempts: 2,
            maxDurationMs: 15 * 60 * 1000
        },
        deadline,
        safetyPolicy: { ...SAFETY_POLICY_DEFAULTS }
    };

    const proposedFiles = [
        makeFileEntry(
            'src/demo-math.cjs',
            'modify',
            originalFiles['src/demo-math.cjs'],
            "'use strict';\nfunction add(a, b) { return a + b; }\nfunction multiply(a, b) { return a * b; }\nmodule.exports = { add, multiply };\n"
        ),
        makeFileEntry(
            'src/demo-format.cjs',
            'modify',
            originalFiles['src/demo-format.cjs'],
            "'use strict';\nfunction fmt(n, label) { return label ? `${label}: ${n}` : String(n); }\nmodule.exports = { fmt };\n"
        ),
        makeFileEntry(
            'src/demo-summary.cjs',
            'create',
            null,
            "'use strict';\nconst { add, multiply } = require('./demo-math.cjs');\nconst { fmt } = require('./demo-format.cjs');\nfunction summarize(a, b) { return fmt(multiply(add(a, b), 2), 'total'); }\nmodule.exports = { summarize };\n"
        )
    ];

    try {
        const mock = createMockMcpTransport({
            authorizedProjects: [project],
            readyAtPoll: 2,
            buildResult: job => ({
                requestId: job.requestId,
                jobId: job.jobId,
                project,
                baseCommit,
                sourceDigest,
                summary: 'Prepared 3-file bounded draft proposal (2 modified, 1 created).',
                files: proposedFiles,
                proposedTests: ['Verify add/multiply, labeled fmt, and summarize output in isolated CI'],
                implementationNotes: 'Pure CommonJS stdlib proposal; no external dependencies.',
                limitations: ['Untested proposal; generated code was not executed.']
            })
        });
        const adapter = createMcpCodingAdapter(mock.call, { timeoutMs: 5000 });

        const summary = await runDelegationTask({
            specInput,
            originalFiles,
            stateRoot,
            storageRoot,
            forbiddenRoots: [repoRoot],
            authorizedProjects: [project],
            adapter,
            maxPolls: 5,
            pollIntervalMs: 0
        });

        if (summary.status !== 'AUDIT_REQUIRED') {
            throw Error(`DEMO_UNEXPECTED_STATUS:${summary.status}:${summary.lastError || ''}`);
        }
        const verified = verifyStoredDraft(storageRoot, requestId, summary.artifactDigest);

        return {
            milestone: MILESTONE,
            status: 'RC21_SYNTHETIC_DEMO_PASS',
            syntheticOnly: true,
            taskStatus: summary.status,
            changedPaths: summary.changedPaths,
            diffStats: summary.diffStats,
            artifactDigest: summary.artifactDigest,
            artifactVerified: verified.verified,
            modelSubmissionCount: summary.modelSubmissionCount,
            remainingAttemptBudget: summary.remainingAttemptBudget,
            tokenUsage: summary.tokenUsage,
            reviewRequired: summary.reviewRequired,
            checkoutModified: false,
            ...POLICY_INVARIANTS
        };
    } finally {
        fs.rmSync(tempBase, { recursive: true, force: true });
    }
}

async function main() {
    const args = process.argv.slice(2);
    if (args.length === 1 && args[0] === '--demo') {
        const result = await runSyntheticDemo();
        console.log(JSON.stringify(result));
        return;
    }
    if (args.length === 1 && args[0] === '--schemas') {
        console.log(JSON.stringify({
            milestone: MILESTONE,
            hardLimits: HARD_LIMITS,
            policyInvariants: POLICY_INVARIANTS,
            proposedTools: PROPOSED_MCP_TOOLS,
            toolSchemas: TOOL_SCHEMAS
        }, null, 2));
        return;
    }
    if ((args.length === 3 || args.length === 4) && args[0] === '--verify-draft') {
        const result = verifyStoredDraft(args[1], args[2], args[3] || null);
        console.log(JSON.stringify({
            milestone: MILESTONE,
            verified: result.verified,
            requestId: result.requestId,
            artifactDigest: result.artifactDigest,
            ...POLICY_INVARIANTS
        }));
        return;
    }
    throw Error(
        'Usage: node ci/Integra-RC21-Delegation.cjs --demo | --schemas | ' +
        '--verify-draft <storageRoot> <requestId> [expectedArtifactDigest]'
    );
}

if (require.main === module) {
    main().catch(err => {
        console.error(JSON.stringify({
            milestone: MILESTONE,
            status: 'BLOCKED',
            error: err.code || err.message,
            ...POLICY_INVARIANTS
        }));
        process.exitCode = 1;
    });
}

module.exports = {
    runSyntheticDemo
};
