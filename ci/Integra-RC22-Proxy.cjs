'use strict';
/**
 * RC22 MCP proxy staging harness CLI.
 *
 * Modes:
 *   --serve-synthetic : Start the isolated synthetic MCP stdio proxy server
 *                       (9 simulated upstream tools + 4 RC22 coding tools).
 *   --demo            : Run the full 16-step end-to-end local stdio
 *                       integration harness using RC21 createMcpCodingAdapter.
 *   --schemas         : Print tool schemas, modes, limits, and invariants.
 *
 * Operates strictly on synthetic fixtures and isolated OS temp directories.
 * Never accesses live proxies, real credentials, or external CLIs.
 * Never executes model-generated code or modifies active checkouts.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { randomUUID } = require('node:crypto');
const { sha256 } = require('../src/service-recovery.cjs');
const {
    HARD_LIMITS,
    POLICY_INVARIANTS,
    computeSourceDigest
} = require('../src/multifile-artifacts.cjs');
const {
    PROPOSED_MCP_TOOLS,
    EXISTING_PROXY_TOOLS,
    TOOL_SCHEMAS,
    SAFETY_POLICY_DEFAULTS,
    createMcpCodingAdapter,
    runDelegationTask,
    verifyStoredDraft
} = require('../src/multifile-delegation.cjs');
const {
    MILESTONE,
    PROVIDER_MODES,
    createSyntheticProvider
} = require('../src/mcp-coding-provider.cjs');
const {
    createSyntheticUpstreamTransport,
    createCodingRouter
} = require('../src/mcp-coding-router.cjs');
const {
    createMcpStdioProxy,
    createStdioMcpClient
} = require('../src/mcp-coding-proxy.cjs');

const FIXTURE_PROJECT = 'integra-agent-bridge';
const FIXTURE_BASE_COMMIT = '545725be18464146a1785944ec70134998641434';

const FIXTURE_ORIGINAL_FILES = Object.freeze({
    'src/demo-math.cjs': "'use strict';\nfunction add(a, b) { return a + b; }\nmodule.exports = { add };\n",
    'src/demo-format.cjs': "'use strict';\nfunction fmt(n) { return String(n); }\nmodule.exports = { fmt };\n"
});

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

function buildFixtureProposal(job) {
    const proposedFiles = [
        makeFileEntry(
            'src/demo-math.cjs',
            'modify',
            FIXTURE_ORIGINAL_FILES['src/demo-math.cjs'],
            "'use strict';\nfunction add(a, b) { return a + b; }\nfunction multiply(a, b) { return a * b; }\nmodule.exports = { add, multiply };\n"
        ),
        makeFileEntry(
            'src/demo-format.cjs',
            'modify',
            FIXTURE_ORIGINAL_FILES['src/demo-format.cjs'],
            "'use strict';\nfunction fmt(n, label) { return label ? `${label}: ${n}` : String(n); }\nmodule.exports = { fmt };\n"
        ),
        makeFileEntry(
            'src/demo-summary.cjs',
            'create',
            null,
            "'use strict';\nconst { add, multiply } = require('./demo-math.cjs');\nconst { fmt } = require('./demo-format.cjs');\nfunction summarize(a, b) { return fmt(multiply(add(a, b), 2), 'total'); }\nmodule.exports = { summarize };\n"
        )
    ];

    return {
        requestId: job.requestId,
        jobId: job.jobId,
        project: job.project,
        baseCommit: job.baseCommit,
        sourceDigest: job.sourceDigest,
        summary: 'Prepared 3-file bounded draft proposal via RC22 synthetic staging proxy.',
        files: proposedFiles,
        proposedTests: ['Verify add/multiply, labeled fmt, and summarize output in isolated CI'],
        implementationNotes: 'Pure CommonJS stdlib proposal; no external dependencies.',
        limitations: ['Synthetic staging fixture; generated code was not executed.']
    };
}

function buildTrustedSourceHashes() {
    const map = {};
    for (const [relPath, content] of Object.entries(FIXTURE_ORIGINAL_FILES)) {
        map[relPath] = sha256(Buffer.from(content, 'utf8'));
    }
    return {
        [`${FIXTURE_PROJECT}@${FIXTURE_BASE_COMMIT}`]: map
    };
}

function serveSynthetic() {
    const tempBase = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'integra-rc22-srv-')));
    const stateRoot = path.join(tempBase, 'state');
    fs.mkdirSync(stateRoot, { recursive: false, mode: 0o700 });
    const repoRoot = path.resolve(__dirname, '..');

    const provider = createSyntheticProvider({
        readyAtPoll: 2,
        buildResult: job => buildFixtureProposal(job)
    });
    const upstream = createSyntheticUpstreamTransport({
        authorizedProjects: [FIXTURE_PROJECT]
    });
    const router = createCodingRouter({
        mode: PROVIDER_MODES.SYNTHETIC,
        provider,
        upstream,
        stateRoot,
        forbiddenRoots: [repoRoot],
        authorizedProjects: [FIXTURE_PROJECT],
        approvedBaseCommits: { [FIXTURE_PROJECT]: FIXTURE_BASE_COMMIT },
        approvedOutputs: {[`${FIXTURE_PROJECT}@${FIXTURE_BASE_COMMIT}`]:
            ['src/demo-math.cjs','src/demo-format.cjs','src/demo-summary.cjs']},
        trustedSources: buildTrustedSourceHashes()
    });

    const cleanup = () => {
        try {
            fs.rmSync(tempBase, { recursive: true, force: true });
        } catch {
            // Best-effort cleanup.
        }
    };

    const proxy = createMcpStdioProxy({
        router,
        input: process.stdin,
        output: process.stdout,
        diag: process.stderr,
        onClose: () => {
            cleanup();
        }
    });

    process.once('SIGINT', () => { proxy.close('SIGINT'); });
    process.once('SIGTERM', () => { proxy.close('SIGTERM'); });
    return proxy;
}

async function runStdioDemo() {
    const tempBase = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'integra-rc22-demo-')));
    const stateRoot = path.join(tempBase, 'state');
    const storageRoot = path.join(tempBase, 'artifacts');
    fs.mkdirSync(stateRoot, { recursive: false, mode: 0o700 });
    fs.mkdirSync(storageRoot, { recursive: false, mode: 0o700 });
    const repoRoot = path.resolve(__dirname, '..');

    // Step 1: Start the synthetic staging proxy via fixed audited entrypoint.
    const child = spawn(process.execPath, [__filename, '--serve-synthetic'], {
        stdio: ['pipe', 'pipe', 'pipe'],
        env: {
            TEMP: tempBase, TMP: tempBase, TMPDIR: tempBase, HOME: tempBase,
            ...(process.platform === 'win32' ? {SystemRoot: process.env.SystemRoot} : {})
        },
        shell: false
    });

    const client = createStdioMcpClient(child.stdin, child.stdout, { timeoutMs: 10000 });
    child.stderr.resume();
    let exited = false;
    const exitPromise = new Promise(resolve => {
        child.once('exit', (code, signal) => {
            exited = true;
            resolve({ code, signal });
        });
    });

    try {
        // Step 2: MCP initialization handshake.
        const initResp = await client.request('initialize', {
            protocolVersion: '2024-11-05',
            clientInfo: { name: 'rc22-demo-harness', version: '0.22.0' },
            capabilities: {}
        });
        client.notify('notifications/initialized', {});

        // Step 3: List tools and verify 13 unique names.
        const listResp = await client.request('tools/list', {});
        const toolNames = (listResp.tools || []).map(t => t.name);
        const uniqueNames = new Set(toolNames);
        if (toolNames.length !== 13 || uniqueNames.size !== 13) {
            throw Error(`EXPECTED_13_UNIQUE_TOOLS_GOT_${toolNames.length}`);
        }

        // Step 4: Verify preservation of all 9 upstream tools.
        for (const t of EXISTING_PROXY_TOOLS) {
            if (!uniqueNames.has(t)) throw Error(`MISSING_UPSTREAM_TOOL:${t}`);
        }
        for (const t of PROPOSED_MCP_TOOLS) {
            if (!uniqueNames.has(t)) throw Error(`MISSING_CODING_TOOL:${t}`);
        }

        // Step 5: Call bridge_health.
        const health = await client.callTool('bridge_health', {});
        if (health.syntheticOnly !== true || health.codingMode !== 'SYNTHETIC' || health.codingAvailable !== true) {
            throw Error('UNEXPECTED_BRIDGE_HEALTH_METADATA');
        }

        // Step 6: Connect RC21 createMcpCodingAdapter over real stdio transport.
        const adapter = createMcpCodingAdapter(
            (name, args, signal) => client.callTool(name, args, signal),
            { timeoutMs: 10000 }
        );

        const requestId = randomUUID();
        const deadline = new Date(Date.now() + 10 * 60 * 1000).toISOString();
        const originalFiles = { ...FIXTURE_ORIGINAL_FILES };
        const sourceDigest = computeSourceDigest(originalFiles);
        const specInput = {
            schemaVersion: 1,
            requestId,
            project: FIXTURE_PROJECT,
            baseCommit: FIXTURE_BASE_COMMIT,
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

        // Steps 7-13: Submit 3-file task, poll status, retrieve result automatically,
        // validate proposed files, persist isolated draft, generate patch, reach AUDIT_REQUIRED.
        const summary = await runDelegationTask({
            specInput,
            originalFiles,
            stateRoot,
            storageRoot,
            forbiddenRoots: [repoRoot],
            authorizedProjects: [FIXTURE_PROJECT],
            adapter,
            maxPolls: 6,
            pollIntervalMs: 0
        });

        if (summary.status !== 'AUDIT_REQUIRED') {
            throw Error(`DEMO_UNEXPECTED_STATUS:${summary.status}:${summary.lastError || ''}`);
        }
        const verified = verifyStoredDraft(storageRoot, requestId, summary.artifactDigest);

        // Steps 14-15: Repeat the exact same submission and confirm zero additional quota use.
        const repeatAck = await client.callTool('submit_integra_coding', {
            ...specInput,
            sourceDigest,
            sources: originalFiles
        });
        if (repeatAck.jobId !== summary.jobId) {
            throw Error('IDEMPOTENT_REPEAT_JOB_ID_MISMATCH');
        }

        const repeatSummary = await runDelegationTask({
            specInput,
            originalFiles,
            stateRoot,
            storageRoot,
            forbiddenRoots: [repoRoot],
            authorizedProjects: [FIXTURE_PROJECT],
            adapter,
            maxPolls: 6,
            pollIntervalMs: 0
        });
        if (repeatSummary.modelSubmissionCount !== summary.modelSubmissionCount) {
            throw Error('IDEMPOTENT_REPEAT_CONSUMED_QUOTA');
        }

        const finalHealth = await client.callTool('bridge_health', {});
        if (finalHealth.syntheticOnly !== true || finalHealth.syntheticProviderCalls !== 1) {
            throw Error('PROVIDER_CALL_COUNT_MISMATCH');
        }

        // Step 16: Shut down proxy cleanly and verify process exit.
        client.close();
        child.stdin.end();
        const exitInfo = await Promise.race([
            exitPromise,
            new Promise((_, reject) => setTimeout(() => reject(Error('PROXY_EXIT_TIMEOUT')), 5000).unref())
        ]);

        if (exitInfo.code !== 0 || fs.readdirSync(tempBase).some(n => n.startsWith('integra-rc22-srv-'))) {
            throw Error('PROXY_CLEANUP_FAILED');
        }
        return {
            milestone: MILESTONE,
            status: 'RC22_STDIO_DEMO_PASS',
            protocolVersion: initResp.protocolVersion,
            syntheticOnly: true,
            toolCount: toolNames.length,
            upstreamToolsPreserved: EXISTING_PROXY_TOOLS.length,
            codingToolsRegistered: PROPOSED_MCP_TOOLS.length,
            taskStatus: summary.status,
            changedPaths: summary.changedPaths,
            diffStats: summary.diffStats,
            artifactDigest: summary.artifactDigest,
            artifactVerified: verified.verified,
            modelSubmissionCount: summary.modelSubmissionCount,
            repeatModelSubmissionCount: repeatSummary.modelSubmissionCount,
            syntheticProviderCalls: finalHealth.syntheticProviderCalls,
            remainingAttemptBudget: summary.remainingAttemptBudget,
            tokenUsage: summary.tokenUsage,
            reviewRequired: summary.reviewRequired,
            proxyExitCode: exitInfo.code,
            cleanupVerified: true,
            ...POLICY_INVARIANTS
        };
    } finally {
        client.close();
        if (!exited) {
            try { child.kill(); } catch { /* ignore */ }
            await Promise.race([exitPromise, new Promise(r => setTimeout(r, 2000))]);
        }
        fs.rmSync(tempBase, { recursive: true, force: true });
    }
}

async function main() {
    const args = process.argv.slice(2);
    if (args.length === 1 && args[0] === '--serve-synthetic') {
        serveSynthetic();
        return;
    }
    if (args.length === 1 && args[0] === '--demo') {
        const result = await runStdioDemo();
        console.log(JSON.stringify(result));
        return;
    }
    if (args.length === 1 && args[0] === '--schemas') {
        console.log(JSON.stringify({
            milestone: MILESTONE,
            modes: PROVIDER_MODES,
            hardLimits: HARD_LIMITS,
            policyInvariants: POLICY_INVARIANTS,
            existingProxyTools: EXISTING_PROXY_TOOLS,
            proposedCodingTools: PROPOSED_MCP_TOOLS,
            toolSchemas: TOOL_SCHEMAS
        }, null, 2));
        return;
    }
    throw Error('Usage: node ci/Integra-RC22-Proxy.cjs --serve-synthetic | --demo | --schemas');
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
    FIXTURE_PROJECT,
    FIXTURE_BASE_COMMIT,
    FIXTURE_ORIGINAL_FILES,
    buildFixtureProposal,
    buildTrustedSourceHashes,
    runStdioDemo
};
