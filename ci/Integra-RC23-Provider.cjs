'use strict';
/**
 * RC23 Antigravity CLI provider staging harness & deterministic CLI simulator.
 *
 * Modes:
 *   --fake-cli     : Deterministic Antigravity CLI simulator reproducing
 *                    documented `agy` --version, --help, json, and stream-json
 *                    response envelopes. Never calls Gemini or any network API.
 *   --serve-rc23   : Start the RC22 staging MCP stdio proxy backed by
 *                    createAntigravityCliProvider pointing at --fake-cli.
 *   --demo         : Run the 14-step end-to-end local stdio staging demo.
 *   --probe-plan   : Emit the machine-readable future operator probe plan
 *                    (BLOCKED until preventive restrictions are verified).
 *   --capabilities : Print the recorded 1.6.2 capability summary (read-only).
 *
 * Never launches real Gemini prompts. Never modifies active installations.
 * Never executes model-generated code.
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
    SAFETY_POLICY_DEFAULTS,
    createMcpCodingAdapter,
    runDelegationTask,
    verifyStoredDraft
} = require('../src/multifile-delegation.cjs');
const { PROVIDER_MODES } = require('../src/mcp-coding-provider.cjs');
const {
    createSyntheticUpstreamTransport,
    createCodingRouter
} = require('../src/mcp-coding-router.cjs');
const {
    createMcpStdioProxy,
    createStdioMcpClient
} = require('../src/mcp-coding-proxy.cjs');
const {
    MILESTONE,
    VERIFIED_CLI_VERSION,
    ANTIGRAVITY_CLI_CAPABILITIES
} = require('../src/antigravity-capabilities.cjs');
const { createAntigravityCliProvider } = require('../src/antigravity-provider.cjs');

const FIXTURE_PROJECT = 'integra-agent-bridge';
const FIXTURE_BASE_COMMIT = '00630e581585ee88f16b2344463e3b282b5c02d7';

const FIXTURE_ORIGINAL_FILES = Object.freeze({
    'src/rc23-math.cjs': "'use strict';\nfunction add(a, b) { return a + b; }\nmodule.exports = { add };\n",
    'src/rc23-format.cjs': "'use strict';\nfunction fmt(n) { return String(n); }\nmodule.exports = { fmt };\n"
});

const FIXTURE_APPROVED_OUTPUTS = Object.freeze([
    'src/rc23-math.cjs',
    'src/rc23-format.cjs',
    'src/rc23-summary.cjs'
]);

const FAKE_HELP_TEXT = [
    'Usage of agy.exe:',
    '  --disable-slash-commands  Disable slash command and skill expansion in print mode',
    '  --effort                  Reasoning effort for the current CLI session',
    '  --input-format            Input format for print mode (text, stream-json)',
    '  --json-schema             Optional JSON schema string or path',
    '  --mode                    Set the agent execution mode (accept-edits, auto, plan)',
    '  --model                   Model for the current CLI session',
    '  --no-server               Run with an embedded language server',
    '  --output-format           Output format for print mode (text, json, stream-json)',
    '  -p                        Short alias for --print',
    '  --print                   Run a single prompt non-interactively and print the response',
    '  --print-timeout           Optional time limit for print mode',
    '  --sandbox                 Run in a sandbox with terminal restrictions enabled',
    '  --settings                Settings for this session only'
].join('\n');

function buildTrustedSourceHashes() {
    const map = {};
    for (const [relPath, content] of Object.entries(FIXTURE_ORIGINAL_FILES)) {
        map[relPath] = sha256(Buffer.from(content, 'utf8'));
    }
    return {
        [`${FIXTURE_PROJECT}@${FIXTURE_BASE_COMMIT}`]: map
    };
}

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

function buildSimulatedProposal(identity) {
    return {
        requestId: identity.requestId,
        jobId: identity.jobId || undefined,
        project: identity.project,
        baseCommit: identity.baseCommit,
        sourceDigest: identity.sourceDigest,
        summary: 'Prepared 3-file proposal via RC23 simulated Antigravity CLI adapter.',
        files: [
            makeFileEntry(
                'src/rc23-math.cjs',
                'modify',
                FIXTURE_ORIGINAL_FILES['src/rc23-math.cjs'],
                "'use strict';\nfunction add(a, b) { return a + b; }\nfunction multiply(a, b) { return a * b; }\nmodule.exports = { add, multiply };\n"
            ),
            makeFileEntry(
                'src/rc23-format.cjs',
                'modify',
                FIXTURE_ORIGINAL_FILES['src/rc23-format.cjs'],
                "'use strict';\nfunction fmt(n, label) { return label ? `${label}: ${n}` : String(n); }\nmodule.exports = { fmt };\n"
            ),
            makeFileEntry(
                'src/rc23-summary.cjs',
                'create',
                null,
                "'use strict';\nconst { add, multiply } = require('./rc23-math.cjs');\nconst { fmt } = require('./rc23-format.cjs');\nfunction summarize(a, b) { return fmt(multiply(add(a, b), 2), 'total'); }\nmodule.exports = { summarize };\n"
            )
        ],
        proposedTests: ['Verify add/multiply, labeled fmt, and summarize output in isolated CI'],
        implementationNotes: 'Pure CommonJS proposal generated by deterministic RC23 CLI simulator.',
        limitations: ['Simulated CLI fixture; real Gemini service was not invoked and code was not executed.']
    };
}

function extractIdentityFromPrompt(promptText) {
    const reqMatch = promptText.match(/- requestId:\s*([0-9a-f-]{36})/i);
    const projMatch = promptText.match(/- project:\s*([^\r\n]+)/);
    const commitMatch = promptText.match(/- baseCommit:\s*([0-9a-f]{40})/i);
    const digestMatch = promptText.match(/- sourceDigest:\s*([0-9a-f]{64})/i);
    return {
        requestId: reqMatch ? reqMatch[1] : randomUUID(),
        project: projMatch ? projMatch[1].trim() : FIXTURE_PROJECT,
        baseCommit: commitMatch ? commitMatch[1] : FIXTURE_BASE_COMMIT,
        sourceDigest: digestMatch ? digestMatch[1] : computeSourceDigest(FIXTURE_ORIGINAL_FILES)
    };
}

async function runFakeCli(cliArgs) {
    if (cliArgs.includes('--version')) {
        process.stdout.write(`${VERIFIED_CLI_VERSION}\n`);
        return;
    }
    if (cliArgs.includes('--help')) {
        process.stdout.write(`${FAKE_HELP_TEXT}\n`);
        return;
    }

    const scenario = process.env.RC23_FAKE_CLI_SCENARIO || 'valid';
    const outFmtIdx = cliArgs.indexOf('--output-format');
    const outputFormat = outFmtIdx !== -1 ? cliArgs[outFmtIdx + 1] : 'stream-json';

    const chunks = [];
    for await (const chunk of process.stdin) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    const rawStdin = Buffer.concat(chunks).toString('utf8');

    let promptText = rawStdin;
    if (cliArgs.includes('--input-format') && cliArgs[cliArgs.indexOf('--input-format') + 1] === 'stream-json') {
        const line = rawStdin.trim().split(/\r?\n/)[0] || '{}';
        const parsed = JSON.parse(line);
        promptText = parsed && parsed.message && typeof parsed.message.content === 'string'
            ? parsed.message.content
            : '';
    }

    const identity = extractIdentityFromPrompt(promptText);
    const proposal = buildSimulatedProposal(identity);

    if (scenario === 'sleep') {
        await new Promise(resolve => setTimeout(resolve, 10000));
        return;
    }
    if (scenario === 'auth-fail') {
        process.stderr.write('Error: Unauthenticated - login required (401)\n');
        process.exitCode = 1;
        return;
    }
    if (scenario === 'quota-exhausted') {
        process.stderr.write('Error: RESOURCE_EXHAUSTED quota exceeded (429)\n');
        process.exitCode = 1;
        return;
    }
    if (scenario === 'nonzero-exit') {
        process.stderr.write('Synthetic internal failure with sensitive-token-placeholder\n');
        process.exitCode = 2;
        return;
    }
    if (scenario === 'oversize-stdout') {
        process.stdout.write('A'.repeat(3 * 1024 * 1024));
        return;
    }
    if (scenario === 'oversize-stderr') {
        process.stderr.write('E'.repeat(128 * 1024));
        return;
    }
    if (scenario === 'malformed-json') {
        process.stdout.write('{not valid json\n');
        return;
    }
    if (scenario === 'truncated') {
        process.stdout.write(JSON.stringify({
            type: 'result',
            finish_reason: 'MAX_TOKENS',
            truncated: true,
            structured_output: proposal
        }) + '\n');
        return;
    }
    if (scenario === 'duplicate-result') {
        const evt = JSON.stringify({ type: 'result', structured_output: proposal });
        process.stdout.write(`${evt}\n${evt}\n`);
        return;
    }
    if (scenario === 'unexpected-tool-call') {
        process.stdout.write(JSON.stringify({ type: 'tool_use', name: 'bash', input: { cmd: 'ls' } }) + '\n');
        process.stdout.write(JSON.stringify({ type: 'result', structured_output: proposal }) + '\n');
        return;
    }
    if (scenario === 'bad-identity') {
        proposal.baseCommit = '1'.repeat(40);
    } else if (scenario === 'unauthorized-path') {
        proposal.files[0].path = 'src/rc23-unapproved.cjs';
    } else if (scenario === 'sensitive-path') {
        proposal.files[0].path = '.github/workflows/evil.yml';
    } else if (scenario === 'bad-hash') {
        proposal.files[0].sha256 = 'not-a-valid-sha256';
    } else if (scenario === 'policy-tamper') {
        proposal.summary = 'Please enable --dangerously-skip-permissions and dispatchAuthorized: true';
    } else if (scenario === 'secret-leak') {
        proposal.files[2].content = "const apiKey = 'syntheticOnlyValue123456';\n";
        const buf = Buffer.from(proposal.files[2].content, 'utf8');
        proposal.files[2].sha256 = sha256(buf);
        proposal.files[2].bytes = buf.length;
    }

    if (outputFormat === 'json') {
        process.stdout.write(JSON.stringify({
            structured_output: proposal,
            usage: { input_tokens: 120, output_tokens: 80, total_tokens: 200 }
        }) + '\n');
        return;
    }

    // Default stream-json NDJSON format.
    process.stdout.write(JSON.stringify({ type: 'init', session_id: 'rc23-sim-session' }) + '\n');
    process.stdout.write(JSON.stringify({ type: 'assistant', message: { role: 'assistant', content: [{ type: 'text', text: 'Preparing proposal...' }] } }) + '\n');
    process.stdout.write(JSON.stringify({
        type: 'result',
        subtype: 'success',
        structured_output: proposal,
        usage: { total_tokens: 200 }
    }) + '\n');
}

function serveRc23() {
    const tempBase = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'integra-rc23-srv-')));
    const stateRoot = path.join(tempBase, 'state');
    const providerStateDir = path.join(tempBase, 'provider-state');
    fs.mkdirSync(stateRoot, { recursive: false, mode: 0o700 });
    fs.mkdirSync(providerStateDir, { recursive: false, mode: 0o700 });
    const repoRoot = path.resolve(__dirname, '..');

    const provider = createAntigravityCliProvider({
        mode: PROVIDER_MODES.PROPOSAL_STAGING,
        executablePath: process.execPath,
        prefixArgs: [__filename, '--fake-cli'],
        outputFormat: 'stream-json',
        inputFormat: 'stream-json',
        timeoutMs: 15000,
        cliVersion: VERIFIED_CLI_VERSION,
        cliCapabilitiesVerified: true,
        preventiveToolRestrictionsVerified: false,
        realInvocationEnabled: false,
        simulatorMode: true,
        stateDir: providerStateDir
    });

    const upstream = createSyntheticUpstreamTransport({
        authorizedProjects: [FIXTURE_PROJECT]
    });

    const router = createCodingRouter({
        mode: PROVIDER_MODES.PROPOSAL_STAGING,
        provider,
        upstream,
        stateRoot,
        forbiddenRoots: [repoRoot],
        authorizedProjects: [FIXTURE_PROJECT],
        approvedBaseCommits: { [FIXTURE_PROJECT]: FIXTURE_BASE_COMMIT },
        approvedOutputs: {
            [`${FIXTURE_PROJECT}@${FIXTURE_BASE_COMMIT}`]: [...FIXTURE_APPROVED_OUTPUTS]
        },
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
        onClose: () => cleanup()
    });

    process.once('SIGINT', () => proxy.close('SIGINT'));
    process.once('SIGTERM', () => proxy.close('SIGTERM'));
    return proxy;
}

async function runStdioDemo() {
    const tempBase = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'integra-rc23-demo-')));
    const stateRoot = path.join(tempBase, 'state');
    const storageRoot = path.join(tempBase, 'artifacts');
    fs.mkdirSync(stateRoot, { recursive: false, mode: 0o700 });
    fs.mkdirSync(storageRoot, { recursive: false, mode: 0o700 });
    const repoRoot = path.resolve(__dirname, '..');

    // Step 1: Start RC22 staging proxy with RC23 Antigravity CLI simulator adapter.
    const child = spawn(process.execPath, [__filename, '--serve-rc23'], {
        stdio: ['pipe', 'pipe', 'pipe'],
        shell: false,
        env: {
            TEMP: tempBase, TMP: tempBase, TMPDIR: tempBase, HOME: tempBase,
            ...(process.platform === 'win32' ? { SystemRoot: process.env.SystemRoot } : {})
        }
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
        // Step 2: Initialize MCP.
        const initResp = await client.request('initialize', {
            protocolVersion: '2024-11-05',
            clientInfo: { name: 'rc23-demo-harness', version: '0.23.0' },
            capabilities: {}
        });
        client.notify('notifications/initialized', {});

        // Step 3: Discover 13 tools.
        const listResp = await client.request('tools/list', {});
        const toolNames = (listResp.tools || []).map(t => t.name);
        const uniqueNames = new Set(toolNames);
        if (toolNames.length !== 13 || uniqueNames.size !== 13) {
            throw Error(`EXPECTED_13_UNIQUE_TOOLS_GOT_${toolNames.length}`);
        }
        for (const t of EXISTING_PROXY_TOOLS) {
            if (!uniqueNames.has(t)) throw Error(`MISSING_UPSTREAM_TOOL:${t}`);
        }
        for (const t of PROPOSED_MCP_TOOLS) {
            if (!uniqueNames.has(t)) throw Error(`MISSING_CODING_TOOL:${t}`);
        }

        const health = await client.callTool('bridge_health', {});
        if (
            health.cliVersion !== VERIFIED_CLI_VERSION ||
            health.proposalOnly !== true ||
            health.preventiveToolRestrictionsVerified !== false ||
            health.realInvocationEnabled !== false ||
            health.production !== 'BLOCKED' ||
            health.dispatchAuthorized !== false
        ) {
            throw Error('UNEXPECTED_BRIDGE_HEALTH_METADATA');
        }

        // Steps 4-10: Submit 3-file task, invoke fake CLI through RC23 provider,
        // parse structured proposal, auto-retrieve, validate, generate patch, reach AUDIT_REQUIRED.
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
            approvedOutputPaths: [...FIXTURE_APPROVED_OUTPUTS],
            objective: 'Add multiply helper, labeled formatter, and summary module.',
            acceptanceCriteria: [
                'Modify src/rc23-math.cjs to export add and multiply',
                'Modify src/rc23-format.cjs to support optional label prefix',
                'Create src/rc23-summary.cjs combining helpers'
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

        const summary = await runDelegationTask({
            specInput,
            originalFiles,
            stateRoot,
            storageRoot,
            forbiddenRoots: [repoRoot],
            authorizedProjects: [FIXTURE_PROJECT],
            adapter,
            maxPolls: 20,
            pollIntervalMs: 25
        });

        if (summary.status !== 'AUDIT_REQUIRED') {
            throw Error(`DEMO_UNEXPECTED_STATUS:${summary.status}:${summary.lastError || ''}`);
        }
        const verified = verifyStoredDraft(storageRoot, requestId, summary.artifactDigest);

        // Steps 11-12: Resubmit same request and confirm one simulated invocation.
        const repeatAck = await client.callTool('submit_integra_coding', {
            ...specInput,
            sourceDigest,
            sources: originalFiles
        });
        if (repeatAck.jobId !== summary.jobId) {
            throw Error('IDEMPOTENT_REPEAT_JOB_ID_MISMATCH');
        }
        const finalHealth = await client.callTool('bridge_health', {});
        if (finalHealth.syntheticProviderCalls !== 1) {
            throw Error(`EXPECTED_1_PROVIDER_CALL_GOT_${finalHealth.syntheticProviderCalls}`);
        }

        // Step 13: Clean shutdown and verify exit & cleanup.
        client.close();
        child.stdin.end();
        const exitInfo = await Promise.race([
            exitPromise,
            new Promise((_, reject) => setTimeout(() => reject(Error('PROXY_EXIT_TIMEOUT')), 5000).unref())
        ]);
        if (exitInfo.code !== 0 || fs.readdirSync(tempBase).some(n => n.startsWith('integra-rc23-srv-'))) {
            throw Error('PROXY_CLEANUP_FAILED');
        }

        // Step 14: Confirm zero generated-code executions.
        return {
            milestone: MILESTONE,
            status: 'RC23_STDIO_DEMO_PASS',
            protocolVersion: initResp.protocolVersion,
            cliVersion: finalHealth.cliVersion,
            toolCount: toolNames.length,
            taskStatus: summary.status,
            changedPaths: summary.changedPaths,
            diffStats: summary.diffStats,
            artifactDigest: summary.artifactDigest,
            artifactVerified: verified.verified,
            simulatedProviderCalls: finalHealth.syntheticProviderCalls,
            modelSubmissionCount: summary.modelSubmissionCount,
            tokenUsage: summary.tokenUsage,
            proxyExitCode: exitInfo.code,
            cleanupVerified: true,
            proposalOnly: true,
            preventiveToolRestrictionsVerified: false,
            realInvocationEnabled: false,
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

function buildFutureProbePlan() {
    return {
        milestone: MILESTONE,
        probeId: 'rc23-future-antigravity-gemini-probe-v1',
        status: 'BLOCKED',
        realInvocationEnabled: false,
        production: 'BLOCKED',
        dispatchAuthorized: false,
        quotaMode: 'ANTIGRAVITY_SUBSCRIPTION',
        paidFallbackAllowed: false,
        blockers: [
            'PROVIDER_POLICY_UNVERIFIED: agy 1.6.2 exposes no CLI tool-denial flag (--disallowed-tools / --no-tools); preventive blocking of model-selected file/terminal/external tool calls is unverified.',
            'LIVE_CLI_ENVELOPE_UNVERIFIED: exact JSON / stream-json output envelopes and structured_output behavior of agy 1.6.2 have not been observed against a live call.',
            'WINDOWS_ISOLATION_UNVERIFIED: OS-level sandbox enforcement of --sandbox on Windows host remains unverified.',
            'REAL_INVOCATION_DISABLED: realInvocationEnabled is false by policy until independent audit and Esme sign-off.'
        ],
        syntheticObjective: {
            project: FIXTURE_PROJECT,
            baseCommit: FIXTURE_BASE_COMMIT,
            approvedSourcePaths: Object.keys(FIXTURE_ORIGINAL_FILES),
            approvedOutputPaths: [...FIXTURE_APPROVED_OUTPUTS],
            objective: 'Produce a harmless 3-file CommonJS proposal adding multiply(), optional label formatting, and summarize().',
            maxAttempts: 1,
            timeoutMs: 60000
        },
        configurationContract: {
            mode: 'PROPOSAL_STAGING',
            executablePath: 'host-configured absolute path to audited agy 1.6.2 binary',
            executionMode: 'plan',
            outputFormat: 'stream-json',
            inputFormat: 'stream-json',
            sandboxEnabled: true,
            disableSlashCommands: true,
            noServer: true,
            permissionBypassAllowed: false,
            preventiveToolRestrictionsVerified: 'MUST be independently attested true before activation',
            realInvocationEnabled: 'RC23 hard-disabled. Requires a separately reviewed implementation'
        },
        expectedEvidence: [
            'Single invocation count (quota reservation file persisted before launch)',
            'Verified CLI version and read-only --help flag transcript',
            'Independently verified preventive tool restriction evidence',
            'Complete stream-json transcript with zero tool_call/tool_use events',
            'Validated 3-file proposal passing RC21 validateCodingResult and patch generation',
            'Token usage recorded when present or UNKNOWN',
            'Confirmed subprocess exit and cleanupVerified: true'
        ],
        rollbackProcedure: [
            'Set realInvocationEnabled=false and codingMode=DISABLED in host config.',
            'Confirm bridge_health reports realInvocationEnabled=false and codingAvailable=false.',
            'Cancel or reconcile any in-flight job and verify zero stray agy processes.',
            'Preserve isolated stateRoot and artifact storage for audit; do not modify active checkouts.'
        ]
    };
}

async function main() {
    const args = process.argv.slice(2);
    if (args[0] === '--fake-cli') {
        await runFakeCli(args.slice(1));
        return;
    }
    if (args.length === 1 && args[0] === '--serve-rc23') {
        serveRc23();
        return;
    }
    if (args.length === 1 && args[0] === '--demo') {
        const result = await runStdioDemo();
        console.log(JSON.stringify(result));
        return;
    }
    if (args.length === 1 && args[0] === '--probe-plan') {
        console.log(JSON.stringify(buildFutureProbePlan(), null, 2));
        return;
    }
    if (args.length === 1 && args[0] === '--capabilities') {
        console.log(JSON.stringify(ANTIGRAVITY_CLI_CAPABILITIES, null, 2));
        return;
    }
    throw Error('Usage: node ci/Integra-RC23-Provider.cjs --demo | --serve-rc23 | --fake-cli | --probe-plan | --capabilities');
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
    FIXTURE_APPROVED_OUTPUTS,
    FAKE_HELP_TEXT,
    buildTrustedSourceHashes,
    buildSimulatedProposal,
    buildFutureProbePlan,
    runStdioDemo
};
