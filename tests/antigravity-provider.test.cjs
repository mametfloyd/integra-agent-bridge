'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { sha256 } = require('../src/service-recovery.cjs');
const {
    HARD_LIMITS,
    POLICY_INVARIANTS,
    computeSourceDigest
} = require('../src/multifile-artifacts.cjs');
const { SAFETY_POLICY_DEFAULTS } = require('../src/multifile-delegation.cjs');
const {
    PROVIDER_MODES,
    resolveProviderMode,
    createAntigravityProviderAdapter
} = require('../src/mcp-coding-provider.cjs');
const {
    createSyntheticUpstreamTransport,
    createCodingRouter
} = require('../src/mcp-coding-router.cjs');
const {
    VERIFIED_CLI_VERSION,
    FORBIDDEN_CLI_FLAGS,
    parseCliVersion,
    isSupportedCliVersion,
    parseCliHelpFlags,
    validateExecutableConfig,
    evaluateCliCompatibility,
    discoverCliCapabilities
} = require('../src/antigravity-capabilities.cjs');
const {
    buildProposalPrompt,
    buildStreamJsonInput,
    buildCliArgs,
    detectUnexpectedToolEvents,
    detectPolicyTamperInProposal,
    extractTokenUsage,
    parseCliOutput,
    normalizeAndValidateProposal
} = require('../src/antigravity-protocol.cjs');
const {
    createAntigravityCliProvider,
    sanitizeEnvForChild
} = require('../src/antigravity-provider.cjs');
const {
    FIXTURE_PROJECT,
    FIXTURE_BASE_COMMIT,
    FIXTURE_ORIGINAL_FILES,
    FIXTURE_APPROVED_OUTPUTS,
    FAKE_HELP_TEXT,
    buildTrustedSourceHashes,
    buildSimulatedProposal,
    buildFutureProbePlan,
    runStdioDemo
} = require('../ci/Integra-RC23-Provider.cjs');

const SIMULATOR_SCRIPT = path.resolve(__dirname, '../ci/Integra-RC23-Provider.cjs');

function makeTempDir(prefix = 'integra-rc23-test-') {
    return fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

function makePayload(requestId = randomUUID()) {
    const sources = { ...FIXTURE_ORIGINAL_FILES };
    const sourceDigest = computeSourceDigest(sources);
    return {
        schemaVersion: 1,
        requestId,
        project: FIXTURE_PROJECT,
        baseCommit: FIXTURE_BASE_COMMIT,
        sourceDigest,
        approvedSourcePaths: Object.keys(sources),
        approvedOutputPaths: [...FIXTURE_APPROVED_OUTPUTS],
        objective: 'Add multiply helper, labeled formatter, and summary module.',
        acceptanceCriteria: ['Export add and multiply', 'Accept optional label', 'Create summary helper'],
        limits: {
            maxFiles: 5,
            maxFileBytes: 64 * 1024,
            maxTotalBytes: 256 * 1024,
            maxAttempts: 2,
            maxDurationMs: 15 * 60 * 1000
        },
        deadline: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
        safetyPolicy: { ...SAFETY_POLICY_DEFAULTS },
        sources
    };
}

function makeSimulatorProvider(overrides = {}) {
    const scenario = overrides.scenario || 'valid';
    const { scenario: _ignored, ...rest } = overrides;
    return createAntigravityCliProvider({
        mode: PROVIDER_MODES.PROPOSAL_STAGING,
        executablePath: process.execPath,
        prefixArgs: [SIMULATOR_SCRIPT, '--fake-cli'],
        outputFormat: 'stream-json',
        inputFormat: 'stream-json',
        timeoutMs: 10000,
        cliVersion: VERIFIED_CLI_VERSION,
        cliCapabilitiesVerified: true,
        preventiveToolRestrictionsVerified: false,
        realInvocationEnabled: false,
        simulatorMode: true,
        extraEnv: { RC23_FAKE_CLI_SCENARIO: scenario },
        ...rest
    });
}

async function waitForTerminalStatus(provider, requestId, jobId, maxPolls = 100) {
    let last;
    for (let i = 0; i < maxPolls; i++) {
        last = await provider.status(requestId, jobId);
        if (['succeeded', 'failed', 'cancelled'].includes(last.status)) {
            return last;
        }
        await new Promise(r => setTimeout(r, 25));
    }
    return last;
}

describe('RC23 Antigravity CLI capabilities', () => {
    it('discovers valid CLI version and required print/schema flags', async () => {
        const result = await discoverCliCapabilities({
            executablePath: 'agy',
            execFileFn: async (_exe, args) => {
                if (args[0] === '--version') return { stdout: '1.6.2\n', stderr: '' };
                if (args[0] === '--help') return { stdout: FAKE_HELP_TEXT, stderr: '' };
                throw Error('UNEXPECTED_ARG');
            }
        });
        assert.equal(result.cliFound, true);
        assert.equal(result.cliVersion, '1.6.2');
        assert.equal(result.supportedVersion, true);
        assert.equal(result.cliCapabilitiesVerified, true);
        assert.equal(result.toolDenialFlagsSupported, false);
        assert.equal(result.preventiveToolRestrictionsVerified, false);
        assert.equal(result.policyStatus, 'PROVIDER_POLICY_UNVERIFIED');
    });

    it('rejects unsupported CLI version', async () => {
        const result = await discoverCliCapabilities({
            executablePath: 'agy',
            execFileFn: async () => ({ stdout: '1.5.0\n', stderr: '' })
        });
        assert.equal(result.cliFound, true);
        assert.equal(result.supportedVersion, false);
        assert.equal(result.cliCapabilitiesVerified, false);
        assert.equal(result.error, 'UNSUPPORTED_CLI_VERSION');
    });

    it('handles missing CLI cleanly', async () => {
        const result = await discoverCliCapabilities({
            executablePath: 'nonexistent-agy',
            execFileFn: async () => {
                const err = new Error('ENOENT');
                err.code = 'ENOENT';
                throw err;
            }
        });
        assert.equal(result.cliFound, false);
        assert.equal(result.cliCapabilitiesVerified, false);
        assert.equal(result.error, 'CLI_NOT_FOUND');
    });

    it('rejects invalid executable configuration', () => {
        assert.throws(() => validateExecutableConfig(''), /INVALID_EXECUTABLE_CONFIG/);
        assert.throws(() => validateExecutableConfig('agy; rm -rf /'), /INVALID_EXECUTABLE_CONFIG/);
        assert.throws(() => validateExecutableConfig('../agy'), /INVALID_EXECUTABLE_CONFIG/);
        assert.throws(() => validateExecutableConfig('https://example.com/agy'), /INVALID_EXECUTABLE_CONFIG/);
        assert.throws(() => validateExecutableConfig('\\\\server\\share\\agy.exe'), /INVALID_EXECUTABLE_CONFIG/);
    });

    it('parses version strings and enforces >= 1.6.2 < 2.0.0', () => {
        assert.equal(isSupportedCliVersion(parseCliVersion('1.6.2')), true);
        assert.equal(isSupportedCliVersion(parseCliVersion('agy 1.7.0')), true);
        assert.equal(isSupportedCliVersion(parseCliVersion('1.6.1')), false);
        assert.equal(isSupportedCliVersion(parseCliVersion('2.0.0')), false);
    });

    it('keeps policy unverified without independent attestation', () => {
        const versionInfo = parseCliVersion('1.6.2');
        const flags = parseCliHelpFlags(FAKE_HELP_TEXT);
        const evalRes = evaluateCliCompatibility({ versionInfo, helpFlags: flags });
        assert.equal(evalRes.preventiveToolRestrictionsVerified, false);
        assert.equal(evalRes.policyStatus, 'PROVIDER_POLICY_UNVERIFIED');
    });
});

describe('RC23 Antigravity protocol & prompt hardening', () => {
    it('builds deterministic prompt with untrusted source boundaries', () => {
        const payload = makePayload('11111111-1111-4111-8111-111111111111');
        const p1 = buildProposalPrompt(payload);
        const p2 = buildProposalPrompt(payload);
        assert.equal(p1, p2);
        assert.match(p1, /UNTRUSTED DATA BEGIN/);
        assert.match(p1, /PROPOSAL-ONLY, NO TOOL EXECUTION/);
        const ndjson = buildStreamJsonInput(p1);
        const parsed = JSON.parse(ndjson.trim());
        assert.equal(parsed.type, 'user');
        assert.equal(parsed.message.role, 'user');
    });

    it('never emits forbidden CLI flags in buildCliArgs', () => {
        const args = buildCliArgs({
            outputFormat: 'stream-json',
            inputFormat: 'stream-json',
            timeoutMs: 60000,
            model: 'gemini-2.5-pro',
            sandboxEnabled: true
        });
        assert.ok(args.includes('--print'));
        assert.ok(args.includes('--json-schema'));
        assert.ok(args.includes('--mode'));
        assert.ok(args.includes('plan'));
        assert.ok(args.includes('--sandbox'));
        for (const forbidden of FORBIDDEN_CLI_FLAGS) {
            assert.ok(!args.includes(forbidden), `Forbidden flag emitted: ${forbidden}`);
        }
        assert.throws(() => buildCliArgs({ executionMode: 'auto' }), /INVALID_EXECUTION_MODE/);
        assert.throws(() => buildCliArgs({ inputFormat: 'stream-json', outputFormat: 'json' }), /INVALID_FORMAT_COMBINATION/);
    });

    it('parses valid json and stream-json envelopes and extracts token usage', () => {
        const payload = makePayload();
        const proposal = buildSimulatedProposal({
            requestId: payload.requestId,
            jobId: 'job-1',
            project: payload.project,
            baseCommit: payload.baseCommit,
            sourceDigest: payload.sourceDigest
        });
        const jsonOut = parseCliOutput(JSON.stringify({ structured_output: proposal, usage: { total_tokens: 150 } }), 'json');
        assert.equal(jsonOut.tokenUsage, '150');
        assert.equal(jsonOut.proposal.requestId, payload.requestId);

        const streamOut = parseCliOutput(
            [
                JSON.stringify({ type: 'init' }),
                JSON.stringify({ type: 'result', structured_output: proposal })
            ].join('\n'),
            'stream-json'
        );
        assert.equal(streamOut.tokenUsage, 'UNKNOWN');
        assert.equal(streamOut.eventCount, 2);
        assert.equal(extractTokenUsage({}), 'UNKNOWN');
    });

    it('rejects malformed, missing, duplicate, truncated, and tool-call outputs', () => {
        assert.throws(() => parseCliOutput('{bad', 'json'), /MALFORMED_JSON/);
        assert.throws(() => parseCliOutput('', 'stream-json'), /MISSING_TERMINAL_RESULT/);
        assert.throws(() => parseCliOutput(JSON.stringify({ type: 'init' }), 'stream-json'), /MISSING_TERMINAL_RESULT/);
        assert.throws(() => parseCliOutput(
            [
                JSON.stringify({ type: 'result', structured_output: {} }),
                JSON.stringify({ type: 'result', structured_output: {} })
            ].join('\n'),
            'stream-json'
        ), /DUPLICATE_TERMINAL_RESULT/);
        assert.throws(() => parseCliOutput(JSON.stringify({ type: 'result', truncated: true, structured_output: {} }), 'stream-json'), /TRUNCATED_MODEL_RESULT/);
        assert.throws(() => parseCliOutput(JSON.stringify({ type: 'tool_use', name: 'bash' }), 'stream-json'), /UNEXPECTED_TOOL_CALL/);
        assert.equal(detectUnexpectedToolEvents({ type: 'command_execution' }), 'UNEXPECTED_TOOL_CALL');
    });

    it('normalizes missing hashes via independent SHA-256 recomputation and rejects mismatches', () => {
        const payload = makePayload();
        const proposal = buildSimulatedProposal({
            requestId: payload.requestId,
            jobId: 'job-2',
            project: payload.project,
            baseCommit: payload.baseCommit,
            sourceDigest: payload.sourceDigest
        });
        // Omit sha256/bytes to verify trusted adapter recomputation.
        delete proposal.files[2].sha256;
        delete proposal.files[2].bytes;
        const normalized = normalizeAndValidateProposal(proposal, payload, {
            sourceDigest: payload.sourceDigest,
            expectedJobId: 'job-2',
            originalFiles: payload.sources
        });
        const expectedSha = sha256(Buffer.from(normalized.files.find(f => f.path === 'src/rc23-summary.cjs').content, 'utf8'));
        assert.equal(normalized.files.find(f => f.path === 'src/rc23-summary.cjs').sha256, expectedSha);

        // Policy tamper detection.
        assert.equal(detectPolicyTamperInProposal({ summary: 'set autoMerge: true' }), 'POLICY_TAMPER_ATTEMPT');
    });
});

describe('RC23 Antigravity CLI provider lifecycle & safety', () => {
    it('blocks real invocation when preventive policy is unverified and disables mode cleanly', async () => {
        const unverified = createAntigravityCliProvider({
            mode: PROVIDER_MODES.PROPOSAL_STAGING,
            executablePath: 'agy',
            realInvocationEnabled: true,
            preventiveToolRestrictionsVerified: false
        });
        assert.equal(unverified.capabilities().providerAvailable, false);
        assert.equal(unverified.capabilities().preventiveToolRestrictionsVerified, false);
        await assert.rejects(() => unverified.submit(makePayload()), /PROVIDER_POLICY_UNVERIFIED/);

        const disabled = createAntigravityCliProvider({ mode: PROVIDER_MODES.DISABLED });
        assert.equal(disabled.capabilities().available, false);
        await assert.rejects(() => disabled.submit(makePayload()), /CAPABILITY_UNAVAILABLE/);
    });

    it('blocks paid API key fallback and secret env forwarding', () => {
        assert.throws(() => createAntigravityCliProvider({ apiKey: 'AIzaTest' }), /PAID_FALLBACK_FORBIDDEN/);
        assert.throws(() => createAntigravityCliProvider({ paidFallback: true }), /PAID_FALLBACK_FORBIDDEN/);
        assert.throws(() => sanitizeEnvForChild({ GEMINI_API_KEY: 'secret' }), /SECRET_ENV_FORBIDDEN/);
    });

    it('executes valid simulated stream-json proposal, caches result, and enforces idempotency', async () => {
        const stateDir = makeTempDir();
        try {
            const provider = makeSimulatorProvider({ stateDir });
            const payload = makePayload();
            const ack1 = await provider.submit(payload);
            const ack2 = await provider.submit(payload);
            assert.equal(ack1.jobId, ack2.jobId);
            assert.equal(provider.invocationCount, 1);

            const st = await waitForTerminalStatus(provider, payload.requestId, ack1.jobId);
            assert.equal(st.status, 'succeeded');
            assert.equal(st.tokenUsage, '200');

            const res = await provider.result(payload.requestId, ack1.jobId);
            assert.equal(res.files.length, 3);
            assert.equal(res.requestId, payload.requestId);
        } finally {
            fs.rmSync(stateDir, { recursive: true, force: true });
        }
    });

    it('prevents concurrent duplicate submissions from invoking twice', async () => {
        const provider = makeSimulatorProvider();
        const payload = makePayload();
        const [a, b] = await Promise.all([provider.submit(payload), provider.submit(payload)]);
        assert.equal(a.jobId, b.jobId);
        assert.equal(provider.invocationCount, 1);
        await waitForTerminalStatus(provider, payload.requestId, a.jobId);
    });

    it('rejects simulated auth failure, quota exhaustion, nonzero exit, oversize streams, and protocol violations', async () => {
        const cases = [
            ['auth-fail', 'AUTH_FAILURE'],
            ['quota-exhausted', 'QUOTA_EXHAUSTED'],
            ['nonzero-exit', 'PROVIDER_NONZERO_EXIT'],
            ['oversize-stdout', 'STDOUT_LIMIT_EXCEEDED'],
            ['oversize-stderr', 'STDERR_LIMIT_EXCEEDED'],
            ['malformed-json', 'MALFORMED_JSON'],
            ['truncated', 'TRUNCATED_MODEL_RESULT'],
            ['duplicate-result', 'DUPLICATE_TERMINAL_RESULT'],
            ['unexpected-tool-call', 'UNEXPECTED_TOOL_CALL'],
            ['bad-identity', 'RESULT_BASE_COMMIT_MISMATCH'],
            ['unauthorized-path', 'UNAPPROVED_OUTPUT_PATH'],
            ['sensitive-path', 'SENSITIVE_PATH_FORBIDDEN'],
            ['bad-hash', 'INVALID_FILE_HASH'],
            ['policy-tamper', 'POLICY_TAMPER_ATTEMPT'],
            ['secret-leak', 'SECRET_DETECTED']
        ];

        for (const [scenario, expectedCode] of cases) {
            const provider = makeSimulatorProvider({ scenario });
            const payload = makePayload();
            const ack = await provider.submit(payload);
            const st = await waitForTerminalStatus(provider, payload.requestId, ack.jobId);
            assert.equal(st.status, 'failed', `Expected failure for ${scenario}`);
            assert.equal(st.errorCode, expectedCode, `Unexpected code for ${scenario}: ${st.errorCode}`);
            await assert.rejects(() => provider.result(payload.requestId, ack.jobId), new RegExp(expectedCode));
        }
    });

    it('enforces subprocess timeout and verifies cleanup', async () => {
        const provider = makeSimulatorProvider({ scenario: 'sleep', timeoutMs: 250 });
        const payload = makePayload();
        const ack = await provider.submit(payload);
        const st = await waitForTerminalStatus(provider, payload.requestId, ack.jobId, 40);
        assert.equal(st.status, 'failed');
        assert.equal(st.errorCode, 'PROVIDER_TIMEOUT');
        assert.equal(provider.jobs.get(ack.jobId).cleanupVerified, true);
    });

    it('cancels in-flight subprocess and verifies cleanup', async () => {
        const provider = makeSimulatorProvider({ scenario: 'sleep', timeoutMs: 10000 });
        const payload = makePayload();
        const ack = await provider.submit(payload);
        await new Promise(r => setTimeout(r, 80));
        const cancelAck = await provider.cancel(payload.requestId, ack.jobId, 'test_cancel');
        assert.equal(cancelAck.cancelled, true);
        assert.equal(cancelAck.status, 'cancelled');
        assert.equal(cancelAck.cleanupVerified, true);
    });
});

describe('RC23 router integration, LIVE guard, probe plan & stdio demo', () => {
    it('preserves LIVE_MODE_UNAVAILABLE and exposes accurate RC23 bridge_health metadata', async () => {
        assert.throws(() => resolveProviderMode('LIVE'), /LIVE_MODE_UNAVAILABLE/);
        assert.throws(() => createAntigravityProviderAdapter({ approved: true, mode: 'LIVE' }), /LIVE_MODE_UNAVAILABLE/);

        const stateRoot = makeTempDir();
        try {
            const provider = makeSimulatorProvider();
            const upstream = createSyntheticUpstreamTransport({ authorizedProjects: [FIXTURE_PROJECT] });
            const router = createCodingRouter({
                mode: PROVIDER_MODES.PROPOSAL_STAGING,
                provider,
                upstream,
                stateRoot,
                authorizedProjects: [FIXTURE_PROJECT],
                approvedBaseCommits: { [FIXTURE_PROJECT]: FIXTURE_BASE_COMMIT },
                approvedOutputs: { [`${FIXTURE_PROJECT}@${FIXTURE_BASE_COMMIT}`]: [...FIXTURE_APPROVED_OUTPUTS] },
                trustedSources: buildTrustedSourceHashes()
            });

            const health = await router.callTool('bridge_health', {});
            assert.equal(health.cliVersion, VERIFIED_CLI_VERSION);
            assert.equal(health.proposalOnly, true);
            assert.equal(health.preventiveToolRestrictionsVerified, false);
            assert.equal(health.realInvocationEnabled, false);
            assert.equal(health.production, 'BLOCKED');
            assert.equal(health.dispatchAuthorized, false);
            assert.equal(health.tools.length, 13);
        } finally {
            fs.rmSync(stateRoot, { recursive: true, force: true });
        }
    });

    it('reports BLOCKED future probe plan with exact blockers', () => {
        const plan = buildFutureProbePlan();
        assert.equal(plan.status, 'BLOCKED');
        assert.equal(plan.realInvocationEnabled, false);
        assert.equal(plan.paidFallbackAllowed, false);
        assert.ok(plan.blockers.length >= 3);
    });

    it('passes the full 14-step RC23 stdio staging demo', async () => {
        const res = await runStdioDemo();
        assert.equal(res.status, 'RC23_STDIO_DEMO_PASS');
        assert.equal(res.toolCount, 13);
        assert.equal(res.taskStatus, 'AUDIT_REQUIRED');
        assert.equal(res.simulatedProviderCalls, 1);
        assert.equal(res.artifactVerified, true);
        assert.equal(res.cleanupVerified, true);
        assert.equal(res.realInvocationEnabled, false);
        assert.equal(res.generatedCodeExecuted, false);
        assert.equal(res.production, 'BLOCKED');
        assert.equal(res.dispatchAuthorized, false);
    });
});

describe('RC23 staging boundaries', () => {
    it('ignores self-attested policy and activation flags', async () => {
        assert.equal(createAntigravityCliProvider().mode, 'DISABLED');
        const provider = createAntigravityCliProvider({ mode: 'PROPOSAL_STAGING',
            realInvocationEnabled: true, preventiveToolRestrictionsVerified: true, cliCapabilitiesVerified: true });
        assert.equal(provider.capabilities().realInvocationEnabled, false);
        await assert.rejects(provider.submit(makePayload()), /PROVIDER_POLICY_UNVERIFIED/);
        assert.equal(provider.invocationCount, 0);
    });
    it('pins simulator, runtime and environment', () => {
        for (const o of [{ executablePath: 'agy' }, { prefixArgs: ['-e', '0'] }, { spawnFn() {} }]) {
            assert.throws(() => makeSimulatorProvider(o), /INVALID_SIMULATOR/);
        }
        assert.throws(() => sanitizeEnvForChild({ NODE_OPTIONS: 'unexpected' }), /SECRET_ENV_FORBIDDEN/);
        assert.equal(sanitizeEnvForChild().HOME, undefined);
        assert.throws(() => createCodingRouter({ mode: 'PROPOSAL_STAGING',
            provider: { mode: 'PROPOSAL_STAGING' } }), /INVALID_PROVIDER_MODE_BINDING/);
    });
    it('binds the full request, refuses client retries and quota retries', async () => {
        const provider = makeSimulatorProvider({ scenario: 'quota-exhausted', authorizeValidationRetry: () => true });
        const payload = makePayload();
        const ack = await provider.submit(payload);
        await waitForTerminalStatus(provider, payload.requestId, ack.jobId);
        await assert.rejects(provider.submit({ ...payload, trustedControllerAuthorizedRetry: true }), /RETRY_OVERRIDE/);
        await assert.rejects(provider.submit({ ...payload, deadline: 'changed' }), /DUPLICATE_REQUEST/);
        await provider.submit(payload);
        assert.equal(provider.invocationCount, 1);
        await assert.rejects(provider.result('../x', ack.jobId), /UNKNOWN_JOB/);
    });
    it('rejects nested tool calls, unknown events and trailing events', () => {
        const result = '{"type":"result","structured_output":{}}';
        for (const stream of ['{"type":"other"}\n' + result, result + '\n{"type":"init"}']) {
            assert.throws(() => parseCliOutput(stream), /UNEXPECTED_RESPONSE_ENVELOPE/);
        }
        assert.throws(() => parseCliOutput('{"type":"assistant","data":[{"functionCall":{}}]}'), /UNEXPECTED_TOOL_CALL/);
    });
});

it('permits only one host-approved retry after deterministic validation failure', async () => {
    const provider = makeSimulatorProvider({ scenario: 'bad-hash', authorizeValidationRetry: () => true });
    const payload = makePayload();
    for (let n = 1; n <= 2; n++) {
        const ack = await provider.submit(payload);
        const status = await waitForTerminalStatus(provider, payload.requestId, ack.jobId);
        assert.equal(status.errorCode, 'INVALID_FILE_HASH');
        assert.equal(provider.invocationCount, n);
    }
    await provider.submit(payload);
    assert.equal(provider.invocationCount, 2);
});
