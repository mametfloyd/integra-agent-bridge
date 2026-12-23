'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { PassThrough } = require('node:stream');
const { randomUUID } = require('node:crypto');

const { sha256 } = require('../src/service-recovery.cjs');
const {
    POLICY_INVARIANTS,
    computeSourceDigest,
    verifyStoredDraft
} = require('../src/multifile-artifacts.cjs');
const {
    PROPOSED_MCP_TOOLS,
    EXISTING_PROXY_TOOLS,
    TOOL_SCHEMAS,
    SAFETY_POLICY_DEFAULTS,
    TaskLedger,
    createMcpCodingAdapter,
    runDelegationTask
} = require('../src/multifile-delegation.cjs');
const {
    PROVIDER_MODES,
    resolveProviderMode,
    createDisabledProvider,
    createSyntheticProvider,
    createAntigravityProviderAdapter
} = require('../src/mcp-coding-provider.cjs');
const {
    createSyntheticUpstreamTransport,
    createCodingRouter
} = require('../src/mcp-coding-router.cjs');
const {
    JSONRPC_ERRORS,
    createMcpStdioProxy,
    createStdioMcpClient
} = require('../src/mcp-coding-proxy.cjs');
const {
    FIXTURE_PROJECT,
    FIXTURE_BASE_COMMIT,
    FIXTURE_ORIGINAL_FILES,
    buildFixtureProposal,
    buildTrustedSourceHashes,
    runStdioDemo
} = require('../ci/Integra-RC22-Proxy.cjs');

function makeTempDirs() {
    const base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'integra-rc22-test-')));
    const stateRoot = path.join(base, 'state');
    const storageRoot = path.join(base, 'artifacts');
    fs.mkdirSync(stateRoot, { recursive: false, mode: 0o700 });
    fs.mkdirSync(storageRoot, { recursive: false, mode: 0o700 });
    return {
        base,
        stateRoot,
        storageRoot,
        cleanup: () => fs.rmSync(base, { recursive: true, force: true })
    };
}

function makeValidSubmitPayload(overrides = {}) {
    const requestId = overrides.requestId || randomUUID();
    const sources = overrides.sources || { ...FIXTURE_ORIGINAL_FILES };
    const sourceDigest = overrides.sourceDigest || computeSourceDigest(sources);
    return {
        schemaVersion: 1,
        requestId,
        project: FIXTURE_PROJECT,
        baseCommit: FIXTURE_BASE_COMMIT,
        sourceDigest,
        approvedSourcePaths: Object.keys(sources),
        approvedOutputPaths: [
            'src/demo-math.cjs',
            'src/demo-format.cjs',
            'src/demo-summary.cjs'
        ],
        objective: 'Update math and format modules and create summary module.',
        acceptanceCriteria: ['Export multiply', 'Add label option', 'Add summarize helper'],
        limits: {
            maxFiles: 5,
            maxFileBytes: 64 * 1024,
            maxTotalBytes: 256 * 1024,
            maxAttempts: 2,
            maxDurationMs: 15 * 60 * 1000
        },
        deadline: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
        safetyPolicy: { ...SAFETY_POLICY_DEFAULTS },
        sources,
        ...overrides
    };
}

function makeConnectedPair(router, proxyOptions = {}) {
    const c2s = new PassThrough();
    const s2c = new PassThrough();
    const diag = new PassThrough();
    const diagLines = [];
    diag.on('data', chunk => diagLines.push(chunk.toString('utf8')));

    const proxy = createMcpStdioProxy({
        router,
        input: c2s,
        output: s2c,
        diag,
        ...proxyOptions
    });
    const client = createStdioMcpClient(c2s, s2c, { timeoutMs: 5000 });
    return {
        proxy,
        client,
        c2s,
        s2c,
        diagLines,
        close: () => {
            client.close();
            proxy.close();
            c2s.end();
            s2c.end();
        }
    };
}

async function connectReady(router, options) {
    const pair = makeConnectedPair(router, options);
    await pair.client.request('initialize', {protocolVersion:'2024-11-05'});
    pair.client.notify('notifications/initialized', {});
    return pair;
}

function makeSyntheticRouter(stateRoot, opts = {}) {
    const provider = opts.provider || createSyntheticProvider({
        readyAtPoll: opts.readyAtPoll || 2,
        buildResult: opts.buildResult || (job => buildFixtureProposal(job)),
        onSubmit: opts.onSubmit,
        onStatus: opts.onStatus,
        onResult: opts.onResult,
        onCancel: opts.onCancel
    });
    const upstream = opts.upstream || createSyntheticUpstreamTransport({
        authorizedProjects: [FIXTURE_PROJECT],
        ...(opts.upstreamOptions || {})
    });
    const router = createCodingRouter({
        mode: opts.mode || PROVIDER_MODES.SYNTHETIC,
        provider,
        upstream,
        stateRoot,
        authorizedProjects: opts.authorizedProjects || [FIXTURE_PROJECT],
        approvedBaseCommits: opts.approvedBaseCommits !== undefined
            ? opts.approvedBaseCommits
            : { [FIXTURE_PROJECT]: FIXTURE_BASE_COMMIT },
        approvedOutputs: {[`${FIXTURE_PROJECT}@${FIXTURE_BASE_COMMIT}`]:makeValidSubmitPayload().approvedOutputPaths},
        trustedSources: opts.trustedSources !== undefined
            ? opts.trustedSources
            : buildTrustedSourceHashes(),
        nowMs: opts.nowMs
    });
    return { router, provider, upstream };
}

test('provider mode resolution defaults to DISABLED and permanently blocks LIVE', () => {
    assert.equal(resolveProviderMode(undefined), 'DISABLED');
    assert.equal(resolveProviderMode(''), 'DISABLED');
    assert.equal(resolveProviderMode('synthetic'), 'SYNTHETIC');
    assert.throws(() => resolveProviderMode('LIVE'), /LIVE_MODE_UNAVAILABLE/);
    assert.throws(() => resolveProviderMode('live'), /LIVE_MODE_UNAVAILABLE/);
    assert.throws(() => resolveProviderMode('unknown'), /INVALID_PROVIDER_MODE/);

    const agyDisabled = createAntigravityProviderAdapter(null);
    assert.equal(agyDisabled.capabilities().available, false);
    assert.throws(() => createAntigravityProviderAdapter({ approved: true, mode: 'LIVE' }), /LIVE_MODE_UNAVAILABLE/);
});

test('MCP initialize, ping, notifications/initialized, and unknown method rejection', async () => {
    const dirs = makeTempDirs();
    try {
        const { router } = makeSyntheticRouter(dirs.stateRoot);
        const pair = makeConnectedPair(router);
        try {
            const init = await pair.client.request('initialize', { protocolVersion: '2024-11-05' });
            assert.equal(init.protocolVersion, '2024-11-05');
            assert.equal(init.serverInfo.syntheticOnly, true);
            assert.equal(init.serverInfo.codingMode, 'SYNTHETIC');

            pair.client.notify('notifications/initialized', {});
            const pong = await pair.client.request('ping', {});
            assert.deepEqual(pong, {});

            await assert.rejects(
                () => pair.client.request('nonexistent/method', {}),
                err => err.rpcCode === JSONRPC_ERRORS.METHOD_NOT_FOUND
            );
        } finally {
            pair.close();
        }
    } finally {
        dirs.cleanup();
    }
});

test('13-tool synthetic discovery, 9-tool preservation, and 4 coding schemas', async () => {
    const dirs = makeTempDirs();
    try {
        const { router, upstream } = makeSyntheticRouter(dirs.stateRoot);
        const pair = await connectReady(router);
        try {
            const list = await pair.client.request('tools/list', {});
            const names = list.tools.map(t => t.name);
            assert.equal(names.length, 13);
            assert.equal(new Set(names).size, 13);

            for (const existing of EXISTING_PROXY_TOOLS) {
                assert.ok(names.includes(existing), `missing ${existing}`);
            }
            for (const coding of PROPOSED_MCP_TOOLS) {
                assert.ok(names.includes(coding), `missing ${coding}`);
                const desc = list.tools.find(t => t.name === coding);
                assert.deepEqual(desc.inputSchema, TOOL_SCHEMAS[coding].inputSchema);
            }

            // Verify transparent forwarding to existing upstream tools.
            const reviewResp = await pair.client.callTool('submit_review', { sample: true });
            assert.equal(reviewResp.ok, true);
            assert.equal(reviewResp.tool, 'submit_review');
            assert.equal(upstream.calls.some(c => c.name === 'submit_review'), true);

            const health = await pair.client.callTool('bridge_health', {});
            assert.equal(health.syntheticOnly, true);
            assert.equal(health.codingMode, 'SYNTHETIC');
            assert.equal(health.codingAvailable, true);
            assert.equal(health.liveAgent, false);
            assert.equal(health.tools.length, 13);
        } finally {
            pair.close();
        }
    } finally {
        dirs.cleanup();
    }
});

test('tool-name collision between upstream and coding tools fails closed', async () => {
    const dirs = makeTempDirs();
    try {
        const upstream = createSyntheticUpstreamTransport({
            tools: [{ name: 'submit_integra_coding', inputSchema: { type: 'object' } }]
        });
        const router = createCodingRouter({
            mode: PROVIDER_MODES.SYNTHETIC,
            provider: createSyntheticProvider(),
            upstream,
            stateRoot: dirs.stateRoot,
            authorizedProjects: [FIXTURE_PROJECT]
        });
        await assert.rejects(() => router.listTools(), /TOOL_NAME_COLLISION/);
    } finally {
        dirs.cleanup();
    }
});

test('DISABLED mode preserves 9 upstream tools and returns CAPABILITY_UNAVAILABLE', async () => {
    const dirs = makeTempDirs();
    try {
        const upstream = createSyntheticUpstreamTransport({ authorizedProjects: [FIXTURE_PROJECT] });
        const router = createCodingRouter({
            mode: PROVIDER_MODES.DISABLED,
            provider: createDisabledProvider(),
            upstream,
            stateRoot: dirs.stateRoot,
            authorizedProjects: [FIXTURE_PROJECT]
        });
        const pair = await connectReady(router);
        try {
            const list = await pair.client.request('tools/list', {});
            assert.equal(list.tools.length, 9);
            for (const coding of PROPOSED_MCP_TOOLS) {
                assert.equal(list.tools.some(t => t.name === coding), false);
            }
            const health = await pair.client.callTool('bridge_health', {});
            assert.equal(health.codingMode, 'DISABLED');
            assert.equal(health.codingAvailable, false);
            assert.equal(health.syntheticOnly, false);

            await assert.rejects(
                () => pair.client.callTool('submit_integra_coding', makeValidSubmitPayload()),
                /CAPABILITY_UNAVAILABLE/
            );
            await assert.rejects(
                () => pair.client.callTool('unknown_tool_xyz', {}),
                /UNKNOWN_TOOL/
            );
        } finally {
            pair.close();
        }
    } finally {
        dirs.cleanup();
    }
});

test('malformed JSON-RPC, duplicate pending IDs, and oversized messages are rejected', async () => {
    const dirs = makeTempDirs();
    try {
        let releaseFirst;
        const slowUpstream = createSyntheticUpstreamTransport({
            onCallTool: async name => {
                if (name === 'submit_review') {
                    await new Promise(resolve => { releaseFirst = resolve; });
                    return { ok: true, tool: name };
                }
                return { ok: true, tool: name };
            }
        });
        const { router } = makeSyntheticRouter(dirs.stateRoot, { upstream: slowUpstream });
        const pair = await connectReady(router, { maxMessageBytes: 1024 });
        try {
            const responses = [];
            pair.s2c.on('data', chunk => {
                for (const line of chunk.toString('utf8').split('\n').filter(Boolean)) {
                    responses.push(JSON.parse(line));
                }
            });

            // Malformed JSON
            pair.c2s.write('{not valid json\n');
            // Oversized line
            pair.c2s.write('{"jsonrpc":"2.0","id":99,"method":"ping","params":{"pad":"' + 'x'.repeat(1200) + '"}}\n');
            // Duplicate pending ID
            const p1 = pair.client.request('tools/call', { name: 'submit_review', arguments: {} }, { id: 'dup-1' });
            await new Promise(r => setTimeout(r, 20));
            pair.client.sendRaw({ jsonrpc: '2.0', id: 'dup-1', method: 'ping' });
            await new Promise(r => setTimeout(r, 20));
            if (releaseFirst) releaseFirst();
            const first = await p1;
            assert.equal(first.structuredContent.tool, 'submit_review');
            assert.equal(responses.filter(r => r.id === 'dup-1').length, 1);

            assert.ok(responses.some(r => r.error && r.error.code === JSONRPC_ERRORS.PARSE_ERROR));
            assert.ok(responses.some(r => r.error && r.error.code === JSONRPC_ERRORS.MESSAGE_TOO_LARGE));
            assert.ok(responses.some(r => r.id === null && r.error && r.error.message === 'DUPLICATE_REQUEST_ID'));
        } finally {
            pair.close();
        }
    } finally {
        dirs.cleanup();
    }
});

test('concurrent requests and out-of-order responses preserve request IDs', async () => {
    const dirs = makeTempDirs();
    try {
        const upstream = createSyntheticUpstreamTransport({
            onCallTool: async (name, args) => {
                if (args && args.delayMs) {
                    await new Promise(r => setTimeout(r, args.delayMs));
                }
                return { ok: true, label: args.label };
            }
        });
        const { router } = makeSyntheticRouter(dirs.stateRoot, { upstream });
        const pair = await connectReady(router);
        try {
            const order = [];
            const pSlow = pair.client.callTool('submit_review', { delayMs: 80, label: 'slow' })
                .then(res => { order.push(res.label); return res; });
            const pFast = pair.client.callTool('submit_review', { delayMs: 1, label: 'fast' })
                .then(res => { order.push(res.label); return res; });

            const [rSlow, rFast] = await Promise.all([pSlow, pFast]);
            assert.equal(rSlow.label, 'slow');
            assert.equal(rFast.label, 'fast');
            assert.deepEqual(order, ['fast', 'slow']);
        } finally {
            pair.close();
        }
    } finally {
        dirs.cleanup();
    }
});

test('server-side validation rejects bad project, commit, digest, hashes, and paths', async () => {
    const dirs = makeTempDirs();
    try {
        const { router, provider } = makeSyntheticRouter(dirs.stateRoot);

        // Unauthorized project
        await assert.rejects(
            () => router.callTool('submit_integra_coding', makeValidSubmitPayload({ project: 'evil-repo' })),
            /UNAUTHORIZED_PROJECT/
        );

        // Wrong base commit
        await assert.rejects(
            () => router.callTool('submit_integra_coding', makeValidSubmitPayload({
                baseCommit: '0'.repeat(40)
            })),
            /UNAUTHORIZED_BASE_COMMIT/
        );

        // Source digest mismatch
        await assert.rejects(
            () => router.callTool('submit_integra_coding', makeValidSubmitPayload({
                sourceDigest: 'a'.repeat(64)
            })),
            /SOURCE_DIGEST_MISMATCH/
        );

        // Tampered original file content (hash mismatch against trusted baseline)
        const tamperedSources = {
            ...FIXTURE_ORIGINAL_FILES,
            'src/demo-math.cjs': "'use strict';\nmodule.exports = { tampered: true };\n"
        };
        await assert.rejects(
            () => router.callTool('submit_integra_coding', makeValidSubmitPayload({
                sources: tamperedSources,
                sourceDigest: computeSourceDigest(tamperedSources)
            })),
            /ORIGINAL_FILE_HASH_MISMATCH/
        );

        // Unauthorized sensitive output path
        await assert.rejects(
            () => router.callTool('submit_integra_coding', makeValidSubmitPayload({
                approvedOutputPaths: ['.env.production']
            })),
            /SENSITIVE_PATH_FORBIDDEN/
        );

        // None of the rejected requests may invoke the provider.
        assert.equal(provider.invocationCount, 0);
    } finally {
        dirs.cleanup();
    }
});

test('idempotency, concurrent duplicates, conflicting requestId, and restart recovery', async () => {
    const dirs = makeTempDirs();
    try {
        const { router, provider } = makeSyntheticRouter(dirs.stateRoot);
        const payload = makeValidSubmitPayload();

        // Concurrent duplicate submissions should invoke provider exactly once.
        const [r1, r2] = await Promise.all([
            router.callTool('submit_integra_coding', payload),
            router.callTool('submit_integra_coding', payload)
        ]);
        assert.equal(r1.jobId, r2.jobId);
        assert.equal(provider.invocationCount, 1);

        // Conflicting payload with same requestId fails closed.
        await assert.rejects(
            () => router.callTool('submit_integra_coding', makeValidSubmitPayload({
                requestId: payload.requestId,
                objective: 'Completely different objective!'
            })),
            /DUPLICATE_REQUEST_ID_CONFLICT/
        );
        assert.equal(provider.invocationCount, 1);

        // Restart recovery: new router instance pointing at same stateRoot returns cached receipt.
        const { router: restartedRouter, provider: restartedProvider } = makeSyntheticRouter(dirs.stateRoot);
        const r3 = await restartedRouter.callTool('submit_integra_coding', payload);
        assert.equal(r3.jobId, r1.jobId);
        assert.equal(restartedProvider.invocationCount, 0);
    } finally {
        dirs.cleanup();
    }
});

test('lost acknowledgement transitions to RECONCILE_REQUIRED without auto-retry', async () => {
    const dirs = makeTempDirs();
    try {
        const { router, provider } = makeSyntheticRouter(dirs.stateRoot, {
            onSubmit: async () => {
                throw new Error('NETWORK_DROP_AFTER_SEND');
            }
        });
        const payload = makeValidSubmitPayload();
        await assert.rejects(() => router.callTool('submit_integra_coding', payload), /RECONCILE_REQUIRED/);
        assert.equal(provider.invocationCount, 1);

        const ledger = new TaskLedger(dirs.stateRoot);
        const state = ledger.readState(payload.requestId);
        assert.equal(state.status, 'RECONCILE_REQUIRED');

        // Repeating does NOT silently re-invoke provider.
        await assert.rejects(() => router.callTool('submit_integra_coding', payload), /NETWORK_DROP_AFTER_SEND|RECONCILE_REQUIRED/);
        assert.equal(provider.invocationCount, 1);
    } finally {
        dirs.cleanup();
    }
});

test('invalid model output and secrets are rejected during result retrieval', async () => {
    const dirs = makeTempDirs();
    try {
        const secret = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0';
        const { router } = makeSyntheticRouter(dirs.stateRoot, {
            readyAtPoll: 1,
            buildResult: job => {
                const proposal = buildFixtureProposal(job);
                const badContent = `'use strict';\nconst token = '${secret}';\nmodule.exports = { token };\n`;
                const buf = Buffer.from(badContent, 'utf8');
                proposal.files[2] = {
                    ...proposal.files[2],
                    content: badContent,
                    bytes: buf.length,
                    sha256: sha256(buf)
                };
                return proposal;
            }
        });
        const payload = makeValidSubmitPayload();
        const ack = await router.callTool('submit_integra_coding', payload);
        const status = await router.callTool('get_integra_coding_status', { requestId: payload.requestId, jobId: ack.jobId });
        assert.equal(status.status, 'succeeded');
        await assert.rejects(
            () => router.callTool('get_integra_coding_result', { requestId: payload.requestId, jobId: ack.jobId }),
            /SECRET_DETECTED/
        );
    } finally {
        dirs.cleanup();
    }
});

test('cancellation, timeout, cached result retrieval, and upstream disconnect', async () => {
    const dirs = makeTempDirs();
    try {
        let now = Date.now();
        const { router } = makeSyntheticRouter(dirs.stateRoot, {
            readyAtPoll: 5,
            nowMs: () => now
        });

        // Cancel flow
        const pCancel = makeValidSubmitPayload();
        const ackCancel = await router.callTool('submit_integra_coding', pCancel);
        const cancelResp = await router.callTool('cancel_integra_coding', {
            requestId: pCancel.requestId,
            jobId: ackCancel.jobId,
            reason: 'test_cancel'
        });
        assert.equal(cancelResp.cancelled, true);
        assert.equal(cancelResp.status, 'cancelled');

        // Timeout flow
        const pTimeout = makeValidSubmitPayload({
            deadline: new Date(now + 2000).toISOString()
        });
        const ackTimeout = await router.callTool('submit_integra_coding', pTimeout);
        now += 5000;
        const statusTimeout = await router.callTool('get_integra_coding_status', {
            requestId: pTimeout.requestId,
            jobId: ackTimeout.jobId
        });
        assert.equal(statusTimeout.status, 'failed');

        // Upstream disconnect surfaces error rather than impersonating success
        const brokenUpstream = createSyntheticUpstreamTransport({
            onCallTool: async () => {
                throw new Error('UPSTREAM_DISCONNECTED');
            }
        });
        const brokenRouter = createCodingRouter({
            mode: PROVIDER_MODES.SYNTHETIC,
            provider: createSyntheticProvider(),
            upstream: brokenUpstream,
            stateRoot: dirs.stateRoot,
            authorizedProjects: [FIXTURE_PROJECT]
        });
        await assert.rejects(
            () => brokenRouter.callTool('get_task_status', { job_id: 'x' }),
            /UPSTREAM_DISCONNECTED/
        );
    } finally {
        dirs.cleanup();
    }
});

test('tampered draft artifact is rejected by verifyStoredDraft', async () => {
    const dirs = makeTempDirs();
    const proxyStateRoot = path.join(dirs.base, 'proxy-state');
    fs.mkdirSync(proxyStateRoot, { recursive: false, mode: 0o700 });
    try {
        const { router } = makeSyntheticRouter(proxyStateRoot, { readyAtPoll: 1 });
        const pair = await connectReady(router);
        try {
            const adapter = createMcpCodingAdapter(
                (name, args, signal) => pair.client.callTool(name, args, signal),
                { timeoutMs: 5000 }
            );
            const requestId = randomUUID();
            const summary = await runDelegationTask({
                specInput: {
                    schemaVersion: 1,
                    requestId,
                    project: FIXTURE_PROJECT,
                    baseCommit: FIXTURE_BASE_COMMIT,
                    approvedSourcePaths: Object.keys(FIXTURE_ORIGINAL_FILES),
                    approvedOutputPaths: [
                        'src/demo-math.cjs',
                        'src/demo-format.cjs',
                        'src/demo-summary.cjs'
                    ],
                    objective: 'Create bounded 3-file draft.',
                    acceptanceCriteria: ['All 3 files valid'],
                    limits: {
                        maxFiles: 5,
                        maxFileBytes: 64 * 1024,
                        maxTotalBytes: 256 * 1024,
                        maxAttempts: 2,
                        maxDurationMs: 15 * 60 * 1000
                    },
                    deadline: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
                    safetyPolicy: { ...SAFETY_POLICY_DEFAULTS }
                },
                originalFiles: { ...FIXTURE_ORIGINAL_FILES },
                stateRoot: dirs.stateRoot,
                storageRoot: dirs.storageRoot,
                authorizedProjects: [FIXTURE_PROJECT],
                adapter,
                maxPolls: 5,
                pollIntervalMs: 0
            });
            assert.equal(summary.status, 'AUDIT_REQUIRED');

            // Tamper with one draft file on disk.
            const draftFile = path.join(dirs.storageRoot, 'drafts', requestId, 'files', 'src', 'demo-math.cjs');
            fs.appendFileSync(draftFile, '// tampered\n');
            assert.throws(
                () => verifyStoredDraft(dirs.storageRoot, requestId, summary.artifactDigest),
                /ARTIFACT_FILE_TAMPERED/
            );
        } finally {
            pair.close();
        }
    } finally {
        dirs.cleanup();
    }
});

test('end-to-end real stdio demo passes all 16 steps and preserves policy invariants', async () => {
    const result = await runStdioDemo();
    assert.equal(result.status, 'RC22_STDIO_DEMO_PASS');
    assert.equal(result.toolCount, 13);
    assert.equal(result.upstreamToolsPreserved, 9);
    assert.equal(result.codingToolsRegistered, 4);
    assert.equal(result.taskStatus, 'AUDIT_REQUIRED');
    assert.equal(result.artifactVerified, true);
    assert.equal(result.modelSubmissionCount, 1);
    assert.equal(result.repeatModelSubmissionCount, 1);
    assert.equal(result.tokenUsage, 'UNKNOWN');
    assert.equal(result.reviewRequired, true);
    assert.equal(result.cleanupVerified, true);
    assert.equal(result.proxyExitCode, 0);

    for (const [key, expected] of Object.entries(POLICY_INVARIANTS)) {
        assert.equal(result[key], expected, `policy invariant mismatch: ${key}`);
    }
});

test('uninitialized clients cannot invoke tools or bypass the handshake', async t => {
    const dirs = makeTempDirs();
    t.after(dirs.cleanup);
    const {router} = makeSyntheticRouter(dirs.stateRoot);
    const pair = makeConnectedPair(router);
    t.after(() => pair.close());
    pair.client.notify('notifications/initialized',{});
    await assert.rejects(pair.client.request('tools/list',{}), /NOT_INITIALIZED/);
    await pair.client.request('initialize',{protocolVersion:'2024-11-05'});
    await assert.rejects(pair.client.callTool('bridge_health',{}), /NOT_INITIALIZED/);
    pair.client.notify('notifications/initialized',{});
    assert.equal((await pair.client.request('tools/list',{})).tools.length,13);
});

test('absent pins disable coding and client-specified output paths cannot extend server permissions', async t => {
    const dirs = makeTempDirs();
    t.after(dirs.cleanup);
    for (const opts of [{trustedSources:null},{approvedBaseCommits:{}}]) {
        const {router,provider} = makeSyntheticRouter(dirs.stateRoot,opts);
        assert.equal((await router.listTools()).length,9);
        await assert.rejects(router.callTool('submit_integra_coding',makeValidSubmitPayload()),/CAPABILITY_UNAVAILABLE/);
        assert.equal(provider.invocationCount,0);
    }
    const {router,provider} = makeSyntheticRouter(dirs.stateRoot);
    await assert.rejects(router.callTool('submit_integra_coding',
        makeValidSubmitPayload({approvedOutputPaths:['src/unrelated.cjs']})),/UNAPPROVED_OUTPUT_PATH/);
    assert.equal(provider.invocationCount,0);
});

test('only a completed result is readable, concurrent reads coalesce and restart detects tampering', async t => {
    const dirs = makeTempDirs();
    t.after(dirs.cleanup);
    let reads=0;
    const {router}=makeSyntheticRouter(dirs.stateRoot,{readyAtPoll:1,onResult:job=>{
        reads++;
        return buildFixtureProposal(job);
    }});
    const {requestId,jobId}=await router.callTool('submit_integra_coding',makeValidSubmitPayload());
    const ids={requestId,jobId};
    const get = r => r.callTool('get_integra_coding_result',ids);
    await assert.rejects(get(router),/RESULT_NOT_READY/);
    assert.equal((await router.callTool('get_integra_coding_status',ids)).status,'succeeded');
    const [a,b]=await Promise.all([get(router),get(router)]);
    assert.deepEqual(a,b);
    assert.equal(reads,1);
    const restarted=makeSyntheticRouter(dirs.stateRoot).router;
    assert.deepEqual(await get(restarted),a);
    assert.equal((await restarted.callTool('get_integra_coding_status',ids)).status,'succeeded');
    const cache=path.join(dirs.stateRoot,'tasks',requestId,'validated-result.json');
    fs.writeFileSync(cache,JSON.stringify({...a,summary:'changed'}));
    await assert.rejects(get(restarted),/CACHED_RESULT_MISMATCH/);
});

test('deadline expires between successful poll and result collection', async t => {
    const dirs = makeTempDirs();
    t.after(dirs.cleanup);
    let now=Date.now();
    const {router}=makeSyntheticRouter(dirs.stateRoot,{readyAtPoll:1,nowMs:()=>now});
    const {requestId,jobId}=await router.callTool('submit_integra_coding',makeValidSubmitPayload());
    await router.callTool('get_integra_coding_status',{requestId,jobId});
    now+=1200000;
    await assert.rejects(router.callTool('get_integra_coding_result',{requestId,jobId}),/DEADLINE_EXPIRED/);
});
