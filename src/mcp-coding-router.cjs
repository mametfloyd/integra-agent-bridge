'use strict';
/**
 * RC22 MCP coding router:
 * - Preserves the 9 existing upstream proxy tools transparently via an
 *   injected trusted upstream transport.
 * - Registers the 4 RC21 coding tools with full server-side validation,
 *   reusing TOOL_SCHEMAS, validateTaskSpec, TaskLedger, and artifact checks.
 * - Enforces durable idempotency, concurrent duplicate serialization,
 *   exclusive quota reservation before provider submit, no auto-retry on
 *   ambiguous delivery, cancellation ack verification, deadline enforcement,
 *   cached validated results, and accurate bridge_health metadata.
 *
 * Pure Node.js standard library. Zero third-party dependencies.
 * Never weakens existing authorization policies or impersonates upstream.
 */
const fs = require('node:fs');
const path = require('node:path');
const { isDeepStrictEqual } = require('node:util');
const {
    sha256,
    canonicalJson,
    assertSafeRootDir,
    assertSafeDescendant,
    writeFileAtomic
} = require('./service-recovery.cjs');
const {
    HARD_LIMITS,
    POLICY_INVARIANTS,
    computeSourceDigest,
    assertNoPathCollisions,
    validateUtf8TextContent,
    validateCodingResult,
    assertStorageOutsideForbiddenRoots
} = require('./multifile-artifacts.cjs');
const {
    PROPOSED_MCP_TOOLS,
    EXISTING_PROXY_TOOLS,
    STATES,
    TERMINAL_STATES,
    TOOL_SCHEMAS,
    validateTaskSpec,
    TaskLedger
} = require('./multifile-delegation.cjs');
const {
    PROVIDER_MODES,
    resolveProviderMode,
    sanitizeTokenUsage,
    createDisabledProvider
} = require('./mcp-coding-provider.cjs');

const UUID_V4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SHA1_COMMIT_RE = /^[0-9a-f]{40}$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const JOB_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;

const SUBMIT_KEYS = Object.freeze([
    'acceptanceCriteria',
    'approvedOutputPaths',
    'approvedSourcePaths',
    'baseCommit',
    'deadline',
    'limits',
    'objective',
    'project',
    'requestId',
    'safetyPolicy',
    'schemaVersion',
    'sourceDigest',
    'sources'
]);

const STATUS_KEYS = Object.freeze(['jobId', 'requestId']);
const RESULT_KEYS = Object.freeze(['jobId', 'requestId']);
const CANCEL_REQUIRED_KEYS = Object.freeze(['jobId', 'requestId']);
const CANCEL_ALLOWED_KEYS = new Set(['jobId', 'requestId', 'reason']);

const PROPOSED_TOOLS_SET = new Set(PROPOSED_MCP_TOOLS);
const EXISTING_TOOLS_SET = new Set(EXISTING_PROXY_TOOLS);

class RouterError extends Error {
    constructor(code, details = null) {
        super(code);
        this.name = 'RouterError';
        this.code = code;
        if (details !== null) this.details = details;
    }
}

function fail(code, details = null) {
    throw new RouterError(code, details);
}

function assertNoUnsafeKeys(obj) {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
        fail('INVALID_PARAMS');
    }
    for (const k of Object.keys(obj)) {
        if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
            fail('UNSAFE_JSON_KEY');
        }
    }
}

function hasExactKeys(obj, expectedKeys) {
    assertNoUnsafeKeys(obj);
    const actual = Object.keys(obj).sort();
    const expected = [...expectedKeys].sort();
    return isDeepStrictEqual(actual, expected);
}

function hasRequiredAndAllowedKeys(obj, requiredKeys, allowedSet) {
    assertNoUnsafeKeys(obj);
    const keys = Object.keys(obj);
    for (const req of requiredKeys) {
        if (!Object.prototype.hasOwnProperty.call(obj, req)) return false;
    }
    for (const k of keys) {
        if (!allowedSet.has(k)) return false;
    }
    return true;
}

function buildToolDescriptors(upstreamTools, includeCodingTools) {
    const seen = new Set();
    const result = [];
    for (const tool of upstreamTools) {
        if (!tool || typeof tool !== 'object' || typeof tool.name !== 'string' || !tool.name) {
            fail('INVALID_UPSTREAM_TOOL_SCHEMA');
        }
        if (seen.has(tool.name)) {
            fail('TOOL_NAME_COLLISION', { tool: tool.name });
        }
        if (PROPOSED_TOOLS_SET.has(tool.name)) {
            fail('TOOL_NAME_COLLISION', { tool: tool.name });
        }
        seen.add(tool.name);
        result.push(tool);
    }

    if (includeCodingTools) {
        for (const name of PROPOSED_MCP_TOOLS) {
            if (seen.has(name)) {
                fail('TOOL_NAME_COLLISION', { tool: name });
            }
            seen.add(name);
            result.push({
                name,
                description: `RC22 bounded coding delegation tool: ${name}`,
                inputSchema: TOOL_SCHEMAS[name].inputSchema
            });
        }
    }
    return result;
}

function createSyntheticUpstreamTransport(options = {}) {
    const authorizedProjects = Array.isArray(options.authorizedProjects)
        ? [...options.authorizedProjects]
        : ['integra-agent-bridge'];
    const calls = [];
    const customTools = Array.isArray(options.tools) ? options.tools : null;

    const toolList = customTools || EXISTING_PROXY_TOOLS.map(name => ({
        name,
        description: `Simulated existing upstream proxy tool: ${name}`,
        inputSchema: {
            type: 'object',
            additionalProperties: true
        }
    }));

    return {
        calls,
        async listTools() {
            if (typeof options.onListTools === 'function') {
                return options.onListTools();
            }
            return toolList.map(t => ({ ...t }));
        },
        async callTool(name, args, signal) {
            if (signal && signal.aborted) fail('ABORTED');
            calls.push({ name, args: args ? JSON.parse(JSON.stringify(args)) : {} });
            if (typeof options.onCallTool === 'function') {
                const override = await options.onCallTool(name, args, signal, { calls });
                if (override !== undefined) return override;
            }
            if (name === 'bridge_health') {
                return {
                    ok: true,
                    readyForLiveProbe: true,
                    reviewPolicyPresent: true,
                    projects: [...authorizedProjects],
                    tools: toolList.map(t => t.name),
                    production: 'BLOCKED',
                    liveAgent: false,
                    serviceChanged: false,
                    syntheticUpstream: true
                };
            }
            if (!toolList.some(t => t.name === name)) {
                fail('UNKNOWN_TOOL', { tool: name });
            }
            return {
                ok: true,
                tool: name,
                syntheticUpstream: true,
                policyInvariants: { ...POLICY_INVARIANTS }
            };
        }
    };
}

function readJsonIfExists(filePath) {
    const stat = fs.lstatSync(filePath, { throwIfNoEntry: false });
    if (!stat || !stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1) return null;
    if (stat.size > 4 * 1024 * 1024) fail('CACHE_FILE_TOO_LARGE');
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
}

function writeJsonExclusive(filePath, value) {
    const fd = fs.openSync(filePath, 'wx', 0o600);
    try {
        fs.writeFileSync(fd, JSON.stringify(value, null, 2) + '\n', 'utf8');
        fs.fsyncSync(fd);
    } finally {
        fs.closeSync(fd);
    }
}

function createCodingRouter(options = {}) {
    const mode = resolveProviderMode(options.mode || PROVIDER_MODES.DISABLED);
    const isActiveMode = mode === PROVIDER_MODES.SYNTHETIC || mode === PROVIDER_MODES.PROPOSAL_STAGING;
    const provider = isActiveMode && options.provider
        ? options.provider
        : createDisabledProvider();

    if (mode === PROVIDER_MODES.PROPOSAL_STAGING && !require('./antigravity-provider.cjs').isFixedSimulator(provider)) {
        fail('INVALID_PROVIDER_MODE_BINDING');
    }
    if (isActiveMode && provider.mode !== mode) {
        fail('INVALID_PROVIDER_MODE_BINDING');
    }

    const upstream = options.upstream || null;
    const stateRoot = options.stateRoot ? assertSafeRootDir(options.stateRoot) : null;
    const forbiddenRoots = Array.isArray(options.forbiddenRoots) ? options.forbiddenRoots : [];
    const authorizedProjects = Array.isArray(options.authorizedProjects) ? [...options.authorizedProjects] : [];
    const approvedBaseCommits = options.approvedBaseCommits || null;
    const trustedSources = options.trustedSources || null;
    const nowMs = typeof options.nowMs === 'function' ? options.nowMs : Date.now;

    if (stateRoot) {
        assertStorageOutsideForbiddenRoots(stateRoot, forbiddenRoots);
    }

    const ledger = stateRoot ? new TaskLedger(stateRoot) : null;
    const inFlightSubmits = new Map();
    const resultReads = new Map();

    function getTaskDir(requestId) {
        if (!stateRoot) fail('STATE_ROOT_REQUIRED');
        const tasksDir = path.join(stateRoot, 'tasks');
        assertSafeDescendant(stateRoot, 'tasks', 'directory');
        assertSafeDescendant(tasksDir, requestId, 'directory');
        return path.join(tasksDir, requestId);
    }

    function offersCoding() {
        const caps = provider.capabilities();
        return isActiveMode && caps?.available === true &&
            caps.supportsCoding === true && !!ledger && authorizedProjects.some(project => {
                const commits = approvedBaseCommits?.[project];
                return (Array.isArray(commits) ? commits : [commits]).some(commit => {
                    const key = `${project}@${commit}`;
                    return SHA1_COMMIT_RE.test(commit || '') && trustedSources?.[key] &&
                        Array.isArray(options.approvedOutputs?.[key]) && options.approvedOutputs[key].length > 0;
                });
            });
    }

    function ensureCodingAvailable() {
        if (!isActiveMode) {
            fail('CAPABILITY_UNAVAILABLE');
        }
        const caps = provider.capabilities();
        if (!caps || caps.available !== true || caps.supportsCoding !== true) {
            fail('CAPABILITY_UNAVAILABLE');
        }
        if (!ledger) {
            fail('STATE_ROOT_REQUIRED');
        }
        return caps;
    }

    function getLedgerStateOrNull(requestId) {
        if (!ledger || !UUID_V4_RE.test(requestId || '')) return null;
        try {
            return ledger.readState(requestId);
        } catch (err) {
            if (err && err.code === 'TASK_NOT_FOUND') return null;
            throw err;
        }
    }

    function mapStateToProtocolStatus(status) {
        switch (status) {
            case STATES.CREATED:
            case STATES.VALIDATED:
            case STATES.RESERVED:
            case STATES.SUBMITTED:
                return 'queued';
            case STATES.RUNNING:
            case STATES.RESULT_RECEIVED:
                return 'running';
            case STATES.DRAFT_VALIDATED:
                return 'succeeded';
            case STATES.AUDIT_REQUIRED:
                return 'succeeded';
            case STATES.CANCELLED:
                return 'cancelled';
            case STATES.REJECTED:
            case STATES.TIMED_OUT:
            case STATES.RECONCILE_REQUIRED:
            case STATES.CAPABILITY_UNAVAILABLE:
            default:
                return 'failed';
        }
    }

    function validateBaseCommitAllowlist(project, baseCommit) {
        if (!SHA1_COMMIT_RE.test(baseCommit)) {
            fail('INVALID_BASE_COMMIT');
        }
        const allowed = approvedBaseCommits?.[project];
        if (!(allowed === baseCommit || (Array.isArray(allowed) && allowed.includes(baseCommit)))) {
            fail('UNAUTHORIZED_BASE_COMMIT');
        }
    }

    function validateTrustedSourceHashes(project, baseCommit, sources) {
        if (!trustedSources) fail('UNTRUSTED_SOURCE_BASELINE');
        const key = `${project}@${baseCommit}`;
        const expectedMap = trustedSources[key];
        if (!expectedMap) {
            fail('UNTRUSTED_SOURCE_BASELINE', { project, baseCommit });
        }
        for (const [relPath, content] of Object.entries(sources)) {
            if (!Object.prototype.hasOwnProperty.call(expectedMap, relPath)) {
                fail('UNAPPROVED_SOURCE_IDENTITY', { path: relPath });
            }
            const actualSha = sha256(validateUtf8TextContent(content, 'SOURCE_CONTENT'));
            if (actualSha !== expectedMap[relPath]) {
                fail('ORIGINAL_FILE_HASH_MISMATCH', { path: relPath });
            }
        }
    }

    function validateSubmitArgs(args) {
        if (!hasExactKeys(args, SUBMIT_KEYS)) {
            fail('INVALID_SUBMIT_SCHEMA');
        }
        const { sourceDigest: claimedDigest, sources, ...specInput } = args;
        const { spec, specDigest } = validateTaskSpec(specInput, {
            authorizedProjects,
            nowMs: nowMs()
        });
        validateBaseCommitAllowlist(spec.project, spec.baseCommit);

        if (typeof claimedDigest !== 'string' || !SHA256_RE.test(claimedDigest)) {
            fail('INVALID_SOURCE_DIGEST');
        }
        if (!sources || typeof sources !== 'object' || Array.isArray(sources)) {
            fail('INVALID_SOURCE_MAP');
        }
        assertNoUnsafeKeys(sources);

        const actualSourceKeys = Object.keys(sources).sort();
        if (!isDeepStrictEqual(actualSourceKeys, [...spec.approvedSourcePaths].sort())) {
            fail('SOURCE_PATH_MISMATCH');
        }
        assertNoPathCollisions([...new Set([...spec.approvedSourcePaths, ...spec.approvedOutputPaths])]);

        const recomputedDigest = computeSourceDigest(sources);
        if (recomputedDigest !== claimedDigest) {
            fail('SOURCE_DIGEST_MISMATCH');
        }
        validateTrustedSourceHashes(spec.project, spec.baseCommit, sources);

        const key = `${spec.project}@${spec.baseCommit}`;
        const allowedOutputs = options.approvedOutputs?.[key];
        if (!Array.isArray(allowedOutputs) || spec.approvedOutputPaths.some(p =>
            !allowedOutputs.includes(p) || (Object.hasOwn(trustedSources[key],p) && !Object.hasOwn(sources,p)))) {
            fail('UNAPPROVED_OUTPUT_PATH');
        }

        // Enforce source size limit against task maxTotalBytes
        let totalSourceBytes = 0;
        for (const relPath of actualSourceKeys) {
            totalSourceBytes += validateUtf8TextContent(sources[relPath], 'SOURCE_CONTENT').length;
            if (totalSourceBytes > Math.min(spec.limits.maxTotalBytes, HARD_LIMITS.maxTotalBytes)) {
                fail('MAX_SOURCE_BYTES_EXCEEDED');
            }
        }

        const requestDigest = sha256(Buffer.from(canonicalJson({
            specDigest,
            sourceDigest: recomputedDigest
        }), 'utf8'));

        return { spec, specDigest, sourceDigest: recomputedDigest, sources, requestDigest };
    }

    function buildSubmitAck(spec, sourceDigest, state) {
        const protoStatus = mapStateToProtocolStatus(state.status);
        const ackStatus = (protoStatus === 'succeeded' || protoStatus === 'running')
            ? protoStatus
            : 'queued';
        return {
            requestId: spec.requestId,
            jobId: state.jobId,
            project: spec.project,
            baseCommit: spec.baseCommit,
            sourceDigest,
            status: ackStatus,
            testsExecuted: false,
            policyInvariants: { ...POLICY_INVARIANTS }
        };
    }

    function persistSourceSnapshot(requestId, sources) {
        const taskDir = getTaskDir(requestId);
        const snapPath = path.join(taskDir, 'sources.json');
        if (!fs.existsSync(snapPath)) {
            writeJsonExclusive(snapPath, sources);
        }
    }

    function loadSourceSnapshot(requestId) {
        const taskDir = getTaskDir(requestId);
        const snapPath = path.join(taskDir, 'sources.json');
        return readJsonIfExists(snapPath);
    }

    function loadSpecRecord(requestId) {
        const taskDir = getTaskDir(requestId);
        return readJsonIfExists(path.join(taskDir, 'spec.json'));
    }

    function persistValidatedResult(requestId, result) {
        const taskDir = getTaskDir(requestId);
        const cachePath = path.join(taskDir, 'validated-result.json');
        writeJsonExclusive(cachePath, result);

    }

    async function executeSubmit(args, signal) {
        ensureCodingAvailable();
        const { spec, specDigest, sourceDigest, sources } = validateSubmitArgs(args);

        const init = ledger.initTask(spec, specDigest, sourceDigest);
        let state = init.state;

        if (init.reused) {
            // Identical requestId + specDigest + sourceDigest.
            if (state.jobId) {
                return buildSubmitAck(spec, sourceDigest, state);
            }
            if (TERMINAL_STATES.has(state.status)) {
                fail(state.lastError || state.status);
            }
            const recovery = ledger.recoverTask(spec.requestId);
            if (TERMINAL_STATES.has(recovery.state.status)) {
                fail(recovery.state.lastError || recovery.state.status);
            }
            state = recovery.state;
        }

        persistSourceSnapshot(spec.requestId, sources);

        if (state.status === STATES.CREATED) {
            state = ledger.transition(spec.requestId, STATES.VALIDATED);
        }

        if (signal && signal.aborted) {
            ledger.transition(spec.requestId, STATES.CANCELLED, {
                validationOutcome: 'CANCELLED',
                lastError: 'CANCELLED_BEFORE_SUBMIT'
            });
            fail('CANCELLED');
        }

        if (nowMs() >= Date.parse(spec.deadline)) {
            ledger.transition(spec.requestId, STATES.TIMED_OUT, {
                validationOutcome: 'TIMED_OUT',
                lastError: 'DEADLINE_EXPIRED_BEFORE_SUBMIT'
            });
            fail('DEADLINE_EXPIRED');
        }

        if (state.status === STATES.VALIDATED) {
            const attemptNumber = state.modelSubmissionCount + 1;
            try {
                state = ledger.reserveQuota(spec.requestId, attemptNumber, spec.limits.maxAttempts);
            } catch (err) {
                ledger.transition(spec.requestId, STATES.REJECTED, {
                    validationOutcome: 'QUOTA_EXHAUSTED',
                    lastError: err.code || err.message
                });
                fail('QUOTA_EXHAUSTED');
            }

            let ack;
            try {
                ack = await provider.submit({
                    schemaVersion: spec.schemaVersion,
                    requestId: spec.requestId,
                    project: spec.project,
                    baseCommit: spec.baseCommit,
                    sourceDigest,
                    approvedSourcePaths: spec.approvedSourcePaths,
                    approvedOutputPaths: spec.approvedOutputPaths,
                    objective: spec.objective,
                    acceptanceCriteria: spec.acceptanceCriteria,
                    limits: spec.limits,
                    deadline: spec.deadline,
                    safetyPolicy: spec.safetyPolicy,
                    sources
                }, signal);
            } catch (err) {
                const code = err && err.code === 'CAPABILITY_UNAVAILABLE'
                    ? STATES.CAPABILITY_UNAVAILABLE
                    : STATES.RECONCILE_REQUIRED;
                ledger.transition(spec.requestId, code, {
                    validationOutcome: code,
                    lastError: err.code || err.message || 'SUBMISSION_DELIVERY_UNCERTAIN'
                });
                fail(code === STATES.CAPABILITY_UNAVAILABLE ? 'CAPABILITY_UNAVAILABLE' : 'RECONCILE_REQUIRED');
            }

            if (
                !ack ||
                typeof ack !== 'object' ||
                !hasExactKeys(ack, ['requestId', 'jobId', 'project', 'baseCommit', 'sourceDigest', 'status', 'testsExecuted', 'policyInvariants']) ||
                ack.requestId !== spec.requestId ||
                ack.project !== spec.project ||
                ack.baseCommit !== spec.baseCommit ||
                ack.sourceDigest !== sourceDigest ||
                ack.testsExecuted !== false ||
                !isDeepStrictEqual(ack.policyInvariants, POLICY_INVARIANTS) ||
                typeof ack.jobId !== 'string' ||
                !JOB_ID_RE.test(ack.jobId) ||
                !['queued', 'running', 'succeeded'].includes(ack.status)
            ) {
                ledger.transition(spec.requestId, STATES.RECONCILE_REQUIRED, {
                    validationOutcome: 'RECONCILE_REQUIRED',
                    lastError: 'INVALID_SUBMISSION_ACK'
                });
                fail('RECONCILE_REQUIRED');
            }

            ledger.recordReceipt(spec.requestId, {
                attempt: attemptNumber,
                requestId: spec.requestId,
                jobId: ack.jobId,
                project: ack.project,
                baseCommit: ack.baseCommit,
                sourceDigest: ack.sourceDigest,
                specDigest
            });
            state = ledger.transition(spec.requestId, STATES.SUBMITTED, {
                jobId: ack.jobId
            });
        }

        return buildSubmitAck(spec, sourceDigest, state);
    }

    async function handleSubmitCoding(args, signal) {
        ensureCodingAvailable();
        if (!args || typeof args !== 'object' || Array.isArray(args)) {
            fail('INVALID_SUBMIT_SCHEMA');
        }
        const requestId = args.requestId;
        if (typeof requestId === 'string' && UUID_V4_RE.test(requestId) && inFlightSubmits.has(requestId)) {
            // Serialize concurrent duplicate submissions for the same requestId.
            await inFlightSubmits.get(requestId).catch(() => {});
            // Re-validate against persisted ledger (returns receipt if identical, throws conflict if different).
            const { spec, specDigest, sourceDigest } = validateSubmitArgs(args);
            const init = ledger.initTask(spec, specDigest, sourceDigest);
            if (init.state.jobId) {
                return buildSubmitAck(spec, sourceDigest, init.state);
            }
            fail(init.state.lastError || init.state.status);
        }

        const promise = executeSubmit(args, signal);
        if (typeof requestId === 'string' && UUID_V4_RE.test(requestId)) {
            inFlightSubmits.set(requestId, promise);
            try {
                return await promise;
            } finally {
                inFlightSubmits.delete(requestId);
            }
        }
        return promise;
    }

    async function handleGetStatus(args, signal) {
        ensureCodingAvailable();
        if (!hasExactKeys(args, STATUS_KEYS)) {
            fail('INVALID_STATUS_SCHEMA');
        }
        const { requestId, jobId } = args;
        if (typeof requestId !== 'string' || !UUID_V4_RE.test(requestId)) fail('INVALID_REQUEST_ID');
        if (typeof jobId !== 'string' || !JOB_ID_RE.test(jobId)) fail('INVALID_JOB_ID');

        const state = getLedgerStateOrNull(requestId);
        if (!state || state.jobId !== jobId) {
            fail('UNKNOWN_JOB');
        }

        if (TERMINAL_STATES.has(state.status) || state.status === STATES.DRAFT_VALIDATED) {
            return {
                requestId: state.requestId,
                jobId: state.jobId,
                status: mapStateToProtocolStatus(state.status),
                tokenUsage: sanitizeTokenUsage(state.tokenUsage)
            };
        }

        const specRecord = loadSpecRecord(requestId);
        if (specRecord && specRecord.spec && nowMs() >= Date.parse(specRecord.spec.deadline)) {
            try {
                await provider.cancel(requestId, jobId, 'deadline_exceeded', signal);
            } catch {
                // Best effort; local state becomes TIMED_OUT.
            }
            ledger.transition(requestId, STATES.TIMED_OUT, {
                validationOutcome: 'TIMED_OUT',
                lastError: 'DEADLINE_EXPIRED_DURING_STATUS'
            });
            return {
                requestId,
                jobId,
                status: 'failed',
                tokenUsage: sanitizeTokenUsage(state.tokenUsage)
            };
        }

        let remote;
        try {
            remote = await provider.status(requestId, jobId, signal);
        } catch (err) {
            ledger.transition(requestId, STATES.RECONCILE_REQUIRED, {
                validationOutcome: 'RECONCILE_REQUIRED',
                lastError: err.code || err.message
            });
            fail('RECONCILE_REQUIRED');
        }

        if (!remote || typeof remote !== 'object' ||
            remote.requestId !== requestId || remote.jobId !== jobId ||
            !['queued', 'running', 'succeeded', 'failed', 'cancelled'].includes(remote.status)) {
            ledger.transition(requestId, STATES.RECONCILE_REQUIRED, {
                validationOutcome: 'RECONCILE_REQUIRED',
                lastError: 'STATUS_IDENTITY_MISMATCH'
            });
            fail('RECONCILE_REQUIRED');
        }

        const tokenUsage = sanitizeTokenUsage(remote.tokenUsage);
        if (remote.status === 'cancelled') {
            ledger.transition(requestId, STATES.CANCELLED, {
                validationOutcome: 'CANCELLED',
                tokenUsage,
                lastError: 'REMOTE_CANCELLED'
            });
        } else if (remote.status === 'failed') {
            ledger.transition(requestId, STATES.REJECTED, {
                validationOutcome: 'REMOTE_FAILED',
                tokenUsage,
                lastError: 'REMOTE_JOB_FAILED'
            });
        } else if (remote.status === 'running' || remote.status === 'succeeded') {
            ledger.transition(requestId, STATES.RUNNING, { tokenUsage, providerReady:remote.status === 'succeeded' });
        }

        // Return strictly sanitized compact status; never expose raw model output.
        return {
            requestId,
            jobId,
            status: remote.status,
            tokenUsage
        };
    }

    async function handleGetResult(args, signal) {
        ensureCodingAvailable();
        if (!hasExactKeys(args, RESULT_KEYS)) {
            fail('INVALID_RESULT_SCHEMA');
        }
        const { requestId, jobId } = args;
        if (typeof requestId !== 'string' || !UUID_V4_RE.test(requestId)) fail('INVALID_REQUEST_ID');
        if (typeof jobId !== 'string' || !JOB_ID_RE.test(jobId)) fail('INVALID_JOB_ID');

        const state = getLedgerStateOrNull(requestId);
        if (!state || state.jobId !== jobId) {
            fail('UNKNOWN_JOB');
        }

        if (state.status === STATES.CANCELLED || state.status === STATES.TIMED_OUT ||
            state.status === STATES.REJECTED || state.status === STATES.RECONCILE_REQUIRED) {
            fail(state.lastError || state.status);
        }

        const specRecord = loadSpecRecord(requestId);
        const sources = loadSourceSnapshot(requestId);
        if (!specRecord || !specRecord.spec || !sources) {
            ledger.transition(requestId, STATES.RECONCILE_REQUIRED, {
                validationOutcome: 'RECONCILE_REQUIRED',
                lastError: 'MISSING_TASK_SNAPSHOT'
            });
            fail('RECONCILE_REQUIRED');
        }

        const deadline = Date.parse(specRecord.spec.deadline);
        if (!Number.isFinite(deadline) || nowMs() >= deadline) fail('DEADLINE_EXPIRED');
        if (computeSourceDigest(sources) !== state.sourceDigest || specRecord.sourceDigest !== state.sourceDigest ||
            sha256(Buffer.from(canonicalJson(specRecord.spec))) !== state.specDigest) fail('TASK_SNAPSHOT_MISMATCH');
        validateSubmitArgs({...specRecord.spec, sources, sourceDigest:state.sourceDigest});
        if (state.status === STATES.DRAFT_VALIDATED) {
            const cached = readJsonIfExists(path.join(getTaskDir(requestId), 'validated-result.json'));
            if (!cached || !state.cacheDigest || sha256(Buffer.from(canonicalJson(cached))) !== state.cacheDigest)
                fail('CACHED_RESULT_MISMATCH');
            validateCodingResult(cached, specRecord.spec, {sourceDigest:state.sourceDigest,expectedJobId:jobId,originalFiles:sources});
            return cached;
        }
        if (state.status !== STATES.RUNNING || !state.providerReady) fail('RESULT_NOT_READY');
        let rawResult;
        try {
            rawResult = await provider.result(requestId, jobId, signal);
        } catch (err) {
            ledger.transition(requestId, STATES.RECONCILE_REQUIRED, {
                validationOutcome: 'RECONCILE_REQUIRED',
                lastError: err.code || err.message
            });
            fail('RECONCILE_REQUIRED');
        }

        const latest = ledger.readState(requestId);
        if (latest.status !== STATES.RUNNING || signal?.aborted) fail('RESULT_INTERRUPTED');
        if (nowMs() >= deadline) {
            ledger.transition(requestId, STATES.TIMED_OUT, {lastError:'DEADLINE_EXPIRED'});
            fail('DEADLINE_EXPIRED');
        }
        const resultDigest = sha256(Buffer.from(canonicalJson(rawResult || null), 'utf8'));
        let curState = state;
        if (curState.status === STATES.SUBMITTED || curState.status === STATES.RUNNING) {
            curState = ledger.transition(requestId, STATES.RESULT_RECEIVED, { resultDigest });
        }

        let validated;
        try {
            validated = validateCodingResult(rawResult, specRecord.spec, {
                sourceDigest: specRecord.sourceDigest,
                expectedJobId: jobId,
                originalFiles: sources
            });
        } catch (err) {
            ledger.transition(requestId, STATES.REJECTED, {
                validationOutcome: 'REJECTED',
                lastError: err.code || err.message
            });
            fail(err.code || 'INVALID_MODEL_RESULT');
        }

        const wireResult = {
            requestId: validated.requestId,
            jobId: validated.jobId,
            project: validated.project,
            baseCommit: validated.baseCommit,
            sourceDigest: validated.sourceDigest,
            summary: validated.summary,
            files: validated.files,
            proposedTests: validated.proposedTests,
            implementationNotes: validated.implementationNotes,
            limitations: validated.limitations
        };

        persistValidatedResult(requestId, wireResult);
        if (curState.status === STATES.RESULT_RECEIVED) {
            ledger.transition(requestId, STATES.DRAFT_VALIDATED, {
                cacheDigest: sha256(Buffer.from(canonicalJson(wireResult))),
                changedPaths: validated.files.map(f => f.path),
                validationOutcome: 'VALIDATED'
            });
        }

        return wireResult;
    }

    async function handleCancel(args, signal) {
        ensureCodingAvailable();
        if (!hasRequiredAndAllowedKeys(args, CANCEL_REQUIRED_KEYS, CANCEL_ALLOWED_KEYS)) {
            fail('INVALID_CANCEL_SCHEMA');
        }
        const { requestId, jobId, reason } = args;
        if (typeof requestId !== 'string' || !UUID_V4_RE.test(requestId)) fail('INVALID_REQUEST_ID');
        if (typeof jobId !== 'string' || !JOB_ID_RE.test(jobId)) fail('INVALID_JOB_ID');
        if (reason !== undefined && (typeof reason !== 'string' || reason.length > 500)) {
            fail('INVALID_CANCEL_REASON');
        }

        const state = getLedgerStateOrNull(requestId);
        if (!state || state.jobId !== jobId) {
            return { requestId, jobId, cancelled: false, status: 'unknown' };
        }
        if (state.status === STATES.CANCELLED) {
            return { requestId, jobId, cancelled: true, status: 'cancelled' };
        }
        if (TERMINAL_STATES.has(state.status) || state.status === STATES.DRAFT_VALIDATED) {
            return { requestId, jobId, cancelled: false, status: 'already_completed' };
        }

        let ack;
        try {
            ack = await provider.cancel(requestId, jobId, reason || 'operator_cancel', signal);
        } catch (err) {
            ledger.transition(requestId, STATES.RECONCILE_REQUIRED, {
                validationOutcome: 'RECONCILE_REQUIRED',
                lastError: err.code || err.message || 'CANCEL_ACK_FAILED'
            });
            fail('RECONCILE_REQUIRED');
        }

        if (!ack || typeof ack !== 'object' || ack.requestId !== requestId || ack.jobId !== jobId) {
            ledger.transition(requestId, STATES.RECONCILE_REQUIRED, {
                validationOutcome: 'RECONCILE_REQUIRED',
                lastError: 'CANCEL_IDENTITY_MISMATCH'
            });
            fail('RECONCILE_REQUIRED');
        }

        if (ack.cancelled === true && ack.status === 'cancelled') {
            ledger.transition(requestId, STATES.CANCELLED, {
                validationOutcome: 'CANCELLED',
                lastError: 'OPERATOR_CANCELLED'
            });
            return { requestId, jobId, cancelled: true, status: 'cancelled' };
        }
        if (ack.cancelled === false && ack.status === 'already_completed') {
            return { requestId, jobId, cancelled: false, status: 'already_completed' };
        }
        ledger.transition(requestId, STATES.RECONCILE_REQUIRED, {
            validationOutcome: 'RECONCILE_REQUIRED', lastError: 'UNCERTAIN_CANCELLATION'
        });
        fail('RECONCILE_REQUIRED');
    }

    async function listTools() {
        const upstreamTools = upstream ? await upstream.listTools() : [];
        const includeCoding = offersCoding();
        return buildToolDescriptors(upstreamTools, includeCoding);
    }

    async function callTool(name, args = {}, signal = null) {
        if (typeof name !== 'string' || !name) fail('INVALID_TOOL_NAME');
        if (args !== null && args !== undefined && (typeof args !== 'object' || Array.isArray(args))) {
            fail('INVALID_PARAMS');
        }
        const safeArgs = args || {};

        if (PROPOSED_TOOLS_SET.has(name)) {
            if (!offersCoding()) fail('CAPABILITY_UNAVAILABLE');
            if (name === 'submit_integra_coding') return handleSubmitCoding(safeArgs, signal);
            if (name === 'get_integra_coding_status') return handleGetStatus(safeArgs, signal);
            if (name === 'get_integra_coding_result') {
                if (!hasExactKeys(safeArgs, RESULT_KEYS) || typeof safeArgs.requestId !== 'string' ||
                    typeof safeArgs.jobId !== 'string') fail('INVALID_RESULT_SCHEMA');
                const key = JSON.stringify([safeArgs.requestId, safeArgs.jobId]);
                if (!resultReads.has(key)) {
                    resultReads.set(key, handleGetResult(safeArgs,signal).finally(() => resultReads.delete(key)));
                }
                return structuredClone(await resultReads.get(key));
            }
            if (name === 'cancel_integra_coding') return handleCancel(safeArgs, signal);
        }

        if (!upstream) {
            fail('UNKNOWN_TOOL', { tool: name });
        }

        const upstreamTools = await upstream.listTools();
        const hasUpstreamTool = upstreamTools.some(t => t && t.name === name);
        if (!hasUpstreamTool) {
            fail('UNKNOWN_TOOL', { tool: name });
        }

        const result = await upstream.callTool(name, safeArgs, signal);

        if (name === 'bridge_health') {
            if (!result || typeof result !== 'object' || Array.isArray(result)) {
                fail('UPSTREAM_HEALTH_INVALID');
            }
            const includeCoding = offersCoding();
            const mergedTools = buildToolDescriptors(upstreamTools, includeCoding).map(t => t.name);
            const pCaps = provider.capabilities() || {};
            const isSynthetic = mode === PROVIDER_MODES.SYNTHETIC || pCaps.syntheticOnly === true;
            return {
                ...result,
                tools: mergedTools,
                codingMode: mode,
                codingAvailable: includeCoding,
                ...(includeCoding && Number.isSafeInteger(provider.invocationCount)
                    ? { syntheticProviderCalls: provider.invocationCount } : {}),
                syntheticOnly: isSynthetic,
                cliVersion: typeof pCaps.cliVersion === 'string' ? pCaps.cliVersion : 'UNKNOWN',
                cliCapabilitiesVerified: pCaps.cliCapabilitiesVerified === true,
                providerAvailable: pCaps.providerAvailable === true || pCaps.available === true,
                proposalOnly: pCaps.proposalOnly !== false,
                preventiveToolRestrictionsVerified: pCaps.preventiveToolRestrictionsVerified === true,
                realInvocationEnabled: pCaps.realInvocationEnabled === true,
                quotaMode: typeof pCaps.quotaMode === 'string' ? pCaps.quotaMode : (isSynthetic ? 'SYNTHETIC' : 'DISABLED'),
                production: POLICY_INVARIANTS.production,
                dispatchAuthorized: POLICY_INVARIANTS.dispatchAuthorized,
                tokenUsageSupported: false,
                liveAgent: false,
                policyInvariants: { ...POLICY_INVARIANTS }
            };
        }

        return result;
    }

    return {
        mode,
        listTools,
        callTool,
        getCapabilities() {
            const pCaps = provider.capabilities() || {};
            const isSynthetic = mode === PROVIDER_MODES.SYNTHETIC || pCaps.syntheticOnly === true;
            return {
                mode,
                available: offersCoding(),
                syntheticOnly: isSynthetic,
                supportsCoding: isActiveMode && pCaps.supportsCoding === true,
                tokenUsageSupported: false,
                cliVersion: typeof pCaps.cliVersion === 'string' ? pCaps.cliVersion : 'UNKNOWN',
                cliCapabilitiesVerified: pCaps.cliCapabilitiesVerified === true,
                providerAvailable: pCaps.providerAvailable === true || pCaps.available === true,
                proposalOnly: pCaps.proposalOnly !== false,
                preventiveToolRestrictionsVerified: pCaps.preventiveToolRestrictionsVerified === true,
                realInvocationEnabled: pCaps.realInvocationEnabled === true,
                quotaMode: typeof pCaps.quotaMode === 'string' ? pCaps.quotaMode : (isSynthetic ? 'SYNTHETIC' : 'DISABLED'),
                codingMode: mode,
                production: POLICY_INVARIANTS.production,
                dispatchAuthorized: POLICY_INVARIANTS.dispatchAuthorized,
                proposedTools: [...PROPOSED_MCP_TOOLS],
                existingProxyTools: [...EXISTING_PROXY_TOOLS],
                policyInvariants: { ...POLICY_INVARIANTS }
            };
        }
    };
}

module.exports = {
    RouterError,
    EXISTING_TOOLS_SET,
    PROPOSED_TOOLS_SET,
    buildToolDescriptors,
    createSyntheticUpstreamTransport,
    createCodingRouter
};
