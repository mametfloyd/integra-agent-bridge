'use strict';
/**
 * RC21 MCP multi-file coding delegation engine, task lifecycle state machine,
 * persistent task ledger, quota reservation, crash recovery, and MCP transport
 * adapter compatible with ci/repair-mcp.cjs call(name, args, signal).
 *
 * Offline-only, pure Node.js standard library. Zero third-party dependencies.
 * Never claims proposed MCP tools are installed on any live proxy server.
 * Never reinterprets submit_review as authorization for unrestricted coding.
 * Never executes model-generated code or modifies active repository checkouts.
 */
const fs = require('node:fs');
const path = require('node:path');
const { isDeepStrictEqual } = require('node:util');
const { setTimeout: delay } = require('node:timers/promises');
const {
    sha256,
    canonicalJson,
    assertSafeRootDir,
    assertSafeDescendant,
    writeFileAtomic
} = require('./service-recovery.cjs');
const {
    MILESTONE,
    HARD_LIMITS,
    POLICY_INVARIANTS,
    validateDelegationPath,
    assertNoPathCollisions,
    computeSourceDigest,
    validateCodingResult,
    generateUnifiedPatch,
    storeDraftArtifact,
    assertStorageOutsideForbiddenRoots,
    verifyStoredDraft,
    buildCompactSummary
} = require('./multifile-artifacts.cjs');

const TASK_SCHEMA_VERSION = 1;
const UUID_V4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SHA1_COMMIT_RE = /^[0-9a-f]{40}$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const PROJECT_ID_RE = /^[a-z0-9][a-z0-9._-]{1,62}[a-z0-9]$/i;

const PROPOSED_MCP_TOOLS = Object.freeze([
    'submit_integra_coding',
    'get_integra_coding_status',
    'get_integra_coding_result',
    'cancel_integra_coding'
]);

const EXISTING_PROXY_TOOLS = Object.freeze([
    'bridge_health',
    'submit_review',
    'get_task_status',
    'get_task_result',
    'cancel_task',
    'create_integra_draft',
    'create_integra_multidraft',
    'integra_text_repair',
    'integra_verify_audited'
]);

const STATES = Object.freeze({
    CREATED: 'CREATED',
    VALIDATED: 'VALIDATED',
    RESERVED: 'RESERVED',
    SUBMITTED: 'SUBMITTED',
    RUNNING: 'RUNNING',
    RESULT_RECEIVED: 'RESULT_RECEIVED',
    DRAFT_VALIDATED: 'DRAFT_VALIDATED',
    AUDIT_REQUIRED: 'AUDIT_REQUIRED',
    REJECTED: 'REJECTED',
    CANCELLED: 'CANCELLED',
    TIMED_OUT: 'TIMED_OUT',
    RECONCILE_REQUIRED: 'RECONCILE_REQUIRED',
    CAPABILITY_UNAVAILABLE: 'CAPABILITY_UNAVAILABLE'
});

const TERMINAL_STATES = Object.freeze(new Set([
    STATES.AUDIT_REQUIRED,
    STATES.REJECTED,
    STATES.CANCELLED,
    STATES.TIMED_OUT,
    STATES.RECONCILE_REQUIRED,
    STATES.CAPABILITY_UNAVAILABLE
]));

const ALLOWED_TRANSITIONS = Object.freeze({
    [STATES.CREATED]: new Set([STATES.VALIDATED, STATES.REJECTED, STATES.CANCELLED]),
    [STATES.VALIDATED]: new Set([
        STATES.RESERVED,
        STATES.CAPABILITY_UNAVAILABLE,
        STATES.REJECTED,
        STATES.CANCELLED,
        STATES.TIMED_OUT
    ]),
    [STATES.RESERVED]: new Set([
        STATES.SUBMITTED,
        STATES.RECONCILE_REQUIRED,
        STATES.CANCELLED,
        STATES.TIMED_OUT,
        STATES.CAPABILITY_UNAVAILABLE
    ]),
    [STATES.SUBMITTED]: new Set([
        STATES.RUNNING,
        STATES.RESULT_RECEIVED,
        STATES.CANCELLED,
        STATES.TIMED_OUT,
        STATES.RECONCILE_REQUIRED,
        STATES.REJECTED
    ]),
    [STATES.RUNNING]: new Set([
        STATES.RUNNING,
        STATES.RESULT_RECEIVED,
        STATES.CANCELLED,
        STATES.TIMED_OUT,
        STATES.RECONCILE_REQUIRED,
        STATES.REJECTED
    ]),
    [STATES.RESULT_RECEIVED]: new Set([
        STATES.DRAFT_VALIDATED,
        STATES.REJECTED,
        STATES.RECONCILE_REQUIRED
    ]),
    [STATES.DRAFT_VALIDATED]: new Set([
        STATES.AUDIT_REQUIRED,
        STATES.REJECTED,
        STATES.RECONCILE_REQUIRED
    ]),
    [STATES.AUDIT_REQUIRED]: new Set(),
    [STATES.REJECTED]: new Set(),
    [STATES.CANCELLED]: new Set(),
    [STATES.TIMED_OUT]: new Set(),
    [STATES.RECONCILE_REQUIRED]: new Set(),
    [STATES.CAPABILITY_UNAVAILABLE]: new Set()
});

const TASK_SPEC_KEYS = Object.freeze([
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
    'schemaVersion'
]);

const LIMITS_KEYS = Object.freeze([
    'maxAttempts',
    'maxDurationMs',
    'maxFileBytes',
    'maxFiles',
    'maxTotalBytes'
]);

const SAFETY_POLICY_DEFAULTS = Object.freeze({
    production: 'BLOCKED',
    dispatchAuthorized: false,
    liveAgent: false,
    generatedCodeExecuted: false,
    autoMerge: false,
    autoDeploy: false,
    allowDelete: false,
    allowRename: false,
    allowBinary: false,
    allowExecutableInstall: false
});

const TOOL_SCHEMAS = Object.freeze({
    submit_integra_coding: {
        inputSchema: {
            type: 'object',
            additionalProperties: false,
            required: [
                'schemaVersion',
                'requestId',
                'project',
                'baseCommit',
                'sourceDigest',
                'approvedSourcePaths',
                'approvedOutputPaths',
                'objective',
                'acceptanceCriteria',
                'limits',
                'deadline',
                'safetyPolicy',
                'sources'
            ],
            properties: {
                schemaVersion: { const: 1 },
                requestId: { type: 'string', pattern: 'UUIDv4' },
                project: { type: 'string', minLength: 3, maxLength: 64 },
                baseCommit: { type: 'string', pattern: '^[0-9a-f]{40}$' },
                sourceDigest: { type: 'string', pattern: '^[0-9a-f]{64}$' },
                approvedSourcePaths: { type: 'array', minItems: 1, maxItems: 50 },
                approvedOutputPaths: { type: 'array', minItems: 1, maxItems: HARD_LIMITS.maxFiles },
                objective: { type: 'string', minLength: 1, maxLength: 8000 },
                acceptanceCriteria: { type: 'array', minItems: 1, maxItems: 20 },
                limits: {
                    type: 'object',
                    additionalProperties: false,
                    required: [...LIMITS_KEYS],
                    properties: {
                        maxFiles: { type: 'integer', minimum: 1, maximum: HARD_LIMITS.maxFiles },
                        maxFileBytes: { type: 'integer', minimum: 1, maximum: HARD_LIMITS.maxFileBytes },
                        maxTotalBytes: { type: 'integer', minimum: 1, maximum: HARD_LIMITS.maxTotalBytes },
                        maxAttempts: { type: 'integer', minimum: 1, maximum: HARD_LIMITS.maxAttempts },
                        maxDurationMs: { type: 'integer', minimum: 1000, maximum: HARD_LIMITS.maxDurationMs }
                    }
                },
                deadline: { type: 'string', format: 'date-time' },
                safetyPolicy: { type: 'object', const: SAFETY_POLICY_DEFAULTS },
                sources: { type: 'object' }
            }
        },
        outputSchema: {
            type: 'object',
            additionalProperties: false,
            required: ['requestId', 'jobId', 'project', 'baseCommit', 'sourceDigest', 'status', 'testsExecuted', 'policyInvariants'],
            properties: {
                requestId: { type: 'string' },
                jobId: { type: 'string' },
                project: { type: 'string' },
                baseCommit: { type: 'string' },
                sourceDigest: { type: 'string' },
                status: { enum: ['queued', 'running', 'succeeded'] },
                testsExecuted: { const: false },
                policyInvariants: { type: 'object' }
            }
        }
    },
    get_integra_coding_status: {
        inputSchema: {
            type: 'object',
            additionalProperties: false,
            required: ['requestId', 'jobId'],
            properties: {
                requestId: { type: 'string' },
                jobId: { type: 'string' }
            }
        },
        outputSchema: {
            type: 'object',
            additionalProperties: false,
            required: ['requestId', 'jobId', 'status'],
            properties: {
                requestId: { type: 'string' },
                jobId: { type: 'string' },
                status: { enum: ['queued', 'running', 'succeeded', 'failed', 'cancelled'] },
                tokenUsage: { type: 'string' }
            }
        }
    },
    get_integra_coding_result: {
        inputSchema: {
            type: 'object',
            additionalProperties: false,
            required: ['requestId', 'jobId'],
            properties: {
                requestId: { type: 'string' },
                jobId: { type: 'string' }
            }
        },
        outputSchema: {
            type: 'object',
            additionalProperties: false,
            required: [
                'requestId',
                'jobId',
                'project',
                'baseCommit',
                'sourceDigest',
                'summary',
                'files',
                'proposedTests',
                'implementationNotes',
                'limitations'
            ]
        }
    },
    cancel_integra_coding: {
        inputSchema: {
            type: 'object',
            additionalProperties: false,
            required: ['requestId', 'jobId'],
            properties: {
                requestId: { type: 'string' },
                jobId: { type: 'string' },
                reason: { type: 'string', maxLength: 500 }
            }
        },
        outputSchema: {
            type: 'object',
            additionalProperties: false,
            required: ['requestId', 'jobId', 'cancelled', 'status'],
            properties: {
                requestId: { type: 'string' },
                jobId: { type: 'string' },
                cancelled: { type: 'boolean' },
                status: { enum: ['cancelled', 'already_completed', 'unknown'] }
            }
        }
    }
});

class DelegationError extends Error {
    constructor(code, details = null) {
        super(code);
        this.name = 'DelegationError';
        this.code = code;
        if (details !== null) this.details = details;
    }
}

function fail(code, details = null) {
    throw new DelegationError(code, details);
}

function hasExactKeys(obj, expectedKeys) {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return false;
    const actual = Object.keys(obj);
    for (const k of actual) {
        if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
            fail('UNSAFE_JSON_KEY');
        }
    }
    return isDeepStrictEqual([...actual].sort(), [...expectedKeys].sort());
}

function isIsoUtcTimestamp(value) {
    if (typeof value !== 'string') return false;
    const ms = Date.parse(value);
    return Number.isFinite(ms) && new Date(ms).toISOString() === value;
}

function assertTransition(fromState, toState) {
    const allowed = ALLOWED_TRANSITIONS[fromState];
    if (!allowed || !allowed.has(toState)) {
        fail('ILLEGAL_STATE_TRANSITION', { from: fromState, to: toState });
    }
}

function validateTaskSpec(input, options = {}) {
    if (!hasExactKeys(input, TASK_SPEC_KEYS)) fail('INVALID_TASK_SPEC_SCHEMA');
    if (input.schemaVersion !== TASK_SCHEMA_VERSION) fail('UNSUPPORTED_SCHEMA_VERSION');
    if (typeof input.requestId !== 'string' || !UUID_V4_RE.test(input.requestId)) {
        fail('INVALID_REQUEST_ID');
    }
    if (typeof input.project !== 'string' || !PROJECT_ID_RE.test(input.project)) {
        fail('INVALID_PROJECT_ID');
    }
    if (!Array.isArray(options.authorizedProjects) || !options.authorizedProjects.includes(input.project)) {
        fail('UNAUTHORIZED_PROJECT', { project: input.project });
    }
    if (typeof input.baseCommit !== 'string' || !SHA1_COMMIT_RE.test(input.baseCommit)) {
        fail('INVALID_BASE_COMMIT');
    }

    if (!hasExactKeys(input.limits, LIMITS_KEYS)) fail('INVALID_LIMITS_SCHEMA');
    const limits = {};
    for (const key of LIMITS_KEYS) {
        const val = input.limits[key];
        if (!Number.isInteger(val) || val < 1) fail('INVALID_LIMIT_VALUE', { key });
        if (val > HARD_LIMITS[key]) fail('HARD_LIMIT_EXCEEDED', { key, requested: val, hardMax: HARD_LIMITS[key] });
        limits[key] = val;
    }

    if (!Array.isArray(input.approvedSourcePaths) || input.approvedSourcePaths.length === 0 || input.approvedSourcePaths.length > 50) {
        fail('INVALID_APPROVED_SOURCE_PATHS');
    }
    const approvedSourcePaths = input.approvedSourcePaths.map(validateDelegationPath);
    assertNoPathCollisions(approvedSourcePaths);

    if (!Array.isArray(input.approvedOutputPaths) || input.approvedOutputPaths.length === 0) {
        fail('INVALID_APPROVED_OUTPUT_PATHS');
    }
    if (input.approvedOutputPaths.length > limits.maxFiles) {
        fail('MAX_FILES_EXCEEDED');
    }
    const approvedOutputPaths = input.approvedOutputPaths.map(validateDelegationPath);
    assertNoPathCollisions(approvedOutputPaths);

    if (typeof input.objective !== 'string' || !input.objective.trim() || input.objective.length > 8000) {
        fail('INVALID_OBJECTIVE');
    }
    if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]/.test(input.objective)) {
        fail('INVALID_OBJECTIVE');
    }

    if (!Array.isArray(input.acceptanceCriteria) || input.acceptanceCriteria.length === 0 || input.acceptanceCriteria.length > 20) {
        fail('INVALID_ACCEPTANCE_CRITERIA');
    }
    const acceptanceCriteria = input.acceptanceCriteria.map(c => {
        if (typeof c !== 'string' || !c.trim() || c.length > 1000) fail('INVALID_ACCEPTANCE_CRITERION');
        if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]/.test(c)) fail('INVALID_ACCEPTANCE_CRITERION');
        return c.trim();
    });

    if (!isIsoUtcTimestamp(input.deadline)) fail('INVALID_DEADLINE');
    const nowMs = typeof options.nowMs === 'number' ? options.nowMs : Date.now();
    const deadlineMs = Date.parse(input.deadline);
    if (deadlineMs <= nowMs) fail('DEADLINE_ALREADY_EXPIRED');
    if (deadlineMs - nowMs > limits.maxDurationMs) {
        fail('DEADLINE_EXCEEDS_MAX_DURATION');
    }

    if (!hasExactKeys(input.safetyPolicy, Object.keys(SAFETY_POLICY_DEFAULTS))) {
        fail('INVALID_SAFETY_POLICY');
    }
    for (const [k, expected] of Object.entries(SAFETY_POLICY_DEFAULTS)) {
        if (input.safetyPolicy[k] !== expected) {
            fail('SAFETY_POLICY_VIOLATION', { key: k });
        }
    }

    const normalized = {
        schemaVersion: TASK_SCHEMA_VERSION,
        requestId: input.requestId,
        project: input.project,
        baseCommit: input.baseCommit,
        approvedSourcePaths: [...approvedSourcePaths].sort(),
        approvedOutputPaths: [...approvedOutputPaths].sort(),
        objective: input.objective.trim(),
        acceptanceCriteria,
        limits,
        deadline: input.deadline,
        safetyPolicy: { ...SAFETY_POLICY_DEFAULTS }
    };
    const specDigest = sha256(Buffer.from(canonicalJson(normalized), 'utf8'));
    return { spec: normalized, specDigest };
}

function getTaskDir(stateRoot, requestId) {
    if (typeof requestId !== 'string' || !UUID_V4_RE.test(requestId)) fail('INVALID_REQUEST_ID');
    const cleanRoot = assertSafeRootDir(stateRoot);
    const tasksDir = path.join(cleanRoot, 'tasks');
    if (!fs.existsSync(tasksDir)) {
        fs.mkdirSync(tasksDir, { recursive: false, mode: 0o700 });
    }
    assertSafeDescendant(cleanRoot, 'tasks', 'directory');
    if (fs.lstatSync(path.join(tasksDir, requestId), {throwIfNoEntry:false})) {
        assertSafeDescendant(tasksDir, requestId, 'directory');
    }
    return path.join(tasksDir, requestId);
}

function readJsonStrict(filePath) {
    const stat = fs.lstatSync(filePath, { throwIfNoEntry: false });
    if (!stat || !stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1) return null;
    if (stat.size > 512 * 1024) fail('LEDGER_FILE_TOO_LARGE');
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

class TaskLedger {
    constructor(stateRoot) {
        this.stateRoot = assertSafeRootDir(stateRoot);
    }

    initTask(spec, specDigest, sourceDigest) {
        const dir = getTaskDir(this.stateRoot, spec.requestId);
        const statePath = path.join(dir, 'state.json');
        const specPath = path.join(dir, 'spec.json');
        if (fs.existsSync(dir)) {
            const existingSpec = readJsonStrict(specPath);
            if (!existingSpec || existingSpec.specDigest !== specDigest || existingSpec.sourceDigest !== sourceDigest) {
                fail('DUPLICATE_REQUEST_ID_CONFLICT');
            }
            const prior = this.readState(spec.requestId);
            if (prior.requestId !== spec.requestId || prior.specDigest !== specDigest ||
                prior.sourceDigest !== sourceDigest) fail('LEDGER_IDENTITY_MISMATCH');
            return { state: prior, reused: true };
        }
        fs.mkdirSync(dir, { recursive: false, mode: 0o700 });
        writeJsonExclusive(specPath, {
            milestone: MILESTONE,
            spec,
            specDigest,
            sourceDigest
        });
        const state = {
            milestone: MILESTONE,
            requestId: spec.requestId,
            specDigest,
            sourceDigest,
            jobId: null,
            status: STATES.CREATED,
            history: [{ at: new Date().toISOString(), status: STATES.CREATED }],
            modelSubmissionCount: 0,
            remainingAttemptBudget: spec.limits.maxAttempts,
            changedPaths: [],
            diffStats: null,
            artifactDigest: null,
            validationOutcome: 'PENDING',
            tokenUsage: 'UNKNOWN',
            resultDigest: null,
            lastError: null,
            updatedAt: new Date().toISOString()
        };
        writeFileAtomic(statePath, JSON.stringify(state, null, 2) + '\n');
        return { state, reused: false };
    }

    readState(requestId) {
        const dir = getTaskDir(this.stateRoot, requestId);
        const state = readJsonStrict(path.join(dir, 'state.json'));
        if (!state) fail('TASK_NOT_FOUND');
        return state;
    }

    transition(requestId, toState, patch = {}) {
        const dir = getTaskDir(this.stateRoot, requestId);
        const current = this.readState(requestId);
        assertTransition(current.status, toState);
        const at = new Date().toISOString();
        const next = {
            ...current,
            ...patch,
            status: toState,
            history: [...current.history, { at, status: toState }],
            updatedAt: at
        };
        writeFileAtomic(path.join(dir, 'state.json'), JSON.stringify(next, null, 2) + '\n');
        return next;
    }

    reserveQuota(requestId, attemptNumber, maxAttempts) {
        const dir = getTaskDir(this.stateRoot, requestId);
        const state = this.readState(requestId);
        if (state.modelSubmissionCount >= maxAttempts) {
            fail('QUOTA_EXHAUSTED');
        }
        const reservationPath = path.join(dir, `reservation-${attemptNumber}.json`);
        writeJsonExclusive(reservationPath, {
            milestone: MILESTONE,
            requestId,
            specDigest: state.specDigest,
            attempt: attemptNumber,
            reservedAt: new Date().toISOString()
        });
        return this.transition(requestId, STATES.RESERVED, {
            modelSubmissionCount: state.modelSubmissionCount + 1,
            remainingAttemptBudget: Math.max(0, maxAttempts - (state.modelSubmissionCount + 1))
        });
    }

    recordReceipt(requestId, receipt) {
        const dir = getTaskDir(this.stateRoot, requestId);
        const receiptPath = path.join(dir, `receipt-${receipt.attempt || 1}.json`);
        writeJsonExclusive(receiptPath, {
            milestone: MILESTONE,
            ...receipt,
            recordedAt: new Date().toISOString()
        });
    }

    hasReceipt(requestId, attemptNumber) {
        const dir = getTaskDir(this.stateRoot, requestId);
        return fs.existsSync(path.join(dir, `receipt-${attemptNumber}.json`));
    }

    hasReservation(requestId, attemptNumber) {
        const dir = getTaskDir(this.stateRoot, requestId);
        return fs.existsSync(path.join(dir, `reservation-${attemptNumber}.json`));
    }

    recoverTask(requestId) {
        const state = this.readState(requestId);
        if (TERMINAL_STATES.has(state.status)) {
            return { recovered: false, reason: 'ALREADY_TERMINAL', state };
        }
        if ([STATES.RESULT_RECEIVED, STATES.DRAFT_VALIDATED].includes(state.status)) {
            const next = this.transition(requestId, STATES.RECONCILE_REQUIRED, {lastError: 'INTERRUPTED_AFTER_RESULT'});
            return {recovered:true, reason:'INTERRUPTED_AFTER_RESULT', state:next};
        }
        const hasRes1 = this.hasReservation(requestId, 1);
        const hasRec1 = this.hasReceipt(requestId, 1);
        if (state.status === STATES.RESERVED || (hasRes1 && !hasRec1 && !state.jobId)) {
            const next = this.transition(requestId, STATES.RECONCILE_REQUIRED, {
                lastError: 'INTERRUPTED_AFTER_QUOTA_RESERVATION'
            });
            return { recovered: true, reason: 'LOST_SUBMISSION_RECEIPT', state: next };
        }
        return { recovered: false, reason: 'RESUMABLE', state };
    }
}

function isCapabilityError(err) {
    const msg = String(err && (err.code || err.message) || '');
    return /CAPABILITY_UNAVAILABLE|TOOL_NOT_FOUND|UNKNOWN_TOOL|METHOD_NOT_FOUND|UNSUPPORTED_TOOL/i.test(msg);
}

function createMcpCodingAdapter(call, options = {}) {
    if (typeof call !== 'function') fail('INVALID_MCP_CALL_FN');
    const timeoutMs = Number.isInteger(options.timeoutMs) && options.timeoutMs > 0 ? options.timeoutMs : 30000;
    const wait = typeof options.wait === 'function' ? options.wait : delay;

    async function invoke(name, args) {
        const controller = new AbortController();
        let timer;
        try {
            const timeoutPromise = new Promise((_, reject) => {
                timer = setTimeout(() => {
                    controller.abort();
                    reject(new DelegationError('MCP_CALL_TIMEOUT'));
                }, timeoutMs);
            });
            return await Promise.race([call(name, args, controller.signal), timeoutPromise]);
        } finally {
            clearTimeout(timer);
        }
    }

    return {
        wait,
        async negotiateCapabilities(project) {
            const health = await invoke('bridge_health', {});
            if (!health || typeof health !== 'object') {
                return { supported: false, reason: 'HEALTH_INVALID', missingTools: [...PROPOSED_MCP_TOOLS] };
            }
            if (!Array.isArray(health.projects) || !health.projects.includes(project) ||
                health.readyForLiveProbe !== true || health.reviewPolicyPresent !== true) {
                return { supported: false, reason: 'PROJECT_NOT_AUTHORIZED_ON_PROXY', missingTools: [] };
            }
            const advertised = Array.isArray(health.tools)
                ? health.tools
                : Array.isArray(health.capabilities)
                    ? health.capabilities
                    : null;
            if (!advertised) {
                // Existing 9-tool proxies do not expose RC21 coding tools.
                // Never reinterpret submit_review as authorization for coding.
                return {
                    supported: false,
                    reason: 'CODING_TOOLS_NOT_ADVERTISED',
                    missingTools: [...PROPOSED_MCP_TOOLS]
                };
            }
            const missingTools = PROPOSED_MCP_TOOLS.filter(t => !advertised.includes(t));
            if (missingTools.length > 0) {
                return {
                    supported: false,
                    reason: 'CODING_TOOLS_MISSING',
                    missingTools
                };
            }
            return {
                supported: true,
                reason: 'OK',
                missingTools: [],
                tokenUsageSupported: health.tokenUsageSupported === true
            };
        },
        async submitCoding(payload) {
            try {
                return await invoke('submit_integra_coding', payload);
            } catch (err) {
                if (isCapabilityError(err)) fail('CAPABILITY_UNAVAILABLE');
                throw err;
            }
        },
        async getCodingStatus(requestId, jobId) {
            try {
                return await invoke('get_integra_coding_status', { requestId, jobId });
            } catch (err) {
                if (isCapabilityError(err)) fail('CAPABILITY_UNAVAILABLE');
                throw err;
            }
        },
        async getCodingResult(requestId, jobId) {
            try {
                return await invoke('get_integra_coding_result', { requestId, jobId });
            } catch (err) {
                if (isCapabilityError(err)) fail('CAPABILITY_UNAVAILABLE');
                throw err;
            }
        },
        async cancelCoding(requestId, jobId, reason = 'operator_or_policy_cancel') {
            try {
                return await invoke('cancel_integra_coding', { requestId, jobId, reason });
            } catch (err) {
                if (isCapabilityError(err)) fail('CAPABILITY_UNAVAILABLE');
                throw err;
            }
        }
    };
}

function createMockMcpTransport(options = {}) {
    const advertisedTools = options.advertisedTools || [...EXISTING_PROXY_TOOLS, ...PROPOSED_MCP_TOOLS];
    const authorizedProjects = options.authorizedProjects || ['integra-agent-bridge'];
    const calls = [];
    const jobs = new Map();

    async function call(name, args, signal) {
        if (signal && signal.aborted) fail('ABORTED');
        calls.push({ name, args: args ? JSON.parse(JSON.stringify(args)) : args });
        if (typeof options.onCall === 'function') {
            const override = await options.onCall(name, args, signal, { calls, jobs });
            if (override !== undefined) return override;
        }
        if (name === 'bridge_health') {
            return {
                readyForLiveProbe: true,
                reviewPolicyPresent: true,
                projects: [...authorizedProjects],
                tools: [...advertisedTools],
                production: 'BLOCKED'
            };
        }
        if (!advertisedTools.includes(name)) {
            fail('CAPABILITY_UNAVAILABLE', { tool: name });
        }
        if (name === 'submit_integra_coding') {
            const jobId = options.makeJobId
                ? options.makeJobId(args)
                : `mock-job-${args.requestId.slice(0, 8)}`;
            if (typeof options.submitBehavior === 'function') {
                return options.submitBehavior(args, jobId, jobs);
            }
            const job = {
                requestId: args.requestId,
                jobId,
                project: args.project,
                baseCommit: args.baseCommit,
                sourceDigest: args.sourceDigest,
                polls: 0,
                cancelled: false,
                status: 'queued'
            };
            jobs.set(jobId, job);
            return {
                requestId: args.requestId,
                jobId,
                project: args.project,
                baseCommit: args.baseCommit,
                sourceDigest: args.sourceDigest,
                status: 'queued',
                testsExecuted: false,
                policyInvariants: { ...POLICY_INVARIANTS }
            };
        }
        if (name === 'get_integra_coding_status') {
            const job = jobs.get(args.jobId);
            if (!job || job.requestId !== args.requestId) fail('UNKNOWN_JOB');
            job.polls += 1;
            const readyAtPoll = Number.isInteger(options.readyAtPoll) ? options.readyAtPoll : 2;
            if (job.cancelled) {
                job.status = 'cancelled';
            } else if (job.polls >= readyAtPoll) {
                job.status = 'succeeded';
            } else {
                job.status = 'running';
            }
            return {
                requestId: job.requestId,
                jobId: job.jobId,
                status: job.status,
                tokenUsage: options.tokenUsage || 'UNKNOWN'
            };
        }
        if (name === 'get_integra_coding_result') {
            const job = jobs.get(args.jobId);
            if (!job || job.requestId !== args.requestId) fail('UNKNOWN_JOB');
            if (typeof options.buildResult === 'function') {
                return options.buildResult(job);
            }
            fail('MOCK_RESULT_NOT_CONFIGURED');
        }
        if (name === 'cancel_integra_coding') {
            const job = jobs.get(args.jobId);
            if (!job || job.requestId !== args.requestId) {
                return { requestId: args.requestId, jobId: args.jobId, cancelled: false, status: 'unknown' };
            }
            job.cancelled = true;
            job.status = 'cancelled';
            return { requestId: job.requestId, jobId: job.jobId, cancelled: true, status: 'cancelled' };
        }
        fail('CAPABILITY_UNAVAILABLE', { tool: name });
    }

    return { call, calls, jobs };
}

async function runDelegationTask({
    specInput,
    originalFiles,
    stateRoot,
    storageRoot,
    forbiddenRoots = [],
    authorizedProjects = [],
    adapter,
    maxPolls = 10,
    pollIntervalMs = 0,
    signal = null,
    nowMs = Date.now
}) {
    let spec;
    let specDigest;
    try {
        const validated = validateTaskSpec(specInput, {
            authorizedProjects,
            nowMs: nowMs()
        });
        spec = validated.spec;
        specDigest = validated.specDigest;
    } catch (err) {
        return buildCompactSummary({
            requestId: specInput && typeof specInput.requestId === 'string' ? specInput.requestId : null,
            status: STATES.REJECTED,
            validationOutcome: 'REJECTED',
            lastError: err.code || err.message,
            modelSubmissionCount: 0,
            remainingAttemptBudget: 0
        });
    }

    let sourceDigest;
    try {
        if (!isDeepStrictEqual(Object.keys(originalFiles || {}).sort(), [...spec.approvedSourcePaths].sort())) {
            fail('SOURCE_PATH_MISMATCH');
        }
        assertNoPathCollisions([...new Set([...spec.approvedSourcePaths, ...spec.approvedOutputPaths])]);
        sourceDigest = computeSourceDigest(originalFiles || {});
        assertStorageOutsideForbiddenRoots(stateRoot, forbiddenRoots);
        assertStorageOutsideForbiddenRoots(storageRoot, forbiddenRoots);
        if (!Number.isInteger(maxPolls) || maxPolls < 1 || maxPolls > 100 ||
            !Number.isInteger(pollIntervalMs) || pollIntervalMs < 0 || pollIntervalMs > 30000) fail('INVALID_POLL_POLICY');
    } catch (err) {
        return buildCompactSummary({
            requestId: spec.requestId,
            status: STATES.REJECTED,
            validationOutcome: 'REJECTED',
            lastError: err.code || err.message,
            modelSubmissionCount: 0,
            remainingAttemptBudget: spec.limits.maxAttempts
        });
    }

    const ledger = new TaskLedger(stateRoot);
    const { state: initialState, reused } = ledger.initTask(spec, specDigest, sourceDigest);
    if (reused) {
        if (initialState.status === STATES.AUDIT_REQUIRED) {
            if (!SHA256_RE.test(initialState.artifactDigest)) fail('ARTIFACT_DIGEST_MISMATCH');
            verifyStoredDraft(storageRoot, spec.requestId, initialState.artifactDigest);
        }
        if (TERMINAL_STATES.has(initialState.status)) {
            return buildCompactSummary(initialState);
        }
        const recovery = ledger.recoverTask(spec.requestId);
        if (TERMINAL_STATES.has(recovery.state.status)) {
            return buildCompactSummary(recovery.state);
        }
    }

    let state = initialState;
    if (state.status === STATES.CREATED) {
        state = ledger.transition(spec.requestId, STATES.VALIDATED);
    }

    if (signal && signal.aborted) {
        state = ledger.transition(spec.requestId, STATES.CANCELLED, {
            validationOutcome: 'CANCELLED',
            lastError: 'CANCELLED_BEFORE_SUBMIT'
        });
        return buildCompactSummary(state);
    }

    let cap;
    try {
        cap = await adapter.negotiateCapabilities(spec.project);
    } catch {
        cap = {supported:false, reason:'HEALTH_UNAVAILABLE'};
    }
    if (!cap.supported) {
        state = ledger.transition(spec.requestId, state.jobId ? STATES.RECONCILE_REQUIRED : STATES.CAPABILITY_UNAVAILABLE, {
            validationOutcome: 'CAPABILITY_UNAVAILABLE',
            lastError: cap.reason
        });
        return buildCompactSummary(state);
    }

    const deadlineMs = Date.parse(spec.deadline);
    if (nowMs() >= deadlineMs) {
        state = ledger.transition(spec.requestId, STATES.TIMED_OUT, {
            validationOutcome: 'TIMED_OUT',
            lastError: 'DEADLINE_EXPIRED_BEFORE_SUBMIT'
        });
        return buildCompactSummary(state);
    }

    if (signal?.aborted) {
        return buildCompactSummary(ledger.transition(spec.requestId, STATES.CANCELLED, {lastError:'CANCELLED_BEFORE_SUBMIT'}));
    }
    // Reserve quota exclusively BEFORE submitting to model.
    if (state.status === STATES.VALIDATED) {
        const attemptNumber = state.modelSubmissionCount + 1;
        try {
            state = ledger.reserveQuota(spec.requestId, attemptNumber, spec.limits.maxAttempts);
        } catch (err) {
            state = ledger.transition(spec.requestId, STATES.REJECTED, {
                validationOutcome: 'QUOTA_EXHAUSTED',
                lastError: err.code || err.message
            });
            return buildCompactSummary(state);
        }

        let ack;
        try {
            ack = await adapter.submitCoding({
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
                sources: originalFiles
            });
        } catch (err) {
            const targetState = err && err.code === 'CAPABILITY_UNAVAILABLE'
                ? STATES.CAPABILITY_UNAVAILABLE
                : STATES.RECONCILE_REQUIRED;
            state = ledger.transition(spec.requestId, targetState, {
                validationOutcome: targetState,
                lastError: err.code || err.message || 'SUBMISSION_DELIVERY_UNCERTAIN'
            });
            return buildCompactSummary(state);
        }

        if (
            !ack ||
            typeof ack !== 'object' ||
            !hasExactKeys(ack, ['requestId','jobId','project','baseCommit','sourceDigest','status','testsExecuted','policyInvariants']) ||
            ack.requestId !== spec.requestId ||
            ack.project !== spec.project ||
            ack.baseCommit !== spec.baseCommit ||
            ack.sourceDigest !== sourceDigest ||
            ack.testsExecuted !== false ||
            !isDeepStrictEqual(ack.policyInvariants, POLICY_INVARIANTS) ||
            typeof ack.jobId !== 'string' ||
            !/^[A-Za-z0-9._-]{1,128}$/.test(ack.jobId) ||
            !['queued', 'running', 'succeeded'].includes(ack.status)
        ) {
            state = ledger.transition(spec.requestId, STATES.RECONCILE_REQUIRED, {
                validationOutcome: 'RECONCILE_REQUIRED',
                lastError: 'INVALID_SUBMISSION_ACK'
            });
            return buildCompactSummary(state);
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

    // Bounded status polling (never retrieves full source content).
    let ready = false;
    for (let poll = 0; poll < maxPolls; poll++) {
        if (signal && signal.aborted) {
            try {
                await adapter.cancelCoding(spec.requestId, state.jobId, 'caller_aborted');
            } catch {
                // Best-effort remote cancellation; local state becomes CANCELLED.
            }
            state = ledger.transition(spec.requestId, STATES.CANCELLED, {
                validationOutcome: 'CANCELLED',
                lastError: 'CANCELLED_DURING_POLLING'
            });
            return buildCompactSummary(state);
        }
        if (nowMs() >= deadlineMs) {
            try {
                await adapter.cancelCoding(spec.requestId, state.jobId, 'deadline_exceeded');
            } catch {
                // Best-effort remote cancellation.
            }
            state = ledger.transition(spec.requestId, STATES.TIMED_OUT, {
                validationOutcome: 'TIMED_OUT',
                lastError: 'DEADLINE_EXPIRED_DURING_POLLING'
            });
            return buildCompactSummary(state);
        }

        let statusResp;
        try {
            statusResp = await adapter.getCodingStatus(spec.requestId, state.jobId);
        } catch (err) {
            state = ledger.transition(spec.requestId, STATES.RECONCILE_REQUIRED, {
                validationOutcome: 'RECONCILE_REQUIRED',
                lastError: err.code || err.message
            });
            return buildCompactSummary(state);
        }

        if (!statusResp || Object.keys(statusResp).some(k => !['requestId','jobId','status','tokenUsage'].includes(k)) ||
            statusResp.requestId !== spec.requestId || statusResp.jobId !== state.jobId) {
            state = ledger.transition(spec.requestId, STATES.RECONCILE_REQUIRED, {
                validationOutcome: 'RECONCILE_REQUIRED',
                lastError: 'STATUS_IDENTITY_MISMATCH'
            });
            return buildCompactSummary(state);
        }

        const tokenUsage = typeof statusResp.tokenUsage === 'string' && /^[0-9]{1,12}$/.test(statusResp.tokenUsage)
            ? statusResp.tokenUsage.trim()
            : 'UNKNOWN';

        if (statusResp.status === 'succeeded') {
            state = ledger.transition(spec.requestId, STATES.RUNNING, { tokenUsage });
            ready = true;
            break;
        }
        if (statusResp.status === 'cancelled') {
            state = ledger.transition(spec.requestId, STATES.CANCELLED, {
                validationOutcome: 'CANCELLED',
                tokenUsage,
                lastError: 'REMOTE_CANCELLED'
            });
            return buildCompactSummary(state);
        }
        if (statusResp.status === 'failed') {
            state = ledger.transition(spec.requestId, STATES.REJECTED, {
                validationOutcome: 'REMOTE_FAILED',
                tokenUsage,
                lastError: 'REMOTE_JOB_FAILED'
            });
            return buildCompactSummary(state);
        }
        if (statusResp.status !== 'queued' && statusResp.status !== 'running') {
            state = ledger.transition(spec.requestId, STATES.RECONCILE_REQUIRED, {
                validationOutcome: 'RECONCILE_REQUIRED',
                tokenUsage,
                lastError: 'UNKNOWN_REMOTE_STATUS'
            });
            return buildCompactSummary(state);
        }

        state = ledger.transition(spec.requestId, STATES.RUNNING, { tokenUsage });
        if (pollIntervalMs > 0) {
            await adapter.wait(pollIntervalMs);
        }
    }

    if (!ready) {
        state = ledger.transition(spec.requestId, STATES.TIMED_OUT, {
            validationOutcome: 'POLL_LIMIT_EXCEEDED',
            lastError: 'POLL_LIMIT_EXCEEDED'
        });
        return buildCompactSummary(state);
    }

    function stopLateResult() {
        if (!signal?.aborted && nowMs() < deadlineMs) return null;
        const status = signal?.aborted ? STATES.CANCELLED : STATES.TIMED_OUT;
        return buildCompactSummary(ledger.transition(spec.requestId, status, {validationOutcome:status,lastError:'RESULT_WINDOW_CLOSED'}));
    }
    const beforeResult = stopLateResult();
    if (beforeResult) return beforeResult;
    // Automatic result retrieval.
    let rawResult;
    try {
        rawResult = await adapter.getCodingResult(spec.requestId, state.jobId);
    } catch (err) {
        state = ledger.transition(spec.requestId, STATES.RECONCILE_REQUIRED, {
            validationOutcome: 'RECONCILE_REQUIRED',
            lastError: err.code || err.message
        });
        return buildCompactSummary(state);
    }

    const afterResult = stopLateResult();
    if (afterResult) return afterResult;
    let resultDigest;
    try {
        resultDigest = sha256(Buffer.from(canonicalJson(rawResult || null), 'utf8'));
    } catch {
        return buildCompactSummary(ledger.transition(spec.requestId, STATES.REJECTED, {lastError:'INVALID_RESULT'}));
    }
    state = ledger.transition(spec.requestId, STATES.RESULT_RECEIVED, {
        resultDigest
    });

    // Independent validation of all files, hashes, paths, UTF-8, and secrets.
    let validatedResult;
    try {
        validatedResult = validateCodingResult(rawResult, spec, {
            sourceDigest,
            expectedJobId: state.jobId,
            originalFiles: originalFiles || {}
        });
    } catch (err) {
        state = ledger.transition(spec.requestId, STATES.REJECTED, {
            validationOutcome: 'REJECTED',
            lastError: err.code || err.message
        });
        return buildCompactSummary(state);
    }

    state = ledger.transition(spec.requestId, STATES.DRAFT_VALIDATED, {
        changedPaths: validatedResult.files.map(f => f.path),
        validationOutcome: 'VALIDATED'
    });

    // Generate deterministic unified Git patch and persist isolated draft.
    let patchInfo;
    let stored;
    try {
        patchInfo = generateUnifiedPatch(validatedResult.files, originalFiles || {});
        stored = storeDraftArtifact(storageRoot, validatedResult, patchInfo, {
            forbiddenRoots
        });
        verifyStoredDraft(storageRoot, spec.requestId, stored.artifactDigest);
    } catch (err) {
        state = ledger.transition(spec.requestId, STATES.REJECTED, {
            validationOutcome: 'STORAGE_REJECTED',
            lastError: err.code || err.message
        });
        return buildCompactSummary(state);
    }

    state = ledger.transition(spec.requestId, STATES.AUDIT_REQUIRED, {
        changedPaths: validatedResult.files.map(f => f.path),
        diffStats: patchInfo.diffStats,
        artifactDigest: stored.artifactDigest,
        validationOutcome: 'PASS_AUDIT_REQUIRED'
    });

    return buildCompactSummary(state);
}

module.exports = {
    MILESTONE,
    TASK_SCHEMA_VERSION,
    HARD_LIMITS,
    POLICY_INVARIANTS,
    PROPOSED_MCP_TOOLS,
    EXISTING_PROXY_TOOLS,
    STATES,
    TERMINAL_STATES,
    ALLOWED_TRANSITIONS,
    SAFETY_POLICY_DEFAULTS,
    TOOL_SCHEMAS,
    DelegationError,
    assertTransition,
    validateTaskSpec,
    TaskLedger,
    createMcpCodingAdapter,
    createMockMcpTransport,
    runDelegationTask,
    verifyStoredDraft
};
