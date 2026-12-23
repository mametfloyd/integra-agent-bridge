'use strict';
/**
 * RC22 MCP coding provider abstraction, explicit mode enforcement,
 * deterministic synthetic provider, and dependency-injected Antigravity
 * adapter scaffold.
 *
 * Pure Node.js standard library. Zero third-party dependencies.
 * Never launches Gemini or external CLIs. Never spawns arbitrary commands.
 * Never reinterprets submit_review as a coding tool.
 * LIVE mode is reserved and permanently unavailable in RC22.
 */
const { HARD_LIMITS, POLICY_INVARIANTS } = require('./multifile-artifacts.cjs');

const MILESTONE = 'RC22';

const PROVIDER_MODES = Object.freeze({
    DISABLED: 'DISABLED',
    SYNTHETIC: 'SYNTHETIC',
    PROPOSAL_STAGING: 'PROPOSAL_STAGING',
    LIVE: 'LIVE'
});

const TOKEN_USAGE_RE = /^[0-9]{1,12}$/;

class ProviderError extends Error {
    constructor(code, details = null) {
        super(code);
        this.name = 'ProviderError';
        this.code = code;
        if (details !== null) this.details = details;
    }
}

function fail(code, details = null) {
    throw new ProviderError(code, details);
}

/**
 * Resolve and validate provider mode.
 * Default is DISABLED. LIVE is permanently blocked in RC22.
 */
function resolveProviderMode(requestedMode) {
    if (requestedMode === undefined || requestedMode === null || requestedMode === '') {
        return PROVIDER_MODES.DISABLED;
    }
    if (typeof requestedMode !== 'string') {
        fail('INVALID_PROVIDER_MODE');
    }
    const mode = requestedMode.trim().toUpperCase();
    if (mode === PROVIDER_MODES.LIVE) {
        fail('LIVE_MODE_UNAVAILABLE');
    }
    if (
        mode !== PROVIDER_MODES.DISABLED &&
        mode !== PROVIDER_MODES.SYNTHETIC &&
        mode !== PROVIDER_MODES.PROPOSAL_STAGING
    ) {
        fail('INVALID_PROVIDER_MODE');
    }
    return mode;
}

function sanitizeTokenUsage(value) {
    if (typeof value === 'string' && TOKEN_USAGE_RE.test(value)) {
        return value;
    }
    return 'UNKNOWN';
}

function createDisabledProvider() {
    return Object.freeze({
        mode: PROVIDER_MODES.DISABLED,
        capabilities() {
            return {
                mode: PROVIDER_MODES.DISABLED,
                available: false,
                syntheticOnly: false,
                supportsCoding: false,
                tokenUsageSupported: false,
                reason: 'CAPABILITY_UNAVAILABLE'
            };
        },
        async submit() {
            fail('CAPABILITY_UNAVAILABLE');
        },
        async status() {
            fail('CAPABILITY_UNAVAILABLE');
        },
        async result() {
            fail('CAPABILITY_UNAVAILABLE');
        },
        async cancel() {
            fail('CAPABILITY_UNAVAILABLE');
        }
    });
}

function createSyntheticProvider(options = {}) {
    const readyAtPoll = Number.isInteger(options.readyAtPoll) && options.readyAtPoll >= 1
        ? options.readyAtPoll
        : 2;
    const jobs = new Map();
    let invocationCount = 0;

    function assertSignal(signal) {
        if (signal && signal.aborted) {
            fail('ABORTED');
        }
    }

    return {
        mode: PROVIDER_MODES.SYNTHETIC,
        get invocationCount() {
            return invocationCount;
        },
        get jobs() {
            return jobs;
        },
        capabilities() {
            return {
                mode: PROVIDER_MODES.SYNTHETIC,
                available: true,
                syntheticOnly: true,
                supportsCoding: true,
                tokenUsageSupported: false,
                maxFiles: HARD_LIMITS.maxFiles,
                maxFileBytes: HARD_LIMITS.maxFileBytes,
                maxTotalBytes: HARD_LIMITS.maxTotalBytes,
                maxAttempts: HARD_LIMITS.maxAttempts,
                maxDurationMs: HARD_LIMITS.maxDurationMs
            };
        },
        async submit(payload, signal) {
            assertSignal(signal);
            if (!payload || typeof payload !== 'object') {
                fail('INVALID_PROVIDER_PAYLOAD');
            }
            const jobId = typeof options.makeJobId === 'function'
                ? options.makeJobId(payload, invocationCount + 1)
                : `syn-job-${payload.requestId.slice(0, 8)}-${invocationCount + 1}`;

            invocationCount += 1;
            if (typeof options.onSubmit === 'function') {
                const override = await options.onSubmit(payload, { jobId, invocationCount, jobs, signal });
                if (override !== undefined) return override;
            }

            const job = {
                requestId: payload.requestId,
                jobId,
                project: payload.project,
                baseCommit: payload.baseCommit,
                sourceDigest: payload.sourceDigest,
                approvedOutputPaths: Array.isArray(payload.approvedOutputPaths)
                    ? [...payload.approvedOutputPaths]
                    : [],
                polls: 0,
                cancelled: false,
                failed: false,
                status: 'queued',
                createdAt: new Date().toISOString()
            };
            jobs.set(jobId, job);

            return {
                requestId: payload.requestId,
                jobId,
                project: payload.project,
                baseCommit: payload.baseCommit,
                sourceDigest: payload.sourceDigest,
                status: 'queued',
                testsExecuted: false,
                policyInvariants: { ...POLICY_INVARIANTS }
            };
        },
        async status(requestId, jobId, signal) {
            assertSignal(signal);
            const job = jobs.get(jobId);
            if (!job || job.requestId !== requestId) {
                fail('UNKNOWN_JOB');
            }
            if (typeof options.onStatus === 'function') {
                const override = await options.onStatus(requestId, jobId, { job, signal });
                if (override !== undefined) return override;
            }
            job.polls += 1;
            if (job.cancelled) {
                job.status = 'cancelled';
            } else if (job.failed) {
                job.status = 'failed';
            } else if (job.polls >= readyAtPoll) {
                job.status = 'succeeded';
            } else {
                job.status = 'running';
            }
            // Never return raw model output or invent Gemini token usage.
            return {
                requestId: job.requestId,
                jobId: job.jobId,
                status: job.status,
                tokenUsage: sanitizeTokenUsage(options.tokenUsage)
            };
        },
        async result(requestId, jobId, signal) {
            assertSignal(signal);
            const job = jobs.get(jobId);
            if (!job || job.requestId !== requestId) {
                fail('UNKNOWN_JOB');
            }
            if (typeof options.onResult === 'function') {
                return options.onResult(job, { signal });
            }
            if (typeof options.buildResult === 'function') {
                return options.buildResult(job);
            }
            fail('SYNTHETIC_RESULT_NOT_CONFIGURED');
        },
        async cancel(requestId, jobId, reason = 'operator_cancel', signal) {
            assertSignal(signal);
            const job = jobs.get(jobId);
            if (!job || job.requestId !== requestId) {
                return { requestId, jobId, cancelled: false, status: 'unknown' };
            }
            if (typeof options.onCancel === 'function') {
                const override = await options.onCancel(requestId, jobId, reason, { job, signal });
                if (override !== undefined) return override;
            }
            if (job.status === 'succeeded' || job.status === 'failed') {
                return { requestId: job.requestId, jobId: job.jobId, cancelled: false, status: 'already_completed' };
            }
            job.cancelled = true;
            job.status = 'cancelled';
            job.cancelReason = typeof reason === 'string' ? reason.slice(0, 500) : 'operator_cancel';
            return { requestId: job.requestId, jobId: job.jobId, cancelled: true, status: 'cancelled' };
        }
    };
}

/**
 * Antigravity provider adapter scaffold via trusted dependency injection.
 * LIVE execution is explicitly blocked in RC22.
 */
function createAntigravityProviderAdapter(deps = null) {
    if (!deps || typeof deps !== 'object' || deps.approved !== true) {
        return createDisabledProvider();
    }
    if (deps.mode === PROVIDER_MODES.LIVE) {
        fail('LIVE_MODE_UNAVAILABLE');
    }
    const requiredFns = ['submit', 'status', 'result', 'cancel', 'capabilities'];
    for (const fn of requiredFns) {
        if (typeof deps[fn] !== 'function') {
            return createDisabledProvider();
        }
    }
    // In RC23, LIVE mode remains permanently blocked.
    const mode = resolveProviderMode(deps.mode || PROVIDER_MODES.DISABLED);
    if (mode !== PROVIDER_MODES.SYNTHETIC && mode !== PROVIDER_MODES.PROPOSAL_STAGING) {
        return createDisabledProvider();
    }
    return Object.freeze({
        mode,
        capabilities: () => {
            const caps = deps.capabilities();
            const isSynthetic = mode === PROVIDER_MODES.SYNTHETIC;
            return {
                mode,
                available: caps && caps.available === true,
                syntheticOnly: isSynthetic || (caps && caps.syntheticOnly === true) || false,
                supportsCoding: caps && caps.supportsCoding === true,
                tokenUsageSupported: false,
                cliVersion: caps && typeof caps.cliVersion === 'string' ? caps.cliVersion : 'UNKNOWN',
                cliCapabilitiesVerified: caps ? caps.cliCapabilitiesVerified === true : false,
                providerAvailable: caps && caps.available === true,
                proposalOnly: caps ? caps.proposalOnly !== false : true,
                preventiveToolRestrictionsVerified: caps ? caps.preventiveToolRestrictionsVerified === true : false,
                realInvocationEnabled: false,
                quotaMode: caps && typeof caps.quotaMode === 'string' ? caps.quotaMode : (isSynthetic ? 'SYNTHETIC' : 'ANTIGRAVITY_SUBSCRIPTION'),
                codingMode: mode,
                production: POLICY_INVARIANTS.production,
                dispatchAuthorized: POLICY_INVARIANTS.dispatchAuthorized,
                reason: caps && caps.available === true ? 'OK' : (caps && caps.reason ? caps.reason : 'CAPABILITY_UNAVAILABLE')
            };
        },
        submit: (payload, signal) => deps.submit(payload, signal),
        status: (requestId, jobId, signal) => deps.status(requestId, jobId, signal),
        result: (requestId, jobId, signal) => deps.result(requestId, jobId, signal),
        cancel: (requestId, jobId, reason, signal) => deps.cancel(requestId, jobId, reason, signal)
    });
}

module.exports = {
    MILESTONE,
    PROVIDER_MODES,
    ProviderError,
    resolveProviderMode,
    sanitizeTokenUsage,
    createDisabledProvider,
    createSyntheticProvider,
    createAntigravityProviderAdapter
};
