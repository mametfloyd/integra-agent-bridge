'use strict';
/**
 * RC23 concrete Antigravity CLI provider adapter.
 *
 * Implements the RC22 provider contract:
 *   capabilities()
 *   submit(payload, signal)
 *   status(requestId, jobId, signal)
 *   result(requestId, jobId, signal)
 *   cancel(requestId, jobId, reason, signal)
 *
 * Pure Node.js standard library. Zero third-party dependencies.
 * Strictly proposal-only: never modifies repositories, runs generated code,
 * executes tests, bypasses permissions, or introduces paid API key fallbacks.
 * RC23 supports only the fixed local simulator.
 */
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { assertSafeRootDir, sha256, canonicalJson } = require('./service-recovery.cjs');
const { HARD_LIMITS, POLICY_INVARIANTS, computeSourceDigest, assertStorageOutsideForbiddenRoots } = require('./multifile-artifacts.cjs');
const {
    VERIFIED_CLI_VERSION,
    ANTIGRAVITY_CLI_CAPABILITIES,
    validateExecutableConfig
} = require('./antigravity-capabilities.cjs');
const {
    DEFAULT_MAX_STDOUT_BYTES,
    DEFAULT_MAX_STDERR_BYTES,
    buildProposalPrompt,
    buildStreamJsonInput,
    buildCliArgs,
    classifyFailureText,
    parseCliOutput,
    normalizeAndValidateProposal
} = require('./antigravity-protocol.cjs');

const DEFAULT_TIMEOUT_MS = 120 * 1000;
const MAX_ALLOWED_TIMEOUT_MS = HARD_LIMITS.maxDurationMs;
const UUID_V4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

const FORBIDDEN_FALLBACK_KEYS = Object.freeze([
    'apiKey',
    'googleApiKey',
    'aiStudioKey',
    'paidFallback',
    'creditFallback',
    'billingFallback'
]);

const NON_RETRYABLE_ERROR_CODES = Object.freeze(new Set([
    'AUTH_FAILURE',
    'QUOTA_EXHAUSTED',
    'PERMISSION_DENIED',
    'PROVIDER_TIMEOUT',
    'CANCELLED',
    'PROVIDER_POLICY_UNVERIFIED',
    'RECONCILE_REQUIRED',
    'UNEXPECTED_TOOL_CALL',
    'PAID_FALLBACK_FORBIDDEN'
]));

class AntigravityProviderError extends Error {
    constructor(code, details = null) {
        super(code);
        this.name = 'AntigravityProviderError';
        this.code = code;
        if (details !== null) this.details = details;
    }
}

function fail(code, details = null) {
    throw new AntigravityProviderError(code, details);
}

function writeJsonExclusive(filePath, data) {
    const fd = fs.openSync(filePath, 'wx', 0o600);
    try {
        fs.writeFileSync(fd, JSON.stringify(data, null, 2) + '\n', 'utf8');
        fs.fsyncSync(fd);
    } finally {
        fs.closeSync(fd);
    }
}

const simulators = new WeakSet();

function sanitizeEnvForChild(extraEnv = null) {
    const env = Object.create(null);
    for (const key of ['TMP', 'TEMP', 'TMPDIR', 'SystemRoot']) {
        if (process.env[key]) env[key] = process.env[key];
    }
    for (const [key, value] of Object.entries(extraEnv || {})) {
        if (key !== 'RC23_FAKE_CLI_SCENARIO' || typeof value !== 'string' || !/^[a-z0-9-]{1,64}$/.test(value)) {
            fail('SECRET_ENV_FORBIDDEN');
        }
        env[key] = value;
    }
    return env;
}

function assertNoPaidFallback(options) {
    for (const key of FORBIDDEN_FALLBACK_KEYS) {
        if (options[key] !== undefined && options[key] !== null && options[key] !== false && options[key] !== '') {
            fail('PAID_FALLBACK_FORBIDDEN');
        }
    }
}

function buildCapabilityMetadata(state) {
    return {
        mode: state.mode,
        available: state.available,
        syntheticOnly: state.simulatorMode,
        supportsCoding: state.available,
        tokenUsageSupported: false,
        maxFiles: HARD_LIMITS.maxFiles,
        maxFileBytes: HARD_LIMITS.maxFileBytes,
        maxTotalBytes: HARD_LIMITS.maxTotalBytes,
        maxAttempts: HARD_LIMITS.maxAttempts,
        maxDurationMs: HARD_LIMITS.maxDurationMs,
        cliVersion: state.cliVersion,
        cliCapabilitiesVerified: state.cliCapabilitiesVerified,
        providerAvailable: state.available,
        proposalOnly: true,
        preventiveToolRestrictionsVerified: state.preventiveToolRestrictionsVerified,
        realInvocationEnabled: state.realInvocationEnabled,
        quotaMode: state.quotaMode,
        codingMode: state.mode,
        production: POLICY_INVARIANTS.production,
        dispatchAuthorized: POLICY_INVARIANTS.dispatchAuthorized
    };
}

/**
 * Create a bounded proposal-only Antigravity CLI provider.
 *
 * Options (all host-controlled; never derived from MCP requests or model output):
 * - mode: 'PROPOSAL_STAGING' | 'DISABLED' (default 'DISABLED')
 * - executablePath: trusted executable path (default 'agy')
 * - prefixArgs: fixed host-only leading args (e.g. for an audited simulator script)
 * - model: optional host-selected model identifier
 * - outputFormat: 'stream-json' (default) | 'json'
 * - inputFormat: 'stream-json' (default for stream-json) | 'text'
 * - sandboxEnabled: boolean (default false)
 * - timeoutMs: bounded subprocess timeout (default 120000)
 * - maxStdoutBytes: default 2 MiB
 * - maxStderrBytes: default 64 KiB
 * - cliVersion: reported CLI version (default '1.6.2')
 * - cliCapabilitiesVerified: boolean (default false)
 * - preventiveToolRestrictionsVerified: boolean (default false — fail-closed!)
 * - realInvocationEnabled: boolean (default false — fail-closed!)
 * - simulatorMode: boolean (default false) — marks an isolated fixed test fixture
 * - stateDir: optional isolated directory for persistent quota reservation/caching
 * - allowHashCorrection: boolean (default false)
 * - authorizeValidationRetry: synchronous controller callback, never supplied by the client
 */
function createAntigravityCliProvider(options = {}) {
    if (!options || typeof options !== 'object') {
        fail('INVALID_PROVIDER_CONFIG');
    }
    assertNoPaidFallback(options);

    const mode = options.mode === undefined ? 'DISABLED' : String(options.mode).trim().toUpperCase();
    if (mode !== 'PROPOSAL_STAGING' && mode !== 'DISABLED') {
        fail('INVALID_PROVIDER_MODE');
    }

    const simulatorMode = options.simulatorMode === true;
    const realInvocationEnabled = false;
    const preventiveToolRestrictionsVerified = false;
    const authorizeRetry = options.authorizeValidationRetry;
    const cliCapabilitiesVerified = options.cliCapabilitiesVerified === true;
    const cliVersion = typeof options.cliVersion === 'string' && options.cliVersion.trim()
        ? options.cliVersion.trim()
        : VERIFIED_CLI_VERSION;
    const quotaMode = simulatorMode ? 'SIMULATED_SUBSCRIPTION' : 'ANTIGRAVITY_SUBSCRIPTION';

    let executablePath = null;
    if (options.executablePath !== undefined && options.executablePath !== null) {
        executablePath = validateExecutableConfig(options.executablePath);
    } else if (mode === 'PROPOSAL_STAGING') {
        executablePath = validateExecutableConfig('agy');
    }

    const prefixArgs = [path.resolve(__dirname, '../ci/Integra-RC23-Provider.cjs'), '--fake-cli'];
    if (options.spawnFn !== undefined || (simulatorMode && (executablePath !== process.execPath ||
        !Array.isArray(options.prefixArgs) || options.prefixArgs.length !== 2 ||
        prefixArgs.some((arg, i) => arg !== options.prefixArgs[i])))) fail('INVALID_SIMULATOR');
    const childEnv = sanitizeEnvForChild(options.extraEnv);
    const outputFormat = options.outputFormat || 'stream-json';
    const inputFormat = options.inputFormat || (outputFormat === 'stream-json' ? 'stream-json' : 'text');
    const timeoutMs = Number.isInteger(options.timeoutMs) && options.timeoutMs > 0
        ? Math.min(options.timeoutMs, MAX_ALLOWED_TIMEOUT_MS)
        : DEFAULT_TIMEOUT_MS;
    const maxStdoutBytes = Number.isInteger(options.maxStdoutBytes) && options.maxStdoutBytes > 0
        ? Math.min(options.maxStdoutBytes, DEFAULT_MAX_STDOUT_BYTES)
        : DEFAULT_MAX_STDOUT_BYTES;
    const maxStderrBytes = Number.isInteger(options.maxStderrBytes) && options.maxStderrBytes > 0
        ? Math.min(options.maxStderrBytes, DEFAULT_MAX_STDERR_BYTES)
        : DEFAULT_MAX_STDERR_BYTES;
    const allowHashCorrection = options.allowHashCorrection === true;
    const stateDir = options.stateDir ? assertStorageOutsideForbiddenRoots(options.stateDir, options.forbiddenRoots) : null;


    // Validate host-controlled CLI args eagerly so bad config fails fast.
    if (mode === 'PROPOSAL_STAGING') {
        buildCliArgs({
            outputFormat,
            inputFormat,
            executionMode: 'plan',
            timeoutMs,
            model: options.model,
            sandboxEnabled: options.sandboxEnabled === true
        });
    }

    const jobs = new Map(); // jobId -> job record
    const requestToJob = new Map(); // requestId -> jobId
    const inFlightByRequest = new Map(); // requestId -> Promise
    let invocationCount = 0;

    function isAvailable() {
        return mode === 'PROPOSAL_STAGING' && simulatorMode;
    }

    function ensureCanInvoke() {
        if (mode === 'DISABLED') fail('CAPABILITY_UNAVAILABLE');
        if (!simulatorMode) fail('PROVIDER_POLICY_UNVERIFIED');
    }

    function getRequestDir(requestId) {
        if (!stateDir) return null;
        if (!UUID_V4_RE.test(requestId)) fail('INVALID_REQUEST_ID');
        return path.join(assertSafeRootDir(stateDir), requestId);
    }

    function ensureDir(dirPath) {
        if (dirPath && !fs.existsSync(dirPath)) {
            fs.mkdirSync(dirPath, { recursive: false, mode: 0o700 });
        }
        assertSafeRootDir(dirPath);
    }

    function persistReservation(requestId, attempt, digest) {
        const reqDir = getRequestDir(requestId);
        if (!reqDir) return;
        ensureDir(reqDir);
        const resPath = path.join(reqDir, `provider-reservation-${attempt}.json`);
        writeJsonExclusive(resPath, {
            requestId,
            attempt,
            requestDigest: digest,
            quotaMode,
            reservedAt: new Date().toISOString()
        });
    }

    function persistCachedResult(requestId, jobId, validatedResult, tokenUsage) {
        const reqDir = getRequestDir(requestId);
        if (!reqDir) return;
        ensureDir(reqDir);
        const cachePath = path.join(reqDir, `provider-result-${jobId}.json`);
        if (!fs.existsSync(cachePath)) {
            writeJsonExclusive(cachePath, {
                requestId,
                jobId,
                tokenUsage,
                result: validatedResult
            });
        }
    }

    function runSubprocess(job, stdinData, signal) {
        return new Promise((resolve) => {
            const cliArgs = buildCliArgs({
                outputFormat,
                inputFormat,
                executionMode: 'plan',
                timeoutMs,
                model: options.model,
                sandboxEnabled: options.sandboxEnabled === true
            });
            const fullArgs = [...prefixArgs, ...cliArgs];

            let child;
            try {
                child = spawn(process.execPath, fullArgs, {
                    stdio: ['pipe', 'pipe', 'pipe'],
                    shell: false,
                    windowsHide: true,
                    env: childEnv
                });
            } catch (err) {
                resolve({
                    ok: false,
                    errorCode: err && err.code === 'ENOENT' ? 'CLI_NOT_FOUND' : 'SPAWN_FAILED',
                    exitCode: null,
                    stdout: Buffer.alloc(0),
                    stderr: Buffer.alloc(0),
                    cleanupVerified: true
                });
                return;
            }

            job.child = child;
            const stdoutChunks = [];
            const stderrChunks = [];
            let stdoutBytes = 0;
            let stderrBytes = 0;
            let settled = false;
            let failureCode = null;
            let exitReceived = false;

            const forceKill = () => {
                if (exitReceived) return;
                try {
                    child.kill('SIGTERM');
                } catch {
                    // ignore
                }
                const killTimer = setTimeout(() => {
                    if (!exitReceived) {
                        try { child.kill('SIGKILL'); } catch { /* ignore */ }
                    }
                }, 500);
                if (typeof killTimer.unref === 'function') killTimer.unref();
            };

            job.killFn = forceKill;

            const timer = setTimeout(() => {
                if (!failureCode) failureCode = 'PROVIDER_TIMEOUT';
                forceKill();
            }, timeoutMs);
            if (typeof timer.unref === 'function') timer.unref();

            const onAbort = () => {
                if (!failureCode) failureCode = 'CANCELLED';
                forceKill();
            };
            if (signal) {
                if (signal.aborted) {
                    onAbort();
                } else {
                    signal.addEventListener('abort', onAbort, { once: true });
                }
            }

            const finalize = (exitCode, termSignal) => {
                if (settled) return;
                settled = true;
                clearTimeout(timer);
                if (signal) signal.removeEventListener('abort', onAbort);
                job.child = null;
                job.killFn = null;
                job.cleanupVerified = true;

                const stdoutBuf = Buffer.concat(stdoutChunks);
                const stderrBuf = Buffer.concat(stderrChunks);

                if (failureCode) {
                    resolve({
                        ok: false,
                        errorCode: failureCode,
                        exitCode,
                        termSignal,
                        stdout: stdoutBuf,
                        stderr: stderrBuf,
                        cleanupVerified: true
                    });
                    return;
                }

                if (exitCode !== 0) {
                    const errCode = classifyFailureText(
                        stderrBuf.toString('utf8'),
                        stdoutBuf.toString('utf8'),
                        exitCode
                    );
                    resolve({
                        ok: false,
                        errorCode: errCode,
                        exitCode,
                        termSignal,
                        stdout: stdoutBuf,
                        stderr: stderrBuf,
                        cleanupVerified: true
                    });
                    return;
                }

                resolve({
                    ok: true,
                    errorCode: null,
                    exitCode: 0,
                    termSignal,
                    stdout: stdoutBuf,
                    stderr: stderrBuf,
                    cleanupVerified: true
                });
            };

            if (child.stdout) {
                child.stdout.on('data', chunk => {
                    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
                    stdoutBytes += buf.length;
                    if (stdoutBytes > maxStdoutBytes) {
                        if (!failureCode) failureCode = 'STDOUT_LIMIT_EXCEEDED';
                        forceKill();
                        return;
                    }
                    stdoutChunks.push(buf);
                });
            }

            if (child.stderr) {
                child.stderr.on('data', chunk => {
                    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
                    stderrBytes += buf.length;
                    if (stderrBytes > maxStderrBytes) {
                        if (!failureCode) failureCode = 'STDERR_LIMIT_EXCEEDED';
                        forceKill();
                        return;
                    }
                    stderrChunks.push(buf);
                });
            }

            child.once('error', err => {
                exitReceived = true;
                if (!failureCode) {
                    failureCode = err && err.code === 'ENOENT' ? 'CLI_NOT_FOUND' : 'SPAWN_FAILED';
                }
                finalize(null, null);
            });

            child.once('close', (code, termSignal) => {
                exitReceived = true;
                finalize(code, termSignal);
            });

            // Deliver prompt via stdin only (never in command-line arguments).
            if (child.stdin) {
                child.stdin.on('error', () => {
                    // Child may close stdin early on error/timeout; handled by close.
                });
                try {
                    child.stdin.end(stdinData, 'utf8');
                } catch {
                    if (!failureCode) failureCode = 'STDIN_DELIVERY_FAILED';
                    forceKill();
                }
            }
        });
    }

    async function executeJob(job, payload, signal) {
        let promptText;
        let stdinData;
        try {
            promptText = buildProposalPrompt(payload);
            stdinData = inputFormat === 'stream-json' ? buildStreamJsonInput(promptText) : promptText;
        } catch (err) {
            job.status = 'failed';
            job.errorCode = err.code || 'PROMPT_BUILD_FAILED';
            job.cleanupVerified = true;
            return;
        }

        job.status = 'running';
        const execResult = await runSubprocess(job, stdinData, signal);

        if (job.cancelled) {
            job.status = 'cancelled';
            job.errorCode = 'CANCELLED';
            return;
        }

        if (!execResult.ok) {
            job.status = 'failed';
            job.errorCode = execResult.errorCode || 'PROVIDER_EXEC_FAILED';
            job.cleanupVerified = execResult.cleanupVerified;
            return;
        }

        try {
            const parsed = parseCliOutput(execResult.stdout, outputFormat, maxStdoutBytes);
            const normalized = normalizeAndValidateProposal(parsed.proposal, {
                requestId: payload.requestId,
                project: payload.project,
                baseCommit: payload.baseCommit,
                approvedOutputPaths: payload.approvedOutputPaths,
                limits: payload.limits || HARD_LIMITS
            }, {
                sourceDigest: payload.sourceDigest,
                expectedJobId: job.jobId,
                originalFiles: payload.sources,
                allowHashCorrection
            });

            job.tokenUsage = parsed.tokenUsage || 'UNKNOWN';
            job.validatedResult = normalized;
            job.status = 'succeeded';
            persistCachedResult(job.requestId, job.jobId, normalized, job.tokenUsage);
        } catch (err) {
            job.status = 'failed';
            job.errorCode = err.code || 'INVALID_MODEL_RESULT';
        }
    }

    const provider = {
        mode,
        get invocationCount() {
            return invocationCount;
        },
        get jobs() {
            return new Map([...jobs].map(([id, job]) => [id, { cleanupVerified: job.cleanupVerified }]));
        },
        capabilities() {
            return buildCapabilityMetadata({
                mode,
                available: isAvailable(),
                simulatorMode,
                cliVersion,
                cliCapabilitiesVerified,
                preventiveToolRestrictionsVerified,
                realInvocationEnabled,
                quotaMode
            });
        },
        async submit(payload, signal) {
            ensureCanInvoke();
            if (signal && signal.aborted) fail('ABORTED');
            if (!payload || typeof payload !== 'object') {
                fail('INVALID_PROVIDER_PAYLOAD');
            }
            if (typeof payload.requestId !== 'string' || !UUID_V4_RE.test(payload.requestId)) {
                fail('INVALID_REQUEST_ID');
            }

            payload = structuredClone(payload);
            if (Object.hasOwn(payload, 'trustedControllerAuthorizedRetry')) fail('RETRY_OVERRIDE_FORBIDDEN');
            const sourceDigest = computeSourceDigest(payload.sources);
            if (payload.sourceDigest !== sourceDigest) {
                fail('SOURCE_DIGEST_MISMATCH');
            }
            const requestDigest = sha256(Buffer.from(canonicalJson(payload), 'utf8'));

            const existingJobId = requestToJob.get(payload.requestId);
            if (existingJobId) {
                const existing = jobs.get(existingJobId);
                if (existing.requestDigest !== requestDigest) {
                    fail('DUPLICATE_REQUEST_ID_CONFLICT');
                }
                const allowRetry = Boolean(
                    !inFlightByRequest.has(payload.requestId) &&
                    existing.status === 'failed' && existing.cleanupVerified &&
                    ['MALFORMED_JSON', 'INVALID_FILE_HASH', 'UNAPPROVED_OUTPUT_PATH'].includes(existing.errorCode) &&
                    existing.attempt < Math.min(HARD_LIMITS.maxAttempts, payload.limits?.maxAttempts ?? 1) &&
                    typeof authorizeRetry === 'function' &&
                    authorizeRetry(existing.requestId, existing.jobId, existing.errorCode) === true
                );
                if (!allowRetry) {
                    return {
                        requestId: existing.requestId,
                        jobId: existing.jobId,
                        project: existing.project,
                        baseCommit: existing.baseCommit,
                        sourceDigest: existing.sourceDigest,
                        status: existing.status === 'failed' || existing.status === 'cancelled' ? 'queued' : existing.status,
                        testsExecuted: false,
                        policyInvariants: { ...POLICY_INVARIANTS }
                    };
                }
            }

            const attempt = existingJobId ? jobs.get(existingJobId).attempt + 1 : 1;
            if (attempt > HARD_LIMITS.maxAttempts) {
                fail('QUOTA_EXHAUSTED');
            }

            // Durable exclusive quota reservation before invoking subprocess.
            persistReservation(payload.requestId, attempt, requestDigest);

            const jobId = `agy-job-${payload.requestId}-${attempt}`;
            const job = {
                requestId: payload.requestId,
                jobId,
                project: payload.project,
                baseCommit: payload.baseCommit,
                sourceDigest,
                requestDigest,
                attempt,
                status: 'queued',
                tokenUsage: 'UNKNOWN',
                errorCode: null,
                cancelled: false,
                cleanupVerified: false,
                validatedResult: null,
                child: null,
                killFn: null,
                execPromise: null,
                createdAt: new Date().toISOString()
            };

            jobs.set(jobId, job);
            requestToJob.set(payload.requestId, jobId);
            invocationCount += 1;

            const execPromise = executeJob(job, { ...payload, sourceDigest }, signal);
            job.execPromise = execPromise;
            inFlightByRequest.set(payload.requestId, execPromise);
            execPromise.finally(() => {
                inFlightByRequest.delete(payload.requestId);
            });

            return {
                requestId: payload.requestId,
                jobId,
                project: payload.project,
                baseCommit: payload.baseCommit,
                sourceDigest,
                status: 'queued',
                testsExecuted: false,
                policyInvariants: { ...POLICY_INVARIANTS }
            };
        },
        async status(requestId, jobId, signal) {
            ensureCanInvoke();
            if (signal && signal.aborted) fail('ABORTED');
            const job = jobs.get(jobId);
            if (!job || job.requestId !== requestId) {
                fail('UNKNOWN_JOB');
            }
            // Wait briefly for microtask/fast execution to progress cleanly.
            if (job.status === 'queued' && job.execPromise) {
                await Promise.race([job.execPromise, new Promise(r => setImmediate(r))]);
            }
            return {
                requestId: job.requestId,
                jobId: job.jobId,
                status: job.status,
                tokenUsage: job.tokenUsage || 'UNKNOWN',
                ...(job.errorCode ? { errorCode: job.errorCode } : {})
            };
        },
        async result(requestId, jobId, signal) {
            ensureCanInvoke();
            if (signal && signal.aborted) fail('ABORTED');
            const job = jobs.get(jobId);
            if (!job || job.requestId !== requestId) {
                fail('UNKNOWN_JOB');
            }
            if (job.status !== 'succeeded' && job.execPromise) {
                await job.execPromise;
            }
            if (job.status === 'cancelled') fail('CANCELLED');
            if (job.status === 'failed') fail(job.errorCode || 'PROVIDER_EXEC_FAILED');
            if (job.status !== 'succeeded' || !job.validatedResult) {
                fail('RESULT_NOT_READY');
            }
            return structuredClone(job.validatedResult);
        },
        async cancel(requestId, jobId, reason = 'operator_cancel', signal) {
            ensureCanInvoke();
            if (signal && signal.aborted) fail('ABORTED');
            const job = jobs.get(jobId);
            if (!job || job.requestId !== requestId) {
                return { requestId, jobId, cancelled: false, status: 'unknown' };
            }
            if (job.status === 'succeeded' || job.status === 'failed') {
                return { requestId: job.requestId, jobId: job.jobId, cancelled: false, status: 'already_completed' };
            }
            if (job.cancelled) {
                return { requestId: job.requestId, jobId: job.jobId, cancelled: true, status: 'cancelled' };
            }
            job.cancelled = true;
            job.cancelReason = typeof reason === 'string' ? reason.slice(0, 500) : 'operator_cancel';
            if (typeof job.killFn === 'function') {
                job.killFn();
            }
            if (job.execPromise) {
                await Promise.race([job.execPromise, new Promise(r => setTimeout(r, 2000))]);
            }
            job.status = 'cancelled';
            return {
                requestId: job.requestId,
                jobId: job.jobId,
                cancelled: true,
                status: 'cancelled',
                cleanupVerified: job.cleanupVerified === true
            };
        }
    };
    if (simulatorMode) simulators.add(provider);
    return Object.freeze(provider);
}

module.exports = {
    isFixedSimulator: provider => simulators.has(provider),
    ANTIGRAVITY_CLI_CAPABILITIES,
    NON_RETRYABLE_ERROR_CODES,
    AntigravityProviderError,
    sanitizeEnvForChild,
    createAntigravityCliProvider
};
