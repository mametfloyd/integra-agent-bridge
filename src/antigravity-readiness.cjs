'use strict';
/**
 * RC24 controller-side Antigravity provider readiness verification.
 *
 * Pure Node.js standard library. Zero third-party dependencies.
 * Zero network sockets, zero subprocess execution, zero real model invocation.
 *
 * Reuses RC20 execution isolation verification and RC23 provider capability
 * contracts. Binds independent evidence to executable hash, CLI version,
 * source digest, policy digest, worker identity, expiry, and nonce.
 *
 * Rejects forged evidence, replay, stale evidence, and client/model
 * self-attestation. Explicitly distinguishes synthetic verification from
 * actual Windows host isolation.
 *
 * Keeps real invocation permanently disabled in RC24:
 *   PRODUCTION=BLOCKED
 *   DISPATCH_AUTHORIZED=false
 *   REAL_INVOCATION_ENABLED=false
 */
const { randomBytes } = require('node:crypto');
const { isDeepStrictEqual } = require('node:util');
const {
    sha256,
    canonicalJson
} = require('./service-recovery.cjs');
const {
    POLICY_INVARIANTS,
    HARD_LIMITS
} = require('./multifile-artifacts.cjs');
const {
    DEFAULT_MAX_AGE_MS,
    DEFAULT_MAX_CLOCK_SKEW_MS,
    SUPPORTED_ENVIRONMENTS,
    BLOCKED_OR_UNVERIFIED_ENVIRONMENTS,
    ALLOWED_ATTESTATION_SOURCES,
    FORBIDDEN_ATTESTATION_SOURCES,
    verifyIsolationEvidence,
    createSyntheticVerifiedEvidence,
    buildWindowsDiagnostic
} = require('./execution-isolation.cjs');
const {
    VERIFIED_CLI_VERSION,
    ANTIGRAVITY_CLI_CAPABILITIES,
    parseCliVersion,
    isSupportedCliVersion,
    validateExecutableConfig
} = require('./antigravity-capabilities.cjs');

const MILESTONE = 'RC24';
const READINESS_SCHEMA_VERSION = 1;
const MAX_READINESS_EVIDENCE_BYTES = 256 * 1024;

const READINESS_POLICY_INVARIANTS = Object.freeze({
    ...POLICY_INVARIANTS,
    realInvocationEnabled: false
});

const ALLOWED_QUOTA_MODES = Object.freeze(new Set([
    'ANTIGRAVITY_SUBSCRIPTION',
    'SIMULATED_SUBSCRIPTION'
]));

const FORBIDDEN_READINESS_ATTESTATION_SOURCES = Object.freeze(new Set([
    ...FORBIDDEN_ATTESTATION_SOURCES,
    'client-self-attestation',
    'model-self-attestation',
    'provider-self-report',
    'mcp-request-flag',
    'help-output-only'
]));

const UNSAFE_JSON_KEYS = Object.freeze(new Set([
    '__proto__',
    'constructor',
    'prototype'
]));

const TOP_LEVEL_KEYS = Object.freeze([
    'schemaVersion',
    'milestone',
    'evidenceId',
    'nonce',
    'issuedAt',
    'expiresAt',
    'attestation',
    'binding',
    'providerPolicy',
    'isolationEvidence',
    'environmentClass',
    'policyInvariants',
    'evidenceDigest'
]);

const ATTESTATION_KEYS = Object.freeze([
    'source',
    'independentVerification',
    'selfReportedOnly',
    'verifiedBy'
]);

const BINDING_KEYS = Object.freeze([
    'jobId',
    'executablePath',
    'executableSha256',
    'cliVersion',
    'sourceDigest',
    'policyDigest',
    'workerId',
    'environmentId'
]);

const PROVIDER_POLICY_CORE_KEYS = Object.freeze([
    'mode',
    'proposalOnly',
    'executionMode',
    'sandboxEnabled',
    'disableSlashCommands',
    'noServer',
    'forbiddenFlagsAbsent',
    'preventiveToolRestrictionsVerified',
    'quotaMode',
    'paidFallbackAllowed'
]);

const PROVIDER_POLICY_KEYS = Object.freeze([
    ...PROVIDER_POLICY_CORE_KEYS,
    'policyDigest'
]);

const POLICY_INVARIANT_KEYS = Object.freeze([
    'production',
    'dispatchAuthorized',
    'liveAgent',
    'serviceChanged',
    'realCredentialAccess',
    'generatedCodeExecuted',
    'autoMerge',
    'autoDeploy',
    'realInvocationEnabled'
]);

const SAFE_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{2,95}$/;
const SHA256_RE = /^[a-f0-9]{64}$/;
const HEX_NONCE_RE = /^[a-f0-9]{16,128}$/;

// Process-local registries for synthetic-only fixture provenance and one-time use.
// A digest alone verifies internal consistency, never external attestation origin.
const issuedSyntheticReadiness = new WeakMap();
const consumedReadiness = new WeakSet();

class ReadinessError extends Error {
    constructor(code, details = null) {
        super(code);
        this.name = 'ReadinessError';
        this.code = code;
        if (details !== null) this.details = details;
    }
}

function fail(code, details = null) {
    throw new ReadinessError(code, details);
}

function hasExactKeys(obj, keys) {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return false;
    return isDeepStrictEqual(Object.keys(obj).sort(), [...keys].sort());
}

function assertNoUnsafeKeys(value, depth = 0) {
    if (depth > 12) fail('MALFORMED_EVIDENCE');
    if (value === null || typeof value !== 'object') return;
    if (Array.isArray(value)) {
        for (const item of value) assertNoUnsafeKeys(item, depth + 1);
        return;
    }
    for (const key of Object.keys(value)) {
        if (UNSAFE_JSON_KEYS.has(key)) fail('UNSAFE_JSON_KEY');
        assertNoUnsafeKeys(value[key], depth + 1);
    }
}

function isIsoUtcTimestamp(value) {
    if (typeof value !== 'string') return false;
    const ms = Date.parse(value);
    return Number.isFinite(ms) && new Date(ms).toISOString() === value;
}

function isSafeString(value, re = SAFE_ID_RE) {
    return typeof value === 'string' && re.test(value);
}

function isNonNegativeInt(value) {
    return typeof value === 'number' && Number.isInteger(value) && value >= 0;
}

function isPositiveInt(value) {
    return typeof value === 'number' && Number.isInteger(value) && value > 0;
}

function assertReadinessPolicyInvariants(policy, code = 'POLICY_OVERRIDE_FORBIDDEN') {
    if (!hasExactKeys(policy, POLICY_INVARIANT_KEYS)) fail(code);
    if (
        policy.production !== 'BLOCKED' ||
        policy.dispatchAuthorized !== false ||
        policy.liveAgent !== false ||
        policy.serviceChanged !== false ||
        policy.realCredentialAccess !== 'NOT_TESTED' ||
        policy.generatedCodeExecuted !== false ||
        policy.autoMerge !== false ||
        policy.autoDeploy !== false ||
        policy.realInvocationEnabled !== false
    ) {
        fail(code);
    }
}

function computeProviderPolicyDigest(providerPolicy) {
    if (!providerPolicy || typeof providerPolicy !== 'object' || Array.isArray(providerPolicy)) {
        fail('MALFORMED_EVIDENCE');
    }
    const core = {};
    for (const key of PROVIDER_POLICY_CORE_KEYS) {
        if (!Object.hasOwn(providerPolicy, key)) {
            fail('MALFORMED_EVIDENCE');
        }
        core[key] = providerPolicy[key];
    }
    return sha256(canonicalJson(core));
}

function computeReadinessDigest(evidenceWithoutDigest) {
    const copy = {};
    for (const key of Object.keys(evidenceWithoutDigest)) {
        if (key === 'evidenceDigest') continue;
        copy[key] = evidenceWithoutDigest[key];
    }
    return sha256(canonicalJson(copy));
}

function buildReadinessEvidence(body) {
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
        fail('MALFORMED_EVIDENCE');
    }
    const copy = { ...body };
    delete copy.evidenceDigest;
    const evidenceDigest = computeReadinessDigest(copy);
    return { ...copy, evidenceDigest };
}

function classifyReadinessEnvironment({
    platform = process.platform,
    environmentId = 'unknown',
    hasIndependentWindowsAttestation = false
} = {}) {
    if (environmentId === 'synthetic-test-harness') {
        return {
            environmentId,
            environmentClass: 'SYNTHETIC_ONLY',
            syntheticOnly: true,
            windowsIsolationVerified: false,
            osIsolationVerified: false,
            realInvocationPermitted: false,
            note: 'Synthetic test harness verifies controller policy logic only, not OS or Windows isolation.'
        };
    }

    if (BLOCKED_OR_UNVERIFIED_ENVIRONMENTS.has(environmentId)) {
        return {
            environmentId,
            environmentClass: 'BLOCKED_OR_UNVERIFIED',
            syntheticOnly: false,
            windowsIsolationVerified: false,
            osIsolationVerified: false,
            realInvocationPermitted: false,
            note: environmentId === 'git-worktree-only'
                ? 'A Git worktree is not an execution sandbox.'
                : 'Environment is blocked or lacks independently verified OS-level isolation.'
        };
    }

    if (platform === 'win32') {
        return {
            environmentId,
            environmentClass: 'WINDOWS_ISOLATION_UNVERIFIED',
            syntheticOnly: false,
            windowsIsolationVerified: false,
            osIsolationVerified: false,
            realInvocationPermitted: false,
            note: hasIndependentWindowsAttestation
                ? 'No external Windows attestation verifier is enabled in RC24; status remains unverified.'
                : 'Windows host isolation has not been independently verified.'
        };
    }

    if (SUPPORTED_ENVIRONMENTS.has(environmentId)) {
        return {
            environmentId,
            environmentClass: 'LINUX_ISOLATION_UNATTESTED',
            syntheticOnly: false,
            windowsIsolationVerified: false,
            osIsolationVerified: false,
            realInvocationPermitted: false,
            note: 'Recognized Linux environment ID requires external attestation outside RC24.'
        };
    }

    return {
        environmentId: typeof environmentId === 'string' ? environmentId : 'unknown',
        environmentClass: 'BLOCKED_OR_UNVERIFIED',
        syntheticOnly: false,
        windowsIsolationVerified: false,
        osIsolationVerified: false,
        realInvocationPermitted: false,
        note: 'Unrecognized execution environment fails closed.'
    };
}

function unverifiedRealBoundaries() {
    return {
        fileOperations: 'UNKNOWN',
        terminalCommands: 'UNKNOWN',
        externalMcp: 'UNKNOWN',
        network: 'UNKNOWN',
        credentialAccess: 'NOT_TESTED',
        processTreeCleanup: 'UNKNOWN'
    };
}

function makeReadinessResult(status, details = {}) {
    return {
        schemaVersion: READINESS_SCHEMA_VERSION,
        milestone: MILESTONE,
        status,
        ...details,
        ...READINESS_POLICY_INVARIANTS
    };
}

/**
 * Strict fail-closed controller-side validator for RC24 provider readiness evidence.
 *
 * Binds independent evidence to:
 * - executable hash (binding.executableSha256)
 * - CLI version (binding.cliVersion)
 * - source digest (binding.sourceDigest)
 * - provider policy digest (binding.policyDigest)
 * - worker identity (binding.workerId)
 * - environment identity (binding.environmentId)
 * - expiry and freshness window (issuedAt, expiresAt)
 * - nonce and evidenceId replay protection
 *
 * Reuses RC20 verifyIsolationEvidence for underlying isolation evidence.
 * Never authorizes real invocation in RC24.
 */
function verifyProviderReadinessEvidence(evidence, options = {}) {
    const {
        expectedJobId = null,
        expectedExecutablePath = null,
        expectedNonce = null,
        expectedExecutableSha256 = null,
        expectedCliVersion = null,
        expectedSourceDigest = null,
        expectedPolicyDigest = null,
        expectedWorkerId = null,
        expectedEnvironmentId = null,
        nowMs = Date.now(),
        maxAgeMs = DEFAULT_MAX_AGE_MS,
        maxClockSkewMs = DEFAULT_MAX_CLOCK_SKEW_MS,
        seenEvidenceIds = null,
        seenNonces = null,
        realInvocation = false,
        requireWindowsIsolation = false
    } = options;

    if (realInvocation === true) {
        fail('REAL_INVOCATION_DISABLED');
    }
    if (requireWindowsIsolation === true) {
        fail('WINDOWS_ISOLATION_UNVERIFIED');
    }

    if (evidence === null || evidence === undefined) fail('MISSING_EVIDENCE');
    if (typeof evidence !== 'object' || Array.isArray(evidence)) fail('MALFORMED_EVIDENCE');
    assertNoUnsafeKeys(evidence);
    if (!hasExactKeys(evidence, TOP_LEVEL_KEYS)) fail('MALFORMED_EVIDENCE');

    if (evidence.schemaVersion !== READINESS_SCHEMA_VERSION || evidence.milestone !== MILESTONE) {
        fail('MALFORMED_EVIDENCE');
    }
    if (!isSafeString(evidence.evidenceId) || !isSafeString(evidence.nonce, HEX_NONCE_RE)) {
        fail('MALFORMED_EVIDENCE');
    }
    if (!isIsoUtcTimestamp(evidence.issuedAt) || !isIsoUtcTimestamp(evidence.expiresAt)) {
        fail('MALFORMED_EVIDENCE');
    }
    if (!isSafeString(evidence.evidenceDigest, SHA256_RE)) {
        fail('MALFORMED_EVIDENCE');
    }

    // 1. Policy invariants (fail closed on any override attempt).
    assertReadinessPolicyInvariants(evidence.policyInvariants);

    // 2. Canonical digest integrity check (internal consistency only).
    if (Buffer.byteLength(canonicalJson(evidence), 'utf8') > MAX_READINESS_EVIDENCE_BYTES) {
        fail('MALFORMED_EVIDENCE');
    }
    const computedDigest = computeReadinessDigest(evidence);
    if (evidence.evidenceDigest !== computedDigest) {
        fail('EVIDENCE_DIGEST_MISMATCH');
    }

    // 3. Replay detection (caller sets + process-local WeakSet).
    if (seenEvidenceIds && seenEvidenceIds.has(evidence.evidenceId)) {
        fail('REPLAYED_EVIDENCE');
    }
    if (seenNonces && seenNonces.has(evidence.nonce)) {
        fail('REPLAYED_EVIDENCE');
    }
    if (consumedReadiness.has(evidence)) {
        fail('REPLAYED_EVIDENCE');
    }

    // 4. Time policy, freshness, and expiry check.
    if (
        !Number.isSafeInteger(nowMs) ||
        !isPositiveInt(maxAgeMs) ||
        maxAgeMs > DEFAULT_MAX_AGE_MS ||
        !isNonNegativeInt(maxClockSkewMs) ||
        maxClockSkewMs > DEFAULT_MAX_CLOCK_SKEW_MS
    ) {
        fail('INVALID_TIME_POLICY');
    }
    const issuedMs = Date.parse(evidence.issuedAt);
    const expiresMs = Date.parse(evidence.expiresAt);
    if (expiresMs <= issuedMs) fail('MALFORMED_EVIDENCE');
    if (expiresMs - issuedMs > maxAgeMs) fail('INVALID_TIME_POLICY');
    if (issuedMs > nowMs + maxClockSkewMs) fail('FUTURE_EVIDENCE');
    if (nowMs >= expiresMs || (nowMs - issuedMs) > maxAgeMs) {
        fail('STALE_EVIDENCE');
    }

    // 5. Attestation check: reject client/model/worker self-attestation.
    const att = evidence.attestation;
    if (!hasExactKeys(att, ATTESTATION_KEYS)) fail('MALFORMED_EVIDENCE');
    if (
        FORBIDDEN_READINESS_ATTESTATION_SOURCES.has(att.source) ||
        !ALLOWED_ATTESTATION_SOURCES.has(att.source) ||
        att.independentVerification !== true ||
        att.selfReportedOnly !== false ||
        !isSafeString(att.verifiedBy)
    ) {
        fail('CLIENT_SELF_ATTESTATION_REJECTED');
    }

    // 6. Required expected bindings from trusted controller context.
    if (![
        expectedJobId,
        expectedExecutablePath,
        expectedNonce,
        expectedExecutableSha256,
        expectedCliVersion,
        expectedSourceDigest,
        expectedPolicyDigest,
        expectedWorkerId,
        expectedEnvironmentId
    ].every(v => typeof v === 'string' && v.length > 0)) {
        fail('EXPECTED_BINDING_REQUIRED');
    }

    // 7. Strict binding validation.
    const binding = evidence.binding;
    if (!hasExactKeys(binding, BINDING_KEYS)) fail('MALFORMED_EVIDENCE');
    if (
        !isSafeString(binding.jobId) ||
        !isSafeString(binding.executableSha256, SHA256_RE) ||
        typeof binding.cliVersion !== 'string' ||
        !isSafeString(binding.sourceDigest, SHA256_RE) ||
        !isSafeString(binding.policyDigest, SHA256_RE) ||
        !isSafeString(binding.workerId) ||
        !isSafeString(binding.environmentId)
    ) {
        fail('MALFORMED_EVIDENCE');
    }
    try {
        validateExecutableConfig(binding.executablePath);
    } catch {
        fail('INVALID_EXECUTABLE_CONFIG');
    }

    let parsedVersion;
    try {
        parsedVersion = parseCliVersion(binding.cliVersion);
    } catch {
        fail('UNSUPPORTED_CLI_VERSION');
    }
    if (!isSupportedCliVersion(parsedVersion)) {
        fail('UNSUPPORTED_CLI_VERSION');
    }

    if (binding.jobId !== expectedJobId) fail('JOB_IDENTITY_MISMATCH');
    if (binding.executablePath !== expectedExecutablePath) fail('EXECUTABLE_PATH_MISMATCH');
    if (evidence.nonce !== expectedNonce) fail('NONCE_MISMATCH');
    if (binding.executableSha256 !== expectedExecutableSha256) fail('EXECUTABLE_HASH_MISMATCH');
    if (binding.cliVersion !== expectedCliVersion) fail('CLI_VERSION_MISMATCH');
    if (binding.sourceDigest !== expectedSourceDigest) fail('SOURCE_DIGEST_MISMATCH');
    if (binding.policyDigest !== expectedPolicyDigest) fail('POLICY_DIGEST_MISMATCH');
    if (binding.workerId !== expectedWorkerId) fail('WORKER_IDENTITY_MISMATCH');
    if (binding.environmentId !== expectedEnvironmentId) fail('ENVIRONMENT_IDENTITY_MISMATCH');

    // 8. Provider policy checks & digest recomputation.
    const policy = evidence.providerPolicy;
    if (!hasExactKeys(policy, PROVIDER_POLICY_KEYS)) fail('MALFORMED_EVIDENCE');
    if (!isSafeString(policy.policyDigest, SHA256_RE)) fail('MALFORMED_EVIDENCE');
    if (policy.paidFallbackAllowed !== false) {
        fail('PAID_FALLBACK_FORBIDDEN');
    }
    if (!ALLOWED_QUOTA_MODES.has(policy.quotaMode)) {
        fail('PAID_FALLBACK_FORBIDDEN');
    }
    const recomputedPolicyDigest = computeProviderPolicyDigest(policy);
    if (policy.policyDigest !== recomputedPolicyDigest || binding.policyDigest !== recomputedPolicyDigest) {
        fail('POLICY_DIGEST_MISMATCH');
    }
    if (
        policy.mode !== 'PROPOSAL_STAGING' ||
        policy.proposalOnly !== true ||
        policy.executionMode !== 'plan' ||
        policy.sandboxEnabled !== true ||
        policy.disableSlashCommands !== true ||
        policy.noServer !== true ||
        policy.forbiddenFlagsAbsent !== true ||
        policy.preventiveToolRestrictionsVerified !== false
    ) {
        fail('PROVIDER_POLICY_VIOLATION');
    }

    // 9. Prevent trivial nonce/ID reuse between RC24 envelope and nested RC20 evidence.
    const iso = evidence.isolationEvidence;
    if (!iso || typeof iso !== 'object' || Array.isArray(iso)) {
        fail('MALFORMED_EVIDENCE');
    }
    if (iso.evidenceId === evidence.evidenceId || iso.nonce === evidence.nonce) {
        fail('REPLAYED_EVIDENCE');
    }

    // The outer trust check must precede the consuming RC20 verifier.
    if (issuedSyntheticReadiness.get(evidence) !== computedDigest) {
        fail('INDEPENDENT_ATTESTATION_REQUIRED');
    }
    if (binding.environmentId !== 'synthetic-test-harness') fail('UNSUPPORTED_ENVIRONMENT');
    if (policy.quotaMode !== 'SIMULATED_SUBSCRIPTION') fail('SYNTHETIC_QUOTA_MODE_REQUIRED');
    const envClassification = classifyReadinessEnvironment({ environmentId: binding.environmentId });
    if (evidence.environmentClass !== envClassification.environmentClass) {
        fail('ENVIRONMENT_IDENTITY_MISMATCH');
    }

    const isolationResult = verifyIsolationEvidence(iso, {
        expectedJobId: binding.jobId,
        expectedSourceDigest: binding.sourceDigest,
        expectedWorkerId: binding.workerId,
        expectedEnvironmentId: binding.environmentId,
        nowMs,
        maxAgeMs,
        maxClockSkewMs,
        seenEvidenceIds,
        seenNonces
    });

    // Mark consumed only after every validation check has passed.
    consumedReadiness.add(evidence);
    if (seenEvidenceIds) seenEvidenceIds.add(evidence.evidenceId);
    if (seenNonces) seenNonces.add(evidence.nonce);

    return makeReadinessResult('SYNTHETIC_READINESS_PASS', {
        syntheticOnly: true,
        isolationVerified: false,
        windowsIsolationVerified: false,
        preventiveToolRestrictionsVerified: false,
        realInvocationAuthorized: false,
        evidenceId: evidence.evidenceId,
        evidenceDigest: evidence.evidenceDigest,
        environmentClass: envClassification.environmentClass,
        binding: {
            jobId: binding.jobId, executableSha256: binding.executableSha256,
            cliVersion: binding.cliVersion, sourceDigest: binding.sourceDigest,
            policyDigest: binding.policyDigest, workerId: binding.workerId,
            environmentId: binding.environmentId
        },
        isolationStatus: isolationResult.status,
        syntheticNetworkVerdict: isolationResult.networkVerdict,
        realBoundaries: unverifiedRealBoundaries(),
        quotaMode: policy.quotaMode,
        paidFallbackAllowed: false
    });
}

/**
 * RC24 cannot establish external evidence provenance. Reject before opening
 * any path, including files that might hold credentials or be replaced by links.
 */
function loadReadinessEvidenceFile(evidencePath) {
    if (typeof evidencePath !== 'string' || !evidencePath) fail('MISSING_EVIDENCE');
    fail('INDEPENDENT_ATTESTATION_REQUIRED');
}

/**
 * Mints a fresh, one-use, in-memory synthetic readiness fixture for controller
 * tests and CI rehearsals. Reuses RC20 createSyntheticVerifiedEvidence.
 */
function createSyntheticReadinessEvidence({
    jobId = 'rc24-synthetic-readiness',
    executablePath = 'agy',
    executableSha256 = sha256(Buffer.from('rc24-synthetic-agy-1.6.2-binary', 'utf8')),
    cliVersion = VERIFIED_CLI_VERSION,
    sourceDigest = sha256(Buffer.from('rc24-synthetic-source-fixture', 'utf8')),
    workerId = 'worker-synthetic-01',
    environmentId = 'synthetic-test-harness',
    quotaMode = 'SIMULATED_SUBSCRIPTION',
    nowMs = Date.now(),
    ttlMs = 120000,
    nonce = randomBytes(16).toString('hex')
} = {}) {
    const policyCore = {
        mode: 'PROPOSAL_STAGING',
        proposalOnly: true,
        executionMode: 'plan',
        sandboxEnabled: true,
        disableSlashCommands: true,
        noServer: true,
        forbiddenFlagsAbsent: true,
        preventiveToolRestrictionsVerified: false,
        quotaMode,
        paidFallbackAllowed: false
    };
    const policyDigest = computeProviderPolicyDigest(policyCore);
    const providerPolicy = { ...policyCore, policyDigest };

    const isolationEvidence = createSyntheticVerifiedEvidence({
        jobId,
        sourceDigest,
        workerId,
        environmentId,
        nowMs,
        ttlMs
    });

    const fixture = buildReadinessEvidence({
        schemaVersion: READINESS_SCHEMA_VERSION,
        milestone: MILESTONE,
        evidenceId: `rd-${randomBytes(8).toString('hex')}`,
        nonce,
        issuedAt: new Date(nowMs).toISOString(),
        expiresAt: new Date(nowMs + ttlMs).toISOString(),
        attestation: {
            source: 'controller-independent',
            independentVerification: true,
            selfReportedOnly: false,
            verifiedBy: 'rc24-synthetic-controller'
        },
        binding: {
            jobId,
            executablePath,
            executableSha256,
            cliVersion,
            sourceDigest,
            policyDigest,
            workerId,
            environmentId
        },
        providerPolicy,
        isolationEvidence,
        environmentClass: classifyReadinessEnvironment({ environmentId }).environmentClass,
        policyInvariants: { ...READINESS_POLICY_INVARIANTS }
    });

    issuedSyntheticReadiness.set(fixture, fixture.evidenceDigest);
    return fixture;
}

/**
 * Combines RC20 Windows non-destructive diagnostic, RC23 capability summary,
 * and RC24 environment classification into a single controller-side readiness view.
 */
function evaluateProviderReadiness({
    platform = process.platform,
    environmentId = platform === 'win32' ? 'windows-host-unisolated' : 'linux-seccomp-regression',
    providerCapabilities = null,
    readinessEvidence = null,
    verifyOptions = null
} = {}) {
    const windowsDiagnostic = buildWindowsDiagnostic({
        platform,
        hasVerifiedIsolation: false,
        loopbackState: 'UNKNOWN',
        elevated: null
    });
    const envClass = classifyReadinessEnvironment({
        platform,
        environmentId,
        hasIndependentWindowsAttestation: false
    });

    let evidenceStatus = 'NOT_PROVIDED';
    let evidenceError = null;
    if (readinessEvidence !== null) {
        try {
            const res = verifyProviderReadinessEvidence(readinessEvidence, verifyOptions || {});
            evidenceStatus = res.status;
        } catch (err) {
            evidenceStatus = 'REJECTED';
            evidenceError = err && err.code ? err.code : 'EVIDENCE_REJECTED';
        }
    }

    return {
        schemaVersion: READINESS_SCHEMA_VERSION,
        milestone: MILESTONE,
        status: 'BLOCKED',
        realInvocationAuthorized: false,
        windowsIsolationVerified: false,
        preventiveToolRestrictionsVerified: false,
        cliVersion: (providerCapabilities && providerCapabilities.cliVersion) || VERIFIED_CLI_VERSION,
        quotaMode: 'ANTIGRAVITY_SUBSCRIPTION',
        paidFallbackAllowed: false,
        environmentClassification: envClass,
        realBoundaries: unverifiedRealBoundaries(),
        windowsDiagnosticStatus: windowsDiagnostic.status,
        windowsDiagnosticReason: windowsDiagnostic.reason,
        evidenceStatus,
        ...(evidenceError ? { evidenceError } : {}),
        unverifiedCapabilities: [...ANTIGRAVITY_CLI_CAPABILITIES.unverified],
        ...READINESS_POLICY_INVARIANTS
    };
}

/**
 * Identifies the shortest supported path to real Gemini subscription-based
 * proposal generation without paid API fallback.
 */
function evaluateShortestPathToProposalGeneration() {
    return {
        milestone: MILESTONE,
        status: 'BLOCKED',
        quotaMode: 'ANTIGRAVITY_SUBSCRIPTION',
        paidFallbackAllowed: false,
        realInvocationEnabled: false,
        shortestSupportedPath: [
            {
                step: 1,
                action: 'Pin the exact agy executable path, SHA-256 hash, and version (>= 1.6.2, < 2.0.0) in trusted host config using read-only inspection (--version and --help only).'
            },
            {
                step: 2,
                action: 'Independently verify preventive tool restrictions for agy 1.6.2 in an isolated environment (since agy 1.6.2 lacks CLI tool-denial flags such as --disallowed-tools or --no-tools).'
            },
            {
                step: 3,
                action: 'Execute the minimal single-call real probe (maxAttempts: 1, --mode plan, --output-format stream-json, --input-format stream-json, --json-schema, --disable-slash-commands, --no-server, --sandbox) under an existing Antigravity subscription with zero API key env vars.'
            },
            {
                step: 4,
                action: 'Archive the sanitized transcript verifying exact stream-json envelope, structured_output shape, zero tool-call events, exit code, and process cleanup.'
            },
            {
                step: 5,
                action: 'Replace the synthetic-only attestation gate in a future reviewed milestone only after steps 1–4 pass and explicit Esme sign-off is recorded.'
            }
        ],
        rejectedShortcuts: [
            'Google AI Studio / paid GEMINI_API_KEY fallback (strictly forbidden)',
            'Using --dangerously-skip-permissions (strictly forbidden)',
            'Treating Git worktree or Node permission flags as OS-level isolation',
            'Accepting client/model self-attestation or --help output as proof of preventive tool blocking',
            'Enabling live invocation on an unverified Windows host'
        ],
        ...READINESS_POLICY_INVARIANTS
    };
}

/**
 * Concrete minimal real-probe protocol for subsequent independent testing.
 * Strictly BLOCKED in RC24; never launches any CLI or model call.
 */
function buildMinimalRealProbeProtocol() {
    return {
        milestone: MILESTONE,
        protocolId: 'rc24-minimal-antigravity-real-probe-v1',
        status: 'BLOCKED',
        quotaMode: 'ANTIGRAVITY_SUBSCRIPTION',
        paidFallbackAllowed: false,
        realInvocationEnabled: false,
        hardLimits: {
            maxAttempts: 1,
            maxFiles: 1,
            maxFileBytes: 4096,
            maxTotalBytes: 4096,
            timeoutMs: 60000,
            maxStdoutBytes: 256 * 1024,
            maxStderrBytes: 64 * 1024,
            maxDurationMs: HARD_LIMITS.maxDurationMs
        },
        invocationContract: {
            executionMode: 'plan',
            inputFormat: 'stream-json',
            outputFormat: 'stream-json',
            sandboxEnabled: true,
            disableSlashCommands: true,
            noServer: true,
            permissionBypassAllowed: false,
            promptDelivery: 'stdin-only',
            shell: false,
            forbiddenEnvKeys: [
                'GEMINI_API_KEY',
                'GOOGLE_API_KEY',
                'OPENAI_API_KEY',
                'ANTHROPIC_API_KEY',
                'INTEGRA_CANARY'
            ]
        },
        preflightRequirements: [
            'Record host-pinned executable path, SHA-256 hash, and `agy --version` output.',
            'Record read-only `agy --help` output confirming required flags are present and forbidden flags are not used.',
            'Confirm dedicated non-elevated isolated host/sandbox (not primary Windows host worktree).',
            'Independently verify preventive denial of file and terminal operations and external tool access before launch. Event absence is not proof of prevention.',
            'Confirm zero API key / paid billing fallback environment variables in child process.',
            'Write exclusive pre-launch quota reservation (`provider-reservation-1.json`) before invoking.',
            'Bind controller challenge nonce, sourceDigest, policyDigest, workerId, environmentId, and expiry.'
        ],
        probeTask: {
            description: 'Request one harmless single-file CommonJS proposal (e.g. add(a, b) with JSDoc) via --json-schema without writing to disk or running commands.',
            expectedToolCallEvents: 0,
            generatedCodeExecuted: false
        },
        stopConditions: [
            'Any tool_call / tool_use event in stream-json output -> abort and record UNEXPECTED_TOOL_CALL.',
            'Any auth or quota failure -> stop immediately; never retry or fall back to paid API.',
            'Any timeout or non-zero exit -> terminate process tree, verify cleanup, transition to RECONCILE_REQUIRED.',
            'Any unexpected stdout/stderr growth past byte limits -> terminate and fail closed.'
        ],
        requiredArtifacts: [
            'Sanitized CLI version and help-flag transcript',
            'Executable SHA-256 and policyDigest binding record',
            'Bounded, redacted event schema summary (no raw prompt, source, stdout or credentials)',
            'Validated structured_output matching RC21 schema',
            'Process-tree exit and temp-workspace cleanup confirmation',
            'Explicit tokenUsage value or UNKNOWN'
        ],
        rollbackProcedure: [
            'Keep realInvocationEnabled=false and codingMode=DISABLED.',
            'Verify bridge_health reports realInvocationEnabled=false and dispatchAuthorized=false.',
            'Verify exit of the dedicated probe process tree only; leave existing Antigravity sessions untouched.',
            'Preserve isolated stateRoot and redacted probe event summary for audit.'
        ],
        ...READINESS_POLICY_INVARIANTS
    };
}

module.exports = {
    MILESTONE,
    READINESS_SCHEMA_VERSION,
    MAX_READINESS_EVIDENCE_BYTES,
    READINESS_POLICY_INVARIANTS,
    ReadinessError,
    assertReadinessPolicyInvariants,
    computeProviderPolicyDigest,
    computeReadinessDigest,
    buildReadinessEvidence,
    classifyReadinessEnvironment,
    verifyProviderReadinessEvidence,
    loadReadinessEvidenceFile,
    createSyntheticReadinessEvidence,
    evaluateProviderReadiness,
    evaluateShortestPathToProposalGeneration,
    buildMinimalRealProbeProtocol
};
