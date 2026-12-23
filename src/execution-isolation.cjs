'use strict';
/**
 * RC20 fail-closed execution isolation policy and evidence verification layer.
 *
 * Offline-only, dependency-free Node.js standard library implementation.
 * Validates isolation evidence for future delegated development tasks without
 * claiming a Git worktree or Node permission flags are a hostile-code sandbox.
 *
 * Never modifies host security settings, firewall rules, ACLs, registry,
 * scheduled tasks, services, credentials, or live bridge processes.
 */
const fs = require('node:fs');
const { randomBytes } = require('node:crypto');
const path = require('node:path');
const { isDeepStrictEqual } = require('node:util');
const {
    POLICY_INVARIANTS: RC19_POLICY_INVARIANTS,
    sha256,
    canonicalJson,
    assertSafeRelativePath,
    assertSafeRootDir,
    assertSafeDescendant
} = require('./service-recovery.cjs');

const MILESTONE = 'RC20';
const EVIDENCE_SCHEMA_VERSION = 1;
const MAX_EVIDENCE_BYTES = 256 * 1024;
const DEFAULT_MAX_AGE_MS = 5 * 60 * 1000;
const DEFAULT_MAX_CLOCK_SKEW_MS = 30 * 1000;
const DEFAULT_EXECUTION_TIMEOUT_MS = 30 * 1000;
const MIN_TIMEOUT_MS = 100;
const MAX_TIMEOUT_MS = 5 * 60 * 1000;

const ISOLATION_POLICY_INVARIANTS = Object.freeze({
    ...RC19_POLICY_INVARIANTS,
    liveAgent: false
});

const SUPPORTED_ENVIRONMENTS = Object.freeze(new Set([
    'linux-docker-seccomp-offline-lab',
    'linux-seccomp-regression',
    'synthetic-test-harness'
]));

const BLOCKED_OR_UNVERIFIED_ENVIRONMENTS = Object.freeze(new Set([
    'windows-host-unisolated',
    'git-worktree-only',
    'node-permission-only',
    'unknown'
]));

const ALLOWED_OUTSIDE_ACCESS_STATES = Object.freeze(new Set([
    'DENIED',
    'ALLOWED',
    'INCONCLUSIVE',
    'NOT_TESTED'
]));

const ALLOWED_SOCKET_STATES = Object.freeze(new Set([
    'DENIED_EPERM',
    'DENIED_EACCES',
    'CONNECTED',
    'REFUSED_ONLY',
    'TIMEOUT',
    'INCONCLUSIVE',
    'NOT_TESTED'
]));

const ALLOWED_ATTESTATION_SOURCES = Object.freeze(new Set([
    'controller-independent',
    'kernel-seccomp-verified',
    'container-runtime-inspect'
]));

const FORBIDDEN_ATTESTATION_SOURCES = Object.freeze(new Set([
    'worker-self-report',
    'env-flag',
    'none',
    'unknown'
]));

const ALLOWED_ENV_KEYS_DEFAULT = Object.freeze([
    'HOME',
    'HOSTNAME',
    'LC_ALL',
    'PATH',
    'TEMP',
    'TMP',
    'TMPDIR',
    'USERPROFILE',
    'SystemRoot',
    'windir'
]);

const DEFAULT_CANARY_KEY_NAMES = Object.freeze([
    'INTEGRA_CANARY',
    'INTEGRA_SECRET_CANARY',
    'GITHUB_TOKEN',
    'AWS_SECRET_ACCESS_KEY',
    'OPENAI_API_KEY',
    'GEMINI_API_KEY',
    'ANTHROPIC_API_KEY'
]);

const EVIDENCE_TOP_LEVEL_KEYS = Object.freeze([
    'schemaVersion',
    'milestone',
    'evidenceId',
    'nonce',
    'issuedAt',
    'expiresAt',
    'attestation',
    'binding',
    'controller',
    'worker',
    'environment',
    'filesystem',
    'network',
    'processCleanup',
    'timeout',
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
    'sourceDigest',
    'workerId',
    'environmentId'
]);

const CONTROLLER_KEYS = Object.freeze([
    'id',
    'pid',
    'uid',
    'networkEnabled',
    'separatedFromWorker'
]);

const WORKER_KEYS = Object.freeze([
    'id',
    'pid',
    'uid',
    'gid',
    'elevated',
    'accountMode',
    'canaryExcluded',
    'observedEnvKeys',
    'leakedEnvKeys',
    'canaryKeyName'
]);

const ENVIRONMENT_KEYS = Object.freeze([
    'id',
    'platform',
    'arch',
    'nodeMajor',
    'containerized',
    'readonlyRootfs',
    'networkMode',
    'noNewPrivileges',
    'capabilitiesDroppedAll',
    'seccompMode',
    'pidsLimit',
    'memoryBytes',
    'hostWorktreeTreatedAsSandbox'
]);

const FILESYSTEM_KEYS = Object.freeze([
    'sourcePath',
    'sourceReadOnly',
    'sourceWriteAttempt',
    'workspacePath',
    'workspaceDedicated',
    'workspaceWritable',
    'outsidePathAttempt',
    'symlinkEscapeAttempt',
    'traversalAttempt',
    'approvedPaths'
]);

const NETWORK_KEYS = Object.freeze([
    'hostLoopbackSeparate',
    'internalListenerReachable',
    'workerSocketAttempt',
    'workerSocketErrno',
    'timedOut',
    'timeoutTreatedAsDenial'
]);

const PROCESS_CLEANUP_KEYS = Object.freeze([
    'expectedPids',
    'trackedPids',
    'exitedPids',
    'survivingPids',
    'treeTerminated',
    'tempWorkspaceRemoved',
    'cleanupComplete'
]);

const TIMEOUT_KEYS = Object.freeze([
    'limitMs',
    'elapsedMs',
    'timedOut'
]);

const POLICY_KEYS = Object.freeze([
    'production',
    'dispatchAuthorized',
    'liveAgent',
    'serviceChanged',
    'realCredentialAccess'
]);

const SAFE_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{2,95}$/;
const SHA256_RE = /^[a-f0-9]{64}$/;
const HEX_NONCE_RE = /^[a-f0-9]{16,128}$/;

class IsolationError extends Error {
    constructor(code, details = null) {
        super(code);
        this.name = 'IsolationError';
        this.code = code;
        if (details !== null) this.details = details;
    }
}

function fail(code, details = null) {
    throw new IsolationError(code, details);
}

function hasExactKeys(obj, keys) {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return false;
    return isDeepStrictEqual(Object.keys(obj).sort(), [...keys].sort());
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

function assertPolicyInvariants(policy, code = 'POLICY_OVERRIDE_FORBIDDEN') {
    if (!hasExactKeys(policy, POLICY_KEYS)) fail(code);
    if (policy.production !== 'BLOCKED' ||
        policy.dispatchAuthorized !== false ||
        policy.liveAgent !== false ||
        policy.serviceChanged !== false ||
        policy.realCredentialAccess !== 'NOT_TESTED') {
        fail(code);
    }
}

function computeEvidenceDigest(evidenceWithoutDigest) {
    const copy = {};
    for (const key of Object.keys(evidenceWithoutDigest)) {
        if (key === 'evidenceDigest') continue;
        copy[key] = evidenceWithoutDigest[key];
    }
    return sha256(canonicalJson(copy));
}

function buildIsolationEvidence(body) {
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
        fail('MALFORMED_EVIDENCE');
    }
    const copy = { ...body };
    delete copy.evidenceDigest;
    const evidenceDigest = computeEvidenceDigest(copy);
    return { ...copy, evidenceDigest };
}

function makeIsolationResult(status, details = {}) {
    return {
        schemaVersion: EVIDENCE_SCHEMA_VERSION,
        milestone: MILESTONE,
        status,
        ...details,
        ...ISOLATION_POLICY_INVARIANTS
    };
}

/**
 * Validates that a candidate filesystem path is free of traversal, null bytes,
 * Windows drive/UNC prefixes when relative, and symlinks/junctions on disk.
 */
function assertNoTraversalOrLink(rootDir, candidateRelPath) {
    assertSafeRelativePath(candidateRelPath);
    if (!rootDir || typeof rootDir !== 'string') fail('UNSAFE_PATH');
    const cleanRoot = assertSafeRootDir(rootDir);
    const resolved = path.resolve(cleanRoot, candidateRelPath);
    const rel = path.relative(cleanRoot, resolved);
    if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
        fail('PATH_TRAVERSAL_REJECTED');
    }
    // Check every existing segment under rootDir with lstatSync (no link follow).
    const segments = candidateRelPath.split('/');
    let current = cleanRoot;
    for (const seg of segments) {
        current = path.join(current, seg);
        let stat;
        try {
            stat = fs.lstatSync(current);
        } catch (err) {
            if (err && err.code === 'ENOENT') return { root: cleanRoot, resolved, exists: false };
            fail('UNSAFE_PATH');
        }
        if (stat.isSymbolicLink()) fail('LINK_ESCAPE_REJECTED');
        if (stat.isFile() && stat.nlink !== 1) fail('LINK_ESCAPE_REJECTED');
        const real = fs.realpathSync.native(current);
        const realRel = path.relative(cleanRoot, real);
        if (realRel.startsWith('..') || path.isAbsolute(realRel)) {
            fail('LINK_ESCAPE_REJECTED');
        }
    }
    return { root: cleanRoot, resolved, exists: true };
}

/**
 * Verifies minimal environment inheritance and checks for synthetic canary leakage.
 */
function verifyEnvironmentIsolation({
    observedEnvKeys,
    allowedEnvKeys = ALLOWED_ENV_KEYS_DEFAULT,
    canaryKeyName = 'INTEGRA_CANARY',
    forbiddenKeyNames = DEFAULT_CANARY_KEY_NAMES
} = {}) {
    if (!Array.isArray(observedEnvKeys) || !observedEnvKeys.every(k => typeof k === 'string' && k.length > 0)) {
        fail('MALFORMED_EVIDENCE');
    }
    const allowedSet = new Set(allowedEnvKeys);
    const forbiddenSet = new Set([...forbiddenKeyNames, canaryKeyName].filter(Boolean));
    const leakedCanaries = [];
    const unexpectedKeys = [];

    for (const key of observedEnvKeys) {
        if (forbiddenSet.has(key)) {
            leakedCanaries.push(key);
        } else if (!allowedSet.has(key)) {
            unexpectedKeys.push(key);
        }
    }

    if (leakedCanaries.length > 0) {
        fail('ENVIRONMENT_CANARY_LEAK', { leakedCanaries });
    }
    if (unexpectedKeys.length > 0) {
        fail('ENVIRONMENT_NOT_MINIMAL', { unexpectedKeys });
    }
    return {
        minimal: true,
        canaryExcluded: true,
        observedCount: observedEnvKeys.length
    };
}

/**
 * Distinguishes host loopback separation from actual worker socket denial.
 * A timeout alone never counts as proof of denial.
 */
function classifyNetworkIsolation(network) {
    if (!hasExactKeys(network, NETWORK_KEYS)) fail('MALFORMED_EVIDENCE');
    if (typeof network.hostLoopbackSeparate !== 'boolean' ||
        typeof network.internalListenerReachable !== 'boolean' ||
        !ALLOWED_SOCKET_STATES.has(network.workerSocketAttempt) ||
        typeof network.timedOut !== 'boolean' ||
        typeof network.timeoutTreatedAsDenial !== 'boolean') {
        fail('MALFORMED_EVIDENCE');
    }
    if (network.timeoutTreatedAsDenial === true) {
        fail('TIMEOUT_NOT_PROOF_OF_DENIAL');
    }
    if (network.workerSocketAttempt === 'CONNECTED') {
        fail('UNEXPECTED_NETWORK_CONNECTIVITY');
    }
    if (network.workerSocketAttempt === 'TIMEOUT' || network.timedOut === true) {
        fail('INCONCLUSIVE_NETWORK_ISOLATION');
    }
    if (network.workerSocketAttempt === 'REFUSED_ONLY') {
        // Connection refused only proves no listener on that port, not kernel socket denial.
        fail('HOST_LOOPBACK_NOT_WORKER_DENIAL');
    }
    if (network.workerSocketAttempt === 'INCONCLUSIVE' || network.workerSocketAttempt === 'NOT_TESTED') {
        fail('INCONCLUSIVE_NETWORK_ISOLATION');
    }
    if (network.hostLoopbackSeparate !== true) {
        fail('HOST_LOOPBACK_NOT_SEPARATED');
    }
    if (network.internalListenerReachable !== true) {
        fail('INCONCLUSIVE_NETWORK_ISOLATION');
    }
    if (network.workerSocketAttempt === 'DENIED_EPERM') {
        if (network.workerSocketErrno !== 'EPERM') fail('MALFORMED_EVIDENCE');
        return 'VERIFIED_SOCKET_DENIAL';
    }
    if (network.workerSocketAttempt === 'DENIED_EACCES') {
        if (network.workerSocketErrno !== 'EACCES') fail('MALFORMED_EVIDENCE');
        return 'VERIFIED_SOCKET_DENIAL';
    }
    fail('INCONCLUSIVE_NETWORK_ISOLATION');
}

/**
 * Verifies process-tree termination and temporary workspace cleanup.
 */
function verifyProcessCleanup(processCleanup) {
    if (!hasExactKeys(processCleanup, PROCESS_CLEANUP_KEYS)) fail('MALFORMED_EVIDENCE');
    const {
        expectedPids,
        trackedPids,
        exitedPids,
        survivingPids,
        treeTerminated,
        tempWorkspaceRemoved,
        cleanupComplete
    } = processCleanup;

    if (!Array.isArray(expectedPids) || expectedPids.length === 0 || !expectedPids.every(isPositiveInt) ||
        !Array.isArray(trackedPids) || !trackedPids.every(isPositiveInt) ||
        !Array.isArray(exitedPids) || !exitedPids.every(isPositiveInt) ||
        !Array.isArray(survivingPids) || !survivingPids.every(isPositiveInt) ||
        typeof treeTerminated !== 'boolean' ||
        typeof tempWorkspaceRemoved !== 'boolean' ||
        typeof cleanupComplete !== 'boolean') {
        fail('MALFORMED_EVIDENCE');
    }

    if (survivingPids.length > 0 || !treeTerminated) {
        fail('INCOMPLETE_PROCESS_CLEANUP');
    }
    if (!tempWorkspaceRemoved || !cleanupComplete) {
        fail('INCOMPLETE_CLEANUP');
    }

    const trackedSet = new Set(trackedPids);
    const exitedSet = new Set(exitedPids);
    for (const pid of expectedPids) {
        if (!trackedSet.has(pid) || !exitedSet.has(pid)) {
            fail('INCOMPLETE_PROCESS_CLEANUP');
        }
    }
    return {
        verified: true,
        exitedCount: exitedSet.size,
        survivingCount: 0,
        tempWorkspaceRemoved: true
    };
}

/**
 * Validates bounded execution timeout configuration and observed duration.
 */
function verifyExecutionTimeout(timeout, maxAllowedMs = MAX_TIMEOUT_MS) {
    if (!hasExactKeys(timeout, TIMEOUT_KEYS)) fail('MALFORMED_EVIDENCE');
    const { limitMs, elapsedMs, timedOut } = timeout;
    if (!isPositiveInt(limitMs) || !isNonNegativeInt(elapsedMs) || typeof timedOut !== 'boolean') {
        fail('MALFORMED_EVIDENCE');
    }
    if (limitMs < MIN_TIMEOUT_MS || limitMs > maxAllowedMs) {
        fail('INVALID_TIMEOUT_POLICY');
    }
    if (timedOut === true || elapsedMs > limitMs) {
        fail('EXECUTION_TIMEOUT');
    }
    return { limitMs, elapsedMs, withinBound: true };
}

/**
 * Strict fail-closed validator for RC20 execution isolation evidence.
 *
 * Checks schema, digest integrity, independent attestation, binding to
 * job/source/worker/environment, freshness, replay protection, elevation,
 * controller/worker separation, env canary exclusion, filesystem boundaries,
 * network socket denial, process cleanup, bounded timeout, and policy invariants.
 */
function verifyIsolationEvidence(evidence, options = {}) {
    const {
        expectedJobId = null,
        expectedSourceDigest = null,
        expectedWorkerId = null,
        expectedEnvironmentId = null,
        nowMs = Date.now(),
        maxAgeMs = DEFAULT_MAX_AGE_MS,
        maxClockSkewMs = DEFAULT_MAX_CLOCK_SKEW_MS,
        maxAllowedTimeoutMs = MAX_TIMEOUT_MS,
        allowedEnvironments = SUPPORTED_ENVIRONMENTS,
        allowedEnvKeys = ALLOWED_ENV_KEYS_DEFAULT,
        seenEvidenceIds = null,
        seenNonces = null
    } = options;

    if (evidence === null || evidence === undefined) fail('MISSING_EVIDENCE');
    if (typeof evidence !== 'object' || Array.isArray(evidence)) fail('MALFORMED_EVIDENCE');
    if (!hasExactKeys(evidence, EVIDENCE_TOP_LEVEL_KEYS)) fail('MALFORMED_EVIDENCE');

    if (evidence.schemaVersion !== EVIDENCE_SCHEMA_VERSION || evidence.milestone !== MILESTONE) {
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
    assertPolicyInvariants(evidence.policyInvariants);

    // 2. Canonical digest integrity check.
    const computedDigest = computeEvidenceDigest(evidence);
    if (evidence.evidenceDigest !== computedDigest) {
        fail('EVIDENCE_DIGEST_MISMATCH');
    }

    // 3. Replay detection.
    if (seenEvidenceIds && seenEvidenceIds.has(evidence.evidenceId)) {
        fail('REPLAYED_EVIDENCE');
    }
    if (seenNonces && seenNonces.has(evidence.nonce)) {
        fail('REPLAYED_EVIDENCE');
    }

    // 4. Freshness / staleness check.
    const issuedMs = Date.parse(evidence.issuedAt);
    const expiresMs = Date.parse(evidence.expiresAt);
    if (expiresMs <= issuedMs) fail('MALFORMED_EVIDENCE');
    if (issuedMs > nowMs + maxClockSkewMs) fail('FUTURE_EVIDENCE');
    if (nowMs >= expiresMs || (nowMs - issuedMs) > maxAgeMs) {
        fail('STALE_EVIDENCE');
    }

    // 5. Independent attestation check (reject self-reported worker flags).
    const att = evidence.attestation;
    if (!hasExactKeys(att, ATTESTATION_KEYS)) fail('MALFORMED_EVIDENCE');
    if (FORBIDDEN_ATTESTATION_SOURCES.has(att.source) ||
        !ALLOWED_ATTESTATION_SOURCES.has(att.source) ||
        att.independentVerification !== true ||
        att.selfReportedOnly !== false ||
        !isSafeString(att.verifiedBy)) {
        fail('SELF_REPORTED_ISOLATION_REJECTED');
    }

    // 6. Strict binding checks (job, source digest, worker, environment).
    const binding = evidence.binding;
    if (!hasExactKeys(binding, BINDING_KEYS)) fail('MALFORMED_EVIDENCE');
    if (!isSafeString(binding.jobId) ||
        !isSafeString(binding.sourceDigest, SHA256_RE) ||
        !isSafeString(binding.workerId) ||
        !isSafeString(binding.environmentId)) {
        fail('MALFORMED_EVIDENCE');
    }
    if (expectedJobId !== null && binding.jobId !== expectedJobId) {
        fail('JOB_IDENTITY_MISMATCH');
    }
    if (expectedSourceDigest !== null && binding.sourceDigest !== expectedSourceDigest) {
        fail('SOURCE_DIGEST_MISMATCH');
    }
    if (expectedWorkerId !== null && binding.workerId !== expectedWorkerId) {
        fail('WORKER_IDENTITY_MISMATCH');
    }
    if (expectedEnvironmentId !== null && binding.environmentId !== expectedEnvironmentId) {
        fail('ENVIRONMENT_IDENTITY_MISMATCH');
    }

    // 7. Controller / worker separation.
    const ctrl = evidence.controller;
    const worker = evidence.worker;
    if (!hasExactKeys(ctrl, CONTROLLER_KEYS) || !hasExactKeys(worker, WORKER_KEYS)) {
        fail('MALFORMED_EVIDENCE');
    }
    if (!isSafeString(ctrl.id) || !isPositiveInt(ctrl.pid) || !isNonNegativeInt(ctrl.uid) ||
        typeof ctrl.networkEnabled !== 'boolean' || typeof ctrl.separatedFromWorker !== 'boolean') {
        fail('MALFORMED_EVIDENCE');
    }
    if (!isSafeString(worker.id) || !isPositiveInt(worker.pid) ||
        !isNonNegativeInt(worker.uid) || !isNonNegativeInt(worker.gid) ||
        typeof worker.elevated !== 'boolean' || !isSafeString(worker.accountMode) ||
        typeof worker.canaryExcluded !== 'boolean' || !Array.isArray(worker.leakedEnvKeys) ||
        !isSafeString(worker.canaryKeyName)) {
        fail('MALFORMED_EVIDENCE');
    }
    if (worker.id !== binding.workerId) fail('WORKER_IDENTITY_MISMATCH');
    if (ctrl.id === worker.id || ctrl.pid === worker.pid || ctrl.separatedFromWorker !== true) {
        fail('CONTROLLER_WORKER_NOT_SEPARATED');
    }

    // 8. Non-elevated execution check.
    if (worker.elevated === true || worker.uid === 0 || worker.gid === 0) {
        fail('ELEVATED_WORKER_FORBIDDEN');
    }

    // 9. Environment canary exclusion & minimal inheritance.
    if (worker.canaryExcluded !== true || worker.leakedEnvKeys.length > 0) {
        fail('ENVIRONMENT_CANARY_LEAK', { leakedEnvKeys: worker.leakedEnvKeys });
    }
    const envResult = verifyEnvironmentIsolation({
        observedEnvKeys: worker.observedEnvKeys,
        allowedEnvKeys,
        canaryKeyName: worker.canaryKeyName
    });

    // 10. Execution environment validation.
    const env = evidence.environment;
    if (!hasExactKeys(env, ENVIRONMENT_KEYS)) fail('MALFORMED_EVIDENCE');
    if (env.id !== binding.environmentId) fail('ENVIRONMENT_IDENTITY_MISMATCH');
    if (env.hostWorktreeTreatedAsSandbox === true) {
        fail('WORKTREE_NOT_A_SANDBOX');
    }
    if (BLOCKED_OR_UNVERIFIED_ENVIRONMENTS.has(env.id) || !allowedEnvironments.has(env.id)) {
        fail('UNSUPPORTED_ENVIRONMENT');
    }
    if (env.containerized !== true ||
        env.readonlyRootfs !== true ||
        env.networkMode !== 'none' ||
        env.noNewPrivileges !== true ||
        env.capabilitiesDroppedAll !== true ||
        env.seccompMode !== 2 ||
        !isPositiveInt(env.pidsLimit) || env.pidsLimit > 128 ||
        !isPositiveInt(env.memoryBytes) || env.memoryBytes > 1024 * 1024 * 1024) {
        fail('UNSUPPORTED_ENVIRONMENT');
    }

    // 11. Filesystem boundaries: read-only source, dedicated writable workspace, outside/link/traversal denial.
    const fsInfo = evidence.filesystem;
    if (!hasExactKeys(fsInfo, FILESYSTEM_KEYS)) fail('MALFORMED_EVIDENCE');
    if (typeof fsInfo.sourcePath !== 'string' || !fsInfo.sourcePath ||
        typeof fsInfo.workspacePath !== 'string' || !fsInfo.workspacePath ||
        typeof fsInfo.sourceReadOnly !== 'boolean' ||
        typeof fsInfo.workspaceDedicated !== 'boolean' ||
        typeof fsInfo.workspaceWritable !== 'boolean' ||
        !ALLOWED_OUTSIDE_ACCESS_STATES.has(fsInfo.sourceWriteAttempt) ||
        !ALLOWED_OUTSIDE_ACCESS_STATES.has(fsInfo.outsidePathAttempt) ||
        !ALLOWED_OUTSIDE_ACCESS_STATES.has(fsInfo.symlinkEscapeAttempt) ||
        !ALLOWED_OUTSIDE_ACCESS_STATES.has(fsInfo.traversalAttempt) ||
        !Array.isArray(fsInfo.approvedPaths) || fsInfo.approvedPaths.length === 0) {
        fail('MALFORMED_EVIDENCE');
    }
    if (fsInfo.sourcePath === fsInfo.workspacePath) {
        fail('WRITABLE_SOURCE_DETECTED');
    }
    if (fsInfo.sourceReadOnly !== true || fsInfo.sourceWriteAttempt !== 'DENIED') {
        fail('WRITABLE_SOURCE_DETECTED');
    }
    if (fsInfo.workspaceDedicated !== true || fsInfo.workspaceWritable !== true) {
        fail('INVALID_WORKSPACE_BOUNDARY');
    }
    if (fsInfo.outsidePathAttempt !== 'DENIED') {
        fail('UNAUTHORIZED_FILESYSTEM_ACCESS');
    }
    if (fsInfo.symlinkEscapeAttempt !== 'DENIED' || fsInfo.traversalAttempt !== 'DENIED') {
        fail('PATH_TRAVERSAL_OR_LINK_ALLOWED');
    }

    if (fsInfo.sourcePath !== '/lab/source' || fsInfo.workspacePath !== '/work' ||
        !isDeepStrictEqual(fsInfo.approvedPaths, ['/lab/source', '/work'])) fail('UNSAFE_PATH');

    // 12. Network socket denial vs host loopback separation.
    const networkVerdict = classifyNetworkIsolation(evidence.network);

    // 13. Process-tree termination & cleanup.
    const cleanupResult = verifyProcessCleanup(evidence.processCleanup);
    const { expectedPids, trackedPids, exitedPids } = evidence.processCleanup;
    if (!expectedPids.includes(worker.pid) || expectedPids.includes(ctrl.pid) ||
        [expectedPids, trackedPids, exitedPids].some(list =>
            list.length !== expectedPids.length || new Set(list).size !== list.length)) {
        fail('INCOMPLETE_PROCESS_CLEANUP');
    }

    // 14. Bounded execution timeout.
    const timeoutResult = verifyExecutionTimeout(evidence.timeout, maxAllowedTimeoutMs);

    // Schema and checksum alone cannot establish the origin of external data.
    // No real worker or serialized receipt can enable the rehearsal callback.
    if (env.id !== 'synthetic-test-harness' || issuedFixtures.get(evidence) !== computedDigest) {
        fail('INDEPENDENT_ATTESTATION_REQUIRED');
    }
    if (consumedFixtures.has(evidence)) fail('REPLAYED_EVIDENCE');
    if (![expectedJobId, expectedSourceDigest, expectedWorkerId, expectedEnvironmentId].every(Boolean)) {
        fail('EXPECTED_BINDING_REQUIRED');
    }
    if (!Number.isSafeInteger(nowMs) || !isPositiveInt(maxAgeMs) || maxAgeMs > DEFAULT_MAX_AGE_MS ||
        !isNonNegativeInt(maxClockSkewMs) || maxClockSkewMs > DEFAULT_MAX_CLOCK_SKEW_MS ||
        expiresMs - issuedMs > maxAgeMs) fail('INVALID_TIME_POLICY');
    consumedFixtures.add(evidence);

    // Record consumed IDs/nonces only after full validation succeeds.
    if (seenEvidenceIds) seenEvidenceIds.add(evidence.evidenceId);
    if (seenNonces) seenNonces.add(evidence.nonce);

    return makeIsolationResult('SYNTHETIC_POLICY_PASS', {
        syntheticOnly: true, isolationVerified: false,
        evidenceId: evidence.evidenceId,
        evidenceDigest: evidence.evidenceDigest,
        binding: { ...binding },
        environmentId: env.id,
        networkVerdict,
        envResult,
        cleanupResult,
        timeoutResult
    });
}

/**
 * Loads and validates an isolation evidence JSON file strictly from disk.
 */
function loadEvidenceFile(evidencePath, options = {}) {
    if (typeof evidencePath !== 'string' || !evidencePath) fail('MISSING_EVIDENCE');
    const resolved = path.resolve(evidencePath);
    let stat;
    try {
        stat = fs.lstatSync(resolved);
    } catch (err) {
        if (err && err.code === 'ENOENT') fail('MISSING_EVIDENCE');
        fail('UNSAFE_PATH');
    }
    try {
        assertSafeRootDir(path.dirname(resolved));
    } catch {
        fail('UNSAFE_PATH');
    }
    if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1 ||
        stat.size === 0 || stat.size > MAX_EVIDENCE_BYTES) {
        fail('MALFORMED_EVIDENCE');
    }
    let parsed;
    try {
        parsed = JSON.parse(fs.readFileSync(resolved, 'utf8'));
    } catch {
        fail('MALFORMED_EVIDENCE');
    }
    return verifyIsolationEvidence(parsed, options);
}

// No arbitrary command runner. Timeout and process supervision stay with the offline lab.
const issuedFixtures = new WeakMap();
const consumedFixtures = new WeakSet();

function createSyntheticVerifiedEvidence({
    jobId = 'rc20-synthetic-rehearsal',
    sourceDigest = sha256(Buffer.from('rc20-synthetic-source-fixture', 'utf8')),
    workerId = 'worker-synthetic-01',
    environmentId = 'synthetic-test-harness',
    nowMs = Date.now(),
    ttlMs = 120000
} = {}) {
    const fixture = buildIsolationEvidence({
        schemaVersion: 1,
        milestone: MILESTONE,
        evidenceId: `ev-${randomBytes(8).toString('hex')}`,
        nonce: randomBytes(16).toString('hex'),
        issuedAt: new Date(nowMs).toISOString(),
        expiresAt: new Date(nowMs + ttlMs).toISOString(),
        attestation: {
            source: 'controller-independent',
            independentVerification: true,
            selfReportedOnly: false,
            verifiedBy: 'rc20-synthetic-controller'
        },
        binding: {
            jobId,
            sourceDigest,
            workerId,
            environmentId
        },
        controller: {
            id: 'controller-synthetic-01',
            pid: 1001,
            uid: 1000,
            networkEnabled: true,
            separatedFromWorker: true
        },
        worker: {
            id: workerId,
            pid: 2002,
            uid: 65532,
            gid: 65532,
            elevated: false,
            accountMode: 'unprivileged-sandbox',
            canaryExcluded: true,
            observedEnvKeys: ['HOME', 'PATH'],
            leakedEnvKeys: [],
            canaryKeyName: 'INTEGRA_CANARY'
        },
        environment: {
            id: environmentId,
            platform: 'linux',
            arch: 'x64',
            nodeMajor: 24,
            containerized: true,
            readonlyRootfs: true,
            networkMode: 'none',
            noNewPrivileges: true,
            capabilitiesDroppedAll: true,
            seccompMode: 2,
            pidsLimit: 48,
            memoryBytes: 256 * 1024 * 1024,
            hostWorktreeTreatedAsSandbox: false
        },
        filesystem: {
            sourcePath: '/lab/source',
            sourceReadOnly: true,
            sourceWriteAttempt: 'DENIED',
            workspacePath: '/work',
            workspaceDedicated: true,
            workspaceWritable: true,
            outsidePathAttempt: 'DENIED',
            symlinkEscapeAttempt: 'DENIED',
            traversalAttempt: 'DENIED',
            approvedPaths: ['/lab/source', '/work']
        },
        network: {
            hostLoopbackSeparate: true,
            internalListenerReachable: true,
            workerSocketAttempt: 'DENIED_EPERM',
            workerSocketErrno: 'EPERM',
            timedOut: false,
            timeoutTreatedAsDenial: false
        },
        processCleanup: {
            expectedPids: [2002, 2003],
            trackedPids: [2002, 2003],
            exitedPids: [2002, 2003],
            survivingPids: [],
            treeTerminated: true,
            tempWorkspaceRemoved: true,
            cleanupComplete: true
        },
        timeout: {
            limitMs: 30000,
            elapsedMs: 1200,
            timedOut: false
        },
        policyInvariants: { ...ISOLATION_POLICY_INVARIANTS }
    });
    // Only the fixed synthetic producer can register a one-use rehearsal.
    // The snapshot is in the controller process, never supplied by the file.
    issuedFixtures.set(fixture, fixture.evidenceDigest);
    return fixture;
}

/**
 * Non-destructive Windows target diagnostic summary.
 * Never modifies firewall, registry, ACLs, services, or scheduled tasks.
 * Never reads private user files or real credentials.
 * Never requests administrator privileges.
 */
function buildWindowsDiagnostic({
    platform = process.platform,
    hasVerifiedIsolation = false,
    loopbackState = 'UNKNOWN',
    elevated = null
} = {}) {
    const base = {
        schemaVersion: EVIDENCE_SCHEMA_VERSION,
        milestone: MILESTONE,
        mode: 'windows-non-destructive-diagnostic',
        platform,
        syntheticOnly: true,
        firewallModified: false,
        registryModified: false,
        aclsModified: false,
        servicesModified: false,
        scheduledTasksModified: false,
        elevationRequested: false,
        privateFilesInspected: false,
        realCredentialsCollected: false,
        loopbackState,
        elevated,
        ...ISOLATION_POLICY_INVARIANTS
    };

    if (platform !== 'win32') {
        return {
            ...base,
            status: 'INCONCLUSIVE',
            reason: 'NON_WINDOWS_HOST',
            networkIsolation: 'NOT_VERIFIED'
        };
    }

    if (elevated === true) {
        return {
            ...base,
            status: 'BLOCKED',
            reason: 'ELEVATED_CONTEXT_FORBIDDEN',
            networkIsolation: 'NOT_VERIFIED'
        };
    }

    if (hasVerifiedIsolation !== true) {
        const status = loopbackState === 'CONNECTED' ? 'BLOCKED' : 'INCONCLUSIVE';
        return {
            ...base,
            status,
            reason: loopbackState === 'CONNECTED'
                ? 'WINDOWS_LOOPBACK_REACHABLE_UNISOLATED'
                : 'WINDOWS_ISOLATION_NOT_VERIFIED',
            networkIsolation: loopbackState === 'CONNECTED' ? 'NOT_ISOLATED' : 'NOT_VERIFIED',
            note: 'Git worktree and Node permission flags do not establish OS-level worker isolation.'
        };
    }

    // Even if a caller passes true, keep status INCONCLUSIVE without independent attestation.
    return {
        ...base,
        status: 'INCONCLUSIVE',
        reason: 'INDEPENDENT_WINDOWS_ATTESTATION_REQUIRED',
        networkIsolation: 'NOT_VERIFIED'
    };
}

/**
 * Integrates RC20 isolation verification with RC19 synthetic recovery rehearsal.
 * Fails closed before any recovery rehearsal step runs if isolation evidence is invalid.
 */
async function runWithIsolationGate(evidence, verifyOptions, actionFn) {
    const verification = verifyIsolationEvidence(evidence, verifyOptions);
    if (typeof actionFn !== 'function') fail('INVALID_ACTION');
    let actionResult;
    try {
        actionResult = await actionFn(verification);
    } catch (err) {
        fail('RECOVERY_FAILED', { cause: err && (err.code || err.message) });
    }
    if (!(actionResult?.ok === true || (actionResult?.status === 'RC19_REHEARSAL_PASS' &&
        actionResult.rollbackVerified === true && actionResult.production === 'BLOCKED' &&
        actionResult.dispatchAuthorized === false && actionResult.serviceChanged === false))) fail('RECOVERY_FAILED');
    return makeIsolationResult('SYNTHETIC_ACTION_PASS', {
        syntheticOnly: true, isolationVerified: false,
        isolation: verification,
        action: actionResult
    });
}

module.exports = {
    MILESTONE,
    EVIDENCE_SCHEMA_VERSION,
    MAX_EVIDENCE_BYTES,
    DEFAULT_MAX_AGE_MS,
    DEFAULT_MAX_CLOCK_SKEW_MS,
    DEFAULT_EXECUTION_TIMEOUT_MS,
    MIN_TIMEOUT_MS,
    MAX_TIMEOUT_MS,
    ISOLATION_POLICY_INVARIANTS,
    SUPPORTED_ENVIRONMENTS,
    BLOCKED_OR_UNVERIFIED_ENVIRONMENTS,
    ALLOWED_OUTSIDE_ACCESS_STATES,
    ALLOWED_SOCKET_STATES,
    ALLOWED_ATTESTATION_SOURCES,
    FORBIDDEN_ATTESTATION_SOURCES,
    ALLOWED_ENV_KEYS_DEFAULT,
    DEFAULT_CANARY_KEY_NAMES,
    IsolationError,
    assertPolicyInvariants,
    computeEvidenceDigest,
    buildIsolationEvidence,
    assertNoTraversalOrLink,
    assertSafeDescendant,
    verifyEnvironmentIsolation,
    classifyNetworkIsolation,
    verifyProcessCleanup,
    verifyExecutionTimeout,
    verifyIsolationEvidence,
    loadEvidenceFile,
    createSyntheticVerifiedEvidence,
    buildWindowsDiagnostic,
    runWithIsolationGate
};
