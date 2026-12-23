'use strict';

// RC25: pure, offline formatter for supervised handoff receipts.
// Never reads files, spawns subprocesses, accesses the network, or echoes
// untrusted metadata, secrets, paths, or raw receipt payloads.

const ALLOWED_STATUSES = new Set([
    'AWAITING_RESULT',
    'AUDIT_REQUIRED',
    'CANCELLED',
    'EXPIRED',
    'REJECTED',
]);

const POLICY_INVARIANTS = Object.freeze({
    serviceChanged: false,
    realCredentialAccess: 'NOT_TESTED',
    allowBinary: false,
    allowDelete: false,
    allowExecutableInstall: false,
    allowRename: false,
    autoDeploy: false,
    autoMerge: false,
    dispatchAuthorized: false,
    generatedCodeExecuted: false,
    liveAgent: false,
    production: 'BLOCKED',
    realInvocationEnabled: false,
});

const UUID_V4_RE = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const SHA256_RE = /^[a-f0-9]{64}$/;
const COMMIT_RE = /^[a-f0-9]{40}(?:[a-f0-9]{24})?$/;
const ERROR_CODE_RE = /^[A-Z_]{3,80}$/;
const DIFF_KEY_RE = /^[a-zA-Z0-9_]{1,32}$/;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const MAX_CHANGED_FILES = 10;
const MAX_PATH_LENGTH = 256;
const MAX_PROJECT_LENGTH = 128;
const MAX_DIFF_STATS_KEYS = 10;
const MAX_DIFF_STAT_VALUE = 10_000_000;

function fail(code) {
    const err = new Error(code);
    err.code = code;
    throw err;
}

function assertPlainObject(value, code) {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) {
        fail(code);
    }
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
        fail(code);
    }
    if (Object.getOwnPropertySymbols(value).length > 0) {
        fail(code);
    }
    for (const key of Object.getOwnPropertyNames(value)) {
        if (UNSAFE_KEYS.has(key) || !Object.hasOwn(Object.getOwnPropertyDescriptor(value, key), 'value')) {
            fail(code);
        }
    }
}

function validateChangedPath(relPath) {
    if (typeof relPath !== 'string' || relPath.length < 1 || relPath.length > MAX_PATH_LENGTH) {
        fail('INVALID_CHANGED_PATH');
    }
    if (CONTROL_CHAR_RE.test(relPath)) {
        fail('INVALID_CHANGED_PATH');
    }
    if (
        relPath.startsWith('/') ||
        relPath.endsWith('/') ||
        relPath.includes('\\') ||
        relPath.includes(':') ||
        relPath.includes('//')
    ) {
        fail('INVALID_CHANGED_PATH');
    }
    const segments = relPath.split('/');
    for (const seg of segments) {
        if (seg.length === 0 || seg === '.' || seg === '..') {
            fail('INVALID_CHANGED_PATH');
        }
    }
}

function validateDiffStats(diffStats) {
    assertPlainObject(diffStats, 'INVALID_DIFF_STATS');
    const keys = Object.keys(diffStats);
    if (keys.length > MAX_DIFF_STATS_KEYS) {
        fail('INVALID_DIFF_STATS');
    }
    for (const key of keys) {
        if (!DIFF_KEY_RE.test(key)) {
            fail('INVALID_DIFF_STATS');
        }
        const val = diffStats[key];
        if (typeof val !== 'number' || !Number.isSafeInteger(val) || val < 0 || val > MAX_DIFF_STAT_VALUE) {
            fail('INVALID_DIFF_STATS');
        }
    }
}

function formatHandoffSummary(receipt) {
    assertPlainObject(receipt, 'INVALID_RECEIPT');

    if (!Object.hasOwn(receipt, 'status') || typeof receipt.status !== 'string' || !ALLOWED_STATUSES.has(receipt.status)) {
        fail('INVALID_STATUS');
    }

    const status = receipt.status;
    for (const key of ['production', 'dispatchAuthorized', 'realInvocationEnabled', 'modelInvocationsByBridge', 'liveAgent', 'reviewRequired']) {
        if (!Object.hasOwn(receipt, key)) fail('INCOMPLETE_RECEIPT');
    }
    const expectedReviewRequired = status === 'AUDIT_REQUIRED';

    if (Object.hasOwn(receipt, 'reviewRequired')) {
        if (typeof receipt.reviewRequired !== 'boolean') {
            fail('INVALID_RECEIPT');
        }
        if (receipt.reviewRequired !== expectedReviewRequired) {
            fail('REVIEW_REQUIREMENT_MISMATCH');
        }
    }

    let changedFileCount = 0;
    if (status === 'AUDIT_REQUIRED' && !Object.hasOwn(receipt, 'changedPaths')) {
        fail('MISSING_CHANGED_PATHS');
    }
    if (Object.hasOwn(receipt, 'changedPaths')) {
        if (!Array.isArray(receipt.changedPaths)) {
            fail('INVALID_CHANGED_PATHS');
        }
        if (receipt.changedPaths.length > MAX_CHANGED_FILES) {
            fail('TOO_MANY_CHANGED_PATHS');
        }
        if (status !== 'AUDIT_REQUIRED' && receipt.changedPaths.length > 0) {
            fail('UNEXPECTED_CHANGED_PATHS');
        }
        if (expectedReviewRequired && receipt.changedPaths.length === 0) fail('MISSING_CHANGED_PATHS');
        const seen = new Set();
        for (const relPath of receipt.changedPaths) {
            validateChangedPath(relPath);
            if (seen.has(relPath.toLowerCase())) {
                fail('DUPLICATE_CHANGED_PATH');
            }
            seen.add(relPath.toLowerCase());
        }
        changedFileCount = receipt.changedPaths.length;
    }

    if (Object.hasOwn(receipt, 'milestone') && receipt.milestone !== 'RC25') {
        fail('INVALID_MILESTONE');
    }

    if (Object.hasOwn(receipt, 'requestId')) {
        if (typeof receipt.requestId !== 'string' || !UUID_V4_RE.test(receipt.requestId)) {
            fail('INVALID_REQUEST_ID');
        }
    }

    if (Object.hasOwn(receipt, 'jobId')) {
        if (
            typeof receipt.jobId !== 'string' ||
            !receipt.jobId.startsWith('manual-') ||
            !UUID_V4_RE.test(receipt.jobId.slice('manual-'.length))
        ) {
            fail('INVALID_JOB_ID');
        }
        if (Object.hasOwn(receipt, 'requestId') && receipt.jobId !== `manual-${receipt.requestId}`) {
            fail('INVALID_JOB_ID');
        }
    }

    if (Object.hasOwn(receipt, 'project')) {
        if (
            typeof receipt.project !== 'string' ||
            receipt.project.length < 1 ||
            receipt.project.length > MAX_PROJECT_LENGTH ||
            CONTROL_CHAR_RE.test(receipt.project) ||
            receipt.project !== receipt.project.trim()
        ) {
            fail('INVALID_PROJECT');
        }
    }

    if (Object.hasOwn(receipt, 'baseCommit')) {
        if (typeof receipt.baseCommit !== 'string' || !COMMIT_RE.test(receipt.baseCommit)) {
            fail('INVALID_BASE_COMMIT');
        }
    }

    if (Object.hasOwn(receipt, 'packetDigest')) {
        if (typeof receipt.packetDigest !== 'string' || !SHA256_RE.test(receipt.packetDigest)) {
            fail('INVALID_PACKET_DIGEST');
        }
    }

    if (Object.hasOwn(receipt, 'artifactDigest')) {
        if (status !== 'AUDIT_REQUIRED') {
            fail('UNEXPECTED_ARTIFACT_DIGEST');
        }
        if (typeof receipt.artifactDigest !== 'string' || !SHA256_RE.test(receipt.artifactDigest)) {
            fail('INVALID_ARTIFACT_DIGEST');
        }
    }

    if (Object.hasOwn(receipt, 'diffStats')) {
        if (status !== 'AUDIT_REQUIRED') {
            fail('UNEXPECTED_DIFF_STATS');
        }
        validateDiffStats(receipt.diffStats);
        if (receipt.diffStats.filesChanged !== changedFileCount) fail('FILE_COUNT_MISMATCH');
    }

    if (Object.hasOwn(receipt, 'errorCode')) {
        if (status !== 'REJECTED') {
            fail('UNEXPECTED_ERROR_CODE');
        }
        if (typeof receipt.errorCode !== 'string' || !ERROR_CODE_RE.test(receipt.errorCode)) {
            fail('INVALID_ERROR_CODE');
        }
    }

    if (Object.hasOwn(receipt, 'reused') && typeof receipt.reused !== 'boolean') {
        fail('INVALID_RECEIPT');
    }

    if (Object.hasOwn(receipt, 'modelInvocationsByBridge') && receipt.modelInvocationsByBridge !== 0) {
        fail('POLICY_VIOLATION');
    }

    if (Object.hasOwn(receipt, 'reservedAttempts') && receipt.reservedAttempts !== 1) {
        fail('POLICY_VIOLATION');
    }

    if (Object.hasOwn(receipt, 'tokenUsage') && receipt.tokenUsage !== 'UNKNOWN') {
        fail('POLICY_VIOLATION');
    }

    for (const [key, expected] of Object.entries(POLICY_INVARIANTS)) {
        if (Object.hasOwn(receipt, key) && receipt[key] !== expected) {
            fail('POLICY_VIOLATION');
        }
    }

    return [
        'RC25',
        `status=${status}`,
        `changedFiles=${changedFileCount}`,
        `reviewRequired=${expectedReviewRequired}`,
        'production=BLOCKED',
        'dispatch=BLOCKED',
        'liveInvocation=false',
        'modelInvocationsByBridge=0',
        'tokens=UNKNOWN',
        'tests=UNKNOWN',
    ].join(' | ');
}

module.exports = { formatHandoffSummary };
