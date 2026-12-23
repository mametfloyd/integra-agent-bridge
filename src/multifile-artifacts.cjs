'use strict';
/**
 * RC21 multi-file coding draft artifact validation, secret screening,
 * deterministic unified patch generation, and isolated tamper-evident storage.
 *
 * Offline-only, pure Node.js standard library. Zero third-party dependencies.
 * Never executes model-generated code, commands, scripts, or tool requests.
 * Never writes artifacts into active repository checkouts or installed bridges.
 */
const fs = require('node:fs');
const path = require('node:path');
const { randomBytes } = require('node:crypto');
const { isDeepStrictEqual } = require('node:util');
const {
    sha256,
    canonicalJson,
    assertSafeRootDir,
    assertSafeDescendant
} = require('./service-recovery.cjs');

const MILESTONE = 'RC21';
const RESULT_SCHEMA_VERSION = 1;
const MANIFEST_VERSION = 1;
const MAX_PATH_LENGTH = 240;

const HARD_LIMITS = Object.freeze({
    maxFiles: 10,
    maxFileBytes: 256 * 1024,
    maxTotalBytes: 1024 * 1024,
    maxAttempts: 2,
    maxDurationMs: 15 * 60 * 1000
});

const POLICY_INVARIANTS = Object.freeze({
    production: 'BLOCKED',
    dispatchAuthorized: false,
    liveAgent: false,
    serviceChanged: false,
    realCredentialAccess: 'NOT_TESTED',
    generatedCodeExecuted: false,
    autoMerge: false,
    autoDeploy: false
});

const SHA256_RE = /^[0-9a-f]{64}$/;
const SHA1_COMMIT_RE = /^[0-9a-f]{40}$/;
const UUID_V4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SAFE_SEGMENT_RE = /^[A-Za-z0-9._-]+$/;
const RESERVED_WIN_DEVICE_RE = /^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i;
const FORBIDDEN_SEGMENTS_RE = /^(?:\.git|\.github|\.local|\.env.*|\.gitmodules|\.gitattributes|node_modules|\.git.*|deploy(?:ment)?|terraform|credentials|secrets|\.npmrc|\.pypirc|\.netrc|\.aws|\.ssh)$/i;
const FORBIDDEN_FILE_PATTERNS = Object.freeze([
    /(?:^|\/)\.env(?:\.[^/]+)?$/i,
    /(?:^|\/)id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?$/i,
    /\.(?:pem|key|pfx|p12|jks|keystore|crt|cer|der)$/i,
    /(?:^|\/)(?:credentials|secrets?)(?:\.[^/]+)?$/i,
    /(?:^|\/)(?:dockerfile|docker-compose)(?:\.[^/]+)?$/i,
    /(?:^|\/)(?:deploy|deployment|terraform)(?:[^/]*)$/i,
    /\.(?:tf|tfvars)$/i,
    /(?:^|\/)(?:k8s|kubernetes|helm)(?:\/|$)/i,
    /(?:^|\/)(?:security[-_]?policy|bridge[-_]?auth|auth[-_]?policy)(?:\.[^/]+)?$/i,
    /(?:^|\/)\.github\/workflows(?:\/|$)/i
]);

const RESULT_KEYS = Object.freeze([
    'baseCommit',
    'files',
    'implementationNotes',
    'jobId',
    'limitations',
    'project',
    'proposedTests',
    'requestId',
    'sourceDigest',
    'summary'
]);

const FILE_ENTRY_KEYS = Object.freeze([
    'bytes',
    'content',
    'operation',
    'originalSha256',
    'path',
    'sha256'
]);

const SECRET_PATTERNS = Object.freeze([
    { code: 'PRIVATE_KEY_BLOCK', regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/i },
    { code: 'GITHUB_TOKEN', regex: /\bgh[pousr]_[A-Za-z0-9_]{16,}\b/ },
    { code: 'GOOGLE_API_KEY', regex: /\bAIza[0-9A-Za-z_-]{20,}\b/ },
    { code: 'OPENAI_OR_MODEL_KEY', regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/ },
    { code: 'AWS_ACCESS_KEY', regex: /\bAKIA[0-9A-Z]{16}\b/ },
    { code: 'SLACK_TOKEN', regex: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/ },
    { code: 'BEARER_CREDENTIAL', regex: /\bBearer\s+[A-Za-z0-9._~+/-]{16,}=*/i },
    {
        code: 'HARDCODED_SECRET_ASSIGNMENT',
        regex: /\b(?:password|passwd|api_?key|secret_?key|private_?key|access_?token|auth_?token)\s*[:=]\s*['"](?!<|\$\{|process\.env|YOUR_|EXAMPLE|REPLACE|REDACTED|dummy|placeholder)[A-Za-z0-9+/=._-]{12,}['"]/i
    }
]);

const MANIFEST_KEYS = Object.freeze([
    'artifactDigest',
    'baseCommit',
    'diffStats',
    'files',
    'jobId',
    'manifestVersion',
    'milestone',
    'patchBytes',
    'patchSha256',
    'policyInvariants',
    'project',
    'requestId',
    'sourceDigest'
]);

const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

class ArtifactError extends Error {
    constructor(code, details = null) {
        super(code);
        this.name = 'ArtifactError';
        this.code = code;
        if (details !== null) this.details = details;
    }
}

function fail(code, details = null) {
    throw new ArtifactError(code, details);
}

function hasExactKeys(obj, expectedKeys) {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return false;
    const actual = Object.keys(obj);
    for (const k of actual) {
        if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
            fail('UNSAFE_JSON_KEY');
        }
    }
    const sortedExpected = [...expectedKeys].sort();
    const sortedActual = [...actual].sort();
    return isDeepStrictEqual(sortedActual, sortedExpected);
}

function validatePolicyInvariants(policy, errorCode = 'POLICY_INVARIANT_VIOLATION') {
    if (!policy || typeof policy !== 'object' || Array.isArray(policy)) fail(errorCode);
    for (const [key, expected] of Object.entries(POLICY_INVARIANTS)) {
        if (policy[key] !== expected) fail(errorCode);
    }
    return true;
}

function validateDelegationPath(relPath) {
    if (typeof relPath !== 'string' || !relPath.length || relPath.length > MAX_PATH_LENGTH) {
        fail('INVALID_PATH');
    }
    if (relPath !== relPath.trim()) fail('INVALID_PATH');
    if (/[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/.test(relPath)) fail('INVALID_PATH');
    if (relPath.includes('\\')) fail('INVALID_PATH');
    if (relPath.startsWith('/') || relPath.endsWith('/')) fail('INVALID_PATH');
    if (/^[A-Za-z]:/.test(relPath) || relPath.startsWith('//')) fail('INVALID_PATH');
    if (relPath.includes(':') || /[*?\[\]]/.test(relPath)) fail('INVALID_PATH');

    const segments = relPath.split('/');
    for (const seg of segments) {
        if (!seg || seg === '.' || seg === '..') fail('INVALID_PATH');
        if (seg.endsWith('.') || seg.endsWith(' ')) fail('INVALID_PATH');
        if (!SAFE_SEGMENT_RE.test(seg)) fail('INVALID_PATH');
        if (RESERVED_WIN_DEVICE_RE.test(seg)) fail('INVALID_PATH');
        if (FORBIDDEN_SEGMENTS_RE.test(seg)) fail('SENSITIVE_PATH_FORBIDDEN');
    }

    for (const pattern of FORBIDDEN_FILE_PATTERNS) {
        if (pattern.test(relPath)) fail('SENSITIVE_PATH_FORBIDDEN');
    }

    return relPath;
}

function assertNoPathCollisions(paths) {
    const exact = new Set();
    const folded = new Set();
    for (const p of paths) {
        if (exact.has(p)) fail('DUPLICATE_PATH');
        const lower = p.toLowerCase();
        if (folded.has(lower)) fail('CASE_COLLISION_PATH');
        exact.add(p);
        folded.add(lower);
    }
    for (const p of folded) {
        const parts = p.split('/');
        while (parts.length > 1) {
            parts.pop();
            if (folded.has(parts.join('/'))) fail('CASE_COLLISION_PATH');
        }
    }
}

function validateUtf8TextContent(content, label = 'CONTENT') {
    if (typeof content !== 'string') fail(`INVALID_${label}`);
    if (content.includes('\u0000')) fail('BINARY_CONTENT_FORBIDDEN');

    const bytes = Buffer.from(content, 'utf8');
    let decoded;
    try {
        decoded = utf8Decoder.decode(bytes);
    } catch {
        fail('MALFORMED_UTF8');
    }
    if (decoded !== content) fail('MALFORMED_UTF8');

    // Reject control bytes other than TAB (0x09), LF (0x0a), CR (0x0d).
    for (let i = 0; i < bytes.length; i++) {
        const b = bytes[i];
        if (b === 0 || (b < 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0d) || b === 0x7f) {
            fail('BINARY_CONTENT_FORBIDDEN');
        }
    }
    return bytes;
}

function screenContentForSecrets(content, relPath) {
    const findings = [];
    for (const { code, regex } of SECRET_PATTERNS) {
        if (regex.test(content)) {
            findings.push(`${code}:${relPath}`);
        }
    }
    return { clean: findings.length === 0, findings };
}

function validateTextField(value, maxLen, code, allowEmpty = false) {
    if (typeof value !== 'string') fail(code);
    if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]/.test(value)) fail(code);
    const trimmed = value.trim();
    if (!allowEmpty && !trimmed) fail(code);
    if (value.length > maxLen) fail(code);
    return trimmed;
}

function computeSourceDigest(originalFiles) {
    if (!originalFiles || typeof originalFiles !== 'object' || Array.isArray(originalFiles)) {
        fail('INVALID_SOURCE_MAP');
    }
    const entries = Object.keys(originalFiles).sort().map(relPath => {
        const safePath = validateDelegationPath(relPath);
        const content = originalFiles[relPath];
        const bytes = validateUtf8TextContent(content, 'SOURCE_CONTENT');
        return { path: safePath, bytes: bytes.length, sha256: sha256(bytes) };
    });
    assertNoPathCollisions(entries.map(e => e.path));
    return sha256(Buffer.from(canonicalJson({ entries }), 'utf8'));
}

function validateCodingResult(rawResult, spec, context = {}) {
    if (!rawResult || typeof rawResult !== 'object' || Array.isArray(rawResult)) {
        fail('MALFORMED_MODEL_RESULT');
    }
    if (rawResult.truncated === true || rawResult.finishReason === 'MAX_TOKENS' || rawResult.complete === false) {
        fail('TRUNCATED_MODEL_RESULT');
    }
    if (!hasExactKeys(rawResult, RESULT_KEYS)) {
        fail('INVALID_MODEL_RESULT_SCHEMA');
    }
    if (typeof rawResult.requestId !== 'string' || !UUID_V4_RE.test(rawResult.requestId)) {
        fail('INVALID_REQUEST_ID');
    }
    if (rawResult.requestId !== spec.requestId) {
        fail('RESULT_REQUEST_ID_MISMATCH');
    }
    if (typeof rawResult.jobId !== 'string' || !rawResult.jobId.trim() || rawResult.jobId.length > 128) {
        fail('INVALID_JOB_ID');
    }
    if (context.expectedJobId && rawResult.jobId !== context.expectedJobId) {
        fail('RESULT_JOB_ID_MISMATCH');
    }
    if (rawResult.project !== spec.project) {
        fail('RESULT_PROJECT_MISMATCH');
    }
    if (!SHA1_COMMIT_RE.test(rawResult.baseCommit || '') || rawResult.baseCommit !== spec.baseCommit) {
        fail('RESULT_BASE_COMMIT_MISMATCH');
    }
    if (!SHA256_RE.test(rawResult.sourceDigest || '')) {
        fail('INVALID_SOURCE_DIGEST');
    }
    if (!context.sourceDigest || rawResult.sourceDigest !== context.sourceDigest) {
        fail('RESULT_SOURCE_DIGEST_MISMATCH');
    }

    const summary = validateTextField(rawResult.summary, 4000, 'INVALID_RESULT_SUMMARY');
    const implementationNotes = validateTextField(
        rawResult.implementationNotes,
        8000,
        'INVALID_IMPLEMENTATION_NOTES',
        true
    );

    if (!Array.isArray(rawResult.proposedTests) || rawResult.proposedTests.length > 50) {
        fail('INVALID_PROPOSED_TESTS');
    }
    const proposedTests = rawResult.proposedTests.map(t =>
        validateTextField(t, 1000, 'INVALID_PROPOSED_TESTS')
    );

    if (!Array.isArray(rawResult.limitations) || rawResult.limitations.length > 30) {
        fail('INVALID_LIMITATIONS');
    }
    const limitations = rawResult.limitations.map(l =>
        validateTextField(l, 1000, 'INVALID_LIMITATIONS')
    );

    if (!Array.isArray(rawResult.files) || rawResult.files.length === 0) {
        fail('EMPTY_PROPOSED_FILES');
    }
    const maxFiles = Math.min(spec.limits.maxFiles, HARD_LIMITS.maxFiles);
    const maxFileBytes = Math.min(spec.limits.maxFileBytes, HARD_LIMITS.maxFileBytes);
    const maxTotalBytes = Math.min(spec.limits.maxTotalBytes, HARD_LIMITS.maxTotalBytes);

    if (rawResult.files.length > maxFiles) fail('MAX_FILES_EXCEEDED');

    const approvedOutputs = new Set(spec.approvedOutputPaths);
    const originalFiles = context.originalFiles && typeof context.originalFiles === 'object'
        ? context.originalFiles
        : {};
    const seenPaths = [];
    const validatedFiles = [];
    let totalBytes = 0;

    for (const entry of rawResult.files) {
        if (!hasExactKeys(entry, FILE_ENTRY_KEYS)) {
            fail('INVALID_FILE_ENTRY_SCHEMA');
        }
        const safePath = validateDelegationPath(entry.path);
        if (!approvedOutputs.has(safePath)) {
            fail('UNAPPROVED_OUTPUT_PATH', { path: safePath });
        }
        seenPaths.push(safePath);

        if (entry.operation !== 'create' && entry.operation !== 'modify') {
            fail('UNSUPPORTED_FILE_OPERATION', { path: safePath, operation: entry.operation });
        }

        const hasOriginal = Object.prototype.hasOwnProperty.call(originalFiles, safePath);
        let originalSha256 = null;
        if (entry.operation === 'modify') {
            if (!hasOriginal) {
                fail('MODIFY_TARGET_MISSING', { path: safePath });
            }
            if (typeof entry.originalSha256 !== 'string' || !SHA256_RE.test(entry.originalSha256)) {
                fail('INVALID_ORIGINAL_SHA256', { path: safePath });
            }
            const actualOriginalSha = sha256(validateUtf8TextContent(originalFiles[safePath], 'SOURCE_CONTENT'));
            if (entry.originalSha256 !== actualOriginalSha) {
                fail('STALE_BASELINE_ORIGINAL_HASH', { path: safePath });
            }
            originalSha256 = actualOriginalSha;
        } else {
            if (hasOriginal) {
                fail('CREATE_TARGET_EXISTS', { path: safePath });
            }
            if (entry.originalSha256 !== null) {
                fail('INVALID_ORIGINAL_SHA256', { path: safePath });
            }
        }

        const bytes = validateUtf8TextContent(entry.content, 'FILE_CONTENT');
        if (bytes.length > maxFileBytes) {
            fail('MAX_FILE_BYTES_EXCEEDED', { path: safePath, bytes: bytes.length });
        }
        if (!bytes.length) fail('EMPTY_DRAFT_FILE');
        if (entry.operation === 'modify' && originalFiles[safePath] === entry.content) fail('UNCHANGED_FILE');
        totalBytes += bytes.length;
        if (totalBytes > maxTotalBytes) {
            fail('MAX_TOTAL_BYTES_EXCEEDED', { totalBytes });
        }

        if (!Number.isInteger(entry.bytes) || entry.bytes !== bytes.length) {
            fail('FILE_BYTE_SIZE_MISMATCH', { path: safePath });
        }
        const actualSha256 = sha256(bytes);
        if (typeof entry.sha256 !== 'string' || entry.sha256 !== actualSha256) {
            fail('FILE_SHA256_MISMATCH', { path: safePath });
        }

        const secretCheck = screenContentForSecrets(entry.content, safePath);
        if (!secretCheck.clean) {
            fail('SECRET_DETECTED', { findings: secretCheck.findings });
        }

        validatedFiles.push({
            path: safePath,
            operation: entry.operation,
            originalSha256,
            content: entry.content,
            sha256: actualSha256,
            bytes: bytes.length
        });
    }

    assertNoPathCollisions(seenPaths);
    validatedFiles.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));

    return {
        requestId: rawResult.requestId,
        jobId: rawResult.jobId,
        project: rawResult.project,
        baseCommit: rawResult.baseCommit,
        sourceDigest: rawResult.sourceDigest,
        summary,
        files: validatedFiles,
        proposedTests,
        implementationNotes,
        limitations,
        totalBytes
    };
}

function splitLinesForDiff(text) {
    if (text === '') return [];
    const normalized = text;
    const lines = normalized.split('\n');
    if (lines[lines.length - 1] === '') lines.pop();
    else lines[lines.length - 1] += '\n\\ No newline at end of file';
    return lines;
}

function generateFileHunk(oldLines, newLines) {
    // Simple deterministic single-hunk unified diff with full prefix/suffix trimming.
    let prefix = 0;
    while (
        prefix < oldLines.length &&
        prefix < newLines.length &&
        oldLines[prefix] === newLines[prefix]
    ) {
        prefix++;
    }
    let oldEnd = oldLines.length;
    let newEnd = newLines.length;
    while (
        oldEnd > prefix &&
        newEnd > prefix &&
        oldLines[oldEnd - 1] === newLines[newEnd - 1]
    ) {
        oldEnd--;
        newEnd--;
    }

    const removed = oldLines.slice(prefix, oldEnd);
    const added = newLines.slice(prefix, newEnd);
    if (removed.length === 0 && added.length === 0) {
        return { lines: [], additions: 0, deletions: 0 };
    }

    const ctx = 3;
    const ctxStart = Math.max(0, prefix - ctx);
    const ctxEndOld = Math.min(oldLines.length, oldEnd + ctx);
    const ctxEndNew = Math.min(newLines.length, newEnd + ctx);

    const oldCount = ctxEndOld - ctxStart;
    const newCount = ctxEndNew - ctxStart;
    const oldStart = oldCount === 0 ? 0 : ctxStart + 1;
    const newStart = newCount === 0 ? 0 : ctxStart + 1;

    const hunk = [`@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`];
    for (let i = ctxStart; i < prefix; i++) hunk.push(' ' + oldLines[i]);
    for (const line of removed) hunk.push('-' + line);
    for (const line of added) hunk.push('+' + line);
    for (let i = oldEnd; i < ctxEndOld; i++) hunk.push(' ' + oldLines[i]);

    return { lines: hunk, additions: added.length, deletions: removed.length };
}

function generateUnifiedPatch(validatedFiles, originalFiles = {}) {
    const sorted = [...validatedFiles].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
    const sections = [];
    let additions = 0;
    let deletions = 0;

    for (const file of sorted) {
        const oldText = file.operation === 'modify' ? (originalFiles[file.path] || '') : '';
        const newText = file.content;
        const oldLines = splitLinesForDiff(oldText);
        const newLines = splitLinesForDiff(newText);

        const header = [`diff --git a/${file.path} b/${file.path}`];
        if (file.operation === 'create') {
            header.push('new file mode 100644');
            header.push('--- /dev/null');
            header.push(`+++ b/${file.path}`);
            const hunkLines = newLines.map(l => '+' + l);
            header.push(`@@ -0,0 +1,${newLines.length} @@`);
            sections.push([...header, ...hunkLines].join('\n'));
            additions += newLines.length;
        } else {
            const hunk = generateFileHunk(oldLines, newLines);
            header.push(`--- a/${file.path}`);
            header.push(`+++ b/${file.path}`);
            sections.push([...header, ...hunk.lines].join('\n'));
            additions += hunk.additions;
            deletions += hunk.deletions;
        }
    }

    const patchText = sections.join('\n') + (sections.length ? '\n' : '');
    const patchBytes = Buffer.from(patchText, 'utf8');
    return {
        patchText,
        patchBytes: patchBytes.length,
        patchSha256: sha256(patchBytes),
        diffStats: {
            filesChanged: sorted.length,
            additions,
            deletions,
            totalBytes: sorted.reduce((acc, f) => acc + f.bytes, 0),
            patchBytes: patchBytes.length
        }
    };
}

function isSameOrInsideDir(candidate, parent) {
    const norm = p => {
        const resolved = path.resolve(p);
        return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
    };
    const c = norm(candidate);
    const p = norm(parent);
    if (c === p) return true;
    const rel = path.relative(p, c);
    return rel !== '' && rel !== '..' && !rel.startsWith('..' + path.sep) && !path.isAbsolute(rel);
}

function assertStorageOutsideForbiddenRoots(storageRoot, forbiddenRoots = []) {
    const resolvedStorage = assertSafeRootDir(storageRoot);
    const realStorage = fs.realpathSync.native(resolvedStorage);
    for (const root of [path.resolve(__dirname, '..'), ...forbiddenRoots]) {
        if (!root) continue;
        const resolvedRoot = path.resolve(root);
        let realRoot = resolvedRoot;
        if (fs.existsSync(resolvedRoot)) {
            realRoot = fs.realpathSync.native(resolvedRoot);
        }
        if (isSameOrInsideDir(realStorage, realRoot) || isSameOrInsideDir(resolvedStorage, resolvedRoot)) {
            fail('STORAGE_INSIDE_FORBIDDEN_ROOT');
        }
    }
    return resolvedStorage;
}

function writeFileExclusiveSynced(filePath, content) {
    const buf = Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8');
    const fd = fs.openSync(filePath, 'wx', 0o600);
    try {
        fs.writeFileSync(fd, buf);
        fs.fsyncSync(fd);
    } finally {
        fs.closeSync(fd);
    }
}

function listRelativeFilesStrict(rootDir, baseDir = rootDir, acc = []) {
    const entries = fs.readdirSync(baseDir);
    for (const entry of entries) {
        const full = path.join(baseDir, entry);
        const stat = fs.lstatSync(full);
        if (stat.isSymbolicLink()) fail('UNSAFE_ARTIFACT_LINK');
        if (stat.isDirectory()) {
            listRelativeFilesStrict(rootDir, full, acc);
        } else if (stat.isFile()) {
            if (stat.nlink !== 1) fail('UNSAFE_ARTIFACT_HARDLINK');
            const rel = path.relative(rootDir, full).split(path.sep).join('/');
            acc.push(rel);
        } else {
            fail('UNSAFE_ARTIFACT_ENTRY');
        }
    }
    return acc.sort();
}

function buildManifest(validatedResult, patchInfo) {
    const filesMeta = validatedResult.files.map(f => ({
        bytes: f.bytes,
        operation: f.operation,
        originalSha256: f.originalSha256,
        path: f.path,
        sha256: f.sha256
    }));
    const body = {
        baseCommit: validatedResult.baseCommit,
        diffStats: patchInfo.diffStats,
        files: filesMeta,
        jobId: validatedResult.jobId,
        manifestVersion: MANIFEST_VERSION,
        milestone: MILESTONE,
        patchBytes: patchInfo.patchBytes,
        patchSha256: patchInfo.patchSha256,
        policyInvariants: { ...POLICY_INVARIANTS },
        project: validatedResult.project,
        requestId: validatedResult.requestId,
        sourceDigest: validatedResult.sourceDigest
    };
    const artifactDigest = sha256(Buffer.from(canonicalJson(body), 'utf8'));
    return { ...body, artifactDigest };
}

function storeDraftArtifact(storageRoot, validatedResult, patchInfo, options = {}) {
    if (!UUID_V4_RE.test(validatedResult.requestId || '')) fail('INVALID_REQUEST_ID');
    const cleanRoot = assertStorageOutsideForbiddenRoots(storageRoot, options.forbiddenRoots || []);
    const draftsDir = path.join(cleanRoot, 'drafts');
    if (!fs.existsSync(draftsDir)) {
        fs.mkdirSync(draftsDir, { recursive: false, mode: 0o700 });
    }
    assertSafeDescendant(cleanRoot, 'drafts', 'directory');

    const manifest = buildManifest(validatedResult, patchInfo);
    const finalDir = path.join(draftsDir, validatedResult.requestId);

    if (fs.existsSync(finalDir)) {
        const existing = verifyStoredDraft(cleanRoot, validatedResult.requestId);
        if (existing.artifactDigest === manifest.artifactDigest) {
            return { ...existing, idempotentReuse: true };
        }
        fail('DUPLICATE_ARTIFACT_CONFLICT');
    }

    const tmpDir = path.join(draftsDir, `.tmp-${validatedResult.requestId}-${randomBytes(6).toString('hex')}`);
    fs.mkdirSync(tmpDir, { recursive: false, mode: 0o700 });

    try {
        const filesDir = path.join(tmpDir, 'files');
        fs.mkdirSync(filesDir, { recursive: false, mode: 0o700 });

        for (const file of validatedResult.files) {
            const safePath = validateDelegationPath(file.path);
            const destPath = path.join(filesDir, ...safePath.split('/'));
            const destParent = path.dirname(destPath);
            if (!fs.existsSync(destParent)) {
                fs.mkdirSync(destParent, { recursive: true, mode: 0o700 });
            }
            if (destParent !== filesDir) assertSafeDescendant(filesDir, safePath.slice(0, safePath.lastIndexOf('/')), 'directory');
            writeFileExclusiveSynced(destPath, file.content);
        }

        writeFileExclusiveSynced(path.join(tmpDir, 'draft.patch'), patchInfo.patchText);
        writeFileExclusiveSynced(
            path.join(tmpDir, 'manifest.json'),
            JSON.stringify(manifest, null, 2) + '\n'
        );
        writeFileExclusiveSynced(
            path.join(tmpDir, 'committed.json'),
            JSON.stringify({
                milestone: MILESTONE,
                requestId: validatedResult.requestId,
                artifactDigest: manifest.artifactDigest
            }, null, 2) + '\n'
        );

        fs.renameSync(tmpDir, finalDir);
    } catch (err) {
        try {
            fs.rmSync(tmpDir, { recursive: true, force: true });
        } catch {
            // Best-effort cleanup of incomplete temporary staging directory.
        }
        throw err;
    }

    return {
        ...verifyStoredDraft(cleanRoot, validatedResult.requestId, manifest.artifactDigest),
        draftDir: finalDir,
        idempotentReuse: false
    };
}

function readSafeJsonFile(filePath, maxBytes = 512 * 1024) {
    const stat = fs.lstatSync(filePath, { throwIfNoEntry: false });
    if (!stat || !stat.isFile() || stat.isSymbolicLink()) fail('MISSING_OR_UNSAFE_ARTIFACT_FILE');
    if (stat.nlink !== 1) fail('UNSAFE_ARTIFACT_HARDLINK');
    if (stat.size > maxBytes) fail('ARTIFACT_FILE_TOO_LARGE');
    const raw = fs.readFileSync(filePath, 'utf8');
    try {
        return JSON.parse(raw);
    } catch {
        fail('MALFORMED_ARTIFACT_JSON');
    }
}

function verifyStoredDraft(storageRoot, requestId, expectedArtifactDigest = null) {
    if (!UUID_V4_RE.test(requestId || '')) fail('INVALID_REQUEST_ID');
    const cleanRoot = assertSafeRootDir(storageRoot);
    const draftsDir = path.join(cleanRoot, 'drafts');
    assertSafeDescendant(cleanRoot, 'drafts', 'directory');
    const draftDir = path.join(draftsDir, requestId);
    assertSafeDescendant(draftsDir, requestId, 'directory');

    if (!isDeepStrictEqual(fs.readdirSync(draftDir).sort(),
        ['committed.json','draft.patch','files','manifest.json'])) fail('ARTIFACT_FILE_SET_MISMATCH');
    const committed = readSafeJsonFile(path.join(draftDir, 'committed.json'), 16 * 1024);
    if (!committed || committed.milestone !== MILESTONE || committed.requestId !== requestId || !SHA256_RE.test(committed.artifactDigest || '')) {
        fail('ARTIFACT_COMMIT_MARKER_INVALID');
    }

    const manifest = readSafeJsonFile(path.join(draftDir, 'manifest.json'));
    if (!hasExactKeys(manifest, MANIFEST_KEYS)) fail('ARTIFACT_MANIFEST_INVALID');
    if (manifest.milestone !== MILESTONE || manifest.manifestVersion !== MANIFEST_VERSION) {
        fail('ARTIFACT_MANIFEST_INVALID');
    }
    if (manifest.requestId !== requestId) fail('ARTIFACT_REQUEST_ID_MISMATCH');
    validatePolicyInvariants(manifest.policyInvariants, 'POLICY_INVARIANT_VIOLATION');

    const { artifactDigest, ...body } = manifest;
    const recomputedDigest = sha256(Buffer.from(canonicalJson(body), 'utf8'));
    if (artifactDigest !== recomputedDigest || artifactDigest !== committed.artifactDigest) {
        fail('ARTIFACT_TAMPERED_DIGEST');
    }
    if (expectedArtifactDigest && artifactDigest !== expectedArtifactDigest) {
        fail('ARTIFACT_DIGEST_MISMATCH');
    }

    const patchPath = path.join(draftDir, 'draft.patch');
    const patchStat = fs.lstatSync(patchPath, { throwIfNoEntry: false });
    if (!patchStat || !patchStat.isFile() || patchStat.isSymbolicLink() || patchStat.nlink !== 1) {
        fail('ARTIFACT_PATCH_INVALID');
    }
    const patchBytes = fs.readFileSync(patchPath);
    if (patchBytes.length !== manifest.patchBytes || sha256(patchBytes) !== manifest.patchSha256) {
        fail('ARTIFACT_PATCH_TAMPERED');
    }

    const filesDir = path.join(draftDir, 'files');
    assertSafeDescendant(draftDir, 'files', 'directory');
    const actualRelPaths = listRelativeFilesStrict(filesDir);
    const expectedRelPaths = manifest.files.map(f => f.path).sort();
    if (!isDeepStrictEqual(actualRelPaths, expectedRelPaths)) {
        fail('ARTIFACT_FILE_SET_MISMATCH');
    }

    for (const entry of manifest.files) {
        const safePath = validateDelegationPath(entry.path);
        const filePath = path.join(filesDir, ...safePath.split('/'));
        assertSafeDescendant(filesDir, safePath);
        const bytes = fs.readFileSync(filePath);
        if (bytes.length !== entry.bytes || sha256(bytes) !== entry.sha256) {
            fail('ARTIFACT_FILE_TAMPERED', { path: safePath });
        }
    }

    return {
        verified: true,
        requestId,
        artifactDigest,
        manifest,
        draftDir
    };
}

function buildCompactSummary(state) {
    return {
        taskId: state.requestId,
        jobId: state.jobId || null,
        status: state.status,
        changedPaths: Array.isArray(state.changedPaths) ? [...state.changedPaths] : [],
        diffStats: state.diffStats
            ? { ...state.diffStats }
            : { filesChanged: 0, additions: 0, deletions: 0, totalBytes: 0, patchBytes: 0 },
        artifactDigest: state.artifactDigest || null,
        validationOutcome: state.validationOutcome || 'PENDING',
        modelSubmissionCount: Number.isInteger(state.modelSubmissionCount) ? state.modelSubmissionCount : 0,
        remainingAttemptBudget: Number.isInteger(state.remainingAttemptBudget) ? state.remainingAttemptBudget : 0,
        reviewRequired: state.status === 'AUDIT_REQUIRED',
        tokenUsage: state.tokenUsage || 'UNKNOWN',
        lastError: state.lastError || null,
        policyInvariants: { ...POLICY_INVARIANTS }
    };
}

module.exports = {
    MILESTONE,
    RESULT_SCHEMA_VERSION,
    MANIFEST_VERSION,
    HARD_LIMITS,
    POLICY_INVARIANTS,
    ArtifactError,
    validatePolicyInvariants,
    validateDelegationPath,
    assertNoPathCollisions,
    validateUtf8TextContent,
    screenContentForSecrets,
    computeSourceDigest,
    validateCodingResult,
    generateUnifiedPatch,
    buildManifest,
    storeDraftArtifact,
    assertStorageOutsideForbiddenRoots,
    verifyStoredDraft,
    buildCompactSummary
};
