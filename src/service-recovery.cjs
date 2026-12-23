'use strict';
/**
 * RC19 complete service backup, integrity verification, isolated staging,
 * slot switching, automatic rollback, and interrupted-operation recovery.
 *
 * Offline-only, dependency-free Node.js stdlib implementation.
 * Never touches active host installations, real credentials, or live dispatch.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const cp = require('node:child_process');
const { createHash, randomBytes, randomUUID } = require('node:crypto');
const { once } = require('node:events');
const { createInterface } = require('node:readline');
const { isDeepStrictEqual } = require('node:util');

const MILESTONE = 'RC19';
const MANIFEST_VERSION = 1;
const PINNED_PROXY_053_SHA256 = 'baad7f7a14777d036c57781996c078a735cad323b70440baf898428ce1bc091d';
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_CONFIG_BYTES = 256 * 1024;
const MAX_MANIFEST_BYTES = 512 * 1024;
const MAX_FILES_COUNT = 64;
const MAX_WALK_ENTRIES = 256;
const MAX_WALK_DEPTH = 8;

const POLICY_INVARIANTS = Object.freeze({
    production: 'BLOCKED',
    dispatchAuthorized: false,
    serviceChanged: false,
    realCredentialAccess: 'NOT_TESTED'
});

const REQUIRED_ROLES = Object.freeze(['proxy', 'server', 'config', 'metadata']);
const ALLOWED_ROLES = new Set([...REQUIRED_ROLES, 'dependency']);
const MANIFEST_KEYS = Object.freeze([
    'backupId', 'createdAt', 'files', 'manifestDigest',
    'manifestVersion', 'milestone', 'policyInvariants', 'serviceIdentity'
]);
const FILE_ENTRY_KEYS = Object.freeze(['bytes', 'path', 'role', 'sha256']);
const IDENTITY_KEYS = Object.freeze([
    'accountMode', 'configEntry', 'elevated', 'expectedTools', 'nodeMajor',
    'platform', 'proxyEntry', 'runtime', 'serverEntry', 'serviceId',
    'serviceVersion', 'startupCommand'
]);
const STARTUP_KEYS = Object.freeze(['args', 'entry', 'executable']);

const LOCK_KEYS = Object.freeze(['at', 'hostname', 'nonce', 'opId', 'operation', 'pid']);
const TRUST_RECORD_KEYS = Object.freeze([
    'backupId', 'manifestDigest', 'milestone', 'policyInvariants',
    'proxySha256', 'schemaVersion', 'serviceIdentity', 'slotName', 'verifiedAt'
]);
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SAFE_REL_PATH_RE = /^[a-zA-Z0-9._/-]+$/;
const SAFE_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{2,63}$/;
const SERVICE_ID_RE = /^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$/;
const SEMVER_RE = /^[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.-]+)?$/;
const SHA256_RE = /^[a-f0-9]{64}$/;
const TOOL_NAME_RE = /^[a-z0-9_]{2,64}$/;
const FORBIDDEN_SEGMENTS = new Set(['.', '..', '.git', '.local', 'node_modules']);

const SENSITIVE_KEY_RE = /(?:^|_)(?:token|secret|password|passwd|private_?key|api_?key|credential|oauth|cookie|session_?(?:id|key|token)|bearer|ssh_?key|signing_?key|encryption_?key|auth_?(?:token|key|secret|header))s?$|token$|secret$|password$|passwd$|apiKey$|privateKey$|sshKey$|signingKey$|encryptionKey$/i;
const RAW_SECRET_VALUE_RE = /(?:-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9_]{10,}|AIza[0-9A-Za-z_-]{10,}|sk-[A-Za-z0-9]{10,}|Bearer\s+[A-Za-z0-9._-]{8,})/i;
const PROTECTED_REF_STR_RE = /^protected:\/\/[a-zA-Z0-9._:/-]+$/;
const PROTECTED_REF_ID_RE = /^[a-zA-Z0-9._:/-]+$/;

class RecoveryError extends Error {
    constructor(code, evidence = null) {
        super(code);
        this.name = 'RecoveryError';
        this.code = code;
        if (evidence !== null) this.evidence = evidence;
    }
}

function fail(code, evidence = null) {
    throw new RecoveryError(code, evidence);
}

function sha256(data) {
    return createHash('sha256').update(data).digest('hex');
}

function hasExactKeys(obj, sortedOrUnsortedKeys) {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return false;
    const expected = [...sortedOrUnsortedKeys].sort();
    const actual = Object.keys(obj).sort();
    return isDeepStrictEqual(actual, expected);
}

function isIsoUtcTimestamp(value) {
    if (typeof value !== 'string') return false;
    const ms = Date.parse(value);
    return Number.isFinite(ms) && new Date(ms).toISOString() === value;
}

function canonicalSort(value, depth = 0) {
    if (depth > 24) fail('JSON_TOO_DEEP');
    if (value === null || typeof value === 'boolean' || typeof value === 'string') return value;
    if (typeof value === 'number') {
        if (!Number.isFinite(value)) fail('INVALID_JSON_VALUE');
        return value;
    }
    if (Array.isArray(value)) return value.map(item => canonicalSort(item, depth + 1));
    if (typeof value === 'object') {
        const out = {};
        for (const key of Object.keys(value).sort()) {
            if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
                fail('UNSAFE_JSON_KEY');
            }
            out[key] = canonicalSort(value[key], depth + 1);
        }
        return out;
    }
    fail('INVALID_JSON_VALUE');
}

function canonicalJson(value) {
    return JSON.stringify(canonicalSort(value));
}

function normPath(p) {
    const resolved = path.resolve(p);
    return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function syncDirectory(dir) {
    if (process.platform === 'win32') return;
    const fd = fs.openSync(dir, 'r');
    try {
        fs.fsyncSync(fd);
    } finally {
        fs.closeSync(fd);
    }
}

function makeEvidence(operation, status, details = {}) {
    return {
        schemaVersion: 1,
        milestone: MILESTONE,
        operation,
        status,
        ...details,
        ...POLICY_INVARIANTS
    };
}

function assertSafeRelativePath(relPath) {
    if (typeof relPath !== 'string' || relPath.length === 0 || relPath.length > 240) {
        fail('UNSAFE_PATH');
    }
    if (/[\x00-\x1f\x7f\\]/.test(relPath) || relPath.startsWith('/') || relPath.endsWith('/') ||
        /^[A-Za-z]:/.test(relPath) || !SAFE_REL_PATH_RE.test(relPath)) {
        fail('UNSAFE_PATH');
    }
    const segments = relPath.split('/');
    for (const seg of segments) {
        if (!seg || FORBIDDEN_SEGMENTS.has(seg) || seg.startsWith('.env')) {
            fail('UNSAFE_PATH');
        }
    }
    return relPath;
}

function pathExistsNoFollow(p) {
    try {
        fs.lstatSync(p);
        return true;
    } catch (e) {
        if (e.code === 'ENOENT') return false;
        fail('UNSAFE_PATH');
    }
}

function assertSafeRootDir(rootDir) {
    if (typeof rootDir !== 'string' || !rootDir || !path.isAbsolute(rootDir)) {
        fail('UNSAFE_PATH');
    }
    let st;
    try {
        st = fs.lstatSync(rootDir);
    } catch (e) {
        if (e.code === 'ENOENT') fail('MISSING_DIRECTORY');
        fail('UNSAFE_PATH');
    }
    if (st.isSymbolicLink() || !st.isDirectory()) fail('UNSAFE_PATH');
    let canon;
    try {
        canon = fs.realpathSync.native(rootDir);
    } catch {
        fail('UNSAFE_PATH');
    }
    if (normPath(canon) !== normPath(rootDir)) fail('UNSAFE_PATH');
    return canon;
}

function assertSafeDescendant(baseRoot, relPath, expectedKind = 'file') {
    const cleanRoot = assertSafeRootDir(baseRoot);
    assertSafeRelativePath(relPath);
    const segments = relPath.split('/');
    let current = cleanRoot;
    for (let i = 0; i < segments.length; i++) {
        current = path.join(current, segments[i]);
        let st;
        try {
            st = fs.lstatSync(current);
        } catch (e) {
            if (e.code === 'ENOENT') {
                fail(i === segments.length - 1 ? 'MISSING_FILE' : 'MISSING_DIRECTORY');
            }
            fail('UNSAFE_PATH');
        }
        let canon;
        try {
            canon = fs.realpathSync.native(current);
        } catch {
            fail('UNSAFE_PATH');
        }
        if (st.isSymbolicLink() || normPath(canon) !== normPath(current)) {
            fail('UNSAFE_PATH');
        }
        const relCheck = path.relative(cleanRoot, canon);
        if (!relCheck || relCheck.startsWith('..') || path.isAbsolute(relCheck)) {
            fail('UNSAFE_PATH');
        }
        if (i < segments.length - 1) {
            if (!st.isDirectory()) fail('UNSAFE_PATH');
        } else if (expectedKind === 'directory') {
            if (!st.isDirectory()) fail('UNSAFE_PATH');
        } else {
            if (!st.isFile() || st.nlink !== 1 || st.size <= 0 || st.size > MAX_FILE_BYTES) {
                fail(st.isFile() && st.size === 0 ? 'EMPTY_OR_CORRUPT_FILE' : 'UNSAFE_PATH');
            }
        }
    }
    return current;
}

function listAllFilesSafe(baseRoot) {
    const cleanRoot = assertSafeRootDir(baseRoot);
    const found = [];
    let seenEntries = 0;

    function walk(dirPath, relPrefix, depth) {
        if (depth > MAX_WALK_DEPTH) fail('UNSAFE_PATH');
        const entries = fs.readdirSync(dirPath, { withFileTypes: true });
        for (const entry of entries) {
            seenEntries++;
            if (seenEntries > MAX_WALK_ENTRIES) fail('UNSAFE_PATH');
            const rel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
            assertSafeRelativePath(rel);
            const full = path.join(dirPath, entry.name);
            const st = fs.lstatSync(full);
            const canon = fs.realpathSync.native(full);
            if (st.isSymbolicLink() || normPath(canon) !== normPath(full)) {
                fail('UNSAFE_PATH');
            }
            if (st.isDirectory()) {
                walk(full, rel, depth + 1);
            } else if (st.isFile()) {
                if (st.nlink !== 1 || st.size <= 0 || st.size > MAX_FILE_BYTES) {
                    fail(st.size === 0 ? 'EMPTY_OR_CORRUPT_FILE' : 'UNSAFE_PATH');
                }
                found.push(rel);
            } else {
                fail('UNSAFE_PATH');
            }
        }
    }

    walk(cleanRoot, '', 0);
    return found.sort();
}

function writeFileAtomic(targetPath, data, mode = 0o600) {
    const parent = assertSafeRootDir(path.dirname(targetPath));
    const baseName = path.basename(targetPath);
    if (!baseName || baseName.includes('..') || /[/\\]/.test(baseName)) fail('UNSAFE_PATH');
    try {
        const existing = fs.lstatSync(targetPath);
        if (existing.isSymbolicLink() || existing.isDirectory() || existing.nlink > 1) {
            fail('UNSAFE_PATH');
        }
    } catch (e) {
        if (e.code !== 'ENOENT') fail('UNSAFE_PATH');
    }
    const tmp = path.join(parent, `.${baseName}.${randomUUID()}.tmp`);
    const fd = fs.openSync(tmp, 'wx', mode);
    try {
        try {
            fs.writeFileSync(fd, data);
            fs.fsyncSync(fd);
        } finally {
            fs.closeSync(fd);
        }
        fs.renameSync(tmp, targetPath);
        syncDirectory(parent);
    } catch (err) {
        try { fs.unlinkSync(tmp); } catch { /* best-effort cleanup */ }
        throw err;
    }
}

function readSafeJsonFile(filePath, maxBytes = MAX_CONFIG_BYTES) {
    const st = fs.lstatSync(filePath);
    const canon = fs.realpathSync.native(filePath);
    if (st.isSymbolicLink() || normPath(canon) !== normPath(filePath) ||
        !st.isFile() || st.nlink !== 1 || st.size <= 0 || st.size > maxBytes) {
        fail('UNSAFE_PATH');
    }
    const rawBytes = fs.readFileSync(filePath);
    if (rawBytes.length !== st.size || rawBytes.length > maxBytes) fail('FILE_TOO_LARGE');
    let parsed;
    try {
        const text = rawBytes.toString('utf8').replace(/^\uFEFF/, '');
        parsed = JSON.parse(text);
    } catch {
        fail('MALFORMED_JSON');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        fail('MALFORMED_JSON');
    }
    return { rawBytes, parsed };
}

function isProtectedReference(value) {
    if (typeof value === 'string') return PROTECTED_REF_STR_RE.test(value);
    if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
    const keys = Object.keys(value).sort();
    if (!isDeepStrictEqual(keys, ['protectedRef']) &&
        !isDeepStrictEqual(keys, ['protectedRef', 'required'])) {
        return false;
    }
    if (typeof value.protectedRef !== 'string' || !PROTECTED_REF_ID_RE.test(value.protectedRef)) {
        return false;
    }
    if ('required' in value && typeof value.required !== 'boolean') return false;
    return true;
}

function validateConfigObject(node, depth = 0, underSensitiveKey = false) {
    if (depth > 16) fail('CONFIG_TOO_DEEP');
    if (node === null || typeof node === 'boolean' || typeof node === 'number') {
        if (underSensitiveKey) fail('RAW_SECRET_FORBIDDEN');
        return;
    }
    if (typeof node === 'string') {
        if (RAW_SECRET_VALUE_RE.test(node)) fail('RAW_SECRET_FORBIDDEN');
        if (underSensitiveKey && !PROTECTED_REF_STR_RE.test(node)) fail('RAW_SECRET_FORBIDDEN');
        return;
    }
    if (Array.isArray(node)) {
        if (underSensitiveKey) fail('RAW_SECRET_FORBIDDEN');
        for (const item of node) validateConfigObject(item, depth + 1, false);
        return;
    }
    if (typeof node === 'object') {
        if (isProtectedReference(node)) return;
        for (const key of Object.keys(node)) {
            if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
                fail('UNSAFE_JSON_KEY');
            }
            const val = node[key];
            if (key === 'production' && val !== 'BLOCKED') fail('PRODUCTION_POLICY_VIOLATION');
            if ((key === 'dispatchAuthorized' || key === 'liveAgentEnabled') && val !== false) {
                fail('PRODUCTION_POLICY_VIOLATION');
            }
            const sensitive = underSensitiveKey || SENSITIVE_KEY_RE.test(key);
            if (sensitive && isProtectedReference(val)) continue;
            validateConfigObject(val, depth + 1, sensitive);
        }
        return;
    }
    fail('MALFORMED_CONFIG');
}

function validateConfigBytes(rawBytes) {
    if (!Buffer.isBuffer(rawBytes) || rawBytes.length === 0 || rawBytes.length > MAX_CONFIG_BYTES) {
        fail('MALFORMED_CONFIG');
    }
    let parsed;
    try {
        parsed = JSON.parse(rawBytes.toString('utf8').replace(/^\uFEFF/, ''));
    } catch {
        fail('MALFORMED_CONFIG');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        fail('MALFORMED_CONFIG');
    }
    validateConfigObject(parsed, 0, false);
    return parsed;
}

function validateServiceIdentity(identity, expected = null) {
    if (!hasExactKeys(identity, IDENTITY_KEYS)) fail('INVALID_SERVICE_IDENTITY');
    if (typeof identity.serviceId !== 'string' || !SERVICE_ID_RE.test(identity.serviceId)) {
        fail('INVALID_SERVICE_IDENTITY');
    }
    if (typeof identity.serviceVersion !== 'string' || !SEMVER_RE.test(identity.serviceVersion)) {
        fail('INVALID_SERVICE_IDENTITY');
    }
    if (identity.platform !== 'win32' && identity.platform !== 'linux') {
        fail('INVALID_SERVICE_IDENTITY');
    }
    if (identity.runtime !== 'node' || !Number.isSafeInteger(identity.nodeMajor) || identity.nodeMajor < 22) {
        fail('INVALID_SERVICE_IDENTITY');
    }
    if (identity.accountMode !== 'non-elevated-operator' && identity.accountMode !== 'current-user-synthetic') {
        fail('INVALID_SERVICE_IDENTITY');
    }
    if (identity.elevated !== false) fail('INVALID_SERVICE_IDENTITY');
    for (const field of ['proxyEntry', 'serverEntry', 'configEntry']) {
        try {
            assertSafeRelativePath(identity[field]);
        } catch {
            fail('INVALID_SERVICE_IDENTITY');
        }
    }
    const sc = identity.startupCommand;
    if (!hasExactKeys(sc, STARTUP_KEYS) || sc.executable !== 'node' ||
        sc.entry !== identity.proxyEntry || !Array.isArray(sc.args) || sc.args.length > 8) {
        fail('INVALID_SERVICE_IDENTITY');
    }
    for (const arg of sc.args) {
        if (typeof arg !== 'string' || arg.length === 0 || arg.length > 128 ||
            /[\x00-\x1f\x7f;&|`$><\\]/.test(arg) || arg.includes('..')) {
            fail('INVALID_SERVICE_IDENTITY');
        }
    }
    const cfgIdx = sc.args.indexOf('--config');
    if (cfgIdx === -1 || sc.args[cfgIdx + 1] !== identity.configEntry) {
        fail('INVALID_SERVICE_IDENTITY');
    }
    if (!Array.isArray(identity.expectedTools) || identity.expectedTools.length === 0 ||
        identity.expectedTools.length > 64) {
        fail('INVALID_SERVICE_IDENTITY');
    }
    const seenTools = new Set();
    for (const tool of identity.expectedTools) {
        if (typeof tool !== 'string' || !TOOL_NAME_RE.test(tool) || seenTools.has(tool)) {
            fail('INVALID_SERVICE_IDENTITY');
        }
        seenTools.add(tool);
    }
    if (expected) {
        const matchFields = [
            'serviceId', 'serviceVersion', 'platform', 'runtime',
            'proxyEntry', 'serverEntry', 'configEntry', 'startupCommand', 'expectedTools'
        ];
        for (const key of matchFields) {
            if (key in expected && !isDeepStrictEqual(identity[key], expected[key])) {
                fail('INVALID_SERVICE_IDENTITY');
            }
        }
    }
    return identity;
}

function buildManifest({ backupId, createdAt, serviceIdentity, files }) {
    if (typeof backupId !== 'string' || !SAFE_ID_RE.test(backupId)) fail('INVALID_BACKUP_ID');
    if (!isIsoUtcTimestamp(createdAt)) fail('INVALID_TIMESTAMP');
    validateServiceIdentity(serviceIdentity);
    const sortedFiles = [...files]
        .map(f => ({ role: f.role, path: f.path, bytes: f.bytes, sha256: f.sha256 }))
        .sort((a, b) => a.path.localeCompare(b.path));
    const body = {
        manifestVersion: MANIFEST_VERSION,
        milestone: MILESTONE,
        backupId,
        createdAt,
        serviceIdentity,
        policyInvariants: { ...POLICY_INVARIANTS },
        files: sortedFiles
    };
    return {
        ...body,
        manifestDigest: sha256(canonicalJson(body))
    };
}

function validateManifest(manifest, expectedIdentity = null, expectedProxySha256 = null) {
    if (!hasExactKeys(manifest, MANIFEST_KEYS)) fail('MALFORMED_MANIFEST');
    if (manifest.manifestVersion !== MANIFEST_VERSION || manifest.milestone !== MILESTONE) {
        fail('MALFORMED_MANIFEST');
    }
    if (typeof manifest.backupId !== 'string' || !SAFE_ID_RE.test(manifest.backupId)) {
        fail('MALFORMED_MANIFEST');
    }
    if (!isIsoUtcTimestamp(manifest.createdAt)) fail('MALFORMED_MANIFEST');
    if (!isDeepStrictEqual(manifest.policyInvariants, POLICY_INVARIANTS)) {
        fail('PRODUCTION_POLICY_VIOLATION');
    }
    validateServiceIdentity(manifest.serviceIdentity, expectedIdentity);
    if (!Array.isArray(manifest.files) || manifest.files.length === 0 || manifest.files.length > MAX_FILES_COUNT) {
        fail('MALFORMED_MANIFEST');
    }
    const seenPaths = new Set();
    const roleCounts = new Map();
    let proxyEntry = null;
    for (const entry of manifest.files) {
        if (!hasExactKeys(entry, FILE_ENTRY_KEYS)) fail('MALFORMED_MANIFEST');
        if (!ALLOWED_ROLES.has(entry.role)) fail('MALFORMED_MANIFEST');
        assertSafeRelativePath(entry.path);
        if (seenPaths.has(entry.path)) fail('MALFORMED_MANIFEST');
        seenPaths.add(entry.path);
        if (!Number.isSafeInteger(entry.bytes) || entry.bytes <= 0 || entry.bytes > MAX_FILE_BYTES) {
            fail('MALFORMED_MANIFEST');
        }
        if (typeof entry.sha256 !== 'string' || !SHA256_RE.test(entry.sha256)) {
            fail('MALFORMED_MANIFEST');
        }
        roleCounts.set(entry.role, (roleCounts.get(entry.role) || 0) + 1);
        if (entry.role === 'proxy') proxyEntry = entry;
        if (entry.role === 'server' && entry.path !== manifest.serviceIdentity.serverEntry) {
            fail('INVALID_SERVICE_IDENTITY');
        }
        if (entry.role === 'config' && entry.path !== manifest.serviceIdentity.configEntry) {
            fail('INVALID_SERVICE_IDENTITY');
        }
        if (entry.role === 'proxy' && entry.path !== manifest.serviceIdentity.proxyEntry) {
            fail('INVALID_SERVICE_IDENTITY');
        }
    }
    for (const role of REQUIRED_ROLES) {
        if (roleCounts.get(role) !== 1) fail('INCOMPLETE_BACKUP_MANIFEST');
    }
    if (expectedProxySha256 && proxyEntry.sha256 !== expectedProxySha256) {
        fail('PROXY_PIN_MISMATCH');
    }
    if (typeof manifest.manifestDigest !== 'string' || !SHA256_RE.test(manifest.manifestDigest)) {
        fail('MANIFEST_DIGEST_MISMATCH');
    }
    const { manifestDigest, ...body } = manifest;
    if (sha256(canonicalJson(body)) !== manifestDigest) {
        fail('MANIFEST_DIGEST_MISMATCH');
    }
    return manifest;
}

function cleanEnv(isolatedTemp) {
    const env = {
        HOME: isolatedTemp,
        USERPROFILE: isolatedTemp,
        TEMP: isolatedTemp,
        TMP: isolatedTemp
    };
    if (process.platform === 'win32') {
        if (!process.env.SystemRoot || !path.isAbsolute(process.env.SystemRoot)) {
            fail('MISSING_SYSTEM_ROOT');
        }
        env.SystemRoot = process.env.SystemRoot;
        env.windir = process.env.SystemRoot;
        env.PATH = path.join(process.env.SystemRoot, 'System32');
    }
    return env;
}

function currentHostname() {
    return os.hostname() || 'unknown-host';
}

function acquireLock(dir, lockName, { operation = 'operation', opId = randomUUID(), busyCode = 'OPERATION_INTERRUPTED_OR_LOCKED' } = {}) {
    const cleanDir = assertSafeRootDir(dir);
    const lockPath = path.join(cleanDir, lockName);
    let fd;
    try {
        fd = fs.openSync(lockPath, 'wx', 0o600);
    } catch (e) {
        if (e.code === 'EEXIST') fail(busyCode);
        throw e;
    }
    try {
        fs.writeFileSync(fd, JSON.stringify({
            pid: process.pid,
            opId,
            operation,
            hostname: currentHostname(),
            nonce: randomBytes(16).toString('hex'),
            at: new Date().toISOString()
        }) + '\n');
        fs.fsyncSync(fd);
    } finally {
        fs.closeSync(fd);
    }
    return () => {
        try { fs.unlinkSync(lockPath); } catch { /* ignore */ }
    };
}

function inspectLockOwnership(lockPath, expectedOperation, expectedOpId = null) {
    if (!pathExistsNoFollow(lockPath)) return { present: false, lock: null };
    let lock;
    try {
        lock = readSafeJsonFile(lockPath, MAX_CONFIG_BYTES).parsed;
    } catch {
        fail('UNCERTAIN_LOCK_OWNERSHIP');
    }
    if (!hasExactKeys(lock, LOCK_KEYS) ||
        !Number.isSafeInteger(lock.pid) || lock.pid <= 0 ||
        typeof lock.opId !== 'string' || !UUID_RE.test(lock.opId) ||
        lock.operation !== expectedOperation ||
        typeof lock.hostname !== 'string' || lock.hostname !== currentHostname() ||
        typeof lock.nonce !== 'string' || !/^[a-f0-9]{32}$/.test(lock.nonce) ||
        !isIsoUtcTimestamp(lock.at)) {
        fail('UNCERTAIN_LOCK_OWNERSHIP');
    }
    if (lock.pid === process.pid) {
        fail('ACTIVE_LOCK_HELD');
    }
    try {
        process.kill(lock.pid, 0);
        fail('ACTIVE_LOCK_HELD');
    } catch (e) {
        if (e instanceof RecoveryError) throw e;
        if (e.code === 'EPERM') fail('ACTIVE_LOCK_HELD');
        if (e.code !== 'ESRCH') fail('UNCERTAIN_LOCK_OWNERSHIP');
    }
    if (expectedOpId !== null && lock.opId !== expectedOpId) {
        fail('UNCERTAIN_LOCK_OWNERSHIP');
    }
    return { present: true, lock };
}

function readJournal(file) {
    try {
        return readSafeJsonFile(file, MAX_CONFIG_BYTES).parsed;
    } catch (error) {
        if (error instanceof RecoveryError && error.code === 'MALFORMED_JSON') fail('MALFORMED_JOURNAL');
        throw error;
    }
}

function validateBackupJournal(journal) {
    if (!journal || typeof journal !== 'object' || Array.isArray(journal)) fail('MALFORMED_JOURNAL');
    if (journal.phase === 'IN_PROGRESS') {
        if (!hasExactKeys(journal, ['backupId', 'manifestDigest', 'opId', 'phase', 'pid', 'startedAt']) ||
            typeof journal.backupId !== 'string' || !SAFE_ID_RE.test(journal.backupId) ||
            typeof journal.manifestDigest !== 'string' || !SHA256_RE.test(journal.manifestDigest) ||
            typeof journal.opId !== 'string' || !UUID_RE.test(journal.opId) ||
            !Number.isSafeInteger(journal.pid) || journal.pid <= 0 ||
            !isIsoUtcTimestamp(journal.startedAt)) {
            fail('MALFORMED_JOURNAL');
        }
        return journal;
    }
    if (journal.phase === 'COMMITTED') {
        const normalOk = hasExactKeys(journal, ['backupId', 'committedAt', 'manifestDigest', 'opId', 'phase']) &&
            typeof journal.backupId === 'string' && SAFE_ID_RE.test(journal.backupId) &&
            typeof journal.manifestDigest === 'string' && SHA256_RE.test(journal.manifestDigest) &&
            typeof journal.opId === 'string' && UUID_RE.test(journal.opId) &&
            isIsoUtcTimestamp(journal.committedAt);
        const recoveredOk = hasExactKeys(journal, ['phase', 'recoveredAt', 'recoveredFrom']) &&
            journal.recoveredFrom === 'IN_PROGRESS' && isIsoUtcTimestamp(journal.recoveredAt);
        if (!normalOk && !recoveredOk) fail('MALFORMED_JOURNAL');
        return journal;
    }
    fail('MALFORMED_JOURNAL');
}

function validateRestoreJournal(journal) {
    if (!journal || typeof journal !== 'object' || Array.isArray(journal)) fail('MALFORMED_JOURNAL');
    if (journal.phase === 'STAGING' || journal.phase === 'SWITCHING') {
        const timeKey = journal.phase === 'STAGING' ? 'startedAt' : 'switchedAt';
        const expectedKeys = [
            'backupId', 'manifestDigest', 'opId', 'phase', 'pid',
            'previousManifestDigest', 'previousSlot', timeKey, 'targetSlot'
        ];
        if (!hasExactKeys(journal, expectedKeys) ||
            typeof journal.opId !== 'string' || !UUID_RE.test(journal.opId) ||
            typeof journal.backupId !== 'string' || !SAFE_ID_RE.test(journal.backupId) ||
            typeof journal.manifestDigest !== 'string' || !SHA256_RE.test(journal.manifestDigest) ||
            typeof journal.targetSlot !== 'string' || !SAFE_ID_RE.test(journal.targetSlot) ||
            !Number.isSafeInteger(journal.pid) || journal.pid <= 0 ||
            !isIsoUtcTimestamp(journal[timeKey])) {
            fail('MALFORMED_JOURNAL');
        }
        if (journal.previousSlot === null) {
            if (journal.previousManifestDigest !== null) fail('MALFORMED_JOURNAL');
        } else {
            if (typeof journal.previousSlot !== 'string' || !SAFE_ID_RE.test(journal.previousSlot) ||
                typeof journal.previousManifestDigest !== 'string' || !SHA256_RE.test(journal.previousManifestDigest)) {
                fail('MALFORMED_JOURNAL');
            }
        }
        return journal;
    }
    if (journal.phase === 'COMMITTED') {
        const normalOk = hasExactKeys(journal, ['activeSlot', 'backupId', 'finishedAt', 'manifestDigest', 'opId', 'phase', 'previousSlot']) &&
            typeof journal.opId === 'string' && UUID_RE.test(journal.opId) &&
            typeof journal.backupId === 'string' && SAFE_ID_RE.test(journal.backupId) &&
            typeof journal.manifestDigest === 'string' && SHA256_RE.test(journal.manifestDigest) &&
            typeof journal.activeSlot === 'string' && SAFE_ID_RE.test(journal.activeSlot) &&
            (journal.previousSlot === null || (typeof journal.previousSlot === 'string' && SAFE_ID_RE.test(journal.previousSlot))) &&
            isIsoUtcTimestamp(journal.finishedAt);
        const recoveredOk = hasExactKeys(journal, ['activeSlot', 'phase', 'recoveredAt', 'recoveredFrom']) &&
            (journal.activeSlot === null || (typeof journal.activeSlot === 'string' && SAFE_ID_RE.test(journal.activeSlot))) &&
            journal.recoveredFrom === 'STAGING' && isIsoUtcTimestamp(journal.recoveredAt);
        if (!normalOk && !recoveredOk) fail('MALFORMED_JOURNAL');
        return journal;
    }
    if (journal.phase === 'ROLLED_BACK') {
        const normalOk = hasExactKeys(journal, ['activeSlot', 'error', 'failedSlot', 'finishedAt', 'opId', 'phase']) &&
            typeof journal.opId === 'string' && UUID_RE.test(journal.opId) &&
            typeof journal.failedSlot === 'string' && SAFE_ID_RE.test(journal.failedSlot) &&
            (journal.activeSlot === null || (typeof journal.activeSlot === 'string' && SAFE_ID_RE.test(journal.activeSlot))) &&
            typeof journal.error === 'string' && isIsoUtcTimestamp(journal.finishedAt);
        const recoveredOk = hasExactKeys(journal, ['activeSlot', 'phase', 'recoveredAt', 'recoveredFrom']) &&
            (journal.activeSlot === null || (typeof journal.activeSlot === 'string' && SAFE_ID_RE.test(journal.activeSlot))) &&
            journal.recoveredFrom === 'SWITCHING' && isIsoUtcTimestamp(journal.recoveredAt);
        if (!normalOk && !recoveredOk) fail('MALFORMED_JOURNAL');
        return journal;
    }
    fail('MALFORMED_JOURNAL');
}

function ensureSafeDir(dirPath) {
    try {
        fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
    } catch (e) {
        if (e.code !== 'EEXIST') throw e;
    }
    return assertSafeRootDir(dirPath);
}

function writeFileExclusive(destRoot, relPath, bytes) {
    assertSafeRelativePath(relPath);
    const segments = relPath.split('/');
    let cur = assertSafeRootDir(destRoot);
    for (let i = 0; i < segments.length - 1; i++) {
        cur = path.join(cur, segments[i]);
        try {
            fs.mkdirSync(cur, { mode: 0o700 });
        } catch (e) {
            if (e.code !== 'EEXIST') throw e;
        }
        assertSafeRootDir(cur);
    }
    const destFile = path.join(cur, segments[segments.length - 1]);
    const fd = fs.openSync(destFile, 'wx', 0o600);
    try {
        fs.writeFileSync(fd, bytes);
        fs.fsyncSync(fd);
    } finally {
        fs.closeSync(fd);
    }
    syncDirectory(cur);
    return destFile;
}

function readSourceMetadata(sourceDir, metadataRelPath = 'service.meta.json') {
    const metaFile = assertSafeDescendant(sourceDir, metadataRelPath, 'file');
    const { rawBytes, parsed } = readSafeJsonFile(metaFile, MAX_CONFIG_BYTES);
    if (!hasExactKeys(parsed, ['policyInvariants', 'serviceIdentity'])) {
        fail('INVALID_SERVICE_IDENTITY');
    }
    if (!isDeepStrictEqual(parsed.policyInvariants, POLICY_INVARIANTS)) {
        fail('PRODUCTION_POLICY_VIOLATION');
    }
    validateServiceIdentity(parsed.serviceIdentity);
    return { rawBytes, meta: parsed };
}

function backupService({
    sourceDir,
    backupDir,
    backupId,
    dependencies = [],
    metadataPath = 'service.meta.json',
    expectedIdentity = null,
    expectedProxySha256 = null,
    createdAt = new Date().toISOString()
}) {
    if (typeof backupId !== 'string' || !SAFE_ID_RE.test(backupId)) fail('INVALID_BACKUP_ID');
    const cleanSource = assertSafeRootDir(sourceDir);
    const cleanBackupRoot = ensureSafeDir(backupDir);
    const recoveryMutexPath = path.join(cleanBackupRoot, 'backup-recovery.lock');
    if (pathExistsNoFollow(recoveryMutexPath)) fail('CONCURRENT_RECOVERY_IN_PROGRESS');

    if (pathExistsNoFollow(path.join(cleanBackupRoot, 'backup-journal.json'))) {
        const journalPath = assertSafeDescendant(cleanBackupRoot, 'backup-journal.json', 'file');
        const journal = validateBackupJournal(readJournal(journalPath));
        if (journal.phase !== 'COMMITTED') fail('INTERRUPTED_OPERATION_PENDING');
    }

    const opId = randomUUID();
    const releaseLock = acquireLock(cleanBackupRoot, 'backup.lock', {
        operation: 'backup',
        opId,
        busyCode: 'OPERATION_INTERRUPTED_OR_LOCKED'
    });
    let tmpDir = null;
    try {
        if (pathExistsNoFollow(recoveryMutexPath)) fail('CONCURRENT_RECOVERY_IN_PROGRESS');
        const { rawBytes: metaBytes, meta } = readSourceMetadata(cleanSource, metadataPath);
        const identity = validateServiceIdentity(meta.serviceIdentity, expectedIdentity);

        const declaredDeps = [...new Set(dependencies)].map(assertSafeRelativePath).sort();
        const roleEntries = [
            { role: 'proxy', rel: identity.proxyEntry },
            { role: 'server', rel: identity.serverEntry },
            { role: 'config', rel: identity.configEntry },
            { role: 'metadata', rel: assertSafeRelativePath(metadataPath) },
            ...declaredDeps.map(rel => ({ role: 'dependency', rel }))
        ];
        const expectedSet = new Set(roleEntries.map(e => e.rel));
        if (expectedSet.size !== roleEntries.length) fail('DUPLICATE_SERVICE_PATH');

        const actualSourceFiles = listAllFilesSafe(cleanSource);
        for (const rel of expectedSet) {
            if (!actualSourceFiles.includes(rel)) fail('MISSING_FILE');
        }
        for (const rel of actualSourceFiles) {
            if (!expectedSet.has(rel)) fail('UNEXPECTED_FILE');
        }

        const fileRecords = [];
        for (const item of roleEntries) {
            const fullPath = assertSafeDescendant(cleanSource, item.rel, 'file');
            const bytes = item.role === 'metadata' ? metaBytes : fs.readFileSync(fullPath);
            if (item.role === 'config') validateConfigBytes(bytes);
            const digest = sha256(bytes);
            if (item.role === 'proxy' && expectedProxySha256 && digest !== expectedProxySha256) {
                fail('PROXY_PIN_MISMATCH');
            }
            fileRecords.push({
                role: item.role,
                path: item.rel,
                bytes: bytes.length,
                sha256: digest,
                bytesData: bytes
            });
        }

        const manifest = buildManifest({
            backupId,
            createdAt,
            serviceIdentity: identity,
            files: fileRecords
        });

        const backupsContainer = ensureSafeDir(path.join(cleanBackupRoot, 'backups'));
        const finalSlotDir = path.join(backupsContainer, backupId);
        if (pathExistsNoFollow(finalSlotDir)) {
            const existing = verifyBackup({
                backupSlotDir: finalSlotDir,
                expectedIdentity,
                expectedProxySha256
            });
            const existingManifest = readSafeJsonFile(path.join(finalSlotDir, 'manifest.json'), MAX_MANIFEST_BYTES).parsed;
            const sameFiles = isDeepStrictEqual(existingManifest.files, manifest.files) &&
                isDeepStrictEqual(existingManifest.serviceIdentity, manifest.serviceIdentity);
            if (!sameFiles) fail('BACKUP_CONFLICT');
            return makeEvidence('backup', 'BACKUP_VERIFIED', {
                backupId,
                manifestDigest: existing.manifestDigest,
                fileCount: existing.fileCount,
                serviceId: identity.serviceId,
                serviceVersion: identity.serviceVersion,
                platform: identity.platform,
                idempotentReuse: true,
                cleanup: 'NOT_NEEDED'
            });
        }

        writeFileAtomic(path.join(cleanBackupRoot, 'backup-journal.json'), JSON.stringify({
            phase: 'IN_PROGRESS',
            opId,
            pid: process.pid,
            backupId,
            manifestDigest: manifest.manifestDigest,
            startedAt: createdAt
        }) + '\n');

        tmpDir = ensureSafeDir(path.join(backupsContainer, `.tmp-${backupId}-${opId}`));
        const payloadDir = ensureSafeDir(path.join(tmpDir, 'payload'));
        for (const rec of fileRecords) {
            const written = writeFileExclusive(payloadDir, rec.path, rec.bytesData);
            const diskBytes = fs.readFileSync(written);
            if (diskBytes.length !== rec.bytes || sha256(diskBytes) !== rec.sha256) {
                fail('BACKUP_WRITE_MISMATCH');
            }
        }
        writeFileAtomic(path.join(tmpDir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
        writeFileAtomic(path.join(tmpDir, 'committed.json'), JSON.stringify({
            backupId,
            manifestDigest: manifest.manifestDigest,
            committedAt: new Date().toISOString()
        }, null, 2) + '\n');

        fs.renameSync(tmpDir, finalSlotDir);
        syncDirectory(backupsContainer);
        tmpDir = null;

        writeFileAtomic(path.join(cleanBackupRoot, 'backup-journal.json'), JSON.stringify({
            phase: 'COMMITTED',
            opId,
            backupId,
            manifestDigest: manifest.manifestDigest,
            committedAt: new Date().toISOString()
        }) + '\n');

        const verified = verifyBackup({
            backupSlotDir: finalSlotDir,
            expectedIdentity,
            expectedProxySha256
        });

        return makeEvidence('backup', 'BACKUP_VERIFIED', {
            backupId,
            manifestDigest: verified.manifestDigest,
            fileCount: verified.fileCount,
            serviceId: identity.serviceId,
            serviceVersion: identity.serviceVersion,
            platform: identity.platform,
            idempotentReuse: false,
            cleanup: 'REMOVED'
        });
    } finally {
        if (tmpDir && fs.existsSync(tmpDir)) {
            fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 });
        }
        releaseLock();
    }
}

function verifyBackup({ backupSlotDir, expectedIdentity = null, expectedProxySha256 = null }) {
    const cleanSlot = assertSafeRootDir(backupSlotDir);
    const commitFile = assertSafeDescendant(cleanSlot, 'committed.json', 'file');
    const commit = readSafeJsonFile(commitFile, MAX_CONFIG_BYTES).parsed;
    const manifestFile = assertSafeDescendant(cleanSlot, 'manifest.json', 'file');
    const manifest = readSafeJsonFile(manifestFile, MAX_MANIFEST_BYTES).parsed;
    validateManifest(manifest, expectedIdentity, expectedProxySha256);

    if (commit.backupId !== manifest.backupId || commit.manifestDigest !== manifest.manifestDigest) {
        fail('INCOMPLETE_BACKUP');
    }

    const topFiles = fs.readdirSync(cleanSlot);
    for (const name of topFiles) {
        if (!['committed.json', 'manifest.json', 'payload'].includes(name)) {
            fail('UNEXPECTED_FILE');
        }
    }

    const payloadDir = assertSafeDescendant(cleanSlot, 'payload', 'directory');
    const actualFiles = listAllFilesSafe(payloadDir);
    const expectedFiles = manifest.files.map(f => f.path).sort();
    for (const exp of expectedFiles) {
        if (!actualFiles.includes(exp)) fail('MISSING_FILE');
    }
    for (const act of actualFiles) {
        if (!expectedFiles.includes(act)) fail('UNEXPECTED_FILE');
    }

    for (const entry of manifest.files) {
        const filePath = assertSafeDescendant(payloadDir, entry.path, 'file');
        const bytes = fs.readFileSync(filePath);
        if (bytes.length !== entry.bytes || sha256(bytes) !== entry.sha256) {
            fail('HASH_MISMATCH');
        }
        if (entry.role === 'config') validateConfigBytes(bytes);
        if (entry.role === 'metadata') {
            const meta = JSON.parse(bytes.toString('utf8').replace(/^\uFEFF/, ''));
            if (!hasExactKeys(meta, ['policyInvariants', 'serviceIdentity']) ||
                !isDeepStrictEqual(meta.policyInvariants, POLICY_INVARIANTS) ||
                !isDeepStrictEqual(meta.serviceIdentity, manifest.serviceIdentity)) {
                fail('INVALID_SERVICE_IDENTITY');
            }
        }
    }

    return makeEvidence('verify', 'MANIFEST_VERIFIED', {
        backupId: manifest.backupId,
        manifestDigest: manifest.manifestDigest,
        fileCount: manifest.files.length,
        serviceId: manifest.serviceIdentity.serviceId,
        serviceVersion: manifest.serviceIdentity.serviceVersion,
        platform: manifest.serviceIdentity.platform
    });
}

async function verifyServiceHealth({ slotDir, serviceIdentity, timeoutMs = 15000 }) {
    const cleanSlot = assertSafeRootDir(slotDir);
    validateServiceIdentity(serviceIdentity);
    assertSafeDescendant(cleanSlot, serviceIdentity.proxyEntry, 'file');
    assertSafeDescendant(cleanSlot, serviceIdentity.serverEntry, 'file');
    assertSafeDescendant(cleanSlot, serviceIdentity.configEntry, 'file');

    const isolatedTemp = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'integra-rc19-health-')));
    let child = null;
    let exited = null;
    let timer = null;
    try {
        const env = cleanEnv(isolatedTemp);
        const args = [serviceIdentity.proxyEntry, ...serviceIdentity.startupCommand.args];
        child = cp.spawn(process.execPath, args, {
            cwd: cleanSlot,
            env,
            windowsHide: true,
            stdio: ['pipe', 'pipe', 'pipe']
        });
        exited = once(child, 'close');
        child.stdin.on('error', () => {});
        child.stdout.on('error', () => {});
        let stderrBytes = 0;
        child.stderr.on('data', chunk => { stderrBytes += chunk.length; });
        child.stderr.on('error', () => {});

        timer = setTimeout(() => {
            if (child && child.exitCode === null && child.signalCode === null) child.kill();
        }, timeoutMs);

        const lines = createInterface({ input: child.stdout, crlfDelay: Infinity })[Symbol.asyncIterator]();
        const send = (id, method, params = {}) => {
            const msg = id === undefined
                ? { jsonrpc: '2.0', method, params }
                : { jsonrpc: '2.0', id, method, params };
            child.stdin.write(JSON.stringify(msg) + '\n');
        };

        async function nextReply(expectedId) {
            const { value, done } = await lines.next();
            if (done || typeof value !== 'string' || value.length === 0 || value.length > 32768) {
                fail('HEALTH_CHECK_FAILED');
            }
            let parsed;
            try {
                parsed = JSON.parse(value);
            } catch {
                fail('HEALTH_CHECK_FAILED');
            }
            if (!parsed || parsed.id !== expectedId || parsed.error || !parsed.result) {
                fail('HEALTH_CHECK_FAILED');
            }
            return parsed.result;
        }

        send(1, 'initialize', {
            protocolVersion: '2025-03-26',
            clientInfo: { name: 'rc19-health', version: '1' },
            capabilities: {}
        });
        const initRes = await nextReply(1);
        if (!initRes.serverInfo || typeof initRes.serverInfo.name !== 'string' || !initRes.serverInfo.name) {
            fail('HEALTH_CHECK_FAILED');
        }

        send(undefined, 'notifications/initialized');
        send(2, 'tools/list', {});
        const listRes = await nextReply(2);
        if (!Array.isArray(listRes.tools)) fail('HEALTH_CHECK_FAILED');
        const toolNames = listRes.tools.map(t => t && t.name).filter(n => typeof n === 'string');
        if (toolNames.length !== serviceIdentity.expectedTools.length ||
            new Set(toolNames).size !== serviceIdentity.expectedTools.length ||
            !serviceIdentity.expectedTools.every(t => toolNames.includes(t))) {
            fail('HEALTH_CHECK_FAILED');
        }

        const nonce = randomBytes(16).toString('hex');
        send(3, 'tools/call', { name: 'bridge_health', arguments: { nonce } });
        const callRes = await nextReply(3);
        const text = callRes?.content?.[0]?.text;
        if (typeof text !== 'string' || text.length > 8192) fail('HEALTH_CHECK_FAILED');
        let healthPayload;
        try {
            healthPayload = JSON.parse(text);
        } catch {
            fail('HEALTH_CHECK_FAILED');
        }
        if (healthPayload.synthetic !== true || healthPayload.nonce !== nonce ||
            healthPayload.envClean !== true || healthPayload.production !== 'BLOCKED') {
            fail('HEALTH_CHECK_FAILED');
        }

        child.stdin.end();
        const [exitCode, signal] = await exited;
        if (exitCode !== 0 || signal !== null || stderrBytes > 8192) {
            fail('HEALTH_CHECK_FAILED');
        }

        return {
            passed: true,
            protocolChecked: true,
            toolCount: toolNames.length,
            nonceVerified: true,
            envClean: true,
            exitCode: 0
        };
    } catch (err) {
        if (err instanceof RecoveryError) throw err;
        fail('HEALTH_CHECK_FAILED');
    } finally {
        if (timer) clearTimeout(timer);
        if (child && child.exitCode === null && child.signalCode === null) {
            child.kill();
        }
        if (exited) await exited.catch(() => {});
        fs.rmSync(isolatedTemp, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 });
    }
}

function readActiveState(slotsRoot) {
    const activePath = path.join(slotsRoot, 'active.json');
    if (!pathExistsNoFollow(activePath)) return null;
    assertSafeDescendant(slotsRoot, 'active.json', 'file');
    return readSafeJsonFile(activePath, MAX_CONFIG_BYTES).parsed;
}

function verifySlotFilesMatchManifest(slotDir, manifest) {
    const cleanSlot = assertSafeRootDir(slotDir);
    const actualFiles = listAllFilesSafe(cleanSlot);
    const expectedFiles = manifest.files.map(f => f.path).sort();
    for (const exp of expectedFiles) {
        if (!actualFiles.includes(exp)) fail('MISSING_FILE');
    }
    for (const act of actualFiles) {
        if (!expectedFiles.includes(act)) fail('UNEXPECTED_FILE');
    }
    for (const entry of manifest.files) {
        const p = assertSafeDescendant(cleanSlot, entry.path, 'file');
        const bytes = fs.readFileSync(p);
        if (bytes.length !== entry.bytes || sha256(bytes) !== entry.sha256) {
            fail('HASH_MISMATCH');
        }
        if (entry.role === 'config') validateConfigBytes(bytes);
        if (entry.role === 'metadata') {
            let meta;
            try {
                meta = JSON.parse(bytes.toString('utf8').replace(/^\uFEFF/, ''));
            } catch {
                fail('INVALID_SERVICE_IDENTITY');
            }
            if (!hasExactKeys(meta, ['policyInvariants', 'serviceIdentity']) ||
                !isDeepStrictEqual(meta.policyInvariants, POLICY_INVARIANTS) ||
                !isDeepStrictEqual(meta.serviceIdentity, manifest.serviceIdentity)) {
                fail('INVALID_SERVICE_IDENTITY');
            }
        }
    }
}

function writeTrustRecord(slotTrustDir, slotName, manifest) {
    const proxyEntry = manifest.files.find(f => f.role === 'proxy');
    if (!proxyEntry) fail('INCOMPLETE_BACKUP_MANIFEST');
    writeFileAtomic(path.join(slotTrustDir, `${slotName}.json`), JSON.stringify({
        schemaVersion: 1,
        milestone: MILESTONE,
        slotName,
        backupId: manifest.backupId,
        manifestDigest: manifest.manifestDigest,
        proxySha256: proxyEntry.sha256,
        serviceIdentity: manifest.serviceIdentity,
        policyInvariants: POLICY_INVARIANTS,
        verifiedAt: new Date().toISOString()
    }, null, 2) + '\n');
}

function validateTrustRecord(trust, slotName) {
    if (!hasExactKeys(trust, TRUST_RECORD_KEYS) ||
        trust.schemaVersion !== 1 ||
        trust.milestone !== MILESTONE ||
        trust.slotName !== slotName ||
        typeof trust.backupId !== 'string' || !SAFE_ID_RE.test(trust.backupId) ||
        typeof trust.manifestDigest !== 'string' || !SHA256_RE.test(trust.manifestDigest) ||
        typeof trust.proxySha256 !== 'string' || !SHA256_RE.test(trust.proxySha256) ||
        !isDeepStrictEqual(trust.policyInvariants, POLICY_INVARIANTS) ||
        !isIsoUtcTimestamp(trust.verifiedAt)) {
        fail('PREVIOUS_SLOT_TRUST_MISMATCH');
    }
    validateServiceIdentity(trust.serviceIdentity);
    return trust;
}

async function verifyTrustedSlot({
    cleanSlotsRoot,
    slotName,
    expectedAnchorManifestDigest,
    expectedServiceId = null,
    expectedPlatform = null,
    expectedPreviousIdentity = null,
    expectedPreviousManifestDigest = null,
    expectedPreviousProxySha256 = null
}) {
    const slotsContainer = assertSafeDescendant(cleanSlotsRoot, 'slots', 'directory');
    const slotMetaDir = assertSafeDescendant(cleanSlotsRoot, 'slot-manifests', 'directory');
    const slotTrustDir = assertSafeDescendant(cleanSlotsRoot, 'slot-trust', 'directory');

    let trustPath;
    try {
        trustPath = assertSafeDescendant(slotTrustDir, `${slotName}.json`, 'file');
    } catch (e) {
        if (e.code === 'MISSING_FILE') fail('PREVIOUS_SLOT_TRUST_MISMATCH');
        throw e;
    }
    const trust = validateTrustRecord(readSafeJsonFile(trustPath, MAX_MANIFEST_BYTES).parsed, slotName);

    if (!expectedAnchorManifestDigest || trust.manifestDigest !== expectedAnchorManifestDigest) {
        fail('PREVIOUS_SLOT_TRUST_MISMATCH');
    }
    if (expectedServiceId !== null && trust.serviceIdentity.serviceId !== expectedServiceId) {
        fail('INVALID_SERVICE_IDENTITY');
    }
    if (expectedPlatform !== null && trust.serviceIdentity.platform !== expectedPlatform) {
        fail('INVALID_SERVICE_IDENTITY');
    }
    if (expectedPreviousIdentity !== null) {
        validateServiceIdentity(trust.serviceIdentity, expectedPreviousIdentity);
    }
    if (expectedPreviousManifestDigest !== null && trust.manifestDigest !== expectedPreviousManifestDigest) {
        fail('PREVIOUS_SLOT_TRUST_MISMATCH');
    }
    if (expectedPreviousProxySha256 !== null && trust.proxySha256 !== expectedPreviousProxySha256) {
        fail('PROXY_PIN_MISMATCH');
    }

    const prevManifestPath = assertSafeDescendant(slotMetaDir, `${slotName}.manifest.json`, 'file');
    const prevManifest = readSafeJsonFile(prevManifestPath, MAX_MANIFEST_BYTES).parsed;
    validateManifest(prevManifest, trust.serviceIdentity, trust.proxySha256);
    if (prevManifest.manifestDigest !== trust.manifestDigest || prevManifest.backupId !== trust.backupId) {
        fail('PREVIOUS_SLOT_TRUST_MISMATCH');
    }

    const prevDir = assertSafeDescendant(slotsContainer, slotName, 'directory');
    verifySlotFilesMatchManifest(prevDir, prevManifest);
    await verifyServiceHealth({
        slotDir: prevDir,
        serviceIdentity: prevManifest.serviceIdentity
    });
    return { prevManifest, trust };
}

async function restoreService({
    backupSlotDir,
    slotsRoot,
    slotName,
    expectedIdentity = null,
    expectedProxySha256 = null,
    expectedPreviousIdentity = null,
    expectedPreviousManifestDigest = null,
    expectedPreviousProxySha256 = null,
    afterSwitchHook = null
}) {
    if (typeof slotName !== 'string' || !SAFE_ID_RE.test(slotName)) fail('INVALID_SLOT_NAME');
    const cleanSlotsRoot = ensureSafeDir(slotsRoot);
    const recoveryMutexPath = path.join(cleanSlotsRoot, 'restore-recovery.lock');
    if (pathExistsNoFollow(recoveryMutexPath)) fail('CONCURRENT_RECOVERY_IN_PROGRESS');

    const journalPath = path.join(cleanSlotsRoot, 'recovery-journal.json');
    if (pathExistsNoFollow(journalPath)) {
        assertSafeDescendant(cleanSlotsRoot, 'recovery-journal.json', 'file');
        const existingJournal = validateRestoreJournal(readJournal(journalPath));
        if (existingJournal.phase !== 'COMMITTED' && existingJournal.phase !== 'ROLLED_BACK') {
            fail('INTERRUPTED_OPERATION_PENDING');
        }
    }

    const opId = randomUUID();
    const releaseLock = acquireLock(cleanSlotsRoot, 'recovery.lock', {
        operation: 'restore',
        opId,
        busyCode: 'OPERATION_INTERRUPTED_OR_LOCKED'
    });
    let stagingOpDir = null;
    let createdTargetSlot = false;
    let targetSlotDir = null;

    try {
        if (pathExistsNoFollow(recoveryMutexPath)) fail('CONCURRENT_RECOVERY_IN_PROGRESS');
        verifyBackup({ backupSlotDir, expectedIdentity, expectedProxySha256 });
        const cleanBackup = assertSafeRootDir(backupSlotDir);
        const manifest = readSafeJsonFile(path.join(cleanBackup, 'manifest.json'), MAX_MANIFEST_BYTES).parsed;
        const payloadDir = assertSafeDescendant(cleanBackup, 'payload', 'directory');
        const proxySha256 = manifest.files.find(f => f.role === 'proxy').sha256;

        const slotsContainer = ensureSafeDir(path.join(cleanSlotsRoot, 'slots'));
        const stagingRoot = ensureSafeDir(path.join(cleanSlotsRoot, 'staging'));
        const slotMetaDir = ensureSafeDir(path.join(cleanSlotsRoot, 'slot-manifests'));
        const slotTrustDir = ensureSafeDir(path.join(cleanSlotsRoot, 'slot-trust'));

        const activeState = readActiveState(cleanSlotsRoot);
        const previousSlot = activeState ? activeState.activeSlot : null;
        const previousManifestDigest = activeState ? activeState.manifestDigest : null;
        if (previousSlot !== null) {
            if (typeof previousSlot !== 'string' || !SAFE_ID_RE.test(previousSlot) ||
                typeof previousManifestDigest !== 'string' || !SHA256_RE.test(previousManifestDigest)) {
                fail('PREVIOUS_SLOT_TRUST_MISMATCH');
            }
            const trustFile = path.join(slotTrustDir, `${previousSlot}.json`);
            if (!pathExistsNoFollow(trustFile)) fail('PREVIOUS_SLOT_TRUST_MISMATCH');
            assertSafeDescendant(slotTrustDir, `${previousSlot}.json`, 'file');
            const prevTrust = validateTrustRecord(readSafeJsonFile(trustFile, MAX_MANIFEST_BYTES).parsed, previousSlot);
            if (prevTrust.manifestDigest !== previousManifestDigest) fail('PREVIOUS_SLOT_TRUST_MISMATCH');
        }

        targetSlotDir = path.join(slotsContainer, slotName);

        if (activeState && activeState.activeSlot === slotName &&
            activeState.manifestDigest === manifest.manifestDigest && pathExistsNoFollow(targetSlotDir)) {
            verifySlotFilesMatchManifest(targetSlotDir, manifest);
            const healthCheck = await verifyServiceHealth({
                slotDir: targetSlotDir,
                serviceIdentity: manifest.serviceIdentity
            });
            if (!pathExistsNoFollow(path.join(slotTrustDir, `${slotName}.json`))) {
                writeTrustRecord(slotTrustDir, slotName, manifest);
            }
            return makeEvidence('restore', 'RESTORE_VERIFIED', {
                backupId: manifest.backupId,
                manifestDigest: manifest.manifestDigest,
                activeSlot: slotName,
                previousSlot: activeState.previousSlot || null,
                serviceId: manifest.serviceIdentity.serviceId,
                serviceVersion: manifest.serviceIdentity.serviceVersion,
                platform: manifest.serviceIdentity.platform,
                healthCheck,
                rollback: { triggered: false, targetSlot: null, verified: false },
                idempotentReuse: true,
                cleanup: 'NOT_NEEDED'
            });
        }

        if (pathExistsNoFollow(targetSlotDir)) {
            fail('SLOT_ALREADY_EXISTS');
        }

        writeFileAtomic(journalPath, JSON.stringify({
            phase: 'STAGING',
            opId,
            pid: process.pid,
            backupId: manifest.backupId,
            manifestDigest: manifest.manifestDigest,
            previousSlot,
            previousManifestDigest,
            targetSlot: slotName,
            startedAt: new Date().toISOString()
        }) + '\n');

        stagingOpDir = ensureSafeDir(path.join(stagingRoot, opId));
        for (const entry of manifest.files) {
            const srcFile = assertSafeDescendant(payloadDir, entry.path, 'file');
            const bytes = fs.readFileSync(srcFile);
            if (bytes.length !== entry.bytes || sha256(bytes) !== entry.sha256) {
                fail('HASH_MISMATCH');
            }
            writeFileExclusive(stagingOpDir, entry.path, bytes);
        }
        verifySlotFilesMatchManifest(stagingOpDir, manifest);

        writeFileAtomic(path.join(slotMetaDir, `${slotName}.manifest.json`), JSON.stringify(manifest, null, 2) + '\n');
        fs.renameSync(stagingOpDir, targetSlotDir);
        syncDirectory(slotsContainer);
        createdTargetSlot = true;
        stagingOpDir = null;

        writeFileAtomic(journalPath, JSON.stringify({
            phase: 'SWITCHING',
            opId,
            pid: process.pid,
            backupId: manifest.backupId,
            manifestDigest: manifest.manifestDigest,
            previousSlot,
            previousManifestDigest,
            targetSlot: slotName,
            switchedAt: new Date().toISOString()
        }) + '\n');

        writeFileAtomic(path.join(cleanSlotsRoot, 'active.json'), JSON.stringify({
            activeSlot: slotName,
            previousSlot,
            backupId: manifest.backupId,
            manifestDigest: manifest.manifestDigest,
            proxySha256,
            serviceId: manifest.serviceIdentity.serviceId,
            serviceVersion: manifest.serviceIdentity.serviceVersion,
            activatedAt: new Date().toISOString(),
            ...POLICY_INVARIANTS
        }, null, 2) + '\n');

        let healthCheck;
        try {
            if (typeof afterSwitchHook === 'function') {
                await afterSwitchHook({ slotDir: targetSlotDir, slotName, slotsRoot: cleanSlotsRoot });
            }
            verifySlotFilesMatchManifest(targetSlotDir, manifest);
            healthCheck = await verifyServiceHealth({
                slotDir: targetSlotDir,
                serviceIdentity: manifest.serviceIdentity
            });
        } catch (verifyErr) {
            let rollbackVerified = false;
            if (previousSlot) {
                const { prevManifest, trust } = await verifyTrustedSlot({
                    cleanSlotsRoot,
                    slotName: previousSlot,
                    expectedAnchorManifestDigest: previousManifestDigest,
                    expectedServiceId: expectedIdentity ? expectedIdentity.serviceId : manifest.serviceIdentity.serviceId,
                    expectedPlatform: expectedIdentity ? expectedIdentity.platform : manifest.serviceIdentity.platform,
                    expectedPreviousIdentity,
                    expectedPreviousManifestDigest,
                    expectedPreviousProxySha256
                });
                writeFileAtomic(path.join(cleanSlotsRoot, 'active.json'), JSON.stringify({
                    activeSlot: previousSlot,
                    previousSlot: null,
                    backupId: prevManifest.backupId,
                    manifestDigest: prevManifest.manifestDigest,
                    proxySha256: trust.proxySha256,
                    serviceId: prevManifest.serviceIdentity.serviceId,
                    serviceVersion: prevManifest.serviceIdentity.serviceVersion,
                    activatedAt: new Date().toISOString(),
                    rolledBackFrom: slotName,
                    ...POLICY_INVARIANTS
                }, null, 2) + '\n');
                rollbackVerified = true;
            } else {
                const activePath = path.join(cleanSlotsRoot, 'active.json');
                if (pathExistsNoFollow(activePath)) fs.unlinkSync(activePath);
            }

            if (createdTargetSlot && targetSlotDir && pathExistsNoFollow(targetSlotDir)) {
                fs.rmSync(targetSlotDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 });
                const newMeta = path.join(slotMetaDir, `${slotName}.manifest.json`);
                if (pathExistsNoFollow(newMeta)) fs.unlinkSync(newMeta);
            }

            writeFileAtomic(journalPath, JSON.stringify({
                phase: 'ROLLED_BACK',
                opId,
                failedSlot: slotName,
                activeSlot: rollbackVerified ? previousSlot : null,
                error: verifyErr.code || 'HEALTH_CHECK_FAILED',
                finishedAt: new Date().toISOString()
            }) + '\n');

            return makeEvidence('restore', 'ROLLED_BACK', {
                backupId: manifest.backupId,
                manifestDigest: manifest.manifestDigest,
                activeSlot: rollbackVerified ? previousSlot : null,
                failedSlot: slotName,
                error: verifyErr.code || 'HEALTH_CHECK_FAILED',
                serviceId: manifest.serviceIdentity.serviceId,
                serviceVersion: manifest.serviceIdentity.serviceVersion,
                platform: manifest.serviceIdentity.platform,
                rollback: {
                    triggered: true,
                    targetSlot: rollbackVerified ? previousSlot : null,
                    verified: rollbackVerified
                },
                cleanup: 'REMOVED'
            });
        }

        writeTrustRecord(slotTrustDir, slotName, manifest);
        writeFileAtomic(journalPath, JSON.stringify({
            phase: 'COMMITTED',
            opId,
            backupId: manifest.backupId,
            manifestDigest: manifest.manifestDigest,
            activeSlot: slotName,
            previousSlot,
            finishedAt: new Date().toISOString()
        }) + '\n');

        return makeEvidence('restore', 'RESTORE_VERIFIED', {
            backupId: manifest.backupId,
            manifestDigest: manifest.manifestDigest,
            activeSlot: slotName,
            previousSlot,
            serviceId: manifest.serviceIdentity.serviceId,
            serviceVersion: manifest.serviceIdentity.serviceVersion,
            platform: manifest.serviceIdentity.platform,
            healthCheck,
            rollback: { triggered: false, targetSlot: null, verified: false },
            idempotentReuse: false,
            cleanup: 'REMOVED'
        });
    } finally {
        if (stagingOpDir && pathExistsNoFollow(stagingOpDir)) {
            fs.rmSync(stagingOpDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 });
        }
        releaseLock();
    }
}

function cleanScopedAtomicTempFiles(dirPath, allowedBaseNames) {
    let removed = 0;
    for (const name of fs.readdirSync(dirPath)) {
        const match = /^\.([^/\\]+)\.[0-9a-f-]{36}\.tmp$/i.exec(name);
        if (match && allowedBaseNames.has(match[1])) {
            const p = path.join(dirPath, name);
            const st = fs.lstatSync(p);
            if (!st.isDirectory()) {
                fs.unlinkSync(p);
                removed++;
            }
        }
    }
    return removed;
}

function removePathSafe(targetPath) {
    const st = fs.lstatSync(targetPath);
    if (st.isSymbolicLink()) fs.unlinkSync(targetPath);
    else fs.rmSync(targetPath, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 });
}

function recoverInterruptedBackup({ backupDir }) {
    const cleanBackupRoot = assertSafeRootDir(backupDir);
    const releaseRecoveryMutex = acquireLock(cleanBackupRoot, 'backup-recovery.lock', {
        operation: 'recover-backup',
        busyCode: 'CONCURRENT_RECOVERY_IN_PROGRESS'
    });
    const lockPath = path.join(cleanBackupRoot, 'backup.lock');
    const journalPath = path.join(cleanBackupRoot, 'backup-journal.json');
    const backupsContainer = path.join(cleanBackupRoot, 'backups');

    try {
        let journal = null;
        let previousPhase = 'NONE';
        if (pathExistsNoFollow(journalPath)) {
            assertSafeDescendant(cleanBackupRoot, 'backup-journal.json', 'file');
            journal = validateBackupJournal(readJournal(journalPath));
            previousPhase = journal.phase;
        }

        const expectedOpId = journal && journal.phase === 'IN_PROGRESS' ? journal.opId : null;
        const lockInfo = inspectLockOwnership(lockPath, 'backup', expectedOpId);
        const scopedOpId = expectedOpId || (lockInfo.present ? lockInfo.lock.opId : null);

        let cleanedTempDirs = 0;
        let cleanedFiles = 0;

        if (scopedOpId && pathExistsNoFollow(backupsContainer)) {
            assertSafeRootDir(backupsContainer);
            if (journal && journal.phase === 'IN_PROGRESS') {
                const scopedDir = path.join(backupsContainer, `.tmp-${journal.backupId}-${journal.opId}`);
                if (pathExistsNoFollow(scopedDir)) {
                    removePathSafe(scopedDir);
                    cleanedTempDirs++;
                }
            } else {
                const suffix = `-${scopedOpId}`;
                for (const name of fs.readdirSync(backupsContainer)) {
                    if (name.startsWith('.tmp-') && name.endsWith(suffix)) {
                        removePathSafe(path.join(backupsContainer, name));
                        cleanedTempDirs++;
                    }
                }
            }
        }

        cleanedFiles += cleanScopedAtomicTempFiles(cleanBackupRoot, new Set(['backup-journal.json']));

        if (journal && journal.phase === 'IN_PROGRESS') {
            writeFileAtomic(journalPath, JSON.stringify({
                phase: 'COMMITTED',
                recoveredFrom: previousPhase,
                recoveredAt: new Date().toISOString()
            }) + '\n');
        }

        if (lockInfo.present) {
            fs.unlinkSync(lockPath);
            cleanedFiles++;
        }

        return makeEvidence('recover-backup', 'INTERRUPTED_BACKUP_RECOVERED', {
            previousPhase,
            cleanedTempDirs,
            cleanedFiles,
            cleanup: 'REMOVED'
        });
    } finally {
        releaseRecoveryMutex();
    }
}

async function recoverInterruptedRestore({
    slotsRoot,
    expectedIdentity = null,
    expectedPreviousIdentity = null,
    expectedPreviousManifestDigest = null,
    expectedPreviousProxySha256 = null
}) {
    const cleanSlotsRoot = assertSafeRootDir(slotsRoot);
    const releaseRecoveryMutex = acquireLock(cleanSlotsRoot, 'restore-recovery.lock', {
        operation: 'recover-restore',
        busyCode: 'CONCURRENT_RECOVERY_IN_PROGRESS'
    });
    const lockPath = path.join(cleanSlotsRoot, 'recovery.lock');
    const journalPath = path.join(cleanSlotsRoot, 'recovery-journal.json');
    const stagingRoot = path.join(cleanSlotsRoot, 'staging');
    const slotsContainer = path.join(cleanSlotsRoot, 'slots');
    const slotMetaDir = path.join(cleanSlotsRoot, 'slot-manifests');

    try {
        let journal = null;
        let previousPhase = 'NONE';
        if (pathExistsNoFollow(journalPath)) {
            assertSafeDescendant(cleanSlotsRoot, 'recovery-journal.json', 'file');
            journal = validateRestoreJournal(readJournal(journalPath));
            previousPhase = journal.phase;
        }

        const interrupted = journal && (journal.phase === 'SWITCHING' || journal.phase === 'STAGING');
        const expectedOpId = interrupted ? journal.opId : null;
        const lockInfo = inspectLockOwnership(lockPath, 'restore', expectedOpId);
        const scopedOpId = expectedOpId || (lockInfo.present ? lockInfo.lock.opId : null);

        let cleanedTempDirs = 0;
        let cleanedFiles = 0;
        let activeSlot = null;
        let rollbackTriggered = false;
        let rollbackVerified = false;

        if (interrupted) {
            const targetSlot = journal.targetSlot;
            const prevSlot = journal.previousSlot;
            // Check every cleanup parent before changing active.json, even on first install.
            for (const dir of [slotsContainer, slotMetaDir, stagingRoot]) {
                if (pathExistsNoFollow(dir)) assertSafeRootDir(dir);
            }
            const current = readActiveState(cleanSlotsRoot);
            if (current && current.activeSlot !== prevSlot && current.activeSlot !== targetSlot) {
                fail('ACTIVE_SLOT_CONFLICT');
            }
            let verifiedPrev = null;

            if (prevSlot !== null) {
                verifiedPrev = await verifyTrustedSlot({
                    cleanSlotsRoot,
                    slotName: prevSlot,
                    expectedAnchorManifestDigest: journal.previousManifestDigest,
                    expectedServiceId: expectedIdentity ? expectedIdentity.serviceId : null,
                    expectedPlatform: expectedIdentity ? expectedIdentity.platform : null,
                    expectedPreviousIdentity,
                    expectedPreviousManifestDigest,
                    expectedPreviousProxySha256
                });
            }

            if (verifiedPrev !== null) {
                writeFileAtomic(path.join(cleanSlotsRoot, 'active.json'), JSON.stringify({
                    activeSlot: prevSlot,
                    previousSlot: null,
                    backupId: verifiedPrev.prevManifest.backupId,
                    manifestDigest: verifiedPrev.prevManifest.manifestDigest,
                    proxySha256: verifiedPrev.trust.proxySha256,
                    serviceId: verifiedPrev.prevManifest.serviceIdentity.serviceId,
                    serviceVersion: verifiedPrev.prevManifest.serviceIdentity.serviceVersion,
                    activatedAt: new Date().toISOString(),
                    recoveredFromInterrupted: previousPhase,
                    ...POLICY_INVARIANTS
                }, null, 2) + '\n');
                activeSlot = prevSlot;
                if (journal.phase === 'SWITCHING') {
                    rollbackTriggered = true;
                    rollbackVerified = true;
                }
            } else {
                const activePath = path.join(cleanSlotsRoot, 'active.json');
                if (pathExistsNoFollow(activePath)) {
                    fs.unlinkSync(activePath);
                    cleanedFiles++;
                }
            }

            if (scopedOpId && pathExistsNoFollow(stagingRoot)) {
                assertSafeRootDir(stagingRoot);
                const scopedStaging = path.join(stagingRoot, scopedOpId);
                if (pathExistsNoFollow(scopedStaging)) {
                    removePathSafe(scopedStaging);
                    cleanedTempDirs++;
                }
            }

            if (targetSlot !== prevSlot && pathExistsNoFollow(slotsContainer)) {
                const targetPath = path.join(slotsContainer, targetSlot);
                if (pathExistsNoFollow(targetPath)) {
                    removePathSafe(targetPath);
                    cleanedTempDirs++;
                }
                const targetMeta = path.join(slotMetaDir, `${targetSlot}.manifest.json`);
                if (pathExistsNoFollow(targetMeta)) {
                    fs.unlinkSync(targetMeta);
                    cleanedFiles++;
                }
            }

            cleanedFiles += cleanScopedAtomicTempFiles(
                cleanSlotsRoot,
                new Set(['active.json', 'recovery-journal.json'])
            );

            writeFileAtomic(journalPath, JSON.stringify({
                phase: rollbackTriggered ? 'ROLLED_BACK' : 'COMMITTED',
                recoveredFrom: previousPhase,
                activeSlot,
                recoveredAt: new Date().toISOString()
            }) + '\n');
        } else {
            if (scopedOpId && pathExistsNoFollow(stagingRoot)) {
                assertSafeRootDir(stagingRoot);
                const scopedStaging = path.join(stagingRoot, scopedOpId);
                if (pathExistsNoFollow(scopedStaging)) {
                    removePathSafe(scopedStaging);
                    cleanedTempDirs++;
                }
            }
            cleanedFiles += cleanScopedAtomicTempFiles(
                cleanSlotsRoot,
                new Set(['active.json', 'recovery-journal.json'])
            );
            const current = readActiveState(cleanSlotsRoot);
            activeSlot = current ? current.activeSlot : null;
        }

        if (lockInfo.present) {
            fs.unlinkSync(lockPath);
            cleanedFiles++;
        }

        return makeEvidence('recover-restore', 'INTERRUPTED_RESTORE_RECOVERED', {
            previousPhase,
            activeSlot,
            cleanedTempDirs,
            cleanedFiles,
            rollback: {
                triggered: rollbackTriggered,
                targetSlot: rollbackTriggered ? activeSlot : null,
                verified: rollbackVerified
            },
            cleanup: 'REMOVED'
        });
    } finally {
        releaseRecoveryMutex();
    }
}

module.exports = {
    MILESTONE,
    MANIFEST_VERSION,
    PINNED_PROXY_053_SHA256,
    POLICY_INVARIANTS,
    RecoveryError,
    sha256,
    canonicalJson,
    cleanEnv,
    assertSafeRelativePath,
    assertSafeRootDir,
    assertSafeDescendant,
    listAllFilesSafe,
    writeFileAtomic,
    validateConfigBytes,
    validateServiceIdentity,
    buildManifest,
    validateManifest,
    validateTrustRecord,
    validateBackupJournal,
    validateRestoreJournal,
    inspectLockOwnership,
    backupService,
    verifyBackup,
    verifyServiceHealth,
    restoreService,
    recoverInterruptedBackup,
    recoverInterruptedRestore
};
