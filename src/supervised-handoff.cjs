'use strict';
// RC25: offline, operator-supervised task handoff. This module never invokes
// a model, shell, Git, network, or generated source.
const fs = require('node:fs');
const path = require('node:path');
const { randomUUID, randomBytes } = require('node:crypto');
const { sha256, canonicalJson, assertSafeRootDir, assertSafeDescendant } = require('./service-recovery.cjs');
const { HARD_LIMITS, POLICY_INVARIANTS, validateDelegationPath, validateUtf8TextContent,
    screenContentForSecrets, computeSourceDigest, validateCodingResult, generateUnifiedPatch,
    storeDraftArtifact, verifyStoredDraft, assertStorageOutsideForbiddenRoots } = require('./multifile-artifacts.cjs');
const { validateTaskSpec } = require('./multifile-delegation.cjs');

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const SHA = /^[a-f0-9]{64}$/;
const MAX_JSON = 2 * 1024 * 1024; // shared RC19 safe-file ceiling
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const policy = Object.freeze({ ...POLICY_INVARIANTS, realInvocationEnabled: false });
const fail = code => { const e = Error(code); e.code = code; throw e; };
const digest = value => sha256(Buffer.from(canonicalJson(value), 'utf8'));
const keys = (obj, wanted) => obj && typeof obj === 'object' && !Array.isArray(obj) &&
    Object.keys(obj).sort().join('\0') === [...wanted].sort().join('\0');
const exists = p => !!fs.lstatSync(p, { throwIfNoEntry: false });
function cleanText(text, name) {
    const bytes = validateUtf8TextContent(text);
    if (!screenContentForSecrets(text, name).clean) fail('SECRET_DETECTED');
    return bytes;
}
function boundRead(root, rel, limit) {
    const file = assertSafeDescendant(root, rel, 'file');
    const before = fs.lstatSync(file);
    if (before.size > limit) fail('FILE_TOO_LARGE');
    // O_NOFOLLOW where supported, and compare open handle with checked identity.
    const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
    try {
        const st = fs.fstatSync(fd);
        if (!st.isFile() || st.nlink !== 1 || st.dev !== before.dev || st.ino !== before.ino ||
            st.size !== before.size) fail('UNSAFE_PATH');
        const data = Buffer.alloc(st.size + 1);
        let count = 0;
        while (count < data.length) {
            const n = fs.readSync(fd, data, count, data.length - count, null);
            if (n === 0) break;
            count += n;
        }
        const after = fs.fstatSync(fd);
        if (count !== st.size || after.size !== st.size || after.mtimeMs !== st.mtimeMs ||
            after.ctimeMs !== st.ctimeMs || after.nlink !== 1) fail('FILE_CHANGED');
        return data.subarray(0, count);
    } finally { fs.closeSync(fd); }
}
function readJson(root, rel, limit = MAX_JSON) {
    const bytes = boundRead(root, rel, limit);
    let value;
    try { value = JSON.parse(decoder.decode(bytes)); } catch { fail('INVALID_JSON'); }
    // canonicalJson also rejects unsafe keys and excessive nesting.
    canonicalJson(value);
    return { value, sha256: sha256(bytes) };
}
function exclusive(root, name, value) {
    assertSafeRootDir(root);
    const bytes = Buffer.from(canonicalJson(value) + '\n', 'utf8');
    if (bytes.length > MAX_JSON) fail('PACKET_OR_RESULT_TOO_LARGE');
    // Publish only a fully written file, via exclusive hard link from a
    // private temp file. Remove the temporary name before allowing readers.
    const temporary = path.join(root, '.tmp-' + randomUUID());
    const fd = fs.openSync(temporary, 'wx', 0o600);
    try {
        fs.writeFileSync(fd, bytes);
        fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    try {
        fs.linkSync(temporary, path.join(root, name));
    } finally { fs.unlinkSync(temporary); }
    return sha256(bytes);
}

function createHandoff(root, { authorizedProjects, forbiddenRoots = [], now = Date.now } = {}) {
    root = assertStorageOutsideForbiddenRoots(path.resolve(root), forbiddenRoots);
    if (!Array.isArray(authorizedProjects) || !authorizedProjects.length ||
        authorizedProjects.some(p => typeof p !== 'string')) fail('AUTHORIZED_PROJECT_REQUIRED');
    const projects = [...authorizedProjects];
    for (let parent = root;;parent=path.dirname(parent)) {
        if (exists(path.join(parent,'.git'))) fail('STORAGE_INSIDE_FORBIDDEN_ROOT');
        if (path.dirname(parent) === parent) break;
    }
    const tasks = path.join(root, 'tasks');
    if (!exists(tasks)) fs.mkdirSync(tasks, { mode: 0o700 });
    assertSafeRootDir(tasks);

    function dir(id) {
        if (typeof id !== 'string' || !UUID.test(id)) fail('INVALID_REQUEST_ID');
        return assertSafeDescendant(tasks, id, 'directory');
    }
    function normalize(input, clock) {
        if (!keys(input, ['spec', 'sources'])) fail('INVALID_PACKET_INPUT');
        const { spec, specDigest } = validateTaskSpec(input.spec, { authorizedProjects: projects, nowMs: clock });
        if (spec.limits.maxAttempts !== 1) fail('ONE_ATTEMPT_REQUIRED');
        if (!input.sources || typeof input.sources !== 'object' || Array.isArray(input.sources) ||
            Object.keys(input.sources).sort().join('\0') !== spec.approvedSourcePaths.join('\0')) fail('SOURCE_PATH_MISMATCH');
        let size = 0;
        for (const name of spec.approvedSourcePaths) {
            const bytes = cleanText(input.sources[name], name);
            if (bytes.length > HARD_LIMITS.maxFileBytes) fail('FILE_TOO_LARGE');
            size += bytes.length;
        }
        if (size > HARD_LIMITS.maxTotalBytes) fail('SOURCE_TOO_LARGE');
        cleanText(spec.objective, 'objective');
        spec.acceptanceCriteria.forEach(c => cleanText(c, 'criteria'));
        const sources = input.sources;
        const sourceDigest = computeSourceDigest(sources);
        return { spec, specDigest, sources, sourceDigest };
    }
    function packet(id) {
        const folder = dir(id);
        const { value: p } = readJson(folder, 'packet.json');
        if (!keys(p, ['schemaVersion','createdAt','jobId','nonce','attempt','spec','specDigest','sources','sourceDigest','packetDigest']) ||
            p.schemaVersion !== 1 || p.jobId !== 'manual-' + id || p.attempt !== 1 ||
            !/^[a-f0-9]{64}$/.test(p.nonce) || !Number.isSafeInteger(p.createdAt)) fail('INVALID_PACKET');
        const { packetDigest, ...body } = p;
        const validated = normalize({ spec: p.spec, sources: p.sources }, p.createdAt);
        if (p.spec.requestId !== id || p.specDigest !== validated.specDigest ||
            p.sourceDigest !== validated.sourceDigest || digest(body) !== packetDigest) fail('PACKET_DIGEST_MISMATCH');
        const {value: reservation} = readJson(folder, 'reservation.json', 4096);
        if (!keys(reservation, ['packetDigest','jobId','requestId','attempt']) ||
            reservation.packetDigest !== packetDigest || reservation.jobId !== p.jobId ||
            reservation.requestId !== id || reservation.attempt !== 1) fail('RECONCILE_REQUIRED');
        return { folder, p };
    }
    function summary(p, state, extra = {}) {
        return { milestone: 'RC25', requestId: p.spec.requestId, jobId: p.jobId, status: state,
            project: p.spec.project, baseCommit: p.spec.baseCommit, packetDigest: p.packetDigest,
            modelInvocationsByBridge: 0, reservedAttempts: 1, tokenUsage: 'UNKNOWN',
            reviewRequired: state === 'AUDIT_REQUIRED', ...extra, ...policy };
    }
    // One terminal operation at a time. An orphan lock fails closed after a
    // crash; no automatic re-issue of a potentially consumed Gemini request.
    function locked(folder, fn) {
        const lock = path.join(folder, 'operation.lock');
        try { fs.mkdirSync(lock, { mode:0o700 }); } catch (e) {
            if (e.code === 'EEXIST') fail('RECONCILE_REQUIRED');
            throw e;
        }
        try { return fn(); } finally { fs.rmdirSync(lock); }
    }
    function terminal(folder, p) {
        if (!exists(path.join(folder,'terminal.json'))) return null;
        const {value: v} = readJson(folder,'terminal.json',32768);
        if (v.requestId !== p.spec.requestId || v.jobId !== p.jobId || v.packetDigest !== p.packetDigest ||
            !['AUDIT_REQUIRED','CANCELLED','EXPIRED','REJECTED'].includes(v.status)) fail('RECONCILE_REQUIRED');
        if (v.status === 'AUDIT_REQUIRED') {
            if (!SHA.test(v.artifactDigest || '')) fail('RECONCILE_REQUIRED');
            const artifact = verifyStoredDraft(root, p.spec.requestId, v.artifactDigest);
            const m = artifact.manifest;
            if (m.jobId !== p.jobId || m.project !== p.spec.project || m.baseCommit !== p.spec.baseCommit || m.sourceDigest !== p.sourceDigest) fail('RECONCILE_REQUIRED');
            return summary(p, v.status, { artifactDigest: artifact.artifactDigest, changedPaths: artifact.manifest.files.map(f => f.path), diffStats: artifact.manifest.diffStats });
        }
        return summary(p, v.status);
    }
    function finish(folder, p, state, extra = {}) {
        const receipt = summary(p, state, extra);
        exclusive(folder, 'terminal.json', receipt);
        return receipt;
    }
    function prepare(input) {
        const clock = now();
        const id = input?.spec?.requestId;
        if (!UUID.test(id || '')) fail('INVALID_REQUEST_ID');
        const folder = path.join(tasks,id);
        if (exists(folder)) {
            let prior;
            try { prior = packet(id); } catch { fail('RECONCILE_REQUIRED'); }
            const candidate = normalize(input, prior.p.createdAt);
            if (candidate.specDigest !== prior.p.specDigest || candidate.sourceDigest !== prior.p.sourceDigest) fail('DUPLICATE_REQUEST_ID_CONFLICT');
            return { ...status(id), reused: true };
        }
        const data = normalize(input, clock);
        const body = { schemaVersion:1, createdAt:clock, jobId:'manual-'+id, nonce:randomBytes(32).toString('hex'), attempt:1, ...data };
        const p = {...body,packetDigest:digest(body)};
        if (Buffer.byteLength(canonicalJson(p),'utf8') + 1 > MAX_JSON) fail('PACKET_OR_RESULT_TOO_LARGE');
        // The task directory is the exclusive reservation. Partial creation
        // requires reconciliation instead of issuing a duplicate handoff.
        fs.mkdirSync(folder,{mode:0o700});
        exclusive(folder,'reservation.json',{requestId:id,jobId:p.jobId,attempt:1,packetDigest:p.packetDigest});
        fs.mkdirSync(path.join(folder,'inbox'),{mode:0o700});
        exclusive(folder,'packet.json',p);
        return summary(p,'AWAITING_RESULT',{reused:false});
    }
    function status(id) {
        const {folder,p} = packet(id);
        return locked(folder, () => terminal(folder,p) ||
            (now() >= Date.parse(p.spec.deadline) ? finish(folder,p,'EXPIRED') : summary(p,'AWAITING_RESULT')));
    }
    function stageResult(id, worktree) {
        const {folder,p} = packet(id);
        return locked(folder,() => {
            if (terminal(folder,p) || now() >= Date.parse(p.spec.deadline)) fail('TASK_CLOSED');
            worktree = assertSafeRootDir(path.resolve(worktree));
            // The untrusted worktree must be separate from the trusted state.
            assertStorageOutsideForbiddenRoots(root,[worktree]);
            const within = path.relative(root,worktree);
            if (within !== '..' && !within.startsWith('..'+path.sep) && !path.isAbsolute(within)) fail('UNSAFE_WORKTREE');
            const inbox = assertSafeDescendant(folder,'inbox','directory');
            if (fs.readdirSync(inbox).length) fail('INBOX_NOT_EMPTY');
            const files = [];
            for (const rel of p.spec.approvedOutputPaths) {
                validateDelegationPath(rel);
                const original = Object.hasOwn(p.sources,rel) ? p.sources[rel] : null;
                let bytes;
                try { bytes = boundRead(worktree,rel,p.spec.limits.maxFileBytes); }
                catch(e) {
                    if (original === null && /^(MISSING_FILE|MISSING_DIRECTORY)$/.test(e.code || e.message)) continue;
                    throw e;
                }
                const content = decoder.decode(bytes);
                if (content === original) continue;
                files.push({path:rel,operation:original === null ? 'create' : 'modify',
                    originalSha256:original === null ? null : sha256(Buffer.from(original,'utf8')),
                    content,bytes:bytes.length,sha256:sha256(bytes)});
            }
            const result = {requestId:id,jobId:p.jobId,project:p.spec.project,baseCommit:p.spec.baseCommit,
                sourceDigest:p.sourceDigest,summary:'Supervised worktree proposal',files,proposedTests:[],
                implementationNotes:'Collected approved output paths only.',limitations:['Testing not verified.']};
            validateResult(p,result);
            const resultSha256 = exclusive(inbox,'result.json',{packetDigest:p.packetDigest,nonce:p.nonce,result});
            exclusive(inbox,'complete.json',{packetDigest:p.packetDigest,nonce:p.nonce,resultSha256});
            return summary(p,'RESULT_STAGED',{fileCount:files.length});
        });
    }
    function validateResult(p,result) {
        const validated = validateCodingResult(result,p.spec,{sourceDigest:p.sourceDigest,
            expectedJobId:p.jobId,originalFiles:p.sources});
        for (const t of [validated.summary,validated.implementationNotes,...validated.proposedTests,...validated.limitations]) cleanText(t,'metadata');
        return validated;
    }
    function collect(id) {
        const {folder,p} = packet(id);
        return locked(folder, () => {
            const prior = terminal(folder,p);
            if (prior) return prior;
            if (now() >= Date.parse(p.spec.deadline)) return finish(folder,p,'EXPIRED');
            let validated, patch;
            try {
                const inbox = assertSafeDescendant(folder,'inbox','directory');
                const names = fs.readdirSync(inbox).sort();
                if (names.some(n => n !== 'result.json' && n !== 'complete.json')) fail('UNEXPECTED_INBOX_ENTRY');
                if (!names.includes('complete.json')) return summary(p,'AWAITING_RESULT');
                if (!names.includes('result.json')) fail('INCOMPLETE_RESULT');
                const {value:marker} = readJson(inbox,'complete.json',4096);
                const {value:envelope,sha256:resultHash} = readJson(inbox,'result.json');
                if (!keys(marker,['packetDigest','nonce','resultSha256']) ||
                    !keys(envelope,['packetDigest','nonce','result']) ||
                    marker.packetDigest !== p.packetDigest || envelope.packetDigest !== p.packetDigest ||
                    marker.nonce !== p.nonce || envelope.nonce !== p.nonce ||
                    marker.resultSha256 !== resultHash) fail('RESULT_BINDING_MISMATCH');
                validated = validateResult(p,envelope.result);
                patch = generateUnifiedPatch(validated.files,p.sources);
            } catch(e) {
                // No raw model output, filenames, or stack traces in receipts.
                return finish(folder,p,'REJECTED',{errorCode:/^[A-Z_]{3,80}$/.test(e.code || '') ? e.code : 'RESULT_REJECTED'});
            }
            if (now() >= Date.parse(p.spec.deadline)) return finish(folder,p,'EXPIRED');
            // Artifact commit and receipt are separate durable writes. If
            // interrupted, a repeated collect verifies the same artifact.
            const a = storeDraftArtifact(root,validated,patch,{forbiddenRoots});
            return finish(folder,p,'AUDIT_REQUIRED',{artifactDigest:a.artifactDigest,changedPaths:validated.files.map(f=>f.path),diffStats:patch.diffStats});
        });
    }
    function cancel(id) {
        const {folder,p} = packet(id);
        return locked(folder,()=>terminal(folder,p) || finish(folder,p,'CANCELLED'));
    }
    async function watch(id,{pollMs=1000,timeoutMs=60000,signal}={}) {
        if (!Number.isInteger(pollMs) || pollMs<250 || pollMs>5000 ||
            !Number.isInteger(timeoutMs) || timeoutMs<1 || timeoutMs>HARD_LIMITS.maxDurationMs) fail('INVALID_POLL_LIMIT');
        const until = performance.now()+timeoutMs;
        do {
            if (signal?.aborted) fail('ABORTED');
            let s;
            try { s=collect(id); } catch(e) { if (e.code !== 'RECONCILE_REQUIRED') throw e; }
            if (s && s.status !== 'AWAITING_RESULT') return s;
            await new Promise(r=>setTimeout(r,Math.max(0,Math.min(pollMs,until-performance.now()))));
        } while (performance.now()<until);
        return status(id);
    }
    return Object.freeze({prepare,status,stageResult,collect,cancel,watch});
}
module.exports = { createHandoff, policy, readJson };
