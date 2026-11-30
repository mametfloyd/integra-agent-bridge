'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const tasks = require('./tasks.cjs');
const workspaces = require('./workspaces.cjs');
const implementation = require('./implementation.cjs');
const hash = data => createHash('sha256').update(data).digest('hex');
const digest = value => hash(JSON.stringify(value));
const hex = /^[a-f0-9]{64}$/;
const same = (a,b) => process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b;
function readJson(file) {
    const s = fs.lstatSync(file);
    if (!s.isFile() || s.isSymbolicLink() || s.nlink !== 1 || s.size > 65536 || !same(fs.realpathSync.native(file),path.resolve(file))) throw Error('UNSAFE_REVIEW_RECORD');
    return JSON.parse(fs.readFileSync(file,'utf8').replace(/^\uFEFF/,''));
}
function snapshot(root,id,labRoot) {
    const task = tasks.read(root,id);
    const w = workspaces.inspect(root,id,labRoot);
    const report = implementation.report(root,id);
    if (report.status !== 'REVIEW_REQUIRED' || report.integrityPassed !== true || report.reason !== '' || report.executionPolicy !== 'disabled' || report.taskId !== id || report.digest !== task.digest || report.baseCommit !== task.baseCommit || report.worktree !== w.worktree || report.validation !== 'static-smoke-only' || report.browserTest !== 'NOT_RUN') throw Error('IMPLEMENTATION_NOT_REVIEWABLE');
    if (!w.scopeCheckPassed || JSON.stringify(w.changedFiles) !== JSON.stringify([...task.allowedFiles].sort())) throw Error('REVIEW_SCOPE_MISMATCH');
    const artifacts = w.changedFiles.map(name => {
        const file = path.join(w.worktree,name);
        const s = fs.lstatSync(file);
        if (!s.isFile() || s.isSymbolicLink() || s.nlink !== 1 || s.size > 262144 || !same(fs.realpathSync.native(file),file)) throw Error('UNSAFE_REVIEW_ARTIFACT');
        const bytes = fs.readFileSync(file);
        return {name,sha256:hash(bytes),bytes:bytes.length};
    });
    if (!Array.isArray(report.artifacts) || report.artifacts.length !== artifacts.length || artifacts.some((a,i)=> a.name !== report.artifacts[i]?.name || a.sha256 !== report.artifacts[i]?.sha256 || a.bytes !== report.artifacts[i]?.bytes)) throw Error('REVIEW_ARTIFACT_HASH_MISMATCH');
    const data = {schemaVersion:1,taskId:id,taskDigest:task.digest,baseCommit:task.baseCommit,implementationDigest:digest(report),artifacts,acceptanceCriteria:task.acceptanceCriteria,executionPolicy:'disabled'};
    return {...data,reviewDigest:digest(data)};
}
function note(value) {
    if (typeof value !== 'string' || !value.trim() || value.length > 2000 || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(value)) throw Error('INVALID_REVIEW_NOTE');
    return value.trim();
}
function validateDecision(input,criteria) {
    if (!input || Object.keys(input).sort().join(',') !== 'criteria,decision,summary' || !['LAB_ACCEPTED','CHANGES_REQUESTED'].includes(input.decision) || !Array.isArray(input.criteria) || input.criteria.length !== criteria.length) throw Error('INVALID_REVIEW_DECISION');
    const results = input.criteria.map((c,i)=>{
        if (!c || Object.keys(c).sort().join(',') !== 'criterion,note,status' || c.criterion !== criteria[i] || !['PASS','PARTIAL','FAIL','NOT_TESTED'].includes(c.status)) throw Error('INVALID_REVIEW_CRITERION');
        return {criterion:c.criterion,status:c.status,note:note(c.note)};
    });
    if (input.decision === 'LAB_ACCEPTED' && results.some(c=>c.status !== 'PASS')) throw Error('ALL_CRITERIA_MUST_PASS');
    return {decision:input.decision,summary:note(input.summary),criteria:results};
}
function inspect(root,id,labRoot) {
    const snap = snapshot(root,id,labRoot);
    const file = path.join(root,'tasks',id,'review.json');
    if (!fs.lstatSync(file,{throwIfNoEntry:false})) return {...snap,status:'REVIEW_REQUIRED',review:null};
    const envelope = readJson(file), r = envelope.record;
    if (!r || envelope.digest !== digest(r) || r.schemaVersion !== 1 || r.taskId !== id || r.reviewDigest !== snap.reviewDigest || r.source !== 'local-cli' || r.scope !== 'lab-review-only' || typeof r.at !== 'string') throw Error('REVIEW_RECORD_INTEGRITY_FAILURE');
    validateDecision(r.result,snap.acceptanceCriteria);
    return {...snap,status:r.result.decision,review:r};
}
function decide(root,id,expectedDigest,specFile,approved,labRoot) {
    if (approved !== true) throw Error('EXPLICIT_REVIEW_DECISION_REQUIRED');
    if (typeof expectedDigest !== 'string' || !hex.test(expectedDigest)) throw Error('EXACT_REVIEW_DIGEST_REQUIRED');
    const lock = path.join(root,'worker.lock');
    const fd = fs.openSync(lock,'wx');
    try {
        const snap = inspect(root,id,labRoot);
        if (snap.status !== 'REVIEW_REQUIRED') throw Error('REVIEW_ALREADY_RECORDED');
        if (snap.reviewDigest !== expectedDigest) throw Error('REVIEW_DIGEST_MISMATCH');
        const result = validateDecision(readJson(specFile),snap.acceptanceCriteria);
        const record = {schemaVersion:1,taskId:id,reviewDigest:expectedDigest,source:'local-cli',scope:'lab-review-only',at:new Date().toISOString(),result};
        // This is a local, exclusive, immutable-by-convention record, not a signature.
        fs.writeFileSync(path.join(root,'tasks',id,'review.json'),JSON.stringify({record,digest:digest(record)},null,2)+'\n',{flag:'wx',mode:0o600});
        return inspect(root,id,labRoot);
    } finally { fs.closeSync(fd); fs.unlinkSync(lock); }
}
module.exports = {inspect,decide,validateDecision};
