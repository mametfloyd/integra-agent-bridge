'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { randomUUID, createHash } = require('node:crypto');
const projects = require('./projects.cjs');
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const SHA = /^[0-9a-f]{40}$/;
const HASH = /^[0-9a-f]{64}$/;
const MAX = 65536;
function text(value, max, label) {
    if (typeof value !== 'string' || !value.trim() || value.length > max || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(value)) throw Error('INVALID_' + label);
    return value.trim();
}
function allowedFile(value) {
    // Portable exact relative paths only; no glob, traversal, ADS, device or metadata paths.
    if (typeof value !== 'string' || value.length > 240 || !/^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/.test(value)) throw Error('INVALID_ALLOWED_FILE');
    for (const part of value.split('/')) {
        if (part === '.' || part === '..' || part.endsWith('.') || /^(?:\.git|\.local|\.env.*|\.gitmodules|\.gitattributes|node_modules)$/i.test(part) || /^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i.test(part)) throw Error('INVALID_ALLOWED_FILE');
    }
    return value;
}
function validateSpec(input) {
    if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).sort().join(',') !== 'acceptanceCriteria,allowedFiles,instructions,title') throw Error('INVALID_TASK_SPEC_FIELDS');
    const title = text(input.title, 160, 'TITLE');
    if (/[\r\n]/.test(title)) throw Error('INVALID_TITLE');
    const instructions = text(input.instructions, 12000, 'INSTRUCTIONS');
    if (!Array.isArray(input.allowedFiles) || !input.allowedFiles.length || input.allowedFiles.length > 30) throw Error('INVALID_ALLOWED_FILES');
    const allowedFiles = input.allowedFiles.map(allowedFile);
    if (new Set(allowedFiles.map(x=>x.toLowerCase())).size !== allowedFiles.length) throw Error('DUPLICATE_ALLOWED_FILE');
    if (!Array.isArray(input.acceptanceCriteria) || !input.acceptanceCriteria.length || input.acceptanceCriteria.length > 20) throw Error('INVALID_ACCEPTANCE_CRITERIA');
    const acceptanceCriteria = input.acceptanceCriteria.map(x=>text(x,1000,'CRITERION'));
    return {title,instructions,allowedFiles,acceptanceCriteria};
}
function digest(record) { return createHash('sha256').update(JSON.stringify(record)).digest('hex'); }
function readJson(file) {
    const stat = fs.lstatSync(file,{throwIfNoEntry:false});
    if (!stat || !stat.isFile() || stat.isSymbolicLink() || stat.size > MAX) throw Error('INVALID_OR_MISSING_TASK_FILE');
    try { return JSON.parse(fs.readFileSync(file,'utf8').replace(/^\uFEFF/,'')); } catch { throw Error('INVALID_TASK_JSON'); }
}
function writeJson(file, data) { fs.writeFileSync(file,JSON.stringify(data,null,2)+'\n',{flag:'wx',mode:0o600}); }
function taskDir(root,id) {
    if (typeof id !== 'string' || !UUID.test(id)) throw Error('INVALID_TASK_ID');
    return path.join(root,'tasks',id);
}
function create(root,projectId,specFile) {
    const spec = validateSpec(readJson(specFile));
    const project = projects.inspect(root,projectId);
    if (!SHA.test(project.head || '')) throw Error('PROJECT_REQUIRES_COMMITTED_HEAD');
    const id = randomUUID();
    const record = {schemaVersion:1,id,projectId,repositoryRoot:project.repositoryRoot,baseCommit:project.head,createdAt:new Date().toISOString(),...spec,executionPolicy:'disabled'};
    const dir = taskDir(root,id);
    fs.mkdirSync(path.dirname(dir),{recursive:true});
    fs.mkdirSync(dir);
    writeJson(path.join(dir,'task.json'),{record,digest:digest(record)});
    return read(root,id);
}
function read(root,id) {
    const dir = taskDir(root,id);
    const envelope = readJson(path.join(dir,'task.json'));
    const r = envelope?.record;
    if (!r || r.id !== id || r.schemaVersion !== 1 || r.executionPolicy !== 'disabled' || !SHA.test(r.baseCommit || '') || !HASH.test(envelope.digest || '') || digest(r) !== envelope.digest) throw Error('TASK_INTEGRITY_FAILURE');
    validateSpec({title:r.title,instructions:r.instructions,allowedFiles:r.allowedFiles,acceptanceCriteria:r.acceptanceCriteria});
    const approvalPath = path.join(dir,'approval.json');
    let approval = null;
    if (fs.lstatSync(approvalPath,{throwIfNoEntry:false})) {
        approval = readJson(approvalPath);
        if (approval?.digest !== envelope.digest || approval.scope !== 'plan-only' || approval.source !== 'local-cli' || typeof approval.at !== 'string') throw Error('APPROVAL_INTEGRITY_FAILURE');
    }
    return {...r,digest:envelope.digest,status:approval?'PLAN_APPROVED':'DRAFT',approval};
}
function list(root) {
    const dir = path.join(root,'tasks');
    if (!fs.existsSync(dir)) return [];
    return fs.readdirSync(dir).filter(x=>UUID.test(x)).sort().map(id=>read(root,id)).map(({id,projectId,title,baseCommit,status,createdAt,digest})=>({id,projectId,title,baseCommit,status,createdAt,digest}));
}
function approve(root,id,expectedDigest) {
    if (typeof expectedDigest !== 'string' || !HASH.test(expectedDigest)) throw Error('EXACT_TASK_DIGEST_REQUIRED');
    const task = read(root,id);
    if (task.digest !== expectedDigest) throw Error('TASK_DIGEST_MISMATCH');
    if (task.status !== 'DRAFT') throw Error('TASK_ALREADY_APPROVED');
    const project = projects.inspect(root,task.projectId);
    if (project.repositoryRoot !== task.repositoryRoot || project.head !== task.baseCommit) throw Error('PROJECT_BASE_CHANGED_CREATE_NEW_TASK');
    // Atomic exclusive creation prevents a second approval. Scope never authorizes execution.
    writeJson(path.join(taskDir(root,id),'approval.json'),{at:new Date().toISOString(),scope:'plan-only',source:'local-cli',digest:expectedDigest});
    return read(root,id);
}
module.exports = {create,read,list,approve,validateSpec};
