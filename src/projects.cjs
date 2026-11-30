'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const ID = /^[a-z][a-z0-9-]{0,47}$/;

function checkId(id) {
    if (typeof id !== 'string' || !ID.test(id)) throw Error('INVALID_PROJECT_ID');
    return id;
}
function checkPath(p) {
    if (typeof p !== 'string' || !path.isAbsolute(p) || /[\x00-\x1f]/.test(p)) {
        throw Error('ABSOLUTE_LOCAL_REPOSITORY_PATH_REQUIRED');
    }
    if (process.platform === 'win32' && !/^[a-z]:[\\/]/i.test(p)) {
        throw Error('LOCAL_DRIVE_PATH_REQUIRED');
    }
    return p;
}
function comparable(p) {
    const normalized = path.normalize(p);
    return process.platform === 'win32' ? normalized.toLowerCase() : normalized;
}
function git(repo, args) {
    // Do not inherit GIT_DIR, GIT_WORK_TREE or other Git environment overrides.
    const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^GIT_/i.test(k)));
    env.GIT_TERMINAL_PROMPT = '0';
    return execFileSync('git', ['--no-optional-locks', '-C', repo, ...args], {
        env, encoding: 'utf8', timeout: 10000, windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 65536
    }).trimEnd();
}
function repositoryRoot(input) {
    checkPath(input);
    let canonical;
    try {
        canonical = fs.realpathSync.native(input);
        checkPath(canonical);
        if (!fs.statSync(canonical).isDirectory()) throw Error('not a directory');
    } catch { throw Error('REPOSITORY_DIRECTORY_UNAVAILABLE'); }
    let top;
    try { top = fs.realpathSync.native(git(canonical, ['rev-parse', '--show-toplevel'])); }
    catch { throw Error('NOT_A_GIT_WORKTREE_OR_GIT_UNAVAILABLE'); }
    if (comparable(top) !== comparable(canonical)) throw Error('REGISTER_GIT_ROOT_NOT_SUBDIRECTORY');
    return canonical;
}
function registryDir(root) { return path.join(root, 'projects'); }
function recordPath(root,id) { return path.join(registryDir(root), `project-${checkId(id)}.json`); }
function read(root,id) {
    const file = recordPath(root,id);
    const stat = fs.lstatSync(file, {throwIfNoEntry:false});
    if (!stat) throw Error('PROJECT_NOT_FOUND');
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 16384) throw Error('INVALID_PROJECT_RECORD');
    let record;
    try { record = JSON.parse(fs.readFileSync(file,'utf8')); } catch { throw Error('INVALID_PROJECT_RECORD'); }
    if (!record || record.id !== id || record.schemaVersion !== 1 || record.executionPolicy !== 'disabled' ||
        typeof record.createdAt !== 'string') throw Error('INVALID_PROJECT_RECORD');
    checkPath(record.repositoryRoot);
    return record;
}
function list(root) {
    const dir = registryDir(root);
    if (!fs.existsSync(dir)) return [];
    return fs.readdirSync(dir).sort().filter(n => /^project-[a-z][a-z0-9-]{0,47}\.json$/.test(n))
        .map(n => read(root,n.slice(8,-5)));
}
function register(root,id,input) {
    checkId(id);
    const canonical = repositoryRoot(input);
    const dir = registryDir(root);
    fs.mkdirSync(dir,{recursive:true});
    const lock = path.join(dir,'registry.lock');
    let fd;
    try { fd = fs.openSync(lock,'wx'); }
    catch (e) { if(e.code === 'EEXIST') throw Error('REGISTRY_LOCKED: inspect previous registration before manual recovery'); throw e; }
    try {
        if (fs.existsSync(recordPath(root,id))) throw Error('PROJECT_ID_ALREADY_REGISTERED');
        if (list(root).some(r => comparable(r.repositoryRoot) === comparable(canonical))) throw Error('REPOSITORY_ALREADY_REGISTERED');
        const record = {schemaVersion:1,id,repositoryRoot:canonical,executionPolicy:'disabled',createdAt:new Date().toISOString()};
        fs.writeFileSync(recordPath(root,id), JSON.stringify(record,null,2)+'\n',{flag:'wx',mode:0o600});
        return record;
    } finally { fs.closeSync(fd); fs.unlinkSync(lock); }
}
function inspect(root,id) {
    const record = read(root,id);
    const canonical = repositoryRoot(record.repositoryRoot);
    if (comparable(canonical) !== comparable(record.repositoryRoot)) throw Error('REPOSITORY_PATH_CHANGED');
    let head = null, branch = null;
    try { head = git(canonical,['rev-parse','--verify','HEAD']); } catch { /* new repository may have no commit */ }
    try { branch = git(canonical,['symbolic-ref','--quiet','--short','HEAD']); } catch { /* detached HEAD */ }
    return {...record,available:true,head,branch};
}
module.exports = {register,read,list,inspect};
