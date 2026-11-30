'use strict';
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const {execFileSync} = require('node:child_process');
const tasks = require('./tasks.cjs');
const projects = require('./projects.cjs');
const SHA = /^[0-9a-f]{64}$/;
function same(a,b) {
    return process.platform === 'win32' ? path.normalize(a).toLowerCase() === path.normalize(b).toLowerCase() : path.normalize(a) === path.normalize(b);
}
function plainDirectory(p) {
    const s = fs.lstatSync(p);
    if (!s.isDirectory() || s.isSymbolicLink() || !same(fs.realpathSync.native(p),p)) throw Error('UNSAFE_DIRECTORY');
    return p;
}
function regularFile(p) {
    const s = fs.lstatSync(p);
    if (!s.isFile() || s.isSymbolicLink() || s.nlink !== 1 || !same(fs.realpathSync.native(p),p)) throw Error('UNSAFE_FILE');
    return s;
}
function git(repo, args, hookDir) {
    const env = Object.fromEntries(Object.entries(process.env).filter(([k])=>!/^GIT_/i.test(k)));
    Object.assign(env,{GIT_TERMINAL_PROMPT:'0',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:path.join(path.dirname(hookDir),'empty-gitconfig')});
    return execFileSync('git',['--no-optional-locks','-c','core.fsmonitor=false','-c',`core.hooksPath=${hookDir}`,'-C',repo,...args],{env,encoding:'utf8',timeout:30000,maxBuffer:1024*1024,windowsHide:true,stdio:['ignore','pipe','pipe']});
}
function state(root,id,labRoot) {
    const task = tasks.read(root,id);
    if (task.status !== 'PLAN_APPROVED') throw Error('PLAN_APPROVAL_REQUIRED');
    if (task.projectId !== 'lab' || !same(task.repositoryRoot,labRoot)) throw Error('PHASE3B_LAB_ONLY');
    plainDirectory(labRoot);
    const project = projects.inspect(root,'lab');
    if (!same(project.repositoryRoot,labRoot) || project.head !== task.baseCommit) throw Error('PROJECT_BASE_CHANGED_CREATE_NEW_TASK');
    const taskDir = plainDirectory(path.join(root,'tasks',id));
    const base = plainDirectory(path.dirname(labRoot));
    const parent = path.join(base,'task-worktrees');
    const worktree = path.join(parent,id);
    return {task,taskDir,base,parent,worktree,repo:labRoot,hookDir:path.join(taskDir,'empty-hooks'),record:path.join(taskDir,'workspace.json'),lock:path.join(taskDir,'prepare.lock')};
}
function defaultLab() { return path.join(os.homedir(),'IntegraSecurityLab','registry-test-project'); }
function present(p) { return !!fs.lstatSync(p,{throwIfNoEntry:false}); }
function cleanSource(s) {
    plainDirectory(s.hookDir);
    if (fs.readdirSync(s.hookDir).length) throw Error('HOOK_DIRECTORY_NOT_EMPTY');
    if (regularFile(path.join(s.taskDir,'empty-gitconfig')).size!==0) throw Error('GIT_CONFIG_NOT_EMPTY');
    if (git(s.repo,['rev-parse','--verify','HEAD'],s.hookDir).trim()!==s.task.baseCommit) throw Error('PROJECT_BASE_CHANGED_CREATE_NEW_TASK');
    if (git(s.repo,['status','--porcelain=v1','-z','--untracked-files=all','--ignored=matching'],s.hookDir)!=='') throw Error('LAB_SOURCE_NOT_CLEAN');
    // Only the disposable empty baseline used in Phase 3A is eligible. No checkout of project code yet.
    if (git(s.repo,['ls-tree','-r','-z',s.task.baseCommit],s.hookDir)!=='') throw Error('PHASE3B_EMPTY_BASELINE_ONLY');
}
function prepare(root,id,expectedDigest,labRoot=defaultLab()) {
    if (typeof expectedDigest!=='string'||!SHA.test(expectedDigest)) throw Error('EXACT_TASK_DIGEST_REQUIRED');
    const s=state(root,id,labRoot);
    if (s.task.digest!==expectedDigest) throw Error('TASK_DIGEST_MISMATCH');
    if (present(s.record)||present(s.worktree)) throw Error('WORKTREE_ALREADY_EXISTS');
    const fd=fs.openSync(s.lock,'wx');
    fs.closeSync(fd);
    // Keep the lock on failure; investigate partial worktree registration manually.
    if (!present(s.hookDir)) fs.mkdirSync(s.hookDir);
    const config=path.join(s.taskDir,'empty-gitconfig');
    if (!present(config)) fs.writeFileSync(config,'',{flag:'wx',mode:0o600});
    cleanSource(s);
    if (!present(s.parent)) fs.mkdirSync(s.parent);
    plainDirectory(s.parent);
    if (present(s.worktree)) throw Error('WORKTREE_ALREADY_EXISTS');
    git(s.repo,['worktree','add','--detach',s.worktree,s.task.baseCommit],s.hookDir);
    plainDirectory(s.worktree);
    const record={schemaVersion:1,taskId:id,digest:expectedDigest,baseCommit:s.task.baseCommit,worktree:s.worktree,createdAt:new Date().toISOString(),scope:'lab-worktree-only',source:'local-cli'};
    fs.writeFileSync(s.record,JSON.stringify(record,null,2)+'\n',{flag:'wx',mode:0o600});
    fs.unlinkSync(s.lock);
    return inspect(root,id,labRoot);
}
function inspect(root,id,labRoot=defaultLab()) {
    const s=state(root,id,labRoot);
    if (present(s.lock)) throw Error('WORKTREE_PREPARATION_LOCKED');
    const stat=regularFile(s.record);
    if (stat.size>16384) throw Error('INVALID_WORKTREE_RECORD');
    const r=JSON.parse(fs.readFileSync(s.record,'utf8'));
    if (r.schemaVersion!==1||r.taskId!==id||r.digest!==s.task.digest||r.baseCommit!==s.task.baseCommit||r.worktree!==s.worktree||r.scope!=='lab-worktree-only'||r.source!=='local-cli') throw Error('WORKTREE_RECORD_MISMATCH');
    cleanSource(s);
    plainDirectory(s.parent); plainDirectory(s.worktree);
    regularFile(path.join(s.worktree,'.git'));
    const g=(args)=>git(s.worktree,args,s.hookDir);
    const common=(repo)=>fs.realpathSync.native(git(repo,['rev-parse','--path-format=absolute','--git-common-dir'],s.hookDir).trim());
    if (!same(common(s.worktree),common(s.repo))||!same(fs.realpathSync.native(g(['rev-parse','--show-toplevel']).trim()),s.worktree)||g(['rev-parse','--verify','HEAD']).trim()!==s.task.baseCommit||g(['rev-parse','--abbrev-ref','HEAD']).trim()!=='HEAD') throw Error('WORKTREE_IDENTITY_MISMATCH');
    const changed=[];
    const disallowed=[];
    const unsafe=[];
    // Baseline is empty. Enumerate all actual files including ignored files without following symlinks.
    let count=0;
    function walk(dir,rel='') {
        for (const entry of fs.readdirSync(dir,{withFileTypes:true})) {
            if (!rel && entry.name==='.git') continue;
            if (++count>1000) throw Error('WORKTREE_ENTRY_LIMIT');
            const name=rel?`${rel}/${entry.name}`:entry.name;
            const file=path.join(dir,entry.name);
            if (entry.isDirectory()&&!entry.isSymbolicLink()) {
                try { plainDirectory(file); } catch { unsafe.push(name); continue; }
                // Only directory prefixes of approved files are expected, even if empty.
                if (!s.task.allowedFiles.some(x=>x.startsWith(name+'/'))) disallowed.push(name+'/');
                walk(file,name);
            } else {
                changed.push(name);
                if (!s.task.allowedFiles.includes(name)) disallowed.push(name);
                try { regularFile(file); } catch { unsafe.push(name); }
            }
        }
    }
    walk(s.worktree);
    // No staged changes are expected in this phase, including staged-but-removed files.
    const staged=g(['diff','--cached','--no-ext-diff','--no-textconv','--name-only','-z','HEAD','--']).split('\0').filter(Boolean);
    for (const name of staged) if (!s.task.allowedFiles.includes(name)) disallowed.push(name);
    const valid=disallowed.length===0&&unsafe.length===0&&staged.length===0;
    return {...r,status:valid?'WORKTREE_PREPARED':'WORKTREE_CHECK_FAILED',executionPolicy:'disabled',changedFiles:changed.sort(),disallowedPaths:[...new Set(disallowed)].sort(),unsafePaths:unsafe.sort(),stagedFiles:staged.sort(),scopeCheckPassed:valid};
}
module.exports={prepare,inspect};
