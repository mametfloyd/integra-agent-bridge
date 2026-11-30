'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const os=require('node:os');
const {execFileSync}=require('node:child_process');
const projects=require('../src/projects.cjs');
const tasks=require('../src/tasks.cjs');
const workspaces=require('../src/workspaces.cjs');
function fixture(t,{approve=true,nonempty=false,id='lab'}={}) {
    const base=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'integra-worktree-')));
    t.after(()=>fs.rmSync(base,{recursive:true,force:true}));
    const root=path.join(base,'state'),repo=path.join(base,'registry-test-project');
    fs.mkdirSync(repo);
    const git=(...args)=>execFileSync('git',['-C',repo,...args],{encoding:'utf8',stdio:'pipe'}).trim();
    git('init');git('config','user.name','Lab');git('config','user.email','lab@example.invalid');
    if(nonempty){fs.writeFileSync(path.join(repo,'existing.txt'),'base');git('add','existing.txt');}
    git('commit','--allow-empty','-m','baseline');
    projects.register(root,id,repo);
    const spec=path.join(base,'spec.json');fs.writeFileSync(spec,JSON.stringify({title:'Build lab page',instructions:'Create page.',allowedFiles:['index.html','assets/styles.css'],acceptanceCriteria:['Local page']}));
    const task=tasks.create(root,id,spec);if(approve)tasks.approve(root,task.id,task.digest);
    const prepare=()=>workspaces.prepare(root,task.id,task.digest,repo);
    const inspect=()=>workspaces.inspect(root,task.id,repo);
    return {base,root,repo,git,task,prepare,inspect};
}
test('prepare creates detached lab worktree at approved base without changing main files',t=>{
    const f=fixture(t);const w=f.prepare();assert.equal(w.status,'WORKTREE_PREPARED');assert.equal(w.executionPolicy,'disabled');assert.equal(w.baseCommit,f.task.baseCommit);assert.deepEqual(w.changedFiles,[]);assert.deepEqual(fs.readdirSync(f.repo),['.git']);assert.equal(f.git('rev-parse','HEAD'),f.task.baseCommit);assert.equal(f.git('status','--porcelain'),'');assert.equal(f.inspect().scopeCheckPassed,true);
});
test('requires plan approval and matching digest',t=>{
    const f=fixture(t,{approve:false});assert.throws(f.prepare,/PLAN_APPROVAL_REQUIRED/);tasks.approve(f.root,f.task.id,f.task.digest);assert.throws(()=>workspaces.prepare(f.root,f.task.id,'a'.repeat(64),f.repo),/TASK_DIGEST_MISMATCH/);assert.equal(fs.existsSync(path.join(f.base,'task-worktrees')),false);
});
test('refuses other project ids or lab roots',t=>{
    const f=fixture(t,{id:'other'});assert.throws(f.prepare,/PHASE3B_LAB_ONLY/);
    const g=fixture(t);assert.throws(()=>workspaces.prepare(g.root,g.task.id,g.task.digest,path.join(g.base,'other')),/PHASE3B_LAB_ONLY/);
});
test('refuses changed HEAD and dirty or nonempty source',t=>{
    const f=fixture(t);f.git('commit','--allow-empty','-m','new');assert.throws(f.prepare,/PROJECT_BASE_CHANGED/);
    const g=fixture(t);fs.writeFileSync(path.join(g.repo,'untracked.txt'),'x');assert.throws(g.prepare,/LAB_SOURCE_NOT_CLEAN/);
    const h=fixture(t,{nonempty:true});assert.throws(h.prepare,/EMPTY_BASELINE_ONLY/);
});
test('refuses replay and retains failed preparation lock',t=>{
    const f=fixture(t);f.prepare();assert.throws(f.prepare,/WORKTREE_ALREADY_EXISTS/);
    const g=fixture(t);const lock=path.join(g.root,'tasks',g.task.id,'prepare.lock');fs.writeFileSync(lock,'existing');assert.throws(g.prepare,/EEXIST/);assert.throws(g.inspect,/WORKTREE_PREPARATION_LOCKED/);assert.equal(fs.readFileSync(lock,'utf8'),'existing');
});
test('inspects allowed files and flags extra files and directories',t=>{
    const f=fixture(t);const w=f.prepare();fs.writeFileSync(path.join(w.worktree,'index.html'),'page');fs.mkdirSync(path.join(w.worktree,'assets'));fs.writeFileSync(path.join(w.worktree,'assets','styles.css'),'css');let report=f.inspect();assert.equal(report.scopeCheckPassed,true);assert.deepEqual(report.changedFiles,['assets/styles.css','index.html']);fs.writeFileSync(path.join(w.worktree,'unexpected.txt'),'extra');fs.mkdirSync(path.join(w.worktree,'extra'));report=f.inspect();assert.equal(report.scopeCheckPassed,false);assert.deepEqual(report.disallowedPaths,['extra/','unexpected.txt']);assert.deepEqual(fs.readdirSync(f.repo),['.git']);
});
test('flags hard-linked approved file and staged changes',t=>{
    const f=fixture(t);const w=f.prepare();const external=path.join(f.base,'outside.txt');fs.writeFileSync(external,'sentinel');fs.linkSync(external,path.join(w.worktree,'index.html'));let report=f.inspect();assert.equal(report.scopeCheckPassed,false);assert.deepEqual(report.unsafePaths,['index.html']);fs.unlinkSync(path.join(w.worktree,'index.html'));fs.writeFileSync(path.join(w.worktree,'index.html'),'page');execFileSync('git',['-C',w.worktree,'add','index.html'],{stdio:'pipe'});report=f.inspect();assert.equal(report.scopeCheckPassed,false);assert.deepEqual(report.stagedFiles,['index.html']);assert.equal(fs.readFileSync(external,'utf8'),'sentinel');
});
test('refuses tampered workspace record',t=>{
    const f=fixture(t);f.prepare();const record=path.join(f.root,'tasks',f.task.id,'workspace.json');const r=JSON.parse(fs.readFileSync(record));r.worktree=f.repo;fs.writeFileSync(record,JSON.stringify(r));assert.throws(f.inspect,/WORKTREE_RECORD_MISMATCH/);
});
test('refuses directory links without traversing target',t=>{
    const f=fixture(t);const w=f.prepare();const external=path.join(f.base,'outside');fs.mkdirSync(external);fs.writeFileSync(path.join(external,'styles.css'),'sentinel');fs.symlinkSync(external,path.join(w.worktree,'assets'),process.platform==='win32'?'junction':'dir');const r=f.inspect();assert.equal(r.scopeCheckPassed,false);assert.deepEqual(r.unsafePaths,['assets']);assert.deepEqual(r.changedFiles,['assets']);assert.equal(fs.readFileSync(path.join(external,'styles.css'),'utf8'),'sentinel');
});
