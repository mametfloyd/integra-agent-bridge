'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const {execFileSync} = require('node:child_process');
const projects = require('../src/projects.cjs');
const tasks = require('../src/tasks.cjs');
const spec = {title:'Create lab page',instructions:'Create a minimal HTML page.',allowedFiles:['index.html'],acceptanceCriteria:['Contains heading Lab']};
function fixture(t,commit=true) {
    const base = fs.mkdtempSync(path.join(os.tmpdir(),'integra-task-'));
    t.after(()=>fs.rmSync(base,{recursive:true,force:true}));
    const root = path.join(base,'state'); const repo = path.join(base,'repo');
    fs.mkdirSync(repo);
    const git = (...args)=>execFileSync('git',['-C',repo,...args],{stdio:'pipe',encoding:'utf8'}).trim();
    git('init'); git('config','user.name','Lab'); git('config','user.email','lab@example.invalid');
    if (commit) git('commit','--allow-empty','-m','baseline');
    projects.register(root,'lab',repo);
    const input = path.join(base,'spec.json'); fs.writeFileSync(input,JSON.stringify(spec));
    return {root,repo,input,git};
}
test('creates a persistent task bound to project HEAD without executing',t=>{
    const f=fixture(t); const task=tasks.create(f.root,'lab',f.input);
    assert.equal(task.baseCommit,f.git('rev-parse','HEAD')); assert.equal(task.status,'DRAFT'); assert.equal(task.executionPolicy,'disabled');
    assert.equal(tasks.list(f.root)[0].id,task.id); assert.deepEqual(tasks.read(f.root,task.id),task); assert.equal(f.git('status','--porcelain'),'');
});
test('rejects uncommitted project HEAD',t=>{const f=fixture(t,false); assert.throws(()=>tasks.create(f.root,'lab',f.input),/COMMITTED_HEAD/);});
test('validates task input and rejects unsafe or duplicate paths',()=>{
    for(const file of ['../a','a/../b','C:/x','a\\b','a:*','.git/config','.env.local','CON.txt','a.','x/*']) assert.throws(()=>tasks.validateSpec({...spec,allowedFiles:[file]}),/INVALID_ALLOWED_FILE/);
    assert.throws(()=>tasks.validateSpec({...spec,allowedFiles:['A.js','a.js']}),/DUPLICATE/);
    assert.throws(()=>tasks.validateSpec({...spec,command:'git push'}),/INVALID_TASK_SPEC_FIELDS/);
    assert.throws(()=>tasks.validateSpec({...spec,acceptanceCriteria:[]}),/INVALID_ACCEPTANCE/);
});
test('plan approval is explicit, digest-bound and non-executable',t=>{
    const f=fixture(t); const task=tasks.create(f.root,'lab',f.input);
    assert.throws(()=>tasks.approve(f.root,task.id),/EXACT_TASK_DIGEST/);
    assert.throws(()=>tasks.approve(f.root,task.id,'a'.repeat(64)),/DIGEST_MISMATCH/);
    const approved=tasks.approve(f.root,task.id,task.digest); assert.equal(approved.status,'PLAN_APPROVED'); assert.equal(approved.approval.scope,'plan-only'); assert.equal(approved.executionPolicy,'disabled');
    assert.throws(()=>tasks.approve(f.root,task.id,task.digest),/ALREADY_APPROVED/);
});
test('rejects stale base commit at approval',t=>{const f=fixture(t);const task=tasks.create(f.root,'lab',f.input);f.git('commit','--allow-empty','-m','new');assert.throws(()=>tasks.approve(f.root,task.id,task.digest),/BASE_CHANGED/);});
test('detects task mutation',t=>{const f=fixture(t);const task=tasks.create(f.root,'lab',f.input);const file=path.join(f.root,'tasks',task.id,'task.json');const data=JSON.parse(fs.readFileSync(file));data.record.instructions='changed';fs.writeFileSync(file,JSON.stringify(data));assert.throws(()=>tasks.read(f.root,task.id),/INTEGRITY_FAILURE/);});
test('detects mismatched approval digest',t=>{const f=fixture(t);const task=tasks.create(f.root,'lab',f.input);tasks.approve(f.root,task.id,task.digest);const file=path.join(f.root,'tasks',task.id,'approval.json');const data=JSON.parse(fs.readFileSync(file));data.digest='b'.repeat(64);fs.writeFileSync(file,JSON.stringify(data));assert.throws(()=>tasks.read(f.root,task.id),/APPROVAL_INTEGRITY_FAILURE/);});
test('rejects invalid task id and leaves empty registry readable',t=>{const f=fixture(t);assert.deepEqual(tasks.list(f.root),[]);assert.throws(()=>tasks.read(f.root,'../escape'),/INVALID_TASK_ID/);});
