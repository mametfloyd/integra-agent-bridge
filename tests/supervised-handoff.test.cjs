'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { createHandoff } = require('../src/supervised-handoff.cjs');
const { SAFETY_POLICY_DEFAULTS } = require('../src/multifile-delegation.cjs');
const { sha256 } = require('../src/service-recovery.cjs');

const project = 'integra-agent-bridge';
function fixture(t) {
    const top = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'rc25-')));
    const root = path.join(top,'state'), worktree = path.join(top,'worktree');
    for (const d of [root,worktree,path.join(worktree,'src')]) fs.mkdirSync(d);
    t.after(()=>fs.rmSync(top,{recursive:true,force:true}));
    let clock = Date.now();
    const get = () => createHandoff(root,{authorizedProjects:[project],now:()=>clock});
    const id = randomUUID();
    const input = {spec:{schemaVersion:1,requestId:id,project,baseCommit:'a'.repeat(40),
        approvedSourcePaths:['src/a.cjs'],approvedOutputPaths:['src/a.cjs','src/b.cjs','src/c.cjs'],
        objective:'Make three fixture changes',acceptanceCriteria:['Three harmless proposals'],
        limits:{maxFiles:3,maxFileBytes:4096,maxTotalBytes:12288,maxAttempts:1,maxDurationMs:900000},
        deadline:new Date(clock+600000).toISOString(),safetyPolicy:{...SAFETY_POLICY_DEFAULTS}},
        sources:{'src/a.cjs':'module.exports = 1;\n'}};
    const h = get(), task = path.join(root,'tasks',id), inbox = path.join(task,'inbox');
    const write = (name,contents)=>fs.writeFileSync(path.join(worktree,'src',name),contents);
    const stage = () => {
        write('a.cjs','module.exports = 2;\n'); write('b.cjs','module.exports = 3;\n'); write('c.cjs','module.exports = 4;\n');
        return get().stageResult(id,worktree);
    };
    const modifyResult = fn => {
        const f = path.join(inbox,'result.json'), m=path.join(inbox,'complete.json');
        const e = JSON.parse(fs.readFileSync(f,'utf8')); fn(e);
        const b=Buffer.from(JSON.stringify(e));fs.writeFileSync(f,b);
        const marker=JSON.parse(fs.readFileSync(m,'utf8'));marker.resultSha256=sha256(b);
        fs.writeFileSync(m,JSON.stringify(marker));
    };
    return {top,root,worktree,h,get,input,id,task,inbox,stage,write,modifyResult,expire:()=>clock+=700000};
}
test('three-file supervised handoff survives restart and auto-collects once', async t=>{
    const f=fixture(t);
    const p=f.h.prepare(f.input);
    assert.equal(p.status,'AWAITING_RESULT');
    assert.equal(f.get().prepare(f.input).reused,true);
    const watching=f.get().watch(f.id,{pollMs:250,timeoutMs:2000});
    assert.equal(f.stage().status,'RESULT_STAGED');
    const a=await watching;
    assert.equal(a.status,'AUDIT_REQUIRED');
    assert.equal(a.changedPaths.length,3);
    assert.equal(a.modelInvocationsByBridge,0);
    assert.equal(a.tokenUsage,'UNKNOWN');
    assert.equal(a.production,'BLOCKED');
    assert.equal(a.realInvocationEnabled,false);
    assert.equal(a.generatedCodeExecuted,false);
    assert.deepEqual(f.get().collect(f.id),a);
    assert.deepEqual(f.get().cancel(f.id),a);
    assert.throws(()=>f.stage(),/TASK_CLOSED/);
    console.log(JSON.stringify({milestone:'RC25',status:'SUPERVISED_DEMO_PASS',files:3,taskStatus:a.status,production:a.production,realInvocationEnabled:false,modelInvocationsByBridge:0,syntheticOnly:true}));
});
test('conflicting reuse of a request ID is rejected',t=>{
    const f=fixture(t);f.h.prepare(f.input);f.input.spec.objective='different';
    assert.throws(()=>f.h.prepare(f.input),/DUPLICATE_REQUEST_ID_CONFLICT/);
});
test('project, attempts, source path and secret checks occur before reservation',t=>{
    const f=fixture(t);
    for (const change of [
        x=>x.spec.project='other-project',x=>x.spec.limits.maxAttempts=2,
        x=>x.sources['src/unapproved.cjs']='content',
        x=>x.sources['src/a.cjs']="const apiKey='syntheticValue123456789';",
        x=>x.spec.approvedOutputPaths=['.env']
    ]) {
        const a=structuredClone(f.input);change(a);
        assert.throws(()=>f.h.prepare(a));assert.equal(fs.existsSync(f.task),false);
    }
});
test('partial packet reservation and orphan lock fail closed',t=>{
    const f=fixture(t);fs.mkdirSync(f.task);
    assert.throws(()=>f.h.prepare(f.input),/RECONCILE_REQUIRED/);
    fs.rmdirSync(f.task);f.h.prepare(f.input);fs.mkdirSync(path.join(f.task,'operation.lock'));
    assert.throws(()=>f.h.collect(f.id),/RECONCILE_REQUIRED/);
});
test('incomplete result without marker is never accepted',t=>{
    const f=fixture(t);f.h.prepare(f.input);
    fs.writeFileSync(path.join(f.inbox,'result.json'),'{');
    assert.equal(f.h.collect(f.id).status,'AWAITING_RESULT');
});
test('marker without result closes rejected',t=>{
    const f=fixture(t);f.h.prepare(f.input);fs.writeFileSync(path.join(f.inbox,'complete.json'),'{}');
    assert.equal(f.h.collect(f.id).status,'REJECTED');
});
test('digest tamper closes rejected and replay remains rejected',t=>{
    const f=fixture(t);f.h.prepare(f.input);f.stage();
    fs.appendFileSync(path.join(f.inbox,'result.json'),' ');
    assert.equal(f.h.collect(f.id).status,'REJECTED');assert.equal(f.h.collect(f.id).status,'REJECTED');
});
for(const [name,change] of [
    ['nonce mismatch',e=>e.nonce='b'.repeat(64)],
    ['wrong job',e=>e.result.jobId='wrong'],
    ['wrong source',e=>e.result.sourceDigest='b'.repeat(64)],
    ['bad baseline',e=>e.result.files[0].originalSha256='b'.repeat(64)],
    ['unapproved output',e=>e.result.files[0].path='src/other.cjs'],
    ['forged hash',e=>e.result.files[0].sha256='b'.repeat(64)],
    ['secret metadata',e=>e.result.summary="const apiKey='syntheticValue123456789';"],
    ['extra test claim',e=>e.result.testsExecuted=true]
])test(name,t=>{
    const f=fixture(t);f.h.prepare(f.input);f.stage();f.modifyResult(change);
    assert.equal(f.h.collect(f.id).status,'REJECTED');
    assert.equal(fs.existsSync(path.join(f.root,'drafts',f.id)),false);
});
test('cancellation and expiry block late result',t=>{
    const f=fixture(t);f.h.prepare(f.input);f.stage();assert.equal(f.h.cancel(f.id).status,'CANCELLED');
    assert.equal(f.h.collect(f.id).status,'CANCELLED');
    f.input.spec.requestId=randomUUID();f.h.prepare(f.input);f.expire();
    assert.equal(f.h.collect(f.input.spec.requestId).status,'EXPIRED');
});
test('unexpected inbox entries or hardlinks rejected',t=>{
    const f=fixture(t);f.h.prepare(f.input);f.stage();fs.writeFileSync(path.join(f.inbox,'extra'),'no');
    assert.equal(f.h.collect(f.id).status,'REJECTED');
    f.input.spec.requestId=randomUUID();const id=f.input.spec.requestId;f.h.prepare(f.input);f.h.stageResult(id,f.worktree);
    fs.linkSync(path.join(f.root,'tasks',id,'inbox','result.json'),path.join(f.top,'hardlink'));
    assert.equal(f.h.collect(id).status,'REJECTED');
});
test('worktree deletion and linked directory fail closed',t=>{
    const f=fixture(t);f.h.prepare(f.input);
    assert.throws(()=>f.h.stageResult(f.id,f.worktree),/MISSING_FILE/);
    fs.rmdirSync(path.join(f.worktree,'src'));
    const outside=path.join(f.top,'outside');fs.mkdirSync(outside);fs.writeFileSync(path.join(outside,'a.cjs'),'x');
    fs.symlinkSync(outside,path.join(f.worktree,'src'),process.platform==='win32'?'junction':'dir');
    assert.throws(()=>f.h.stageResult(f.id,f.worktree),/UNSAFE_PATH/);
});
test('modified draft fails independent verification on retrieval',t=>{
    const f=fixture(t);f.h.prepare(f.input);f.stage();assert.equal(f.h.collect(f.id).status,'AUDIT_REQUIRED');
    fs.appendFileSync(path.join(f.root,'drafts',f.id,'draft.patch'),'tamper');
    assert.throws(()=>f.get().collect(f.id),/ARTIFACT_PATCH_TAMPERED/);
});
test('state storage inside a checkout is refused',t=>{
    const f=fixture(t);fs.mkdirSync(path.join(f.top,'.git'));
    assert.throws(()=>f.get(),/STORAGE_INSIDE_FORBIDDEN_ROOT/);
});
test('operator template prepares a pinned one-attempt packet without a model call',t=>{
    const f=fixture(t);
    const {createInput,instructions}=require('../ci/Integra-RC25-Operator.cjs');
    const {project,baseCommit,objective,acceptanceCriteria,approvedOutputPaths}=f.input.spec;
    const input=createInput({project,baseCommit,objective,acceptanceCriteria,approvedOutputPaths,sources:f.input.sources},Date.parse(f.input.spec.deadline)-600000);
    const p=f.h.prepare(input);
    assert.equal(p.status,'AWAITING_RESULT');
    assert.equal(input.spec.limits.maxAttempts,1);
    assert.ok(instructions(f.root,input).includes(input.spec.baseCommit));
    assert.ok(instructions(f.root,input).includes(input.spec.requestId));
});
