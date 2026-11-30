'use strict';
const {test}=require('node:test');const assert=require('node:assert/strict');const fs=require('node:fs');const os=require('node:os');const path=require('node:path');const {create,read,list,run}=require('../src/jobs.cjs');
function root(t){const p=fs.mkdtempSync(path.join(os.tmpdir(),'integra-test-'));t.after(()=>fs.rmSync(p,{recursive:true,force:true}));return p;}
test('creates persisted queued job and lists it',t=>{const r=root(t),j=create(r);assert.equal(j.status,'QUEUED');assert.equal(read(r,j.id).id,j.id);assert.equal(list(r).length,1);});
test('approval required before any runner invocation',async t=>{const r=root(t),j=create(r);let called=false;await assert.rejects(run(r,j.id,false,async()=>{called=true;return true;}),/EXPLICIT_APPROVAL/);assert.equal(called,false);assert.equal(read(r,j.id).status,'QUEUED');});
test('verified result persists lifecycle and cannot be replayed',async t=>{const r=root(t),j=create(r);const out=await run(r,j.id,true,async()=>true);assert.deepEqual(out.events.map(e=>e.type),['QUEUED','APPROVED','RUNNING','PASSED']);await assert.rejects(run(r,j.id,true,async()=>true),/JOB_NOT_QUEUED/);});
test('failed result is never reported as success',async t=>{const r=root(t),j=create(r);assert.equal((await run(r,j.id,true,async()=>false)).status,'FAILED');assert.equal(fs.existsSync(path.join(r,'worker.lock')),false);});
test('worker lock refuses concurrent or stale worker',async t=>{const r=root(t),j=create(r);fs.writeFileSync(path.join(r,'worker.lock'),'existing');await assert.rejects(run(r,j.id,true,async()=>true),/WORKER_LOCKED/);assert.equal(read(r,j.id).status,'QUEUED');});
test('invalid job ID rejected',t=>{assert.throws(()=>read(root(t),'../other'),/INVALID_JOB_ID/);});
