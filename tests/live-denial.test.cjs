'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {spawnSync}=require('node:child_process');
const jobs=require('../src/jobs.cjs');
const implementation=require('../src/implementation.cjs');
const id='12345678-1234-4123-8123-123456789abc';
const root=path.resolve(__dirname,'..');
function deny(script,args){const p=spawnSync(process.execPath,[path.join(root,script),...args],{shell:false,timeout:5000,encoding:'utf8'});assert.equal(p.error,undefined);assert.equal(p.status,1);assert.equal(p.stdout,'');assert.equal(p.stderr.trim(),'LIVE_EXECUTION_DISABLED');}
test('legacy dummy CLI refuses approved call before reading job state',()=>deny('src/cli.cjs',['run',id,'--approve-dummy-write']));
test('legacy implementation CLI refuses approved call before reading task state',()=>deny('src/cli.cjs',['task','implement',id,'a'.repeat(64),'--approve-lab-implementation']));
test('direct historical diagnostic refuses approved call',()=>deny('diagnostics/phase0-headless-v3.cjs',['--approve-dummy-write']));
test('direct default implementation and exported live runner cannot create state',async t=>{const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'integra-denial-'));t.after(()=>fs.rmSync(tmp,{recursive:true,force:true}));const missing=path.join(tmp,'missing');await assert.rejects(implementation.run(missing,id,'a'.repeat(64),true),/LIVE_EXECUTION_DISABLED/);await assert.rejects(jobs.run(missing,id,true,jobs.liveRunner),/LIVE_EXECUTION_DISABLED/);await assert.rejects(jobs.liveRunner(missing),/LIVE_EXECUTION_DISABLED/);assert.equal(fs.existsSync(missing),false);});
