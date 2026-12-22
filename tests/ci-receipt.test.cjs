'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {execFile}=require('node:child_process');
const {reserve}=require('../src/ci-receipt.cjs');
const source='src/github-observation.cjs';
function fixture(t){
    const home=fs.mkdtempSync(path.join(os.tmpdir(),'integra-ci-'));
    t.after(()=>fs.rmSync(home,{force:true,recursive:true}));
    const dir=path.join(home,'.integra-ci-receipts-v1');
    const pin={repo:'mametfloyd/integra-agent-bridge',repoId:1506872652,workflowId:463692864,
        pr:4,head:'b'.repeat(40),base:'a'.repeat(40),run:101,attempt:1};
    const obs={...pin,headRepoId:pin.repoId,event:'pull_request',state:'open',baseRef:'main',
        observedAt:Date.now(),status:'completed',conclusion:'failure',failureClass:'test'};
    const infra={...obs,failureClass:'infrastructure'};
    return {home,dir,pin,obs,infra};
}
test('static request uses only validated fields and keeps all grants disabled',t=>{
    const {dir,pin,obs}=fixture(t);
    const r=reserve(dir,pin,obs,[],obs,source);
    assert.equal(r.status,'RESERVED');
    const saved=JSON.parse(fs.readFileSync(path.join(dir,r.ticket.key+'.json')));
    assert.deepEqual(saved,r.ticket);
    assert.deepEqual(saved.request.paths,[source]);
    assert.equal(saved.request.head_sha,pin.head);
    assert.equal(saved.request.base_sha,pin.base);
    assert.match(saved.request.request_id,/^[a-f0-9-]{36}$/);
    for(const key of ['retryAuthorized','mergeAuthorized','dispatchAuthorized'])assert.equal(saved[key],false);
    assert.equal(saved.production,'BLOCKED');
    const replay=reserve(dir,pin,obs,[],obs,source);
    assert.equal(replay.status,'ALREADY_RESERVED');
    assert.equal(replay.ticket,undefined);
});
test('bad source, untrusted fields, stale run and newer success stop before reserving',t=>{
    const {dir,pin,obs}=fixture(t);
    for(const x of [{run:102},{attempt:2},{head:'c'.repeat(40)},{base:'d'.repeat(40)},
        {state:'closed'},{failureClass:'infrastructure'},{observedAt:obs.observedAt-1},
        {conclusion:'success',failureClass:null},{logs:'not allowed'}])
        assert.throws(()=>reserve(dir,pin,obs,[],{...obs,...x},source),/STALE/);
    for(const s of ['../src/github-observation.cjs','-','src/cli.cjs','src/github-observation.cjs\n'])
        assert.throws(()=>reserve(dir,pin,obs,[],obs,s),/SCOPE/);
    assert.throws(()=>reserve(dir,pin,obs,[],obs,source,obs.observedAt+60001),/STALE/);
    assert.equal(fs.existsSync(dir),false);
});
test('retry budget spans runs and survives partial writes',t=>{
    const {pin,dir,infra}=fixture(t);
    const r=reserve(dir,pin,infra,[],infra,'-');
    assert.equal(r.ticket.nextAttempt,2);
    assert.equal(r.ticket.request,undefined);
    const file=path.join(dir,r.ticket.key+'.json');
    fs.writeFileSync(file,'{');
    const updated={run:103,base:'c'.repeat(40)};
    const newer={...infra,...updated};
    assert.equal(reserve(dir,{...pin,...updated},newer,[],newer,'-').status,'ALREADY_RESERVED');
    assert.equal(fs.readFileSync(file,'utf8'),'{');
    const second={...infra,attempt:2};
    assert.throws(()=>reserve(dir,{...pin,attempt:2},second,[],second,'-'),/NOT_ELIGIBLE/);
});
test('receipt store rejects linked directories',{skip:process.platform==='win32'},t=>{
    const {home,pin,dir,obs}=fixture(t);
    fs.symlinkSync(home,dir);
    assert.throws(()=>reserve(dir,pin,obs,[],obs,source),/STORE_UNAVAILABLE/);
});
test('concurrent independent CLI processes produce exactly one request',async t=>{
    const {home,dir,pin,obs}=fixture(t);
    const files=[pin,obs,[],obs].map((v,i)=>{
        const f=path.join(home,i+'.json');fs.writeFileSync(f,JSON.stringify(v));return f;
    });
    const args=[path.resolve(__dirname,'../src/cli.cjs'),'github','ci-reserve',...files,source];
    const env={...process.env,HOME:home,USERPROFILE:home};
    const run=()=>new Promise((resolve,reject)=>execFile(process.execPath,args,{env,timeout:15000},(err,stdout,stderr)=>{
        if(stderr||(err&&err.code!==1))return reject(err||Error(stderr));
        resolve(stdout);
    }));
    const reports=(await Promise.all(Array.from({length:5},run))).map(s=>JSON.parse(s));
    assert.equal(reports.filter(r=>r.ticket).length,1);
    assert.equal(reports.filter(r=>r.status==='ALREADY_RESERVED').length,4);
    assert.equal(fs.readdirSync(dir).length,1);
});
test('failed sync never publishes an incomplete ticket or erases a prior one',t=>{
    const {pin,dir,obs}=fixture(t);
    fs.mkdirSync(dir,{mode:0o700});
    const sync=fs.fsyncSync;
    try {
        fs.fsyncSync=()=>{throw Error('simulated disk failure')};
        assert.throws(()=>reserve(dir,pin,obs,[],obs,source),/STORE_UNAVAILABLE/);
    } finally {fs.fsyncSync=sync}
    assert.deepEqual(fs.readdirSync(dir),[]);
    assert.equal(reserve(dir,pin,obs,[],obs,source).status,'RESERVED');
});
