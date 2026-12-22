'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const {spawnSync} = require('node:child_process');
const {decideCI} = require('../src/ci-decision.cjs');
const {summarize} = require('../ci/report.cjs');
const now=1800000000000;
const pin={repo:'mametfloyd/integra-agent-bridge',repoId:1506872652,workflowId:463692864,
    pr:3,base:'a'.repeat(40),head:'b'.repeat(40),run:100,attempt:1};
const obs={...pin,headRepoId:pin.repoId,event:'pull_request',state:'open',baseRef:'main',
    observedAt:now,status:'completed',conclusion:'success',failureClass:null};
const infra={...obs,conclusion:'failure',failureClass:'infrastructure'};
function expect(r,decision){
    assert.equal(r.decision,decision);
    for(const k of ['retryAuthorized','dispatchAuthorized','mergeAuthorized'])assert.equal(r[k],false);
    assert.equal(r.production,'BLOCKED');
    assert.ok(Object.isFrozen(r));
}
test('CI separates pass, pending, test review and infrastructure retry',()=>{
    expect(decideCI(pin,obs,[],now),'SUCCESS');
    expect(decideCI(pin,{...obs,status:'queued',conclusion:null},[],now),'PENDING');
    expect(decideCI(pin,{...infra,failureClass:'test'},[],now),'REPAIR_REVIEW');
    const r=decideCI(pin,infra,[],now);
    expect(r,'RETRY_ELIGIBLE');
    assert.equal(r.proposal.nextAttempt,2);
    assert.ok(Object.isFrozen(r.proposal));
});
test('CI rejects stale, fork, foreign, inconsistent and malformed observations',()=>{
    for(const change of [{repoId:1},{headRepoId:0},{workflowId:99},{pr:99},{event:'push'},
        {baseRef:'trunk'},{base:pin.head},{head:pin.base},{state:'closed'},{attempt:2},{run:101},
        {observedAt:now+1},{observedAt:now-900001},{status:'queued'},{conclusion:'cancelled'},
        {conclusion:'failure'},{failureClass:'test'},{dispatchAuthorized:true}])
        expect(decideCI(pin,{...obs,...change},[],now),'BLOCKED');
    for(const change of [{repo:'other/x'},{repoId:111},{workflowId:1},{head:'0'.repeat(40)}])
        expect(decideCI({...pin,...change},{...obs,...change},[],now),'BLOCKED');
});
test('CI denies a second proposal across run IDs with a prior retry in history',()=>{
    const h={...pin,run:99,observedAt:now-2,retried:true};
    for(const events of [[h],[{...h,run:100}],[{...h,base:'c'.repeat(40)}],
        [{...h,retried:false,attempt:2}],null,undefined,Array(501).fill(h),[{}]])
        expect(decideCI(pin,infra,events,now),'BLOCKED');
    expect(decideCI({...pin,attempt:2},{...infra,attempt:2},[],now),'BLOCKED');
    expect(decideCI(pin,obs,[{...h,observedAt:now+1}],now+1),'BLOCKED');
    expect(decideCI(pin,infra,[{...h,head:'c'.repeat(40)}],now),'RETRY_ELIGIBLE');
});
test('PR step adapter never turns unknown failures into retries',()=>{
    const e={number:3,repository:{full_name:pin.repo,id:pin.repoId,private:true},
        pull_request:{number:3,merged:false,state:'open',base:{repo:{id:pin.repoId},ref:'main',sha:pin.base},
        head:{sha:pin.head,repo:{id:pin.repoId}}}};
    const env={GITHUB_JOB:'regression',GITHUB_WORKFLOW:'Bridge regression',GITHUB_EVENT_NAME:'pull_request',
        GITHUB_REPOSITORY:pin.repo,GITHUB_REPOSITORY_ID:String(pin.repoId),CI_PR:'3',CI_BASE:pin.base,
        CI_HEAD:pin.head,GITHUB_RUN_ID:'100',GITHUB_RUN_ATTEMPT:'1',CI_OUTCOME:'success'};
    expect(summarize(e,env,now),'SUCCESS');
    env.CI_OUTCOME='failure';
    expect(summarize(e,env,now),'BLOCKED');
    env.CI_FAILURE='test';
    expect(summarize(e,env,now),'REPAIR_REVIEW');
    e.pull_request.head.repo.id=1;
    expect(summarize(e,env,now),'BLOCKED');
});
test('CI CLI uses bounded JSON, rejects duplicate keys and never dispatches',t=>{
    const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'ci-'));
    t.after(()=>fs.rmSync(tmp,{recursive:true,force:true}));
    const files=[pin,{...infra,observedAt:Date.now()},[]].map((v,i)=>{
        const f=path.join(tmp,String(i));fs.writeFileSync(f,JSON.stringify(v));return f;
    });
    const run=()=>spawnSync(process.execPath,[path.resolve(__dirname,'../src/cli.cjs'),'github','ci-decision',...files],{encoding:'utf8'});
    const r=run();assert.equal(r.status,1);assert.equal(JSON.parse(r.stdout).decision,'RETRY_ELIGIBLE');
    fs.writeFileSync(files[0],'{"repo":1,"repo":2}');
    assert.match(run().stderr,/CI_JSON_INVALID/);
});
