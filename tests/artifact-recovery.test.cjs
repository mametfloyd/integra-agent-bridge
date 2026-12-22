'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const {assess}=require('../src/artifact-recovery.cjs');
function fixture(){
    const identity={taskId:'task',digest:'a'.repeat(64),worktree:'private',baseCommit:'b'.repeat(40)};
    const approval={taskId:identity.taskId,digest:identity.digest,at:'2026-12-22T22:00:00.000Z',
        stage:'private-stage',scope:'static-lab-stage-only',source:'local-cli'};
    const artifacts=['index.html','styles.css'].map((name,i)=>({name,bytes:20,sha256:String(i).repeat(64)}));
    const manifest={schema:1,...identity,startedAt:approval.at,artifacts};
    const report={...identity,startedAt:approval.at,finishedAt:approval.at,artifacts:structuredClone(artifacts),
        status:'REVIEW_REQUIRED',integrityPassed:true,reason:'',stage:approval.stage,publication:'VERIFIED',
        executionPolicy:'disabled',validation:'static-smoke-only',browserTest:'NOT_RUN'};
    return {identity,approval,manifest,report,observed:structuredClone(artifacts),lockPresent:false};
}
function verify(input,status){
    const before=structuredClone(input);
    const result=assess(input);
    assert.equal(result.status,status);
    assert.deepEqual(input,before);
    assert.equal(result.readOnly,true);
    for(const name of ['workerDeathProven','retryAuthorized','cleanupAuthorized','dispatchAuthorized'])
        assert.equal(result[name],false);
    assert.equal(result.production,'BLOCKED');
    assert.equal(JSON.stringify(result).includes('private'),false);
    return result;
}
test('recovery distinguishes incomplete work from a completed but unreported copy',()=>{
    const f=fixture();
    delete f.report;
    verify(f,'COMPLETE_UNREPORTED');
    f.observed[1].sha256='9'.repeat(64);
    verify(f,'DIVERGENT');
    f.observed[1]=null;
    verify(f,'PARTIAL_COPY');
    f.observed[0]=null;
    verify(f,'NO_OUTPUT');
    delete f.manifest;
    verify(f,'NO_COPY_RECORD');
    delete f.approval;
    verify(f,'NO_APPROVAL_RECORD');
});
test('recovery never claims a worker is dead or permits an automatic retry',()=>{
    const f=fixture();
    assert.equal(verify(f,'REPORTED_MATCH').action,'INDEPENDENT_REVIEW');
    f.lockPresent=true;
    assert.equal(verify(f,'REPORTED_MATCH').action,'CHECK_WORKER');
    f.observed[0]=null;
    verify(f,'REPORT_MISMATCH');
    f.report.status='FAILED';
    f.report.publication='CLEANUP_REQUIRED';
    verify(f,'FAILED_REPORT');
});
test('recovery rejects substituted records and invalid digests',()=>{
    for(const change of [x=>x.manifest.taskId='other',x=>x.approval.retryAuthorized=true,
        x=>x.manifest.artifacts[1].sha256='invalid',x=>x.report.executionPolicy='enabled',
        x=>x.report.artifacts.reverse(),x=>x.manifest.artifacts[0].name='../x',
        x=>x.approval.at='2026-02-30T00:00:00.000Z',x=>x.report.dispatchAuthorized=true]){
        const f=fixture();
        change(f);
        verify(f,'CONFLICT');
    }
});
