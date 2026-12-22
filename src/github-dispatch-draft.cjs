'use strict';
// Planning artifact only. No runner, permission, transport, or state mutation.
const crypto = require('node:crypto');
const evidence = require('./github-review-evidence.cjs');
const HASH = /^[a-f0-9]{64}$/;
const digest = v => crypto.createHash('sha256').update(JSON.stringify(v)).digest('hex');
function fail(code){throw Error(code);}
function validateProposal(p,c){
    const keys='focusCriteria intent recordDigest reviewDigest reviewPaths schemaVersion target';
    if(!p||typeof p!=='object'||Array.isArray(p))fail('DISPATCH_DRAFT_SCHEMA_INVALID');
    const expected=keys.split(' '),own=Object.keys(p);
    if(own.length!==expected.length||expected.some(k=>!Object.hasOwn(p,k)||!own.includes(k)))fail('DISPATCH_DRAFT_SCHEMA_INVALID');
    if(p.schemaVersion!==1||p.target!=='antigravity'||p.intent!=='review-follow-up')fail('DISPATCH_DRAFT_PROFILE_NOT_ALLOWED');
    for(const k of ['reviewDigest','recordDigest'])if(typeof p[k]!=='string'||!HASH.test(p[k])||p[k]!==c[k])fail('DISPATCH_DRAFT_DIGEST_MISMATCH');
    const paths=c.evidence.allowedPaths;
    if(!Array.isArray(p.reviewPaths)||p.reviewPaths.length!==paths.length||p.reviewPaths.some(x=>typeof x!=='string')||JSON.stringify([...p.reviewPaths].sort())!==JSON.stringify(paths))fail('DISPATCH_DRAFT_SCOPE_MISMATCH');
    const focus=c.record.report.criteria.filter(x=>x.status!=='PASS').map(({criterion,status})=>({criterion,status}));
    if(!focus.length)fail('DISPATCH_DRAFT_NO_OPEN_CRITERIA');
    if(!Array.isArray(p.focusCriteria)||p.focusCriteria.length!==focus.length||p.focusCriteria.some((x,i)=>x!==focus[i].criterion))fail('DISPATCH_DRAFT_FOCUS_MISMATCH');
    return {reviewPaths:[...paths],focus};
}
function draft(root,id,observationFile,criteriaFile,reviewFile,proposalFile){
    const checked=evidence.check(root,id,observationFile,criteriaFile,reviewFile);
    const input=evidence.readEvidenceInput(proposalFile);
    const scope=validateProposal(input.value,checked);
    const o=checked.evidence.observation;
    const envelope={schemaVersion:1,scope:'github-dispatch-planning-only',target:'antigravity',intent:'review-follow-up',
        projectId:o.projectId,repository:o.repository,repositoryId:o.repositoryId,pullRequest:o.pullRequest,
        mergeBaseSha:o.mergeBaseSha,observedAt:o.observedAt,observationSha256:o.observationSha256,
        criteriaSha256:checked.evidence.criteriaSha256,reviewDigest:checked.reviewDigest,recordDigest:checked.recordDigest,
        proposalSha256:input.sha256,reviewDecision:checked.record.report.decision,...scope};
    return {status:'DISPATCH_DRAFT_READY',networkUsed:false,remoteVerified:false,observationAuthenticated:false,
        reviewAuthenticated:false,reviewAuthorized:false,approvalAuthenticated:false,dispatchAuthorized:false,
        executionPolicy:'disabled',productionGate:'BLOCKED',planningOnly:true,agentInvoked:false,
        envelope,envelopeDigest:digest(envelope)};
}
module.exports={draft};
