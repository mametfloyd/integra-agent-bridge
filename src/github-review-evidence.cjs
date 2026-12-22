'use strict';
// Operator-imported review consistency only. No authorization, state writes or network.
const crypto = require('node:crypto');
const observations = require('./github-observation.cjs');
const hash = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const digest = value => hash(JSON.stringify(value));
function fail(code){throw Error(code);}
function shape(value, keys){
    if(!value||typeof value!=='object'||Array.isArray(value))fail('REVIEW_EVIDENCE_SCHEMA_INVALID');
    const actual=Object.keys(value).sort(),expected=keys.split(' ').sort();
    if(actual.length!==expected.length||actual.some((k,i)=>k!==expected[i]))fail('REVIEW_EVIDENCE_SCHEMA_INVALID');
}
function text(value,max){
    if(typeof value!=='string'||!value||value!==value.trim()||value.length>max||/[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/.test(value))fail('REVIEW_EVIDENCE_TEXT_INVALID');
    return value;
}
function read(file){return observations.readSafeJson(file,'REVIEW_EVIDENCE');}
function criteria(value,changedPaths){
    shape(value,'schemaVersion allowedPaths acceptanceCriteria');
    if(value.schemaVersion!==1||!Array.isArray(value.allowedPaths)||value.allowedPaths.length<1||value.allowedPaths.length>100||!Array.isArray(value.acceptanceCriteria)||value.acceptanceCriteria.length<1||value.acceptanceCriteria.length>25)fail('REVIEW_EVIDENCE_SCHEMA_INVALID');
    const allowedPaths=value.allowedPaths.map(v=>text(v,512)).sort();
    if(new Set(allowedPaths).size!==allowedPaths.length||JSON.stringify(allowedPaths)!==JSON.stringify([...changedPaths].sort()))fail('REVIEW_EVIDENCE_SCOPE_MISMATCH');
    const acceptanceCriteria=value.acceptanceCriteria.map(v=>text(v,500));
    if(new Set(acceptanceCriteria).size!==acceptanceCriteria.length)fail('REVIEW_EVIDENCE_DUPLICATE_CRITERIA');
    return {allowedPaths,acceptanceCriteria};
}
function flags(){return {networkUsed:false,remoteVerified:false,observationAuthenticated:false,reviewAuthenticated:false,reviewAuthorized:false,dispatchAuthorized:false,executionPolicy:'disabled',productionGate:'BLOCKED'};}
function snapshot(root,id,observationFile,criteriaFile){
    const observation=observations.reconcileFile(root,id,observationFile);
    const input=read(criteriaFile);
    const scope=criteria(input.value,observation.changedPaths);
    const evidence={schemaVersion:1,scope:'github-review-evidence-only',observation,criteriaSha256:input.sha256,...scope};
    return {...flags(),status:'REVIEW_EVIDENCE_READY',evidence,reviewDigest:digest(evidence)};
}
function decision(value,snap){
    shape(value,'schemaVersion reviewDigest decision summary criteria');
    if(value.schemaVersion!==1||!['PASS_REPORTED','CHANGES_REQUESTED','INCONCLUSIVE'].includes(value.decision)||!Array.isArray(value.criteria)||value.criteria.length!==snap.evidence.acceptanceCriteria.length)fail('REVIEW_EVIDENCE_DECISION_INVALID');
    if(value.reviewDigest!==snap.reviewDigest)fail('REVIEW_EVIDENCE_DIGEST_MISMATCH');
    const results=value.criteria.map((r,i)=>{
        shape(r,'criterion status note');
        if(r.criterion!==snap.evidence.acceptanceCriteria[i]||!['PASS','PARTIAL','FAIL','NOT_TESTED'].includes(r.status))fail('REVIEW_EVIDENCE_CRITERION_MISMATCH');
        return {criterion:r.criterion,status:r.status,note:text(r.note,2000)};
    });
    const allPass=results.every(r=>r.status==='PASS');
    if((value.decision==='PASS_REPORTED')!==allPass)fail('REVIEW_EVIDENCE_DECISION_INCONSISTENT');
    if(value.decision==='CHANGES_REQUESTED'&&!results.some(r=>r.status==='FAIL'||r.status==='PARTIAL'))fail('REVIEW_EVIDENCE_DECISION_INCONSISTENT');
    return {decision:value.decision,summary:text(value.summary,2000),criteria:results};
}
function check(root,id,observationFile,criteriaFile,reviewFile){
    const snap=snapshot(root,id,observationFile,criteriaFile);
    const input=read(reviewFile);
    const report=decision(input.value,snap);
    const record={schemaVersion:1,scope:'github-review-evidence-only',reviewDigest:snap.reviewDigest,reviewInputSha256:input.sha256,report};
    return {...snap,status:'REVIEW_EVIDENCE_MATCHED',record,recordDigest:digest(record)};
}
module.exports={snapshot,check,readEvidenceInput:read};
