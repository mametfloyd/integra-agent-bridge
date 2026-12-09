'use strict';
// Operator-imported review consistency only. No authorization, state writes or network.
const fs = require('node:fs');
const crypto = require('node:crypto');
const observations = require('./github-observation.cjs');
const MAX_BYTES = 131072;
const hash = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const digest = value => hash(JSON.stringify(value));
function fail(code){throw Error(code);}
function shape(value, keys){
    if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).sort().join(',')!==keys.split(' ').sort().join(','))fail('REVIEW_EVIDENCE_SCHEMA_INVALID');
}
function text(value,max){
    if(typeof value!=='string'||!value||value!==value.trim()||value.length>max||/[\x00-\x1f\x7f]/.test(value))fail('REVIEW_EVIDENCE_TEXT_INVALID');
    return value;
}
function read(file){
    let fd,bytes;
    try{
        const before=fs.lstatSync(file);
        if(!before.isFile()||before.isSymbolicLink()||before.nlink!==1||before.size<1||before.size>MAX_BYTES)fail('REVIEW_EVIDENCE_FILE_INVALID');
        fd=fs.openSync(file,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0)|(fs.constants.O_NONBLOCK||0));
        const s=fs.fstatSync(fd);
        if(!s.isFile()||s.nlink!==1||s.dev!==before.dev||s.ino!==before.ino||s.size!==before.size)fail('REVIEW_EVIDENCE_FILE_INVALID');
        const buffer=Buffer.alloc(MAX_BYTES+1);let total=0;
        while(total<buffer.length){const n=fs.readSync(fd,buffer,total,buffer.length-total,null);if(!n)break;total+=n;}
        const after=fs.fstatSync(fd);
        if(total!==s.size||after.size!==s.size||after.mtimeMs!==s.mtimeMs||after.ctimeMs!==s.ctimeMs)fail('REVIEW_EVIDENCE_FILE_INVALID');
        bytes=buffer.subarray(0,total);
    }catch{fail('REVIEW_EVIDENCE_FILE_INVALID');}finally{if(fd!==undefined)fs.closeSync(fd);}
    let value;
    try{value=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));}catch{fail('REVIEW_EVIDENCE_JSON_INVALID');}
    return {value,sha256:hash(bytes)};
}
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
