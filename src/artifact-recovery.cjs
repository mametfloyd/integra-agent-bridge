'use strict';
const {isDeepStrictEqual:equal}=require('node:util');
const names=['index.html','styles.css'];
function verdict(status,lockPresent,files=[]){
    return {status,lockPresent,files,readOnly:true,workerDeathProven:false,
        action:lockPresent===true?'CHECK_WORKER':
            status==='REPORTED_MATCH'?'INDEPENDENT_REVIEW':'MANUAL_INSPECTION',
        retryAuthorized:false,dispatchAuthorized:false,cleanupAuthorized:false,
        executionPolicy:'disabled',production:'BLOCKED'};
}
function exact(obj,keys){
    return !!obj&&equal(Object.keys(obj).sort(),keys.split(' ').sort());
}
function timestamp(s){
    return typeof s==='string'&&Number.isFinite(Date.parse(s))&&new Date(s).toISOString()===s;
}
function validPair(pair){
    return Array.isArray(pair)&&pair.length===2&&names.every((name,i)=>{
        const x=pair[i];
        return exact(x,'name bytes sha256')&&x.name===name&&Number.isSafeInteger(x.bytes)&&x.bytes>0&&x.bytes<=262144&&
            typeof x.sha256==='string'&&/^[a-f0-9]{64}$/.test(x.sha256);
    });
}
// Caller supplies metadata in fixed HTML/CSS order. No file contents or paths returned.
function assess({identity,approval,manifest,report,observed,lockPresent}){
    const stop=()=>verdict('CONFLICT',lockPresent);
    const any=observed.some(Boolean);
    if(approval===undefined){
        if(manifest!==undefined||report!==undefined||any)return stop();
        return verdict('NO_APPROVAL_RECORD',lockPresent);
    }
    if(!exact(approval,'taskId digest scope source stage at')||approval.taskId!==identity.taskId||approval.digest!==identity.digest||
       approval.source!=='local-cli'||approval.scope!=='static-lab-stage-only'||
       typeof approval.stage!=='string'||!approval.stage||!timestamp(approval.at))return stop();
    if(report!==undefined){
        if(!exact(report,'taskId digest baseCommit startedAt finishedAt status reason publication stage worktree integrityPassed artifacts validation browserTest executionPolicy')||
            !timestamp(report.finishedAt)||!Object.keys(identity).every(k=>report[k]===identity[k])||
            report.stage!==approval.stage||report.startedAt!==approval.at||
            report.executionPolicy!=='disabled'||report.validation!=='static-smoke-only'||
            report.browserTest!=='NOT_RUN'||!['FAILED','REVIEW_REQUIRED'].includes(report.status))return stop();
    }
    if(manifest===undefined){
        if(report?.status==='FAILED'&&!any)return verdict('FAILED_REPORT',lockPresent);
        if(report!==undefined||any)return verdict('UNVERIFIED_OUTPUT',lockPresent);
        return verdict('NO_COPY_RECORD',lockPresent);
    }
    if(!validPair(manifest?.artifacts)||!equal(manifest,{
        schema:1,...identity,startedAt:approval.at,artifacts:manifest.artifacts
    }))return stop();
    const files=manifest.artifacts.map((expected,i)=>{
        const actual=observed[i];
        if(!actual)return 'MISSING';
        if(actual.bytes<expected.bytes)return 'SHORT';
        return equal(actual,expected)?'MATCH':'DIFFERENT';
    });
    const result=status=>verdict(status,lockPresent,files);
    if(report!==undefined){
        if(!equal(report.artifacts,manifest.artifacts))return stop();
        if(report.status==='FAILED')return result('FAILED_REPORT');
        if(report.publication!=='VERIFIED'||report.integrityPassed!==true||report.reason!=='')return stop();
        return result(files.every(x=>x==='MATCH')?'REPORTED_MATCH':'REPORT_MISMATCH');
    }
    if(!any)return result('NO_OUTPUT');
    if(files.includes('DIFFERENT'))return result('DIVERGENT');
    return result(files.every(x=>x==='MATCH')?'COMPLETE_UNREPORTED':'PARTIAL_COPY');
}
module.exports={assess,verdict};
