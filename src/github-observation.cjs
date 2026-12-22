'use strict';
// Offline reconciliation of an operator-supplied observation. No credentials,
// connector client, authenticated attestation, execution approval or state write.
const fs = require('node:fs');
const crypto = require('node:crypto');
const github = require('./github-readonly.cjs');
const REPO = 'mametfloyd/lala-integra', REPO_ID = '1435381177';
const MAX_BYTES = 131072, MAX_AGE_MS = 24 * 60 * 60 * 1000;
const SHA = /^[a-f0-9]{40}$/;
function fail(code){throw Error(code);}
function shape(o,keys){
    if(!o||typeof o!=='object'||Array.isArray(o))fail('OBSERVATION_SCHEMA_INVALID');
    const expected=keys.split(' '),own=Object.keys(o);
    if(own.length!==expected.length||expected.some(k=>!Object.hasOwn(o,k)||!own.includes(k)))fail('OBSERVATION_SCHEMA_INVALID');
}
function sha(v){if(typeof v!=='string'||!SHA.test(v))fail('OBSERVATION_SHA_INVALID');}
function count(v,min,max){if(!Number.isSafeInteger(v)||v<min||v>max)fail('OBSERVATION_COUNT_INVALID');}
function ref(v){if(typeof v!=='string'||v.length>255||!v||v==='HEAD'||!/^[A-Za-z0-9_./-]+$/.test(v)||v.startsWith('-')||v.includes('..')||v.split('/').some(x=>!x||x.startsWith('.')||x.endsWith('.')||x.endsWith('.lock')))fail('OBSERVATION_REF_INVALID');}
function filePath(v){if(typeof v!=='string'||!v||v.length>512||/[\\\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/.test(v)||v.split('/').some(x=>!x||x==='.'||x==='..'))fail('OBSERVATION_PATH_INVALID');}
function timestamp(v,now){
    if(typeof v!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(v))fail('OBSERVATION_TIMESTAMP_INVALID');
    const ms=Date.parse(v);
    if(!Number.isFinite(ms)||new Date(ms).toISOString()!==v||!Number.isFinite(now))fail('OBSERVATION_TIMESTAMP_INVALID');
    if(ms>now)fail('OBSERVATION_FUTURE');
    if(now-ms>MAX_AGE_MS)fail('OBSERVATION_STALE');
}
function validate(o,now){
    shape(o,'schemaVersion source observedAt repository pullRequest comparison workflowRuns');
    if(o.schemaVersion!==1||o.source!=='operator-imported-github-connector')fail('OBSERVATION_SCHEMA_INVALID');
    timestamp(o.observedAt,now);
    shape(o.repository,'fullName id');
    if(o.repository.fullName!==REPO||o.repository.id!==REPO_ID)fail('OBSERVATION_REPOSITORY_MISMATCH');
    const p=o.pullRequest,c=o.comparison;
    shape(p,'number state merged draft baseRef headRef baseSha headSha headRepositoryId headRepository changedFiles');
    count(p.number,1,2147483647); count(p.changedFiles,1,100);
    if(!['open','closed'].includes(p.state)||typeof p.merged!=='boolean'||typeof p.draft!=='boolean'||(p.merged&&(p.state!=='closed'||p.draft)))fail('OBSERVATION_PR_STATE_INVALID');
    if(p.headRepositoryId!==REPO_ID||p.headRepository!==REPO)fail('OBSERVATION_REPOSITORY_MISMATCH');
    ref(p.baseRef);ref(p.headRef);sha(p.baseSha);sha(p.headSha);
    if(p.baseSha===p.headSha)fail('OBSERVATION_COMMIT_MISMATCH');
    shape(c,'repository baseSha headSha mergeBaseSha status aheadBy behindBy tooLarge files');
    sha(c.baseSha);sha(c.headSha);sha(c.mergeBaseSha);
    if(c.repository!==REPO)fail('OBSERVATION_REPOSITORY_MISMATCH');
    if(c.baseSha!==p.baseSha||c.headSha!==p.headSha||c.mergeBaseSha===c.headSha)fail('OBSERVATION_COMMIT_MISMATCH');
    count(c.aheadBy,1,2147483647);count(c.behindBy,0,2147483647);
    if((c.behindBy===0&&(c.status!=='ahead'||c.mergeBaseSha!==c.baseSha))||(c.behindBy>0&&(c.status!=='diverged'||c.mergeBaseSha===c.baseSha)))fail('OBSERVATION_COMPARE_STATUS_INVALID');
    if(c.tooLarge!==false&&c.tooLarge!==null)fail('OBSERVATION_COMPARE_INCOMPLETE');
    if(!Array.isArray(c.files)||c.files.length!==p.changedFiles)fail('OBSERVATION_COMPARE_INCOMPLETE');
    const paths=new Set();
    for(const f of c.files){
        shape(f,'path status previousPath');filePath(f.path);
        if(!['added','removed','modified','renamed','changed','copied'].includes(f.status))fail('OBSERVATION_FILE_STATUS_INVALID');
        if(paths.has(f.path))fail('OBSERVATION_DUPLICATE_PATH');
        paths.add(f.path);
        if(f.status==='renamed'||f.status==='copied'){
            filePath(f.previousPath);
            if(f.previousPath===f.path)fail('OBSERVATION_PATH_INVALID');
            // --no-renames shows both old and new names for a rename; copies leave old name unchanged.
            if(f.status==='renamed'){
                if(paths.has(f.previousPath))fail('OBSERVATION_DUPLICATE_PATH');
                paths.add(f.previousPath);
            }
        }else if(f.previousPath!==null)fail('OBSERVATION_PATH_INVALID');
    }
    if(paths.size>100)fail('OBSERVATION_COMPARE_INCOMPLETE');
    if(!Array.isArray(o.workflowRuns)||o.workflowRuns.length>100)fail('OBSERVATION_WORKFLOW_INVALID');
    const ids=new Set();
    for(const w of o.workflowRuns){
        shape(w,'id headSha event status conclusion');count(w.id,1,Number.MAX_SAFE_INTEGER);
        if(ids.has(w.id))fail('OBSERVATION_WORKFLOW_INVALID');ids.add(w.id);
        if(w.headSha!==null)sha(w.headSha);
        if(w.event!==null&&(typeof w.event!=='string'||!(/^[a-z_]{1,40}$/).test(w.event)))fail('OBSERVATION_WORKFLOW_INVALID');
        if(!['completed','queued','in_progress','requested','waiting','pending'].includes(w.status))fail('OBSERVATION_WORKFLOW_INVALID');
        if(w.conclusion!==null&&!['success','failure','neutral','cancelled','skipped','timed_out','action_required','stale','startup_failure'].includes(w.conclusion))fail('OBSERVATION_WORKFLOW_INVALID');
        if((w.status==='completed')!==(w.conclusion!==null))fail('OBSERVATION_WORKFLOW_INVALID');
    }
    return [...paths].sort();
}
function reconcile(root,id,o,now=Date.now()){
    const paths=validate(o,now),p=o.pullRequest,c=o.comparison;
    const local=github.comparison(root,id,p.baseSha,p.headSha,c.mergeBaseSha);
    if(local.aheadBy!==c.aheadBy||local.behindBy!==c.behindBy)fail('OBSERVATION_COMPARE_COUNT_MISMATCH');
    const localPaths=[...local.changedPaths].sort();
    if(JSON.stringify(paths)!==JSON.stringify(localPaths))fail('OBSERVATION_PATH_SET_MISMATCH');
    const correlated=o.workflowRuns.filter(w=>w.headSha===p.headSha&&w.event==='pull_request');
    const successful=correlated.filter(w=>w.status==='completed'&&w.conclusion==='success');
    return {...local,source:'local-git-plus-operator-import',status:'OBSERVATION_MATCHED',remoteVerified:false,
        observationAuthenticated:false,observedAt:o.observedAt,repositoryId:REPO_ID,
        pullRequest:{number:p.number,state:p.state,merged:p.merged,draft:p.draft,baseRef:p.baseRef,headRef:p.headRef,baseSha:p.baseSha,headSha:p.headSha},
        mergeBaseSha:c.mergeBaseSha,pathsMatched:true,workflowEvidence:{reported:o.workflowRuns.length,correlated:correlated.length,successfulCorrelated:successful.length,requiredChecksVerified:false},
        reviewAuthorized:false,dispatchAuthorized:false,productionGate:'BLOCKED'};
}
// Parse syntax first. Walk only complete string tokens and object delimiters.
// Decode each property name to catch aliases written with JSON escapes.
function uniqueJson(text){
    const value=JSON.parse(text),stack=[];
    for(const m of text.matchAll(/"(?:[^"\\]|\\.)*"|[{}]/g)){
        const token=m[0];
        if(token==='{'){stack.push(new Set());continue;}
        if(token==='}'){stack.pop();continue;}
        let i=m.index+token.length;
        while(i<text.length&&/\s/.test(text[i]))i++;
        if(text[i]!==':')continue;
        const name=JSON.parse(token),keys=stack.at(-1);
        if(keys.has(name))throw Error('DUPLICATE_KEY');
        keys.add(name);
    }
    return value;
}
function readSafeJson(file,prefix){
    const invalid=()=>fail(prefix+'_FILE_INVALID');
    const stat={bigint:true};
    const same=(a,b)=>a.dev===b.dev && a.ino===b.ino && a.ino!==0n &&
        a.size===b.size && a.mtimeNs===b.mtimeNs && a.ctimeNs===b.ctimeNs &&
        b.isFile() && b.nlink===1n;
    let bytes,fd;
    try{
        const before=fs.lstatSync(file,stat);
        if(!before.isFile()||before.nlink!==1n||before.size<1n||before.size>BigInt(MAX_BYTES))invalid();
        fd=fs.openSync(file,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0)|(fs.constants.O_NONBLOCK||0));
        if(!same(before,fs.fstatSync(fd,stat)))invalid();
        const buffer=Buffer.alloc(Number(before.size)+1);
        let total=0;
        while(total<buffer.length){
            const n=fs.readSync(fd,buffer,total,buffer.length-total,null);
            if(!n)break;
            total+=n;
        }
        if(total!==Number(before.size)||!same(before,fs.fstatSync(fd,stat))||!same(before,fs.lstatSync(file,stat)))invalid();
        bytes=buffer.subarray(0,total);
    }catch{invalid();}finally{if(fd!==undefined)fs.closeSync(fd);}
    try{
        const value=uniqueJson(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
        return {value,sha256:crypto.createHash('sha256').update(bytes).digest('hex')};
    }catch{fail(prefix+'_JSON_INVALID');}
}
function reconcileFile(root,id,file){
    const data=readSafeJson(file,'OBSERVATION');
    return {...reconcile(root,id,data.value),observationSha256:data.sha256};
}
module.exports={reconcile,reconcileFile,readSafeJson};
