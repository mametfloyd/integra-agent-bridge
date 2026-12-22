'use strict';
// One local publisher per PR/head and action. No network or execution.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {decideCI} = require('./ci-decision.cjs');
const {readSafeJson} = require('./github-observation.cjs');
const scope = new Set(['src/github-observation.cjs','src/github-review-evidence.cjs',
    'src/github-approval-lab.cjs','src/github-dispatch-draft.cjs']);
const safety = Object.freeze({retryAuthorized:false,dispatchAuthorized:false,
    mergeAuthorized:false,production:'BLOCKED'});
const hash = value => crypto.createHash('sha256').update(value).digest('hex');
function fail(code) { throw Error('CI_RECEIPT_'+code); }

const legacyInstructions = 'Static review only. CI reported a test failure. Review the supplied diff for a possible cause and propose a minimal fix and regression test as text. If evidence is insufficient, say so. Do not execute code or change files.';
const instructions = 'Static diff only. No tools, edits or execution. Return only one JSON object with string keys cause, fix, test, uncertainty. Focus on schema risks. Max 200 characters per value. No secrets.';
const previousInstructions = 'Static review only. A test failure was reported for this revision, possibly in a historical replay. Review the supplied file including schema validation, propose a minimal fix and a regression test as text. State uncertainty. Do not execute code or change files.';
function prepare(pin, obs, history, latest, source, now, requestId=crypto.randomUUID()) {
    const first = decideCI(pin,obs,history,now);
    const current = decideCI(pin,latest,history,now);
    if (!['REPAIR_REVIEW','RETRY_ELIGIBLE'].includes(first.decision)) fail('NOT_ELIGIBLE');
    if (current.decision !== first.decision || latest.observedAt < obs.observedAt ||
        now-latest.observedAt > 60000 || latest.conclusion !== obs.conclusion) fail('STALE');
    const review = current.decision === 'REPAIR_REVIEW';
    if (review ? !scope.has(source) : source !== '-') fail('SCOPE');
    const kind = review ? 'STATIC_REVIEW' : 'INFRA_RETRY';
    const key = hash([pin.repoId,pin.workflowId,pin.pr,pin.head,kind].join(':'));
    const ticket = {
        schema:1,key,kind,repo:pin.repo,repoId:pin.repoId,workflowId:pin.workflowId,
        pr:pin.pr,base:pin.base,head:pin.head,run:pin.run,attempt:pin.attempt,
        observedAt:latest.observedAt,...safety
    };
    if (!review) return {...ticket,nextAttempt:2};
    return {...ticket,request:{
        request_id:requestId,project:'integra-agent-bridge',
        base_sha:pin.base,head_sha:pin.head,paths:[source],
        instructions
    }};
}

function syncDirectory(dir) {
    if (process.platform === 'win32') return;
    const fd = fs.openSync(dir,'r');
    try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

function reserve(dir, pin, obs, history, latest, source, now=Date.now()) {
    const ticket = prepare(pin,obs,history,latest,source,now);
    if (!publish(dir,ticket.key+'.json',ticket))
        return {status:'ALREADY_RESERVED',key:ticket.key,...safety};
    return {status:'RESERVED',ticket,...safety};
}

function checkDir(dir) {
    const st = fs.lstatSync(dir);
    if (!st.isDirectory() || path.relative(path.resolve(dir),fs.realpathSync(dir)) !== '' ||
        (process.platform !== 'win32' && (st.uid !== process.getuid() || (st.mode & 0o077)))) fail('DIRECTORY');
}

function publish(dir, name, value) {
    const file = path.join(dir,name);
    try {
        try { fs.mkdirSync(dir,{mode:0o700}); syncDirectory(path.dirname(dir)); }
        catch (e) { if (e.code !== 'EEXIST') throw e; }
        checkDir(dir);
        // Publish a complete inode once. Never rename over a prior reservation.
        const tmp = path.join(dir,crypto.randomUUID()+'.tmp');
        const fd = fs.openSync(tmp,'wx',0o600);
        try {
            try { fs.writeFileSync(fd,JSON.stringify(value)+'\n'); fs.fsyncSync(fd); }
            finally { fs.closeSync(fd); }
            try { fs.linkSync(tmp,file); }
            catch (e) {
                if (e.code !== 'EEXIST') throw e;
                return false;
            }
        } finally { fs.unlinkSync(tmp); }
        syncDirectory(dir);
        return true;
    } catch { fail('STORE_UNAVAILABLE'); }
}

function fromFiles(dir, files, source) {
    const input=files.map(f=>readSafeJson(f,'CI').value);
    return reserve(dir,...input,source);
}
// Local correlation only. This does not authenticate a caller or a JSON file.
const uuid = v => typeof v === 'string' && /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(v);
const digest = v => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v);
const equal = require('node:util').isDeepStrictEqual;

function ticketAt(dir,key) {
    if (!digest(key)) fail('KEY');
    checkDir(dir);
    const t=readSafeJson(path.join(dir,key+'.json'),'CI_TICKET').value;
    if (!t || t.key!==key || !uuid(t.request?.request_id)) fail('TICKET');
    const {repo,repoId,workflowId,pr,base,head,run,attempt,observedAt}=t;
    const pin={repo,repoId,workflowId,pr,base,head,run,attempt};
    const obs={...pin,headRepoId:repoId,event:'pull_request',state:'open',
        baseRef:'main',observedAt,status:'completed',conclusion:'failure',failureClass:'test'};
    const expected=prepare(pin,obs,[],obs,t.request.paths?.[0],observedAt,t.request.request_id);
    if ([legacyInstructions,previousInstructions].includes(t.request.instructions))
        expected.request.instructions=t.request.instructions;
    if (!equal(t,expected)) fail('TICKET');
    return t;
}

function bindFields(t,job) {
    const r=t.request;
    if (!job || !uuid(job.id) || job.requestId!==r.request_id || job.project!==r.project ||
        job.base_sha!==t.base || job.head_sha!==t.head || !equal(job.paths,r.paths) ||
        !digest(job.packetSha256) || !digest(job.fingerprint) ||
        job.execution!=='antigravity-cli' || job.scope!=='provided_git_blobs_only' ||
        job.testsExecuted!==false) fail('JOB_MISMATCH');
    return {schema:1,key:t.key,ticketDigest:hash(JSON.stringify(t)),requestId:r.request_id,
        jobId:job.id,packetSha256:job.packetSha256,fingerprint:job.fingerprint,...safety};
}

function record(dir,key,action,job) {
    const t=ticketAt(dir,key);
    const binding=bindFields(t,job);
    const link=key+'.job.json';
    function save(name,data) {
        if (publish(dir,name,data)) return false;
        if (!equal(readSafeJson(path.join(dir,name),'CI_RECORD').value,data)) fail('CONFLICT');
        return true;
    }
    if (action==='ci-bind') {
        if (!['queued','running','succeeded'].includes(job.status)) fail('JOB_STATE');
        const reused=save(link,binding);
        return {status:'JOB_BOUND',reused,...binding};
    }
    if (action!=='ci-record') fail('ACTION');
    if (!equal(readSafeJson(path.join(dir,link),'CI_JOB').value,binding)) fail('JOB_CONFLICT');
    const summary=reviewSummary(binding,job);
    const reused=save(key+'.review.json',summary);
    return {...summary,reused};
}

function reviewSummary(binding,job) {
    const x=job.executionSummary;
    if (job.status!=='succeeded' || job.cliExitCode!==0 || job.diagnosticsPresent!==false ||
        !x || x.schemaVersion!==1 || x.initEvents!==1 || x.resultEvents!==1 ||
        x.toolActivityObserved!==false || x.toolStepEvents!==0 ||
        !equal(x.permissionModes,['strict']) || x.alwaysProceedObserved!==false ||
        typeof job.result!=='string' || !job.result.trim() || Buffer.byteLength(job.result)>98304)
        fail('REVIEW_POLICY');
    return {...binding,status:'STATIC_REVIEW_RECORDED',testsExecuted:false,
        reviewSha256:hash(job.result),reviewBytes:Buffer.byteLength(job.result)};
}

function recordFile(dir,key,action,file) {
    try { return record(dir,key,action,readSafeJson(file,'CI_MCP').value); }
    catch (err) {
        if (/^CI_[A-Z_]+$/.test(err.message)) throw err;
        fail('UNAVAILABLE');
    }
}
// Recovery is advisory. A missing acknowledgment never means the job was not sent.
function existing(file) {
    try { fs.lstatSync(file); }
    catch (e) { if (e.code==='ENOENT') return undefined; throw e; }
    return readSafeJson(file,'CI_LEDGER').value;
}

function recover(dir,key,base,head,file) {
    return inspectSnapshot(dir,key,base,head,file==='-' ? null : ()=>readSafeJson(file,'CI_MCP').value);
}

function inspectSnapshot(dir,key,base,head,readJob) {
    const stop = action => ({action,...safety});
    try {
        const t=ticketAt(dir,key);
        if (t.base!==base || t.head!==head) return stop('REVISION_CHANGED');
        const binding=existing(path.join(dir,key+'.job.json'));
        const review=existing(path.join(dir,key+'.review.json'));
        if (binding===undefined)
            return stop(review===undefined?'MANUAL_RECONCILE':'CONFLICT');
        if (!binding || !uuid(binding.jobId) || !digest(binding.packetSha256) ||
            !digest(binding.fingerprint)) return stop('CONFLICT');
        const expected={schema:1,key,ticketDigest:hash(JSON.stringify(t)),
            requestId:t.request.request_id,jobId:binding.jobId,
            packetSha256:binding.packetSha256,fingerprint:binding.fingerprint,...safety};
        if (!equal(binding,expected)) return stop('CONFLICT');
        if (review!==undefined && (!review || !digest(review.reviewSha256) ||
            !Number.isSafeInteger(review.reviewBytes) || review.reviewBytes<1 ||
            review.reviewBytes>98304 || !equal(review,{...expected,
                status:'STATIC_REVIEW_RECORDED',testsExecuted:false,
                reviewSha256:review.reviewSha256,reviewBytes:review.reviewBytes})))
            return stop('CONFLICT');
        const advise = action => ({...stop(action),jobId:binding.jobId,requestId:binding.requestId});
        if (!readJob) return advise('GET_STATUS');
        const job=readJob();
        if (!equal(bindFields(t,job),binding)) return stop('CONFLICT');
        if (job.status!=='succeeded') {
            if (review!==undefined || Object.hasOwn(job,'result')) return stop('CONFLICT');
            if (['queued','running'].includes(job.status)) return advise('POLL');
            if (job.status==='cancelled') return advise('STOP_CANCELLED');
            return stop('MANUAL_RECONCILE');
        }
        if (!Object.hasOwn(job,'result')) return advise('GET_RESULT');
        const summary=reviewSummary(binding,job);
        if (review===undefined) return advise('RECORD_RESULT');
        if (!equal(summary,review)) return stop('CONFLICT');
        return {...advise('VERIFIED'),reviewSha256:summary.reviewSha256,testsExecuted:false};
    } catch { return stop('CONFLICT'); }
}
// Only a trusted local producer may publish snapshots. Never invoke a provider here.
async function collect(dir,key,base,head,file,wait=require('node:timers/promises').setTimeout) {
    if (!file || file==='-') return {action:'CONFLICT',checks:0,...safety};
    return collectFrom(dir,key,base,head,()=>existing(file),wait);
}

// The trusted adapter supplies data only. No job ID is accepted from the caller.
async function collectFrom(dir,key,base,head,read,wait=require('node:timers/promises').setTimeout) {
    const limit=30;
    let checks=0;
    const stop=action=>({action,checks,...safety});
    try {
        let pinned;
        for (checks=1;checks<=limit;checks++) {
            const bound=recover(dir,key,base,head,'-');
            if (bound.action!=='GET_STATUS') return {...bound,checks};
            pinned ??= bound;
            if (!equal(pinned,bound)) return stop('CONFLICT');
            const job=await read(bound.jobId, snapshot=>
                inspectSnapshot(dir,key,base,head,()=>snapshot).action);
            if (job!==undefined) {
                const inspect=()=>inspectSnapshot(dir,key,base,head,()=>job);
                let state=inspect();
                if (state.action==='RECORD_RESULT') {
                    // Use the validated object even if the producer replaces the file.
                    record(dir,key,'ci-record',job);
                    state=inspect();
                    if (state.action!=='VERIFIED') return stop('CONFLICT');
                }
                if (!['POLL','GET_RESULT'].includes(state.action)) return {...state,checks};
            }
            if (checks===limit) return stop('WAIT_EXHAUSTED');
            await wait(2000);
        }
    } catch { return stop('CONFLICT'); }
}
// Index only full numbered headings. Never infer absence of other findings.
function findingIndex(text,source){
    const lines=text.split(/\r?\n/);
    const at=lines.indexOf('### Findings');
    if(at<0||!scope.has(source)) return {};
    const index=[];
    for(const line of lines.slice(at+1)){
        if(line.startsWith('#')) break;
        if(!/^\d+\./.test(line)) continue;
        if(line.length>400||index.length>=8) return {};
        const m=/^(\d+)\. \*\*`(src\/[a-z-]+\.cjs):([1-9]\d{0,5}(?:-[1-9]\d{0,5})?)`((?:, `[1-9]\d{0,5}(?:-[1-9]\d{0,5})?`){0,5}) — (Critical|High|Medium|Low|Info) — .+\*\*$/.exec(line);
        if(!m||m[1]!==String(index.length+1)||m[2]!==source) return {};
        const ranges=[m[3],...m[4].split(', ').slice(1).map(v=>v.slice(1,-1))];
        if(ranges.some(v=>{const [a,b=a]=v.split('-');return Number(a)>Number(b)})) return {};
        index.push({severity:m[5],ranges});
    }
    return index.length?{source,untrustedIndex:index}:{};
}
// Explicit opt-in only. Never print model text during polling or recording.
function brief(dir,key,base,head,file){
    const stop=action=>({action,...safety,testsExecuted:false});
    try {
        const job=readSafeJson(file,'CI_MCP').value;
        const state=inspectSnapshot(dir,key,base,head,()=>job);
        if(state.action!=='VERIFIED') return stop('NOT_VERIFIED');
        const bytes=Buffer.byteLength(job.result);
        const metadata={...state,reviewBytes:bytes};
        const fallback={...metadata,action:'MANUAL_REVIEW',...findingIndex(job.result,job.paths[0])};
        if(bytes>4096) return fallback;
        let fields;
        try { fields=JSON.parse(job.result); } catch { return fallback; }
        const keys=['cause','fix','test','uncertainty'];
        if(!fields||typeof fields!=='object'||Array.isArray(fields)||
            !equal(Object.keys(fields).sort(),keys)) return fallback;
        const untrustedReview={};
        for(const key of keys){
            const value=fields[key];
            if(typeof value!=='string'||!value.trim()||value.length>200||
                /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(value)) return fallback;
            untrustedReview[key]=value;
        }
        return {...metadata,action:'BRIEF',untrustedReview};
    } catch { return stop('NOT_VERIFIED'); }
}
// Build data only. A trusted reviewer must inspect and separately pin the package.
function preparePair(ack,job){
    if(!ack||!job||!uuid(ack.id)||!uuid(ack.requestId)||
        !['queued','running','succeeded'].includes(ack.status)||
        ack.project!=='integra-agent-bridge'||ack.execution!=='antigravity-cli'||
        ack.scope!=='provided_git_blobs_only'||ack.testsExecuted!==false||
        !digest(ack.packetSha256)||!digest(ack.fingerprint)||
        ![ack.base_sha,ack.head_sha].every(s=>typeof s==='string'&&/^[0-9a-f]{40}$/.test(s))||
        !Array.isArray(ack.paths)||ack.paths.length!==1||!scope.has(ack.paths[0]))fail('PAIR_SOURCE');
    const source={};
    for(const k of ['id','requestId','project','base_sha','head_sha','paths','packetSha256',
        'fingerprint','execution','scope','testsExecuted']){
        if(!equal(ack[k],job[k]))fail('PAIR_BINDING');
        source[k]=ack[k];
    }
    const {reviewSha256}=reviewSummary({},job);
    const lines=job.result.replace(/\r\n/g,'\n').split('\n');
    const files={};
    let name=null,body=[];
    for(const line of lines){
        if(!/^\s*(?:```|~~~)/.test(line)){
            if(name)body.push(line);
            continue;
        }
        if(name&&line==='```'){
            const text=body.join('\n')+'\n';
            if(!text.trim()||Buffer.byteLength(text)>16384||/[\0\r\p{Cf}\p{Cs}]/u.test(text))
                fail('PAIR_TEXT');
            files[name]={text,bytes:Buffer.byteLength(text),sha256:hash(text)};
            name=null;
            body=[];
        }else{
            if(name||!['```html','```css'].includes(line))fail('PAIR_FENCE');
            name=line==='```html'?'index.html':'styles.css';
            if(Object.hasOwn(files,name))fail('PAIR_DUPLICATE');
        }
    }
    if(name||Object.keys(files).length!==2)fail('PAIR_INCOMPLETE');
    return {schema:1,source,reviewSha256,files,...safety};
}
function saveRepair(dir,name,value){
    if(!/^[a-f0-9]{64}-[12]-(request|ack|outcome)[.]json$/.test(name))fail('REPAIR_KEY');
    return publish(dir,name,value);
}
module.exports={saveRepair,preparePair,reserve,fromFiles,recordFile,recover,collect,collectFrom,brief};
