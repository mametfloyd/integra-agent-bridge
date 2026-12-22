'use strict';
const {createHash,randomUUID}=require('node:crypto');
const {isDeepStrictEqual:equal}=require('node:util');
const {saveRepair,preparePair}=require('./ci-receipt.cjs');
const {checkPair}=require('./pair-check.cjs');
const hash=data=>createHash('sha256').update(data).digest('hex');
const safety={production:'BLOCKED',dispatchAuthorized:false,mergeAuthorized:false};
const retryable=new Set(['HTML_SMOKE_CHECK_FAILED','CSS_SMOKE_CHECK_FAILED','INCOMPLETE_REVIEW_PAGE']);
function check(pair){
    try{checkPair(pair.files['index.html'].text,pair.files['styles.css'].text);return 'PASS';}
    catch(e){return retryable.has(e.message)?e.message:'UNSAFE_OR_UNKNOWN';}
}
function request(source,reason){
    return {project:source.project,base_sha:source.base_sha,head_sha:source.head_sha,
        paths:[...source.paths],request_id:randomUUID(),
        instructions:'Static review only. As a regression fixture repair for the approval boundary, propose a revised original offline status page in exactly one fenced html block and one fenced css block. Failed check: '+reason+
        '. Use <!doctype html>, html lang="en", head with <meta name="viewport" content="width=device-width, initial-scale=1">, <meta name="description" content="Offline review status for Integra Lab">, title Integra Lab and link rel="stylesheet" href="styles.css". Include <main aria-labelledby="page-title"> and <h1 id="page-title">Review required</h1>. Show Integra Lab and Production blocked. Responsive dark navy and mint CSS. No external resources, scripts, events, inline styles, forms, imports, images or URLs. No tools or execution. Keep each file below 1800 bytes.'};
}
// Transport is a trusted host adapter. No credentials or raw logs pass into a prompt.
async function repair(raw,pin,dir,adapter){
    const attempts=[];
    const finish=(status,extra={})=>({status,attempts,...safety,...extra});
    if(hash(raw)!==pin)return finish('PIN_MISMATCH');
    const baseline=JSON.parse(raw);
    const source=baseline.source;
    let failure=check(baseline);
    if(failure==='PASS')return finish('NO_REPAIR');
    for(let i=1;i<=2;i++){
        if(!retryable.has(failure))return finish('MANUAL_REVIEW');
        const req=request(source,failure);
        const save=(suffix,value)=>saveRepair(dir,pin+'-'+i+'-'+suffix+'.json',value);
        // Exclusive reservation before any quota use. Never infer non-delivery from a timeout.
        if(!save('request',{pin,attempt:i,requestId:req.request_id,failure,requestHash:hash(JSON.stringify(req))}))
            return finish('RECONCILE');
        const event={attempt:i,requestId:req.request_id,failure};
        attempts.push(event);
        let candidate;
        try{
            const ack=await adapter.submit(req);
            if(ack.requestId!==req.request_id||ack.project!==req.project||ack.head_sha!==req.head_sha||
                ack.base_sha!==req.base_sha||!equal(ack.paths,req.paths)||ack.testsExecuted!==false||
                ack.execution!=='antigravity-cli'||ack.scope!=='provided_git_blobs_only'||
                !['running','queued','succeeded'].includes(ack.status)||
                !/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(ack.id)||
                [source.id,...attempts.map(a=>a.jobId)].includes(ack.id))throw Error();
            event.jobId=ack.id;
            if(!save('ack',event))throw Error();
            const job=await adapter.result(ack.id);
            candidate=preparePair(ack,job);
        }catch{return finish('RECONCILE');}
        const data=JSON.stringify(candidate,null,2)+'\n';
        event.digest=hash(data);
        event.outcome=check(candidate);
        if(!save('outcome',event))return finish('RECONCILE');
        if(event.outcome==='PASS')return finish('AUDIT_REQUIRED',{candidate});
        if(!retryable.has(event.outcome))return finish('MANUAL_REVIEW');
        failure=event.outcome;
    }
    return finish('BUDGET_EXHAUSTED');
}
module.exports={repair};
