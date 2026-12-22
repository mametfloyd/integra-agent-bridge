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
test('receipt store rejects linked directories',t=>{
    const {home,pin,dir,obs}=fixture(t);
    const target=path.join(home,'target');
    fs.mkdirSync(target,{mode:0o700});
    fs.symlinkSync(target,dir,process.platform==='win32'?'junction':'dir');
    assert.throws(()=>reserve(dir,pin,obs,[],obs,source),/STORE_UNAVAILABLE/);
    assert.deepEqual(fs.readdirSync(target),[]);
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

function linked(t){
    const {dir,home,pin,obs}=fixture(t);
    const {ticket}=reserve(dir,pin,obs,[],obs,source);
    const job={id:'4a5ad09e-0000-4000-8000-000000000001',requestId:ticket.request.request_id,
        project:'integra-agent-bridge',base_sha:pin.base,head_sha:pin.head,paths:[source],
        packetSha256:'1'.repeat(64),fingerprint:'2'.repeat(64),execution:'antigravity-cli',
        scope:'provided_git_blobs_only',testsExecuted:false,status:'running'};
    const summary={schemaVersion:1,initEvents:1,resultEvents:1,toolActivityObserved:false,
        toolStepEvents:0,permissionModes:['strict'],alwaysProceedObserved:false};
    const result={...job,status:'succeeded',cliExitCode:0,diagnosticsPresent:false,
        executionSummary:summary,result:'private model text - not for output'};
    const file=path.join(home,'input.json');
    function send(action,data){
        fs.writeFileSync(file,JSON.stringify(data));
        return require('../src/ci-receipt.cjs').recordFile(dir,ticket.key,action,file);
    }
    return {dir,job,summary,result,ticket,send};
}
test('job binding and review are idempotent across repeated deliveries',t=>{
    const {dir,job,result,send}=linked(t);
    assert.throws(()=>send('ci-record',result),/CI_JOB_FILE_INVALID/);
    for (const [action,data] of [['ci-bind',job],['ci-record',result]]) {
        const r=send(action,data);
        assert.equal(r.reused,false);
        assert.equal(r.jobId,job.id);
        assert.equal(r.requestId,job.requestId);
        assert.equal(r.production,'BLOCKED');
        assert.equal(r.dispatchAuthorized,false);
        assert.equal(send(action,data).reused,true);
    }
    assert.throws(()=>send('ci-record',{...result,result:'different'}),/CONFLICT/);
    assert.equal(fs.readdirSync(dir).length,3);
    for (const name of fs.readdirSync(dir))
        assert.equal(fs.readFileSync(path.join(dir,name),'utf8').includes(result.result),false);
});
test('source, job and packet changes are rejected without overwriting state',t=>{
    const {dir,job,result,send}=linked(t);
    for(const patch of [{requestId:job.id},{project:'other'},{head_sha:job.base_sha},
        {base_sha:job.head_sha},{paths:[source,'extra']},{testsExecuted:true},
        {scope:'unrestricted'},{status:'failed'},{id:'../bad'}])
        assert.throws(()=>send('ci-bind',{...job,...patch}),/CI_RECEIPT_JOB/);
    send('ci-bind',job);
    for(const patch of [{id:job.requestId},{packetSha256:'9'.repeat(64)},{fingerprint:'8'.repeat(64)}]){
        assert.throws(()=>send('ci-bind',{...job,...patch}),/CONFLICT/);
        assert.throws(()=>send('ci-record',{...result,...patch}),/CONFLICT/);
    }
    assert.equal(fs.readdirSync(dir).length,2);
});
test('only successful strict text-only reviews can be recorded',t=>{
    const {job,summary,result,send}=linked(t);
    send('ci-bind',job);
    for(const patch of [{status:'running'},{cliExitCode:1},{diagnosticsPresent:true},
        {result:' '},{result:'a'.repeat(98305)},{executionSummary:null},
        ...[{toolStepEvents:1},{toolActivityObserved:true},{permissionModes:['other']},
            {alwaysProceedObserved:true},{resultEvents:2}].map(v=>({executionSummary:{...summary,...v}}))])
        assert.throws(()=>send('ci-record',{...result,...patch}),/REVIEW_POLICY/);
    assert.equal(send('ci-record',result).testsExecuted,false);
});
test('changed review instructions fail closed',t=>{
    const {dir,job,ticket,send}=linked(t);
    ticket.request.instructions='untrusted';
    fs.writeFileSync(path.join(dir,ticket.key+'.json'),JSON.stringify(ticket));
    assert.throws(()=>send('ci-bind',job),/TICKET/);
});

test('existing RC11 ticket still binds without rewriting the original request',t=>{
    const {dir,job,ticket,send}=linked(t);
    const f=path.join(dir,ticket.key+'.json');
    ticket.request.instructions='Static review only. CI reported a test failure. Review the supplied diff for a possible cause and propose a minimal fix and regression test as text. If evidence is insufficient, say so. Do not execute code or change files.';
    fs.writeFileSync(f,JSON.stringify(ticket));
    assert.equal(send('ci-bind',job).requestId,ticket.request.request_id);
    assert.deepEqual(JSON.parse(fs.readFileSync(f)),ticket);
});

function recovery(t){
    const f=linked(t);
    const file=path.join(path.dirname(f.dir),'delivery.json');
    function inspect(data,base=f.ticket.base,head=f.ticket.head){
        if(data) fs.writeFileSync(file,JSON.stringify(data));
        const r=require('../src/ci-receipt.cjs').recover(f.dir,f.ticket.key,base,head,data?file:'-');
        assert.equal(r.production,'BLOCKED');
        for(const k of ['mergeAuthorized','retryAuthorized','dispatchAuthorized'])assert.equal(r[k],false);
        assert.equal(JSON.stringify(r).includes(f.result.result),false);
        return r.action;
    }
    return {...f,inspect};
}
test('recovery after missing ACK is manual and never creates a second request',t=>{
    const {dir,job,inspect}=recovery(t);
    assert.equal(inspect(job),'MANUAL_RECONCILE');
    assert.equal(fs.readdirSync(dir).length,1);
});
test('restart follows the same job through polling, retrieval and verification',t=>{
    const {send,inspect,job,result,dir}=recovery(t);
    send('ci-bind',job);
    assert.equal(inspect(),'GET_STATUS');
    assert.equal(inspect(job),'POLL');
    assert.equal(inspect({...job,status:'queued'}),'POLL');
    assert.equal(inspect({...job,status:'cancelled'}),'STOP_CANCELLED');
    assert.equal(inspect({...job,status:'failed'}),'MANUAL_RECONCILE');
    const {result:unused,...status}=result;
    assert.equal(inspect(status),'GET_RESULT');
    assert.equal(inspect(result),'RECORD_RESULT');
    assert.equal(fs.readdirSync(dir).length,2);
    send('ci-record',result);
    assert.equal(inspect(status),'GET_RESULT');
    assert.equal(inspect(result),'VERIFIED');
    assert.equal(inspect({...result,result:'modified'}),'CONFLICT');
    assert.equal(inspect(job),'CONFLICT');
    assert.equal(fs.readdirSync(dir).length,3);
});
test('revision drift, identity mismatch and untrusted review outputs fail closed',t=>{
    const {send,inspect,job,result}=recovery(t);
    send('ci-bind',job);
    assert.equal(inspect(result,'9'.repeat(40)),'REVISION_CHANGED');
    assert.equal(inspect(result,undefined,'8'.repeat(40)),'REVISION_CHANGED');
    for(const change of [{requestId:job.id},{id:job.requestId},{packetSha256:'4'.repeat(64)},
        {fingerprint:'0'.repeat(64)},{executionSummary:null},{testsExecuted:true},
        {paths:['src/cli.cjs']},{cliExitCode:1},{result:null}])
        assert.equal(inspect({...result,...change}),'CONFLICT');
});
test('damaged ledger never permits recovery as if a record were missing',t=>{
    const {dir,ticket,send,inspect,job,result}=recovery(t);
    send('ci-bind',job);send('ci-record',result);
    const binding=path.join(dir,ticket.key+'.job.json');
    fs.writeFileSync(binding,'{');
    assert.equal(inspect(),'CONFLICT');
    fs.unlinkSync(binding);
    assert.equal(inspect(),'CONFLICT');
});

function inbox(t){
    const f=linked(t);
    const file=path.join(path.dirname(f.dir),'snapshot.json');
    const put=value=>fs.writeFileSync(file,JSON.stringify(value));
    const args=[f.ticket.key,f.ticket.base,f.ticket.head,file];
    const run=wait=>require('../src/ci-receipt.cjs').collect(f.dir,...args,wait);
    return {...f,file,args,put,run};
}
test('collector waits for publication, records one strict result and survives restart',async t=>{
    const {job,result,send,run,put,dir}=inbox(t);
    send('ci-bind',job);
    const {result:unused,...done}=result;
    const sequence=[job,done,result];
    const first=await run(()=>put(sequence.shift()));
    assert.equal(first.action,'VERIFIED');
    assert.equal(first.checks,4);
    assert.equal(first.testsExecuted,false);
    assert.equal(first.dispatchAuthorized,false);
    assert.equal(first.production,'BLOCKED');
    const second=await run();
    assert.equal(second.reviewSha256,first.reviewSha256);
    assert.equal(second.checks,1);
    assert.equal(fs.readdirSync(dir).length,3);
    put({...result,result:'changed'});
    assert.equal((await run()).action,'CONFLICT');
});
test('collector has a fixed polling budget and never retries a submission',async t=>{
    const {job,send,put,run,dir}=inbox(t);
    let waits=0;
    const wait=()=>{waits++};
    assert.equal((await run(wait)).action,'MANUAL_RECONCILE');
    assert.equal(waits,0);
    send('ci-bind',job);
    put(job);
    const r=await run(wait);
    assert.equal(r.action,'WAIT_EXHAUSTED');
    assert.equal(r.checks,30);
    assert.equal(waits,29);
    assert.equal(r.retryAuthorized,false);
    assert.equal(fs.readdirSync(dir).length,2);
});
test('collector stops on invalid data, cancellation, stale revision or identity drift',async t=>{
    const {job,result,send,put,file,run,dir,args}=inbox(t);
    send('ci-bind',job);
    for(const patch of [{testsExecuted:true},{fingerprint:'0'.repeat(64)},{diagnosticsPresent:true}]){
        put({...result,...patch});
        assert.equal((await run()).action,'CONFLICT');
    }
    fs.writeFileSync(file,'{');
    assert.equal((await run()).action,'CONFLICT');
    put({...job,status:'cancelled'});
    assert.equal((await run()).action,'STOP_CANCELLED');
    put(result);
    args[2]='f'.repeat(40);
    assert.equal((await run()).action,'REVISION_CHANGED');
    assert.equal(fs.readdirSync(dir).length,2);
});
test('collector CLI records a snapshot once across processes and keeps model text private',async t=>{
    const {job,result,send,put,args,dir}=inbox(t);
    send('ci-bind',job);
    put(result);
    const home=path.dirname(dir);
    for(let i=0;i<2;i++){
        const {stdout}=await require('node:util').promisify(execFile)(process.execPath,
            [require.resolve('../src/cli.cjs'),'github','ci-collect',...args],
            {env:{...process.env,HOME:home,USERPROFILE:home},timeout:10000});
        assert.equal(stdout.includes(result.result),false);
        assert.equal(JSON.parse(stdout).action,'VERIFIED');
    }
    assert.equal(fs.readdirSync(dir).length,3);
});

function followFixture(t,respond,timeout=1000){
    const f=inbox(t),calls=[];
    const channel=require('../src/ci-follow.cjs').channel(m=>{
        calls.push(m);
        const message={jsonrpc:'2.0',id:m.id,result:{content:[{type:'text',
            text:JSON.stringify(m.params.name==='get_task_status'?{...f.job,status:'succeeded'}:f.result)}]}};
        respond(channel,message,m.params.name,f);
    },timeout);
    t.after(channel.close);
    const start=()=>channel.start(f.dir,...f.args.slice(0,3));
    return {...f,channel,calls,start};
}
test('follow fetches only bound status and result without publishing model text',async t=>{
    const f=followFixture(t,(c,m)=>c.consume(m));
    f.send('ci-bind',f.job);
    const r=await f.start();
    assert.equal(r.action,'VERIFIED');
    assert.equal(r.testsExecuted,false);
    assert.equal(r.production,'BLOCKED');
    assert.equal(JSON.stringify(r).includes(f.result.result),false);
    assert.deepEqual(f.calls.map(m=>m.params),['get_task_status','get_task_result'].map(name=>(
        {name,arguments:{job_id:f.job.id}})));
    assert.notEqual(f.calls[0].id,f.calls[1].id);
    await assert.rejects(f.start(),/ALREADY_STARTED/);
    assert.equal(f.channel.consume({id:'normal'}),false);
});
test('follow makes no calls without a binding or after revision drift',async t=>{
    const f=followFixture(t,()=>{});
    assert.equal((await f.start()).action,'MANUAL_RECONCILE');
    const g=followFixture(t,()=>{});
    g.send('ci-bind',g.job);
    g.args[2]='d'.repeat(40);
    assert.equal((await g.start()).action,'REVISION_CHANGED');
    assert.equal(f.calls.length+g.calls.length,0);
});
test('follow stops on bad envelopes, foreign jobs, cancellation and conflicting results',async t=>{
    for(const mode of ['error','extra','wrong','cancel','tool','oversize','mixed','early']){
        const f=followFixture(t,(c,m,name,f)=>{
            const r=m.result, text=v=>r.content[0].text=JSON.stringify(v);
            if(mode==='error')m.error=null;
            if(mode==='extra')r.content.push({});
            if(mode==='wrong')text({...f.job,status:'succeeded',id:f.job.requestId});
            if(mode==='cancel')text({...f.job,status:'cancelled'});
            if(mode==='early')text(f.result);
            if(mode==='tool'&&name==='get_task_result')text({...f.result,testsExecuted:true});
            if(mode==='oversize')r.content[0].text=' '.repeat(131073);
            if(mode==='mixed')r.structuredContent={};
            c.consume(m);
        });
        f.send('ci-bind',f.job);
        assert.equal((await f.start()).action,mode==='cancel'?'STOP_CANCELLED':'CONFLICT');
        assert.equal(f.calls.length,mode==='tool'?2:1);
        assert.equal(fs.readdirSync(f.dir).length,2);
    }
});
test('follow swallows late private responses and stops on disconnect or timeout',async t=>{
    for(const disconnect of [false,true]){
        let late;
        const f=followFixture(t,(c,m)=>{late=m;if(disconnect)c.close()},25);
        f.send('ci-bind',f.job);
        assert.equal((await f.start()).action,'CONFLICT');
        assert.equal(f.channel.consume(late),true);
        assert.equal(f.calls.length,1);
        assert.equal(fs.readdirSync(f.dir).length,2);
    }
});
test('follow polls the same running job and never records a foreign result',async t=>{
    let count=0;
    const f=followFixture(t,(c,m,name,f)=>{
        if(++count===1)m.result.content[0].text=JSON.stringify(f.job);
        if(name==='get_task_result')m.result.content[0].text=JSON.stringify({...f.result,id:f.job.requestId});
        c.consume(m);
    });
    f.send('ci-bind',f.job);
    assert.equal((await f.start()).action,'CONFLICT');
    assert.deepEqual(f.calls.map(m=>m.params.name),['get_task_status','get_task_status','get_task_result']);
    assert.equal(fs.readdirSync(f.dir).length,2);
});

const fields={cause:'possible cause',fix:'proposed fix',test:'suggested test',uncertainty:'unknown'};
function compact(t,text){
    const f=inbox(t);
    const result={...f.result,result:text};
    f.put(result);
    f.send('ci-bind',f.job);
    const read=()=>require('../src/ci-receipt.cjs').brief(f.dir,...f.args);
    return {...f,read,result};
}
test('compact requests keep one file and old RC15 tickets remain valid',t=>{
    const f=linked(t);
    const r=f.ticket.request;
    assert.ok(Buffer.byteLength(r.instructions)<200);
    assert.deepEqual(r.paths,[source]);
    r.instructions='Static review only. A test failure was reported for this revision, possibly in a historical replay. Review the supplied file including schema validation, propose a minimal fix and a regression test as text. State uncertainty. Do not execute code or change files.';
    fs.writeFileSync(path.join(f.dir,f.ticket.key+'.json'),JSON.stringify(f.ticket));
    assert.equal(f.send('ci-bind',f.job).status,'JOB_BOUND');
});
test('brief requires recorded digest, exact revision and immutable response',t=>{
    const f=compact(t,JSON.stringify(fields));
    assert.equal(f.read().action,'NOT_VERIFIED');
    f.send('ci-record',f.result);
    const r=f.read();
    assert.deepEqual(r.untrustedReview,fields);
    assert.equal(r.testsExecuted,false);
    assert.equal(r.dispatchAuthorized,false);
    assert.equal(r.production,'BLOCKED');
    f.put({...f.result,result:JSON.stringify({...fields,fix:'modified'})});
    assert.equal(f.read().action,'NOT_VERIFIED');
    f.put(f.result);
    f.args[1]='9'.repeat(40);
    assert.equal(f.read().action,'NOT_VERIFIED');
});
test('brief never emits raw or partial text for unsupported reviews',t=>{
    for(const v of ['private','x'.repeat(4097),null,[],{...fields,extra:1},{...fields,test:false},
        {...fields,fix:' '},{...fields,cause:'x'.repeat(201)},{...fields,test:'x\u202ey'}]){
        const f=compact(t,typeof v==='string'?v:JSON.stringify(v));
        f.send('ci-record',f.result);
        const r=f.read();
        assert.equal(r.action,'MANUAL_REVIEW');
        assert.equal(r.untrustedReview,undefined);
        assert.equal(JSON.stringify(r).includes('private'),false);
    }
});
test('Markdown index shows only matching locations and severity, never the prose',t=>{
    const heading='1. **`'+source+':10-12`, `21` — Medium — private heading**';
    for(const line of [heading,heading.replace(source,'src/wrong.cjs'),heading.replace('10-12','12-10'),heading.replace('Medium','Other')]){
        const f=compact(t,'### Findings\n'+line+'\n'+'private'.repeat(800));
        f.send('ci-record',f.result);
        const r=f.read();
        assert.equal(r.action,'MANUAL_REVIEW');
        assert.equal(JSON.stringify(r).includes('private'),false);
        assert.deepEqual(r.untrustedIndex,line===heading?[{severity:'Medium',ranges:['10-12','21']}]:undefined);
    }
});

function pairFixture(t){
    const {job,result}=linked(t);
    const prepare=require('../src/ci-receipt.cjs').preparePair;
    const text='Private preamble\n```html\n<h1>Lab</h1>\n```\n```css\nbody{color:navy}\n```';
    return {job,result,text,run:(data=text,patch={})=>prepare(job,{...result,result:data,...patch})};
}
test('offline pair binds two data files without forwarding review prose',t=>{
    const {run,text}=pairFixture(t);
    const r=run(text.replaceAll('\n','\r\n'));
    assert.equal(r.production,'BLOCKED');
    assert.equal(r.dispatchAuthorized,false);
    assert.equal(r.source.testsExecuted,false);
    assert.equal(JSON.stringify(r).includes('preamble'),false);
    assert.equal(r.files['index.html'].text,'<h1>Lab</h1>\n');
    assert.equal(r.files['styles.css'].bytes,Buffer.byteLength('body{color:navy}\n'));
});
test('offline pair rejects changed job identity or tool activity',t=>{
    const {run,job,result}=pairFixture(t);
    for(const patch of [{id:job.requestId},{paths:[]},{head_sha:job.base_sha},
        {packetSha256:'0'.repeat(64)},{status:'running'},{testsExecuted:true},
        {executionSummary:{...result.executionSummary,toolStepEvents:1}}])
        assert.throws(()=>run(undefined,patch),/CI_RECEIPT_/);
});
test('offline pair rejects missing, duplicate, extra, oversized or malformed blocks',t=>{
    const {run,text}=pairFixture(t);
    for(const input of [text.slice(0,-3),text+'\n'+text,text+'\n```js\nalert(1)\n```',
        text.replace('Lab','x'.repeat(16385)),text.replace('Lab','\0'),text.replace('html','../html')])
        assert.throws(()=>run(input),/CI_RECEIPT_PAIR/);
});
