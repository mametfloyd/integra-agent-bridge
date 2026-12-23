'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {randomUUID}=require('node:crypto');
const {createQueue}=require('../ci/Integra-RC30-Queue.cjs');
const next=()=>new Promise(r=>setImmediate(r));
function data(){
    return {requestId:randomUUID(),project:'integra-agent-bridge',baseCommit:'a'.repeat(40),
        sourcePath:'docs/A.md',sourceText:'Original\n',outputPath:'docs/B.md',objective:'Create example'};
}
function stream(response='Result'){
    return [{event:'init',conversation_id:'a',init:{permission_mode:'strict'}},
        {event:'result',result:{conversation_id:'a',num_turns:1,status:'SUCCESS',response}}].map(v=>JSON.stringify(v)).join('\n');
}
function setup(t,fn=async()=>stream()){
    const tmp=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'rc30-')));
    t.after(()=>fs.rmSync(tmp,{recursive:true,force:true}));
    const state=path.join(tmp,'state'),out=path.join(tmp,'out');
    for(const d of [state,out])fs.mkdirSync(d);
    const calls=[];
    const open=()=>{
        const q=createQueue(state,out,(...args)=>{calls.push(args);return fn(...args);});
        return {calls,open,send:a=>q.callTool('submit_integra_proposal',a),
            get:a=>q.callTool('get_integra_proposal',{requestId:a.requestId}),
            cancel:a=>q.callTool('cancel_integra_proposal',{requestId:a.requestId})};
    };
    return open();
}
test('two requests, two projects, same installation and verified retrieval after restart',async t=>{
    const q=setup(t);
    for(const a of [data(),{...data(),project:'lala-integra',sourcePath:'README.md',outputPath:'README.md',objective:'Revise the guide'}]){
        assert.equal(q.send(a).status,'AWAITING_RESULT');
        assert.equal(q.send(a).reused,true);
        await next();
        const result=q.get(a);
        assert.equal(result.receipt.status,'AUDIT_REQUIRED');
        assert.equal(result.manifest.project,a.project);
        assert.equal(result.manifest.files[0].operation,a.sourcePath===a.outputPath?'modify':'create');
        assert.deepEqual(q.open().get(a),result);
        assert.equal(q.open().send(a).reused,true);
    }
    assert.equal(q.calls.length,2);
    assert.match(q.calls[1][2],/Revise the guide/);
});
test('conflicting UUID and occupied worker',async t=>{
    const q=setup(t),a=data();q.send(a);
    assert.equal(q.send({...a,objective:'Other action'}).error,'DUPLICATE_REQUEST_ID_CONFLICT');
    assert.equal(q.send(data()).error,'TASK_BUSY');
    await next();
});
test('failed delivery remains closed on restart',async t=>{
    const q=setup(t,async()=>{throw Error('private');}),a=data();q.send(a);await next();
    assert.equal(q.open().send(a).status,'RECONCILE_REQUIRED');
    assert.equal(q.calls.length,1);
    assert.doesNotMatch(JSON.stringify(q.get(a)),/private/);
});
test('cancel before completion',async t=>{
    const q=setup(t),a=data();q.send(a);q.cancel(a);await next();
    assert.equal(q.get(a).status,'CANCELLED');
    assert.equal(q.calls[0][1].aborted,true);
});
test('no task can select a shell, arbitrary path or unsupported repository',t=>{
    const q=setup(t);
    for(const change of [{project:'unknown'},{command:'echo'},{sourcePath:'../a'},{outputPath:'docs/../../etc.md'},
        {outputPath:'.env'},{requestId:'../foo'},{baseCommit:'main'},{sourceText:'a'.repeat(12001)}]){
        assert.equal(q.send({...data(),...change}).status,'BLOCKED');
    }
    assert.equal(q.calls.length,0);
});
test('daily limit survives restart',async t=>{
    const q=setup(t);
    for(let i=0;i<6;i++){q.send(data());await next();}
    assert.equal(q.open().send(data()).error,'DAILY_LIMIT');
    assert.equal(q.calls.length,6);
});
test('a malicious extra stream event cannot produce a patch',async t=>{
    const q=setup(t,async()=>stream().replace('\n','\n{"event":"tool_call"}\n')),a=data();
    q.send(a);await next();
    assert.equal(q.get(a).reason,'UNEXPECTED_STEP');
    assert.equal(q.get(a).patch,undefined);
});
test('reconnect returns an explicit refresh error before tools/list',t=>{
    const {gateway}=require('../ci/Integra-RC28-Gateway.cjs');
    const replies=[];
    const router={listTools:()=>[{name:'submit_integra_proposal'}],callTool:()=>assert.fail()};
    gateway(router,()=>assert.fail(),m=>replies.push(m)).incoming({jsonrpc:'2.0',id:1,method:'tools/call',params:{name:'submit_integra_proposal',arguments:data()}});
    assert.match(JSON.stringify(replies),/REFRESH_TOOLS_REQUIRED/);
});
