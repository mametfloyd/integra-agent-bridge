'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {randomUUID}=require('node:crypto');
const {createProjects}=require('../ci/Integra-RC31-Projects.cjs');
const next=()=>new Promise(r=>setImmediate(r));
const reg='register_integra_project',send='submit_project_draft',get='get_project_draft',cancel='cancel_project_draft';
const alpha={repository:'mametfloyd/demo-alpha',repositoryId:'111'};
const beta={repository:'mametfloyd/demo-beta',repositoryId:'222'};
function stream(files){
    return [{event:'init',conversation_id:'a',init:{permission_mode:'strict'}},
        {event:'result',result:{conversation_id:'a',num_turns:1,status:'SUCCESS',response:JSON.stringify(files)}}].map(v=>JSON.stringify(v)).join('\n');
}
function setup(t,change=x=>x){
    const tmp=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'rc31-')));
    t.after(()=>fs.rmSync(tmp,{recursive:true,force:true}));
    const state=path.join(tmp,'state'),out=path.join(tmp,'out');
    for(const d of [state,out])fs.mkdirSync(d);
    const calls=[];
    const open=()=>createProjects(state,out,async(cwd,signal,prompt)=>{
        calls.push(prompt);
        const a=JSON.parse(prompt.split('\n').at(-1));
        return stream(change(a.outputs.map(p=>({path:p,content:a.objective+'\n'}))));
    });
    const ticket={...alpha,requestId:randomUUID()};
    const job={...ticket,baseCommit:'a'.repeat(40),sources:[{path:'README.md',content:'Old\n'}],
        outputs:['README.md','index.html','assets/style.css'],objective:'Alpha example'};
    return {calls,open,ticket,job,call:open().callTool};
}
test('registration survives restart and concurrent project IDs stay isolated',async t=>{
    const {calls,open,ticket,job,call}=setup(t);
    assert.equal(call(send,job).error,'NOT_REGISTERED');
    for(const repo of [alpha,beta])assert.equal(call(reg,repo).status,'REGISTERED');
    assert.equal(call(reg,{...beta,repositoryId:alpha.repositoryId}).error,'REGISTRY_CONFLICT');
    assert.equal(call(send,job).status,'AWAITING_RESULT');
    assert.equal(call(send,{...job,...beta}).error,'TASK_BUSY');
    await next();
    const second=open().callTool;
    assert.equal(second(get,{...ticket,...beta}).error,'NOT_SUBMITTED');
    assert.equal(second(send,{...job,...beta,objective:'Beta example'}).status,'AWAITING_RESULT');
    await next();
    const a=second(get,ticket),b=second(get,{...ticket,...beta});
    assert.equal(a.receipt.status,'AUDIT_REQUIRED');
    assert.equal(a.manifest.files.length,3);
    assert.equal(a.manifest.files.filter(f=>f.operation==='create').length,2);
    assert.match(a.patch,/Alpha example/);
    assert.doesNotMatch(b.patch,/Alpha example/);
    assert.match(b.patch,/Beta example/);
    assert.equal(second(send,job).reused,true);
    assert.equal(calls.length,2);
});
test('scope validation precedes model calls',t=>{
    const {job,call,calls}=setup(t);
    assert.equal(call(reg,{...alpha,repository:'other/demo-alpha'}).status,'BLOCKED');
    call(reg,alpha);
    for(const outputs of [['.env'],['../index.html'],['assets/style.css','assets/Style.css'],['.github/workflows/a.js'],Array(11).fill('foo.js')])
        assert.equal(call(send,{...job,outputs}).status,'BLOCKED');
    assert.equal(calls.length,0);
});
for(const [name,change] of [['missing',x=>x.slice(1)],['duplicate',x=>[x[0],x[0],x[2]]],
    ['unexpected',x=>[x[0],x[1],{path:'../other.js',content:'abc'}]]]){
    test(name+' output cannot create partial draft',async t=>{
        const {job,call,ticket}=setup(t,change);
        call(reg,alpha);call(send,job);await next();
        assert.equal(call(get,ticket).status,'RECONCILE_REQUIRED');
        assert.equal(call(get,ticket).patch,undefined);
    });
}
test('cancelling another project cannot affect a live request',async t=>{
    const {call,ticket,job}=setup(t);
    call(reg,alpha);call(reg,beta);call(send,job);
    assert.equal(call(cancel,{...ticket,...beta}).error,'NOT_SUBMITTED');
    await next();assert.equal(call(get,ticket).receipt.status,'AUDIT_REQUIRED');
});
test('stopping and reopening a worker never launches the same job twice',async t=>{
    const {open,job,calls,ticket}=setup(t);
    const worker=open();worker.callTool(reg,alpha);worker.callTool(send,job);worker.close();await next();
    const other=open().callTool;
    assert.equal(other(get,ticket).status,'RECONCILE_REQUIRED');
    assert.equal(other(send,job).reused,true);
    assert.equal(calls.length,1);
});
const {gateway}=require('../ci/Integra-RC28-Gateway.cjs');
for(const collision of [true,false]){
    test('reconnect verifies upstream catalog before accepting cached tools, collision '+collision,()=>{
        const up=[],down=[];
        let calls=0;
        const relay=gateway({listTools:()=>[{name:reg}],callTool:()=>({count:++calls})},m=>up.push(m),m=>down.push(m));
        const init={jsonrpc:'2.0',method:'notifications/initialized'};
        relay.incoming(init);
        assert.equal(up.length,2);
        assert.equal(up[1].method,'tools/list');
        const request={jsonrpc:'2.0',method:'tools/call',id:9,params:{name:reg,arguments:alpha}};
        relay.incoming(request);
        assert.equal(calls,0);
        const tools=[{name:'bridge_health'},{name:'get_task_result'}];
        if(collision)tools.push({name:reg});
        relay.outgoing({jsonrpc:'2.0',id:up[1].id,result:{tools}});
        assert.equal(down.length,1);
        relay.incoming(request);
        assert.equal(calls,collision?0:1);
    });
}
