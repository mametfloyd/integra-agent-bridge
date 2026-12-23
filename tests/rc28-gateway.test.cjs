'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {gateway}=require('../ci/Integra-RC28-Gateway.cjs');
function setup() {
    const up=[],down=[];
    const router={listTools:()=>[{name:'submit_supervised_task'}],callTool:(name,args)=>{
        if (args.bad) throw Error('private diagnostic');
        return {status:'AWAITING_RESULT'};
    }};
    const g=gateway(router,m=>up.push(m),m=>down.push(m));
    const list={jsonrpc:'2.0',method:'tools/list',id:0};
    const response={jsonrpc:'2.0',id:0,result:{tools:[{name:'bridge_health'},{name:'get_task_result'}]}};
    const call={jsonrpc:'2.0',method:'tools/call',id:'abc',params:{name:'submit_supervised_task',arguments:{}}};
    return {up,down,g,list,response,call};
}
test('original tools pass both ways, only a matched list activates relay',()=>{
    const {up,down,g,list,response,call}=setup();
    g.outgoing(structuredClone(response));
    g.incoming(call);
    assert.equal(down.pop().result.isError,true);
    g.incoming(list);g.outgoing(response);
    assert.equal(down.pop().result.tools.length,3);
    g.incoming(call);
    assert.equal(down.pop().result.isError,false);
    const other={...call,params:{name:'bridge_health'}};
    g.incoming(other);
    assert.deepEqual(up,[list,other]);
});
test('collision blocks relay and never forwards a local call',()=>{
    const {up,down,g,list,response,call}=setup();
    response.result.tools.push({name:call.params.name});
    g.incoming(list);g.outgoing(response);g.incoming(call);
    assert.equal(down[0].error.code,-32603);
    assert.equal(down[1].result.isError,true);
    assert.deepEqual(up,[list]);
});
test('notifications do not submit and errors do not leak',()=>{
    const {down,g,list,response,call}=setup();
    g.incoming(list);g.outgoing(response);
    g.incoming({...call,id:null});
    assert.equal(down.length,1);
    call.params.arguments.bad=true;
    g.incoming(call);
    assert.match(JSON.stringify(down),/RELAY_BLOCKED/);
    assert.doesNotMatch(JSON.stringify(down),/private diagnostic/);
});

const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {createRelay}=require('../ci/Integra-RC27-Relay.cjs');
const {watch}=require('../ci/Integra-RC28-Desktop.cjs');
test('controller to Desktop to verified result, no worker tools exposed',async t=>{
    const top=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'desktop-')));
    t.after(()=>fs.rmSync(top,{recursive:true,force:true}));
    const root=path.join(top,'state'),worktree=path.join(top,'work');
    fs.mkdirSync(root);
    fs.mkdirSync(path.join(worktree,'src'),{recursive:true});
    const requestId=require('node:crypto').randomUUID();
    const template={project:'integra-agent-bridge',baseCommit:'a'.repeat(40),
        sources:{'docs/A.md':'Original\n'},approvedOutputPaths:['src/b.cjs'],
        objective:'Create a small proposal',acceptanceCriteria:['No side effects']};
    fs.writeFileSync(path.join(root,'job.json'),JSON.stringify({requestId,worktree,template}));
    const replies=[];
    const g=gateway(createRelay('controller',root,'job.json'),()=>{},m=>replies.push(m));
    const {list,response,call}=setup();
    g.incoming(list);g.outgoing(response);
    assert.equal(replies[0].result.tools.length,5);
    assert.doesNotMatch(JSON.stringify(replies),/finish_supervised_task/);
    call.params.arguments={requestId};
    let count=0;
    const r=await watch(root,(tree,base,expected)=>{
        assert.equal(tree,worktree);assert.equal(expected.length,3);
    },async()=>{
        if(++count===1) return g.incoming(call);
        assert.equal(count,2);
        const text=fs.readFileSync(path.join(worktree,'RC28-TASK.md'),'utf8');
        const signal=text.match(/integra-done-[a-f0-9]{64}\.json/)[0];
        fs.writeFileSync(path.join(worktree,'src/b.cjs'),'module.exports = 2;\n');
        fs.writeFileSync(path.join(worktree,signal),'{}');
    });
    assert.equal(r.status,'AUDIT_REQUIRED');
    call.params.name='get_supervised_result';
    g.incoming(call);
    const value=JSON.parse(replies.at(-1).result.content[0].text);
    assert.equal(value.manifest.artifactDigest,r.artifactDigest);
    assert.deepEqual(value.receipt.changedPaths,['src/b.cjs']);
    assert.match(value.patch,/module.exports = 2/);
});
