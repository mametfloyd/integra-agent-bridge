'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {createHash,randomUUID}=require('node:crypto');
const {repair}=require('../src/pair-repair.cjs');
const raw=fs.readFileSync(path.join(__dirname,'../ci/repair-baseline.json'));
const base=JSON.parse(raw);
const hash=data=>createHash('sha256').update(data).digest('hex');
function fixture(t,sequence){
    const home=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'pair-repair-')));
    t.after(()=>fs.rmSync(home,{recursive:true,force:true}));
    const dir=path.join(home,'ledger');
    const requests=[];
    let ack;
    const adapter={
        async submit(q){
            requests.push(q);
            if(sequence[requests.length-1]==='timeout')throw Error('private details');
            ack={...base.source,id:randomUUID(),requestId:q.request_id,status:'running'};
            return ack;
        },
        async result(id){
            assert.equal(id,ack.id);
            const mode=sequence[requests.length-1];
            const pair=mode==='pass'?require('../ci/review-pair.json'):base;
            const html=pair.files['index.html'].text+(mode==='active'?'<script></script>':'');
            const result='private feedback\n```html\n'+html+'\n```\n```css\n'+pair.files['styles.css'].text+'\n```';
            return {...ack,id:mode==='foreign'?randomUUID():id,result,status:'succeeded',cliExitCode:0,
                diagnosticsPresent:false,executionSummary:{schemaVersion:1,initEvents:1,resultEvents:1,
                toolActivityObserved:false,toolStepEvents:0,permissionModes:['strict'],alwaysProceedObserved:false}};
        }
    };
    return {dir,requests,run:(data=raw,pin=hash(raw))=>repair(data,pin,dir,adapter)};
}
test('pair repair stops at first success, never auto-approves or replays',async t=>{
    const f=fixture(t,['pass']);
    const r=await f.run();
    assert.equal(r.status,'AUDIT_REQUIRED');
    assert.equal(r.production,'BLOCKED');
    assert.equal(r.mergeAuthorized,false);
    assert.equal(r.dispatchAuthorized,false);
    assert.equal(r.attempts[0].outcome,'PASS');
    assert.equal((await f.run()).status,'RECONCILE');
    assert.equal(f.requests.length,1);
});
test('pair repair uses a second distinct request only for a failed static check',async t=>{
    const f=fixture(t,['bad','pass']);
    const r=await f.run();
    assert.equal(r.status,'AUDIT_REQUIRED');
    assert.equal(f.requests.length,2);
    assert.notEqual(f.requests[0].request_id,f.requests[1].request_id);
    assert.ok(!JSON.stringify(f.requests).includes('private feedback'));
    for(const file of fs.readdirSync(f.dir))
        assert.doesNotMatch(fs.readFileSync(path.join(f.dir,file),'utf8'),/private feedback|<html/);
});
test('pair repair never makes a third request even across restarts',async t=>{
    const f=fixture(t,['bad','bad','pass']);
    assert.equal((await f.run()).status,'BUDGET_EXHAUSTED');
    assert.equal((await f.run()).status,'RECONCILE');
    assert.equal(f.requests.length,2);
});
test('pair repair stops on unsafe content, swapped identity or missing acknowledgment',async t=>{
    for(const mode of ['active','foreign','timeout']){
        const f=fixture(t,[mode,'pass']);
        assert.equal((await f.run()).status,mode==='active'?'MANUAL_REVIEW':'RECONCILE');
        assert.equal((await f.run()).status,'RECONCILE');
        assert.equal(f.requests.length,1);
    }
});
test('pair repair consumes no quota on pin drift or passing input',async t=>{
    const f=fixture(t,[]);
    const fixed=fs.readFileSync(path.join(__dirname,'../ci/review-pair.json'));
    assert.equal((await f.run(fixed)).status,'PIN_MISMATCH');
    assert.equal((await f.run(fixed,hash(fixed))).status,'NO_REPAIR');
    assert.equal(f.requests.length,0);
});
test('current reviewed pair passes without any live connector calls',async()=>{
    const {runCurrent}=require('../ci/repair-mcp.cjs');
    const r=await runCurrent(()=>assert.fail('unexpected call'));
    assert.equal(r.status,'NO_REPAIR');
});
test('MCP adapter polls one bound job and stops on cancellation',async()=>{
    const {transport}=require('../ci/repair-mcp.cjs');
    const id=randomUUID();
    for(const status of ['succeeded','cancelled']){
        const calls=[];
        const adapter=transport(async(name,args)=>{
            calls.push(name);
            assert.equal(args.job_id,id);
            if(name==='get_task_result')return {id};
            return {id,status:calls.length===1?'running':status};
        },async()=>{});
        if(status==='succeeded')assert.equal((await adapter.result(id)).id,id);
        else await assert.rejects(adapter.result(id),/STOP/);
        assert.deepEqual(calls,['get_task_status','get_task_status',...(status==='succeeded'?['get_task_result']:[])]);
    }
});
