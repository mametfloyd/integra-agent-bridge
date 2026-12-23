'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {randomUUID}=require('node:crypto');
const {template,envFor,checkHelp,parse,dispatch}=require('../ci/Integra-RC29-Dispatch.cjs');
const {createRelay}=require('../ci/Integra-RC27-Relay.cjs');
const source=fs.readFileSync(path.join(__dirname,'../src/relay-label.cjs'),'utf8').replace(/\r\n/g,'\n');
const sample="'use strict';\nmodule.exports = function isRelayTerminal(status) {return false;};\n";
function stream({step='agent_response',permission='strict',code=sample,cid='x',status='SUCCESS'}={}){
    return [{event:'init',conversation_id:'x',init:{permission_mode:permission}},
        {event:'step_update',step_update:{conversation_id:'x',step_type:step}},
        {event:'result',result:{conversation_id:cid,status,num_turns:1,response:code}}].map(i=>JSON.stringify(i)).join('\n');
}
function setup(t){
    const tmp=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'rc29-')));
    t.after(()=>fs.rmSync(tmp,{recursive:true,force:true}));
    const root=path.join(tmp,'state'),worktree=path.join(tmp,'out');
    fs.mkdirSync(root);fs.mkdirSync(path.join(worktree,'src'),{recursive:true});
    const requestId=randomUUID();
    const file=path.join(root,'job.json'),cfg={requestId,worktree,template:template(source)};
    fs.writeFileSync(file,JSON.stringify(cfg));
    const relay=createRelay('controller',root,'job.json');
    return {root,file,cfg,call:name=>relay.callTool(name,{requestId})};
}
test('submission starts one attempt and returns an unexecuted draft',async t=>{
    const {root,call}=setup(t);
    let runs=0;
    const result=await dispatch(root,async cwd=>{
        assert.deepEqual(fs.readdirSync(cwd),[]);
        runs++;return stream();
    },async()=>call('submit_supervised_task'));
    assert.equal(result.receipt.status,'AUDIT_REQUIRED');
    assert.equal(call('get_supervised_result').manifest.artifactDigest,result.receipt.artifactDigest);
    await dispatch(root,async()=>runs++);
    assert.equal(runs,1);
});
test('uncertain delivery never retries',async t=>{
    const {root,call}=setup(t);
    call('submit_supervised_task');
    await assert.rejects(dispatch(root,async()=>{throw Error('lost');}),/lost/);
    await assert.rejects(dispatch(root,async()=>stream()),/ATTEMPT_ALREADY_RESERVED/);
});
test('cancel during generation prevents draft',async t=>{
    const {root,call}=setup(t);
    call('submit_supervised_task');
    await assert.rejects(dispatch(root,async()=>{call('cancel_supervised_task');return stream();}),/TASK_CLOSED/);
    assert.equal(call('get_supervised_result').status,'CANCELLED');
});
test('reject changed objective and source',async t=>{
    const {root,file,cfg}=setup(t);
    cfg.template.objective='other';
    fs.writeFileSync(file,JSON.stringify(cfg));
    await assert.rejects(dispatch(root,async()=>stream()),/UNAPPROVED_TASK/);
    assert.throws(()=>template('changed'),/SOURCE_DRIFT/);
});
test('single version and required help flags',()=>{
    const help='--print --output-format --mode --settings --no-server --disable-slash-commands --print-timeout';
    checkHelp('agy 1.6.3',help);
    assert.throws(()=>checkHelp('1.6.30',help));
    assert.throws(()=>checkHelp('1.6.3','--print'));
});
test('child environment excludes credentials and inherited node options',()=>{
    assert.deepEqual(envFor({GEMINI_API_KEY:'x',CONTROL_PLANE_API_KEY:'x',NODE_OPTIONS:'x',TEMP:'tmp'}),{TEMP:'tmp'});
});
for(const bad of [{step:'run_command'},{permission:'always-proceed'},{cid:'other'},{status:'ERROR'},{code:'invalid'},{code:sample+'require("fs");'}]){
    test('reject '+Object.keys(bad)[0]+' '+Object.values(bad)[0].slice(0,10),()=>assert.throws(()=>parse(stream(bad))));
}
test('refuse duplicate results, malformed and oversized streams',()=>{
    for(const data of [stream()+'\n'+stream(),'{}','x'.repeat(524289)])assert.throws(()=>parse(data));
});
