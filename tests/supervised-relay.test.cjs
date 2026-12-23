'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const {randomUUID} = require('node:crypto');
const {spawn} = require('node:child_process');
const {createRelay} = require('../ci/Integra-RC27-Relay.cjs');
const {createStdioMcpClient} = require('../src/mcp-coding-proxy.cjs');
const {sha256} = require('../src/service-recovery.cjs');

function setup(t) {
    const tmp = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'relay-')));
    t.after(()=>fs.rmSync(tmp,{recursive:true,force:true}));
    const root = path.join(tmp,'state'), worktree = path.join(tmp,'work');
    fs.mkdirSync(root);
    fs.mkdirSync(path.join(worktree,'docs'),{recursive:true});
    const requestId = randomUUID(), args = {requestId};
    const config = {worktree,requestId,template:{project:'integra-agent-bridge',baseCommit:'b'.repeat(40),
        sources:{'docs/A.md':'First\n'},approvedOutputPaths:['docs/B.md'],
        objective:'Write a short guide',acceptanceCriteria:['Use only supplied text']}};
    const file = path.join(root,'job.json');
    fs.writeFileSync(file,JSON.stringify(config));
    const open = role=>createRelay(role,root,'job.json').callTool;
    return {args,root,worktree,config,file,open,c:open('controller'),w:open('worker')};
}
test('two stdio processes deliver a task and retrieve exact draft bytes',async t=>{
    const {args,root,worktree} = setup(t);
    async function connect(role) {
        const child = spawn(process.execPath,[require.resolve('../ci/Integra-RC27-Relay.cjs'),role,root,'job.json']);
        const client = createStdioMcpClient(child.stdin,child.stdout,{timeoutMs:5000});
        t.after(()=>{client.close();child.kill();});
        await client.request('initialize',{protocolVersion:'2024-11-05',capabilities:{},clientInfo:{name:'test',version:'1'}});
        client.notify('notifications/initialized',{});
        const list = await client.request('tools/list',{});
        assert.equal(list.tools.length,role==='worker'?2:3);
        return name=>client.callTool(name,args);
    }
    const c = await connect('controller'), w = await connect('worker');
    await assert.rejects(w('read_supervised_task'),/NOT_SUBMITTED/);
    const r = await c('submit_supervised_task');
    assert.equal((await c('submit_supervised_task')).reused,true);
    assert.equal((await w('read_supervised_task')).packetDigest,r.packetDigest);
    assert.equal((await c('get_supervised_result')).status,'AWAITING_RESULT');
    fs.writeFileSync(path.join(worktree,'docs/B.md'),'Guide\n');
    assert.equal((await w('finish_supervised_task')).status,'AUDIT_REQUIRED');
    const result = await c('get_supervised_result');
    assert.equal(sha256(Buffer.from(result.patch)),result.manifest.patchSha256);
    assert.match(result.patch,/\+Guide/);
    assert.deepEqual(await c('get_supervised_result'),result);
    fs.appendFileSync(path.join(root,'drafts',args.requestId,'draft.patch'),'!');
    await assert.rejects(c('get_supervised_result'));
});
test('reject role escalation, extra fields and cross-task reads',t=>{
    const {args,c,w} = setup(t);
    assert.throws(()=>w('submit_supervised_task',args),/TOOL_NOT_ALLOWED/);
    assert.throws(()=>c('finish_supervised_task',args),/TOOL_NOT_ALLOWED/);
    assert.throws(()=>c('submit_supervised_task',{...args,path:'elsewhere'}),/WRONG_TASK/);
    assert.throws(()=>w('read_supervised_task',{requestId:randomUUID()}),/WRONG_TASK/);
});
test('cancellation survives restart',t=>{
    const {args,c,open} = setup(t);
    c('submit_supervised_task',args);
    c('cancel_supervised_task',args);
    assert.equal(open('worker')('finish_supervised_task',args).status,'CANCELLED');
});
test('changed objective conflicts with reservation',t=>{
    const {args,c,open,file,config} = setup(t);
    c('submit_supervised_task',args);
    config.template.objective='Different objective';
    fs.writeFileSync(file,JSON.stringify(config));
    assert.throws(()=>open('worker')('read_supervised_task',args),/CONFLICT/);
});
test('restart cannot substitute a second worktree',t=>{
    const {args,c,open,file,config} = setup(t);
    c('submit_supervised_task',args);
    config.worktree += '-other';
    fs.mkdirSync(config.worktree);
    fs.writeFileSync(file,JSON.stringify(config));
    assert.throws(()=>open('worker')('read_supervised_task',args),/CONFIG_CONFLICT/);
});
