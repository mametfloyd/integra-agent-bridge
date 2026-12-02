'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const s=require('../src/ssh-transport.cjs');
const wire=require('../src/worker-protocol.cjs');
const win={home:'C:\\Users\\Test User',systemRoot:'C:\\Windows'};
const req=wire.createRequest('status','12345678-1234-4123-8123-123456789abc');
const reply=wire.createReply(req,{outcome:'unknown',reason:'JOB_UNKNOWN'});
const child={status:0,signal:null,stdout:wire.encodeReply(reply),stderr:Buffer.alloc(0)};
test('protocol plan uses only fixed protocol command and enables stdin without changing other options',()=>{
    const a=s.plan(win).args,b=s.plan(win,true).args;
    assert.equal(b.at(-1),'protocol-v1');assert.ok(!b.includes('-n'));
    assert.deepEqual(b,[...a.slice(0,-1).filter(x=>x!=='-n'),'protocol-v1']);
    assert.throws(()=>s.plan(win,'id'),/INVALID_SSH_PROBE_MODE/);
});
test('protocol probe requires explicit approval and Windows',()=>{
    assert.throws(()=>s.protocolProbe(),/APPROVAL/);
    if(process.platform!=='win32')assert.throws(()=>s.protocolProbe({approved:true,fingerprint:'SHA256:'+'A'.repeat(43)}),/WINDOWS_ONLY/);
});
test('protocol accepts only correlated unknown status without granting execution',()=>{
    const r=s.interpretProtocol(child,req);
    assert.equal(r.status,'PROTOCOL_PROBE_PASS');assert.equal(r.workerProtocolConnected,true);
    assert.equal(r.outcome,'unknown');assert.equal(r.workerReason,'JOB_UNKNOWN');
    assert.equal(r.requestId,req.requestId);assert.equal(r.jobId,req.jobId);
    assert.equal(r.agentInvoked,false);assert.equal(r.productionGate,'BLOCKED');
    const other=wire.createRequest('status',req.jobId);
    assert.equal(s.interpretProtocol(child,other).reason,'SSH_INVALID_PROTOCOL_REPLY');
    assert.throws(()=>s.interpretProtocol(child,wire.createRequest('start-smoke',req.jobId)),/STATUS_ONLY/);
});
test('protocol fails closed on unexpected replies, errors and untrusted output',()=>{
    for(const stdout of [Buffer.from('private diagnostic'),Buffer.concat([child.stdout,Buffer.from('\n')]),Buffer.from(child.stdout.toString().replace('JOB_UNKNOWN','secret'))]){
        const r=s.interpretProtocol({...child,stdout},req);assert.equal(r.reason,'SSH_INVALID_PROTOCOL_REPLY');assert.doesNotMatch(JSON.stringify(r),/secret|private/);assert.equal(r.workerProtocolConnected,false);
    }
    for(const [change,reason] of [[{status:64},'SSH_EXIT_NONZERO'],[{stderr:Buffer.from('secret')},'SSH_UNEXPECTED_STDERR'],[{stdout:Buffer.alloc(4097)},'SSH_OUTPUT_LIMIT'],[{error:{code:'ETIMEDOUT'}},'SSH_TIMEOUT']]) assert.equal(s.interpretProtocol({...child,...change},req).reason,reason);
    const rejected=wire.createReply(req,{outcome:'rejected',reason:'POLICY_BLOCKED'});
    assert.equal(s.interpretProtocol({...child,stdout:wire.encodeReply(rejected)},req).reason,'SSH_UNEXPECTED_PROTOCOL_OUTCOME');
});
test('bounded subprocess passes exact bytes via stdin and rejects oversized or non-buffer input',()=>{
    const input=wire.encodeRequest(req);
    const r=s.boundedSpawn(process.execPath,['-e','process.stdin.pipe(process.stdout)'],process.env,process.cwd(),input);
    assert.equal(r.status,0);assert.deepEqual(r.stdout,input);
    assert.throws(()=>s.boundedSpawn(process.execPath,[],process.env,process.cwd(),Buffer.alloc(4097)),/INVALID_INPUT/);
    assert.throws(()=>s.boundedSpawn(process.execPath,[],process.env,process.cwd(),'text'),/INVALID_INPUT/);
});
