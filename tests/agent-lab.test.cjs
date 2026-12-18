'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const cli=require.resolve('../src/agent-lab.cjs');
const run=(...args)=>require('node:child_process').spawnSync(process.execPath,[cli,...args],{
    encoding:'utf8',env:{...process.env,LAB_FAKE_CANARY:'synthetic'},timeout:18000});
test('fixed worker verifies output without live authorization',()=>{
    const r=run('--fixed-smoke');assert.equal(r.status,0,r.stderr);
    const info=JSON.parse(r.stdout);
    assert.equal(info.status,'FIXED_WORKER_PASS');
    assert.equal(info.dispatchAuthorized,false);
    assert.equal(info.osIsolation,'NOT_VERIFIED');
    assert.equal(info.agentInvoked,false);
});
test('worker refuses prompts and user operations',()=>{
    for(const args of [[],['--fixed-smoke','extra'],['run']]){
        assert.match(run(...args).stderr,/FIXED_SMOKE_ONLY/);
    }
});
