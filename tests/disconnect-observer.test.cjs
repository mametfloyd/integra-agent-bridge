'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const {parseReady,observe}=require('../src/disconnect-observer.cjs');
const r={jobId:'a0000000-0000-4000-8000-000000000000',requestId:'b0000000-0000-4000-8000-000000000000',pid:123,start:'456',checkpoint:{count:2,head:'a'.repeat(64)}};
const line='DISCONNECT_READY '+JSON.stringify(r);
test('disconnect ready strict frame',()=>{assert.deepEqual(parseReady(line),r);assert.equal(parseReady('ordinary'),null);for(const bad of [{...r,pid:0},{...r,extra:1},{...r,checkpoint:{count:3,head:'a'.repeat(64)}}])assert.throws(()=>parseReady('DISCONNECT_READY '+JSON.stringify(bad)));});
test('observer kills only its own active child after marker',async()=>{const result=await observe(process.execPath,['-e',`console.log(${JSON.stringify(line)});setInterval(()=>{},1000)`],{timeout:5000});assert.deepEqual(result.ready,r);assert.notEqual(result.code,0);});
test('observer denies natural exit before ready',async()=>{await assert.rejects(observe(process.execPath,['-e','process.exit(0)'],{timeout:5000}),/DISCONNECT_NOT_CONFIRMED/);});
test('observer rejects malformed marker',async()=>{await assert.rejects(observe(process.execPath,['-e','console.log("DISCONNECT_READY {}");setInterval(()=>{},1000)'],{timeout:5000}),/INVALID_READY/);});
