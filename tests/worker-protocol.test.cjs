'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const p=require('../src/worker-protocol.cjs');
const job='12345678-1234-4123-8123-123456789abc';
const id='abcdefab-1234-4123-8123-123456789abc';
const req=op=>p.createRequest(op,job,id);
const snap=(state='RUNNING',revision=2,evidenceDigest=null)=>({state,revision,evidenceDigest});
const rep=(r,s)=>p.createReply(r,{outcome:'snapshot',snapshot:s});
const round=(r,v)=>p.decodeReply(p.encodeReply(v),r);
test('fixed requests round-trip with stable canonical digest',()=>{
  for(const op of p.operations){const r=req(op);assert.deepEqual(p.decodeRequest(p.encodeRequest(r)),r);assert.match(p.requestDigest(r),/^[0-9a-f]{64}$/);}
  assert.notEqual(p.requestDigest(req('status')),p.requestDigest(req('cancel')));
});
test('request rejects unknown operation, version, identity and arbitrary parameters',()=>{
  for(const bad of [{...req('status'),prompt:'hello'},{...req('status'),command:'ls'},{...req('status'),path:'/tmp'},{...req('status'),operation:'shell'},{...req('status'),version:2},{...req('status'),jobId:'../job'},{...req('status'),requestId:'x'}])assert.throws(()=>p.encodeRequest(bad),/INVALID_/);
});
test('single bounded canonical frame required including rejection of duplicate keys',()=>{
  const b=p.encodeRequest(req('status')),s=b.toString();
  for(const bad of [Buffer.from(s.trim()),Buffer.concat([b,b]),Buffer.from(s.replace('\n','\r\n')),Buffer.from(' '+s),Buffer.from(s.replace('"version":1','"version":1,"version":1')),Buffer.from([0xff,10]),Buffer.alloc(p.MAX_FRAME_BYTES+1,65)])assert.throws(()=>p.decodeRequest(bad));
  assert.throws(()=>p.decodeRequest(s),/BUFFER_REQUIRED/);
});
test('running and terminal snapshots have distinct evidence requirements',()=>{
  const r=req('status');assert.deepEqual(round(r,rep(r,snap())).snapshot,snap());
  for(const state of ['SUCCEEDED','FAILED','CANCELLED','TIMED_OUT'])assert.equal(round(r,rep(r,snap(state,3,'a'.repeat(64)))).snapshot.state,state);
  for(const s of [snap('SUCCEEDED'),snap('RUNNING',1,'a'.repeat(64)),snap('RUNNING',0),snap('RUNNING',1.1),snap('RUNNING',Number.MAX_SAFE_INTEGER+1),snap('SUCCESS')])assert.throws(()=>rep(r,s),/INVALID_WORKER_SNAPSHOT/);
});
test('unknown and rejected replies are not terminal execution states',()=>{
  const r=req('status');for(const [outcome,reason] of [['unknown','JOB_UNKNOWN'],['rejected','BUSY'],['rejected','POLICY_BLOCKED']]){const v=round(r,p.createReply(r,{outcome,reason}));assert.equal(v.snapshot,null);assert.equal(v.outcome,outcome);}
  assert.throws(()=>p.createReply(r,{outcome:'unknown',reason:'BUSY'}));
  assert.throws(()=>p.createReply(r,{outcome:'rejected',reason:'BUSY',snapshot:snap()}));
});
test('response must match request id, job id and operation',()=>{
  const r=req('status'),v=rep(r,snap());
  for(const mismatch of [{...r,requestId:job},{...r,jobId:id},{...r,operation:'cancel'}])assert.throws(()=>round(mismatch,v),/CORRELATION_MISMATCH/);
});
test('reply rejects extra fields, invalid version, and noncanonical bytes',()=>{
  const r=req('status'),v=rep(r,snap());
  assert.throws(()=>p.encodeReply({...v,stdout:'secret'}));assert.throws(()=>p.encodeReply({...v,version:3}));
  const b=p.encodeReply(v);assert.throws(()=>p.decodeReply(Buffer.from(b.toString().replace('"kind":"reply"','"kind":"reply","kind":"reply"')),r),/NONCANONICAL/);
});
