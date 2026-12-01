'use strict';
// Phase 4C.1a: pure wire codec. No network, credentials, subprocess or execution.
const {randomUUID,createHash}=require('node:crypto');
const {TextDecoder}=require('node:util');
const VERSION=1, MAX_FRAME_BYTES=4096;
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const SHA=/^[0-9a-f]{64}$/;
const operations=Object.freeze(['start-smoke','status','cancel']);
const states=Object.freeze(['ACCEPTED','RUNNING','SUCCEEDED','FAILED','CANCELLED','TIMED_OUT']);
const terminal=new Set(states.slice(2));
const outcomes=['snapshot','unknown','rejected'];
const reasons=['JOB_UNKNOWN','REQUEST_REJECTED','BUSY','POLICY_BLOCKED'];
function fail(code){throw Error(code);}
function exact(obj,keys){
  if(!obj||typeof obj!=='object'||Array.isArray(obj)||Object.getPrototypeOf(obj)!==Object.prototype||Object.keys(obj).length!==keys.length||keys.some(k=>!Object.hasOwn(obj,k)))fail('INVALID_PROTOCOL_FIELDS');
}
function uuid(v){return typeof v==='string'&&UUID.test(v);}
function digest(v){return typeof v==='string'&&SHA.test(v);}
function request(value){
  exact(value,['version','kind','requestId','jobId','operation']);
  const {version,kind,requestId,jobId,operation}=value;
  if(version!==VERSION||kind!=='request'||!uuid(requestId)||!uuid(jobId)||!operations.includes(operation))fail('INVALID_WORKER_REQUEST');
  return {version,kind,requestId,jobId,operation};
}
function createRequest(operation,jobId,requestId=randomUUID()){
  return request({version:VERSION,kind:'request',requestId,jobId,operation});
}
function snapshot(v){
  exact(v,['state','revision','evidenceDigest']);
  const {state,revision,evidenceDigest}=v;
  if(!states.includes(state)||!Number.isSafeInteger(revision)||revision<1||(terminal.has(state)?!digest(evidenceDigest):evidenceDigest!==null))fail('INVALID_WORKER_SNAPSHOT');
  return {state,revision,evidenceDigest};
}
function reply(value){
  exact(value,['version','kind','requestId','jobId','operation','outcome','snapshot','reason']);
  const {version,kind,requestId,jobId,operation,outcome,reason}=value;
  if(version!==VERSION||kind!=='reply'||!uuid(requestId)||!uuid(jobId)||!operations.includes(operation)||!outcomes.includes(outcome))fail('INVALID_WORKER_REPLY');
  if(outcome==='snapshot'){
    if(reason!==null)fail('INVALID_WORKER_REPLY');
    return {version,kind,requestId,jobId,operation,outcome,snapshot:snapshot(value.snapshot),reason};
  }
  if(value.snapshot!==null||(outcome==='unknown'?reason!=='JOB_UNKNOWN':!reasons.slice(1).includes(reason)))fail('INVALID_WORKER_REPLY');
  return {version,kind,requestId,jobId,operation,outcome,snapshot:null,reason};
}
function createReply(req,{outcome,snapshot:state=null,reason=null}){
  const r=request(req);
  return reply({version:VERSION,kind:'reply',requestId:r.requestId,jobId:r.jobId,operation:r.operation,outcome,snapshot:state,reason});
}
function frame(obj,validate){
  const bytes=Buffer.from(JSON.stringify(validate(obj))+'\n','utf8');
  if(bytes.length>MAX_FRAME_BYTES)fail('WORKER_FRAME_TOO_LARGE');
  return bytes;
}
function decode(bytes,validate){
  if(!Buffer.isBuffer(bytes))fail('WORKER_FRAME_BUFFER_REQUIRED');
  if(bytes.length>MAX_FRAME_BYTES)fail('WORKER_FRAME_TOO_LARGE');
  if(!bytes.length||bytes.at(-1)!==10||bytes.indexOf(10)!==bytes.length-1)fail('INVALID_WORKER_FRAME');
  let obj;
  try{obj=JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes));}catch{fail('INVALID_WORKER_JSON');}
  const valid=validate(obj);
  // Canonical bytes reject duplicate keys, whitespace, CRLF, and alternate encodings.
  if(!frame(valid,validate).equals(bytes))fail('NONCANONICAL_WORKER_FRAME');
  return valid;
}
const encodeRequest=v=>frame(v,request);
const decodeRequest=b=>decode(b,request);
const encodeReply=v=>frame(v,reply);
function decodeReply(bytes,expected){
  const r=request(expected),v=decode(bytes,reply);
  for(const k of ['requestId','jobId','operation'])if(v[k]!==r[k])fail('WORKER_REPLY_CORRELATION_MISMATCH');
  return v;
}
// Digest binds canonical bytes for future audit; it is not a signature.
const requestDigest=v=>createHash('sha256').update(encodeRequest(v)).digest('hex');
module.exports={VERSION,MAX_FRAME_BYTES,operations,states,createRequest,createReply,encodeRequest,decodeRequest,encodeReply,decodeReply,requestDigest};
