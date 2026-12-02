'use strict';
// Explicit Linux/Debian interoperability check, separate from npm test (no Python required on Windows).
const assert=require('node:assert/strict');
const {spawnSync}=require('node:child_process');
const path=require('node:path');
const wire=require('../src/worker-protocol.cjs');
const file=path.join(__dirname,'transport-protocol.py');
function run(input){return spawnSync('/usr/bin/python3',['-I',file],{input,timeout:3000,maxBuffer:4096,env:{},shell:false});}
const job='12345678-1234-4123-8123-123456789abc';
let count=0;
for(const operation of wire.operations){
    const req=wire.createRequest(operation,job), c=run(wire.encodeRequest(req));
    assert.equal(c.status,0);assert.equal(c.stderr.length,0);
    const expected=wire.createReply(req,operation==='status'?{outcome:'unknown',reason:'JOB_UNKNOWN'}:{outcome:'rejected',reason:'POLICY_BLOCKED'});
    assert.deepEqual(c.stdout,wire.encodeReply(expected));assert.deepEqual(wire.decodeReply(c.stdout,req),expected);
    count++;
}
const req=wire.createRequest('status',job), frame=wire.encodeRequest(req),str=frame.toString();
const invalid=[Buffer.alloc(0),Buffer.alloc(4097,65),Buffer.concat([frame,frame]),Buffer.from(str.trim()),Buffer.from(str.replace('\n','\r\n')),Buffer.concat([Buffer.from([0xef,0xbb,0xbf]),frame]),Buffer.from(str.replace('"version":1','"version":true')),Buffer.from(str.replace('"version":1','"version":1.0')),Buffer.from(str.replace('"version":1','"version":1,"version":1')),Buffer.from(str.replace('"kind":"request"','"kind":"request","extra":1')),Buffer.from(str.replace('"status"','"shell"')),Buffer.from(str.replace(job,job.toUpperCase())),Buffer.from(str.replace('"kind":"request",','"kind": "request",')),Buffer.from([0xff,0x0a]),Buffer.from(str.replace('"status"','"\\u0073tatus"')),Buffer.from(JSON.stringify({kind:req.kind,version:1,requestId:req.requestId,jobId:req.jobId,operation:req.operation})+'\n')];
for(const b of invalid){const c=run(b);assert.equal(c.status,64);assert.equal(c.stdout.length,0);assert.equal(c.stderr.toString(),'PROTOCOL_FRAME_DENIED\n');count++;}
console.log(`CROSS_LANGUAGE_PROTOCOL_PASS ${count}/${count}`);
