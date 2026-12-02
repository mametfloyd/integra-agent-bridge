'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const s=require('../src/ssh-transport.cjs'),w=require('../src/worker-protocol.cjs');
const fixture=s.LAB_FIXTURES[0],req=w.createRequest('status',fixture.jobId);
const child={status:0,signal:null,stderr:Buffer.alloc(0),stdout:w.encodeReply(w.createReply(req,{outcome:'snapshot',snapshot:fixture.snapshot}))};
test('lifecycle probe requires explicit approval and fixed Windows context',()=>{assert.throws(()=>s.lifecycleProbe(),/APPROVAL/);if(process.platform!=='win32')assert.throws(()=>s.lifecycleProbe({approved:true,fingerprint:'SHA256:'+'A'.repeat(43)}),/WINDOWS_ONLY/);});
test('sealed fixture accepts exact correlated synthetic status only',()=>{assert.equal(s.interpretLifecycle(child,req,fixture).ok,true);assert.throws(()=>s.interpretLifecycle(child,w.createRequest('start-smoke',fixture.jobId),fixture),/STATUS_ONLY/);assert.equal(s.interpretLifecycle(child,w.createRequest('status',fixture.jobId),fixture).reason,'SSH_INVALID_PROTOCOL_REPLY');});
test('sealed fixture denies drift, unknown and subprocess failures',()=>{for(const r of [w.createReply(req,{outcome:'unknown',reason:'JOB_UNKNOWN'}),w.createReply(req,{outcome:'snapshot',snapshot:s.LAB_FIXTURES[1].snapshot})])assert.equal(s.interpretLifecycle({...child,stdout:w.encodeReply(r)},req,fixture).reason,'SSH_UNEXPECTED_LAB_SNAPSHOT');assert.equal(s.interpretLifecycle({...child,status:255},req,fixture).reason,'SSH_EXIT_NONZERO');});
