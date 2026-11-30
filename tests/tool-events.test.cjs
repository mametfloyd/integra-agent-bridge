'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const path=require('node:path');
const os=require('node:os');
const {tracker}=require('../src/tool-events.cjs');
const stage=path.join(os.tmpdir(),'integra-stage');
const files=['index.html','styles.css'];
const event=(name,step,state,target,key='file_path')=>({tool_name:name,step_index:step,state,tool_info:{name,parameters:target===undefined?{}:{[key]:target}}});
function pair(t,name,step,file,key){for(const state of ['ACTIVE','DONE'])assert.equal(t.ingest(event(name,step,state,path.join(stage,file),key)),null);}
test('stream accepts two writes and a scoped edit, requires completed edit',()=>{const t=tracker(stage,files);pair(t,'write_file',1,files[0]);pair(t,'write_file',2,files[1],'TargetFile');assert.equal(t.ingest(event('edit_file',3,'ACTIVE',path.join(stage,files[0]),'path')),null);assert.equal(t.complete(),false);assert.equal(t.ingest(event('edit_file',3,'DONE',undefined)),null);assert.equal(t.complete(),true);});
test('rejects out-of-scope edit at ACTIVE',()=>{const t=tracker(stage,files);assert.equal(t.ingest(event('edit_file',1,'ACTIVE',path.join(stage,'extra.txt'))),'TOOL_TARGET_OUT_OF_SCOPE');assert.equal(t.complete(),false);});
test('rejects unknown target schema and relative paths',()=>{assert.equal(tracker(stage,files).ingest(event('edit_file',1,'ACTIVE',path.join(stage,files[0]),'content')),'TOOL_TARGET_UNRECOGNIZED');assert.equal(tracker(stage,files).ingest(event('edit_file',1,'ACTIVE',files[0])),'INVALID_TOOL_TARGET');});
test('rejects changed target and unpaired completion',()=>{const t=tracker(stage,files);assert.equal(t.ingest(event('edit_file',1,'ACTIVE',path.join(stage,files[0]))),null);assert.equal(t.ingest(event('edit_file',1,'DONE',path.join(stage,files[1]))),'TOOL_STEP_MISMATCH');assert.equal(tracker(stage,files).ingest(event('write_file',2,'DONE',path.join(stage,files[0]))),'TOOL_COMPLETION_WITHOUT_START');});
test('rejects terminal, tool errors and outside reads',()=>{assert.equal(tracker(stage,files).ingest(event('run_command',1,'ACTIVE',stage)),'UNEXPECTED_TOOL');assert.equal(tracker(stage,files).ingest(event('edit_file',1,'ERROR',path.join(stage,files[0]))),'TOOL_REPORTED_ERROR');assert.equal(tracker(stage,files).ingest(event('read_file',1,'ACTIVE',path.join(stage,'..','protected.txt'))),'TOOL_TARGET_OUT_OF_SCOPE');});
test('rejects conflicting path parameters and does not mistake content for target',()=>{const t=tracker(stage,files);const e=event('edit_file',1,'ACTIVE',path.join(stage,files[0]));e.tool_info.parameters.TargetFile=path.join(stage,files[1]);assert.equal(t.ingest(e),'TOOL_TARGET_OUT_OF_SCOPE');});
