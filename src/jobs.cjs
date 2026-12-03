'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
function jobDir(root,id){if(!UUID.test(id))throw Error('INVALID_JOB_ID');return path.join(root,'jobs',id);}
function append(dir,type,details={}){fs.appendFileSync(path.join(dir,'audit.ndjson'),JSON.stringify({at:new Date().toISOString(),type,...details})+'\n');}
function read(root,id){const dir=jobDir(root,id); const meta=JSON.parse(fs.readFileSync(path.join(dir,'job.json'),'utf8'));const events=fs.readFileSync(path.join(dir,'audit.ndjson'),'utf8').trim().split('\n').map(JSON.parse);return {...meta,status:events.at(-1).type,events};}
function create(root){const id=randomUUID(), dir=jobDir(root,id);fs.mkdirSync(path.dirname(dir),{recursive:true});fs.mkdirSync(dir);fs.writeFileSync(path.join(dir,'job.json'),JSON.stringify({id,type:'dummy-add-v3',createdAt:new Date().toISOString()},null,2),{flag:'wx'});append(dir,'QUEUED');return read(root,id);}
function list(root){const dir=path.join(root,'jobs');if(!fs.existsSync(dir))return [];return fs.readdirSync(dir).filter(x=>UUID.test(x)).map(id=>read(root,id));}
async function run(root,id,approved,runner){if(approved!==true)throw Error('EXPLICIT_APPROVAL_REQUIRED');if(runner===liveRunner||typeof runner!=='function')throw Error('LIVE_EXECUTION_DISABLED');fs.mkdirSync(root,{recursive:true});const lock=path.join(root,'worker.lock');let fd;try{fd=fs.openSync(lock,'wx');}catch(e){if(e.code==='EEXIST')throw Error('WORKER_LOCKED: inspect previous worker before manual recovery');throw e;}try{fs.writeFileSync(fd,JSON.stringify({pid:process.pid,at:new Date().toISOString()}));const current=read(root,id);if(current.status!=='QUEUED')throw Error('JOB_NOT_QUEUED');const dir=jobDir(root,id);append(dir,'APPROVED',{scope:'dummy-add-v3',source:'local-cli'});append(dir,'RUNNING');try{const result=await runner(dir);if(result!==true)throw Error('RUNNER_NOT_VERIFIED');append(dir,'PASSED');}catch(e){append(dir,'FAILED',{reason:String(e.message||'RUNNER_FAILED').slice(0,200)});}return read(root,id);}finally{fs.closeSync(fd);fs.unlinkSync(lock);}}
async function liveRunner(){throw Error('LIVE_EXECUTION_DISABLED');}
module.exports={create,read,list,run,liveRunner};
