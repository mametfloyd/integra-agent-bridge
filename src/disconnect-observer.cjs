'use strict';
// Internal lab helper: stop only the child we created, never a supplied PID.
const {spawn}=require('node:child_process');
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const hex=/^[0-9a-f]{64}$/;
function parseReady(line){
  if(!line.startsWith('DISCONNECT_READY '))return null;
  const r=JSON.parse(line.slice(17));
  if(!r||Object.keys(r).sort().join(',')!=='checkpoint,jobId,pid,requestId,start'||
    typeof r.jobId!=='string'||!uuid.test(r.jobId)||typeof r.requestId!=='string'||!uuid.test(r.requestId)||
    !Number.isSafeInteger(r.pid)||r.pid<2||typeof r.start!=='string'||!/^\d{1,20}$/.test(r.start)||
    !r.checkpoint||Object.keys(r.checkpoint).sort().join(',')!=='count,head'||r.checkpoint.count!==2||
    typeof r.checkpoint.head!=='string'||!hex.test(r.checkpoint.head))throw Error('INVALID_READY');
  return r;
}
function observe(exe,args,options={}){
  return new Promise((resolve,reject)=>{
    const child=spawn(exe,args,{cwd:options.cwd,stdio:['inherit','pipe','inherit'],shell:false,windowsHide:false});
    let data='',ready=null,failure=null,requested=false,total=0;
    const stop=()=>{if(child.exitCode===null&&child.signalCode===null) return child.kill('SIGKILL');return false;};
    const timer=setTimeout(()=>{failure=Error('READY_TIMEOUT');stop();},options.timeout||120000);
    child.on('error',e=>{failure=e;});
    child.stdout.on('data',chunk=>{
      if(failure)return;
      try{
        total+=chunk.length;
        data+=chunk.toString('utf8');
        if(total>16384)throw Error('OUTPUT_LIMIT');
        let pos;
        while((pos=data.indexOf('\n'))>=0){
          const line=data.slice(0,pos).replace(/\r$/,'');data=data.slice(pos+1);
          const r=parseReady(line);
          if(!r)continue;
          if(ready)throw Error('DUPLICATE_READY');
          ready=r;requested=stop();
          if(!requested)throw Error('DISCONNECT_NOT_REQUESTED');
        }
      }catch(e){failure=e;stop();}
    });
    child.on('close',(code,sig)=>{
      clearTimeout(timer);
      if(failure)return reject(failure);
      if(!ready||!requested||sig!=='SIGKILL'||code!==null)return reject(Error('DISCONNECT_NOT_CONFIRMED'));
      resolve({ready,code,signal:sig});
    });
  });
}
module.exports={parseReady,observe};
