'use strict';
const {randomUUID}=require('node:crypto');
const {collectFrom}=require('./ci-receipt.cjs');
const {setTimeout:delay}=require('node:timers/promises');
const {isDeepStrictEqual:equal}=require('node:util');

function decode(m){
    const r=m.result, c=r?.content;
    if(m.jsonrpc!=='2.0'||Object.hasOwn(m,'error')||Object.hasOwn(m,'method')||
       !Array.isArray(c)||c.length!==1||c[0]?.type!=='text'||
       (Object.hasOwn(r,'isError')&&r.isError!==false)||
       typeof c[0].text!=='string'||Buffer.byteLength(c[0].text)>131072) throw Error();
    const data=JSON.parse(c[0].text);
    if(!data||typeof data!=='object'||Array.isArray(data)||
       (Object.hasOwn(r,'structuredContent')&&!equal(data,r.structuredContent))) throw Error();
    return data;
}

// One channel per proxy lifetime. Even late internal responses stay private.
function channel(send,timeout=5000){
    const prefix='receipt-'+randomUUID()+'-';
    const controller=new AbortController();
    const {signal}=controller;
    let pending,started=false,seq=0;
    function finish(data){
        if(!pending) return;
        const item=pending;
        pending=undefined;
        clearTimeout(item.timer);
        if(data) item.resolve(data);
        else item.reject(Error('MCP_UNAVAILABLE'));
    }
    function close(){
        controller.abort();
        finish();
    }
    function consume(m){
        if(typeof m?.id!=='string'||!m.id.startsWith(prefix)) return false;
        if(m.id===pending?.id){
            try { finish(decode(m)); } catch { finish(); }
        }
        return true;
    }
    function request(name,job_id){
        signal.throwIfAborted();
        if(pending) throw Error();
        return new Promise((resolve,reject)=>{
            const id=prefix+(++seq);
            pending={id,resolve,reject,timer:setTimeout(()=>finish(),timeout)};
            try { send({jsonrpc:'2.0',id,method:'tools/call',params:{name,arguments:{job_id}}}); }
            catch { finish(); }
        });
    }
    async function read(id,inspect){
        const status=await request('get_task_status',id);
        signal.throwIfAborted();
        if(Object.hasOwn(status,'result')) throw Error();
        if(inspect(status)!=='GET_RESULT') return status;
        const result=await request('get_task_result',id);
        signal.throwIfAborted();
        if(result.status!=='succeeded'||!Object.hasOwn(result,'result')) throw Error();
        return result;
    }
    async function start(dir,key,base,head){
        if(started) throw Error('ALREADY_STARTED');
        started=true;
        const deadline=setTimeout(close,180000);
        try { return await collectFrom(dir,key,base,head,read,()=>delay(5000,null,{signal})); }
        finally { clearTimeout(deadline); close(); }
    }
    return {start,consume,close};
}
module.exports={channel};
