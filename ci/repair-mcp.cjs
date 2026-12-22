'use strict';
// The host provides a trusted call(name, args, signal) returning structured MCP values.
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {setTimeout:delay}=require('node:timers/promises');
const {repair}=require('../src/pair-repair.cjs');
const pin='4b4ee49aa087113de235974d0a29234193dd938e8cd33b3654013a48c1ff5b34';

function transport(call,wait=delay){
    async function invoke(name,args){
        const controller=new AbortController();
        let timer;
        try{
            const timeout=new Promise((_,reject)=>{
                timer=setTimeout(()=>{controller.abort();reject(Error('TIMEOUT'));},30000);
            });
            return await Promise.race([call(name,args,controller.signal),timeout]);
        }finally{clearTimeout(timer);}
    }
    return {
        async submit(req){
            const health=await invoke('bridge_health',{});
            if(health.readyForLiveProbe!==true||health.reviewPolicyPresent!==true||
                !health.projects.includes(req.project))throw Error('UNAVAILABLE');
            return invoke('submit_review',req);
        },
        async result(id){
            const args={job_id:id};
            const end=Date.now()+240000;
            for(let i=0;i<24&&Date.now()<end;i++){
                const s=await invoke('get_task_status',args);
                if(s.id!==id)throw Error('WRONG_JOB');
                if(s.status==='succeeded')return invoke('get_task_result',args);
                if(!['running','queued'].includes(s.status))throw Error('STOP');
                await wait(10000);
            }
            throw Error('POLL_LIMIT');
        }
    };
}
function runCurrent(call){
    return repair(fs.readFileSync(path.join(__dirname,'review-pair.json')),pin,
        path.join(os.homedir(),'.integra-pair-repairs'),transport(call));
}
module.exports={runCurrent,transport};
