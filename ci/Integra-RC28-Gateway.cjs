'use strict';
const {spawn} = require('node:child_process');
const {createInterface} = require('node:readline');
const {createRelay} = require('./Integra-RC27-Relay.cjs');

function gateway(router, up, down) {
    const local = router.listTools();
    const names = new Set(local.map(t=>t.name));
    const lists = new Set();
    let ready = false, started = false, probe = null;
    function discover(){
        if(probe || lists.size>=32)return;
        probe='rc32-'+require('node:crypto').randomUUID();
        lists.add(probe);
        up({jsonrpc:'2.0',method:'tools/list',id:probe,params:{}});
    }
    function incoming(m) {
        // A reconnected client may retain its catalog and omit tools/list.
        if(m.method==='notifications/initialized' && m.id===undefined && m.jsonrpc==='2.0' && !started){
            started=true;
            up(m);
            if(!ready && !lists.size)discover();
            return;
        }
        if (m.method === 'tools/list' && m.id != null) {
            if (lists.size >= 32 || lists.has(m.id)) {
                return down({jsonrpc:'2.0',id:m.id,error:{code:-32600,message:'Invalid pending list'}});
            }
            lists.add(m.id);
        }
        if (m.method !== 'tools/call' || !names.has(m.params?.name)) return up(m);
        if (m.id == null) return;
        const reply = (obj,isError)=>down({jsonrpc:'2.0',id:m.id,
            result:{content:[{type:'text',text:JSON.stringify(obj)}],isError}});
        try {
            if (!ready) return reply({error:'REFRESH_TOOLS_REQUIRED'},true);
            if (m.jsonrpc !== '2.0' ||
                !(typeof m.id === 'string' || Number.isSafeInteger(m.id))) throw Error();
            return reply(router.callTool(m.params.name,m.params.arguments),false);
        } catch (e) {
            const allowed = ['NOT_SUBMITTED','WRONG_TASK','CONFIG_CONFLICT','LOCAL_REVIEW_REQUIRED','RECONCILE_REQUIRED'];
            return reply({error:allowed.includes(e.code)?e.code:'RELAY_BLOCKED'},true);
        }
    }
    function outgoing(m) {
        if (!m.method && lists.delete(m.id)) {
            const tools = m.result?.tools;
            ready = !m.error && Array.isArray(tools) && !m.result.nextCursor &&
                tools.some(t=>t?.name==='bridge_health') && tools.some(t=>t?.name==='get_task_result') &&
                tools.every(t=>typeof t?.name==='string' && !names.has(t.name));
            if(m.id===probe){
                probe=null;
                return;
            }
            if (ready) m.result.tools = tools.concat(local);
            else if (Array.isArray(tools) && tools.some(t=>names.has(t?.name))) {
                return down({jsonrpc:'2.0',id:m.id,error:{code:-32603,message:'Tool collision'}});
            }
        }
        down(m);
    }
    return {incoming,outgoing};
}

// Local launcher supplies the verified original entry and unchanged arguments.
function serve(entry,args,root,router=createRelay('controller',root,'job.json')) {
    const child = spawn(process.execPath,[entry,...args],{stdio:['pipe','pipe','inherit'],windowsHide:true});
    const send = stream=>m=>stream.write(JSON.stringify(m)+'\n');
    const bridge = gateway(router,send(child.stdin),send(process.stdout));
    let closing=false;
    function stop() {
        if (closing) return;
        closing=true;
        router.close?.();
        child.stdin.end();
        setTimeout(()=>child.kill(),4000).unref();
    }
    function read(stream,fn) {
        const rl=createInterface({input:stream});
        rl.on('line',line=>{
            if (closing) return;
            try {fn(JSON.parse(line));} catch {stop();}
        });
        return rl;
    }
    read(process.stdin,bridge.incoming).on('close',stop);
    read(child.stdout,bridge.outgoing);
    child.on('error',()=>process.exit(1));
    child.on('close',code=>process.exit(code??1));
    child.stdin.on('error',stop);
    process.once('SIGINT',stop);
    process.once('SIGTERM',stop);
}
module.exports={gateway,serve};
