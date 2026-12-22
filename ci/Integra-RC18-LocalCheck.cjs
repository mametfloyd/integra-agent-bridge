'use strict';
// Fixed, offline rehearsal. No live server, tunnel config, model or external addresses.
const fs=require('node:fs'),os=require('node:os'),net=require('node:net');
const path=require('node:path'),cp=require('node:child_process');
const {createHash,randomBytes}=require('node:crypto');
const {once}=require('node:events');
const {createInterface}=require('node:readline');
const proxyName='integra-phasea-053.cjs';
const pinned='baad7f7a14777d036c57781996c078a735cad323b70440baf898428ce1bc091d';
const hash=data=>createHash('sha256').update(data).digest('hex');
function check(condition,code){if(!condition)throw Error(code);}
function readPinned(file){
    const s=fs.lstatSync(file);
    check(s.isFile()&&s.nlink===1&&s.size===102689&&!path.relative(fs.realpathSync.native(file),file),'FILE_INVALID');
    const bytes=fs.readFileSync(file);
    check(hash(bytes)===pinned,'PIN_MISMATCH');
    return bytes;
}
function cleanEnv(root){
    const env={HOME:root,USERPROFILE:root,TEMP:root,TMP:root};
    if(process.platform==='win32'){
        env.SystemRoot=process.env.SystemRoot;
        env.windir=process.env.SystemRoot;
        env.PATH=path.join(process.env.SystemRoot,'System32');
    }
    return env;
}
const fixture=`
import {createInterface} from 'node:readline';
for await(const line of createInterface({input:process.stdin})){
  const m=JSON.parse(line);
  if(m.method==='notifications/initialized')continue;
  let result;
  if(m.method==='initialize')result={protocolVersion:'2025-03-26',capabilities:{tools:{}},serverInfo:{name:'fixture',version:'1'}};
  else if(m.method==='tools/list')result={tools:['bridge_health','submit_review','get_task_status','get_task_result','cancel_task'].map(name=>({name}))};
  else if(m.method==='tools/call'&&m.params.name==='bridge_health')
    result={content:[{type:'text',text:JSON.stringify({synthetic:true,nonce:m.params.arguments.nonce,
      envClean:!Object.hasOwn(process.env,'INTEGRA_CANARY')})}]};
  else process.exit(2);
  console.log(JSON.stringify({jsonrpc:'2.0',id:m.id,result}));
}`;
async function roundtrip(root,proxy){
    const server=path.join(root,'server.mjs');
    fs.writeFileSync(server,fixture,{flag:'wx'});
    const cfg=path.join(root,'fixture.json');
    fs.writeFileSync(cfg,'{}',{flag:'wx'});
    const child=cp.spawn(process.execPath,[proxy,'--config',cfg],{env:cleanEnv(root),cwd:root,
        windowsHide:true,stdio:['pipe','pipe','ignore']});
    const exited=once(child,'close');
    child.stdin.on('error',()=>{});
    const timer=setTimeout(()=>child.kill(),15000);
    try{
        const input=createInterface({input:child.stdout})[Symbol.asyncIterator]();
        const send=(id,method,params={})=>child.stdin.write(JSON.stringify({jsonrpc:'2.0',id,method,params})+'\n');
        async function reply(id){
            const {value,done}=await input.next();
            check(!done&&value.length<32768,'PROXY_REPLY');
            const m=JSON.parse(value);
            check(m.id===id&&!m.error&&m.result,'PROXY_RPC');
            return m.result;
        }
        send(1,'initialize',{protocolVersion:'2025-03-26',clientInfo:{name:'lab',version:'1'},capabilities:{}});
        check((await reply(1)).serverInfo.name==='fixture','PROXY_INIT');
        send(undefined,'notifications/initialized');
        send(2,'tools/list');
        const names=(await reply(2)).tools.map(t=>t.name);
        check(names.length===9&&new Set(names).size===9&&['create_integra_draft','create_integra_multidraft',
            'integra_text_repair','integra_verify_audited'].every(x=>names.includes(x)),'PROXY_TOOLS');
        const nonce=randomBytes(16).toString('hex');
        send(3,'tools/call',{name:'bridge_health',arguments:{nonce}});
        const result=JSON.parse((await reply(3)).content[0].text);
        check(result.synthetic===true&&result.nonce===nonce&&result.envClean===true,'PROXY_RESPONSE');
        child.stdin.end();
        check((await exited)[0]===0,'PROXY_SHUTDOWN');
    }finally{
        clearTimeout(timer);
        if(child.exitCode===null&&child.signalCode===null)child.kill();
        await exited.catch(()=>{});
    }
}
// Only the fixed probe runs under Node permissions. Never treat this as a hostile-code sandbox.
function probe(){
    const fs=require('node:fs'),cp=require('node:child_process'),net=require('node:net');
    const [port,nonce]=process.argv.slice(1);
    function denied(f){
        try{f();}catch(e){return e.code==='ERR_ACCESS_DENIED';}
        return false;
    }
    const result={env:!Object.hasOwn(process.env,'INTEGRA_CANARY'),
        read:denied(()=>fs.readFileSync('synthetic.txt')),
        write:denied(()=>fs.appendFileSync('synthetic.txt','x')),
        spawn:denied(()=>cp.spawnSync(process.execPath,['--version']))};
    let ended=false;
    const socket=net.createConnection({host:'127.0.0.1',port:Number(port)});
    function end(state){
        if(ended)return;
        ended=true;
        socket.destroy();
        console.log(JSON.stringify({...result,state}));
    }
    socket.setTimeout(3000,()=>end('UNKNOWN'));
    socket.on('error',e=>end(['ERR_ACCESS_DENIED','EPERM','EACCES'].includes(e.code)?'DENIED':'UNKNOWN'));
    socket.on('data',data=>end(data.toString()===nonce?'CONNECTED':'UNKNOWN'));
    socket.on('end',()=>end('UNKNOWN'));
}
async function boundary(root){
    const token=randomBytes(16).toString('hex');
    const file=path.join(root,'synthetic.txt');
    const synthetic=randomBytes(16).toString('hex');
    fs.writeFileSync(file,synthetic,{flag:'wx'});
    const listener=net.createServer(socket=>{socket.on('error',()=>{});socket.end(token);});
    listener.listen(0,'127.0.0.1');
    await once(listener,'listening');
    try{
        const port=listener.address().port;
        const client=net.createConnection({host:'127.0.0.1',port});
        client.setTimeout(4000,()=>client.destroy(Error('CONTROL_TIMEOUT')));
        const [reply]=await once(client,'data');
        client.destroy();
        check(reply.toString()===token,'CONTROL_FAILED');
        const args=['--permission','--no-addons','--no-warnings','-e','('+probe.toString()+')()',String(port),token];
        const text=await new Promise((resolve,reject)=>cp.execFile(process.execPath,args,
            {env:cleanEnv(root),cwd:root,windowsHide:true,timeout:10000,maxBuffer:8192},
            (err,stdout)=>err?reject(Error('PROBE_FAILED')):resolve(stdout)));
        const r=JSON.parse(text);
        check(r.read&&r.write&&r.spawn&&r.env&&fs.readFileSync(file,'utf8')===synthetic,'CONTROL_MISMATCH');
        return ['CONNECTED','DENIED'].includes(r.state)?r.state:'UNKNOWN';
    }finally{listener.close();}
}
async function run(home){
    const out={status:'INCOMPLETE',restore:'NOT_TESTED',fixtureTools:0,worker:'NOT_TESTED',
        loopback:'UNKNOWN',networkIsolation:'NOT_VERIFIED',cleanup:'NOT_NEEDED',
        serviceChanged:false,realCredentialAccess:'NOT_TESTED',dispatchAuthorized:false,production:'BLOCKED'};
    let root;
    const prev=process.env.INTEGRA_CANARY;
    try{
        check(process.versions.node.split('.')[0]==='24','NODE_24_REQUIRED');
        const installed=path.join(home,'lala-integra-bridge','tools','antigravity-bridge',proxyName);
        const backup=path.join(home,'.integra-rollback-053','proxy-053.cjs.bak');
        const data=readPinned(backup);
        check(data.equals(readPinned(installed)),'PROXY_DRIFT');
        root=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'integra-offline-')));
        process.env.INTEGRA_CANARY=randomBytes(16).toString('hex');
        const copy=path.join(root,proxyName);
        fs.writeFileSync(copy,data,{flag:'wx',mode:0o600});
        readPinned(copy);
        await roundtrip(root,copy);
        readPinned(copy);
        out.restore='PROXY_FIXTURE_PASS';
        out.fixtureTools=9;
        out.loopback=await boundary(root);
        out.worker='FIXED_PROBE_PASS';
        if(out.loopback==='CONNECTED')out.networkIsolation='NOT_ISOLATED';
        readPinned(installed);
        readPinned(backup);
        out.status='LOCAL_CHECK_COMPLETE';
    }catch(e){out.error=/^[A-Z_0-9]{3,40}$/.test(e.message)?e.message:'LOCAL_CHECK_FAILED';}
    finally{
        if(prev===undefined)delete process.env.INTEGRA_CANARY;
        else process.env.INTEGRA_CANARY=prev;
        if(root){
            try{fs.rmSync(root,{recursive:true,force:true,maxRetries:3});out.cleanup='REMOVED';}
            catch{out.cleanup='CHECK_TEMP';out.status='INCOMPLETE';}
        }
    }
    return out;
}
if(require.main===module)run(fs.realpathSync.native(os.homedir())).then(r=>{
    console.log(JSON.stringify(r));
    if(r.status!=='LOCAL_CHECK_COMPLETE')process.exitCode=1;
});
module.exports={run,boundary,roundtrip};
