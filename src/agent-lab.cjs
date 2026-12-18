'use strict';
// Local protocol acceptance only. No caller supplied command, prompt or repository access.
const fs=require('node:fs'), path=require('node:path'), os=require('node:os');
const crypto=require('node:crypto'), wire=require('./worker-protocol.cjs');
const {buildEnvironment,systemRootFrom}=require('./worker-probe.cjs');
const {spawnSync}=require('node:child_process');
const digest=bytes=>crypto.createHash('sha256').update(bytes).digest('hex');
function fixedWorker(){
    const fs=require('node:fs');
    const crypto=require('node:crypto');
    const wire=require('./worker-protocol.cjs');
    const request=wire.decodeRequest(fs.readFileSync(0));
    if(request.operation!=='start-smoke'||!process.permission||
       process.permission.has('child')||process.permission.has('worker')||
       Object.keys(process.env).some(k=>/KEY|TOKEN|PASSWORD|COOKIE|SECRET|CANARY|NODE_OPTIONS/i.test(k)))process.exit(2);
    function denied(f){
        try{f();}catch(e){if(e.code==='ERR_ACCESS_DENIED')return;}
        process.exit(3);
    }
    denied(()=>fs.readFileSync('../controller.txt'));
    denied(()=>fs.writeFileSync('../outside.txt','denied',{flag:'wx'}));
    const value=fs.readFileSync('input.txt','utf8');
    const digest=crypto.createHash('sha256').update(wire.encodeRequest(request)).update(value).digest('hex');
    fs.writeFileSync('result.txt',digest,{flag:'wx',mode:0o600});
    const reply=wire.createReply(request,{outcome:'snapshot',
        snapshot:{state:'SUCCEEDED',revision:1,evidenceDigest:digest}});
    process.stdout.write(wire.encodeReply(reply));
}
function probe(){
    const root=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'integra-fixed-')));
    const cwd=path.join(root,'job'),outside=path.join(root,'outside.txt'),control=path.join(root,'controller.txt');
    try{
        fs.mkdirSync(cwd,{mode:0o700});
        const input=crypto.randomUUID(),canary=crypto.randomUUID();
        fs.writeFileSync(control,canary);
        fs.writeFileSync(path.join(cwd,'input.txt'),input);
        fs.copyFileSync(require.resolve('./worker-protocol.cjs'),path.join(cwd,'worker-protocol.cjs'));
        const env=buildEnvironment({home:cwd,temp:cwd,systemRoot:process.platform==='win32'?systemRootFrom(process.env):undefined});
        const req=wire.createRequest('start-smoke',crypto.randomUUID()),frame=wire.encodeRequest(req);
        const child=spawnSync(process.execPath,['--permission','--allow-fs-read='+cwd,'--allow-fs-write='+cwd,
            '-e','('+fixedWorker.toString()+')()'],{cwd,env,input:frame,stdio:['pipe','pipe','pipe'],
            timeout:12000,maxBuffer:8192,shell:false,windowsHide:true});
        if(child.error||child.signal||child.status!==0)throw Error('LAB_CHILD_FAILED_'+child.status);
        const reply=wire.decodeReply(child.stdout,req),expected=digest(Buffer.concat([frame,Buffer.from(input)]));
        if(reply.snapshot?.state!=='SUCCEEDED'||reply.snapshot.evidenceDigest!==expected||
           fs.readFileSync(path.join(cwd,'result.txt'),'utf8')!==expected||
           fs.readFileSync(control,'utf8')!==canary||fs.existsSync(outside))throw Error('LAB_OUTPUT_MISMATCH');
        return {status:'FIXED_WORKER_PASS',workerAccount:'CURRENT_ACCOUNT',guard:'NODE_PERMISSION',
            protocolVerified:true,externalReadDenied:true,externalWriteDenied:true,agentInvoked:false,
            networkIsolation:'NOT_VERIFIED',osIsolation:'NOT_VERIFIED',dispatchAuthorized:false,productionGate:'BLOCKED'};
    }finally{fs.rmSync(root,{recursive:true,force:true});}
}
if(require.main===module){
    if(process.argv.length!==3||process.argv[2]!=='--fixed-smoke')throw Error('FIXED_SMOKE_ONLY');
    console.log(JSON.stringify(probe()));
}
module.exports={probe};
