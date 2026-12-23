'use strict';
// RC29 fixed pilot and shared restricted CLI transport for RC30.
const fs=require('node:fs');
const path=require('node:path');
const {execFile}=require('node:child_process');
const {promisify,isDeepStrictEqual}=require('node:util');
const {setTimeout:sleep}=require('node:timers/promises');
const {createRelay}=require('./Integra-RC27-Relay.cjs');
const {readJson}=require('../src/supervised-handoff.cjs');
const {assertSafeRootDir,assertSafeDescendant,sha256}=require('../src/service-recovery.cjs');
const {screenContentForSecrets}=require('../src/multifile-artifacts.cjs');
const BASE='4c245b03a5701e9dc960b5b2ea551093ecf165d2';
const OUTPUT='src/is-relay-terminal.cjs';
const prompt=[
    'Return only raw JavaScript CommonJS source. No Markdown, tool calls, files, commands, or explanations.',
    'Implement function isRelayTerminal(status) exported directly using module.exports.',
    'Return true only for the exact primitive strings AUDIT_REQUIRED, REJECTED, CANCELLED, EXPIRED.',
    'Return false for AWAITING_RESULT and every other input without coercion. Use strict mode, no dependencies, no side effects.'
].join(' ');
const settings={toolPermission:'strict',permissions:{deny:['read_file(*)','write_file(*)','read_url(*)','execute_url(*)','command(*)','mcp(*)']}};
const flags=['--print','--output-format','--mode','--settings','--no-server','--disable-slash-commands','--print-timeout'];
function fail(code){throw Object.assign(Error(code),{code});}
function template(source){
    if(sha256(Buffer.from(source))!=='21fea5b470400c2f3eee207bee3ec9088f75145c74acec69c50464677ca6695d')fail('SOURCE_DRIFT');
    return {project:'integra-agent-bridge',baseCommit:BASE,sources:{'src/relay-label.cjs':source},
        approvedOutputPaths:[OUTPUT],objective:prompt,acceptanceCriteria:['Single pure CommonJS export','No coercion or dependencies']};
}
function envFor(host){
    const env={};
    for(const k of ['SystemRoot','WINDIR','USERPROFILE','LOCALAPPDATA','APPDATA','TEMP','TMP','HOMEDRIVE','HOMEPATH'])
        if(host[k])env[k]=host[k];
    if(env.SystemRoot)env.PATH=path.join(env.SystemRoot,'System32');
    return env;
}
function checkHelp(version,help){
    if(!/\b1\.6\.3(?![.\w-])/.test(version.trim())||version.length>256)fail('CLI_VERSION_MISMATCH');
    for(const flag of flags)if(!new RegExp('(?:^|[\\s,])'+flag+'(?:[\\s,=]|$)').test(help))fail('CLI_FLAGS_MISSING');
}
function parseStream(raw){
    if(typeof raw!=='string'||Buffer.byteLength(raw)>524288)fail('OUTPUT_LIMIT');
    let events;
    try{events=raw.trim().split(/\r?\n/).map(line=>JSON.parse(line));}catch{fail('INVALID_STREAM');}
    const first=events.shift(),last=events.pop();
    const cid=first?.conversation_id;
    if(first?.event!=='init'||typeof cid!=='string'||!cid||
        !['strict','request-review'].includes(first.init?.permission_mode))fail('PERMISSION_MODE_UNVERIFIED');
    for(const e of events){
        const s=e?.step_update;
        if(e?.event!=='step_update'||s?.conversation_id!==cid||
           !['user_input','agent_response','checkpoint'].includes(s.step_type))fail('UNEXPECTED_STEP');
    }
    const result=last?.result;
    if(last?.event!=='result'||result?.conversation_id!==cid||result.status!=='SUCCESS'||
       result.num_turns!==1||typeof result.response!=='string')fail('INVALID_RESULT');
    const code=result.response.trim().replace(/\r\n/g,'\n')+'\n';
    return code;
}
function parse(raw){
    const code=parseStream(raw);
    if(Buffer.byteLength(code)>4096||!/^(['"])use strict\1;/.test(code)||
        !/module\.exports\s*=/.test(code)||!code.includes('isRelayTerminal')||
        /[\x00-\x08\x0b-\x1f`]|\b(?:eval|require|process|globalThis|import|Function)\b/.test(code)||
        !screenContentForSecrets(code,OUTPUT).clean)fail('PROPOSAL_REJECTED');
    return code;
}
async function run(exe,args,cwd,timeout,signal,stdin){
    try{
        const child=promisify(execFile)(exe,args,{cwd,env:envFor(process.env),shell:false,windowsHide:true,
            timeout,signal,maxBuffer:524288,encoding:'utf8'});
        child.child.stdin.on('error',()=>{});
        child.child.stdin.end(stdin);
        return await child;
    }catch(e){
        if(signal?.aborted)fail('DISPATCH_CANCELLED');
        if(e.killed)fail('CLI_TIMEOUT');
        if(/quota|rate limit/i.test(e.stderr||''))fail('CLI_QUOTA');
        if(/authenticate|sign in|login/i.test(e.stderr||''))fail('CLI_AUTH');
        fail('CLI_FAILED');
    }
}
async function prepareCli(stream){
    if(process.platform!=='win32'||!process.env.LOCALAPPDATA)fail('WINDOWS_REQUIRED');
    const local=assertSafeRootDir(process.env.LOCALAPPDATA);
    const bin=assertSafeDescendant(local,'agy/bin','directory');
    const exe=path.join(bin,'agy.exe');
    async function fingerprint(){
        const st=fs.lstatSync(exe);
        if(!st.isFile()||st.nlink!==1||st.size>1024**3||fs.realpathSync.native(exe).toLowerCase()!==exe.toLowerCase())
            fail('UNSAFE_EXECUTABLE');
        const hash=require('node:crypto').createHash('sha256');
        for await(const chunk of fs.createReadStream(exe))hash.update(chunk);
        return hash.digest('hex');
    }
    const digest=await fingerprint();
    const info=async arg=>{const x=await run(exe,[arg],path.dirname(exe),15000);return x.stdout+'\n'+x.stderr;};
    const version=await info('--version'),help=await info('--help');
    checkHelp(version,help);
    if(stream && !help.includes('--input-format'))fail('CLI_FLAGS_MISSING');
    return async (cwd,signal,content)=>{
        if(await fingerprint()!==digest)fail('CLI_CHANGED');
        const args=['--mode','plan','--no-server','--disable-slash-commands','--settings',JSON.stringify(settings),
            '--print-timeout','150s','--output-format','stream-json','--print',prompt];
        if(stream)args.splice(-2,2,'--input-format','stream-json');
        const stdin=stream?JSON.stringify({event:'user',message:{content}})+'\n':undefined;
        const result=await run(exe,args,cwd,165000,signal,stdin);
        if(/invalid settings|unknown (?:setting|flag)|always-proceed/i.test(result.stderr))fail('SETTINGS_UNVERIFIED');
        return result.stdout;
    };
}
const preflight=()=>prepareCli(false);
const streamPreflight=()=>prepareCli(true);
async function dispatch(root,invoke,pause=sleep){
    const {value:cfg}=readJson(root,'job.json',65536);
    const {requestId,worktree}=cfg;
    const expected=template(cfg.template.sources['src/relay-label.cjs']);
    if(!isDeepStrictEqual(expected,cfg.template))fail('UNAPPROVED_TASK');
    const worker=createRelay('worker',root,'job.json');
    const call=name=>worker.callTool(name,{requestId});
    const read=()=>call('read_supervised_task');
    const limit=performance.now()+1800000;
    let task;
    while(performance.now()<limit){
        try{task=read();break;}catch(e){if(e.code!=='NOT_SUBMITTED')throw e;}
        await pause(1500);
    }
    if(!task)fail('WAIT_TIMEOUT');
    if(!task.spec)return task;
    if(Date.parse(task.spec.deadline)-Date.now()<180000)fail('INSUFFICIENT_TIME');
    const src=assertSafeDescendant(worktree,'src','directory');
    if(fs.readdirSync(src).length)fail('OUTPUT_NOT_EMPTY');
    const lock=path.join(root,'dispatch-'+requestId+'.json');
    try{fs.writeFileSync(lock,JSON.stringify({requestId,packetDigest:task.packetDigest}),{flag:'wx',mode:0o600});}
    catch{fail('ATTEMPT_ALREADY_RESERVED');}
    const cwd=fs.mkdtempSync(path.join(root,'empty-'));
    const controller=new AbortController();
    const check=()=>{
        const current=read();
        if(!current.spec||current.packetDigest!==task.packetDigest)fail('TASK_CLOSED');
    };
    const timer=setInterval(()=>{try{check();}catch{controller.abort();}},1500);
    let code;
    try{
        check();
        code=parse(await invoke(cwd,controller.signal));
        if(controller.signal.aborted)fail('DISPATCH_CANCELLED');
        check();
    }finally{
        clearInterval(timer);
        try{fs.rmdirSync(cwd);}catch{fail('CLI_WORKSPACE_CHANGED');}
    }
    if(assertSafeDescendant(worktree,'src','directory')!==src)fail('OUTPUT_CHANGED');
    fs.writeFileSync(path.join(src,'is-relay-terminal.cjs'),code,{flag:'wx',mode:0o600});
    const receipt=call('finish_supervised_task');
    return {receipt,localCliAttempts:1,generatedCodeExecuted:false};
}
module.exports={streamPreflight,parseStream,template,envFor,checkHelp,parse,preflight,dispatch};
