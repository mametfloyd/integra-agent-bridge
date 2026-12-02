'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {spawnSync} = require('node:child_process');
const {createHash} = require('node:crypto');
const {classify} = require('./security.cjs');
const {buildEnvironment,systemRootFrom} = require('./worker-probe.cjs');
const {randomUUID}=require('node:crypto');
const wire=require('./worker-protocol.cjs');

// Fixed connectivity and read-only protocol probes. No starts, cancels, arbitrary commands or retries.
const EXPECTED = Buffer.from('INTEGRA_TRANSPORT_READY_V1\n');
const TIMEOUT_MS = 12000;
const MAX_OUTPUT = 4096;
function safePath(p) {
    if(typeof p!=='string'||! /^[A-Za-z]:\\/.test(p)||/[\x00-\x1f\x7f"'%;$]/.test(p)||path.win32.normalize(p)!==p) throw Error('UNSAFE_SSH_PATH');
    return p;
}
// Windows OpenSSH 9.5p2 live compatibility: only ProgramData is added to
// the existing constructed environment. Never copy arbitrary controller keys.
function buildSshEnvironment({home,temp,systemRoot,controllerEnv}) {
    const keys=Object.keys(controllerEnv).filter(k=>k.toUpperCase()==='PROGRAMDATA');
    if(keys.length!==1) throw Error('SSH_PROGRAMDATA_MISSING_OR_AMBIGUOUS');
    const programData=controllerEnv[keys[0]];
    try {
        safePath(programData);
        const tail=programData.slice(3);
        if(!tail||/[<>:|?*\/]/.test(tail)||tail.split('\\').some(part=>!part||/[. ]$/.test(part)||/^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i.test(part))) throw Error('INVALID');
    } catch { throw Error('SSH_PROGRAMDATA_UNSAFE_PATH'); }
    return {...buildEnvironment({platform:'win32',home,temp,systemRoot}),ProgramData:programData};
}
function plan({home,systemRoot},protocol=false) {
    if(typeof protocol!=='boolean') throw Error('INVALID_SSH_PROBE_MODE');
    const w=path.win32;
    safePath(home);safePath(systemRoot);
    const sshDir=w.join(home,'.ssh');
    const publicKey=w.join(sshDir,'integra_worker_transport.pub');
    const knownHosts=w.join(sshDir,'known_hosts');
    const exe=w.join(systemRoot,'System32','OpenSSH','ssh.exe');
    const options=['BatchMode=yes','IdentitiesOnly=yes','StrictHostKeyChecking=yes','UpdateHostKeys=no','VerifyHostKeyDNS=no','GlobalKnownHostsFile=none',`UserKnownHostsFile="${knownHosts.replace(/\\/g,'/')}"`,'PreferredAuthentications=publickey','PasswordAuthentication=no','KbdInteractiveAuthentication=no','NumberOfPasswordPrompts=0','ClearAllForwardings=yes','ForwardAgent=no','ForwardX11=no','RequestTTY=no','ControlMaster=no','ProxyCommand=none','ConnectTimeout=5','ConnectionAttempts=1','ServerAliveInterval=5','ServerAliveCountMax=1'];
    const args=['-F','none',...(protocol?[]:['-n']),'-T','-a','-i',publicKey,...options.flatMap(x=>['-o',x]),'-p','2222','integra-transport@127.0.0.1',protocol?'protocol-v1':'probe-v1'];
    return {exe,args,sshDir,publicKey,knownHosts};
}
function validateFingerprint(value) {
    if(typeof value!=='string'||! /^SHA256:[A-Za-z0-9+/]{43}$/.test(value)) throw Error('SSH_FINGERPRINT_INVALID');
    const b64=value.slice(7);
    if(Buffer.from(b64,'base64').toString('base64').replace(/=+$/,'')!==b64) throw Error('SSH_FINGERPRINT_INVALID');
}
function validateKey(bytes,fingerprint) {
    validateFingerprint(fingerprint);
    if(!Buffer.isBuffer(bytes)||bytes.length>4096) throw Error('SSH_PUBLIC_KEY_INVALID');
    const m=/^ssh-ed25519 ([A-Za-z0-9+/]+={0,2})(?: [^\r\n]*)?\r?\n?$/.exec(bytes.toString('utf8'));
    if(!m) throw Error('SSH_PUBLIC_KEY_INVALID');
    const blob=Buffer.from(m[1],'base64');
    if(blob.toString('base64')!==m[1]||blob.length!==51||blob.readUInt32BE(0)!==11||blob.subarray(4,15).toString('ascii')!=='ssh-ed25519'||blob.readUInt32BE(15)!==32) throw Error('SSH_PUBLIC_KEY_INVALID');
    if(createHash('sha256').update(blob).digest('base64').replace(/=+$/,'')!==fingerprint.slice(7)) throw Error('SSH_PUBLIC_KEY_MISMATCH');
}
function result(reason) {
    return {schemaVersion:1,phase:'4C.1b',status:reason===null?'TRANSPORT_PROBE_PASS':'TRANSPORT_PROBE_FAILED',reason,operation:'probe-v1',workerProtocolConnected:false,agentInvoked:false,liveRunnerChanged:false,productionGate:'BLOCKED',executionPolicy:'disabled'};
}
function captureFailure(child) {
    if(child.error) return child.error.code==='ETIMEDOUT'?'SSH_TIMEOUT':child.error.code==='ENOBUFS'?'SSH_OUTPUT_LIMIT':'SSH_CLIENT_FAILED';
    if(!Buffer.isBuffer(child.stdout)||!Buffer.isBuffer(child.stderr)) return 'SSH_INVALID_CAPTURE';
    if(child.stdout.length>MAX_OUTPUT||child.stderr.length>MAX_OUTPUT) return 'SSH_OUTPUT_LIMIT';
    if(child.signal||child.status!==0) return 'SSH_EXIT_NONZERO';
    if(child.stderr.length) return 'SSH_UNEXPECTED_STDERR';
    return null;
}
function interpret(child) {
    const reason=captureFailure(child);
    if(reason) return result(reason);
    if(!child.stdout.equals(EXPECTED)) return result('SSH_UNEXPECTED_REPLY');
    return result(null);
}
function boundedSpawn(exe,args,env,cwd,input) {
    if(input!==undefined && (!Buffer.isBuffer(input)||input.length>MAX_OUTPUT)) throw Error('SSH_INVALID_INPUT');
    return spawnSync(exe,args,{env,cwd,shell:false,windowsHide:true,stdio:[input===undefined?'ignore':'pipe','pipe','pipe'],...(input===undefined?{}:{input}),timeout:TIMEOUT_MS,maxBuffer:MAX_OUTPUT,killSignal:'SIGKILL'});
}
function protocolResult(reason,req,reply=null) {
    return {schemaVersion:1,phase:'4C.1b',status:reason===null?'PROTOCOL_PROBE_PASS':'PROTOCOL_PROBE_FAILED',reason,operation:'status',requestId:req.requestId,jobId:req.jobId,outcome:reply?.outcome??null,workerReason:reply?.reason??null,workerProtocolConnected:reason===null,agentInvoked:false,liveRunnerChanged:false,productionGate:'BLOCKED',executionPolicy:'disabled'};
}
function interpretProtocol(child,req) {
    // Only a status probe for an unknown synthetic job is supported here.
    if(wire.decodeRequest(wire.encodeRequest(req)).operation!=='status') throw Error('SSH_STATUS_ONLY');
    const reason=captureFailure(child);
    if(reason) return protocolResult(reason,req);
    let reply;
    try { reply=wire.decodeReply(child.stdout,req); } catch { return protocolResult('SSH_INVALID_PROTOCOL_REPLY',req); }
    if(reply.outcome!=='unknown'||reply.reason!=='JOB_UNKNOWN') return protocolResult('SSH_UNEXPECTED_PROTOCOL_OUTCOME',req);
    return protocolResult(null,req,reply);
}

function checkedContext(fingerprint,protocol) {
    validateFingerprint(fingerprint);
    if(process.platform!=='win32') throw Error('SSH_PROBE_WINDOWS_ONLY');
    const home=os.homedir(),systemRoot=systemRootFrom(process.env);
    const p=plan({home,systemRoot},protocol);
    const temp=path.join(home,'AppData','Local','Temp');
    const env=buildSshEnvironment({home,temp,systemRoot,controllerEnv:process.env});
    for(const dir of [home,systemRoot,path.dirname(p.exe),p.sshDir,temp,env.ProgramData]) if(classify(dir,'directory')!=='PRESENT') throw Error('SSH_UNSAFE_DIRECTORY');
    for(const file of [p.publicKey,p.knownHosts]) if(classify(file,'file')!=='PRESENT') throw Error('SSH_UNSAFE_KEY_OR_KNOWN_HOSTS');
    // Windows servicing may legitimately hardlink system binaries. Verify path/type,
    // not a binary signature or ACL; this assumes a trusted Windows controller.
    const stat=fs.lstatSync(p.exe);
    if(!stat.isFile()||stat.isSymbolicLink()||fs.realpathSync.native(p.exe).toLowerCase()!==p.exe.toLowerCase()) throw Error('SSH_UNSAFE_BINARY');
    if(fs.statSync(p.publicKey).size>4096) throw Error('SSH_PUBLIC_KEY_INVALID');
    validateKey(fs.readFileSync(p.publicKey),fingerprint);
    // Use native Windows agent; no inherited SSH_AUTH_SOCK or askpass configuration.
    // The public key selects the agent identity without reading the private key in Node.
    return {p,env};
}
function probe({approved=false,fingerprint}={}) {
    if(approved!==true) throw Error('EXPLICIT_SSH_PROBE_APPROVAL_REQUIRED');
    const {p,env}=checkedContext(fingerprint,false);
    return interpret(boundedSpawn(p.exe,p.args,env,p.sshDir));
}
function protocolProbe({approved=false,fingerprint}={}) {
    if(approved!==true) throw Error('EXPLICIT_PROTOCOL_PROBE_APPROVAL_REQUIRED');
    const {p,env}=checkedContext(fingerprint,true);
    const req=wire.createRequest('status',randomUUID());
    return interpretProtocol(boundedSpawn(p.exe,p.args,env,p.sshDir,wire.encodeRequest(req)),req);
}
const LAB_FIXTURES=Object.freeze(['ACCEPTED','RUNNING','SUCCEEDED','FAILED'].map((state,i)=>Object.freeze({jobId:`10000000-0000-4000-8000-${String(i+1).padStart(12,'0')}`,snapshot:Object.freeze({state,revision:Math.min(i+1,3),evidenceDigest:i<2?null:createHash('sha256').update('synthetic:'+state).digest('hex')})})));
function interpretLifecycle(child,req,fixture) {
    if(!LAB_FIXTURES.includes(fixture)||req.operation!=='status'||req.jobId!==fixture.jobId) throw Error('SSH_LAB_STATUS_ONLY');
    const reason=captureFailure(child);
    if(reason) return {ok:false,reason};
    let reply;
    try {reply=wire.decodeReply(child.stdout,req);}catch{return {ok:false,reason:'SSH_INVALID_PROTOCOL_REPLY'};}
    const expected=wire.createReply(req,{outcome:'snapshot',snapshot:fixture.snapshot});
    if(!child.stdout.equals(wire.encodeReply(expected)))return {ok:false,reason:'SSH_UNEXPECTED_LAB_SNAPSHOT'};
    return {ok:true,jobId:req.jobId,requestId:req.requestId,snapshot:reply.snapshot};
}
function lifecycleProbe({approved=false,fingerprint}={}) {
    if(approved!==true)throw Error('EXPLICIT_LIFECYCLE_PROBE_APPROVAL_REQUIRED');
    const {p,env}=checkedContext(fingerprint,true),checks=[];
    for(const fixture of LAB_FIXTURES){
        const req=wire.createRequest('status',fixture.jobId);
        const result=interpretLifecycle(boundedSpawn(p.exe,p.args,env,p.sshDir,wire.encodeRequest(req)),req,fixture);
        checks.push(result);if(!result.ok)break;
    }
    return {schemaVersion:1,phase:'4C.2b',status:checks.length===4&&checks.every(x=>x.ok)?'LIFECYCLE_PROBE_PASS':'LIFECYCLE_PROBE_FAILED',checks,syntheticOnly:true,agentInvoked:false,productionGate:'BLOCKED',executionPolicy:'disabled'};
}
module.exports={LAB_FIXTURES,interpretLifecycle,lifecycleProbe,probe,protocolProbe,plan,validateKey,interpret,interpretProtocol,boundedSpawn,buildSshEnvironment};
