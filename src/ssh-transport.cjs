'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {spawnSync} = require('node:child_process');
const {createHash} = require('node:crypto');
const {classify} = require('./security.cjs');
const {buildEnvironment,systemRootFrom} = require('./worker-probe.cjs');

// Probe only. No worker-protocol frames, starts, cancels, arbitrary commands or retries.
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
function plan({home,systemRoot}) {
    const w=path.win32;
    safePath(home);safePath(systemRoot);
    const sshDir=w.join(home,'.ssh');
    const publicKey=w.join(sshDir,'integra_worker_transport.pub');
    const knownHosts=w.join(sshDir,'known_hosts');
    const exe=w.join(systemRoot,'System32','OpenSSH','ssh.exe');
    const options=['BatchMode=yes','IdentitiesOnly=yes','StrictHostKeyChecking=yes','UpdateHostKeys=no','VerifyHostKeyDNS=no','GlobalKnownHostsFile=none',`UserKnownHostsFile="${knownHosts.replace(/\\/g,'/')}"`,'PreferredAuthentications=publickey','PasswordAuthentication=no','KbdInteractiveAuthentication=no','NumberOfPasswordPrompts=0','ClearAllForwardings=yes','ForwardAgent=no','ForwardX11=no','RequestTTY=no','ControlMaster=no','ProxyCommand=none','ConnectTimeout=5','ConnectionAttempts=1','ServerAliveInterval=5','ServerAliveCountMax=1'];
    const args=['-F','none','-n','-T','-a','-i',publicKey,...options.flatMap(x=>['-o',x]),'-p','2222','integra-transport@127.0.0.1','probe-v1'];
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
function interpret(child) {
    if(child.error) return result(child.error.code==='ETIMEDOUT'?'SSH_TIMEOUT':child.error.code==='ENOBUFS'?'SSH_OUTPUT_LIMIT':'SSH_CLIENT_FAILED');
    if(!Buffer.isBuffer(child.stdout)||!Buffer.isBuffer(child.stderr)) return result('SSH_INVALID_CAPTURE');
    if(child.stdout.length>MAX_OUTPUT||child.stderr.length>MAX_OUTPUT) return result('SSH_OUTPUT_LIMIT');
    if(child.signal||child.status!==0) return result('SSH_EXIT_NONZERO');
    if(child.stderr.length) return result('SSH_UNEXPECTED_STDERR');
    if(!child.stdout.equals(EXPECTED)) return result('SSH_UNEXPECTED_REPLY');
    return result(null);
}
function boundedSpawn(exe,args,env,cwd) {
    return spawnSync(exe,args,{env,cwd,shell:false,windowsHide:true,stdio:['ignore','pipe','pipe'],timeout:TIMEOUT_MS,maxBuffer:MAX_OUTPUT,killSignal:'SIGKILL'});
}
function probe({approved=false,fingerprint}={}) {
    if(approved!==true) throw Error('EXPLICIT_SSH_PROBE_APPROVAL_REQUIRED');
    validateFingerprint(fingerprint);
    if(process.platform!=='win32') throw Error('SSH_PROBE_WINDOWS_ONLY');
    const home=os.homedir(),systemRoot=systemRootFrom(process.env);
    const p=plan({home,systemRoot});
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
    return interpret(boundedSpawn(p.exe,p.args,env,p.sshDir));
}
module.exports={probe,plan,validateKey,interpret,boundedSpawn,buildSshEnvironment};
