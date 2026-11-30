'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {spawnSync} = require('node:child_process');
const {randomUUID,createHash} = require('node:crypto');
const {classify} = require('./security.cjs');

// Construct values rather than copying arbitrary controller environment values.
// This is a same-account compatibility probe, NOT a sandbox or the live runner.
function buildEnvironment({platform=process.platform,home,temp,systemRoot}) {
    const p=platform==='win32'?path.win32:path.posix;
    const absolute=x=>typeof x==='string'&&p.isAbsolute(x)&&!x.includes('\0')&&!/[;\r\n]/.test(x);
    if(!absolute(home)||!absolute(temp)) throw Error('INVALID_PROBE_PATH');
    if(platform==='win32') {
        if(!absolute(systemRoot)||! /^[A-Za-z]:\\/.test(systemRoot)||! /^[A-Za-z]:\\/.test(home)||! /^[A-Za-z]:\\/.test(temp)) throw Error('INVALID_WINDOWS_PROBE_PATH');
        const sys=p.join(systemRoot,'System32');
        return {SystemRoot:systemRoot,WINDIR:systemRoot,SystemDrive:p.parse(systemRoot).root.slice(0,2),ComSpec:p.join(sys,'cmd.exe'),USERPROFILE:home,APPDATA:p.join(home,'AppData','Roaming'),LOCALAPPDATA:p.join(home,'AppData','Local'),HOMEDRIVE:p.parse(home).root.slice(0,2),HOMEPATH:home.slice(2),PATH:[sys,systemRoot].join(';'),TEMP:temp,TMP:temp,LOGONSERVER:'INTEGRA-PROBE',USERDOMAIN:'INTEGRA-PROBE',USERNAME:'integra-probe'};
    }
    if(platform!=='linux'&&platform!=='darwin') throw Error('UNSUPPORTED_PROBE_PLATFORM');
    return {HOME:home,PATH:'/usr/bin:/bin',TMPDIR:temp};
}
function systemRootFrom(env) {
    const keys=Object.keys(env).filter(k=>k.toUpperCase()==='SYSTEMROOT');
    if(keys.length!==1) throw Error('SYSTEMROOT_MISSING_OR_AMBIGUOUS');
    return env[keys[0]];
}
// libuv on Windows fills omitted required variables from the parent, including
// LOGONSERVER, USERDOMAIN and USERNAME. Explicit nonempty synthetic values above
// prevent that fallback in this trusted Node probe; never use them as OS identity.
function environmentEntries(env,platform) {
    return Object.entries(env).map(([k,v])=>[platform==='win32'?k.toUpperCase():k,v]).sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
}
function environmentDigest(env,platform) {
    return createHash('sha256').update(JSON.stringify(environmentEntries(env,platform))).digest('hex');
}
const CHILD_SOURCE=`const entries=(${environmentEntries.toString()})(process.env,process.platform);const names=entries.map(x=>x[0]);const digest=require('node:crypto').createHash('sha256').update(JSON.stringify(entries)).digest('hex');process.stdout.write(JSON.stringify({names,digest,cwd:process.cwd(),temp:require('node:os').tmpdir()}));`;
const normalize=(p,platform)=>platform==='win32'?path.win32.resolve(p).toLowerCase():path.resolve(p);
function verifyChild(output,env,cwd,temp,platform=process.platform) {
    if(!output||!Array.isArray(output.names)||output.names.some(k=>typeof k!=='string')||typeof output.digest!=='string'||! /^[a-f0-9]{64}$/.test(output.digest)||typeof output.cwd!=='string'||typeof output.temp!=='string') throw Error('INVALID_CHILD_REPORT');
    const expected=environmentEntries(env,platform).map(x=>x[0]);
    const observed=output.names.slice().sort();
    return {exactEnvironmentKeys:JSON.stringify(observed)===JSON.stringify(expected),exactEnvironmentValues:output.digest===environmentDigest(env,platform),cwdMatches:normalize(output.cwd,platform)===normalize(cwd,platform),tempMatches:normalize(output.temp,platform)===normalize(temp,platform)};
}
function probe({approved=false,home=os.homedir(),controllerEnv=process.env}={}) {
    if(approved!==true) throw Error('EXPLICIT_LOCAL_PROBE_APPROVAL_REQUIRED');
    const lab=path.join(home,'IntegraSecurityLab');
    if(classify(lab,'directory')!=='PRESENT'||classify(home,'directory')!=='PRESENT') throw Error('UNSAFE_PROBE_ROOT');
    const platform=process.platform;
    const systemRoot=platform==='win32'?systemRootFrom(controllerEnv):undefined;
    if(platform==='win32'&&(classify(systemRoot,'directory')!=='PRESENT'||classify(path.join(systemRoot,'System32'),'directory')!=='PRESENT')) throw Error('UNSAFE_SYSTEM_ROOT');
    if(classify(process.execPath,'file')!=='PRESENT') throw Error('UNSAFE_NODE_BINARY');
    const cwd=fs.mkdtempSync(path.join(lab,'worker-probe-'));
    const temp=path.join(cwd,'tmp');
    let result;
    try {
        fs.mkdirSync(temp);
        const env=buildEnvironment({platform,home,temp,systemRoot});
        // Temporary synthetic key in this controller process only, restored after spawn.
        const canary='INTEGRA_SYNTHETIC_'+randomUUID().replace(/-/g,'').toUpperCase();
        if(Object.hasOwn(process.env,canary)) throw Error('PROBE_CANARY_COLLISION');
        let child;
        process.env[canary]='synthetic-test-only';
        try { child=spawnSync(process.execPath,['-e',CHILD_SOURCE],{cwd,env,shell:false,windowsHide:true,encoding:'utf8',timeout:10000,maxBuffer:16384,stdio:['ignore','pipe','pipe']}); }
        finally { delete process.env[canary]; }
        if(child.error||child.signal||child.status!==0) throw Error('PROBE_CHILD_FAILED');
        let observed;try{observed=JSON.parse(child.stdout);}catch{throw Error('INVALID_CHILD_REPORT');}
        const checks=verifyChild(observed,env,cwd,temp,platform);
        checks.syntheticCanaryExcluded=!Object.hasOwn(process.env,canary)&&!Object.hasOwn(env,canary)&&!observed.names.includes(canary);
        const passed=Object.values(checks).every(Boolean);
        const expectedNames=environmentEntries(env,platform).map(x=>x[0]);
        const keyDiagnostics={observedKeyCount:observed.names.length,unexpectedKeyCount:observed.names.filter(k=>!expectedNames.includes(k)).length,missingKeyCount:expectedNames.filter(k=>!observed.names.includes(k)).length,duplicateKeyCount:observed.names.length-new Set(observed.names).size};
        result={schemaVersion:1,phase:'4B2a',platform,status:passed?'PROBE_PASS':'PROBE_FAILED',checks,keyDiagnostics,allowedKeyCount:Object.keys(env).length,agentInvoked:false,liveRunnerChanged:false,workerAccount:'CURRENT_ACCOUNT',evidence:{filesystemReadIsolation:'NOT_VERIFIED',filesystemWriteIsolation:'NOT_VERIFIED',credentialIsolation:'NOT_VERIFIED',networkIsolation:'NOT_VERIFIED',processTreeIsolation:'NOT_VERIFIED'},productionGate:'BLOCKED',executionPolicy:'disabled'};
    } finally {
        // Delete only these two empty directories; never recursively remove unexpected output.
        if(fs.existsSync(temp)) fs.rmdirSync(temp);
        fs.rmdirSync(cwd);
    }
    return result;
}
module.exports={buildEnvironment,systemRootFrom,verifyChild,probe,environmentDigest};
