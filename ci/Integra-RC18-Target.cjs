'use strict';
// Offline inventory. Never launch, stop or replace the installed proxy.
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {createHash}=require('node:crypto');
const {execFileSync}=require('node:child_process');
const pin='baad7f7a14777d036c57781996c078a735cad323b70440baf898428ce1bc091d';
const entry='integra-phasea-053.cjs';
const hash=b=>createHash('sha256').update(b).digest('hex');
function check(ok){if(!ok)throw Error('STOP');}
function regular(p){
    const s=fs.lstatSync(p);
    check(s.isFile()&&s.nlink===1&&s.size>0&&s.size<=2097152&&
        !path.relative(p,fs.realpathSync.native(p)));
    return s;
}
function processes(dir){
    const system=process.env.SystemRoot;
    check(process.platform==='win32'&&path.isAbsolute(system));
    const script=`
$ErrorActionPreference='Stop'
[Console]::WriteLine('START')
$ProgressPreference='SilentlyContinue'
Import-Module CimCmdlets
[Console]::WriteLine('CIM')
$me=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$admin=([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$dir=$env:INTEGRA_PROBE_DIR.Replace('/','\\').TrimEnd('\\')+'\\'
$nodes=@(Get-Process -Name node -ErrorAction SilentlyContinue | ForEach-Object {
  Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId='+$_.Id) -OperationTimeoutSec 5
})
[Console]::WriteLine('NODES')
function MatchEntry($p,$name){
  $pattern='^\\s*(?:"[^"]+"|[^\\s]+)\\s+"?'+[regex]::Escape($dir+$name)+'"?(?:\\s|$)'
  ([string]$p.CommandLine).Replace('/','\\') -match $pattern
}
$proxies=@($nodes|Where-Object {MatchEntry $_ 'integra-phasea-053.cjs'})
$servers=@($nodes|Where-Object {MatchEntry $_ 'server.mjs'})
$state='NOT_CONFIRMED'
if($proxies.Count -eq 1){
  $pair=@($servers|Where-Object {$_.ParentProcessId -eq $proxies[0].ProcessId})
  if($pair.Count -eq 1){
    [Console]::WriteLine('PAIR')
    $a=Invoke-CimMethod -InputObject $proxies[0] -MethodName GetOwnerSid
    $b=Invoke-CimMethod -InputObject $pair[0] -MethodName GetOwnerSid
    if($a.ReturnValue -eq 0 -and $b.ReturnValue -eq 0 -and $a.Sid -eq $me -and $b.Sid -eq $me){
      $state='CURRENT_USER_PAIR'
    }
  }
}
[Console]::Write($state+'|'+$admin)
`;
    const shellEnv={SystemRoot:system,windir:system,PATH:path.join(system,'System32'),
        INTEGRA_PROBE_DIR:dir,TEMP:os.tmpdir(),TMP:os.tmpdir(),
        PSModulePath:path.join(system,'System32','WindowsPowerShell','v1.0','Modules')};
    for(const key of ['USERPROFILE','APPDATA','LOCALAPPDATA','ProgramData','ProgramFiles','SystemDrive','ComSpec'])
        if(process.env[key])shellEnv[key]=process.env[key];
    let value;
    try{
    value=execFileSync(path.join(system,'System32','WindowsPowerShell','v1.0','powershell.exe'),
        ['-NoProfile','-NonInteractive','-Command',script],{encoding:'utf8',timeout:45000,windowsHide:true,
        stdio:['ignore','pipe','pipe'],env:shellEnv}).trim().split(/\r?\n/).pop();
    }catch(e){
        const stage=String(e.stdout||'').split(/\r?\n/).filter(x=>['START','CIM','NODES','PAIR'].includes(x)).pop();
        throw Error('QUERY_'+(stage||'INIT')+(e.code==='ETIMEDOUT'?'_TIMEOUT':'_FAILED'));
    }
    check(/^(CURRENT_USER_PAIR|NOT_CONFIRMED)\|(True|False)$/.test(value));
    const [identity,elevated]=value.split('|');
    return {identity,elevated:elevated==='True'};
}
function backup(home,bytes){
    check(hash(bytes)===pin);
    const dest=path.join(home,'.integra-rollback-053');
    try{fs.mkdirSync(dest,{mode:0o700});}catch(e){if(e.code!=='EEXIST')throw e;}
    check(fs.lstatSync(dest).isDirectory()&&!path.relative(dest,fs.realpathSync.native(dest)));
    const p=path.join(dest,'proxy-053.cjs.bak');
    try{fs.writeFileSync(p,bytes,{flag:'wx',mode:0o600,flush:true});}
    catch(e){if(e.code!=='EEXIST')throw e;}
    regular(p);
    check(hash(fs.readFileSync(p))===pin);
}
function main(){
    const out={status:'TARGET_UNVERIFIED',proxy:'UNKNOWN',identity:'UNKNOWN',backup:'NONE',
        isolation:'NOT_VERIFIED',production:'BLOCKED',serviceChanged:false};
    try{
        check(process.platform==='win32'&&process.argv.length===2);
        const home=fs.realpathSync.native(os.homedir());
        const dir=path.join(home,'lala-integra-bridge','tools','antigravity-bridge');
        const p=path.join(dir,entry);
        regular(p);
        const bytes=fs.readFileSync(p);
        if(hash(bytes)!==pin){out.proxy='HASH_MISMATCH';throw Error();}
        out.proxy='PINNED_053';
        regular(path.join(dir,'server.mjs'));
        regular(path.join(dir,'bridge.config.json'));
        Object.assign(out,processes(dir));
        check(!out.elevated&&out.identity==='CURRENT_USER_PAIR');
        backup(home,bytes);
        out.backup='PROXY_ONLY_VERIFIED';
        out.status='TARGET_INVENTORY_OK';
    }catch(e){if(/^QUERY_[A-Z_]+$/.test(e.message))out.status=e.message;process.exitCode=1;}
    console.log(JSON.stringify(out));
}
if(require.main===module)main();
module.exports={processes,backup};
