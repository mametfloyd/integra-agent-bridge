'use strict';
// Offline synthetic approval lab. A receipt is NOT dispatch authorization.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {draft}=require('./github-dispatch-draft.cjs');
const {readEvidenceInput}=require('./github-review-evidence.cjs');
const HASH=/^[a-f0-9]{64}$/;
const DOMAIN='integra-dispatch-approval-lab-v2\n';
const MAX_LIFETIME=15*60*1000;
const PREFIX=Buffer.from('302a300506032b6570032100','hex');
const fail=code=>{throw Error('APPROVAL_LAB_'+code);};
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
function shape(v,keys){
    if(!v||typeof v!=='object'||Array.isArray(v))fail('SCHEMA_INVALID');
    const actual=Object.keys(v).sort(),expected=keys.split(' ').sort();
    if(actual.length!==expected.length||actual.some((k,i)=>k!==expected[i]))fail('SCHEMA_INVALID');
}
function hash(v){if(typeof v!=='string'||!HASH.test(v))fail('DIGEST_INVALID');return v;}
function b64(v,n){if(typeof v!=='string'||v.length!==4*Math.ceil(n/3))fail('ENCODING_INVALID');const b=Buffer.from(v,'base64');if(b.length!==n||b.toString('base64')!==v)fail('ENCODING_INVALID');return b;}
function key(pin,file){hash(pin);const v=readEvidenceInput(file).value;shape(v,'publicKeyDerBase64 schemaVersion');if(v.schemaVersion!==1)fail('SCHEMA_INVALID');const der=b64(v.publicKeyDerBase64,44);if(!der.subarray(0,12).equals(PREFIX)||sha(der)!==pin)fail('KEY_PIN_MISMATCH');return crypto.createPublicKey({key:der,format:'der',type:'spki'});}
function iso(v){if(typeof v!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(v))fail('TIME_INVALID');const t=Date.parse(v);if(!Number.isFinite(t)||new Date(t).toISOString()!==v)fail('TIME_INVALID');return t;}
function syncDir(p){if(process.platform==='win32')return;const fd=fs.openSync(p,'r');try{fs.fsyncSync(fd);}finally{fs.closeSync(fd);}}
function exclusive(file,value){let fd;try{fd=fs.openSync(file,'wx',0o600);fs.writeFileSync(fd,JSON.stringify(value)+'\n');fs.fsyncSync(fd);}finally{if(fd!==undefined)fs.closeSync(fd);}}
function flags(){return {labOnly:true,networkUsed:false,remoteVerified:false,observationAuthenticated:false,reviewAuthenticated:false,reviewAuthorized:false,approvalAuthenticated:false,operatorIdentityVerified:false,dispatchAuthorized:false,executionPolicy:'disabled',productionGate:'BLOCKED',planningOnly:true,agentInvoked:false};}
const scope='github-dispatch-approval-lab-only';
const win=process.platform==='win32';
const {execFileSync}=require('node:child_process');

function payload(a){
    return {schemaVersion:2,scope,ledgerId:a.ledgerId,operatorKeySha256:a.operatorKeySha256,
        envelopeDigest:a.envelopeDigest,issuedAt:a.issuedAt,expiresAt:a.expiresAt};
}
function verify(a,env,pin,k,ledgerId){
    shape(a,'envelopeDigest expiresAt issuedAt ledgerId operatorKeySha256 schemaVersion scope signature');
    if(a.schemaVersion!==2||a.scope!==scope)fail('PROFILE_INVALID');
    if(hash(a.ledgerId)!==ledgerId)fail('LEDGER_MISMATCH');
    if(hash(a.operatorKeySha256)!==pin||hash(a.envelopeDigest)!==env.envelopeDigest)fail('BINDING_MISMATCH');
    const start=iso(a.issuedAt),end=iso(a.expiresAt),observed=iso(env.envelope.observedAt);
    if(end<=start||end-start>MAX_LIFETIME||start<observed||end>observed+86400000)fail('TIME_WINDOW_INVALID');
    const signed=payload(a);
    if(!crypto.verify(null,Buffer.from(DOMAIN+JSON.stringify(signed)),k,b64(a.signature,64)))fail('SIGNATURE_INVALID');
    return {start,end,signed};
}

// Require NTFS, trusted ownership and no foreign write-capable grants.
// Inspect SID values directly, including inherited grants. Never edit ACLs.
function windowsAccess(paths){
    if(!win)return;
    const script=String.raw`
$ErrorActionPreference='Stop'
$step=10
try {
    $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $trusted=@($sid,'S-1-5-18','S-1-5-32-544')
    $step=11
    $items=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:LAB_PATHS)).Split([char]0)
    foreach($itemPath in $items) {
        $step=12
        $attributes=[IO.File]::GetAttributes($itemPath)
        if ($attributes -band [IO.FileAttributes]::ReparsePoint) {exit 2}
        $step=13
        $drive=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($itemPath))
        if ($drive.DriveFormat -ne 'NTFS') {exit 6}
        $step=14
        if ($attributes -band [IO.FileAttributes]::Directory) {
            $acl=[IO.Directory]::GetAccessControl($itemPath)
        } else {
            $acl=[IO.File]::GetAccessControl($itemPath)
        }
        $step=15
        $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier])
        if ($trusted -notcontains $owner.Value) {exit 3}
        $step=16
        $bytes=$acl.GetSecurityDescriptorBinaryForm()
        $raw=[Security.AccessControl.RawSecurityDescriptor]::new($bytes,0)
        if ($null -eq $raw.DiscretionaryAcl) {exit 4}
        $step=17
        foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
            if ($rule.AccessControlType -eq 'Allow' -and $trusted -notcontains $rule.IdentityReference.Value -and
                ([long]$rule.FileSystemRights -band 0x500D0156)) {exit 5}
        }
    }
    [Console]::Out.Write('ACL_OK')
    exit 0
} catch {exit $step}
`;
    const env=Object.fromEntries(Object.entries(process.env).filter(([key])=>
        /^(systemroot|windir|temp|tmp|userprofile|appdata|localappdata|programdata|programfiles|systemdrive|comspec|username|userdomain|processor_architecture)$/i.test(key)));
    const root=process.env.SystemRoot||process.env.SYSTEMROOT;
    if(!root||!path.isAbsolute(root))fail('ACL_SYSTEMROOT');
    env.SystemRoot=root;
    env.PATH=path.join(root,'System32')+';'+root;
    env.LAB_PATHS=Buffer.from(paths.join('\0')).toString('base64');
    const labels={2:'REPARSE',3:'OWNER',4:'NULL_DACL',5:'WRITE_GRANT',6:'NOT_NTFS',
        10:'IDENTITY',11:'PATHS',12:'ATTRIBUTES',13:'VOLUME',14:'READ',15:'OWNER_LOOKUP',16:'DESCRIPTOR',17:'RULES'};
    let result;
    try{
        result=execFileSync(path.join(root,'System32','WindowsPowerShell','v1.0','powershell.exe'),
            ['-NoLogo','-NoProfile','-NonInteractive','-Command',script],{
                timeout:20000,windowsHide:true,stdio:['ignore','pipe','pipe'],encoding:'utf8',env});
    }catch(e){fail('ACL_'+(labels[e.status]||e.code||'POWERSHELL')+'_N'+paths.length);}
    if(result.trim()!=='ACL_OK')fail('ACL_NO_CONFIRMATION');
}
function directory(p){
    try{
        const s=fs.lstatSync(p,{bigint:true});
        if(!s.isDirectory()||s.isSymbolicLink()||!s.ino)fail('STATE_INVALID');
        const norm=v=>win?v.toLowerCase():v;
        if(norm(fs.realpathSync.native(p))!==norm(path.resolve(p)))fail('STATE_INVALID');
        if(!win&&(s.uid!==BigInt(process.getuid())||(s.mode&0o022n)))fail('STATE_INVALID');
        return s.dev+'-'+s.ino;
    }catch{fail('STATE_INVALID');}
}
function location(root){
    const dir=path.join(root,'approval-lab'),trust=path.join(dir,'trust.json');
    const rootId=directory(root),dirId=directory(dir);
    function check(){
        if(directory(root)!==rootId||directory(dir)!==dirId)fail('STATE_CHANGED');
    }
    return {dir,trust,check};
}
function trustAccess(root,loc){
    loc.check();
    let stat;
    try{stat=fs.lstatSync(loc.trust,{bigint:true});}catch{fail('TRUST_FILE_INVALID');}
    if(!stat.isFile()||stat.nlink!==1n||!stat.ino)fail('TRUST_FILE_INVALID');
    if(!win&&(stat.uid!==BigInt(process.getuid())||(stat.mode&0o022n)))fail('TRUST_PERMISSIONS');
    windowsAccess([root,loc.dir,loc.trust]);
    loc.check();
    return stat.dev+'-'+stat.ino;
}
function init(root,pin,keyFile){
    key(pin,keyFile);
    const rootId=directory(root);
    windowsAccess([root]);
    const dir=path.join(root,'approval-lab');
    const ledgerId=crypto.randomBytes(32).toString('hex');
    const trust={schemaVersion:2,scope,ledgerId,operatorKeySha256:pin};
    // On partial initialization preserve evidence and refuse automatic repair.
    try{
        if(directory(root)!==rootId)fail('STATE_CHANGED');
        fs.mkdirSync(dir,{mode:0o700});
        const loc=location(root);
        windowsAccess([root,dir]);
        loc.check();
        exclusive(loc.trust,trust);
        trustAccess(root,loc);
        if(readEvidenceInput(loc.trust).sha256!==sha(JSON.stringify(trust)+'\n'))fail('TRUST_CHANGED');
        syncDir(dir);syncDir(root);
    }catch(e){
        if(e.message?.startsWith('APPROVAL_LAB_'))throw e;
        if(e.code==='EEXIST')fail('STATE_INIT_REFUSED');
        fail('STATE_INIT_'+(e.code||'FAILED'));
    }
    return {...flags(),status:'APPROVAL_LAB_INITIALIZED',ledgerId,operatorKeySha256:pin};
}
function consume(root,id,observation,criteria,review,proposal,approval,keyFile,pin){
    const loc=location(root),trustId=trustAccess(root,loc);
    const k=key(pin,keyFile);
    const original=readEvidenceInput(loc.trust),trust=original.value;
    // Preserve the legacy v1 rejection code, including records without ledgerId.
    if(trust?.schemaVersion===1)fail('TRUST_MISMATCH');
    shape(trust,'ledgerId operatorKeySha256 schemaVersion scope');
    if(trust.schemaVersion!==2||trust.scope!==scope||trust.operatorKeySha256!==pin)fail('TRUST_MISMATCH');
    const ledgerId=hash(trust.ledgerId);
    const env=draft(root,id,observation,criteria,review,proposal);
    const a=readEvidenceInput(approval);
    const {start,end,signed}=verify(a.value,env,pin,k,ledgerId);
    if(trustAccess(root,loc)!==trustId)fail('TRUST_CHANGED');
    if(readEvidenceInput(loc.trust).sha256!==original.sha256)fail('TRUST_CHANGED');
    const now=Date.now();
    if(!Number.isSafeInteger(now)||start>now||end<=now)fail('TIME_WINDOW_INVALID');
    const receipt={...signed,approvalSha256:a.sha256,consumedAt:new Date(now).toISOString(),
        projectId:env.envelope.projectId,repository:env.envelope.repository,reviewDigest:env.envelope.reviewDigest};
    const name=env.envelopeDigest+'.used.json';
    let fd;
    try{
        let target=loc.dir;
        if(process.platform==='linux'){
            fd=fs.openSync(loc.dir,fs.constants.O_RDONLY|fs.constants.O_DIRECTORY|fs.constants.O_NOFOLLOW);
            const stat=fs.fstatSync(fd,{bigint:true});
            if(stat.dev+'-'+stat.ino!==directory(loc.dir))fail('STATE_CHANGED');
            target='/proc/self/fd/'+fd;
        }
        loc.check();
        exclusive(path.join(target,name),receipt);
        if(fd!==undefined)fs.fsyncSync(fd);else syncDir(loc.dir);
        loc.check();
    }catch(e){
        if(e.message?.startsWith('APPROVAL_LAB_'))throw e;
        if(e.code==='EEXIST')fail('REPLAY_REJECTED');
        fail('STATE_WRITE_FAILED');
    }finally{if(fd!==undefined)fs.closeSync(fd);}
    return {...flags(),status:'APPROVAL_LAB_CONSUMED',signatureVerified:true,replayMarkerCreated:true,receipt,
        receiptDigest:sha(JSON.stringify(receipt))};
}
module.exports={init,consume};
