'use strict';
// Offline synthetic approval lab. A receipt is NOT dispatch authorization.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {draft}=require('./github-dispatch-draft.cjs');
const {readEvidenceInput}=require('./github-review-evidence.cjs');
const HASH=/^[a-f0-9]{64}$/;
const DOMAIN='integra-dispatch-approval-lab-v1\n';
const MAX_LIFETIME=15*60*1000;
const PREFIX=Buffer.from('302a300506032b6570032100','hex');
const fail=code=>{throw Error('APPROVAL_LAB_'+code);};
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
function shape(v,keys){if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).sort().join(' ')!==keys)fail('SCHEMA_INVALID');}
function hash(v){if(typeof v!=='string'||!HASH.test(v))fail('DIGEST_INVALID');return v;}
function b64(v,n){if(typeof v!=='string'||v.length!==4*Math.ceil(n/3))fail('ENCODING_INVALID');const b=Buffer.from(v,'base64');if(b.length!==n||b.toString('base64')!==v)fail('ENCODING_INVALID');return b;}
function key(pin,file){hash(pin);const v=readEvidenceInput(file).value;shape(v,'publicKeyDerBase64 schemaVersion');if(v.schemaVersion!==1)fail('SCHEMA_INVALID');const der=b64(v.publicKeyDerBase64,44);if(!der.subarray(0,12).equals(PREFIX)||sha(der)!==pin)fail('KEY_PIN_MISMATCH');return crypto.createPublicKey({key:der,format:'der',type:'spki'});}
function iso(v){if(typeof v!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(v))fail('TIME_INVALID');const t=Date.parse(v);if(!Number.isFinite(t)||new Date(t).toISOString()!==v)fail('TIME_INVALID');return t;}
function payload(a){return {schemaVersion:1,scope:'github-dispatch-approval-lab-only',operatorKeySha256:a.operatorKeySha256,envelopeDigest:a.envelopeDigest,issuedAt:a.issuedAt,expiresAt:a.expiresAt};}
function verify(a,env,pin,k,now){shape(a,'envelopeDigest expiresAt issuedAt operatorKeySha256 schemaVersion scope signature');if(a.schemaVersion!==1||a.scope!=='github-dispatch-approval-lab-only')fail('PROFILE_INVALID');if(hash(a.operatorKeySha256)!==pin||hash(a.envelopeDigest)!==env.envelopeDigest)fail('BINDING_MISMATCH');const start=iso(a.issuedAt),end=iso(a.expiresAt);if(start>now||end<=now||end<=start||end-start>MAX_LIFETIME||start<Date.parse(env.envelope.observedAt)||end>Date.parse(env.envelope.observedAt)+86400000)fail('TIME_WINDOW_INVALID');if(!crypto.verify(null,Buffer.from(DOMAIN+JSON.stringify(payload(a))),k,b64(a.signature,64)))fail('SIGNATURE_INVALID');return payload(a);}
function directory(p){try{const s=fs.lstatSync(p);if(!s.isDirectory()||s.isSymbolicLink())fail('STATE_INVALID');const a=fs.realpathSync.native(p),b=path.resolve(p);if((process.platform==='win32'?a.toLowerCase():a)!==(process.platform==='win32'?b.toLowerCase():b))fail('STATE_INVALID');if(process.platform!=='win32'&&(s.uid!==process.getuid()||(s.mode&0o022)))fail('STATE_INVALID');}catch{fail('STATE_INVALID');}}
function ledger(root){directory(root);return path.join(root,'approval-lab');}
function syncDir(p){if(process.platform==='win32')return;const fd=fs.openSync(p,'r');try{fs.fsyncSync(fd);}finally{fs.closeSync(fd);}}
function exclusive(file,value){let fd;try{fd=fs.openSync(file,'wx',0o600);fs.writeFileSync(fd,JSON.stringify(value)+'\n');fs.fsyncSync(fd);}finally{if(fd!==undefined)fs.closeSync(fd);}}
function flags(){return {labOnly:true,networkUsed:false,remoteVerified:false,observationAuthenticated:false,reviewAuthenticated:false,reviewAuthorized:false,approvalAuthenticated:false,operatorIdentityVerified:false,dispatchAuthorized:false,executionPolicy:'disabled',productionGate:'BLOCKED',planningOnly:true,agentInvoked:false};}
function init(root,pin,keyFile){key(pin,keyFile);const dir=ledger(root);try{fs.mkdirSync(dir,{mode:0o700});exclusive(path.join(dir,'trust.json'),{schemaVersion:1,scope:'github-dispatch-approval-lab-only',operatorKeySha256:pin});syncDir(dir);syncDir(root);}catch{fail('STATE_INIT_REFUSED');}return {...flags(),status:'APPROVAL_LAB_INITIALIZED',operatorKeySha256:pin};}
function consume(root,id,observation,criteria,review,proposal,approval,keyFile,pin){const k=key(pin,keyFile);const dir=ledger(root);directory(dir);const trust=readEvidenceInput(path.join(dir,'trust.json')).value;shape(trust,'operatorKeySha256 schemaVersion scope');if(trust.schemaVersion!==1||trust.scope!=='github-dispatch-approval-lab-only'||trust.operatorKeySha256!==pin)fail('TRUST_MISMATCH');const env=draft(root,id,observation,criteria,review,proposal);const a=readEvidenceInput(approval);const p=verify(a.value,env,pin,k,Date.now());const receipt={schemaVersion:1,scope:p.scope,operatorKeySha256:pin,envelopeDigest:p.envelopeDigest,approvalSha256:a.sha256,issuedAt:p.issuedAt,expiresAt:p.expiresAt,consumedAt:new Date().toISOString()};try{exclusive(path.join(dir,`${env.envelopeDigest}.used.json`),receipt);syncDir(dir);}catch(e){if(e.code==='EEXIST')fail('REPLAY_REJECTED');fail('STATE_WRITE_FAILED');}return {...flags(),status:'APPROVAL_LAB_CONSUMED',signatureVerified:true,replayMarkerCreated:true,receipt,receiptDigest:sha(JSON.stringify(receipt))};}
module.exports={init,consume};
