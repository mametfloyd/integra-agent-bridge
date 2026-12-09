'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {execFileSync}=require('node:child_process');
const p=require('../src/projects.cjs'),g=require('../src/github-observation.cjs'),e=require('../src/github-review-evidence.cjs');
const dispatch=require('../src/github-dispatch-draft.cjs');
const REPO='mametfloyd/lala-integra',ID='1435381177',NOW=Date.parse('2026-12-06T00:00:00.000Z');
function fixture(t,{diverged=false,rename=false}={}){
    const dir=fs.mkdtempSync(path.join(os.tmpdir(),'integra-observation-'));
    t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
    const repo=path.join(dir,'repo'),root=path.join(dir,'state');fs.mkdirSync(repo);
    const git=(...a)=>execFileSync('git',['-C',repo,...a],{encoding:'utf8',stdio:['ignore','pipe','pipe']}).trim();
    git('init','-q');git('config','user.name','Fixture');git('config','user.email','fixture@example.invalid');git('config','commit.gpgsign','false');git('remote','add','origin',`https://github.com/${REPO}.git`);
    fs.writeFileSync(path.join(repo,'a.txt'),'a');git('add','.');git('commit','-qm','base');const mergeBase=git('rev-parse','HEAD');
    let base=mergeBase;
    if(diverged){git('checkout','-qb','base-tip');fs.writeFileSync(path.join(repo,'base-only'),'x');git('add','.');git('commit','-qm','base tip');base=git('rev-parse','HEAD');git('checkout','-qb','feature',mergeBase);}
    if(rename)git('mv','a.txt','b.txt');else{fs.writeFileSync(path.join(repo,'a.txt'),'b');fs.writeFileSync(path.join(repo,'b.txt'),'b');}
    git('add','.');git('commit','-qm','head');const head=git('rev-parse','HEAD');p.register(root,'lab',repo);
    const o={schemaVersion:1,source:'operator-imported-github-connector',observedAt:new Date(NOW).toISOString(),repository:{fullName:REPO,id:ID},pullRequest:{number:15,state:'closed',merged:true,draft:false,baseRef:'staging/lala-integra',headRef:'feature',baseSha:base,headSha:head,headRepositoryId:ID,headRepository:REPO,changedFiles:rename?1:2},comparison:{repository:REPO,baseSha:base,headSha:head,mergeBaseSha:mergeBase,status:diverged?'diverged':'ahead',aheadBy:1,behindBy:diverged?1:0,tooLarge:null,files:rename?[{path:'b.txt',status:'renamed',previousPath:'a.txt'}]:[{path:'a.txt',status:'modified',previousPath:null},{path:'b.txt',status:'added',previousPath:null}]},workflowRuns:[{id:123,headSha:null,event:null,status:'completed',conclusion:'success'}]};
    return {dir,root,repo,git,o,run:()=>g.reconcile(root,'lab',o,NOW)};
}
function setup(t){
    const f=fixture(t,{diverged:true});const {dir,root,o}=f;
    const obs=path.join(dir,'obs.json'),spec=path.join(dir,'criteria.json'),review=path.join(dir,'review.json');
    const write=(file,data)=>fs.writeFileSync(file,JSON.stringify(data));
    o.observedAt=new Date().toISOString();write(obs,o);
    const c={schemaVersion:1,allowedPaths:['b.txt','a.txt'],acceptanceCriteria:['Read committed diff','Report relevant tests']};write(spec,c);
    const snap=()=>e.snapshot(root,'lab',obs,spec),check=()=>e.check(root,'lab',obs,spec,review);
    const d={schemaVersion:1,reviewDigest:snap().reviewDigest,decision:'INCONCLUSIVE',summary:'Tests not verified',criteria:c.acceptanceCriteria.map(criterion=>({criterion,status:'NOT_TESTED',note:'Not performed'}))};write(review,d);
    return {...f,obs,spec,review,write,c,d,snap,check};
}
function prepare(t){
    const f=setup(t),proposal=path.join(f.dir,'proposal.json');const checked=f.check();
    const p={schemaVersion:1,target:'antigravity',intent:'review-follow-up',reviewDigest:checked.reviewDigest,recordDigest:checked.recordDigest,reviewPaths:['b.txt','a.txt'],focusCriteria:f.c.acceptanceCriteria.slice()};
    const save=()=>f.write(proposal,p);save();
    return {...f,proposal,p,save,checked,run:()=>dispatch.draft(f.root,'lab',f.obs,f.spec,f.review,proposal)};
}
const crypto=require('node:crypto'),lab=require('../src/github-approval-lab.cjs');
function approval(t){const f=prepare(t),env=f.run(),keys=crypto.generateKeyPairSync('ed25519'),der=keys.publicKey.export({format:'der',type:'spki'}),pin=crypto.createHash('sha256').update(der).digest('hex'),pub=path.join(f.dir,'pub.json'),file=path.join(f.dir,'approval.json');f.write(pub,{schemaVersion:1,publicKeyDerBase64:der.toString('base64')});const a={schemaVersion:1,scope:'github-dispatch-approval-lab-only',operatorKeySha256:pin,envelopeDigest:env.envelopeDigest,issuedAt:new Date().toISOString(),expiresAt:new Date(Date.now()+60000).toISOString()};const save=()=>{const {signature,...payload}=a;a.signature=crypto.sign(null,Buffer.from('integra-dispatch-approval-lab-v1\n'+JSON.stringify(payload)),keys.privateKey).toString('base64');f.write(file,a);};save();const init=()=>lab.init(f.root,pin,pub),run=()=>lab.consume(f.root,'lab',f.obs,f.spec,f.review,f.proposal,file,pub,pin);return {...f,env,keys,pin,pub,file,a,save,init,run};}
test('synthetic signature consumes exactly one envelope without granting authority',t=>{const f=approval(t);assert.equal(f.init().status,'APPROVAL_LAB_INITIALIZED');const r=f.run();assert.equal(r.status,'APPROVAL_LAB_CONSUMED');assert.equal(r.signatureVerified,true);for(const k of ['approvalAuthenticated','operatorIdentityVerified','reviewAuthorized','dispatchAuthorized','agentInvoked','networkUsed'])assert.equal(r[k],false);assert.equal(r.productionGate,'BLOCKED');assert.equal(r.executionPolicy,'disabled');assert.equal(r.receipt.envelopeDigest,f.env.envelopeDigest);assert.throws(f.run,/REPLAY_REJECTED/);assert.throws(f.init,/STATE_INIT_REFUSED/);});
for(const [name,edit,err] of [
 ['wrong envelope',f=>{f.a.envelopeDigest='0'.repeat(64);f.save()},'BINDING_MISMATCH'],
 ['wrong operator pin',f=>{f.a.operatorKeySha256='0'.repeat(64);f.save()},'BINDING_MISMATCH'],
 ['expired',f=>{f.a.expiresAt=f.a.issuedAt;f.save()},'TIME_WINDOW_INVALID'],
 ['future',f=>{f.a.issuedAt=new Date(Date.now()+60000).toISOString();f.save()},'TIME_WINDOW_INVALID'],
 ['long lifetime',f=>{f.a.expiresAt=new Date(Date.now()+3600000).toISOString();f.save()},'TIME_WINDOW_INVALID'],
 ['wrong scope',f=>{f.a.scope='production';f.save()},'PROFILE_INVALID'],
 ['extra authorization',f=>{f.a.dispatchAuthorized=true;f.save()},'SCHEMA_INVALID'],
 ['invalid signature',f=>{f.a.signature=Buffer.alloc(64).toString('base64');f.write(f.file,f.a)},'SIGNATURE_INVALID'],
 ['invalid base64',f=>{f.a.signature='!'.repeat(88);f.write(f.file,f.a)},'ENCODING_INVALID'],
 ['changed proposal bytes',f=>fs.appendFileSync(f.proposal,'\n'),'BINDING_MISMATCH'],
 ['trust altered',f=>f.write(path.join(f.root,'approval-lab','trust.json'),{schemaVersion:1,scope:'github-dispatch-approval-lab-only',operatorKeySha256:'0'.repeat(64)}),'TRUST_MISMATCH'],
 ['wrong public key',f=>{const d=crypto.generateKeyPairSync('ed25519').publicKey.export({format:'der',type:'spki'});f.write(f.pub,{schemaVersion:1,publicKeyDerBase64:d.toString('base64')})},'KEY_PIN_MISMATCH']
])test(`lab rejects ${name}`,t=>{const f=approval(t);f.init();edit(f);assert.throws(f.run,new RegExp(err));assert.deepEqual(fs.readdirSync(path.join(f.root,'approval-lab')),['trust.json']);});
test('missing ledger refuses consumption and is not recreated',t=>{const f=approval(t);assert.throws(f.run,/STATE_INVALID/);assert.deepEqual(fs.readdirSync(f.root),['projects']);});
test('partial or empty marker denies replay without overwrite',t=>{const f=approval(t);f.init();const file=path.join(f.root,'approval-lab',`${f.env.envelopeDigest}.used.json`);fs.writeFileSync(file,'');assert.throws(f.run,/REPLAY_REJECTED/);assert.equal(fs.readFileSync(file,'utf8'),'');});
test('new signature for same envelope remains single use',t=>{const f=approval(t);f.init();f.run();f.a.expiresAt=new Date(Date.now()+120000).toISOString();f.save();assert.throws(f.run,/REPLAY_REJECTED/);});
test('CLI rejects missing explicit synthetic lab flag',t=>{const f=approval(t),app=path.join(f.dir,'app');fs.mkdirSync(app);fs.cpSync(path.resolve(__dirname,'../src'),path.join(app,'src'),{recursive:true});p.register(path.join(app,'.local'),'lab',f.repo);const cli=path.join(app,'src','cli.cjs'),call=(...a)=>execFileSync(process.execPath,[cli,...a],{encoding:'utf8',stdio:['ignore','pipe','pipe']});assert.throws(()=>call('github','approval-lab-init',f.pin,f.pub),/Usage:/);assert.equal(JSON.parse(call('github','approval-lab-init',f.pin,f.pub,'--approve-synthetic-lab')).status,'APPROVAL_LAB_INITIALIZED');const args=['github','approval-lab-consume','lab',f.obs,f.spec,f.review,f.proposal,f.file,f.pub,f.pin];assert.throws(()=>call(...args),/Usage:/);assert.equal(JSON.parse(call(...args,'--approve-synthetic-lab')).status,'APPROVAL_LAB_CONSUMED');});
test('concurrent processes permit only one receipt for the same envelope',async t=>{const f=approval(t);f.init();const modulePath=path.resolve(__dirname,'../src/github-approval-lab.cjs');const script='try{const r=require(process.argv[1]).consume(...process.argv.slice(2));console.log(r.status)}catch(e){console.error(e.message);process.exitCode=1}';const args=[modulePath,f.root,'lab',f.obs,f.spec,f.review,f.proposal,f.file,f.pub,f.pin];const run=()=>new Promise((resolve,reject)=>{const c=require('node:child_process').spawn(process.execPath,['-e',script,...args],{stdio:['ignore','pipe','pipe']});let out='',err='';c.stdout.on('data',b=>out+=b);c.stderr.on('data',b=>err+=b);c.on('error',reject);c.on('close',code=>resolve({code,out,err}));});const results=await Promise.all([run(),run()]);assert.deepEqual(results.map(r=>r.code).sort(),[0,1]);assert.match(results.find(r=>r.code===0).out,/APPROVAL_LAB_CONSUMED/);assert.match(results.find(r=>r.code===1).err,/REPLAY_REJECTED/);});
test('linked ledger path is rejected',t=>{const f=approval(t);const foreign=path.join(f.dir,'foreign');fs.mkdirSync(foreign);fs.symlinkSync(foreign,path.join(f.root,'approval-lab'),process.platform==='win32'?'junction':'dir');assert.throws(f.run,/STATE_INVALID/);assert.deepEqual(fs.readdirSync(foreign),[]);});
test('linked trust file is rejected',t=>{const f=approval(t);f.init();fs.linkSync(path.join(f.root,'approval-lab','trust.json'),path.join(f.dir,'copy'));assert.throws(f.run,/FILE_INVALID/);});
test('expired approval with valid signature is rejected',t=>{const f=approval(t);f.init();f.a.issuedAt=new Date(Date.now()-20000).toISOString();f.a.expiresAt=new Date(Date.now()-10000).toISOString();f.save();assert.throws(f.run,/TIME_WINDOW_INVALID/);});
