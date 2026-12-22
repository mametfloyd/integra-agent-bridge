'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {execFileSync}=require('node:child_process');
const p=require('../src/projects.cjs'),g=require('../src/github-observation.cjs'),e=require('../src/github-review-evidence.cjs');
const dispatch=require('../src/github-dispatch-draft.cjs');
const REPO='mametfloyd/lala-integra',ID='1435381177',NOW=Date.parse('2026-12-06T00:00:00.000Z');
function fixture(t,{diverged=false,rename=false}={}){
    const dir=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'integra-observation-')));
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
function setup(t,offset=0){
    const f=fixture(t,{diverged:true});const {dir,root,o}=f;
    const obs=path.join(dir,'obs.json'),spec=path.join(dir,'criteria.json'),review=path.join(dir,'review.json');
    const write=(file,data)=>fs.writeFileSync(file,JSON.stringify(data));
    o.observedAt=new Date(Date.now()+offset).toISOString();write(obs,o);
    const c={schemaVersion:1,allowedPaths:['b.txt','a.txt'],acceptanceCriteria:['Read committed diff','Report relevant tests']};write(spec,c);
    const snap=()=>e.snapshot(root,'lab',obs,spec),check=()=>e.check(root,'lab',obs,spec,review);
    const d={schemaVersion:1,reviewDigest:snap().reviewDigest,decision:'INCONCLUSIVE',summary:'Tests not verified',criteria:c.acceptanceCriteria.map(criterion=>({criterion,status:'NOT_TESTED',note:'Not performed'}))};write(review,d);
    return {...f,obs,spec,review,write,c,d,snap,check};
}
function prepare(t,offset){
    const f=setup(t,offset),proposal=path.join(f.dir,'proposal.json');const checked=f.check();
    const p={schemaVersion:1,target:'antigravity',intent:'review-follow-up',reviewDigest:checked.reviewDigest,recordDigest:checked.recordDigest,reviewPaths:['b.txt','a.txt'],focusCriteria:f.c.acceptanceCriteria.slice()};
    const save=()=>f.write(proposal,p);save();
    return {...f,proposal,p,save,checked,run:()=>dispatch.draft(f.root,'lab',f.obs,f.spec,f.review,proposal)};
}
const crypto=require('node:crypto'),lab=require('../src/github-approval-lab.cjs');
function approval(t,offset){const f=prepare(t,offset),env=f.run(),keys=crypto.generateKeyPairSync('ed25519'),der=keys.publicKey.export({format:'der',type:'spki'}),pin=crypto.createHash('sha256').update(der).digest('hex'),pub=path.join(f.dir,'pub.json'),file=path.join(f.dir,'approval.json');f.write(pub,{schemaVersion:1,publicKeyDerBase64:der.toString('base64')});const a={schemaVersion:2,scope:'github-dispatch-approval-lab-only',ledgerId:'0'.repeat(64),operatorKeySha256:pin,envelopeDigest:env.envelopeDigest,issuedAt:new Date().toISOString(),expiresAt:new Date(Date.now()+60000).toISOString()};const save=()=>{const {signature,...payload}=a;a.signature=crypto.sign(null,Buffer.from('integra-dispatch-approval-lab-v2\n'+JSON.stringify(payload)),keys.privateKey).toString('base64');f.write(file,a);};save();const init=()=>{const r=lab.init(f.root,pin,pub);a.ledgerId=r.ledgerId;save();return r},run=()=>lab.consume(f.root,'lab',f.obs,f.spec,f.review,f.proposal,file,pub,pin);return {...f,env,keys,pin,pub,file,a,save,init,run};}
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
test('CLI rejects missing explicit synthetic lab flag',t=>{const f=approval(t),app=path.join(f.dir,'app');fs.mkdirSync(app);fs.cpSync(path.resolve(__dirname,'../src'),path.join(app,'src'),{recursive:true});p.register(path.join(app,'.local'),'lab',f.repo);const cli=path.join(app,'src','cli.cjs'),call=(...a)=>execFileSync(process.execPath,[cli,...a],{encoding:'utf8',stdio:['ignore','pipe','pipe']});assert.throws(()=>call('github','approval-lab-init',f.pin,f.pub),/Usage:/);const init=JSON.parse(call('github','approval-lab-init',f.pin,f.pub,'--approve-synthetic-lab'));assert.equal(init.status,'APPROVAL_LAB_INITIALIZED');f.a.ledgerId=init.ledgerId;f.save();const args=['github','approval-lab-consume','lab',f.obs,f.spec,f.review,f.proposal,f.file,f.pub,f.pin];assert.throws(()=>call(...args),/Usage:/);assert.equal(JSON.parse(call(...args,'--approve-synthetic-lab')).status,'APPROVAL_LAB_CONSUMED');});
test('concurrent processes permit only one receipt for the same envelope',async t=>{const f=approval(t);f.init();const modulePath=path.resolve(__dirname,'../src/github-approval-lab.cjs');const script='try{const r=require(process.argv[1]).consume(...process.argv.slice(2));console.log(r.status)}catch(e){console.error(e.message);process.exitCode=1}';const args=[modulePath,f.root,'lab',f.obs,f.spec,f.review,f.proposal,f.file,f.pub,f.pin];const run=()=>new Promise((resolve,reject)=>{const c=require('node:child_process').spawn(process.execPath,['-e',script,...args],{stdio:['ignore','pipe','pipe']});let out='',err='';c.stdout.on('data',b=>out+=b);c.stderr.on('data',b=>err+=b);c.on('error',reject);c.on('close',code=>resolve({code,out,err}));});const results=await Promise.all([run(),run()]);assert.deepEqual(results.map(r=>r.code).sort(),[0,1]);assert.match(results.find(r=>r.code===0).out,/APPROVAL_LAB_CONSUMED/);assert.match(results.find(r=>r.code===1).err,/REPLAY_REJECTED/);});
test('linked ledger path is rejected',t=>{const f=approval(t);const foreign=path.join(f.dir,'foreign');fs.mkdirSync(foreign);fs.symlinkSync(foreign,path.join(f.root,'approval-lab'),process.platform==='win32'?'junction':'dir');assert.throws(f.run,/STATE_INVALID/);assert.deepEqual(fs.readdirSync(foreign),[]);});
test('linked trust file is rejected',t=>{const f=approval(t);f.init();fs.linkSync(path.join(f.root,'approval-lab','trust.json'),path.join(f.dir,'copy'));assert.throws(f.run,/FILE_INVALID/);});
test('expired approval with valid signature is rejected',t=>{const f=approval(t);f.init();f.a.issuedAt=new Date(Date.now()-20000).toISOString();f.a.expiresAt=new Date(Date.now()-10000).toISOString();f.save();assert.throws(f.run,/TIME_WINDOW_INVALID/);});

test('two independent ledgers cannot consume the same approval',t=>{
    const f=approval(t),other=path.join(f.dir,'second');
    p.register(other,'lab',f.repo);
    const first=f.init(),second=lab.init(other,f.pin,f.pub);
    assert.notEqual(first.ledgerId,second.ledgerId);
    assert.equal(f.run().receipt.ledgerId,first.ledgerId);
    const run=()=>lab.consume(other,'lab',f.obs,f.spec,f.review,f.proposal,f.file,f.pub,f.pin);
    assert.throws(run,/LEDGER_MISMATCH/);
    f.write(f.file,{...f.a,ledgerId:second.ledgerId});
    assert.throws(run,/SIGNATURE_INVALID/);
    assert.deepEqual(fs.readdirSync(path.join(other,'approval-lab')),['trust.json']);
});
test('legacy approvals, extra trust keys and wrong scope fail closed',t=>{
    const f=approval(t);f.init();
    const trust=path.join(f.root,'approval-lab','trust.json');
    const baseline=JSON.parse(fs.readFileSync(trust));
    for(const change of [{schemaVersion:1},{scope:'other'},{['__proto__']:null}]){
        f.write(trust,{...baseline,...change});
        assert.throws(f.run,/TRUST_MISMATCH|SCHEMA_INVALID/);
    }
    f.write(trust,baseline);
    f.write(f.file,{...f.a,schemaVersion:1});
    assert.throws(f.run,/PROFILE_INVALID/);
});
test('incomplete initialization cannot be silently reset',t=>{
    const f=approval(t);
    fs.mkdirSync(path.join(f.root,'approval-lab'));
    assert.throws(f.init,/STATE_INIT_REFUSED/);
    assert.throws(f.run,/FILE_INVALID/);
});
test('strict time boundaries, canonical encoding, reordered keys',t=>{
    const f=approval(t);f.init();
    const start=Date.parse(f.a.issuedAt);
    const iso=ms=>new Date(ms).toISOString();
    f.a.issuedAt=iso(Date.parse(f.o.observedAt)-1);f.save();
    assert.throws(f.run,/TIME_WINDOW_INVALID/);
    for(const invalid of ['2026-02-30T00:00:00.000Z','2026-01-01T00:00:00Z','2026-01-01T00:00:00.000+00:00']){
        f.a.issuedAt=invalid;f.save();assert.throws(f.run,/TIME_INVALID/);
    }
    f.a.issuedAt=iso(start);f.a.expiresAt=iso(start+900001);f.save();
    assert.throws(f.run,/TIME_WINDOW_INVALID/);
    f.a.expiresAt=iso(start+900000);f.save();
    const sig=f.a.signature, alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    const bad=sig.slice(0,85)+alphabet[alphabet.indexOf(sig[85])+1]+'==';
    f.write(f.file,{...f.a,signature:bad});assert.throws(f.run,/ENCODING_INVALID/);
    f.write(f.file,Object.fromEntries(Object.entries(f.a).reverse()));
    const result=f.run();
    assert.equal(result.receipt.reviewDigest,f.checked.reviewDigest);
    assert.equal(result.dispatchAuthorized,false);
});
test('invalid pin and DER type are refused before initialization',t=>{
    const f=approval(t);
    for(const pin of ['A'.repeat(64),'0'.repeat(63),23])assert.throws(()=>lab.init(f.root,pin,f.pub),/DIGEST_INVALID/);
    const der=Buffer.alloc(44);
    f.write(f.pub,{schemaVersion:1,publicKeyDerBase64:der.toString('base64')});
    assert.throws(()=>lab.init(f.root,crypto.createHash('sha256').update(der).digest('hex'),f.pub),/KEY_PIN_MISMATCH/);
});
test('linked root, approval and public key are rejected',t=>{
    const f=approval(t);f.init();
    const alias=path.join(f.dir,'alias');
    fs.symlinkSync(f.root,alias,process.platform==='win32'?'junction':'dir');
    assert.throws(()=>lab.consume(alias,'lab',f.obs,f.spec,f.review,f.proposal,f.file,f.pub,f.pin),/STATE_INVALID/);
    for(const file of [f.file,f.pub]){
        const link=file+'.copy';fs.linkSync(file,link);
        assert.throws(f.run,/FILE_INVALID/);fs.unlinkSync(link);
    }
});
test('path replacement while reading proposal is detected before receipt',t=>{
    const f=approval(t);f.init();
    const dir=path.join(f.root,'approval-lab'),orig=fs.openSync;
    let swapped=false;
    t.mock.method(fs,'openSync',function(file,...args){
        if(file===f.proposal&&!swapped){
            swapped=true;fs.renameSync(dir,dir+'.old');fs.mkdirSync(dir);
            fs.copyFileSync(path.join(dir+'.old','trust.json'),path.join(dir,'trust.json'));
        }
        return orig.call(fs,file,...args);
    });
    assert.throws(f.run,/STATE_CHANGED/);
    assert.equal(swapped,true);
    assert.deepEqual(fs.readdirSync(dir),['trust.json']);
});
test('BOM is accepted as UTF-8 but alters raw digest',t=>{
    const f=approval(t);f.init();
    fs.writeFileSync(f.proposal,'\ufeff'+fs.readFileSync(f.proposal,'utf8'));
    assert.throws(f.run,/BINDING_MISMATCH/);
});
test('expiry cannot extend observation lifetime',t=>{
    const f=approval(t,-86400000+300000);f.init();
    f.a.expiresAt=new Date(Date.parse(f.o.observedAt)+86400001).toISOString();
    f.save();assert.throws(f.run,/TIME_WINDOW_INVALID/);
});
test('future observations rejected even within a minute',t=>{
    const f=fixture(t);
    assert.throws(()=>g.reconcile(f.root,'lab',f.o,NOW-1),/OBSERVATION_FUTURE/);
});
test('linked receipt path never overwrites existing data',t=>{
    const f=approval(t);f.init();
    const marker=path.join(f.root,'approval-lab',f.env.envelopeDigest+'.used.json');
    const file=path.join(f.dir,'canary');
    fs.writeFileSync(file,'intact');
    if(process.platform==='win32')fs.linkSync(file,marker);else fs.symlinkSync(file,marker);
    assert.throws(f.run,/REPLAY_REJECTED/);
    assert.equal(fs.readFileSync(file,'utf8'),'intact');
});
test('UTF-8 path inventory above 64 KiB via Git index only',t=>{
    const f=fixture(t);
    const blob=f.git('rev-parse','HEAD:a.txt');
    const names=Array.from({length:100},(_,i)=>('界'.repeat(60)+'/').repeat(4)+i+'.txt');
    execFileSync('git',['-C',f.repo,'update-index','-z','--index-info'],{
        input:names.map(n=>'100644 '+blob+'\t'+n+'\0').join('')});
    const tree=f.git('write-tree'),head=f.git('commit-tree',tree,'-p','HEAD','-m','utf8');
    const plan=require('../src/github-readonly.cjs').plan(f.root,'lab',f.git('rev-parse','HEAD'),head);
    assert.deepEqual(plan.changedPaths.sort(),names.sort());
});
test('file symlinks on POSIX cannot substitute inputs',{skip:process.platform==='win32'},t=>{
    const f=approval(t);f.init();
    for(const file of [f.file,f.pub]){
        fs.renameSync(file,file+'.real');
        fs.symlinkSync(file+'.real',file);
        assert.throws(f.run,/FILE_INVALID/);
        fs.unlinkSync(file);fs.renameSync(file+'.real',file);
    }
});
test('temporary identity drift during receipt creation preserves STATE_CHANGED',t=>{
    const f=approval(t);f.init();
    const dir=path.join(f.root,'approval-lab'),open=fs.openSync,stat=fs.lstatSync;
    let written=false;
    t.mock.method(fs,'openSync',function(file,...args){
        const fd=open.call(fs,file,...args);
        if(String(file).endsWith('.used.json'))written=true;
        return fd;
    });
    t.mock.method(fs,'lstatSync',function(file,...args){
        const result=stat.call(fs,file,...args);
        if(written&&file===dir)result.ino+=1n;
        return result;
    });
    assert.throws(f.run,/APPROVAL_LAB_STATE_CHANGED/);
    assert.equal(written,true);
    t.mock.restoreAll();
    assert.throws(f.run,/REPLAY_REJECTED/);
});
test('failed trust write cannot create usable or reinitializable state',t=>{
    const f=approval(t),write=fs.writeFileSync;
    t.mock.method(fs,'writeFileSync',function(file,...args){
        if(typeof file==='number'&&String(args[0]).includes('ledgerId'))throw Object.assign(Error(),{code:'EIO'});
        return write.call(fs,file,...args);
    });
    assert.throws(f.init,/STATE_INIT_EIO/);
    t.mock.restoreAll();
    assert.throws(f.init,/STATE_INIT_REFUSED/);
    assert.throws(f.run,/FILE_INVALID/);
});
test('duplicate and escaped JSON names rejected within each object',t=>{
    const f=approval(t);f.init();
    const trust=path.join(f.root,'approval-lab','trust.json');
    const raw=fs.readFileSync(trust,'utf8');
    fs.writeFileSync(trust,'{"ledger\\u0049d":"duplicate",'+raw.slice(1));
    assert.throws(f.run,/JSON_INVALID/);
    fs.writeFileSync(f.file,'[{"a":1,"a":2}]');
    assert.throws(()=>e.readEvidenceInput(f.file),/JSON_INVALID/);
    f.write(f.file,[{a:'{ "x":1 }'},{a:'second'}]);
    assert.equal(e.readEvidenceInput(f.file).value.length,2);
});
test('trust access refused before draft or approval reads',t=>{
    const f=approval(t);f.init();
    const trust=path.join(f.root,'approval-lab','trust.json');
    fs.unlinkSync(f.proposal);
    if(process.platform==='win32'){
        const cp=require('node:child_process'),original=cp.execFileSync;
        const mod=require.resolve('../src/github-approval-lab.cjs'),cached=require.cache[mod];
        try{
            t.mock.method(cp,'execFileSync',function(binary,...args){
                if(/powershell\.exe$/i.test(binary))throw Object.assign(Error(),{status:5});
                return original(binary,...args);
            });
            delete require.cache[mod];
            const isolated=require(mod);
            assert.throws(()=>isolated.consume(f.root,'lab',f.obs,f.spec,f.review,f.proposal,f.file,f.pub,f.pin),/ACL_WRITE_GRANT_N3/);
        }finally{require.cache[mod]=cached;t.mock.restoreAll();}
    }else{
        fs.chmodSync(trust,0o620);
        assert.throws(f.run,/TRUST_PERMISSIONS/);
    }
});
test('Linux pins receipt directory, other platforms use checked local path',t=>{
    const f=approval(t);f.init();
    const open=fs.openSync;let marker;
    t.mock.method(fs,'openSync',function(file,...args){
        if(String(file).endsWith('.used.json'))marker=file;
        return open.call(fs,file,...args);
    });
    f.run();
    if(process.platform==='linux')assert.match(marker,/^\/proc\/self\/fd\/\d+\//);
    else assert.equal(path.dirname(marker),path.join(f.root,'approval-lab'));
});
test('competing initializations publish just one trust identity',async t=>{
    const f=approval(t);
    const runner="try{console.log(require(process.argv[1]).init(...process.argv.slice(2)).ledgerId)}catch(e){console.log(e.message)}";
    const run=()=>new Promise((resolve,reject)=>require('node:child_process').execFile(process.execPath,
        ['-e',runner,require.resolve('../src/github-approval-lab.cjs'),f.root,f.pin,f.pub],
        {timeout:90000},(err,out)=>err?reject(err):resolve(out.trim())));
    const both=await Promise.all([run(),run()]);
    const trust=e.readEvidenceInput(path.join(f.root,'approval-lab','trust.json')).value;
    assert.deepEqual(both.sort(),[trust.ledgerId,'APPROVAL_LAB_STATE_INIT_REFUSED'].sort());
});

// Phase 5E.5 diagnostics are observations, never dispatch authority.
const evidence5E5 = Object.freeze({
    combinedProbe:'LAB_PROTOCOL_CONFIRMED', replyVerified:true, jobMember:true,
    containerPolicy:'ZERO_CAPS_NO_EXEMPTION', portObservation:'THREE_TIMEOUTS'
});
test('5E.5 diagnostic fields cannot extend a review', t => {
    const f=setup(t);
    f.write(f.review,{...f.d,...evidence5E5});
    assert.throws(f.check,/REVIEW_EVIDENCE_SCHEMA_INVALID/);
});
test('5E.5 diagnostic fields cannot extend a proposal', t => {
    const f=prepare(t);
    Object.assign(f.p,evidence5E5);
    f.save();
    assert.throws(f.run,/DISPATCH_DRAFT_SCHEMA_INVALID/);
});
test('5E.5 diagnostic claim in signed lab approval never consumes a receipt', t => {
    const f=approval(t);
    f.init();
    Object.assign(f.a,evidence5E5);
    f.save();
    assert.throws(f.run,/SCHEMA_INVALID/);
    assert.deepEqual(fs.readdirSync(path.join(f.root,'approval-lab')),['trust.json']);
});
test('5E.5 success text cannot grant authority via a valid report', t => {
    const f=setup(t);
    f.d.summary=JSON.stringify(evidence5E5);
    f.write(f.review,f.d);
    const c=f.check();
    const file=path.join(f.dir,'proposal.json');
    f.write(file,{schemaVersion:1,target:'antigravity',intent:'review-follow-up',
        reviewDigest:c.reviewDigest,recordDigest:c.recordDigest,
        reviewPaths:f.c.allowedPaths,focusCriteria:f.c.acceptanceCriteria});
    const draft=dispatch.draft(f.root,'lab',f.obs,f.spec,f.review,file);
    for (const r of [c,draft]) {
        assert.equal(r.dispatchAuthorized,false);
        assert.equal(r.reviewAuthorized,false);
        assert.equal(r.executionPolicy,'disabled');
        assert.equal(r.productionGate,'BLOCKED');
    }
    assert.equal(draft.agentInvoked,false);
});

test('joined approval keys are rejected before digest checks', t=>{
    const f=approval(t);
    f.init();
    const a={...f.a,'envelopeDigest expiresAt':'invalid'};
    delete a.envelopeDigest;
    delete a.expiresAt;
    f.write(f.file,a);
    assert.throws(f.run,/^Error: APPROVAL_LAB_SCHEMA_INVALID$/);
    assert.deepEqual(fs.readdirSync(path.join(f.root,'approval-lab')),['trust.json']);
});

test('lab rejects re-signed diagnostic networkVerdict field and leaves only trust.json',t=>{
    const f=approval(t);
    f.init();
    f.a.networkVerdict='WFP_CONNECTION_BLOCK_OBSERVED';
    f.save();
    const signed=JSON.parse(fs.readFileSync(f.file,'utf8'));
    assert.equal(signed.networkVerdict,'WFP_CONNECTION_BLOCK_OBSERVED');
    const {signature,...payload}=signed;
    assert.equal(
        crypto.verify(
            null,
            Buffer.from('integra-dispatch-approval-lab-v2\n'+JSON.stringify(payload)),
            f.keys.publicKey,
            Buffer.from(signature,'base64')
        ),
        true
    );
    assert.throws(f.run,/SCHEMA_INVALID/);
    assert.deepEqual(fs.readdirSync(path.join(f.root,'approval-lab')),['trust.json']);
});

test('malformed trust records fail schema validation before value checks',t=>{
    const f=approval(t);f.init();
    const dir=path.join(f.root,'approval-lab'),file=path.join(dir,'trust.json');
    const trust=JSON.parse(fs.readFileSync(file,'utf8'));
    const {operatorKeySha256,...missingKey}=trust;
    for (const record of [null,{},[],missingKey,{...trust,scope:'wrong',extra:true}]) {
        f.write(file,record);
        assert.throws(f.run,/^Error: APPROVAL_LAB_SCHEMA_INVALID$/);
    }
    for (const record of [{...trust,scope:'wrong'},{...trust,operatorKeySha256:'0'.repeat(64)}]) {
        f.write(file,record);
        assert.throws(f.run,/^Error: APPROVAL_LAB_TRUST_MISMATCH$/);
    }
    assert.deepEqual(fs.readdirSync(dir),['trust.json']);
});
