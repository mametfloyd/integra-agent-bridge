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
test('draft is deterministic, exact-scope, and grants no authority or state writes',t=>{
    const f=prepare(t),before=f.git('status','--porcelain'),a=f.run();assert.deepEqual(a,f.run());
    assert.equal(a.status,'DISPATCH_DRAFT_READY');assert.match(a.envelopeDigest,/^[a-f0-9]{64}$/);
    assert.equal(a.envelope.recordDigest,f.checked.recordDigest);assert.equal(a.envelope.reviewDigest,f.checked.reviewDigest);assert.equal(a.envelope.pullRequest.headSha,f.o.pullRequest.headSha);assert.equal(a.envelope.mergeBaseSha,f.o.comparison.mergeBaseSha);
    assert.deepEqual(a.envelope.reviewPaths,['a.txt','b.txt']);assert.deepEqual(a.envelope.focus,f.c.acceptanceCriteria.map(criterion=>({criterion,status:'NOT_TESTED'})));assert.equal(a.envelope.reviewDecision,'INCONCLUSIVE');assert.equal(a.planningOnly,true);
    for(const k of ['networkUsed','remoteVerified','observationAuthenticated','reviewAuthenticated','reviewAuthorized','approvalAuthenticated','dispatchAuthorized','agentInvoked'])assert.equal(a[k],false);
    assert.equal(a.executionPolicy,'disabled');assert.equal(a.productionGate,'BLOCKED');assert.deepEqual(fs.readdirSync(f.root),['projects']);assert.equal(f.git('status','--porcelain'),before);
});
for(const [name,edit,error] of [
 ['wrong target',f=>{f.p.target='other';f.save()},'PROFILE_NOT_ALLOWED'],
 ['implementation intent',f=>{f.p.intent='implement';f.save()},'PROFILE_NOT_ALLOWED'],
 ['authorization field',f=>{f.p.dispatchAuthorized=true;f.save()},'SCHEMA_INVALID'],
 ['command field',f=>{f.p.command='echo test';f.save()},'SCHEMA_INVALID'],
 ['wrong review digest',f=>{f.p.reviewDigest='0'.repeat(64);f.save()},'DIGEST_MISMATCH'],
 ['wrong record digest',f=>{f.p.recordDigest='0'.repeat(64);f.save()},'DIGEST_MISMATCH'],
 ['missing path',f=>{f.p.reviewPaths.pop();f.save()},'SCOPE_MISMATCH'],
 ['extra path',f=>{f.p.reviewPaths.push('extra');f.save()},'SCOPE_MISMATCH'],
 ['duplicate path',f=>{f.p.reviewPaths=['a.txt','a.txt'];f.save()},'SCOPE_MISMATCH'],
 ['path traversal',f=>{f.p.reviewPaths[0]='../a.txt';f.save()},'SCOPE_MISMATCH'],
 ['missing criterion',f=>{f.p.focusCriteria.pop();f.save()},'FOCUS_MISMATCH'],
 ['reordered criteria',f=>{f.p.focusCriteria.reverse();f.save()},'FOCUS_MISMATCH'],
 ['duplicate criterion',f=>{f.p.focusCriteria[1]=f.p.focusCriteria[0];f.save()},'FOCUS_MISMATCH'],
 ['changed review bytes',f=>fs.appendFileSync(f.review,'\n'),'DIGEST_MISMATCH'],
 ['stale observation',f=>{f.o.observedAt='2020-01-01T00:00:00.000Z';f.write(f.obs,f.o)},'OBSERVATION_STALE'],
 ['oversized proposal',f=>fs.writeFileSync(f.proposal,Buffer.alloc(131073)),'FILE_INVALID'],
 ['invalid UTF8',f=>fs.writeFileSync(f.proposal,Buffer.from([255])),'JSON_INVALID'],
 ['hard-linked proposal',f=>fs.linkSync(f.proposal,path.join(f.dir,'hardlink')),'FILE_INVALID']
])test(`draft rejects ${name}`,t=>{const f=prepare(t);edit(f);assert.throws(f.run,new RegExp(error));});
test('all PASS cannot create unresolved follow-up',t=>{const f=prepare(t);f.d.decision='PASS_REPORTED';f.d.criteria.forEach(x=>x.status='PASS');f.write(f.review,f.d);f.p.recordDigest=f.check().recordDigest;f.p.focusCriteria=[];f.save();assert.throws(f.run,/NO_OPEN_CRITERIA/);});
test('only unresolved criteria are included',t=>{const f=prepare(t);f.d.criteria[0].status='PASS';f.write(f.review,f.d);f.p.recordDigest=f.check().recordDigest;f.p.focusCriteria=[f.c.acceptanceCriteria[1]];f.save();assert.equal(f.run().envelope.focus.length,1);});
test('proposal byte change alters envelope digest not record digest',t=>{const f=prepare(t),a=f.run();fs.appendFileSync(f.proposal,'\n');const b=f.run();assert.notEqual(a.envelopeDigest,b.envelopeDigest);assert.equal(a.envelope.recordDigest,b.envelope.recordDigest);});
test('CLI rejects extra args and never invokes agent',t=>{const f=prepare(t),app=path.join(f.dir,'app');fs.mkdirSync(app);fs.cpSync(path.resolve(__dirname,'../src'),path.join(app,'src'),{recursive:true});p.register(path.join(app,'.local'),'lab',f.repo);const cli=path.join(app,'src','cli.cjs'),args=['github','dispatch-draft','lab',f.obs,f.spec,f.review,f.proposal];const call=(...a)=>execFileSync(process.execPath,[cli,...a],{encoding:'utf8',stdio:['ignore','pipe','pipe']});const r=JSON.parse(call(...args));assert.equal(r.status,'DISPATCH_DRAFT_READY');assert.equal(r.agentInvoked,false);assert.throws(()=>call(...args,'--approve'),/Usage:/);assert.deepEqual(fs.readdirSync(path.join(app,'.local')),['projects']);});

test('phaseA rejects combined proposal fields during schema check', t=>{
    const f=prepare(t);
    delete f.p.intent;
    delete f.p.focusCriteria;
    f.p['focusCriteria intent']='invalid';
    f.save();
    assert.throws(f.run,/^Error: DISPATCH_DRAFT_SCHEMA_INVALID$/);
});
