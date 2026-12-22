'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {execFileSync}=require('node:child_process');
const p=require('../src/projects.cjs'),g=require('../src/github-observation.cjs'),e=require('../src/github-review-evidence.cjs');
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
test('stable snapshot and incomplete review matched without any authorization or writes',t=>{const f=setup(t),before=f.git('status','--porcelain');const s=f.snap(),r=f.check();assert.equal(s.reviewDigest,f.d.reviewDigest);assert.equal(r.status,'REVIEW_EVIDENCE_MATCHED');assert.equal(r.record.report.decision,'INCONCLUSIVE');assert.match(r.recordDigest,/^[a-f0-9]{64}$/);assert.equal(r.evidence.observation.pullRequest.baseSha,f.o.pullRequest.baseSha);assert.notEqual(r.evidence.observation.mergeBaseSha,f.o.pullRequest.baseSha);for(const k of ['networkUsed','remoteVerified','observationAuthenticated','reviewAuthenticated','reviewAuthorized','dispatchAuthorized'])assert.equal(r[k],false);assert.equal(r.productionGate,'BLOCKED');assert.equal(r.executionPolicy,'disabled');assert.deepEqual(fs.readdirSync(f.root),['projects']);assert.equal(f.git('status','--porcelain'),before);});
test('all PASS permits only PASS_REPORTED without granting authority',t=>{const f=setup(t);f.d.decision='PASS_REPORTED';f.d.criteria.forEach(x=>x.status='PASS');f.write(f.review,f.d);assert.equal(f.check().reviewAuthorized,false);});
test('negative review is matched not accepted',t=>{const f=setup(t);f.d.decision='CHANGES_REQUESTED';f.d.criteria[0].status='FAIL';f.write(f.review,f.d);assert.equal(f.check().record.report.decision,'CHANGES_REQUESTED');});
for(const [name,edit,error] of [
 ['wrong review digest',f=>{f.d.reviewDigest='0'.repeat(64);f.write(f.review,f.d)},'DIGEST_MISMATCH'],
 ['observation bytes changed',f=>fs.appendFileSync(f.obs,'\n'),'DIGEST_MISMATCH'],
 ['observation metadata changed',f=>{f.o.pullRequest.number=16;f.write(f.obs,f.o)},'DIGEST_MISMATCH'],
 ['criteria bytes changed',f=>fs.appendFileSync(f.spec,'\n'),'DIGEST_MISMATCH'],
 ['criteria reordered',f=>{f.c.acceptanceCriteria.reverse();f.write(f.spec,f.c)},'DIGEST_MISMATCH'],
 ['scope missing',f=>{f.c.allowedPaths.pop();f.write(f.spec,f.c)},'SCOPE_MISMATCH'],
 ['scope extra',f=>{f.c.allowedPaths.push('extra');f.write(f.spec,f.c)},'SCOPE_MISMATCH'],
 ['scope duplicate',f=>{f.c.allowedPaths=['a.txt','a.txt'];f.write(f.spec,f.c)},'SCOPE_MISMATCH'],
 ['duplicate criteria',f=>{f.c.acceptanceCriteria[1]=f.c.acceptanceCriteria[0];f.write(f.spec,f.c)},'DUPLICATE_CRITERIA'],
 ['criterion reordered',f=>{f.d.criteria.reverse();f.write(f.review,f.d)},'CRITERION_MISMATCH'],
 ['criterion missing',f=>{f.d.criteria.pop();f.write(f.review,f.d)},'DECISION_INVALID'],
 ['pass without evidence',f=>{f.d.decision='PASS_REPORTED';f.write(f.review,f.d)},'DECISION_INCONSISTENT'],
 ['invalid change request',f=>{f.d.decision='CHANGES_REQUESTED';f.write(f.review,f.d)},'DECISION_INCONSISTENT'],
 ['unauthorized field',f=>{f.d.dispatchAuthorized=true;f.write(f.review,f.d)},'SCHEMA_INVALID'],
 ['stale observation',f=>{f.o.observedAt='2020-01-01T00:00:00.000Z';f.write(f.obs,f.o)},'OBSERVATION_STALE'],
 ['oversized review',f=>fs.writeFileSync(f.review,Buffer.alloc(131073)),'FILE_INVALID'],
 ['invalid utf8',f=>fs.writeFileSync(f.review,Buffer.from([255])),'JSON_INVALID'],
 ['hardlinked review',f=>fs.linkSync(f.review,path.join(f.dir,'linked')),'FILE_INVALID']
])test(`reject ${name}`,t=>{const f=setup(t);edit(f);assert.throws(f.check,new RegExp(error));});
test('unrelated HEAD changes do not change evidence for fixed commits',t=>{const f=setup(t);fs.writeFileSync(path.join(f.repo,'unrelated'),'x');f.git('add','.');f.git('commit','-qm','unrelated');assert.equal(f.check().reviewDigest,f.d.reviewDigest);});
test('CLI enforces exact argument count and produces review consistency only',t=>{const f=setup(t),app=path.join(f.dir,'app');fs.mkdirSync(app);fs.cpSync(path.resolve(__dirname,'../src'),path.join(app,'src'),{recursive:true});p.register(path.join(app,'.local'),'lab',f.repo);const cli=path.join(app,'src','cli.cjs'),call=(...args)=>execFileSync(process.execPath,[cli,...args],{encoding:'utf8',stdio:['ignore','pipe','pipe']});const s=JSON.parse(call('github','review-evidence','lab',f.obs,f.spec));assert.equal(s.reviewDigest,f.d.reviewDigest);const r=JSON.parse(call('github','review-check','lab',f.obs,f.spec,f.review));assert.equal(r.status,'REVIEW_EVIDENCE_MATCHED');assert.equal(r.dispatchAuthorized,false);assert.throws(()=>call('github','review-check','lab',f.obs,f.spec,f.review,'--approve'),/Usage:/);assert.deepEqual(fs.readdirSync(path.join(app,'.local')),['projects']);});

test('criteria with joined field names fail at schema validation', t => {
    const f = setup(t);
    f.write(f.spec, {schemaVersion: 1, 'acceptanceCriteria,allowedPaths': []});
    assert.throws(f.snap, /^Error: REVIEW_EVIDENCE_SCHEMA_INVALID$/);
});
test('review with joined criterion names fails at schema validation', t => {
    const f = setup(t);
    f.d.criteria[0] = {'criterion,note': 'x', status: 'PASS'};
    f.write(f.review, f.d);
    assert.throws(f.check, /^Error: REVIEW_EVIDENCE_SCHEMA_INVALID$/);
});

test('review summaries reject embedded directional overrides and isolates',t=>{
    const f=setup(t);
    for(const n of [0x202e,0x2066]){
        f.d.summary='src/'+String.fromCodePoint(n)+'item.js';
        f.write(f.review,f.d);
        assert.throws(f.check,/^Error: REVIEW_EVIDENCE_TEXT_INVALID$/);
    }
    f.d.summary='Catatan ulasan • 日本語';
    f.write(f.review,f.d);
    assert.equal(f.check().productionGate,'BLOCKED');
});
