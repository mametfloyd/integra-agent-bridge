'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {execFileSync}=require('node:child_process');
const p=require('../src/projects.cjs'),g=require('../src/github-observation.cjs');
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
test('exact ancestor and paths match without authorization or writes',t=>{const {run,git,root}=fixture(t);const before=git('status','--porcelain');const r=run();assert.equal(r.status,'OBSERVATION_MATCHED');assert.equal(r.remoteVerified,false);assert.equal(r.observationAuthenticated,false);assert.equal(r.reviewAuthorized,false);assert.equal(r.dispatchAuthorized,false);assert.equal(r.executionPolicy,'disabled');assert.equal(r.productionGate,'BLOCKED');assert.equal(r.networkUsed,false);assert.deepEqual(r.workflowEvidence,{reported:1,correlated:0,successfulCorrelated:0,requiredChecksVerified:false});assert.equal(git('status','--porcelain'),before);assert.deepEqual(fs.readdirSync(root),['projects']);});
test('diverged PR base is not substituted for actual merge base',t=>{const {run,o}=fixture(t,{diverged:true});const r=run();assert.notEqual(r.pullRequest.baseSha,r.baseSha);assert.equal(r.baseSha,o.comparison.mergeBaseSha);assert.deepEqual(r.changedPaths,['a.txt','b.txt']);});
test('rename expands to both paths in local no-renames diff',t=>{assert.deepEqual(fixture(t,{rename:true}).run().changedPaths,['a.txt','b.txt']);});
test('matching workflow correlation remains informational',t=>{const {run,o}=fixture(t);o.workflowRuns[0].headSha=o.pullRequest.headSha;o.workflowRuns[0].event='pull_request';assert.deepEqual(run().workflowEvidence,{reported:1,correlated:1,successfulCorrelated:1,requiredChecksVerified:false});});
test('workflow with unrelated head or event is not correlated',t=>{const {run,o}=fixture(t);o.workflowRuns[0].headSha='1'.repeat(40);o.workflowRuns[0].event='pull_request';assert.equal(run().workflowEvidence.correlated,0);o.workflowRuns[0].headSha=o.pullRequest.headSha;o.workflowRuns[0].event='push';assert.equal(run().workflowEvidence.correlated,0);});
for(const [name,edit,error,options] of [
 ['wrong repository ID',o=>o.repository.id='2','REPOSITORY_MISMATCH'],
 ['fork head',o=>o.pullRequest.headRepository='other/repo','REPOSITORY_MISMATCH'],
 ['wrong compare repository',o=>o.comparison.repository='other/repo','REPOSITORY_MISMATCH'],
 ['abbreviated SHA',o=>o.pullRequest.headSha='abcdef','SHA_INVALID'],
 ['PR/compare SHA mismatch',o=>o.comparison.headSha='1'.repeat(40),'COMMIT_MISMATCH'],
 ['invalid merge base',o=>o.comparison.mergeBaseSha=o.pullRequest.headSha,'COMMIT_MISMATCH'],
 ['wrong ahead count',o=>o.comparison.aheadBy=2,'COUNT_MISMATCH'],
 ['diverged wrong merge base',o=>o.comparison.mergeBaseSha='1'.repeat(40),'GIT_CHECK_FAILED',{diverged:true}],
 ['inconsistent compare status',o=>o.comparison.status='behind','COMPARE_STATUS_INVALID'],
 ['wrong path',o=>o.comparison.files[0].path='c.txt','PATH_SET_MISMATCH'],
 ['duplicate path',o=>o.comparison.files[0].path='b.txt','DUPLICATE_PATH'],
 ['path traversal',o=>o.comparison.files[0].path='../secret','PATH_INVALID'],
 ['truncated compare',o=>o.comparison.files.pop(),'COMPARE_INCOMPLETE'],
 ['too large compare',o=>o.comparison.tooLarge=true,'COMPARE_INCOMPLETE'],
 ['stale observation',o=>o.observedAt='2026-12-04T00:00:00.000Z','STALE'],
 ['future observation',o=>o.observedAt='2026-12-06T00:02:00.000Z','FUTURE'],
 ['invalid calendar timestamp',o=>o.observedAt='2026-11-31T00:00:00.000Z','TIMESTAMP_INVALID'],
 ['unexpected authorization field',o=>o.dispatchAuthorized=true,'SCHEMA_INVALID'],
 ['merged draft',o=>o.pullRequest.draft=true,'PR_STATE_INVALID'],
 ['duplicate workflow IDs',o=>o.workflowRuns.push({...o.workflowRuns[0]}),'WORKFLOW_INVALID'],
 ['noncanonical branch',o=>o.pullRequest.headRef='feature/../other','REF_INVALID']
])test(`reject ${name}`,t=>{const {o,run}=fixture(t,options);edit(o);assert.throws(run,new RegExp(error));});
test('bounded file import emits digest; invalid UTF8/JSON, oversized, directory and linked input fail',t=>{const {dir,root,o}=fixture(t);const file=path.join(dir,'obs.json');o.observedAt=new Date().toISOString();fs.writeFileSync(file,JSON.stringify(o));assert.match(g.reconcileFile(root,'lab',file).observationSha256,/^[a-f0-9]{64}$/);assert.throws(()=>g.reconcileFile(root,'lab',dir),/FILE_INVALID/);const link=path.join(dir,'hardlink');fs.linkSync(file,link);assert.throws(()=>g.reconcileFile(root,'lab',file),/FILE_INVALID/);fs.unlinkSync(link);if(process.platform!=='win32'){fs.symlinkSync(file,link);assert.throws(()=>g.reconcileFile(root,'lab',link),/FILE_INVALID/);fs.unlinkSync(link);}fs.writeFileSync(file,Buffer.from([0xff]));assert.throws(()=>g.reconcileFile(root,'lab',file),/JSON_INVALID/);fs.writeFileSync(file,'{');assert.throws(()=>g.reconcileFile(root,'lab',file),/JSON_INVALID/);fs.writeFileSync(file,Buffer.alloc(131073));assert.throws(()=>g.reconcileFile(root,'lab',file),/FILE_INVALID/);});

test('CLI reconciles only explicit input and emits no authorization',t=>{const {dir,root,repo,o}=fixture(t);const app=path.join(dir,'app');fs.mkdirSync(app);fs.cpSync(path.resolve(__dirname,'../src'),path.join(app,'src'),{recursive:true});p.register(path.join(app,'.local'),'lab',repo);const file=path.join(dir,'obs.json');o.observedAt=new Date().toISOString();fs.writeFileSync(file,JSON.stringify(o));const cli=path.join(app,'src','cli.cjs');const call=(...args)=>execFileSync(process.execPath,[cli,...args],{encoding:'utf8',stdio:['ignore','pipe','pipe']});const out=JSON.parse(call('github','reconcile','lab',file));assert.equal(out.status,'OBSERVATION_MATCHED');assert.equal(out.productionGate,'BLOCKED');assert.equal(out.reviewAuthorized,false);assert.throws(()=>call('github','reconcile','lab',file,'--approve'),/Usage:/);assert.deepEqual(fs.readdirSync(path.join(app,'.local')),['projects']);});

test('phaseA rejects combined repository fields during schema check', t=>{
    const f=fixture(t);
    f.o.repository={'fullName,id':'invalid'};
    assert.throws(f.run,/^Error: OBSERVATION_SCHEMA_INVALID$/);
});

test('reject direction controls in current and previous paths',t=>{
    const f=fixture(t,{rename:true});
    for (const prop of ['path','previousPath']) {
        const file=f.o.comparison.files[0],original=file[prop];
        for(const n of [0x202e,0x2066]){
            file[prop]='src/'+String.fromCodePoint(n)+'report.js';
            assert.throws(f.run,/^Error: OBSERVATION_PATH_INVALID$/);
        }
        file[prop]=original;
    }
    assert.equal(f.run().productionGate,'BLOCKED');
});

for(const field of ['baseRef','headRef']){
    test('reject reserved HEAD in '+field+' and accept ordinary branch names',t=>{
        const f=fixture(t);
        for(const name of ['topic/HEAD','HEAD-fix','head']){
            f.o.pullRequest[field]=name;
            const report=f.run();
            assert.equal(report.status,'OBSERVATION_MATCHED');
            assert.equal(report.productionGate,'BLOCKED');
        }
        f.o.pullRequest[field]='HEAD';
        assert.throws(f.run,/^Error: OBSERVATION_REF_INVALID$/);
    });
}
