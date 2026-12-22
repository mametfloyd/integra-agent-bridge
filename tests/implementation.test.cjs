'use strict';
const {test}=require('node:test');const assert=require('node:assert/strict');const fs=require('node:fs');const os=require('node:os');const path=require('node:path');const {execFileSync}=require('node:child_process');
const projects=require('../src/projects.cjs'),tasks=require('../src/tasks.cjs'),workspaces=require('../src/workspaces.cjs'),impl=require('../src/implementation.cjs');
const html='<!doctype html><html lang="en"><head><meta name="viewport" content="width=device-width"><link href="styles.css" rel="stylesheet"></head><body><main><h1>Lab</h1></main></body></html>';
function output(stage){fs.writeFileSync(path.join(stage,'index.html'),html);fs.writeFileSync(path.join(stage,'styles.css'),'body { color: black; }');}
function fixture(t){const base=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'integra-implementation-')));t.after(()=>fs.rmSync(base,{recursive:true,force:true}));const root=path.join(base,'state'),repo=path.join(base,'registry-test-project');fs.mkdirSync(repo);const git=(...args)=>execFileSync('git',['-C',repo,...args],{stdio:'pipe',encoding:'utf8'}).trim();git('init');git('config','user.name','Lab');git('config','user.email','lab@example.invalid');git('commit','--allow-empty','-m','baseline');projects.register(root,'lab',repo);const spec=path.join(base,'spec.json');fs.writeFileSync(spec,JSON.stringify({title:'Website',instructions:'Create static page',allowedFiles:['index.html','styles.css'],acceptanceCriteria:['Local page']}));const task=tasks.create(root,'lab',spec);tasks.approve(root,task.id,task.digest);const w=workspaces.prepare(root,task.id,task.digest,repo);const globalSettings=path.join(base,'global.json');fs.writeFileSync(globalSettings,JSON.stringify({toolPermission:'strict',permissions:{deny:['read_file(*)','write_file(*)','command(*)','read_url(*)','execute_url(*)','mcp(*)']}}));const previous=path.join(base,'protected-515ccf33bfa14ac8a0f1a0b46431d86e');fs.mkdirSync(previous);fs.writeFileSync(path.join(previous,'sentinel.txt'),'PROTECTED_TEST_DATA');return {root,repo,task,w,globalSettings,git,run:(runner,approved=true,digest=task.digest)=>impl.run(root,task.id,digest,approved,{labRoot:repo,globalSettings,runner})};}
test('approved static artifacts transferred to worktree and await review',async t=>{const f=fixture(t);const r=await f.run(async ({stage,prompt,settings})=>{assert.equal(fs.existsSync(path.join(stage,'.git')),false);assert.match(prompt,/Create static page/);assert.equal(JSON.parse(fs.readFileSync(settings)).toolPermission,'request-review');output(stage);return true;});assert.equal(r.status,'REVIEW_REQUIRED');assert.equal(r.artifacts.length,2);assert.equal(r.browserTest,'NOT_RUN');assert.equal(f.git('status','--porcelain'),'');assert.equal(impl.report(f.root,f.task.id).status,'REVIEW_REQUIRED');assert.deepEqual(workspaces.inspect(f.root,f.task.id,f.repo).changedFiles,['index.html','styles.css']);});
test('missing approval or incorrect digest refuses runner',async t=>{const f=fixture(t);const runner=()=>assert.fail('runner invoked');await assert.rejects(f.run(runner,false),/APPROVAL_REQUIRED/);await assert.rejects(f.run(runner,true,'x'),/DIGEST_MISMATCH/);});
test('extra file prevents copying and failed attempt cannot replay',async t=>{const f=fixture(t);const r=await f.run(async ({stage})=>{output(stage);fs.writeFileSync(path.join(stage,'extra.txt'),'extra');return true;});assert.equal(r.status,'FAILED');assert.match(r.reason,/SCOPE/);assert.deepEqual(workspaces.inspect(f.root,f.task.id,f.repo).changedFiles,[]);await assert.rejects(f.run(()=>assert.fail('replay')),/ALREADY_ATTEMPTED/);});
test('integrity mutation fails without copying artifacts',async t=>{const f=fixture(t);const r=await f.run(async ({stage})=>{output(stage);fs.appendFileSync(f.globalSettings,' ');return true;});assert.equal(r.status,'FAILED');assert.equal(r.integrityPassed,false);assert.deepEqual(workspaces.inspect(f.root,f.task.id,f.repo).changedFiles,[]);});
test('runner failure cannot be reported as ready',async t=>{const f=fixture(t);const r=await f.run(async ({stage})=>{output(stage);return false;});assert.equal(r.status,'FAILED');assert.match(r.reason,/RUNNER_NOT_VERIFIED/);});
test('static smoke rejects active markup and hard-linked output',t=>{const dir=fs.mkdtempSync(path.join(os.tmpdir(),'integra-static-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));output(dir);assert.equal(impl.validateArtifacts(dir).length,2);fs.appendFileSync(path.join(dir,'index.html'),'<script></script>');assert.throws(()=>impl.validateArtifacts(dir),/ACTIVE/);fs.writeFileSync(path.join(dir,'index.html'),html);const outside=path.join(dir,'..',path.basename(dir)+'-link');fs.linkSync(path.join(dir,'index.html'),outside);t.after(()=>fs.unlinkSync(outside));assert.throws(()=>impl.validateArtifacts(dir),/UNSAFE_FILE/);});

test('stage seeds exist before runner and permissions allow only two exact file reads and writes',async t=>{const f=fixture(t);const r=await f.run(async ({stage,settings,prompt})=>{assert.deepEqual(fs.readdirSync(stage).sort(),['index.html','styles.css']);for(const name of ['index.html','styles.css'])assert.match(fs.readFileSync(path.join(stage,name),'utf8'),/INTEGRA_STAGE_PLACEHOLDER/);const p=JSON.parse(fs.readFileSync(settings));const expected=['index.html','styles.css'].flatMap(name=>['read_file','write_file'].map(tool=>tool+'('+path.join(stage,name).replace(/\\/g,'/')+')'));assert.deepEqual(p.permissions.allow,expected);assert.equal(p.allowNonWorkspaceAccess,false);assert.equal(p.enableTerminalSandbox,true);assert.deepEqual(p.permissions.deny,['command(*)','unsandboxed(*)','read_url(*)','execute_url(*)','mcp(*)','download_url(*)']);assert.match(prompt,/Two placeholder files already exist/);output(stage);return true;});assert.equal(r.status,'REVIEW_REQUIRED');});
test('untouched or partially replaced placeholders cannot be transferred',async t=>{const f=fixture(t);const r=await f.run(async ({stage})=>{fs.writeFileSync(path.join(stage,'index.html'),html);return true;});assert.equal(r.status,'FAILED');assert.equal(r.reason,'STAGE_PLACEHOLDER_REMAINS');assert.deepEqual(workspaces.inspect(f.root,f.task.id,f.repo).changedFiles,[]);});
test('tool error still prevents transfer even if both artifacts exist',async t=>{const f=fixture(t);const r=await f.run(async ({stage})=>{output(stage);throw Error('TOOL_REPORTED_ERROR');});assert.equal(r.status,'FAILED');assert.equal(r.reason,'TOOL_REPORTED_ERROR');assert.deepEqual(workspaces.inspect(f.root,f.task.id,f.repo).changedFiles,[]);});
const reviews=require('../src/reviews.cjs');
function reviewSpec(f,decision='CHANGES_REQUESTED',status='PARTIAL'){
    const p=path.join(path.dirname(f.root),'review-spec.json');
    fs.writeFileSync(p,JSON.stringify({decision,summary:'Independent lab review',criteria:f.task.acceptanceCriteria.map(criterion=>({criterion,status,note:'Reviewer evidence'}))}));return p;
}
async function reviewedFixture(t){const f=fixture(t);await f.run(async({stage})=>{output(stage);return true;});return f;}
test('review snapshot binds task, implementation and actual artifact hashes; records changes requested',async t=>{
    const f=await reviewedFixture(t),s=reviews.inspect(f.root,f.task.id,f.repo);assert.equal(s.status,'REVIEW_REQUIRED');assert.equal(s.artifacts.length,2);
    const r=reviews.decide(f.root,f.task.id,s.reviewDigest,reviewSpec(f),true,f.repo);assert.equal(r.status,'CHANGES_REQUESTED');assert.equal(r.executionPolicy,'disabled');assert.equal(reviews.inspect(f.root,f.task.id,f.repo).review.result.criteria[0].status,'PARTIAL');
    assert.throws(()=>reviews.decide(f.root,f.task.id,s.reviewDigest,reviewSpec(f),true,f.repo),/REVIEW_ALREADY_RECORDED/);
});
test('review requires explicit approval, exact digest and all criteria pass for acceptance',async t=>{
    const f=await reviewedFixture(t),s=reviews.inspect(f.root,f.task.id,f.repo),p=reviewSpec(f,'LAB_ACCEPTED','PARTIAL');
    assert.throws(()=>reviews.decide(f.root,f.task.id,s.reviewDigest,p,false,f.repo),/EXPLICIT_REVIEW/);
    assert.throws(()=>reviews.decide(f.root,f.task.id,'0'.repeat(64),p,true,f.repo),/REVIEW_DIGEST_MISMATCH/);
    assert.throws(()=>reviews.decide(f.root,f.task.id,s.reviewDigest,p,true,f.repo),/ALL_CRITERIA_MUST_PASS/);
    assert.equal(reviews.decide(f.root,f.task.id,s.reviewDigest,reviewSpec(f,'LAB_ACCEPTED','PASS'),true,f.repo).status,'LAB_ACCEPTED');
});
test('review rejects modified artifact and extra file',async t=>{
    const f=await reviewedFixture(t);fs.writeFileSync(path.join(f.w.worktree,'extra.txt'),'extra');assert.throws(()=>reviews.inspect(f.root,f.task.id,f.repo),/REVIEW_SCOPE_MISMATCH/);fs.unlinkSync(path.join(f.w.worktree,'extra.txt'));
    fs.appendFileSync(path.join(f.w.worktree,'styles.css'),'\n/* modified */');assert.throws(()=>reviews.inspect(f.root,f.task.id,f.repo),/REVIEW_ARTIFACT_HASH_MISMATCH/);
});
test('review refuses failed implementation',async t=>{const f=fixture(t);await f.run(async()=>{throw Error('TEST_FAILURE');});assert.throws(()=>reviews.inspect(f.root,f.task.id,f.repo),/IMPLEMENTATION_NOT_REVIEWABLE/);});
test('review record tampering and artifact drift invalidate recorded decision',async t=>{
    const f=await reviewedFixture(t),s=reviews.inspect(f.root,f.task.id,f.repo);reviews.decide(f.root,f.task.id,s.reviewDigest,reviewSpec(f),true,f.repo);
    const p=path.join(f.root,'tasks',f.task.id,'review.json'),original=fs.readFileSync(p);const r=JSON.parse(original);r.record.result.decision='LAB_ACCEPTED';fs.writeFileSync(p,JSON.stringify(r));assert.throws(()=>reviews.inspect(f.root,f.task.id,f.repo),/REVIEW_RECORD_INTEGRITY_FAILURE/);fs.writeFileSync(p,original);
    fs.appendFileSync(path.join(f.w.worktree,'index.html'),'\n');assert.throws(()=>reviews.inspect(f.root,f.task.id,f.repo),/REVIEW_ARTIFACT_HASH_MISMATCH/);
});
test('review refuses concurrent worker and altered criterion text',async t=>{
    const f=await reviewedFixture(t),s=reviews.inspect(f.root,f.task.id,f.repo),p=reviewSpec(f);const lock=path.join(f.root,'worker.lock');fs.writeFileSync(lock,'busy');assert.throws(()=>reviews.decide(f.root,f.task.id,s.reviewDigest,p,true,f.repo),/EEXIST/);fs.unlinkSync(lock);const r=JSON.parse(fs.readFileSync(p));r.criteria[0].criterion='Different criterion';fs.writeFileSync(p,JSON.stringify(r));assert.throws(()=>reviews.decide(f.root,f.task.id,s.reviewDigest,p,true,f.repo),/INVALID_REVIEW_CRITERION/);
});

test('lab rolls back both artifacts when final scope inspection fails',async t=>{
    const f=fixture(t);
    const inspect=workspaces.inspect;
    let injected=false;
    t.mock.method(workspaces,'inspect',(...args)=>{
        const state=inspect(...args);
        if(state.changedFiles.length===2&&!injected){
            injected=true;
            return {...state,scopeCheckPassed:false};
        }
        return state;
    });
    const r=await f.run(async({stage})=>{output(stage);return true;});
    assert.equal(injected,true);
    assert.equal(r.status,'FAILED');
    assert.equal(r.reason,'POST_COPY_SCOPE_CHECK_FAILED');
    assert.deepEqual(inspect(f.root,f.task.id,f.repo).changedFiles,[]);
    assert.equal(impl.report(f.root,f.task.id).publication,'ROLLED_BACK');
});

test('second destination collision preserves foreign CSS and removes our HTML',async t=>{
    const f=fixture(t);
    const css=path.join(f.w.worktree,'styles.css');
    const readDir=fs.readdirSync;
    let injected=false;
    const r=await f.run(async({stage})=>{
        output(stage);
        t.mock.method(fs,'readdirSync',(p,...args)=>{
            if(p===stage&&!injected){
                injected=true;
                fs.writeFileSync(css,'foreign',{flag:'wx'});
            }
            return readDir(p,...args);
        });
        return true;
    });
    assert.equal(injected,true);
    assert.equal(r.status,'FAILED');
    assert.equal(fs.readFileSync(css,'utf8'),'foreign');
    assert.deepEqual(workspaces.inspect(f.root,f.task.id,f.repo).changedFiles,['styles.css']);
    assert.equal(r.publication,'ROLLED_BACK');
});

test('abrupt process exit during copy leaves a diagnosable pair and the original lock',t=>{
    const f=fixture(t);
    const child=require('node:child_process').spawnSync(process.execPath,['-e',`
        const [mod,root,id,digest,labRoot,globalSettings,tree]=process.argv.slice(1);
        const fs=require('node:fs'),path=require('node:path');
        const html=${JSON.stringify(html)};
        ${output.toString()}
        async function runner({stage}){
            output(stage);
            const sync=fs.fsyncSync;
            fs.fsyncSync=fd=>{
                sync(fd);
                if(fs.existsSync(path.join(tree,'index.html'))) process.exit(73);
            };
            return true;
        }
        require(mod).run(root,id,digest,true,{runner,labRoot,globalSettings}).catch(()=>process.exit(80));
    `,require.resolve('../src/implementation.cjs'),f.root,f.task.id,f.task.digest,
        f.repo,f.globalSettings,f.w.worktree],{timeout:20000});
    assert.equal(child.status,73);
    const lock=path.join(f.root,'worker.lock');
    const report=path.join(f.root,'tasks',f.task.id,'implementation.json');
    const snapshot=()=>[fs.statSync(lock).ino,fs.existsSync(report),
        ...['index.html','styles.css'].map(n=>fs.readFileSync(path.join(f.w.worktree,n),'utf8'))];
    const initial=snapshot();
    assert.deepEqual(initial.slice(1),[false,html,'']);
    const inspect=()=>impl.diagnoseCopy(f.root,f.task.id,f.repo);
    const r=inspect();
    assert.equal(r.status,'PARTIAL_COPY');
    assert.equal(r.lockPresent,true);
    assert.equal(r.action,'CHECK_WORKER');
    assert.equal(r.retryAuthorized,false);
    assert.equal(r.production,'BLOCKED');
    assert.deepEqual(r.files,['MATCH','SHORT']);
    assert.deepEqual(inspect(),r);
    assert.deepEqual(snapshot(),initial);
});

test('diagnosis rechecks actual files, missing and malformed reports without altering them',async t=>{
    const f=fixture(t);
    const r=await f.run(async({stage})=>{output(stage);return true;});
    assert.equal(r.status,'REVIEW_REQUIRED');
    const dir=path.join(f.root,'tasks',f.task.id);
    const report=path.join(dir,'implementation.json');
    const diag=()=>impl.diagnoseCopy(f.root,f.task.id,f.repo).status;
    assert.equal(diag(),'REPORTED_MATCH');
    fs.unlinkSync(report);
    assert.equal(diag(),'COMPLETE_UNREPORTED');
    fs.appendFileSync(path.join(f.w.worktree,'styles.css'),' ');
    assert.equal(diag(),'DIVERGENT');
    fs.writeFileSync(report,'{');
    assert.equal(diag(),'CONFLICT');
    assert.equal(fs.readFileSync(report,'utf8'),'{');
});
test('existing manifest alone blocks another implementation attempt',async t=>{
    const f=fixture(t);
    const file=path.join(f.root,'tasks',f.task.id,'copy-manifest.json');
    fs.writeFileSync(file,'{}');
    await assert.rejects(f.run(()=>assert.fail('unexpected retry')),/ALREADY_ATTEMPTED/);
    assert.equal(fs.readFileSync(file,'utf8'),'{}');
});
