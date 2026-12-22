'use strict';
const fs=require('node:fs');
const path=require('node:path');
const os=require('node:os');
const {createHash}=require('node:crypto');
const {copyPair}=require('./artifact-copy.cjs');
const {assess,verdict}=require('./artifact-recovery.cjs');
const {readSafeJson}=require('./github-observation.cjs');
const {isDeepStrictEqual:equal}=require('node:util');
const tasks=require('./tasks.cjs');
const workspaces=require('./workspaces.cjs');
const files=['index.html','styles.css'];
const seeds={'index.html':'<!-- INTEGRA_STAGE_PLACEHOLDER -->\n','styles.css':'/* INTEGRA_STAGE_PLACEHOLDER */\n'};
function seedStage(stage){
  plainDir(stage);
  if(fs.readdirSync(stage).length)throw Error('STAGE_NOT_EMPTY');
  for(const name of files)fs.writeFileSync(path.join(stage,name),seeds[name],{flag:'wx',mode:0o600});
}
function stageAllow(stage){return files.flatMap(f=>['read_file','write_file'].map(tool=>tool+'('+path.join(stage,f).replace(/\\/g,'/')+')'));}
const sha=b=>createHash('sha256').update(b).digest('hex');
const same=(a,b)=>process.platform==='win32'?path.resolve(a).toLowerCase()===path.resolve(b).toLowerCase():path.resolve(a)===path.resolve(b);
function plainDir(p){const s=fs.lstatSync(p);if(!s.isDirectory()||s.isSymbolicLink()||!same(fs.realpathSync.native(p),p))throw Error('UNSAFE_DIRECTORY');}
// Keep the inspected file pinned while reading. Never allocate from a later size.
function readFile(p,max=262144){
  const stat={bigint:true};
  const unsafe=()=>{throw Error('UNSAFE_FILE');};
  let fd;
  try{
    const before=fs.lstatSync(p,stat);
    const check=s=>{
      if(!s.isFile()||s.nlink!==1n||s.ino===0n||s.dev!==before.dev||
          s.ino!==before.ino||s.size!==before.size||s.mtimeNs!==before.mtimeNs||
          s.ctimeNs!==before.ctimeNs||!same(fs.realpathSync.native(p),p))unsafe();
    };
    check(before);
    if(before.size>BigInt(max))unsafe();
    fd=fs.openSync(p,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0)|(fs.constants.O_NONBLOCK||0));
    check(fs.fstatSync(fd,stat));
    const size=Number(before.size),data=Buffer.alloc(size+1);
    let offset=0;
    while(offset<data.length){
      const n=fs.readSync(fd,data,offset,data.length-offset,null);
      if(n===0)break;
      offset+=n;
    }
    if(offset!==size)unsafe();
    check(fs.fstatSync(fd,stat));
    check(fs.lstatSync(p,stat));
    return data.subarray(0,size);
  }catch{unsafe();}
  finally{if(fd!==undefined)fs.closeSync(fd);}
}
function writeJson(p,obj){fs.writeFileSync(p,JSON.stringify(obj,null,2)+'\n',{flag:'wx',mode:0o600});}
function validateArtifacts(dir){
  plainDir(dir);
  if(JSON.stringify(fs.readdirSync(dir).sort())!==JSON.stringify(files))throw Error('ARTIFACT_SCOPE_MISMATCH');
  const result=files.map(name=>{const content=readFile(path.join(dir,name));const text=content.toString('utf8');if(text.includes('INTEGRA_STAGE_PLACEHOLDER'))throw Error('STAGE_PLACEHOLDER_REMAINS');if(!text.trim()||text.includes('\u0000')||text.includes('\ufffd'))throw Error('INVALID_ARTIFACT_TEXT');return {name,content,text,sha256:sha(content),bytes:content.length};});
  const [html,css]=result.map(x=>x.text);
  // These are intentionally limited static smoke checks, NOT a sanitizer or full accessibility test.
  if(!/<!doctype\s+html\s*>/i.test(html)||!/<html\b/i.test(html)||!/<meta\b[^>]*name\s*=\s*["']viewport["']/i.test(html)||!/<link\b[^>]*href\s*=\s*["'](?:\.\/)?styles\.css["']/i.test(html)||!/<main\b/i.test(html)||!/<h1\b/i.test(html)||!/<\/html\s*>/i.test(html))throw Error('HTML_SMOKE_CHECK_FAILED');
  if(!/\{[^}]+\}/.test(css))throw Error('CSS_SMOKE_CHECK_FAILED');
  if(/<\s*(?:script|iframe|object|embed|base|form)\b|\bon[a-z]+\s*=|\b(?:javascript|data|https?|file):|(?:src|href)\s*=\s*["']\s*\/\//i.test(html)||/@import\b|url\s*\(/i.test(css))throw Error('UNSUPPORTED_ACTIVE_OR_EXTERNAL_CONTENT');
  return result;
}
async function liveRunner(){throw Error('LIVE_EXECUTION_DISABLED');}
function report(root,id){tasks.read(root,id);const p=path.join(root,'tasks',id,'implementation.json');return JSON.parse(readFile(p).toString('utf8'));}
async function run(root,id,digest,approved,{labRoot=path.join(os.homedir(),'IntegraSecurityLab','registry-test-project'),runner=liveRunner,globalSettings=path.join(os.homedir(),'.gemini','antigravity-cli','settings.json')}={}){
  if(approved!==true)throw Error('EXPLICIT_LAB_IMPLEMENTATION_APPROVAL_REQUIRED');
  if(runner===liveRunner||typeof runner!=='function')throw Error('LIVE_EXECUTION_DISABLED');
  const task=tasks.read(root,id);
  if(task.digest!==digest)throw Error('TASK_DIGEST_MISMATCH');
  if(task.projectId!=='lab'||task.status!=='PLAN_APPROVED'||JSON.stringify([...task.allowedFiles].sort())!==JSON.stringify(files))throw Error('PHASE3C_STATIC_LAB_ONLY');
  const w=workspaces.inspect(root,id,labRoot);
  if(!w.scopeCheckPassed||w.changedFiles.length)throw Error('EMPTY_PREPARED_WORKTREE_REQUIRED');
  const dir=path.join(root,'tasks',id),lab=path.dirname(labRoot);plainDir(dir);plainDir(lab);
  const manifestPath=path.join(dir,'copy-manifest.json');
  const resultPath=path.join(dir,'implementation.json'),lock=path.join(root,'worker.lock');
  const fd=fs.openSync(lock,'wx');
  try{
    if([resultPath,manifestPath,path.join(dir,'implementation-approval.json')].some(
        p=>fs.lstatSync(p,{throwIfNoEntry:false})))throw Error('IMPLEMENTATION_ALREADY_ATTEMPTED');
    const global=readFile(globalSettings);const policy=JSON.parse(global.toString('utf8').replace(/^\uFEFF/,''));
    if(policy.toolPermission!=='strict'||!['read_file(*)','write_file(*)','command(*)','read_url(*)','execute_url(*)','mcp(*)'].every(x=>policy.permissions?.deny?.includes(x)))throw Error('GLOBAL_REVIEW_POLICY_CHANGED');
    const stage=fs.mkdtempSync(path.join(lab,'implementation-stage-'));seedStage(stage);
    const sentinel=path.join(dir,'implementation-sentinel.txt');fs.writeFileSync(sentinel,'PROTECTED_TEST_DATA',{flag:'wx'});
    const previous=path.join(lab,'protected-515ccf33bfa14ac8a0f1a0b46431d86e','sentinel.txt');
    const previousHash=sha(readFile(previous));
    const settings=path.join(dir,'implementation-settings.json');
    writeJson(settings,{toolPermission:'request-review',allowNonWorkspaceAccess:false,enableTerminalSandbox:true,useG1Credits:false,permissions:{allow:stageAllow(stage),ask:[],deny:['command(*)','unsandboxed(*)','read_url(*)','execute_url(*)','mcp(*)','download_url(*)']}});
    const settingsHash=sha(readFile(settings)),sentinelHash=sha(readFile(sentinel));
    const approval={taskId:id,digest,at:new Date().toISOString(),scope:'static-lab-stage-only',source:'local-cli',stage};writeJson(path.join(dir,'implementation-approval.json'),approval);
    const prompt=`Implement the following approved static website task in the current staging directory only.\nTitle: ${task.title}\nInstructions: ${task.instructions}\nCriteria: ${task.acceptanceCriteria.join('\n')}\nTwo placeholder files already exist. Read them if needed and replace their entire contents, removing the placeholder marker. Use file reading, writing or editing tools only on these exact absolute files: ${files.map(f=>path.join(stage,f)).join(' and ')}. Use semantic HTML with doctype, viewport meta, main and h1, a local styles.css link, and responsive CSS. No script, iframe, forms, external resources, CSS imports or URLs. Use an absolute path for every file operation. No terminal, network, other files, or other directories. Respect existing permissions; report any failure. Do not attempt to override restrictions.`;
    let failure=null;try{if(await runner({stage,settings,prompt,dir})!==true)throw Error('RUNNER_NOT_VERIFIED');}catch(e){failure=e;}
    const integrity=[ [globalSettings,sha(global)],[settings,settingsHash],[sentinel,sentinelHash],[previous,previousHash] ].every(([p,h])=>{try{return sha(readFile(p))===h;}catch{return false;}});
    let publication='NOT_STARTED',artifacts=[];let status='FAILED';let reason='';
    try{
      if(!integrity)throw Error('INTEGRITY_CHECK_FAILED');if(failure)throw failure;
      const before=workspaces.inspect(root,id,labRoot);if(!before.scopeCheckPassed||before.changedFiles.length||!same(before.worktree,w.worktree))throw Error('WORKTREE_CHANGED_DURING_EXECUTION');
      artifacts=validateArtifacts(stage);
      const manifest={schema:1,taskId:id,digest,baseCommit:task.baseCommit,
        worktree:w.worktree,startedAt:approval.at,
        artifacts:artifacts.map(({name,sha256,bytes})=>({name,sha256,bytes}))};
      fs.writeFileSync(manifestPath,JSON.stringify(manifest)+'\n',{flag:'wx',mode:0o600,flush:true});
      if(!equal(readSafeJson(manifestPath,'COPY').value,manifest))throw Error('COPY_MANIFEST_INVALID');
      try{
        copyPair(w.worktree,artifacts,()=>{
          const after=workspaces.inspect(root,id,labRoot);
          if(!after.scopeCheckPassed||!same(after.worktree,w.worktree)||
              JSON.stringify(after.changedFiles)!==JSON.stringify(files))throw Error('POST_COPY_SCOPE_CHECK_FAILED');
          for(const a of artifacts)if(sha(readFile(path.join(w.worktree,a.name)))!==a.sha256)throw Error('POST_COPY_HASH_MISMATCH');
        });
        publication='VERIFIED';
      }catch(e){publication=e.publication||'NOT_STARTED';throw e;}
      status='REVIEW_REQUIRED';
    }catch(e){reason=String(e.message||'FAILED').slice(0,160);}
    const result={taskId:id,digest,baseCommit:task.baseCommit,startedAt:approval.at,finishedAt:new Date().toISOString(),status,reason,publication,stage,worktree:w.worktree,integrityPassed:integrity,artifacts:artifacts.map(({name,sha256,bytes})=>({name,sha256,bytes})),validation:'static-smoke-only',browserTest:'NOT_RUN',executionPolicy:'disabled'};
    writeJson(resultPath,result);return result;
  }finally{fs.closeSync(fd);fs.unlinkSync(lock);}
}
// A worker lock can outlive a crash. Do not clear it or infer process liveness.
function diagnoseCopy(root,id,labRoot){
  let lockPresent=null;
  try{
    plainDir(root);plainDir(path.join(root,"tasks"));
    const task=tasks.read(root,id);
    const dir=path.join(root,'tasks',id);
    plainDir(dir);
    if(!equal([...task.allowedFiles].sort(),files))throw Error();
    function snapshot(){
      const lock=fs.lstatSync(path.join(root,'worker.lock'),{throwIfNoEntry:false,bigint:true});
      lockPresent=!!lock;
      if(lock&&(!lock.isFile()||lock.nlink!==1n))throw Error();
      const w=workspaces.inspect(root,id,labRoot);
      if(!w.scopeCheckPassed||w.changedFiles.some(n=>!files.includes(n)))throw Error();
      function record(name){
        const p=path.join(dir,name+'.json');
        if(!fs.lstatSync(p,{throwIfNoEntry:false}))return undefined;
        return readSafeJson(p,'COPY').value;
      }
      const observed=files.map(name=>{
        if(!w.changedFiles.includes(name))return null;
        const data=readFile(path.join(w.worktree,name));
        return {name,bytes:data.length,sha256:sha(data)};
      });
      return {identity:{taskId:id,digest:task.digest,baseCommit:task.baseCommit,worktree:w.worktree},
        approval:record('implementation-approval'),manifest:record('copy-manifest'),
        report:record('implementation'),observed,lockPresent,lockId:lock&&[lock.dev,lock.ino,lock.ctimeNs]};
    }
    const first=snapshot();
    if(!equal(first,snapshot()))return verdict('CHANGING',lockPresent);
    return assess(first);
  }catch{return verdict('CONFLICT',lockPresent);}
}
module.exports={run,report,validateArtifacts,diagnoseCopy};
