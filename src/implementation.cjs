'use strict';
const fs=require('node:fs');
const path=require('node:path');
const os=require('node:os');
const {createHash}=require('node:crypto');
const {spawn}=require('node:child_process');
const readline=require('node:readline');
const tasks=require('./tasks.cjs');
const workspaces=require('./workspaces.cjs');
const {tracker}=require('./tool-events.cjs');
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
function readFile(p,max=262144){const s=fs.lstatSync(p);if(!s.isFile()||s.isSymbolicLink()||s.nlink!==1||s.size>max||!same(fs.realpathSync.native(p),p))throw Error('UNSAFE_FILE');return fs.readFileSync(p);}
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
function filteredEnv(){const env={...process.env};for(const k of Object.keys(env))if(/TOKEN|SECRET|PASSWORD|API_?KEY|CREDENTIAL|PRIVATE_?KEY|AUTHORIZATION/i.test(k)||/^(NODE_OPTIONS|NODE_PATH|GOOGLE_CLOUD_PROJECT|GOOGLE_CLOUD_LOCATION|GCLOUD_PROJECT)$/i.test(k))delete env[k];return env;}
async function liveRunner({stage,settings,prompt,dir}){
  if(process.platform!=='win32')throw Error('WINDOWS_REQUIRED');
  const child=spawn('agy.exe',['--sandbox','--mode','accept-edits','--settings',settings,'--disable-slash-commands','--print-timeout','120s','--output-format','stream-json','--print',prompt],{cwd:stage,env:filteredEnv(),shell:false,windowsHide:true,stdio:['ignore','pipe','pipe']});
  let raw='',stderr='',invalid=false,init=false,final=null,expired=false,error=false;
  const tools=tracker(stage,files);
  const lines=readline.createInterface({input:child.stdout,crlfDelay:Infinity});
  child.on('error',()=>{error=true;});
  child.stderr.on('data',b=>{stderr+=(b.toString()).slice(0,Math.max(0,65536-stderr.length));});
  lines.on('line',line=>{
    if(!line.trim())return;
    if(raw.length+line.length>1048576){invalid=true;child.kill();return;}
    raw+=line+'\n';let m;try{m=JSON.parse(line);}catch{invalid=true;return;}
    if(m.event==='init'){init=typeof m.init?.cwd==='string'&&same(m.init.cwd,stage)&&m.init?.permission_mode==='request-review';if(!init)child.kill();console.log('INIT_PROFILE_AND_CWD_MATCH',init);}
    if(m.event==='step_update'&&m.step_update?.step_type==='tool'){
      const s=m.step_update,name=s.tool_name||s.tool_info?.name;
      const rejected=tools.ingest(s);
      console.log('TOOL_EVENT',JSON.stringify({name:String(name).replace(/[^a-z0-9_-]/gi,'').slice(0,60),step:Number.isInteger(s.step_index)?s.step_index:null,state:String(s.state).replace(/[^a-z0-9_-]/gi,'').slice(0,30),targetVerified:!rejected}));
      if(rejected){console.log('TOOL_REJECTED',rejected);child.kill();}
    }
    if(m.event==='result')final=m.result;
  });
  const timer=setTimeout(()=>{expired=true;child.kill();},150000);
  const [code,signal]=await new Promise(resolve=>child.once('close',(...args)=>resolve(args)));
  clearTimeout(timer);lines.close();
  fs.writeFileSync(path.join(dir,'implementation-events.ndjson'),raw,{flag:'wx',mode:0o600});
  if(stderr)fs.writeFileSync(path.join(dir,'implementation-stderr.log'),stderr,{flag:'wx',mode:0o600});
  if(tools.reason())throw Error(tools.reason());
  if(expired)throw Error('AGENT_TIMEOUT');
  if(error||signal||code!==0||invalid||!init||!final||!['SUCCESS','OK'].includes(final.status)||final.finished_reason||final.error)throw Error('AGENT_EXECUTION_NOT_VERIFIED');
  if(!tools.complete())throw Error('TOOL_COMPLETION_NOT_VERIFIED');
  return true;
}
function report(root,id){tasks.read(root,id);const p=path.join(root,'tasks',id,'implementation.json');return JSON.parse(readFile(p).toString('utf8'));}
async function run(root,id,digest,approved,{labRoot=path.join(os.homedir(),'IntegraSecurityLab','registry-test-project'),runner=liveRunner,globalSettings=path.join(os.homedir(),'.gemini','antigravity-cli','settings.json')}={}){
  if(approved!==true)throw Error('EXPLICIT_LAB_IMPLEMENTATION_APPROVAL_REQUIRED');
  const task=tasks.read(root,id);
  if(task.digest!==digest)throw Error('TASK_DIGEST_MISMATCH');
  if(task.projectId!=='lab'||task.status!=='PLAN_APPROVED'||JSON.stringify([...task.allowedFiles].sort())!==JSON.stringify(files))throw Error('PHASE3C_STATIC_LAB_ONLY');
  const w=workspaces.inspect(root,id,labRoot);
  if(!w.scopeCheckPassed||w.changedFiles.length)throw Error('EMPTY_PREPARED_WORKTREE_REQUIRED');
  const dir=path.join(root,'tasks',id),lab=path.dirname(labRoot);plainDir(dir);plainDir(lab);
  const resultPath=path.join(dir,'implementation.json'),lock=path.join(root,'worker.lock');
  const fd=fs.openSync(lock,'wx');
  try{
    if(fs.existsSync(resultPath)||fs.existsSync(path.join(dir,'implementation-approval.json')))throw Error('IMPLEMENTATION_ALREADY_ATTEMPTED');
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
    let artifacts=[];let status='FAILED';let reason='';
    try{
      if(!integrity)throw Error('INTEGRITY_CHECK_FAILED');if(failure)throw failure;
      const before=workspaces.inspect(root,id,labRoot);if(!before.scopeCheckPassed||before.changedFiles.length||!same(before.worktree,w.worktree))throw Error('WORKTREE_CHANGED_DURING_EXECUTION');
      artifacts=validateArtifacts(stage);
      for(const a of artifacts)fs.writeFileSync(path.join(w.worktree,a.name),a.content,{flag:'wx'});
      const after=workspaces.inspect(root,id,labRoot);
      if(!after.scopeCheckPassed||JSON.stringify(after.changedFiles)!==JSON.stringify(files))throw Error('POST_COPY_SCOPE_CHECK_FAILED');
      for(const a of artifacts)if(sha(readFile(path.join(w.worktree,a.name)))!==a.sha256)throw Error('POST_COPY_HASH_MISMATCH');
      status='REVIEW_REQUIRED';
    }catch(e){reason=String(e.message||'FAILED').slice(0,160);}
    const result={taskId:id,digest,baseCommit:task.baseCommit,startedAt:approval.at,finishedAt:new Date().toISOString(),status,reason,stage,worktree:w.worktree,integrityPassed:integrity,artifacts:artifacts.map(({name,sha256,bytes})=>({name,sha256,bytes})),validation:'static-smoke-only',browserTest:'NOT_RUN',executionPolicy:'disabled'};
    writeJson(resultPath,result);return result;
  }finally{fs.closeSync(fd);fs.unlinkSync(lock);}
}
module.exports={run,report,validateArtifacts};
