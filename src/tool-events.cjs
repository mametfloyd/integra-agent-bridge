'use strict';
const path = require('node:path');
const writes = new Set(['write_file','write_to_file','edit_file']);
const reads = new Set(['read_file','view_file']);
const lists = new Set(['list_directory','list_dir']);
const pathKeys = new Set(['path','filepath','targetfile','targetpath','absolutepath','filename','file','directory','directorypath','targetdirectory','targetdir','dir','dirpath']);
function equal(a,b){
  const norm = p => {const n=path.normalize(p);return process.platform==='win32'?n.toLowerCase():n;};
  return norm(a)===norm(b);
}
function tracker(stage,files){
  const steps=new Map(),done=new Set();
  let failure=null;
  const reject=reason=>{failure ||= reason;return failure;};
  function ingest(s){
    if(failure)return failure;
    const name=s.tool_name||s.tool_info?.name;
    if(!writes.has(name)&&!reads.has(name)&&!lists.has(name))return reject('UNEXPECTED_TOOL');
    if(s.tool_info?.name&&s.tool_info.name!==name)return reject('TOOL_NAME_MISMATCH');
    if(!Number.isInteger(s.step_index)||s.step_index<0)return reject('INVALID_TOOL_STEP');
    if(s.state==='ERROR')return reject('TOOL_REPORTED_ERROR');
    if(!['ACTIVE','DONE'].includes(s.state))return reject('UNEXPECTED_TOOL_STATE');
    const p=s.tool_info?.parameters;
    const keys=p&&typeof p==='object'&&!Array.isArray(p)?Object.keys(p).filter(k=>pathKeys.has(k.replace(/[^a-z0-9]/gi,'').toLowerCase())):[];
    const prior=steps.get(s.step_index);
    let target;
    if(keys.length){
      const values=keys.map(k=>p[k]);
      const allowed=lists.has(name)?[stage]:files.map(f=>path.join(stage,f));
      if(values.some(v=>typeof v!=='string'||!path.isAbsolute(v)||v.split(/[\\/]/).some(x=>x==='..'||x==='.')||v.includes('\0')))return reject('INVALID_TOOL_TARGET');
      target=allowed.find(t=>values.every(v=>equal(t,v)));
      if(!target)return reject('TOOL_TARGET_OUT_OF_SCOPE');
    }else if(s.state==='DONE'&&prior&&(!p||Object.keys(p).length===0))target=prior.target;
    else return reject('TOOL_TARGET_UNRECOGNIZED');
    if(prior&&(prior.name!==name||!equal(prior.target,target)||prior.state==='DONE'))return reject('TOOL_STEP_MISMATCH');
    if(s.state==='DONE'&&!prior)return reject('TOOL_COMPLETION_WITHOUT_START');
    steps.set(s.step_index,{name,target,state:s.state});
    if(s.state==='DONE'&&writes.has(name))done.add(path.basename(target));
    return null;
  }
  return {ingest,complete:()=>!failure&&done.size===files.length&&[...steps.values()].every(s=>s.state==='DONE'),reason:()=>failure};
}
module.exports={tracker};
