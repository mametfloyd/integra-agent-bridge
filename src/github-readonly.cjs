'use strict';
// Local metadata only. No GitHub credentials, HTTP client, fetch, push or dispatch.
const fs = require('node:fs');
const path = require('node:path');
const {spawnSync} = require('node:child_process');
const projects = require('./projects.cjs');
const REPOSITORY = 'mametfloyd/lala-integra';
const SHA = /^[a-f0-9]{40}$/;
function originIdentity(value) {
    if (typeof value !== 'string' || !/^(?:https:\/\/github\.com\/|git@github\.com:|ssh:\/\/git@github\.com\/)mametfloyd\/lala-integra(?:\.git)?$/i.test(value)) throw Error('GITHUB_ORIGIN_NOT_ALLOWED');
    return REPOSITORY;
}
function git(repo,args) {
    const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>!/^GIT_/i.test(k)));
    Object.assign(env,{GIT_TERMINAL_PROMPT:'0',GIT_NO_LAZY_FETCH:'1',GIT_NO_REPLACE_OBJECTS:'1',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:process.platform==='win32'?'NUL':'/dev/null',GIT_ALLOW_PROTOCOL:''});
    const r=spawnSync('git',['--no-optional-locks','--no-replace-objects','-c','protocol.allow=never','-c','core.fsmonitor=false','-C',repo,...args],{env,timeout:10000,maxBuffer:256*1024,windowsHide:true,stdio:['ignore','pipe','pipe']});
    if(r.error||r.status!==0||r.signal)throw Error('GITHUB_LOCAL_GIT_CHECK_FAILED');
    return r.stdout;
}
function samePath(a,b){return process.platform==='win32'?a.toLowerCase()===b.toLowerCase():a===b;}
function exactSha(v){if(typeof v!=='string'||!SHA.test(v))throw Error('FULL_COMMIT_SHA_REQUIRED');return v;}
function commit(repo,sha){exactSha(sha);if(git(repo,['cat-file','-t',sha]).toString().trim()!=='commit')throw Error('COMMIT_OBJECT_REQUIRED');return sha;}
function context(root,id){
    const record=projects.read(root,id);
    const repo=fs.realpathSync.native(record.repositoryRoot);
    if(!samePath(repo,record.repositoryRoot)||!fs.statSync(repo).isDirectory())throw Error('REPOSITORY_PATH_CHANGED');
    const top=fs.realpathSync.native(git(repo,['rev-parse','--show-toplevel']).toString().trim());
    if(!samePath(top,repo))throw Error('REPOSITORY_PATH_CHANGED');
    const urls=git(repo,['config','--local','--no-includes','-z','--get-all','remote.origin.url']).toString().split('\0');
    if(urls.length!==2||urls[1]!=='')throw Error('GITHUB_ORIGIN_NOT_UNIQUE');
    originIdentity(urls[0]);
    return {repo,id};
}
function metadata(id){return {schemaVersion:1,projectId:id,repository:REPOSITORY,source:'local-config-only',remoteVerified:false,networkUsed:false,executionPolicy:'disabled',productionGate:'BLOCKED'};}
function inspect(root,id){const {repo}=context(root,id);const head=commit(repo,git(repo,['rev-parse','--verify','HEAD']).toString().trim());return {...metadata(id),head};}
function plan(root,id,base,head){
    exactSha(base);exactSha(head);if(base===head)throw Error('DISTINCT_COMMITS_REQUIRED');
    return localPlan(context(root,id),base,head);
}
function localPlan({repo,id},base,head){
    if(base===head)throw Error('DISTINCT_COMMITS_REQUIRED');
    commit(repo,base);commit(repo,head);
    git(repo,['merge-base','--is-ancestor',base,head]);
    const raw=git(repo,['diff','--name-only','-z','--no-ext-diff','--no-textconv','--no-renames','--ignore-submodules=none',base,head,'--']);
    const decoded=new TextDecoder('utf-8',{fatal:true}).decode(raw);
    const paths=decoded===''?[]:decoded.slice(0,-1).split('\0');
    if((raw.length&&raw[raw.length-1]!==0)||paths.length>100||paths.some(p=>!p||p.length>512||/[\x00-\x1f\x7f]/.test(p)))throw Error('REVIEW_PATH_SET_UNSUPPORTED');
    return {...metadata(id),baseSha:base,headSha:head,changedPaths:paths,reviewOnly:true,dispatchAuthorized:false};
}
// Check the actual local common ancestor, not the PR base tip. No fetch or ref updates.
function comparison(root,id,base,head,mergeBase){
    exactSha(base);exactSha(head);exactSha(mergeBase);
    const {repo}=context(root,id);
    commit(repo,base);commit(repo,head);commit(repo,mergeBase);
    const bases=git(repo,['merge-base','--all',base,head]).toString().trim().split('\n');
    if(bases.length!==1||bases[0].trim()!==mergeBase)throw Error('GITHUB_MERGE_BASE_MISMATCH');
    const counts=git(repo,['rev-list','--left-right','--count',`${base}...${head}`]).toString().trim().split(/\s+/).map(Number);
    if(counts.length!==2||counts.some(n=>!Number.isSafeInteger(n)||n<0))throw Error('GITHUB_COMPARE_COUNT_INVALID');
    return {...localPlan({repo,id},mergeBase,head),behindBy:counts[0],aheadBy:counts[1]};
}
module.exports={inspect,plan,comparison,originIdentity};
