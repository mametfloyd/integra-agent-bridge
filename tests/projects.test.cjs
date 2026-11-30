'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {execFileSync} = require('node:child_process');
const projects = require('../src/projects.cjs');
function fixture(t) {
    const base=fs.mkdtempSync(path.join(os.tmpdir(),'integra-project-'));
    t.after(()=>fs.rmSync(base,{recursive:true,force:true}));
    const root=path.join(base,'state');
    const repo=path.join(base,'sample repo');
    fs.mkdirSync(repo);
    execFileSync('git',['init','-q',repo],{stdio:'ignore'});
    return {base,root,repo};
}
test('empty registry lists no projects',t=>{const {root}=fixture(t);assert.deepEqual(projects.list(root),[]);});
test('register persists canonical root with execution disabled',t=>{const {root,repo}=fixture(t);const p=projects.register(root,'lab',repo);assert.equal(p.repositoryRoot,fs.realpathSync.native(repo));assert.equal(p.executionPolicy,'disabled');assert.deepEqual(projects.read(root,'lab'),p);assert.deepEqual(projects.list(root),[p]);});
test('inspect returns metadata for uncommitted repository',t=>{const {root,repo}=fixture(t);projects.register(root,'lab',repo);const p=projects.inspect(root,'lab');assert.equal(p.available,true);assert.equal(p.head,null);assert.equal(typeof p.branch,'string');});
test('rejects duplicate ID and repository without overwriting',t=>{const {root,repo}=fixture(t);const p=projects.register(root,'lab',repo);assert.throws(()=>projects.register(root,'lab',repo),/PROJECT_ID_ALREADY/);assert.throws(()=>projects.register(root,'other',repo),/REPOSITORY_ALREADY/);assert.deepEqual(projects.read(root,'lab'),p);});
test('rejects invalid identifiers and relative paths',t=>{const {root,repo}=fixture(t);assert.throws(()=>projects.register(root,'../bad',repo),/INVALID_PROJECT_ID/);assert.throws(()=>projects.register(root,'lab','relative'),/ABSOLUTE_LOCAL/);});
test('rejects non-Git directories and Git subdirectories',t=>{const {root,repo,base}=fixture(t);const sub=path.join(repo,'sub');fs.mkdirSync(sub);assert.throws(()=>projects.register(root,'lab',base),/NOT_A_GIT_WORKTREE/);assert.throws(()=>projects.register(root,'lab',sub),/REGISTER_GIT_ROOT/);});
test('missing project and unavailable repository fail closed',t=>{const {root,repo}=fixture(t);assert.throws(()=>projects.inspect(root,'missing'),/PROJECT_NOT_FOUND/);projects.register(root,'lab',repo);fs.rmSync(repo,{recursive:true,force:true});assert.throws(()=>projects.inspect(root,'lab'),/REPOSITORY_DIRECTORY_UNAVAILABLE/);});
test('registry lock refuses concurrent registration',t=>{const {root,repo}=fixture(t);fs.mkdirSync(path.join(root,'projects'),{recursive:true});fs.writeFileSync(path.join(root,'projects','registry.lock'),'existing');assert.throws(()=>projects.register(root,'lab',repo),/REGISTRY_LOCKED/);assert.deepEqual(projects.list(root),[]);});
