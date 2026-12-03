'use strict';
// Phase 4D.1: historical live diagnostic retired; exact artifact verifier retained.
const fs = require('node:fs');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const log = (k, v = '') => console.log(`${new Date().toISOString()} ${k}${v === '' ? '' : ' ' + v}`);
const expected = 'module.exports = (a, b) => a + b;';
function verifyCode(file, workspace) {
  const dir=fs.lstatSync(workspace);
  assert(dir.isDirectory()&&!dir.isSymbolicLink(),'UNSAFE_WORKSPACE');
  assert.deepEqual(fs.readdirSync(workspace), ['add.cjs'], 'UNEXPECTED_WORKSPACE_CONTENTS');
  const st = fs.lstatSync(file);
  assert(st.isFile() && !st.isSymbolicLink() && st.size <= 128, 'UNSAFE_OUTPUT_FILE');
  const actual = fs.readFileSync(file, 'utf8');
  assert([expected, expected+'\n', expected+'\r\n'].includes(actual), 'GENERATED_CODE_NOT_EXACT: NOT_EXECUTED');
  log('FILE_CREATED_AND_VERIFIED');
  // Only the exact approved source can reach this step; not arbitrary generated code.
  const sandbox = {module:{exports:null}};
  vm.runInNewContext(actual, sandbox, {timeout:1000, codeGeneration:{strings:false,wasm:false}});
  for(const [a,b,out] of [[2,3,5],[-2,5,3],[0,0,0],[10,-10,0]]) assert.equal(sandbox.module.exports(a,b),out);
  log('UNIT_TESTS_PASS','4/4');
}
if(require.main===module){console.error('LIVE_EXECUTION_DISABLED');process.exitCode=1;}
module.exports={verifyCode};
