'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { createHandoff, readJson, policy } = require('../src/supervised-handoff.cjs');

// Operator CLI: project and input must be explicitly chosen, outside any
// checkout. No auto-start, model or service registration.
async function main(args) {
    const [action, rawRoot, project, ...rest] = args;
    if (!rawRoot || !project) throw Error('USAGE: prepare|stage|collect|watch|status|cancel ROOT PROJECT INPUT_OR_REQUEST_ID [WORKTREE]');
    const root = path.resolve(rawRoot);
    const h = createHandoff(root,{authorizedProjects:[project]});
    let result;
    if (action === 'prepare' && rest.length === 1) {
        const file = path.resolve(rest[0]);
        result = h.prepare(readJson(path.dirname(file),path.basename(file)).value);
    } else if (action === 'stage' && rest.length === 2) result = h.stageResult(rest[0],rest[1]);
    else if (action === 'collect' && rest.length === 1) result = h.collect(rest[0]);
    else if (action === 'watch' && rest.length === 1) result = await h.watch(rest[0],{timeoutMs:15*60*1000});
    else if (action === 'status' && rest.length === 1) result = h.status(rest[0]);
    else if (action === 'cancel' && rest.length === 1) result = h.cancel(rest[0]);
    else throw Error('INVALID_ARGUMENTS');
    console.log(JSON.stringify(result));
    if (['REJECTED','EXPIRED','RECONCILE_REQUIRED'].includes(result.status)) process.exitCode=2;
}
if (require.main===module) main(process.argv.slice(2)).catch(e=>{
    const errorCode = /^[A-Z_]{3,80}$/.test(e.code || e.message || '') ? (e.code || e.message) : 'HANDOFF_FAILED';
    console.error(JSON.stringify({milestone:'RC25',status:'BLOCKED',errorCode,...policy}));
    process.exitCode=1;
});
