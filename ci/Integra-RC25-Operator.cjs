'use strict';
// Standalone supervised operator flow. The operator selects the worktree,
// reads the task prompt and decides when collection may start.
const fs = require('node:fs');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const readline = require('node:readline/promises');
const { createHandoff, readJson, policy } = require('../src/supervised-handoff.cjs');
const { SAFETY_POLICY_DEFAULTS } = require('../src/multifile-delegation.cjs');

function createInput(template, now = Date.now(), requestId = randomUUID()) {
    const expected = ['acceptanceCriteria','approvedOutputPaths','baseCommit','objective','project','sources'];
    if (!template || Object.keys(template).sort().join('|') !== expected.join('|')) throw Error('INVALID_TEMPLATE');
    return {spec:{schemaVersion:1,requestId,project:template.project,baseCommit:template.baseCommit,
        approvedSourcePaths:Object.keys(template.sources).sort(),approvedOutputPaths:template.approvedOutputPaths,
        objective:template.objective,acceptanceCriteria:template.acceptanceCriteria,
        limits:{maxFiles:10,maxFileBytes:256*1024,maxTotalBytes:1024*1024,maxAttempts:1,maxDurationMs:900000},
        deadline:new Date(now+900000).toISOString(),safetyPolicy:{...SAFETY_POLICY_DEFAULTS}},
        sources:template.sources};
}
function instructions(root, input) {
    return [
        'Use Antigravity Desktop in a NEW WORKTREE from commit '+input.spec.baseCommit+'.',
        'Check the worktree HEAD before editing and leave the main checkout untouched.',
        'Read the task packet at '+path.join(root,'tasks',input.spec.requestId,'packet.json')+'.',
        'Use only the approved source snapshots and output paths. Implement the requested proposal in that worktree.',
        'Do not execute new code, install packages, modify credentials/preferences/services or deploy.',
        'No push or merge. Return the absolute worktree path when finished.',
        'Deadline: '+input.spec.deadline
    ].join('\n');
}
async function main(args) {
    if (args.length!==3) throw Error('USAGE: ROOT PROJECT TEMPLATE');
    const [rawRoot,project,rawTemplate]=args;
    const root=path.resolve(rawRoot), file=path.resolve(rawTemplate);
    const template=readJson(path.dirname(file),path.basename(file)).value;
    if (template.project!==project) throw Error('UNAUTHORIZED_PROJECT');
    if (!fs.existsSync(root)) fs.mkdirSync(root,{mode:0o700});
    const h=createHandoff(root,{authorizedProjects:[project]});
    const input=createInput(template), p=h.prepare(input);
    console.log(JSON.stringify(p));
    console.log('\nCOPY TO ANTIGRAVITY:\n'+instructions(root,input)+'\n');
    const rl=readline.createInterface({input:process.stdin,output:process.stdout});
    try {
        const raw=(await rl.question('After Antigravity finishes, enter its absolute NEW worktree path (blank to cancel): ')).trim();
        if (!raw) { console.log(JSON.stringify(h.cancel(input.spec.requestId))); return; }
        // Explorer may copy a path surrounded by quotes.
        const worktree=raw.replace(/^"([^"]+)"$/,'$1');
        if (!path.isAbsolute(worktree)) throw Error('ABSOLUTE_WORKTREE_REQUIRED');
        console.log(JSON.stringify(h.stageResult(input.spec.requestId,worktree)));
        const result=h.collect(input.spec.requestId);
        console.log(JSON.stringify(result));
        if (result.status==='AUDIT_REQUIRED') console.log('Review folder: '+path.join(root,'drafts',input.spec.requestId));
        else process.exitCode=2;
    } finally {rl.close();}
}
if (require.main===module) main(process.argv.slice(2)).catch(e=>{
    const v=e.code || e.message || '';
    console.error(JSON.stringify({milestone:'RC25',status:'BLOCKED',errorCode:/^[A-Z_]{3,80}$/.test(v)?v:'OPERATOR_FAILED',...policy}));
    process.exitCode=1;
});
module.exports={createInput,instructions};
