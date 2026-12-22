'use strict';
const path = require('node:path');
const {create,read,list} = require('./jobs.cjs');
const projects = require('./projects.cjs');
const github = require('./github-readonly.cjs');
const observations = require('./github-observation.cjs');
const githubEvidence = require('./github-review-evidence.cjs');
const approvalLab = require('./github-approval-lab.cjs');
const githubDispatch = require('./github-dispatch-draft.cjs');
const tasks = require('./tasks.cjs');
const workspaces = require('./workspaces.cjs');
const implementation = require('./implementation.cjs');
const reviews = require('./reviews.cjs');
const security = require('./security.cjs');
const workerProbe = require('./worker-probe.cjs');
const sshTransport = require('./ssh-transport.cjs');
const root = path.join(__dirname,'..','.local');
async function main() {
    const args = process.argv.slice(2);
    const [cmd,id,approval,...extra] = args;
    let result;
    if (cmd === 'security' && id === 'preflight' && args.length === 2) result = security.preflight({root});
    else if (cmd === 'security' && id === 'worker-probe' && args.length === 3 && approval === '--approve-local-probe') { result = workerProbe.probe({approved:true}); if(result.status!=='PROBE_PASS') process.exitCode=1; }
    else if (cmd === 'security' && id === 'ssh-probe' && args.length === 4 && args[3] === '--approve-ssh-probe') { result = sshTransport.probe({approved:true,fingerprint:approval}); if(result.status!=='TRANSPORT_PROBE_PASS') process.exitCode=1; }
    else if (cmd === 'security' && id === 'protocol-probe' && args.length === 4 && args[3] === '--approve-protocol-probe') { result = sshTransport.protocolProbe({approved:true,fingerprint:approval}); if(result.status!=='PROTOCOL_PROBE_PASS') process.exitCode=1; }
    else if (cmd === 'security' && id === 'lifecycle-probe' && args.length === 4 && args[3] === '--approve-lifecycle-probe') { result = sshTransport.lifecycleProbe({approved:true,fingerprint:approval}); if(result.status!=='LIFECYCLE_PROBE_PASS') process.exitCode=1; }
    else if (cmd === 'security') throw Error('Usage: bridge security preflight | worker-probe --approve-local-probe | ssh-probe SHA256:FINGERPRINT --approve-ssh-probe | protocol-probe SHA256:FINGERPRINT --approve-protocol-probe | lifecycle-probe SHA256:FINGERPRINT --approve-lifecycle-probe');
    else if (cmd === 'task') {
        const [, action, target, value] = args;
        if (action === 'list' && args.length === 2) result = tasks.list(root);
        else if (action === 'create' && args.length === 4) result = tasks.create(root,target,value);
        else if (action === 'status' && args.length === 3) result = tasks.read(root,target);
        else if (action === 'approve-plan' && args.length === 4) result = tasks.approve(root,target,value);
        else if (action === 'prepare' && args.length === 5 && args[4] === '--approve-lab-worktree') result = workspaces.prepare(root,target,value);
        else if (action === 'implement' && args.length === 5 && args[4] === '--approve-lab-implementation') throw Error('LIVE_EXECUTION_DISABLED');
        else if (action === 'diagnose-copy' && args.length === 3) {
            result = implementation.diagnoseCopy(root,target);
            if (result.action !== 'INDEPENDENT_REVIEW') process.exitCode=1;
        }
        else if (action === 'implementation' && args.length === 3) result = implementation.report(root,target);
        else if (action === 'review' && args.length === 3) result = reviews.inspect(root,target);
        else if (action === 'review-decide' && args.length === 6 && args[5] === '--approve-review-decision') result = reviews.decide(root,target,value,args[4],true);
        else if (action === 'workspace' && args.length === 3) { result = workspaces.inspect(root,target); if (!result.scopeCheckPassed) process.exitCode=1; }
        else throw Error('Usage: bridge task list | task create PROJECT_ID SPEC_JSON | task status TASK_ID | task approve-plan TASK_ID SHA256 | task prepare TASK_ID SHA256 --approve-lab-worktree | task workspace TASK_ID | task implement TASK_ID SHA256 --approve-lab-implementation | task diagnose-copy TASK_ID | task implementation TASK_ID | task review TASK_ID | task review-decide TASK_ID REVIEW_SHA256 REVIEW_JSON --approve-review-decision');
    } else if (cmd === 'github') {
        const [, action, projectId, base, head] = args;
        if (action === 'ci-brief' && args.length === 6) {
            const dir = path.join(require('node:os').homedir(),'.integra-ci-receipts-v1');
            result = require('./ci-receipt.cjs').brief(dir,projectId,base,head,args[5]);
            if (result.action !== 'BRIEF') process.exitCode = 1;
        }
        else if (['ci-collect','ci-recover'].includes(action) && args.length === 6) {
            const dir = path.join(require('node:os').homedir(),'.integra-ci-receipts-v1');
            const receipts = require('./ci-receipt.cjs');
            const run = action === 'ci-collect' ? receipts.collect : receipts.recover;
            result = await run(dir,projectId,base,head,args[5]);
            if (result.action !== 'VERIFIED') process.exitCode = 1;
        }
        else if (['ci-bind','ci-record'].includes(action) && args.length === 4) {
            const dir = path.join(require('node:os').homedir(),'.integra-ci-receipts-v1');
            result = require('./ci-receipt.cjs').recordFile(dir,projectId,action,base);
        }
        else if (action === 'ci-reserve' && args.length === 7) {
            const dir = path.join(require('node:os').homedir(),'.integra-ci-receipts-v1');
            result = require('./ci-receipt.cjs').fromFiles(dir,args.slice(2,6),args[6]);
            if (result.status !== 'RESERVED') process.exitCode = 1;
        }
        else if (action === 'ci-decision' && args.length === 5) {
            const input = args.slice(2).map(file => observations.readSafeJson(file,'CI').value);
            result = require('./ci-decision.cjs').decideCI(...input);
            if (result.decision !== 'SUCCESS') process.exitCode = 1;
        }
        else if (action === 'inspect' && args.length === 3) result = github.inspect(root,projectId);
        else if (action === 'review-plan' && args.length === 5) result = github.plan(root,projectId,base,head);
        else if (action === 'reconcile' && args.length === 4) result = observations.reconcileFile(root,projectId,base);
        else if (action === 'review-evidence' && args.length === 5) result = githubEvidence.snapshot(root,projectId,base,head);
        else if (action === 'review-check' && args.length === 6) result = githubEvidence.check(root,projectId,base,head,args[5]);
        else if (action === 'dispatch-draft' && args.length === 7) result = githubDispatch.draft(root,projectId,base,head,args[5],args[6]);
        else if (action === 'approval-lab-init' && args.length === 5 && args[4] === '--approve-synthetic-lab') result = approvalLab.init(root,projectId,base);
        else if (action === 'approval-lab-consume' && args.length === 11 && args[10] === '--approve-synthetic-lab') result = approvalLab.consume(root,projectId,base,head,args[5],args[6],args[7],args[8],args[9]);
        else throw Error('Usage: bridge github ci-brief KEY BASE_SHA HEAD_SHA RESULT_JSON | github ci-collect KEY BASE_SHA HEAD_SHA SNAPSHOT_JSON | github ci-recover KEY BASE_SHA HEAD_SHA JOB_JSON_OR_DASH | github ci-bind KEY ACK_JSON | github ci-record KEY RESULT_JSON | github ci-reserve PIN_JSON OBSERVATION_JSON HISTORY_JSON LATEST_JSON SOURCE_OR_DASH | github ci-decision PIN_JSON OBSERVATION_JSON HISTORY_JSON | github inspect PROJECT_ID | github review-plan PROJECT_ID BASE_SHA HEAD_SHA | github reconcile PROJECT_ID OBSERVATION_JSON | github review-evidence PROJECT_ID OBSERVATION_JSON CRITERIA_JSON | github review-check PROJECT_ID OBSERVATION_JSON CRITERIA_JSON REVIEW_JSON | github dispatch-draft PROJECT_ID OBSERVATION_JSON CRITERIA_JSON REVIEW_JSON PROPOSAL_JSON | github approval-lab-init PIN PUBLIC_KEY_JSON --approve-synthetic-lab | github approval-lab-consume PROJECT_ID OBSERVATION_JSON CRITERIA_JSON REVIEW_JSON PROPOSAL_JSON APPROVAL_JSON PUBLIC_KEY_JSON PIN --approve-synthetic-lab');
    } else if (cmd === 'project') {
        const [, action, projectId, repository] = args;
        if (action === 'list' && args.length === 2) result = projects.list(root);
        else if (action === 'register' && args.length === 4) result = projects.register(root,projectId,repository);
        else if (action === 'inspect' && args.length === 3) result = projects.inspect(root,projectId);
        else throw Error('Usage: bridge project list | project register PROJECT_ID ABSOLUTE_GIT_ROOT | project inspect PROJECT_ID');
    } else if (cmd==='create'&&!id) result=create(root);
    else if (cmd==='list'&&!id) result=list(root).map(({events,...meta})=>meta);
    else if (cmd==='status'&&id&&!approval) result=read(root,id);
    else if (cmd==='run'&&id&&approval==='--approve-dummy-write'&&!extra.length) {
        throw Error('LIVE_EXECUTION_DISABLED');
    } else throw Error('Usage: npm run bridge -- create | list | status JOB_ID | run JOB_ID --approve-dummy-write | project list/register/inspect | task list/create/status/approve-plan/prepare/workspace');
    console.log(JSON.stringify(result,null,2));
}
main().catch(e=>{console.error(e.message);process.exitCode=1;});
