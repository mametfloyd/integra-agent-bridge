'use strict';
// Report the current PR test step, not final workflow approval. This adapter
// has no historical ledger and must never label failures as infrastructure.
const {decideCI} = require('../src/ci-decision.cjs');
const {readSafeJson} = require('../src/github-observation.cjs');
function summarize(e, env, now) {
    const pr = e.pull_request;
    if (!pr || env.GITHUB_WORKFLOW !== 'Bridge regression' ||
        env.GITHUB_JOB !== 'regression' || String(pr.number) !== env.CI_PR ||
        pr.base.repo.id !== e.repository.id || e.repository.private !== true ||
        pr.merged !== false) throw Error('INVALID_CONTEXT');
    const pin = {repo:env.GITHUB_REPOSITORY,repoId:Number(env.GITHUB_REPOSITORY_ID),
        workflowId:463692864,pr:Number(env.CI_PR),base:env.CI_BASE,head:env.CI_HEAD,
        run:Number(env.GITHUB_RUN_ID),attempt:Number(env.GITHUB_RUN_ATTEMPT)};
    const obs = {...pin,repo:e.repository.full_name,repoId:e.repository.id,
        pr:e.number,base:pr.base.sha,head:pr.head.sha,headRepoId:pr.head.repo.id,
        baseRef:pr.base.ref,state:pr.state,event:env.GITHUB_EVENT_NAME,observedAt:now,
        status:'completed',conclusion:env.CI_OUTCOME,
        failureClass:env.CI_OUTCOME === 'failure' && env.CI_FAILURE === 'test' ? 'test' : null};
    return decideCI(pin,obs,[],now);
}
if (require.main === module) {
    const env = process.env;
    const event = readSafeJson(env.GITHUB_EVENT_PATH,'CI_EVENT').value;
    const report = summarize(event,env,Date.now());
    console.log(JSON.stringify(report));
    if (report.decision !== 'SUCCESS') process.exitCode = 1;
}
module.exports = {summarize};
