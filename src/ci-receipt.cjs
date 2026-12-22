'use strict';
// One local publisher per PR/head and action. No network or execution.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {decideCI} = require('./ci-decision.cjs');
const {readSafeJson} = require('./github-observation.cjs');
const scope = new Set(['src/github-observation.cjs','src/github-review-evidence.cjs',
    'src/github-approval-lab.cjs','src/github-dispatch-draft.cjs']);
const safety = Object.freeze({retryAuthorized:false,dispatchAuthorized:false,
    mergeAuthorized:false,production:'BLOCKED'});
const hash = value => crypto.createHash('sha256').update(value).digest('hex');
function fail(code) { throw Error('CI_RECEIPT_'+code); }

function prepare(pin, obs, history, latest, source, now) {
    const first = decideCI(pin,obs,history,now);
    const current = decideCI(pin,latest,history,now);
    if (!['REPAIR_REVIEW','RETRY_ELIGIBLE'].includes(first.decision)) fail('NOT_ELIGIBLE');
    if (current.decision !== first.decision || latest.observedAt < obs.observedAt ||
        now-latest.observedAt > 60000 || latest.conclusion !== obs.conclusion) fail('STALE');
    const review = current.decision === 'REPAIR_REVIEW';
    if (review ? !scope.has(source) : source !== '-') fail('SCOPE');
    const kind = review ? 'STATIC_REVIEW' : 'INFRA_RETRY';
    const key = hash([pin.repoId,pin.workflowId,pin.pr,pin.head,kind].join(':'));
    const ticket = {
        schema:1,key,kind,repo:pin.repo,repoId:pin.repoId,workflowId:pin.workflowId,
        pr:pin.pr,base:pin.base,head:pin.head,run:pin.run,attempt:pin.attempt,
        observedAt:latest.observedAt,...safety
    };
    if (!review) return {...ticket,nextAttempt:2};
    return {...ticket,request:{
        request_id:crypto.randomUUID(),project:'integra-agent-bridge',
        base_sha:pin.base,head_sha:pin.head,paths:[source],
        instructions:'Static review only. CI reported a test failure. Review the supplied diff for a possible cause and propose a minimal fix and regression test as text. If evidence is insufficient, say so. Do not execute code or change files.'
    }};
}

function syncDirectory(dir) {
    if (process.platform === 'win32') return;
    const fd = fs.openSync(dir,'r');
    try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

function reserve(dir, pin, obs, history, latest, source, now=Date.now()) {
    const ticket = prepare(pin,obs,history,latest,source,now);
    const file = path.join(dir,ticket.key+'.json');
    try {
        try { fs.mkdirSync(dir,{mode:0o700}); syncDirectory(path.dirname(dir)); }
        catch (e) { if (e.code !== 'EEXIST') throw e; }
        const st = fs.lstatSync(dir);
        if (!st.isDirectory() || path.relative(path.resolve(dir),fs.realpathSync(dir)) !== '' ||
            (process.platform !== 'win32' && (st.uid !== process.getuid() || (st.mode & 0o077)))) fail('DIRECTORY');
        // Publish a complete inode once. Never rename over a prior reservation.
        const tmp = path.join(dir,crypto.randomUUID()+'.tmp');
        const fd = fs.openSync(tmp,'wx',0o600);
        try {
            try { fs.writeFileSync(fd,JSON.stringify(ticket)+'\n'); fs.fsyncSync(fd); }
            finally { fs.closeSync(fd); }
            try { fs.linkSync(tmp,file); }
            catch (e) {
                if (e.code !== 'EEXIST') throw e;
                return {status:'ALREADY_RESERVED',key:ticket.key,...safety};
            }
        } finally { fs.unlinkSync(tmp); }
        syncDirectory(dir);
        return {status:'RESERVED',ticket,...safety};
    } catch { fail('STORE_UNAVAILABLE'); }
}

function fromFiles(dir, files, source) {
    const input=files.map(f=>readSafeJson(f,'CI').value);
    return reserve(dir,...input,source);
}
module.exports={reserve,fromFiles};
