'use strict';
// Advisory only. Caller must authenticate the observation and supply current pins
// and complete retry history. No output authorizes an action.
const repo = 'mametfloyd/integra-agent-bridge';
const repoId = 1506872652;
const workflowId = 463692864;
const id = v => Number.isSafeInteger(v) && v > 0;
const sha = v => typeof v === 'string' && /^[0-9a-f]{40}$/.test(v) && !/^0+$/.test(v);
function shape(v, fields) {
    const keys = fields.split(' ');
    return !!v && typeof v === 'object' && !Array.isArray(v) &&
        Object.keys(v).length === keys.length &&
        keys.every(k => Object.prototype.propertyIsEnumerable.call(v, k));
}
function result(decision, reason, proposal = null) {
    return Object.freeze({decision, reason, proposal, retryAuthorized:false,
        dispatchAuthorized:false, mergeAuthorized:false, production:'BLOCKED'});
}
const block = reason => result('BLOCKED', reason);
const fields = 'repo repoId workflowId pr base head run attempt';
function valid(v) {
    return v.repo === repo && v.repoId === repoId && v.workflowId === workflowId &&
        id(v.pr) && id(v.run) && id(v.attempt) && sha(v.base) && sha(v.head) && v.base !== v.head;
}
function decideCI(pin, obs, history, now = Date.now()) {
    if (!shape(pin, fields) || !valid(pin)) return block('PIN_INVALID');
    if (!shape(obs, fields+' headRepoId event state baseRef observedAt status conclusion failureClass') ||
        !fields.split(' ').every(k => obs[k] === pin[k]) ||
        obs.headRepoId !== repoId || obs.event !== 'pull_request' ||
        obs.state !== 'open' || obs.baseRef !== 'main') return block('CONTEXT_MISMATCH');
    if (!id(now) || !id(obs.observedAt) || obs.observedAt > now ||
        now - obs.observedAt > 900000) return block('STALE');
    if (!Array.isArray(history) || history.length > 500) return block('HISTORY_INVALID');
    let exhausted = pin.attempt !== 1;
    for (const h of history) {
        if (!shape(h,fields+' observedAt retried') || !valid(h) ||
            !id(h.observedAt) || h.observedAt > now || typeof h.retried !== 'boolean')
            return block('HISTORY_INVALID');
        if (pin.pr !== h.pr) continue;
        if (h.observedAt > obs.observedAt || (h.run === pin.run &&
            (h.attempt > pin.attempt || h.base !== pin.base || h.head !== pin.head)))
            return block('SUPERSEDED');
        if (h.head === pin.head && (h.retried || h.attempt > 1)) exhausted = true;
    }
    const {status,conclusion,failureClass} = obs;
    if (['queued','waiting','pending','requested','in_progress'].includes(status))
        return conclusion === null && failureClass === null ?
            result('PENDING','RUN_IN_FLIGHT') : block('INCONSISTENT');
    if (status !== 'completed') return block('UNKNOWN_STATUS');
    if (conclusion === 'success' && failureClass === null) return result('SUCCESS','CHECKS_PASSED');
    if (conclusion === 'failure' && failureClass === 'test')
        return result('REPAIR_REVIEW','TEST_FAILURE',Object.freeze({pr:pin.pr,head:pin.head,run:pin.run}));
    if (['failure','timed_out'].includes(conclusion) && failureClass === 'infrastructure') {
        if (exhausted) return block('RETRY_EXHAUSTED');
        // The same PR/head consumes one budget across run IDs and base updates.
        return result('RETRY_ELIGIBLE','INFRASTRUCTURE_ONLY',Object.freeze({
            key:[repoId,workflowId,pin.pr,pin.head].join(':'), run:pin.run, nextAttempt:2
        }));
    }
    return block('NON_RETRYABLE');
}
module.exports = {decideCI};
