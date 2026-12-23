'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { setTimeout: sleep } = require('node:timers/promises');
const { assertSafeRootDir } = require('../src/service-recovery.cjs');
const { assertStorageOutsideForbiddenRoots } = require('../src/multifile-artifacts.cjs');
const { createHandoff, readJson, policy } = require('../src/supervised-handoff.cjs');
const { createInput, instructions } = require('./Integra-RC25-Operator.cjs');

function checkTree(root, tree) {
    if (!path.isAbsolute(tree)) throw Error('ABSOLUTE_WORKTREE_REQUIRED');
    const dir = assertSafeRootDir(path.resolve(tree));
    assertStorageOutsideForbiddenRoots(root, [dir]);
    assertStorageOutsideForbiddenRoots(dir, [root]);
    return dir;
}

const marker = receipt => 'integra-done-' + receipt.packetDigest + '.json';

async function monitor(h, id, tree, pause = sleep) {
    const until = performance.now() + 900000;
    // Recover a staged result first, including a previously verified draft.
    const receipt = h.collect(id);
    if (receipt.status !== 'AWAITING_RESULT') return receipt;
    const name = marker(receipt);
    while (performance.now() < until) {
        let ready = false;
        try {
            const { value } = readJson(tree, name, 256);
            if (!value || typeof value !== 'object' || Array.isArray(value) ||
                Object.keys(value).length) throw Error('INVALID_COMPLETION_MARKER');
            ready = true;
        } catch (e) {
            if (e.code !== 'MISSING_FILE') throw e;
        }
        if (ready) {
            h.stageResult(id, tree);
            return h.collect(id);
        }
        await pause(1500);
        const state = h.status(id);
        if (state.status !== 'AWAITING_RESULT') return state;
    }
    throw Error('WATCH_TIMEOUT');
}

async function main([mode, raw, project, tree, arg, ...extra]) {
    if (!['start','resume'].includes(mode) || !arg || extra.length)
        throw Error('USAGE_RC26');
    const root = assertSafeRootDir(path.resolve(raw));
    const dir = checkTree(root, tree);
    const h = createHandoff(root, { authorizedProjects: [project] });
    let id = arg;
    if (mode === 'start') {
        const file = path.resolve(arg);
        const template = readJson(path.dirname(file), path.basename(file)).value;
        if (template.project !== project) throw Error('UNAUTHORIZED_PROJECT');
        const input = createInput(template);
        id = input.spec.requestId;
        const receipt = h.prepare(input);
        console.log(JSON.stringify(receipt));
        console.log('COPY TO ANTIGRAVITY:\n' + instructions(root, input)
            .replace('a NEW WORKTREE', () => 'the prepared worktree ' + dir)
            .replace('Return the absolute worktree path when finished.', '') +
            '\nOnly after saving all approved edits, write one additional control file ' +
            marker(receipt) + ' in that worktree root containing exactly {}. Stop editing.');
    }
    const result = await monitor(h, id, dir);
    console.log(JSON.stringify(result));
    if (result.status === 'AUDIT_REQUIRED') console.log(path.join(root,'drafts',id));
    else process.exitCode = 2;
}
if (require.main === module) main(process.argv.slice(2)).catch(e => {
    const code = e.code || e.message;
    console.error(JSON.stringify({milestone:'RC26', status:'BLOCKED',
        errorCode:/^[A-Z_]{3,80}$/.test(code) ? code : 'WATCH_FAILED', ...policy}));
    process.exitCode = 1;
});
module.exports = { monitor, marker, checkTree };
