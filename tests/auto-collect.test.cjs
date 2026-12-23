'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const {createHandoff} = require('../src/supervised-handoff.cjs');
const {createInput} = require('../ci/Integra-RC25-Operator.cjs');
const {monitor, marker, checkTree} = require('../ci/Integra-RC26-Auto.cjs');

function setup(t) {
    const top = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'auto-')));
    t.after(()=>fs.rmSync(top,{recursive:true,force:true}));
    const root = path.join(top,'state'), tree = path.join(top,'work');
    fs.mkdirSync(root);
    fs.mkdirSync(path.join(tree,'src'),{recursive:true});
    checkTree(root,tree);
    const project = 'integra-agent-bridge';
    let now = Date.now();
    const h = createHandoff(root,{authorizedProjects:[project],now:()=>now});
    const p = h.prepare(createInput({project,baseCommit:'a'.repeat(40),
        sources:{'src/a.cjs':'module.exports = 1;\n'},approvedOutputPaths:['src/a.cjs'],
        objective:'Update fixture number',acceptanceCriteria:['Change to two']},now));
    fs.writeFileSync(path.join(tree,'src/a.cjs'),'module.exports = 2;\n');
    return {root,tree,h,id:p.requestId,file:path.join(tree,marker(p)),expire:()=>now+=900001};
}
test('stale signal ignored, delayed completion and recovery return same draft',async t=>{
    const {tree,h,id,file,root} = setup(t);
    fs.writeFileSync(path.join(tree,'integra-done-old.json'),'{}');
    const r = await monitor(h,id,tree,()=>fs.writeFileSync(file,'{}',{flag:'wx'}));
    assert.equal(r.status,'AUDIT_REQUIRED');
    assert.doesNotMatch(fs.readFileSync(path.join(root,'drafts',id,'draft.patch'),'utf8'),/integra-done/);
    fs.unlinkSync(file);
    assert.deepEqual(await monitor(h,id,tree),r);
});
test('resumes staged result without marker',async t=>{
    const {tree,h,id} = setup(t);
    h.stageResult(id,tree);
    assert.equal((await monitor(h,id,tree)).status,'AUDIT_REQUIRED');
});
for (const bad of ['{','[]','{"path":"other"}',' '.repeat(300)+'{}']) {
    test('reject invalid signal length '+bad.length,async t=>{
        const {tree,h,id,file} = setup(t);
        fs.writeFileSync(file,bad);
        await assert.rejects(monitor(h,id,tree));
        assert.equal(h.status(id).status,'AWAITING_RESULT');
    });
}
test('cancel and deadline stop collection',async t=>{
    for (const cancel of [true,false]) {
        const {tree,h,id,expire} = setup(t);
        const r = await monitor(h,id,tree,()=>cancel?h.cancel(id):expire());
        assert.equal(r.status,cancel?'CANCELLED':'EXPIRED');
    }
});
test('reject overlap, relative paths and linked marker',async t=>{
    const {tree,h,id,file,root} = setup(t);
    assert.throws(()=>checkTree(root,root));
    assert.throws(()=>checkTree(root,'relative'));
    fs.writeFileSync(file,'{}');
    fs.linkSync(file,file+'.link');
    await assert.rejects(monitor(h,id,tree));
});
test('command prints a usable prompt and collects without stdin', {timeout:10000}, async t=>{
    const {tree,root} = setup(t);
    const project = 'integra-agent-bridge';
    const template = path.join(root,'template.json');
    fs.writeFileSync(template,JSON.stringify({project,baseCommit:'b'.repeat(40),
        sources:{'src/a.cjs':'module.exports = 1;\n'},approvedOutputPaths:['src/a.cjs'],
        objective:'Update fixture number',acceptanceCriteria:['Change to two']}));
    const child = require('node:child_process').spawn(process.execPath,
        [require.resolve('../ci/Integra-RC26-Auto.cjs'),'start',root,project,tree,template],
        {stdio:['ignore','pipe','pipe']});
    t.after(()=>child.kill());
    let out='',err='',sent=false;
    child.stderr.on('data',b=>err+=b);
    child.stdout.on('data',b=>{
        out+=b;
        const m=out.match(/integra-done-[a-f0-9]{64}\.json/);
        if (m && !sent) {
            sent=true;
            fs.writeFileSync(path.join(tree,m[0]),'{}');
        }
    });
    const [code]=await require('node:events').once(child,'close');
    assert.equal(code,0,err);
    assert.ok(out.includes(tree));
    assert.match(out,/AUDIT_REQUIRED/);
});
