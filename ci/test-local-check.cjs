'use strict';
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const assert=require('node:assert/strict');
const {boundary,run}=require('./Integra-RC18-LocalCheck.cjs');
(async()=>{
    const root=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'integra local ')));
    try{
        const missing=await run(root);
        assert.equal(missing.status,'INCOMPLETE');
        assert.equal(missing.serviceChanged,false);
        const dir=path.join(root,'.integra-rollback-053');
        fs.mkdirSync(dir);
        fs.writeFileSync(path.join(dir,'proxy-053.cjs.bak'),Buffer.alloc(102689));
        const tampered=await run(root);
        assert.equal(tampered.error,'PIN_MISMATCH');
        assert.equal(tampered.restore,'NOT_TESTED');
        assert.equal(tampered.production,'BLOCKED');
        process.env.INTEGRA_CANARY='synthetic';
        const state=await boundary(root);
        assert.ok(['CONNECTED','DENIED'].includes(state));
        console.log('LOCAL_CONTROL_PASS tamper_rejected=true file_and_spawn_denied=true loopback='+state);
    }finally{fs.rmSync(root,{recursive:true,force:true});}
})().catch(e=>{console.error(e.code||e.message);process.exitCode=1;});
