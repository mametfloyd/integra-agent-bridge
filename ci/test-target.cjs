'use strict';
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const assert=require('node:assert/strict');
const {processes,backup}=require('./Integra-RC18-Target.cjs');

async function test(){
    const dir=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'integra test ')));
    let worker;
    try{
        assert.throws(()=>backup(dir,Buffer.from('wrong')));
        assert.deepEqual(fs.readdirSync(dir),[]);
        assert.equal(processes(dir).identity,'NOT_CONFIRMED');
        console.log('ABSENT_CONFIRMED');
        const proxy=path.join(dir,'integra-phasea-053.cjs');
        fs.writeFileSync(proxy,`
            const child=require('node:child_process').spawn(process.execPath,
                [require('node:path').join(__dirname,'server.mjs')],{stdio:['pipe','inherit','inherit']});
            process.stdin.resume();
            process.stdin.once('end',()=>child.stdin.end());
        `);
        fs.writeFileSync(path.join(dir,'server.mjs'),"process.stdin.resume();console.log('READY');");
        worker=spawn(process.execPath,[proxy],{stdio:['pipe','pipe','inherit']});
        const [data]=await once(worker.stdout,'data');
        assert.equal(data.toString().trim(),'READY');
        assert.equal(processes(dir).identity,'CURRENT_USER_PAIR');
        console.log('WINDOWS_IDENTITY_FIXTURE_PASS');
    }finally{
        if(worker&&worker.exitCode===null){
            const exited=once(worker,'exit');
            worker.stdin.end();
            await exited;
        }
        fs.rmSync(dir,{recursive:true,force:true});
    }
}
test().catch(e=>{console.error(e.code||e.message);process.exitCode=1;});
