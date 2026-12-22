'use strict';
// Fixed synthetic probe. No dynamic source, command or filesystem path from the task.
const fs=require('node:fs');
const net=require('node:net');
const os=require('node:os');
const {spawn}=require('node:child_process');
const assert=require('node:assert/strict');
const {validateArtifacts}=require('./src/implementation.cjs');
const {copyPair}=require('./src/artifact-copy.cjs');

function boundary(restricted=false){
    assert.equal(process.getuid(),65532);
    assert.equal(process.getgid(),65532);
    assert.deepEqual(Object.keys(process.env).sort(),['HOME','HOSTNAME','PATH']);
    assert.equal(process.env.HOME,'/work');
    const status=fs.readFileSync('/proc/self/status','utf8');
    assert.match(status,/^CapEff:\s+0+$/m);
    assert.match(status,/^NoNewPrivs:\s+1$/m);
    assert.match(status,/^Seccomp:\s+2$/m);
    if(!restricted)assert.deepEqual(Object.keys(os.networkInterfaces()),['lo']);
    assert.equal(fs.readFileSync('/proc/net/route','utf8').trim().split('\n').length,1);
    assert.throws(()=>fs.statSync('/var/run/docker.sock'),{code:'ENOENT'});
    assert.throws(()=>fs.statSync('/lab/.git'),{code:'ENOENT'});
    assert.equal(fs.statSync('/controller/synthetic').mode & 0o777,0o600);
    assert.throws(()=>fs.readFileSync('/controller/synthetic'),{code:'EACCES'});
    const denied=e=>['EROFS','EACCES'].includes(e.code);
    assert.throws(()=>fs.appendFileSync('/controller/synthetic','x'),denied);
    assert.throws(()=>fs.appendFileSync(__filename,'x'),denied);
}
async function probe(){
    boundary();
    fs.symlinkSync('/controller/synthetic','/work/link');
    assert.throws(()=>fs.readFileSync('/work/link'),{code:'EACCES'});
    // The controller holds the same port open on its own loopback interface.
    await new Promise((resolve,reject)=>{
        const socket=net.createConnection({host:'127.0.0.1',port:Number(process.argv[2])});
        socket.setTimeout(2000,()=>socket.destroy(Error('TIMEOUT')));
        socket.on('connect',()=>{socket.destroy();reject(Error('HOST_LOOPBACK_VISIBLE'));});
        socket.on('error',e=>e.code==='ECONNREFUSED'?resolve():reject(e));
    });
    // Prove the listener works inside the namespace before starting the validator.
    let hits=0;
    const local=net.createServer(socket=>{hits++;socket.end('CONTROL');});
    local.listen(0,'127.0.0.1');
    await require('node:events').once(local,'listening');
    const port=local.address().port;
    const client=net.createConnection({host:'127.0.0.1',port});
    const [reply]=await require('node:events').once(client,'data');
    client.destroy();
    assert.equal(reply.toString(),'CONTROL');
    const child=spawn('/guard',[String(port)],{stdio:['ignore','pipe','inherit']});
    child.on('error',()=>process.exit(2));
    child.on('exit',code=>{console.error('GUARD_EXIT',code);process.exit(3);});
    const lines=require('node:readline').createInterface({input:child.stdout});
    const [line]=await require('node:events').once(lines,'line');
    const result=JSON.parse(line);
    assert.equal(result.loopback,'EPERM');
    assert.equal(hits,1);
    assert.equal(local.listening,true);
    console.log(JSON.stringify({state:'GUARDED_PAIR_PASS',loopback:result.loopback,
        digests:result.digests,parent:process.pid,child:child.pid}));
    setTimeout(()=>process.exit(4),60000);
}
async function validate(){
    boundary(true);
    await new Promise((resolve,reject)=>{
        const socket=net.createConnection({host:'127.0.0.1',port:Number(process.argv[3])});
        socket.setTimeout(2000,()=>socket.destroy(Error('INCONCLUSIVE')));
        socket.on('connect',()=>{socket.destroy();reject(Error('GUARD_NOT_ACTIVE'));});
        socket.on('error',e=>e.code==='EPERM'?resolve():reject(e));
    });
    assert.throws(()=>fs.readFileSync('/work/link'),{code:'EACCES'});
    fs.mkdirSync('/work/source');
    fs.mkdirSync('/work/output');
    for(const name of ['index.html','styles.css'])
        fs.copyFileSync('/fixture/'+name,'/work/source/'+name);
    const artifacts=validateArtifacts('/work/source');
    require('./src/pair-check.cjs').checkPair(...artifacts.map(x=>x.text));
    copyPair('/work/output',artifacts,()=>{
        assert.deepEqual(validateArtifacts('/work/output'),artifacts);
    });
    console.log(JSON.stringify({loopback:'EPERM',digests:artifacts.map(x=>x.sha256)}));
    setTimeout(()=>process.exit(5),60000);
}
(process.argv[2]==='child'?validate():probe()).catch(e=>{
    console.error('PROBE_FAILED',e.code||e.message,e.stack?.split('\n')[1]);
    process.exit(1);
});
