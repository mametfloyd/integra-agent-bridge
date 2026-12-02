'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {createHash}=require('node:crypto');
const fingerprint='SHA256:'+Buffer.alloc(32).toString('base64').replace(/=+$/,'');
const {probe,plan,validateKey,interpret,boundedSpawn,buildSshEnvironment}=require('../src/ssh-transport.cjs');
const win={home:'C:\\Users\\Test User',systemRoot:'C:\\Windows'};
const ok={status:0,signal:null,stdout:Buffer.from('INTEGRA_TRANSPORT_READY_V1\n'),stderr:Buffer.alloc(0)};
test('SSH probe uses absolute native client, fixed account, port, and command',()=>{const p=plan(win);assert.equal(p.exe,'C:\\Windows\\System32\\OpenSSH\\ssh.exe');assert.deepEqual(p.args.slice(-4),['-p','2222','integra-transport@127.0.0.1','probe-v1']);assert.equal(p.args[p.args.indexOf('-i')+1],p.publicKey);assert.match(p.publicKey,/\.pub$/);assert.deepEqual(p.args.slice(0,2),['-F','none']);assert.ok(p.args.includes('UserKnownHostsFile="C:/Users/Test User/.ssh/known_hosts"'));});
test('SSH probe fixes noninteractive authentication and host verification',()=>{const a=plan(win).args;for(const opt of ['BatchMode=yes','IdentitiesOnly=yes','StrictHostKeyChecking=yes','UpdateHostKeys=no','GlobalKnownHostsFile=none','PasswordAuthentication=no','KbdInteractiveAuthentication=no','ClearAllForwardings=yes','ForwardAgent=no','ForwardX11=no','RequestTTY=no','ControlMaster=no','ProxyCommand=none','ConnectionAttempts=1'])assert.ok(a.includes(opt),opt);for(const opt of ['-n','-T','-a'])assert.ok(a.includes(opt));});
test('SSH paths reject relative UNC control tokens and unnormalized paths',()=>{for(const home of ['relative','\\\\server\\share','C:\\x\\..\\y','C:\\a%h','C:\\a"b','C:\\a\nb','C:\\a$HOME'])assert.throws(()=>plan({...win,home}),/UNSAFE/);});
test('SSH probe requires explicit approval and refuses non-Windows live probe',()=>{assert.throws(()=>probe(),/APPROVAL/);if(process.platform!=='win32')assert.throws(()=>probe({approved:true,fingerprint}),/WINDOWS_ONLY/);});
test('SSH key validation rejects malformed and different validly structured key',()=>{for(const v of [Buffer.alloc(4097),Buffer.from('ssh-rsa AAAA'),Buffer.from('ssh-ed25519 AAAA'),null])assert.throws(()=>validateKey(v,fingerprint),/INVALID/);const b=Buffer.alloc(51);b.writeUInt32BE(11,0);b.write('ssh-ed25519',4);b.writeUInt32BE(32,15);assert.throws(()=>validateKey(Buffer.from(`ssh-ed25519 ${b.toString('base64')} test\n`),fingerprint),/MISMATCH/);});
test('SSH exact success does not imply protocol or execution acceptance',()=>{const r=interpret(ok);assert.equal(r.status,'TRANSPORT_PROBE_PASS');assert.equal(r.agentInvoked,false);assert.equal(r.workerProtocolConnected,false);assert.equal(r.productionGate,'BLOCKED');});
test('SSH rejects wrong framing extra output stderr signal and nonzero exit',()=>{for(const stdout of ['','INTEGRA_TRANSPORT_READY_V1','INTEGRA_TRANSPORT_READY_V1\r\n','INTEGRA_TRANSPORT_READY_V1\nextra','secret'])assert.equal(interpret({...ok,stdout:Buffer.from(stdout)}).reason,'SSH_UNEXPECTED_REPLY');assert.equal(interpret({...ok,stderr:Buffer.from('secret')}).reason,'SSH_UNEXPECTED_STDERR');assert.equal(interpret({...ok,status:64}).reason,'SSH_EXIT_NONZERO');assert.equal(interpret({...ok,signal:'SIGKILL'}).reason,'SSH_EXIT_NONZERO');assert.equal(interpret({...ok,stdout:'not bytes'}).reason,'SSH_INVALID_CAPTURE');});
test('SSH failure reports are bounded and do not disclose diagnostics',()=>{for(const [code,reason] of [['ETIMEDOUT','SSH_TIMEOUT'],['ENOBUFS','SSH_OUTPUT_LIMIT'],['ENOENT','SSH_CLIENT_FAILED']]){const r=interpret({...ok,error:{code,message:'private diagnostic'}});assert.equal(r.reason,reason);assert.doesNotMatch(JSON.stringify(r),/private/);}assert.equal(interpret({...ok,stdout:Buffer.alloc(4097)}).reason,'SSH_OUTPUT_LIMIT');});
test('real local child capture rejects oversized output without SSH or AI',()=>{const c=boundedSpawn(process.execPath,['-e','process.stdout.write("x".repeat(65536))'],process.env,process.cwd());assert.equal(interpret(c).reason,'SSH_OUTPUT_LIMIT');});

test('SSH public key fingerprint is explicitly supplied and verified',()=>{const b=Buffer.alloc(51);b.writeUInt32BE(11,0);b.write('ssh-ed25519',4);b.writeUInt32BE(32,15);const pub=Buffer.from(`ssh-ed25519 ${b.toString('base64')} test\n`);const fp='SHA256:'+createHash('sha256').update(b).digest('base64').replace(/=+$/,'');assert.doesNotThrow(()=>validateKey(pub,fp));for(const wrong of [undefined,'SHA256:short','SHA256:'+ 'A'.repeat(42)+'B'])assert.throws(()=>validateKey(pub,wrong),/FINGERPRINT_INVALID/);});

const {buildEnvironment}=require('../src/worker-probe.cjs');
const sshInputs={...win,temp:'C:\\Users\\Test User\\AppData\\Local\\Temp'};
test('SSH environment adds only ProgramData and preserves worker environment baseline',()=>{
    const base=buildEnvironment({...sshInputs,platform:'win32'});
    const controllerEnv={ProgramData:'D:\\Shared Data',ALLUSERSPROFILE:'ignored',USERNAME:'real-user',SSH_AUTH_SOCK:'untrusted',SSH_ASKPASS:'untrusted',OPENAI_API_KEY:'synthetic-secret',PATH:'untrusted',NODE_OPTIONS:'untrusted'};
    const env=buildSshEnvironment({...sshInputs,controllerEnv});
    assert.equal(Object.keys(base).length,15);
    assert.deepEqual(env,{...base,ProgramData:'D:\\Shared Data'});
    assert.equal(Object.keys(env).length,16);
    assert.deepEqual(buildEnvironment({...sshInputs,platform:'win32'}),base);
    assert.equal(controllerEnv.USERNAME,'real-user');
});
test('SSH ProgramData lookup is case insensitive and rejects missing or ambiguous keys',()=>{
    assert.equal(buildSshEnvironment({...sshInputs,controllerEnv:{PROGRAMDATA:'C:\\ProgramData'}}).ProgramData,'C:\\ProgramData');
    for(const controllerEnv of [{},{ALLUSERSPROFILE:'C:\\ProgramData'},{ProgramData:'C:\\ProgramData',PROGRAMDATA:'C:\\ProgramData'}]) assert.throws(()=>buildSshEnvironment({...sshInputs,controllerEnv}),/SSH_PROGRAMDATA_MISSING_OR_AMBIGUOUS/);
});
test('SSH ProgramData rejects unsafe paths without disclosing supplied values',()=>{
    for(const ProgramData of [undefined,null,42,'','relative','C:relative','C:\\','\\\\server\\share','C:\\a\\..\\b','C:\\a%h','C:\\a\nsecret','C:\\a:stream','C:\\a*','C:\\a.','C:\\NUL','C:\\a\\']) {
        assert.throws(()=>buildSshEnvironment({...sshInputs,controllerEnv:{ProgramData}}),{message:'SSH_PROGRAMDATA_UNSAFE_PATH'});
    }
});
