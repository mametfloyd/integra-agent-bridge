'use strict';
// Build only. Never replace the installed proxy, profile or config.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const source=fs.readFileSync(process.argv[2]);
const expected='baad7f7a14777d036c57781996c078a735cad323b70440baf898428ce1bc091d';
if(crypto.createHash('sha256').update(source).digest('hex')!==expected) throw Error('UNKNOWN_PROXY');
let code=source.toString('utf8');
function patch(from,to){
    if(code.split(from).length!==2) throw Error('PROXY_LAYOUT');
    code=code.replace(from,()=>to);
}
patch('const repair=repairChannel(root', "const follow=require('../../src/ci-follow.cjs').channel(up);\n const repair=repairChannel(root");
patch('closing=true;child.stdin.end()', 'closing=true;follow.close();child.stdin.end()');
patch('if(repair.consume(m))return;', 'if(follow.consume(m)||repair.consume(m))return;');
patch("if(m?.method==='notifications/initialized')ready=true;",`if(m?.method==='notifications/initialized'&&!ready){
    ready=true;
    up(m);
    follow.start(p.join(os.homedir(),'.integra-ci-receipts-v1'),...process.argv.slice(4))
      .then(r=>console.error('CI_FOLLOW',r.action,r.checks))
      .catch(()=>console.error('CI_FOLLOW STOP'));
    return;
  }`);
code=code.slice(0,code.indexOf("if(require.main===module)try{"))+`
if(process.argv.length!==7||process.argv[2]!=='--config'||
   !/^[a-f0-9]{64}$/.test(process.argv[4])||
   !process.argv.slice(5).every(s=>/^[a-f0-9]{40}$/.test(s)))throw Error('FOLLOW_ARGUMENTS');
serve(p.join(__dirname,'server.mjs'),process.argv.slice(2,4),p.join(os.homedir(),'.integra-drafts-03'));
`;
const out=path.resolve(__dirname,'../.local/follow-lab');
fs.mkdirSync(out,{recursive:true,mode:0o700});
if(path.relative(out,fs.realpathSync(out))!=='') throw Error('LAB_PATH');
fs.writeFileSync(path.join(out,'proxy.cjs'),code,{flag:'wx',mode:0o600});
