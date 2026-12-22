'use strict';
// Private line-oriented stdio for an operator-controlled MCP adapter.
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {repair}=require('../src/pair-repair.cjs');
// Historical lab replay only. Never use this entry for the current passing pair.
const pin='2fe0f4ad5efb0020ffdce89c23d4c35ae5a285b11cb41c4781d8d0a034146a15';
const input=require('node:readline').createInterface({input:process.stdin});
const lines=input[Symbol.asyncIterator]();
async function call(method,params){
    console.log(JSON.stringify({method,params}));
    const {value,done}=await lines.next();
    if(done||Buffer.byteLength(value)>131072)throw Error();
    return JSON.parse(value);
}
async function main(){
    const dest=process.argv[2];
    if(process.argv[3]!=='--historical-lab'||process.argv.length!==4||!dest.endsWith('.json')||fs.existsSync(dest))throw Error();
    const raw=fs.readFileSync(path.join(__dirname,'repair-baseline.json'));
    const {candidate,...receipt}=await repair(raw,pin,path.join(os.homedir(),'.integra-pair-repairs'),{
        submit:req=>call('submit_review',req),
        result:job_id=>call('get_task_result',{job_id})
    });
    if(candidate)fs.writeFileSync(dest,JSON.stringify(candidate,null,2)+'\n',{flag:'wx',mode:0o600});
    console.log(JSON.stringify(receipt));
    if(!['AUDIT_REQUIRED','NO_REPAIR'].includes(receipt.status))process.exitCode=1;
}
main().catch(()=>{console.error('SESSION_BLOCKED');process.exitCode=1;}).finally(()=>input.close());
