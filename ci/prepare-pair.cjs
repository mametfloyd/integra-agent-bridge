'use strict';
const fs=require('node:fs');
const {createHash}=require('node:crypto');
const {preparePair}=require('../src/ci-receipt.cjs');
const {readSafeJson}=require('../src/github-observation.cjs');

try{
    if(process.argv.length!==5||!process.argv[4].endsWith('.json'))throw Error();
    const [ack,job]=process.argv.slice(2,4).map(p=>readSafeJson(p,'PAIR').value);
    const data=JSON.stringify(preparePair(ack,job),null,2)+'\n';
    fs.writeFileSync(process.argv[4],data,{flag:'wx',mode:0o600});
    console.log('AUDIT_REQUIRED',createHash('sha256').update(data).digest('hex'));
}catch{
    console.error('PAIR_PREPARATION_BLOCKED');
    process.exitCode=1;
}
