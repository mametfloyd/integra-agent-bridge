'use strict';
const path=require('node:path');
const {create,read,list,run,liveRunner}=require('./jobs.cjs');
const root=path.join(__dirname,'..','.local');
async function main(){const [cmd,id,approval,...extra]=process.argv.slice(2);let result;if(cmd==='create'&&!id)result=create(root);else if(cmd==='list'&&!id)result=list(root).map(({events,...meta})=>meta);else if(cmd==='status'&&id&&!approval)result=read(root,id);else if(cmd==='run'&&id&&approval==='--approve-dummy-write'&&!extra.length){result=await run(root,id,true,liveRunner);if(result.status!=='PASSED')process.exitCode=1;}else throw Error('Usage: npm run bridge -- create | list | status JOB_ID | run JOB_ID --approve-dummy-write');console.log(JSON.stringify(result,null,2));}
main().catch(e=>{console.error(e.message);process.exitCode=1;});
