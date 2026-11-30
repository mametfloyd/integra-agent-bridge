'use strict';
const path = require('node:path');
const {create,read,list,run,liveRunner} = require('./jobs.cjs');
const projects = require('./projects.cjs');
const root = path.join(__dirname,'..','.local');
async function main() {
    const args = process.argv.slice(2);
    const [cmd,id,approval,...extra] = args;
    let result;
    if (cmd === 'project') {
        const [, action, projectId, repository] = args;
        if (action === 'list' && args.length === 2) result = projects.list(root);
        else if (action === 'register' && args.length === 4) result = projects.register(root,projectId,repository);
        else if (action === 'inspect' && args.length === 3) result = projects.inspect(root,projectId);
        else throw Error('Usage: bridge project list | project register PROJECT_ID ABSOLUTE_GIT_ROOT | project inspect PROJECT_ID');
    } else if (cmd==='create'&&!id) result=create(root);
    else if (cmd==='list'&&!id) result=list(root).map(({events,...meta})=>meta);
    else if (cmd==='status'&&id&&!approval) result=read(root,id);
    else if (cmd==='run'&&id&&approval==='--approve-dummy-write'&&!extra.length) {
        result=await run(root,id,true,liveRunner);
        if(result.status!=='PASSED')process.exitCode=1;
    } else throw Error('Usage: npm run bridge -- create | list | status JOB_ID | run JOB_ID --approve-dummy-write | project list/register/inspect');
    console.log(JSON.stringify(result,null,2));
}
main().catch(e=>{console.error(e.message);process.exitCode=1;});
