'use strict';
const fs=require('node:fs'),path=require('node:path');
const stat={bigint:true};
const names=['index.html','styles.css'];
function same(a,b){return a.ino!==0n&&a.ino===b.ino&&a.dev===b.dev;}
function directory(dir){
    const d=fs.lstatSync(dir,stat);
    if(!d.isDirectory()||d.ino===0n||path.relative(dir,fs.realpathSync.native(dir))!=='')
        throw Error('UNSAFE_DIRECTORY');
    return d;
}

// The worker lock and private lab directory must exclude other writers.
// Keep descriptors open so a replaced pathname cannot reuse the original inode.
function copyPair(dir,artifacts,verify){
    if(artifacts.length!==2||typeof verify!=='function'||names.some((name,i)=>
        artifacts[i]?.name!==name||!Buffer.isBuffer(artifacts[i].content)||
        artifacts[i].content.length>262144))throw Error('ARTIFACT_SCOPE_MISMATCH');
    const root=directory(dir),owned=[];
    const guard=()=>{if(!same(root,directory(dir)))throw Error('WORKTREE_CHANGED');};
    function match(item){
        guard();
        const file=fs.lstatSync(item.file,stat),handle=fs.fstatSync(item.fd,stat);
        if(!file.isFile()||file.nlink!==1n||!same(file,handle)||
           handle.size!==BigInt(item.written))throw Error('DESTINATION_CHANGED');
    }
    function check(item){
        match(item);
        const data=Buffer.alloc(item.written);
        let offset=0;
        while(offset<data.length){
            const n=fs.readSync(item.fd,data,offset,data.length-offset,offset);
            if(!n)throw Error('DESTINATION_CHANGED');
            offset+=n;
        }
        if(!data.equals(item.content.subarray(0,item.written)))throw Error('DESTINATION_CHANGED');
        match(item);
    }
    let error;
    try{
        // Reserve both names before writing any content.
        for(const {name,content} of artifacts){
            guard();
            const file=path.join(dir,name);
            const fd=fs.openSync(file,'wx+',0o600);
            owned.push({file,fd,content,written:0});
        }
        for(const item of owned){
            match(item);
            while(item.written<item.content.length){
                const at=item.written;
                const n=fs.writeSync(item.fd,item.content,at,item.content.length-at,at);
                if(!n)throw Error('SHORT_WRITE');
                item.written+=n;
            }
            fs.fsyncSync(item.fd);
        }
        verify();
        for(const item of owned)check(item);
    }catch(e){
        error=new Error(['POST_COPY_SCOPE_CHECK_FAILED','POST_COPY_HASH_MISMATCH'].includes(e?.message)
            ?e.message:'ARTIFACT_COPY_FAILED');
        error.publication=owned.length?'ROLLED_BACK':'NOT_STARTED';
        for(const item of owned.reverse()){
            try{check(item);fs.unlinkSync(item.file);}
            catch{error.publication='CLEANUP_REQUIRED';}
        }
    }finally{
        for(const item of owned){
            try{fs.closeSync(item.fd);}
            catch{error??=new Error('ARTIFACT_CLOSE_FAILED');error.publication='CLEANUP_REQUIRED';}
        }
    }
    if(error)throw error;
}
module.exports={copyPair};
