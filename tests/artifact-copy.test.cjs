'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {copyPair}=require('../src/artifact-copy.cjs');

function setup(t){
    const dir=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'pair-')));
    t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
    const files=['index.html','styles.css'].map(name=>({name,content:Buffer.from(name)}));
    return {dir,files,html:path.join(dir,'index.html'),css:path.join(dir,'styles.css')};
}
test('exclusive destinations never overwrite existing content',t=>{
    const {dir,files,css}=setup(t);
    fs.writeFileSync(css,'original');
    assert.throws(()=>copyPair(dir,files,()=>{}),{publication:'ROLLED_BACK'});
    assert.deepEqual(fs.readdirSync(dir),['styles.css']);
    assert.equal(fs.readFileSync(css,'utf8'),'original');
});
test('short second write followed by disk failure rolls back the entire pair',t=>{
    const {dir,files}=setup(t);
    const write=fs.writeSync;
    let calls=0;
    t.mock.method(fs,'writeSync',(fd,data,offset,length,pos)=>{
        if(data===files[1].content){
            if(++calls===2)throw Error('DISK_FULL');
            length=2;
        }
        return write(fd,data,offset,length,pos);
    });
    assert.throws(()=>copyPair(dir,files,()=>{}),{publication:'ROLLED_BACK'});
    assert.equal(calls,2);
    assert.deepEqual(fs.readdirSync(dir),[]);
});
test('rollback preserves modified content and reports incomplete cleanup',t=>{
    const {dir,files,html}=setup(t);
    assert.throws(()=>copyPair(dir,files,()=>{
        fs.writeFileSync(html,'other.html');
        throw Error('POST_COPY_HASH_MISMATCH');
    }),{publication:'CLEANUP_REQUIRED'});
    assert.deepEqual(fs.readdirSync(dir),['index.html']);
    assert.equal(fs.readFileSync(html,'utf8'),'other.html');
});
test('rollback preserves a replacement even with identical bytes',t=>{
    const {dir,files,html}=setup(t);
    assert.throws(()=>copyPair(dir,files,()=>{
        fs.renameSync(html,html+'.saved');
        fs.writeFileSync(html,files[0].content);
        throw Error('CHANGED');
    }),{publication:'CLEANUP_REQUIRED'});
    assert.deepEqual(fs.readdirSync(dir).sort(),['index.html','index.html.saved']);
});
test('verified pair stays in place on success',t=>{
    const {dir,files,html,css}=setup(t);
    copyPair(dir,files,()=>{
        assert.deepEqual(fs.readFileSync(html),files[0].content);
        assert.deepEqual(fs.readFileSync(css),files[1].content);
    });
    assert.deepEqual(fs.readdirSync(dir).sort(),['index.html','styles.css']);
});
test('cleanup failure on CSS still attempts rollback of HTML',t=>{
    const {dir,files,css}=setup(t);
    const unlink=fs.unlinkSync;
    t.mock.method(fs,'unlinkSync',file=>{
        if(file===css)throw Error('LOCKED');
        return unlink(file);
    });
    assert.throws(()=>copyPair(dir,files,()=>{throw Error('POST_COPY_HASH_MISMATCH');}),
        {publication:'CLEANUP_REQUIRED',message:'POST_COPY_HASH_MISMATCH'});
    assert.deepEqual(fs.readdirSync(dir),['styles.css']);
});
test('a linked worktree is rejected before reserving either destination',t=>{
    const {dir,files}=setup(t);
    const link=path.join(dir,'link');
    const target=path.join(dir,'target');
    fs.mkdirSync(target);
    fs.symlinkSync(target,link,process.platform==='win32'?'junction':'dir');
    assert.throws(()=>copyPair(link,files,()=>{}),/UNSAFE_DIRECTORY/);
    assert.deepEqual(fs.readdirSync(target),[]);
});
