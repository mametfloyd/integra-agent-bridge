'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {validateArtifacts}=require('../src/implementation.cjs');

function fixture(t){
    const root=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'receipt-stage-')));
    t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
    const dir=path.join(root,'stage');
    fs.mkdirSync(dir);
    const file=path.join(dir,'styles.css');
    fs.writeFileSync(path.join(dir,'index.html'),
        '<!doctype html><html><meta name="viewport"><link href="styles.css"><main><h1>Lab</h1></main></html>');
    fs.writeFileSync(file,'body{color:red}');
    return {file,dir,root};
}
test('stage rejects file replacement between metadata check and open',t=>{
    const {file,dir,root}=fixture(t);
    const replacement=path.join(root,'new.css');
    fs.copyFileSync(file,replacement);
    const open=fs.openSync;
    let changed=false;
    t.mock.method(fs,'openSync',function(p,...args){
        if(p===file&&!changed){
            changed=true;
            fs.renameSync(file,path.join(root,'old.css'));
            fs.renameSync(replacement,file);
        }
        return open(p,...args);
    });
    assert.throws(()=>validateArtifacts(dir),/UNSAFE_FILE/);
    assert.equal(changed,true);
});
test('stage rejects growth during read and closes the descriptor',t=>{
    const {file,dir}=fixture(t);
    const open=fs.openSync,read=fs.readSync;
    let target,changed=false;
    t.mock.method(fs,'openSync',function(p,...args){
        const fd=open(p,...args);
        if(p===file&&target===undefined) target=fd;
        return fd;
    });
    t.mock.method(fs,'readSync',function(fd,...args){
        if(fd===target&&!changed){changed=true;fs.appendFileSync(file,' ');}
        return read(fd,...args);
    });
    assert.throws(()=>validateArtifacts(dir),/UNSAFE_FILE/);
    assert.equal(changed,true);
    assert.throws(()=>fs.fstatSync(target),{code:'EBADF'});
});
test('stage accepts exactly 256 KiB but rejects one extra byte',t=>{
    const {file,dir}=fixture(t);
    fs.writeFileSync(file,'body{color:red}'.padEnd(262144));
    assert.equal(validateArtifacts(dir)[1].bytes,262144);
    fs.appendFileSync(file,' ');
    assert.throws(()=>validateArtifacts(dir),/UNSAFE_FILE/);
});
