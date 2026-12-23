'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const terminal=require('../src/is-relay-terminal.cjs');
for(const name of ['AUDIT_REQUIRED','REJECTED','CANCELLED','EXPIRED']){
    test(name+' closes collection',()=>assert.equal(terminal(name),true));
}
test('waiting and staging are not terminal',()=>{
    for(const name of ['AWAITING_RESULT','RESULT_STAGED']) assert.equal(terminal(name),false);
});
test('strict spelling and type, no implicit conversions',()=>{
    const hostile={[Symbol.toPrimitive](){throw Error('coercion');}};
    for(const v of ['expired','EXPIRED ','CANCELED','__proto__','constructor','',null,undefined,1,0n,false,
        Symbol(),['EXPIRED'],new String('EXPIRED'),hostile,Object.create(null)]) assert.equal(terminal(v),false);
});
