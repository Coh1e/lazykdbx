import assert from 'node:assert/strict';
import {readFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import init from '../build/web/core.mjs';
import {execute} from '../src/wasm/database.mjs';
const core=await init();
const dir=process.argv[2];
const text=bytes=>new TextDecoder().decode(bytes);
for(const mode of ['items','size','enabled','bounded','exact','below']){
    const data=readFileSync(join(dir,mode+'-renamed.kdbx'));
    const run=(file,op,args={})=>execute(core,file,{op,password:'fixture',...args});
    const uuid=text(run(data,'list')).slice(0,32);
    const opts={uuid,field:'Password'};
    const edited=run(data,'edit',{...opts,value:'wasm-edit'});
    assert.equal(text(run(edited,'get',opts)),'wasm-edit');
    const versions=text(run(edited,'history',{uuid})).split('\n').filter(Boolean);
    assert.equal(versions.length,({enabled:4,bounded:3,exact:2,below:2,items:0,size:0})[mode]);
    if(mode==='bounded'){
        const fields=[1,2,3].map(number=>text(run(edited,'get',{...opts,number})));
        assert.deepEqual(fields,['2024-a','new','new']);
    }
    if(!versions.length) assert.throws(()=>run(edited,'get',{...opts,number:1}),{code:5});
    writeFileSync(join(dir,mode+'-wasm.kdbx'),edited,{flag:'wx'});
    console.log('PASS WASM',mode);
}
