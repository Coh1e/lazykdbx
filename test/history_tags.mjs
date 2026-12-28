import {join} from 'node:path';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import k from 'kdbxweb';
import xml from '@xmldom/xmldom';
import init from '../build/web/core.mjs';
import {execute} from '../src/wasm/database.mjs';

globalThis.DOMParser=xml.DOMParser;
globalThis.XMLSerializer=xml.XMLSerializer;
const core=await init();
const work=mkdtempSync('build/history-tags-');
const password='synthetic-only';
const tags=['one','ONE','x:y','a&b','密🔒','a b'];
const size=276+40*2+2*('Title'.length+'test'.length+'Password'.length+'old'.length)
    +tags.reduce((n,t)=>n+8+2*t.length,0);
const call=(...args)=>spawnSync('build/cli/lazykdbx.exe',args,{input:password+'\nnew\n',encoding:'utf8'});
for(const delta of [0,-1]){
    const db=k.Kdbx.create(new k.Credentials(k.ProtectedValue.fromString(password)),'fixture');
    db.setKdf(k.Consts.KdfId.Aes);
    db.meta.historyMaxItems=-1;
    db.meta.historyMaxSize=size+delta;
    const entry=db.createEntry(db.groups[0]);
    entry.fields.clear();
    entry.fields.set('Title','test');
    entry.fields.set('Password',k.ProtectedValue.fromString('old'));
    entry.tags=['  one','ONE','one ',' ','x:y','a&b','密🔒','\u3000a b\u00a0','a&b;one',''];
    entry.autoType.defaultSequence='';
    entry.autoType.items=[];
    const bytes=new Uint8Array(await db.save());
    const file=work+'/'+delta+'.kdbx';
    writeFileSync(file,bytes,{flag:'wx'});
    const list=call('list',file);
    assert.equal(list.status,0,list.stderr);
    const uuid=list.stdout.slice(0,32);
    const edited=call('edit',file,uuid,'Password',file+'.edited');
    assert.equal(edited.status,0,edited.stderr);
    const history=call('history',file+'.edited',uuid);
    assert.equal(history.status,0,history.stderr);
    const expected=delta===0?1:0;
    assert.equal(history.stdout.trim().length>0,!!expected,'native limit '+(size+delta));
    const result=execute(core,bytes,{op:'edit',uuid,password,field:'Password',value:'new'});
    assert.equal(!!execute(core,result,{op:'history',uuid,password}).length,!!expected);
    console.log('PASS normalized tag history size',size+delta,'retained',expected);
}
if(process.argv.includes('--keepass')){
    const result=spawnSync('powershell.exe',['-NoProfile','-File','test/history_tags.ps1',
        '-Directory',join(process.cwd(),work)],{stdio:'inherit'});
    assert.equal(result.status,0);
}
