import assert from 'node:assert/strict';
import {Worker} from 'node:worker_threads';
import {once} from 'node:events';
import {setTimeout as delay} from 'node:timers/promises';
import {readFileSync,readdirSync,existsSync} from 'node:fs';
import {parseCatalog} from '../build/web/catalog.mjs';
import {join} from 'node:path';
const dir=readdirSync('build').find(d=>/^[0-9a-f]{32}$/.test(d) &&
    ['AES','bad','ID'].every(k=>existsSync(join('build',d,k+'.kdbx'))));
assert(dir,'Run reader.ps1 first');
const source=readFileSync(join('build',dir,'AES.kdbx'));
const encoder=new TextEncoder();
const decode=data=>new TextDecoder().decode(data);
const password=()=>encoder.encode('synthetic-密');
const realNow=Date.now;
let now=1000;
Date.now=()=>now;
let result;
globalThis.postMessage=data=>{result=data;};
await import('../build/web/worker.mjs');
async function call(data) {
    result=null;
    await globalThis.onmessage({data});
    assert(result);
    return result;
}
try {
    assert.equal((await call({op:'unlock',source,password:encoder.encode('wrong')})).code,3);
    for (const seconds of [null,0,-1,0.5,NaN,2147484,'900']) {
        const invalid=password();
        assert.equal((await call({op:'unlock',source,password:invalid,seconds})).code,9);
        assert(invalid.every(b=>b===0));
    }
    const key=password();
    const opened=await call({op:'unlock',source,password:key});
    assert.equal(opened.until,901000);
    assert(key.every(b=>b===0));
    const list=decode(opened.result);
    assert(!list.includes('current-1-'));
    const catalog=parseCatalog(list);
    const [a,b]=catalog.list(catalog.root,'');
    assert.equal(a.title,b.title);
    assert.notEqual(a.uuid,b.uuid);
    assert(a.fields.includes('Password'));
    const request={op:'get',uuid:a.uuid,field:'Password'};
    const past=await call({...request,number:1});
    assert.equal(past.until,opened.until);
    assert.equal(decode(past.result),'previous');
    assert.equal(decode((await call(request)).result),'current-1-密');
    const staged=(await call({op:'edit',uuid:a.uuid,field:'Password',value:encoder.encode('synthetic-new'),password:password()})).result;
    assert.equal(decode((await call(request)).result),'current-1-密');
    const wrong=staged.slice();
    wrong[wrong.length-1]^=1;
    assert.equal((await call({op:'adopt',source:wrong})).code,8);
    assert.equal((await call({op:'discard'})).until,opened.until);
    assert.equal((await call({op:'adopt',source:staged})).code,8);
    assert.equal(decode((await call(request)).result),'current-1-密');
    const next=()=>encoder.encode('synthetic-rotated');
    const changed=(await call({op:'rekey',value:next(),password:password()})).result;
    assert.equal((await call({op:'adopt',source:changed})).until,opened.until);
    assert.equal((await call({op:'adopt',source:changed})).code,8);
    const edit={op:'edit',uuid:a.uuid,field:'Password'};
    assert.equal((await call({...edit,password:password(),value:encoder.encode('bad')})).code,3);
    const committed=(await call({...edit,password:next(),value:encoder.encode('synthetic-new')})).result;
    assert.equal((await call({op:'adopt',source:committed})).until,opened.until);
    assert.equal(decode((await call(request)).result),'synthetic-new');
    console.log('PASS rejects swapped and discarded candidates, rekey invalidates prior credentials, fixed deadline across edits');
    now=900999;
    const last=await call({...request,uuid:b.uuid});
    assert.equal(decode(last.result),'current-2-密');
    assert.equal(last.until,opened.until);
    now=901000;
    assert.equal((await call(request)).code,7);
    now=1010;
    assert.equal((await call(request)).code,7);
    console.log('PASS worker unlock, credential wipe, metadata, duplicate UUID selection, fixed expiry and no resurrection');
    for (const seconds of [2,3600,2147483]) {
        const start=now;
        const session=await call({op:'unlock',source,password:password(),seconds});
        assert.equal(session.until,start+seconds*1000);
        now=session.until-1;
        const read=await call({...request,seconds:900});
        assert.equal(read.deadline,session.deadline);
        assert.equal(read.until,session.until);
        now++;
        assert.equal((await call(request)).code,7);
    }
    const worker=new Worker(new URL('./worker-thread.mjs',import.meta.url));
    async function send(data) {
        const reply=once(worker,'message',{signal:AbortSignal.timeout(15000)});
        worker.postMessage(data);
        return (await reply)[0];
    }
    try {
        const session=await send({op:'unlock',source,password:password(),seconds:2});
        assert(session.until>realNow());
        await delay(500);
        const read=await send(request);
        assert.equal(read.until,session.until);
        assert.equal(decode(read.result),'current-1-密');
        await delay(session.until-realNow()+100);
        assert.equal((await send(request)).code,7);
        console.log('PASS configured duration, real Worker thread and timed lock');
    } finally {await worker.terminate();}
} finally {Date.now=realNow;}
const id=n=>n.toString(16).padStart(32,'0');
const lines=['R'+id(4),'G'+id(1)+'\tRoot','G'+id(2)+'\tChild','E'+id(3),'TAlpha','Uname','Wexample.org','','-',
    'G'+id(4)+'\tTrash','E'+id(5),'TAlpha','','-','G'+id(6)+'\tPrivate','S0','E'+id(7),'TAlpha','','-','-'];
const c=parseCatalog(lines.join('\n'));
for (const term of ['ALPHA','name','example.org']) assert.deepEqual(c.list(c.nodes.get(id(4)),term).map(x=>x.uuid),[id(3)]);
assert.equal(c.list(c.nodes.get(id(4)),'')[0].uuid,id(5));
console.log('PASS global search, clear to current group, trash and disabled group excluded');
