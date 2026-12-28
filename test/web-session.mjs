// Real WASM in a Node worker, synthetic controls and file picker. No OS clipboard.
import assert from 'node:assert/strict';
import {Worker as Thread,isMainThread,parentPort} from 'node:worker_threads';
import {existsSync,readFileSync,readdirSync} from 'node:fs';

if (!isMainThread) {
    globalThis.postMessage=(data,transfer)=>parentPort.postMessage(data,transfer);
    await import('../build/web/worker.mjs');
    parentPort.on('message',data=>globalThis.onmessage({data}));
} else {
    const fixture=readdirSync('build').find(d=>/^[0-9a-f]{32}$/.test(d) &&
        ['AES','ID','bad'].every(k=>existsSync('build/'+d+'/'+k+'.kdbx')));
    assert(fixture,'Run reader.ps1 first');
    const original=readFileSync('build/'+fixture+'/AES.kdbx');
    class Control {
        children=[];parentElement={};files=[];value='';textContent='';
        get childElementCount(){return this.children.length;}
        append(...nodes){this.children.push(...nodes);}
        replaceChildren(){this.children=[];}
        reset(){}
        focus(){}
        blur(){}
        showModal(){this.open=true;}
        close(){this.open=false;}
    }
    const ids=new Map([...readFileSync('src/wasm/index.html','utf8').matchAll(/id=["'](\w+)["']/g)]
        .map(([,id])=>[id,new Control()]));
    const el=id=>{assert(ids.has(id),id);return ids.get(id);};
    globalThis.document={getElementById:el,createElement:()=>new Control(),querySelectorAll:()=>[]};
    const events={};
    globalThis.addEventListener=(type,handler)=>{events[type]=handler;};
    globalThis.HTMLInputElement=class {};
    let lastWorker;
    globalThis.Worker=class {
        thread=new Thread(new URL(import.meta.url));
        constructor(){lastWorker=this;this.thread.on('message',data=>this.onmessage({data}));}
        postMessage(data,transfer){this.thread.postMessage(data,transfer);}
        terminate(){return this.thread.terminate();}
    };
    let selection;
    globalThis.showOpenFilePicker=()=>selection;
    let encoded;
    const NativeEncoder=globalThis.TextEncoder;
    globalThis.TextEncoder=class extends NativeEncoder {
        encode(input) {return encoded=super.encode(input);}
    };
    try {await import('../src/wasm/app.mjs');}
    finally {globalThis.TextEncoder=NativeEncoder;}
    el('confirmLabel').hidden=true;
    el('seconds').valueAsNumber=900;
    const prevent={preventDefault(){}};
    try {
        const files=[Promise.withResolvers(),Promise.withResolvers()];
        const opens=[];
        for (const [i,delayed] of files.entries()) {
            selection=[{name:'pending.kdbx',getFile:()=>delayed.promise}];
            await el('pick').onclick(prevent);
            el('password').value='synthetic-密';
            opens.push(el('unlock').onsubmit(prevent));
            const bytes=encoded;
            assert(bytes.some(Boolean));
            if (i) {
                files[0].resolve(new File([original],'old.kdbx'));
                await opens[0];
                assert(bytes.some(Boolean),'old completion wiped new password');
            }
            el('lock').onclick();
            assert(bytes.every(b=>b===0),'lock must wipe before getFile settles');
        }
        files[1].resolve(new File([original],'new.kdbx'));
        await opens[1];
        assert.equal(el('vault').hidden,true);
        const stale=lastWorker;
        console.log('PASS immediate password wipe and isolated late file completions');
        selection=[{name:'clock.kdbx',async getFile(){return new File([original],this.name);}}];
        await el('pick').onclick(prevent);
        el('password').value='synthetic-密';
        await el('unlock').onsubmit(prevent);
        assert.equal(el('vault').hidden,false);
        const staleBytes=Uint8Array.of(1,2,3);
        stale.onmessage({data:{id:1,result:staleBytes}});
        assert(staleBytes.every(b=>b===0));
        assert(el('rows').childElementCount);
        const rows=()=>el('rows').children;
        const subtitle=row=>row.children[0].children[0].textContent;
        assert.equal(rows().length,2);
        assert.notEqual(rows()[0].title,rows()[1].title);
        for (const row of rows()) assert(subtitle(row).includes(row.title));
        el('search').value='same-';
        el('search').oninput();
        const root=el('location').textContent;
        assert.equal(rows().length,2);
        for (const row of rows()) assert(subtitle(row).includes(root));
        const deliver=lastWorker.onmessage;
        let clipboardCalls=0;
        Object.defineProperty(navigator,'clipboard',{value:{async writeText(){clipboardCalls++;}}});
        for (const op of ['history','get','error']) {
            await rows()[0].onclick(prevent);
            assert.equal(el('search').hidden,true);
            const delayed=Promise.withResolvers();
            lastWorker.onmessage=delayed.resolve;
            const button=op==='history' ? rows().at(-1) :
                rows().find(row=>row.children[0]?.textContent==='Password').children[1];
            const request=button.onclick(prevent);
            const message=await delayed.promise;
            assert(message.data.result.length);
            events.keydown({key:'l',target:new HTMLInputElement(),...prevent});
            assert.equal(el('vault').hidden,false);
            if (op==='error') el('back').onclick();
            else events.keydown({key:'Escape',...prevent});
            assert.equal(el('search').hidden,false);
            assert.equal(el('search').value,'same-');
            assert.equal(el('location').textContent,root);
            lastWorker.onmessage=deliver;
            if (op==='error') {
                message.data.result.fill(0);
                deliver({data:{id:message.data.id,code:5}});
            } else deliver(message);
            await request;
            assert(message.data.result.every(b=>b===0));
            assert.equal(rows().length,2);
            assert.equal(el('status').textContent,'');
            assert.equal(clipboardCalls,0);
        }
        console.log('PASS visible duplicate IDs, search path, Escape during history and copy, stale results discarded');
        const now=Date.now;
        try {
            Date.now=()=>now()+901000;
            el('search').oninput();
            assert.equal(el('vault').hidden,true);
            assert.equal(el('rows').childElementCount,0);
        } finally {Date.now=now;}
        console.log('PASS late result wiped and expired search locked without waiting for timer');
        for (const reason of ['conflict','readonly','unverified']) {
            let writes=0,aborts=0,closed=0;
            const handle={
                name:'fixture.kdbx',
                async getFile(){return new File([reason==='conflict' && writes?'changed':original],this.name);},
                async requestPermission(){return reason==='readonly'?'denied':'granted';},
                async createWritable(){return {
                    async write(){writes++;},async abort(){aborts++;},async close(){closed++;}
                };}
            };
            selection=[handle];
            await el('pick').onclick(prevent);
            el('password').value='synthetic-密';
            await el('unlock').onsubmit(prevent);
            assert.equal(el('vault').hidden,false,el('status').textContent);
            el('rename').onclick();
            el('current').value='synthetic-密';
            el('replacement').value='edited';
            await el('change').onsubmit(prevent);
            assert.equal(el('commit').hidden,false,el('status').textContent);
            await el('commit').onclick(prevent);
            assert.equal(el('commit').hidden,true);
            assert.equal(aborts,Number(reason==='conflict'));
            assert.equal(closed,Number(reason==='unverified'));
            await el('adopt').onclick(prevent);
            assert.equal(el('location').textContent,'edited');
            el('review').onclick();
            assert.equal(el('save').hidden,false);
            assert.equal(el('commit').hidden,true,reason+' must remain download-only');
            assert.match(el('saveHint').textContent,/只能下载副本/);
            await el('commit').onclick(prevent);
            assert.equal(writes,Number(reason!=='readonly'));
            el('lock').onclick();
        }
        const delayed=Promise.withResolvers();
        selection=delayed.promise;
        const picking=el('pick').onclick(prevent);
        el('file').onchange();
        delayed.resolve([{name:'outdated.kdbx'}]);
        await picking;
        assert.equal(el('chosen').textContent,'');
        console.log('PASS real WASM session, sticky download-only fallback and stale picker');
    } finally {el('lock').onclick();}
}
