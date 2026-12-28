import {saveOriginal} from './save.mjs';
let target,candidate,working,openingPassword,saving=false,limit=0,picker=0;
import {parseCatalog} from './catalog.mjs';
const el=id=>document.getElementById(id);
const decoder=new TextDecoder('utf-8',{fatal:true}), encoder=new TextEncoder();
let worker,epoch=0,serial=0,pending,until=0,timer,catalog,group,entry,original,action,view=0;
const status=s=>el('status').textContent=s;
const errors=['','格式无效或数据损坏','不支持的格式','认证失败','资源不足','字段不存在或有歧义','读写失败','已锁定','文件已改变','输入无效'];
function busy(b) {
    for (const button of document.querySelectorAll('button:not(#lock)')) button.disabled=b;
}
function lock(message='已锁定') {
    epoch++;view++;
    if (openingPassword?.byteLength) openingPassword.fill(0);
    openingPassword=null;
    if (saving) message+="。保存已中断，若已开始关闭写入流，请重新核对目标文件。";
    target=candidate=working=null;saving=false;limit=0;
    el("draft").hidden=true;
    createMode(false);
    el("file").value=el("chosen").textContent="";
    el("save").hidden=true;el("browse").hidden=false;
    worker?.terminate();worker=null;
    pending?.reject({code:7});pending=null;
    clearInterval(timer);until=0;
    original=catalog=group=entry=action=null;
    el('dialog').close();el('change').reset();
    el('destination').replaceChildren();el('action').textContent='';
    el('password').value=el('search').value=el('filename').textContent=el('location').textContent='';
    el('rows').replaceChildren();
    el('unlock').hidden=false;
    el('vault').hidden=el('lock').hidden=true;
    el("file").disabled=false;busy(false);status(message);
}
function current() {
    if (!until || Date.now()>=until || performance.now()>=limit) {lock();return false;}
    return true;
}
function tick() {
    if (!current()) return;
    const seconds=Math.max(0,Math.ceil(Math.min(until-Date.now(),limit-performance.now())/1000));
    el('time').textContent='剩余 '+Math.floor(seconds/60)+':'+String(seconds%60).padStart(2,'0');
}
function launch() {
    const w=worker=new Worker('./worker.mjs',{type:'module'});
    w.onerror=()=>{if (worker===w) lock('无法运行 WASM');};
    w.onmessage=({data})=>{
        if (worker!==w || !pending || pending.id!==data.id) {
            data.result?.fill(0);
            return;
        }
        const task=pending;
        pending=null;busy(false);
        if (data.code) {
            if (data.code===7 || !until) lock(errors[data.code]);
            task.reject(data);
            return;
        }
        if (!until) limit=data.deadline-performance.timeOrigin;
        until=data.until;
        if (!current()) {data.result.fill(0);task.reject({code:7});return;}
        if (data.created) original=data.created;
        task.resolve(data.result);
    };
}
function run(args) {
    if (pending || !worker) throw Error();
    const id=++serial;
    busy(true);status('处理中…');
    if (args.op==='history' || args.op==='get') el('back').disabled=false;
    const result=new Promise((resolve,reject)=>pending={resolve,reject,id,op:args.op});
    const transfer=[args.password,args.value].filter(Boolean).map(bytes=>bytes.buffer);
    worker.postMessage({...args,id},transfer);
    return result;
}
function handle(fn) {
    return async event=>{
        event?.preventDefault();
        const generation=epoch;
        try {await fn(event);}
        catch (error) {if (epoch===generation) status(errors[error.code] || '操作失败，请检查输入或浏览器权限。');}
    };
}
function decode(bytes) {try{return decoder.decode(bytes);}finally{bytes.fill(0);}}
function createMode(on) {
    picker++;
    el('confirmLabel').hidden=!on;
    el('confirm').required=on;
    el('confirm').value='';
    el('submit').textContent=on?'创建并打开':'解锁';
    el('create').textContent=on?'返回打开已有库':'新建空库';
    el('pick').hidden=on || typeof globalThis.showOpenFilePicker!=='function';
    el('file').parentElement.hidden=on;
    target=null;
    el('chosen').textContent=el('file').value=el('password').value='';
    status(on?'新库仅保存在内存中，请下载副本。':'');
}
el('create').onclick=()=>createMode(el('confirmLabel').hidden);
el('unlock').onsubmit=handle(async()=>{
    const creating=!el('confirmLabel').hidden;
    if (creating && el('password').value!==el('confirm').value) return status('两次输入的密码不同。');
    el('confirm').value='';
    const selected=target, input=el('file').files[0];
    if (!creating && !selected && !input) return status('请选择 64 MiB 以内的 KDBX 文件。');
    if (worker) return;
    const generation=epoch;
    const seconds=el('seconds').valueAsNumber;
    const password=openingPassword=encoder.encode(el('password').value);
    el('password').value='';
    try {
        launch();el('lock').hidden=false;busy(true);el("file").disabled=true;
        const file=creating ? new File([],'Vault.kdbx') : selected ? await selected.getFile() : input;
        if (epoch!==generation) return;
        if (file.size>67108864) return lock("文件超过 64 MiB");
        const bytes=new Uint8Array(await file.arrayBuffer());
        if (epoch!==generation) return;
        original=bytes;
        catalog=parseCatalog(decode(await run({op:creating?'create':'unlock',source:bytes,password,seconds})));
        if (!current()) return;
        group=catalog.root;
        el('filename').textContent=file.name;
        el('unlock').hidden=true;el('vault').hidden=false;
        el("backup").textContent=creating ? "下载新建库" : "下载原库备份";
        timer=setInterval(tick,1000);tick();
        if (epoch!==generation) return;
        render();
        if (creating) status('空库已在内存中创建。锁定前请下载。');
    } catch (e) {
        if (generation===epoch) lock(errors[e.code] || '打开失败');
    } finally {
        if (password.byteLength) password.fill(0);
        if (openingPassword===password) openingPassword=null;
    }
});
function button(title,fn) {
    const b=document.createElement('button');
    b.textContent=title;b.onclick=handle(fn);
    return b;
}
function row(title,sub,click) {
    const r=click ? button('',click) : document.createElement('div');
    r.className='row';
    const span=document.createElement('span'),small=document.createElement('small');
    span.textContent=title;small.textContent=sub;span.append(small);
    r.append(span);el('rows').append(r);
    return r;
}
async function readForView(args) {
    const context=view;
    try {
        const result=await run(args);
        if (context===view && current()) return result;
        result.fill(0);
    } catch (error) {
        if (context===view && current()) throw error;
    }
}
async function copy(field,number=0) {
    if (!current() || !entry || pending) return;
    const context=view;
    const result=await readForView({op:'get',uuid:entry.uuid,field,number});
    if (!result) return;
    if (context!==view || !current()) {result.fill(0);return;}
    try {await navigator.clipboard.writeText(decode(result));}
    catch (error) {if (context===view && current()) throw error;return;}
    if (context===view && current()) status('已复制，剪贴板内容由系统保留。');
}
function render() {
    if (!current()) return;
    view++;status('');
    el('rows').replaceChildren();
    el('location').textContent=(entry??group).title || '无标题';
    el('search').hidden=Boolean(entry);
    el('addGroup').hidden=el('addEntry').hidden=Boolean(entry);
    el('move').hidden=!entry && !group.parent;
    el('recycle').hidden=!(entry??group).parent || (entry??group).trash;
    el('back').hidden=!entry && !group.parent && !el('search').value;
    if (entry) {
        for (const field of entry.fields) {
            const r=row(field,field==='Password'?'••••••••':field==='UserName'?entry.user:'');
            r.append(button('复制',()=>copy(field)),button('修改',()=>change('edit',field)));
            if (!['Title','UserName','Password','URL','Notes'].includes(field))
                r.append(button('移除',()=>change('removeField',field)));
            if (field==='Password') r.append(button('生成密码',()=>change('generate',field,24)));
        }
        el('rows').append(button('新增自定义字段',()=>change('addField')));
        el('rows').append(button('历史记录',async()=>{
            const context=view;
            const result=await readForView({op:'history',uuid:entry.uuid});
            if (!result) return;
            if (view!==context || !current()) {result.fill(0);return;}
            const lines=decode(result).trim();
            render();status(lines?'':'没有历史记录');
            if (lines) for (const line of lines.split('\n')) {
                const [index,date]=line.split('\t');
                const version=Number(index);
                const fields=document.createElement('input');
                fields.setAttribute('aria-label','版本 '+index+' 的字段名');
                fields.value='Password';fields.autocomplete='off';fields.size=12;
                row(date,'版本 '+index).append(fields,
                    button('复制旧值',()=>copy(fields.value,version)),
                    button('恢复',()=>change('restore','',version)));
            }
        }));
        return;
    }
    const search=el('search').value.trim();
    const nodes=catalog.list(group,search);
    const label=node=>(node.children?'/ ':'')+(node.title||'无标题');
    const identity=node=>JSON.stringify([label(node),node.user]);
    const seen=new Set(),duplicates=new Set();
    for (const node of nodes) {
        const key=identity(node);
        if (seen.has(key)) duplicates.add(key);
        seen.add(key);
    }
    for (const node of nodes) {
        const details=[node.user];
        if (search) {
            const path=[];
            for (let p=node.parent;p;p=p.parent) path.push(p.title||'无标题');
            details.push(path.reverse().join(' / '));
        }
        if (duplicates.has(identity(node))) details.push(node.uuid);
        row(label(node),details.filter(Boolean).join(' · '),()=>{
            if (!current()) return;
            if (node.children) {group=node;el('search').value='';}
            else entry=node;
            render();
        }).title=node.uuid;
    }
    if (!el('rows').childElementCount) status('没有条目');
}
function back() {
    if (!current()) return;
    if (entry) entry=null;
    else if (el('search').value) el('search').value='';
    else group=group.parent??group;
    render();
}
function download(data,name) {
    const a=document.createElement('a');
    const url=URL.createObjectURL(new Blob([data]));
    a.href=url;a.download=name+'-'+Date.now()+'.kdbx';a.click();
    setTimeout(()=>URL.revokeObjectURL(url),30000);
}
function change(op,field,number) {
    if (!current() || pending) return;
    const node=entry??group;
    action={op,uuid:node.uuid,field,number};
    const naming=['rename','addEntry','addGroup'].includes(op);
    el('action').textContent=({addField:'新增自定义字段',removeField:'移除字段 '+field,edit:'修改 '+field,generate:'生成 24 位密码',restore:'恢复版本 '+number,
        rekey:'更换主密码',addGroup:'新建分组',addEntry:'新建条目',rename:'改名',move:'移动 '+node.title,recycle:'移入回收站 '+node.title})[op];
    el('keyLabel').hidden=op!=='addField';
    el('keyName').required=op==='addField';
    el('newLabel').hidden=!naming && !['edit','rekey','addField'].includes(op);
    el('valueLabel').textContent=naming?'名称':op==='rekey'?'新主密码':'新值';
    el('replacement').type=naming?'text':'password';
    el('replacement').required=naming || op==='rekey';
    el('againLabel').hidden=op!=='rekey';
    el('destinationLabel').hidden=op!=='move';
    const select=el('destination');
    select.replaceChildren();
    if (op==='move') {
        for (const dest of catalog.nodes.values()) {
            if (!dest.children || dest===node.parent) continue;
            const names=[];
            let p=dest;
            while (p && p!==node) {names.unshift(p.title||'无标题');p=p.parent;}
            if (!p) select.add(new Option(names.join(' / ')+' · '+dest.uuid.slice(0,8),dest.uuid));
        }
        if (!select.length) return status('没有其他可用的目标分组。');
    }
    el('change').reset();el('dialog').showModal();el('current').focus();
}
el('change').onsubmit=handle(async()=>{
    if (!current()) return;
    const value=el('replacement').value;
    if (action.op==='rekey' && (!value || value!==el('again').value)) {
        el('again').setCustomValidity('请重复输入相同的新密码');el('again').reportValidity();return;
    }
    if (action.op==='addField') action.field=el('keyName').value;
    if (action.op==='move') action.field=el('destination').value;
    const args={...action,password:encoder.encode(el('current').value),value:encoder.encode(value)};
    el('dialog').close();el('change').reset();
    el('destination').replaceChildren();el('action').textContent='';
    const data=await run(args);
    if (!current()) return;
    showCandidate(data);
    status(target ? "请选择保存方式。" : "当前文件只读，可下载副本。");
});
el('again').oninput=()=>el('again').setCustomValidity('');
el('dialog').onclose=()=>{el('change').reset();el('again').setCustomValidity('');};
el('cancel').onclick=()=>el('dialog').close();
for (const op of ['addGroup','addEntry','rename','move','recycle']) el(op).onclick=()=>change(op);
el('rekey').onclick=()=>change('rekey');
el('backup').onclick=()=>{if(current()) download(original,'backup');};
el('lock').onclick=()=>lock();
el('search').oninput=render;
el('back').onclick=back;
addEventListener('pagehide',()=>lock());
addEventListener('keydown',handleKey);
function handleKey(e) {
    if (!catalog || e.altKey || e.ctrlKey || e.metaKey || e.isComposing || el('dialog').open) return;
    if (e.key==='Escape' && !candidate && (!pending || pending.op==='history' || pending.op==='get')) {
        e.preventDefault();el('search').blur();back();return;
    }
    if (e.target instanceof HTMLInputElement) return;
    if (candidate || pending) {if (e.key.toLowerCase()==='l') lock();return;}
    if (e.key==='/' && !entry) {e.preventDefault();el('search').focus();}
    if (e.key.toLowerCase()==='l') lock();
    if (entry && ['u','p'].includes(e.key)) handle(()=>copy(e.key==='p'?'Password':'UserName'))();
}

el('pick').hidden=typeof globalThis.showOpenFilePicker!=='function';
el('pick').onclick=handle(async()=>{
    const request=++picker;
    try {
        const [selected]=await globalThis.showOpenFilePicker({multiple:false,
            types:[{description:'KeePass',accept:{'application/octet-stream':['.kdbx']}}]});
        if (request!==picker || worker) return;
        target=selected;el('file').value='';
        el('chosen').textContent=' '+selected.name;
        status('写回时将单独请求权限。');
    } catch (error) {if (request===picker && !worker && error.name!=='AbortError') throw error;}
});
el('file').onchange=()=>{picker++;target=null;el('chosen').textContent='';};
el('download').onclick=()=>{
    if (!current() || saving) return;
    download(candidate,'updated');
    status('已请求下载，请确认保存并重新打开新库。');
};
function showCandidate(data) {
    candidate=data;
    el('draft').hidden=true;
    el('save').hidden=false;
    el('browse').hidden=true;
    el('commit').hidden=!target;
    el('saveHint').textContent=target ? '写回会替换原文件并锁定，建议先下载原库备份。'
        : '当前只能下载副本。请在锁定前保存新库。';
    el('adopt').hidden=data===working;
    el('discard').textContent=data===working?'返回继续编辑':'放弃此次修改';
}
function resume() {
    candidate=null;
    el('draft').hidden=!working;
    el('save').hidden=true;
    el('browse').hidden=false;
    render();
}
el('review').onclick=()=>{
    if (current() && working && !pending) {showCandidate(working);status('');}
};
el('discard').onclick=handle(async()=>{
    if (!current() || saving || pending) return;
    if (candidate!==working) await run({op:'discard'});
    if (current()) resume();
});
el('adopt').onclick=handle(async()=>{
    if (!current() || saving || pending || !candidate || candidate===working) return;
    const data=await run({op:'adopt',source:candidate});
    if (!current()) {data.fill(0);return;}
    let next;
    try {next=parseCatalog(decode(data));}
    catch {lock('新版本目录无法解析，请重新打开备份。');return;}
    working=candidate;
    const previous=catalog;
    catalog=next;
    group=next.nodes.get(group.uuid)??next.root;
    entry=entry && next.nodes.get(entry.uuid);
    if (action.op==='recycle') entry=null;
    else if (action.op==='addEntry' || action.op==='addGroup') {
        const added=group.children.find(n=>!previous.nodes.has(n.uuid));
        if (added?.children) group=added;
        else if (added) entry=added;
    }
    if (entry) group=entry.parent;
    el('search').value='';
    resume();
    if (action.op==='rekey') status('后续修改请使用新的主密码，原文件尚未改变。');
});
el('commit').onclick=handle(async()=>{
    if (!current() || saving || !candidate || !target) return;
    const generation=epoch;
    saving=true;busy(true);status('正在检查原文件并写回…');
    try {
        await saveOriginal(target,original,candidate,()=>generation===epoch &&
            Date.now()<until && performance.now()<limit);
        if (epoch===generation) {saving=false;lock('已写回并逐字节验证。请重新打开。');}
    } catch (error) {
        if (generation!==epoch) return;
        if (error.reason==='locked') return lock();
        const messages={
            conflict:'原文件已经改变，已停止写回。请下载副本后比较。',
            unverified:'无法验证保存结果。请下载副本并重新检查原文件。',
            readonly:'没有写入权限，可下载副本。',
            unavailable:'写入失败，可能有其他程序正在使用文件。可下载副本。'
        };
        // Never re-enable a rejected target when reviewing a later revision.
        target=null;
        el('commit').hidden=true;
        el('saveHint').textContent='本次会话只能下载副本。如需写回，请先核对并重新打开原文件。';
        status(messages[error.reason] || '无法保存，请下载副本。');
    } finally {
        if (generation===epoch) {saving=false;busy(false);}
    }
});
