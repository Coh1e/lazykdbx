import init from './core.mjs';
import {execute} from './database.mjs';

let core,file,until=0,limit=0,timer;
const expired=()=>Date.now()>=until || performance.now()>=limit;
const ready=init();
function expire() {
    core?._forget_database();
    file=null;
    until=0;
    clearTimeout(timer);
}
globalThis.onmessage=async ({data})=>{
    const {id,source,...request}=data;
    try {
        core=await ready;
        const creating=request.op==='create';
        let duration;
        const opening=creating || request.op==='unlock';
        if (opening) {
            expire();
            const seconds=request.seconds===undefined ? 900 : request.seconds;
            if (!Number.isSafeInteger(seconds) || seconds<1 || seconds>2147483) throw {code:9};
            duration=seconds*1000;
            file=creating ? execute(core,new Uint8Array(),request) : source;
            request.op='unlock';
        }
        else if (!file || expired()) throw {code:7};
        const adopt=request.op==='adopt';
        const discard=request.op==='discard';
        if (discard) core._discard_candidate();
        const result=discard ? new Uint8Array() : execute(core,adopt ? source : file,request);
        if (adopt) file=source;
        if (opening) {
            until=Date.now()+duration;
            limit=performance.now()+duration;
            timer=setTimeout(expire,duration);
        }
        if (expired()) {result.fill(0);throw {code:7};}
        postMessage({id,result,until,deadline:performance.timeOrigin+limit,created:creating ? file : undefined},[result.buffer]);
    } catch(error) {
        const code=error.code || 1;
        if (code===7 || !error.code || request.op==='unlock') expire();
        postMessage({id,code});
    } finally {
        request.password?.fill(0);
        request.value?.fill(0);
    }
};
