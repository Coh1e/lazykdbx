import assert from 'node:assert/strict';
import {readFileSync,readdirSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {saveOriginal} from '../build/web/save.mjs';
import init from '../build/web/core.mjs';
import {execute} from '../build/web/database.mjs';

const dir=readdirSync('build').find(d=>/^[a-f0-9]{32}$/.test(d) &&
    ['AES','bad','ID'].every(k=>existsSync(join('build',d,k+'.kdbx'))));
assert(dir,'Run reader.ps1 first');
const original=Uint8Array.from(readFileSync(join('build',dir,'AES.kdbx')));
const core=await init();
const password='synthetic-密';
const list=file=>new TextDecoder().decode(execute(core,file,{op:'list',password}));
const uuid=list(original).slice(0,32);
const candidate=execute(core,original,{op:'edit',password,uuid,field:'Password',value:'synthetic-change'});
assert.equal(list(candidate),list(original));
assert.notDeepEqual(candidate,original);
const other=original.slice();
other[other.length-1]^=1;
const scenarios={
    ok:null,denied:'readonly',busy:'unavailable',before:'conflict',during:'conflict',
    write:'unavailable',close:'unverified',stale:'unverified',unreadable:'unverified',
    locked:'locked',late:'locked',cancelPermission:'locked',cancelOpen:'locked',
    cancelFile:'locked',cancelBytes:'locked',cancelVerify:'locked',cancelError:'locked'
};
for (const [scenario,reason] of Object.entries(scenarios)) {
    let disk=scenario==='before'?other:original,active=true,closed=0,aborted=0,staged,reads=0;
    let buffers=0;
    const handle={
        async requestPermission({mode}) {
            assert.equal(mode,'readwrite');
            if (scenario==='cancelPermission') active=false;
            return scenario==='denied'?'denied':'granted';
        },
        async getFile() {
            reads++;
            if (scenario==='unreadable' && closed) throw Error();
            if (scenario==='cancelFile' || (scenario==='cancelVerify' && closed)) active=false;
            if (scenario==='cancelError') {active=false;throw Error();}
            const file=new Blob([disk]);
            return {size:file.size,async arrayBuffer(){
                buffers++;
                if (scenario==='cancelBytes') active=false;
                return file.arrayBuffer();
            }};
        },
        async createWritable(options) {
            assert.equal(options.mode,'exclusive');
            if (scenario==='busy') throw Error();
            if (scenario==='cancelOpen') active=false;
            return {
                async write(data) {
                    staged=data.slice();
                    if (scenario==='during') disk=other;
                    if (scenario==='write') throw Error();
                    if (scenario==='locked') active=false;
                },
                async close() {
                    closed++;
                    if (scenario==='close') throw Error();
                    if (scenario==='late') active=false;
                    if (scenario!=='stale') disk=staged;
                },
                async abort() { aborted++; }
            };
        }
    };
    const save=()=>saveOriginal(handle,original,candidate,()=>active);
    if (reason) await assert.rejects(save,{reason});
    else {await save();assert.equal(reads,3);assert.deepEqual(disk,candidate);}
    if (['before','during','write','locked','cancelOpen','cancelFile','cancelBytes','cancelError'].includes(scenario)) {
        assert.equal(aborted,1);assert.equal(closed,0);
    }
    if (['cancelPermission','denied','busy'].includes(scenario)) assert.equal(reads,0);
    if (reason==='conflict') assert.deepEqual(disk,other);
    if (scenario==='stale') assert.deepEqual(disk,original);
    if (scenario==='late') {assert.deepEqual(disk,candidate);assert.equal(reads,2);}
    if (scenario==='cancelVerify') {assert.equal(buffers,2);assert.equal(closed,1);}
    if (scenario==='cancelFile' || scenario==='cancelError') assert.equal(buffers,0);
    if (scenario==='cancelBytes') {assert.equal(buffers,1);assert.equal(staged,undefined);}
}
console.log('PASS synthetic encrypted KDBX, %d save cases including lock during file access and late close',Object.keys(scenarios).length);
