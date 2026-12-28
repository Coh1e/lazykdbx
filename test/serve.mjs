// Local synthetic testing only. Never expose build/, fixtures or source files.
import {createServer} from 'node:http';
import {readFileSync} from 'node:fs';

const files=new Map();
for (const name of ['index.html','style.css','core.mjs','core.wasm','worker.mjs','app.mjs','catalog.mjs','database.mjs','save.mjs']) {
    files.set('/'+name,readFileSync(new URL('../build/web/'+name,import.meta.url)));
}
const mime={html:'text/html; charset=utf-8',css:'text/css',mjs:'text/javascript',wasm:'application/wasm'};
const server=createServer((req,res)=>{
    const path=req.url==='/'?'/index.html':req.url;
    if (req.method!=='GET' || !files.has(path) || req.headers.host!=='127.0.0.1:'+server.address().port) {
        res.writeHead(404);res.end();return;
    }
    res.writeHead(200,{'Content-Type':mime[path.split('.').pop()],'Cache-Control':'no-store',
        'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer'});
    res.end(files.get(path));
});
server.listen(0,'127.0.0.1',async()=>{
    const url='http://127.0.0.1:'+server.address().port;
    if (!process.argv.includes('--check')) {console.log(url);return;}
    try {
        for (const path of [...files.keys(),'/','/sample.kdbx','/build/','/api.o']) {
            const res=await fetch(url+path);
            if (res.status!==(files.has(path)||path==='/'?200:404)) throw Error('route '+path);
            await res.arrayBuffer();
        }
        console.log('PASS loopback server, application assets only');
    } finally {server.close();}
});
