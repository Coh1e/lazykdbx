import {parentPort} from 'node:worker_threads';
globalThis.postMessage=(...args)=>parentPort.postMessage(...args);
await import('../build/web/worker.mjs');
parentPort.on('message',data=>globalThis.onmessage({data}));
