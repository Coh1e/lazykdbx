const modes=['list','tree','get','history','edit','restore','rekey','generate','unlock','create','addEntry','addGroup','rename','move','recycle','adopt','addField','removeField'];
const encoder=new TextEncoder();

// A single worker owns the module and returns a copy of just the requested output.
export function execute(core,file,{op,password,uuid,field,value,number=0}) {
    const mode=modes.indexOf(op);
    if (mode<0 || !(file instanceof Uint8Array) || file.length>67108864 ||
        !Number.isInteger(number) || number<0 || number>0xffffffff) throw Error('Invalid request');
    const buffers=[];
    function put(data) {
        if (data==null) return [0,0];
        const bytes=typeof data==='string' ? encoder.encode(data) : data;
        if (!(bytes instanceof Uint8Array)) throw Error('Invalid bytes');
        const ptr=core._locked_alloc(bytes.length+1);
        if (!ptr) throw Error('Out of memory');
        buffers.push(ptr);
        core.HEAPU8.set(bytes,ptr);
        if (bytes!==data) bytes.fill(0);
        return [ptr,bytes.length];
    }
    try {
        if (uuid?.includes('\0') || field?.includes('\0')) throw Error('Invalid identifier');
        const rc=core._process_database(mode,...put(file),...put(password),put(uuid)[0],
            put(field)[0],...put(value),number);
        if (rc) throw Object.assign(Error('KDBX operation failed'),{code:rc});
        const start=core._data_pointer();
        return core.HEAPU8.slice(start,start+core._data_size());
    } finally {
        core._release_answer();
        for (const ptr of buffers) core._locked_free(ptr);
    }
}
