// The KDBX writer has already decrypted and checked the candidate in WASM.
// A second check compares the destination with those exact ciphertext bytes.
export class SaveError extends Error {
    constructor(reason,cause) {super(reason,{cause});this.reason=reason;}
}

async function matches(handle,expected,check) {
    const file=await handle.getFile();
    check();
    if (file.size!==expected.length) return false;
    const bytes=new Uint8Array(await file.arrayBuffer());
    check();
    return bytes.length===expected.length && bytes.every((v,i)=>v===expected[i]);
}

export async function saveOriginal(handle,original,candidate,active) {
    const check=()=>{ if (!active()) throw new SaveError('locked'); };
    let stream,closing=false;
    try {
        check();
        if (!handle?.createWritable || !handle.requestPermission ||
            await handle.requestPermission({mode:'readwrite'})!=='granted')
            throw new SaveError('readonly');
        check();
        // Exclusive where implemented. External native writers can still race close.
        stream=await handle.createWritable({mode:'exclusive',keepExistingData:false});
        check();
        if (!await matches(handle,original,check)) throw new SaveError('conflict');
        check();
        await stream.write(candidate);
        check();
        if (!await matches(handle,original,check)) throw new SaveError('conflict');
        check();
        closing=true;
        await stream.close();
        check();
        if (!await matches(handle,candidate,check)) throw new SaveError('unverified');
        check();
    } catch (error) {
        if (stream && !closing) {
            try {await stream.abort();} catch { /* never retry close */ }
        }
        check();
        if (error instanceof SaveError) throw error;
        throw new SaveError(closing?'unverified':'unavailable',error);
    }
}
