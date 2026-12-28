#include <bearssl.h>
#ifdef __EMSCRIPTEN__
#include <emscripten.h>
typedef uint32_t ULONG;

EM_JS(int, fill_random, (unsigned char *p, unsigned n), {
    try {
        globalThis.crypto.getRandomValues(HEAPU8.subarray(p,p+n));
        return 1;
    } catch (_) { return 0; }
});

#else
#include <unistd.h>
typedef uint32_t ULONG;
static int fill_random(byte *p,unsigned n) {
    while (n) {
        unsigned part=n>256 ? 256 : n;
        if (getentropy(p,part)) return 0;
        n-=part; p+=part;
    }
    return 1;
}
#endif
static bool random_bytes(slice dst) {
    return fill_random(dst.p,dst.n)!=0;
}

static bool digest(byte *out,ULONG len,byte *key,byte *a,ULONG n,byte *b,ULONG m) {
    const br_hash_class *type=len==32 ? &br_sha256_vtable : &br_sha512_vtable;
    if (key) {
        br_hmac_key_context k;
        br_hmac_context h;
        br_hmac_key_init(&k,type,key,64);
        br_hmac_init(&h,&k,len);
        if (n) br_hmac_update(&h,a,n);
        if (m) br_hmac_update(&h,b,m);
        br_hmac_out(&h,out);
        crypto_wipe(&k,sizeof k);
        crypto_wipe(&h,sizeof h);
    } else {
        br_hash_compat_context h;
        type->init(&h.vtable);
        if (n) type->update(&h.vtable,a,n);
        if (m) type->update(&h.vtable,b,m);
        type->out(&h.vtable,out);
        crypto_wipe(&h,sizeof h);
    }
    return true;
}

// KDBX authenticates the header and all ciphertext blocks before CBC decoding.
static bool aes(byte *key,byte *iv,byte *p,ULONG *len,uint64_t rounds,bool encrypt) {
    if (!iv || encrypt) {
        br_aes_ct_cbcenc_keys ctx;
        br_aes_ct_cbcenc_init(&ctx,key,32);
        if (!iv) {
            // AES-KDF independently encrypts each half of the composite key.
            while (rounds--) {
                byte zero[32]={0};
                br_aes_ct_cbcenc_run(&ctx,zero,p,16);
                br_aes_ct_cbcenc_run(&ctx,zero+16,p+16,16);
                crypto_wipe(zero,sizeof zero);
            }
        } else {
            unsigned pad=16-(*len%16);
            memset(p+*len,pad,pad);
            *len+=pad;
            br_aes_ct_cbcenc_run(&ctx,iv,p,*len);
        }
        crypto_wipe(&ctx,sizeof ctx);
        return true;
    }
    if (!*len || *len%16) return false;
    br_aes_ct_cbcdec_keys ctx;
    br_aes_ct_cbcdec_init(&ctx,key,32);
    br_aes_ct_cbcdec_run(&ctx,iv,p,*len);
    crypto_wipe(&ctx,sizeof ctx);
    byte pad=p[*len-1];
    if (!pad || pad>16) return false;
    for (unsigned i=1;i<=pad;i++) if (p[*len-i]!=pad) return false;
    *len-=pad;
    return true;
}
