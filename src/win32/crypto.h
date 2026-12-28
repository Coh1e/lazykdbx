#include <windows.h>
#include <bcrypt.h>
static bool digest(byte *out, ULONG len, byte *key, byte *a, ULONG n, byte *b, ULONG m) {
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE h = NULL;
    bool ok = BCryptOpenAlgorithmProvider(&alg,len==32 ? BCRYPT_SHA256_ALGORITHM :
        BCRYPT_SHA512_ALGORITHM,NULL,key ? BCRYPT_ALG_HANDLE_HMAC_FLAG : 0) >= 0 &&
        BCryptCreateHash(alg,&h,NULL,0,key,key ? 64 : 0,0) >= 0 &&
        BCryptHashData(h,a,n,0) >= 0 && (!m || BCryptHashData(h,b,m,0) >= 0) &&
        BCryptFinishHash(h,out,len,0) >= 0;
    if (h) BCryptDestroyHash(h);
    if (alg) BCryptCloseAlgorithmProvider(alg,0);
    return ok;
}

static bool random_bytes(slice dst) {
    return BCryptGenRandom(NULL,dst.p,dst.n,BCRYPT_USE_SYSTEM_PREFERRED_RNG)>=0;
}

static bool aes(byte *key, byte *iv, byte *p, ULONG *len, uint64_t rounds,bool encrypt) {
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_KEY_HANDLE handle = NULL;
    wchar_t *mode = iv ? BCRYPT_CHAIN_MODE_CBC : BCRYPT_CHAIN_MODE_ECB;
    bool ok = BCryptOpenAlgorithmProvider(&alg,BCRYPT_AES_ALGORITHM,NULL,0) >= 0 &&
        BCryptSetProperty(alg,BCRYPT_CHAINING_MODE,(byte *)mode,
                          (wcslen(mode)+1)*sizeof(wchar_t),0) >= 0 &&
        BCryptGenerateSymmetricKey(alg,&handle,NULL,0,key,32,0) >= 0;
    if (ok && iv) {
        if (encrypt)
            ok = BCryptEncrypt(handle,p,*len,NULL,iv,16,p,*len+16,len,BCRYPT_BLOCK_PADDING) >= 0;
        else ok = BCryptDecrypt(handle,p,*len,NULL,iv,16,p,*len,len,BCRYPT_BLOCK_PADDING) >= 0;
    } else {
        ULONG done;
        while (ok && rounds--)
            ok = BCryptEncrypt(handle,p,32,NULL,NULL,0,p,32,&done,0) >= 0 && done == 32;
    }
    if (handle) BCryptDestroyKey(handle);
    if (alg) BCryptCloseAlgorithmProvider(alg,0);
    return ok;
}
