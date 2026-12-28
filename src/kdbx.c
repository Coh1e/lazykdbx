#define _WIN32_WINNT 0x0a00
#include <string.h>
#include <zlib.h>
#include <monocypher.h>
#include "kdbx.h"
#ifdef _WIN32
#include "win32/crypto.h"
#else
#include "wasm/crypto.h"
#endif

// Windows x64 and WASM are little endian. memcpy tolerates unaligned file fields.
static uint32_t u32(const byte *p) { uint32_t v; memcpy(&v,p,4); return v; }
static uint64_t u64(const byte *p) { uint64_t v; memcpy(&v,p,8); return v; }
static byte *take(slice *s, size_t n) {
    if (s->n < n) return NULL;
    byte *p = s->p;
    s->p += n;
    s->n -= n;
    return p;
}
static bool field(slice *s, byte *id, slice *data) {
    byte *head = take(s,5);
    if (!head) return false;
    *id = *head;
    data->n = u32(head+1);
    data->p = take(s,data->n);
    return data->p != NULL;
}
static bool equal(slice s, const char *t) {
    return s.n == strlen(t) && !memcmp(s.p,t,s.n);
}
bool generate_password(slice dst) {
    static const byte alphabet[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    _Static_assert(sizeof alphabet==65,"six bits per character");
    if (!dst.p || dst.n<16 || dst.n>256 || !random_bytes(dst)) return false;
    for (size_t i=0;i<dst.n;i++) dst.p[i]=alphabet[dst.p[i]&63];
    return true;
}

static enum result derive(slice dict, byte *input, byte *output,bool refresh) {
    static const byte aes_id[] = "\xc9\xd9\xf3\x9a\x62\x8a\x44\x60\xbf\x74\x0d\x08\xc1\x8a\x4f\xea";
    static const byte argon_d[] = "\xef\x63\x6d\xdf\x8c\x29\x44\x4b\x91\xf7\xa9\xa4\x03\xe3\x0a\x0c";
    static const byte argon_id[] = "\x9e\x29\x8b\x19\x56\xdb\x47\x73\xb2\x3d\xfc\x3e\xc6\xf0\xa1\xe6";
    byte *version = take(&dict,2);
    if (!version || version[1] != 1) return UNSUPPORTED;
    byte *id = NULL;
    slice salt = {0};
    uint64_t r=0, iterations=0, mem=0;
    uint32_t lanes=0, v=0;
    unsigned seen = 0;
    for (;;) {
        byte *type = take(&dict,1);
        if (!type) return INVALID;
        if (!*type) break;
        byte *len = take(&dict,4);
        if (!len) return INVALID;
        slice name = {NULL,u32(len)};
        name.p = take(&dict,name.n);
        if (!name.p || !(len=take(&dict,4))) return INVALID;
        uint32_t n = u32(len);
        byte *p = take(&dict,n);
        if (!p) return INVALID;
        unsigned bit;
        if (equal(name,"$UUID") && *type==0x42 && n==16) { bit=1; id=p; }
        else if (equal(name,"S") && *type==0x42) { bit=2; salt=(slice){p,n}; }
        else if (equal(name,"R") && *type==5 && n==8) { bit=4; r=u64(p); }
        else if (equal(name,"I") && *type==5 && n==8) { bit=8; iterations=u64(p); }
        else if (equal(name,"M") && *type==5 && n==8) { bit=16; mem=u64(p); }
        else if (equal(name,"P") && *type==4 && n==4) { bit=32; lanes=u32(p); }
        else if (equal(name,"V") && *type==4 && n==4) { bit=64; v=u32(p); }
        else return UNSUPPORTED;
        if (seen & bit) return INVALID;
        seen |= bit;
    }
    if (!id || dict.n || salt.n != 32) return INVALID;
    if (refresh && !random_bytes(salt)) return RESOURCE;
    if (!memcmp(id,aes_id,16)) {
        if (seen!=7 || !r || r>50000000) return UNSUPPORTED;
        return aes(salt.p,NULL,input,NULL,r,false) &&
            digest(output,32,NULL,input,32,NULL,0) ? OK : RESOURCE;
    }
    if (memcmp(id,argon_d,16) && memcmp(id,argon_id,16)) return UNSUPPORTED;
    if (seen!=123 || v!=19 || !lanes || lanes>64 || mem%1024 || mem<8192*lanes ||
        mem>256*1024*1024 || !iterations || iterations>100 ||
        mem*iterations>UINT64_C(2147483648)) return UNSUPPORTED;
    void *work = locked_alloc(mem);
    if (!work) return RESOURCE;
    crypto_argon2_config cfg = {id[0]==argon_d[0] ? CRYPTO_ARGON2_D : CRYPTO_ARGON2_ID,
                                mem/1024,iterations,lanes};
    crypto_argon2_inputs in = {input,salt.p,32,32};
    crypto_argon2(output,32,work,cfg,in,crypto_argon2_no_extras);
    locked_free(work);
    return OK;
}

// Header uses index UINT64_MAX. Every block includes its length, even the terminator.
typedef struct {
    byte pair[65], raw[32], composite[32], block[64], tag[32], stream[64];
    vault_key *vault;
} keys;
static bool sign_block(keys *k, uint64_t i, slice data) {
    return digest(k->block,64,NULL,(byte *)&i,8,k->vault->mac,64) &&
        digest(k->tag,32,k->block,(byte *)&i,i==UINT64_MAX ? 0 : 8,data.p,data.n);
}
static bool verify(keys *k, uint64_t i, byte *tag, slice data) {
    return sign_block(k,i,data) && crypto_verify32(k->tag,tag)==0;
}
// kdbxweb 2.1.1 writes 00 D0 AD 0A to both headers. Both remain authenticated.
static bool marker(slice v) {
    return v.n==4 && (u32(v.p)==0x0a0d0a0d || u32(v.p)==0x0aadd000);
}
static enum result inner(slice data, keys *k, query *q) {
    bool cipher=false, key=false;
    byte *start=data.p;
    slice stream_key={0};
    for (;;) {
        byte id;
        slice v;
        if (!field(&data,&id,&v)) return INVALID;
        if (!id) {
            if ((v.n && !marker(v)) || !key || !cipher) return INVALID;
            if (q->edit) {
                if (!random_bytes(stream_key) ||
                    !digest(k->block,64,NULL,stream_key.p,64,NULL,0)) return RESOURCE;
                return edit_xml(data,k->stream,k->block,(slice){start,data.p-start},q);
            }
            if(q->binary) q->inner_header=(slice){start,data.p-start};
            return entries(data,k->stream,q);
        }
        if (id==1 && !cipher && v.n==4 && u32(v.p)==3) cipher=true;
        else if (id==2 && !key && v.n==64) {
            stream_key=v;
            key=digest(k->stream,64,NULL,v.p,v.n,NULL,0);
        }
        else if (id!=3 || !v.n) return UNSUPPORTED;
    }
}
static void *zalloc_locked(void *ctx, unsigned count, unsigned size) {
    (void)ctx;
    return locked_alloc((size_t)count*size);
}
static void zfree_locked(void *ctx, void *p) { (void)ctx; locked_free(p); }

static enum result unpack(slice plain, keys *k, query *q) {
    if (plain.n<18) return INVALID;
    uint32_t len=u32(plain.p+plain.n-4);
    if (!len || len>64*1024*1024) return RESOURCE;
    byte *buf=locked_alloc(len);
    if (!buf) return RESOURCE;
    z_stream z={.next_in=plain.p,.avail_in=plain.n,.next_out=buf,.avail_out=len,
                .zalloc=zalloc_locked,.zfree=zfree_locked};
    enum result result=RESOURCE;
    if (inflateInit2(&z,31)==Z_OK) {
        int status;
        do {
            z.avail_out=len-z.total_out;
            bool final=!q->still_active || z.avail_out<=65536;
            if (!final) z.avail_out=65536;
            status=inflate(&z,final?Z_FINISH:Z_NO_FLUSH);
#ifdef LK_TEST_READ_PAUSE
            test_progress("INFLATE",z.total_out);
#endif
            if (final || !active_query(q)) break;
        } while (status==Z_OK);
        bool ok=status==Z_STREAM_END && !z.avail_in && z.total_out==len;
        inflateEnd(&z);
        result=!active_query(q) ? EXPIRED : ok ? inner((slice){buf,len},k,q) : INVALID;
    }
    locked_free(buf);
    return result;
}

static enum result authenticate(keys *k, slice password, slice seed, slice dict,bool refresh,bool consume) {
    bool ok=digest(k->raw,32,NULL,password.p,password.n,NULL,0);
    if (consume && password.n) crypto_wipe(password.p,password.n);
#ifdef LK_TEST_CLOCK
    extern void test_auth_erased(const volatile byte *,size_t,bool);
    if (consume) test_auth_erased(password.p,password.n,true);
#endif
    ok=ok && digest(k->composite,32,NULL,k->raw,32,NULL,0);
    crypto_wipe(k->raw,sizeof k->raw);
    if (!ok) return RESOURCE;
    memcpy(k->pair,seed.p,32);
    enum result result=derive(dict,k->composite,k->pair+32,refresh);
    crypto_wipe(k->composite,sizeof k->composite);
    if (result==OK) {
        k->pair[64]=1;
        if (!digest(k->vault->cipher,32,NULL,k->pair,64,NULL,0) ||
            !digest(k->vault->mac,64,NULL,k->pair,65,NULL,0)) result=RESOURCE;
    }
    crypto_wipe(k->pair,sizeof k->pair);
    return result;
}

static enum result compress_plain(edit_plan *e) {
    z_stream z={.next_in=e->plain.p,.avail_in=e->plain.n,
                .zalloc=zalloc_locked,.zfree=zfree_locked};
    if (deflateInit2(&z,Z_DEFAULT_COMPRESSION,Z_DEFLATED,31,8,Z_DEFAULT_STRATEGY)!=Z_OK)
        return RESOURCE;
    z.avail_out=deflateBound(&z,e->plain.n);
    byte *out=locked_alloc((size_t)z.avail_out+16);
    z.next_out=out;
    bool ok=out && deflate(&z,Z_FINISH)==Z_STREAM_END && !z.avail_in;
    size_t n=z.total_out;
    deflateEnd(&z);
    if (!ok) { locked_free(out); return RESOURCE; }
    locked_free(e->plain.p);
    e->plain=(slice){out,n};
    return OK;
}

static enum result encode(keys *k,edit_plan *e,slice header,slice *fields,
                          slice password,bool chacha) {
    if (u32(fields[3].p) && compress_plain(e)!=OK) return RESOURCE;
    if (!random_bytes(fields[4]) || !random_bytes(fields[7])) return RESOURCE;
    enum result r=authenticate(k,password,fields[4],fields[11],true,false);
    if (r!=OK) return r;
    // BCrypt updates the CBC IV in place. Keep the fresh header IV intact.
    byte iv[16]={0};
    memcpy(iv,fields[7].p,fields[7].n);
    ULONG len=e->plain.n;
    byte *p=e->plain.p;
    if (chacha) crypto_chacha20_ietf(p,p,len,k->vault->cipher,iv,0);
    else if (!aes(k->vault->cipher,iv,p,&len,0,true)) return RESOURCE;
    const size_t block_size=1024*1024;
    size_t total=header.n+64+len+36*(1+(len+block_size-1)/block_size);
    if (total>64*1024*1024) return RESOURCE;
    e->encoded=(slice){locked_alloc(total),total};
    if (!e->encoded.p) return RESOURCE;
    byte *out=e->encoded.p;
    memcpy(out,header.p,header.n);
    out+=header.n;
    if (!digest(out,32,NULL,header.p,header.n,NULL,0) ||
        !sign_block(k,UINT64_MAX,header)) return RESOURCE;
    memcpy(out+32,k->tag,32);
    out+=64;
    for (uint64_t i=0;;i++) {
        uint32_t n=len>block_size ? block_size : len;
        memcpy(out+32,&n,4);
        if (n) memcpy(out+36,p,n);
        if (!sign_block(k,i,(slice){out+32,4+n})) return RESOURCE;
        memcpy(out,k->tag,32);
        out+=36+n;
        if (!n) break;
        len-=n;
        p+=n;
    }
    return out==e->encoded.p+total ? OK : INVALID;
}

static enum result decode(slice file, const slice *password, keys *k, query *q) {
    static const byte aes_uuid[]="\x31\xc1\xf2\xe6\xbf\x71\x43\x50\xbe\x58\x05\x21\x6a\xfc\x5a\xff";
    static const byte cha_uuid[]="\xd6\x03\x8a\x2b\x8b\x6f\x4c\xb5\xa5\x24\x33\x9a\x31\xdb\xb5\x9a";
    byte *start=take(&file,12);
    if (!start || u64(start)!=UINT64_C(0xb54bfb679aa2d903)) return INVALID;
    if (u32(start+8)<0x40000 || u32(start+8)>0x40001) return UNSUPPORTED;
    slice fields[13]={0};
    for (;;) {
        byte id;
        slice v;
        if (!field(&file,&id,&v)) return INVALID;
        if (!id) {
            if (!marker(v)) return INVALID;
            break;
        }
        if (id>=13 || fields[id].p) return INVALID;
        fields[id]=v;
    }
    if (fields[2].n!=16 || fields[3].n!=4 || fields[4].n!=32 || !fields[11].n)
        return INVALID;
    bool chacha=!memcmp(fields[2].p,cha_uuid,16);
    if ((!chacha && memcmp(fields[2].p,aes_uuid,16)) ||
        fields[7].n!=(chacha ? 12u : 16u) || u32(fields[3].p)>1) return UNSUPPORTED;
    slice header={start,file.p-start};
    byte *hash=take(&file,64);
    if (!hash || !digest(k->tag,32,NULL,start,header.n,NULL,0) ||
        crypto_verify32(k->tag,hash)) return INVALID;
    if (!active_query(q)) return EXPIRED;
    if (password) {
        enum result result=authenticate(k,*password,fields[4],fields[11],false,q->consume_auth_input);
        if (result!=OK) return result;
    }
#ifdef LK_TEST_READ_PAUSE
    extern void test_decode_pause(bool initial);
    test_decode_pause(password!=NULL);
#endif
    if (!active_query(q)) return EXPIRED;
    if (!verify(k,UINT64_MAX,hash+32,header)) return AUTH;

    byte *payload=file.p;
    ULONG length=0;
    for (uint64_t i=0;;++i) {
        if (!active_query(q)) return EXPIRED;
        byte *tag=take(&file,36);
        if (!tag || i>65536) return INVALID;
        uint32_t n=u32(tag+32);
        byte *p=take(&file,n);
        if (!p || !verify(k,i,tag,(slice){tag+32,(size_t)n+4})) return INVALID;
        if (!n) break;
        memmove(payload+length,p,n);
        length+=n;
    }
    if (file.n || !length) return INVALID;
    if (!active_query(q)) return EXPIRED;
#ifdef LK_TEST_READ_PAUSE
    extern void test_decode_payload(void);
    test_decode_payload();
#endif
    if (chacha)
        crypto_chacha20_ietf(payload,payload,length,k->vault->cipher,fields[7].p,0);
    else if (length%16 || !aes(k->vault->cipher,fields[7].p,payload,&length,0,false)) return INVALID;
    if (!password && q->consume_auth_input) {
        crypto_wipe(k->vault,sizeof *k->vault);
#ifdef LK_TEST_CLOCK
        extern void test_auth_erased(const volatile byte *,size_t,bool);
        test_auth_erased((const volatile byte *)k->vault,sizeof *k->vault,false);
#endif
    }
    if (!active_query(q)) return EXPIRED;
    if (q->edit) q->edit->version41=u32(start+8)==0x40001;
    slice plain={payload,length};
    enum result r=u32(fields[3].p) ? unpack(plain,k,q) : inner(plain,k,q);
    if (!active_query(q)) return EXPIRED;
    if (r!=OK || !q->edit) return r;
    if (!password) return AUTH;
    return encode(k,q->edit,header,fields,q->edit->rekey ? q->edit->replacement : *password,chacha);
}

bool vault_digest(slice file, byte hash[32]) {
    return file.n<=64*1024*1024 && digest(hash,32,NULL,file.p,file.n,NULL,0);
}

enum result read_kdbx(slice file, const slice *password, vault_key *key, query *q) {
    if (q->consume_auth_input && q->edit) return BAD_COMMAND;
    if (file.n>64*1024*1024 || (password && password->n>65536)) return RESOURCE;
    keys *k=locked_alloc(sizeof *k);
    if (!k) return RESOURCE;
    k->vault=key;
    enum result result=decode(file,password,k,q);
    locked_free(k);
    return result;
}

// New databases use KDBX 4.1, AES-256-CBC, gzip and Argon2id v1.3.
// Header and dictionary integers are little-endian on both supported targets.
enum result create_kdbx(slice password,slice *output) {
    static const byte dictionary[] =
        "\x00\x01"
        "\x42\x05\0\0\0$UUID\x10\0\0\0"
        "\x9e\x29\x8b\x19\x56\xdb\x47\x73\xb2\x3d\xfc\x3e\xc6\xf0\xa1\xe6"
        "\x42\x01\0\0\0S\x20\0\0\0"
        "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"
        "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"
        "\x05\x01\0\0\0I\x08\0\0\0\x03\0\0\0\0\0\0\0"
        "\x05\x01\0\0\0M\x08\0\0\0\0\0\0\x04\0\0\0\0"
        "\x04\x01\0\0\0P\x04\0\0\0\x01\0\0\0"
        "\x04\x01\0\0\0V\x04\0\0\0\x13\0\0\0"
        "\0";
    static const byte aes_id[]="\x31\xc1\xf2\xe6\xbf\x71\x43\x50\xbe\x58\x05\x21\x6a\xfc\x5a\xff";
    if (!password.p || !password.n || password.n>16384 || memchr(password.p,0,password.n))
        return BAD_COMMAND;
    byte header[128+sizeof dictionary]={3,217,162,154,103,251,75,181,1,0,4,0};
    slice fields[13]={0};
    uint32_t lengths[13]={[2]=16,[3]=4,[4]=32,[7]=16,[11]=sizeof dictionary-1};
    size_t used=12;
    for (byte i=1;i<13;i++) {
        if (!lengths[i]) continue;
        header[used++]=i;
        memcpy(header+used,&lengths[i],4);
        used+=4;
        fields[i]=(slice){header+used,lengths[i]};
        used+=lengths[i];
    }
    memcpy(fields[2].p,aes_id,16);
    fields[3].p[0]=1;
    memcpy(fields[11].p,dictionary,sizeof dictionary-1);
    memcpy(header+used,"\0\x04\0\0\0\r\n\r\n",9);
    used+=9;

    keys *k=locked_alloc(sizeof *k);
    vault_key *vault=locked_alloc(sizeof *vault);
    edit_plan e={0};
    slice verify={0};
    query tree={.tree=true,.capacity=4096,.data=locked_alloc(4096)};
    enum result r=RESOURCE;
    if (!k || !vault || !tree.data) goto done;
    k->vault=vault;
    byte root[16];
    if (!random_bytes((slice){root,16}) || !empty_document(root,&e.plain)) goto done;
    // 9 bytes for the stream cipher ID, then 5 bytes for the stream key field.
    if (!random_bytes((slice){e.plain.p+14,64})) goto done;
    r=encode(k,&e,(slice){header,used},fields,password,false);
    if (r!=OK) goto done;
    verify=(slice){locked_alloc(e.encoded.n),e.encoded.n};
    if (!verify.p) {r=RESOURCE;goto done;}
    memcpy(verify.p,e.encoded.p,verify.n);
    r=read_kdbx(verify,&password,vault,&tree);
    if (r==OK && (!tree.used || tree.data[0]!='G')) r=INVALID;
    if (r==OK) { *output=e.encoded;e.encoded.p=NULL; }
done:
    locked_free(tree.data);
    locked_free(verify.p);
    locked_free(e.encoded.p);
    locked_free(e.plain.p);
    locked_free(vault);
    locked_free(k);
    return r;
}

bool random_id(char out[33]) {
    byte id[16];
    const char *digits="0123456789abcdef";
    if (!random_bytes((slice){id,sizeof id})) return false;
    for (unsigned i=0;i<16;i++) {
        out[i*2]=digits[id[i]>>4];
        out[i*2+1]=digits[id[i]&15];
    }
    out[32]=0;
    return true;
}
