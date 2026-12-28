#ifdef _WIN32
#include <bcrypt.h>
static bool random_nonce(byte p[24]){return BCryptGenRandom(NULL,p,24,BCRYPT_USE_SYSTEM_PREFERRED_RNG)==0;}
#define pathlen wcslen
#else
static bool random_nonce(byte p[24]){return !getentropy(p,24);}
#define pathlen strlen
#endif
static slice read_file(const pathchar *path){
    slice s={0};
    FILE *f=open_file(path,false);
    if(!f)return s;
    if(!fseek(f,0,SEEK_END)){
        long len=ftell(f);
        if(len>0&&len<=64*1024*1024&&!fseek(f,0,SEEK_SET)){
            s.p=locked_alloc(len);
            if(s.p&&fread(s.p,1,len,f)==(size_t)len&&fgetc(f)==EOF&&!ferror(f))s.n=len;
            else{locked_free(s.p);s.p=NULL;}
        }
    }
    fclose(f);return s;
}
static bool same_file(const pathchar *path,const byte expected[32]){
    slice s=read_file(path);
    byte hash[32];
    bool ok=s.p&&vault_digest(s,hash)&&!crypto_verify32(hash,expected);
    locked_free(s.p);return ok;
}
static bool create_file(const pathchar *path,slice data){
    FILE *f=open_file(path,true);
    if(!f)return false;
    bool ok=fwrite(data.p,1,data.n,f)==data.n&&!fflush(f)&&flush_file(f);
    if(fclose(f))ok=false;
    if(!ok)unlink_file(path);
    return ok;
}
static pathchar *sibling(const pathchar *path,const char *suffix){
    size_t n=pathlen(path);
    pathchar *out=calloc(n+strlen(suffix)+1,sizeof *out);
    if(!out)return NULL;
    memcpy(out,path,n*sizeof *out);
    while(*suffix)out[n++]=*suffix++;
    return out;
}
// Preserve an encrypted recovery copy on replacement. Never overwrite an existing backup.
static int publish(const pathchar *path,slice data,const byte *base){
    byte digest[32],r[24];
    if(!vault_digest(data,digest))return INVALID;
    if(!base)return create_file(path,data)&&same_file(path,digest)?OK:IO_ERROR;
    if(!same_file(path,base))return CHANGED;
    if(!random_nonce(r))return RESOURCE;
    char suffix[48];
    snprintf(suffix,sizeof suffix,".lk-%02x%02x%02x%02x%02x%02x",r[0],r[1],r[2],r[3],r[4],r[5]);
    pathchar *tmp=sibling(path,suffix);
    strcat(suffix,".bak");
    pathchar *backup=sibling(path,suffix);
    int result=IO_ERROR;
    if(tmp&&backup&&create_file(tmp,data)){
        if(!same_file(tmp,digest))unlink_file(tmp);
        else if(!same_file(path,base)){result=CHANGED;unlink_file(tmp);}
        else if(replace_file(tmp,path,backup)){
            if(!same_file(backup,base))result=CHANGED;
            else if(same_file(path,digest))result=OK;
        }else unlink_file(tmp);
    }
    free(tmp);free(backup);return result;
}
