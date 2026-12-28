#include "codec.h"
#include <expat.h>
#include <monocypher.h>
#include <stdio.h>
#include "kdbx.h"

typedef struct {
    XML_Parser parser;
    query *q;
    byte *stream, *text, *value;
    size_t pos, used, cap;
    unsigned depth, entry, pair, history;
    bool protected, capture, root, group, meta;
    char uuid[33], key[1025];
    byte folders[129];
    char folder_id[33];
    size_t entry_begin,element_begin,pair_begin;
    unsigned version,preview_depth;
    bool binary,has_ref;
    unsigned custom_depth;
    size_t item_begin;
    bool restore_key;
    uint32_t ref;
    bool preview_uuid;
    enum result error;
} reader;

static void fail(reader *r,enum result e) {
    r->error=e;
    XML_StopParser(r->parser,XML_FALSE);
}

static void XMLCALL reject_dtd(void *ctx,const char *name,const char *sys,
                               const char *pub,int subset) {
    (void)name; (void)sys; (void)pub; (void)subset;
    fail(ctx,INVALID);
}

static void XMLCALL begin(void *ctx,const char *name,const char **attrs) {
    reader *r=ctx;
    if (++r->depth>128 || r->capture) { fail(r,INVALID); return; }
    if (r->depth==2) r->meta=!strcmp(name,"Meta");
    if (r->meta && r->depth==3 && r->q->master_changed && !strcmp(name,"MasterKeyChanged")) {
        if (r->q->master_changed->begin) { fail(r,INVALID); return; }
        r->q->master_changed->begin=XML_GetCurrentByteIndex(r->parser);
    }
    if (r->depth==1 && strcmp(name,"KeePassFile")) { fail(r,INVALID); return; }
    if (r->depth==2 && !strcmp(name,"Root")) r->root=true;
    if (r->root && r->depth==3 && !strcmp(name,"Group")) r->group=true;
    if (r->q->tree && r->group && !r->entry && !strcmp(name,"Group")) {
        if (r->depth>3 && r->folders[r->depth-1]!=3) { fail(r,INVALID); return; }
        r->folders[r->depth]=1;
    }
    if (!r->history && !strcmp(name,"History")) r->history=r->depth;
    if (!r->history && r->group && !strcmp(name,"Entry")) {
        if (r->entry) { fail(r,INVALID); return; }
        r->entry=r->depth;
        r->entry_begin=XML_GetCurrentByteIndex(r->parser);
        r->version=0;
        r->uuid[0]=0;
    }
    edit_plan *edit=r->q->edit;
    if (r->history && r->depth==r->history+1 && !strcmp(name,"Entry")) {
        r->version++;
        if ((r->q->revision || r->q->preview==r->version) && r->entry && r->history==r->entry+1 &&
            !_stricmp(r->uuid,r->q->uuid)) {
            r->preview_depth=r->depth;
            r->preview_uuid=false;
        }
    }
    if (edit && r->entry && !_stricmp(r->uuid,r->q->uuid)) {
        size_t at=XML_GetCurrentByteIndex(r->parser);
        if (edit->ordinal && r->history && r->version==edit->ordinal) {
            if (r->depth==r->history+1 && !strcmp(name,"Entry")) edit->previous.begin=at;
            if (r->depth==r->history+3 && !strcmp(name,"LastModificationTime"))
                edit->previous_time.begin=at;
            if (r->depth>r->history && !strcmp(name,"History")) { fail(r,UNSUPPORTED); return; }
        }
        if (r->depth==r->entry+1 && !strcmp(name,"History")) {
            if (edit->history.begin) { fail(r,INVALID); return; }
            edit->history.begin=at;
            edit->history_body.begin=at+XML_GetCurrentByteCount(r->parser);
        }
        if (r->depth==r->entry+2 && !strcmp(name,"LastModificationTime")) {
            if (edit->modified.begin) { fail(r,INVALID); return; }
            edit->modified.begin=at;
        }
    }
    bool target=r->entry && r->q->uuid && !_stricmp(r->uuid,r->q->uuid);
    if (target && (r->q->revision || (edit && edit->record_restore))) {
        if (r->depth==r->entry+1 && !strcmp(name,"CustomData") && edit) {
            if(edit->custom.begin){fail(r,INVALID);return;}
            edit->custom.begin=XML_GetCurrentByteIndex(r->parser);
        }
        if (r->history && r->depth==r->history+2 && !strcmp(name,"CustomData"))
            r->custom_depth=r->depth;
        if (r->custom_depth && r->depth==r->custom_depth+1 && !strcmp(name,"Item")){
            r->item_begin=XML_GetCurrentByteIndex(r->parser);
            r->restore_key=false;
        }
    }
    unsigned owner=(r->q->preview || r->preview_depth) ? r->preview_depth : r->entry;
    if (owner && r->depth==owner+1 && (!strcmp(name,"String") ||
        ((r->q->binary || r->q->list_binaries || r->q->revision) && !strcmp(name,"Binary")))) {
        r->binary=!strcmp(name,"Binary");
        r->has_ref=false;
        r->pair=r->depth;
        r->pair_begin=XML_GetCurrentByteIndex(r->parser);
        r->key[0]=0;
    }
    r->protected=false;
    if (r->binary && r->pair && r->depth==r->pair+1 && !strcmp(name,"Value")) {
        for (const char **a=attrs;*a;a+=2) if (!strcmp(a[0],"Ref")) {
            if (!*a[1]) {fail(r,INVALID);return;}
            r->ref=0;
            for(const char *c=a[1];*c;c++){
                if (*c<'0'||*c>'9'||r->ref>10000000) {fail(r,INVALID);return;}
                r->ref=r->ref*10+(*c-'0');
            }
            r->has_ref=true;
        }
    }
    for (; *attrs; attrs+=2)
        if (!strcmp(attrs[0],"Protected") && !_stricmp(attrs[1],"True")) r->protected=true;
    r->capture=r->protected ||
        (r->custom_depth && r->item_begin && r->depth==r->custom_depth+2 &&
         (!strcmp(name,"Key") || !strcmp(name,"Value"))) ||
        (r->q->revision && target && r->depth==r->entry+2 && !strcmp(name,"LastModificationTime")) ||
        (r->q->transform && r->meta && r->depth==3 &&
         (!strcmp(name,"HistoryMaxItems") || !strcmp(name,"HistoryMaxSize"))) ||
        (r->q->catalog && ((r->meta && r->depth==3 && !strcmp(name,"RecycleBinUUID")) ||
          (r->folders[r->depth-1] && !strcmp(name,"EnableSearching")))) ||
        (r->history && r->depth==r->history+3 && r->q->uuid && !r->q->field &&
         !strcmp(name,"LastModificationTime")) ||
        (r->folders[r->depth-1] && (!strcmp(name,"UUID") || !strcmp(name,"Name"))) ||
        (r->entry && r->depth==r->entry+1 && !strcmp(name,"UUID")) ||
        (r->preview_depth && r->depth==r->preview_depth+1 && !strcmp(name,"UUID")) ||
        (r->pair && r->depth==r->pair+1 && (!strcmp(name,"Key") || !strcmp(name,"Value")));
    r->used=0;
    r->element_begin=XML_GetCurrentByteIndex(r->parser);
}

static void XMLCALL chars(void *ctx,const char *text,int n) {
    reader *r=ctx;
    if (!r->capture || r->error) return;
    if ((size_t)n>r->cap-r->used) { fail(r,INVALID); return; }
    memcpy(r->text+r->used,text,n);
    r->used+=n;
}

static bool base64(reader *r,byte *out,codec_size *n) {
    if (!r->used) { *n=0; return true; }
    return decode64(r->text,r->used,out,n);
}

static void emit(reader *r,byte *p,size_t n) {
    query *q=r->q;
    if (n>q->capacity-q->used) {
        size_t cap=q->capacity;
        while (cap<q->used+n && cap<64u*1024*1024) cap*=2;
        if (cap<q->used+n) { fail(r,RESOURCE); return; }
        void *next=locked_resize(q->data,cap);
        if (!next) { fail(r,RESOURCE); return; }
        q->data=next;
        q->capacity=cap;
    }
    memcpy(q->data+q->used,p,n);
    q->used+=n;
}

static void binary_value(reader *r) {
    query *q=r->q;
    if (q->list_binaries && !strpbrk(r->key,"\r\n\t")) {
        emit(r,(byte*)"B",1);
        emit(r,(byte*)r->key,strlen(r->key));
        emit(r,(byte*)"\n",1);
    }
    if (!q->binary || !q->uuid || !q->field || _stricmp(r->uuid,q->uuid) || strcmp(r->key,q->field)) return;
    ++q->matches;
    if (q->edit) return;
    if (!r->has_ref) {fail(r,UNSUPPORTED);return;}
    slice data=q->inner_header;
    unsigned index=0;
    while(data.n>=5){
        uint32_t len;
        memcpy(&len,data.p+1,4);
        if(len>data.n-5)break;
        if(data.p[0]==3 && index++==r->ref && len){
            emit(r,data.p+6,len-1);return;
        }
        data.p+=5+len;data.n-=5+len;
    }
    fail(r,INVALID);
}

static bool uuid_text(reader *r,char out[33]) {
    byte id[16];
    codec_size len=16;
    if (r->protected || !base64(r,id,&len) || len!=16) return false;
    out[32]=0;
    const char *hex="0123456789abcdef";
    for (size_t i=0;i<16;i++) {
        out[2*i]=hex[id[i]>>4];
        out[2*i+1]=hex[id[i]&15];
    }
    return true;
}

static void value(reader *r,const char *name) {
    byte *p=r->text;
    size_t n=r->used;
    // Every protected value, including history and skipped entries, advances one stream.
    if (r->protected) {
        size_t skip=r->pos%64;
        codec_size len=r->cap;
        if (!base64(r,r->value+skip,&len)) { fail(r,INVALID); return; }
        memset(r->value,0,skip);
        crypto_chacha20_ietf(r->value,r->value,skip+len,r->stream,r->stream+32,r->pos/64);
        r->pos+=len;
        p=r->value+skip;
        n=len;
        if (r->q->transform && len) {
            // Rewrite only canonical Base64 text in a separate locked copy.
            // Expat's input must remain untouched while parsing.
            size_t at=XML_GetCurrentByteIndex(r->parser);
            codec_size out=r->used+1;
            if (at>r->cap || at<r->used ||
                memcmp(r->q->transform+at-r->used,r->text,r->used) ||
                !encode64(p,len,r->text,&out) || out!=r->used) {
                fail(r,UNSUPPORTED); return;
            }
            memcpy(r->q->transform+at-r->used,r->text,r->used);
        }
    }
    if (r->q->transform && r->meta && r->depth==3 &&
        (!strcmp(name,"HistoryMaxItems") || !strcmp(name,"HistoryMaxSize"))) {
        while (n && (p[0]==' ' || p[0]=='\t' || p[0]=='\n' || p[0]=='\r')) {++p;--n;}
        while (n && (p[n-1]==' ' || p[n-1]=='\t' || p[n-1]=='\n' || p[n-1]=='\r')) --n;
        bool limited=n && *p!='-';
        bool items=!strcmp(name,"HistoryMaxItems");
        if (n && (*p=='+' || *p=='-')) {++p;--n;}
        if (!n) {fail(r,INVALID);return;}
        bool zero=true;
        uint64_t limit=0,maximum=items ? INT32_MAX : INT64_MAX;
        for (size_t i=0;i<n;i++) {
            if (p[i]<'0' || p[i]>'9') {fail(r,INVALID);return;}
            if (p[i]!='0') zero=false;
            if (limited) {
                unsigned digit=p[i]-'0';
                if (limit>(maximum-digit)/10) {fail(r,INVALID);return;}
                limit=10*limit+digit;
            }
        }
        if (zero) r->q->no_backup=true;
        if (limited && items) r->q->history_limit=(unsigned)limit;
        if (limited && !items) r->q->history_bytes=limit;
        return;
    }
    if (r->q->catalog && r->meta && r->depth==3 && !strcmp(name,"RecycleBinUUID")) {
        char id[33];
        if (!uuid_text(r,id)) {fail(r,INVALID);return;}
        emit(r,(byte *)"R",1);
        emit(r,(byte *)id,32);
        emit(r,(byte *)"\n",1);
        return;
    }
    byte *parent=&r->folders[r->depth-1];
    if (*parent && !r->entry) {
        if (!strcmp(name,"UUID")) {
            if (*parent!=1 || !uuid_text(r,r->folder_id)) { fail(r,INVALID); return; }
            *parent=2;
        } else if (!strcmp(name,"Name")) {
            if (*parent!=2) { fail(r,INVALID); return; }
            for (size_t i=0;i<n;i++) if (p[i]<32 || p[i]==127) p[i]=' ';
            emit(r,(byte *)"G",1);
            emit(r,(byte *)r->folder_id,32);
            emit(r,(byte *)"\t",1);
            emit(r,p,n);
            emit(r,(byte *)"\n",1);
            *parent=3;
        } else if (r->q->catalog && !strcmp(name,"EnableSearching")) {
            if (n==5 && !memcmp(p,"False",5)) emit(r,(byte *)"S0\n",3);
            if (n==4 && !memcmp(p,"True",4)) emit(r,(byte *)"S1\n",3);
        }
        return;
    }
    if (r->custom_depth && r->item_begin && r->depth==r->custom_depth+2) {
        if (!strcmp(name,"Key"))
            r->restore_key=n==strlen(LK_RESTORE_KEY)&&!memcmp(p,LK_RESTORE_KEY,n);
        if (!strcmp(name,"Value") && r->restore_key && r->q->revision &&
            !r->q->revision(r->version,NULL,(slice){p,n},false,true))fail(r,INVALID);
        return;
    }
    if (((r->history && r->depth==r->history+3) ||
         (r->q->revision && r->depth==r->entry+2)) && r->q->uuid && !r->q->field &&
        !r->q->edit && !_stricmp(r->uuid,r->q->uuid) && !strcmp(name,"LastModificationTime")) {
        uint64_t seconds;
        codec_size len=sizeof seconds;
        if (!base64(r,(byte *)&seconds,&len) || len!=8 || seconds<50491123200ULL ||
            seconds>315537897599ULL) { fail(r,INVALID); return; }
#ifdef _WIN32
        ULARGE_INTEGER ticks={.QuadPart=(seconds-50491123200ULL)*10000000};
        FILETIME ft={ticks.LowPart,ticks.HighPart};
        SYSTEMTIME time;
        if (!FileTimeToSystemTime(&ft,&time)) {fail(r,INVALID); return;}
        char line[64];
        int used=snprintf(line,sizeof line,"%u\t%04u-%02u-%02uT%02u:%02u:%02uZ\n",
            r->version,time.wYear,time.wMonth,time.wDay,time.wHour,time.wMinute,time.wSecond);
#else
        time_t stamp=(time_t)seconds-INT64_C(62135596800);
        struct tm utc;
        if (!gmtime_r(&stamp,&utc)) {fail(r,INVALID);return;}
        char line[64];
        int used=snprintf(line,sizeof line,"%u\t%04d-%02d-%02dT%02d:%02d:%02dZ\n",
            r->version,utc.tm_year+1900,utc.tm_mon+1,utc.tm_mday,utc.tm_hour,utc.tm_min,utc.tm_sec);
#endif
        if (r->q->revision) {
            if (!r->q->revision(r->preview_depth?r->version:0,NULL,
                   (slice){(byte*)line,used},false,false))fail(r,RESOURCE);
        } else emit(r,(byte *)line,used);
    }
    if (r->preview_depth && r->depth==r->preview_depth+1 && !strcmp(name,"UUID")) {
        char id[33];
        if (r->preview_uuid || !uuid_text(r,id) || _stricmp(id,r->uuid)) {fail(r,INVALID);return;}
        r->preview_uuid=true;
        return;
    }
    if ((r->history && !r->preview_depth) || !r->entry) return;
    if (r->depth==r->entry+1 && !strcmp(name,"UUID")) {
        if (r->uuid[0] || !uuid_text(r,r->uuid)) {
            fail(r,INVALID); return;
        }
    }
    if (!r->pair || r->depth!=r->pair+1) return;
    if (!strcmp(name,"Key")) {
        if (!n || r->key[0] || n>=sizeof r->key || memchr(p,0,n)) { fail(r,INVALID); return; }
        memcpy(r->key,p,n);
        r->key[n]=0;
    } else if (!strcmp(name,"Value")) {
        if (!r->uuid[0] || !r->key[0]) { fail(r,INVALID); return; }
        query *q=r->q;
        if (q->revision && !_stricmp(r->uuid,q->uuid)) {
            if(r->binary && r->has_ref){p=(byte*)&r->ref;n=sizeof r->ref;}
            if(!q->revision(r->preview_depth?r->version:0,r->key,(slice){p,n},r->binary,r->protected))
                fail(r,RESOURCE);
            return;
        }
        if (r->binary) {binary_value(r);return;}
        if (q->binary) return;
        if (q->uuid) {
            if (q->field && !_stricmp(r->uuid,q->uuid) && !strcmp(r->key,q->field)) {
                ++q->matches;
                if (q->edit) {
                    q->edit->value.begin=r->element_begin;
                    q->edit->value.end=XML_GetCurrentByteIndex(r->parser)+XML_GetCurrentByteCount(r->parser);
                    q->edit->protect=q->edit->generate || r->protected;
                } else emit(r,p,n);
            }
        } else if (q->catalog) {
            char tag=!strcmp(r->key,"Title") ? 'T' : !strcmp(r->key,"UserName") ? 'U' :
                     !strcmp(r->key,"URL") ? 'W' : 0;
            if (!strpbrk(r->key,"\r\n\t")) {
                emit(r,(byte *)"K",1);
                emit(r,(byte *)r->key,strlen(r->key));
                emit(r,(byte *)"\n",1);
            }
            if (tag) {
                for (size_t i=0;i<n;i++) if (p[i]<32 || p[i]==127) p[i]=' ';
                emit(r,(byte *)&tag,1);
                emit(r,p,n);
                emit(r,(byte *)"\n",1);
            }
        } else if ((!q->transform || q->tree) && !strcmp(r->key,"Title")) {
            for (size_t i=0;i<n;i++) if (p[i]<32 || p[i]==127) p[i]=' ';
            emit(r,p,n);
        }
    }
}

static void XMLCALL end(void *ctx,const char *name) {
    reader *r=ctx;
    if (r->error) return;
    if (r->capture) {
        value(r,name);
        r->capture=false;
        if (r->error) return;
        if (r->entry && r->depth==r->entry+1 && !strcmp(name,"UUID") && !r->q->uuid &&
            (!r->q->transform || r->q->tree)) {
            if (r->q->tree) emit(r,(byte *)"E",1);
            emit(r,(byte *)r->uuid,32);
            emit(r,(byte *)(r->q->catalog ? "\n" : "\t"),1);
        }
    }
    edit_plan *edit=r->q->edit;
    if (r->custom_depth && r->depth==r->custom_depth+1 && !strcmp(name,"Item")){
        if (edit && edit->record_restore && edit->ordinal==r->version && r->restore_key){
            edit->restore_item=(span){r->item_begin,XML_GetCurrentByteIndex(r->parser)+XML_GetCurrentByteCount(r->parser)};
        }
        r->item_begin=0;r->restore_key=false;
    }
    if (r->depth==r->custom_depth) r->custom_depth=0;
    if (edit && r->entry && !_stricmp(r->uuid,r->q->uuid)) {
        size_t at=XML_GetCurrentByteIndex(r->parser);
        size_t after=at+XML_GetCurrentByteCount(r->parser);
        if (edit->record_restore && r->depth==r->entry+1 && !strcmp(name,"CustomData"))
            edit->custom.end=at;
        if (edit->ordinal && r->history && r->version==edit->ordinal) {
            if (r->depth==r->history+1 && !strcmp(name,"Entry")) {
                edit->previous_close=at;
                edit->previous.end=after;
            }
            if (r->depth==r->history+3 && !strcmp(name,"LastModificationTime"))
                edit->previous_time.end=after;
        }
        if (r->depth==r->entry+1 && !strcmp(name,"History")) {
            edit->history_body.end=at;
            edit->history.end=after;
        }
        if (r->depth==r->entry+2 && !strcmp(name,"LastModificationTime"))
            edit->modified.end=after;
        if (edit->remove_field && edit->binary && r->depth==r->pair && !strcmp(name,"Binary") &&
            !strcmp(r->key,r->q->field)) edit->value=(span){r->pair_begin,after};
        if (edit->remove_field && !edit->binary && r->depth==r->pair && !strcmp(name,"String") &&
            !strcmp(r->key,r->q->field)) {
            if (edit->value.begin<=r->pair_begin || edit->value.end>at) {fail(r,INVALID);return;}
            edit->value=(span){r->pair_begin,after};
        }
        if (r->depth==r->entry) {
            edit->entry=(span){r->entry_begin,after};
            edit->entry_close=at;
            edit->found++;
        }
    }
    if (r->depth==r->pair) r->pair=0;
    if (r->depth==r->entry) {
        if (!r->uuid[0]) { fail(r,INVALID); return; }
        if (r->q->uuid && !r->q->field && !_stricmp(r->uuid,r->q->uuid)) ++r->q->matches;
        if (!r->q->uuid && (!r->q->transform || r->q->tree)) emit(r,(byte *)"\n",1);
        r->entry=0;
    }
    if (r->depth==r->preview_depth) {
        if (!r->preview_uuid) {fail(r,INVALID);return;}
        r->preview_depth=0;
    }
    if (r->depth==r->history) r->history=0;
    if (r->folders[r->depth]) {
        if (r->folders[r->depth]!=3) { fail(r,INVALID); return; }
        emit(r,(byte *)"-\n",2);
        r->folders[r->depth]=0;
    }
    if (r->depth==3) r->group=false;
    if (r->depth==2) r->root=false;
    if (r->meta && r->depth==3 && r->q->master_changed && !strcmp(name,"MasterKeyChanged"))
        r->q->master_changed->end=XML_GetCurrentByteIndex(r->parser)+XML_GetCurrentByteCount(r->parser);
    if (r->meta && r->depth==2 && r->q->master_changed && !r->q->master_changed->begin) {
        size_t pos=XML_GetCurrentByteIndex(r->parser);
        *r->q->master_changed=(span){pos,pos};
    }
    --r->depth;
}

enum result entries(slice xml,byte stream[64],query *q) {
    if (q->preview && (!q->uuid || !q->field || q->edit || q->tree)) return BAD_COMMAND;
    reader *r=locked_alloc(sizeof *r);
    if (!r) return RESOURCE;
    r->q=q;
    r->stream=stream;
    r->cap=xml.n;
    r->text=locked_alloc(xml.n+1);
    r->value=locked_alloc(xml.n+64);
    XML_Memory_Handling_Suite mem={locked_alloc,locked_resize,locked_free};
    r->parser=XML_ParserCreate_MM("UTF-8",&mem,NULL);
    enum result result=RESOURCE;
    if (r->parser && r->text && r->value) {
        XML_SetUserData(r->parser,r);
        XML_SetStartDoctypeDeclHandler(r->parser,reject_dtd);
        XML_SetElementHandler(r->parser,begin,end);
        XML_SetCharacterDataHandler(r->parser,chars);
        size_t offset=0;
        enum XML_Status status;
        do {
            size_t n=xml.n-offset;
            if (q->still_active && n>65536) n=65536;
            status=XML_Parse(r->parser,(char *)xml.p+offset,(int)n,offset+n==xml.n);
            offset+=n;
#ifdef LK_TEST_READ_PAUSE
            test_progress("XML",offset);
#endif
        } while (status==XML_STATUS_OK && offset<xml.n && active_query(q));
        if (!active_query(q)) result=EXPIRED;
        else if (status!=XML_STATUS_OK)
            result=r->error ? r->error : INVALID;
        else if (q->edit && q->edit->add_field)
            result=!q->matches && q->edit->found==1 ? OK : NOT_FOUND;
        else result=q->uuid && q->matches!=1 ? NOT_FOUND : OK;
    }
    if (r->parser) XML_ParserFree(r->parser);
    locked_free(r->text);
    locked_free(r->value);
    locked_free(r);
    return result;
}
