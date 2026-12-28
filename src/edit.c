// XML splices preserve unknown metadata, binary references and prior history.
// Only the unwrapped temporary document contains Base64 of clear values.
#include "codec.h"
#include "history_limit.h"
#include <string.h>
#include <stdio.h>
#include "kdbx.h"

typedef struct { slice out; size_t cap; } builder;
static bool append(builder *b,const void *p,size_t n) {
    if (n>b->cap-b->out.n) return false;
    if (n) memcpy(b->out.p+b->out.n,p,n);
    b->out.n+=n;
    return true;
}
static bool literal(builder *b,const char *s) { return append(b,s,strlen(s)); }
static bool copy(builder *b,slice xml,size_t start,size_t end) {
    return start<=end && end<=xml.n && append(b,xml.p+start,end-start);
}
static bool base64(builder *b,slice input) {
    if (!input.n) return true;
    codec_size n=b->cap-b->out.n;
    if (!encode64(input.p,input.n,b->out.p+b->out.n,&n)) return false;
    b->out.n+=n;
    return true;
}
static bool replacement(builder *b,const edit_plan *e) {
    slice s=e->replacement;
#ifdef _WIN32
    if (s.n && (!MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,(char *)s.p,s.n,NULL,0) ||
                memchr(s.p,0,s.n))) return false;
#else
    if (s.n && memchr(s.p,0,s.n)) return false;
#endif
    if (e->protect) {
        if (!literal(b,"<Value Protected=\"True\">") || !base64(b,s)) return false;
    } else {
        if (!literal(b,"<Value>")) return false;
        for (size_t i=0;i<s.n;i++) {
            const char *escape=s.p[i]=='&' ? "&amp;" : s.p[i]=='<' ? "&lt;" :
                               s.p[i]=='>' ? "&gt;" : s.p[i]=='\r' ? "&#13;" : NULL;
            if (!(escape ? literal(b,escape) : append(b,s.p+i,1))) return false;
        }
    }
    return literal(b,"</Value>");
}

static bool timestamp(builder *b) {
#ifdef _WIN32
    FILETIME now;
    GetSystemTimeAsFileTime(&now);
    uint64_t seconds=(((uint64_t)now.dwHighDateTime<<32)|now.dwLowDateTime)/10000000
                     +UINT64_C(50491123200); // 0001 to the Windows epoch, 1601
#else
    uint64_t seconds=(uint64_t)time(NULL)+UINT64_C(62135596800);
#endif
    return base64(b,(slice){(byte *)&seconds,8});
}
static bool modified(builder *b) {
    return literal(b,"<LastModificationTime>") &&
        timestamp(b) && literal(b,"</LastModificationTime>");
}

// Only the pre-restore history entry carries this metadata. Never put it in
// user fields or propagate an old action when that snapshot is restored.
static bool archive_range(builder *b,slice xml,const edit_plan *e,size_t from,size_t to,
                          const char *marker,size_t *inserted) {
    size_t pos=e->custom.begin?e->custom.end:e->entry_close;
    if(!e->record_restore||pos<from||pos>=to)return copy(b,xml,from,to);
    bool empty=e->custom.begin&&pos>=2&&xml.p[pos-2]=='/'&&xml.p[pos-1]=='>';
    if(!copy(b,xml,from,empty?e->custom.begin:pos))return false;
    bool wrap=empty||!e->custom.begin;
    if(wrap&&!literal(b,"<CustomData>"))return false;
    *inserted=b->out.n;
    if(!literal(b,marker))return false;
    if(wrap&&!literal(b,"</CustomData>"))return false;
    return copy(b,xml,pos,to);
}

static bool history(builder *b,slice xml,const edit_plan *e) {
    size_t start=b->out.n;
    if (!literal(b,"<History>") || !copy(b,xml,e->history_body.begin,e->history_body.end)) return false;
    char marker[144]={0};
    size_t inserted=0;
    if(e->record_restore){
        if(e->no_backup)return false;
        snprintf(marker,sizeof marker,"<Item><Key>" LK_RESTORE_KEY "</Key><Value>%u</Value></Item>",e->ordinal);
    }
    if (!e->no_backup && (!archive_range(b,xml,e,e->entry.begin,e->history.begin,marker,&inserted) ||
                          !archive_range(b,xml,e,e->history.end,e->entry.end,marker,&inserted)))return false;
    if(e->record_restore&&!inserted)return false;
    if (!literal(b,"</History>")) return false;
    if ((e->history_limit || e->history_bytes) && !e->no_backup) {
        slice part={b->out.p+start,b->out.n-start};
        size_t tail=b->out.n-inserted;
        if (!limit_history(&part,e)) return false;
        if(e->record_restore && (tail>part.n || strlen(marker)>tail ||
            memcmp(part.p+part.n-tail,marker,strlen(marker))))return false;
        b->out.n=start+part.n;
    }
    return true;
}

static bool restore_range(builder *b,slice xml,span skip,size_t start,size_t end){
    if(!skip.begin||skip.begin<start||skip.begin>=end)return copy(b,xml,start,end);
    return skip.end<=end && copy(b,xml,start,skip.begin) && copy(b,xml,skip.end,end);
}
static bool restore(builder *b,slice xml,edit_plan *e) {
    span t=e->previous_time;
    if (!(e->entry.begin<e->history.begin && e->history.begin<=e->history_body.begin &&
          e->history_body.begin<=e->previous.begin && e->previous.begin<t.begin &&
          t.begin<t.end && t.end<=e->previous_close && e->previous_close<e->previous.end &&
          e->previous.end<=e->history_body.end && e->history_body.end<=e->history.end &&
          e->history.end<=e->entry_close && e->entry_close<e->entry.end)) return false;
    return copy(b,xml,0,e->entry.begin) && restore_range(b,xml,e->restore_item,e->previous.begin,t.begin) &&
        modified(b) && restore_range(b,xml,e->restore_item,t.end,e->previous_close) && history(b,xml,e) &&
        copy(b,xml,e->previous_close,e->previous.end) &&
        copy(b,xml,e->entry.end,xml.n);
}

static bool field_change(builder *b,const edit_plan *e) {
    if (e->remove_field) return true;
    if (!e->add_field) return replacement(b,e);
    if (!literal(b,e->binary?"<Binary><Key>":"<String><Key>")) return false;
    for (const char *p=e->add_field;*p;p++) {
        const char *esc=*p=='<' ? "&lt;" : *p=='>' ? "&gt;" : *p=='&' ? "&amp;" : NULL;
        if (esc ? !literal(b,esc) : !append(b,p,1)) return false;
    }
    if (e->binary) {
        char tail[80];
        snprintf(tail,sizeof tail,"</Key><Value Ref=\"%u\"/></Binary>",e->binary_ref);
        return literal(b,tail);
    }
    return literal(b,"</Key>") && replacement(b,e) && literal(b,"</String>");
}

static bool custom_field(const char *key) {
    static const char *standard[]={"Title","UserName","Password","URL","Notes"};
    if (!key || !*key || strlen(key)>1024 || strpbrk(key,"\t\n\r")) return false;
    for (size_t i=0;i<sizeof standard/sizeof *standard;i++)
        if (!strcmp(standard[i],key)) return false;
    return true;
}
static bool update(builder *b,slice xml,edit_plan *e) {
    if (e->ordinal) return restore(b,xml,e);
    if (e->found!=1 || !e->modified.begin || (!e->add_field && !e->value.begin)) return false;
    if (!e->history.begin) {
        e->history=(span){e->entry_close,e->entry_close};
        e->history_body=e->history;
    }
    if (e->add_field) {
        e->value=(span){e->history.begin,e->history.begin};
        e->protect=true;
    }
    // Copy the old entry without its History element into the new history.
    size_t pos=0;
    span first=e->modified, second=e->value;
    bool time_first=first.begin<second.begin;
    if (!time_first) { first=e->value; second=e->modified; }
    if (!(e->entry.begin<first.begin && first.begin<first.end && first.end<=second.begin &&
        (second.begin<second.end || e->add_field) && second.end<=e->history.begin &&
        e->history.begin<=e->history_body.begin && e->history_body.begin<=e->history_body.end &&
        e->history_body.end<=e->history.end && e->history.end<=e->entry_close &&
        e->entry_close<e->entry.end && e->entry.end<=xml.n)) return false;
    if (!copy(b,xml,pos,first.begin) || !(time_first ? modified(b) : field_change(b,e))) return false;
    if (!copy(b,xml,first.end,second.begin) || !(time_first ? field_change(b,e) : modified(b))) return false;
    return copy(b,xml,second.end,e->history.begin) && history(b,xml,e) &&
        copy(b,xml,e->history.end,xml.n);
}

bool renamed_entry(slice xml,edit_plan *edit,slice *result) {
    builder b={.cap=xml.n*2+edit->replacement.n*6+512};
    b.out.p=locked_alloc(b.cap);
    if (!b.out.p || !update(&b,xml,edit)) { locked_free(b.out.p); return false; }
    *result=b.out;
    return true;
}

enum result edit_xml(slice xml,byte old_stream[64],byte new_stream[64],slice prefix,query *q) {
    edit_plan *e=q->edit;
    if (!e->binary && (e->add_field || e->remove_field) && !custom_field(q->field)) return UNSUPPORTED;
    q->transform=locked_alloc(xml.n);
    if (!q->transform) return RESOURCE;
    memcpy(q->transform,xml.p,xml.n);
    query catalog={.tree=true,.transform=q->transform,.capacity=65536};
    if (e->directory || e->operation) {
        catalog.data=locked_alloc(catalog.capacity);
        if (!catalog.data) {locked_free(q->transform); q->transform=NULL; return RESOURCE;}
    }
    span changed={0};
    query rekey={.transform=q->transform,.master_changed=&changed};
    enum result r=entries(xml,old_stream,e->rekey ? &rekey : (e->directory || e->operation) ? &catalog : q);
    e->no_backup=q->no_backup;
    e->history_limit=q->history_limit;
    e->history_bytes=q->history_bytes;
    uint32_t *sizes=NULL;
    e->attachment_sizes=NULL;
    e->attachment_count=0;
    builder b={0};
    if (r!=OK) goto done;
    size_t insert=0;
    if (e->binary && e->add_field) {
        if (strpbrk(e->add_field,"\t\n\r")) {r=INVALID;goto done;}
        while (insert+5<=prefix.n && prefix.p[insert]){
            uint32_t len;
            memcpy(&len,prefix.p+insert+1,4);
            if(len>prefix.n-insert-5){r=INVALID;goto done;}
            if(prefix.p[insert]==3)e->binary_ref++;
            insert+=5+len;
        }
        if(!insert||insert+5>prefix.n){r=INVALID;goto done;}
    }
    if ((q->history_bytes || catalog.history_bytes) && !e->rekey) {
        r=history_attachments(prefix,&sizes,&e->attachment_count);
        if (r!=OK) goto done;
        e->attachment_sizes=sizes;
    }
    if (e->rekey) {
        if (!changed.begin || changed.end<changed.begin || changed.end>xml.n) {r=UNSUPPORTED; goto done;}
        slice raw={q->transform,xml.n};
        b.cap=xml.n+128;
        b.out.p=locked_alloc(b.cap);
        if (!b.out.p) {r=RESOURCE; goto done;}
        if (!copy(&b,raw,0,changed.begin) || !literal(&b,"<MasterKeyChanged>") ||
            !timestamp(&b) || !literal(&b,"</MasterKeyChanged>") ||
            !copy(&b,raw,changed.end,raw.n)) {r=INVALID; goto done;}
    } else if (e->directory || e->operation) {
        r=organize_xml((slice){q->transform,xml.n},&catalog,e,&b.out);
        if (r!=OK) goto done;
    } else {
        if (e->found!=1 || e->entry.end<e->entry.begin) { r=INVALID; goto done; }
        if (e->ordinal && !e->previous.begin) { r=NOT_FOUND; goto done; }
        b.cap=xml.n+e->entry.end-e->entry.begin+(e->binary?0:6*e->replacement.n)+512+(e->add_field ? 6*strlen(e->add_field) : 0);
        b.out.p=locked_alloc(b.cap);
        if (!b.out.p) { r=RESOURCE; goto done; }
        if (!update(&b,(slice){q->transform,xml.n},e)) {r=UNSUPPORTED; goto done;}
    }
    size_t extra=insert?6+e->replacement.n:0;
    if (prefix.n+b.out.n+extra>64u*1024*1024) {r=RESOURCE; goto done;}
    e->plain.n=prefix.n+b.out.n+extra;
    e->plain.p=locked_alloc(e->plain.n+16);
    if (!e->plain.p) {r=RESOURCE; goto done;}
    if(insert){
        // Append a new inner-header binary. Existing IDs may be shared by histories.
        memcpy(e->plain.p,prefix.p,insert);
        byte *p=e->plain.p+insert;
        p[0]=3;p[5]=1;
        uint32_t size=(uint32_t)e->replacement.n+1;
        memcpy(p+1,&size,4);
        if(e->replacement.n)memcpy(p+6,e->replacement.p,e->replacement.n);
    }
    memcpy(e->plain.p+insert+extra,prefix.p+insert,prefix.n-insert);
    byte *dest=e->plain.p+prefix.n+extra;
    memcpy(dest,b.out.p,b.out.n);
    query wrap={.transform=dest};
    r=entries(b.out,new_stream,&wrap);
done:
    locked_free(sizes);
    e->attachment_sizes=NULL;
    e->attachment_count=0;
    locked_free(catalog.data);
    locked_free(b.out.p);
    locked_free(q->transform);
    q->transform=NULL;
    return r;
}

bool blank_entry(const char *id,const char *title,slice *result) {
    byte raw[16];
    if (!decode_id(id,raw))
        return false;
    edit_plan name={.replacement={(byte *)title,strlen(title)}};
    builder b={.cap=2048+name.replacement.n*6};
    b.out.p=locked_alloc(b.cap);
    if (!b.out.p) return false;
    if (!literal(&b,"<Entry><UUID>") || !base64(&b,(slice){raw,16}) ||
        !literal(&b,"</UUID><IconID>0</IconID><Times><CreationTime>") || !timestamp(&b) ||
        !literal(&b,"</CreationTime>") || !modified(&b) ||
        !literal(&b,"<LastAccessTime>") || !timestamp(&b) ||
        !literal(&b,"</LastAccessTime><Expires>False</Expires><UsageCount>0</UsageCount><LocationChanged>") ||
        !timestamp(&b) || !literal(&b,"</LocationChanged></Times><String><Key>Title</Key>") ||
        !replacement(&b,&name) ||
        !literal(&b,"</String><String><Key>UserName</Key><Value></Value></String>"
                    "<String><Key>Password</Key><Value Protected=\"True\"></Value></String>"
                    "<String><Key>URL</Key><Value></Value></String>"
                    "<String><Key>Notes</Key><Value></Value></String><History></History></Entry>")) {
        locked_free(b.out.p);
        return false;
    }
    *result=b.out;
    return true;
}


bool empty_document(byte root[16],slice *result) {
    builder b={.cap=4096};
    b.out.p=locked_alloc(b.cap+16);
    if (!b.out.p) return false;
    byte inner[83]={1,4,0,0,0,3,0,0,0,2,64,0,0,0};
    if (!append(&b,inner,sizeof inner) ||
        !literal(&b,"<?xml version=\"1.0\" encoding=\"utf-8\"?><KeePassFile><Meta>"
                    "<Generator>lazykdbx</Generator><DatabaseName>Vault</DatabaseName>"
                    "<MasterKeyChanged>") || !timestamp(&b) ||
        !literal(&b,"</MasterKeyChanged><MemoryProtection><ProtectPassword>True</ProtectPassword>"
                    "</MemoryProtection></Meta><Root><Group><UUID>") ||
        !base64(&b,(slice){root,16}) ||
        !literal(&b,"</UUID><Name>Vault</Name><IconID>48</IconID><Times><CreationTime>") ||
        !timestamp(&b) || !literal(&b,"</CreationTime>") || !modified(&b) ||
        !literal(&b,"<LastAccessTime>") || !timestamp(&b) ||
        !literal(&b,"</LastAccessTime><Expires>False</Expires><UsageCount>0</UsageCount><LocationChanged>") ||
        !timestamp(&b) || !literal(&b,"</LocationChanged></Times><IsExpanded>True</IsExpanded>"
                                      "</Group><DeletedObjects/></Root></KeePassFile>")) {
        locked_free(b.out.p);
        return false;
    }
    *result=b.out;
    return true;
}
