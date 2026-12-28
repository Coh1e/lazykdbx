#define _WIN32_WINNT 0x0a00
#include "layout.h"
#ifdef _WIN32
#include "win32/share.h"
#endif
#include <stdio.h>
#include <stdlib.h>

static unsigned hash_id(const char *id) {
    unsigned h=0;
    for (int i=0;i<32;i++) h=h*33+(unsigned char)id[i];
    return h%4096;
}
node *layout_lookup(model *m,const char *id) {
    for (node *p=m->hash[hash_id(id)];p;p=p->bucket)
        if (!memcmp(id,p->id,32)) return p;
    return NULL;
}

node *layout_add(model *m,const char *id,bool group) {
    if (++m->count>65536 || layout_lookup(m,id)) return NULL;
    node *p=calloc(1,sizeof *p);
    if (!p) return NULL;
    p->group=group;
    memcpy(p->id,id,32);
    unsigned slot=hash_id(id);
    p->bucket=m->hash[slot];
    m->hash[slot]=p;
    if (!m->root) m->root=p;
    else m->last->all=p;
    m->last=p;
    return p;
}

static void reject(model *m) {
    m->failed=true;
    XML_StopParser(m->parser,XML_FALSE);
}

static bool whitespace(slice s,size_t start,size_t end) {
    if (end>s.n || start>end) return false;
    for (;start<end;start++) if (!strchr(" \t\r\n",s.p[start])) return false;
    return true;
}

static void XMLCALL start(void *ctx,const char *tag,const char **attrs) {
    model *m=ctx;
    node *p=m->current;
    size_t at=XML_GetCurrentByteIndex(m->parser);
    unsigned depth=++m->depth;
    if (depth==2) m->meta=!strcmp(tag,"Meta");
    if (m->meta && depth==3) {
        if (!strcmp(tag,"RecycleBinUUID")) {
            if (m->bin_id.begin) {reject(m);return;}
            m->bin_id.begin=at;
            m->bin_content=at+XML_GetCurrentByteCount(m->parser);
        }
        if (!strcmp(tag,"RecycleBinChanged")) m->bin_changed.begin=at;
    }
    bool group=!strcmp(tag,"Group");
    if (((!p && depth==3 && group) || (p && p->group && depth==p->depth+1 &&
        (group || !strcmp(tag,"Entry"))))) {
        byte *line=m->lines.p;
        byte *end=memchr(line,'\n',m->lines.n);
        if (!end || end-line<34 || *line!=(group ? 'G':'E') || (!p && m->root)) {
            reject(m); return;
        }
        node *child=layout_add(m,(char *)line+1,group);
        if (!child) {reject(m);return;}
#ifdef _WIN32
        if (!index_component(child->expected,line,(size_t)(end-line))) {
            reject(m); return;
        }
#endif
        if (p) {
            if (!p->children.begin) p->children.begin=at;
            else if (!whitespace(m->xml,p->children.end,at)) { reject(m); return; }
        }
        m->lines.n-=end+1-line;
        m->lines.p=end+1;
        child->original=p;
        child->depth=depth;
        child->edit.entry.begin=at;
        child->edit.found=1;
        m->current=child;
        return;
    }
    if (!p) return;
    unsigned d=depth-p->depth;
    edit_plan *e=&p->edit;
    if (p->group) {
        if (d==1 && !strcmp(tag,"Name")) e->value.begin=at;
        return;
    }
    if (d==1) m->title=false;
    if (d==1 && !strcmp(tag,"History")) {
        e->history.begin=at;
        e->history_body.begin=at+XML_GetCurrentByteCount(m->parser);
    }
    if (d!=2) return;
    if (!strcmp(tag,"Key")) m->key=at+XML_GetCurrentByteCount(m->parser);
    if (!strcmp(tag,"LastModificationTime")) e->modified.begin=at;
    if (m->title && !strcmp(tag,"Value")) {
        if (e->value.begin) {reject(m);return;}
        e->value.begin=at;
        for (;*attrs;attrs+=2)
            if (!strcmp(attrs[0],"Protected") && !_stricmp(attrs[1],"True")) e->protect=true;
    }
}

static void XMLCALL finish(void *ctx,const char *tag) {
    model *m=ctx;
    node *p=m->current;
    unsigned depth=m->depth--;
    if (m->failed) return;
    size_t at=XML_GetCurrentByteIndex(m->parser);
    size_t after=at+XML_GetCurrentByteCount(m->parser);
    if (m->meta && depth==2) m->meta_end=at;
    if (m->meta && depth==3) {
        if (!strcmp(tag,"RecycleBinUUID")) m->bin_id.end=after;
        if (!strcmp(tag,"RecycleBinChanged")) m->bin_changed.end=after;
    }
    if (!p) return;
    edit_plan *e=&p->edit;
    unsigned d=depth-p->depth;
    if (!d) {
        e->entry.end=after;
        e->entry_close=at;
        if (p->group) {
            if (m->lines.n<2 || memcmp(m->lines.p,"-\n",2)) {reject(m);return;}
            m->lines.p+=2; m->lines.n-=2;
            if (!p->children.begin) p->children=(span){at,at};
        }
        m->current=p->original;
        if (m->current) m->current->children.end=after;
    } else if (p->group) {
        if (d==1 && !strcmp(tag,"Name")) e->value.end=after;
    } else if (d==1 && !strcmp(tag,"History")) {
        e->history_body.end=at;
        e->history.end=after;
    } else if (d==2) {
        if (!strcmp(tag,"Key")) m->title=at>=m->key && at-m->key==5 &&
                                          !memcmp(m->xml.p+m->key,"Title",5);
        if (!strcmp(tag,"LastModificationTime")) e->modified.end=after;
        if (m->title && !strcmp(tag,"Value")) e->value.end=after;
    }
}

static bool append(model *m,const void *p,size_t n) {
    if (n>64u*1024*1024-m->out.n) return false;
    if (m->capacity<m->out.n+n) {
        size_t cap=m->capacity*2;
        if (cap<m->out.n+n) cap=m->out.n+n;
        if (cap>64u*1024*1024) cap=64u*1024*1024;
        void *buf=locked_resize(m->out.p,cap);
        if (!buf) return false;
        m->out.p=buf; m->capacity=cap;
    }
    if (n) memcpy(m->out.p+m->out.n,p,n);
    m->out.n+=n;
    return true;
}
static bool text(model *m,const char *s) { return append(m,s,strlen(s)); }
static bool copy_range(model *m,size_t a,size_t b) {
    return a<=b && b<=m->xml.n && append(m,m->xml.p+a,b-a);
}
static bool group_name(model *m,const char *s) {
    if (!text(m,"<Name>")) return false;
    for (;*s;s++) {
        const char *esc=*s=='<' ? "&lt;" : *s=='>' ? "&gt;" : *s=='&' ? "&amp;" : NULL;
        if (esc ? !text(m,esc) : !append(m,s,1)) return false;
    }
    return text(m,"</Name>");
}
static bool new_group(model *m,node *p) {
    byte id[16];
    byte encoded[25];
    codec_size count=sizeof encoded;
    return decode_id(p->id,id) && encode64(id,16,encoded,&count) &&
        text(m,"<Group><UUID>") && append(m,encoded,count) && text(m,"</UUID>") &&
        group_name(m,p->label) && text(m,"<IconID>48</IconID><IsExpanded>True</IsExpanded>");
}
// Inspect just the rendered object, before any child groups are emitted.
// Never patch an Entry inside History, even when rename and move coincide.
typedef struct {
    XML_Parser parser;
    unsigned depth;
    bool in_times;
    span times,location,modified,parent;
    size_t close_times,after_uuid;
} metadata;

static span *meta_field(metadata *s,const char *tag) {
    if (s->depth==2 && !strcmp(tag,"PreviousParentGroup")) return &s->parent;
    if (s->depth==2 && !strcmp(tag,"Times")) return &s->times;
    if (s->depth==3 && s->in_times) {
        if (!strcmp(tag,"LocationChanged")) return &s->location;
        if (!strcmp(tag,"LastModificationTime")) return &s->modified;
    }
    return NULL;
}

static void XMLCALL meta_begin(void *ctx,const char *tag,const char **attrs) {
    (void)attrs;
    metadata *s=ctx;
    ++s->depth;
    span *field=meta_field(s,tag);
    if (!field) return;
    if (field->begin) {XML_StopParser(s->parser,XML_FALSE);return;}
    field->begin=XML_GetCurrentByteIndex(s->parser);
    if (field==&s->times) s->in_times=true;
}

static void XMLCALL meta_end(void *ctx,const char *tag) {
    metadata *s=ctx;
    size_t at=XML_GetCurrentByteIndex(s->parser);
    size_t after=at+XML_GetCurrentByteCount(s->parser);
    if (s->depth==2 && !strcmp(tag,"UUID")) s->after_uuid=after;
    span *field=meta_field(s,tag);
    if (field) field->end=after;
    if (field==&s->times) {
        s->in_times=false;
        s->close_times=at;
    }
    --s->depth;
}

typedef struct { span range; char xml[320]; } patch;

static bool update_metadata(model *m,node *p,size_t start) {
    bool move=!p->fresh && p->original!=p->parent;
    bool rename=p->group && p->label;
    if (!move && !rename && !p->fresh) return true;
    metadata s={0};
    XML_Memory_Handling_Suite mem={locked_alloc,locked_resize,locked_free};
    s.parser=XML_ParserCreate_MM("UTF-8",&mem,NULL);
    if (!s.parser) return false;
    XML_SetUserData(s.parser,&s);
    XML_SetElementHandler(s.parser,meta_begin,meta_end);
    size_t len=m->out.n-start;
    bool ok=XML_Parse(s.parser,(char *)m->out.p+start,len,!p->group)==XML_STATUS_OK;
    if (ok && p->group) ok=XML_Parse(s.parser,"</Group>",8,1)==XML_STATUS_OK;
    XML_ParserFree(s.parser);
    if (!ok || !s.after_uuid) return false;

    uint64_t seconds=(uint64_t)time(NULL)+UINT64_C(62135596800);
    byte stamp[13]={0};
    codec_size size=sizeof stamp;
    if (!encode64((byte *)&seconds,8,stamp,&size)) return false;
    patch changes[3]={0};
    unsigned count=0;
    if (move && m->version41) {
        byte id[16],encoded[25]={0};
        size=sizeof encoded;
        if (!decode_id(p->original->id,id) || !encode64(id,16,encoded,&size)) return false;
        patch *c=&changes[count++];
        c->range=s.parent.begin ? s.parent : (span){s.after_uuid,s.after_uuid};
        snprintf(c->xml,sizeof c->xml,"<PreviousParentGroup>%s</PreviousParentGroup>",encoded);
    }
    if (!s.times.begin || s.close_times==s.times.end) {
        patch *c=&changes[count++];
        c->range=s.times.begin ? s.times : (span){s.after_uuid,s.after_uuid};
        snprintf(c->xml,sizeof c->xml,"<Times><CreationTime>%s</CreationTime>"
                 "<LastModificationTime>%s</LastModificationTime>"
                 "<LastAccessTime>%s</LastAccessTime><LocationChanged>%s</LocationChanged></Times>",
                 stamp,stamp,stamp,stamp);
    } else {
        if (move) {
            patch *c=&changes[count++];
            c->range=s.location.begin ? s.location : (span){s.close_times,s.close_times};
            snprintf(c->xml,sizeof c->xml,"<LocationChanged>%s</LocationChanged>",stamp);
        }
        if (rename) {
            patch *c=&changes[count++];
            c->range=s.modified.begin ? s.modified : (span){s.close_times,s.close_times};
            snprintf(c->xml,sizeof c->xml,"<LastModificationTime>%s</LastModificationTime>",stamp);
        }
    }
    // Apply from right to left so offsets stay valid as the buffer grows.
    while (count) {
        unsigned last=0;
        for (unsigned i=1;i<count;i++)
            if (changes[i].range.begin>changes[last].range.begin) last=i;
        patch *c=&changes[last];
        size_t a=start+c->range.begin,b=start+c->range.end,n=strlen(c->xml);
        if (b<a || b>m->out.n) return false;
        size_t tail=m->out.n-b;
        if (n>b-a && !append(m,c->xml,n-(b-a))) return false;
        memmove(m->out.p+a+n,m->out.p+b,tail);
        memcpy(m->out.p+a,c->xml,n);
        m->out.n=a+n+tail;
        changes[last]=changes[--count];
    }
    return true;
}

static bool write_node(model *m,node *p) {
    size_t start=m->out.n;
    edit_plan e=p->edit;
    if (!p->group) {
        if (p->fresh) {
            slice entry={0};
            if (!blank_entry(p->id,p->label,&entry)) return false;
            bool ok=append(m,entry.p,entry.n);
            locked_free(entry.p);
            return ok;
        }
        if (!p->label) return copy_range(m,e.entry.begin,e.entry.end) && update_metadata(m,p,start);
        size_t offset=e.entry.begin;
        span *ranges[]={&e.entry,&e.value,&e.modified,&e.history,&e.history_body};
        for (size_t i=0;i<5;i++) {
            if (!ranges[i]->begin) continue;
            if (ranges[i]->begin<offset || ranges[i]->end<offset) return false;
            ranges[i]->begin-=offset;
            ranges[i]->end-=offset;
        }
        e.entry_close-=offset;
        e.replacement=(slice){(byte *)p->label,strlen(p->label)};
        slice updated={0};
        if (!renamed_entry((slice){m->xml.p+offset,e.entry.end},&e,&updated)) return false;
        bool ok=append(m,updated.p,updated.n);
        locked_free(updated.p);
        return ok && update_metadata(m,p,start);
    }
    if (p->fresh) {
        if (!new_group(m,p)) return false;
    } else if (p->label) {
        if (!copy_range(m,e.entry.begin,e.value.begin) || !group_name(m,p->label) ||
            !copy_range(m,e.value.end,p->children.begin)) return false;
    } else if (!copy_range(m,e.entry.begin,p->children.begin)) return false;
    if (!update_metadata(m,p,start)) return false;
    for (node *child=p->first;child;child=child->next)
        if (!write_node(m,child)) return false;
    return p->fresh ? text(m,"</Group>") : copy_range(m,p->children.end,e.entry.end);
}

static enum result recycle(model *m,node *target) {
    if (target==m->root || !m->meta_end) return BAD_COMMAND;
    char id[33]={0};
    node *bin=NULL;
    if (m->bin_id.begin) {
        size_t end=m->bin_content;
        while (end<m->bin_id.end && m->xml.p[end]!='<') end++;
        byte raw[16];
        codec_size n=16;
        if (!decode64(m->xml.p+m->bin_content,end-m->bin_content,raw,&n) || n!=16)
            return INVALID;
        for (int i=0;i<16;i++) snprintf(id+i*2,3,"%02x",raw[i]);
        if (strcmp(id,"00000000000000000000000000000000")) bin=layout_lookup(m,id);
    }
    if (!bin) {
        if (!random_id(id)) return RESOURCE;
        bin=layout_add(m,id,true);
        if (!bin) return RESOURCE;
        bin->fresh=true;
        bin->parent=m->root;
        bin->label=calloc(12,1);
        if (!bin->label) return RESOURCE;
        memcpy(bin->label,"Recycle Bin",11);
        m->new_bin=bin;
    }
    if (!bin->group || bin==m->root) return INVALID;
    for (node *p=target;p;p=p->parent) if (p==bin) return BAD_COMMAND;
    for (node *p=bin;p;p=p->parent) if (p==target) return CHANGED;
    target->parent=bin;
    return OK;
}

static bool prefix_xml(model *m) {
    if (!m->new_bin) return copy_range(m,0,m->root->edit.entry.begin);
    span a=m->bin_id,b=m->bin_changed;
    if (!a.begin || (b.begin && b.begin<a.begin)) {span tmp=a;a=b;b=tmp;}
    size_t from=0;
    if (a.begin) {
        if (!copy_range(m,0,a.begin)) return false;
        from=a.end;
    }
    if (b.begin) {
        if (!copy_range(m,from,b.begin)) return false;
        from=b.end;
    }
    byte raw[16],id[25],stamp[13];
    codec_size n=sizeof id,t=sizeof stamp;
    uint64_t seconds=(uint64_t)time(NULL)+UINT64_C(62135596800);
    return copy_range(m,from,m->meta_end) && decode_id(m->new_bin->id,raw) &&
        encode64(raw,16,id,&n) && encode64((byte *)&seconds,8,stamp,&t) &&
        text(m,"<RecycleBinUUID>") && append(m,id,n) &&
        text(m,"</RecycleBinUUID><RecycleBinChanged>") && append(m,stamp,t) &&
        text(m,"</RecycleBinChanged>") && copy_range(m,m->meta_end,m->root->edit.entry.begin);
}

static enum result modify_layout(model *m,const edit_plan *plan) {
    if (!plan->target || strlen(plan->target)!=32) return BAD_COMMAND;
    node *target=layout_lookup(m,plan->target);
    if (!target) return NOT_FOUND;
    for (node *p=m->root;p;p=p->all) p->parent=p->original;
    if (plan->operation==RECYCLE_NODE) return recycle(m,target);
    if (plan->operation==MOVE_NODE) {
        if (!plan->parent || strlen(plan->parent)!=32 || target==m->root) return BAD_COMMAND;
        node *parent=layout_lookup(m,plan->parent);
        if (!parent || !parent->group) return NOT_FOUND;
        for (node *p=parent;p;p=p->parent) if (p==target) return CHANGED;
        target->parent=parent;
        return OK;
    }
    slice value=plan->replacement;
    if (!value.n || value.n>1024 || memchr(value.p,0,value.n)) return BAD_COMMAND;
    if (plan->operation==ADD_GROUP || plan->operation==ADD_ENTRY) {
        if (!target->group) return BAD_COMMAND;
        char id[33];
        if (!random_id(id)) return RESOURCE;
        node *child=layout_add(m,id,plan->operation==ADD_GROUP);
        if (!child) return RESOURCE;
        child->fresh=true;
        child->parent=target;
        target=child;
    } else if (plan->operation!=RENAME_NODE) return BAD_COMMAND;
    target->label=calloc(value.n+1,1);
    if (!target->label) return RESOURCE;
    memcpy(target->label,value.p,value.n);
    return OK;
}

static enum result organize_once(slice xml,query *catalog,const edit_plan *plan,slice *result) {
    model m={.version41=plan->version41,.xml=xml,.lines={catalog->data,catalog->used}};
    XML_Memory_Handling_Suite mem={locked_alloc,locked_resize,locked_free};
    m.parser=XML_ParserCreate_MM("UTF-8",&mem,NULL);
    if (!m.parser) return RESOURCE;
    XML_SetUserData(m.parser,&m);
    XML_SetElementHandler(m.parser,start,finish);
    // The first parser has already forbidden DTDs and checked all protected data.
    bool parsed=XML_Parse(m.parser,(char *)xml.p,xml.n,1)==XML_STATUS_OK;
    XML_ParserFree(m.parser);
    enum result r=INVALID;
#ifdef _WIN32
    WCHAR *dir=calloc(32768,sizeof *dir);
    if (!dir) goto done;
#endif
    if (!parsed || m.failed || !m.root || m.lines.n) goto done;
    if (plan->directory) {
#ifdef _WIN32
        r=scan_layout(&m,plan,dir);
#else
        r=UNSUPPORTED;
#endif
    } else r=modify_layout(&m,plan);
    if (r!=OK) goto done;
    r=CHANGED;
    for (node *p=m.root;p;p=p->all) {
        p->edit.no_backup=catalog->no_backup;
        p->edit.history_limit=catalog->history_limit;
        p->edit.history_bytes=catalog->history_bytes;
        p->edit.attachment_sizes=plan->attachment_sizes;
        p->edit.attachment_count=plan->attachment_count;
        // A moved ancestor and a restored descendant can form a cycle.
        unsigned depth=0;
        for (node *a=p;a->parent;a=a->parent) {
            if (++depth>100) {
                fprintf(stderr,"Cycle or excessive depth at %s\n",p->id);
                goto done;
            }
        }
        if (!p->parent) continue;
        node *dest=p->parent;
        if (!dest->first) dest->first=p;
        else dest->last->next=p;
        dest->last=p;
    }
    r=UNSUPPORTED;
    if (!prefix_xml(&m) || !write_node(&m,m.root) ||
        !copy_range(&m,m.root->edit.entry.end,xml.n)) goto done;
#ifdef _WIN32
    if (plan->directory && (r=stage_markers(&m,plan->watch))!=OK) goto done;
#endif
    *result=m.out;
    m.out.p=NULL;
    r=OK;
done:
#ifdef _WIN32
    free(dir);
#endif
    locked_free(m.out.p);
    while (m.root) {
        node *p=m.root;
        m.root=p->all;
#ifdef _WIN32
        if (p->hold && p->hold!=INVALID_HANDLE_VALUE) CloseHandle(p->hold);
        free(p->public_leaf);
        free(p->alternate_path);
#endif
        free(p->label);
        free(p);
    }
    return r;
}

enum result organize_xml(slice xml,query *catalog,const edit_plan *plan,slice *result) {
#ifdef _WIN32
    if (plan->interactive_sync && plan->directory && plan->watch) {
        layout_watch *watch=plan->watch;
        edit_plan attempt=*plan;
        for (;;) {
            attempt.preferences=watch->answers;
            attempt.preference_count=watch->answered;
            size_t previous=watch->count;
            enum result r=organize_once(xml,catalog,&attempt,result);
            if (r!=CHANGED || watch->answered==attempt.preference_count) return r;
            if (WaitForSingleObject(watch->changes,0)!=WAIT_TIMEOUT) return CHANGED;
            /* Keep this pass pinned through the next scan, without retaining
               a second copy of every handle for every prior answer. */
            if (previous) {
                for (size_t i=0;i<previous;i++) CloseHandle(watch->pins[i]);
                watch->count-=previous;
                memmove(watch->pins,watch->pins+previous,watch->count*sizeof *watch->pins);
            }
        }
    }
#endif
    return organize_once(xml,catalog,plan,result);
}
