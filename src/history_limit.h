// Parse only the newly assembled History element before rewrapping protected values.
#include <expat.h>
#include <stdlib.h>

typedef struct {
    span xml;
    uint64_t time,bytes;
    bool dated;
} history_record;

typedef struct {
    XML_Parser parser;
    history_record *records;
    size_t count,capacity,time_start;
    unsigned depth;
    bool times;
    byte *xml;
    const edit_plan *plan;
    enum { OTHER, STRING, BINARY, AUTO, CUSTOM } section;
    enum { NONE, TEXT, TAGS, PROTECTED } capture;
    unsigned capture_depth;
    bool association,item;
    slice tags;
    size_t tags_capacity;
    size_t protected_start;
} history_scan;

// KDBX 4 inner header, field 3 has a one-byte flag before the attachment.
static enum result history_attachments(slice prefix,uint32_t **sizes,size_t *count) {
    size_t capacity=0;
    while (prefix.n>=5) {
        unsigned id=prefix.p[0];
        uint32_t length;
        memcpy(&length,prefix.p+1,4);
        if (length>prefix.n-5) return INVALID;
        if (id==3) {
            if (!length) return INVALID;
            if (*count==capacity) {
                capacity=capacity ? 2*capacity : 8;
                uint32_t *next=locked_resize(*sizes,capacity*sizeof *next);
                if (!next) return RESOURCE;
                *sizes=next;
            }
            (*sizes)[(*count)++]=length-1;
        }
        prefix.p+=5+length;
        prefix.n-=5+length;
    }
    return prefix.n ? INVALID : OK;
}

// KeePass PwEntry.GetSize uses UTF-16 code units, including surrogate pairs.
static void count_text(history_scan *s,const byte *p,size_t n) {
    history_record *r=&s->records[s->count-1];
    for (size_t i=0;i<n;i++) {
        if ((p[i]&0xc0)!=0x80) r->bytes+=p[i]>=0xf0 ? 4 : 2;
    }
}
// Match String.Trim on UTF-8 text already validated by Expat.
static size_t tag_space(const byte *p,size_t n) {
    if (*p==' ' || (*p>=9 && *p<=13)) return 1;
    if (n>=2 && *p==0xc2 && (p[1]==0x85 || p[1]==0xa0)) return 2;
    if (n<3) return 0;
    if (*p==0xe1 && p[1]==0x9a && p[2]==0x80) return 3;
    if (*p==0xe2 && p[1]==0x80 &&
        ((p[2]>=0x80 && p[2]<=0x8a) || p[2]==0xa8 || p[2]==0xa9 || p[2]==0xaf)) return 3;
    if (*p==0xe2 && p[1]==0x81 && p[2]==0x9f) return 3;
    if (*p==0xe3 && p[1]==0x80 && p[2]==0x80) return 3;
    return 0;
}
static int tag_compare(const void *a,const void *b) {
    const slice *x=a,*y=b;
    if (x->n!=y->n) return x->n<y->n ? -1 : 1;
    return memcmp(x->p,y->p,x->n);
}
static bool count_tags(history_scan *s) {
    slice *set=NULL;
    size_t count=0,capacity=0,start=0,end=0;
    for (size_t i=0;i<=s->tags.n;) {
        if (i==s->tags.n || s->tags.p[i]==',' || s->tags.p[i]==';') {
            if (end>start) {
                if (count==capacity) {
                    capacity=capacity ? capacity*2 : 8;
                    if (capacity>SIZE_MAX/sizeof *set) {locked_free(set);return false;}
                    slice *next=locked_resize(set,capacity*sizeof *set);
                    if (!next) {locked_free(set);return false;}
                    set=next;
                }
                set[count++]=(slice){s->tags.p+start,end-start};
            }
            start=end=++i;
        } else {
            size_t skip=tag_space(s->tags.p+i,s->tags.n-i);
            if (!skip) end=++i;
            else {
                i+=skip;
                if (start==end) start=end=i;
            }
        }
    }
    if (count>1) qsort(set,count,sizeof *set,tag_compare);
    for (size_t i=0;i<count;i++) {
        if (i && !tag_compare(set+i-1,set+i)) continue;
        s->records[s->count-1].bytes+=8;
        count_text(s,set[i].p,set[i].n);
    }
    locked_free(set);
    return true;
}
static void XMLCALL history_chars(void *ctx,const char *text,int n) {
    history_scan *s=ctx;
    if (s->capture==TEXT) count_text(s,(const byte *)text,n);
    if (s->capture==TAGS && n>0) {
        size_t need=s->tags.n+(size_t)n;
        if (need>s->tags_capacity) {
            size_t cap=need+need/2+32;
            byte *p=locked_resize(s->tags.p,cap);
            if (!p) {XML_StopParser(s->parser,XML_FALSE);return;}
            s->tags.p=p;
            s->tags_capacity=cap;
        }
        memcpy(s->tags.p+s->tags.n,text,n);
        s->tags.n=need;
    }
}
static bool size_start(history_scan *s,const char *name,const char **attrs) {
    if (!s->count || s->records[s->count-1].xml.end) return true;
    history_record *r=&s->records[s->count-1];
    if (s->capture_depth) return false;
    if (s->depth==3) {
        s->section=OTHER;
        if (!strcmp(name,"String")) {s->section=STRING;r->bytes+=40;}
        else if (!strcmp(name,"Binary")) {s->section=BINARY;r->bytes+=65;}
        else if (!strcmp(name,"AutoType")) s->section=AUTO;
        else if (!strcmp(name,"CustomData")) s->section=CUSTOM;
        else if (!strcmp(name,"OverrideURL")) s->capture=TEXT;
        else if (!strcmp(name,"Tags")) {s->capture=TAGS;s->tags.n=0;}
        else if (!strcmp(name,"History")) return false;
    } else if (s->depth==4) {
        s->association=s->section==AUTO && !strcmp(name,"Association");
        s->item=s->section==CUSTOM && !strcmp(name,"Item");
        if (s->association) r->bytes+=24;
        if (s->item) r->bytes+=16;
        if ((s->section==STRING || s->section==BINARY) && !strcmp(name,"Key")) s->capture=TEXT;
        if (s->section==AUTO && !strcmp(name,"DefaultSequence")) s->capture=TEXT;
        if (s->section==STRING && !strcmp(name,"Value")) {
            s->capture=TEXT;
            for (;*attrs;attrs+=2) if (!strcmp(*attrs,"Protected") && !_stricmp(attrs[1],"True")) {
                s->capture=PROTECTED;
                s->protected_start=XML_GetCurrentByteIndex(s->parser)+XML_GetCurrentByteCount(s->parser);
            }
        } else if (s->section==BINARY && !strcmp(name,"Value")) {
            for (;*attrs;attrs+=2) if (!strcmp(*attrs,"Ref")) {
                size_t index=0;
                if (!*attrs[1]) return false;
                for (const char *p=attrs[1];*p;p++) {
                    if (*p<'0' || *p>'9' || index>(SIZE_MAX-9)/10) return false;
                    index=index*10+(*p-'0');
                }
                if (index>=s->plan->attachment_count) return false;
                r->bytes+=s->plan->attachment_sizes[index];
                return true;
            }
            return false;
        }
    } else if (s->depth==5) {
        if (s->association && (!strcmp(name,"Window") || !strcmp(name,"KeystrokeSequence"))) s->capture=TEXT;
        if (s->item && (!strcmp(name,"Key") || !strcmp(name,"Value"))) s->capture=TEXT;
    }
    if (s->capture!=NONE) s->capture_depth=s->depth;
    return true;
}

static void XMLCALL history_start(void *ctx,const char *name,const char **attrs) {
    history_scan *s=ctx;
    ++s->depth;
    if (s->depth>=3 && s->plan->history_bytes && !size_start(s,name,attrs)) goto fail;
    if (s->depth==2 && !strcmp(name,"Entry")) {
        if (s->count==s->capacity) {
            size_t capacity=s->capacity ? 2*s->capacity : 8;
            if (capacity>SIZE_MAX/sizeof(history_record)) goto fail;
            history_record *next=locked_resize(s->records,capacity*sizeof *next);
            if (!next) goto fail;
            s->capacity=capacity;
            s->records=next;
        }
        s->records[s->count++]=(history_record){.xml.begin=XML_GetCurrentByteIndex(s->parser),.bytes=276};
    } else if (s->depth==3) {
        s->times=s->count && !s->records[s->count-1].xml.end && !strcmp(name,"Times");
    } else if (s->depth==4 && s->times && !strcmp(name,"LastModificationTime")) {
        s->time_start=XML_GetCurrentByteIndex(s->parser)+XML_GetCurrentByteCount(s->parser);
    }
    return;
fail:
    XML_StopParser(s->parser,XML_FALSE);
}
static void XMLCALL history_end(void *ctx,const char *name) {
    history_scan *s=ctx;
    size_t at=XML_GetCurrentByteIndex(s->parser);
    if (s->capture_depth==s->depth) {
        if (s->capture==TAGS && !count_tags(s)) {XML_StopParser(s->parser,XML_FALSE);return;}
        if (s->capture==PROTECTED && at>s->protected_start) {
            codec_size len=at-s->protected_start;
            byte *plain=locked_alloc(len);
            bool ok=plain && decode64(s->xml+s->protected_start,len,plain,&len);
            if (ok) count_text(s,plain,len);
            locked_free(plain);
            if (!ok) {XML_StopParser(s->parser,XML_FALSE);return;}
        }
        s->capture_depth=0;
        s->capture=NONE;
    }
    if (s->depth==2 && !strcmp(name,"Entry") && s->count) {
        s->records[s->count-1].xml.end=at+XML_GetCurrentByteCount(s->parser);
    } else if (s->depth==4 && s->times && !strcmp(name,"LastModificationTime")) {
        history_record *r=&s->records[s->count-1];
        codec_size n=sizeof r->time;
        if (r->dated || at<=s->time_start ||
            !decode64(s->xml+s->time_start,at-s->time_start,(byte *)&r->time,&n) ||
            n!=sizeof r->time || r->time>315537897599ULL) {
            XML_StopParser(s->parser,XML_FALSE);
            return;
        }
        // TimeUtil.Compare treats legacy KeePass 1.x unknown dates as oldest.
        if (r->time>=94638931199ULL && r->time<=94639103999ULL && r->time%3600==3599)
            r->time=0;
        else ++r->time;
        r->dated=true;
    }
    --s->depth;
}
static int history_order(const void *a,const void *b) {
    const history_record *x=a,*y=b;
    return (x->xml.begin>y->xml.begin)-(x->xml.begin<y->xml.begin);
}
static int history_age(const void *a,const void *b) {
    const history_record *x=a,*y=b;
    return x->time==y->time ? history_order(a,b) : x->time<y->time ? -1 : 1;
}
static bool limit_history(slice *xml,const edit_plan *plan) {
    XML_Memory_Handling_Suite mem={locked_alloc,locked_resize,locked_free};
    history_scan s={.xml=xml->p,.parser=XML_ParserCreate_MM(NULL,&mem,NULL),.plan=plan};
    if (!s.parser) return false;
    XML_SetUserData(s.parser,&s);
    XML_SetElementHandler(s.parser,history_start,history_end);
    XML_SetCharacterDataHandler(s.parser,history_chars);
    bool ok=XML_Parse(s.parser,(char *)xml->p,xml->n,1)==XML_STATUS_OK;
    XML_ParserFree(s.parser);
    uint64_t bytes=0;
    for (size_t i=0;i<s.count;i++) bytes+=s.records[i].bytes;
    size_t limit=plan->history_limit ? plan->history_limit : s.count;
    if (ok && (s.count>limit || (plan->history_bytes && bytes>plan->history_bytes))) {
        for (size_t i=0;i<s.count;i++) if (!s.records[i].dated) {ok=false;goto done;}
        size_t remove=0;
        qsort(s.records,s.count,sizeof *s.records,history_age);
        while (s.count-remove>limit || (plan->history_bytes && bytes>plan->history_bytes))
            bytes-=s.records[remove++].bytes;
        qsort(s.records,remove,sizeof *s.records,history_order);
        size_t start=0,out=0;
        for (size_t i=0;i<remove;i++) {
            span range=s.records[i].xml;
            if (range.begin<start || range.end<=range.begin || range.end>xml->n) {ok=false;goto done;}
            memmove(xml->p+out,xml->p+start,range.begin-start);
            out+=range.begin-start;
            start=range.end;
        }
        memmove(xml->p+out,xml->p+start,xml->n-start);
        xml->n=out+xml->n-start;
    }
done:
    locked_free(s.tags.p);
    locked_free(s.records);
    return ok;
}
