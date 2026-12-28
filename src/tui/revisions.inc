// One authenticated pass per history window. Private values are compared with
// a session-keyed digest and never included in the terminal's output buffer.
enum { REV_LIMIT=4096, CHANGE_LIMIT=32768 };
typedef struct SnapshotField {
    struct SnapshotField *next;
    byte tag[32];
    bool file,visible;
    char display[100],name[];
} SnapshotField;
typedef struct {
    SnapshotField *fields;
    char date[24];
    unsigned restored;
    const char *summary;
    int changed;
} Revision;
typedef struct {
    SnapshotField *old,*next;
} Difference;
static Revision *timeline;
static Difference *changes;
static int change_count,change_offset,field_total,revision_index;
static bool compare_current,confirm_restore;
static void close_history(void){
    if(timeline){
        for(int i=0;i<=history_count;i++){
            SnapshotField *f=timeline[i].fields;
            while(f){SnapshotField *next=f->next;locked_free(f);f=next;}
        }
        locked_free(timeline);timeline=NULL;
    }
    locked_free(changes);changes=NULL;
    history_open=compare_current=confirm_restore=false;
    history_count=history_offset=change_count=change_offset=field_total=revision_index=0;
}
static bool collect_revision(unsigned i,const char *key,slice data,bool file,bool hidden){
    if(i>=REV_LIMIT)return false;
    if(i>(unsigned)history_count)history_count=(int)i;
    Revision *r=&timeline[i];
    if(!key){
        if(hidden){
            unsigned n=0;
            if(data.n>9)return true;
            for(size_t j=0;j<data.n;j++){
                if(data.p[j]<'0'||data.p[j]>'9')return true;
                n=n*10+data.p[j]-'0';
            }
            r->restored=n;
        }else{
            byte *tab=memchr(data.p,'\t',data.n);
            if(!tab||data.n-(size_t)(tab-data.p)<21)return false;
            memcpy(r->date,tab+1,19);r->date[10]=' ';
        }
        return true;
    }
    if(++field_total>CHANGE_LIMIT)return false;
    SnapshotField *f=locked_alloc(sizeof *f+strlen(key)+1);
    if(!f)return false;
    f->next=r->fields;r->fields=f;f->file=file;
    strcpy(f->name,key);
    crypto_blake2b_keyed(f->tag,32,cached.mac,64,data.p,data.n);
    f->visible=!hidden&&!file&&(!strcmp(key,"Title")||!strcmp(key,"UserName")||!strcmp(key,"URL"));
    if(f->visible){
        size_t len=data.n<sizeof f->display-1?data.n:sizeof f->display-1;
        if(len)memcpy(f->display,data.p,len);
    }
    return true;
}
static SnapshotField *matching(Revision *r,const SnapshotField *key){
    if(r)for(SnapshotField *f=r->fields;f;f=f->next)
        if(f->file==key->file&&!strcmp(f->name,key->name))return f;
    return NULL;
}
static int previous_revision(int rev){return rev?rev-1:history_count;}
static unsigned restored_from(int rev){
    int prior=previous_revision(rev);
    return prior?timeline[prior].restored:0;
}
static int field_priority(const SnapshotField *f){
    if(f->file)return 4;
    if(!strcmp(f->name,"Title"))return 0;
    if(!strcmp(f->name,"UserName"))return 1;
    if(!strcmp(f->name,"URL"))return 2;
    if(!strcmp(f->name,"Password"))return 3;
    return 5;
}
static int order_diff(const void *a,const void *b){
    const Difference *x=a,*y=b;
    SnapshotField *p=x->next?x->next:x->old,*q=y->next?y->next:y->old;
    int rank=field_priority(p)-field_priority(q);
    return rank?rank:strcmp(p->name,q->name);
}
static void describe_revision(int rev){
    int before=previous_revision(rev);
    if(!before)return;
    Revision *r=timeline+rev,*old=timeline+before;
    SnapshotField *lead=NULL;
    for(SnapshotField *f=r->fields;f;f=f->next){
        SnapshotField *then=matching(old,f);
        if(!then||crypto_verify32(then->tag,f->tag)){
            if(!lead||field_priority(f)<field_priority(lead))lead=f;
            r->changed++;
        }
    }
    for(SnapshotField *f=old->fields;f;f=f->next)if(!matching(r,f)){
        if(!lead||field_priority(f)<field_priority(lead))lead=f;
        r->changed++;
    }
    if(lead)r->summary=lead->file?"Attachment":!strcmp(lead->name,"UserName")?"Username":lead->name;
}
static void diff_revision(void){
    int prior=previous_revision(revision_index);
    Revision *from=compare_current?timeline:prior?timeline+prior:NULL;
    Revision *to=timeline+revision_index;
    change_count=change_offset=0;
    for(SnapshotField *f=to->fields;f;f=f->next){
        SnapshotField *old=matching(from,f);
        if(!old||crypto_verify32(old->tag,f->tag))
            changes[change_count++]=(Difference){old,f};
    }
    if(from)for(SnapshotField *f=from->fields;f;f=f->next)
        if(!matching(to,f))changes[change_count++]=(Difference){f,NULL};
    qsort(changes,change_count,sizeof *changes,order_diff);
}
static void open_history(Node *n){
    close_history();
    timeline=locked_alloc(REV_LIMIT*sizeof *timeline);
    changes=locked_alloc(CHANGE_LIMIT*sizeof *changes);
    byte *copy=locked_alloc(current.n);
    query q={.uuid=n->id,.revision=collect_revision};
    int result=RESOURCE;
    if(copy&&timeline&&changes){
        memcpy(copy,current.p,current.n);
        vault_key key=cached;
        result=read_kdbx((slice){copy,current.n},NULL,&key,&q);
        crypto_wipe(&key,sizeof key);
    }
    locked_free(copy);
    if(result!=OK){close_history();message="History unavailable or too large";return;}
    for(int i=0;i<=history_count;i++)describe_revision(i);
    history_open=true;
    revision_index=0;
    diff_revision();
}
static void history_key(int key,int delta){
    if(key==27||key=='q'||key=='H'){
        if(confirm_restore){confirm_restore=false;compare_current=false;diff_revision();}
        else close_history();
        return;
    }
    if(confirm_restore){
        if(key=='J'||key=='K')change_offset=clamp(change_offset+(key=='J'?1:-1),change_count);
        if(key==13||key==10){
            unsigned number=(unsigned)revision_index;
            close_history();
            if(change_entry(RESTORE,selected()->id,NULL,NULL,number))
                message="Restored in memory. Ctrl+S to save · Ctrl+Z to undo";
            else if(unlocked)message="Restore rejected. Check history limits or entry format.";
        }
        return;
    }
    if(delta){
        history_offset=clamp(history_offset+delta,history_count+1);
        revision_index=history_offset?history_count+1-history_offset:0;
        if(!revision_index)compare_current=false;
        diff_revision();
    }else if(key=='d'&&revision_index){compare_current=!compare_current;diff_revision();}
    else if(key=='J'||key=='K')change_offset=clamp(change_offset+(key=='J'?1:-1),change_count);
    else if(key=='R'&&history_count){
        if(!revision_index){revision_index=history_count;history_offset=1;}
        confirm_restore=compare_current=true;diff_revision();
    }
}
