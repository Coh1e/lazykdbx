#include "../kdbx.h"
#include <monocypher.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
enum {LEFT=256,UP,RIGHT,DOWN,STOP,RESIZE};
#ifdef _WIN32
#include "windows.inc"
#else
#include "posix.inc"
#endif
#define EMSCRIPTEN_KEEPALIVE
#include "../database.inc"
#include "storage.inc"

enum { MAX_NODES=8192, MAX_FIELDS=32768, INPUT_SIZE=16385, VERSIONS=9 };
typedef struct {
    char *id,*title,*user,*url;
    int parent,first,count,depth;
    bool group,excluded,trash,marked;
} Node;
typedef struct {
    Node nodes[MAX_NODES];
    char *keys[MAX_FIELDS];
    bool binary[MAX_FIELDS];
    int groups[MAX_NODES],entries[MAX_NODES],ng,ne,total;
    char *text;
} Catalog;
typedef struct {
    struct {
        int row;
        bool touched[5];
        char values[5][INPUT_SIZE];
    } form;
    int panel,group,entry,field,match;
    bool collapsed[MAX_NODES];
    char filter[256],name[1025],input[INPUT_SIZE];
    size_t len,tail;
    int mode;
} View;
typedef struct {
    slice versions[VERSIONS];
    int at,last;
    byte base[32];
    pathchar *path;
    bool sealed;
    byte nonce[24],tag[16];
    View sealed_view;
} Session;
static Session db;
static Catalog *cat;
static View *v;
static char *master;
static const char *message;
static uint64_t idle,clip_until;
static bool running=true,unlocked,help;
static uint64_t reveal_until;
static int history_offset,history_count;
static bool history_open;
static int help_page,help_row,target_count;
static char targets_batch[MAX_NODES][33];
static void close_history(void);
static bool modified;
static char frame[65536];

#define current db.versions[db.at]
enum { BROWSE=100, PASSWORD_PROMPT, CONFIRM_NEW, SEARCH, SAVE_AS, QUIT, FIELD_NAME,
       MOVE_PICK, DELETE_CONFIRM, REKEY_CONFIRM, DROP_FIELD, FILE_EXPORT, FILE_IMPORT, ENTRY_FORM };
static int execute(unsigned op,slice source,const char *pw,const char *id,const char *key,
                   const char *value,unsigned number){
    byte *tmp=locked_alloc(source.n);
    if(!tmp)return RESOURCE;
    if(source.n)memcpy(tmp,source.p,source.n);
    int rc=process_database(op,tmp,source.n,(byte*)pw,pw?strlen(pw):0,id,key,
        (byte*)value,value?strlen(value):0,number);
    locked_free(tmp);
    return rc;
}
static void free_catalog(Catalog *c){
    if(c){locked_free(c->text);locked_free(c);}
}
static Catalog *parse_catalog(slice data){
    Catalog *c=locked_alloc(sizeof *c);
    if(!c)return NULL;
    c->text=locked_alloc(data.n+1);
    if(!c->text)goto bad;
    memcpy(c->text,data.p,data.n);
    char *s=c->text,*trash=NULL;
    int parent=-1,fields=0;
    Node *entry=NULL;
    while(*s){
        char *end=strchr(s,'\n');
        if(!end)goto bad;
        *end=0;
        char type=*s;
        char *value=s+1;
        s=end+1;
        if(type=='R'){trash=value;continue;}
        if(type=='-'){
            if(parent<0)goto bad;
            parent=c->nodes[parent].parent;entry=NULL;continue;
        }
        if(type=='S'&&parent>=0){c->nodes[parent].excluded=*value=='0';continue;}
        if(type=='G'||type=='E'){
            if(c->total==MAX_NODES||strlen(value)<32||(parent<0&&(c->total||type=='E')))goto bad;
            int index=c->total++;
            Node *n=&c->nodes[index];
            n->id=value;n->title=value[32]?value+33:"";value[32]=0;
            n->group=type=='G';n->parent=parent;n->first=fields;
            n->user=n->url="";
            if(parent>=0){
                n->depth=c->nodes[parent].depth+1;
                n->excluded=c->nodes[parent].excluded;
                n->trash=c->nodes[parent].trash;
            }
            if(trash&&!strcmp(n->id,trash))n->trash=true;
            if(n->group){c->groups[c->ng++]=index;parent=index;entry=NULL;}
            else entry=n;
        }else if(entry){
            if(type=='K'||type=='B'){
                if(fields==MAX_FIELDS)goto bad;
                c->binary[fields]=type=='B';c->keys[fields++]=value;entry->count++;
            }
            if(type=='T')entry->title=value;
            if(type=='U')entry->user=value;
            if(type=='W')entry->url=value;
        }
    }
    if(parent<0&&c->ng){
        // Standard fields have a stable keyboard order across different writers.
        static const char *order[]={"Title","UserName","Password","URL","Notes"};
        for(int i=0;i<c->total;i++){
            Node *n=c->nodes+i;
            int pos=n->first;
            for(size_t k=0;k<sizeof order/sizeof *order;k++){
                for(int j=pos;j<n->first+n->count;j++)if(!c->binary[j]&&!strcmp(c->keys[j],order[k])){
                    char *key=c->keys[j];
                    memmove(c->keys+pos+1,c->keys+pos,(j-pos)*sizeof *c->keys);
                    memmove(c->binary+pos+1,c->binary+pos,(j-pos)*sizeof *c->binary);
                    c->keys[pos]=key;c->binary[pos++]=false;break;
                }
            }
        }
        return c;
    }
bad:
    free_catalog(c);return NULL;
}
static bool contains_term(const char *s,const char *term,size_t len){
    if(!len)return true;
    for(;*s;s++){
        size_t i=0;
        while(i<len&&s[i]&&tolower((byte)s[i])==tolower((byte)term[i]))i++;
        if(i==len)return true;
    }
    return false;
}
// Only the three public catalog fields and ancestor names are searchable.
static bool matches_entry(Node *n,const char *query){
    if(n->group||n->excluded||n->trash)return false;
    while(*query){
        while(*query==' ')query++;
        if(!*query)break;
        enum {S_ANY,S_TITLE,S_USER,S_URL,S_GROUP} scope=S_ANY;
        if(!strncmp(query,"title:",6)){scope=S_TITLE;query+=6;}
        else if(!strncmp(query,"user:",5)){scope=S_USER;query+=5;}
        else if(!strncmp(query,"url:",4)){scope=S_URL;query+=4;}
        else if(!strncmp(query,"group:",6)){scope=S_GROUP;query+=6;}
        bool quoted=*query=='"';
        if(quoted)query++;
        const char *start=query;
        while(*query&&*query!=(quoted?'"':' '))query++;
        size_t len=(size_t)(query-start);
        if(*query)query++;
        bool hit=((scope==S_ANY||scope==S_TITLE)&&contains_term(n->title,start,len))||
                 ((scope==S_ANY||scope==S_USER)&&contains_term(n->user,start,len))||
                 ((scope==S_ANY||scope==S_URL)&&contains_term(n->url,start,len));
        if(scope==S_GROUP){
            for(int p=n->parent;p>=0;p=cat->nodes[p].parent){
                if(contains_term(cat->nodes[p].title,start,len)){hit=true;break;}
                if(!p)break;
            }
        }
        if(!hit)return false;
    }
    return true;
}
static int search_rows(int *rows){
    int count=0;
    if(v->len<sizeof v->filter)
        for(int i=1;i<cat->total;i++)
            if(matches_entry(cat->nodes+i,v->input))rows[count++]=i;
    return count;
}
static int clamp(int i,int count){return count<=0||i<0?0:i>=count?count-1:i;}
static Node *cursor(void){
    return cat->ne?&cat->nodes[cat->entries[v->entry]]:NULL;
}
static Node *selected(void){
    Node *n=cursor();
    return n&&!n->group?n:NULL;
}
static Node *group(void){
    if(v->mode==MOVE_PICK)return &cat->nodes[cat->groups[v->group]];
    Node *n=cursor();
    return !n?cat->nodes:n->group?n:cat->nodes+n->parent;
}
static char *field_name(void){
    Node *n=selected();
    return n&&n->count?cat->keys[n->first+v->field]:NULL;
}
static bool is_file(void){
    return field_name()&&cat->binary[selected()->first+v->field];
}
static const char *editable_value(void){
    Node *n=selected();
    const char *key=field_name();
    if(!key||is_file())return NULL;
    return !strcmp(key,"Title")?n->title:!strcmp(key,"UserName")?n->user:!strcmp(key,"URL")?n->url:NULL;
}
static void filter(void){
    v->group=clamp(v->group,cat->ng);
    cat->ne=0;
    // Suppress the database root. A folder and its children share one cursor.
    int skip_depth=0;
    for(int i=1;i<cat->total;i++){
        Node *n=cat->nodes+i;
        if(*v->filter){
            if(!matches_entry(n,v->filter))continue;
        }else{
            if(skip_depth&&n->depth>skip_depth)continue;
            skip_depth=n->group&&v->collapsed[i]?n->depth:0;
        }
        cat->entries[cat->ne++]=i;
    }
    v->entry=clamp(v->entry,cat->ne);
    v->field=clamp(v->field,selected()?selected()->count:0);
}
static bool load_catalog(slice file,const char *pw){
    int r=execute(pw?UNLOCK:ADOPT,file,pw,NULL,NULL,NULL,0);
    Catalog *next=r?NULL:parse_catalog(answer);
    release_answer();
    if(!next){
        message=r==AUTH?"Authentication failed":r==RESOURCE?"Memory limit":"Invalid or unsupported database";
        return false;
    }
    if(cat){
        // Node offsets change on edits, so migrate folded folders by UUID.
        bool folded[MAX_NODES]={0};
        for(int i=1;i<cat->ng;i++)if(v->collapsed[cat->groups[i]]){
            for(int j=1;j<next->ng;j++)
                if(!strcmp(cat->nodes[cat->groups[i]].id,next->nodes[next->groups[j]].id)){
                    folded[next->groups[j]]=true;break;
                }
        }
        memcpy(v->collapsed,folded,sizeof folded);
    }
    free_catalog(cat);cat=next;
    return true;
}
// An edit can reorder siblings. Never infer identity from the label or row index.
typedef struct {char group[33],entry[33];} Focus;
static Focus remember_focus(void){
    Focus focus={0};
    if(cat){
        strcpy(focus.group,group()->id);
        if(cursor())strcpy(focus.entry,cursor()->id);
    }
    return focus;
}
static void restore_focus(Focus focus){
    for(int i=0;i<cat->ng;i++)
        if(!strcmp(cat->nodes[cat->groups[i]].id,focus.group)){v->group=i;break;}
    filter();
    for(int i=0;i<cat->ne;i++){
        if(!strcmp(cat->nodes[cat->entries[i]].id,focus.entry)){
            v->entry=i;
            v->field=clamp(v->field,cursor()->count);
            return;
        }
    }
    v->field=0;
}
static void reset_input(int mode){
    crypto_wipe(v->input,sizeof v->input);v->len=v->tail=0;v->mode=mode;
}
static void forget_ui(void){
    clear_clip();clip_until=0;help=false;reveal_until=0;close_history();
    free_catalog(cat);cat=NULL;forget_database();
    crypto_wipe(master,INPUT_SIZE);crypto_wipe(v,sizeof *v);
    unlocked=false;v->mode=PASSWORD_PROMPT;
}
static void view_key(byte key[32]){
    static const byte label[]="lazykdbx tui view v1";
    crypto_blake2b_keyed(key,32,cached.mac,64,label,sizeof label);
}
static void lock_ui(void){
    byte key[32];
    view_key(key);
    crypto_aead_lock((byte*)&db.sealed_view,db.tag,key,db.nonce,NULL,0,(byte*)v,sizeof *v);
    crypto_wipe(key,sizeof key);
    db.sealed=true;
    forget_ui();message="Locked";
}
static bool unlock_ui(void){
    if(!load_catalog(current,v->input))return false;
    memcpy(master,v->input,v->len+1);
    crypto_wipe(v,sizeof *v);
    byte nonce[24];
    if(!random_nonce(nonce)){
        forget_ui();message="Random source unavailable";return false;
    }
    if(db.sealed){
        byte key[32];view_key(key);
        int fail=crypto_aead_unlock((byte*)v,db.tag,key,db.nonce,NULL,0,(byte*)&db.sealed_view,sizeof *v);
        crypto_wipe(key,sizeof key);
        if(fail){forget_ui();message="Cannot restore session";return false;}
        db.sealed=false;crypto_wipe(&db.sealed_view,sizeof db.sealed_view);
    }else{v->mode=BROWSE;v->panel=1;}
    memcpy(db.nonce,nonce,sizeof nonce);
    filter();idle=now_ms();unlocked=true;message="Unlocked";return true;
}
static bool dirty(void){return modified;}
static void update_dirty(void){
    byte hash[32];
    modified=!vault_digest(current,hash)||crypto_verify32(hash,db.base);
}
static void discard_versions(int first){
    for(int i=first;i<=db.last;i++){locked_free(db.versions[i].p);db.versions[i]=(slice){0};}
    db.last=first-1;
}
static void push_version(slice next){
    discard_versions(db.at+1);
    if(db.last==VERSIONS-1){
        locked_free(db.versions[0].p);
        memmove(db.versions,db.versions+1,(VERSIONS-1)*sizeof(slice));
        db.last--;
    }
    db.at=++db.last;current=next;update_dirty();
}
static void step_version(int direction){
    int idx=db.at+direction;
    if(idx<0||idx>db.last){message="No more changes";return;}
    Focus focus=remember_focus();
    if(load_catalog(db.versions[idx],master)){
        db.at=idx;update_dirty();restore_focus(focus);message=direction<0?"Undone":"Redone";
    }else forget_ui();
}
static bool accept_change(slice next,int op,const char *value,const char *pw);
static bool change_entry(int op,const char *id,const char *key,const char *value,unsigned number){
    int rc;
    if(op==ADD_FILE){
        pathchar *path=path_from(value);
        slice data=path?read_file(path):(slice){0};free(path);
        if(!data.p){message="Cannot open nonempty attachment";return false;}
        byte *tmp=locked_alloc(current.n);
        if(tmp)memcpy(tmp,current.p,current.n);
        rc=tmp?process_database(op,tmp,current.n,(byte*)master,strlen(master),id,key,data.p,data.n,0):RESOURCE;
        locked_free(tmp);locked_free(data.p);
    }else rc=execute(op,current,master,id,key,value,number);
    if(rc){message=rc==NOT_FOUND?"Field or object not found":"Change rejected";return false;}
    slice next=answer;answer=(slice){0};
    return accept_change(next,op,value,NULL);
}
static bool accept_change(slice next,int op,const char *value,const char *pw){
    Focus focus=remember_focus();
    if(!load_catalog(next,pw)){
        locked_free(next.p);
        if(!load_catalog(current,master))forget_ui();
        return false;
    }
    if(op==REKEY){
        crypto_wipe(master,INPUT_SIZE);strcpy(master,value);
        discard_versions(0);
    }
    push_version(next);restore_focus(focus);
    if(*v->filter && *focus.entry && (op==RESTORE||op==RENAME||op==EDIT) &&
       (!cursor()||strcmp(cursor()->id,focus.entry))){
        // A title, login or URL change can remove the selected result.
        for(int i=1;i<cat->total;i++)if(!strcmp(cat->nodes[i].id,focus.entry)){
            for(int parent=cat->nodes[i].parent;parent>0;parent=cat->nodes[parent].parent)
                v->collapsed[parent]=false;
            *v->filter=0;restore_focus(focus);break;
        }
    }
    message="Changed in memory · Ctrl+S to save";return true;
}
#include "form.inc"
#include "revisions.inc"
#include "screen.inc"
#include "actions.inc"
