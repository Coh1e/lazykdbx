#define _WIN32_WINNT 0x0a00
#include "share.h"
#include "../layout.h"
#include <stdio.h>
#include <stdlib.h>

/* Diagnostics use only names observed in the public tree. Never reconstruct
 * a missing path from decrypted titles. The scanner limits depth to 100. */
static WCHAR *public_path(const node *parent,const WCHAR *leaf) {
    const WCHAR *parts[102];
    size_t count=0,length=0;
    parts[count++]=leaf;
    for (;parent;parent=parent->parent) {
        if (!parent->public_leaf || count>=102) return NULL;
        parts[count++]=parent->public_leaf;
    }
    for (size_t i=0;i<count;i++) length+=wcslen(parts[i])+1;
    WCHAR *path=malloc((length+1)*sizeof *path);
    if (!path) return NULL;
    size_t pos=0;
    while (count) {
        const WCHAR *part=parts[--count];
        while (*part) {
            WCHAR ch=*part++;
            path[pos++]=ch;
        }
        if (count) path[pos++]=L'\\';
    }
    path[pos]=0;
    return path;
}

static bool report_path(const node *parent,const WCHAR *leaf,int number) {
    WCHAR *path=public_path(parent,leaf);
    if (!path) return false;
    size_t pos=wcslen(path);
    bool exact=true;
    for (size_t i=0;i<pos;i++) {
        WCHAR ch=path[i];
        if (ch<32 || (ch>=127 && ch<=159) || (ch>=0x202a && ch<=0x202e) ||
            (ch>=0x2066 && ch<=0x2069)) {path[i]=L'?';exact=false;}
    }
    DWORD mode,written;
    HANDLE err=GetStdHandle(STD_ERROR_HANDLE);
    const WCHAR *prefix=number==1 ? L"1 " : number==2 ? L"2 " : L"  ";
    if (GetConsoleMode(err,&mode)) {
        if (!WriteConsoleW(err,prefix,2,&written,NULL) || written!=2 ||
            !WriteConsoleW(err,path,(DWORD)pos,&written,NULL) || written!=pos ||
            !WriteConsoleW(err,L"\r\n",2,&written,NULL)) exact=false;
    } else {
        int cap=(int)(pos*3+1);
        char *text=malloc(cap);
        if (!text || !WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,path,-1,text,cap,NULL,NULL) ||
            fprintf(stderr,"%ls%s\n",prefix,text)<0) exact=false;
        free(text);
    }
    free(path);
    return exact;
}

static void ask_choice(layout_watch *watch,const node *p,const node *parent,const WCHAR *leaf) {
    for (size_t i=0;i<watch->answered;i++)
        if (!strcmp(watch->answers[i].id,p->id)) return;
    if (WaitForSingleObject(watch->changes,0)!=WAIT_TIMEOUT ||
        fputs("Keep path 1 or 2 (Enter cancels):\n",stderr)==EOF || fflush(stderr)) return;
    slice answer={locked_alloc(16384),0};
    if (!answer.p) return;
    int pick=read_line(&answer,NULL) && answer.n==1 ? answer.p[0]-'0' : 0;
    locked_free(answer.p);
    if (pick!=1 && pick!=2) {
        fputs("Sync cancelled. No path selected.\n",stderr);
        return;
    }
    WCHAR *path=pick==1?public_path(p->parent,p->public_leaf):public_path(parent,leaf);
    if (!path) return;
    layout_preference *items=realloc(watch->answers,(watch->answered+1)*sizeof *items);
    if (!items) {free(path);return;}
    watch->answers=items;
    layout_preference *item=&items[watch->answered++];
    memcpy(item->id,p->id,sizeof item->id);
    item->path=path;
    item->group=p->group;
}

static bool label(node *p,WCHAR *name) {
    size_t n=wcslen(name);
    if (!p->fresh && !wcscmp(name,p->expected+1)) return true;
    if (!p->group) {
        if (n<7 || _wcsicmp(name+n-6,L".lkref")) return false;
        name[n-=6]=0;
    }
    if (n>=35 && name[n-35]==L' ' && name[n-34]==L'[' && name[n-1]==L']' &&
        wcsspn(name+n-33,L"0123456789abcdefABCDEF")==32) {
        for (unsigned i=0;i<32;i++) if (name[n-33+i]!=(WCHAR)p->id[i]) return false;
        name[n-=35]=0;
    }
    if (!n) return false;
    int size=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,name,-1,NULL,0,NULL,NULL);
    p->label=size>0 ? malloc(size) : NULL;
    return p->label && WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,name,-1,
                                          p->label,size,NULL,NULL)==size;
}

bool pin_layout_handle(layout_watch *watch,HANDLE h) {
    if (watch->count==watch->capacity) {
        size_t next=watch->capacity ? watch->capacity*2 : 64;
        HANDLE *pins=realloc(watch->pins,next*sizeof *pins);
        if (!pins) return false;
        watch->pins=pins;
        watch->capacity=next;
    }
    watch->pins[watch->count++]=h;
    return true;
}

/* Match an observed public path only. Never open a path supplied as a choice. */
static bool selected_path(const WCHAR *path,const node *parent,const WCHAR *leaf) {
    size_t end=wcslen(path);
    for (;;) {
        size_t n=wcslen(leaf);
        if (end<n || wcsncmp(path+end-n,leaf,n)) return false;
        end-=n;
        if (!parent) return !end;
        if (!end || (path[end-1]!=L'\\' && path[end-1]!=L'/')) return false;
        end--;
        leaf=parent->public_leaf;
        parent=parent->parent;
    }
}

typedef struct {
    const edit_plan *plan;
    size_t resolved;
    bool conflicts;
} layout_choice;

enum decision { REJECT_DUPLICATE, KEEP_FIRST, KEEP_SECOND };

static enum decision choose_entry(layout_choice *choice,node *p,const node *parent,
                                  const WCHAR *name,bool dir) {
    if (!p->preferred_path || dir || p->group || p->fresh || !parent) return REJECT_DUPLICATE;
    bool first=selected_path(p->preferred_path,p->parent,p->public_leaf);
    bool second=selected_path(p->preferred_path,parent,name);
    if (first==second) return REJECT_DUPLICATE;
    p->preferred_path=NULL;
    choice->resolved++;
    return first?KEEP_FIRST:KEEP_SECOND;
}

static bool scan(model *m,node *parent,WCHAR *path,unsigned depth,layout_choice *choice,bool verify) {
    const edit_plan *plan=choice->plan;
    layout_watch *watch=plan->watch;
    size_t n=wcslen(path);
    if (depth>100 || n+MAX_PATH+16>=32768) return false;
    wcscpy(path+n,L"\\*");
    WIN32_FIND_DATAW item;
    HANDLE find=FindFirstFileW(path,&item);
    path[n]=0;
    if (find==INVALID_HANDLE_VALUE) return false;
    bool ok=false;
    do {
        WCHAR *name=item.cFileName;
        if (!wcscmp(name,L".") || !wcscmp(name,L"..") ||
            (!parent && !_wcsicmp(name,L".lazykdbx")) ||
            (parent && !_wcsicmp(name,L".lkgroup"))) continue;
        if (item.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT) goto done;
        path[n]=L'\\'; wcscpy(path+n+1,name);
        bool dir=(item.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0;
        char id[33]={0};
        size_t len=wcslen(path);
        if (dir) wcscpy(path+len,L"\\.lkgroup");
        bool draft=false;
        HANDLE pin=NULL;
        bool known=pin_reference(path,id,&draft,&pin);
        if (known && !pin_layout_handle(watch,pin)) {CloseHandle(pin);goto done;}
        if (dir && draft) goto done;
        DWORD err=GetLastError();
        path[len]=0;
        if (!known) {
            if (verify || !dir || !parent || err!=ERROR_FILE_NOT_FOUND) goto done;
            GUID guid;
            if (CoCreateGuid(&guid)!=S_OK) goto done;
            const byte *raw=(byte *)&guid;
            for (int i=0;i<16;i++) snprintf(id+i*2,3,"%02x",raw[i]);
        }
        node *p=layout_lookup(m,id);
        /* A discarded subtree may only repeat children already present in
           the selected tree. Do not add nodes or accept moves in this pass. */
        if (verify) {
            if (!p || !p->seen || p->parent!=parent || p->group!=dir ||
                p->draft!=draft || wcscmp(p->public_leaf,name)) goto done;
            if (dir) {
                HANDLE hold=open_source(path);
                if (hold==INVALID_HANDLE_VALUE) goto done;
                if (!pin_layout_handle(watch,hold)) {CloseHandle(hold);goto done;}
                if (!scan(m,p,path,depth+1,choice,true)) goto done;
            }
            path[n]=0;
            continue;
        }
        if (p && dir && p->group && p->preferred_path &&
            !selected_path(p->preferred_path,parent,name)) {
            if (!parent || p->alternate_path) goto done;
            HANDLE hold=open_source(path);
            if (hold==INVALID_HANDLE_VALUE) goto done;
            if (!pin_layout_handle(watch,hold)) {CloseHandle(hold);goto done;}
            p->alternate_path=_wcsdup(path);
            if (!p->alternate_path) goto done;
            p->alternate_depth=depth+1;
            path[n]=0;
            continue;
        }
        if (!p && parent && (dir || draft)) {
            p=layout_add(m,id,dir);
            if (!p) goto done;
            p->fresh=true;
        }
        if (p && p->seen) {
            enum decision action=choose_entry(choice,p,parent,name,dir);
            if (action==REJECT_DUPLICATE) {
                fprintf(stderr,"Duplicate %s %s\n",dir ? "group":"entry",id);
                bool prompt=plan->interactive_sync && !p->fresh && p!=m->root && parent && p->group==dir;
                bool first=report_path(p->parent,p->public_leaf,prompt?1:0);
                bool second=report_path(parent,name,prompt?2:0);
                if (plan->interactive_sync) {
                    if (first && second && prompt)
                        ask_choice(watch,p,parent,name);
                    goto done;
                }
                if (dir || p->group) goto done;
                /* Entries have no descendants. Keep collecting diagnostics,
                   but never stage markers for an ambiguous tree. */
                choice->conflicts=true;
                path[n]=0;
                continue;
            }
            if (action==KEEP_FIRST) {path[n]=0;continue;}
            free(p->public_leaf);
            free(p->label);
            p->label=NULL;
        }
        if (!p) {
            fprintf(stderr,"Unknown %s %s\n",dir ? "group":"entry",id);
            report_path(parent,name,0);
            goto done;
        }
        p->public_leaf=_wcsdup(name);
        if (!p->public_leaf) goto done;
        if (p->group!=dir || (!parent && p!=m->root) ||
            (parent && p==m->root) || !label(p,name)) goto done;
        p->seen=true;
        p->draft=draft;
        p->parent=parent;
        if (dir) {
            p->hold=open_source(path);
            if (p->hold==INVALID_HANDLE_VALUE) goto done;
            p->needs_marker=!known;
            if (!scan(m,p,path,depth+1,choice,false)) goto done;
        }
        path[n]=0;
    } while (FindNextFileW(find,&item));
    ok=GetLastError()==ERROR_NO_MORE_FILES;
done:
    FindClose(find);
    path[n]=0;
    return ok;
}

enum result scan_layout(model *m,const edit_plan *plan,WCHAR *dir) {
    enum result r=INVALID;
    DWORD length=GetFullPathNameW(plan->directory,32768,dir,NULL);
    if (!length || length>=32760 || dir[1]!=L':') return r;
    memmove(dir+4,dir,(length+1)*sizeof *dir);
    memcpy(dir,L"\\\\?\\",4*sizeof *dir);
    r=CHANGED;
    layout_choice choice={.plan=plan};
    for (size_t i=0;i<plan->preference_count;i++) {
        const layout_preference *pref=&plan->preferences[i];
        node *p=layout_lookup(m,pref->id);
        if (!p || p==m->root || p->group!=pref->group || p->preferred_path) return CHANGED;
        p->preferred_path=pref->path;
    }
    if (!plan->watch || !scan(m,NULL,dir,0,&choice,false) || choice.conflicts) return r;
    for (node *p=m->root;p;p=p->all) {
        if (!p->group || !p->preferred_path) continue;
        if (!p->seen || !p->alternate_path) return CHANGED;
        wcscpy(dir,p->alternate_path);
        if (!scan(m,p,dir,p->alternate_depth,&choice,true)) {
            fprintf(stderr,"Unmatched contents in duplicate group %s\n",p->id);
            return CHANGED;
        }
        choice.resolved++;
    }
    if (plan->preference_count!=choice.resolved) {
        fputs("No matching duplicate entry\n",stderr);
        return r;
    }
    bool missing=false;
    for (node *p=m->root;p;p=p->all) {
        if (p->seen) continue;
        missing=true;
        fprintf(stderr,"Missing %s %s\n",p->group ? "group":"entry",p->id);
        p->parent=p->original;
    }
    if (missing && !plan->restore_missing) return r;
    return OK;
}

struct pending_marker {
    struct pending_marker *next;
    HANDLE directory,created;
    byte id[32];
};

enum result stage_markers(model *m,layout_watch *watch) {
    if (!watch) return IO_ERROR;
    for (node *p=m->root;p;p=p->all) {
        if (p->hold && !p->needs_marker) {
            if (!pin_layout_handle(watch,p->hold)) return RESOURCE;
            p->hold=NULL;
        }
        if (!p->needs_marker) continue;
        struct pending_marker *item=malloc(sizeof *item);
        if (!item) return RESOURCE;
        item->next=watch->markers;
        item->directory=p->hold;
        item->created=NULL;
        p->hold=NULL;
        memcpy(item->id,p->id,sizeof item->id);
        watch->markers=item;
    }
    return OK;
}

enum result finish_layout(layout_watch *watch) {
    // Our own marker writes signal the watch. Check immediately before the
    // first write, after re-opening and validating the encrypted candidate.
    if (WaitForSingleObject(watch->changes,0)!=WAIT_TIMEOUT) {
        fputs("Directory changed during sync. Retry with a stable tree.\n",stderr);
        return CHANGED;
    }
    if (!watch->markers) return OK;
    WCHAR *dir=malloc(32768*sizeof *dir);
    if (!dir) return RESOURCE;
    enum result r=OK;
    for (struct pending_marker *p=watch->markers;p;p=p->next) {
        DWORD n=GetFinalPathNameByHandleW(p->directory,dir,32768,FILE_NAME_NORMALIZED);
        if (!n || n>=32768 || !group_marker(dir,p->id,&p->created)) {r=IO_ERROR;break;}
    }
    free(dir);
    return r;
}

bool retain_markers(layout_watch *watch) {
    FILE_DISPOSITION_INFO keep={FALSE};
    for (struct pending_marker *p=watch->markers;p;p=p->next)
        if (!SetFileInformationByHandle(p->created,FileDispositionInfo,&keep,sizeof keep)) return false;
    return true;
}

void release_layout(layout_watch *watch,bool published) {
    for (size_t i=0;i<watch->answered;i++) free((void *)watch->answers[i].path);
    free(watch->answers);
    while (watch->markers) {
        struct pending_marker *item=watch->markers;
        watch->markers=item->next;
        if (item->created) {
            if (!published) {
                FILE_DISPOSITION_INFO remove={TRUE};
                if (!SetFileInformationByHandle(item->created,FileDispositionInfo,&remove,sizeof remove))
                    fprintf(stderr,"Could not roll back new group marker %.32s\n",(char *)item->id);
            }
            CloseHandle(item->created);
        }
        CloseHandle(item->directory);
        free(item);
    }
    for (size_t i=0;i<watch->count;i++) CloseHandle(watch->pins[i]);
    free(watch->pins);
    if (watch->changes && watch->changes!=INVALID_HANDLE_VALUE)
        FindCloseChangeNotification(watch->changes);
}
