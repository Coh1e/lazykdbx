// Store the original KDBX header and authenticated ciphertext blocks under
// their SHA-256 names. No separate encryption scheme or plaintext XML files.
#define _WIN32_WINNT 0x0a00
#include "share.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { MAX_VAULT=64*1024*1024, MAX_RECORDS=65538, RECORD=65 };
static const char magic[]="LKSTORE1\n";
static const WCHAR meta[]=L".lazykdbx";

static WCHAR *child(const WCHAR *root,const WCHAR *leaf) {
    size_t n=wcslen(root)+wcslen(leaf)+2;
    if (n>32767) return NULL;
    WCHAR *path=calloc(n,sizeof *path);
    if (path) swprintf(path,n,L"%ls\\%ls",root,leaf);
    return path;
}
static HANDLE open_item(const WCHAR *name,bool directory) {
    if (!name) return INVALID_HANDLE_VALUE;
    HANDLE h=CreateFileW(name,directory ? FILE_READ_ATTRIBUTES : GENERIC_READ,
        FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|
        (directory ? FILE_FLAG_BACKUP_SEMANTICS : 0),NULL);
    if (h==INVALID_HANDLE_VALUE) return h;
    BY_HANDLE_FILE_INFORMATION info;
    if (GetFileType(h)!=FILE_TYPE_DISK || !GetFileInformationByHandle(h,&info) ||
        (info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT) ||
        !!(info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=directory) {
        CloseHandle(h);
        return INVALID_HANDLE_VALUE;
    }
    return h;
}

HANDLE open_source(const WCHAR *path) {
    DWORD attr=GetFileAttributesW(path);
    if (attr==INVALID_FILE_ATTRIBUTES) return INVALID_HANDLE_VALUE;
    return open_item(path,(attr&FILE_ATTRIBUTE_DIRECTORY)!=0);
}

void close_vault(vault_input *input) {
    if (input->pins) {
        release_layout(input->pins,false);
        free(input->pins);
    }
    HANDLE handles[]={input->head,input->metadata,input->file};
    for (size_t i=0;i<3;i++)
        if (handles[i] && handles[i]!=INVALID_HANDLE_VALUE) CloseHandle(handles[i]);
    *input=(vault_input){0};
}

// Hold the selected version until the caller finishes publishing its result.
// The parent directory handle alone does not prevent replacement of HEAD.
bool open_vault(vault_input *input,const WCHAR *path) {
    *input=(vault_input){.file=open_source(path)};
    BY_HANDLE_FILE_INFORMATION info;
    if (input->file==INVALID_HANDLE_VALUE || !GetFileInformationByHandle(input->file,&info)) goto fail;
    if (!(info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)) return true;
    WCHAR *directory=child(path,meta);
    if (!directory) goto fail;
    input->metadata=open_item(directory,true);
    WCHAR *head=child(directory,L"HEAD");
    free(directory);
    if (input->metadata!=INVALID_HANDLE_VALUE) input->head=open_item(head,false);
    free(head);
    if (input->head && input->head!=INVALID_HANDLE_VALUE) {
        input->pins=calloc(1,sizeof *input->pins);
        if (input->pins) return true;
    }
fail:
    close_vault(input);
    return false;
}

bool read_version(const vault_input *input,vault_version *version) {
    // Ignore access time and visible directory changes. Moving the vault file
    // or HEAD away and back can leave its ID, bytes and last write time intact.
    FILE_BASIC_INFO info;
    HANDLE selected=input->head ? input->head : input->file;
    memset(version,0,sizeof *version);
    if (!GetFileInformationByHandleEx(input->file,FileIdInfo,&version->root,sizeof version->root) ||
        (input->metadata && !GetFileInformationByHandleEx(input->metadata,FileIdInfo,
                                                          &version->metadata,sizeof version->metadata)) ||
        (input->head && !GetFileInformationByHandleEx(input->head,FileIdInfo,&version->head,sizeof version->head)) ||
        !GetFileInformationByHandleEx(selected,FileBasicInfo,&info,sizeof info)) return false;
    version->changed=info.ChangeTime.QuadPart;
    version->written=info.LastWriteTime.QuadPart;
    return true;
}

static enum result read_bytes(HANDLE h,size_t max,slice *out,const release_guard *guard) {
    LARGE_INTEGER size;
    DWORD n;
    if (!GetFileSizeEx(h,&size) || size.QuadPart<=0 || (uint64_t)size.QuadPart>max) return INVALID;
    byte *p=locked_alloc(size.LowPart);
    if (!p) return RESOURCE;
    DWORD used=0;
    while (used<size.LowPart) {
        DWORD want=size.LowPart-used;
        if (guard && want>65536) want=65536;
        if (guard && !can_release(guard)) {locked_free(p);return EXPIRED;}
        if (!ReadFile(h,p+used,want,&n,NULL) || n!=want) {
            locked_free(p);
            return IO_ERROR;
        }
        used+=n;
#ifdef LK_TEST_READ_PAUSE
        extern void test_source_read(DWORD bytes);
        if (guard) test_source_read(n);
#endif
    }
    if (guard && !can_release(guard)) {locked_free(p);return EXPIRED;}
    *out=(slice){p,used};
    return OK;
}

static bool name_for(slice data,byte record[RECORD]) {
    byte digest[32];
    if (!vault_digest(data,digest)) return false;
    const char *digits="0123456789abcdef";
    for (size_t i=0;i<32;i++) {
        record[2*i]=digits[digest[i]>>4];
        record[2*i+1]=digits[digest[i]&15];
    }
    record[64]='\n';
    return true;
}
static WCHAR *object_path(const WCHAR *dir,const byte *record) {
    WCHAR name[65]={0};
    for (size_t i=0;i<64;i++) {
        if (!record[i] || !strchr("0123456789abcdef",record[i])) return NULL;
        name[i]=record[i];
    }
    return record[64]=='\n' ? child(dir,name) : NULL;
}

typedef struct {
    WCHAR *root,*objects,*snapshots,*head;
    HANDLE hold[3];
    layout_watch *pins;
    const release_guard *guard;
} store;

static bool layout(store *s,const WCHAR *dir,bool create) {
    s->root=child(dir,meta);
    if (!s->root) return false;
    s->objects=child(s->root,L"objects");
    s->snapshots=child(s->root,L"snapshots");
    s->head=child(s->root,L"HEAD");
    const WCHAR *paths[]={s->root,s->objects,s->snapshots};
    for (size_t i=0;i<3;i++) {
        if (!paths[i] || (create && !CreateDirectoryW(paths[i],NULL))) return false;
        s->hold[i]=open_item(paths[i],true);
        if (s->hold[i]==INVALID_HANDLE_VALUE) return false;
    }
    return s->head!=NULL;
}
static void release_store(store *s) {
    for (size_t i=0;i<3;i++)
        if (s->hold[i] && s->hold[i]!=INVALID_HANDLE_VALUE) CloseHandle(s->hold[i]);
    free(s->root); free(s->objects); free(s->snapshots); free(s->head);
}

static enum result fetch(const WCHAR *dir,const byte *record,size_t max,slice *out,const store *s) {
    layout_watch *pins=s?s->pins:NULL;
    WCHAR *path=object_path(dir,record);
    HANDLE h=open_item(path,false);
    free(path);
    if (h==INVALID_HANDLE_VALUE) return IO_ERROR;
    if (pins && !pin_layout_handle(pins,h)) {CloseHandle(h);return RESOURCE;}
    enum result r=read_bytes(h,max,out,s?s->guard:NULL);
    if (!pins) CloseHandle(h);
    if (r==OK) {
        byte actual[RECORD];
        if (!name_for(*out,actual) || memcmp(actual,record,RECORD)) {
            locked_free(out->p);
            *out=(slice){0};
            return INVALID;
        }
    }
    return r;
}

static bool read_head(HANDLE head,byte id[RECORD]) {
    LARGE_INTEGER size;
    DWORD n;
    return head && head!=INVALID_HANDLE_VALUE && GetFileSizeEx(head,&size) &&
        size.QuadPart==RECORD && ReadFile(head,id,RECORD,&n,NULL) && n==RECORD && id[64]=='\n';
}

/* A NULL destination verifies the same manifest, objects and total byte limit
   without keeping an additional contiguous copy of the ciphertext. */
static enum result assemble(store *s,const WCHAR *snapshot,HANDLE head,slice *out) {
    byte id[RECORD];
    if (snapshot) {
        if (wcslen(snapshot)!=64) return INVALID;
        for (size_t i=0;i<64;i++) {
            if (snapshot[i]>127) return INVALID;
            id[i]=(byte)snapshot[i];
        }
        id[64]='\n';
    } else if (!read_head(head,id)) return INVALID;
    slice manifest={0},buf={0};
    const size_t offset=sizeof magic-1;
    enum result r=fetch(s->snapshots,id,offset+RECORD*MAX_RECORDS,&manifest,s);
    if (r!=OK) goto done;
    r=INVALID;
    if (manifest.n<offset+3*RECORD || (manifest.n-offset)%RECORD ||
        memcmp(manifest.p,magic,offset)) goto done;
    size_t capacity=0;
    for (size_t i=offset;i<manifest.n;i+=RECORD) {
        if (s->guard && !can_release(s->guard)) {r=EXPIRED;goto done;}
        slice part={0};
        r=fetch(s->objects,manifest.p+i,MAX_VAULT-buf.n,&part,s);
        if (r!=OK) goto done;
        if (s->guard && !can_release(s->guard)) {
            locked_free(part.p);
            r=EXPIRED;
            goto done;
        }
        if (out && capacity<buf.n+part.n) {
            capacity=min(MAX_VAULT,max(65536,max(buf.n+part.n,capacity*2)));
            void *next=locked_resize(buf.p,capacity);
            if (!next) { locked_free(part.p); r=RESOURCE; goto done; }
            buf.p=next;
        }
        if (out) memcpy(buf.p+buf.n,part.p,part.n);
        buf.n+=part.n;
        locked_free(part.p);
    }
    if (out) *out=buf;
    buf.p=NULL;
done:
    locked_free(manifest.p);
    locked_free(buf.p);
    return r;
}

enum result load_source(const vault_input *input,const WCHAR *path,slice *out) {
    return load_guarded_source(input,path,out,NULL);
}

enum result load_guarded_source(const vault_input *input,const WCHAR *path,slice *out,
                                const release_guard *guard) {
    if (guard && !can_release(guard)) return EXPIRED;
    HANDLE h=input->file;
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(h,&info)) return IO_ERROR;
    if (!(info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY))
        return out ? read_bytes(h,MAX_VAULT,out,guard) : INVALID;
    layout_watch *pins=input->pins;
    if (!pins) return IO_ERROR;
    store s={.pins=pins,.guard=guard};
    enum result r=IO_ERROR;
    if (layout(&s,path,false)) {
        r=RESOURCE;
        for (size_t i=0;i<3;i++) {
            if (!pin_layout_handle(pins,s.hold[i])) goto done;
            s.hold[i]=NULL;
        }
        r=assemble(&s,NULL,input->head,out);
    }
done:
    release_store(&s);
    return r;
}

static uint32_t little32(const byte *p) {
    uint32_t n;
    memcpy(&n,p,4);
    return n;
}

static bool put(const WCHAR *dir,slice data,byte *record) {
    if (!name_for(data,record)) return false;
    WCHAR *path=object_path(dir,record);
    bool ok=path && publish_new(path,data);
    if (!ok) {
        // Reuse only a verified, byte-identical immutable object.
        slice existing={0};
        ok=fetch(dir,record,data.n,&existing,NULL)==OK && existing.n==data.n &&
           !memcmp(data.p,existing.p,data.n);
        locked_free(existing.p);
    }
    free(path);
    return ok;
}

// Called only after the reader has authenticated this exact byte sequence.
static enum result archive(store *s,slice file,bool initial) {
    size_t pos=12;
    for (;;) {
        if (pos>file.n || file.n-pos<5) return INVALID;
        byte type=file.p[pos];
        size_t count=little32(file.p+pos+1);
        if (count>file.n-pos-5) return INVALID;
        pos+=5+count;
        if (!type) break;
    }
    if (file.n-pos<64) return INVALID;
    pos+=64;
    const size_t limit=sizeof magic-1+MAX_RECORDS*RECORD;
    slice manifest={locked_alloc(limit),sizeof magic-1};
    if (!manifest.p) return RESOURCE;
    memcpy(manifest.p,magic,manifest.n);
    enum result r=IO_ERROR;
    if (!put(s->objects,(slice){file.p,pos},manifest.p+manifest.n)) goto done;
    manifest.n+=RECORD;
    for (;;) {
        if (manifest.n+RECORD>limit || file.n-pos<36) { r=INVALID; goto done; }
        size_t n=little32(file.p+pos+32);
        if (n>file.n-pos-36) { r=INVALID; goto done; }
        if (!put(s->objects,(slice){file.p+pos,n+36},manifest.p+manifest.n)) goto done;
        manifest.n+=RECORD;
        pos+=n+36;
        if (!n) break;
    }
    if (pos!=file.n) { r=INVALID; goto done; }
    byte id[RECORD];
    if (!put(s->snapshots,manifest,id)) goto done;
    if (initial && !publish_new(s->head,(slice){id,RECORD})) goto done;
    printf("%.64s\n",(char *)id);
    r=OK;
done:
    locked_free(manifest.p);
    return r;
}

// Snapshot names are already public. Hash checks here test storage integrity.
// Only join/recover authenticate a database with its own master password.
static enum result inventory(store *s) {
    HANDLE head=open_item(s->head,false);
    byte current[RECORD]={0};
    bool have_head=read_head(head,current);
    WCHAR *pattern=child(s->snapshots,L"*");
    WIN32_FIND_DATAW item;
    HANDLE search=pattern ? FindFirstFileW(pattern,&item) : INVALID_HANDLE_VALUE;
    free(pattern);
    enum result r=IO_ERROR;
    if (search==INVALID_HANDLE_VALUE) goto done;
    bool listed_head=false;
    r=OK;
    do {
        const WCHAR *name=item.cFileName;
        if (wcslen(name)!=64 || wcsspn(name,L"0123456789abcdef")!=64) continue;
        char id[65]={0};
        for (unsigned i=0;i<64;i++) id[i]=(char)name[i];
        bool selected=have_head && !memcmp(current,id,64);
        if (selected) listed_head=true;
        enum result check=assemble(s,name,NULL,NULL);
        if (check!=OK && r==OK) r=check;
        if (printf("%s\t%s\t%s\n",id,selected ? "HEAD":"snapshot",
                   check==OK ? "hash-ok" : check==INVALID ? "damaged":"unavailable")<0) {
            r=IO_ERROR;
            goto done;
        }
    } while (FindNextFileW(search,&item));
    if (GetLastError()!=ERROR_NO_MORE_FILES) r=IO_ERROR;
    else if (!listed_head) {
        fputs("HEAD missing or invalid. Specify a snapshot ID to recover.\n",stderr);
        if (r==OK) r=INVALID;
    }
done:
    if (search!=INVALID_HANDLE_VALUE) FindClose(search);
    if (head!=INVALID_HANDLE_VALUE) CloseHandle(head);
    return r;
}

enum result store_command(const WCHAR *verb,const WCHAR *source,const WCHAR *target,
                          const WCHAR *snapshot) {
    bool recover=!wcscmp(verb,L"recover"),list=!wcscmp(verb,L"snapshots");
    bool join=!wcscmp(verb,L"join"),initial=recover || !wcscmp(verb,L"split");
    store s={0};
    HANDLE head=INVALID_HANDLE_VALUE;
    HANDLE h=open_item(source,join || recover || list);
    if (h==INVALID_HANDLE_VALUE) return IO_ERROR;
    enum result r=IO_ERROR;
    slice raw={0},copy={0},password={0};
    query q={.capacity=65536,.tree=initial,.destination=target};
    vault_key *key=NULL;
    if (join || recover || list) {
        if (!layout(&s,source,false)) goto done;
        if (list) {r=inventory(&s); goto done;}
        if (!snapshot) {
            head=open_item(s.head,false);
            if (head==INVALID_HANDLE_VALUE) goto done;
        }
        r=assemble(&s,snapshot,head,&raw);
        if (recover) {
            release_store(&s);
            s=(store){0};
        }
    } else r=read_bytes(h,MAX_VAULT,&raw,NULL);
    if (r!=OK) goto done;
    r=RESOURCE;
    copy=(slice){locked_alloc(raw.n),raw.n};
    password.p=locked_alloc(16384);
    key=locked_alloc(sizeof *key);
    q.data=locked_alloc(q.capacity);
    if (!copy.p || !password.p || !key || !q.data) goto done;
    memcpy(copy.p,raw.p,raw.n);
    if (!read_line(&password,"Password: ")) { r=IO_ERROR; goto done; }
    r=read_kdbx(copy,&password,key,&q);
    if (r!=OK) goto done;
    if (join) {
        r=publish_new(target,raw) ? OK : IO_ERROR;
    } else {
        if (initial) {
            release_guard guard={.deadline=ULLONG_MAX};
            r=write_index(&q,&guard);
            if (r!=OK) goto done;
        }
        r=layout(&s,target,initial) ? archive(&s,raw,initial) : IO_ERROR;
    }
done:
    if (head!=INVALID_HANDLE_VALUE) CloseHandle(head);
    CloseHandle(h);
    release_store(&s);
    locked_free(key);
    locked_free(q.data);
    locked_free(copy.p);
    locked_free(raw.p);
    locked_free(password.p);
    return r;
}
