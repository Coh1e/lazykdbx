// One explicitly enabled, foreground Windows host per logon and vault path.
#define _WIN32_WINNT 0x0a00
#include "share.h"
#include "../read_gate.h"
#include <aclapi.h>
#include <dpapi.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct { WCHAR pipe[160], stop[160], first[160]; } endpoint;
typedef struct {
    LARGE_INTEGER started;
    FILE_ID_INFO id;
    DWORD selector; // Tree flag for listings, version ordinal for UUID requests.
    char uuid[33], field[1025];
} call;
typedef struct { ULONGLONG deadline; DWORD status, size; } reply;
enum { MAX_REPLY=64*1024*1024 };

static bool token_info(HANDLE process,TOKEN_STATISTICS *stats,DWORD *level) {
    HANDLE token;
    DWORD n;
    union { TOKEN_MANDATORY_LABEL label; BYTE bytes[256]; } integrity;
    if (!OpenProcessToken(process,TOKEN_QUERY,&token)) return false;
    bool ok=GetTokenInformation(token,TokenStatistics,stats,sizeof *stats,&n) &&
        GetTokenInformation(token,TokenIntegrityLevel,&integrity,sizeof integrity,&n);
    if (ok) {
        PSID sid=integrity.label.Label.Sid;
        *level=*GetSidSubAuthority(sid,*GetSidSubAuthorityCount(sid)-1);
    }
    CloseHandle(token);
    return ok;
}

static bool names(const WCHAR *path,endpoint *e) {
    TOKEN_STATISTICS stats;
    DWORD level;
    WCHAR *full=calloc(32768,sizeof *full);
    if (!full) return false;
    DWORD n=GetFullPathNameW(path,32768,full,NULL);
    byte hash[32];
    bool ok=n && n<32768 && CharUpperBuffW(full,n)==n &&
        vault_digest((slice){(byte *)full,n*sizeof *full},hash) &&
        token_info(GetCurrentProcess(),&stats,&level);
    free(full);
    if (!ok) return false;
    WCHAR hex[65];
    for (unsigned i=0;i<32;++i) swprintf(hex+2*i,3,L"%02x",hash[i]);
    WCHAR key[120];
    swprintf(key,120,L"lazykdbx-v2-%08lx%08lx-%08lx-%ls",
             (DWORD)stats.AuthenticationId.HighPart,stats.AuthenticationId.LowPart,level,hex);
    swprintf(e->pipe,160,L"\\\\.\\pipe\\%ls",key);
    swprintf(e->stop,160,L"Local\\%ls",key);
    swprintf(e->first,160,L"\\\\.\\pipe\\%ls-first",key);
    return true;
}

// Restrict both objects to the current logon SID. Do not grant FILE_APPEND_DATA
// (the same bit grants FILE_CREATE_PIPE_INSTANCE on a named pipe).
static PACL security(SECURITY_DESCRIPTOR *sd,DWORD permissions) {
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token)) return NULL;
    DWORD n=0;
    GetTokenInformation(token,TokenLogonSid,NULL,0,&n);
    TOKEN_GROUPS *groups=malloc(n);
    PACL acl=NULL;
    if (groups && GetTokenInformation(token,TokenLogonSid,groups,n,&n) && groups->GroupCount==1) {
        EXPLICIT_ACCESSW access={0};
        access.grfAccessPermissions=permissions;
        access.grfAccessMode=SET_ACCESS;
        BuildTrusteeWithSidW(&access.Trustee,groups->Groups[0].Sid);
        if (SetEntriesInAclW(1,&access,NULL,&acl)!=ERROR_SUCCESS ||
            !InitializeSecurityDescriptor(sd,SECURITY_DESCRIPTOR_REVISION) ||
            !SetSecurityDescriptorDacl(sd,TRUE,acl,FALSE)) {
            LocalFree(acl);
            acl=NULL;
        }
    }
    free(groups);
    CloseHandle(token);
    return acl;
}

static HANDLE peer(HANDLE pipe,bool server) {
    ULONG pid;
    if (!(server ? GetNamedPipeClientProcessId(pipe,&pid) :
                   GetNamedPipeServerProcessId(pipe,&pid))) return NULL;
    HANDLE p=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,pid);
    if (!p) return NULL;
    TOKEN_STATISTICS a,b;
    DWORD la,lb,na=32768,nb=32768;
    WCHAR *images=calloc(65536,sizeof *images);
    bool ok=images && token_info(GetCurrentProcess(),&a,&la) && token_info(p,&b,&lb) &&
        !memcmp(&a.AuthenticationId,&b.AuthenticationId,sizeof(LUID)) && la==lb &&
        QueryFullProcessImageNameW(GetCurrentProcess(),0,images,&na) &&
        QueryFullProcessImageNameW(p,0,images+32768,&nb) &&
        !wcscmp(images,images+32768) && WaitForSingleObject(p,0)==WAIT_TIMEOUT;
    free(images);
    if (!ok) { CloseHandle(p); return NULL; }
    return p;
}

static bool active_guard(const release_guard *g) {
    if (g->stop && WaitForSingleObject(g->stop,0)!=WAIT_TIMEOUT) return false;
    if (g->owner && WaitForSingleObject(g->owner,0)!=WAIT_TIMEOUT) return false;
    return g->window ? lk_window_active(g->window) : GetTickCount64()<g->deadline;
}

bool can_release(const release_guard *g) {
    if (!active_guard(g)) return false;
    if (!g->reference) return true;
    if (!reference_matches(g->reference,g->selection)) {
        if (g->reference_changed) *g->reference_changed=true;
        if (g->stop) SetEvent(g->stop);
        return false;
    }
    return active_guard(g);
}

typedef struct { HANDLE pipe; release_guard guard; bool prompting; } connection;

// A pending operation must finish or be cancelled before its stack storage goes away.
static bool transfer(connection *c,void *data,DWORD size,bool send) {
    ULONGLONG end=GetTickCount64()+10000;
    if (c->prompting && data && !send) end+=125000;
    do {
        if (!can_release(&c->guard)) return false;
        OVERLAPPED ov={0};
        ov.hEvent=CreateEventW(NULL,TRUE,FALSE,NULL);
        if (!ov.hEvent) return false;
        DWORD n=0;
        BOOL ok=!data ? ConnectNamedPipe(c->pipe,&ov) :
            send ? WriteFile(c->pipe,data,size,&n,&ov) : ReadFile(c->pipe,data,size,&n,&ov);
        DWORD err=ok ? 0 : GetLastError();
        if (!data && err==ERROR_PIPE_CONNECTED) ok=TRUE;
        if (err==ERROR_IO_PENDING) {
            HANDLE waits[]={ov.hEvent,c->guard.stop};
            DWORD wait;
            do {
                wait=WaitForMultipleObjects(2,waits,FALSE,100);
            } while (wait==WAIT_TIMEOUT && can_release(&c->guard) &&
                     (!data || GetTickCount64()<end));
            if (wait!=WAIT_OBJECT_0) CancelIoEx(c->pipe,&ov);
            ok=GetOverlappedResult(c->pipe,&ov,&n,TRUE) && wait==WAIT_OBJECT_0;
        }
        CloseHandle(ov.hEvent);
        if (!ok || !can_release(&c->guard)) return false;
        if (!data) return true;
        if (!n || n>size) return false;
        size-=n;
        data=(byte *)data+n;
    } while (size);
    return true;
}

static DWORD padded(DWORD size) {
    DWORD block=CRYPTPROTECTMEMORY_BLOCK_SIZE;
    return (size+block-1)/block*block;
}

// Only wait for an already serving instance. No regular pipe exists while the owner
// authenticates. Retaining this generation's event prevents following a
// replacement host after a lock or restart.
static HANDLE connect_ready(const WCHAR *name,HANDLE stop) {
    ULONGLONG end=GetTickCount64()+10000;
    while (WaitForSingleObject(stop,0)==WAIT_TIMEOUT && GetTickCount64()<end) {
        HANDLE pipe=CreateFileW(name,GENERIC_READ|FILE_WRITE_DATA,0,NULL,OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED|SECURITY_SQOS_PRESENT|SECURITY_IDENTIFICATION,NULL);
        if (pipe!=INVALID_HANDLE_VALUE || GetLastError()!=ERROR_PIPE_BUSY) return pipe;
        if (!WaitNamedPipeW(name,100) && GetLastError()!=ERROR_SEM_TIMEOUT) break;
    }
    return INVALID_HANDLE_VALUE;
}

static enum result serve(connection *c,session *s,const WCHAR *path,LARGE_INTEGER ready) {
    call req={0};
    if (!transfer(c,&req,sizeof req,false) || req.uuid[32] || req.field[1024]) return INVALID;
    if (req.started.QuadPart<ready.QuadPart) return EXPIRED;
    query q={.capacity=65536,.tree=!*req.uuid && req.selector!=0};
    if (*req.uuid) {
        if ((req.selector && !*req.field) || strspn(req.uuid,"0123456789abcdefABCDEF")!=32) return INVALID;
        q.uuid=req.uuid;
        q.preview=req.selector;
        q.field=*req.field ? req.field : NULL; // UUID alone requests history metadata.
    }
    vault_input input={0};
    bool opened=open_vault(&input,path);
    q.data=locked_alloc(q.capacity);
    enum result r=RESOURCE;
    if (!opened) r=IO_ERROR;
    else if (memcmp(&req.id,&s->version.root,sizeof req.id)) r=CHANGED;
    else if (q.data) r=read_snapshot(s,&input,path,&q);
    if (!s->window) {
        close_vault(&input);
        locked_free(q.data);
        return r;
    }
    c->guard.window=s->window;
    DWORD size=r==OK ? (DWORD)q.used : 0;
    // No password, vault key or cleartext result enters the named pipe.
    if (size && (size>MAX_REPLY || padded(size)>q.capacity ||
        !CryptProtectMemory(q.data,padded(size),CRYPTPROTECTMEMORY_SAME_LOGON))) {
        r=RESOURCE;
        size=0;
    }
    reply response={lk_window_deadline(s->window),r,size};
    bool sent=transfer(c,&response,sizeof response,true) &&
        (!size || transfer(c,q.data,padded(size),true));
    locked_free(q.data);
    byte ack;
    if (sent) sent=transfer(c,&ack,1,false) && ack==1;
    close_vault(&input);
    if (s->waiter && !sent) r=IO_ERROR;
    if (r!=OK && r!=NOT_FOUND) lk_window_lock(s->window);
    return r;
}

static HANDLE listen_pipe(const WCHAR *name,SECURITY_ATTRIBUTES *sa) {
    return CreateNamedPipeW(name,PIPE_ACCESS_DUPLEX|FILE_FLAG_FIRST_PIPE_INSTANCE|
        FILE_FLAG_OVERLAPPED,PIPE_TYPE_BYTE|PIPE_READMODE_BYTE|PIPE_WAIT|
        PIPE_REJECT_REMOTE_CLIENTS,1,65536,4096,0,sa);
}

static enum result pin_source(session *s,const WCHAR *path,const vault_input *input) {
    slice bytes={0};
    if (!read_version(input,&s->version)) return IO_ERROR;
    release_guard guard={.stop=s->stop,.deadline=ULLONG_MAX};
    enum result r=load_guarded_source(input,path,&bytes,&guard);
    if (r!=OK) return r;
    bool hashed=vault_digest(bytes,s->digest);
    locked_free(bytes.p);
    return hashed ? OK : RESOURCE;
}

// Only one instance exists here. The regular endpoint opens after the first ACK.
static enum result first_read(session *s,const WCHAR *path,const endpoint *e,SECURITY_ATTRIBUTES *sa) {
    enum result r;
    LARGE_INTEGER ready;
    if (!QueryPerformanceCounter(&ready)) return RESOURCE;
    connection c={.guard={.stop=s->stop,.deadline=ULLONG_MAX}};
    c.pipe=listen_pipe(e->first,sa);
    if (c.pipe==INVALID_HANDLE_VALUE) return IO_ERROR;
    fputs("Waiting\n",stderr);
    r=IO_ERROR;
    if (transfer(&c,NULL,0,false)) {
        c.guard.owner=peer(c.pipe,true);
        if (c.guard.owner) {
            s->waiter=c.guard.owner;
            r=serve(&c,s,path,ready);
            s->waiter=NULL;
            CloseHandle(c.guard.owner);
        }
        DisconnectNamedPipe(c.pipe);
    }
    CloseHandle(c.pipe);
    return r;
}

#include "peek.h"
typedef struct {
    query *field;
    release_guard guard;
    const WCHAR *path,*reference;
    const vault_version *version;
    enum result result;
} first_view;

static DWORD WINAPI show_first(void *context) {
    first_view *v=context;
    v->result=peek_field(v->field,&v->guard,v->path,v->version,v->reference);
    locked_free(v->field->data);
    if (v->result!=OK) SetEvent(v->guard.stop);
    return 0;
}

enum result share_host(const WCHAR *path,DWORD ms,bool lazy,const query *selection,const WCHAR *reference) {
    endpoint e;
    if (!names(path,&e)) return RESOURCE;
    SECURITY_DESCRIPTOR sd;
    PACL acl=security(&sd,EVENT_MODIFY_STATE|SYNCHRONIZE);
    if (!acl) return RESOURCE;
    SECURITY_ATTRIBUTES sa={sizeof sa,&sd,FALSE};
    HANDLE stop=CreateEventW(&sa,TRUE,FALSE,e.stop);
    DWORD err=GetLastError();
    LocalFree(acl);
    if (!stop || err==ERROR_ALREADY_EXISTS) {
        if (stop) CloseHandle(stop);
        return IO_ERROR;
    }
    acl=security(&sd,FILE_GENERIC_READ|FILE_WRITE_DATA);
    if (!acl) { CloseHandle(stop); return RESOURCE; }
    DWORD mode;
    if (GetConsoleMode(GetStdHandle(STD_ERROR_HANDLE),&mode)) {
        fprintf(stderr,"Sharing for %lu s. Other apps in this logon can run this EXE "
                "to read vault fields. Use lock FILE to stop.\n",
                ms ? ms/1000 : (DWORD)(GATE_DEFAULT_MS/1000));
    }
    session s={.ms=ms,.interactive=true,.stop=stop,.timed_prompt=lazy || selection!=NULL};
    query initial={.capacity=65536,.data=locked_alloc(65536)};
    HANDLE viewer=NULL;
    first_view view={.field=&initial,.path=path,.reference=reference,.version=&s.version};
    if (selection) {
        initial.uuid=selection->uuid;
        initial.field=selection->field;
        s.prompt_reference=reference;
    }
    vault_input input={0};
    bool opened=open_vault(&input,path);
    enum result r=!opened ? IO_ERROR :
        lazy ? pin_source(&s,path,&input) :
        initial.data ? read_snapshot(&s,&input,path,&initial) : RESOURCE;
    if (selection && r==OK) {
        s.prompt_reference=NULL;
        if (!reference_matches(reference,&initial)) r=CHANGED;
        else if (!initial.used || initial.used>65536) r=INVALID;
        else if (!CryptProtectMemory(initial.data,padded(initial.used),CRYPTPROTECTMEMORY_SAME_LOGON))
            r=RESOURCE;
        else {
            view.guard=(release_guard){.owner=OpenProcess(SYNCHRONIZE,FALSE,GetCurrentProcessId()),.stop=stop,
                                      .deadline=lk_window_deadline(s.window)};
            if (view.guard.owner) viewer=CreateThread(NULL,0,show_first,&view,0,NULL);
            if (!viewer) r=RESOURCE;
        }
    }
    if (!viewer) locked_free(initial.data);
    close_vault(&input);
    while (r==OK && WaitForSingleObject(stop,0)==WAIT_TIMEOUT) {
        if (lazy) {
            r=first_read(&s,path,&e,&sa);
            // A client started in a previous round cannot consume the next prompt.
            if (r==EXPIRED && !s.window) { r=OK; continue; }
            if (r!=OK) break;
        }
        LARGE_INTEGER ready;
        if (!QueryPerformanceCounter(&ready)) {r=RESOURCE;break;}
        ULONGLONG deadline=lk_window_deadline(s.window);
        if (!deadline) {r=EXPIRED;break;}
        connection c={.guard={.window=s.window,.stop=stop}};
        c.pipe=listen_pipe(e.pipe,&sa);
        if (c.pipe==INVALID_HANDLE_VALUE) {r=IO_ERROR;break;}
        fputs("Sharing\n",stderr);
        while (can_release(&c.guard)) {
            if (!transfer(&c,NULL,0,false)) {
                if (can_release(&c.guard)) r=IO_ERROR;
                break;
            }
            c.guard.owner=peer(c.pipe,true);
            if (c.guard.owner) {
                serve(&c,&s,path,ready);
                CloseHandle(c.guard.owner);
                c.guard.owner=NULL;
            }
            DisconnectNamedPipe(c.pipe);
        }
        CloseHandle(c.pipe);
        if (!lazy || GetTickCount64()<deadline || WaitForSingleObject(stop,0)!=WAIT_TIMEOUT) break;
        lk_window_close(s.window);
        s.window=NULL;
        fputs("Locked\n",stderr);
    }
    if (WaitForSingleObject(stop,0)==WAIT_OBJECT_0) r=OK;
    SetEvent(stop);
    if (viewer) {
        WaitForSingleObject(viewer,INFINITE);
        CloseHandle(viewer);
        if (r==OK && view.result!=EXPIRED) r=view.result;
    }
    if (view.guard.owner) CloseHandle(view.guard.owner);
    lk_window_close(s.window);
    CloseHandle(stop);
    LocalFree(acl);
    fputs("Locked\n",stderr);
    return r;
}

enum result share_lock(const WCHAR *path) {
    endpoint e;
    if (!names(path,&e)) return RESOURCE;
    HANDLE stop=OpenEventW(EVENT_MODIFY_STATE,FALSE,e.stop);
    if (!stop) return GetLastError()==ERROR_FILE_NOT_FOUND ? OK : IO_ERROR;
    BOOL ok=SetEvent(stop);
    CloseHandle(stop);
    return ok ? OK : IO_ERROR;
}

enum result share_read(const WCHAR *path,query *q,bool *found,const WCHAR *reference,bool peek) {
    LARGE_INTEGER started;
    *found=true;
    if (!QueryPerformanceCounter(&started)) return RESOURCE;
    endpoint e;
    if (!names(path,&e)) return RESOURCE;
    HANDLE stop=OpenEventW(SYNCHRONIZE|EVENT_MODIFY_STATE,FALSE,e.stop);
    if (!stop) {
        *found=GetLastError()!=ERROR_FILE_NOT_FOUND;
        return IO_ERROR;
    }
    enum result r=IO_ERROR;
    connection c={.pipe=INVALID_HANDLE_VALUE,.guard={.stop=stop,.deadline=ULLONG_MAX}};
    bool changed=false;
    vault_input input={0};
    bool opened=open_vault(&input,path);
    call req={.started=started,.selector=q->uuid ? q->preview : q->tree};
    if (!opened ||
        !GetFileInformationByHandleEx(input.file,FileIdInfo,&req.id,sizeof req.id)) {
        // The server will never see this request. Invalidate only the host
        // generation we opened, even if the same source returns immediately.
        SetEvent(stop);
        goto done;
    }
    if (q->uuid) {
        if (strlen(q->uuid)!=32 || (q->field && (!*q->field || strlen(q->field)>=sizeof req.field))) goto done;
        memcpy(req.uuid,q->uuid,32);
        if (q->field) memcpy(req.field,q->field,strlen(q->field));
    }
    c.pipe=connect_ready(e.pipe,stop);
    if (c.pipe==INVALID_HANDLE_VALUE && GetLastError()==ERROR_FILE_NOT_FOUND &&
        WaitForSingleObject(stop,0)==WAIT_TIMEOUT) {
        c.pipe=CreateFileW(e.first,GENERIC_READ|FILE_WRITE_DATA,0,NULL,OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED|SECURITY_SQOS_PRESENT|SECURITY_IDENTIFICATION,NULL);
        c.prompting=true;
    }
    if (c.pipe==INVALID_HANDLE_VALUE || !(c.guard.owner=peer(c.pipe,false))) goto done;
    if (c.prompting && reference) {
        c.guard.reference=reference;
        c.guard.selection=q;
        c.guard.reference_changed=&changed;
    }
    reply response;
    if (!transfer(&c,&req,sizeof req,true) || !transfer(&c,&response,sizeof response,false) ||
        response.status>BAD_COMMAND || response.size>MAX_REPLY) goto done;
    c.prompting=false;
    c.guard.reference=NULL;
    c.guard.deadline=response.deadline;
    q->used=response.size;
    if (q->used) {
        DWORD bytes=padded(response.size);
        q->data=locked_alloc(bytes);
        if (!q->data || !transfer(&c,q->data,bytes,false)) goto done;
    }
    // Take over the host's ciphertext pins before acknowledging delivery.
    // Hold them through stdout or until the viewer starts its own checks.
    if (response.status==OK && input.head) {
        enum result checked=load_guarded_source(&input,path,NULL,&c.guard);
        if (checked!=OK) {
            if (checked==EXPIRED || !can_release(&c.guard)) r=EXPIRED;
            else {SetEvent(stop);r=CHANGED;}
            goto done;
        }
    }
    // A reference may have changed while watch waited for authentication.
    // Reject it before acknowledging the first request and opening sharing.
    if (reference && response.status==OK && !reference_matches(reference,q)) {
        SetEvent(stop);
        r=CHANGED;
        goto done;
    }
    byte ack=1;
    if (!transfer(&c,&ack,1,true)) goto done;
    r=response.status;
    if (r==OK) {
        if (!can_release(&c.guard)) r=EXPIRED;
        else if (peek) {
            vault_version version;
            if (!read_version(&input,&version)) {r=IO_ERROR;goto done;}
            close_vault(&input);
            CloseHandle(c.pipe);
            c.pipe=INVALID_HANDLE_VALUE;
            r=peek_field(q,&c.guard,path,&version,reference);
        }
        else if (!reference && q->used && !CryptUnprotectMemory(q->data,padded(response.size),
                                                   CRYPTPROTECTMEMORY_SAME_LOGON)) r=IO_ERROR;
        else {
            c.guard.reference=reference;
            if (reference) c.guard.sealed_size=padded(response.size);
            c.guard.selection=q;
            r=output(q,&c.guard);
        }
    }
done:
    if (changed) r=CHANGED;
    locked_free(q->data);
    close_vault(&input);
    if (c.guard.owner) CloseHandle(c.guard.owner);
    if (c.pipe!=INVALID_HANDLE_VALUE) CloseHandle(c.pipe);
    CloseHandle(stop);
    return r;
}
