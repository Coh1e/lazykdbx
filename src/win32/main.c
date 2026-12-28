#define _WIN32_WINNT 0x0a00
#define COBJMACROS
#include "share.h"
#include <stdio.h>
#include "../kdbx.h"

typedef union { size_t size; max_align_t alignment; } prefix;
static size_t reserved;
static SRWLOCK page_lock=SRWLOCK_INIT;
#ifdef LK_TEST_PEAK
size_t test_peak_pages;
#endif

void *locked_alloc(size_t size) {
    if (size>512u*1024*1024) return NULL;
    size_t bytes=sizeof(prefix)+size;
    size_t pages=(bytes+4095)&~(size_t)4095;
    prefix *p=VirtualAlloc(NULL,bytes,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
    if (!p) return NULL;
    AcquireSRWLockExclusive(&page_lock);
    if (!VirtualLock(p,bytes)) {
        // Only adjust this short-lived process, never request extra privileges.
        SIZE_T low, high;
        HANDLE self=GetCurrentProcess();
        SIZE_T need=reserved+pages+1024*1024;
        if (!GetProcessWorkingSetSize(self,&low,&high) ||
            !SetProcessWorkingSetSize(self,max(low,need),max(high,need+1024*1024)) ||
            !VirtualLock(p,bytes)) {
            ReleaseSRWLockExclusive(&page_lock);
            VirtualFree(p,0,MEM_RELEASE);
            return NULL;
        }
    }
    reserved+=pages;
#ifdef LK_TEST_PEAK
    if (reserved>test_peak_pages) test_peak_pages=reserved;
#endif
    ReleaseSRWLockExclusive(&page_lock);
    p->size=size;
    return p+1;
}
void locked_free(void *data) {
    if (!data) return;
    prefix *p=(prefix *)data-1;
    size_t bytes=p->size+sizeof *p;
    SecureZeroMemory(p,bytes);
    AcquireSRWLockExclusive(&page_lock);
    VirtualUnlock(p,bytes);
    VirtualFree(p,0,MEM_RELEASE);
    reserved-=(bytes+4095)&~(size_t)4095;
    ReleaseSRWLockExclusive(&page_lock);
}
void *locked_resize(void *old,size_t size) {
    if (!old) return locked_alloc(size);
    void *p=locked_alloc(size);
    if (p) {
        memcpy(p,old,min(size,((prefix *)old)[-1].size));
        locked_free(old);
    }
    return p;
}

static HANDLE input_console;
static DWORD saved_mode;
static BOOL WINAPI restore_mode(DWORD event) {
    (void)event;
    SetConsoleMode(input_console,saved_mode);
    return FALSE;
}

bool read_line(slice *s,const char *prompt) {
    bool secret=prompt!=NULL;
    HANDLE in=GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode, n;
    if (GetConsoleMode(in,&mode)) {
        wchar_t *wide=locked_alloc(8192);
        if (!wide) return false;
        input_console=in;
        saved_mode=mode;
        if (!SetConsoleCtrlHandler(restore_mode,TRUE)) {
            locked_free(wide);
            return false;
        }
        bool ok=!secret || SetConsoleMode(in,(mode|ENABLE_LINE_INPUT)&~ENABLE_ECHO_INPUT);
        if (ok && secret) fputs(prompt,stderr);
        if (ok) ok=ReadConsoleW(in,wide,4096,&n,NULL) && n;
        if (!SetConsoleMode(in,mode)) ok=false;
        SetConsoleCtrlHandler(restore_mode,FALSE);
        if (secret) fputc('\n',stderr);
        if (ok && n<4096) {
            while (n && (wide[n-1]=='\r' || wide[n-1]=='\n')) --n;
            int bytes=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,wide,n,
                                          (char *)s->p,16384,NULL,NULL);
            ok=!n || bytes>0;
            s->n=bytes;
        } else ok=false;
        locked_free(wide);
        return ok;
    }
    while (s->n<16384) {
        if (!ReadFile(in,s->p+s->n,1,&n,NULL)) return GetLastError()==ERROR_BROKEN_PIPE && s->n;
        if (!n) return s->n!=0;
        if (s->p[s->n]=='\n') {
            if (s->n && s->p[s->n-1]=='\r') --s->n;
            return true;
        }
        ++s->n;
    }
    return false;
}

#include "output_writer.h"
#include "links.h"

enum result output(query *q,const release_guard *guard) {
    if (q->tree && q->destination) return write_index(q,guard);
    HANDLE out=GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode;
    if (!q->used) return can_release(guard) ? OK : EXPIRED;
    // The writer rechecks the full reference before the first byte. Avoid
    // blocking here on a remote path before cancellation is available.
    release_guard clock=*guard;
    clock.reference=NULL;
    if (!can_release(&clock)) return EXPIRED;
    output_writer writer={.out=out,.bytes=q->data,.length=(DWORD)q->used,.guard=guard};
    if (!GetConsoleMode(out,&mode)) return guarded_output(writer);
    wchar_t *text=locked_alloc(q->used*sizeof(wchar_t));
    if (!text) return RESOURCE;
    writer.text=text;
    writer.convert=true;
    enum result r=guarded_output(writer);
    locked_free(text);
    return r;
}

static const char *errors[]={"","Invalid or corrupted KDBX","Unsupported KDBX parameters",
    "Authentication failed","Resource limit or locked memory unavailable",
    "Field missing or ambiguous","I/O failed","Session expired","Vault changed","Invalid command"};

static void reset(session *s) {
    lk_window_close(s->window);
    s->window=NULL;
}

typedef struct {
    slice file;
    query *q;
    enum result result;
    bool prompt,timed_prompt;
    HANDLE stop,waiter;
    const WCHAR *reference;
} request;

static DWORD WINAPI input_worker(void *arg) {
    return read_line(arg,"Password: ") ? 0 : 1;
}

// A remote lock must also interrupt an outstanding prompt. Wait for the
// reader to restore the console mode before releasing its password buffer.
static bool collect_password(slice *pw,request *req) {
    HANDLE stop=req->stop,waiter=req->waiter;
    if (!stop) return read_line(pw,"Password: ");
    if (WaitForSingleObject(stop,0)!=WAIT_TIMEOUT) return false;
    HANDLE worker=CreateThread(NULL,0,input_worker,pw,0,NULL);
    if (!worker) return false;
    HANDLE waits[]={worker,stop,waiter};
    ULONGLONG deadline=req->timed_prompt ? GetTickCount64()+120000 : ULLONG_MAX;
    DWORD wait;
    for (;;) {
        ULONGLONG now=GetTickCount64();
        if (now>=deadline) {wait=WAIT_TIMEOUT;break;}
        DWORD timeout=req->timed_prompt ? (DWORD)(deadline-now) : INFINITE;
        if (req->reference && timeout>100) timeout=100;
        wait=WaitForMultipleObjects(waiter ? 3 : 2,waits,FALSE,timeout);
        if (req->reference && !reference_matches(req->reference,req->q)) {
            req->result=CHANGED;
            wait=WAIT_FAILED;
            break;
        }
        if (wait!=WAIT_TIMEOUT) break;
    }
    if (wait!=WAIT_OBJECT_0) {
        do {
            CancelSynchronousIo(worker);
        } while (WaitForSingleObject(worker,20)==WAIT_TIMEOUT);
    }
    DWORD code;
    bool ok=wait==WAIT_OBJECT_0 && GetExitCodeThread(worker,&code) && !code &&
        WaitForSingleObject(stop,0)==WAIT_TIMEOUT && (!waiter || WaitForSingleObject(waiter,0)==WAIT_TIMEOUT);
    CloseHandle(worker);
    return ok;
}

static HRESULT unlock(void *ctx, BYTE *dest, ULONG size) {
    request *req=ctx;
    if (size!=sizeof(vault_key)) return E_INVALIDARG;
    slice pw={locked_alloc(16384),0};
    if (!pw.p) return E_OUTOFMEMORY;
    DWORD mode;
    if (req->prompt && !GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE),&mode))
        fputs("Password:\n",stderr);
    req->result=IO_ERROR;
    if (collect_password(&pw,req))
        req->result=read_kdbx(req->file,&pw,(vault_key *)dest,req->q);
    locked_free(pw.p);
    return req->result==OK ? S_OK : E_FAIL;
}

static enum result reuse(session *s,slice file,query *q) {
    vault_key *key=locked_alloc(sizeof *key);
    if (!key) return RESOURCE;
    IStream *stream=NULL;
    ULONG n=0;
    enum result result=EXPIRED;
    if (lk_stream_open(s->window,0,sizeof *key,&stream)==S_OK) {
        HRESULT hr=IStream_Read(stream,key,sizeof *key,&n);
        IStream_Release(stream);
        if (hr==S_OK && n==sizeof *key)
            result=read_kdbx(file,NULL,key,q);
    }
    locked_free(key);
    return result;
}

static bool snapshot_active(const void *guard) {
    return can_release(guard);
}

enum result read_snapshot(session *s,const vault_input *input,const WCHAR *path,query *q) {
    vault_version version={0};
    if (s->interactive && !read_version(input,&version))
        return IO_ERROR;
    slice file={0};
    release_guard guard={.window=s->window,.stop=s->stop,.owner=s->waiter,.deadline=ULLONG_MAX};
    enum result result=load_guarded_source(input,path,&file,&guard);
    if (result!=OK) return result;
    q->still_active=snapshot_active;
    q->guard=&guard;
    q->consume_auth_input=true;
    byte hash[32]={0};
    if (s->interactive && !vault_digest(file,hash)) { result=IO_ERROR; goto done; }
    if (!can_release(&guard)) {result=EXPIRED;goto done;}
    if (s->window || s->waiter) {
        if (memcmp(&version,&s->version,sizeof version) || memcmp(hash,s->digest,sizeof hash)) {
            result=CHANGED;
            goto done;
        }
    }
    if (s->window) {
        result=reuse(s,file,q);
    } else {
        request req={file,q,RESOURCE,s->interactive,s->timed_prompt,s->stop,s->waiter,s->prompt_reference};
        HRESULT hr=lk_window_create(sizeof(vault_key),s->ms,unlock,&req,&s->window);
        result=req.result;
        if (FAILED(hr) && result==OK) result=RESOURCE;
        if (result==OK) {
            s->version=version;
            memcpy(s->digest,hash,sizeof hash);
        }
    }
done:
    q->still_active=NULL;
    q->guard=NULL;
    q->consume_auth_input=false;
    locked_free(file.p);
    return result;
}

static enum result run(session *s,const wchar_t *path,query *q,const WCHAR *reference) {
    if (!lk_window_active(s->window)) reset(s);
    vault_input input;
    if (!open_vault(&input,path)) {
        reset(s);
        return IO_ERROR;
    }
    q->capacity=65536;
    q->data=locked_alloc(q->capacity);
    enum result result=q->data ? read_snapshot(s,&input,path,q) : RESOURCE;
    if (result==OK && reference && !reference_matches(reference,q)) result=CHANGED;
    if (result==OK) result=output(q,&(release_guard){.window=s->window,
        .interrupted_output=&s->interrupted_output,.reference=reference,.selection=q});
    close_vault(&input);
    locked_free(q->data);
    if (result!=OK && result!=NOT_FOUND) reset(s);
    return result;
}

static int commands(const wchar_t *path,DWORD ms) {
    session s={.ms=ms,.interactive=true};
    slice line={locked_alloc(16384),0};
    if (!line.p) return RESOURCE;
    fputs("Ready: list | get UUID FIELD | status | lock | quit\n",stderr);
    int status=OK;
    for (;;) {
        SecureZeroMemory(line.p,16384);
        line.n=0;
        if (!read_line(&line,NULL)) break;
        if (line.n>=16384 || memchr(line.p,0,line.n)) { status=BAD_COMMAND; break; }
        line.p[line.n]=0;
        char *cmd=(char *)line.p;
        if (!strcmp(cmd,"quit")) break;
        if (!strcmp(cmd,"lock")) reset(&s);
        if (!strcmp(cmd,"status") || !strcmp(cmd,"lock")) {
            fputs(lk_window_active(s.window) ? "Unlocked\n" : "Locked\n",stderr);
            continue;
        }
        query q={0};
        if (!strncmp(cmd,"get ",4) && line.n>37 && cmd[36]==' ' &&
            strspn(cmd+4,"0123456789abcdefABCDEF")==32 && line.n<=37+1024) {
            cmd[36]=0;
            q.uuid=cmd+4;
            q.field=cmd+37;
        } else if (strcmp(cmd,"list")) {
            fputs("Invalid command\n",stderr);
            continue;
        }
        enum result result=run(&s,path,&q,NULL);
        if (result==OK) {
            DWORD mode;
            if (q.uuid && GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE),&mode)) fputc('\n',stderr);
            fprintf(stderr,"OK %zu\n",q.used);
        } else fprintf(stderr,"%s\n",errors[result]);
        // A partial response has no OK length. Never mix it with a later reply.
        if (s.interrupted_output) { status=result; break; }
    }
    reset(&s);
    locked_free(line.p);
    return status;
}

// Only publish a completely written, flushed ciphertext under a new name.
static bool publish_guarded(const wchar_t *destination,slice bytes,layout_watch *watch) {
    DWORD capacity=32768;
    size_t base=offsetof(FILE_RENAME_INFO,FileName);
    FILE_RENAME_INFO *rename=calloc(1,base+capacity*sizeof(WCHAR));
    WCHAR *tmp=calloc(capacity,sizeof *tmp);
    bool ok=false;
    if (!rename || !tmp) goto done;
    DWORD length=GetFullPathNameW(destination,capacity,rename->FileName,NULL);
    if (!length || length>=capacity-48 || rename->FileName[1]!=L':' ||
        wcschr(rename->FileName+2,L':')) goto done;
    rename->FileNameLength=length*sizeof(WCHAR);
    GUID id;
    if (CoCreateGuid(&id)!=S_OK) goto done;
    memcpy(tmp,rename->FileName,rename->FileNameLength);
    if (!StringFromGUID2(&id,tmp+length,48)) goto done;
    HANDLE h=CreateFileW(tmp,GENERIC_WRITE|DELETE,0,NULL,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,NULL);
    if (h==INVALID_HANDLE_VALUE) goto done;
    DWORD n;
    // Keep sync output disposable until all ciphertext has been flushed.
    // Clearing disposition and renaming are separate operations.
    FILE_DISPOSITION_INFO discard={TRUE},keep={FALSE};
    ok=(!watch || SetFileInformationByHandle(h,FileDispositionInfo,&discard,sizeof discard)) &&
        WriteFile(h,bytes.p,bytes.n,&n,NULL) && n==bytes.n && FlushFileBuffers(h) &&
        (!watch || (retain_markers(watch) &&
            SetFileInformationByHandle(h,FileDispositionInfo,&keep,sizeof keep))) &&
        SetFileInformationByHandle(h,FileRenameInfo,rename,base+rename->FileNameLength);
    if (!ok) {
        SetFileInformationByHandle(h,FileDispositionInfo,&discard,sizeof discard);
    }
    CloseHandle(h);
done:
    free(tmp);
    free(rename);
    return ok;
}

bool publish_new(const wchar_t *destination,slice bytes) {
    return publish_guarded(destination,bytes,NULL);
}

static enum result edit_copy(const wchar_t *path,const wchar_t *out,query *q,edit_plan edit) {
    layout_watch watch={0};
    vault_input input;
    if (!open_vault(&input,path)) return IO_ERROR;

    slice pw={0},file={0},verify={0};
    vault_key *key=NULL;
    enum result r=INVALID;
    query check={.uuid=q->uuid,.field=edit.remove_field ? NULL : q->field,.capacity=65536};
    r=load_source(&input,path,&file);
    if (r!=OK) goto done;
    r=RESOURCE;
    key=locked_alloc(sizeof *key);
    pw.p=locked_alloc(16384);
    edit.replacement.p=locked_alloc(16384);
    check.data=locked_alloc(check.capacity);
    if (!key || !file.p || !pw.p || !edit.replacement.p || !check.data) goto done;
    r=IO_ERROR;
    if (!read_line(&pw,"Password: ")) goto done;
    if (edit.rekey) {
        slice confirm={check.data,0};
        if (!read_line(&edit.replacement,"New password: ") ||
            !read_line(&confirm,"Confirm new password: ")) goto done;
        slice next=edit.replacement;
        if (!next.n || memchr(next.p,0,next.n) ||
            !MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,(char *)next.p,next.n,NULL,0) ||
            next.n!=confirm.n || memcmp(next.p,confirm.p,next.n) ||
            (pw.n==next.n && !memcmp(next.p,pw.p,pw.n))) {
            fputs("Enter a different nonempty UTF-8 password twice.\n",stderr);
            r=BAD_COMMAND;
            goto done;
        }
        SecureZeroMemory(confirm.p,confirm.n);
    } else if (edit.generate) {
        edit.replacement.n=edit.generate;
        if (!generate_password(edit.replacement)) { r=RESOURCE; goto done; }
    } else if (!edit.remove_field && !edit.ordinal && !edit.directory && edit.operation!=RECYCLE_NODE && edit.operation!=MOVE_NODE && !read_line(&edit.replacement,"New value: ")) goto done;
    if (edit.directory) {
        watch.changes=FindFirstChangeNotificationW(edit.directory,TRUE,
            FILE_NOTIFY_CHANGE_FILE_NAME|FILE_NOTIFY_CHANGE_DIR_NAME);
        if (watch.changes==INVALID_HANDLE_VALUE) {r=IO_ERROR;goto done;}
        edit.watch=&watch;
    }
    q->edit=&edit;
    r=read_kdbx(file,&pw,key,q);
    if (r!=OK) goto done;
    locked_free(file.p);
    file.p=NULL;
    locked_free(edit.plain.p);
    edit.plain.p=NULL;
    verify=(slice){locked_alloc(edit.encoded.n),edit.encoded.n};
    if (!verify.p) { r=RESOURCE; goto done; }
    memcpy(verify.p,edit.encoded.p,verify.n);
    r=read_kdbx(verify,edit.rekey ? &edit.replacement : &pw,key,&check);
    if (r==OK && !edit.rekey && !edit.remove_field && !edit.ordinal && !edit.directory && !edit.operation && (check.used!=edit.replacement.n ||
        memcmp(check.data,edit.replacement.p,check.used))) r=INVALID;
    if (r==OK && edit.directory) r=finish_layout(&watch);
    if (r==OK && !publish_guarded(out,edit.encoded,edit.directory ? &watch : NULL)) r=IO_ERROR;
done:
    release_layout(&watch,r==OK);
    locked_free(check.data);
    locked_free(verify.p);
    locked_free(file.p);
    locked_free(pw.p);
    locked_free(edit.replacement.p);
    locked_free(edit.plain.p);
    locked_free(edit.encoded.p);
    locked_free(key);
    close_vault(&input);
    return r;
}

static enum result create_database(const wchar_t *path) {
    slice pw={locked_alloc(16384),0},confirm={locked_alloc(16384),0},file={0};
    enum result r=RESOURCE;
    if (!pw.p || !confirm.p) goto done;
    r=IO_ERROR;
    if (!read_line(&pw,"New password: ") || !read_line(&confirm,"Confirm new password: ")) goto done;
    r=BAD_COMMAND;
    if (!pw.n || pw.n!=confirm.n || memcmp(pw.p,confirm.p,pw.n) ||
        !MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,(char *)pw.p,pw.n,NULL,0)) goto done;
    r=create_kdbx(pw,&file);
    if (r==OK && !publish_new(path,file)) r=IO_ERROR;
done:
    locked_free(file.p);
    locked_free(confirm.p);
    locked_free(pw.p);
    return r;
}

static bool window_duration(const WCHAR *text,DWORD *ms) {
    if (!*text || wcsspn(text,L"0123456789")!=wcslen(text)) return false;
    unsigned long seconds=wcstoul(text,NULL,10);
    if (!seconds || seconds>MAXDWORD/1000) return false;
    *ms=seconds*1000;
    return true;
}

static bool matches_uuid(const WCHAR *expected,const char uuid[33]) {
    if (wcslen(expected)!=32) return false;
    for (int i=0;i<32;i++) if (expected[i]!=(WCHAR)uuid[i]) return false;
    return true;
}

#ifdef LK_TUI
int tui_main(const wchar_t *path,bool create);
#endif
int wmain(int argc,wchar_t **argv) {
#ifdef LK_TUI
    if (argc==2 && wcslen(argv[1])>5 && !_wcsicmp(argv[1]+wcslen(argv[1])-5,L".kdbx"))
        return tui_main(argv[1],false);
    if (argc==3 && !wcscmp(argv[1],L"tui")) return tui_main(argv[2],false);
    if (argc==3 && !wcscmp(argv[1],L"init")) return tui_main(argv[2],true);
#endif
    if (argc>=6 && (!wcscmp(argv[1],L"links") || !wcscmp(argv[1],L"links-auto"))) {
        bool automatic=!wcscmp(argv[1],L"links-auto");
        DWORD ms=0;
        int end=argc;
        if (automatic && argc>=8 && !wcscmp(argv[argc-2],L"--seconds")) {
            if (!window_duration(argv[argc-1],&ms)) return 64;
            end-=2;
        }
        if (end>7 || (automatic && end==7 && !wcscmp(argv[6],L"--seconds"))) return 64;
        enum result r=make_links(argv[2],argv[3],argv[4],argv[5],end==7?argv[6]:NULL,automatic,ms);
        if (r==INVALID) fputs("Invalid shortcut input or conflicting output names\n",stderr);
        else if (r) fprintf(stderr,"%s\n",errors[r]);
        return r;
    }
    if (argc==3 && !wcscmp(argv[1],L"refs")) {
        enum result r=list_references(argv[2]);
        if (r) fprintf(stderr,"%s\n",errors[r]);
        return r;
    }
    if (argc==3 && !wcscmp(argv[1],L"create")) {
        enum result r=create_database(argv[2]);
        if (r) fprintf(stderr,"%s\n",r==BAD_COMMAND ? "Enter the same nonempty password twice" : errors[r]);
        return r;
    }
    if (argc==3 && !wcscmp(argv[1],L"new")) {
        if (new_reference(argv[2])) return OK;
        fputs("Cannot create new .lkref file\n",stderr);
        return IO_ERROR;
    }
    if (argc==4 && !wcscmp(argv[1],L"rekey")) {
        query q={0};
        enum result r=edit_copy(argv[2],argv[3],&q,(edit_plan){.rekey=true});
        if (r && r!=BAD_COMMAND) fprintf(stderr,"%s\n",errors[r]);
        return r;
    }
    if ((argc==4 || (argc==5 && (!wcscmp(argv[4],L"--restore-missing") || !wcscmp(argv[4],L"--interactive"))) ||
         (argc>=7 && (argc-4)%3==0)) && !wcscmp(argv[1],L"sync")) {
        query sync={0};
        edit_plan plan={.directory=argv[2],.restore_missing=argc==5 && !wcscmp(argv[4],L"--restore-missing"),
                        .interactive_sync=argc==5 && !wcscmp(argv[4],L"--interactive")};
        layout_preference *choices=NULL;
        if (argc>=7) {
            for (int i=4;i<argc;i+=3) {
                if ((wcscmp(argv[i],L"--prefer-entry") && wcscmp(argv[i],L"--prefer-group")) ||
                    wcslen(argv[i+1])!=32 ||
                    wcsspn(argv[i+1],L"0123456789abcdef")!=32 || !*argv[i+2]) return 64;
                for (int j=4;j<i;j+=3) if (!wcscmp(argv[i+1],argv[j+1])) return 64;
            }
            plan.preference_count=(argc-4)/3;
            choices=calloc(plan.preference_count,sizeof *choices);
            if (!choices) return RESOURCE;
            for (size_t i=0;i<plan.preference_count;i++) {
                for (int j=0;j<32;j++) choices[i].id[j]=(char)argv[5+i*3][j];
                choices[i].path=argv[6+i*3];
                choices[i].group=!wcscmp(argv[4+i*3],L"--prefer-group");
            }
            plan.preferences=choices;
        }
        enum result r=edit_copy(argv[2],argv[3],&sync,plan);
        free(choices);
        if (r) fprintf(stderr,"%s\n",r==CHANGED ? "Missing, duplicate or invalid directory identity" : errors[r]);
        return r;
    }
    if ((argc==4 && (!wcscmp(argv[1],L"split") || !wcscmp(argv[1],L"snapshot"))) ||
        (argc==3 && !wcscmp(argv[1],L"snapshots")) ||
        ((argc==4 || argc==5) && (!wcscmp(argv[1],L"join") || !wcscmp(argv[1],L"recover")))) {
        enum result r=store_command(argv[1],argv[2],argv[3],argc==5 ? argv[4] : NULL);
        if (r) fprintf(stderr,"%s\n",errors[r]);
        return r;
    }
    if (argc==3 && !wcscmp(argv[1],L"lock")) {
        enum result r=share_lock(argv[2]);
        if (r) fprintf(stderr,"%s\n",errors[r]);
        return r;
    }
    if ((argc==3 || argc==4) &&
        (!wcscmp(argv[1],L"session") || !wcscmp(argv[1],L"share") || !wcscmp(argv[1],L"watch"))) {
        DWORD ms=0;
        if (argc==4 && !window_duration(argv[3],&ms)) return 64;
        setvbuf(stderr,NULL,_IONBF,0);
        if (wcscmp(argv[1],L"session")) {
            enum result r=share_host(argv[2],ms,!wcscmp(argv[1],L"watch"),NULL,NULL);
            if (r) fprintf(stderr,"%s\n",errors[r]);
            return r;
        }
        return commands(argv[2],ms);
    }
    query q={0};
    char uuid[33],field[1025];
    /* A shortcut supplies the vault and field. Explorer appends the dropped reference. */
    bool automatic=argc>=5 && !wcscmp(argv[1],L"view");
    if (((argc==5 || argc==6) && !wcscmp(argv[1],L"peek")) ||
        (automatic && (argc==6 || argc==7))) {
        DWORD ms=0;
        if (argc==7 && !window_duration(argv[6],&ms)) return 64;
        if (!read_reference(argv[4],uuid,NULL) ||
            !WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,argv[3],-1,field,sizeof field,NULL,NULL))
            return INVALID;
        if (argc>=6 && !matches_uuid(argv[5],uuid)) return INVALID;
        q.uuid=uuid;
        q.field=field;
        bool found=false;
        enum result r=share_read(argv[2],&q,&found,argv[4],true);
        if (!found && automatic) {
            setvbuf(stderr,NULL,_IONBF,0);
            r=share_host(argv[2],ms,false,&q,argv[4]);
            found=true;
        }
        if (!found) { fputs("Start watch or share first\n",stderr); return IO_ERROR; }
        if (r) fprintf(stderr,"%s\n",errors[r]);
        return r;
    }
    edit_plan layout={0};
    if (argc==5 && !wcscmp(argv[1],L"recycle")) layout.operation=RECYCLE_NODE;
    if (argc==5 && !wcscmp(argv[1],L"add-entry")) layout.operation=ADD_ENTRY;
    if (argc==5 && !wcscmp(argv[1],L"add-group")) layout.operation=ADD_GROUP;
    if (argc==5 && !wcscmp(argv[1],L"rename")) layout.operation=RENAME_NODE;
    if (argc==6 && !wcscmp(argv[1],L"move")) layout.operation=MOVE_NODE;
    if (layout.operation) {
        char ids[2][33];
        for (int i=0;i<argc-4;i++) {
            const wchar_t *s=argv[3+i];
            if (wcslen(s)!=32 || wcsspn(s,L"0123456789abcdefABCDEF")!=32) return 64;
            for (unsigned j=0;j<=32;j++) ids[i][j]=(char)towlower(s[j]);
        }
        layout.target=ids[0];
        if (layout.operation==MOVE_NODE) layout.parent=ids[1];
        enum result r=edit_copy(argv[2],argv[argc-1],&q,layout);
        if (r) fprintf(stderr,"%s\n",r==BAD_COMMAND ? "Invalid layout operation" : errors[r]);
        return r;
    }
    const WCHAR *expected=NULL;
    if ((argc==7 || argc==8) && !wcscmp(argv[1],L"open") && !wcscmp(argv[argc-2],L"--expect")) {
        expected=argv[argc-1];
        argc-=2;
    }
    bool preview=argc==6 && (!wcscmp(argv[1],L"get") || !wcscmp(argv[1],L"open"));
    if (preview) {
        if (wcsspn(argv[5],L"0123456789")!=wcslen(argv[5])) return 64;
        q.preview=wcstoul(argv[5],NULL,10);
        if (!q.preview || q.preview==UINT_MAX) return 64;
    }
    bool adding=argc==6 && !wcscmp(argv[1],L"add-field");
    bool removing=argc==6 && !wcscmp(argv[1],L"remove-field");
    bool edit=adding || removing || (argc==6 && !wcscmp(argv[1],L"edit"));
    bool restore=argc==6 && !wcscmp(argv[1],L"restore");
    bool history=argc==4 && !wcscmp(argv[1],L"history");
    bool generate=(argc==5 || argc==6) && !wcscmp(argv[1],L"generate");
    if (restore || history || generate) {
        if (wcslen(argv[3])!=32 || wcsspn(argv[3],L"0123456789abcdefABCDEF")!=32 ||
            !WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,argv[3],-1,uuid,sizeof uuid,NULL,NULL))
            return 64;
        q.uuid=uuid;
    } else if (argc==3 && !wcscmp(argv[1],L"tree")) {
        q.tree=true;
    } else if (argc==4 && !wcscmp(argv[1],L"index")) {
        q.tree=true;
        q.destination=argv[3];
    } else if ((edit || preview || (argc==5 && (!wcscmp(argv[1],L"get") || !wcscmp(argv[1],L"open")))) &&
        WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,argv[4],-1,field,sizeof field,NULL,NULL)) {
        if (!wcscmp(argv[1],L"open")) {
            if (!read_reference(argv[3],uuid,NULL) || (expected && !matches_uuid(expected,uuid))) {
                fputs("Invalid reference\n",stderr);
                return INVALID;
            }
        } else if (wcslen(argv[3])!=32 || wcsspn(argv[3],L"0123456789abcdefABCDEF")!=32 ||
            !WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,argv[3],-1,uuid,sizeof uuid,NULL,NULL))
            return 64;
        q.uuid=uuid;
        q.field=field;
    } else if (argc!=3 || wcscmp(argv[1],L"list")) {
        fputs("Usage: lazykdbx tree FILE | add-entry/add-group FILE PARENT NEW_FILE | rename/recycle FILE UUID NEW_FILE | move FILE UUID PARENT NEW_FILE | list FILE | get FILE UUID FIELD [N] | session FILE [seconds] | "
              "watch FILE [seconds] | share FILE [seconds] | lock FILE | index FILE NEW_DIR | refs DIR | open FILE REF FIELD [N] [--expect UUID] | peek FILE FIELD REF [UUID] | view FILE FIELD REF UUID [seconds] | links FILE NAMES FIELD NEW_DIR [NEW_LOCATION] | links-auto FILE NAMES FIELD NEW_DIR [NEW_LOCATION] [--seconds N] | "
              "rekey FILE NEW_FILE | edit/add-field/remove-field FILE UUID FIELD NEW_FILE | history FILE UUID | restore FILE UUID N NEW_FILE | sync DIR NEW_FILE [--interactive | --restore-missing | (--prefer-entry/--prefer-group UUID RELATIVE_PATH)...] | "
              "generate FILE UUID NEW_FILE [LENGTH] | create NEW_FILE | new PATH.lkref | split FILE DIR | snapshot FILE DIR | snapshots DIR | recover DIR NEW_DIR [ID] | join DIR NEW_FILE [ID]\n",stderr);
        return 64;
    }
    if (generate) {
        unsigned length=24;
        if (argc==6) {
            if (wcsspn(argv[5],L"0123456789")!=wcslen(argv[5])) return 64;
            length=wcstoul(argv[5],NULL,10);
            if (length<16 || length>256) return 64;
        }
        q.field="Password";
        enum result r=edit_copy(argv[2],argv[4],&q,(edit_plan){.generate=length});
        if (r) fprintf(stderr,"%s\n",errors[r]);
        return r;
    }
    if (edit || restore) {
        unsigned ordinal=0;
        if (restore) {
            if (wcsspn(argv[4],L"0123456789")!=wcslen(argv[4])) return 64;
            ordinal=wcstoul(argv[4],NULL,10);
            if (!ordinal || ordinal==UINT_MAX) return 64;
        }
        enum result r=edit_copy(argv[2],argv[5],&q,(edit_plan){.ordinal=ordinal,.add_field=adding?q.field:NULL,.remove_field=removing});
        if (r) fprintf(stderr,"%s\n",errors[r]);
        return r;
    }
    session s={0};
    bool found=false;
    const WCHAR *reference=!wcscmp(argv[1],L"open") ? argv[3] : NULL;
    enum result result=share_read(argv[2],&q,&found,reference,false);
    if (!found) result=run(&s,argv[2],&q,reference);
    reset(&s);
    if (result) fprintf(stderr,"%s\n",errors[result]);
    return result;
}
