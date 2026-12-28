/* Loopback-only public marker. Never challenges, logs headers or serves disk files. */
#define _WIN32_WINNT 0x0a00
#include <winsock2.h>
#include <windows.h>
#include <winnetwk.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static SOCKET listener;
static volatile LONG expired, gets_seen, requests;
static int deny_metadata,warm,gone,retain;
static char folder[48], leaf[72];
static const char marker[]="public-probe";
static char reference[38];
static char replacement[38];
static volatile LONG rotated;
static volatile LONG delay_get;
static const char *payload=marker;
static const char methods[]="DAV: 1\r\nAllow: OPTIONS, PROPFIND, HEAD, GET\r\n";

static void respond(SOCKET c,int status,const char *extra,const char *body,int head) {
    char buf[8192];
    const char *reason=status==200?"OK":status==207?"Multi-Status":status==403?"Forbidden":"Not Found";
    int n=snprintf(buf,sizeof buf,
        "HTTP/1.1 %d %s\r\nConnection: close\r\nCache-Control: no-store, no-cache, must-revalidate\r\n"
        "Pragma: no-cache\r\nContent-Length: %zu\r\n%s\r\n%s",
        status,reason,strlen(body),extra,head?"":body);
    if (n<=0 || (size_t)n>=sizeof buf) return;
    for (int sent=0;sent<n;) {
        int k=send(c,buf+sent,n-sent,0);
        if (k<=0) break;
        sent+=k;
    }
}
static void property(char *buf,size_t size,const char *path,int dir,int version) {
    snprintf(buf,size,"<D:response><D:href>%s</D:href><D:propstat><D:prop>"
        "<D:resourcetype>%s</D:resourcetype><D:getcontentlength>%zu</D:getcontentlength>"
        "<D:getlastmodified>%s 00:00:00 GMT</D:getlastmodified>"
        "<D:getetag>\"probe%d\"</D:getetag></D:prop><D:status>HTTP/1.1 200 OK</D:status>"
        "</D:propstat></D:response>",path,dir?"<D:collection/>":"",dir?0:strlen(payload),
        version==2?"Wed, 02 Jan 2019":"Tue, 01 Jan 2019",version);
}
static void serve(SOCKET c) {
    DWORD timeout=1500;
    setsockopt(c,SOL_SOCKET,SO_RCVTIMEO,(char *)&timeout,sizeof timeout);
    setsockopt(c,SOL_SOCKET,SO_SNDTIMEO,(char *)&timeout,sizeof timeout);
    char buf[16384]={0},method[16],path[256];
    int used=0;
    while (used<(int)sizeof buf-1) {
        int n=recv(c,buf+used,(int)sizeof buf-1-used,0);
        if (n<=0) return;
        used+=n;
        buf[used]=0;
        char *end=strstr(buf,"\r\n\r\n");
        if (!end) continue;
        char *len=strstr(buf,"\r\nContent-Length:");
        unsigned long bytes=len && len<end ? strtoul(len+17,NULL,10) : 0;
        if (bytes>sizeof buf || (size_t)(buf+used-end-4)<bytes) continue;
        break;
    }
    if (sscanf(buf,"%15s %255s",method,path)!=2) return;
    int root=!strcmp(path,"/"),file=!strcmp(path,leaf);
    if (!file && !root && strlen(path)>1 && path[strlen(path)-1]=='/') path[strlen(path)-1]=0;
    int group=!strcmp(path,folder);
    int version=InterlockedCompareExchange(&rotated,0,0)?2:1;
    InterlockedIncrement(&requests);
    if (file && deny_metadata && InterlockedCompareExchange(&expired,0,0) &&
        (!strcmp(method,"PROPFIND") || !strcmp(method,"HEAD"))) {
        puts("file metadata denied");
        respond(c,gone?404:403,"","",0);
    } else if (!strcmp(method,"OPTIONS")) {
        puts("OPTIONS");
        respond(c,200,methods,"",0);
    } else if (!root && !group && !file) respond(c,404,"","",0);
    else if (!strcmp(method,"PROPFIND")) {
        char parent[1024],child[1024]={0},xml[4096],dir[64];
        snprintf(dir,sizeof dir,"%s/",folder);
        property(parent,sizeof parent,group?dir:path,!file,version);
        if (!file && !strstr(buf,"\r\nDepth: 0"))
            property(child,sizeof child,root?dir:leaf,root,version);
        snprintf(xml,sizeof xml,"<?xml version=\"1.0\" encoding=\"utf-8\"?>"
            "<D:multistatus xmlns:D=\"DAV:\">%s%s</D:multistatus>",parent,child);
        puts(file?"PROPFIND file":group?"PROPFIND group":"PROPFIND root");
        respond(c,207,"Content-Type: text/xml; charset=utf-8\r\n",xml,0);
    } else if (file && (!strcmp(method,"GET") || !strcmp(method,"HEAD"))) {
        int head=!strcmp(method,"HEAD");
        if (!head && InterlockedExchange(&delay_get,0)) {
            puts("DELAY");
            Sleep(4500);
            puts("RESUME");
        }
        if (!head) InterlockedIncrement(&gets_seen);
        if (!head && InterlockedCompareExchange(&expired,0,0)) {
            puts("GET denied");
            respond(c,403,"","",0);
        } else {
            puts(head?"HEAD":"GET allowed");
            if (version==2)
                respond(c,200,"Content-Type: text/plain\r\nETag: \"probe2\"\r\n",replacement,head);
            else respond(c,200,"Content-Type: text/plain\r\nETag: \"probe1\"\r\n",payload,head);
        }
    } else respond(c,404,"","",0);
    SecureZeroMemory(buf,sizeof buf);
}
static DWORD WINAPI run(void *unused) {
    (void)unused;
    for (;;) {
        SOCKET c=accept(listener,NULL,NULL);
        if (c==INVALID_SOCKET) return 0;
        serve(c);
        shutdown(c,SD_SEND);
        closesocket(c);
    }
}
static DWORD invalidate(const WCHAR *path) {
    HMODULE module=LoadLibraryExW(L"davclnt.dll",NULL,LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!module) return GetLastError();
    typedef DWORD (WINAPI *invalidate_fn)(LPCWSTR);
    invalidate_fn clear=(invalidate_fn)(void *)GetProcAddress(module,"DavInvalidateCache");
    DWORD result=clear ? clear(path) : ERROR_PROC_NOT_FOUND;
    FreeLibrary(module);
    return result;
}
static int direct;
static HANDLE open_file(const WCHAR *path) {
    return CreateFileW(path,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                       NULL,OPEN_EXISTING,direct?FILE_FLAG_NO_BUFFERING:FILE_ATTRIBUTE_NORMAL,NULL);
}
static int control(struct sockaddr_in *address) {
    SOCKET c=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    if (c==INVALID_SOCKET) return 0;
    char request[256],reply[2048]={0};
    int n=snprintf(request,sizeof request,"GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",leaf);
    int ok=!connect(c,(struct sockaddr *)address,sizeof *address) && send(c,request,n,0)==n;
    int used=0;
    while (ok && used<(int)sizeof reply-1) {
        int got=recv(c,reply+used,(int)sizeof reply-used-1,0);
        if (got<=0) break;
        used+=got;
    }
    closesocket(c);
    return ok && strstr(reply,"HTTP/1.1 200 OK") &&
        strstr(reply,InterlockedCompareExchange(&rotated,0,0)?replacement:payload);
}
static int sample(HANDLE h,const char *label) {
    char *bytes=VirtualAlloc(NULL,4096,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
    if (!bytes) exit(2);
    DWORD got=0;
    LARGE_INTEGER zero={0};
    LONG before=gets_seen;
    BOOL ok=SetFilePointerEx(h,zero,NULL,FILE_BEGIN) && ReadFile(h,bytes,direct?4096:32,&got,NULL);
    DWORD err=ok?0:GetLastError();
    int match=ok && got==sizeof marker-1 && !memcmp(bytes,marker,got);
    printf("%s match=%d bytes=%lu error=%lu GETs=%ld\n",label,match,got,err,gets_seen-before);
    VirtualFree(bytes,0,MEM_RELEASE);
    return match;
}
/* Only the temporary connection just created on this listener. */
static BOOL revoke_connection(LPCWSTR remote) {
    DWORD rc=WNetCancelConnection2W(remote,0,TRUE);
    printf("force disconnect=%lu\n",rc);
    return rc==NO_ERROR;
}
/* By default keep only the section. In retain mode keep a live view too. */
static int late_section(HANDLE file,LPCWSTR path,LPCWSTR remote,BOOL *connected) {
    if (warm && !sample(file,"prime file cache")) {CloseHandle(file);return 2;}
    HANDLE section=CreateFileMappingW(file,NULL,PAGE_READONLY,0,0,NULL);
    DWORD error=section?0:GetLastError();
    CloseHandle(file);
    if (!section) {
        printf("section creation error=%lu\n",error);
        return 2;
    }
    const void *prior=NULL;
    char check[sizeof marker-1]={0};
    if (retain) {
        prior=MapViewOfFile(section,FILE_MAP_READ,0,0,sizeof check);
        if (!prior || !ReadProcessMemory(GetCurrentProcess(),prior,check,sizeof check,NULL) ||
            memcmp(check,marker,sizeof check)) {
            if (prior) UnmapViewOfFile(prior);
            CloseHandle(section);
            return 2;
        }
        puts("initial view verified");
    }
    InterlockedExchange(&expired,1);
    if (remote && revoke_connection(remote)) *connected=FALSE;
    printf("section only invalidate=%lu\n",invalidate(path));
    LONG before=gets_seen;
    const void *view=MapViewOfFile(section,FILE_MAP_READ,0,0,sizeof marker-1);
    int result=2;
    if (view) {
        char bytes[sizeof marker-1]={0};
        SIZE_T got=0;
        BOOL ok=ReadProcessMemory(GetCurrentProcess(),view,bytes,sizeof bytes,&got);
        error=ok?0:GetLastError();
        int match=ok && got==sizeof bytes && !memcmp(bytes,marker,sizeof bytes);
        printf("late new map match=%d bytes=%zu error=%lu GETs=%ld\n",
               match,(size_t)got,error,gets_seen-before);
        if (match) result=1;
        UnmapViewOfFile(view);
    } else printf("late map error=%lu\n",GetLastError());
    if (prior) {
        memset(check,0,sizeof check);
        BOOL ok=ReadProcessMemory(GetCurrentProcess(),prior,check,sizeof check,NULL);
        int match=ok && !memcmp(check,marker,sizeof check);
        printf("retained view match=%d GETs=%ld\n",match,gets_seen-before);
        if (match) result=1;
        UnmapViewOfFile(prior);
    }
    CloseHandle(section);
    printf("section closed invalidate=%lu\n",invalidate(path));
    HANDLE fresh=open_file(path);
    if (fresh!=INVALID_HANDLE_VALUE) {
        if (sample(fresh,"post-section fresh")) result=1;
        CloseHandle(fresh);
    } else printf("post-section open error=%lu\n",GetLastError());
    printf("final invalidate=%lu\n",invalidate(path));
    return result;
}
/* Reconstruct only our loopback probe path. The child inherits no handles. */
static int child_probe(const char *id) {
    unsigned port;
    unsigned long pid;
    unsigned long long tick;
    char extra;
    if (sscanf(id,"%u-%lu-%llu%c",&port,&pid,&tick,&extra)!=3 || !port || port>65535) return 2;
    WCHAR path[256];
    swprintf(path,256,L"\\\\127.0.0.1@%u\\DavWWWRoot\\lk%lu-%llu\\public.txt",port,pid,tick);
    HANDLE h=open_file(path);
    if (h==INVALID_HANDLE_VALUE) {printf("child open error=%lu\n",GetLastError());return 0;}
    int match=sample(h,"child");
    CloseHandle(h);
    return match;
}

static int spawn_reader(unsigned port,const char *phase) {
    WCHAR exe[MAX_PATH],cmd[128];
    DWORD n=GetModuleFileNameW(NULL,exe,MAX_PATH);
    if (!n || n>=MAX_PATH) return 2;
    swprintf(cmd,128,L"webdav --child %u-%hs",port,folder+3);
    STARTUPINFOW si={0};
    si.cb=sizeof si;
    PROCESS_INFORMATION pi={0};
    LONG before=gets_seen;
    if (!CreateProcessW(exe,cmd,NULL,NULL,FALSE,0,NULL,NULL,&si,&pi)) return 2;
    CloseHandle(pi.hThread);
    DWORD code=2;
    if (WaitForSingleObject(pi.hProcess,30000)==WAIT_OBJECT_0)
        GetExitCodeProcess(pi.hProcess,&code);
    else TerminateProcess(pi.hProcess,2);
    CloseHandle(pi.hProcess);
    printf("%s child=%lu server GETs=%ld\n",phase,code,gets_seen-before);
    return code<=1?(int)code:2;
}

static int independent_reader(HANDLE h,LPCWSTR path,LPCWSTR remote,BOOL *connected,
                              unsigned port,int keep_section) {
    HANDLE section=NULL;
    int result=2;
    if (spawn_reader(port,"control")!=1) goto done;
    if (keep_section) {
        section=CreateFileMappingW(h,NULL,PAGE_READONLY,0,0,NULL);
        if (!section) goto done;
        CloseHandle(h);
        h=INVALID_HANDLE_VALUE;
    }
    InterlockedExchange(&expired,1);
    if (!revoke_connection(remote)) goto done;
    *connected=FALSE;
    printf("held invalidate=%lu\n",invalidate(path));
    result=spawn_reader(port,keep_section?"section only":"file only");
done:
    if (section) CloseHandle(section);
    if (h!=INVALID_HANDLE_VALUE) CloseHandle(h);
    printf("released invalidate=%lu\n",invalidate(path));
    if (result!=2) {
        int released=spawn_reader(port,"released");
        if (released) result=released;
    }
    printf("final invalidate=%lu\n",invalidate(path));
    return result;
}

int main(int argc,char **argv) {
    if (argc==3 && !strcmp(argv[1],"--child")) return child_probe(argv[2]);
    int other_section=argc==2 && !strcmp(argv[1],"--child-section");
    int other=other_section || (argc==2 && !strcmp(argv[1],"--child-file"));
    retain=argc==2 && !strcmp(argv[1],"--disconnect-view");
    gone=other || retain || (argc==2 && !strcmp(argv[1],"--disconnect-gone"));
    warm=retain || (argc==2 && !strcmp(argv[1],"--disconnect-warm-section"));
    deny_metadata=gone || warm || (argc==2 && !strcmp(argv[1],"--disconnect-deny"));
    int force_section=warm || (argc==2 && !strcmp(argv[1],"--disconnect-section"));
    int force=deny_metadata || force_section || (argc==2 && !strcmp(argv[1],"--disconnect"));
    int clear=(!force_section && force) || (argc==2 && !strcmp(argv[1],"--invalidate"));
    int section=force_section || (argc==2 && !strcmp(argv[1],"--section"));
    direct=argc==2 && !strcmp(argv[1],"--direct");
    int refs=(argc==3 || argc==4) && !strcmp(argv[1],"--ref");
    if (refs) {
        if (strlen(argv[2])!=32 || strspn(argv[2],"0123456789abcdef")!=32) return 2;
        snprintf(reference,sizeof reference,"LK1 %s\n",argv[2]);
        payload=reference;
        if (argc==4) {
            if (strlen(argv[3])!=32 || strspn(argv[3],"0123456789abcdef")!=32 ||
                !strcmp(argv[2],argv[3])) return 2;
            snprintf(replacement,sizeof replacement,"LK1 %s\n",argv[3]);
        }
    }
    int connect_dir=refs || direct || section || clear || (argc==2 && !strcmp(argv[1],"--connect"));
    if (argc!=1 && !connect_dir) return 2;
    setvbuf(stdout,NULL,_IONBF,0);
    HANDLE token;
    TOKEN_ELEVATION elevation;
    DWORD n;
    if (!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token) ||
        !GetTokenInformation(token,TokenElevation,&elevation,sizeof elevation,&n) ||
        elevation.TokenIsElevated) return 2;
    CloseHandle(token);
    WSADATA data;
    if (WSAStartup(MAKEWORD(2,2),&data)) return 2;
    listener=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    BOOL exclusive=TRUE;
    struct sockaddr_in addr={0};
    addr.sin_family=AF_INET;
    addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    int size=sizeof addr;
    if (setsockopt(listener,SOL_SOCKET,SO_EXCLUSIVEADDRUSE,(char *)&exclusive,sizeof exclusive) ||
        bind(listener,(struct sockaddr *)&addr,sizeof addr) || listen(listener,8) ||
        getsockname(listener,(struct sockaddr *)&addr,&size)) {
        printf("listen error=%d\n",WSAGetLastError());return 2;
    }
    snprintf(folder,sizeof folder,"/lk%lu-%llu",GetCurrentProcessId(),GetTickCount64());
    snprintf(leaf,sizeof leaf,"%s/%s",folder,refs?"control.lkref":"public.txt");
    WCHAR path[256];
    swprintf(path,256,L"\\\\127.0.0.1@%u\\DavWWWRoot\\%hs\\public.txt",ntohs(addr.sin_port),folder+1);
    HANDLE thread=CreateThread(NULL,0,run,NULL,0,NULL);
    if (!thread) return 2;
    if (!control(&addr)) {puts("HTTP control failed");return 2;}
    puts("HTTP loopback marker verified");
    InterlockedExchange(&requests,0);
    InterlockedExchange(&gets_seen,0);
    HMODULE dav=LoadLibraryExW(L"netapi32.dll",NULL,LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (dav) {
        typedef DWORD (WINAPI *convert_fn)(LPCWSTR,LPWSTR,LPDWORD);
        convert_fn convert=(convert_fn)(void *)GetProcAddress(dav,"DavGetHTTPFromUNCPath");
        WCHAR url[512]={0};
        DWORD cap=512;
        if (convert) {
            DWORD rc=convert(path,url,&cap);
            printf("DavGetHTTPFromUNCPath result=%lu url=%ls\n",rc,rc?L"":url);
        }
        FreeLibrary(dav);
    }
    WCHAR remote[256];
    wcscpy(remote,path);
    *wcsrchr(remote,L'\\')=0;
    BOOL connected=FALSE;
    if (connect_dir) {
        NETRESOURCEW target={0};
        target.dwType=RESOURCETYPE_DISK;
        target.lpRemoteName=remote;
        target.lpProvider=L"Web Client Network";
        DWORD rc=WNetAddConnection2W(&target,L"",NULL,CONNECT_TEMPORARY);
        printf("temporary WebClient connection=%lu requests=%ld\n",rc,requests);
        connected=rc==NO_ERROR;
    }
    if (direct && connected) {
        WCHAR pattern[264];
        swprintf(pattern,264,L"%ls\\*",remote);
        WIN32_FIND_DATAW item;
        HANDLE find=FindFirstFileW(pattern,&item);
        int found=0;
        if (find!=INVALID_HANDLE_VALUE) {
            do {
                if (!wcscmp(item.cFileName,L"public.txt")) found=1;
            } while (FindNextFileW(find,&item));
            FindClose(find);
        }
        printf("listing found=%d GETs=%ld\n",found,gets_seen);
    }
    int result=2;
    if (refs) {
        if (connected) {
            printf("READY %ls\n",remote);
            char command[16];
            while (fgets(command,sizeof command,stdin)) {
                if (command[0]=='q') {result=0;break;}
                if (command[0]=='i' || command[0]=='d') {
                    WCHAR target[300];
                    swprintf(target,300,L"%ls\\control.lkref",remote);
                    if (command[0]=='d') InterlockedExchange(&delay_get,1);
                    printf("INVALIDATE %lu\n",invalidate(target));
                }
                if (command[0]=='r' && argc==4) {
                    InterlockedExchange(&rotated,1);
                    puts(control(&addr)?"ROTATED":"FAILED");
                }
            }
            printf("reference GETs=%ld\n",gets_seen);
        }
        goto cleanup;
    }
    HANDLE h=open_file(path);
    if (h==INVALID_HANDLE_VALUE) printf("open error=%lu requests=%ld\n",GetLastError(),requests);
    else if (force && !connected) CloseHandle(h);
    else if (other) result=independent_reader(h,path,remote,&connected,ntohs(addr.sin_port),other_section);
    else if (section) result=late_section(h,path,force ? remote : NULL,&connected);
    else {
        printf("GETs before first read=%ld\n",gets_seen);
        if (clear || sample(h,"initial")) {
            InterlockedExchange(&expired,1);
            if (force && revoke_connection(remote)) connected=FALSE;
            if (clear) printf("unread held invalidate=%lu\n",invalidate(path));
            int cached=sample(h,"expired held");
            HANDLE fresh=open_file(path);
            if (fresh!=INVALID_HANDLE_VALUE) {
                cached|=sample(fresh,"expired fresh");
                CloseHandle(fresh);
            } else printf("new open error=%lu\n",GetLastError());
            result=cached?1:0;
        }
        CloseHandle(h);
        if (clear) {
            printf("closed invalidate=%lu\n",invalidate(path));
            HANDLE reopened=open_file(path);
            if (reopened!=INVALID_HANDLE_VALUE) {
                if (sample(reopened,"after invalidate")) result=1;
                CloseHandle(reopened);
            } else printf("after invalidate open error=%lu\n",GetLastError());
            printf("final invalidate=%lu\n",invalidate(path));
        }
    }
cleanup:
    if (connected) {
        if (force) result=2;
        DWORD rc=WNetCancelConnection2W(remote,0,FALSE);
        printf("disconnect=%lu\n",rc);
        if (rc!=NO_ERROR && rc!=ERROR_NOT_CONNECTED) result=2;
    }
    closesocket(listener);
    WaitForSingleObject(thread,4000);
    CloseHandle(thread);
    WSACleanup();
    return result;
}
