/* Private, non-elevated directory junction control. Never target a pipe namespace root. */
#define _WIN32_WINNT 0x0a00
#include <windows.h>
#include <stdio.h>
#include <stddef.h>
#include <wchar.h>
#include <string.h>
#include "pipe_generations.h"
#include "pipe_order.h"

typedef struct {
    DWORD tag;
    WORD size,reserved,sub_offset,sub_size,print_offset,print_size;
    WCHAR names[2*MAX_PATH+16];
} mount_data;
_Static_assert(offsetof(mount_data,names)==16,"mount buffer layout");

static BOOL attach(HANDLE dir,const WCHAR *target) {
    mount_data m={0};
    m.tag=IO_REPARSE_TAG_MOUNT_POINT;
    int n=swprintf(m.names,MAX_PATH+6,L"\\??\\%ls",target);
    if(n<=0) return FALSE;
    m.sub_size=(WORD)(n*sizeof(WCHAR));
    m.print_offset=m.sub_size+sizeof(WCHAR);
    wcscpy(m.names+n+1,target);
    m.print_size=(WORD)(wcslen(target)*sizeof(WCHAR));
    m.size=(WORD)(8+m.print_offset+m.print_size+sizeof(WCHAR));
    DWORD bytes;
    return DeviceIoControl(dir,FSCTL_SET_REPARSE_POINT,&m,m.size+8,NULL,0,&bytes,NULL);
}
static BOOL detach(HANDLE dir) {
    mount_data m={0};
    m.tag=IO_REPARSE_TAG_MOUNT_POINT;
    DWORD bytes;
    return DeviceIoControl(dir,FSCTL_DELETE_REPARSE_POINT,&m,8,NULL,0,&bytes,NULL);
}
/* A polling pass cannot reconstruct submission order between handles.
 * Only issue a public delimiter and reject ambiguous batches. */
static int first_reader(HANDLE *pool,unsigned slots) {
    int candidate=-1;
    for(unsigned i=0;i<slots;i++) {
        DWORD state=ConnectNamedPipe(pool[i],NULL)?0:GetLastError();
        if(state==ERROR_PIPE_LISTENING || state==ERROR_NO_DATA) continue;
        if(state!=ERROR_PIPE_CONNECTED) return -2;
        DWORD n=0;
        if(!WriteFile(pool[i],"\"",1,&n,NULL)) {
            if(GetLastError()==ERROR_NO_DATA) continue;
            return -2;
        }
        if(!n) continue;
        if(candidate>=0) return -3;
        candidate=(int)i;
    }
    return candidate;
}

static int concurrent(const WCHAR *pipe,const WCHAR *path,BOOL both) {
    HANDLE pool[2]={0},client[2]={0};
    OVERLAPPED op[2]={0};
    char buf[2]={0};
    BOOL pending[2]={0};
    int result=2;
    for(unsigned i=0;i<2;i++) {
        pool[i]=CreateNamedPipeW(pipe,PIPE_ACCESS_OUTBOUND|(i?0:FILE_FLAG_FIRST_PIPE_INSTANCE),
            PIPE_TYPE_BYTE|PIPE_NOWAIT|PIPE_REJECT_REMOTE_CLIENTS,2,0,0,0,NULL);
        if(pool[i]==INVALID_HANDLE_VALUE) goto done;
        client[i]=open_async(path);
        if(client[i]==INVALID_HANDLE_VALUE) goto done;
    }
    if(first_reader(pool,2)!=-1) goto done;
    for(int i=1;i>=0;i--) {
        if(!both && !i) break;
        if(ReadFile(client[i],buf+i,1,NULL,op+i) || GetLastError()!=ERROR_IO_PENDING) goto done;
        pending[i]=TRUE;
    }
    int choice=first_reader(pool,2);
    if(choice!=(both?-3:1)) goto done;
    for(unsigned i=0;i<2;i++) if(pending[i]) {
        DWORD n=0;
        if(WaitForSingleObject(client[i],1000)!=WAIT_OBJECT_0 ||
           !GetOverlappedResult(client[i],op+i,&n,FALSE) || n!=1 || buf[i]!='"') goto done;
        pending[i]=FALSE;
    }
    puts(both?"PASS competing reads rejected before prompt":"PASS later open is sole reader");
    result=0;
done:
    for(unsigned i=0;i<2;i++) {
        if(pending[i]) {
            DWORD n;
            CancelIoEx(client[i],op+i);
            GetOverlappedResult(client[i],op+i,&n,TRUE);
        }
        if(client[i] && client[i]!=INVALID_HANDLE_VALUE) CloseHandle(client[i]);
        if(pool[i] && pool[i]!=INVALID_HANDLE_VALUE) CloseHandle(pool[i]);
    }
    return result;
}

static int serve_marker(const WCHAR *pipe,const WCHAR *key,unsigned slots,BOOL gate,BOOL deny) {
    HANDLE pool[16]={0};
    int result=2;
    if(!slots || slots>16) return result;
    for(unsigned i=0;i<slots;i++) {
        pool[i]=CreateNamedPipeW(pipe,PIPE_ACCESS_OUTBOUND|(i?0:FILE_FLAG_FIRST_PIPE_INSTANCE),
            PIPE_TYPE_BYTE|PIPE_NOWAIT|PIPE_REJECT_REMOTE_CLIENTS,slots,0,0,0,NULL);
        if(pool[i]==INVALID_HANDLE_VALUE) goto done;
        if(!ConnectNamedPipe(pool[i],NULL) && GetLastError()!=ERROR_PIPE_LISTENING) goto done;
    }
    printf("ready=%ls\\control\n",key);
    fflush(stdout);
    ULONGLONG end=GetTickCount64()+5000;
    const char marker[]="public-marker";
    /* A JSON string has a public opening quote even for an empty field.
     * No protected bytes in this test. Delay the body to simulate a prompt. */
    const char json[]="\"public-marker\"";
    const char *data=gate?json:marker;
    DWORD length=(DWORD)strlen(data);
    DWORD used=0,closed=0,active=0;
    unsigned owner=slots;
    if(gate) {
        while(GetTickCount64()<end) {
            int candidate=first_reader(pool,slots);
            if(candidate==-1) {Sleep(1);continue;}
            if(candidate==-3) goto report;
            if(candidate<0) goto done;
            owner=(unsigned)candidate;
            used=1;
            puts("prompt");
            fflush(stdout);
            Sleep(750);
            if(deny) goto report;
            break;
        }
        if(owner==slots) goto report;
    }
    while(used<length && GetTickCount64()<end) {
        closed=active=0;
        for(unsigned i=0;i<slots;i++) {
            DWORD state=ConnectNamedPipe(pool[i],NULL)?0:GetLastError();
            if(state==ERROR_PIPE_LISTENING) continue;
            if(state==ERROR_NO_DATA) {
                if(owner==i) goto report;
                closed++;
                continue;
            }
            if(state!=ERROR_PIPE_CONNECTED) goto done;
            active++;
            if(owner!=slots && i!=owner) continue;
            DWORD n=0;
            DWORD want=length-used;
            if(!WriteFile(pool[i],data+used,want,&n,NULL)) {
                if(GetLastError()==ERROR_NO_DATA) continue;
                goto done;
            }
            if(n) {
                owner=i;
                used+=n;
                break;
            }
        }
        if(closed==slots) break;
        Sleep(1);
    }
report:
    printf("bytes=%lu active=%lu closed=%lu\n",used,active,closed);
    result=used==length?0:1;
done:
    for(unsigned i=0;i<slots;i++) if(pool[i] && pool[i]!=INVALID_HANDLE_VALUE) CloseHandle(pool[i]);
    return result;
}

int main(int argc,char **argv) {
    BOOL deny=argc==2 && !strcmp(argv[1],"--deny");
    BOOL gate=deny || (argc==2 && !strcmp(argv[1],"--gate"));
    BOOL pool=gate || (argc==2 && !strcmp(argv[1],"--pool"));
    BOOL serve=pool || (argc==2 && !strcmp(argv[1],"--serve"));
    BOOL order=argc==2 && !strcmp(argv[1],"--order");
    BOOL nested=order || serve || (argc==2 && !strcmp(argv[1],"--child"));
    if(argc!=1 && !nested) return 2;
    HANDLE token;
    TOKEN_ELEVATION e;
    DWORD n;
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token)) return 2;
    BOOL ok=GetTokenInformation(token,TokenElevation,&e,sizeof e,&n);
    CloseHandle(token);
    if(!ok || e.TokenIsElevated) return 2;
    WCHAR key[64],dir[MAX_PATH],target[MAX_PATH],pipe[128],child[MAX_PATH];
    if(swprintf(key,64,L"lk-junction-%lu-%llu",GetCurrentProcessId(),GetTickCount64())<0) return 2;
    DWORD len=GetFullPathNameW(key,MAX_PATH,dir,NULL);
    if(!len || len>=MAX_PATH-20 || dir[1]!=L':') return 2;
    swprintf(target,MAX_PATH,L"%ls-target",dir);
    swprintf(child,MAX_PATH,L"%ls\\control",dir);
    swprintf(pipe,128,L"\\\\.\\pipe\\%ls",key);
    WCHAR prefix[128];
    wcscpy(prefix,pipe+4);
    if(nested) wcscat(pipe,L"\\control");
    if(!CreateDirectoryW(dir,NULL)) return 2;
    int result=2;
    BOOL mounted=FALSE,created=FALSE;
    DWORD share=FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE;
    HANDLE server=INVALID_HANDLE_VALUE,client=INVALID_HANDLE_VALUE;
    HANDLE link=CreateFileW(dir,GENERIC_WRITE,share,NULL,OPEN_EXISTING,
                            FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,NULL);
    if(link==INVALID_HANDLE_VALUE) goto cleanup;
    created=CreateDirectoryW(target,NULL);
    if(!created || !(mounted=attach(link,target))) goto cleanup;
    HANDLE ctrl=CreateFileW(child,GENERIC_WRITE,share,NULL,CREATE_NEW,FILE_FLAG_DELETE_ON_CLOSE,NULL);
    if(ctrl==INVALID_HANDLE_VALUE) goto cleanup;
    WCHAR actual[MAX_PATH],expected[MAX_PATH+8];
    swprintf(expected,MAX_PATH+8,L"\\\\?\\%ls\\control",target);
    DWORD count=GetFinalPathNameByHandleW(ctrl,actual,MAX_PATH,0);
    CloseHandle(ctrl);
    if(!count || count>=MAX_PATH || _wcsicmp(actual,expected) || !detach(link)) goto cleanup;
    mounted=FALSE;
    puts("PASS ordinary directory junction control");
    server=CreateNamedPipeW(pipe,PIPE_ACCESS_OUTBOUND|FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE|PIPE_NOWAIT|PIPE_REJECT_REMOTE_CLIENTS,1,256,0,0,NULL);
    if(server==INVALID_HANDLE_VALUE) goto cleanup;
    client=CreateFileW(pipe,GENERIC_READ,share,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    if(client==INVALID_HANDLE_VALUE) goto cleanup;
    char value=0;
    if(!WriteFile(server,"C",1,&n,NULL) || n!=1 ||
       !ReadFile(client,&value,1,&n,NULL) || n!=1 || value!='C') goto cleanup;
    CloseHandle(client);
    client=INVALID_HANDLE_VALUE;
    if(!DisconnectNamedPipe(server)) goto cleanup;
    if(!ConnectNamedPipe(server,NULL) && GetLastError()!=ERROR_PIPE_LISTENING) goto cleanup;
    puts("PASS direct pipe control");
    mounted=attach(link,prefix);
    if(!mounted) {
        printf("pipe junction rejected error=%lu\n",GetLastError());
        result=1;
        goto cleanup;
    }
    const WCHAR *path=nested?child:dir;
    if(nested) {
        DWORD attrs=GetFileAttributesW(path);
        if(attrs==INVALID_FILE_ATTRIBUTES) printf("attributes error=%lu\n",GetLastError());
        else printf("attributes=%lx\n",attrs);
        if(!ConnectNamedPipe(server,NULL)) printf("after attributes state=%lu\n",GetLastError());
        CloseHandle(server);
        server=CreateNamedPipeW(pipe,PIPE_ACCESS_OUTBOUND|FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE|PIPE_NOWAIT|PIPE_REJECT_REMOTE_CLIENTS,1,256,0,0,NULL);
        if(server==INVALID_HANDLE_VALUE) goto cleanup;
        WCHAR pattern[MAX_PATH];
        swprintf(pattern,MAX_PATH,L"%ls\\*",dir);
        WIN32_FIND_DATAW item;
        HANDLE find=FindFirstFileW(pattern,&item);
        if(find==INVALID_HANDLE_VALUE) printf("enumeration error=%lu\n",GetLastError());
        else {
            BOOL listed=FALSE;
            do {if(!_wcsicmp(item.cFileName,L"control")) listed=TRUE;} while(FindNextFileW(find,&item));
            FindClose(find);
            printf("listed=%d\n",listed);
        }
    }
    client=CreateFileW(path,GENERIC_READ,share,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    if(client==INVALID_HANDLE_VALUE) {
        printf("ordinary open denied error=%lu\n",GetLastError());
        client=CreateFileW(path,GENERIC_READ,share,NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,NULL);
        if(client==INVALID_HANDLE_VALUE) printf("directory open denied error=%lu\n",GetLastError());
        else printf("directory open type=%lu\n",GetFileType(client));
        HANDLE direct=CreateFileW(pipe,GENERIC_READ,share,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
        if(direct!=INVALID_HANDLE_VALUE) {
            puts("PASS direct pipe remains available");
            CloseHandle(direct);
        } else printf("direct retry error=%lu\n",GetLastError());
        result=1;
        goto cleanup;
    }
    printf("opened type=%lu\n",GetFileType(client));
    if(GetFileType(client)!=FILE_TYPE_PIPE) {result=1;goto cleanup;}
    value=0;
    if(!WriteFile(server,"A",1,&n,NULL) || n!=1) goto cleanup;
    if(!ReadFile(client,&value,1,&n,NULL) || n!=1 || value!='A') goto cleanup;
    puts("PASS public byte via ordinary path");
    result=0;
    if(nested) {
        CloseHandle(client);
        CloseHandle(server);
        client=server=INVALID_HANDLE_VALUE;
        result=generations(pipe,path,TRUE);
        if(!result) result=generations(pipe,path,FALSE);
        if(!result) result=concurrent(pipe,path,FALSE);
        if(!result) result=concurrent(pipe,path,TRUE);
        if(!result && order) result=test_order(pipe,path);
        if(!result && serve) result=serve_marker(pipe,key,pool?16:1,gate,deny);
    }
cleanup:
    if(result==2) printf("setup error=%lu\n",GetLastError());
    if(client!=INVALID_HANDLE_VALUE) CloseHandle(client);
    if(server!=INVALID_HANDLE_VALUE) CloseHandle(server);
    if(mounted && !detach(link)) result=2;
    if(link!=INVALID_HANDLE_VALUE) CloseHandle(link);
    if(!RemoveDirectoryW(dir)) result=2;
    if(created && !RemoveDirectoryW(target)) result=2;
    return result;
}
