/* Temporary logon-local alias for one synthetic pipe prefix only. */
#define _WIN32_WINNT 0x0a00
#include <windows.h>
#include <stdio.h>
#include <wchar.h>
#include <string.h>

#include "pipe_generations.h"

static int check_path(HANDLE server,const WCHAR *path,BOOL disconnect) {
    HANDLE reader=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,
                              OPEN_EXISTING,SECURITY_SQOS_PRESENT|SECURITY_IDENTIFICATION,NULL);
    if (reader==INVALID_HANDLE_VALUE) {
        printf("open error=%lu\n",GetLastError());
        return 2;
    }
    DWORD pid=0,n=0;
    int result=2;
    if (!GetNamedPipeClientProcessId(server,&pid) || pid!=GetCurrentProcessId()) goto done;
    printf("pipe type=%lu\n",GetFileType(reader));
    HANDLE section=CreateFileMappingW(reader,NULL,PAGE_READONLY,0,2,NULL);
    if (section) {CloseHandle(section);puts("unexpected mapping");goto done;}
    printf("mapping error=%lu\n",GetLastError());
    if (!WriteFile(server,"ok",2,&n,NULL) || n!=2) goto done;
    char c=0;
    if (!ReadFile(reader,&c,1,&n,NULL) || n!=1 || c!='o') goto done;
    if (disconnect && !DisconnectNamedPipe(server)) goto done;
    BOOL ok=ReadFile(reader,&c,1,&n,NULL);
    DWORD err=ok?0:GetLastError();
    printf("after cutoff disconnect=%d match=%d error=%lu\n",disconnect,ok && n==1 && c=='k',err);
    if (ok && n==1 && c=='k') result=1;
    else if (!ok && (err==ERROR_BROKEN_PIPE || err==ERROR_PIPE_NOT_CONNECTED)) result=0;
done:
    CloseHandle(reader);
    if (!disconnect && !DisconnectNamedPipe(server)) result=2;
    return result;
}

static HANDLE create_pipe(const WCHAR *path) {
    return CreateNamedPipeW(path,PIPE_ACCESS_OUTBOUND|FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE|PIPE_REJECT_REMOTE_CLIENTS,1,4096,0,0,NULL);
}

int main(int argc,char **argv) {
    BOOL nested=argc==2 && !strcmp(argv[1],"--nested");
    if (argc!=1 && !nested) return 2;
    const WCHAR *leaf=nested?L"group\\item.txt":L"item.txt";
    HANDLE token;
    TOKEN_ELEVATION level;
    DWORD n;
    if (!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token)) return 2;
    BOOL ok=GetTokenInformation(token,TokenElevation,&level,sizeof level,&n);
    CloseHandle(token);
    if (!ok || level.TokenIsElevated) return 2;
    WCHAR drive[]=L"Z:",path[MAX_PATH],target[MAX_PATH],pipe[MAX_PATH],buf[1024];
    DWORD drives=GetLogicalDrives();
    if (!drives) return 2;
    for (;drive[0]>=L'D';drive[0]--) {
        if (drives&(1u<<(drive[0]-L'A'))) continue;
        if (!QueryDosDeviceW(drive,buf,1024) && GetLastError()==ERROR_FILE_NOT_FOUND) break;
    }
    if (drive[0]<L'D') return 2;
    WCHAR prefix[64];
    swprintf(prefix,64,L"lktest-%lu-%llu",GetCurrentProcessId(),GetTickCount64());
    swprintf(target,MAX_PATH,L"\\Device\\NamedPipe\\%ls",prefix);
    swprintf(pipe,MAX_PATH,L"\\\\.\\pipe\\%ls\\%ls",prefix,leaf);
    HANDLE server=create_pipe(pipe);
    if (server==INVALID_HANDLE_VALUE) {printf("create error=%lu\n",GetLastError());return 2;}
    int result=2;
    if (check_path(server,pipe,FALSE)!=1) goto done;
    CloseHandle(server);
    server=create_pipe(pipe);
    if (server==INVALID_HANDLE_VALUE) return 2;
    DWORD flags=DDD_RAW_TARGET_PATH|DDD_NO_BROADCAST_SYSTEM;
    if (!DefineDosDeviceW(flags,drive,target)) {printf("alias error=%lu\n",GetLastError());goto done;}
    printf("temporary %ls -> %ls\n",drive,target);
    if (QueryDosDeviceW(drive,buf,1024) && !wcscmp(buf,target)) {
        swprintf(path,MAX_PATH,L"%ls\\%ls*",drive,nested?L"group\\":L"");
        WIN32_FIND_DATAW entry;
        HANDLE find=FindFirstFileW(path,&entry);
        BOOL listed=FALSE;
        if (find==INVALID_HANDLE_VALUE) printf("enumerate error=%lu\n",GetLastError());
        else {
            do {
                if (!_wcsicmp(entry.cFileName,L"item.txt")) {listed=TRUE;break;}
            } while (FindNextFileW(find,&entry));
            FindClose(find);
        }
        printf("listed=%d\n",listed);
        swprintf(path,MAX_PATH,L"%ls\\%ls",drive,leaf);
        int held=check_path(server,path,FALSE);
        CloseHandle(server);
        server=create_pipe(pipe);
        int closed=server==INVALID_HANDLE_VALUE?2:check_path(server,path,TRUE);
        if (server!=INVALID_HANDLE_VALUE) CloseHandle(server);
        server=INVALID_HANDLE_VALUE;
        int zero=generations(pipe,path,TRUE);
        printf("zero disconnect result=%d\n",zero);
        int released=generations(pipe,path,FALSE);
        printf("zero close result=%d\n",released);
        if (held!=2 && closed!=2 && zero!=2 && released!=2)
            result=(!listed || held || closed || zero || released)?1:0;
    }
    if (!DefineDosDeviceW(flags|DDD_REMOVE_DEFINITION|DDD_EXACT_MATCH_ON_REMOVE,drive,target) ||
        QueryDosDeviceW(drive,buf,1024) || GetLastError()!=ERROR_FILE_NOT_FOUND) result=3;
    else puts("temporary alias removed");
done:
    if (server!=INVALID_HANDLE_VALUE) CloseHandle(server);
    return result;
}
