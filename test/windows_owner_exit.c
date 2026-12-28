/* Independent reader survives provider exit. Public bytes only. */
#define _WIN32_WINNT 0x0a00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr,"line %d: %s error=%lu\n",__LINE__,#x,GetLastError()); exit(2); \
} } while (0)

static BYTE marker[4096];
static WCHAR path[128];
static const DWORD all=FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE;

static HANDLE signal_handle(DWORD id, int stage, BOOL child) {
    WCHAR name[96];
    swprintf(name,96,L"Local\\lk-owner-exit-%lu-%d",id,stage);
    HANDLE h=child ? OpenEventW(SYNCHRONIZE|EVENT_MODIFY_STATE,FALSE,name)
                   : CreateEventW(NULL,TRUE,FALSE,name);
    CHECK(h && (child || GetLastError()!=ERROR_ALREADY_EXISTS));
    return h;
}

static HANDLE reader(DWORD share) {
    return CreateFileW(path,GENERIC_READ,share,NULL,OPEN_EXISTING,0,NULL);
}

static BOOL sample(HANDLE h) {
    BYTE data[sizeof marker];
    DWORD n;
    LARGE_INTEGER start={0};
    return SetFilePointerEx(h,start,NULL,FILE_BEGIN) &&
           ReadFile(h,data,sizeof data,&n,NULL) && n==sizeof data &&
           !memcmp(data,marker,n);
}

static void trial(int argc,char **argv,BOOL file_first) {
    BOOL owner=argc==2;
    CHECK(owner || argc==1);
    DWORD id=owner ? strtoul(argv[1],NULL,10) : GetCurrentProcessId();
    HANDLE ready=signal_handle(id,0,owner), stop=signal_handle(id,1,owner);
    swprintf(path,128,L"build\\synthetic-owner-%lu.tmp",id);
    memset(marker,0x35,sizeof marker);
    if (owner) {
        HANDLE file=CreateFileW(path,GENERIC_READ|GENERIC_WRITE|DELETE,all,NULL,
            CREATE_NEW,FILE_ATTRIBUTE_TEMPORARY|FILE_FLAG_DELETE_ON_CLOSE,NULL);
        CHECK(file!=INVALID_HANDLE_VALUE);
        HANDLE map=CreateFileMappingW(file,NULL,PAGE_READWRITE,0,sizeof marker,NULL);
        CHECK(map);
        void *p=MapViewOfFile(map,FILE_MAP_WRITE,0,0,0);
        CHECK(p && VirtualLock(p,sizeof marker));
        memcpy(p,marker,sizeof marker);
        CHECK(SetEvent(ready));
        CHECK(WaitForSingleObject(stop,10000)==WAIT_OBJECT_0);
        /* Deliberately skip application cleanup. */
        ExitProcess(86);
    }
    WCHAR exe[32768],args[80];
    DWORD len=GetModuleFileNameW(NULL,exe,32768);
    CHECK(len && len<32768);
    swprintf(args,80,L"windows_owner_exit.exe %lu",id);
    STARTUPINFOW si={0};
    si.cb=sizeof si;
    PROCESS_INFORMATION pi;
    CHECK(CreateProcessW(exe,args,NULL,NULL,FALSE,CREATE_NO_WINDOW,NULL,NULL,&si,&pi));
    CloseHandle(pi.hThread);
    HANDLE wait[]={ready,pi.hProcess};
    CHECK(WaitForMultipleObjects(2,wait,FALSE,10000)==WAIT_OBJECT_0);
    for (DWORD mask=1; mask<=all; mask+=2) {
        HANDLE h=reader(mask);
        DWORD error=h==INVALID_HANDLE_VALUE ? GetLastError() : 0;
        printf("owner alive share=%lu error=%lu\n",mask,error);
        if (!error) CloseHandle(h);
    }
    HANDLE old=reader(all);
    CHECK(old!=INVALID_HANDLE_VALUE && sample(old));
    HANDLE section=CreateFileMappingW(old,NULL,PAGE_READONLY,0,0,NULL);
    CHECK(section);
    const void *first=MapViewOfFile(section,FILE_MAP_READ,0,0,0);
    const void *cold=MapViewOfFile(section,FILE_MAP_READ,0,0,0);
    CHECK(first && cold && !memcmp(first,marker,sizeof marker));
    CHECK(SetEvent(stop));
    DWORD code;
    CHECK(WaitForSingleObject(pi.hProcess,10000)==WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(pi.hProcess,&code) && code==86);
    HANDLE fresh=reader(all);
    DWORD error=fresh==INVALID_HANDLE_VALUE ? GetLastError() : 0;
    const void *late=MapViewOfFile(section,FILE_MAP_READ,0,0,0);
    printf("owner gone reopen_error=%lu old=%d touched=%d untouched=%d late=%d\n",
           error,sample(old),!memcmp(first,marker,sizeof marker),
           !memcmp(cold,marker,sizeof marker),late && !memcmp(late,marker,sizeof marker));
    if (!error) CloseHandle(fresh);
    if (file_first) {
        CloseHandle(old);
        printf("views after file close marker=%d\n",!memcmp(first,marker,sizeof marker));
    }
    if (late) UnmapViewOfFile(late);
    UnmapViewOfFile(cold);
    UnmapViewOfFile(first);
    if (!file_first) CloseHandle(old);
    const void *alone=MapViewOfFile(section,FILE_MAP_READ,0,0,0);
    DWORD map_error=alone ? 0 : GetLastError();
    static const BYTE zeros[4096];
    printf("section alone error=%lu marker=%d zero=%d\n",map_error,
           alone && !memcmp(alone,marker,sizeof marker),alone && !memcmp(alone,zeros,sizeof zeros));
    if (alone) UnmapViewOfFile(alone);
    CloseHandle(section);
    CloseHandle(pi.hProcess);
    CloseHandle(ready);
    CloseHandle(stop);
    CHECK(GetFileAttributesW(path)==INVALID_FILE_ATTRIBUTES && GetLastError()==ERROR_FILE_NOT_FOUND);
}

int main(int argc,char **argv) {
    trial(argc,argv,FALSE);
    trial(argc,argv,TRUE);
    return 0;
}
