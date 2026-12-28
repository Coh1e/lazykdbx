/* Can deleting and immediately restoring a dummy path revoke all readers?
 * Synthetic markers only. Both files must be freshly created by this probe. */
#define _WIN32_WINNT 0x0a00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#define CHECK(e) do { if (!(e)) { \
    fprintf(stderr,"line %d: %s (Win32 %lu)\n",__LINE__,#e,GetLastError()); exit(2); \
} } while (0)

static const DWORD share=FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE;
static BYTE read_one(HANDLE h) {
    BYTE value;
    DWORD n;
    LARGE_INTEGER zero={0};
    CHECK(SetFilePointerEx(h,zero,NULL,FILE_BEGIN));
    CHECK(ReadFile(h,&value,1,&n,NULL) && n==1);
    return value;
}

int main(void) {
    HANDLE token;
    TOKEN_ELEVATION elevation;
    DWORD n;
    CHECK(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token));
    CHECK(GetTokenInformation(token,TokenElevation,&elevation,sizeof elevation,&n));
    CHECK(!elevation.TokenIsElevated);
    CloseHandle(token);
    WCHAR path[128];
    swprintf(path,128,L"build\\synthetic-unlink-%lu.tmp",GetCurrentProcessId());
    HANDLE source=CreateFileW(path,GENERIC_READ|GENERIC_WRITE|DELETE,share,NULL,
                              CREATE_NEW,FILE_ATTRIBUTE_TEMPORARY,NULL);
    CHECK(source!=INVALID_HANDLE_VALUE);
    CHECK(WriteFile(source,"A",1,&n,NULL) && n==1);
    HANDLE held=CreateFileW(path,GENERIC_READ,share,NULL,OPEN_EXISTING,0,NULL);
    CHECK(held!=INVALID_HANDLE_VALUE);
    FILE_DISPOSITION_INFO_EX disp={FILE_DISPOSITION_FLAG_DELETE|FILE_DISPOSITION_FLAG_POSIX_SEMANTICS};
    if (!SetFileInformationByHandle(source,FileDispositionInfoEx,&disp,sizeof disp)) {
        DWORD error=GetLastError();
        CloseHandle(held);
        CloseHandle(source);
        CHECK(DeleteFileW(path));
        fprintf(stderr,"POSIX removal unsupported, Win32=%lu\n",error);
        return 2;
    }
    CHECK(CloseHandle(source));
    HANDLE dummy=CreateFileW(path,GENERIC_READ|GENERIC_WRITE|DELETE,share,NULL,CREATE_NEW,
                             FILE_FLAG_DELETE_ON_CLOSE,NULL);
    CHECK(dummy!=INVALID_HANDLE_VALUE);
    CHECK(WriteFile(dummy,"B",1,&n,NULL) && n==1);
    HANDLE fresh=CreateFileW(path,GENERIC_READ,share,NULL,OPEN_EXISTING,0,NULL);
    CHECK(fresh!=INVALID_HANDLE_VALUE && read_one(fresh)=='B');
    CHECK(read_one(held)=='A');
    puts("COUNTEREXAMPLE POSIX unlink: path returned B, original handle still returned A");
    HANDLE again=ReOpenFile(held,GENERIC_READ,share,0);
    if (again==INVALID_HANDLE_VALUE)
        printf("ReOpenFile on removed file denied, Win32=%lu\n",GetLastError());
    else {
        CHECK(read_one(again)=='A');
        puts("COUNTEREXAMPLE ReOpenFile: new handle to removed object returned A");
        CHECK(CloseHandle(again));
    }
    CHECK(CloseHandle(fresh) && CloseHandle(dummy) && CloseHandle(held));
    CHECK(GetFileAttributesW(path)==INVALID_FILE_ATTRIBUTES && GetLastError()==ERROR_FILE_NOT_FOUND);
    return 0;
}
