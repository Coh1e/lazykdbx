/* Test whether an oplock can distinguish opening a path from actually
 * reading it, or interpose on later reads. No real vault or user path. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdlib.h>

#define CHECK(e) do { if (!(e)) { \
    fprintf(stderr, "line %d: %s error=%lu\n", __LINE__, #e, GetLastError()); exit(2); \
} } while (0)

static const DWORD share=FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE;
static const char marker[]="public marker";
struct open_request {
    WCHAR path[128];
    HANDLE file;
};

static DWORD WINAPI open_only(void *arg) {
    struct open_request *request=arg;
    request->file=CreateFileW(request->path,GENERIC_READ,share,NULL,OPEN_EXISTING,0,NULL);
    return 0;
}

static void arm(HANDLE owner, OVERLAPPED *ov, DWORD control) {
    DWORD n;
    ZeroMemory(ov,sizeof *ov);
    ov->hEvent=CreateEventW(NULL,TRUE,FALSE,NULL);
    CHECK(ov->hEvent);
    CHECK(!DeviceIoControl(owner,control,NULL,0,NULL,0,&n,ov));
    CHECK(GetLastError()==ERROR_IO_PENDING);
}

int main(void) {
    HANDLE token;
    TOKEN_ELEVATION elevation;
    DWORD n;
    CHECK(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token));
    CHECK(GetTokenInformation(token,TokenElevation,&elevation,sizeof elevation,&n));
    CHECK(!elevation.TokenIsElevated);
    CloseHandle(token);
    struct open_request req={0};
    swprintf(req.path,128,L"build\\synthetic-oplock-%lu.tmp",GetCurrentProcessId());
    HANDLE owner=CreateFileW(req.path,GENERIC_READ|GENERIC_WRITE|DELETE,share,NULL,
        CREATE_NEW,FILE_FLAG_OVERLAPPED|FILE_FLAG_DELETE_ON_CLOSE,NULL);
    CHECK(owner!=INVALID_HANDLE_VALUE);
    OVERLAPPED write={0};
    CHECK(WriteFile(owner,marker,sizeof marker,&n,&write) || GetLastError()==ERROR_IO_PENDING);
    CHECK(GetOverlappedResult(owner,&write,&n,TRUE) && n==sizeof marker);
    OVERLAPPED ov;
    arm(owner,&ov,FSCTL_REQUEST_OPLOCK_LEVEL_1);
    HANDLE thread=CreateThread(NULL,0,open_only,&req,0,NULL);
    CHECK(thread);
    CHECK(WaitForSingleObject(ov.hEvent,5000)==WAIT_OBJECT_0);
    CHECK(GetOverlappedResult(owner,&ov,&n,FALSE));
    CHECK(WaitForSingleObject(thread,50)==WAIT_TIMEOUT);
    puts("COUNTEREXAMPLE level 1: break before open completed, no ReadFile requested");
    CHECK(CloseHandle(ov.hEvent));
    // Acknowledge by downgrading to a shared Level 2 lock.
    arm(owner,&ov,FSCTL_OPLOCK_BREAK_ACKNOWLEDGE);
    CHECK(WaitForSingleObject(thread,5000)==WAIT_OBJECT_0);
    CHECK(req.file!=INVALID_HANDLE_VALUE);
    CHECK(CloseHandle(thread));
    char buf[sizeof marker];
    CHECK(ReadFile(req.file,buf,1,&n,NULL) && n==1);
    CHECK(WaitForSingleObject(ov.hEvent,100)==WAIT_TIMEOUT);
    CHECK(ReadFile(req.file,buf+1,sizeof buf-1,&n,NULL) && n==sizeof buf-1);
    CHECK(!memcmp(marker,buf,sizeof buf));
    CHECK(WaitForSingleObject(ov.hEvent,100)==WAIT_TIMEOUT);
    puts("COUNTEREXAMPLE level 2: two reads on the held handle caused no break");
    CHECK(CancelIoEx(owner,&ov));
    CHECK(!GetOverlappedResult(owner,&ov,&n,TRUE) && GetLastError()==ERROR_OPERATION_ABORTED);
    CHECK(CloseHandle(ov.hEvent));
    CHECK(CloseHandle(req.file));
    CHECK(CloseHandle(owner));
    CHECK(GetFileAttributesW(req.path)==INVALID_FILE_ATTRIBUTES && GetLastError()==ERROR_FILE_NOT_FOUND);
    return 0;
}
