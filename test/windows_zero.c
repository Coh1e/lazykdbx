/* Synthetic revocation control. Never accepts a path or vault. */
#define _WIN32_WINNT 0x0a00
#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr,"line %d: %s error=%lu\n",__LINE__,#x,GetLastError()); exit(2); \
} } while (0)

static const DWORD share=FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE;
static BYTE marker[4096],zeros[4096];
static const BYTE next[4096]={0x46};

static char sample(const void *p) {
    if (!memcmp(p,marker,sizeof marker)) return 'M';
    if (!memcmp(p,zeros,sizeof zeros)) return 'Z';
    if (!memcmp(p,next,sizeof next)) return 'N';
    return '?';
}

static char read_handle(HANDLE h) {
    BYTE data[sizeof marker];
    DWORD n;
    LARGE_INTEGER start={0};
    CHECK(SetFilePointerEx(h,start,NULL,FILE_BEGIN));
    CHECK(ReadFile(h,data,sizeof data,&n,NULL) && n==sizeof data);
    return sample(data);
}

static void trial(int op,BOOL locked,BOOL touch) {
    WCHAR path[128];
    swprintf(path,128,L"build\\synthetic-zero-%lu-%d-%d-%d.tmp",
             GetCurrentProcessId(),op,locked,touch);
    DWORD n;
    HANDLE writer=CreateFileW(path,GENERIC_READ|GENERIC_WRITE|DELETE,share,NULL,CREATE_NEW,
                               FILE_ATTRIBUTE_TEMPORARY|(op==3?0:FILE_FLAG_DELETE_ON_CLOSE),NULL);
    CHECK(writer!=INVALID_HANDLE_VALUE);
    CHECK(WriteFile(writer,op>=2?zeros:marker,sizeof marker,&n,NULL) && n==sizeof marker);
    HANDLE writable=NULL;
    BYTE *owned=NULL;
    if (op>=2) {
        writable=CreateFileMappingW(writer,NULL,PAGE_READWRITE,0,0,NULL);
        CHECK(writable);
        owned=MapViewOfFile(writable,FILE_MAP_WRITE,0,0,0);
        CHECK(owned && sample(owned)=='Z' && VirtualLock(owned,sizeof marker));
        memcpy(owned,marker,sizeof marker);
        if (op==3) {
            BYTE *aligned=VirtualAlloc(NULL,sizeof marker,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
            CHECK(aligned);
            HANDLE direct=CreateFileW(path,GENERIC_READ,share,NULL,OPEN_EXISTING,FILE_FLAG_NO_BUFFERING,NULL);
            CHECK(direct!=INVALID_HANDLE_VALUE);
            CHECK(ReadFile(direct,aligned,sizeof marker,&n,NULL) && n==sizeof marker);
            printf("locked mapping before clear, unbuffered=%c\n",sample(aligned));
            CHECK(CloseHandle(direct) && VirtualFree(aligned,0,MEM_RELEASE));
        }
    }
    HANDLE old=CreateFileW(path,GENERIC_READ,share,NULL,OPEN_EXISTING,0,NULL);
    CHECK(old!=INVALID_HANDLE_VALUE && read_handle(old)=='M');
    HANDLE section=CreateFileMappingW(old,NULL,PAGE_READONLY,0,0,NULL);
    CHECK(section);
    const BYTE *view=MapViewOfFile(section,FILE_MAP_READ,0,0,0);
    CHECK(view && (!touch || sample(view)=='M'));
    OVERLAPPED range={0};
    if (locked) CHECK(LockFileEx(old,LOCKFILE_FAIL_IMMEDIATELY,0,sizeof marker,0,&range));
    FILE_ZERO_DATA_INFORMATION span={0};
    span.BeyondFinalZero.QuadPart=sizeof marker;
    CHECK(SetFilePointerEx(writer,span.FileOffset,NULL,FILE_BEGIN));
    BOOL ok=TRUE;
    if (owned) SecureZeroMemory(owned,sizeof marker);
    else if (op==1) ok=DeviceIoControl(writer,FSCTL_SET_ZERO_DATA,&span,sizeof span,NULL,0,&n,NULL);
    else ok=WriteFile(writer,zeros,sizeof zeros,&n,NULL);
    DWORD error=ok?0:GetLastError();
    if (owned) CHECK(VirtualUnlock(owned,sizeof marker));
    if (ok && op==0) CHECK(n==sizeof zeros);
    if (locked) CHECK(UnlockFileEx(old,0,sizeof marker,0,&range));
    HANDLE fresh=CreateFileW(path,GENERIC_READ,share,NULL,OPEN_EXISTING,0,NULL);
    CHECK(fresh!=INVALID_HANDLE_VALUE);
    const BYTE *late=MapViewOfFile(section,FILE_MAP_READ,0,0,0);
    CHECK(late);
    char a=read_handle(old),b=read_handle(fresh),c=sample(view),d=sample(late);
    printf("%s shared-lock=%d touched=%d error=%lu old=%c fresh=%c view=%c late=%c\n",
           owned?"mapped":op?"zero":"write",locked,touch,error,a,b,c,d);
    CHECK(a!='?' && b!='?' && c!='?' && d!='?');
    HANDLE replacement=INVALID_HANDLE_VALUE;
    if (op==2) {
        memcpy(owned,next,sizeof next);
        printf("same backing old=%c view=%c\n",read_handle(old),sample(view));
        SecureZeroMemory(owned,sizeof marker);
    }
    if (op==3) {
        CHECK(UnmapViewOfFile(owned) && CloseHandle(writable));
        owned=NULL;
        FILE_DISPOSITION_INFO_EX disposition={FILE_DISPOSITION_FLAG_DELETE|FILE_DISPOSITION_FLAG_POSIX_SEMANTICS};
        BOOL removed=SetFileInformationByHandle(writer,FileDispositionInfoEx,&disposition,sizeof disposition);
        if (!removed) printf("rotate remove error=%lu\n",GetLastError());
        CHECK(CloseHandle(writer));
        writer=INVALID_HANDLE_VALUE;
        if (removed) {
            replacement=CreateFileW(path,GENERIC_READ|GENERIC_WRITE,share,NULL,CREATE_NEW,
                                    FILE_ATTRIBUTE_TEMPORARY|FILE_FLAG_DELETE_ON_CLOSE,NULL);
            CHECK(replacement!=INVALID_HANDLE_VALUE);
            CHECK(WriteFile(replacement,next,sizeof next,&n,NULL) && n==sizeof next);
            HANDLE renewed=CreateFileW(path,GENERIC_READ,share,NULL,OPEN_EXISTING,0,NULL);
            CHECK(renewed!=INVALID_HANDLE_VALUE);
            const BYTE *rebound=MapViewOfFile(section,FILE_MAP_READ,0,0,0);
            CHECK(rebound);
            printf("rotated new=%c old=%c prior=%c view=%c rebound=%c\n",
                   read_handle(renewed),read_handle(old),read_handle(fresh),sample(view),sample(rebound));
            CHECK(UnmapViewOfFile(rebound) && CloseHandle(renewed));
        }
    }
    CHECK(UnmapViewOfFile(late) && UnmapViewOfFile(view));
    if (owned) CHECK(UnmapViewOfFile(owned) && CloseHandle(writable));
    CHECK(CloseHandle(section) && CloseHandle(old) && CloseHandle(fresh));
    if (writer!=INVALID_HANDLE_VALUE) CHECK(CloseHandle(writer));
    else if (replacement!=INVALID_HANDLE_VALUE) CHECK(CloseHandle(replacement));
    else CHECK(DeleteFileW(path));
    CHECK(GetFileAttributesW(path)==INVALID_FILE_ATTRIBUTES && GetLastError()==ERROR_FILE_NOT_FOUND);
}

int main(void) {
    HANDLE token;
    DWORD n;
    TOKEN_ELEVATION level;
    CHECK(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token));
    CHECK(GetTokenInformation(token,TokenElevation,&level,sizeof level,&n) && !level.TokenIsElevated);
    CHECK(CloseHandle(token));
    memset(marker,0x35,sizeof marker);
    for (int op=0;op<4;op++)
        for (int locked=0;locked<2;locked++)
            for (int touch=0;touch<2;touch++) trial(op,locked,touch);
    puts("PASS observation and cleanup only: M=public marker Z=zeros N=next marker");
    return 0;
}
