/* Deny new reads of a private synthetic object. No existing ACL is edited. */
#define _WIN32_WINNT 0x0a00
#include <windows.h>
#include <stdio.h>
#include <sddl.h>
#include <aclapi.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"line %d, Win32=%lu\n",__LINE__,GetLastError()); return 2; } } while(0)

int main(void) {
    WCHAR path[128];
    swprintf(path,128,L"build\\synthetic-acl-%lu.tmp",GetCurrentProcessId());
    DWORD n,share=FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE;
    HANDLE token;
    TOKEN_ELEVATION elevation;
    CHECK(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token));
    CHECK(GetTokenInformation(token,TokenElevation,&elevation,sizeof elevation,&n));
    CloseHandle(token);
    CHECK(!elevation.TokenIsElevated);
    HANDLE owner=CreateFileW(path,GENERIC_WRITE|WRITE_DAC|DELETE,share,NULL,
                             CREATE_NEW,FILE_FLAG_DELETE_ON_CLOSE,NULL);
    CHECK(owner!=INVALID_HANDLE_VALUE);
    CHECK(WriteFile(owner,"A",1,&n,NULL) && n==1);
    HANDLE held=CreateFileW(path,GENERIC_READ,share,NULL,OPEN_EXISTING,0,NULL);
    CHECK(held!=INVALID_HANDLE_VALUE);
    PSECURITY_DESCRIPTOR sd=NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
          L"D:P(D;;GR;;;WD)",SDDL_REVISION_1,&sd,NULL));
    PACL acl;
    BOOL present,def;
    CHECK(GetSecurityDescriptorDacl(sd,&present,&acl,&def) && present && acl);
    CHECK(SetSecurityInfo(owner,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION|
          PROTECTED_DACL_SECURITY_INFORMATION,NULL,NULL,acl,NULL)==ERROR_SUCCESS);
    LocalFree(sd);
    HANDLE fresh=CreateFileW(path,GENERIC_READ,share,NULL,OPEN_EXISTING,0,NULL);
    DWORD err=GetLastError();
    if (fresh==INVALID_HANDLE_VALUE) {
        CHECK(err==ERROR_ACCESS_DENIED);
        puts("ACL denied fresh open");
    } else {
        puts("ACL did not prevent fresh open in this environment");
        CHECK(CloseHandle(fresh));
    }
    char c;
    CHECK(ReadFile(held,&c,1,&n,NULL) && n==1 && c=='A');
    puts("COUNTEREXAMPLE after ACL change, held handle first read succeeded");
    CHECK(CloseHandle(held) && CloseHandle(owner));
    CHECK(GetFileAttributesW(path)==INVALID_FILE_ATTRIBUTES && GetLastError()==ERROR_FILE_NOT_FOUND);
    return 0;
}
