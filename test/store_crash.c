#define _WIN32_WINNT 0x0a00
#include "../src/win32/share.h"
#include <stdio.h>
bool test_link_stage(const WCHAR *path) {
    static unsigned links;
    const WCHAR *name=wcsrchr(path,L'\\');
    if (!name) return false;
    BOOL location=GetEnvironmentVariableW(L"LK_TEST_LOCATION",NULL,0)!=0;
    if (location ? wcscmp(name,L"\\target.lnk")!=0 : ++links!=1) return true;
    fputs("Link flushed\n",stderr);
    fflush(stderr);
    return getchar()=='Y';
}
bool __real_retain_markers(layout_watch *);
bool __wrap_retain_markers(layout_watch *watch) {
    fputs("Ciphertext flushed\n",stderr);
    fflush(stderr);
    if (getchar()!='\n' || getchar()!='Y') return false;
    return __real_retain_markers(watch);
}
/* Test-only collision between two CREATE_NEW calls. The parent test creates
 * the competing file so this wrapper never writes a path supplied by a user. */
bool __real_group_marker(WCHAR *,const byte *,HANDLE *);
bool __wrap_group_marker(WCHAR *dir,const byte *id,HANDLE *created) {
    static unsigned markers;
    if (created && ++markers==2) {
        const WCHAR *leaf=wcsrchr(dir,L'\\');
        if (!leaf) return false;
        if (!wcscmp(leaf,L"\\Demo")) fputs("Marker Demo\n",stderr);
        else if (!wcscmp(leaf,L"\\Nested")) fputs("Marker Nested\n",stderr);
        else return false;
        fflush(stderr);
        if (getchar()!='Y') return false;
    }
    return __real_group_marker(dir,id,created);
}
enum result __real_read_kdbx(slice,const slice *,vault_key *,query *);
enum result __wrap_read_kdbx(slice file,const slice *pw,vault_key *key,query *q) {
    enum result r=__real_read_kdbx(file,pw,key,q);
    if (r==OK && q->edit && q->edit->directory) {
        fputs("Candidate ready\n",stderr);
        fflush(stderr);
        if (getchar()!='Y') return IO_ERROR;
        if (getchar()!='\n') return IO_ERROR;
    }
    return r;
}
bool __real_publish_new(const WCHAR *,slice);
bool __wrap_publish_new(const WCHAR *path,slice data) {
    if (wcsstr(path,L"\\snapshots\\")) ExitProcess(86);
    return __real_publish_new(path,data);
}
