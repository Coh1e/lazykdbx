#define _WIN32_WINNT 0x0a00
#include "../src/win32/share.h"
#include <stdlib.h>
#include <stdio.h>
#define CHECK(x) do {if(!(x)) {fprintf(stderr,"output line %d\n",__LINE__);exit(2);}} while(0)
static volatile LONG stopped;
static DWORD calls,offset;
static WCHAR text[8192];
static byte raw[8192];
static bool revoke;
static HANDLE stalls[2],release[2],finished;
static volatile LONG writing,checking,cancelled;
static ULONGLONG expiry;
static void stall(unsigned i) {
    BYTE b;
    DWORD n;
    if (!ReadFile(stalls[i],&b,1,&n,NULL) && GetLastError()==ERROR_OPERATION_ABORTED)
        InterlockedIncrement(&cancelled);
}
static DWORD WINAPI fallback(void *arg) {
    (void)arg;
    if (WaitForSingleObject(finished,2500)==WAIT_TIMEOUT) {
        DWORD n;
        BYTE drain[4096];
        ReadFile(stalls[0],drain,sizeof drain,&n,NULL);
        WriteFile(release[1],"x",1,&n,NULL);
    }
    return 0;
}
bool can_release(const release_guard *g) {
    if (expiry) {
        if (g->reference && InterlockedCompareExchange(&writing,0,0) &&
            InterlockedCompareExchange(&checking,1,0)==0) stall(1);
        return GetTickCount64()<expiry;
    }
    return !InterlockedCompareExchange(&stopped,0,0);
}
static BOOL capture(HANDLE h,const void *p,DWORD n,DWORD *written,void *unused) {
    (void)unused;
    if (expiry) {
        InterlockedExchange(&writing,1);
        BOOL ok=WriteFile(release[0],p,n,written,NULL);
        if (!ok && GetLastError()==ERROR_OPERATION_ABORTED) InterlockedIncrement(&cancelled);
        return ok;
    }
    CHECK(n && n<=4096 && n+offset<=8192);
    if(h) {
        CHECK(p==text+offset);
        CHECK(!IS_HIGH_SURROGATE(text[offset+n-1]));
        CHECK(!IS_LOW_SURROGATE(text[offset]));
    } else CHECK(p==raw+offset);
    ++calls;
    *written=n;
    offset+=n;
    if(revoke) InterlockedExchange(&stopped,1);
    return TRUE;
}
#define WriteConsoleW capture
#define WriteFile capture
#include "../src/win32/output_writer.h"
#undef WriteFile
int main(void) {
    for (int console=0;console<=1;console++) {
        byte sample[8]={1,2,3,4,5,6,7,8};
        WCHAR wide[4]={1,2,3,4};
        output_writer probe={.bytes=sample,.text=console?wide:NULL,.length=console?4:8,
                             .state=OUTPUT_IN_USE};
        erase_idle_output(&probe);
        CHECK(probe.state==OUTPUT_IN_USE && sample[0] && wide[0]);
        probe.state=OUTPUT_IDLE;
        erase_idle_output(&probe);
        CHECK(probe.state==OUTPUT_ERASED);
        for (int i=0;i<8;i++) CHECK(!(console?(byte *)wide:sample)[i]);
    }
    text[4095]=0xd83d;
    text[4096]=0xde00;
    for(int console=0;console<=1;console++) {
        bool interrupted=false;
        release_guard guard={.interrupted_output=&interrupted};
        output_writer w={.out=console?(HANDLE)text:NULL,.bytes=raw,.text=console?text:NULL,
                         .length=8192,.guard=&guard};
        calls=offset=0;
        revoke=false;
        InterlockedExchange(&stopped,0);
        CHECK(guarded_output(w)==OK && !interrupted && offset==8192);
        CHECK(calls==(console?3u:2u));
        calls=offset=0;
        revoke=true;
        CHECK(guarded_output(w)==EXPIRED && interrupted);
        CHECK(calls==1 && offset==(console?4095u:4096u));
        interrupted=false;
        CHECK(guarded_output(w)==EXPIRED && !interrupted && calls==1);
    }
    puts("PASS stdout chunk guard, UTF-16 pair, revocation and pre-locked output");
    for (int i=0;i<2;i++) CHECK(CreatePipe(&stalls[i],&release[i],NULL,4096));
    DWORD filled;
    CHECK(WriteFile(release[0],raw,4096,&filled,NULL) && filled==4096);
    finished=CreateEventW(NULL,TRUE,FALSE,NULL);
    CHECK(finished);
    HANDLE safety=CreateThread(NULL,0,fallback,NULL,0,NULL);
    CHECK(safety);
    bool interrupted=false;
    release_guard guard={.reference=L"synthetic",.interrupted_output=&interrupted};
    output_writer w={.bytes=raw,.length=1,.guard=&guard};
    expiry=GetTickCount64()+400;
    CHECK(guarded_output(w)==EXPIRED && interrupted);
    ULONGLONG end=GetTickCount64();
    SetEvent(finished);
    CHECK(WaitForSingleObject(safety,3000)==WAIT_OBJECT_0);
    CHECK(end>=expiry && end-expiry<1000 && cancelled==2);
    CHECK(PeekNamedPipe(stalls[0],NULL,0,NULL,&filled,NULL) && filled==4096);
    for (int i=0;i<2;i++) {CloseHandle(stalls[i]);CloseHandle(release[i]);}
    CloseHandle(safety);
    CloseHandle(finished);
    printf("PASS cancelled stalled output and reference check %llu ms after expiry\n",end-expiry);
}
