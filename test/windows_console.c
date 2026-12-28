/* Exercise the TUI in a real Windows pseudoconsole using a new synthetic vault.
   No console transcript is printed or persisted, even on failure. */
#define _WIN32_WINNT 0x0a00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>

#define CHECK(e) do { if (!(e)) { \
    fprintf(stderr,"console check failed at line %d (error=%lu)\n", __LINE__, GetLastError()); \
    exit(2); \
} } while (0)

static HANDLE send_to_console;
static HANDLE from_console;
static char transcript[1048576];
static SRWLOCK guard=SRWLOCK_INIT;
static size_t written;
static size_t consumed;

static DWORD WINAPI receive(void *context) {
    (void)context;
    char chunk[1024];
    DWORD n;
    while (ReadFile(from_console,chunk,sizeof chunk,&n,NULL) && n) {
        AcquireSRWLockExclusive(&guard);
        CHECK(written+n<sizeof transcript);
        memcpy(transcript+written,chunk,n);
        written+=n;
        ReleaseSRWLockExclusive(&guard);
    }
    return 0;
}

static void type(const char *input) {
    DWORD n;
    CHECK(WriteFile(send_to_console,input,(DWORD)strlen(input),&n,NULL) && n==strlen(input));
}

static void expect(const char *text) {
    ULONGLONG start=GetTickCount64();
    for (;;) {
        AcquireSRWLockShared(&guard);
        const char *match=strstr(transcript+consumed,text);
        if (match) consumed=(size_t)(match-transcript)+strlen(text);
        ReleaseSRWLockShared(&guard);
        if (match) return;
        if (GetTickCount64()-start>6000) {
            fprintf(stderr,"timeout awaiting %s, bytes received=%zu\n",text,written);
            exit(2);
        }
        Sleep(10);
    }
}

static HANDLE launch(HPCON console, const wchar_t *exe, wchar_t *command) {
    SIZE_T bytes=0;
    InitializeProcThreadAttributeList(NULL,1,0,&bytes);
    STARTUPINFOEXW info={0};
    info.StartupInfo.cb=sizeof info;
    info.lpAttributeList=malloc(bytes);
    CHECK(info.lpAttributeList && InitializeProcThreadAttributeList(info.lpAttributeList,1,0,&bytes));
    CHECK(UpdateProcThreadAttribute(info.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                                    console,sizeof console,NULL,NULL));
    PROCESS_INFORMATION child={0};

    // CI hosts may redirect all three handles. Let the child bind to ConPTY.
    HANDLE in=GetStdHandle(STD_INPUT_HANDLE), out=GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE err=GetStdHandle(STD_ERROR_HANDLE);
    CHECK(SetStdHandle(STD_INPUT_HANDLE,NULL) && SetStdHandle(STD_OUTPUT_HANDLE,NULL));
    CHECK(SetStdHandle(STD_ERROR_HANDLE,NULL));
    BOOL started=CreateProcessW(exe,command,NULL,NULL,FALSE,EXTENDED_STARTUPINFO_PRESENT,
                                NULL,NULL,&info.StartupInfo,&child);
    SetStdHandle(STD_ERROR_HANDLE,err);
    SetStdHandle(STD_OUTPUT_HANDLE,out);
    SetStdHandle(STD_INPUT_HANDLE,in);
    CHECK(started);
    DeleteProcThreadAttributeList(info.lpAttributeList);
    free(info.lpAttributeList);
    CloseHandle(child.hThread);

    return child.hProcess;
}

int wmain(int argc,wchar_t **argv) {
    CHECK(argc==2);
    wchar_t folder[64];
    swprintf(folder,64,L"console-%lu-%llu",GetCurrentProcessId(),GetTickCount64());
    CHECK(CreateDirectoryW(folder,NULL) && SetCurrentDirectoryW(folder));
    HANDLE input,output;
    CHECK(CreatePipe(&input,&send_to_console,NULL,0));
    CHECK(CreatePipe(&from_console,&output,NULL,0));
    HPCON console;
    CHECK(CreatePseudoConsole((COORD){120,40},input,output,0,&console)==S_OK);
    CloseHandle(input);
    CloseHandle(output);
    HANDLE receiver=CreateThread(NULL,0,receive,NULL,0,NULL);
    CHECK(receiver);

    wchar_t cmd[]=L"lazykdbx.exe init tui.kdbx";
    HANDLE child=launch(console,argv[1],cmd);
    expect("New master password");
    type("synthetic-tui\r");expect("Repeat new password");
    type("synthetic-tui\r");expect("Unlocked");
    type("a");expect("Entry title");type("TuiCase\r");expect("Changed in memory");
    type("?");expect("Keyboard shortcuts");type("?");expect("Directory");
    type("rSecondTitle\r");expect("Changed in memory");
    type("H");expect("Esc Close");
    type("R");expect("Confirm restore");
    type("\r");expect("Restored in memory");
    type("H");expect("Restore #1");
    type("q");expect("Directory");
    type("2");expect("Entry");
    type("?\r");expect("Edit entry");
    type("\tops\tFake42\r");expect("Changed in memory");
    type("L");expect("Master password");
    type("incorrect\r");expect("Authentication failed");
    type("synthetic-tui\r");expect("Unlocked");
    type("\x13");expect("Saved and verified");
    type("q");
    CHECK(WaitForSingleObject(child,6000)==WAIT_OBJECT_0);
    DWORD code;
    CHECK(GetExitCodeProcess(child,&code)&&!code);
    CloseHandle(child);ClosePseudoConsole(console);
    CloseHandle(send_to_console);
    CHECK(WaitForSingleObject(receiver,5000)==WAIT_OBJECT_0);
    CHECK(!strstr(transcript,"synthetic-tui")&&!strstr(transcript,"Fake42"));
    CloseHandle(receiver);CloseHandle(from_console);
    puts("TUI ConPTY passed");return 0;
}
