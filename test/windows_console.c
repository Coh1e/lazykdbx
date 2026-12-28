/* Real console API path, with a synthetic UTF-8 fixture from test/reader.ps1.
   No console transcript is printed or persisted, even on failure. */
#define _WIN32_WINNT 0x0a00
#include <windows.h>
#include <shellapi.h>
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
            const char *markers[]={"field mismatch","Authentication failed","I/O failed","Sharing",
                                   "ShellStarted","console check failed","Password:","broot selection","broot cancellation","fzf selection","fzf cancellation"};
            for (size_t i=0;i<sizeof markers/sizeof *markers;i++)
                if (strstr(transcript,markers[i])) fprintf(stderr,"observed %s\n",markers[i]);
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

static void picker(HPCON console,bool broot) {
    WCHAR shell[32768];
    DWORD n=GetEnvironmentVariableW(L"LK_TEST_SHELL",shell,32768);
    CHECK(n && n<32768);
    const char *id=getenv("LK_TEST_ID");
    CHECK(id && strlen(id)==32 && strspn(id,"0123456789abcdef")==32);
    wchar_t watch[]=L"lazykdbx.exe watch Store 30";
    HANDLE host=launch(console,L".\\lazykdbx.exe",watch);
    expect("Waiting");
    const char *other=getenv("LK_TEST_OTHER");
    CHECK(other && strlen(other)==32 && strspn(other,"0123456789abcdef")==32 && strcmp(id,other));
    for (int select=0;select<=2;select++) {
        wchar_t cmd[160];
        swprintf(cmd,160,L"pwsh.exe -NoLogo -NoProfile -File pick.ps1 %ls %d",
                 broot ? L"broot" : L"fzf",select);
        HANDLE child=launch(console,shell,cmd);
        expect("same-");
        Sleep(150);
        if (select) {
            type(select==1 ? id : other);
            Sleep(450);
            type(broot ? " pp\r" : "\r");
            expect("PickedRef");
            if (select==1) {
                expect("Password:");
                type("synthetic-\xe5\xaf\x86\r");
            }
            expect("VerifiedValue");
        } else {
            type(broot ? " q\r" : "\x1b");
            expect("CancelledRef");
        }
        DWORD code;
        CHECK(WaitForSingleObject(child,5000)==WAIT_OBJECT_0);
        CHECK(GetExitCodeProcess(child,&code) && !code);
        CloseHandle(child);
    }
    wchar_t lock[]=L"lazykdbx.exe lock Store";
    HANDLE client=launch(console,L".\\lazykdbx.exe",lock);
    CHECK(WaitForSingleObject(client,5000)==WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(host,5000)==WAIT_OBJECT_0);
    DWORD code;
    CHECK(GetExitCodeProcess(client,&code) && !code);
    CHECK(GetExitCodeProcess(host,&code) && !code);
    CloseHandle(host);
    CloseHandle(client);
}

static int shell_view(void) {
    WCHAR path[MAX_PATH];
    DWORD n=GetEnvironmentVariableW(L"LK_TEST_SHELL_LINK",path,MAX_PATH);
    CHECK(n && n<MAX_PATH);
    SHELLEXECUTEINFOW launch_info={0};
    launch_info.cbSize=sizeof launch_info;
    launch_info.fMask=SEE_MASK_NOCLOSEPROCESS|SEE_MASK_NO_CONSOLE|SEE_MASK_NOASYNC|SEE_MASK_FLAG_NO_UI;
    launch_info.lpFile=path;
    launch_info.nShow=SW_SHOWNORMAL;
    CHECK(ShellExecuteExW(&launch_info) && launch_info.hProcess);
    HANDLE host=launch_info.hProcess;
    DWORD pid=GetProcessId(host);
    CHECK(pid); puts("ShellStarted"); fflush(stdout);
    ULONGLONG until=GetTickCount64()+10000;
    HWND own=NULL;
    while (!own && GetTickCount64()<until && WaitForSingleObject(host,20)==WAIT_TIMEOUT) {
        HWND w=NULL;
        while ((w=FindWindowExW(NULL,w,L"LazyKdbxPeek",L"lazykdbx"))) {
            DWORD owner=0;
            GetWindowThreadProcessId(w,&owner);
            if (owner==pid && IsWindowVisible(w)) {own=w;break;}
        }
    }
    CHECK(own && PostMessageW(own,WM_CLOSE,0,0));
    until=GetTickCount64()+2000;
    while (IsWindow(own) && GetTickCount64()<until) Sleep(20);
    CHECK(!IsWindow(own) && WaitForSingleObject(host,100)==WAIT_TIMEOUT);
    DWORD mode;
    CHECK(GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE),&mode) && (mode&ENABLE_ECHO_INPUT));
    puts("ClosedViewerHostAlive");
    fflush(stdout);
    DWORD code;
    CHECK(WaitForSingleObject(host,6000)==WAIT_OBJECT_0 && GetExitCodeProcess(host,&code) && !code);
    CloseHandle(host);
    return 0;
}

static void layout_prompt(HPCON console,bool cancel) {
    WCHAR abort_cmd[]=L"lazykdbx.exe sync TwinTree console-cancel.kdbx --interactive";
    WCHAR save_cmd[]=L"lazykdbx.exe sync TwinTree console-save.kdbx --interactive";
    HANDLE child=launch(console,L".\\lazykdbx.exe",cancel?abort_cmd:save_cmd);
    expect("Password:");
    type("synthetic-only\r");
    for (int i=0;i<2;i++) {
        expect("Duplicate entry ");
        size_t start=consumed;
        expect("Keep path 1 or 2");
        AcquireSRWLockShared(&guard);
        const char *original=strstr(transcript+start,"\xe5\x90\x8c\xe5\x90\x8d\xe7\xbb\x84");
        const char *copy=strstr(transcript+start,"\xe6\x89\xb9\xe9\x87\x8f\xe9\x80\x89\xe6\x8b\xa9");
        CHECK(original && copy && !strstr(transcript,"synthetic-only"));
        ReleaseSRWLockShared(&guard);
        if (cancel && i==1) type("\r");
        else type(copy<original?"1\r":"2\r");
    }
    if (cancel) expect("Sync cancelled.");
    DWORD code;
    CHECK(WaitForSingleObject(child,6000)==WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(child,&code) && code==(cancel?8u:0u));
    CloseHandle(child);
    WCHAR mode[]=L"windows_console.exe --check-mode";
    child=launch(console,L".\\windows_console.exe",mode);
    CHECK(WaitForSingleObject(child,3000)==WAIT_OBJECT_0 && GetExitCodeProcess(child,&code) && !code);
    CloseHandle(child);
}

int main(int argc,char **argv) {
    if (argc==2 && !strcmp(argv[1],"--shell-view")) return shell_view();
    if (argc==2 && !strcmp(argv[1],"--check-mode")) {
        DWORD mode;
        return GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE),&mode) &&
               (mode&ENABLE_ECHO_INPUT) ? 0 : 3;
    }
    HANDLE input,output;
    CHECK(CreatePipe(&input,&send_to_console,NULL,0));
    CHECK(CreatePipe(&from_console,&output,NULL,0));
    HPCON console;
    CHECK(CreatePseudoConsole((COORD){120,40},input,output,0,&console)==S_OK);
    CloseHandle(input);
    CloseHandle(output);
    HANDLE receiver=CreateThread(NULL,0,receive,NULL,0,NULL);
    CHECK(receiver);

    if (argc==2 && !strcmp(argv[1],"--tui")) {
        wchar_t cmd[]=L"lazykdbx.exe init tui.kdbx";
        HANDLE child=launch(console,L".\\lazykdbx.exe",cmd);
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
    if (argc==2 && !strcmp(argv[1],"--layout")) {
        layout_prompt(console,true);
        CHECK(GetFileAttributesW(L"console-cancel.kdbx")==INVALID_FILE_ATTRIBUTES &&
              GetLastError()==ERROR_FILE_NOT_FOUND);
        layout_prompt(console,false);
        ClosePseudoConsole(console);
        CloseHandle(send_to_console);
        CHECK(WaitForSingleObject(receiver,5000)==WAIT_OBJECT_0);
        CloseHandle(receiver);
        CloseHandle(from_console);
        CHECK(!strstr(transcript,"synthetic-only") && !strstr(transcript,"field after edit"));
        SecureZeroMemory(transcript,sizeof transcript);
        puts("PASS ConPTY Chinese paths, two choices, Enter cancels second, hidden password and echo restored");
        return 0;
    }

    if (argc==2 && (!strcmp(argv[1],"--auto") || !strcmp(argv[1],"--auto-expire"))) {
        bool expire=!strcmp(argv[1],"--auto-expire");
        WCHAR run[]=L"windows_console.exe --shell-view";
        HANDLE child=launch(console,L".\\windows_console.exe",run);
        expect(expire?"Sharing for 4 s.":"Sharing for 900 s.");
        expect("Password:");
        type("synthetic-\xe5\xaf\x86\r");
        expect("Sharing");
        ULONGLONG started=GetTickCount64();
        expect("ClosedViewerHostAlive");
        WCHAR list[]=L"lazykdbx.exe list sample.kdbx";
        HANDLE reader=launch(console,L".\\lazykdbx.exe",list);
        DWORD code;
        CHECK(WaitForSingleObject(reader,3000)==WAIT_OBJECT_0 && GetExitCodeProcess(reader,&code) && !code);
        CloseHandle(reader);
        if (!expire) {
            WCHAR lock[]=L"lazykdbx.exe lock sample.kdbx";
            HANDLE stop=launch(console,L".\\lazykdbx.exe",lock);
            CHECK(WaitForSingleObject(stop,5000)==WAIT_OBJECT_0 && GetExitCodeProcess(stop,&code) && !code);
            CloseHandle(stop);
        }
        expect("Locked");
        ULONGLONG elapsed=GetTickCount64()-started;
        if (expire) CHECK(elapsed>=3700 && elapsed<=5000);
        CHECK(WaitForSingleObject(child,5000)==WAIT_OBJECT_0 && GetExitCodeProcess(child,&code) && !code);
        CloseHandle(child);
        ClosePseudoConsole(console);
        CloseHandle(send_to_console);
        CHECK(WaitForSingleObject(receiver,5000)==WAIT_OBJECT_0);
        CloseHandle(receiver);
        CloseHandle(from_console);
        CHECK(!strstr(transcript,"synthetic-") && !strstr(transcript,"current-"));
        SecureZeroMemory(transcript,sizeof transcript);
        printf("PASS Shell automatic shortcut, hidden ConPTY input, restored echo, viewer close and %s (%llu ms)\n",
               expire?"expiry":"lock",elapsed);
        return 0;
    }

    if (argc==2 && (!strcmp(argv[1],"--swap-ref") || !strcmp(argv[1],"--move-ref") ||
                    !strcmp(argv[1],"--history-ref") || !strcmp(argv[1],"--same-ref"))) {
        bool history=!strcmp(argv[1],"--history-ref"),same=!strcmp(argv[1],"--same-ref");
        WCHAR current[]=L"lazykdbx.exe open sample.kdbx selected.lkref Password";
        WCHAR previous[]=L"lazykdbx.exe open sample.kdbx selected.lkref Password 1";
        HANDLE client=launch(console,L".\\lazykdbx.exe",history?previous:current);
        expect("Password:");
        CHECK(WaitForSingleObject(client,0)==WAIT_TIMEOUT);
        CHECK(MoveFileW(L"selected.lkref",L"prior.lkref"));
        if (strcmp(argv[1],"--move-ref"))
            CHECK(CopyFileW(same?L"prior.lkref":L"alternate.lkref",L"selected.lkref",TRUE));
        type("synthetic-\xe5\xaf\x86\r");
        expect(same?"current-":"Vault changed");
        CHECK(WaitForSingleObject(client,6000)==WAIT_OBJECT_0);
        DWORD code;
        CHECK(GetExitCodeProcess(client,&code) && code==(same?0u:8u));
        CloseHandle(client);
        ClosePseudoConsole(console);
        CloseHandle(send_to_console);
        CHECK(WaitForSingleObject(receiver,5000)==WAIT_OBJECT_0);
        CloseHandle(receiver);
        CloseHandle(from_console);
        CHECK(!strstr(transcript,"synthetic-") && !strstr(transcript,"previous"));
        if (!same) CHECK(!strstr(transcript,"current-"));
        SecureZeroMemory(transcript,sizeof transcript);
        printf("PASS standalone ConPTY %s after prompt\n",argv[1]);
        return 0;
    }

    if (argc==2 && (!strcmp(argv[1],"--fzf") || !strcmp(argv[1],"--broot"))) {
        picker(console,!strcmp(argv[1],"--broot"));
        ClosePseudoConsole(console);
        CloseHandle(send_to_console);
        CHECK(WaitForSingleObject(receiver,5000)==WAIT_OBJECT_0);
        CloseHandle(receiver);
        CloseHandle(from_console);
        const char *prompt=strstr(transcript,"Password:");
        // Exiting a selector's alternate screen can repaint earlier prompts.
        // The second read must finish without any second password input.
        const char *picked=strstr(transcript,"PickedRef");
        CHECK(prompt && picked && prompt>picked);
        CHECK(!strstr(transcript,"synthetic-") && !strstr(transcript,"current-"));
        SecureZeroMemory(transcript,sizeof transcript);
        printf("PASS ConPTY %s cancel, select both duplicates, one password input, validated UTF-8 fields\n",argv[1]);
        return 0;
    }
    wchar_t command[]=L"lazykdbx.exe session sample.kdbx 30";
    HANDLE app=launch(console,L".\\lazykdbx.exe",command);
    expect("Ready:");
    type("list\r");
    expect("Password:");
    type("synthetic-\xe5\xaf\x86\r");
    expect("same-\xe5\x90\x8d");
    expect("OK 84");
    type("status\r");
    expect("Unlocked");
    type("lock\r");
    expect("Locked");
    type("list\r");
    expect("Password:");
    type("invalid-private-marker\r");
    expect("Authentication failed");
    type("status\r");
    expect("Locked");
    type("list\r");
    expect("Password:");
    type("\x03");
    CHECK(WaitForSingleObject(app,5000)==WAIT_OBJECT_0);
    DWORD code;
    CHECK(GetExitCodeProcess(app,&code) && code==0xc000013a);
    CloseHandle(app);
    wchar_t check[]=L"windows_console.exe --check-mode";
    HANDLE probe=launch(console,L".\\windows_console.exe",check);
    CHECK(WaitForSingleObject(probe,5000)==WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(probe,&code) && code==0);
    CloseHandle(probe);
    wchar_t share[]=L"lazykdbx.exe share sample.kdbx";
    HANDLE host=launch(console,L".\\lazykdbx.exe",share);
    expect("Password:");
    wchar_t lock[]=L"lazykdbx.exe lock sample.kdbx";
    HANDLE client=launch(console,L".\\lazykdbx.exe",lock);
    CHECK(WaitForSingleObject(client,5000)==WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(client,&code) && code==0);
    CloseHandle(client);
    CHECK(WaitForSingleObject(host,5000)==WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(host,&code) && code==0);
    CloseHandle(host);
    wchar_t check2[]=L"windows_console.exe --check-mode";
    probe=launch(console,L".\\windows_console.exe",check2);
    CHECK(WaitForSingleObject(probe,5000)==WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(probe,&code) && code==0);
    CloseHandle(probe);
    puts("PASS ConPTY: external lock cancels hidden password input and restores echo");
    wchar_t watch[]=L"lazykdbx.exe watch sample.kdbx 3";
    host=launch(console,L".\\lazykdbx.exe",watch);
    expect("Waiting");
    wchar_t list[]=L"lazykdbx.exe list sample.kdbx";
    client=launch(console,L".\\lazykdbx.exe",list);
    expect("Password:");
    type("synthetic-\xe5\xaf\x86\r");
    CHECK(WaitForSingleObject(client,5000)==WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(client,&code) && code==0);
    CloseHandle(client);
    expect("Waiting");
    wchar_t list2[]=L"lazykdbx.exe list sample.kdbx";
    client=launch(console,L".\\lazykdbx.exe",list2);
    expect("Password:");
    CHECK(TerminateProcess(client,91));
    CHECK(WaitForSingleObject(client,5000)==WAIT_OBJECT_0);
    CloseHandle(client);
    CHECK(WaitForSingleObject(host,5000)==WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(host,&code) && code==6);
    CloseHandle(host);
    wchar_t check3[]=L"windows_console.exe --check-mode";
    probe=launch(console,L".\\windows_console.exe",check3);
    CHECK(WaitForSingleObject(probe,5000)==WAIT_OBJECT_0);
    CHECK(GetExitCodeProcess(probe,&code) && code==0);
    CloseHandle(probe);
    puts("PASS ConPTY: watch prompts on first read, re-prompts after expiry, abandoned client restores echo");
    ClosePseudoConsole(console);
    CloseHandle(send_to_console);
    CHECK(WaitForSingleObject(receiver,5000)==WAIT_OBJECT_0);
    CloseHandle(receiver);
    CloseHandle(from_console);
    CHECK(!strstr(transcript,"synthetic-") && !strstr(transcript,"invalid-private-marker"));
    CHECK(strstr(transcript,"status") && strstr(transcript,"lock"));
    SecureZeroMemory(transcript,sizeof transcript);
    puts("PASS ConPTY: UTF-8 list, hidden correct and wrong passwords, echo restored after Ctrl+C, lock and re-prompt");
    return 0;
}
