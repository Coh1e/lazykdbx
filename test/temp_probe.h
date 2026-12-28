/* Test-only. Watch the fresh private TEMP subtree, including transient creates.
 * The only deliberate write is a public control after the COM client exits. */
typedef struct {
    WCHAR dir[MAX_PATH];
    HANDLE handle;
    OVERLAPPED request;
    DWORD changes[4096];
} temp_probe;

static void arm_temp(temp_probe *p) {
    CHECK(ResetEvent(p->request.hEvent));
    CHECK(ReadDirectoryChangesW(p->handle,p->changes,sizeof p->changes,TRUE,
        FILE_NOTIFY_CHANGE_FILE_NAME|FILE_NOTIFY_CHANGE_DIR_NAME|FILE_NOTIFY_CHANGE_SIZE|
        FILE_NOTIFY_CHANGE_LAST_WRITE,NULL,&p->request,NULL));
}
static void start_temp(temp_probe *p) {
    WCHAR leaf[64];
    CHECK(swprintf(leaf,64,L"temp-watch-%lu-%llu",GetCurrentProcessId(),GetTickCount64())>0);
    DWORD n=GetFullPathNameW(leaf,MAX_PATH,p->dir,NULL);
    CHECK(n && n<MAX_PATH-32 && CreateDirectoryW(p->dir,NULL));
    p->handle=CreateFileW(p->dir,FILE_LIST_DIRECTORY,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
        NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OVERLAPPED,NULL);
    CHECK(p->handle!=INVALID_HANDLE_VALUE);
    p->request.hEvent=CreateEventW(NULL,TRUE,FALSE,NULL);
    CHECK(p->request.hEvent);
    arm_temp(p);
    CHECK(SetEnvironmentVariableW(L"TEMP",p->dir) && SetEnvironmentVariableW(L"TMP",p->dir));
}
static void verify_temp_path(void) {
    WCHAR expected[MAX_PATH],actual[MAX_PATH];
    DWORD len=GetEnvironmentVariableW(L"TMP",expected,MAX_PATH);
    CHECK(len && len<MAX_PATH-1 && GetTempPathW(MAX_PATH,actual)==len+1);
    wcscat(expected,L"\\");
    CHECK(!_wcsicmp(actual,expected));
}
static void finish_temp(temp_probe *p) {
    CHECK(WaitForSingleObject(p->request.hEvent,100)==WAIT_TIMEOUT);
    WCHAR file[MAX_PATH];
    CHECK(swprintf(file,MAX_PATH,L"%ls\\public.control",p->dir)>0);
    HANDLE control=CreateFileW(file,GENERIC_WRITE,0,NULL,CREATE_NEW,FILE_FLAG_DELETE_ON_CLOSE,NULL);
    CHECK(control!=INVALID_HANDLE_VALUE);
    DWORD n=0;
    CHECK(WriteFile(control,"control",7,&n,NULL) && n==7);
    CloseHandle(control);
    CHECK(WaitForSingleObject(p->request.hEvent,3000)==WAIT_OBJECT_0);
    CHECK(GetOverlappedResult(p->handle,&p->request,&n,FALSE) && n>=sizeof(FILE_NOTIFY_INFORMATION));
    FILE_NOTIFY_INFORMATION *first=(FILE_NOTIFY_INFORMATION *)p->changes;
    CHECK(first->Action==FILE_ACTION_ADDED &&
          first->FileNameLength==sizeof(L"public.control")-sizeof(WCHAR) &&
          !memcmp(first->FileName,L"public.control",first->FileNameLength));
    CloseHandle(p->handle);
    CloseHandle(p->request.hEvent);
    CHECK(RemoveDirectoryW(p->dir));
    puts("PASS no private TEMP changes, transient public control detected");
}
