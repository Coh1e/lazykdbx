/* Windows Cloud Files experiment. Only synthetic bytes in a fresh local root.
 * A policy failure is a result, not permission to retry with admin rights. */
#define NTDDI_VERSION 0x0A00000C
#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <stddef.h>
#include <string.h>
#ifdef __MINGW32__
typedef struct _CORRELATION_VECTOR CORRELATION_VECTOR, *PCORRELATION_VECTOR;
#endif
#include <cfapi.h>
#include "../src/read_gate.h"

#define FUNCTIONS(X) X(CfRegisterSyncRoot) X(CfUnregisterSyncRoot) X(CfConnectSyncRoot) \
    X(CfDisconnectSyncRoot) X(CfCreatePlaceholders) X(CfExecute) \
    X(CfGetPlaceholderInfo) X(CfDehydratePlaceholder) X(CfOpenFileWithOplock) \
    X(CfUpdatePlaceholder) X(CfCloseHandle)
#define DECLARE(name) static __typeof__(&name) p##name;
FUNCTIONS(DECLARE)

static unsigned char marker[4096];
static DWORD field_size=sizeof marker;
static bool exclusive_update;
static bool offline;
static volatile LONG calls, locked;
static struct read_gate gate;
static HANDLE arrived, approve;
static volatile LONG own_calls, armed;
static SRWLOCK guard = SRWLOCK_INIT;

static void CALLBACK fetch(const CF_CALLBACK_INFO *info, const CF_CALLBACK_PARAMETERS *args) {
    CF_OPERATION_INFO op = {0};
    CF_OPERATION_PARAMETERS params = {0};
    op.StructSize = sizeof op;
    op.Type = CF_OPERATION_TYPE_TRANSFER_DATA;
    op.ConnectionKey = info->ConnectionKey;
    op.TransferKey = info->TransferKey;
    op.RequestKey = info->RequestKey;
    params.ParamSize = offsetof(CF_OPERATION_PARAMETERS, TransferData) + sizeof params.TransferData;
    params.TransferData.Offset = args->FetchData.RequiredFileOffset;
    params.TransferData.Length = args->FetchData.RequiredLength;
    AcquireSRWLockExclusive(&guard);
    InterlockedIncrement(&calls);
    bool allow = !locked && gate_active(&gate, GetTickCount64()) &&
        params.TransferData.Offset.QuadPart == 0 &&
        params.TransferData.Length.QuadPart == field_size;
    ReleaseSRWLockExclusive(&guard);
    if (field_size!=sizeof marker) {
        bool own=info->ProcessInfo && info->ProcessInfo->ProcessId==GetCurrentProcessId();
        printf("small request origin=%s flags=%lu armed=%ld\n",
               !info->ProcessInfo ? "unknown" : own ? "self" : "other",
               (DWORD)args->FetchData.Flags,InterlockedCompareExchange(&armed,0,0));
        allow=allow && own;
    }
    if (arrived) {
        printf("fetch armed=%ld flags=%lu own=%d\n", armed, (DWORD)args->FetchData.Flags,
               info->ProcessInfo && info->ProcessInfo->ProcessId == GetCurrentProcessId());
        // Model a prompt for the first read by the probe process only.
        // Refuse all other callbacks, including concurrent readers.
        allow = false;
        if (InterlockedCompareExchange(&armed, 0, 0) && info->ProcessInfo && info->ProcessInfo->ProcessId == GetCurrentProcessId() &&
            InterlockedIncrement(&own_calls) == 1) {
            SetEvent(arrived);
            allow = WaitForSingleObject(approve, 5000) == WAIT_OBJECT_0 &&
                params.TransferData.Offset.QuadPart == 0 &&
                params.TransferData.Length.QuadPart == sizeof marker;
        }
    }
    if (allow) params.TransferData.Buffer = marker;
    else params.TransferData.CompletionStatus = (NTSTATUS)0xC000CF18L;
    HRESULT hr = pCfExecute(&op, &params);
    printf("callback allow=%d offset=%lld length=%lld hr=%08lx\n", allow,
        params.TransferData.Offset.QuadPart, params.TransferData.Length.QuadPart, (DWORD)hr);
}

static bool direct_io;
static HANDLE open_read(LPCWSTR path) {
    return CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                       NULL, OPEN_EXISTING, direct_io ? FILE_FLAG_NO_BUFFERING : FILE_ATTRIBUTE_NORMAL, NULL);
}

static bool sample_range(HANDLE file, const char *label,DWORD offset,DWORD length) {
    if (offset>=field_size || !length || length>field_size-offset) return false;
    unsigned char *data = VirtualAlloc(NULL, sizeof marker, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!data) return false;
    DWORD count = 0;
    LARGE_INTEGER position = {.QuadPart=offset};
    LONG initial = InterlockedCompareExchange(&calls, 0, 0);
    BOOL ok = SetFilePointerEx(file, position, NULL, FILE_BEGIN) &&
              ReadFile(file, data, length, &count, NULL);
    DWORD error = ok ? 0 : GetLastError();
    printf("%s ok=%d bytes=%lu error=%lu callbacks=%ld\n", label, ok, count, error,
           InterlockedCompareExchange(&calls, 0, 0) - initial);
    bool match = ok && count == length && memcmp(data, marker+offset, count) == 0;
    if (field_size!=sizeof marker) printf("range offset=%lu length=%lu match=%d\n",offset,length,match);
    VirtualFree(data, 0, MEM_RELEASE);
    return match;
}
static bool sample(HANDLE file,const char *label) {
    return sample_range(file,label,0,field_size);
}

static LONGLONG on_disk(HANDLE h, const char *label) {
    union { CF_PLACEHOLDER_STANDARD_INFO info; BYTE buffer[8192]; } data = {0};
    HRESULT hr = pCfGetPlaceholderInfo(h, CF_PLACEHOLDER_INFO_STANDARD,
                                       &data, sizeof data, NULL);
    if (FAILED(hr)) { printf("%s metadata=%08lx\n", label, (DWORD)hr); return -1; }
    printf("%s disk=%lld validated=%lld modified=%lld\n", label,
           data.info.OnDiskDataSize.QuadPart, data.info.ValidatedDataSize.QuadPart,
           data.info.ModifiedDataSize.QuadPart);
    return data.info.OnDiskDataSize.QuadPart;
}

static void dehydrate(LPCWSTR path, const char *label) {
    if (exclusive_update) {
        HANDLE protected_file=NULL;
        HRESULT hr=pCfOpenFileWithOplock(path,CF_OPEN_FILE_FLAG_EXCLUSIVE |
                                        CF_OPEN_FILE_FLAG_WRITE_ACCESS,&protected_file);
        printf("%s exclusive-open=%08lx\n",label,(DWORD)hr);
        if (FAILED(hr)) return;
        hr=pCfUpdatePlaceholder(protected_file,NULL,NULL,0,NULL,0,
                                CF_UPDATE_FLAG_DEHYDRATE,NULL,NULL);
        printf("%s update-dehydrate=%08lx\n",label,(DWORD)hr);
        pCfCloseHandle(protected_file);
        HANDLE inspect=open_read(path);
        if (inspect!=INVALID_HANDLE_VALUE) {
            on_disk(inspect,label);
            CloseHandle(inspect);
        }
        return;
    }
    HANDLE f = CreateFileW(path, FILE_READ_DATA | FILE_WRITE_DATA, FILE_SHARE_READ |
        FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (f == INVALID_HANDLE_VALUE) { printf("%s open=%lu\n", label, GetLastError()); return; }
    LARGE_INTEGER offset = {0}, length = {.QuadPart = CF_EOF};
    HRESULT hr = pCfDehydratePlaceholder(f, offset, length, CF_DEHYDRATE_FLAG_NONE, NULL);
    printf("%s dehydrate=%08lx\n", label, (DWORD)hr);
    on_disk(f, label);
    CloseHandle(f);
}

struct pending_read {
    HANDLE file, started;
    DWORD count, error;
    BYTE data[sizeof marker];
};

static DWORD WINAPI read_marker(void *arg) {
    struct pending_read *r = arg;
    SetEvent(r->started);
    if (!ReadFile(r->file, r->data, sizeof r->data, &r->count, NULL)) r->error = GetLastError();
    return 0;
}

static HANDLE barrier(DWORD pid, int index, bool create) {
    WCHAR name[96];
    swprintf(name, 96, L"Local\\lazykdbx-cf-test-%lu-%d", pid, index);
    if (!create) return OpenEventW(SYNCHRONIZE | EVENT_MODIFY_STATE, FALSE, name);
    HANDLE event = CreateEventW(NULL, TRUE, FALSE, name);
    if (event && GetLastError() == ERROR_ALREADY_EXISTS) { CloseHandle(event); return NULL; }
    return event;
}

// The helper opens its own handle to the synthetic placeholder. It never
// receives a handle to data from the parent or prints anything it reads.
static int peer_read(DWORD parent, bool streaming) {
    WCHAR path[96];
    swprintf(path, 96, L"build\\cf-%lu-%d\\synthetic.txt", parent, streaming);
    HANDLE ready = barrier(parent, 0, false), start = barrier(parent, 1, false);
    if (!ready || !start) return 2;
    HANDLE file = open_read(path);
    if (file == INVALID_HANDLE_VALUE || !SetEvent(ready) ||
        WaitForSingleObject(start, 5000) != WAIT_OBJECT_0) return 2;
    BYTE bytes[sizeof marker];
    DWORD n = 0;
    BOOL ok = ReadFile(file, bytes, sizeof bytes, &n, NULL);
    CloseHandle(file);
    CloseHandle(ready);
    CloseHandle(start);
    if (!ok && !n) return 0;
    return n == sizeof marker && !memcmp(bytes, marker, n) ? 1 : 2;
}

static int concurrent_reads(LPCWSTR path, bool peer, bool streaming) {
    PROCESS_INFORMATION child = {0};
    HANDLE start = NULL;
    struct pending_read reads[2] = {0};
    HANDLE threads[2] = {0};
    int result = 2;
    printf("before opens callbacks=%ld\n", calls);
    for (int i = 0; i < 2; ++i) {
        if (peer && i == 1) {
            WCHAR exe[MAX_PATH], command[128];
            DWORD n = GetModuleFileNameW(NULL, exe, MAX_PATH);
            DWORD pid = GetCurrentProcessId();
            reads[i].started = barrier(pid, 0, true);
            start = barrier(pid, 1, true);
            if (!n || n >= MAX_PATH || !reads[i].started || !start) goto done;
            swprintf(command, 128, L"cloud_files.exe --peer %lu %d", pid, streaming);
            STARTUPINFOW si = {.cb = sizeof si};
            if (!CreateProcessW(exe, command, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &child))
                goto done;
            threads[i] = child.hThread;
            if (WaitForSingleObject(reads[i].started, 3000) != WAIT_OBJECT_0) goto done;
            continue;
        }
        reads[i].file = open_read(path);
        reads[i].started = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (reads[i].file == INVALID_HANDLE_VALUE || !reads[i].started) goto done;
    }
    for (int i = 0; i < 2; ++i) {
        if (!i) { printf("before reads callbacks=%ld\n", calls); InterlockedExchange(&armed, 1); }
        if (peer && i == 1) { if (!SetEvent(start)) goto done; continue; }
        threads[i] = CreateThread(NULL, 0, read_marker, &reads[i], 0, NULL);
        if (!threads[i] || WaitForSingleObject(reads[i].started, 1000) != WAIT_OBJECT_0) goto done;
        if (!i && WaitForSingleObject(arrived, 2000) != WAIT_OBJECT_0) goto done;
    }
    BOOL waiting = WaitForSingleObject(threads[1], 300) == WAIT_TIMEOUT;
    if (WaitForSingleObject(threads[0], 0) != WAIT_TIMEOUT) goto done;
    BOOL pending[2] = {FALSE, FALSE};
    for (int i = 0; i < 2; ++i)
        if (!GetThreadIOPendingFlag(threads[i], &pending[i])) goto done;
    printf("before grant pending=%d,%d\n", pending[0], pending[1]);
    SetEvent(approve);
    if (WaitForMultipleObjects(2, threads, TRUE, 5000) != WAIT_OBJECT_0) goto done;
    BOOL delivered[2] = {0};
    for (int i = 0; i < 2; ++i) {
        if (peer && i == 1) {
            DWORD code;
            if (WaitForSingleObject(child.hProcess, 2000) != WAIT_OBJECT_0 ||
                !GetExitCodeProcess(child.hProcess, &code) || code > 1) goto done;
            delivered[i] = code == 1;
            printf("independent process exact=%d\n", delivered[i]);
            continue;
        }
        delivered[i] = !reads[i].error && reads[i].count == sizeof marker &&
            !memcmp(reads[i].data, marker, sizeof marker);
        printf("read=%d bytes=%lu exact=%d error=%lu\n", i+1, reads[i].count, delivered[i], reads[i].error);
    }
    printf("second-waiting=%d own-callbacks=%ld second-delivered=%d\n", waiting, own_calls, delivered[1]);
    on_disk(reads[0].file, "concurrent");
    if (delivered[0] && pending[0] && (!waiting || pending[1])) result = delivered[1] || reads[1].count ? 1 : 0;
done:
    SetEvent(approve);
    if (start) { SetEvent(start); CloseHandle(start); }
    if (child.hProcess) {
        WaitForSingleObject(child.hProcess, INFINITE);
        CloseHandle(child.hProcess);
    }
    for (int i = 0; i < 2; ++i) {
        if (threads[i]) {
            while (WaitForSingleObject(threads[i], 100) == WAIT_TIMEOUT) CancelSynchronousIo(threads[i]);
            CloseHandle(threads[i]);
        }
        if (reads[i].started) CloseHandle(reads[i].started);
        if (reads[i].file && reads[i].file != INVALID_HANDLE_VALUE) CloseHandle(reads[i].file);
    }
    if (result == 2) printf("incomplete own-callbacks=%ld\n", own_calls);
    return result;
}
static int experiment(bool streaming, bool realtime, int mapped, int concurrent) {
    WCHAR root[MAX_PATH], path[MAX_PATH];
    DWORD used = GetCurrentDirectoryW(MAX_PATH - 64, root);
    if (!used || used >= MAX_PATH - 64) return 2;
    swprintf(path, MAX_PATH, L"%ls\\build\\cf-%lu-%d", root, GetCurrentProcessId(), streaming);
    wcscpy(root, path);
    if (!CreateDirectoryW(root, NULL)) { printf("create root=%lu\n", GetLastError()); return 2; }
    wcscat(path, L"\\synthetic.txt");
    CF_SYNC_REGISTRATION reg = {0};
    reg.StructSize = sizeof reg;
    reg.ProviderName = L"LazyKdbxSynthetic";
    reg.ProviderVersion = L"1";
    CF_SYNC_POLICIES pol = {0};
    pol.StructSize = sizeof pol;
    pol.Hydration.Primary = CF_HYDRATION_POLICY_PARTIAL;
    pol.Hydration.Modifier = streaming ? CF_HYDRATION_POLICY_MODIFIER_STREAMING_ALLOWED : 0;
    pol.Population.Primary = CF_POPULATION_POLICY_FULL;
    CF_CONNECTION_KEY connection = {0};
    CF_CALLBACK_REGISTRATION table[] = {
        {CF_CALLBACK_TYPE_FETCH_DATA, fetch}, CF_CALLBACK_REGISTRATION_END
    };
    CF_PLACEHOLDER_CREATE_INFO item = {0};
    item.RelativeFileName = L"synthetic.txt";
    item.FileIdentity = "sample";
    item.FileIdentityLength = 6;
    item.Flags = CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC;
    item.FsMetadata.BasicInfo.FileAttributes = FILE_ATTRIBUTE_NORMAL;
    FILETIME time;
    GetSystemTimeAsFileTime(&time);
    memcpy(&item.FsMetadata.BasicInfo.CreationTime, &time, sizeof time);
    item.FsMetadata.BasicInfo.LastWriteTime = item.FsMetadata.BasicInfo.CreationTime;
    item.FsMetadata.FileSize.QuadPart = field_size;
    bool registered = false, connected = false, created = false;
    HANDLE old = INVALID_HANDLE_VALUE;
    HANDLE section = NULL;
    void *view = NULL;
    int rc = 2;
    calls = 0; locked = 1;
    gate = (struct read_gate){0};
    printf("streaming=%d realtime=%d\n", streaming, realtime);
#define TRY(call) do { HRESULT result = (call); if (FAILED(result)) { \
    printf("%s failed %08lx\n", #call, (DWORD)result); goto cleanup; } } while (0)
    TRY(pCfRegisterSyncRoot(root, &reg, &pol, CF_REGISTER_FLAG_NONE));
    registered = true;
    if (concurrent) {
        armed = own_calls = 0;
        arrived = CreateEventW(NULL, TRUE, FALSE, NULL);
        approve = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!arrived || !approve) goto cleanup;
    }
    TRY(pCfConnectSyncRoot(root, table, NULL,
        (concurrent || field_size!=sizeof marker) ? CF_CONNECT_FLAG_REQUIRE_PROCESS_INFO : CF_CONNECT_FLAG_NONE, &connection));
    connected = true;
    TRY(pCfCreatePlaceholders(root, &item, 1, CF_CREATE_FLAG_NONE, NULL));
    created = true;
    if (concurrent) { rc = concurrent_reads(path, concurrent == 2, streaming); goto cleanup; }
    if (field_size!=sizeof marker) {
        Sleep(500);
        printf("before probe open callbacks=%ld\n",calls);
        HANDLE probe=open_read(path);
        if (probe==INVALID_HANDLE_VALUE) goto cleanup;
        Sleep(250);
        printf("open only before close callbacks=%ld\n",calls);
        CloseHandle(probe);
        printf("open only after close callbacks=%ld\n",calls);
    }
    old = open_read(path);
    if (old == INVALID_HANDLE_VALUE) { printf("open=%lu\n", GetLastError()); goto cleanup; }
    on_disk(old, "before");
    AcquireSRWLockExclusive(&guard);
    ULONGLONG started = GetTickCount64();
    locked = 0;
    gate_begin(&gate, started);
    gate_finish(&gate, started, true);
    ReleaseSRWLockExclusive(&guard);
    bool small=field_size!=sizeof marker;
    if (small) InterlockedExchange(&armed,1);
    if (!sample_range(old,"first",0,small ? 1 : field_size)) goto cleanup;
    LONGLONG disk = on_disk(old, "after");
    if (mapped) {
        section = CreateFileMappingW(old, NULL, PAGE_READONLY, 0, 0, NULL);
        if (!section) { printf("section error=%lu\n", GetLastError()); goto cleanup; }
        if (mapped >= 2) {
            view = MapViewOfFile(section, FILE_MAP_READ, 0, 0, sizeof marker);
            if (!view) { printf("map error=%lu\n", GetLastError()); goto cleanup; }
            if (mapped >= 3) {
                unsigned char bytes[sizeof marker];
                SIZE_T got=0;
                if (!ReadProcessMemory(GetCurrentProcess(),view,bytes,sizeof bytes,&got) ||
                    got!=sizeof bytes || memcmp(marker,bytes,got)) goto cleanup;
                puts("pre-expiry view verified");
            }
        }
        Sleep(500);
        LONGLONG late = on_disk(old, "before-close");
        if (late != 0) disk = late;
        if (mapped!=4) {
            CloseHandle(old);
            old = INVALID_HANDLE_VALUE;
        }
    }
    if (realtime) {
        while (GetTickCount64() - started < GATE_DEFAULT_MS) Sleep(100);
    }
    AcquireSRWLockExclusive(&guard);
    ULONGLONG now = realtime ? GetTickCount64() : started + GATE_DEFAULT_MS;
    locked = !gate_active(&gate, now);
    ReleaseSRWLockExclusive(&guard);
    if (!locked) goto cleanup;
    if (offline) {
        CloseHandle(old);
        old=INVALID_HANDLE_VALUE;
        TRY(pCfDisconnectSyncRoot(connection));
        connected=false;
        bool retained=false;
        HANDLE probe=open_read(path);
        if (probe!=INVALID_HANDLE_VALUE) {
            retained=sample(probe,"offline");
            CloseHandle(probe);
        } else printf("offline open error=%lu\n",GetLastError());
        TRY(pCfUnregisterSyncRoot(root));
        registered=false;
        DWORD attrs=GetFileAttributesW(path);
        if (attrs==INVALID_FILE_ATTRIBUTES) {
            if (GetLastError()!=ERROR_FILE_NOT_FOUND) goto cleanup;
            created=false;
            puts("removed on unregister");
        } else {
            printf("unregistered reparse=%d\n",!!(attrs&FILE_ATTRIBUTE_REPARSE_POINT));
            probe=open_read(path);
            if (probe==INVALID_HANDLE_VALUE) goto cleanup;
            retained|=sample(probe,"unregistered");
            CloseHandle(probe);
            if (!small) {
                direct_io=true;
                probe=open_read(path);
                direct_io=false;
                if (probe==INVALID_HANDLE_VALUE) goto cleanup;
                bool match=sample(probe,"unregistered-direct");
                printf("direct match=%d\n",match);
                retained|=match;
                CloseHandle(probe);
            }
        }
        rc=(retained || disk!=0)?1:0;
        goto cleanup;
    }
    const char *labels[]={"held","section-only","live-view","touched-view","held-and-touched"};
    dehydrate(path,labels[mapped]);
    bool cached = false;
    if (mapped) {
        // Safely check the view even when the OS returns an in-page error.
        LONG initial = InterlockedCompareExchange(&calls, 0, 0);
        if (!view) view = MapViewOfFile(section, FILE_MAP_READ, 0, 0, sizeof marker);
        unsigned char data[sizeof marker];
        SIZE_T count = 0;
        BOOL ok = view && ReadProcessMemory(GetCurrentProcess(), view, data, sizeof data, &count);
        cached = ok && count == sizeof data && !memcmp(data, marker, count);
        printf("expired-view ok=%d match=%d error=%lu callbacks=%ld\n", ok, cached,
               ok ? 0 : GetLastError(), InterlockedCompareExchange(&calls, 0, 0) - initial);
        if (view) { UnmapViewOfFile(view); view = NULL; }
        if (mapped==4) cached|=sample(old,"expired-old");
    } else cached = small ? sample_range(old,"expired-unread",1,field_size-1) : sample(old,"expired-old");
    HANDLE other = open_read(path);
    bool fresh = false;
    if (other != INVALID_HANDLE_VALUE) {
        fresh = sample(other, "expired-new");
        CloseHandle(other);
    } else printf("new open error=%lu\n", GetLastError());
    if (section) { CloseHandle(section); section = NULL; }
    if (old != INVALID_HANDLE_VALUE) { CloseHandle(old); old = INVALID_HANDLE_VALUE; }
    dehydrate(path, "closed");
    HANDLE final = open_read(path);
    if (final == INVALID_HANDLE_VALUE) goto cleanup;
    bool residual = sample(final, "after-dehydrate");
    CloseHandle(final);
    rc = (cached || fresh || residual || disk != 0) ? 1 : 0;
cleanup:
    if (view) UnmapViewOfFile(view);
    if (section) CloseHandle(section);
    if (old != INVALID_HANDLE_VALUE) CloseHandle(old);
    if (connected && FAILED(pCfDisconnectSyncRoot(connection))) rc = 3;
    InterlockedExchange(&armed,0);
    if (arrived) { CloseHandle(arrived); arrived = NULL; }
    if (approve) { CloseHandle(approve); approve = NULL; }
    if (created && !DeleteFileW(path)) { printf("delete=%lu\n", GetLastError()); rc = 3; }
    if (registered && FAILED(pCfUnregisterSyncRoot(root))) rc = 3;
    if (!RemoveDirectoryW(root)) { printf("remove root=%lu\n", GetLastError()); rc = 3; }
    printf("cleanup=%s result=%d\n", rc == 3 ? "check" : "complete", rc);
    return rc;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    HANDLE token;
    TOKEN_ELEVATION elevation;
    DWORD length;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) ||
        !GetTokenInformation(token, TokenElevation, &elevation, sizeof elevation, &length) ||
        elevation.TokenIsElevated) return 4;
    CloseHandle(token);
    puts("non-elevated Windows token");
    HMODULE dll = LoadLibraryExW(L"cldapi.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!dll) return 5;
#define LOAD(name) do { FARPROC fn = GetProcAddress(dll, #name); if (!fn) return 5; \
    memcpy(&p##name, &fn, sizeof fn); } while (0);
    FUNCTIONS(LOAD)
    memset(marker, 'A', sizeof marker);
    if (argc==2 && !strcmp(argv[1],"--offline")) {
        offline=true;
        int worst=0;
        for (int small=0;small<=1;small++) {
            if (small) field_size=sizeof("public-probe")-1;
            for (int stream=0;stream<=1;stream++) {
                int rc=experiment(stream,false,0,0);
                if (rc>1) return rc;
                if (rc>worst) worst=rc;
            }
        }
        return worst;
    }
    if (argc==2 && !strcmp(argv[1],"--oplock")) {
        exclusive_update=true;
        int worst=0;
        for (int mode=0;mode<=4;mode++) {
            for (int streaming=0;streaming<=1;streaming++) {
                int rc=experiment(streaming,false,mode,0);
                if (rc>1) return rc;
                if (rc>worst) worst=rc;
            }
        }
        return worst;
    }
    if (argc==2 && !strcmp(argv[1],"--small")) {
        field_size=sizeof("public-probe")-1;
        memcpy(marker,"public-probe",field_size);
    }
    direct_io = argc == 2 && !strcmp(argv[1],"--direct");
    if (argc == 2 && !strcmp(argv[1],"--realtime")) return experiment(true, true, 0, false);
    if (argc == 4 && !strcmp(argv[1],"--peer"))
        return peer_read(strtoul(argv[2], NULL, 10), !strcmp(argv[3],"1"));
    int concurrent = argc == 2 && !strcmp(argv[1],"--process") ? 2 :
                     argc == 2 && !strcmp(argv[1],"--concurrent");
    int mapped = argc == 2 && !strcmp(argv[1],"--live") ? 2 : argc == 2 && !strcmp(argv[1],"--mapped");
    int a = experiment(false, false, mapped, concurrent);
    if (a == 3) return a;
    int b = experiment(true, false, mapped, concurrent);
    return a > b ? a : b;
}
