/* Synthetic Win32 transport tests. No vault input, driver, mount or service. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <aclapi.h>
#include <winternl.h>
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include "../src/read_gate.h"

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "line %d: %s (Win32 %lu)\n", __LINE__, #expr, GetLastError()); \
    exit(2); } } while (0)

enum { block_size = 4096 };
struct channel {
    HANDLE server, client;
    WCHAR path[128];
};

static HANDLE connect_local(const WCHAR *name) {
    return CreateFileW(name, GENERIC_READ, 0, NULL, OPEN_EXISTING,
                       SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
}

static struct channel listen_typed(HANDLE token, unsigned serial, DWORD wait_mode, unsigned index, DWORD capacity, DWORD type) {
    struct channel c = {0};
    DWORD bytes = 0;
    GetTokenInformation(token, TokenLogonSid, NULL, 0, &bytes);
    CHECK(bytes);
    TOKEN_GROUPS *groups = malloc(bytes);
    CHECK(groups && GetTokenInformation(token, TokenLogonSid, groups, bytes, &bytes));
    CHECK(groups->GroupCount == 1);
    EXPLICIT_ACCESSW access = {0};
    access.grfAccessPermissions = FILE_GENERIC_READ | (wait_mode == PIPE_NOWAIT ? FILE_GENERIC_WRITE : 0);
    access.grfAccessMode = SET_ACCESS;
    BuildTrusteeWithSidW(&access.Trustee, groups->Groups[0].Sid);
    PACL acl = NULL;
    CHECK(SetEntriesInAclW(1, &access, NULL, &acl) == ERROR_SUCCESS);
    SECURITY_DESCRIPTOR descriptor;
    CHECK(InitializeSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION));
    CHECK(SetSecurityDescriptorDacl(&descriptor, TRUE, acl, FALSE));
    SECURITY_ATTRIBUTES sa = {sizeof sa, &descriptor, FALSE};
    swprintf(c.path, 128, L"\\\\.\\pipe\\lazykdbx-synthetic-%lu-%u", GetCurrentProcessId(), serial);
    c.server = CreateNamedPipeW(c.path, (capacity ? PIPE_ACCESS_OUTBOUND : PIPE_ACCESS_DUPLEX) | (index ? 0 : FILE_FLAG_FIRST_PIPE_INSTANCE),
        type | PIPE_READMODE_BYTE | wait_mode | PIPE_REJECT_REMOTE_CLIENTS,
        wait_mode == PIPE_NOWAIT ? 8 : 1, capacity, 0, 0, &sa);
    CHECK(c.server != INVALID_HANDLE_VALUE);
    LocalFree(acl);
    free(groups);
    return c;
}

static struct channel listen_sized(HANDLE token, unsigned serial, DWORD wait_mode, unsigned index, DWORD capacity) {
    return listen_typed(token,serial,wait_mode,index,capacity,PIPE_TYPE_BYTE);
}

static struct channel listen_local(HANDLE token, unsigned serial, DWORD wait_mode, unsigned index) {
    return listen_sized(token, serial, wait_mode, index, block_size);
}

static struct channel channel_open(HANDLE token, unsigned serial) {
    struct channel c = listen_local(token, serial, PIPE_WAIT, 0);
    c.client = connect_local(c.path);
    CHECK(c.client != INVALID_HANDLE_VALUE);
    CHECK(ConnectNamedPipe(c.server, NULL) || GetLastError() == ERROR_PIPE_CONNECTED);
    CHECK(GetFileType(c.client) == FILE_TYPE_PIPE);
    return c;
}

/* Compatibility only. Command output is a fixed, public marker. A pipe is
 * opened before the caller asks to read, and that distinction is observable. */
static int serve_path(HANDLE token, bool direct, bool unlocked) {
    DWORD offsets[8] = {0};
    ULONGLONG authenticated = 0;
    int first = -1;
    struct channel pipes[8];
    BOOL handled[8] = {0};
    for (unsigned i = 0; i < 8; i++)
        pipes[i] = listen_sized(token, 5, PIPE_NOWAIT, i, direct ? 0 : block_size);
    printf("%ls\n", pipes[0].path);
    ULONGLONG began = GetTickCount64();
    ULONGLONG last = began;
    unsigned closed = 0, sent = 0;
    while (GetTickCount64() - began < 5000 && (!sent || GetTickCount64() - last < 400)) {
        for (unsigned i = 0; i < 8; i++) {
            if (handled[i]) continue;
            HANDLE server = pipes[i].server;
            BOOL ok = ConnectNamedPipe(server, NULL);
            DWORD error = ok ? ERROR_SUCCESS : GetLastError();
            if (error == ERROR_PIPE_LISTENING) continue;
            handled[i] = TRUE;
            if (error == ERROR_NO_DATA) { closed++; continue; }
            CHECK(ok || error == ERROR_PIPE_CONNECTED);
            DWORD count = 0;
            const char marker[] = "lazykdbx-test-only\n";
            if (direct) {
                // First public byte detects demand. Simulate a 150 ms prompt.
                // Only one reader can win. No vault data is used in this probe.
                if (!unlocked && first >= 0 && first != (int)i) { DisconnectNamedPipe(server); continue; }
                ULONGLONG now = GetTickCount64();
                if (first >= 0 && now < authenticated) { handled[i] = FALSE; continue; }
                if (first >= 0 && now - authenticated >= 1500) { DisconnectNamedPipe(server); continue; }
                DWORD remaining = first < 0 && !unlocked ? 1 : sizeof marker - 1 - offsets[i];
                if (!WriteFile(server, marker + offsets[i], remaining, &count, NULL)) { closed++; continue; }
                CHECK(count <= remaining);
                if (first < 0 && count) {
                    first = (int)i;
                    authenticated = GetTickCount64() + (unlocked ? 0 : 150);
                }
                offsets[i] += count;
                if (offsets[i] < sizeof marker - 1) { handled[i] = FALSE; continue; }
                sent++;
                last = GetTickCount64();
                continue;
            }
            if (WriteFile(server, marker, sizeof marker - 1, &count, NULL) &&
                count == sizeof marker - 1) sent++;
            else closed++;
            last = GetTickCount64();
        }
        Sleep(5);
    }
    for (unsigned i = 0; i < 8; i++) {
        /* Close after a normal synthetic response. Revocation uses disconnect. */
        CloseHandle(pipes[i].server);
    }
    if (direct) {
        printf("first=%d bytes=", first);
        for (unsigned i = 0; i < 8; i++) if (offsets[i]) printf("%lu,", offsets[i]);
        putchar(' ');
    }
    printf("probe-close=%u sent=%u\n", closed, sent);
    return 0;
}

static void channel_revoke(struct channel *c) {
    /* FlushFileBuffers would wait for delivery of data we need to discard. */
    CHECK(DisconnectNamedPipe(c->server));
    CHECK(CloseHandle(c->server));
    c->server = INVALID_HANDLE_VALUE;
    BYTE byte;
    DWORD got = 0;
    CHECK(!ReadFile(c->client, &byte, 1, &got, NULL) && !got);
    CHECK(GetLastError() == ERROR_BROKEN_PIPE || GetLastError() == ERROR_PIPE_NOT_CONNECTED);
    CHECK(connect_local(c->path) == INVALID_HANDLE_VALUE);
    CHECK(CloseHandle(c->client));
}

static bool send_block(struct channel *c, struct read_gate *gate, const BYTE *data, DWORD len) {
    DWORD n = 0;
    if (!gate_active(gate, GetTickCount64())) return false;
    CHECK(WriteFile(c->server, data, len, &n, NULL) && n == len);
    return true;
}

static void link_probe(HANDLE token) {
    struct channel c = listen_local(token, 7, PIPE_WAIT, 0);
    WCHAR link[128];
    swprintf(link, 128, L"build\\synthetic-pipe-%lu.txt", GetCurrentProcessId());
    if (!CreateSymbolicLinkW(link, c.path, SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) {
        DWORD err = GetLastError();
        CHECK(CloseHandle(c.server));
        printf("pipe link creation unavailable, Win32=%lu\n", err);
        CHECK(err==ERROR_PRIVILEGE_NOT_HELD || err==ERROR_ACCESS_DENIED ||
              err==ERROR_INVALID_PARAMETER || err==ERROR_INVALID_NAME);
        return;
    }
    c.client = connect_local(link);
    DWORD error = GetLastError();
    CHECK(DeleteFileW(link));
    if (c.client == INVALID_HANDLE_VALUE) {
        printf("pipe link traversal failed, Win32=%lu\n", error);
        CHECK(CloseHandle(c.server));
        return;
    }
    CHECK(GetFileType(c.client)==FILE_TYPE_PIPE);
    CHECK(ConnectNamedPipe(c.server,NULL) || GetLastError()==ERROR_PIPE_CONNECTED);
    BYTE value=0x35, readback=0;
    DWORD n;
    CHECK(WriteFile(c.server,&value,1,&n,NULL) && n==1);
    CHECK(ReadFile(c.client,&readback,1,&n,NULL) && n==1 && readback==value);
    channel_revoke(&c);
    puts("PASS local symlink opened a pipe, already open handle survived link deletion");
}

static void mapping_counterexample(void) {
    HANDLE section = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE,
                                        0, block_size, NULL);
    CHECK(section);
    BYTE *writer = MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, block_size);
    BYTE *reader = MapViewOfFile(section, FILE_MAP_READ, 0, 0, block_size);
    CHECK(writer && reader && VirtualLock(writer, block_size));
    writer[0] = 0x45;
    CHECK(CloseHandle(section));
    CHECK(reader[0] == 0x45);
    SecureZeroMemory(writer, block_size);
    CHECK(reader[0] == 0);
    writer[0] = 0x46;
    CHECK(reader[0] == 0x46);
    SecureZeroMemory(writer, block_size);
    CHECK(VirtualUnlock(writer, block_size));
    CHECK(UnmapViewOfFile(writer) && UnmapViewOfFile(reader));
    puts("COUNTEREXAMPLE section handle closed: old view saw both original and reused bytes");
}

static void normal_close_counterexample(HANDLE token) {
    struct channel c = channel_open(token, 6);
    BYTE marker = 0x2a, out = 0;
    DWORD n;
    CHECK(WriteFile(c.server, &marker, 1, &n, NULL) && n == 1);
    CHECK(CloseHandle(c.server));
    CHECK(ReadFile(c.client, &out, 1, &n, NULL) && n == 1 && out == marker);
    CHECK(CloseHandle(c.client));
    puts("COUNTEREXAMPLE CloseHandle: queued byte remained readable");
}

// No ReadFile is pending. A queued byte disproves synchronous handoff.
static void test_capacity(HANDLE token, DWORD capacity) {
    struct channel c = listen_sized(token, 8, PIPE_NOWAIT, 0, capacity);
    c.client = connect_local(c.path);
    CHECK(c.client != INVALID_HANDLE_VALUE);
    CHECK(ConnectNamedPipe(c.server, NULL) || GetLastError() == ERROR_PIPE_CONNECTED);
    DWORD reported, sent, queued, got;
    CHECK(GetNamedPipeInfo(c.client, NULL, &reported, NULL, NULL));
    BYTE marker = 0x5a;
    CHECK(WriteFile(c.server, &marker, 1, &sent, NULL));
    CHECK(PeekNamedPipe(c.client, NULL, 0, NULL, &queued, NULL));
    printf("requested=%lu reported=%lu sent=%lu queued=%lu\n", capacity, reported, sent, queued);
    CHECK(queued == sent);
    if (queued) {
        SecureZeroMemory(&marker, 1);
        CHECK(ReadFile(c.client, &marker, 1, &got, NULL) && got == 1 && marker == 0x5a);
        puts("COUNTEREXAMPLE read after sender wipe without a pending reader");
    }
    channel_revoke(&c);
}

static DWORD pipe_quota(HANDLE pipe) {
    typedef NTSTATUS (NTAPI *query_file)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, FILE_INFORMATION_CLASS);
    FARPROC proc = GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationFile");
    query_file query;
    CHECK(proc);
    memcpy(&query, &proc, sizeof query);
    IO_STATUS_BLOCK ios = {0};
    struct {
        ULONG type, config, maximum, current, inbound, available, outbound, quota, state, end;
    } info = {0};
    // FilePipeLocalInformation (24), MS-FSCC.
    NTSTATUS status = query(pipe, &ios, &info, sizeof info, (FILE_INFORMATION_CLASS)24);
    if (status < 0) printf("quota status=%08lx\n", (DWORD)status);
    CHECK(status >= 0 && ios.Information == sizeof info);
    return info.quota;
}

/* The client keeps the default byte read mode just like a plain CreateFile reader.
 * Check both pending requests after disconnect, even when WriteFile reports zero. */
static void test_message(HANDLE token,DWORD first,DWORD second) {
    struct channel c=listen_typed(token,10,PIPE_NOWAIT,0,0,PIPE_TYPE_MESSAGE);
    c.client=CreateFileW(c.path,GENERIC_READ,0,NULL,OPEN_EXISTING,
                         FILE_FLAG_OVERLAPPED|SECURITY_SQOS_PRESENT|SECURITY_IDENTIFICATION,NULL);
    CHECK(c.client!=INVALID_HANDLE_VALUE);
    CHECK(ConnectNamedPipe(c.server,NULL) || GetLastError()==ERROR_PIPE_CONNECTED);
    DWORD lengths[]={first,second},got[2]={0},errors[2]={0};
    BYTE out[2][32]={{0}};
    OVERLAPPED op[2]={{0}};
    for (int i=0;i<2;i++) {
        if (!lengths[i]) continue;
        op[i].hEvent=CreateEventW(NULL,TRUE,FALSE,NULL);
        CHECK(op[i].hEvent);
        CHECK(!ReadFile(c.client,out[i],lengths[i],NULL,&op[i]) && GetLastError()==ERROR_IO_PENDING);
    }
    DWORD sent=0,queued=0;
    BOOL written=WriteFile(c.server,"ABCDE",5,&sent,NULL);
    DWORD error=written?0:GetLastError();
    CHECK(PeekNamedPipe(c.client,NULL,0,NULL,&queued,NULL));
    CHECK(DisconnectNamedPipe(c.server));
    for (int i=0;i<2;i++) {
        if (!lengths[i]) continue;
        if (!GetOverlappedResultEx(c.client,&op[i],&got[i],1000,FALSE)) {
            errors[i]=GetLastError();
            CHECK(errors[i]!=WAIT_TIMEOUT && errors[i]!=ERROR_IO_INCOMPLETE);
        }
        CHECK(CloseHandle(op[i].hEvent));
    }
    CHECK(got[0]+got[1]<=5 && !memcmp(out[0],"ABCDE",got[0]) &&
          !memcmp(out[1],"ABCDE"+got[0],got[1]));
    printf("message reads=%lu+%lu write=%lu err=%lu delivered=%lu+%lu errors=%lu,%lu queued=%lu\n",
           first,second,sent,error,got[0],got[1],errors[0],errors[1],queued);
    CHECK(CloseHandle(c.server) && CloseHandle(c.client));
}

struct sync_sample {
    HANDLE client,started;
    DWORD want,got,error;
    BYTE out[32];
};

static DWORD WINAPI sync_read(void *context) {
    struct sync_sample *s=context;
    CHECK(SetEvent(s->started));
    if (!ReadFile(s->client,s->out,s->want,&s->got,NULL)) s->error=GetLastError();
    return 0;
}

static void test_sync_message(HANDLE token,DWORD want) {
    struct channel c=listen_typed(token,11,PIPE_NOWAIT,0,0,PIPE_TYPE_MESSAGE);
    c.client=connect_local(c.path);
    CHECK(c.client!=INVALID_HANDLE_VALUE);
    CHECK(ConnectNamedPipe(c.server,NULL) || GetLastError()==ERROR_PIPE_CONNECTED);
    struct sync_sample s={.client=c.client,.started=CreateEventW(NULL,TRUE,FALSE,NULL),.want=want};
    CHECK(s.started);
    HANDLE thread=CreateThread(NULL,0,sync_read,&s,0,NULL);
    CHECK(thread && WaitForSingleObject(s.started,2000)==WAIT_OBJECT_0);
    DWORD sent=0,part=0;
    unsigned tries=0;
    for (;tries<50 && !sent;) {
        ++tries;
        CHECK(WriteFile(c.server,"ABCDE",5,&sent,NULL));
        if (!sent) Sleep(5);
    }
    if (!sent && want<5 && WaitForSingleObject(thread,0)==WAIT_TIMEOUT)
        CHECK(WriteFile(c.server,"ABCDE",want,&part,NULL));
    CHECK(DisconnectNamedPipe(c.server));
    CHECK(WaitForSingleObject(thread,2000)==WAIT_OBJECT_0);
    printf("sync message want=%lu attempts=%u full=%lu fallback=%lu got=%lu error=%lu\n",
           want,tries,sent,part,s.got,s.error);
    CHECK(!s.error && s.got==sent+part && s.got==min(want,5) && !memcmp(s.out,"ABCDE",s.got));
    CHECK(CloseHandle(thread) && CloseHandle(s.started));
    CHECK(CloseHandle(c.server) && CloseHandle(c.client));
}

static void sync_empty_probe(HANDLE token,DWORD type,bool early) {
    struct channel c=listen_typed(token,13,PIPE_NOWAIT,0,0,type);
    c.client=connect_local(c.path);
    CHECK(c.client!=INVALID_HANDLE_VALUE);
    CHECK(ConnectNamedPipe(c.server,NULL) || GetLastError()==ERROR_PIPE_CONNECTED);
    struct sync_sample s={.client=c.client,.started=CreateEventW(NULL,TRUE,FALSE,NULL),.want=32};
    CHECK(s.started);
    DWORD sent=0;
    if (!early) CHECK(WriteFile(c.server,"",0,&sent,NULL) && !sent);
    HANDLE thread=CreateThread(NULL,0,sync_read,&s,0,NULL);
    CHECK(thread && WaitForSingleObject(s.started,1000)==WAIT_OBJECT_0);
    if (early) {
        CHECK(WaitForSingleObject(thread,100)==WAIT_TIMEOUT);
        CHECK(WriteFile(c.server,"",0,&sent,NULL) && !sent);
    }
    DWORD status=WaitForSingleObject(thread,200);
    CHECK(status==WAIT_TIMEOUT || status==WAIT_OBJECT_0);
    if (status==WAIT_TIMEOUT) CHECK(WriteFile(c.server,"AB",2,&sent,NULL) && sent==2);
    CHECK(WaitForSingleObject(thread,1000)==WAIT_OBJECT_0);
    CHECK(!s.error && s.got==sent && !memcmp(s.out,"AB",sent));
    printf("sync empty type=%s early=%d completed=%d delivered=%lu\n",
           type==PIPE_TYPE_BYTE?"byte":"message",early,status==WAIT_OBJECT_0,s.got);
    CHECK(CloseHandle(thread) && CloseHandle(s.started));
    CHECK(DisconnectNamedPipe(c.server));
    CHECK(CloseHandle(c.server) && CloseHandle(c.client));
}

static DWORD WINAPI flush_probe(void *context) {
    return FlushFileBuffers((HANDLE)context)?0:GetLastError();
}

/* A useful indicator must distinguish idle from pending without completing
   even a single client read, including one submitted just after the probe. */
static void empty_probe(HANDLE token,DWORD type,bool early) {
    struct channel c=listen_typed(token,12,PIPE_NOWAIT,0,0,type);
    c.client=CreateFileW(c.path,GENERIC_READ,0,NULL,OPEN_EXISTING,
                         FILE_FLAG_OVERLAPPED|SECURITY_SQOS_PRESENT|SECURITY_IDENTIFICATION,NULL);
    CHECK(c.client!=INVALID_HANDLE_VALUE);
    CHECK(ConnectNamedPipe(c.server,NULL) || GetLastError()==ERROR_PIPE_CONNECTED);
    OVERLAPPED op={0};
    op.hEvent=CreateEventW(NULL,TRUE,FALSE,NULL);
    CHECK(op.hEvent);
    BYTE out=0;
    if (early) CHECK(!ReadFile(c.client,&out,1,NULL,&op) && GetLastError()==ERROR_IO_PENDING);
    DWORD sent=0,got=0;
    BOOL wrote=WriteFile(c.server,"",0,&sent,NULL);
    DWORD err=wrote?0:GetLastError();
    HANDLE thread=CreateThread(NULL,0,flush_probe,c.server,0,NULL);
    CHECK(thread);
    DWORD wait=WaitForSingleObject(thread,200),flush=STILL_ACTIVE;
    CHECK(wait==WAIT_TIMEOUT || wait==WAIT_OBJECT_0);
    if (wait==WAIT_OBJECT_0) CHECK(GetExitCodeThread(thread,&flush));
    BOOL immediate=FALSE;
    if (!early) {
        immediate=ReadFile(c.client,&out,1,NULL,&op);
        CHECK(immediate || GetLastError()==ERROR_IO_PENDING);
    }
    DWORD status=WaitForSingleObject(op.hEvent,100);
    CHECK(status==WAIT_OBJECT_0 || status==WAIT_TIMEOUT);
    if (wait==WAIT_TIMEOUT) {
        for (int i=0;i<50 && WaitForSingleObject(thread,10)==WAIT_TIMEOUT;i++)
            CancelSynchronousIo(thread);
        CHECK(WaitForSingleObject(thread,1000)==WAIT_OBJECT_0);
    }
    CHECK(CloseHandle(thread));
    if (status==WAIT_TIMEOUT) CHECK(WriteFile(c.server,"A",1,&sent,NULL) && sent==1);
    CHECK(GetOverlappedResultEx(c.client,&op,&got,1000,FALSE));
    CHECK(got==0 || (got==1 && out=='A'));
    printf("empty type=%s early=%d write=%d err=%lu flush=%lu completed=%d delivered=%lu\n",
           type==PIPE_TYPE_BYTE?"byte":"message",early,wrote,err,flush,status==WAIT_OBJECT_0,got);
    CHECK(CloseHandle(op.hEvent));
    CHECK(DisconnectNamedPipe(c.server));
    CHECK(CloseHandle(c.server) && CloseHandle(c.client));
}

static void test_pending(HANDLE token) {
    struct channel c = listen_sized(token, 9, PIPE_NOWAIT, 0, 0);
    c.client = CreateFileW(c.path, GENERIC_READ, 0, NULL, OPEN_EXISTING,
                           FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
    CHECK(c.client != INVALID_HANDLE_VALUE);
    CHECK(ConnectNamedPipe(c.server, NULL) || GetLastError() == ERROR_PIPE_CONNECTED);
    OVERLAPPED op = {0};
    op.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(op.hEvent);
    BYTE data[32], out[32] = {0};
    memset(data, 0x5a, sizeof data);
    DWORD sent, got, queued;
    printf("idle quota=%lu\n", pipe_quota(c.server));
    for (DWORD size = 1; size <= sizeof data; size *= 2) {
        CHECK(!ReadFile(c.client, out, size, NULL, &op) && GetLastError() == ERROR_IO_PENDING);
        DWORD quota = pipe_quota(c.server);
        CHECK(WriteFile(c.server, data, sizeof data, &sent, NULL));
        printf("pending=%lu sent=%lu quota-before=%lu\n", size, sent, quota);
        if (!sent) {
            CHECK(CancelIoEx(c.client, &op));
            CHECK(!GetOverlappedResult(c.client, &op, &got, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED);
            continue;
        }
        CHECK(GetOverlappedResultEx(c.client, &op, &got, 1000, FALSE));
        CHECK(PeekNamedPipe(c.client, NULL, 0, NULL, &queued, NULL));
        CHECK(got == size && !memcmp(data, out, got) && !queued && sent == got);
        CHECK(WriteFile(c.server, data, sizeof data, &sent, NULL) && !sent);
    }
    CHECK(!ReadFile(c.client, out, 1, NULL, &op) && GetLastError() == ERROR_IO_PENDING);
    CHECK(CancelIoEx(c.client, &op));
    CHECK(!GetOverlappedResult(c.client, &op, &got, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED);
    CHECK(WriteFile(c.server, data, sizeof data, &sent, NULL) && !sent);

    // Two outstanding reads belong to one file handle. A single transfer must
    // not silently leave additional payload in the kernel after both finish.
    OVERLAPPED second = {0};
    second.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(second.hEvent);
    CHECK(!ReadFile(c.client, out, 2, NULL, &op) && GetLastError() == ERROR_IO_PENDING);
    CHECK(!ReadFile(c.client, out + 2, 3, NULL, &second) && GetLastError() == ERROR_IO_PENDING);
    CHECK(WriteFile(c.server, data, sizeof data, &sent, NULL));
    printf("two pending 2+3 sent=%lu\n", sent);
    CHECK(sent == 2 || sent == 5);
    CHECK(GetOverlappedResultEx(c.client, &op, &got, 1000, FALSE) && got == 2);
    if (sent == 2) CHECK(WriteFile(c.server, data, sizeof data, &sent, NULL) && sent == 3);
    CHECK(GetOverlappedResultEx(c.client, &second, &got, 1000, FALSE) && got == 3);
    CHECK(PeekNamedPipe(c.client, NULL, 0, NULL, &queued, NULL) && !queued);
    CHECK(CloseHandle(second.hEvent));

    struct read_gate g = {0};
    CHECK(gate_begin(&g, 0) == GATE_PROMPT && gate_finish(&g, 0, true));
    CHECK(!ReadFile(c.client, out, 1, NULL, &op) && GetLastError() == ERROR_IO_PENDING);
    CHECK(gate_active(&g, GATE_DEFAULT_MS - 1));
    CHECK(WriteFile(c.server, data, sizeof data, &sent, NULL) && sent == 1);
    CHECK(GetOverlappedResultEx(c.client, &op, &got, 1000, FALSE) && got == 1);
    CHECK(PeekNamedPipe(c.client, NULL, 0, NULL, &queued, NULL) && queued == 0);
    CHECK(!ReadFile(c.client, out, sizeof out, NULL, &op) && GetLastError() == ERROR_IO_PENDING);
    CHECK(!gate_active(&g, GATE_DEFAULT_MS));
    CHECK(DisconnectNamedPipe(c.server));
    CHECK(!GetOverlappedResultEx(c.client, &op, &got, 1000, FALSE) && !got && GetLastError() != WAIT_TIMEOUT);
    CHECK(CloseHandle(op.hEvent));
    puts("PASS cancelled read, partial delivery, no queued tail, pending read disconnected at simulated expiry");
    CHECK(CloseHandle(c.server) && CloseHandle(c.client));
}

static void wait_until(ULONGLONG start, ULONGLONG elapsed) {
    for (;;) {
        ULONGLONG age = GetTickCount64() - start;
        if (age >= elapsed) return;
        Sleep((DWORD)(elapsed - age));
    }
}

int main(int argc, char **argv) {
    HANDLE token;
    TOKEN_ELEVATION elevation;
    DWORD bytes;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token));
    CHECK(GetTokenInformation(token, TokenElevation, &elevation, sizeof elevation, &bytes));
    CHECK(!elevation.TokenIsElevated);
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc == 2 && !strcmp(argv[1], "--capacity")) {
        empty_probe(token,PIPE_TYPE_BYTE,false);
        empty_probe(token,PIPE_TYPE_BYTE,true);
        empty_probe(token,PIPE_TYPE_MESSAGE,false);
        empty_probe(token,PIPE_TYPE_MESSAGE,true);
        sync_empty_probe(token,PIPE_TYPE_BYTE,false);
        sync_empty_probe(token,PIPE_TYPE_BYTE,true);
        sync_empty_probe(token,PIPE_TYPE_MESSAGE,false);
        sync_empty_probe(token,PIPE_TYPE_MESSAGE,true);
        test_capacity(token, 0);
        test_capacity(token, 1);
        test_capacity(token, block_size);
        test_pending(token);
        test_message(token,0,0);
        test_message(token,2,0);
        test_message(token,2,2);
        test_message(token,2,3);
        test_message(token,2,32);
        test_message(token,5,32);
        test_message(token,32,0);
        test_sync_message(token,1);
        test_sync_message(token,2);
        test_sync_message(token,5);
        test_sync_message(token,32);
        CloseHandle(token);
        return 0;
    }
    if (argc == 2 && (!strcmp(argv[1], "--serve-path") || !strcmp(argv[1], "--direct") || !strcmp(argv[1], "--unlocked"))) {
        int rc = serve_path(token, strcmp(argv[1],"--serve-path") != 0, !strcmp(argv[1],"--unlocked"));
        CloseHandle(token);
        return rc;
    }
    if (argc > 2 || (argc == 2 && strcmp(argv[1], "--realtime"))) return 2;
    link_probe(token);
    mapping_counterexample();
    normal_close_counterexample(token);
    BYTE *page = VirtualAlloc(NULL, block_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page && VirtualLock(page, block_size));
    memset(page, 0x5a, block_size);
    struct channel buffered = channel_open(token, 1);
    struct channel revoked = channel_open(token, 2);
    struct channel idle = channel_open(token, 3);
    struct read_gate gate = {.window_ms = argc == 2 ? GATE_DEFAULT_MS : 1200};
    ULONGLONG start = GetTickCount64();
    CHECK(gate_begin(&gate, start) == GATE_PROMPT && gate_finish(&gate, start, true));
    CHECK(send_block(&buffered, &gate, page, 32));
    CHECK(send_block(&revoked, &gate, page, 32));
    DWORD got = 0;
    BYTE retained = 0;
    CHECK(ReadFile(revoked.client, &retained, 1, &got, NULL) && got == 1 && retained == 0x5a);
    DWORD queued = 0;
    CHECK(PeekNamedPipe(revoked.client, NULL, 0, NULL, &queued, NULL) && queued == 31);
    printf("start: non-elevated, locked page, session-only pipes, window=%llu ms\n",
           (unsigned long long)gate.window_ms);
    wait_until(start, gate.window_ms / 2);
    CHECK(gate_active(&gate, GetTickCount64()));
    wait_until(start, gate.window_ms);
    CHECK(!send_block(&idle, &gate, page, 1));
    SecureZeroMemory(page, block_size);
    CHECK(VirtualUnlock(page, block_size) && VirtualFree(page, 0, MEM_RELEASE));
    channel_revoke(&revoked);
    channel_revoke(&idle);
    CHECK(retained == 0x5a);
    BYTE late = 0;
    CHECK(ReadFile(buffered.client, &late, 1, &got, NULL) && got == 1 && late == 0x5a);
    puts("COUNTEREXAMPLE delayed disconnect: queued bytes readable after expiry and source wipe");
    channel_revoke(&buffered);
    struct channel fresh = channel_open(token, 4);
    CHECK(!send_block(&fresh, &gate, &late, 1));
    channel_revoke(&fresh);
    CHECK(CloseHandle(token));
    printf("PASS elapsed=%llu ms: expired sends refused; disconnect discarded unread bytes; "
           "old handle and reopen denied; prior client copy survived\n",
           (unsigned long long)(GetTickCount64() - start));
    return 0;
}
