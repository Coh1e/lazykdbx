#define COBJMACROS
#include "../src/win32/locked_stream.h"
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #expr); exit(2); } } while (0)

#ifdef LK_TEST_WIPE
static HANDLE wiped;
void lk_test_wipe(const volatile BYTE *p, ULONG length) {
    for (ULONG i = 0; i < length; ++i) CHECK(p[i] == 0);
    if (wiped) CHECK(SetEvent(wiped));
}
#endif

static HRESULT fill(void *ctx, BYTE *out, ULONG len) {
    MEMORY_BASIC_INFORMATION memory;
    CHECK(VirtualQuery(out, &memory, sizeof memory) == sizeof memory);
    CHECK(memory.Type == MEM_PRIVATE && memory.State == MEM_COMMIT);
    PSAPI_WORKING_SET_EX_INFORMATION ws = {0};
    ws.VirtualAddress = out;
    CHECK(QueryWorkingSetEx(GetCurrentProcess(), &ws, sizeof ws));
    CHECK(ws.VirtualAttributes.Valid && ws.VirtualAttributes.Locked);
    memset(out, ctx ? *(BYTE *)ctx : 0, len);
    return ctx ? S_OK : E_ACCESSDENIED;
}

static void denied(IStream *s) {
    BYTE b = 0xa5;
    ULONG n = 7;
    STATSTG info;
    LARGE_INTEGER zero = {0};
    IStream *clone = NULL;
    CHECK(IStream_Read(s, &b, 1, &n) == STG_E_ACCESSDENIED && !n && b == 0xa5);
    CHECK(IStream_Seek(s, zero, STREAM_SEEK_SET, NULL) == STG_E_ACCESSDENIED);
    CHECK(IStream_Stat(s, &info, STATFLAG_NONAME) == STG_E_ACCESSDENIED);
    CHECK(IStream_Clone(s, &clone) == STG_E_ACCESSDENIED && !clone);
}

struct racing_reader {
    IStream *stream;
    HANDLE ready, stop;
    LONG successes;
};

static DWORD WINAPI read_loop(void *ctx) {
    struct racing_reader *race = ctx;
    BYTE b;
    LARGE_INTEGER zero = {0};
    for (;;) {
        HRESULT hr = IStream_Seek(race->stream, zero, STREAM_SEEK_SET, NULL);
        if (hr == STG_E_ACCESSDENIED) break;
        CHECK(hr == S_OK);
        hr = IStream_Read(race->stream, &b, 1, NULL);
        if (hr == STG_E_ACCESSDENIED) break;
        CHECK(hr == S_OK && b == 0x42);
        InterlockedIncrement(&race->successes);
        SetEvent(race->ready);
        if (WaitForSingleObject(race->stop, 1) == WAIT_OBJECT_0) break;
    }
    denied(race->stream);
    return 0;
}

struct prompt {
    HANDLE entered, resume;
    IStream *stream;
    LONG calls;
    HRESULT result;
    BYTE byte;
    ULONG got;
};

static HRESULT wait_fill(void *ctx, BYTE *out, ULONG len) {
    struct prompt *p = ctx;
    CHECK(InterlockedIncrement(&p->calls) == 1);
    CHECK(SetEvent(p->entered));
    CHECK(WaitForSingleObject(p->resume, 5000) == WAIT_OBJECT_0);
    memset(out, 'Q', len);
    return S_OK;
}

static DWORD WINAPI first_read(void *ctx) {
    struct prompt *p = ctx;
    p->result = IStream_Read(p->stream, &p->byte, 1, &p->got);
    return 0;
}

static void deferred_read(BOOL cancel) {
    struct prompt p = {0};
    p.entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    p.resume = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(p.entered && p.resume);
    lk_window *w = NULL;
    IStream *second = NULL;
    CHECK(lk_window_defer(64, 0, wait_fill, &p, &w) == S_OK);
    CHECK(lk_stream_open(w, 0, 64, &p.stream) == S_OK);
    CHECK(IStream_Clone(p.stream, &second) == S_OK);
    CHECK(!lk_window_active(w) && !lk_window_deadline(w) && !p.calls);
    HANDLE thread = CreateThread(NULL, 0, first_read, &p, 0, NULL);
    CHECK(thread && WaitForSingleObject(p.entered, 5000) == WAIT_OBJECT_0);
    BYTE byte = 0;
    ULONG n = 7;
    CHECK(!lk_window_active(w) && !lk_window_deadline(w));
    CHECK(IStream_Read(second, &byte, 1, &n) == STG_E_ACCESSDENIED && !n && !byte);
    if (cancel) lk_window_lock(w);
    ULONGLONG start = GetTickCount64();
    CHECK(SetEvent(p.resume));
    CHECK(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0);
    if (cancel) {
        CHECK(p.result == STG_E_ACCESSDENIED && !p.got && !p.byte);
        denied(second);
    } else {
        CHECK(p.result == S_OK && p.got == 1 && p.byte == 'Q');
        ULONGLONG end = lk_window_deadline(w);
        CHECK(end >= start + 900000 && end <= GetTickCount64() + 900000);
        CHECK(IStream_Read(second, &byte, 1, &n) == S_OK && n == 1 && byte == 'Q');
        CHECK(lk_window_deadline(w) == end);
    }
    CHECK(p.calls == 1);
    lk_window_close(w);
    denied(p.stream);
    IStream_Release(second);
    IStream_Release(p.stream);
    CloseHandle(thread);
    CloseHandle(p.entered);
    CloseHandle(p.resume);
}

static HRESULT variable_fill(void *ctx, lk_payload *payload) {
    ULONG size=*(ULONG *)ctx;
    if (size==1) return S_OK; /* No payload supplied. */
    BYTE data[8194];
    memset(data,0x63,sizeof data);
    HRESULT hr=lk_payload_set(payload,data,size);
    if (SUCCEEDED(hr)) CHECK(lk_payload_set(payload,data,1)==E_INVALIDARG);
    return hr;
}

static void variable_read(ULONG size) {
    lk_window *w=NULL;
    IStream *s=NULL;
    CHECK(lk_window_variable(8193,0,variable_fill,&size,&w)==S_OK);
    CHECK(lk_stream_open(w,1,8192,&s)==E_INVALIDARG);
    CHECK(lk_stream_open(w,0,8193,&s)==S_OK);
    BYTE out[8194]={0};
    ULONG n=0;
    HRESULT hr=IStream_Read(s,out,sizeof out,&n);
    if (size==1 || size>8193) {
        CHECK(hr==STG_E_ACCESSDENIED && !n && !out[0]);
        denied(s);
    } else {
        CHECK(hr==S_FALSE && n==size && !out[n]);
        for (ULONG i=0;i<n;i++) CHECK(out[i]==0x63);
        STATSTG st={0};
        CHECK(IStream_Stat(s,&st,STATFLAG_NONAME)==S_OK && st.cbSize.QuadPart==size);
    }
    lk_window_close(w);
    denied(s);
    IStream_Release(s);
}

struct slow_guard {
    BYTE destination, observed;
    int pins, releases;
    BOOL slow_release;
};
static BOOL slow_pin(void *ctx) {
    struct slow_guard *g=ctx;
    g->pins++;
    if(!g->slow_release) Sleep(250);
    return TRUE;
}
static void observe_release(void *ctx) {
    struct slow_guard *g=ctx;
    g->releases++;
    g->observed=g->destination;
    if(g->slow_release) Sleep(250);
}
static HRESULT guarded_load(void *ctx,lk_payload *payload) {
    lk_read_guard guard={slow_pin,observe_release,ctx};
    CHECK(lk_payload_guard(payload,guard)==S_OK);
    return lk_payload_set(payload,(const BYTE *)"X",1);
}
static void guard_expiry(BOOL slow_release) {
    struct slow_guard g={.destination=0xa5,.slow_release=slow_release};
    lk_window *w=NULL;
    IStream *s=NULL,*clone=NULL;
    ULONG got=7;
    CHECK(lk_window_variable(1,100,guarded_load,&g,&w)==S_OK);
    CHECK(lk_stream_open(w,0,1,&s)==S_OK);
    CHECK(IStream_Clone(s,&clone)==S_OK);
    CHECK(IStream_Read(s,&g.destination,1,&got)==STG_E_ACCESSDENIED && !got);
    CHECK(g.pins==1 && g.releases==1);
    CHECK(g.observed==(slow_release?'X':0xa5));
    CHECK(g.destination==(slow_release?0:0xa5));
    denied(s);
    denied(clone);
    IStream_Release(clone);
    IStream_Release(s);
    lk_window_close(w);
}
int main(void) {
    guard_expiry(FALSE);
    guard_expiry(TRUE);
    puts("PASS expiry during pin prevents copy, expiry during release wipes output");
    variable_read(0);
    variable_read(1);
    variable_read(8193);
    variable_read(8194);
    puts("PASS empty, missing, multi-page and oversized variable payloads");
    deferred_read(FALSE);
    deferred_read(TRUE);
    puts("PASS deferred first read, concurrent denial, shared fixed deadline, prompt cancellation");
    HANDLE token;
    TOKEN_ELEVATION elevation;
    DWORD size;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token));
    CHECK(GetTokenInformation(token, TokenElevation, &elevation, sizeof elevation, &size));
    CHECK(!elevation.TokenIsElevated);
    CloseHandle(token);

    BYTE marker = 0x41;
    IO_COUNTERS before, after;
    CHECK(GetProcessIoCounters(GetCurrentProcess(), &before));
    lk_window *w = NULL;
    CHECK(lk_window_create(128, 0, fill, NULL, &w) == E_ACCESSDENIED && !w);
    CHECK(lk_window_create(128, 500, fill, &marker, &w) == S_OK);
    IStream *s = NULL, *clone = NULL, *other = NULL;
    CHECK(lk_stream_open(w, 120, 9, &s) == E_INVALIDARG && !s);
    CHECK(lk_stream_open(w, 0, 32, &s) == S_OK);
    CHECK(lk_stream_open(w, 32, 96, &other) == S_OK);
    BYTE data[32] = {0};
    ULONG count = 0;
    CHECK(IStream_Read(s, data, 8, &count) == S_OK && count == 8 && data[0] == marker);
    CHECK(IStream_Clone(s, &clone) == S_OK);
    CHECK(IStream_Read(clone, data, 32, &count) == S_FALSE && count == 24);
    CHECK(IStream_Write(s, data, 1, &count) == STG_E_ACCESSDENIED && !count);
    ULARGE_INTEGER requested = {.QuadPart = 10};
    CHECK(IStream_CopyTo(s, other, requested, NULL, NULL) == STG_E_ACCESSDENIED);
    LARGE_INTEGER back = {.QuadPart = -9};
    CHECK(IStream_Seek(s, back, STREAM_SEEK_CUR, NULL) == STG_E_INVALIDFUNCTION);
    Sleep(310);
    CHECK(IStream_Read(other, data, 1, &count) == S_OK && count == 1);
    Sleep(250);
    denied(s);
    denied(clone);
    denied(other);
    IStream *fresh = NULL;
    CHECK(lk_stream_open(w, 0, 32, &fresh) == STG_E_ACCESSDENIED && !fresh);
    lk_window_close(w);
    CHECK(data[0] == 0x41); /* Caller copies cannot be revoked. */
    CHECK(GetProcessIoCounters(GetCurrentProcess(), &after));
    printf("private stream process write delta: %llu operations, %llu bytes\n",
           after.WriteOperationCount - before.WriteOperationCount,
           after.WriteTransferCount - before.WriteTransferCount);
    puts("PASS private locked pages, bounds, clone, read-only, fixed timeout, retained client copy");

    marker = 0x42;
    CHECK(lk_window_create(128, 0, fill, &marker, &w) == S_OK);
    CHECK(lk_stream_open(w, 0, 32, &fresh) == S_OK);
    CHECK(IStream_Read(fresh, data, 1, &count) == S_OK && data[0] == marker);
    denied(s);
    denied(clone);
    denied(other);
    IStream_Release(s);
    IStream_Release(clone);
    IStream_Release(other);
    struct racing_reader race = {fresh, CreateEventW(NULL, TRUE, FALSE, NULL),
                                 CreateEventW(NULL, TRUE, FALSE, NULL), 0};
    CHECK(race.ready && race.stop);
    HANDLE thread = CreateThread(NULL, 0, read_loop, &race, 0, NULL);
    CHECK(thread && WaitForSingleObject(race.ready, 5000) == WAIT_OBJECT_0);
    lk_window_lock(w);
    lk_window_close(w);
    SetEvent(race.stop);
    CHECK(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0 && race.successes > 0);
    CloseHandle(thread);
    CloseHandle(race.ready);
    CloseHandle(race.stop);
    denied(fresh);
    IStream_Release(fresh);
    puts("PASS separate generations, explicit lock during concurrent reads, owner close");
#ifdef LK_TEST_WIPE
    wiped = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(wiped);
    ULONGLONG start = GetTickCount64();
    CHECK(lk_window_create(4096, 250, fill, &marker, &w) == S_OK);
    CHECK(WaitForSingleObject(wiped, 5000) == WAIT_OBJECT_0);
    CHECK(GetTickCount64() - start >= 250);
    lk_window_close(w);
    CloseHandle(wiped);
    puts("PASS idle timer erased every byte before VirtualUnlock without a reader");
#endif
    return 0;
}
