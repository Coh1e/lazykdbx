#define _WIN32_WINNT 0x0601
#include "locked_stream.h"
#include "../read_gate.h"
#include <stdlib.h>

#ifdef LK_TEST_CLOCK
/* Deterministic tests with no timer callback. A stale read must fail on its own. */
ULONGLONG lk_test_clock(void);
#define now_ms lk_test_clock
#else
#define now_ms GetTickCount64
#endif

struct lk_payload {
    lk_read_guard guard;
    BYTE *bytes;
    ULONG used, limit;
    BOOL supplied;
};

struct lk_window {
    lk_read_guard guard;
    SRWLOCK lock;
    LONG references;
    struct read_gate gate;
    PTP_TIMER timer;
    CONDITION_VARIABLE finished;
    BOOL pending;
    lk_fill fill;
    lk_load load;
    ULONGLONG bound;
    void *context;
    BYTE *bytes;
    ULONG length, used;
};

struct reader {
    IStream iface;
    LONG references;
    lk_window *window;
    ULONG offset, length;
    ULONGLONG position;
};

static void wipe_locked(lk_window *w) {
    w->pending = FALSE;
    w->context = NULL;
    gate_lock(&w->gate);
    if (w->gate.prompting) return; /* The filling thread owns the buffer. */
    if (!w->bytes) return;
    SecureZeroMemory(w->bytes, w->used);
#ifdef LK_TEST_WIPE
    extern void lk_test_wipe(const volatile BYTE *, ULONG);
    lk_test_wipe(w->bytes, w->used);
#endif
    VirtualUnlock(w->bytes, w->used);
    VirtualFree(w->bytes, 0, MEM_RELEASE);
    w->bytes = NULL;
}

/* The timer is for reclamation. It is never the authorization check. */
static BOOL active_locked(lk_window *w) {
    if (w->pending || w->gate.prompting) return FALSE;
    ULONGLONG now = now_ms();
    if (now < w->bound && gate_active(&w->gate, now)) return TRUE;
    wipe_locked(w);
    return FALSE;
}

static void schedule_locked(lk_window *w) {
    if (w->bound <= w->gate.opened_at) {
        wipe_locked(w);
        return;
    }
    ULONGLONG remaining = w->bound - w->gate.opened_at;
    if (remaining < w->gate.window_ms) w->gate.window_ms = remaining;
    ULONGLONG age = now_ms() - w->gate.opened_at;
    if (age >= w->gate.window_ms) {
        wipe_locked(w);
        return;
    }
#ifndef LK_TEST_CLOCK
    LARGE_INTEGER due;
    due.QuadPart = -(LONGLONG)(w->gate.window_ms - age) * 10000;
    FILETIME time = {due.LowPart, (DWORD)due.HighPart};
    SetThreadpoolTimer(w->timer, &time, 0, 0);
#endif
}

static void CALLBACK expire(PTP_CALLBACK_INSTANCE instance, void *data, PTP_TIMER timer) {
    (void)instance;
    (void)timer;
    lk_window *w = data;
    AcquireSRWLockExclusive(&w->lock);
    if (active_locked(w)) schedule_locked(w);
    ReleaseSRWLockExclusive(&w->lock);
}

static void drop(lk_window *w) {
    if (InterlockedDecrement(&w->references) == 0) free(w);
}

BOOL lk_window_active(lk_window *w) {
    if (!w) return FALSE;
    AcquireSRWLockExclusive(&w->lock);
    BOOL active = active_locked(w);
    ReleaseSRWLockExclusive(&w->lock);
    return active;
}

ULONGLONG lk_window_deadline(lk_window *w) {
    AcquireSRWLockExclusive(&w->lock);
    ULONGLONG end = active_locked(w) ? w->gate.opened_at + w->gate.window_ms : 0;
    ReleaseSRWLockExclusive(&w->lock);
    return end;
}

void lk_window_bound(lk_window *w, ULONGLONG deadline) {
    AcquireSRWLockExclusive(&w->lock);
    if (deadline < w->bound) {
        w->bound = deadline;
        if (deadline <= now_ms()) wipe_locked(w);
        else if (w->gate.open) schedule_locked(w);
    }
    ReleaseSRWLockExclusive(&w->lock);
}

void lk_window_lock(lk_window *w) {
    AcquireSRWLockExclusive(&w->lock);
    wipe_locked(w);
    ReleaseSRWLockExclusive(&w->lock);
}

void lk_window_close(lk_window *w) {
    if (!w) return;
    AcquireSRWLockExclusive(&w->lock);
    wipe_locked(w);
    while (w->gate.prompting)
        SleepConditionVariableSRW(&w->finished, &w->lock, INFINITE, 0);
    ReleaseSRWLockExclusive(&w->lock);
    SetThreadpoolTimer(w->timer, NULL, 0, 0);
    WaitForThreadpoolTimerCallbacks(w->timer, TRUE);
    CloseThreadpoolTimer(w->timer);
    drop(w);
}

static HRESULT prepare(ULONG length, DWORD ms, lk_fill fill, lk_load load, void *context, lk_window **out) {
    if (!out) return E_POINTER;
    *out = NULL;
    if ((!fill && !load) || !length) return E_INVALIDARG;
    lk_window *w = calloc(1, sizeof *w);
    if (!w) return E_OUTOFMEMORY;
    InitializeSRWLock(&w->lock);
    InitializeConditionVariable(&w->finished);
    w->references = 1;
    w->bound = UINT64_MAX;
    w->gate.window_ms = ms ? ms : GATE_DEFAULT_MS;
    w->timer = CreateThreadpoolTimer(expire, w, NULL);
    if (!w->timer) {
        free(w);
        return E_OUTOFMEMORY;
    }
    w->length = length;
    w->pending = TRUE;
    w->fill = fill;
    w->load = load;
    w->context = context;
    *out = w;
    return S_OK;
}

HRESULT lk_window_defer(ULONG length, DWORD ms, lk_fill fill, void *context, lk_window **out) {
    return prepare(length, ms, fill, NULL, context, out);
}

HRESULT lk_window_variable(ULONG limit, DWORD ms, lk_load load, void *context, lk_window **out) {
    return prepare(limit, ms, NULL, load, context, out);
}

static HRESULT allocate_payload(lk_payload *p, ULONG size) {
    if (p->supplied || size > p->limit) return E_INVALIDARG;
    if (size) {
        BYTE *bytes = VirtualAlloc(NULL, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!bytes || !VirtualLock(bytes, size)) {
            HRESULT hr = HRESULT_FROM_WIN32(GetLastError());
            if (bytes) VirtualFree(bytes, 0, MEM_RELEASE);
            return FAILED(hr) ? hr : E_OUTOFMEMORY;
        }
        p->bytes = bytes;
    }
    p->used = size;
    p->supplied = TRUE;
    return S_OK;
}

HRESULT lk_payload_guard(lk_payload *p, lk_read_guard guard) {
    if (!p || !guard.pin || !guard.unpin) return E_INVALIDARG;
    p->guard = guard;
    return S_OK;
}

HRESULT lk_payload_set(lk_payload *p, const BYTE *bytes, ULONG length) {
    if (!p || (!bytes && length)) return E_POINTER;
    HRESULT hr = allocate_payload(p, length);
    if (SUCCEEDED(hr) && length) memcpy(p->bytes, bytes, length);
    return hr;
}

/* Called with the lock held. Don't queue competing readers behind a prompt. */
static HRESULT start_locked(lk_window *w) {
    void *context = w->context;
    w->pending = FALSE;
    w->context = NULL;
    gate_begin(&w->gate, now_ms());
    ReleaseSRWLockExclusive(&w->lock);
    lk_payload p = {.limit = w->length};
    HRESULT hr;
    if (w->load) hr = w->load(context, &p);
    else {
        hr = allocate_payload(&p, w->length);
        if (SUCCEEDED(hr)) hr = w->fill(context, p.bytes, p.used);
    }
    if (!p.supplied && SUCCEEDED(hr)) hr = E_FAIL;
    AcquireSRWLockExclusive(&w->lock);
    w->bytes = p.bytes;
    w->guard = p.guard;
    w->used = p.used;
    WakeAllConditionVariable(&w->finished);
    if (!gate_finish(&w->gate, now_ms(), hr == S_OK)) {
        wipe_locked(w);
        return FAILED(hr) ? hr : E_ACCESSDENIED;
    }
    schedule_locked(w);
    return w->gate.open ? S_OK : STG_E_ACCESSDENIED;
}

HRESULT lk_window_create(ULONG length, DWORD ms, lk_fill fill, void *context, lk_window **out) {
    HRESULT hr = lk_window_defer(length, ms, fill, context, out);
    if (FAILED(hr)) return hr;
    lk_window *w = *out;
    AcquireSRWLockExclusive(&w->lock);
    hr = start_locked(w);
    ReleaseSRWLockExclusive(&w->lock);
    if (FAILED(hr)) {
        *out = NULL;
        lk_window_close(w);
    }
    return hr;
}

static struct reader *reader(IStream *self) {
    return CONTAINING_RECORD(self, struct reader, iface);
}

static ULONG STDMETHODCALLTYPE add_ref(IStream *self) {
    return InterlockedIncrement(&reader(self)->references);
}

static ULONG STDMETHODCALLTYPE release(IStream *self) {
    struct reader *r = reader(self);
    LONG n = InterlockedDecrement(&r->references);
    if (!n) {
        drop(r->window);
        free(r);
    }
    return n;
}

static HRESULT STDMETHODCALLTYPE query(IStream *self, REFIID iid, void **out) {
    if (!out) return E_POINTER;
    *out = NULL;
    if (!IsEqualIID(iid, &IID_IUnknown) && !IsEqualIID(iid, &IID_ISequentialStream) &&
        !IsEqualIID(iid, &IID_IStream)) return E_NOINTERFACE;
    add_ref(self);
    *out = self;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE read_bytes(IStream *self, void *dst, ULONG size, ULONG *got) {
    struct reader *r = reader(self);
    lk_window *w = r->window;
    if (got) *got = 0;
    if (!dst && size) return STG_E_INVALIDPOINTER;
    HRESULT hr = STG_E_ACCESSDENIED;
    AcquireSRWLockExclusive(&w->lock);
    if (w->pending) {
        if (!size || r->position >= r->length) {
            ReleaseSRWLockExclusive(&w->lock);
            return size ? S_FALSE : S_OK;
        }
        start_locked(w);
    }
    if (active_locked(w)) {
        ULONG length = w->load ? w->used : r->length;
        ULONG left = r->position < length ? length - (ULONG)r->position : 0;
        ULONG n = size < left ? size : left;
        BOOL guarded = n && w->guard.pin;
        if (guarded && !w->guard.pin(w->guard.context)) {
            wipe_locked(w);
            ReleaseSRWLockExclusive(&w->lock);
            return STG_E_ACCESSDENIED;
        }
        /* Source verification can consume the remaining authorization time. */
        if (guarded && !active_locked(w)) {
            w->guard.unpin(w->guard.context);
            ReleaseSRWLockExclusive(&w->lock);
            return STG_E_ACCESSDENIED;
        }
        if (n) memcpy(dst, w->bytes + r->offset + r->position, n);
        if (guarded) w->guard.unpin(w->guard.context);
        if (!active_locked(w)) {
            if (n) SecureZeroMemory(dst, n);
        } else {
            r->position += n;
            if (got) *got = n;
            hr = n == size ? S_OK : S_FALSE;
        }
    }
    ReleaseSRWLockExclusive(&w->lock);
    return hr;
}

static HRESULT STDMETHODCALLTYPE seek(IStream *self, LARGE_INTEGER move, DWORD origin,
                                      ULARGE_INTEGER *out) {
    struct reader *r = reader(self);
    lk_window *w = r->window;
    HRESULT hr = STG_E_ACCESSDENIED;
    AcquireSRWLockExclusive(&w->lock);
    if (w->pending && w->load && origin == STREAM_SEEK_END) {
        hr = STG_E_INVALIDFUNCTION;
    } else if (w->pending || active_locked(w)) {
        ULONGLONG base = origin == STREAM_SEEK_CUR ? r->position :
                         origin == STREAM_SEEK_END ? (w->load ? w->used : r->length) : 0;
        ULONGLONG next = base + (ULONGLONG)move.QuadPart;
        if (origin > STREAM_SEEK_END || (move.QuadPart < 0 ? next > base : next < base))
            hr = STG_E_INVALIDFUNCTION;
        else {
            r->position = next;
            if (out) out->QuadPart = next;
            hr = S_OK;
        }
    }
    ReleaseSRWLockExclusive(&w->lock);
    return hr;
}

static HRESULT STDMETHODCALLTYPE describe(IStream *self, STATSTG *out, DWORD flags) {
    (void)flags;
    if (!out) return STG_E_INVALIDPOINTER;
    struct reader *r = reader(self);
    ZeroMemory(out, sizeof *out);
    AcquireSRWLockExclusive(&r->window->lock);
    if (r->window->pending && r->window->load) {
        ReleaseSRWLockExclusive(&r->window->lock);
        return STG_E_INVALIDFUNCTION;
    }
    BOOL ok = r->window->pending || active_locked(r->window);
    if (ok) {
        out->type = STGTY_STREAM;
        out->cbSize.QuadPart = r->window->load ? r->window->used : r->length;
        out->grfMode = STGM_READ;
    }
    ReleaseSRWLockExclusive(&r->window->lock);
    return ok ? S_OK : STG_E_ACCESSDENIED;
}

static HRESULT STDMETHODCALLTYPE duplicate(IStream *self, IStream **out) {
    struct reader *r = reader(self);
    AcquireSRWLockExclusive(&r->window->lock);
    ULONGLONG pos = r->position;
    ReleaseSRWLockExclusive(&r->window->lock);
    HRESULT hr = lk_stream_open(r->window, r->offset, r->length, out);
    if (SUCCEEDED(hr)) reader(*out)->position = pos;
    return hr;
}

/* No automatic spooling or arbitrary destination writes. */
static HRESULT STDMETHODCALLTYPE copy_to(IStream *s, IStream *dst, ULARGE_INTEGER size,
                                          ULARGE_INTEGER *in, ULARGE_INTEGER *out) {
    (void)s; (void)dst; (void)size;
    if (in) in->QuadPart = 0;
    if (out) out->QuadPart = 0;
    return STG_E_ACCESSDENIED;
}
static HRESULT STDMETHODCALLTYPE write_bytes(IStream *s, const void *p, ULONG n, ULONG *out) {
    (void)s; (void)p; (void)n;
    if (out) *out = 0;
    return STG_E_ACCESSDENIED;
}
static HRESULT STDMETHODCALLTYPE resize(IStream *s, ULARGE_INTEGER n) {
    (void)s; (void)n; return STG_E_ACCESSDENIED;
}
static HRESULT STDMETHODCALLTYPE commit(IStream *s, DWORD flags) {
    (void)s; (void)flags; return STG_E_ACCESSDENIED;
}
static HRESULT STDMETHODCALLTYPE revert(IStream *s) {
    (void)s; return STG_E_INVALIDFUNCTION;
}
static HRESULT STDMETHODCALLTYPE region(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD mode) {
    (void)s; (void)a; (void)b; (void)mode; return STG_E_INVALIDFUNCTION;
}

static IStreamVtbl methods = {
    query, add_ref, release, read_bytes, write_bytes, seek, resize, copy_to, commit, revert,
    region, region, describe, duplicate
};

HRESULT lk_stream_open(lk_window *w, ULONG offset, ULONG length, IStream **out) {
    if (!out) return E_POINTER;
    *out = NULL;
    if (!w || offset > w->length || length > w->length - offset) return E_INVALIDARG;
    if (w->load && (offset || length != w->length)) return E_INVALIDARG;
    struct reader *r = calloc(1, sizeof *r);
    if (!r) return E_OUTOFMEMORY;
    AcquireSRWLockExclusive(&w->lock);
    BOOL ok = w->pending || active_locked(w);
    if (ok) InterlockedIncrement(&w->references);
    ReleaseSRWLockExclusive(&w->lock);
    if (!ok) {
        free(r);
        return STG_E_ACCESSDENIED;
    }
    r->iface.lpVtbl = &methods;
    r->references = 1;
    r->window = w;
    r->offset = offset;
    r->length = length;
    *out = &r->iface;
    return S_OK;
}
