#ifndef LK_LOCKED_STREAM_H
#define LK_LOCKED_STREAM_H
#include <windows.h>
#include <objidl.h>

/* A successful unlock creates one private, single-use window. Re-unlocking
 * creates a new window. Never reattach old streams to a new window. */
typedef struct lk_window lk_window;
typedef struct lk_payload lk_payload;
/* Runs under the stream lock. A successful pin is paired with unpin.
 * Context must outlive window close. Do not reenter the guarded window. */
typedef struct {
    BOOL (*pin)(void *);
    void (*unpin)(void *);
    void *context;
} lk_read_guard;
HRESULT lk_payload_guard(lk_payload *payload, lk_read_guard guard);
typedef HRESULT (*lk_load)(void *context, lk_payload *payload);
/* Call once from load. Copies exactly length bytes to private locked pages. */
HRESULT lk_payload_set(lk_payload *payload, const BYTE *bytes, ULONG length);
/* No size metadata until the first nonempty read. Open with offset 0, length limit. */
HRESULT lk_window_variable(ULONG limit, DWORD ms, lk_load load, void *context, lk_window **out);
typedef HRESULT (*lk_fill)(void *context, BYTE *destination, ULONG length);

/* Fill writes directly to locked pages. The callback must not retain the pointer.
 * Supply 0 for the default 15-minute window. Time starts after fill succeeds. */
HRESULT lk_window_create(ULONG length, DWORD milliseconds, lk_fill fill,
                         void *context, lk_window **out);
/* Single attempt on the first nonempty in-range read. Length is public.
 * Keep context alive through close. Fill must not close its own window. */
HRESULT lk_window_defer(ULONG length, DWORD milliseconds, lk_fill fill,
                        void *context, lk_window **out);
HRESULT lk_stream_open(lk_window *window, ULONG offset, ULONG length, IStream **out);
void lk_window_lock(lk_window *window);
BOOL lk_window_active(lk_window *window);
ULONGLONG lk_window_deadline(lk_window *window);
/* A deferred fill may cap its lifetime at the vault's absolute tick deadline.
 * Zero cancels authorization. Later calls can only shorten this bound. */
void lk_window_bound(lk_window *window, ULONGLONG deadline);
/* Closing invalidates all streams and drops the owner's reference. */
void lk_window_close(lk_window *window);
#endif
