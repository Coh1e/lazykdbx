#define COBJMACROS
#include "../src/win32/locked_stream.h"
#include <assert.h>
#include <stdio.h>

/* These timestamps are independent of the implementation's default constant. */
static ULONGLONG tick;
static BOOL advance_after_check;
ULONGLONG lk_test_clock(void) {
    ULONGLONG value = tick;
    if (advance_after_check) ++tick;
    return value;
}

static HRESULT fill(void *context, BYTE *destination, ULONG length) {
    (void)context;
    tick = 120000; /* time spent entering credentials must not count */
    memset(destination, 0x36, length);
    return S_OK;
}

static void check_boundary(BOOL cross_during_copy) {
    tick = 0;
    advance_after_check = FALSE;
    lk_window *window = NULL;
    IStream *stream = NULL;
    assert(lk_window_create(256, 0, fill, NULL, &window) == S_OK);
    assert(lk_stream_open(window, 0, 256, &stream) == S_OK);
    ULONG count = 0;
    BYTE result[16];
    tick = 1019999;
    assert(IStream_Read(stream, result, sizeof result, &count) == S_OK);
    assert(count == sizeof result && result[0] == 0x36);
    if (cross_during_copy) advance_after_check = TRUE;
    else tick = 1020000;
    memset(result, 0x88, sizeof result);
    assert(IStream_Read(stream, result, sizeof result, &count) == STG_E_ACCESSDENIED);
    assert(!count);
    for (size_t i = 0; i < sizeof result; ++i)
        assert(result[i] == (cross_during_copy ? 0 : 0x88));
    tick = 120001;
    assert(IStream_Read(stream, result, 1, &count) == STG_E_ACCESSDENIED);
    assert(!count);
    IStream_Release(stream);
    lk_window_close(window);
}

static void check_bound(ULONGLONG end) {
    tick=0;
    advance_after_check=FALSE;
    lk_window *w=NULL;
    IStream *s=NULL;
    assert(lk_window_defer(256,0,fill,NULL,&w)==S_OK);
    assert(lk_stream_open(w,0,256,&s)==S_OK);
    lk_window_bound(w,end);
    lk_window_bound(w,end+500000);
    BYTE b=0;
    ULONG n=0;
    if (end>120000) {
        assert(IStream_Read(s,&b,1,&n)==S_OK && b==0x36);
        assert(lk_window_deadline(w)==end);
        lk_window_bound(w,end-1);
        assert(lk_window_deadline(w)==end-1);
        tick=end-1;
        b=0;
    }
    assert(IStream_Read(s,&b,1,&n)==STG_E_ACCESSDENIED && !n && !b);
    assert(!lk_window_deadline(w));
    IStream_Release(s);
    lk_window_close(w);
}

static BOOL pin_test(void *ctx) {
    int *calls=ctx;
    assert(++*calls==1);
    return TRUE;
}
static void release_test(void *ctx) {
    int *calls=ctx;
    assert(++*calls==2);
    tick+=900000;
}
static HRESULT guarded_load(void *ctx, lk_payload *p) {
    BYTE value=7;
    assert(lk_payload_guard(p,(lk_read_guard){pin_test,release_test,ctx})==S_OK);
    return lk_payload_set(p,&value,1);
}
static void guarded_expiry(void) {
    tick=100;
    advance_after_check=FALSE;
    lk_window *w=NULL;
    IStream *s=NULL;
    int calls=0;
    assert(lk_window_variable(1,0,guarded_load,&calls,&w)==S_OK);
    assert(lk_stream_open(w,0,1,&s)==S_OK);
    BYTE value=0xaa;
    ULONG n=1;
    assert(IStream_Read(s,&value,1,&n)==STG_E_ACCESSDENIED);
    assert(calls==2 && !value && !n);
    IStream_Release(s);
    lk_window_close(w);
}

int main(void) {
    guarded_expiry();
    puts("PASS deadline crossed during source guard release wipes output");
    check_bound(0);
    check_bound(120000);
    check_bound(120100);
    puts("PASS absolute vault deadline, no extension, cancellation and expiry during fill");
    check_boundary(FALSE);
    check_boundary(TRUE);
    lk_window *window = NULL;
    IStream *stream = NULL;
    assert(lk_window_create(256, 0, fill, NULL, &window) == S_OK);
    assert(lk_stream_open(window, 0, 256, &stream) == S_OK);
    tick = 119999; /* Earlier than the successful fill. */
    BYTE byte = 0x88;
    ULONG count = 1;
    assert(IStream_Read(stream, &byte, 1, &count) == STG_E_ACCESSDENIED);
    assert(!count && byte == 0x88);
    tick = 120001;
    assert(IStream_Read(stream, &byte, 1, &count) == STG_E_ACCESSDENIED);
    IStream_Release(stream);
    lk_window_close(window);
    puts("PASS no timer: 899999 ms, 900000 ms, crossing during copy, no resurrection");
    return 0;
}
