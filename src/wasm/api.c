#include "../kdbx.h"
#include <stdlib.h>
#include <string.h>
#include <monocypher.h>
#include <emscripten.h>

// WASM cannot pin a page. Wipe allocations on release and discard the worker
// on lock, timeout and unexpected traps.
typedef union { max_align_t alignment; size_t n; } prefix;
EMSCRIPTEN_KEEPALIVE void *locked_alloc(size_t n) {
    if (n>512u*1024*1024) return NULL;
    prefix *p=calloc(1,sizeof *p+n);
    if (!p) return NULL;
    p->n=n;
    return p+1;
}
EMSCRIPTEN_KEEPALIVE void locked_free(void *p) {
    if (!p) return;
    prefix *h=(prefix *)p-1;
    crypto_wipe(h,h->n+sizeof *h);
    free(h);
}
void *locked_resize(void *p,size_t n) {
    void *q=locked_alloc(n);
    if (q && p) {
        size_t old=((prefix *)p)[-1].n;
        memcpy(q,p,n<old?n:old);
        locked_free(p);
    }
    return q;
}
#include "../database.inc"
