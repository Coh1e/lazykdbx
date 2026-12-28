/* Link-time instrumentation for the session_clock test executable only.
 * Actual KDBX authentication, decryption, parsing and CLI output are unchanged. */
#include <windows.h>
#include <stdlib.h>
#include "../src/kdbx.h"

static ULONGLONG tick;
static unsigned requests, wipes;
static unsigned consumed;

void test_auth_erased(const volatile byte *p,size_t n,bool password) {
    if (!n || (!password && n!=sizeof(vault_key))) exit(86);
    if (password!=(requests==1 || requests==4)) exit(87);
    for (size_t i=0;i<n;i++) if (p[i]) exit(88);
    ++consumed;
}

ULONGLONG lk_test_clock(void) { return tick; }

void lk_test_wipe(const volatile BYTE *p, ULONG n) {
    if (n!=sizeof(vault_key)) exit(80);
    for (ULONG i=0; i<n; ++i) if (p[i]) exit(81);
    ++wipes;
}

enum result __real_read_kdbx(slice, const slice *, vault_key *, query *);

enum result __wrap_read_kdbx(slice file, const slice *password, vault_key *key, query *q) {
    ++requests;
    if ((password!=NULL)!=(requests==1 || requests==4)) exit(82);
    if (wipes!=(requests==4 ? 1u : 0u)) exit(83);
    enum result result=__real_read_kdbx(file,password,key,q);
    if (consumed!=requests) exit(89);
    if (result!=OK || !q->used) exit(84);
    // Move time after successful parsing and before output authorization.
    switch (requests) {
    case 1: tick=120000; break;
    case 2: tick=120000+899999; break;
    case 3: tick=120000+900000; break;
    case 4: break;
    default: exit(85);
    }
    return result;
}
