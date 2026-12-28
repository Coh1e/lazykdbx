// Pause before final authorization and stdout. Shared references are still sealed.
#define _WIN32_WINNT 0x0a00
#include "../src/win32/share.h"
#include <stdio.h>

static bool decode_paused;
void test_progress(const char *stage,size_t bytes) {
    static bool paused;
    if (paused) {fputs("Unexpected continued processing\n",stderr);return;}
    char requested[16];
    DWORD n=GetEnvironmentVariableA("LK_TEST_PROGRESS",requested,sizeof requested);
    if (!n || n>=sizeof requested || strcmp(stage,requested)) return;
    paused=true;
    fprintf(stderr,"%s %zu\n",stage,bytes);
    fflush(stderr);
    (void)getchar();
}
void test_decode_pause(bool initial) {
    if (!GetEnvironmentVariableW(initial?L"LK_TEST_INITIAL":L"LK_TEST_REUSE",NULL,0)) return;
    decode_paused=true;
    fputs("Before verification\n",stderr);
    fflush(stderr);
    (void)getchar();
}
void test_decode_payload(void) {
    if (decode_paused) fputs("Unexpected payload decryption\n",stderr);
}

void test_source_read(DWORD bytes) {
    static bool paused;
    if (!GetEnvironmentVariableW(L"LK_TEST_PAUSE_READ",NULL,0)) return;
    if (paused) {fputs("Unexpected extra read\n",stderr);return;}
    if (bytes<65536) return;
    paused=true;
    fprintf(stderr,"Read %lu\n",bytes);
    fflush(stderr);
    (void)getchar();
}

bool __real_vault_digest(slice,byte[32]);
bool __wrap_vault_digest(slice data,byte hash[32]) {
    bool ok=__real_vault_digest(data,hash);
    static unsigned count;
    if (ok && GetEnvironmentVariableW(L"LK_TEST_PAUSE_BLOCK",NULL,0)) {
        /* The receiver checks the manifest first, then each block. */
        count++;
        if (count==2) {
            fputs("First block\n",stderr);
            fflush(stderr);
            if (getchar()!='!') return false;
        } else if (count>2) fputs("Extra block\n",stderr);
    }
    return ok;
}

enum result __real_output(query *,const release_guard *);

enum result __wrap_output(query *q,const release_guard *g) {
    if (g->owner && GetEnvironmentVariableW(L"LK_TEST_PEAK",NULL,0)) {
        extern size_t test_peak_pages;
        fprintf(stderr,"peak=%zu\n",test_peak_pages);
        return __real_output(q,g);
    }
    if (g->owner && q->uuid) {
        fputs("Pending\n",stderr);
        fflush(stderr);
        if (getchar()!='!') return IO_ERROR;
    }
    return __real_output(q,g);
}

// Simulate a reader descheduled after recording its request start, before
// connecting to the pipe. Only the delayed client sets the test variable.
bool __real_open_vault(vault_input *input,const WCHAR *path);
bool __wrap_open_vault(vault_input *input,const WCHAR *path) {
    if (GetEnvironmentVariableW(L"LK_TEST_DELAY_SOURCE",NULL,0)) {
        fputs("Before connect\n",stderr);
        fflush(stderr);
        if (getchar()!='!') return false;
    }
    return __real_open_vault(input,path);
}
