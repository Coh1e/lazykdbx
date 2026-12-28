#define _WIN32_WINNT 0x0a00
#include "../src/win32/share.h"
#include <dpapi.h>
#include <assert.h>
#include <stdio.h>
#include <wchar.h>

static int alive,draws,checks,deny;
static bool changed,key;
static const char entry_id[]="0123456789abcdef0123456789abcdef";
static int reference_reads,swap_at;
bool read_reference(const WCHAR *path,char uuid[33],bool *draft) {
    (void)path;(void)draft;
    memcpy(uuid,entry_id,sizeof entry_id);
    if (++reference_reads==swap_at) uuid[0]='1';
    return true;
}
void *locked_alloc(size_t n) { ++alive; return calloc(1,n); }
void locked_free(void *p) { if (p) --alive; free(p); }
bool can_release(const release_guard *g) { (void)g; return ++checks!=deny; }
bool open_vault(vault_input *v,const WCHAR *s) { (void)v; (void)s; return true; }
void close_vault(vault_input *v) { (void)v; }
enum result load_guarded_source(const vault_input *v,const WCHAR *path,slice *out,const release_guard *g) {
    (void)g;
    (void)v;(void)path;(void)out;
    abort(); /* single-file fixture never loads directory objects */
}
bool read_version(const vault_input *v,vault_version *out) {
    (void)v;
    memset(out,0,sizeof *out);
    out->changed=changed;
    return true;
}
static DWORD padded(DWORD n) { return (n+15)&~15u; }
static SHORT space(int code) { assert(code==VK_SPACE); return key ? (SHORT)0x8000 : 0; }
static int capture(HDC dc,const WCHAR *s,int n,RECT *r,UINT flags) {
    (void)dc;(void)r;
    assert((flags&DT_NOPREFIX) && n==5 && !wmemcmp(s,L"密&abc",5));
    ++draws;
    return 1;
}
#define GetAsyncKeyState space
#define DrawTextW capture
#include "../src/win32/peek.h"
int main(void) {
    byte data[16]="密&abc",original[16];
    assert(CryptProtectMemory(data,sizeof data,CRYPTPROTECTMEMORY_SAME_LOGON));
    memcpy(original,data,sizeof data);
    query q={.data=data,.used=7,.uuid=entry_id};
    vault_version v={0};
    release_guard g={.stop=CreateEventW(NULL,TRUE,FALSE,NULL)};
    assert(g.stop && peek_field(&q,&g,L"",&v,L"test")==EXPIRED);
    peek_state p={.guard=&g,.version=&v,.sealed=&q,.reveal=true,.reference=L"test"};
    peek_draw(&p,NULL,NULL);
    assert(!draws && !alive);
    key=true;
    for (int i=1;i<=3;i++) {
        peek_draw(&p,NULL,NULL);
        assert(draws==i && !alive && !memcmp(data,original,sizeof data));
    }
    deny=checks+3;
    peek_draw(&p,NULL,NULL);
    assert(draws==3 && p.result==EXPIRED && !alive);
    p.result=OK;
    swap_at=reference_reads+2;
    peek_draw(&p,NULL,NULL);
    assert(draws==3 && !alive && p.result==CHANGED && WaitForSingleObject(g.stop,0)==WAIT_OBJECT_0);
    assert(ResetEvent(g.stop));
    p.result=OK;
    changed=true;
    peek_draw(&p,NULL,NULL);
    assert(draws==3 && !alive && p.result==CHANGED && WaitForSingleObject(g.stop,0)==WAIT_OBJECT_0);
    CloseHandle(g.stop);
    puts("PASS protected peek repaint, key release, late expiry and version mismatch");
}
