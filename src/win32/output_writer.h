#pragma once
#include <wincrypt.h>
typedef struct {
    HANDLE out;
    byte *bytes;
    wchar_t *text;
    DWORD length;
    const release_guard *guard;
    bool attempted,convert;
    DWORD sealed;
    volatile LONG state;
} output_writer;

enum { OUTPUT_IDLE, OUTPUT_IN_USE, OUTPUT_ERASED };
// A filesystem may defer cancellation until a server responds. Never wait
// for that response to erase an idle field, or mutate a pending I/O buffer.
static void erase_idle_output(output_writer *w) {
    if (InterlockedCompareExchange(&w->state,OUTPUT_ERASED,OUTPUT_IDLE)!=OUTPUT_IDLE) return;
    if (w->sealed) SecureZeroMemory(w->bytes,w->sealed);
    else if (w->text && !w->convert) SecureZeroMemory(w->text,w->length*sizeof *w->text);
    else SecureZeroMemory(w->bytes,w->length);
#ifdef LK_TEST_READ_PAUSE
    if (GetEnvironmentVariableW(L"LK_TEST_ERASE_OUTPUT",NULL,0)) {
        fputs(w->sealed?"Erased sealed output\n":"Erased output\n",stderr);
        fflush(stderr);
    }
#endif
}

static DWORD WINAPI write_output(void *arg) {
    output_writer *w=arg;
    release_guard clock=*w->guard;
    clock.reference=NULL;
    DWORD pos=0;
    while (pos<w->length) {
        if (!can_release(w->guard)) return EXPIRED;
        if (InterlockedCompareExchange(&w->state,OUTPUT_IN_USE,OUTPUT_IDLE)!=OUTPUT_IDLE)
            return EXPIRED;
        if (!can_release(&clock)) {
            InterlockedExchange(&w->state,OUTPUT_IDLE);
            return EXPIRED;
        }
        if (w->sealed) {
            if (!CryptUnprotectMemory(w->bytes,w->sealed,CRYPTPROTECTMEMORY_SAME_LOGON)) {
                SecureZeroMemory(w->bytes,w->sealed);
                InterlockedExchange(&w->state,OUTPUT_ERASED);
                return IO_ERROR;
            }
            w->sealed=0;
        }
        if (w->convert) {
            int len=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,(char *)w->bytes,
                                        w->length,w->text,w->length);
            SecureZeroMemory(w->bytes,w->length);
            if (!len) {
                SecureZeroMemory(w->text,w->length*sizeof *w->text);
                InterlockedExchange(&w->state,OUTPUT_ERASED);
                return IO_ERROR;
            }
            w->length=(DWORD)len;
            w->convert=false;
        }
        if (!can_release(&clock)) {
            InterlockedExchange(&w->state,OUTPUT_IDLE);
            erase_idle_output(w);
            return EXPIRED;
        }
        DWORD count=0, size=min(w->length-pos,4096u);
        if (w->text && pos+size<w->length && IS_HIGH_SURROGATE(w->text[pos+size-1]))
            --size;
        w->attempted=true;
        BOOL ok=w->text ? WriteConsoleW(w->out,w->text+pos,size,&count,NULL)
                        : WriteFile(w->out,w->bytes+pos,size,&count,NULL);
        InterlockedExchange(&w->state,OUTPUT_IDLE);
        if (!can_release(w->guard)) return EXPIRED;
        if (!ok || !count || count>size || (w->text && count!=size)) return IO_ERROR;
        pos+=count;
    }
    return OK;
}
// Reference checks may themselves block on a network filesystem. Keep them
// off the thread responsible for interrupting a pending stdout write.
typedef struct {
    HANDLE done;
    release_guard guard;
} output_monitor;

static DWORD WINAPI monitor_reference(void *arg) {
    output_monitor *m=arg;
    while (WaitForSingleObject(m->done,20)==WAIT_TIMEOUT)
        if (!can_release(&m->guard)) return EXPIRED;
    return OK;
}

// A stalled consumer can keep a synchronous stdout write pending beyond lock.
// Join before releasing the caller's locked buffer, even if cancellation races
// with completion. Bytes already submitted to the consumer cannot be revoked.
static enum result guarded_output(output_writer w) {
    const release_guard *guard=w.guard;
    w.sealed=guard->sealed_size;
    release_guard clock=*guard;
    clock.reference=NULL;
    output_monitor m={.guard=*guard};
    HANDLE monitor=NULL;
    if (guard->reference) {
        m.guard.reference_changed=NULL;
        m.done=CreateEventW(NULL,TRUE,FALSE,NULL);
        if (!m.done) return RESOURCE;
        monitor=CreateThread(NULL,0,monitor_reference,&m,0,NULL);
        if (!monitor) {CloseHandle(m.done);return RESOURCE;}
    }
    HANDLE worker=CreateThread(NULL,0,write_output,&w,0,NULL);
    bool revoked=false;
    while (worker && WaitForSingleObject(worker,20)!=WAIT_OBJECT_0) {
        if (!can_release(&clock) || (monitor && WaitForSingleObject(monitor,0)!=WAIT_TIMEOUT))
            revoked=true;
        if (revoked) {
            erase_idle_output(&w);
            CancelSynchronousIo(worker);
        }
    }
    if (monitor) {
        SetEvent(m.done);
        while (WaitForSingleObject(monitor,20)!=WAIT_OBJECT_0) {
            if (!can_release(&clock)) revoked=true;
            if (revoked) {
                erase_idle_output(&w);
                CancelSynchronousIo(monitor);
            }
        }
        DWORD status;
        if (!GetExitCodeThread(monitor,&status) || status!=OK) revoked=true;
        CloseHandle(monitor);
        CloseHandle(m.done);
    }
    if (!worker) return RESOURCE;
    DWORD result;
    bool ok=GetExitCodeThread(worker,&result);
    CloseHandle(worker);
    if (guard->interrupted_output && w.attempted && (revoked || !ok || result!=OK))
        *guard->interrupted_output=true;
    if (revoked) return EXPIRED;
    return ok && result<=BAD_COMMAND ? (enum result)result : IO_ERROR;
}
