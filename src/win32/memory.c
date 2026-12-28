#define _WIN32_WINNT 0x0a00
#include <windows.h>
#include <string.h>
#include "../kdbx.h"

typedef union { size_t size; max_align_t alignment; } prefix;
static size_t reserved;
static SRWLOCK page_lock=SRWLOCK_INIT;

void *locked_alloc(size_t size) {
    if (size>512u*1024*1024) return NULL;
    size_t bytes=sizeof(prefix)+size;
    size_t pages=(bytes+4095)&~(size_t)4095;
    prefix *p=VirtualAlloc(NULL,bytes,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
    if (!p) return NULL;
    AcquireSRWLockExclusive(&page_lock);
    if (!VirtualLock(p,bytes)) {
        // Only adjust this short-lived process, never request extra privileges.
        SIZE_T low, high;
        HANDLE self=GetCurrentProcess();
        SIZE_T need=reserved+pages+1024*1024;
        if (!GetProcessWorkingSetSize(self,&low,&high) ||
            !SetProcessWorkingSetSize(self,max(low,need),max(high,need+1024*1024)) ||
            !VirtualLock(p,bytes)) {
            ReleaseSRWLockExclusive(&page_lock);
            VirtualFree(p,0,MEM_RELEASE);
            return NULL;
        }
    }
    reserved+=pages;
    ReleaseSRWLockExclusive(&page_lock);
    p->size=size;
    return p+1;
}
void locked_free(void *data) {
    if (!data) return;
    prefix *p=(prefix *)data-1;
    size_t bytes=p->size+sizeof *p;
    SecureZeroMemory(p,bytes);
    AcquireSRWLockExclusive(&page_lock);
    VirtualUnlock(p,bytes);
    VirtualFree(p,0,MEM_RELEASE);
    reserved-=(bytes+4095)&~(size_t)4095;
    ReleaseSRWLockExclusive(&page_lock);
}
void *locked_resize(void *old,size_t size) {
    if (!old) return locked_alloc(size);
    void *p=locked_alloc(size);
    if (p) {
        memcpy(p,old,min(size,((prefix *)old)[-1].size));
        locked_free(old);
    }
    return p;
}
