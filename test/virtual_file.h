/* Only the public descriptors may travel in HGLOBAL. */
#include <shlobj.h>
#ifdef LK_VAULT_PROXY
#define DESCRIPTORS descriptor_count
#define descriptor_name(i) paths[i]
#else
#define DESCRIPTORS ITEM_COUNT
#define descriptor_name(i) display_name(i)
#endif
#define GROUP_SIZE (offsetof(FILEGROUPDESCRIPTORW,fgd)+DESCRIPTORS*sizeof(FILEDESCRIPTORW))

typedef struct {
    IDataObject iface;
    LONG refs;
    SRWLOCK guard;
    item items[ITEM_COUNT];
} virtual_file;
static CLIPFORMAT names,contents;

static ULONG STDMETHODCALLTYPE retain(IDataObject *self) {
    return InterlockedIncrement(&((virtual_file *)self)->refs);
}
static ULONG STDMETHODCALLTYPE drop_file(IDataObject *self) {
    virtual_file *file=(virtual_file *)self;
    ULONG left=InterlockedDecrement(&file->refs);
    if (!left) {
        for (int i=0;i<ITEM_COUNT;i++) lk_window_close(file->items[i].window);
        free(file);
    }
    return left;
}
static HRESULT STDMETHODCALLTYPE identify(IDataObject *self,REFIID id,void **out) {
    if (!out) return E_POINTER;
    *out=NULL;
    if (!IsEqualIID(id,&IID_IUnknown) && !IsEqualIID(id,&IID_IDataObject)) return E_NOINTERFACE;
    retain(self);
    *out=self;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE supported(IDataObject *self,FORMATETC *fmt) {
    (void)self;
    if (!fmt) return E_POINTER;
    if (fmt->dwAspect!=DVASPECT_CONTENT) return DV_E_DVASPECT;
    if (fmt->cfFormat!=names && fmt->cfFormat!=contents) return DV_E_FORMATETC;
    if (fmt->cfFormat==names ? fmt->lindex!=-1 : (fmt->lindex<0 || fmt->lindex>=ITEM_COUNT)) return DV_E_LINDEX;
    return (fmt->tymed & (fmt->cfFormat==names ? TYMED_HGLOBAL : TYMED_ISTREAM)) ? S_OK : DV_E_TYMED;
}
static HRESULT STDMETHODCALLTYPE provide(IDataObject *self,FORMATETC *fmt,STGMEDIUM *out) {
    if (!out) return E_POINTER;
    *out=(STGMEDIUM){0};
    HRESULT hr=supported(self,fmt);
    if (FAILED(hr)) return hr;
    if (fmt->cfFormat==names) {
        HGLOBAL h=GlobalAlloc(GHND,GROUP_SIZE);
        if (!h) return E_OUTOFMEMORY;
        FILEGROUPDESCRIPTORW *group=GlobalLock(h);
        if (!group) {GlobalFree(h);return E_OUTOFMEMORY;}
        group->cItems=DESCRIPTORS;
        for (UINT i=0;i<DESCRIPTORS;i++) {
            FILEDESCRIPTORW *d=group->fgd+i;
            d->dwFlags=FD_ATTRIBUTES;
            d->dwFileAttributes=FILE_ATTRIBUTE_READONLY | (i>=ITEM_COUNT ? FILE_ATTRIBUTE_DIRECTORY : 0);
#ifndef LK_VAULT_PROXY
            d->dwFlags|=FD_FILESIZE;
            d->nFileSizeLow=FILE_BYTES;
#endif
            wcscpy(d->cFileName,descriptor_name(i));
        }
        GlobalUnlock(h);
        out->tymed=TYMED_HGLOBAL;
        out->hGlobal=h;
        return S_OK;
    }
    virtual_file *file=(virtual_file *)self;
    AcquireSRWLockExclusive(&file->guard);
    item *entry=&file->items[fmt->lindex];
    if (!entry->window) {
        entry->index=fmt->lindex;
#ifdef LK_VAULT_PROXY
        hr=lk_window_variable(FILE_BYTES,vault.ms,load_field,entry,&entry->window);
#else
        hr=lk_window_defer(FILE_BYTES,2000,fill,entry,&entry->window);
#endif
    }
    if (SUCCEEDED(hr)) hr=lk_stream_open(entry->window,0,FILE_BYTES,&out->pstm);
    if (SUCCEEDED(hr)) out->tymed=TYMED_ISTREAM;
    ReleaseSRWLockExclusive(&file->guard);
    return hr;
}
static HRESULT STDMETHODCALLTYPE here(IDataObject *s,FORMATETC *f,STGMEDIUM *m) {
    (void)s;(void)f;(void)m;return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE canonical(IDataObject *s,FORMATETC *f,FORMATETC *o) {
    (void)s;(void)f;o->ptd=NULL;return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE put(IDataObject *s,FORMATETC *f,STGMEDIUM *m,BOOL release) {
    (void)release;return here(s,f,m);
}
static HRESULT STDMETHODCALLTYPE formats(IDataObject *s,DWORD dir,IEnumFORMATETC **out) {
    (void)s;
    FORMATETC list[]={{names,NULL,DVASPECT_CONTENT,-1,TYMED_HGLOBAL},
                      {contents,NULL,DVASPECT_CONTENT,0,TYMED_ISTREAM}};
    return dir==DATADIR_GET ? SHCreateStdEnumFmtEtc(2,list,out) : E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE advise(IDataObject *s,FORMATETC *f,DWORD d,IAdviseSink *a,DWORD *c) {
    (void)s;(void)f;(void)d;(void)a;(void)c;return OLE_E_ADVISENOTSUPPORTED;
}
static HRESULT STDMETHODCALLTYPE unadvise(IDataObject *s,DWORD d) {
    (void)s;(void)d;return OLE_E_ADVISENOTSUPPORTED;
}
static HRESULT STDMETHODCALLTYPE advisors(IDataObject *s,IEnumSTATDATA **e) {
    (void)s;(void)e;return OLE_E_ADVISENOTSUPPORTED;
}
static IDataObjectVtbl methods={identify,retain,drop_file,provide,here,supported,canonical,put,formats,advise,unadvise,advisors};

static void check_name(IDataObject *obj) {
    FORMATETC fmt={names,NULL,DVASPECT_CONTENT,-1,TYMED_HGLOBAL};
    STGMEDIUM data={0};
    OK(IDataObject_GetData(obj,&fmt,&data));
    CHECK(data.tymed==TYMED_HGLOBAL && GlobalSize(data.hGlobal)>=GROUP_SIZE);
    FILEGROUPDESCRIPTORW *group=GlobalLock(data.hGlobal);
    CHECK(group && group->cItems==DESCRIPTORS && !wcscmp(group->fgd[0].cFileName,descriptor_name(0)));
#if ITEM_COUNT > 1
    CHECK(!(group->fgd[0].dwFlags & FD_FILESIZE));
    CHECK(!wcscmp((group->fgd+1)->cFileName,descriptor_name(1)));
#endif
    GlobalUnlock(data.hGlobal);
    ReleaseStgMedium(&data);
}
