/* Public metadata only. A standard folder PIDL without creating a directory. */
typedef struct {
    IFileSystemBindData iface;
    LONG refs;
    WIN32_FIND_DATAW data;
} folder_metadata;
static ULONG STDMETHODCALLTYPE meta_add(IFileSystemBindData *self) {
    return InterlockedIncrement(&((folder_metadata *)self)->refs);
}
static ULONG STDMETHODCALLTYPE meta_drop(IFileSystemBindData *self) {
    LONG refs=InterlockedDecrement(&((folder_metadata *)self)->refs);
    if (!refs) free(self);
    return refs;
}
static HRESULT STDMETHODCALLTYPE meta_query(IFileSystemBindData *self,REFIID id,void **out) {
    if (!out) return E_POINTER;
    *out=NULL;
    if (!IsEqualIID(id,&IID_IUnknown) && !IsEqualIID(id,&IID_IFileSystemBindData)) return E_NOINTERFACE;
    *out=self;
    meta_add(self);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE meta_set(IFileSystemBindData *self,const WIN32_FIND_DATAW *data) {
    if (!data) return E_POINTER;
    ((folder_metadata *)self)->data=*data;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE meta_get(IFileSystemBindData *self,WIN32_FIND_DATAW *data) {
    if (!data) return E_POINTER;
    *data=((folder_metadata *)self)->data;
    return S_OK;
}
static IFileSystemBindDataVtbl meta_table={meta_query,meta_add,meta_drop,meta_set,meta_get};
static PIDLIST_ABSOLUTE folder_result_id(LPCWSTR path,LPCWSTR name) {
    folder_metadata *meta=calloc(1,sizeof *meta);
    if (!meta) return NULL;
    meta->iface.lpVtbl=&meta_table;
    meta->refs=1;
    meta->data.dwFileAttributes=FILE_ATTRIBUTE_DIRECTORY;
    wcscpy(meta->data.cFileName,name);
    IBindCtx *ctx=NULL;
    PIDLIST_ABSOLUTE id=NULL;
    HRESULT hr=CreateBindCtx(0,&ctx);
    if (SUCCEEDED(hr)) {
        hr=IBindCtx_RegisterObjectParam(ctx,STR_FILE_SYS_BIND_DATA,(IUnknown *)meta);
        if (SUCCEEDED(hr)) hr=SHParseDisplayName(path,ctx,&id,0,NULL);
        IBindCtx_Release(ctx);
    }
    meta_drop(&meta->iface);
    if (FAILED(hr)) { ILFree(id); return NULL; }
    return id;
}
