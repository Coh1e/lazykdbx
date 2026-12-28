/* A private in-memory parent. The vault probe refreshes only on its client STA. */
static ULONGLONG snapshot_generation;
typedef struct {
    IShellFolder2 iface;
    IPersistFolder2 persist;
    PIDLIST_ABSOLUTE location;
    CLSID cls;
    SRWLOCK location_lock;
    LONG refs;
    IDataObject *source;
    ULONGLONG generation;
    int scope; /* -1 all entries, -2 tree root, otherwise directory slot */
    BOOL results_only;
} test_folder;
static test_folder *new_folder(IDataObject *obj);
static BOOL belongs(IShellFolder2 *s,int i) {
    if (((test_folder *)s)->generation!=snapshot_generation) return FALSE;
    if (i<0 || (UINT)i>=DESCRIPTORS) return FALSE;
    int scope=((test_folder *)s)->scope;
    if (scope==-1) return i<ITEM_COUNT;
#ifdef LK_VAULT_PROXY
    const WCHAR *slash=wcsrchr(paths[i],L'\\');
    if (scope==-2) return !slash;
    size_t len=wcslen(paths[scope]);
    return slash && (size_t)(slash-paths[i])==len && !wcsncmp(paths[scope],paths[i],len);
#else
    return FALSE;
#endif
}
static SFGAOF node_flags(int i) {
    return SFGAO_READONLY | (i>=ITEM_COUNT ? SFGAO_FOLDER : SFGAO_STREAM);
}

static ULONG STDMETHODCALLTYPE folder_add(IShellFolder2 *s) {
    return InterlockedIncrement(&((test_folder *)s)->refs);
}
static ULONG STDMETHODCALLTYPE folder_release(IShellFolder2 *s) {
    test_folder *f=(test_folder *)s;
    ULONG n=InterlockedDecrement(&f->refs);
    if (!n) {
        IDataObject_Release(f->source);
        ILFree(f->location);
        free(f);
    }
    return n;
}
static HRESULT STDMETHODCALLTYPE folder_query(IShellFolder2 *s,REFIID id,void **out) {
    if (!out) return E_POINTER;
    *out=NULL;
    if (IsEqualIID(id,&IID_IUnknown) || IsEqualIID(id,&IID_IShellFolder) ||
        IsEqualIID(id,&IID_IShellFolder2)) *out=s;
    else if (IsEqualIID(id,&IID_IPersist) || IsEqualIID(id,&IID_IPersistFolder) ||
             IsEqualIID(id,&IID_IPersistFolder2)) *out=&((test_folder *)s)->persist;
    else return E_NOINTERFACE;
    folder_add(s);
    return S_OK;
}
#ifdef LK_VAULT_PROXY
// The private STA owns one immutable snapshot. IDs never survive a refresh.
static GUID snapshot_keys[ITEM_COUNT+MAX_GROUPS];
static void reset_snapshot_keys(void) {
    ++snapshot_generation;
    for (UINT i=0;i<DESCRIPTORS;i++) OK(CoCreateGuid(&snapshot_keys[i]));
}
#endif
static int child_index(PCUIDLIST_RELATIVE pidl) {
#ifdef LK_TRACE_VIEW
    if (standard_child) {
        if (!pidl || pidl->mkid.cb!=standard_child->mkid.cb) return -1;
        return !memcmp(pidl,standard_child,standard_child->mkid.cb+2u) ? 0 : -1;
    }
#endif
#ifdef LK_VAULT_PROXY
    if (!pidl || pidl->mkid.cb!=4+sizeof(GUID)) return -1;
    const BYTE *p=(const BYTE *)pidl;
    if (p[2]!=0x4c || p[3]>=DESCRIPTORS || p[4+sizeof(GUID)] || p[5+sizeof(GUID)] ||
        memcmp(p+4,&snapshot_keys[p[3]],sizeof(GUID))) return -1;
    return p[3];
#else
    if (!pidl || pidl->mkid.cb!=4 || pidl->mkid.abID[0]!=0x4c) return -1;
    const BYTE *p=(const BYTE *)pidl;
    return p[3]<DESCRIPTORS && !p[4] && !p[5] ? p[3] : -1;
#endif
}
static HRESULT STDMETHODCALLTYPE folder_bind(IShellFolder2 *s,PCUIDLIST_RELATIVE pidl,
                                             IBindCtx *bind,REFIID id,void **out) {
    (void)bind;
    *out=NULL;
    int i=child_index(pidl);
    if (!belongs(s,i)) return E_INVALIDARG;
    if (i>=ITEM_COUNT) {
        if (IsEqualIID(id,&IID_IStream)) return E_NOINTERFACE;
        test_folder *child=new_folder(((test_folder *)s)->source);
        child->scope=i;
        child->cls=((test_folder *)s)->cls;
        HRESULT result=folder_query(&child->iface,id,out);
        folder_release(&child->iface);
        return result;
    }
    if (!IsEqualIID(id,&IID_IStream)) return E_NOINTERFACE;
    FORMATETC fmt={contents,NULL,DVASPECT_CONTENT,i,TYMED_ISTREAM};
    STGMEDIUM m={0};
    HRESULT hr=IDataObject_GetData(((test_folder *)s)->source,&fmt,&m);
    if (FAILED(hr)) return hr;
    if (m.tymed==TYMED_ISTREAM && m.pstm) hr=IStream_QueryInterface(m.pstm,id,out);
    else hr=DV_E_TYMED;
    ReleaseStgMedium(&m);
    return hr;
}
static HRESULT STDMETHODCALLTYPE folder_attributes(IShellFolder2 *s,UINT n,PCUITEMID_CHILD_ARRAY ids,SFGAOF *attrs) {
    (void)s;
    if (!n) return E_INVALIDARG;
    for (UINT i=0;i<n;i++) {
        int index=child_index(ids[i]);
        if (!belongs(s,index)) return E_INVALIDARG;
        *attrs &= node_flags(index);
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE folder_name(IShellFolder2 *s,PCUITEMID_CHILD pidl,SHGDNF flags,STRRET *out) {
    (void)flags;
    int i=child_index(pidl);
    if (!belongs(s,i)) return E_INVALIDARG;
    (void)s;
    const WCHAR *name=display_name(i);
    size_t bytes=(wcslen(name)+1)*sizeof(WCHAR);
    out->uType=STRRET_WSTR;
    out->pOleStr=CoTaskMemAlloc(bytes);
    if (!out->pOleStr) return E_OUTOFMEMORY;
    memcpy(out->pOleStr,name,bytes);
    return S_OK;
}
typedef struct {
    IEnumIDList iface;
    LONG refs;
    ULONG cursor,count;
    ULONGLONG generation;
    BYTE slots[256];
    BOOL results_only;
} child_list;
static ULONG STDMETHODCALLTYPE list_add(IEnumIDList *s) {
    return InterlockedIncrement(&((child_list *)s)->refs);
}
static ULONG STDMETHODCALLTYPE list_drop(IEnumIDList *s) {
    ULONG n=InterlockedDecrement(&((child_list *)s)->refs);
    if (!n) free(s);
    return n;
}
static HRESULT STDMETHODCALLTYPE list_query(IEnumIDList *s,REFIID id,void **out) {
    if (!out) return E_POINTER;
    *out=NULL;
    if (!IsEqualIID(id,&IID_IUnknown) && !IsEqualIID(id,&IID_IEnumIDList)) return E_NOINTERFACE;
    *out=s;
    list_add(s);
    return S_OK;
}
static PITEMID_CHILD child_id(ULONG index) {
#ifdef LK_TRACE_VIEW
    if (standard_child) return index==0 ? ILClone(standard_child) : NULL;
#endif
#ifdef LK_VAULT_PROXY
    if (index>=DESCRIPTORS || index>255) return NULL;
    BYTE data[6+sizeof(GUID)]={4+sizeof(GUID),0,0x4c,(BYTE)index};
    memcpy(data+4,&snapshot_keys[index],sizeof(GUID));
#else
    USHORT data[]={4,(USHORT)(0x4c+(index<<8)),0};
#endif
    PITEMID_CHILD id=CoTaskMemAlloc(sizeof data);
    if (id) memcpy(id,data,sizeof data);
    return id;
}
#include "result_metadata.h"
// Standard identifiers are display-only. Never use these to authorize reads.
static PITEMID_CHILD result_leaf(ULONG index) {
    WCHAR path[MAX_PATH];
    DWORD n=GetFullPathNameW(display_name(index),MAX_PATH,path,NULL);
    if (!n || n>=MAX_PATH) return NULL;
    PIDLIST_ABSOLUTE full=index>=ITEM_COUNT ? folder_result_id(path,display_name(index)) : SHSimpleIDListFromPath(path);
    if (!full) return NULL;
    PITEMID_CHILD leaf=ILClone(ILFindLastID(full));
    ILFree(full);
    return leaf;
}
static HRESULT STDMETHODCALLTYPE list_next(IEnumIDList *s,ULONG n,PITEMID_CHILD *out,ULONG *got) {
    child_list *list=(child_list *)s;
    if (got) *got=0;
    if (!out || (!got && n!=1)) return E_POINTER;
    if (list->generation!=snapshot_generation) return STG_E_REVERTED;
    ULONG count=min(n,list->count-list->cursor);
    for (ULONG j=0;j<count;j++) {
        ULONG index=list->slots[list->cursor+j];
        out[j]=list->results_only ? result_leaf(index) : child_id(index);
        if (!out[j]) {
            while (j) CoTaskMemFree(out[--j]);
            return E_OUTOFMEMORY;
        }
    }
    list->cursor+=count;
    if (got) *got=count;
    return count==n ? S_OK : S_FALSE;
}
static HRESULT STDMETHODCALLTYPE list_skip(IEnumIDList *s,ULONG n) {
    child_list *list=(child_list *)s;
    ULONG count=min(n,list->count-list->cursor);
    list->cursor+=count;
    return count==n ? S_OK : S_FALSE;
}
static HRESULT STDMETHODCALLTYPE list_reset(IEnumIDList *s) {
    ((child_list *)s)->cursor=0;
    return S_OK;
}
static HRESULT new_list(ULONG cursor,IEnumIDList **out);
static HRESULT STDMETHODCALLTYPE list_clone(IEnumIDList *s,IEnumIDList **out) {
    child_list *src=(child_list *)s;
    HRESULT hr=new_list(src->cursor,out);
    if (SUCCEEDED(hr)) {
        child_list *dst=(child_list *)*out;
        dst->generation=src->generation;
        dst->results_only=src->results_only;
        dst->count=src->count;
        memcpy(dst->slots,src->slots,src->count);
    }
    return hr;
}
static IEnumIDListVtbl list_methods={list_query,list_add,list_drop,list_next,list_skip,list_reset,list_clone};
static HRESULT new_list(ULONG cursor,IEnumIDList **out) {
    if (!out) return E_POINTER;
    *out=NULL;
    child_list *list=calloc(1,sizeof *list);
    if (!list) return E_OUTOFMEMORY;
    list->iface.lpVtbl=&list_methods;
    list->refs=1;
    list->cursor=cursor;
    list->generation=snapshot_generation;
    *out=&list->iface;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE folder_parse(IShellFolder2 *s,HWND h,IBindCtx *b,LPWSTR p,ULONG *n,PIDLIST_RELATIVE *o,ULONG *a) {
    (void)s;(void)h;(void)b;
    if (!p || !o) return E_POINTER;
    *o=NULL;
    if (n) *n=0;
    for (ULONG i=0;i<DESCRIPTORS;i++) {
        if (!belongs(s,i)) continue;
        if (CompareStringOrdinal(display_name(i),-1,p,-1,TRUE)==CSTR_EQUAL) {
            for (ULONG j=i+1;j<DESCRIPTORS;j++)
                if (belongs(s,j) && CompareStringOrdinal(display_name(j),-1,p,-1,TRUE)==CSTR_EQUAL)
                    return HRESULT_FROM_WIN32(ERROR_DUP_NAME);
            PITEMID_CHILD id=child_id(i);
            if (!id) return E_OUTOFMEMORY;
            *o=id;
            if (n) *n=(ULONG)wcslen(p);
            if (a) *a&=node_flags(i);
            return S_OK;
        }
    }
    return HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
}
static HRESULT STDMETHODCALLTYPE folder_enum(IShellFolder2 *s,HWND h,SHCONTF flags,IEnumIDList **out) {
#ifdef LK_TRACE_VIEW
    printf("provider EnumObjects flags=%08lx\n",(DWORD)flags);
    fflush(stdout);
#endif
    (void)s;(void)h;
    if (!out) return E_POINTER;
    *out=NULL;
    if (DESCRIPTORS>256) return E_FAIL;
    HRESULT hr=new_list(0,out);
    if (FAILED(hr)) return hr;
    child_list *list=(child_list *)*out;
    list->results_only=((test_folder *)s)->results_only;
    for (UINT i=0;i<DESCRIPTORS;i++)
        if (belongs(s,i) && (flags & (i<ITEM_COUNT ? SHCONTF_NONFOLDERS : SHCONTF_FOLDERS)))
            list->slots[list->count++]=(BYTE)i;
    if (list->count) return S_OK;
    list_drop(*out);
    *out=NULL;
    return S_FALSE;
}
static HRESULT STDMETHODCALLTYPE folder_compare(IShellFolder2 *s,LPARAM p,PCUIDLIST_RELATIVE a,PCUIDLIST_RELATIVE b) {
    (void)p;
    int left=child_index(a),right=child_index(b);
    if (!belongs(s,left) || !belongs(s,right)) return E_INVALIDARG;
    return (USHORT)(left-right);
}
static HRESULT STDMETHODCALLTYPE folder_view(IShellFolder2 *s,HWND h,REFIID id,void **out) {
    (void)s;(void)h;(void)id;*out=NULL;return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE folder_ui(IShellFolder2 *s,HWND h,UINT n,PCUITEMID_CHILD_ARRAY ids,REFIID id,UINT *p,void **out) {
    (void)n;(void)ids;(void)p;return folder_view(s,h,id,out);
}
static HRESULT STDMETHODCALLTYPE folder_rename(IShellFolder2 *s,HWND h,PCUITEMID_CHILD pidl,LPCWSTR name,SHGDNF flags,PITEMID_CHILD *out) {
    (void)s;(void)h;(void)pidl;(void)name;(void)flags;(void)out;return E_ACCESSDENIED;
}
static test_folder *owner(IPersistFolder2 *p) {
    return CONTAINING_RECORD(p,test_folder,persist);
}
static HRESULT STDMETHODCALLTYPE persist_query(IPersistFolder2 *p,REFIID id,void **out) {
    return folder_query(&owner(p)->iface,id,out);
}
static ULONG STDMETHODCALLTYPE persist_add(IPersistFolder2 *p) {
    return folder_add(&owner(p)->iface);
}
static ULONG STDMETHODCALLTYPE persist_drop(IPersistFolder2 *p) {
    return folder_release(&owner(p)->iface);
}
static HRESULT STDMETHODCALLTYPE persist_class(IPersistFolder2 *p,CLSID *out) {
    if (!out) return E_POINTER;
    *out=owner(p)->cls;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE persist_init(IPersistFolder2 *p,PCIDLIST_ABSOLUTE pidl) {
    if (!pidl) return E_INVALIDARG;
    test_folder *f=owner(p);
    PIDLIST_ABSOLUTE copy=ILCloneFull(pidl);
    if (!copy) return E_OUTOFMEMORY;
    AcquireSRWLockExclusive(&f->location_lock);
    PIDLIST_ABSOLUTE old=f->location;
    f->location=copy;
    ReleaseSRWLockExclusive(&f->location_lock);
    ILFree(old);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE persist_current(IPersistFolder2 *p,PIDLIST_ABSOLUTE *out) {
    if (!out) return E_POINTER;
    test_folder *f=owner(p);
    AcquireSRWLockShared(&f->location_lock);
    BOOL set=f->location!=NULL;
    *out=set ? ILCloneFull(f->location) : NULL;
    ReleaseSRWLockShared(&f->location_lock);
    return !set ? S_FALSE : *out ? S_OK : E_OUTOFMEMORY;
}
static IPersistFolder2Vtbl persist_methods={
    persist_query,persist_add,persist_drop,persist_class,persist_init,persist_current
};
static HRESULT STDMETHODCALLTYPE no_search(IShellFolder2 *s,GUID *id) {
    (void)s;(void)id;return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE no_extras(IShellFolder2 *s,IEnumExtraSearch **out) {
    (void)s;*out=NULL;return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE default_column(IShellFolder2 *s,DWORD reserved,ULONG *sort,ULONG *show) {
    (void)s;(void)reserved;
    if (sort) *sort=0;
    if (show) *show=0;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE column_state(IShellFolder2 *s,UINT i,SHCOLSTATEF *state) {
    (void)s;
    if (i) return E_INVALIDARG;
    *state=SHCOLSTATE_TYPE_STR|SHCOLSTATE_ONBYDEFAULT;
    return S_OK;
}
static const SHCOLUMNID name_column={{0xb725f130,0x47ef,0x101a,{0xa5,0xf1,0x02,0x60,0x8c,0x9e,0xeb,0xac}},10};
static HRESULT STDMETHODCALLTYPE column_value(IShellFolder2 *s,PCUITEMID_CHILD pidl,const SHCOLUMNID *id,VARIANT *v) {
    (void)s;
    VariantInit(v);
    int i=child_index(pidl);
    if (!belongs(s,i) || id->pid!=name_column.pid || !IsEqualGUID(&id->fmtid,&name_column.fmtid))
        return E_INVALIDARG;
    V_BSTR(v)=SysAllocString(display_name(i));
    if (!V_BSTR(v)) return E_OUTOFMEMORY;
    V_VT(v)=VT_BSTR;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE column_details(IShellFolder2 *s,PCUITEMID_CHILD pidl,UINT i,SHELLDETAILS *out) {
    if (i) return E_INVALIDARG;
    out->fmt=0;
    out->cxChar=48;
    if (pidl) return folder_name(s,pidl,SHGDN_NORMAL,&out->str);
    out->str.uType=STRRET_CSTR;
    strcpy(out->str.cStr,"Name");
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE column_id(IShellFolder2 *s,UINT i,SHCOLUMNID *id) {
    (void)s;
    if (i) return E_INVALIDARG;
    *id=name_column;
    return S_OK;
}
static IShellFolder2Vtbl folder_methods={
    folder_query,folder_add,folder_release,folder_parse,folder_enum,folder_bind,folder_bind,
    folder_compare,folder_view,folder_attributes,folder_ui,folder_name,folder_rename,
    no_search,no_extras,default_column,column_state,column_value,column_details,column_id
};
static test_folder *new_folder(IDataObject *obj) {
    test_folder *f=calloc(1,sizeof *f);
    CHECK(f);
    f->persist.lpVtbl=&persist_methods;
    f->scope=-1;
    f->generation=snapshot_generation;
    f->iface.lpVtbl=&folder_methods;
    f->refs=1;
    f->source=obj;
    IDataObject_AddRef(obj);
    return f;
}
static void check_directory(IDataObject *obj) {
    IShellFolder2 *s=&new_folder(obj)->iface;
    IEnumIDList *list=NULL,*clone=NULL;
    CHECK(IShellFolder2_EnumObjects(s,NULL,SHCONTF_FOLDERS,&list)==S_FALSE && !list);
    OK(IShellFolder2_EnumObjects(s,NULL,SHCONTF_NONFOLDERS,&list));
    PITEMID_CHILD ids[ITEM_COUNT+1]={0};
    ULONG got=0;
    CHECK(IEnumIDList_Next(list,ITEM_COUNT+1,ids,&got)==S_FALSE && got==ITEM_COUNT);
    OK(IEnumIDList_Reset(list));
    CHECK(IEnumIDList_Skip(list,ITEM_COUNT-1)==S_OK);
    OK(IEnumIDList_Clone(list,&clone));
    CHECK(IEnumIDList_Skip(list,2)==S_FALSE);
    PITEMID_CHILD last=NULL;
    CHECK(IEnumIDList_Next(clone,1,&last,NULL)==S_OK && child_index(last)==ITEM_COUNT-1);
    CoTaskMemFree(last);
    IEnumIDList_Release(clone);
    IEnumIDList_Release(list);
    for (int i=0;i<ITEM_COUNT;i++) {
        STRRET name={0};
        OK(IShellFolder2_GetDisplayNameOf(s,ids[i],SHGDN_NORMAL,&name));
        CHECK(!wcscmp(name.pOleStr,display_name(i)));
        PIDLIST_RELATIVE parsed=NULL;
        ULONG consumed=0,attrs=~0u;
        HRESULT parse=IShellFolder2_ParseDisplayName(s,NULL,NULL,name.pOleStr,&consumed,&parsed,&attrs);
#ifdef LK_VAULT_PROXY
        if (getenv("LK_TWINS")) {
            CHECK(parse==HRESULT_FROM_WIN32(ERROR_DUP_NAME) && !parsed && !consumed);
            CoTaskMemFree(name.pOleStr);
            CoTaskMemFree(ids[i]);
            continue;
        }
#endif
        OK(parse);
        CHECK(consumed==wcslen(name.pOleStr) && attrs==(SFGAO_STREAM|SFGAO_READONLY));
        CHECK(IShellFolder2_CompareIDs(s,0,ids[i],parsed)==S_OK && child_index(parsed)==i);
        CoTaskMemFree(parsed);
        CoTaskMemFree(name.pOleStr);
        CoTaskMemFree(ids[i]);
    }
    PIDLIST_RELATIVE missing=NULL;
    WCHAR invalid[]=L"missing.txt";
    CHECK(IShellFolder2_ParseDisplayName(s,NULL,NULL,invalid,NULL,&missing,NULL)==
          HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && !missing);
    IShellFolder2_Release(s);
    printf("PASS Shell enumeration, clone and name resolution checks count=%u\n",(unsigned)got);
}
static IStream *parent_stream(IDataObject *obj,BYTE i) {
    test_folder *f=new_folder(obj);
    WCHAR path[MAX_PATH];
    DWORD len=GetModuleFileNameW(NULL,path,MAX_PATH);
    CHECK(len && len<MAX_PATH);
    PIDLIST_ABSOLUTE parent=ILCreateFromPathW(path);
    CHECK(parent && ILRemoveLastID(parent));
    CHECK(i<ITEM_COUNT);
    IStream *stream=NULL;
    {
        IEnumIDList *list=NULL;
        OK(IShellFolder2_EnumObjects(&f->iface,NULL,SHCONTF_NONFOLDERS,&list));
        CHECK(IEnumIDList_Skip(list,i)==S_OK);
        PITEMID_CHILD id=NULL;
        CHECK(IEnumIDList_Next(list,1,&id,NULL)==S_OK);
        IEnumIDList_Release(list);
        IShellItem *item=NULL;
        HRESULT hr=SHCreateItemWithParent(parent,(IShellFolder *)&f->iface,id,&IID_IShellItem,(void **)&item);
        CoTaskMemFree(id);
        printf("Private parent child=%d create=%08lx\n",i,(DWORD)hr);
        CHECK(SUCCEEDED(hr));
        PWSTR name=NULL;
        hr=IShellItem_GetDisplayName(item,SIGDN_NORMALDISPLAY,&name);
        printf("Shell name=%08lx\n",(DWORD)hr);
        CHECK(name && !wcscmp(name,display_name(i)));
        CoTaskMemFree(name);

        hr=IShellItem_BindToHandler(item,NULL,&BHID_Stream,&IID_IStream,(void **)&stream);
        printf("Shell bind stream=%08lx\n",(DWORD)hr);
        CHECK(SUCCEEDED(hr) && stream);
        IShellItem_Release(item);
    }
    ILFree(parent);
    IShellFolder2_Release(&f->iface);
    return stream;
}
