/* This MinGW C declaration omits the inherited IUnknown slots. */
typedef struct {
    HRESULT (STDMETHODCALLTYPE *query)(IShellFolderViewCB *,REFIID,void **);
    ULONG (STDMETHODCALLTYPE *add)(IShellFolderViewCB *);
    ULONG (STDMETHODCALLTYPE *drop)(IShellFolderViewCB *);
    IShellFolderViewCBVtbl methods;
} callback_table;
_Static_assert(offsetof(IShellFolderViewCBVtbl,MessageSFVCB)==0,"check SDK ABI");
typedef struct {
    IShellFolderViewCB iface;
    LONG refs,background,finished;
} view_callback;
static ULONG STDMETHODCALLTYPE cb_add(IShellFolderViewCB *s) {
    return InterlockedIncrement(&((view_callback *)s)->refs);
}
static ULONG STDMETHODCALLTYPE cb_drop(IShellFolderViewCB *s) {
    LONG refs=InterlockedDecrement(&((view_callback *)s)->refs);
    if (!refs) free(s);
    return refs;
}
static HRESULT STDMETHODCALLTYPE cb_query(IShellFolderViewCB *s,REFIID iid,void **out) {
    if(!out) return E_POINTER;
    *out=NULL;
    if(!IsEqualIID(iid,&IID_IUnknown) && !IsEqualIID(iid,&IID_IShellFolderViewCB)) return E_NOINTERFACE;
    *out=s;cb_add(s);return S_OK;
}
static HRESULT STDMETHODCALLTYPE cb_message(IShellFolderViewCB *s,UINT msg,WPARAM wp,LPARAM lp) {
    view_callback *cb=(view_callback *)s;
    (void)wp;(void)lp;
    if(msg==SFVM_BACKGROUNDENUM) {
        InterlockedIncrement(&cb->background);
        return getenv("LK_BACKGROUND") ? S_OK : S_FALSE;
    }
    if(msg==SFVM_BACKGROUNDENUMDONE) InterlockedIncrement(&cb->finished);
    return E_NOTIMPL;
}
static callback_table callbacks={cb_query,cb_add,cb_drop,{cb_message}};
static view_callback *new_callback(void) {
    view_callback *cb=calloc(1,sizeof *cb);
    CHECK(cb);
    cb->refs=1;
    cb->iface.lpVtbl=(IShellFolderViewCBVtbl *)&callbacks;
    return cb;
}

/* Hidden native Shell view host. No web control or external Explorer windows. */
typedef struct {
    IShellBrowser iface;
    LONG refs;
    HWND hwnd;
    IShellView *view;
} view_host;
static ULONG STDMETHODCALLTYPE vh_add(IShellBrowser *s) {
    return InterlockedIncrement(&((view_host *)s)->refs);
}
static ULONG STDMETHODCALLTYPE vh_release(IShellBrowser *s) {
    view_host *host=(view_host *)s;
    LONG left=InterlockedDecrement(&host->refs);
    if (!left) free(host);
    return left;
}
static HRESULT STDMETHODCALLTYPE vh_query(IShellBrowser *s,REFIID id,void **out) {
    *out=NULL;
    if (!IsEqualIID(id,&IID_IUnknown) && !IsEqualIID(id,&IID_IOleWindow) &&
        !IsEqualIID(id,&IID_IShellBrowser)) return E_NOINTERFACE;
    *out=s;
    vh_add(s);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE vh_window(IShellBrowser *s,HWND *out) {
    *out=((view_host *)s)->hwnd;
    return *out ? S_OK : E_FAIL;
}
static HRESULT STDMETHODCALLTYPE vh_toggle(IShellBrowser *s,BOOL flag) {
    (void)s;(void)flag;return S_OK;
}
static HRESULT STDMETHODCALLTYPE vh_insert(IShellBrowser *s,HMENU m,LPOLEMENUGROUPWIDTHS widths) {
    (void)s;(void)m;(void)widths;return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE vh_setmenu(IShellBrowser *s,HMENU m,HOLEMENU o,HWND w) {
    (void)s;(void)m;(void)o;(void)w;return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE vh_remove(IShellBrowser *s,HMENU m) {
    (void)s;(void)m;return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE vh_status(IShellBrowser *s,LPCWSTR t) {
    (void)s;(void)t;return S_OK;
}
static HRESULT STDMETHODCALLTYPE vh_keys(IShellBrowser *s,MSG *msg,WORD id) {
    (void)s;(void)msg;(void)id;return S_FALSE;
}
static HRESULT STDMETHODCALLTYPE vh_browse(IShellBrowser *s,PCUIDLIST_RELATIVE p,UINT f) {
    (void)s;(void)p;(void)f;return E_ACCESSDENIED;
}
static HRESULT STDMETHODCALLTYPE vh_state(IShellBrowser *s,DWORD mode,IStream **out) {
    (void)s;(void)mode;*out=NULL;return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE vh_control(IShellBrowser *s,UINT id,HWND *out) {
    (void)s;(void)id;*out=NULL;return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE vh_message(IShellBrowser *s,UINT id,UINT msg,WPARAM w,LPARAM l,LRESULT *out) {
    (void)s;(void)id;(void)msg;(void)w;(void)l;(void)out;return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE vh_active(IShellBrowser *s,IShellView **out) {
    *out=((view_host *)s)->view;
    if (!*out) return E_FAIL;
    IShellView_AddRef(*out);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE vh_activate(IShellBrowser *s,IShellView *view) {
    (void)s;(void)view;return S_OK;
}
static HRESULT STDMETHODCALLTYPE vh_toolbar(IShellBrowser *s,LPTBBUTTONSB b,UINT n,UINT flags) {
    (void)s;(void)b;(void)n;(void)flags;return E_NOTIMPL;
}
static IShellBrowserVtbl host_methods={
    vh_query,vh_add,vh_release,vh_window,vh_toggle,vh_insert,vh_setmenu,vh_remove,
    vh_status,vh_toggle,vh_keys,vh_browse,vh_state,vh_control,vh_message,vh_active,vh_activate,vh_toolbar
};

static BOOL hidden_view(IShellView *view,IPersistFolder2 *expected,IStream **selected,int files,view_callback *cb) {
    CHECK(files>0 && files<=ITEM_COUNT);
    view_host *h=calloc(1,sizeof *h);
    CHECK(h);
    h->iface.lpVtbl=&host_methods;
    h->refs=1;
    h->view=view;
    h->hwnd=CreateWindowExW(WS_EX_TOOLWINDOW,L"STATIC",L"lazykdbx view test",
        WS_OVERLAPPEDWINDOW,0,0,700,420,NULL,NULL,GetModuleHandleW(NULL),NULL);
    CHECK(h->hwnd);
    RECT rect;
    CHECK(GetClientRect(h->hwnd,&rect));
    FOLDERSETTINGS options={FVM_DETAILS,FWF_NOCLIENTEDGE|FWF_NOSUBFOLDERS|FWF_NOWEBVIEW|FWF_NOBROWSERVIEWSTATE};
    HWND child=NULL;
    HRESULT hr=IShellView_CreateViewWindow(view,NULL,&options,&h->iface,&rect,&child);
    printf("CreateViewWindow hr=%08lx child=%d\n",(DWORD)hr,IsWindow(child));
    CHECK(SUCCEEDED(hr) && IsWindow(child) && !IsWindowVisible(child));
    IFolderView *folder=NULL;
    OK(IShellView_QueryInterface(view,&IID_IFolderView,(void **)&folder));
    OK(IShellView_UIActivate(view,SVUIA_ACTIVATE_NOFOCUS));

    ULONGLONG start=GetTickCount64();
    int count=0;
    do {
        MSG msg;
        while (PeekMessageW(&msg,NULL,0,0,PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        hr=IFolderView_ItemCount(folder,SVGIO_ALLVIEW,&count);
        MsgWaitForMultipleObjects(0,NULL,FALSE,20,QS_ALLINPUT);
    } while (!InterlockedCompareExchange(&cb->finished,0,0) && GetTickCount64()-start<5000);
    CHECK(cb->finished);
    OK(IFolderView_ItemCount(folder,SVGIO_ALLVIEW,&count));
    printf("IFolderView count=%d hr=%08lx\n",count,(DWORD)hr);
    IPersistFolder2 *actual=NULL;
    OK(IFolderView_GetFolder(folder,&IID_IPersistFolder2,(void **)&actual));
    CLSID actual_id,expected_id;
    OK(IPersistFolder2_GetClassID(actual,&actual_id));
    IPersistFolder2_Release(actual);
    OK(IPersistFolder2_GetClassID(expected,&expected_id));
    BOOL matches=IsEqualGUID(&actual_id,&expected_id);
    printf("view matches provider class=%d\n",matches);
#ifdef LK_TRACE_VIEW
    if(getenv("LK_MARKER_TEST")) {
        CHECK(matches && count==1);
        PITEMID_CHILD member=NULL;
        PIDLIST_ABSOLUTE base=NULL;
        OK(IFolderView_Item(folder,0,&member));
        CHECK(member && child_index(member)<0);
        OK(IPersistFolder2_GetCurFolder(expected,&base));
        PIDLIST_ABSOLUTE full=ILCombine(base,member);
        WCHAR path[MAX_PATH];
        CHECK(full && SHGetPathFromIDListW(full,path));
        CHECK(wcsrchr(path,L'\\') && !wcscmp(wcsrchr(path,L'\\'),L"\\visible.txt"));
        ILFree(full);
        ILFree(base);
        CoTaskMemFree(member);
        puts("PASS auto enumeration returned physical marker despite virtual folder identity");
        goto close_view;
    }
#endif
    BOOL inserted=matches && !count;
    if (inserted) {
        IShellFolder *source=NULL;
        OK(IFolderView_GetFolder(folder,&IID_IShellFolder,(void **)&source));
        IEnumIDList *list=NULL;
        OK(IShellFolder_EnumObjects(source,NULL,SHCONTF_NONFOLDERS,&list));
        static const IID folder_view_id={0x37a378c0,0xf82d,0x11ce,{0xae,0x65,0x08,0x00,0x2b,0x2e,0x12,0x62}};
        IShellFolderView *edit=NULL;
        OK(IShellView_QueryInterface(view,&folder_view_id,(void **)&edit));
        /* This MinGW C header omits inherited IUnknown slots. */
        struct table { IUnknownVtbl base; IShellFolderViewVtbl view; };
        _Static_assert(offsetof(IShellFolderViewVtbl,AddObject)==5*sizeof(void *),"check SDK ABI");
        const struct table *table=(const struct table *)edit->lpVtbl;
        PITEMID_CHILD member=NULL;
        while ((hr=IEnumIDList_Next(list,1,&member,NULL))==S_OK) {
            UINT index=UINT_MAX;
            HRESULT added=table->view.AddObject(edit,member,&index);
            if (FAILED(added)) CoTaskMemFree(member);
            CHECK(SUCCEEDED(added));
            member=NULL;
        }
        CHECK(hr==S_FALSE);
        IUnknown_Release((IUnknown *)edit);
        IEnumIDList_Release(list);
        IShellFolder_Release(source);
        start=GetTickCount64();
        do {
            MSG msg;
            while (PeekMessageW(&msg,NULL,0,0,PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            OK(IFolderView_ItemCount(folder,SVGIO_ALLVIEW,&count));
            if (count==files) break;
            MsgWaitForMultipleObjects(0,NULL,FALSE,20,QS_ALLINPUT);
        } while (GetTickCount64()-start<1500);
        printf("after insertion count=%d\n",count);
    }
    for (int row=0;matches && count==files && row<count;row++) {
        PITEMID_CHILD id=NULL;
        OK(IFolderView_Item(folder,row,&id));
        int slot=child_index(id);
        CHECK(slot>=0 && slot<ITEM_COUNT && !selected[slot]);
        IShellFolder *source=NULL;
        OK(IFolderView_GetFolder(folder,&IID_IShellFolder,(void **)&source));
        STRRET label={0};
        OK(IShellFolder_GetDisplayNameOf(source,id,SHGDN_NORMAL,&label));
        CHECK(label.uType==STRRET_WSTR && !wcscmp(label.pOleStr,display_name(slot)));
        CoTaskMemFree(label.pOleStr);
        OK(IFolderView_SelectItem(folder,row,SVSI_SELECT|SVSI_DESELECTOTHERS|SVSI_FOCUSED));
        int selected_count=0;
        OK(IFolderView_ItemCount(folder,SVGIO_SELECTION,&selected_count));
        CHECK(selected_count==1);
        IFolderView2 *v2=NULL;
        OK(IFolderView_QueryInterface(folder,&IID_IFolderView2,(void **)&v2));
        IShellItem *item=NULL;
        hr=IFolderView2_GetItem(v2,row,&IID_IShellItem,(void **)&item);
        printf("view GetItem hr=%08lx\n",(DWORD)hr);
        if (SUCCEEDED(hr)) {
            PWSTR name=NULL;
            hr=IShellItem_GetDisplayName(item,SIGDN_NORMALDISPLAY,&name);
            BOOL correct=SUCCEEDED(hr) && name && !wcscmp(name,display_name(slot));
            CoTaskMemFree(name);
            if (correct) {
                hr=IShellItem_BindToHandler(item,NULL,&BHID_Stream,&IID_IStream,(void **)&selected[slot]);
                printf("view item stream hr=%08lx\n",(DWORD)hr);
            }
            IShellItem_Release(item);
        }
        IFolderView2_Release(v2);
        CHECK(selected[slot]);
        IShellFolder_Release(source);
        CoTaskMemFree(id);
        puts(inserted ? "PASS stream from explicitly inserted item" : "PASS stream from automatically enumerated item");
    }
#ifdef LK_TRACE_VIEW
close_view:
#endif
    IFolderView_Release(folder);
    OK(IShellView_UIActivate(view,SVUIA_DEACTIVATE));
    OK(IShellView_DestroyViewWindow(view));
    h->view=NULL;
    DestroyWindow(h->hwnd);
    h->hwnd=NULL;
    vh_release(&h->iface);
    return matches && count==files;
}
