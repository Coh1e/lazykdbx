/* Test host site. Keep the chosen Shell item until the callback has returned. */
typedef struct {
    IServiceProvider site;
    ICommDlgBrowser3 dialog;
    LONG refs,requests,commands;
    IShellItem *chosen;
} result_site;
static result_site *site_for(ICommDlgBrowser3 *s) {
    return CONTAINING_RECORD(s,result_site,dialog);
}
static ULONG STDMETHODCALLTYPE site_add(IServiceProvider *p) {
    return InterlockedIncrement(&((result_site *)p)->refs);
}
static ULONG STDMETHODCALLTYPE site_drop(IServiceProvider *p) {
    result_site *s=(result_site *)p;
    LONG refs=InterlockedDecrement(&s->refs);
    if (!refs) {
        if (s->chosen) IShellItem_Release(s->chosen);
        free(s);
    }
    return refs;
}
static HRESULT STDMETHODCALLTYPE site_query(IServiceProvider *p,REFIID id,void **out) {
    if (!out) return E_POINTER;
    *out=NULL;
    if (IsEqualIID(id,&IID_IUnknown) || IsEqualIID(id,&IID_IServiceProvider)) *out=p;
    else if (IsEqualIID(id,&IID_ICommDlgBrowser) || IsEqualIID(id,&IID_ICommDlgBrowser2) ||
             IsEqualIID(id,&IID_ICommDlgBrowser3)) {
        result_site *s=(result_site *)p;
        InterlockedIncrement(&s->requests);
        *out=&s->dialog;
    } else return E_NOINTERFACE;
    site_add(p);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE site_service(IServiceProvider *p,REFGUID service,REFIID iid,void **out) {
    if (!out) return E_POINTER;
    *out=NULL;
    if (!IsEqualGUID(service,&IID_ICommDlgBrowser)) return E_NOINTERFACE;
    return site_query(p,iid,out);
}
static HRESULT STDMETHODCALLTYPE dlg_query(ICommDlgBrowser3 *p,REFIID id,void **out) {
    return site_query(&site_for(p)->site,id,out);
}
static ULONG STDMETHODCALLTYPE dlg_add(ICommDlgBrowser3 *p) {return site_add(&site_for(p)->site);}
static ULONG STDMETHODCALLTYPE dlg_drop(ICommDlgBrowser3 *p) {return site_drop(&site_for(p)->site);}
static HRESULT STDMETHODCALLTYPE dlg_open(ICommDlgBrowser3 *p,IShellView *shell) {
    result_site *s=site_for(p);
    InterlockedIncrement(&s->commands);
    IFolderView2 *view=NULL;
    IShellItemArray *items=NULL;
    DWORD count=0;
    if (!s->chosen && shell && SUCCEEDED(IShellView_QueryInterface(shell,&IID_IFolderView2,(void **)&view)) &&
        SUCCEEDED(IFolderView2_GetSelection(view,FALSE,&items)) && items &&
        SUCCEEDED(IShellItemArray_GetCount(items,&count)) && count==1)
        IShellItemArray_GetItemAt(items,0,&s->chosen);
    if (items) IShellItemArray_Release(items);
    if (view) IFolderView2_Release(view);
    return S_OK; /* Never launch a file association. */
}
static HRESULT STDMETHODCALLTYPE dlg_notify(ICommDlgBrowser3 *p,IShellView *v,ULONG n) {
    (void)p;(void)v;(void)n;return S_OK;
}
static HRESULT STDMETHODCALLTYPE dlg_include(ICommDlgBrowser3 *p,IShellView *v,LPCITEMIDLIST id) {
    (void)p;(void)v;(void)id;return S_OK;
}
static HRESULT STDMETHODCALLTYPE dlg_menu(ICommDlgBrowser3 *p,IShellView *v,LPWSTR text,int n) {
    (void)p;(void)v;(void)text;(void)n;return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE dlg_flags(ICommDlgBrowser3 *p,DWORD *flags) {
    (void)p;*flags=0;return S_OK;
}
static HRESULT STDMETHODCALLTYPE dlg_column(ICommDlgBrowser3 *p,IShellView *v,int n) {
    (void)p;(void)v;(void)n;return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE dlg_filter(ICommDlgBrowser3 *p,LPWSTR text,int n) {
    (void)p;(void)text;(void)n;return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE dlg_pre(ICommDlgBrowser3 *p,IShellView *v) {
    (void)p;(void)v;return S_OK;
}
static IServiceProviderVtbl site_methods={site_query,site_add,site_drop,site_service};
static ICommDlgBrowser3Vtbl dialog_methods={dlg_query,dlg_add,dlg_drop,dlg_open,dlg_notify,
    dlg_include,dlg_notify,dlg_menu,dlg_flags,dlg_column,dlg_filter,dlg_pre};
static result_site *install_site(IExplorerBrowser *browser) {
    result_site *s=calloc(1,sizeof *s);
    CHECK(s);
    s->site.lpVtbl=&site_methods;
    s->dialog.lpVtbl=&dialog_methods;
    s->refs=1;
    IObjectWithSite *object=NULL;
    OK(IExplorerBrowser_QueryInterface(browser,&IID_IObjectWithSite,(void **)&object));
    OK(IObjectWithSite_SetSite(object,(IUnknown *)&s->site));
    IObjectWithSite_Release(object);
    return s;
}
static BOOL CALLBACK find_list(HWND hwnd,LPARAM out) {
    WCHAR name[64]={0};
    GetClassNameW(hwnd,name,64);
    printf("view child=%ls\n",name);
    if (!wcscmp(name,L"DirectUIHWND") || !wcscmp(name,L"SysListView32")) {
        *(HWND *)out=hwnd;
        return FALSE;
    }
    return TRUE;
}
static IShellItem *activate_result(result_site *site,IFolderView2 *view) {
    IShellView *shell=NULL;
    OK(IFolderView2_QueryInterface(view,&IID_IShellView,(void **)&shell));
    HWND hwnd=NULL;
    OK(IShellView_GetWindow(shell,&hwnd));
    CHECK(hwnd && !IsWindowVisible(hwnd) && site->requests && !site->chosen);
    HWND list=NULL;
    EnumChildWindows(hwnd,find_list,(LPARAM)&list);
    CHECK(list && IsChild(hwnd,list) && !IsWindowVisible(list));
    MSG key={.hwnd=list,.message=WM_KEYDOWN,.wParam=VK_RETURN,.lParam=0x001c0001};
    LONG before=site->commands;
    OK(IShellView_UIActivate(shell,SVUIA_ACTIVATE_FOCUS));
    HRESULT hr=IShellView_TranslateAccelerator(shell,&key);
    if (hr==S_FALSE) DispatchMessageW(&key);
    key.message=WM_KEYUP;
    key.lParam=0xc01c0001;
    if (IShellView_TranslateAccelerator(shell,&key)==S_FALSE) DispatchMessageW(&key);
    ULONGLONG start=GetTickCount64();
    while (GetTickCount64()-start<1200 && site->commands==before) {
        MSG msg;
        while (PeekMessageW(&msg,NULL,0,0,PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        MsgWaitForMultipleObjects(0,NULL,FALSE,10,QS_ALLINPUT);
    }
    printf("Enter hr=%08lx site=%ld commands=%ld\n",(DWORD)hr,site->requests,site->commands-before);
    IShellView_Release(shell);
    CHECK(site->commands==before+1 && site->chosen);
    IShellItem *chosen=site->chosen;
    site->chosen=NULL;
    return chosen;
}
