/* Native ExplorerBrowser results view. Only synthetic objects and a private
 * physical marker are supplied. Never navigate a user's namespace. */
#ifdef LK_VAULT_PROXY
#include "result_site.h"
static IShellFolder2 *queued_groups[MAX_GROUPS];
static unsigned queued_count;
static IShellItem *prior_twin;
static BOOL rejected_twin;
#endif
static HRESULT bind_virtual_result(IUnknown *source,IShellItem *item,IStream **out,int slot) {
    IPersistFolder2 *persist=NULL;
    IShellFolder *folder=NULL;
    PIDLIST_ABSOLUTE base=NULL;
    PIDLIST_RELATIVE child=NULL;
    IShellItem *bound=NULL;
    WCHAR path[MAX_PATH],*actual=NULL;
    HRESULT hr=IUnknown_QueryInterface(source,&IID_IPersistFolder2,(void **)&persist);
    if (FAILED(hr)) goto done;
    hr=IPersistFolder2_GetCurFolder(persist,&base);
    if (FAILED(hr)) goto done;
    hr=IShellItem_GetDisplayName(item,SIGDN_FILESYSPATH,&actual);
    printf("results path hr=%08lx\n",(DWORD)hr);
    if (FAILED(hr)) goto done;
    hr=E_INVALIDARG;
    if (!SHGetPathFromIDListW(base,path)) goto done;
    size_t n=wcslen(path);
    if (n+2+wcslen(display_name(slot))>MAX_PATH) goto done;
    path[n]=L'\\';
    wcscpy(path+n+1,display_name(slot));
    if (wcscmp(actual,path) || GetFileAttributesW(path)!=INVALID_FILE_ATTRIBUTES ||
        GetLastError()!=ERROR_FILE_NOT_FOUND) goto done;
    hr=IUnknown_QueryInterface(source,&IID_IShellFolder,(void **)&folder);
    if (FAILED(hr)) goto done;
    ULONG required=slot>=ITEM_COUNT ? SFGAO_FOLDER : SFGAO_STREAM;
    ULONG flags=required;
    hr=IShellFolder_ParseDisplayName(folder,NULL,NULL,actual+n+1,NULL,&child,&flags);
    if (FAILED(hr)) goto done;
    if (!(flags&required) || child_index(child)!=slot) {hr=E_INVALIDARG;goto done;}
#ifdef LK_VAULT_PROXY
    if (slot>=ITEM_COUNT) {
        CHECK(queued_count<MAX_GROUPS);
        hr=IShellFolder_BindToObject(folder,child,NULL,&IID_IShellFolder2,(void **)&queued_groups[queued_count]);
        if (SUCCEEDED(hr)) ++queued_count;
        goto done;
    }
#endif
    hr=SHCreateItemWithParent(base,folder,child,&IID_IShellItem,(void **)&bound);
    if (SUCCEEDED(hr)) hr=IShellItem_BindToHandler(bound,NULL,&BHID_Stream,&IID_IStream,(void **)out);
done:
    if (bound) IShellItem_Release(bound);
    if (folder) IShellFolder_Release(folder);
    if (persist) IPersistFolder2_Release(persist);
    ILFree(base);
    ILFree(child);
    CoTaskMemFree(actual);
    return hr;
}
static BOOL results_view(IUnknown *source,BOOL physical,IStream **selected,LPCWSTR test_root,int expected) {
    HWND host=CreateWindowExW(WS_EX_TOOLWINDOW,L"STATIC",L"lazykdbx results test",
        WS_OVERLAPPEDWINDOW,0,0,700,420,NULL,NULL,GetModuleHandleW(NULL),NULL);
    CHECK(host && !IsWindowVisible(host));
    RECT rect;
    CHECK(GetClientRect(host,&rect));
    IExplorerBrowser *browser=NULL;
    OK(CoCreateInstance(&CLSID_ExplorerBrowser,NULL,CLSCTX_INPROC_SERVER,
                        &IID_IExplorerBrowser,(void **)&browser));
#ifdef LK_VAULT_PROXY
    result_site *site=install_site(browser);
#endif
    OK(IExplorerBrowser_SetOptions(browser,EBO_NAVIGATEONCE|EBO_NOTRAVELLOG|EBO_NOPERSISTVIEWSTATE));
    FOLDERSETTINGS options={FVM_DETAILS,FWF_NOWEBVIEW|FWF_NOBROWSERVIEWSTATE};
    OK(IExplorerBrowser_Initialize(browser,host,&rect,&options));
    HRESULT hr=IExplorerBrowser_FillFromObject(browser,source,EBF_NODROPTARGET);
    printf("FillFromObject physical=%d hr=%08lx\n",physical,(DWORD)hr);
    ULONGLONG start=GetTickCount64();
    IFolderView2 *view=NULL;
    int count=0;
    while (SUCCEEDED(hr) && GetTickCount64()-start<2600) {
        MSG msg;
        while (PeekMessageW(&msg,NULL,0,0,PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (!view) IExplorerBrowser_GetCurrentView(browser,&IID_IFolderView2,(void **)&view);
        if (view && SUCCEEDED(IFolderView2_ItemCount(view,SVGIO_ALLVIEW,&count)) && count>=expected) break;
        MsgWaitForMultipleObjects(0,NULL,FALSE,20,QS_ALLINPUT);
    }
    printf("results view=%d count=%d\n",view!=NULL,count);
    BOOL match=FALSE;
#ifdef LK_VAULT_PROXY
    (void)physical;(void)test_root;
    if (view && SUCCEEDED(hr) && count==expected) {
        test_folder *parent=(test_folder *)source;
        BOOL seen[256]={0};
        int bound=0;
        for (int row=count-1;row>=0;--row) {
            OK(IFolderView2_SelectItem(view,row,SVSI_SELECT|SVSI_DESELECTOTHERS|SVSI_FOCUSED));
            IShellItem *chosen=activate_result(site,view);
            WCHAR *name=NULL;
            OK(IShellItem_GetDisplayName(chosen,SIGDN_NORMALDISPLAY,&name));
            int slot=-1;
            for(int i=0;i<(int)DESCRIPTORS;i++) {
                if (!belongs(&parent->iface,i) || wcscmp(display_name(i),name)) continue;
                CHECK(slot==-1);
                slot=i;
            }
            CoTaskMemFree(name);
            CHECK(slot>=0 && !seen[slot]);
            seen[slot]=TRUE;
            if (slot>=ITEM_COUNT) {
                SFGAOF flags=SFGAO_FOLDER;
                HRESULT attrs=IShellItem_GetAttributes(chosen,SFGAO_FOLDER,&flags);
                printf("auto group slot=%d attributes=%08lx folder=%d\n",slot,(DWORD)attrs,!!(flags&SFGAO_FOLDER));
                CHECK(attrs==S_OK && (flags&SFGAO_FOLDER));
                OK(bind_virtual_result(source,chosen,NULL,slot));
                ++bound;
                IShellItem_Release(chosen);
                continue;
            }
            CHECK(!selected[slot]);
            if (getenv("LK_TWINS")) {
                if (!prior_twin) {
                    IShellItem_AddRef(chosen);
                    prior_twin=chosen;
                } else {
                    IStream *wrong=NULL;
                    CHECK(bind_virtual_result(source,prior_twin,&wrong,slot)==E_INVALIDARG && !wrong);
                    IShellItem_Release(prior_twin);
                    prior_twin=NULL;
                    rejected_twin=TRUE;
                    puts("PASS stale selection rejected across identically named results");
                }
            }
            IStream *direct=NULL;
            hr=IShellItem_BindToHandler(chosen,NULL,&BHID_Stream,&IID_IStream,(void **)&direct);
            CHECK(hr==HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && !direct);
            OK(bind_virtual_result(source,chosen,&selected[slot],slot));
            CHECK(selected[slot]);
            ++bound;
            printf("PASS auto result row=%d slot=%d explicit provider stream\n",row,slot);
            IShellItem_Release(chosen);
        }
        match=bound==expected;
    }
#else
    const int slot=0;
    if (view && count==1) {
        IShellItem *item=NULL;
        hr=IFolderView2_GetItem(view,0,&IID_IShellItem,(void **)&item);
        if (SUCCEEDED(hr)) {
            WCHAR *name=NULL;
            hr=IShellItem_GetDisplayName(item,SIGDN_NORMALDISPLAY,&name);
            BOOL marker=SUCCEEDED(hr) && name && !wcscmp(name,L"visible.txt");
            BOOL synthetic=SUCCEEDED(hr) && name && !wcscmp(name,display_name(slot));
            printf("results marker=%d synthetic=%d name hr=%08lx\n",marker,synthetic,(DWORD)hr);
            CoTaskMemFree(name);
            if (!physical) {
                PIDLIST_ABSOLUTE absolute=NULL;
                HRESULT pidl_hr=SHGetIDListFromObject((IUnknown *)item,&absolute);
                int slot=absolute ? child_index(ILFindLastID(absolute)) : -1;
                printf("results absolute hr=%08lx slot=%d\n",(DWORD)pidl_hr,slot);
                IShellFolder *parent=NULL;
                PCUITEMID_CHILD relative=NULL;
                if (absolute && SUCCEEDED(SHBindToParent(absolute,&IID_IShellFolder,(void **)&parent,&relative))) {
                    IPersistFolder2 *persist=NULL;
                    CLSID cls={0};
                    if (SUCCEEDED(IShellFolder_QueryInterface(parent,&IID_IPersistFolder2,(void **)&persist))) {
                        IPersistFolder2_GetClassID(persist,&cls);
                        IPersistFolder2_Release(persist);
                    }
                    printf("results rebound filesystem=%d slot=%d\n",IsEqualGUID(&cls,&CLSID_ShellFSFolder),
                           child_index(relative));
                    PITEMID_CHILD real=NULL;
                    HRESULT real_hr=SHGetRealIDL(parent,relative,&real);
                    printf("results real hr=%08lx slot=%d\n",(DWORD)real_hr,child_index(real));
                    CoTaskMemFree(real);
                    IShellFolder_Release(parent);
                }
                ILFree(absolute);
            }
            if (physical) match=marker;
            else {
                hr=IShellItem_BindToHandler(item,NULL,&BHID_Stream,&IID_IStream,(void **)selected);
                printf("results stream hr=%08lx\n",(DWORD)hr);
                match=synthetic && SUCCEEDED(hr) && *selected;
                if (!*selected) {
                    IShellItemArray *selection=NULL;
                    hr=IFolderView2_SelectItem(view,0,SVSI_SELECT|SVSI_FOCUSED|SVSI_DESELECTOTHERS);
                    if (SUCCEEDED(hr)) hr=IFolderView2_GetSelection(view,FALSE,&selection);
                    IShellItem *chosen=NULL;
                    if (SUCCEEDED(hr) && selection) hr=IShellItemArray_GetItemAt(selection,0,&chosen);
                    printf("results selection hr=%08lx\n",(DWORD)hr);
                    if (chosen) {
                        name=NULL;
                        hr=IShellItem_GetDisplayName(chosen,SIGDN_NORMALDISPLAY,&name);
                        synthetic=SUCCEEDED(hr) && name && !wcscmp(name,display_name(slot));
                        CoTaskMemFree(name);
                        printf("selection name hr=%08lx synthetic=%d\n",(DWORD)hr,synthetic);
                        hr=IShellItem_BindToHandler(chosen,NULL,&BHID_Stream,&IID_IStream,(void **)selected);
                        printf("selection stream hr=%08lx\n",(DWORD)hr);
                        if (synthetic && !*selected && standard_child) {
                            WCHAR test_path[MAX_PATH];
                            CHECK(swprintf(test_path,MAX_PATH,L"%ls\\%ls",test_root,display_name(slot))>0);
                            HANDLE collision=CreateFileW(test_path,GENERIC_WRITE,
                                FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,
                                CREATE_NEW,FILE_FLAG_DELETE_ON_CLOSE,NULL);
                            CHECK(collision!=INVALID_HANDLE_VALUE);
                            CHECK(bind_virtual_result(source,chosen,selected,slot)==E_INVALIDARG && !*selected);
                            CloseHandle(collision);

                            puts("PASS physical name collision rejected");
                            hr=bind_virtual_result(source,chosen,selected,slot);
                            printf("selection explicit provider rebind hr=%08lx\n",(DWORD)hr);
                        }
                        match=synthetic && SUCCEEDED(hr) && *selected;
                        IShellItem_Release(chosen);
                    }
                    if (selection) IShellItemArray_Release(selection);
                }
            }
            IShellItem_Release(item);
        } else printf("results GetItem hr=%08lx\n",(DWORD)hr);
    }
#endif
    if (view) IFolderView2_Release(view);
    OK(IExplorerBrowser_Destroy(browser));
    IExplorerBrowser_Release(browser);
#ifdef LK_VAULT_PROXY
    site_drop(&site->site);
#endif
    DestroyWindow(host);
    return match;
}
