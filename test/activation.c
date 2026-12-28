/* Public-only COM activation. Optional isolated mode uses volatile test keys. */
#define _WIN32_WINNT 0x0a00
#define COBJMACROS
#include "../src/win32/locked_stream.h"
#include <stdio.h>
#include <stdlib.h>
#define CHECK(x) do { if (!(x)) {fprintf(stderr,"line %d: %s error=%lu\n",__LINE__,#x,GetLastError());exit(2);} } while(0)
#define OK(x) do {HRESULT hr_=(x);if(FAILED(hr_)){fprintf(stderr,"line %d: %s hr=%08lx\n",__LINE__,#x,(DWORD)hr_);exit(2);}}while(0)
#define ITEM_COUNT 1
#define FILE_BYTES 4096
typedef struct { lk_window *window; LONG index; } item;
static const WCHAR *display_name(int i) {(void)i;return L"synthetic.txt";}
static LONG fills;
static BOOL view_ok;
static HRESULT fill(void *ctx,BYTE *out,ULONG n) {
    (void)ctx;InterlockedIncrement(&fills);memset(out,'A',n);return S_OK;
}
#include "virtual_file.h"
static PITEMID_CHILD standard_child;
#define LK_TRACE_VIEW
#include "private_folder.h"
#include "hidden_view.h"
#include "results_view.h"

static CLSID class_id;
static LONG refs=1,calls;
static virtual_file *shared;
static ULONG STDMETHODCALLTYPE add(IClassFactory *s) {
    (void)s;return InterlockedIncrement(&refs);
}
static ULONG STDMETHODCALLTYPE drop(IClassFactory *s) {
    (void)s;return InterlockedDecrement(&refs);
}
static HRESULT STDMETHODCALLTYPE query_class(IClassFactory *s,REFIID id,void **out) {
    *out=NULL;
    if (!IsEqualIID(id,&IID_IUnknown) && !IsEqualIID(id,&IID_IClassFactory)) return E_NOINTERFACE;
    *out=s;add(s);return S_OK;
}
static HRESULT STDMETHODCALLTYPE make(IClassFactory *s,IUnknown *outer,REFIID id,void **out) {
    (void)s;
    InterlockedIncrement(&calls);
    *out=NULL;
    if (outer) return CLASS_E_NOAGGREGATION;
    test_folder *folder=new_folder(&shared->iface);
    folder->cls=class_id;
    HRESULT hr=IShellFolder2_QueryInterface(&folder->iface,id,out);
    IShellFolder2_Release(&folder->iface);
    return hr;
}
static HRESULT STDMETHODCALLTYPE lock_factory(IClassFactory *s,BOOL on) {
    (void)s;(void)on;return S_OK;
}
static IClassFactoryVtbl vtable={query_class,add,drop,make,lock_factory};
static IClassFactory factory={&vtable};

static void inspect(const char *label,HRESULT hr,IShellFolder *folder) {
    printf("%s hr=%08lx\n",label,(DWORD)hr);
    if (FAILED(hr)) return;
    IEnumIDList *list=NULL;
    OK(IShellFolder_EnumObjects(folder,NULL,SHCONTF_NONFOLDERS,&list));
    PITEMID_CHILD id=NULL;
    CHECK(IEnumIDList_Next(list,1,&id,NULL)==S_OK);
    STRRET text={0};
    OK(IShellFolder_GetDisplayNameOf(folder,id,SHGDN_NORMAL,&text));
    CHECK(text.uType==STRRET_WSTR && !wcscmp(text.pOleStr,L"synthetic.txt"));
    CoTaskMemFree(text.pOleStr);
    CoTaskMemFree(id);
    IEnumIDList_Release(list);
    IShellFolder_Release(folder);
    puts("PASS remote folder enumeration and name");
}
static void check_streams(REFCLSID cls) {
    IStream *selected=NULL;
    IShellFolder *a=NULL,*b=NULL;
    OK(CoCreateInstance(cls,NULL,CLSCTX_LOCAL_SERVER,&IID_IShellFolder,(void **)&a));
    const IID *required[]={&IID_IShellFolder2,&IID_IPersistFolder,&IID_IPersistFolder2};
    const char *interfaces[]={"IShellFolder2","IPersistFolder","IPersistFolder2"};
    BOOL ready=TRUE;
    for (size_t i=0;i<3;i++) {
        IUnknown *iface=NULL;
        HRESULT result=IShellFolder_QueryInterface(a,required[i],(void **)&iface);
        printf("default view %s hr=%08lx\n",interfaces[i],(DWORD)result);
        if (iface) IUnknown_Release(iface);
        else ready=FALSE;
    }
    if (ready) {
        IPersistFolder2 *persist=NULL;
        OK(IShellFolder_QueryInterface(a,&IID_IPersistFolder2,(void **)&persist));
        CLSID identity;
        OK(IPersistFolder2_GetClassID(persist,&identity));
        CHECK(IsEqualGUID(cls,&identity));
        WCHAR path[MAX_PATH];
        DWORD len=GetModuleFileNameW(NULL,path,MAX_PATH);
        CHECK(len && len<MAX_PATH);
        WCHAR *slash=wcsrchr(path,L'\\');
        CHECK(slash && slash-path<MAX_PATH-48);
        swprintf(slash,48,L"\\view-%lu-%llu",GetCurrentProcessId(),GetTickCount64());
        CHECK(CreateDirectoryW(path,NULL));
        HANDLE marker=INVALID_HANDLE_VALUE;
        if(getenv("LK_MARKER_TEST") || getenv("LK_RESULTS_TEST")) {
            WCHAR file[MAX_PATH];
            CHECK(swprintf(file,MAX_PATH,L"%ls\\visible.txt",path)>0);
            marker=CreateFileW(file,GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                               NULL,CREATE_NEW,FILE_FLAG_DELETE_ON_CLOSE,NULL);
            CHECK(marker!=INVALID_HANDLE_VALUE);
        }
        PIDLIST_ABSOLUTE parent=ILCreateFromPathW(path),copy=NULL;
        CHECK(parent);
        OK(IPersistFolder2_Initialize(persist,parent));
        OK(IPersistFolder2_GetCurFolder(persist,&copy));
        CHECK(copy && ILIsEqual(parent,copy));
        if (getenv("LK_RESULTS_TEST")) {
            IShellFolder *desktop=NULL,*control=NULL;
            OK(SHGetDesktopFolder(&desktop));
            OK(IShellFolder_BindToObject(desktop,parent,NULL,&IID_IShellFolder,(void **)&control));
            BOOL baseline=results_view((IUnknown *)control,TRUE,&selected,path,1);
            IShellFolder_Release(control);
            IShellFolder_Release(desktop);
            BOOL bound=results_view((IUnknown *)a,FALSE,&selected,path,1);
            view_ok=baseline && bound;
            printf("results physical control=%d provider stream=%d\n",baseline,bound);
            if (selected) Sleep(2100);
        }
        ILFree(parent);
        ILFree(copy);

        IShellFolder2 *details=NULL;
        OK(IShellFolder_QueryInterface(a,&IID_IShellFolder2,(void **)&details));
        SHCOLUMNID column;
        OK(IShellFolder2_MapColumnToSCID(details,0,&column));
        VARIANT value;
        VariantInit(&value);
        PITEMID_CHILD child=child_id(0);
        CHECK(child);
        OK(IShellFolder2_GetDetailsEx(details,child,&column,&value));
        CHECK(V_VT(&value)==VT_BSTR && !wcscmp(V_BSTR(&value),display_name(0)));
        VariantClear(&value);
        CoTaskMemFree(child);
        IShellFolder2_Release(details);
        puts("PASS folder identity, PIDL roundtrip and name column");
        SFV_CREATE config={0};
        config.cbSize=sizeof config;
        config.pshf=a;
        view_callback *cb=new_callback();
        config.psfvcb=&cb->iface;
        IShellView *view=NULL;
        HRESULT result=SHCreateShellFolderView(&config,&view);
        printf("SHCreateShellFolderView hr=%08lx\n",(DWORD)result);
        if (view) {
            if (getenv("LK_VIEW_TEST") && !getenv("LK_RESULTS_TEST")) {view_ok=hidden_view(view,persist,&selected,1,cb);Sleep(2100);}
            IShellView_Release(view);
            printf("background requests=%ld completed=%ld\n",cb->background,cb->finished);
            puts("PASS default Shell view created");
        }
        cb_drop(&cb->iface);
        IPersistFolder2_Release(persist);
        if(marker!=INVALID_HANDLE_VALUE) CloseHandle(marker);
        CHECK(RemoveDirectoryW(path));
    }
    IEnumIDList *list=NULL;
    OK(IShellFolder_EnumObjects(a,NULL,SHCONTF_NONFOLDERS,&list));
    PITEMID_CHILD id=NULL;
    CHECK(IEnumIDList_Next(list,1,&id,NULL)==S_OK);
    IEnumIDList_Release(list);
    IStream *first=selected,*clone=NULL,*second=NULL;
    if (!first) OK(IShellFolder_BindToStorage(a,id,NULL,&IID_IStream,(void **)&first));
    OK(IStream_Clone(first,&clone));
    IShellFolder_Release(a);
    BYTE byte=0;
    ULONG got=0;
    OK(IStream_Read(first,&byte,1,&got));
    CHECK(got==1 && byte=='A');
    if (selected) puts("PASS selected item read after view closed and idle interval");
    Sleep(900);
    OK(CoCreateInstance(cls,NULL,CLSCTX_LOCAL_SERVER,&IID_IShellFolder,(void **)&b));
    OK(IShellFolder_BindToStorage(b,id,NULL,&IID_IStream,(void **)&second));
    OK(IStream_Read(second,&byte,1,&got));
    CHECK(got==1 && byte=='A');
    Sleep(1300);
    IStream *held[]={first,clone,second};
    for (size_t i=0;i<3;i++) {
        got=9;byte=0;
        CHECK(IStream_Read(held[i],&byte,1,&got)==STG_E_ACCESSDENIED && !got && byte!='A');
        IStream_Release(held[i]);
    }
    IStream *late=NULL;
    CHECK(IShellFolder_BindToStorage(b,id,NULL,&IID_IStream,(void **)&late)==STG_E_ACCESSDENIED && !late);
    CoTaskMemFree(id);
    IShellFolder_Release(b);
    puts("PASS two independent activations share expiry, retained streams and rebind denied");
}
static int client(WCHAR *name) {
    CLSID cls;
    OK(CLSIDFromString(name,&cls));
    WCHAR path[64];
    swprintf(path,64,L"::%ls",name);
    PIDLIST_ABSOLUTE pidl=NULL;
    HRESULT hr=SHParseDisplayName(path,NULL,&pidl,0,NULL);
    printf("SHParseDisplayName hr=%08lx\n",(DWORD)hr);
    IShellFolder *folder=NULL;
    if (SUCCEEDED(hr)) {
        IShellFolder *desktop=NULL;
        OK(SHGetDesktopFolder(&desktop));
        hr=IShellFolder_BindToObject(desktop,pidl,NULL,&IID_IShellFolder,(void **)&folder);
        inspect("desktop BindToObject",hr,folder);
        IShellFolder_Release(desktop);
        CoTaskMemFree(pidl);
    }
    folder=NULL;
    hr=SHCoCreateInstance(NULL,&cls,NULL,&IID_IShellFolder,(void **)&folder);
    inspect("SHCoCreateInstance",hr,folder);
    folder=NULL;
    hr=CoCreateInstance(&cls,NULL,CLSCTX_LOCAL_SERVER,&IID_IShellFolder,(void **)&folder);
    inspect("CoCreateInstance local",hr,folder);
    return FAILED(hr)?2:0;
}
/* Volatile test keys outside Software\Classes. Only this child sees the
 * substitute HKCR. Delete exactly the keys created by this run. */
static void isolated(WCHAR *name) {
    WCHAR key[100],sub[80],exe[MAX_PATH+4];
    swprintf(key,100,L"Software\\LkShellTest-%ls",name);
    swprintf(sub,80,L"CLSID\\%ls",name);
    DWORD n=GetModuleFileNameW(NULL,exe+1,MAX_PATH);
    CHECK(n && n<MAX_PATH);
    exe[0]=L'"';exe[n+1]=L'"';exe[n+2]=0;
    HKEY root=NULL,cls=NULL,folder=NULL,local=NULL;
    DWORD disposition=0,attrs=SFGAO_FOLDER|SFGAO_HASSUBFOLDER;
    LSTATUS rc=RegCreateKeyExW(HKEY_CURRENT_USER,key,0,NULL,REG_OPTION_VOLATILE,
                               KEY_ALL_ACCESS,NULL,&root,&disposition);
    CHECK(rc==ERROR_SUCCESS && disposition==REG_CREATED_NEW_KEY);
    rc=RegCreateKeyExW(root,sub,0,NULL,REG_OPTION_VOLATILE,KEY_ALL_ACCESS,NULL,&cls,NULL);
    if (!rc) rc=RegCreateKeyExW(cls,L"ShellFolder",0,NULL,REG_OPTION_VOLATILE,KEY_ALL_ACCESS,NULL,&folder,NULL);
    if (!rc) rc=RegSetValueExW(folder,L"Attributes",0,REG_DWORD,(BYTE *)&attrs,sizeof attrs);
    if (!rc) rc=RegCreateKeyExW(cls,L"LocalServer32",0,NULL,REG_OPTION_VOLATILE,KEY_ALL_ACCESS,NULL,&local,NULL);
    if (!rc) rc=RegSetValueExW(local,NULL,0,REG_SZ,(BYTE *)exe,(n+3)*sizeof(WCHAR));
    if (!rc) rc=RegOverridePredefKey(HKEY_CLASSES_ROOT,root);
    if (!rc) {
        puts("private HKCR: ShellFolder + LocalServer32");
        client(name);
        rc=RegOverridePredefKey(HKEY_CLASSES_ROOT,NULL);
    }
    if (local) RegCloseKey(local);
    if (folder) RegCloseKey(folder);
    if (cls) {
        RegDeleteKeyW(cls,L"LocalServer32");
        RegDeleteKeyW(cls,L"ShellFolder");
        RegCloseKey(cls);
    }
    RegDeleteKeyW(root,sub);
    RegDeleteKeyW(root,L"CLSID");
    RegCloseKey(root);
    CHECK(RegDeleteKeyW(HKEY_CURRENT_USER,key)==ERROR_SUCCESS);
    CHECK(rc==ERROR_SUCCESS);
    puts("private keys removed");
}
static int host(void) {
    CLSID cls;
    OK(CoCreateGuid(&cls));
    class_id=cls;
    WCHAR id[40],cmd[100],path[MAX_PATH];
    CHECK(StringFromGUID2(&cls,id,40));
    DWORD len=GetModuleFileNameW(NULL,path,MAX_PATH);
    CHECK(len && len<MAX_PATH);
    swprintf(cmd,100,L"activation %ls",id);
    DWORD cookie=0;
    shared=calloc(1,sizeof *shared);
    CHECK(shared);
    shared->iface.lpVtbl=&methods;
    shared->refs=1;
    OK(CoRegisterClassObject(&cls,(IUnknown *)&factory,CLSCTX_LOCAL_SERVER,REGCLS_MULTIPLEUSE,&cookie));
    PROCESS_INFORMATION pi={0};
    STARTUPINFOW si={0};
    si.cb=sizeof si;
    DWORD code=2;
    if (CreateProcessW(path,cmd,NULL,NULL,FALSE,0,NULL,NULL,&si,&pi)) {
        CloseHandle(pi.hThread);
        if (WaitForSingleObject(pi.hProcess,20000)==WAIT_OBJECT_0)
            GetExitCodeProcess(pi.hProcess,&code);
        CloseHandle(pi.hProcess);
    }
    OK(CoRevokeClassObject(cookie));
    IDataObject_Release(&shared->iface);
    printf("factory calls=%ld registration revoked\n",calls);
    printf("content fills=%ld\n",fills);
    return code || !calls || fills!=1 ? 2 : 0;
}
int wmain(int argc,WCHAR **argv) {
    setvbuf(stdout,NULL,_IONBF,0);
    CHECK(argc==1 || argc==2);
    OK(CoInitializeEx(NULL,argc==1?COINIT_MULTITHREADED:COINIT_APARTMENTTHREADED));
    names=RegisterClipboardFormatW(L"FileGroupDescriptorW");
    contents=RegisterClipboardFormatW(L"FileContents");
    if (getenv("LK_STANDARD_CHILD")) {
        WCHAR path[MAX_PATH];
        DWORD len=GetModuleFileNameW(NULL,path,MAX_PATH);
        CHECK(len && len<MAX_PATH);
        WCHAR *leaf=wcsrchr(path,L'\\');
        CHECK(leaf && leaf-path<MAX_PATH-16);
        wcscpy(leaf+1,display_name(0));
        PIDLIST_ABSOLUTE simple=SHSimpleIDListFromPath(path);
        CHECK(simple);
        standard_child=ILClone(ILFindLastID(simple));
        CHECK(standard_child);
        ILFree(simple);
    }
    int code=argc==1?host():client(argv[1]);
    if (argc==2 && !code) {
        CLSID cls;
        OK(CLSIDFromString(argv[1],&cls));
        check_streams(&cls);
        if ((getenv("LK_VIEW_TEST") || getenv("LK_RESULTS_TEST")) && !view_ok) code=1;
    }
    if (argc==2 && !code && getenv("LK_ISOLATED_CLASSES")) isolated(argv[1]);
    ILFree(standard_child);
    CoUninitialize();
    return code;
}
