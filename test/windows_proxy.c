/* Private parent/child COM proxy test. Synthetic memory only, no filesystem registration. */
#define _WIN32_WINNT 0x0a00
#define COBJMACROS
#include "../src/win32/locked_stream.h"
#include <stdio.h>
#include <stdlib.h>
static HANDLE first_read;
#ifdef LK_VAULT_PROXY
#include "../src/win32/share.h"
static const char expected[]="current-1-密";
#define FILE_BYTES (64u*1024u*1024u)
static enum result outcome=RESOURCE;
static LONG attempts;
static LONG premature;
static BOOL wrong;
static BOOL replacing,revoked;
static session vault={.interactive=true,.ms=2000};
static SRWLOCK access_lock=SRWLOCK_INIT;
#define ITEM_COUNT 2
#else
#define FILE_BYTES 4096
#define ITEM_COUNT 1
#endif
typedef struct { lk_window *window; LONG index; } item;
#define CHECK(x) do { if (!(x)) {fprintf(stderr,"line %d: %s error=%lu\n",__LINE__,#x,GetLastError());exit(2);} } while(0)
#define OK(x) do {HRESULT hr_=(x);if(FAILED(hr_)){fprintf(stderr,"line %d: %s hr=%08lx\n",__LINE__,#x,(DWORD)hr_);exit(2);}}while(0)

#ifdef LK_VAULT_PROXY
#include "temp_probe.h"
#define MAX_GROUPS 128
static WCHAR paths[ITEM_COUNT+MAX_GROUPS][MAX_PATH];
static UINT descriptor_count=ITEM_COUNT;
static const WCHAR *leaf_name(const WCHAR *path) {
    const WCHAR *slash=wcsrchr(path,L'\\');
    return slash ? slash+1 : path;
}
static char ids[ITEM_COUNT][33];
static const WCHAR *display_name(int i) {return leaf_name(paths[i]);}
static void load_names(void) {
    WCHAR dir[MAX_PATH];
    DWORD len=GetEnvironmentVariableW(L"LK_TEST_NAMES",dir,MAX_PATH);
    CHECK(len && len<MAX_PATH);
    query rows={0};
    CHECK(collect_public_tree(dir,&rows)==OK);
    unsigned files=0;
    for (size_t pos=0;pos<rows.used;) {
        CHECK(rows.used-pos>=35);
        byte *row=rows.data+pos;
        byte *end=memchr(row,'\n',rows.used-pos);
        CHECK(end && end>row+33 && row[32]=='\t');
        BOOL folder=row[0]=='-';
        unsigned slot=folder ? descriptor_count++ : files++;
        CHECK(files<=ITEM_COUNT && descriptor_count<=ITEM_COUNT+MAX_GROUPS);
        int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,(char *)row+33,
                                  (int)(end-row-33),paths[slot],MAX_PATH-1);
        CHECK(n>0);
        if (!folder) {
            memcpy(ids[slot],row,32);
            CHECK(n>6 && !wcscmp(paths[slot]+n-6,L".lkref"));
            wcscpy(paths[slot]+n-6,L".txt");
        }
        pos=(size_t)(end-rows.data)+1;
    }
    CHECK(files==ITEM_COUNT && strcmp(ids[0],ids[1]) && _wcsicmp(paths[0],paths[1]));
    locked_free(rows.data);
    CHECK(SetEnvironmentVariableW(L"LK_TEST_NAMES",NULL));
    if (replacing) {
        HANDLE ready=CreateFileW(L"snapshot.ready",GENERIC_WRITE,0,NULL,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,NULL);
        CHECK(ready!=INVALID_HANDLE_VALUE);
        CloseHandle(ready);
        ULONGLONG start=GetTickCount64();
        while (GetFileAttributesW(L"snapshot.moved")==INVALID_FILE_ATTRIBUTES) {
            CHECK(GetTickCount64()-start<5000);
            Sleep(10);
        }
        CHECK(GetFileAttributesW(dir)==INVALID_FILE_ATTRIBUTES && GetLastError()==ERROR_FILE_NOT_FOUND);
    }
}
static void unpin(void *ctx) {
    close_vault(ctx);
    ReleaseSRWLockExclusive(&access_lock);
}
static BOOL pin(void *ctx) {
    vault_input *input=ctx;
    vault_version version={0};
    slice file={0};
    byte digest[32];
    AcquireSRWLockExclusive(&access_lock);
    BOOL active=lk_window_active(vault.window);
    BOOL opened=active && open_vault(input,L"sample.kdbx");
    BOOL same=opened && read_version(input,&version) &&
        !memcmp(&vault.version,&version,sizeof version);
    BOOL valid=same && load_source(input,L"sample.kdbx",&file)==OK &&
        vault_digest(file,digest) && !memcmp(digest,vault.digest,sizeof digest);
    locked_free(file.p);
    if (valid && lk_window_active(vault.window)) return TRUE;
    if (opened && !same && lk_window_active(vault.window)) revoked=TRUE;
    lk_window_lock(vault.window);
    unpin(ctx);
    return FALSE;
}
static vault_input pinned;
static HRESULT load_field(void *ctx,lk_payload *payload) {
    if (WaitForSingleObject(first_read,0)!=WAIT_OBJECT_0) {
        InterlockedIncrement(&premature);
        return E_ACCESSDENIED;
    }
    item *entry=ctx;
    if (!TryAcquireSRWLockExclusive(&access_lock)) return E_ACCESSDENIED;
    if (attempts && (!vault.window || !lk_window_active(vault.window))) {
        ReleaseSRWLockExclusive(&access_lock);
        return E_ACCESSDENIED;
    }
    ++attempts;
    vault_input input={0};
    query q={.uuid=ids[entry->index],
             .field=entry->index && !getenv("LK_TWINS") ? "Custom" : "Password",.capacity=256};
    CHECK(q.uuid && strlen(q.uuid)==32 && open_vault(&input,L"sample.kdbx"));
    q.data=locked_alloc(q.capacity);
    CHECK(q.data);
    outcome=read_snapshot(&vault,&input,L"sample.kdbx",&q);
    HRESULT result=outcome==OK && q.used<=FILE_BYTES ?
        lk_payload_set(payload,q.data,(ULONG)q.used) : E_ACCESSDENIED;
    locked_free(q.data);
    if (SUCCEEDED(result))
        result=lk_payload_guard(payload,(lk_read_guard){pin,unpin,&pinned});
    if (SUCCEEDED(result)) lk_window_bound(entry->window,lk_window_deadline(vault.window));
    close_vault(&input);
    ReleaseSRWLockExclusive(&access_lock);
    return result;
}
#else
static const WCHAR *display_name(int i) {(void)i;return L"synthetic.txt";}
static HRESULT fill(void *ctx,BYTE *out,ULONG n) {
    (void)ctx;
    memset(out,'A',n);
    return S_OK;
}
#endif
#include "virtual_file.h"
#include "private_folder.h"
#ifdef LK_VAULT_PROXY
#include "hidden_view.h"
#include "results_view.h"
static void walk_public(IShellFolder *folder,BOOL seen[256],unsigned depth,unsigned *empty) {
    CHECK(depth<=MAX_GROUPS);
    IEnumIDList *list=NULL;
    HRESULT hr=IShellFolder_EnumObjects(folder,NULL,SHCONTF_FOLDERS|SHCONTF_NONFOLDERS,&list);
    if (hr==S_FALSE) {++*empty;return;}
    CHECK(hr==S_OK && list);
    PITEMID_CHILD id=NULL;
    while ((hr=IEnumIDList_Next(list,1,&id,NULL))==S_OK) {
        int slot=child_index(id);
        CHECK(slot>=0 && !seen[slot]);
        seen[slot]=TRUE;
        STRRET name={0};
        OK(IShellFolder_GetDisplayNameOf(folder,id,SHGDN_NORMAL,&name));
        CHECK(name.uType==STRRET_WSTR && !wcscmp(name.pOleStr,display_name(slot)));
        PIDLIST_RELATIVE parsed=NULL;
        ULONG attrs=~0u;
        OK(IShellFolder_ParseDisplayName(folder,NULL,NULL,name.pOleStr,NULL,&parsed,&attrs));
        CHECK(child_index(parsed)==slot && attrs==node_flags(slot));
        if (attrs&SFGAO_FOLDER) {
            IStream *denied=NULL;
            CHECK(IShellFolder_BindToStorage(folder,id,NULL,&IID_IStream,(void **)&denied)==E_NOINTERFACE);
            IShellFolder *next=NULL;
            OK(IShellFolder_BindToObject(folder,id,NULL,&IID_IShellFolder,(void **)&next));
            walk_public(next,seen,depth+1,empty);
            IShellFolder_Release(next);
        } else CHECK(depth && (attrs&SFGAO_STREAM));
        CoTaskMemFree(name.pOleStr);
        CoTaskMemFree(parsed);
        CoTaskMemFree(id);
    }
    CHECK(hr==S_FALSE);
    IEnumIDList_Release(list);
}
static void check_tree(IDataObject *obj) {
    BOOL seen[256]={0};
    unsigned empty=0;
    test_folder *root=new_folder(obj);
    root->scope=-2;
    walk_public((IShellFolder *)&root->iface,seen,0,&empty);
    for (UINT i=0;i<descriptor_count;i++) CHECK(seen[i]);
    CHECK(empty && descriptor_count>=ITEM_COUNT+3);
    IShellFolder2_Release(&root->iface);
    printf("PASS Shell tree groups=%u empty=%u\n",descriptor_count-ITEM_COUNT,empty);
}
static void select_group(IDataObject *obj,IStream **streams,int target) {
    test_folder *folder=new_folder(obj);
    OK(CoCreateGuid(&folder->cls));
    folder->scope=-2;
    WCHAR relative[MAX_PATH];
    wcscpy(relative,paths[target]);
    WCHAR *component=relative,*sep;
    while ((sep=wcschr(component,L'\\'))!=NULL) {
        *sep=0;
        PIDLIST_RELATIVE id=NULL;
        ULONG attrs=SFGAO_FOLDER;
        OK(IShellFolder2_ParseDisplayName(&folder->iface,NULL,NULL,component,NULL,&id,&attrs));
        CHECK(attrs&SFGAO_FOLDER);
        IShellFolder2 *next=NULL;
        OK(IShellFolder2_BindToObject(&folder->iface,id,NULL,&IID_IShellFolder2,(void **)&next));
        CoTaskMemFree(id);
        IShellFolder2_Release(&folder->iface);
        folder=CONTAINING_RECORD(next,test_folder,iface);
        component=sep+1;
    }
    CHECK(belongs(&folder->iface,target));
    int files=0;
    for (int i=0;i<ITEM_COUNT;i++) {
        if (!belongs(&folder->iface,i)) continue;
        CHECK(!streams[i]);
        files++;
    }
    WCHAR path[MAX_PATH];
    CHECK(swprintf(path,MAX_PATH,L"empty-view-%lu-%llu",GetCurrentProcessId(),GetTickCount64())>0);
    CHECK(CreateDirectoryW(path,NULL));
    WCHAR absolute[MAX_PATH];
    DWORD size=GetFullPathNameW(path,MAX_PATH,absolute,NULL);
    CHECK(size && size<MAX_PATH);
    PIDLIST_ABSOLUTE location=ILCreateFromPathW(absolute);
    CHECK(location);
    OK(IPersistFolder2_Initialize(&folder->persist,location));
    ILFree(location);
    SFV_CREATE cfg={0};
    cfg.cbSize=sizeof cfg;
    view_callback *cb=new_callback();
    cfg.psfvcb=&cb->iface;
    cfg.pshf=(IShellFolder *)&folder->iface;
    IShellView *view=NULL;
    OK(SHCreateShellFolderView(&cfg,&view));
    BOOL ready=hidden_view(view,&folder->persist,streams,files,cb);
    cb_drop(&cb->iface);
    for (int i=0;i<ITEM_COUNT;i++)
        if (belongs(&folder->iface,i)) CHECK(streams[i]);
    IShellView_Release(view);
    IShellFolder2_Release(&folder->iface);
    CHECK(RemoveDirectoryW(path));
    CHECK(ready);
}
static void select_results(IDataObject *obj,IStream **streams) {
    test_folder *folder=new_folder(obj);
    folder->scope=-2;
    OK(CoCreateGuid(&folder->cls));
    BOOL visited[ITEM_COUNT+MAX_GROUPS]={0};
    unsigned empty=0,with_files=0;
    for(unsigned next=0;;next++) {
        int count=0,files=0;
        for(UINT i=0;i<descriptor_count;i++) {
            if (!belongs(&folder->iface,i)) continue;
            ++count;
            if (i<ITEM_COUNT) ++files;
        }
        WCHAR path[MAX_PATH];
        /* A retained Shell item must never resolve in a later view, even
         * if navigation recreates a group in the same timer tick. */
        GUID view_id;
        WCHAR token[40];
        OK(CoCreateGuid(&view_id));
        CHECK(StringFromGUID2(&view_id,token,40));
        CHECK(swprintf(path,MAX_PATH,L"results-%ls",token)>0);
        CHECK(CreateDirectoryW(path,NULL));
        WCHAR absolute[MAX_PATH];
        DWORD size=GetFullPathNameW(path,MAX_PATH,absolute,NULL);
        CHECK(size && size<MAX_PATH);
        PIDLIST_ABSOLUTE location=ILCreateFromPathW(absolute);
        CHECK(location);
        OK(IPersistFolder2_Initialize(&folder->persist,location));
        ILFree(location);
        folder->results_only=TRUE;
        BOOL filled=results_view((IUnknown *)&folder->iface,FALSE,streams,absolute,count);
        IShellFolder2_Release(&folder->iface);
        CHECK(RemoveDirectoryW(path));
        CHECK(filled);
        if (!count) ++empty;
        if (files) ++with_files;
        if (next==queued_count) break;
        folder=CONTAINING_RECORD(queued_groups[next],test_folder,iface);
        CHECK(folder->scope>=ITEM_COUNT && (UINT)folder->scope<descriptor_count && !visited[folder->scope]);
        visited[folder->scope]=TRUE;
        queued_groups[next]=NULL;
    }
    CHECK(queued_count==descriptor_count-ITEM_COUNT && empty);
    if (getenv("LK_TWINS")) CHECK(rejected_twin && !prior_twin);
    CHECK(with_files==(getenv("LK_SPLIT_VIEW") ? 2u : 1u));
    for(int i=0;i<ITEM_COUNT;i++) CHECK(streams[i]);
    printf("PASS result groups=%u empty=%u groups with files=%u\n",queued_count,empty,with_files);
}
static void select_fields(IDataObject *obj,IStream **streams) {
    if (getenv("LK_VAULT_RESULTS")) {
        select_results(obj,streams);
        return;
    }
    int groups=0;
    for (int i=0;i<ITEM_COUNT;i++) {
        if (streams[i]) continue;
        select_group(obj,streams,i);
        ++groups;
    }
    CHECK(groups==(getenv("LK_SPLIT_VIEW") ? 2 : 1));
    printf("PASS selected %d streams from %d Shell views\n",ITEM_COUNT,groups);
}
/* The client receives only the host's ordered public descriptors. The two
 * expected fixture IDs are test oracles, never used to select a vault entry. */
static void receive_names(IDataObject *obj) {
    WCHAR unused[MAX_PATH];
    CHECK(!GetEnvironmentVariableW(L"LK_TEST_NAMES",unused,MAX_PATH));
    FORMATETC fmt={names,NULL,DVASPECT_CONTENT,-1,TYMED_HGLOBAL};
    STGMEDIUM data={0};
    OK(IDataObject_GetData(obj,&fmt,&data));
    CHECK(data.tymed==TYMED_HGLOBAL && GlobalSize(data.hGlobal)>=GROUP_SIZE);
    FILEGROUPDESCRIPTORW *group=GlobalLock(data.hGlobal);
    CHECK(group && group->cItems>=ITEM_COUNT && group->cItems<=ITEM_COUNT+MAX_GROUPS);
    descriptor_count=group->cItems;
    CHECK(GlobalSize(data.hGlobal)>=GROUP_SIZE);
    for (UINT i=0;i<descriptor_count;i++) {
        const FILEDESCRIPTORW *d=group->fgd+i;
        CHECK(!!(d->dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)==(i>=ITEM_COUNT));
        CHECK(wcsnlen(d->cFileName,MAX_PATH)<MAX_PATH);
        wcscpy(paths[i],d->cFileName);
    }
    const char *oracle[]={getenv("LK_TEST_UUID"),getenv("LK_TEST_SECOND")};
    memset(ids,0,sizeof ids);
    for (int i=0;i<ITEM_COUNT;i++) {
        const FILEDESCRIPTORW *d=group->fgd+i;
        CHECK(!(d->dwFlags&FD_FILESIZE) && wcsnlen(d->cFileName,MAX_PATH)<MAX_PATH);

        if (getenv("LK_TWINS")) {
            CHECK(!wcscmp(display_name(i),L"同名.txt"));
            int nested=wcsstr(paths[i],L"\\资料\\")!=NULL;
            CHECK(oracle[nested] && strlen(oracle[nested])==32);
            memcpy(ids[i],oracle[nested],33);
            continue;
        }
        for (int j=0;j<ITEM_COUNT;j++) {
            WCHAR expected_name[MAX_PATH];
            CHECK(oracle[j] && strlen(oracle[j])==32);
            CHECK(swprintf(expected_name,MAX_PATH,L"same-名 [%hs].txt",oracle[j])>0);
            if (!wcscmp(display_name(i),expected_name)) memcpy(ids[i],oracle[j],33);
        }
        CHECK(ids[i][0]);
    }
    CHECK(strcmp(ids[0],ids[1]));
    reset_snapshot_keys();
    GlobalUnlock(data.hGlobal);
    ReleaseStgMedium(&data);
    if (replacing) puts("PASS public descriptors received after name tree moved");
}
static void verify_refresh(IDataObject *obj) {
    PITEMID_CHILD stale=child_id(0);
    CHECK(stale && child_index(stale)==0);
    IShellFolder2 *old=&new_folder(obj)->iface;
    IEnumIDList *prior=NULL,*clone=NULL;
    OK(IShellFolder2_EnumObjects(old,NULL,SHCONTF_NONFOLDERS,&prior));
    receive_names(obj);
    OK(IEnumIDList_Clone(prior,&clone));
    PITEMID_CHILD next=NULL;
    CHECK(IEnumIDList_Next(prior,1,&next,NULL)==STG_E_REVERTED && !next);
    CHECK(IEnumIDList_Next(clone,1,&next,NULL)==STG_E_REVERTED && !next);
    IEnumIDList_Release(prior);
    IEnumIDList_Release(clone);
    IShellFolder2 *folder=&new_folder(obj)->iface;
    PITEMID_CHILD current=child_id(0);
    CHECK(current && child_index(current)==0);
    IStream *unexpected=NULL;
    CHECK(IShellFolder2_BindToStorage(old,current,NULL,&IID_IStream,(void **)&unexpected)==
          E_INVALIDARG && !unexpected);
    IShellFolder2_Release(old);
    for (int pass=0;pass<2;pass++) {
        PITEMID_CHILD rejected=pass ? current : stale;
        if (pass) ((BYTE *)current)[3]=1;
        CHECK(child_index(rejected)==-1);
        STRRET name={0};
        CHECK(IShellFolder2_GetDisplayNameOf(folder,rejected,SHGDN_NORMAL,&name)==E_INVALIDARG);
        CHECK(IShellFolder2_CompareIDs(folder,0,rejected,rejected)==E_INVALIDARG);
        IStream *stream=NULL;
        CHECK(IShellFolder2_BindToStorage(folder,rejected,NULL,&IID_IStream,(void **)&stream)==
              E_INVALIDARG && !stream);
    }
    CoTaskMemFree(current);
    CoTaskMemFree(stale);
    IShellFolder2_Release(folder);
    puts("PASS stale snapshot and mismatched Shell slots rejected before binding");
}
#endif
/* Compare a filesystem item and the virtual group through the system Shell.
 * No clipboard, Explorer process, file associations or namespace registration. */
static void shell_probe(IDataObject *obj) {
    WCHAR path[MAX_PATH];
    DWORD length=GetModuleFileNameW(NULL,path,MAX_PATH);
    CHECK(length && length<MAX_PATH);
    IShellItem *exe=NULL;
    OK(SHCreateItemFromParsingName(path,NULL,&IID_IShellItem,(void **)&exe));
    IDataObject *control=NULL;
    OK(IShellItem_BindToHandler(exe,NULL,&BHID_DataObject,&IID_IDataObject,(void **)&control));
    IShellItemArray *items=NULL;
    OK(SHCreateShellItemArrayFromDataObject(control,&IID_IShellItemArray,(void **)&items));
    DWORD count=0;
    OK(IShellItemArray_GetCount(items,&count));
    CHECK(count==1);
    IShellItemArray_Release(items);
    IDataObject_Release(control);
    IShellItem_Release(exe);
    items=NULL;
    HRESULT hr=SHCreateShellItemArrayFromDataObject(obj,&IID_IShellItemArray,(void **)&items);
    printf("Shell filesystem control=1 virtual array hr=%08lx\n",(DWORD)hr);
    if (SUCCEEDED(hr)) {
        OK(IShellItemArray_GetCount(items,&count));
        printf("Shell virtual count=%lu\n",count);
        CHECK(count==ITEM_COUNT);
        for (DWORD i=0;i<count;i++) {
            IShellItem *item=NULL;
            OK(IShellItemArray_GetItemAt(items,i,&item));
            IStream *stream=NULL;
            hr=IShellItem_BindToHandler(item,NULL,&BHID_Stream,&IID_IStream,(void **)&stream);
            printf("Shell item=%lu stream hr=%08lx\n",i,(DWORD)hr);
            if (stream) IStream_Release(stream);
            IShellItem_Release(item);
        }
        IShellItemArray_Release(items);
    }
    IShellItem *first=NULL;
    hr=SHGetItemFromDataObject(obj,DOGIF_DEFAULT,&IID_IShellItem,(void **)&first);
    printf("Shell first item hr=%08lx\n",(DWORD)hr);
    if (first) IShellItem_Release(first);
}
static void refused(IStream *s) {
    BYTE b=0;
    ULONG n=0;
    HRESULT hr=IStream_Read(s,&b,1,&n);
    CHECK(hr==STG_E_ACCESSDENIED && n==0 && b!='A');
}
static void client(HANDLE input) {
    BYTE buffer[8192];
    DWORD size=0;
    CHECK(ReadFile(input,buffer,sizeof buffer,&size,NULL) && size);
    CloseHandle(input);
    IStream *packet=NULL,*stream=NULL,*clone=NULL;
    OK(CreateStreamOnHGlobal(NULL,TRUE,&packet));
    OK(IStream_Write(packet,buffer,size,NULL));
    LARGE_INTEGER zero={0};
    OK(IStream_Seek(packet,zero,STREAM_SEEK_SET,NULL));
    IDataObject *obj=NULL;
    OK(CoUnmarshalInterface(packet,&IID_IDataObject,(void **)&obj));
#ifdef LK_VAULT_PROXY
    receive_names(obj);
    verify_refresh(obj);
    check_tree(obj);
#endif
    shell_probe(obj);

    IEnumFORMATETC *list=NULL;
    OK(IDataObject_EnumFormatEtc(obj,DATADIR_GET,&list));
    FORMATETC offered[2]={0};
    ULONG fetched=0;
    OK(IEnumFORMATETC_Next(list,2,offered,&fetched));
    CHECK(fetched==2 && offered[0].cfFormat==names && offered[1].cfFormat==contents);
    CHECK(offered[1].tymed==TYMED_ISTREAM && offered[1].lindex==0);
    for (ULONG i=0;i<fetched;i++) CoTaskMemFree(offered[i].ptd);
    IEnumFORMATETC_Release(list);
    check_name(obj);
    check_directory(obj);
    FORMATETC fmt={contents,NULL,DVASPECT_CONTENT,0,TYMED_HGLOBAL};
    CHECK(IDataObject_QueryGetData(obj,&fmt)==DV_E_TYMED);
    fmt.tymed=TYMED_ISTREAM;
    fmt.lindex=ITEM_COUNT;
    STGMEDIUM invalid={0};
    CHECK(IDataObject_GetData(obj,&fmt,&invalid)==DV_E_LINDEX);
    fmt.lindex=0;
    OK(IDataObject_QueryGetData(obj,&fmt));
    STGMEDIUM medium={0};
    OK(IDataObject_GetData(obj,&fmt,&medium));
    CHECK(medium.tymed==TYMED_ISTREAM);
    IStream *selected[ITEM_COUNT]={0};
#ifdef LK_VAULT_PROXY
    if (getenv("LK_VAULT_VIEW")) select_fields(obj,selected);
#endif
    stream=selected[0] ? selected[0] : parent_stream(obj,0);
    IStream_Release(packet);
    OK(IStream_Clone(stream,&clone));
    BYTE b=0;
    ULONG n=0;
    STATSTG stat={0};
#ifdef LK_VAULT_PROXY
    CHECK(IStream_Stat(stream,&stat,STATFLAG_NONAME)==STG_E_INVALIDFUNCTION);
    CHECK(IStream_Seek(stream,zero,STREAM_SEEK_END,NULL)==STG_E_INVALIDFUNCTION);
    OK(IStream_Read(stream,&b,0,&n));
#else
    OK(IStream_Stat(stream,&stat,STATFLAG_NONAME));
    CHECK(stat.cbSize.QuadPart==FILE_BYTES);
    OK(IStream_Read(stream,&b,0,&n));
    OK(IStream_Seek(stream,zero,STREAM_SEEK_END,NULL));
    CHECK(IStream_Read(stream,&b,1,&n)==S_FALSE && !n);
#endif
    OK(IStream_Seek(stream,zero,STREAM_SEEK_SET,NULL));
    Sleep(2100);
    CHECK(SetEvent(first_read));
#ifdef LK_VAULT_PROXY
    if (wrong) {
        refused(stream);
        refused(clone);
        fmt.lindex=1;
        STGMEDIUM other={0};
        other.tymed=TYMED_ISTREAM;
        other.pstm=selected[1] ? selected[1] : parent_stream(obj,1);
        refused(other.pstm);
        ReleaseStgMedium(&other);
        fmt.lindex=0;
    } else {
        const ULONG field_bytes=sizeof expected-1;
        BYTE *value=locked_alloc(field_bytes);
        CHECK(value);
        IO_COUNTERS before,after;
        CHECK(GetProcessIoCounters(GetCurrentProcess(),&before));
        OK(IStream_Read(stream,value,3,&n));
        CHECK(n==3);
        OK(IStream_Stat(clone,&stat,STATFLAG_NONAME));
        CHECK(stat.cbSize.QuadPart==field_bytes);
        OK(IStream_Read(stream,value+3,field_bytes-3,&n));
        const char *first=getenv("LK_TEST_UUID");
        CHECK(first && n==field_bytes-3 &&
              !memcmp(value,!strcmp(first,ids[0]) ? expected : "current-2-密",field_bytes));
        locked_free(value);
        OK(IStream_Seek(stream,zero,STREAM_SEEK_SET,NULL));
        Sleep(900);
        fmt.lindex=1;
        STGMEDIUM other={0};
        other.tymed=TYMED_ISTREAM;
        other.pstm=selected[1] ? selected[1] : parent_stream(obj,1);
        BYTE *custom=locked_alloc(160); CHECK(custom);
        ULONG size=getenv("LK_TWINS") ? field_bytes : 137;
        CHECK(IStream_Read(other.pstm,custom,160,&n)==S_FALSE && n==size);
        if (getenv("LK_TWINS")) {
            CHECK(!memcmp(custom,!strcmp(first,ids[1]) ? expected : "current-2-密",size));
        } else {
            for (ULONG i=0;i<n;i++) CHECK(custom[i]=='x');
        }
        locked_free(custom);
        CHECK(GetProcessIoCounters(GetCurrentProcess(),&after));
        CHECK(after.WriteOperationCount==before.WriteOperationCount &&
              after.WriteTransferCount==before.WriteTransferCount);
        ULARGE_INTEGER end={0};
        OK(IStream_Seek(other.pstm,zero,STREAM_SEEK_END,&end));
        CHECK(end.QuadPart==size);
        OK(IStream_Seek(other.pstm,zero,STREAM_SEEK_SET,NULL));
        if (replacing) {
            HANDLE ready=CreateFileW(L"ready",GENERIC_WRITE,0,NULL,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,NULL);
            CHECK(ready!=INVALID_HANDLE_VALUE);
            CloseHandle(ready);
            ULONGLONG start=GetTickCount64();
            while (GetFileAttributesW(L"replaced")==INVALID_FILE_ATTRIBUTES) {
                CHECK(GetTickCount64()-start<5000);
                Sleep(10);
            }
        } else Sleep(1300);
        refused(other.pstm);
        ReleaseStgMedium(&other);
        CHECK(IDataObject_GetData(obj,&fmt,&other)==STG_E_ACCESSDENIED);
        fmt.lindex=0;
        refused(stream);
        refused(clone);
    }
#else
    OK(IStream_Read(stream,&b,1,&n));
    CHECK(n==1 && b=='A');
    Sleep(2200);
    refused(stream);
    refused(clone);
#endif
    IStream_Release(clone);
    IStream_Release(stream);
    ReleaseStgMedium(&medium);
#ifdef LK_VAULT_PROXY
    check_tree(obj);
#endif
    check_name(obj);
    check_directory(obj);
    STGMEDIUM late={0};
    CHECK(IDataObject_GetData(obj,&fmt,&late)==STG_E_ACCESSDENIED);
    IDataObject_Release(obj);
#ifdef LK_VAULT_PROXY
    puts(wrong ? "PASS wrong password denied both streams" : replacing ?
        "PASS replacement denied cached streams, clone and reopen" :
        "PASS KDBX protected field, partial reads, expired streams and reopen denied");
#else
    puts("PASS virtual file name before and after expiry, delayed stream, no HGLOBAL content or late reopen");
    puts("PASS cross-process IStream: first byte delivered, subsequent and untouched clone reads denied");
#endif
}
static void host(void) {
    SECURITY_ATTRIBUTES sa={sizeof sa,NULL,TRUE};
    HANDLE input,output;
    CHECK(CreatePipe(&input,&output,&sa,16384));
    CHECK(SetHandleInformation(output,HANDLE_FLAG_INHERIT,0));
    WCHAR path[MAX_PATH],cmd[128];
    DWORD length=GetModuleFileNameW(NULL,path,MAX_PATH);
    CHECK(length && length<MAX_PATH);
    first_read=CreateEventW(&sa,TRUE,FALSE,NULL);
    CHECK(first_read);
    CHECK(swprintf(cmd,128,L"stream_test --client %llu %llu",(unsigned long long)(UINT_PTR)input,
                   (unsigned long long)(UINT_PTR)first_read)>0);
    STARTUPINFOEXW startup={0};
    startup.StartupInfo.cb=sizeof startup;
    startup.StartupInfo.dwFlags=STARTF_USESTDHANDLES;
    HANDLE allowed[5]={input,NULL,NULL,NULL,first_read};
    allowed[1]=CreateFileW(L"NUL",GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,
                           &sa,OPEN_EXISTING,0,NULL);
    CHECK(allowed[1]!=INVALID_HANDLE_VALUE);
    HANDLE self=GetCurrentProcess();
    CHECK(DuplicateHandle(self,GetStdHandle(STD_OUTPUT_HANDLE),self,&allowed[2],
                          0,TRUE,DUPLICATE_SAME_ACCESS));
    CHECK(DuplicateHandle(self,GetStdHandle(STD_ERROR_HANDLE),self,&allowed[3],
                          0,TRUE,DUPLICATE_SAME_ACCESS));
    startup.StartupInfo.hStdInput=allowed[1];
    startup.StartupInfo.hStdOutput=allowed[2];
    startup.StartupInfo.hStdError=allowed[3];
    SIZE_T bytes=0;
    InitializeProcThreadAttributeList(NULL,1,0,&bytes);
    CHECK(bytes && (startup.lpAttributeList=malloc(bytes)));
    CHECK(InitializeProcThreadAttributeList(startup.lpAttributeList,1,0,&bytes));
    CHECK(UpdateProcThreadAttribute(startup.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                    allowed,sizeof allowed,NULL,NULL));
    PROCESS_INFORMATION child={0};
    CHECK(CreateProcessW(path,cmd,NULL,NULL,TRUE,EXTENDED_STARTUPINFO_PRESENT,
                         NULL,NULL,&startup.StartupInfo,&child));
    DeleteProcThreadAttributeList(startup.lpAttributeList);
    free(startup.lpAttributeList);
    for(size_t i=0;i<4;i++) CloseHandle(allowed[i]);
    CloseHandle(child.hThread);
    virtual_file *file=calloc(1,sizeof *file);
    CHECK(file);
    file->iface.lpVtbl=&methods;
    file->refs=1;
    IStream *packet=NULL;
    OK(CreateStreamOnHGlobal(NULL,TRUE,&packet));
    OK(CoMarshalInterface(packet,&IID_IDataObject,(IUnknown *)&file->iface,MSHCTX_LOCAL,NULL,MSHLFLAGS_NORMAL));
    LARGE_INTEGER zero={0};
    OK(IStream_Seek(packet,zero,STREAM_SEEK_SET,NULL));
    BYTE buffer[8192];
    ULONG n=0;
    OK(IStream_Read(packet,buffer,sizeof buffer,&n));
    CHECK(n && n<sizeof buffer);
    DWORD written=0;
    CHECK(WriteFile(output,buffer,n,&written,NULL) && written==n);
    CloseHandle(output);
    IStream_Release(packet);
    CHECK(WaitForSingleObject(child.hProcess,15000)==WAIT_OBJECT_0);
    DWORD code=1;
    CHECK(GetExitCodeProcess(child.hProcess,&code) && !code);
    CloseHandle(child.hProcess);
    CHECK(WaitForSingleObject(first_read,0)==WAIT_OBJECT_0);
    CloseHandle(first_read);
    for (int i=0;i<ITEM_COUNT;i++)
        CHECK(file->items[i].window && !lk_window_active(file->items[i].window));
#ifdef LK_VAULT_PROXY
    CHECK(!premature && attempts==(wrong ? 1 : 2) && outcome==(wrong ? AUTH : OK));
    puts("PASS no field load before explicit nonempty read");
    CHECK(!lk_window_active(vault.window));
    CHECK(revoked==replacing);
    lk_window_close(vault.window);
#endif
    IDataObject_Release(&file->iface);
}
int main(int argc,char **argv) {
#ifdef LK_VAULT_PROXY
    temp_probe probe={0};
    if(argc==1) start_temp(&probe);
    verify_temp_path();
    wrong=getenv("LK_TEST_WRONG")!=NULL;
    replacing=getenv("LK_TEST_REPLACE")!=NULL;
    if (replacing) vault.ms=30000;
    if (argc==1) load_names();
#endif
    OK(CoInitializeEx(NULL,argc==1 ? COINIT_MULTITHREADED : COINIT_APARTMENTTHREADED));
    names=RegisterClipboardFormatW(L"FileGroupDescriptorW");
    contents=RegisterClipboardFormatW(L"FileContents");
    CHECK(names && contents);
    if(argc==1) host();
    else {
        CHECK(argc==4 && !strcmp(argv[1],"--client"));
        first_read=(HANDLE)(UINT_PTR)strtoull(argv[3],NULL,10);
        CHECK(GetFileType(GetStdHandle(STD_INPUT_HANDLE))==FILE_TYPE_CHAR && getchar()==EOF);
        client((HANDLE)(UINT_PTR)strtoull(argv[2],NULL,10));
        CloseHandle(first_read);
    }
    CoUninitialize();
#ifdef LK_VAULT_PROXY
    if(argc==1) finish_temp(&probe);
#endif
    return 0;
}
