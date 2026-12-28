#include <shobjidl.h>

#define LINK_STAGE_CAP (MAX_PATH+64)
typedef struct {
    WCHAR path[LINK_STAGE_CAP];
    HANDLE handle,*pins;
    size_t used,capacity;
} link_stage;

static void release_pins(link_stage *stage) {
    while (stage->used) CloseHandle(stage->pins[--stage->used]);
    free(stage->pins);
    stage->pins=NULL;
}

static bool pin_link_folder(link_stage *stage,const WCHAR *path) {
    if (stage->used>=stage->capacity || !CreateDirectoryW(path,NULL)) return false;
    HANDLE h=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,
                         FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,NULL);
    if (h==INVALID_HANDLE_VALUE) return false;
    stage->pins[stage->used++]=h;
    BY_HANDLE_FILE_INFORMATION info;
    return GetFileInformationByHandle(h,&info) && (info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)
        && !(info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT);
}

/* Every expected item is held open. Count all names, including hidden files,
 * and never traverse reparse points. Reject any unplanned additions. */
static bool count_links(WCHAR *path,size_t *remaining) {
    size_t base=wcslen(path);
    if (base+2>=LINK_STAGE_CAP) return false;
    wcscpy(path+base,L"\\*");
    WIN32_FIND_DATAW item;
    HANDLE find=FindFirstFileW(path,&item);
    path[base]=0;
    if (find==INVALID_HANDLE_VALUE) return false;
    bool ok=false;
    do {
        if (!wcscmp(item.cFileName,L".") || !wcscmp(item.cFileName,L"..")) continue;
        if (!*remaining || (item.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)) goto end;
        --*remaining;
        if (item.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY) {
            if (base+1+wcslen(item.cFileName)>=LINK_STAGE_CAP) goto end;
            path[base]=L'\\';
            wcscpy(path+base+1,item.cFileName);
            bool nested=count_links(path,remaining);
            path[base]=0;
            if (!nested) goto end;
        }
    } while (FindNextFileW(find,&item));
    ok=GetLastError()==ERROR_NO_MORE_FILES;
end:
    FindClose(find);
    return ok;
}

static bool begin_links(link_stage *stage,const WCHAR *dest,size_t count) {
    stage->capacity=count;
    if (count && !(stage->pins=calloc(count,sizeof *stage->pins))) return false;
    GUID id;
    const WCHAR *leaf=wcsrchr(dest,L'\\')+1;
    if (CoCreateGuid(&id)!=S_OK || GetFileAttributesW(dest)!=INVALID_FILE_ATTRIBUTES ||
        GetLastError()!=ERROR_FILE_NOT_FOUND) return false;
    int n=swprintf(stage->path,LINK_STAGE_CAP,L"\\\\?\\%.*ls.lk-part-",(int)(leaf-dest),dest);
    if (n<0 || !StringFromGUID2(&id,stage->path+n,LINK_STAGE_CAP-n) ||
        !CreateDirectoryW(stage->path,NULL)) return false;
    stage->handle=CreateFileW(stage->path,DELETE|FILE_READ_ATTRIBUTES|FILE_WRITE_ATTRIBUTES,
        FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,NULL);
    BY_HANDLE_FILE_INFORMATION info;
    return stage->handle!=INVALID_HANDLE_VALUE && GetFileInformationByHandle(stage->handle,&info) &&
        (info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY) && !(info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT);
}

static bool finish_links(link_stage *stage,const WCHAR *dest) {
    DWORD bytes=(DWORD)wcslen(dest)*sizeof(WCHAR);
    DWORD size=offsetof(FILE_RENAME_INFO,FileName)+bytes;
    FILE_RENAME_INFO *rename=calloc(1,size+sizeof(WCHAR));
    if (!rename) return false;
    rename->FileNameLength=bytes;
    memcpy(rename->FileName,dest,bytes);
    HANDLE changes=FindFirstChangeNotificationW(stage->path,TRUE,
        FILE_NOTIFY_CHANGE_FILE_NAME|FILE_NOTIFY_CHANGE_DIR_NAME);
    size_t remaining=stage->capacity;
    bool ok=changes!=INVALID_HANDLE_VALUE && remaining==stage->used &&
        count_links(stage->path,&remaining) && !remaining;
    release_pins(stage);
    if (ok) ok=WaitForSingleObject(changes,0)==WAIT_TIMEOUT;
    if (changes!=INVALID_HANDLE_VALUE) FindCloseChangeNotification(changes);
    if (ok) ok=SetFileInformationByHandle(stage->handle,FileRenameInfo,rename,size);
    free(rename);
    return ok;
}

/* Never recursively delete an interrupted tree. Other writers may have
 * added files. Only the completed directory receives the requested name. */
static bool stage_file(link_stage *stage,const WCHAR *path,const void *data,DWORD size,DWORD attributes) {
    if (stage->used>=stage->capacity) return false;
    HANDLE h=CreateFileW(path,GENERIC_WRITE,FILE_SHARE_READ,NULL,CREATE_NEW,attributes,NULL);
    if (h==INVALID_HANDLE_VALUE) return false;
    stage->pins[stage->used++]=h;
    DWORD n;
    bool ok=WriteFile(h,data,size,&n,NULL) && n==size && FlushFileBuffers(h);
#ifdef LK_TEST_LINK_STAGE
    extern bool test_link_stage(const WCHAR *);
    if (ok) ok=test_link_stage(path);
#endif
    return ok;
}

/* Serialize in memory and publish without replacing existing files. */
static bool save_link(link_stage *stage,const WCHAR *exe,const WCHAR *args,const WCHAR *output) {
    IShellLinkW *link=NULL;
    IPersistStream *save=NULL;
    IStream *stream=NULL;
    HGLOBAL mem=NULL;
    STATSTG stat={0};
    bool ok=false;
    if (FAILED(CoCreateInstance(&CLSID_ShellLink,NULL,CLSCTX_INPROC_SERVER,
                                &IID_IShellLinkW,(void **)&link))) return false;
    if (IShellLinkW_SetPath(link,exe)==S_OK && IShellLinkW_SetArguments(link,args)==S_OK &&
        SUCCEEDED(IShellLinkW_QueryInterface(link,&IID_IPersistStream,(void **)&save)) &&
        SUCCEEDED(CreateStreamOnHGlobal(NULL,TRUE,&stream)) &&
        SUCCEEDED(IPersistStream_Save(save,stream,TRUE)) &&
        SUCCEEDED(IStream_Stat(stream,&stat,STATFLAG_NONAME)) &&
        !stat.cbSize.HighPart && stat.cbSize.LowPart &&
        SUCCEEDED(GetHGlobalFromStream(stream,&mem))) {
        byte *p=GlobalLock(mem);
        if (p) {
            ok=stage_file(stage,output,p,stat.cbSize.LowPart,FILE_ATTRIBUTE_NORMAL);
            GlobalUnlock(mem);
        }
    }
    if (stream) IStream_Release(stream);
    if (save) IPersistStream_Release(save);
    IShellLinkW_Release(link);
    return ok;
}

static bool link_path(const WCHAR *arg,WCHAR *path) {
    DWORD n=GetFullPathNameW(arg,MAX_PATH,path,NULL);
    if (!*arg || n<=3 || n>=MAX_PATH || path[1]!=L':' || path[2]!=L'\\' ||
        wcspbrk(path+2,L":\"%\r\n")) return false;
    while (n>3 && path[n-1]==L'\\') path[--n]=0;
    return n>3;
}

static bool inside_path(const WCHAR *path,const WCHAR *root) {
    size_t n=wcslen(root);
    return !_wcsnicmp(path,root,n) && (!path[n] || path[n]==L'\\');
}

/* Compare existing directories by resolved volume path, including junctions
   and short names. New output leaves do not yet have handles. */
static bool resolved_link_path(const WCHAR *path,bool new_leaf,WCHAR *out) {
    WCHAR parent[MAX_PATH];
    wcscpy(parent,path);
    const WCHAR *leaf=wcsrchr(path,L'\\')+1;
    if (new_leaf) {
        size_t split=(size_t)(leaf-path);
        if (leaf[wcslen(leaf)-1]==L'.' || leaf[wcslen(leaf)-1]==L' ') return false;
        parent[split==3?3:split-1]=0;
    }
    HANDLE h=CreateFileW(parent,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|
                         FILE_SHARE_DELETE,NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,NULL);
    if (h==INVALID_HANDLE_VALUE) return false;
    DWORD n=GetFinalPathNameByHandleW(h,out,2*MAX_PATH,VOLUME_NAME_GUID);
    CloseHandle(h);
    if (!n || n>=2*MAX_PATH) return false;
    if (new_leaf) {
        if (n+1+wcslen(leaf)>=2*MAX_PATH) return false;
        if (out[n-1]!=L'\\') out[n++]=L'\\';
        wcscpy(out+n,leaf);
    }
    return true;
}

static bool save_location(link_stage *stage,const WCHAR *target) {
    byte info[]="[.ShellClassInfo]\r\nCLSID2={0AFACED1-E828-11D1-9187-B532F1E9575D}\r\nFlags=2\r\n";
    WCHAR file[LINK_STAGE_CAP];
    swprintf(file,LINK_STAGE_CAP,L"%ls\\target.lnk",stage->path);
    if (!save_link(stage,target,L"",file)) return false;
    swprintf(file,LINK_STAGE_CAP,L"%ls\\desktop.ini",stage->path);
    FILE_BASIC_INFO attrs={.FileAttributes=FILE_ATTRIBUTE_READONLY};
    return stage_file(stage,file,info,sizeof info-1,FILE_ATTRIBUTE_HIDDEN|FILE_ATTRIBUTE_SYSTEM) &&
           SetFileInformationByHandle(stage->handle,FileBasicInfo,&attrs,sizeof attrs);
}

static int compare_link_paths(const void *a,const void *b) {
    const WCHAR *left=*(WCHAR *const *)a,*right=*(WCHAR *const *)b;
    return CompareStringOrdinal(left,-1,right,-1,TRUE)-CSTR_EQUAL;
}

static enum result make_links(const WCHAR *vault,const WCHAR *names,const WCHAR *field,const WCHAR *dest,
                              const WCHAR *location,bool automatic,DWORD ms) {
    WCHAR duration[16]={0};
    if (ms && swprintf(duration,16,L" %lu",ms/1000)<0) return INVALID;
    WCHAR entry[MAX_PATH];
    WCHAR exe[MAX_PATH],db[MAX_PATH],root[MAX_PATH],dir[MAX_PATH];
    DWORD n=GetModuleFileNameW(NULL,exe,MAX_PATH);
    if (!n || n>=MAX_PATH || wcschr(exe,L'%') ||
        !link_path(vault,db) || !link_path(names,root) || !link_path(dest,dir) ||
        !*field || wcslen(field)>255 || wcspbrk(field,L"\"\\%\r\n")) return INVALID;
    size_t base=wcslen(root);
    if (inside_path(dir,root)) return INVALID;
    if (location && (!link_path(location,entry) || wcslen(entry)+12>=MAX_PATH ||
        inside_path(entry,root) || inside_path(entry,dir) || inside_path(dir,entry) ||
        GetFileAttributesW(entry)!=INVALID_FILE_ATTRIBUTES)) return INVALID;
    WCHAR source[2*MAX_PATH],output_dir[2*MAX_PATH],place[2*MAX_PATH];
    if (!resolved_link_path(root,false,source) || !resolved_link_path(dir,true,output_dir) ||
        inside_path(output_dir,source)) return INVALID;
    if (location && (!resolved_link_path(entry,true,place) || inside_path(place,source) ||
        inside_path(place,output_dir) || inside_path(output_dir,place))) return INVALID;
    vault_input input={0};
    if (!open_vault(&input,db)) return IO_ERROR;
    close_vault(&input);
    query rows={0};
    enum result result=collect_public_tree(root,&rows);
    if (result!=OK) return result;
    if (FAILED(CoInitializeEx(NULL,COINIT_APARTMENTTHREADED))) {
        locked_free(rows.data);
        return IO_ERROR;
    }
    /* Folders keep their names, but Foo.lkref becomes Foo.lnk. Check the
     * projected tree even when the source volume is case sensitive. */
    WCHAR **paths=NULL;
    link_stage tree={0},shortcut={0};
    size_t count=0,capacity=0;
    for (int write=0;write<2;write++) {
        if (write && !begin_links(&tree,dir,count)) {result=IO_ERROR;goto done;}
        for (size_t pos=0;pos<rows.used;) {
            const byte *row=rows.data+pos;
            const byte *end=memchr(row,'\n',rows.used-pos);
            result=INVALID;
            if (!end || end-row<=33 || row[32]!='\t') goto done;
            WCHAR leaf[MAX_PATH],output[LINK_STAGE_CAP],args[1024];
            int len=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,(char *)row+33,
                                       (int)(end-row-33),leaf,MAX_PATH-1);
            if (!len) goto done;
            leaf[len]=0;
            if (wcspbrk(leaf,L"%:\"\r\n") || wcsstr(leaf,L".\\") || wcsstr(leaf,L" \\") ||
                leaf[len-1]==L'.' || leaf[len-1]==L' ' ||
                wcslen(dir)+1+len>=MAX_PATH || base+1+len>=MAX_PATH) goto done;
            if (swprintf(output,LINK_STAGE_CAP,L"%ls\\%ls",write?tree.path:dir,leaf)<0) goto done;
            if (row[0]=='-') {
                if (write && !pin_link_folder(&tree,output)) {result=IO_ERROR;goto done;}
            } else {
                if (len<7 || _wcsicmp(leaf+len-6,L".lkref")) goto done;
                wcscpy(output+wcslen(output)-6,L".lnk");
                WCHAR id[33]={0};
                for (int i=0;i<32;i++) id[i]=row[i];
                if (swprintf(args,1024,L"%ls \"%ls\" \"%ls\" \"%ls\\%ls\" %ls%ls",
                             automatic?L"view":L"peek",db,field,root,leaf,id,duration)<0) goto done;
                if (write && !save_link(&tree,exe,args,output)) {result=IO_ERROR;goto done;}
            }
            if (!write) {
                if (count==capacity) {
                    capacity=capacity?capacity*2:64;
                    WCHAR **next=realloc(paths,capacity*sizeof *paths);
                    if (!next) {result=RESOURCE;goto done;}
                    paths=next;
                }
                paths[count]=_wcsdup(output+wcslen(dir)+1);
                if (!paths[count]) {result=RESOURCE;goto done;}
                count++;
            }
            result=OK;
            pos=(size_t)(end-rows.data)+1;
        }
        if (!write && count>1) {
            qsort(paths,count,sizeof *paths,compare_link_paths);
            for (size_t i=1;i<count;i++) {
                if (!compare_link_paths(&paths[i-1],&paths[i])) {
                    HANDLE err=GetStdHandle(STD_ERROR_HANDLE);
                    DWORD mode,written;
                    if (GetConsoleMode(err,&mode)) {
                        WriteConsoleW(err,paths[i],(DWORD)wcslen(paths[i]),&written,NULL);
                        WriteConsoleW(err,L"\r\n",2,&written,NULL);
                    } else {
                        char name[4*MAX_PATH];
                        if (WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,paths[i],-1,
                                                name,sizeof name,NULL,NULL)) fprintf(stderr,"%s\n",name);
                    }
                    result=INVALID;
                    goto done;
                }
            }
        }
    }
    query check={0};
    result=collect_public_tree(root,&check);
    if (result!=OK) goto done;
    if (rows.used!=check.used || (rows.used && memcmp(rows.data,check.data,rows.used))) result=CHANGED;
    locked_free(check.data);
    if (result!=OK) goto done;
    if (!finish_links(&tree,dir)) {result=IO_ERROR;goto done;}
    CloseHandle(tree.handle);
    tree.handle=NULL;
    if (location && (!begin_links(&shortcut,entry,2) || !save_location(&shortcut,dir) ||
                     !finish_links(&shortcut,entry))) result=IO_ERROR;
done:
    release_pins(&tree);
    release_pins(&shortcut);
    if (tree.handle && tree.handle!=INVALID_HANDLE_VALUE) CloseHandle(tree.handle);
    if (shortcut.handle && shortcut.handle!=INVALID_HANDLE_VALUE) CloseHandle(shortcut.handle);
    for (size_t i=0;i<count;i++) free(paths[i]);
    free(paths);
    CoUninitialize();
    locked_free(rows.data);
    return result;
}
