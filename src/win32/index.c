#define _WIN32_WINNT 0x0a00
#include "share.h"
#include <stdio.h>
#include <stdlib.h>

// Reference files never supply a vault path, a field name, or a command.
static bool valid_id(const byte *id) {
    for (int i=0;i<32;++i) if (!id[i] || !strchr("0123456789abcdef",id[i])) return false;
    return true;
}

// Recognize only the generated suffix. Ordinary renamed files need no suffix.
static bool reference_name(const WCHAR *path,const byte *id) {
    size_t n=wcslen(path);
    if (n<41 || _wcsicmp(path+n-6,L".lkref") || path[n-41]!=L' ' ||
        path[n-40]!=L'[' || path[n-7]!=L']') return true;
    const WCHAR *suffix=path+n-39;
    if (wcsspn(suffix,L"0123456789abcdefABCDEF")!=32) return true;
    if (!id) return false;
    for (unsigned i=0;i<32;i++) if (suffix[i]!=(WCHAR)id[i]) return false;
    return true;
}

// Win32 can normalize trailing spaces, dots and short aliases. Validate the
// actual leaf on the same handle that supplies the bytes, without reopening.
static bool resolved_reference(HANDLE file,const byte *id) {
    WCHAR local[512],*path=local;
    DWORD cap=512;
    DWORD n=GetFinalPathNameByHandleW(file,path,cap,VOLUME_NAME_NONE|FILE_NAME_NORMALIZED);
    if (n>=cap) {
        if (n>32768 || !(path=malloc(n*sizeof *path))) return false;
        cap=n;
        n=GetFinalPathNameByHandleW(file,path,cap,VOLUME_NAME_NONE|FILE_NAME_NORMALIZED);
    }
    bool ok=n && n<cap && !wcschr(path,L':') && reference_name(path,id);
    if (path!=local) free(path);
    return ok;
}

bool pin_reference(const WCHAR *path,char uuid[33],bool *draft,HANDLE *hold) {
    HANDLE h=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,
                         FILE_FLAG_OPEN_REPARSE_POINT,NULL);
    if (h==INVALID_HANDLE_VALUE) return false;
    byte buf[37];
    BY_HANDLE_FILE_INFORMATION info;
    DWORD n;
    bool ok=GetFileType(h)==FILE_TYPE_DISK && GetFileInformationByHandle(h,&info) &&
        !(info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)) &&
        !info.nFileSizeHigh && info.nFileSizeLow==sizeof buf &&
        ReadFile(h,buf,sizeof buf,&n,NULL) && n==sizeof buf &&
        (!memcmp(buf,"LK1 ",4) || !memcmp(buf,"LK+ ",4)) && valid_id(buf+4) && buf[36]=='\n' &&
        reference_name(path,buf+4) && resolved_reference(h,buf+4);
    if (ok) {
        if (draft) *draft=buf[2]=='+';
        memcpy(uuid,buf+4,32);
        uuid[32]=0;
    }
    SecureZeroMemory(buf,sizeof buf);
    if (ok && hold) *hold=h;
    else CloseHandle(h);
    if (!ok) SetLastError(ERROR_INVALID_DATA);
    return ok;
}

bool read_reference(const WCHAR *path,char uuid[33],bool *draft) {
    return pin_reference(path,uuid,draft,NULL);
}

bool new_reference(const WCHAR *path) {
    const WCHAR *leaf=wcsrchr(path,L'\\');
    const WCHAR *slash=wcsrchr(path,L'/');
    if (slash && (!leaf || slash>leaf)) leaf=slash;
    leaf=leaf ? leaf+1 : path;
    size_t n=wcslen(leaf);
    if (n<7 || _wcsicmp(leaf+n-6,L".lkref") || wcschr(leaf,L':') || !reference_name(leaf,NULL)) return false;
    GUID guid;
    if (CoCreateGuid(&guid)!=S_OK) return false;
    byte record[37]="LK+ ";
    for (int i=0;i<16;i++)
        snprintf((char *)record+4+2*i,3,"%02x",((const byte *)&guid)[i]);
    record[36]='\n';
    return publish_new(path,(slice){record,sizeof record});
}

static bool make_folder(WCHAR *path,HANDLE *hold) {
    if (!CreateDirectoryW(path,NULL)) return false;
    *hold=CreateFileW(path,FILE_READ_ATTRIBUTES,FILE_SHARE_READ,NULL,OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,NULL);
    BY_HANDLE_FILE_INFORMATION info;
    return *hold!=INVALID_HANDLE_VALUE && GetFileInformationByHandle(*hold,&info) &&
        (info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY) &&
        !(info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT);
}

static bool make_reference(WCHAR *path,const byte *id,DWORD attr,HANDLE *created) {
    HANDLE h=CreateFileW(path,GENERIC_WRITE|(created?DELETE:0),0,NULL,CREATE_NEW,attr,NULL);
    if (h==INVALID_HANDLE_VALUE) return false;
    // Hand off even a partial write so rollback uses this exact handle.
    if (created) {
        *created=h;
        // Keep the staged marker disposable if the process dies mid-batch.
        FILE_DISPOSITION_INFO discard={TRUE};
        if (!SetFileInformationByHandle(h,FileDispositionInfo,&discard,sizeof discard)) return false;
    }
    byte buf[37]="LK1 ";
    memcpy(buf+4,id,32);
    buf[36]='\n';
    DWORD n;
    bool ok=WriteFile(h,buf,sizeof buf,&n,NULL) && n==sizeof buf;
    if (created) return ok && FlushFileBuffers(h);
    return CloseHandle(h) && ok;
}

bool group_marker(WCHAR *path,const byte *id,HANDLE *created) {
    size_t n=wcslen(path);
    if (n+12>=32768) return false;
    wcscpy(path+n,L"\\.lkgroup");
    bool ok=make_reference(path,id,FILE_ATTRIBUTE_HIDDEN,created);
    path[n]=0;
    return ok;
}

// Bound the visible label in UTF-16 and retain the entire identity suffix.
// Every component is built locally. No separators or extensions from the vault.
bool index_component(WCHAR *out,byte *record,size_t length) {
    size_t bytes=length-34;
    const byte *name=record+34;
    if (bytes>320) {
        bytes=320;
        while (bytes && (name[bytes]&0xc0)==0x80) --bytes;
    }
    WCHAR text[321]={0};
    int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,(char *)name,bytes,text,320);
    if (!n && bytes) return false;
    if (n>80) n=80;
    if (n && IS_HIGH_SURROGATE(text[n-1])) --n;
    text[n]=0;
    for (int i=0;i<n;i++) {
        WCHAR c=text[i];
        if (c<32 || wcschr(L".\\/:*?\"<>|",c) || (c>=0x202a && c<=0x202e) ||
            (c>=0x2066 && c<=0x2069)) text[i]=L'_';
    }
    WCHAR id[33]={0};
    for (int i=0;i<32;i++) id[i]=record[i+1];
    return swprintf(out,128,L"\\%ls [%ls]%ls",n ? text : L"Untitled",id,
                    record[0]=='E' ? L".lkref" : L"")>0;
}

enum result write_index(query *q,const release_guard *guard) {
    HANDLE holds[130]={0};
    size_t lengths[130]={0};
    WCHAR *path=calloc(32768,sizeof *path);
    if (!path) return RESOURCE;
    enum result result=IO_ERROR;
    unsigned depth=0;
    DWORD len=GetFullPathNameW(q->destination,32768,path,NULL);
    if (!len || len>=32768-130 || path[1]!=L':' || path[2]!=L'\\') goto done;
    memmove(path+4,path,(len+1)*sizeof *path);
    memcpy(path,L"\\\\?\\",4*sizeof *path);
    lengths[0]=len+4;
    if (!can_release(guard)) { result=EXPIRED; goto done; }
    if (!make_folder(path,&holds[0])) goto done;
    for (size_t pos=0;pos<q->used;) {
        if (!can_release(guard)) { result=EXPIRED; goto done; }
        byte *row=q->data+pos;
        byte *end=memchr(row,'\n',q->used-pos);
        if (!end) goto done;
        size_t n=(size_t)(end-row);
        pos+=n+1;
        if (n==1 && *row=='-' && depth) {
            CloseHandle(holds[depth]);
            holds[depth--]=NULL;
            continue;
        }
        if (n<34 || row[33]!='\t' || !valid_id(row+1) ||
            (*row!='G' && *row!='E') || lengths[depth]+128>=32768 ||
            !index_component(path+lengths[depth],row,n)) goto done;
        if (*row=='G') {
            if (depth>=128) goto done;
            lengths[++depth]=wcslen(path);
            if (!make_folder(path,&holds[depth]) || !group_marker(path,row+1,NULL)) goto done;
        } else if (!depth || !make_reference(path,row+1,FILE_ATTRIBUTE_NORMAL,NULL)) goto done;
    }
    result=depth ? INVALID : OK;
done:
    for (unsigned i=0;i<=depth;i++)
        if (holds[i] && holds[i]!=INVALID_HANDLE_VALUE) CloseHandle(holds[i]);
    free(path);
    return result;
}

// A selector gets only public reference IDs and relative names. Never open the
// encrypted store or consult a session, even when a watch host is running.
static enum result append_reference(query *rows,const WCHAR *path,const char id[33]) {
    size_t len=wcslen(path);
    for (size_t i=0;i<len;i++) {
        WCHAR c=path[i];
        if (c<32 || c==127 || (c>=0x202a && c<=0x202e) || (c>=0x2066 && c<=0x2069))
            return INVALID;
    }
    int n=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,path,(int)len,NULL,0,NULL,NULL);
    if (n<=0) return INVALID;
    size_t need=rows->used+34+n;
    if (need>64u*1024*1024) return RESOURCE;
    if (need>rows->capacity) {
        size_t size=max(65536u,rows->capacity);
        while (size<need) size*=2;
        byte *data=locked_resize(rows->data,size);
        if (!data) return RESOURCE;
        rows->data=data;
        rows->capacity=size;
    }
    byte *out=rows->data+rows->used;
    if (id) memcpy(out,id,32);
    else memset(out,'-',32); // Public directory row, never a valid entry UUID.
    out[32]='\t';
    if (WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,path,(int)len,(char *)out+33,n,NULL,NULL)!=n)
        return INVALID;
    out[33+n]='\n';
    rows->used=need;
    return OK;
}

static enum result scan_references(query *rows,WCHAR *path,size_t base,unsigned depth) {
    size_t n=wcslen(path);
    if (depth>128 || n+MAX_PATH+2>=32768) return RESOURCE;
    HANDLE dir=open_source(path);
    if (dir==INVALID_HANDLE_VALUE) return IO_ERROR;
    WIN32_FIND_DATAW item;
    wcscpy(path+n,L"\\*");
    HANDLE find=FindFirstFileW(path,&item);
    path[n]=0;
    enum result result=IO_ERROR;
    if (find==INVALID_HANDLE_VALUE) {
        CloseHandle(dir);
        return result;
    }
    do {
        const WCHAR *name=item.cFileName;
        if (!wcscmp(name,L".") || !wcscmp(name,L"..") ||
            !_wcsicmp(name,L".lazykdbx") || (item.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))
            continue;
        bool folder=(item.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0;
        size_t len=wcslen(name);
        if (!folder && (len<7 || _wcsicmp(name+len-6,L".lkref"))) continue;
        path[n]=L'\\';
        wcscpy(path+n+1,name);
        if (folder) {
            result=rows->tree ? append_reference(rows,path+base,NULL) : OK;
            if (result==OK) result=scan_references(rows,path,base,depth+1);
        }
        else {
            char id[33];
            result=read_reference(path,id,NULL) ? append_reference(rows,path+base,id) : INVALID;
        }
        path[n]=0;
        if (result!=OK) goto done;
    } while (FindNextFileW(find,&item));
    result=GetLastError()==ERROR_NO_MORE_FILES ? OK : IO_ERROR;
done:
    FindClose(find);
    CloseHandle(dir);
    return result;
}

static enum result collect(const WCHAR *dir,query *rows,bool tree) {
    if (!dir || !rows || rows->data) return INVALID;
    *rows=(query){.tree=tree};
    WCHAR *path=calloc(32768,sizeof *path);
    if (!path) return RESOURCE;
    enum result result=INVALID;
    DWORD n=GetFullPathNameW(dir,32764,path+4,NULL);
    if (n>3 && n<32764 && path[5]==L':' && path[6]==L'\\') {
        memcpy(path,L"\\\\?\\",4*sizeof *path);
        n+=4;
        while (n>7 && path[n-1]==L'\\') path[--n]=0;
        if (n>7) result=scan_references(rows,path,n+1,0);
    }
    free(path);
    if (result!=OK) {
        locked_free(rows->data);
        *rows=(query){0};
    }
    return result;
}

enum result collect_references(const WCHAR *dir,query *rows) {
    return collect(dir,rows,false);
}

enum result collect_public_tree(const WCHAR *dir,query *rows) {
    return collect(dir,rows,true);
}

enum result list_references(const WCHAR *dir) {
    query rows={0};
    enum result result=collect_references(dir,&rows);
    if (result==OK) result=output(&rows,&(release_guard){.deadline=ULLONG_MAX});
    locked_free(rows.data);
    return result;
}
