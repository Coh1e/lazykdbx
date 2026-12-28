#include <windows.h>
#include <io.h>
typedef wchar_t pathchar;
static HANDLE input,output;
static DWORD in_mode,out_mode,clip_id;
static UINT oldcp;
static uint64_t now_ms(void) { return GetTickCount64(); }
static bool begin_terminal(void) {
    input=GetStdHandle(STD_INPUT_HANDLE);
    output=GetStdHandle(STD_OUTPUT_HANDLE);
    oldcp=GetConsoleOutputCP();
    if(!GetConsoleMode(input,&in_mode)||!GetConsoleMode(output,&out_mode)) return false;
    if(!SetConsoleMode(output,out_mode|ENABLE_PROCESSED_OUTPUT|ENABLE_VIRTUAL_TERMINAL_PROCESSING)) return false;
    if(!SetConsoleMode(input,ENABLE_WINDOW_INPUT)||!SetConsoleOutputCP(CP_UTF8)) {
        SetConsoleMode(input,in_mode); SetConsoleMode(output,out_mode); return false;
    }
    return true;
}
static void end_terminal(void) {
    SetConsoleMode(input,in_mode); SetConsoleMode(output,out_mode); SetConsoleOutputCP(oldcp);
}
static void dimensions(int *w,int *h) {
    CONSOLE_SCREEN_BUFFER_INFO i;
    if(GetConsoleScreenBufferInfo(output,&i)){
        *w=i.srWindow.Right-i.srWindow.Left+1; *h=i.srWindow.Bottom-i.srWindow.Top+1;
    }
}
static int read_key(void) {
    static char pending[5];
    static int pos,len;
    static WCHAR pair[2];
    if(pos<len) return (unsigned char)pending[pos++];
    INPUT_RECORD rec; DWORD n;
    DWORD state=WaitForSingleObject(input,100);
    if(state==WAIT_TIMEOUT) return 0;
    if(state!=WAIT_OBJECT_0 || !ReadConsoleInputW(input,&rec,1,&n)||!n) return STOP;
    if(rec.EventType==WINDOW_BUFFER_SIZE_EVENT) return RESIZE;
    if(rec.EventType!=KEY_EVENT||!rec.Event.KeyEvent.bKeyDown) return 0;
    KEY_EVENT_RECORD k=rec.Event.KeyEvent;
    if(k.wVirtualKeyCode>=VK_LEFT&&k.wVirtualKeyCode<=VK_DOWN) return LEFT+k.wVirtualKeyCode-VK_LEFT;
    WCHAR c=k.uChar.UnicodeChar;
    if(!c) return 0;
    if(c>=0xd800&&c<=0xdbff){pair[0]=c;return 0;}
    pair[1]=c;
    len=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,pair+(pair[0]?0:1),pair[0]?2:1,pending,4,NULL,NULL);
    SecureZeroMemory(pair,sizeof pair);
    pos=1;
    return len?(unsigned char)pending[0]:0;
}
static void clear_clip(void) {
    if(!clip_id)return;
    for(int i=0;i<5;i++){
        if(!OpenClipboard(NULL)){Sleep(10);continue;}
        if(GetClipboardSequenceNumber()==clip_id) EmptyClipboard();
        clip_id=0; CloseClipboard();return;
    }
}
static bool copy_clip(slice value) {
    int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,(char*)value.p,value.n,NULL,0);
    if(!n) return false;
    HGLOBAL block=GlobalAlloc(GMEM_MOVEABLE|GMEM_ZEROINIT,(n+1)*sizeof(WCHAR));
    WCHAR *s=block?GlobalLock(block):NULL;
    if(!s){GlobalFree(block);return false;}
    MultiByteToWideChar(CP_UTF8,0,(char*)value.p,value.n,s,n);
    GlobalUnlock(block);
    if(OpenClipboard(GetConsoleWindow())){
        bool ok=EmptyClipboard()&&SetClipboardData(CF_UNICODETEXT,block);
        if(ok) clip_id=GetClipboardSequenceNumber();
        CloseClipboard();
        if(ok) return true;
    }
    s=GlobalLock(block); if(s){SecureZeroMemory(s,(n+1)*sizeof(WCHAR));GlobalUnlock(block);}
    GlobalFree(block); return false;
}
static pathchar *path_from(const char *s) {
    int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s,-1,NULL,0);
    WCHAR *p=n?calloc(n,sizeof *p):NULL;
    if(p) MultiByteToWideChar(CP_UTF8,0,s,-1,p,n);
    return p;
}
static FILE *open_file(const pathchar *p,bool write) {return _wfopen(p,write?L"wbx":L"rb");}
static bool flush_file(FILE *f){return !_commit(_fileno(f));}
static void unlink_file(const pathchar *p){DeleteFileW(p);}
static bool replace_file(const pathchar *tmp,const pathchar *dst,const pathchar *backup){
    if(GetFileAttributesW(dst)&FILE_ATTRIBUTE_REPARSE_POINT) return false;
    return ReplaceFileW(dst,tmp,backup,0,NULL,NULL)!=0;
}
