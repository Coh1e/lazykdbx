/* One viewer per CLI process. Never put field text in a window title,
 * control, clipboard, console scrollback or file. */
typedef struct {
    const release_guard *guard;
    const WCHAR *path;
    const WCHAR *reference;
    const vault_version *version;
    const query *sealed;
    HANDLE changes;
    unsigned modal_depth;
    enum result result;
    bool reveal;
} peek_state;

/* Revalidate the HEAD manifest and every referenced ciphertext object on
 * first use, on notification, and before every plaintext paint. */
static bool peek_objects(peek_state *p,const vault_input *input,bool paint) {
    if (!input->head) return true;
    if (!p->changes) {
        /* Public .lkref edits must not invalidate the ciphertext snapshot. */
        DWORD size=GetFinalPathNameByHandleW(input->metadata,NULL,0,FILE_NAME_NORMALIZED);
        if (!size || size>32768) return false;
        WCHAR *meta=calloc(size,sizeof *meta);
        if (!meta) return false;
        DWORD n=GetFinalPathNameByHandleW(input->metadata,meta,size,FILE_NAME_NORMALIZED);
        if (!n || n>=size) {free(meta);return false;}
        p->changes=FindFirstChangeNotificationW(meta,TRUE,
            FILE_NOTIFY_CHANGE_FILE_NAME|FILE_NOTIFY_CHANGE_DIR_NAME|
            FILE_NOTIFY_CHANGE_SIZE|FILE_NOTIFY_CHANGE_LAST_WRITE|FILE_NOTIFY_CHANGE_ATTRIBUTES);
        free(meta);
        if (p->changes==INVALID_HANDLE_VALUE) {p->changes=NULL;return false;}
    } else {
        DWORD status=WaitForSingleObject(p->changes,0);
        if (status==WAIT_OBJECT_0) {
            if (!FindNextChangeNotification(p->changes)) return false;
        } else if (status!=WAIT_TIMEOUT) return false;
        else if (!paint) return true;
    }
    enum result result=load_guarded_source(input,p->path,NULL,p->guard);
    return result==OK && WaitForSingleObject(p->changes,0)==WAIT_TIMEOUT;
}

static bool peek_current(peek_state *p,vault_input *input,bool paint) {
    vault_version now;
    if (p->result!=OK) return false;
    if (!can_release(p->guard)) p->result=EXPIRED;
    else if (!reference_matches(p->reference,p->sealed) ||
             !open_vault(input,p->path) || !read_version(input,&now) ||
             memcmp(&now,p->version,sizeof now) || !peek_objects(p,input,paint)) {
        if (!can_release(p->guard)) p->result=EXPIRED;
        else {
            p->result=CHANGED;
            SetEvent(p->guard->stop);
        }
    } else if (!can_release(p->guard)) p->result=EXPIRED;
    return p->result==OK;
}

static void peek_draw(peek_state *p,HDC dc,RECT *r) {
    vault_input input={0};
    if (peek_current(p,&input,true)) {
        int n=(int)p->sealed->used;
        DWORD bytes=padded(n);
        byte *copy=locked_alloc(bytes);
        WCHAR *text=locked_alloc(n*sizeof(WCHAR));
        if (!copy || !text) p->result=RESOURCE;
        else {
            memcpy(copy,p->sealed->data,bytes);
            int len=CryptUnprotectMemory(copy,bytes,CRYPTPROTECTMEMORY_SAME_LOGON) ?
                MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,(char *)copy,n,text,n) : 0;
            SecureZeroMemory(copy,bytes);
            if (!len) p->result=INVALID;
            else if (!reference_matches(p->reference,p->sealed)) {
                p->result=CHANGED;
                SetEvent(p->guard->stop);
            }
            else if (!can_release(p->guard)) p->result=EXPIRED;
            else if (p->changes && WaitForSingleObject(p->changes,0)!=WAIT_TIMEOUT)
                p->reveal=false;
            else if (p->reveal && (GetAsyncKeyState(VK_SPACE)&0x8000))
                DrawTextW(dc,text,len,r,DT_NOPREFIX|DT_WORDBREAK|DT_EDITCONTROL);
        }
        locked_free(text);
        locked_free(copy);
    }
    close_vault(&input);
}

static LRESULT CALLBACK peek_proc(HWND w,UINT msg,WPARAM key,LPARAM arg) {
    peek_state *p=(peek_state *)GetWindowLongPtrW(w,GWLP_USERDATA);
    if (msg==WM_NCCREATE) {
        p=((CREATESTRUCTW *)arg)->lpCreateParams;
        SetWindowLongPtrW(w,GWLP_USERDATA,(LONG_PTR)p);
    }
    if (!p) return DefWindowProcW(w,msg,key,arg);
    switch (msg) {
    case WM_TIMER:
        /* USER32 runs a nested pump during menu tracking and sizing.
         * The outer wait cannot observe revocation until it unwinds. */
        if (key!=1) break;
        if (!can_release(p->guard)) p->result=EXPIRED;
        else if (p->modal_depth && p->result==OK) {
            vault_input input={0};
            peek_current(p,&input,false);
            close_vault(&input);
        }
        if (p->result!=OK) {
            p->reveal=false;
            KillTimer(w,1);
            GUITHREADINFO gui={.cbSize=sizeof gui};
            if (GetGUIThreadInfo(GetCurrentThreadId(),&gui) && gui.hwndMoveSize==w)
                PostMessageW(w,WM_KEYDOWN,VK_ESCAPE,1);
            else EndMenu();
            SendMessageW(w,WM_CANCELMODE,0,0);
            ShowWindow(w,SW_HIDE);
        }
        return 0;
    case WM_KEYDOWN:
        if (key==VK_ESCAPE) { DestroyWindow(w); return 0; }
        if (key!=VK_SPACE || (arg&(1L<<30))) break;
        p->reveal=!p->modal_depth && GetFocus()==w && GetForegroundWindow()==w && can_release(p->guard);
        RedrawWindow(w,NULL,NULL,RDW_INVALIDATE|RDW_UPDATENOW);
        return 0;
    case WM_EXITMENULOOP:
    case WM_EXITSIZEMOVE:
        if (p->modal_depth) --p->modal_depth;
        return 0;
    case WM_ENTERMENULOOP:
    case WM_ENTERSIZEMOVE:
        ++p->modal_depth;
        /* fall through */
    case WM_KEYUP:
    case WM_KILLFOCUS:
    case WM_CANCELMODE:
        p->reveal=false;
        RedrawWindow(w,NULL,NULL,RDW_INVALIDATE|RDW_UPDATENOW);
        return 0;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc=BeginPaint(w,&ps);
        RECT r;
        GetClientRect(w,&r);
        FillRect(dc,&r,GetSysColorBrush(COLOR_WINDOW));
        InflateRect(&r,-16,-16);
        BOOL show=p->reveal && GetForegroundWindow()==w && GetFocus()==w &&
                  (GetAsyncKeyState(VK_SPACE)&0x8000) && can_release(p->guard);
        if (show) peek_draw(p,dc,&r);
        else DrawTextW(dc,L"Hold Space to reveal. Esc closes.",-1,&r,DT_NOPREFIX|DT_WORDBREAK);
        EndPaint(w,&ps);
        return 0;
    }
    }
    return DefWindowProcW(w,msg,key,arg);
}

static enum result peek_field(query *q,const release_guard *guard,const WCHAR *path,
                              const vault_version *version,const WCHAR *reference) {
    if (!guard || !guard->owner || !guard->stop || !can_release(guard)) return EXPIRED;
    if (!q->used || q->used>65536) return INVALID;
    peek_state state={.guard=guard,.sealed=q,.path=path,.version=version,.reference=reference};
    WNDCLASSW wc={.lpfnWndProc=peek_proc,.hInstance=GetModuleHandleW(NULL),
                  .lpszClassName=L"LazyKdbxPeek",.hCursor=LoadCursorW(NULL,MAKEINTRESOURCEW(32512))};
    if (!RegisterClassW(&wc)) return IO_ERROR;
    HWND w=CreateWindowExW(WS_EX_TOOLWINDOW,wc.lpszClassName,L"lazykdbx",
        WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU|WS_THICKFRAME,CW_USEDEFAULT,CW_USEDEFAULT,
        540,220,NULL,NULL,wc.hInstance,&state);
    if (!w) return IO_ERROR;
    if (!SetTimer(w,1,100,NULL)) { DestroyWindow(w); return IO_ERROR; }
    HANDLE signals[]={guard->stop,guard->owner,NULL};
    ShowWindow(w,SW_SHOWNORMAL);
    ULONGLONG probe=0;
    while (IsWindow(w)) {
        if (state.result!=OK) break;
        if (!can_release(guard)) { state.result=EXPIRED; break; }
        if (GetTickCount64()>=probe || (state.changes &&
                WaitForSingleObject(state.changes,0)!=WAIT_TIMEOUT)) {
            if (state.changes && state.reveal && WaitForSingleObject(state.changes,0)!=WAIT_TIMEOUT) {
                state.reveal=false;
                RedrawWindow(w,NULL,NULL,RDW_INVALIDATE|RDW_UPDATENOW);
            }
            vault_input input={0};
            bool current=peek_current(&state,&input,false);
            close_vault(&input);
            if (!current) break;
            signals[2]=state.changes;
            probe=GetTickCount64()+200;
        }
        if (state.reveal && !(GetAsyncKeyState(VK_SPACE)&0x8000)) {
            state.reveal=false;
            RedrawWindow(w,NULL,NULL,RDW_INVALIDATE|RDW_UPDATENOW);
        }
        MSG m;
        if (PeekMessageW(&m,NULL,0,0,PM_REMOVE)) {
            if (m.message==WM_QUIT) break;
            DispatchMessageW(&m);
        } else if (MsgWaitForMultipleObjects(signals[2]?3:2,signals,FALSE,25,QS_ALLINPUT)==WAIT_FAILED) {
            state.result=IO_ERROR;
            break;
        }
    }
    if (IsWindow(w)) DestroyWindow(w);
    if (state.changes) FindCloseChangeNotification(state.changes);
    return state.result;
}
