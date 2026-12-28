static HANDLE zero_pipe(const WCHAR *pipe) {
    return CreateNamedPipeW(pipe,PIPE_ACCESS_OUTBOUND|FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE|PIPE_NOWAIT|PIPE_REJECT_REMOTE_CLIENTS,1,0,0,0,NULL);
}

static HANDLE open_async(const WCHAR *path) {
    return CreateFileW(path,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,
                       FILE_FLAG_OVERLAPPED|SECURITY_SQOS_PRESENT|SECURITY_IDENTIFICATION,NULL);
}

static BOOL deliver_one(HANDLE server,HANDLE reader,char expected) {
    OVERLAPPED op={0};
    DWORD pid=0,sent=0,got=0,queued=0;
    char bytes[]={expected,'x'},received=0;
    if (!GetNamedPipeClientProcessId(server,&pid) || pid!=GetCurrentProcessId() ||
        !WriteFile(server,bytes,2,&sent,NULL) || sent) return FALSE;
    if (ReadFile(reader,&received,1,NULL,&op) || GetLastError()!=ERROR_IO_PENDING) return FALSE;
    BOOL wrote=WriteFile(server,bytes,2,&sent,NULL);
    if (!wrote || sent!=1 || WaitForSingleObject(reader,1000)!=WAIT_OBJECT_0)
        CancelIoEx(reader,&op);
    BOOL ok=GetOverlappedResult(reader,&op,&got,TRUE);
    if (!PeekNamedPipe(reader,NULL,0,NULL,&queued,NULL)) return FALSE;
    printf("zero idle=0 requested=1 sent=%lu got=%lu queued=%lu\n",sent,got,queued);
    return ok && wrote && sent==1 && got==1 && received==expected && !queued;
}

/* Leave a pending read across revocation. Recreate exactly the same name and
   verify that only a new handle can receive the second generation's byte. */
static int generations(const WCHAR *pipe,const WCHAR *path,BOOL disconnect) {
    HANDLE server=zero_pipe(pipe),old=INVALID_HANDLE_VALUE,fresh=INVALID_HANDLE_VALUE;
    if (server==INVALID_HANDLE_VALUE) return 2;
    OVERLAPPED op={0};
    char received=0;
    DWORD count=0;
    BOOL pending=FALSE;
    int result=2;
    old=open_async(path);
    if (old==INVALID_HANDLE_VALUE || !deliver_one(server,old,'a')) goto done;
    if (ReadFile(old,&received,1,NULL,&op)) {result=1;goto done;}
    if (GetLastError()!=ERROR_IO_PENDING) goto done;
    pending=TRUE;
    if (WaitForSingleObject(old,150)!=WAIT_TIMEOUT) {result=1;goto done;}
    if (disconnect && !DisconnectNamedPipe(server)) goto done;
    CloseHandle(server);
    server=zero_pipe(pipe);
    if (server==INVALID_HANDLE_VALUE) {printf("recreate error=%lu\n",GetLastError());goto done;}
    fresh=open_async(path);
    if (fresh==INVALID_HANDLE_VALUE || !deliver_one(server,fresh,'b')) goto done;
    if (WaitForSingleObject(old,1000)!=WAIT_OBJECT_0) goto done;
    BOOL ok=GetOverlappedResult(old,&op,&count,FALSE);
    DWORD err=ok?0:GetLastError();
    pending=FALSE;
    printf("old pending read ok=%d count=%lu error=%lu\n",ok,count,err);
    if (ok || count) {result=1;goto done;}
    if (err!=ERROR_PIPE_NOT_CONNECTED && err!=ERROR_BROKEN_PIPE) goto done;
    ZeroMemory(&op,sizeof op);
    ok=ReadFile(old,&received,1,NULL,&op);
    err=ok?0:GetLastError();
    pending=err==ERROR_IO_PENDING;
    printf("old new read ok=%d error=%lu\n",ok,err);
    if (ok) result=1;
    else if (err==ERROR_PIPE_NOT_CONNECTED || err==ERROR_BROKEN_PIPE) result=0;
done:
    if (pending) {CancelIoEx(old,&op);GetOverlappedResult(old,&op,&count,TRUE);}
    if (fresh!=INVALID_HANDLE_VALUE) CloseHandle(fresh);
    if (old!=INVALID_HANDLE_VALUE) CloseHandle(old);
    if (server!=INVALID_HANDLE_VALUE) CloseHandle(server);
    return result;
}
