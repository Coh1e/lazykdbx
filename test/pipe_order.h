/* Only public delimiters may be queued. A completion identifies a pipe
 * instance, not an individual reader sharing the same client handle. */
static int order_trial(const WCHAR *pipe,const WCHAR *path,unsigned first,unsigned late_mask,BOOL verbose) {
    HANDLE port=CreateIoCompletionPort(INVALID_HANDLE_VALUE,NULL,0,1);
    HANDLE s[2]={0},c[2]={0};
    OVERLAPPED wr[2]={0},rd[2]={0},*done=NULL;
    BOOL writing[2]={0},reading[2]={0};
    DWORD n=0;
    ULONG_PTR key=0;
    char buf[2]={0};
    int result=2;
    if(!port) return 2;
    for(unsigned i=0;i<2;i++) {
        s[i]=CreateNamedPipeW(pipe,PIPE_ACCESS_OUTBOUND|FILE_FLAG_OVERLAPPED|
            (i?0:FILE_FLAG_FIRST_PIPE_INSTANCE),PIPE_TYPE_BYTE|PIPE_REJECT_REMOTE_CLIENTS,2,0,0,0,NULL);
        if(s[i]==INVALID_HANDLE_VALUE || CreateIoCompletionPort(s[i],port,i+1,0)!=port) goto cleanup;
        c[i]=open_async(path);
        if(c[i]==INVALID_HANDLE_VALUE) goto cleanup;
    }
    unsigned immediate=0;
    for(unsigned phase=0;phase<3;phase++) {
        if(phase!=1) {
            for(unsigned i=0;i<2;i++) {
                if(((late_mask>>i)&1u)!=phase/2) continue;
                if(WriteFile(s[i],"\"",1,NULL,wr+i)) immediate|=1u<<i;
                else if(GetLastError()!=ERROR_IO_PENDING) goto cleanup;
                writing[i]=TRUE;
            }
            if(!phase && !late_mask) {
                if(GetQueuedCompletionStatus(port,&n,&key,&done,verbose?100:0) ||
                   done || GetLastError()!=WAIT_TIMEOUT) {
                    puts("completion before read");
                    goto cleanup;
                }
                DWORD queued=0;
                if(!PeekNamedPipe(c[0],NULL,0,NULL,&queued,NULL)) goto cleanup;
                if(verbose) printf("idle queued=%lu no completion\n",queued);
            }
        } else {
            for(unsigned k=0;k<2;k++) {
                unsigned i=first^k;
                if(!ReadFile(c[i],buf+i,1,NULL,rd+i) && GetLastError()!=ERROR_IO_PENDING) goto cleanup;
                reading[i]=TRUE;
            }
        }
    }
    unsigned winner=2;
    for(unsigned k=0;k<2;k++) {
        if(!GetQueuedCompletionStatus(port,&n,&key,&done,1000) || key<1 || key>2 ||
           n!=1 || done!=&wr[key-1] || !writing[key-1]) goto cleanup;
        writing[key-1]=FALSE;
        if(!k) winner=(unsigned)key-1;
    }
    for(unsigned i=0;i<2;i++) {
        if(WaitForSingleObject(c[i],1000)!=WAIT_OBJECT_0 ||
           !GetOverlappedResult(c[i],rd+i,&n,FALSE) || n!=1 || buf[i]!='"') goto cleanup;
        reading[i]=FALSE;
    }
    result=winner!=first;
    if(verbose) printf("late mask=%u immediate=%u first read=%u first completion=%u\n",
                       late_mask,immediate,first,winner);
cleanup:
    if(result==2) printf("order setup error=%lu\n",GetLastError());
    for(unsigned i=0;i<2;i++) {
        if(reading[i]) {
            CancelIoEx(c[i],rd+i);
            GetOverlappedResult(c[i],rd+i,&n,TRUE);
        }
        if(writing[i]) {
            CancelIoEx(s[i],wr+i);
            GetOverlappedResult(s[i],wr+i,&n,TRUE);
        }
        if(c[i] && c[i]!=INVALID_HANDLE_VALUE) CloseHandle(c[i]);
        if(s[i] && s[i]!=INVALID_HANDLE_VALUE) CloseHandle(s[i]);
    }
    CloseHandle(port);
    return result;
}

static int before_open(const WCHAR *pipe,const WCHAR *path,BOOL listen) {
    HANDLE s=CreateNamedPipeW(pipe,PIPE_ACCESS_OUTBOUND|FILE_FLAG_OVERLAPPED|
        FILE_FLAG_FIRST_PIPE_INSTANCE,PIPE_TYPE_BYTE|PIPE_REJECT_REMOTE_CLIENTS,1,0,0,0,NULL);
    if(s==INVALID_HANDLE_VALUE) return 2;
    HANDLE c=INVALID_HANDLE_VALUE;
    OVERLAPPED connection={0},write={0};
    connection.hEvent=CreateEventW(NULL,TRUE,FALSE,NULL);
    write.hEvent=CreateEventW(NULL,TRUE,FALSE,NULL);
    BOOL connecting=FALSE,writing=FALSE;
    DWORD n=0;
    int result=2;
    if(!connection.hEvent || !write.hEvent) goto finish;
    if(listen) {
        if(ConnectNamedPipe(s,&connection) || GetLastError()!=ERROR_IO_PENDING) goto finish;
        connecting=TRUE;
    }
    BOOL ok=WriteFile(s,"\"",1,NULL,&write);
    DWORD err=ok?0:GetLastError();
    writing=err==ERROR_IO_PENDING;
    printf("preopen listen=%d ok=%d error=%lu\n",listen,ok,err);
    c=open_async(path);
    if(c==INVALID_HANDLE_VALUE) goto finish;
    if(connecting) {
        if(!GetOverlappedResultEx(s,&connection,&n,1000,FALSE)) goto finish;
        connecting=FALSE;
    }
    if(!PeekNamedPipe(c,NULL,0,NULL,&n,NULL)) goto finish;
    printf("preopen queued after open=%lu\n",n);
    result=n==1?0:1;
finish:
    if(writing) {
        CancelIoEx(s,&write);
        GetOverlappedResult(s,&write,&n,TRUE);
    }
    if(connecting) {
        CancelIoEx(s,&connection);
        GetOverlappedResult(s,&connection,&n,TRUE);
    }
    if(connection.hEvent) CloseHandle(connection.hEvent);
    if(write.hEvent) CloseHandle(write.hEvent);
    if(c!=INVALID_HANDLE_VALUE) CloseHandle(c);
    CloseHandle(s);
    return result;
}

static int test_order(const WCHAR *pipe,const WCHAR *path) {
    int mismatch=0;
    for(int listen=0;listen<2;listen++) {
        int r=before_open(pipe,path,listen);
        if(r==2) return 2;
        mismatch|=r;
    }
    for(unsigned late=0;late<4;late++) {
        unsigned misses=0;
        for(unsigned i=0;i<40;i++) {
            int r=order_trial(pipe,path,i%2,late,i<2);
            if(r==2) return r;
            misses+=(unsigned)r;
        }
        printf("late mask=%u mismatches=%u/40\n",late,misses);
        if(misses) mismatch=1;
    }
    return mismatch;
}
