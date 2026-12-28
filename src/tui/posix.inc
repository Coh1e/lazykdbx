#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <termios.h>
#include <poll.h>
#include <signal.h>
#include <time.h>
typedef char pathchar;
typedef union {size_t n;max_align_t align;} allocation;
void *locked_alloc(size_t n){
    if(n>512u*1024*1024) return NULL;
    size_t bytes=sizeof(allocation)+n;
    allocation *a=mmap(NULL,bytes,PROT_READ|PROT_WRITE,MAP_ANON|MAP_PRIVATE,-1,0);
    if(a==MAP_FAILED) return NULL;
    // Fail closed for small sensitive allocations; large KDF buffers may exceed RLIMIT_MEMLOCK.
    if(mlock(a,bytes)&&n<1024*1024){munmap(a,bytes);return NULL;}
#ifdef MADV_DONTDUMP
    madvise(a,bytes,MADV_DONTDUMP);
#endif
    a->n=n;return a+1;
}
void locked_free(void *p){
    if(!p)return;
    allocation *a=(allocation*)p-1;
    size_t n=a->n+sizeof *a;
    crypto_wipe(a,n);munmap(a,n);
}
void *locked_resize(void *p,size_t n){
    void *q=locked_alloc(n);
    if(q&&p){size_t old=((allocation*)p)[-1].n;memcpy(q,p,n<old?n:old);locked_free(p);}
    return q;
}
static struct termios original;
static volatile sig_atomic_t stop,resize_event;
static void interrupt_terminal(int sig){if(sig==SIGWINCH)resize_event=1;else stop=1;}
static bool begin_terminal(void){
    if(!isatty(1)||tcgetattr(0,&original))return false;
    struct termios raw=original;
    cfmakeraw(&raw);
    signal(SIGWINCH,interrupt_terminal);
    signal(SIGTERM,interrupt_terminal);signal(SIGHUP,interrupt_terminal);signal(SIGINT,interrupt_terminal);
    signal(SIGPIPE,SIG_IGN);
    return !tcsetattr(0,TCSAFLUSH,&raw);
}
static void end_terminal(void){tcsetattr(0,TCSAFLUSH,&original);}
static uint64_t now_ms(void){
    struct timespec t;
#ifdef CLOCK_BOOTTIME
    clock_gettime(CLOCK_BOOTTIME,&t);
#else
    clock_gettime(CLOCK_MONOTONIC,&t);
#endif
    return (uint64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static void dimensions(int *w,int *h){
    struct winsize ws;
    if(!ioctl(1,TIOCGWINSZ,&ws)&&ws.ws_col&&ws.ws_row){*w=ws.ws_col;*h=ws.ws_row;}
}
static int next_byte(int ms){
    struct pollfd fd={0,POLLIN,0};byte c;
    if(poll(&fd,1,ms)<=0)return 0;
    return read(0,&c,1)==1?c:STOP;
}
static int read_key(void){
    if(stop)return STOP;
    if(resize_event){resize_event=0;return RESIZE;}
    static int pending;
    int c=pending?pending:next_byte(80);
    pending=0;
    if(c!=27)return c;
    int seq=next_byte(25);
    if(!seq)return 27;
    if(seq!='['&&seq!='O'){pending=seq;return 27;}
    int code=next_byte(25);
    if(code>='A'&&code<='D')return (int[]){UP,DOWN,RIGHT,LEFT}[code-'A'];
    while(code&&code<64)code=next_byte(25);
    return 0;
}
static pathchar *path_from(const char *s){return strdup(s);}
static FILE *open_file(const char *p,bool write){
    int fd=open(p,(write?O_CREAT|O_EXCL|O_WRONLY:O_RDONLY)|O_NOFOLLOW|O_NONBLOCK,0600);
    if(fd<0)return NULL;
    struct stat st;
    FILE *f=!fstat(fd,&st)&&S_ISREG(st.st_mode)?fdopen(fd,write?"wb":"rb"):NULL;
    if(!f)close(fd);
    return f;
}
static bool flush_file(FILE *f){return !fsync(fileno(f));}
static void unlink_file(const char *p){unlink(p);}
static bool replace_file(const char *tmp,const char *dst,const char *backup){
    if(link(dst,backup))return false;
    return !rename(tmp,dst);
}
#ifdef __APPLE__
#include <objc/message.h>
#include <objc/runtime.h>
#define SEND(o,s) ((id(*)(id,SEL))objc_msgSend)((id)(o),sel_registerName(s))
static long clip_id;
static id board(void){return SEND(objc_getClass("NSPasteboard"),"generalPasteboard");}
static long change(id b){return ((long(*)(id,SEL))objc_msgSend)(b,sel_registerName("changeCount"));}
static void clear_clip(void){
    if(!clip_id)return;
    id b=board();
    if(clip_id&&clip_id==change(b))SEND(b,"clearContents");
    clip_id=0;
}
static id string_value(const void *p,size_t n){
    return ((id(*)(id,SEL,const void*,size_t,unsigned long))objc_msgSend)(SEND(objc_getClass("NSString"),"alloc"),sel_registerName("initWithBytes:length:encoding:"),p,n,4);
}
static bool copy_clip(slice v){
    id pool=SEND(objc_getClass("NSAutoreleasePool"),"new");
    id b=board(),str=string_value(v.p,v.n),type=string_value("public.utf8-plain-text",22);
    SEND(b,"clearContents");
    bool ok=str&&((BOOL(*)(id,SEL,id,id))objc_msgSend)(b,sel_registerName("setString:forType:"),str,type);
    if(ok)clip_id=change(b);
    SEND(str,"release");SEND(type,"release");SEND(pool,"drain");return ok;
}
#elif defined(LK_X11)
#include <X11/Xlib.h>
#include <X11/Xatom.h>
static Display *display;
static Window owner;
static Atom clipboard,utf8,targets;
static slice copied;
static void clear_clip(void){
    if(copied.p){
        XDestroyWindow(display,owner);XFlush(display);
        locked_free(copied.p);copied=(slice){0};
    }
}
static bool copy_clip(slice v){
    if(!display)display=XOpenDisplay(NULL);
    if(!display||!v.n||v.n>65536)return false;
    clear_clip();
    copied=(slice){locked_alloc(v.n),v.n};
    if(!copied.p)return false;
    memcpy(copied.p,v.p,v.n);
    owner=XCreateSimpleWindow(display,DefaultRootWindow(display),0,0,1,1,0,0,0);
    clipboard=XInternAtom(display,"CLIPBOARD",False);
    utf8=XInternAtom(display,"UTF8_STRING",False);targets=XInternAtom(display,"TARGETS",False);
    XSetSelectionOwner(display,clipboard,owner,CurrentTime);
    if(XGetSelectionOwner(display,clipboard)==owner)return true;
    clear_clip();return false;
}
static void pump_clip(void){
    while(display&&XPending(display)){
        XEvent event;
        XNextEvent(display,&event);
        if(!copied.p||event.xany.window!=owner)continue;
        if(event.type==SelectionClear){clear_clip();continue;}
        if(event.type!=SelectionRequest)continue;
        XSelectionRequestEvent r=event.xselectionrequest;
        Atom prop=r.property?r.property:r.target;
        XEvent out={0};
        out.xselection=(XSelectionEvent){.type=SelectionNotify,.requestor=r.requestor,
            .selection=r.selection,.target=r.target,.time=r.time};
        if(r.target==targets){
            Atom types[]={targets,utf8};
            XChangeProperty(display,r.requestor,prop,XA_ATOM,32,PropModeReplace,(byte*)types,2);
            out.xselection.property=prop;
        }else if(r.target==utf8){
            XChangeProperty(display,r.requestor,prop,utf8,8,PropModeReplace,copied.p,copied.n);
            out.xselection.property=prop;
        }
        XSendEvent(display,r.requestor,False,0,&out);XFlush(display);
    }
}
#else
static void clear_clip(void){}
static bool copy_clip(slice v){(void)v;return false;}
#endif
