// Standalone POSIX test. No synthetic clock or clipboard is linked into the application.
#include <sys/wait.h>
#include <stdio.h>
#include <unistd.h>
// Simulate process termination exactly before and after publishing the candidate.
static int crash_stage;
static int test_rename(const char *src,const char *dst){
    if(crash_stage==1)_exit(71);
    int result=rename(src,dst);
    if(!result&&crash_stage==2)_exit(72);
    return result;
}
#define rename test_rename
#define main application_main
#include "../src/tui/app.c"
#undef main
#include <assert.h>
int main(void){
    if(!freopen("/dev/null","w",stdout))return 1;
    master=locked_alloc(INPUT_SIZE);
    v=locked_alloc(sizeof *v);
    assert(master&&v);
    const char *pw="clock-synthetic";
    assert(create_kdbx((slice){(byte*)pw,strlen(pw)},&current)==OK);
    assert(vault_digest(current,db.base));
    strcpy(v->input,pw);v->len=strlen(pw);
    assert(unlock_ui());
    assert(change_entry(NEW_ENTRY,group()->id,NULL,"sample",0));
    assert(dirty());
    char folder[]="build/tui-crash-XXXXXX";
    assert(mkdtemp(folder));
    char dst[128];
    snprintf(dst,sizeof dst,"%s/test.kdbx",folder);
    assert(create_file(dst,db.versions[0]));
    for(int i=1;i<=2;i++){
        pid_t pid=fork();
        assert(pid>=0);
        if(!pid){
            crash_stage=i;
            publish(dst,current,db.base);
            _exit(99);
        }
        int status;
        assert(waitpid(pid,&status,0)==pid&&WIFEXITED(status)&&WEXITSTATUS(status)==70+i);
        byte digest[32];
        assert(vault_digest(db.versions[i-1],digest)&&same_file(dst,digest));
    }
    fprintf(stderr,"PASS original or verified candidate survives termination at rename\n");
    action('2');action('e');action('t');action('x');
    assert(v->mode==EDIT && !strcmp(v->input,"tx"));
    tick(idle+899999);
    assert(unlocked);
    tick(idle+900000);
    assert(!unlocked&&!cat&&!active&&!*master&&!*v->input&&db.sealed);
    assert(!memcmp(&cached,&(vault_key){0},sizeof cached));
    strcpy(v->input,"bad");v->len=3;submit();
    assert(!unlocked&&db.sealed);
    strcpy(v->input,pw);v->len=strlen(pw);submit();
    assert(unlocked&&dirty()&&v->mode==EDIT&&!strcmp(v->input,"tx"));
    action(27);action('?');action(13);
    assert(v->mode==ENTRY_FORM);
    action('X');action(9);action('Y');action(9);action('Z');
    tick(idle+900000);
    assert(!unlocked&&!*v->form.values[0]&&!*v->input);
    strcpy(v->input,pw);v->len=strlen(pw);submit();
    assert(v->mode==ENTRY_FORM&&!strcmp(v->input,"Z"));
    action(13);
    assert(v->mode==BROWSE&&!strcmp(selected()->title,"X")&&!strcmp(selected()->user,"Y"));
    action('H');
    assert(history_open&&history_count==1&&change_count==3);
    action(27);action(26);
    assert(!strcmp(selected()->title,"sample")&&!*selected()->user);
    action('E');action('A');action(9);action(9);action('B');action(8);action(13);
    assert(v->mode==ENTRY_FORM&&v->form.row==2&&!strcmp(selected()->title,"sample"));
    action(27);action('H');
    assert(history_open&&history_count==0);
    action(27);action(26);
    assert(!dirty()&&!selected());
    forget_ui();discard_versions(0);locked_free(master);locked_free(v);
    fprintf(stderr,"PASS 899999 / 900000 ms, restore input after failed authentication, undo\n");
    return 0;
}
