// A shared palette keeps the selected pane, text cursor and primary action aligned.
#define BASE "\033[48;2;26;31;41m"
#define RESET "\033[0m" BASE "\033[38;2;219;226;238m"
#define DIM "\033[38;2;152;166;188m"
#define LINE "\033[38;2;73;86;105m"
#define GREEN "\033[38;2;98;221;186m"
#define BLUE "\033[38;2;145;185;248m"
#define GOLD "\033[38;2;247;197;115m"
#define SEL "\033[48;2;32;79;82m\033[38;2;232;255;248m"
#define SURFACE "\033[48;2;38;46;61m"
#define INK "\033[38;2;229;235;245m"
#define RED "\033[38;2;255;144;143m"
#define ACCENT "\033[1m" GREEN
#define KEY "\033[48;2;53;65;83m" INK
#define INPUT "\033[48;2;19;24;34m"
#define MUTED "\033[38;2;87;99;119m"
#define PRIMARY "\033[48;2;100;222;188m\033[38;2;20;38;42m"
static bool behind,too_small;
static void at(int y,int x){printf("\033[%d;%dH",y,x);}
static void repeat(const char *s,int n){while(n-->0)fputs(s,stdout);}
static int glyph(const byte *p,int *width){
    int len=*p<128?1:*p<194?0:*p<224?2:*p<240?3:*p<245?4:0;
    unsigned code=len==1?*p:*p&(127>>len);
    *width=1;
    for(int i=1;i<len;i++){
        if((p[i]&192)!=128)return -1;
        code=code*64+(p[i]&63);
    }
    if(!len||code<32||(code>=127&&code<=159)||(len>=3&&code<2048)||
       (len==4&&code<65536)||(code>=0xd800&&code<=0xdfff)||code>0x10ffff||
       (code>=0x202a&&code<=0x202e)||(code>=0x2066&&code<=0x2069))return len?-len:-1;
    if(code>=0x1100&&(code<=0x115f||code>=0x2e80))*width=2;
    return len;
}
static int cells(const char *s){
    int sum=0;
    while(*s){int width;s+=abs(glyph((const byte*)s,&width));sum+=width;}
    return sum;
}
// All database strings, filenames and typed input pass through this boundary.
static void label(const char *s,int width){
    if(width<1)return;
    bool clipped=cells(s)>width;
    if(clipped)width--;
    while(*s&&width>0){
        int step,len=glyph((const byte*)s,&step);
        if(step>width)break;
        if(len<0)putchar(' ');else fwrite(s,1,len,stdout);
        s+=abs(len);width-=step;
    }
    if(clipped)printf("…");
}
static void database_name(int width){
    if(!db.path){label("KDBX",width);return;}
#ifdef _WIN32
    const wchar_t *file=db.path;
    for(const wchar_t *p=file;*p;p++)if(*p=='\\'||*p=='/')file=p+1;
    char title[2048];
    if(WideCharToMultiByte(CP_UTF8,0,file,-1,title,sizeof title,NULL,NULL))label(title,width);
    else label("KDBX",width);
#else
    const char *leaf=strrchr(db.path,'/');
    label(leaf?leaf+1:db.path,width);
#endif
}
typedef struct {int x,y,w,h;} Box;
static void panel(Box b,int index,const char *title,int position,int total){
    bool focus=v->panel==index&&!behind;
    const char *edge=focus?GREEN:LINE;
    at(b.y,b.x);printf(RESET "%s╭─ %s%d %s ─%s",edge,focus?ACCENT:behind?MUTED:DIM,index,title,edge);
    char counter[36];
    int n=snprintf(counter,sizeof counter," %d/%d ",total?position+1:0,total);
    repeat("─",b.w-9-n-(int)strlen(title));printf("%s%s%s─╮",behind?MUTED:DIM,counter,edge);
    for(int i=1;i<b.h-1;i++){
        at(b.y+i,b.x);printf("│");at(b.y+i,b.x+b.w-1);printf("│");
    }
    at(b.y+b.h-1,b.x);printf("╰");repeat("─",b.w-2);printf("╯" RESET);
}
static void row(Box b,int i,bool chosen){
    bool focus=b.x==1?v->panel==1:v->panel==2;
    at(b.y+i+1,b.x+1);printf(RESET);
    if(chosen&&!behind){
        printf("%s",focus?SEL:SURFACE);repeat(" ",b.w-2);at(b.y+i+1,b.x+1);
    }
    printf("%s%s",behind?MUTED:chosen&&focus?GREEN:INK,chosen&&focus&&!behind?"▌":" ");
}
static int scroll(int pos,int lines){return pos<lines?0:pos-lines+1;}
static int window_start(int pos,int lines,int count){
    if(count<=lines)return 0;
    return clamp(pos-lines/2,count-lines+1);
}
static void show_panels(int w,int h){
    int lw=w*38/100;
    if(lw>58)lw=58;
    Box tree={1,2,lw,h},d={lw+2,2,w-lw-1,h};
    Node *n=selected();
    panel(tree,1,*v->filter?"Matches":"Directory",v->entry,cat->ne);
    int offset=window_start(v->entry,h-2,cat->ne);
    if(!cat->ne){
        row(tree,1,false);printf("%s%s",behind?MUTED:DIM,*v->filter?"No matches":"Empty directory");
    }
    for(int i=0;i<h-2&&offset+i<cat->ne;i++){
        int j=offset+i,idx=cat->entries[j];
        Node *item=cat->nodes+idx;
        row(tree,i,j==v->entry);
        int depth=*v->filter?0:item->depth-1;
        int indent=depth>5?10:depth*2;
        repeat(" ",indent);
        if(item->group){
            printf("%s%s",behind?MUTED:BLUE,v->collapsed[idx]?"▸ ":"▾ ");
        }else printf("%s%s",behind?MUTED:item->marked?GOLD:INK,item->marked?"● ":"  ");
        bool duplicate=false;
        if(!item->group&&*item->user){
            for(int k=0;k<cat->ne;k++){
                Node *other=cat->nodes+cat->entries[k];
                if(k!=j&&!other->group&&!strcmp(other->title,item->title)&&
                   (other->parent==item->parent||*v->filter)){duplicate=true;break;}
            }
        }
        int space=lw-indent-6;
        const char *title=*item->title?item->title:"(untitled)";
        if(duplicate&&space>=16){
            int col=space/2;
            if(cells(title)+2<col)col=cells(title)+2;
            label(title,col-1);at(tree.y+i+1,tree.x+4+indent+col);
            printf("%s",behind?MUTED:j==v->entry?INK:DIM);label(item->user,space-col);
        }else label(title,space);
    }
    panel(d,2,"Entry",v->field,n?n->count:0);
    const char *muted=behind?MUTED:DIM,*ink=behind?MUTED:INK;
    if(!n){
        row(d,1,false);printf(" %s",behind?MUTED:BLUE);label(group()->title,d.w-6);
        int entries=0,groups=0;
        for(int i=1;i<cat->total;i++)if(cat->nodes[i].parent==group()-cat->nodes){
            if(cat->nodes[i].group)groups++;else entries++;
        }
        row(d,3,false);printf(" %s%d entries   %d groups",muted,entries,groups);
        row(d,5,false);printf(" %sa  New entry    A  New group",muted);
        return;
    }
    row(d,0,false);printf(" %s",behind?MUTED:ACCENT);label(*n->title?n->title:"(untitled)",d.w-6);
    row(d,1,false);printf(" %s",muted);label(group()->title,d.w-18);
    at(d.y+2,d.x+d.w-13);printf("#%.8s",n->id);
    row(d,2,false);printf(" " LINE);repeat("─",d.w-6);
    int lines=d.h-5;
    int spacing=(lines>=n->count*2&&n->count>=3)?2:1;
    int limit=(lines+spacing-1)/spacing;
    offset=window_start(v->field,limit,n->count);
    int split=d.w>=55?19:14;
    for(int i=0;i<limit&&i+offset<n->count;i++){
        int field=n->first+i+offset;
        char *k=cat->keys[field];
        bool chosen=i+offset==v->field;
        row(d,i*spacing+3,chosen);
        printf(" %s",chosen&&!behind&&v->panel==2?GREEN:muted);
        label(cat->binary[field]?"Attachment":!strcmp(k,"UserName")?"Username":k,split-4);
        at(d.y+i*spacing+4,d.x+split);
        const char *value=cat->binary[field]?NULL:!strcmp(k,"Title")?n->title:
            !strcmp(k,"UserName")?n->user:!strcmp(k,"URL")?n->url:NULL;
        printf("%s",ink);
        if(!behind&&reveal_until&&chosen&&!is_file()&&!execute(GET,current,NULL,n->id,k,NULL,0)){
            char *plain=locked_alloc(answer.n+1);
            if(plain){memcpy(plain,answer.p,answer.n);label(plain,d.w-split-3);locked_free(plain);}
            release_answer();
        }else if(cat->binary[field]){printf("%s",behind?MUTED:BLUE);label(k,d.w-split-3);}
        else if(!value)printf("%s••••••••",muted);
        else if(!*value)printf("%s—",muted);
        else label(value,d.w-split-3);
    }
    printf(RESET);
}

#include "popups.inc"
#include "dialogs.inc"

static void render(void){
    int w=80,h=24;dimensions(&w,&h);
    w=w>240?240:w;h=h>100?100:h;
    printf("\033[?2026h" RESET "\033[H\033[2J");
    too_small=w<66||h<18;
    if(too_small){
        at(h/2+1,1);label("lazykdbx  ·  Resize to 66 x 18",w-1);
    }else if(!unlocked)unlock_dialog(w,h);
    else{
        behind=help||history_open||v->mode!=BROWSE;
        at(1,2);printf("%s▸ lazykdbx  %s/  ",behind?MUTED:ACCENT,behind?MUTED:LINE);
        printf(RESET "%s",behind?MUTED:INK);database_name(w-51);
        at(1,w-30);printf("%s%s",behind?MUTED:dirty()?GOLD:GREEN,dirty()?"● Unsaved":"● Unlocked");
        at(1,w-17);printf("%sL Lock    ? Help",behind?MUTED:DIM);
        show_panels(w,h-3);
        if(help)shortcuts(w,h);
        else if(history_open)revision_popup(w,h);
        else if(v->mode!=BROWSE)dialog(w,h);
        else status_lines(w,h);
    }
    printf("\033[0m\033[?2026l");fflush(stdout);crypto_wipe(frame,sizeof frame);
}
