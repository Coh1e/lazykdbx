static void inside(Box b,int line,int col){
    at(b.y+line,b.x+col);printf(RESET SURFACE INK);
}
static Box floating(int w,int h,int limit,int rows,const char *title){
    int width=w-6<limit?w-6:limit,height=h-2<rows?h-2:rows;
    Box b={(w-width)/2+1,(h-height)/2+1,width,height};
    for(int y=1;y<height-1;y++){
        inside(b,y,0);printf(GREEN "│");repeat(" ",width-2);printf("│");
    }
    inside(b,0,0);printf(ACCENT "╭─ %s ",title);repeat("─",width-5-(int)strlen(title));printf("╮");
    inside(b,height-1,0);printf(GREEN "╰");repeat("─",width-2);printf("╯" RESET);
    return b;
}
static void rule(Box b,int y){
    inside(b,y,1);printf(LINE);repeat("─",b.w-2);
}
typedef struct {const char *key,*text;int command;} Shortcut;
static const Shortcut commands[3][16]={
    {{"/","Find entries",'/'},{"a","New entry",'a'},{"A","New group",'A'},{"E","Edit entry",'E'},
     {"r","Rename",'r'},{"m","Move / recover",'m'},{"d","Recycle",'d'},{"H","Entry history",'H'},
     {"Enter","Open / fold",13},{"Space","Mark for batch",' '},{"c","Clear marks",'c'},{"=","Expand all",'='},
     {"-","Fold all",'-'},{"u","Copy username",'u'},{"p","Copy password",'p'},{"2","Focus entry",'2'}},
    {{"E","Edit entry",'E'},{"e","Replace value",'e'},{"v","Reveal for 5 sec",'v'},{"y","Copy field",'y'},
     {"g","Generate password",'g'},{"u","Copy username",'u'},{"p","Copy password",'p'},{"H","Entry history",'H'},
     {"f","New field",'f'},{"D","Remove field/file",'D'},{"b","Attach file",'b'},{"x","Export attachment",'x'},
     {"R","Preview restore",'R'},{"1","Focus directory",'1'},{"/","Find entries",'/'},{"L","Lock immediately",'L'}},
    {{"Ctrl+S","Save changes",19},{"S","Save as new file",'S'},{"Ctrl+Z","Undo",26},{"Ctrl+Y","Redo",25},
     {"K","Change master key",'K'},{"L","Lock immediately",'L'},{"q","Quit",'q'},{"/","Find entries",'/'},
     {"H","Open history",'H'},{"R","Preview restore",'R'},{"E","Edit entry",'E'},{"c","Clear marks",'c'},
     {"1","Focus directory",'1'},{"2","Focus entry",'2'},{"u","Copy username",'u'},{"p","Copy password",'p'}}
};
static bool available_command(int cmd){
    if(strchr("EHRgupbf2",cmd))return selected()!=NULL;
    if(strchr("eyv",cmd))return field_name()&&!is_file();
    if(cmd=='x')return is_file();
    if(cmd=='D')return field_name()!=NULL;
    if(cmd==' ')return selected()!=NULL;
    if(strchr("aA=-",cmd))return !*v->filter;
    if(strchr("rmd",cmd)||cmd==13)return cursor()!=NULL;
    if(cmd==26)return db.at>0;
    if(cmd==25)return db.at<db.last;
    return true;
}
static void shortcuts(int w,int h){
    static const char *tabs[]={"Directory","Entry","Session"};
    Box b=floating(w,h,86,17,"Keyboard shortcuts");
    int col=3;
    for(int i=0;i<3;i++){
        inside(b,2,col);
        printf("%s %d %s ",i==help_page?PRIMARY:DIM,i+1,tabs[i]);
        col+=strlen(tabs[i])+7;
    }
    rule(b,3);
    for(int i=0;i<16;i++){
        int x=3+i/8*(b.w/2-1);
        const Shortcut *item=&commands[help_page][i];
        bool enabled=available_command(item->command);
        inside(b,4+i%8,x-1);
        if(i==help_row){printf(SEL);repeat(" ",b.w/2-4);at(b.y+4+i%8,b.x+x-1);}
        printf("%s%s%-7s%s",enabled?GREEN:DIM,i==help_row?"›":" ",item->key,enabled?INK:DIM);
        label(item->text,b.w/2-12);
    }
    rule(b,b.h-4);
    inside(b,b.h-3,3);printf(BLUE "↑↓←→" INK " Move  " BLUE "h/l" INK " Tab  " BLUE "Enter" INK " %s",available_command(commands[help_page][help_row].command)?"Run":"Unavailable");
    inside(b,b.h-3,b.w-13);printf(DIM "Esc Close" RESET);
}
static void revision_popup(int w,int h){
    Box b=floating(w,h,108,31,confirm_restore?"Confirm restore":"Entry history");
    int split=b.w>=85?32:24;
    int right=b.w-split-4;
    inside(b,1,3);printf(ACCENT);label(selected()->title,b.w-25);
    inside(b,1,b.w-20);printf(DIM "%3d prior version%s",history_count,history_count==1?"":"s");
    rule(b,2);
    bool compact=history_count+1>(b.h-6)/2;
    int slots=(b.h-6)/(compact?1:2);
    int start=scroll(history_offset,slots);
    for(int i=0;i<slots&&i+start<=history_count;i++){
        int pos=start+i,idx=pos?history_count+1-pos:0,y=3+i*(compact?1:2);
        unsigned source=restored_from(idx);
        bool focused=pos==history_offset;
        inside(b,y,2);
        if(focused){printf(SEL);repeat(" ",split-3);at(b.y+y,b.x+2);}
        if(!focused)printf(idx?INK:GREEN);
        if(idx)printf(" #%d",idx);else printf(" HEAD");
        at(b.y+y,b.x+9);
        Revision *rev=timeline+idx;
        int room=split-10-(compact&&split>=32?7:0);
        if(source)printf(GOLD "Restore #%u",source);
        else if(!previous_revision(idx))printf(DIM "First snapshot");
        else if(rev->changed==1)label(rev->summary,room);
        else if(rev->changed){
            char extra[16];
            int len=snprintf(extra,sizeof extra," +%d",rev->changed-1);
            label(rev->summary,room-len);printf(BLUE "%s",extra);
        }
        else printf(DIM "No field diff");
        if(!compact){inside(b,y+1,3);printf(DIM);label(rev->date,19);}
        else if(split>=32&&strlen(rev->date)>=10){
            at(b.y+y,b.x+split-6);printf(DIM "%.5s",rev->date+5);
        }
    }
    for(int y=3;y<b.h-3;y++){inside(b,y,split);printf(LINE "│");}
    int x=split+2;
    inside(b,3,x);printf(confirm_restore?GOLD:ACCENT);
    if(compare_current)printf("HEAD → #%d",revision_index);
    else if(revision_index==1||!history_count)printf("Oldest retained state");
    else if(!revision_index)printf("#%d → HEAD",history_count);
    else printf("#%d → #%d",revision_index-1,revision_index);
    if(compact&&right>=45){
        inside(b,3,x+right-23);printf(DIM "%.19s UTC",timeline[revision_index].date);
    }
    int adds=0,removes=0,edits=0;
    for(int i=0;i<change_count;i++){
        Difference change=changes[i];
        if(!change.old)adds++;else if(!change.next)removes++;else edits++;
    }
    inside(b,4,x);
    printf(GREEN "+%d added  " GOLD "~%d changed  " RED "-%d removed",adds,edits,removes);
    int y=6;
    if(!change_count){
        inside(b,y,x);printf(DIM "No field or attachment changes");
    }
    int i=change_offset;
    for(;i<change_count&&y<b.h-4;i++){
        Difference diff=changes[i];
        SnapshotField *f=diff.next?diff.next:diff.old;
        bool hidden=!f->file&&((diff.next&&!diff.next->visible)||(diff.old&&!diff.old->visible));
        int needed=1+(!hidden&&!f->file?!!diff.old+!!diff.next:0);
        if(y+needed>b.h-4)break;
        inside(b,y++,x);
        printf("%s%s " INK,!diff.old?GREEN:!diff.next?RED:GOLD,!diff.old?"+":!diff.next?"-":"~");
        if(f->file)printf(BLUE "File  ");
        label(!f->file&&!strcmp(f->name,"UserName")?"Username":f->name,right-(hidden?12:f->file?8:2));
        if(hidden){at(b.y+y-1,b.x+x+right-8);printf(DIM "••••••");}
        if(!hidden&&!f->file){
            if(diff.old&&y<b.h-4){inside(b,y++,x+2);printf(RED "- ");label(diff.old->display,right-4);}
            if(diff.next&&y<b.h-4){inside(b,y++,x+2);printf(GREEN "+ ");label(diff.next->display,right-4);}
        }
    }
    inside(b,b.h-4,x);printf(DIM);
    if(i<change_count||change_offset)printf("J/K Scroll  %d-%d of %d",change_offset+1,i,change_count);
    else if(confirm_restore)printf("Apply in memory · Ctrl+S to save");
    else if(restored_from(revision_index))printf("Restored from #%u  ·  UTC",restored_from(revision_index));
    else if(compact&&right>=45)printf("%d changes",change_count);
    else printf("%.19s UTC",timeline[revision_index].date);
    rule(b,b.h-3);
    inside(b,b.h-2,3);
    if(confirm_restore)printf(GOLD "Enter Restore   " INK "Esc Cancel   " DIM "Original kept in history");
    else printf(BLUE "j/k" INK " Select   " BLUE "d" INK " Compare   " BLUE "R" INK " Restore   " DIM "Esc Close");
    printf(RESET);
}
