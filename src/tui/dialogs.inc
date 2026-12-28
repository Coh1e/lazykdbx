static void input_line(Box b,int y,bool hidden){
    inside(b,y,3);printf(INPUT);repeat(" ",b.w-6);
    at(b.y+y,b.x+4);printf(GREEN "› " INK);
    int room=b.w-12;
    const char *text=v->input;
    if(hidden){
        int dots=0;
        for(const byte *p=(const byte*)text;*p;p++)if((*p&192)!=128)dots++;
        repeat("•",dots<room?dots:room);
    }else{
        size_t pos=v->len-v->tail;
        char saved=v->input[pos];v->input[pos]=0;
        int width=cells(text);
        if(width>room){
            printf(DIM "…" INK);
            while(width>=room&&*text){
                int step;
                text+=abs(glyph((const byte*)text,&step));width-=step;
            }
        }
        label(text,room);
        v->input[pos]=saved;
        if(v->tail){
            printf(GREEN "▏" INK);label(v->input+pos,room-width);
            printf(RESET);return;
        }
    }
    printf(GREEN "▏" RESET);
}
static void dialog_keys(Box b,const char *commit,const char *cancel){
    inside(b,b.h-3,3);printf(PRIMARY " Enter " SURFACE INK " %s",commit);
    inside(b,b.h-3,b.w-10-(int)strlen(cancel));printf(KEY " Esc " SURFACE DIM " %s",cancel);
}
static void unlock_dialog(int w,int h){
    bool create=v->mode==CREATE,again=v->mode==CONFIRM_NEW;
    bool error=message&&strcmp(message,"Locked");
    Box b=floating(w,h,52,13,"lazykdbx");
    inside(b,0,b.w-13);printf(GREEN " %s ",create||again?"New vault":"Locked");
    inside(b,2,4);printf(ACCENT "▸  " INK);database_name(b.w-11);
    inside(b,4,4);printf(DIM "%s",create?"New master password":again?"Repeat new password":"Master password");
    input_line(b,5,true);
    inside(b,7,4);
    if(error){printf(RED);label(message,b.w-8);}
    else if(db.sealed&&dirty())printf(GOLD "Unsaved changes in this session");
    else if(again)printf(DIM "Confirm the password to create the file.");
    else if(create)printf(DIM "Choose a password for this database.");
    rule(b,b.h-5);
    dialog_keys(b,create?"Continue":again?"Create":"Unlock",db.sealed&&dirty()?"Clear":"Quit");
}
static void confirm_dialog(int w,int h){
    bool quit=v->mode==QUIT,gen=v->mode==GENERATE,drop=v->mode==DROP_FIELD;
    Box b=floating(w,h,58,10,quit?"Unsaved changes":gen?"Generate password":drop?"Remove field or file":"Move to recycle bin");
    inside(b,2,3);printf(ACCENT);
    if(quit)database_name(b.w-6);
    else if(drop)label(field_name(),b.w-6);
    else if(!gen&&target_count>1)printf("%d marked entries",target_count);
    else if(!gen&&target_count==1){
        for(int i=0;i<cat->total;i++)if(!strcmp(cat->nodes[i].id,targets_batch[0])){
            Node *item=cat->nodes+i;
            if(!item->group&&*item->user){
                label(item->title,20);printf(DIM "  /  " INK);label(item->user,b.w-31);
            }else label(item->title,b.w-6);
            break;
        }
    }else if(cursor())label(cursor()->title,b.w-6);
    inside(b,4,3);
    if(quit)printf("Save your changes before closing?");
    else if(gen)printf("Replace the password with 24 random characters?");
    else if(drop){printf("Remove from ");label(selected()->title,b.w-20);printf("?");}
    else printf("You can move this selection back later.");
    rule(b,6);inside(b,7,3);
    if(quit)printf(PRIMARY " s " SURFACE INK " Save & quit    ");
    printf("%s y " SURFACE "%s %s",gen?PRIMARY:KEY RED,gen?INK:RED,quit?"Discard":gen?"Generate":drop?"Remove":"Recycle");
    inside(b,7,b.w-16);printf(KEY " Esc " SURFACE DIM " Cancel");
}
static void move_dialog(int w,int h){
    int height=cat->ng+7;
    Box b=floating(w,h,58,height>20?20:height,"Choose destination");
    inside(b,1,3);printf(DIM "Move %d selected %s",target_count,target_count==1?"item":"items");
    int start=window_start(v->group,b.h-6,cat->ng);
    for(int i=0;i<b.h-6&&start+i<cat->ng;i++){
        Node *n=cat->nodes+cat->groups[start+i];
        inside(b,i+3,2);
        if(start+i==v->group){printf(SEL);repeat(" ",b.w-4);at(b.y+3+i,b.x+2);}
        int indent=n->depth>6?12:n->depth*2;
        repeat(" ",indent);printf(" %s ",start+i==v->group?"›":" ");
        label(n->title,b.w-indent-8);
    }
    inside(b,b.h-2,3);printf(GREEN "j/k" INK " Select   " GREEN "Enter" INK " Move   " DIM "Esc Cancel");
}
static void search_dialog(int w,int h){
    Box b=floating(w,h,92,16,"Find entries");
    int rows[MAX_NODES],count=search_rows(rows);
    v->match=clamp(v->match,count);
    inside(b,0,b.w-19);printf(GREEN " %d / %d ",count?v->match+1:0,count);
    input_line(b,2,false);
    inside(b,3,4);printf(DIM "title:   user:   url:   group:     \"exact phrase\"");
    rule(b,4);
    int mid=b.w*38/100,end=b.w*74/100;
    inside(b,5,4);printf(DIM "Title");
    inside(b,5,mid);printf(DIM "Username");
    inside(b,5,end);printf(DIM "Group");
    int lines=b.h-10,start=window_start(v->match,lines,count);
    if(!count){
        inside(b,7,4);
        printf(GOLD "%s",v->len>=sizeof v->filter?"Search too long":"No matches. Try fewer words.");
    }
    for(int i=0;i<lines&&start+i<count;i++){
        Node *n=cat->nodes+rows[start+i];
        bool active_row=start+i==v->match;
        inside(b,6+i,2);
        if(active_row){printf(SEL);repeat(" ",b.w-4);at(b.y+6+i,b.x+2);printf(GREEN "› " INK);}
        else printf("  ");
        label(*n->title?n->title:"(untitled)",mid-6);
        at(b.y+6+i,b.x+mid);printf("%s",active_row?INK:DIM);label(*n->user?n->user:"—",end-mid-2);
        at(b.y+6+i,b.x+end);printf(BLUE);label(cat->nodes[n->parent].title,b.w-end-3);
    }
    inside(b,b.h-4,4);printf(DIM);
    if(count)label(cat->nodes[rows[v->match]].url,b.w-8);
    rule(b,b.h-3);
    inside(b,b.h-2,3);printf(GREEN "↑↓" INK " Move      " GREEN "Enter" INK " Select    " BLUE "Ctrl+U" INK " Clear    " DIM "Esc Cancel");
}
static void entry_form(int w,int h){
    Box b=floating(w,h,76,16,"Edit entry");
    int row=v->form.row,changed=0;
    for(int i=0;i<5;i++){
        bool here=i==row,touched=v->form.touched[i];
        const char *before=form_public(i),*value=here?v->input:v->form.values[i];
        bool edited=touched&&(!before||strcmp(value,before));
        changed+=edited;
        inside(b,2+i,2);
        if(here){printf(SEL);repeat(" ",b.w-4);at(b.y+2+i,b.x+2);}
        printf("%s%s %-10s ",here?GREEN:DIM,here?"›":" ",form_labels[i]);
        printf("%s%s ",edited?GOLD:DIM,edited?"*":" ");
        if(!before)printf("%s",edited?"New value":"••••••••");
        else{printf(INK);label(touched?value:before,b.w-21);}
    }
    inside(b,0,b.w-16);printf("%s %d changed ",changed?GOLD:DIM,changed);
    inside(b,8,4);printf(GREEN "%s" DIM "   %s",form_labels[row],form_public(row)?"Ctrl+E Load original":"Hidden replacement");
    input_line(b,9,!form_public(row));
    inside(b,10,4);
    if(message){printf(RED);label(message,b.w-8);}
    else printf(DIM "Tab / ↑↓ Next field   Ctrl+R Reset   Ctrl+U Clear");
    rule(b,12);dialog_keys(b,"Apply changes","Cancel");
}
static void dialog(int w,int h){
    if(v->mode==ENTRY_FORM){entry_form(w,h);return;}
    if(v->mode==SEARCH){search_dialog(w,h);return;}
    if(v->mode==MOVE_PICK){move_dialog(w,h);return;}
    if(v->mode==QUIT||v->mode==GENERATE||v->mode==DROP_FIELD||v->mode==DELETE_CONFIRM){
        confirm_dialog(w,h);return;
    }
    bool hidden=false;
    const char *title="Input",*subject="",*hint="",*commit="Apply";
    switch(v->mode){
    case NEW_GROUP:title="New group";subject=group()->title;commit="Create";break;
    case NEW_ENTRY:title="Entry title";subject=group()->title;commit="Create";break;
    case RENAME:title="Rename";subject=cursor()->title;commit="Rename";break;
    case EDIT:
        title="Edit field";subject=field_name();
        hidden=!editable_value();
        hint=hidden?"Hidden input replaces the entire value.":"Ctrl+E Load current   ←→ Move   Ctrl+U Clear";
        break;
    case FIELD_NAME:title="New field";subject=selected()->title;commit="Next";break;
    case ADD_FIELD:title="Field value";subject=v->name;hidden=true;break;
    case REKEY:title="New master password";hidden=true;hint="Changing the password clears undo history.";commit="Next";break;
    case REKEY_CONFIRM:title="Repeat new password";hidden=true;hint="Save to apply the new password to disk.";break;
    case FILE_IMPORT:title="Attach file";subject=selected()->title;hint="Enter the path to an existing file.";commit="Attach";break;
    case FILE_EXPORT:title="Export attachment";subject=field_name();hint="This creates an unencrypted file. Use a new path.";commit="Export";break;
    case SAVE_AS:title="Save as";hint="Enter a new path. Existing files are kept.";commit="Save";break;
    }
    Box b=floating(w,h,62,11,title);
    inside(b,2,4);
    if(v->mode==EDIT||v->mode==ADD_FIELD){
        label(selected()->title,20);printf(DIM "  /  " GREEN);label(subject,b.w-34);
    }else if(*subject)label(subject,b.w-8);
    else database_name(b.w-8);
    if(v->mode==EDIT&&!hidden){
        inside(b,3,4);printf(DIM "Current  ");
        label(editable_value(),b.w-17);
    }
    input_line(b,4,hidden);
    inside(b,6,4);
    if(message){printf(RED);label(message,b.w-8);}
    else{printf("%s",v->mode==FILE_EXPORT?GOLD:DIM);label(hint,b.w-8);}
    dialog_keys(b,commit,"Cancel");
}
static void status_lines(int w,int h){
    at(h-1,2);printf(RESET);
    int marked=0;
    for(int i=0;i<cat->ne;i++)marked+=cat->nodes[cat->entries[i]].marked;
    if(marked&&v->panel==1&&!message&&selected()){
        printf(GOLD " %d marked   " GREEN "m" INK " Move   " GREEN "d" INK " Recycle   " GREEN "c" INK " Clear marks",marked);
    }else if(message&&(dirty()||strcmp(message,"Unlocked"))){
        printf(GOLD);label(message,w-3);
    }else if(*v->filter){
        printf(GREEN "/ " INK);label(v->filter,w-28);printf(DIM "   Esc Clear search");
    }else if(v->panel==2){
        if(is_file())printf(GREEN " x " INK "Export   " GREEN " D " INK "Remove   " GREEN " b " INK "Attach");
        else printf(GREEN " E " INK "Edit entry   " GREEN " e " INK "Field   " GREEN " v " INK "Reveal   " GREEN " y " INK "Copy   " GREEN " f " INK "New field");
    }else if(!cursor()){
        printf(GREEN " a " INK "New entry    " GREEN " A " INK "New group    " DIM "Directory is empty");
    }else if(cursor()->group){
        printf(GREEN " Enter " INK "Fold/open   " GREEN " =/- " INK "All   " GREEN " a " INK "Entry   " GREEN " A " INK "Group   " GREEN " r " INK "Rename");
    }else{
        printf(GREEN " a " INK "New entry   " GREEN " A " INK "Group   " GREEN " E " INK "Edit entry   " GREEN " m " INK "Move   " GREEN " d " INK "Recycle");
    }
    at(h,2);printf(RESET DIM "%s",w<70?" 1 Directory   2 Entry  / Find  H History":" 1 Directory   2 Entry   / Find   H History");
    if(w>=98)printf("    p Password    u Username");
    at(h,w-21);printf(DIM "Ctrl+S Save   q Quit");
}
