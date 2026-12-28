static int previous_group;
static void capture_targets(void){
    target_count=0;previous_group=v->group;
    if(cursor()&&cursor()->group)strcpy(targets_batch[target_count++],group()->id);
    else{
        for(int i=0;i<cat->ne;i++){
            Node *n=cat->nodes+cat->entries[i];
            if(n->marked)strcpy(targets_batch[target_count++],n->id);
        }
        if(!target_count&&selected())strcpy(targets_batch[target_count++],selected()->id);
    }
}
static void apply_batch(int op){
    char dest[33];strcpy(dest,group()->id);
    int done=0;
    for(;done<target_count;done++)
        if(!change_entry(op,targets_batch[done],dest,NULL,0))break;
    if(done!=target_count&&done)message="Partial change. Review before saving.";
    crypto_wipe(targets_batch,sizeof targets_batch);target_count=0;
    if(unlocked){v->panel=1;reset_input(BROWSE);}
}
static void save_to(pathchar *path,bool as){
    if(!path){message="Invalid path";return;}
    if(!as&&!dirty()){message="No changes";return;}
    int rc=publish(path,current,as?NULL:db.base);
    if(!rc){
        if(as){free(db.path);db.path=path;}
        vault_digest(current,db.base);modified=false;message="Saved and verified";
    }else{
        if(as)free(path);
        message=rc==CHANGED?"File changed. Review or use S to save as":"Save failed. Check files and use S to save as";
    }
}
static void copy_key(const char *key){
    Node *n=selected();
    if(!n||!key)return;
    if(!execute(GET,current,NULL,n->id,key,NULL,0)&&copy_clip(answer)){
        message="Copied · clears in 15 seconds";clip_until=now_ms()+15000;
    }else message="Cannot copy field or access clipboard";
    release_answer();
}
static void submit(void){
    int mode=v->mode;
    if(mode==PASSWORD_PROMPT){
        if(!unlock_ui())reset_input(PASSWORD_PROMPT);
        return;
    }
    if(mode==CREATE||mode==REKEY){
        if(!v->len){message="Password required";return;}
        if(mode==CREATE)memcpy(master,v->input,v->len+1);
        else{
            if(v->len>=sizeof v->name){message="Too long";return;}
            memcpy(v->name,v->input,v->len+1);
        }
        reset_input(mode==CREATE?CONFIRM_NEW:REKEY_CONFIRM);return;
    }
    if(mode==CONFIRM_NEW){
        if(strcmp(master,v->input)){message="Passwords differ";crypto_wipe(master,INPUT_SIZE);reset_input(CREATE);return;}
        if(execute(CREATE,(slice){0},master,NULL,NULL,NULL,0)||publish(db.path,answer,NULL)){
            release_answer();message="Cannot create file. Esc to quit";reset_input(CREATE);return;
        }
        current=answer;answer=(slice){0};vault_digest(current,db.base);
        if(!unlock_ui())reset_input(PASSWORD_PROMPT);
        return;
    }
    Node *n=cursor();
    const char *id=n?n->id:NULL;
    switch(mode){
    case REKEY_CONFIRM:
        if(strcmp(v->input,v->name))message="Passwords differ";
        else if(change_entry(REKEY,NULL,NULL,v->input,0))message="New password active in memory. Save to apply.";
        break;
    case SEARCH:
        if(v->len>=sizeof v->filter){message="Search too long";return;}
        if(!v->len){
            int rows[MAX_NODES],count=search_rows(rows);
            *v->filter=0;v->panel=1;v->field=0;
            if(count){
                int idx=rows[clamp(v->match,count)];
                for(int p=cat->nodes[idx].parent;p>0;p=cat->nodes[p].parent)v->collapsed[p]=false;
                filter();
                for(int i=0;i<cat->ne;i++)if(cat->entries[i]==idx){v->entry=i;break;}
            }else filter();
            break;
        }
        memcpy(v->filter,v->input,v->len+1);
        v->panel=1;v->entry=*v->filter?v->match:0;v->field=0;filter();break;
    case FILE_IMPORT:{
        const char *leaf=v->input;
        for(char *p=v->input;*p;p++)if(*p=='/'||*p=='\\')leaf=p+1;
        if(*leaf)change_entry(ADD_FILE,id,leaf,v->input,0);
        break;
    }
    case FILE_EXPORT:{
        pathchar *path=path_from(v->input);
        bool ok=path&&!execute(FETCH_FILE,current,NULL,id,field_name(),NULL,0)&&create_file(path,answer);
        release_answer();free(path);
        message=ok?"Attachment exported":"Export failed or file exists";break;
    }
    case SAVE_AS:save_to(path_from(v->input),true);break;
    case NEW_GROUP:case NEW_ENTRY:
        if(v->len)change_entry(mode,group()->id,NULL,v->input,0);
        break;
    case RENAME:if(id&&v->len)change_entry(mode,id,NULL,v->input,0);break;
    case FIELD_NAME:
        if(v->len&&v->len<sizeof v->name){
            memcpy(v->name,v->input,v->len+1);reset_input(ADD_FIELD);return;
        }
        message="Invalid field name";break;
    case ADD_FIELD:case EDIT:
        change_entry(mode,id,mode==EDIT?field_name():v->name,v->input,0);break;
    case MOVE_PICK:apply_batch(MOVE);return;
    }
    crypto_wipe(v->name,sizeof v->name);
    if(unlocked)reset_input(BROWSE);
}
static void prompt_key(int key){
    if(v->mode==ENTRY_FORM&&form_key(key))return;
    if(key==27||key==3){
        if(!unlocked){
            if(db.sealed&&dirty()){message="Unlock before discarding unsaved changes";reset_input(PASSWORD_PROMPT);return;}
            running=false;return;
        }
        if(v->mode==MOVE_PICK){v->group=previous_group;filter();}
        crypto_wipe(v->name,sizeof v->name);
        reset_input(BROWSE);return;
    }
    if(v->mode==QUIT||v->mode==DELETE_CONFIRM||v->mode==GENERATE||v->mode==DROP_FIELD){
        if(key!='y'&&key!='n'&&!(v->mode==QUIT&&key=='s'))return;
        if(v->mode==QUIT&&key=='s'){
            save_to(db.path,false);
            if(!dirty())running=false;
        }else if(key=='y'){
            if(v->mode==QUIT)running=false;
            else if(v->mode==DELETE_CONFIRM)apply_batch(RECYCLE);
            else if(selected())change_entry(v->mode==GENERATE?GENERATE:is_file()?DROP_FILE:REMOVE_FIELD,selected()->id,field_name(),NULL,24);
        }
        if(unlocked)reset_input(BROWSE);
        return;
    }
    if(key==13||key==10){submit();return;}
    if(v->mode==MOVE_PICK){
        v->group=clamp(v->group+(key=='j'||key==DOWN)-(key=='k'||key==UP),cat->ng);filter();return;
    }
    if(v->mode==SEARCH){
        if(key==UP||key==DOWN||key==14||key==16){
            int rows[MAX_NODES];
            v->match=clamp(v->match+((key==DOWN||key==14)?1:-1),search_rows(rows));return;
        }
        v->match=0;
    }
    size_t pos=v->len-v->tail;
    bool navigate=(v->mode==ENTRY_FORM&&form_public(v->form.row))||v->mode==SEARCH||v->mode==RENAME||(v->mode==EDIT&&editable_value());
    if(key==5&&v->mode==EDIT&&editable_value()){
        const char *old=editable_value();
        if(strlen(old)>=INPUT_SIZE){message="Value too long";return;}
        reset_input(EDIT);strcpy(v->input,old);v->len=strlen(old);return;
    }
    if(navigate&&key==LEFT&&pos){
        do{pos--;}while(pos&&((byte)v->input[pos]&192)==128);
        v->tail=v->len-pos;
    }else if(navigate&&key==RIGHT&&v->tail){
        do{pos++;}while(pos<v->len&&((byte)v->input[pos]&192)==128);
        v->tail=v->len-pos;
    }else if(key==8||key==127){
        if(pos){
            size_t end=pos;
            do{pos--;}while(pos&&((byte)v->input[pos]&192)==128);
            memmove(v->input+pos,v->input+end,v->tail+1);
            v->len=pos+v->tail;
            crypto_wipe(v->input+v->len,INPUT_SIZE-v->len);
        }
    }else if(key==21)reset_input(v->mode);
    else if(key>=32&&key<256&&v->len+1<INPUT_SIZE){
        memmove(v->input+pos+1,v->input+pos,v->tail+1);
        v->input[pos]=(char)key;v->len++;
    }
}
static void action(int key){
    message=NULL;reveal_until=0;
    if(v->mode!=BROWSE){prompt_key(key);return;}
    if(key=='L'){lock_ui();return;}
    Node *n=selected();
    int delta=(key=='j'||key==DOWN)-(key=='k'||key==UP);
    if(help){
        if(key==27||key=='?'||key=='q')help=false;
        else if(key==13||key==10){
            int cmd=commands[help_page][help_row].command;
            if(!available_command(cmd))return;
            help=false;
            if(strchr(" =-",cmd))v->panel=1;
            if(cmd=='D')v->panel=2;
            action(cmd);
        }else if(delta)help_row=(help_row+delta+16)%16;
        else if(key==LEFT||key==RIGHT)help_row=(help_row+8)%16;
        else{
            if(key=='l'||key==9)help_page=(help_page+1)%3;
            else if(key=='h')help_page=(help_page+2)%3;
            else if(key>='1'&&key<='3')help_page=key-'1';
            help_row=0;
        }
        return;
    }
    if(history_open){history_key(key,delta);return;}
    if(key=='?'){help=true;help_row=0;help_page=v->panel==2?1:0;return;}
    if((key=='H'||key=='R')&&n){
        open_history(n);
        if(history_open&&key=='R')history_key('R',0);
        return;
    }
    if(key=='1'||key=='h'||key==LEFT){v->panel=1;return;}
    if(key=='2'||key=='l'||key==RIGHT||key==9){
        v->panel=key==9&&v->panel==2?1:n?2:1;return;
    }
    if(key==27){
        Focus focus=remember_focus();
        if(v->panel==1&&*v->filter){
            if(n)for(int i=n->parent;i>0;i=cat->nodes[i].parent)v->collapsed[i]=false;
            *v->filter=0;restore_focus(focus);
        }
        v->panel=1;return;
    }
    if(key==13||key==10){
        if(cursor()&&cursor()->group){
            int i=cat->entries[v->entry];
            v->collapsed[i]=!v->collapsed[i];filter();
        }else if(n)v->panel=2;
        return;
    }
    if(delta){
        if(v->panel==1){v->entry+=delta;v->field=0;}
        else v->field+=delta;
        filter();return;
    }
    switch(key){
    case 'q':case 3:if(dirty())reset_input(QUIT);else running=false;break;
    case '/':v->match=0;reset_input(SEARCH);break;
    case 'c':
        for(int i=0;i<cat->total;i++)cat->nodes[i].marked=false;
        break;
    case '=':case '-':
        if(v->panel==1&&!*v->filter){
            Node *anchor=cursor();
            if(key=='-')while(anchor&&anchor->parent>0)anchor=cat->nodes+anchor->parent;
            for(int i=1;i<cat->ng;i++)v->collapsed[cat->groups[i]]=key=='-';
            filter();
            for(int i=0;i<cat->ne;i++)if(cat->nodes+cat->entries[i]==anchor){v->entry=i;break;}
            v->field=0;
        }
        break;
    case 'v':
        if(field_name()&&!is_file()){v->panel=2;reveal_until=now_ms()+5000;message="Visible for 5 seconds";}
        break;
    case 'p':copy_key("Password");break;
    case 'u':copy_key("UserName");break;
    case 'y':if(!is_file())copy_key(field_name());break;
    case ' ':if(n&&v->panel==1)n->marked=!n->marked;break;
    case 19:save_to(db.path,false);break;
    case 'S':reset_input(SAVE_AS);break;
    case 26:step_version(-1);break;
    case 25:step_version(1);break;
    case 'K':reset_input(REKEY);break;
    case 'a':case 'A':
        if(*v->filter){message="Esc clears search before adding to a group";break;}
        reset_input(key=='a'?NEW_ENTRY:NEW_GROUP);break;
    case 'r':if(cursor())reset_input(RENAME);break;
    case 'm':case 'd':
        for(int i=0;i<cat->ng;i++)if(cat->nodes+cat->groups[i]==group()){v->group=i;break;}
        capture_targets();
        if(target_count){if(key=='m')v->panel=1;reset_input(key=='m'?MOVE_PICK:DELETE_CONFIRM);}
        break;
    case 'b':if(n)reset_input(FILE_IMPORT);break;
    case 'x':if(is_file())reset_input(FILE_EXPORT);break;
    case 'E':if(n){v->panel=2;form_select(0);}break;
    case 'e':if(field_name()&&!is_file()){v->panel=2;reset_input(EDIT);}break;
    case 'f':if(n)reset_input(FIELD_NAME);break;
    case 'D':if(field_name()&&v->panel==2)reset_input(DROP_FIELD);break;
    case 'g':if(n)reset_input(GENERATE);break;
    }
}
static void tick(uint64_t now){
    if(unlocked&&now-idle>=900000){lock_ui();render();}
    if(reveal_until&&now>=reveal_until){reveal_until=0;message=NULL;render();}
    if(clip_until&&now>=clip_until){
        clear_clip();clip_until=0;message=NULL;render();
    }
#ifdef LK_X11
    pump_clip();
#endif
}
int tui_main(const pathchar *path,bool create){
    size_t n=(pathlen(path)+1)*sizeof *path;
    db.path=malloc(n);
    if(!db.path)return RESOURCE;
    memcpy(db.path,path,n);
    int rc=RESOURCE;
    if(!create){
        current=read_file(path);
        if(!current.p||!vault_digest(current,db.base)){rc=IO_ERROR;goto done;}
    }
    master=locked_alloc(INPUT_SIZE);v=locked_alloc(sizeof *v);
    if(!master||!v)goto done;
    if(!begin_terminal()){fprintf(stderr,"Interactive terminal required\n");rc=IO_ERROR;goto done;}
    setvbuf(stdout,frame,_IOFBF,sizeof frame);
    printf("\033[?1049h\033[?25l");
    reset_input(create?CREATE:PASSWORD_PROMPT);
    render();
    while(running){
        tick(now_ms());
        int key=read_key();
        if(key==STOP)break;
        if(!key)continue;
        tick(now_ms());
        if(key!=RESIZE&&!too_small){idle=now_ms();action(key);}
        else if(too_small&&key==3&&!dirty())running=false;
        if(running)render();
    }
    forget_ui();crypto_wipe(targets_batch,sizeof targets_batch);
    printf("\033[0m\033[2J\033[H\033[?25h\033[?1049l");
    fflush(stdout);crypto_wipe(frame,sizeof frame);end_terminal();rc=OK;
done:
    discard_versions(0);free(db.path);locked_free(master);locked_free(v);
    crypto_wipe(&db,sizeof db);return rc;
}
#ifdef _WIN32
int wmain(int argc,wchar_t **argv){
    if(argc==2)return tui_main(argv[1],false);
    if(argc==3&&!wcscmp(argv[1],L"init"))return tui_main(argv[2],true);
    fwprintf(stderr,L"Usage: lazykdbx [init] FILE\n");return 64;
}
#else
int main(int argc,char **argv){
    if(argc==2)return tui_main(argv[1],false);
    if(argc==3&&!strcmp(argv[1],"init"))return tui_main(argv[2],true);
    fprintf(stderr,"Usage: lazykdbx [init] FILE\n");return 64;
}
#endif
