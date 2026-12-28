static const char *form_keys[]={"Title","UserName","Password","URL","Notes"};
static const char *form_labels[]={"Title","Username","Password","URL","Notes"};
static const char *form_public(int row){
    Node *n=selected();
    return row==0?n->title:row==1?n->user:row==3?n->url:NULL;
}
static void store_row(void){
    char *dest=v->form.values[v->form.row];
    crypto_wipe(dest,INPUT_SIZE);
    memcpy(dest,v->input,v->len);
}
static void form_select(int row){
    reset_input(ENTRY_FORM);
    v->form.row=row;
    const char *value=v->form.values[row];
    v->len=strlen(value);
    memcpy(v->input,value,v->len);
}
static void form_close(void){
    crypto_wipe(&v->form,sizeof v->form);
    reset_input(BROWSE);
}
static void apply_form(void){
    store_row();
    Node *n=selected();
    slice pending={0};
    for(int i=0;i<5;i++){
        if(!v->form.touched[i])continue;
        const char *value=v->form.values[i],*before=form_public(i);
        if(before&&!strcmp(before,value))continue;
        if(!*value){
            locked_free(pending.p);form_select(i);
            message="Empty value. Ctrl+R keeps the original field.";return;
        }
        int rc=execute(EDIT,pending.p?pending:current,master,n->id,form_keys[i],value,pending.p?1:0);
        locked_free(pending.p);
        if(rc!=OK){
            form_select(i);message="Cannot update this field. No changes applied.";return;
        }
        pending=answer;answer=(slice){0};
    }
    if(!pending.p){form_close();message="No changes";return;}
    if(accept_change(pending,EDIT,NULL,master))form_close();
}
// Drafts live inside View so locking seals them with the active input.
static bool form_key(int key){
    int i=v->form.row;
    if(key==27||key==3){form_close();return true;}
    if(key==13||key==10){apply_form();return true;}
    if(key==9||key==DOWN||key==UP){
        store_row();form_select((i+(key==UP?4:1))%5);return true;
    }
    if(key==18){
        reset_input(ENTRY_FORM);v->form.touched[i]=false;return true;
    }
    if(key==5){
        const char *old=form_public(i);
        if(!old)return true;
        if(strlen(old)>=INPUT_SIZE){message="Value too long";return true;}
        reset_input(ENTRY_FORM);strcpy(v->input,old);v->len=strlen(old);
        v->form.touched[i]=true;return true;
    }
    if(key>=32&&key<256&&key!=127)v->form.touched[i]=true;
    return false;
}
