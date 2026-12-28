static slice answer;
EMSCRIPTEN_KEEPALIVE byte *data_pointer(void) { return answer.p; }
EMSCRIPTEN_KEEPALIVE size_t data_size(void) { return answer.n; }
EMSCRIPTEN_KEEPALIVE void release_answer(void) {
    locked_free(answer.p);
    answer=(slice){0};
}

static vault_key cached;
static byte identity[32];
static bool active,staged;
static vault_key next_key;
static byte next_identity[32];

EMSCRIPTEN_KEEPALIVE void discard_candidate(void) {
    staged=false;
    crypto_wipe(&next_key,sizeof next_key);
    crypto_wipe(next_identity,sizeof next_identity);
}
EMSCRIPTEN_KEEPALIVE void forget_database(void) {
    discard_candidate();
    active=false;
    crypto_wipe(&cached,sizeof cached);
    crypto_wipe(identity,sizeof identity);
    release_answer();
}
enum operation { LIST, TREE, GET, HISTORY, EDIT, RESTORE, REKEY, GENERATE, UNLOCK, CREATE, NEW_ENTRY, NEW_GROUP, RENAME, MOVE, RECYCLE, ADOPT, ADD_FIELD, REMOVE_FIELD, FETCH_FILE, ADD_FILE, DROP_FILE };
EMSCRIPTEN_KEEPALIVE int process_database(unsigned op,byte *file,size_t n,byte *pw,size_t length,
        const char *uuid,const char *field,byte *value,size_t size,unsigned number) {
    release_answer();
    if (op==CREATE) {
        forget_database();
        return create_kdbx((slice){pw,length},&answer);
    }
    if (op==UNLOCK) forget_database();
    bool adopt=op==ADOPT;
    if (adopt && pw) return BAD_COMMAND;
    bool binary=op>=FETCH_FILE;
#ifndef LK_TUI
    if(binary)return BAD_COMMAND;
#endif
    bool reuse=!pw && (op==GET || op==HISTORY || op==FETCH_FILE || adopt);
    if (op>DROP_FILE || !file || (!pw && !reuse) || length>16384 || n>64u*1024*1024 || size>(op==ADD_FILE?64u*1024*1024:16384u) ||
        (size && !value)) return BAD_COMMAND;
    bool write=(op>=EDIT && op<=GENERATE) || (op>=NEW_ENTRY && op<=RECYCLE) || op==ADD_FIELD || op==REMOVE_FIELD || op==ADD_FILE || op==DROP_FILE;
    if (write) discard_candidate();
    query q={.tree=op==TREE || op==UNLOCK || adopt,.catalog=op==UNLOCK || adopt,.capacity=65536};
    q.binary=binary;
#ifdef LK_TUI
    q.list_binaries=q.catalog;
    // Only subsequent fields in the TUI's private, unpublished draft.
    if(op==EDIT&&number==1)q.no_backup=true;
#endif
    edit_plan e={.binary=binary};
    if (op>=GET && op!=REKEY && op!=UNLOCK && !adopt) {
        if (!uuid || strlen(uuid)!=32 || strspn(uuid,"0123456789abcdefABCDEF")!=32) return BAD_COMMAND;
        q.uuid=uuid;
    }
    if (binary || op==GET || op==EDIT || op==ADD_FIELD || op==REMOVE_FIELD) {
        if (!field || !*field || strlen(field)>1024) return BAD_COMMAND;
        q.field=field;
    }
    if (op==GET) q.preview=number;
    if (op==RESTORE && !number) return BAD_COMMAND;
    if (op==REKEY && (!size || (length==size && !memcmp(pw,value,size)))) return BAD_COMMAND;
    if (write) {
        q.edit=&e;
        e.add_field=op==ADD_FIELD || op==ADD_FILE ? field : NULL;
        e.remove_field=op==REMOVE_FIELD || op==DROP_FILE;
        if (op>=NEW_ENTRY && op<=RECYCLE) {
            e.operation=op==NEW_ENTRY ? ADD_ENTRY : op==NEW_GROUP ? ADD_GROUP :
                        op==RENAME ? RENAME_NODE : op==RECYCLE ? RECYCLE_NODE : MOVE_NODE;
            e.target=uuid;
            e.parent=field;
            q.uuid=NULL;
        }
        e.rekey=op==REKEY;
        e.ordinal=op==RESTORE ? number : 0;
#ifdef LK_TUI
        e.record_restore=op==RESTORE;
#endif
        e.replacement=(slice){value,size};
    }
    q.data=locked_alloc(q.capacity);
    if (!q.data) return RESOURCE;
    enum result r=RESOURCE;
    vault_key key={0};
    slice password={pw,length};
    if (op==GENERATE) {
        q.field="Password";
        e.generate=number;
        e.replacement=(slice){q.data,number};
        if (!generate_password(e.replacement)) goto done;
    }
    byte hash[32];
    bool stage=active && write;
    if ((reuse || op==UNLOCK || stage) && !vault_digest((slice){file,n},hash)) goto done;
    if (stage && crypto_verify32(identity,hash)) stage=false;
    if (adopt) {
        if (!active || !staged || crypto_verify32(next_identity,hash)) {r=CHANGED;goto done;}
        key=next_key;
    } else if (reuse) {
        if (!active || crypto_verify32(identity,hash)) {r=EXPIRED;goto done;}
        key=cached;
    }
    r=read_kdbx((slice){file,n},reuse ? NULL : &password,&key,&q);
    if (r==OK && (op==UNLOCK || adopt)) {
        discard_candidate();
        cached=key;
        memcpy(identity,hash,sizeof identity);
        active=true;
    }
    if (r==OK && write) {
        slice check={locked_alloc(e.encoded.n),e.encoded.n};
        query verify={.capacity=65536,.data=locked_alloc(65536)};
        if (!check.p || !verify.data) r=RESOURCE;
        else {
            memcpy(check.p,e.encoded.p,check.n);
            if (op==REMOVE_FIELD || op==DROP_FILE) verify.uuid=q.uuid;
            if(op==ADD_FILE)verify.binary=true;
            if (op==EDIT || op==GENERATE || op==ADD_FIELD || op==ADD_FILE) {verify.uuid=q.uuid;verify.field=q.field;}
            r=read_kdbx(check,e.rekey ? &e.replacement : &password,&key,&verify);
            if (r==OK && verify.field && (verify.used!=e.replacement.n ||
                (verify.used && memcmp(verify.data,e.replacement.p,verify.used)))) r=INVALID;
        }
        if (stage && r==OK && vault_digest(e.encoded,next_identity)) {
            next_key=key;
            staged=true;
        }
        locked_free(check.p);
        locked_free(verify.data);
    }
    if (r==OK) {
        if (write) { answer=e.encoded; e.encoded.p=NULL; }
        else { answer=(slice){q.data,q.used}; q.data=NULL; }
    }
done:
    crypto_wipe(&key,sizeof key);
    locked_free(q.data);
    locked_free(e.plain.p);
    locked_free(e.encoded.p);
    return r;
}
