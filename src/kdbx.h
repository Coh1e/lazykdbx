#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define LK_RESTORE_KEY "lazykdbx.RestoredVersion.v1"
typedef uint8_t byte;
typedef struct { byte *p; size_t n; } slice;
typedef struct { size_t begin,end; } span;
#ifdef _WIN32
typedef struct {
    char id[33];
    const wchar_t *path;
    bool group;
} layout_preference;
#endif
typedef struct {
    span entry,value,modified,history,history_body;
    span previous,previous_time;
    // Record the restore on the archived pre-change snapshot only.
    span custom,restore_item;
    bool record_restore;
    size_t previous_close;
    unsigned ordinal,generate,history_limit;
    uint64_t history_bytes;
    const uint32_t *attachment_sizes;
    size_t attachment_count;
    size_t entry_close;
    bool protect,restore_missing,rekey,version41;
    unsigned found;
    enum { NO_LAYOUT, ADD_ENTRY, ADD_GROUP, RENAME_NODE, MOVE_NODE, RECYCLE_NODE } operation;
    const char *target,*parent,*add_field;
    bool remove_field,no_backup,binary;
    unsigned binary_ref;
    const wchar_t *directory;
#ifdef _WIN32
    struct layout_watch *watch;
    const layout_preference *preferences;
    size_t preference_count;
    bool interactive_sync;
#endif
    slice replacement,plain,encoded;
} edit_plan;
typedef struct {
    const char *uuid, *field;
    byte *data;
    size_t used, capacity, matches;
    bool tree,catalog,no_backup,binary,list_binaries;
    slice inner_header;
    bool (*revision)(unsigned version,const char *name,slice data,bool file,bool hidden);
    unsigned history_limit;
    uint64_t history_bytes;
    unsigned preview; // One-based historical version for field reads, zero for current.
    const wchar_t *destination;
    byte *transform;
    span *master_changed;
    edit_plan *edit;
    bool (*still_active)(const void *);
    const void *guard;
    // Read-only session: erase the password bytes or the borrowed key copy
    // as soon as consumed. The caller still wipes on every exit path.
    bool consume_auth_input;
} query;
static inline bool active_query(const query *q) {
    return !q->still_active || q->still_active(q->guard);
}
#ifdef LK_TEST_READ_PAUSE
void test_progress(const char *stage,size_t bytes);
#endif
enum result { OK, INVALID, UNSUPPORTED, AUTH, RESOURCE, NOT_FOUND, IO_ERROR, EXPIRED, CHANGED, BAD_COMMAND };
typedef struct { byte cipher[32], mac[64]; } vault_key;
void *locked_alloc(size_t size);
void *locked_resize(void *old,size_t size);
void locked_free(void *p);
// Pass a password on initial authentication, NULL for an already authenticated key.
// File bytes are consumed in place. Caller owns and wipes both buffers.
enum result read_kdbx(slice file, const slice *password, vault_key *key, query *q);
bool vault_digest(slice file, byte hash[32]);
enum result entries(slice xml, byte stream[64], query *q);
enum result edit_xml(slice xml,byte old_stream[64],byte new_stream[64],slice prefix,query *q);
enum result organize_xml(slice xml,query *catalog,const edit_plan *plan,slice *result);
bool renamed_entry(slice xml,edit_plan *edit,slice *result);
bool blank_entry(const char *id,const char *title,slice *result);
bool generate_password(slice dst);
enum result create_kdbx(slice password,slice *output);
bool empty_document(byte root[16],slice *result);
bool random_id(char out[33]);
