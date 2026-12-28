#pragma once
#include <string.h>
#include "locked_stream.h"
#include "../kdbx.h"

typedef struct {
    HANDLE file,metadata,head;
    struct layout_watch *pins;
} vault_input;

bool open_vault(vault_input *input,const WCHAR *path);
void close_vault(vault_input *input);
typedef struct {
    FILE_ID_INFO root,metadata,head;
    LONGLONG changed,written;
} vault_version;

bool read_version(const vault_input *input,vault_version *version);

typedef struct {
    lk_window *window;
    DWORD ms;
    vault_version version;
    byte digest[32];
    bool interactive,interrupted_output,timed_prompt;
    HANDLE stop,waiter;
    const WCHAR *prompt_reference;
} session;

typedef struct {
    lk_window *window;
    HANDLE stop, owner;
    ULONGLONG deadline;
    DWORD sealed_size;
    bool *interrupted_output;
    bool *reference_changed;
    const WCHAR *reference;
    const query *selection;
} release_guard;

enum result read_snapshot(session *s,const vault_input *input,const WCHAR *path,query *q);
enum result output(query *q,const release_guard *guard);
bool can_release(const release_guard *guard);

bool read_reference(const WCHAR *path,char uuid[33],bool *draft);
bool pin_reference(const WCHAR *path,char uuid[33],bool *draft,HANDLE *hold);
static inline bool reference_matches(const WCHAR *reference,const query *q) {
    char current[33];
    return reference && q->uuid && read_reference(reference,current,NULL) &&
           !strcmp(current,q->uuid);
}
enum result list_references(const WCHAR *dir);
// Public UUID + tab + UTF-8 path rows. On success caller owns rows->data (locked_free).
enum result collect_references(const WCHAR *dir,query *rows);
// Same ownership, includes directories (32 hyphens instead of an entry ID).
enum result collect_public_tree(const WCHAR *dir,query *rows);
bool new_reference(const WCHAR *path);
bool group_marker(WCHAR *path,const byte *id,HANDLE *created);
typedef struct layout_watch {
    layout_preference *answers;
    size_t answered;
    HANDLE changes;
    struct pending_marker *markers;
    HANDLE *pins;
    size_t count,capacity;
} layout_watch;
bool pin_layout_handle(layout_watch *watch,HANDLE h);
enum result finish_layout(layout_watch *watch);
bool retain_markers(layout_watch *watch);
void release_layout(layout_watch *watch,bool published);
bool index_component(WCHAR *out,byte *record,size_t length);
enum result write_index(query *q,const release_guard *guard);
bool publish_new(const wchar_t *destination,slice bytes);
bool read_line(slice *s,const char *prompt);
enum result store_command(const WCHAR *verb,const WCHAR *source,const WCHAR *target,const WCHAR *snapshot);
HANDLE open_source(const WCHAR *path);
/* For directories only, NULL content checks and pins objects without joining. */
enum result load_source(const vault_input *input,const WCHAR *path,slice *content);
enum result load_guarded_source(const vault_input *input,const WCHAR *path,slice *content,
                                const release_guard *guard);
enum result share_host(const wchar_t *path,DWORD ms,bool lazy,const query *selection,const WCHAR *reference);
enum result share_lock(const wchar_t *path);
enum result share_read(const wchar_t *path,query *q,bool *found,const WCHAR *reference,bool peek);
