#pragma once
#include "codec.h"
#include <expat.h>
typedef struct node node;
struct node {
    node *all,*bucket,*original,*parent,*first,*last,*next;
    unsigned depth;
    bool group,fresh,seen,needs_marker;
#ifdef _WIN32
    HANDLE hold;
    WCHAR *public_leaf;
    const WCHAR *preferred_path;
    WCHAR *alternate_path;
    unsigned alternate_depth;
    bool draft;
    WCHAR expected[128];
#endif
    char id[33];
    char *label;
    span children;
    edit_plan edit;
};
typedef struct {
    XML_Parser parser;
    slice xml,lines,out;
    size_t capacity,key;
    unsigned depth,count;
    bool title,failed,meta,version41;
    size_t meta_end,bin_content;
    span bin_id,bin_changed;
    node *new_bin;
    node *root,*current,*last,*hash[4096];
} model;
node *layout_lookup(model *m,const char *id);
node *layout_add(model *m,const char *id,bool group);
#ifdef _WIN32
enum result scan_layout(model *m,const edit_plan *plan,WCHAR *dir);
enum result stage_markers(model *m,struct layout_watch *watch);
#endif
