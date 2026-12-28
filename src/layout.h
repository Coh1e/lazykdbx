#pragma once
#include "codec.h"
#include <expat.h>
typedef struct node node;
struct node {
    node *all,*bucket,*original,*parent,*first,*last,*next;
    unsigned depth;
    bool group,fresh;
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
