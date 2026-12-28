#ifndef MDG_OUT_H
#define MDG_OUT_H

#include "stanza_generator.h"

#include <stddef.h>

/* One server handler output: the target connection (opaque to this module)
 * and a stanza tree owned by the list. */
typedef struct {
    void *conn;
    sg_node *stanza;
} mdg_out_item;

typedef struct {
    mdg_out_item *items;
    size_t count;
    size_t cap;
} mdg_out;

/* Appends stanza for conn to out. Returns 0 on success. On failure (-1, NULL
 * out, or allocation failure) the list is unchanged and stanza stays
 * caller-owned. */
int mdg_out_add(mdg_out *out, void *conn, sg_node *stanza);

/* Frees every stanza in out (with mdg_sg_free), frees the array and zeroes
 * out. Safe with NULL. */
void mdg_out_free(mdg_out *out);

#endif
