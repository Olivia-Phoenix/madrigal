#include "mdg_out.h"

#include "mdg_stanza.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int mdg_out_add(mdg_out *out, void *conn, sg_node *stanza)
{
    mdg_out_item *grown;
    size_t ncap;

    if (!out) {
        return -1;
    }
    if (out->count == out->cap) {
        ncap = out->cap ? out->cap * 2 : 8;
        if (ncap < out->cap || ncap > SIZE_MAX / sizeof *grown) {
            return -1;
        }
        grown = realloc(out->items, ncap * sizeof *grown);
        if (!grown) {
            return -1;
        }
        out->items = grown;
        out->cap = ncap;
    }
    out->items[out->count].conn = conn;
    out->items[out->count].stanza = stanza;
    out->count++;
    return 0;
}

void mdg_out_free(mdg_out *out)
{
    size_t i;

    if (!out) {
        return;
    }
    for (i = 0; i < out->count; i++) {
        mdg_sg_free(out->items[i].stanza);
    }
    free(out->items);
    memset(out, 0, sizeof *out);
}
