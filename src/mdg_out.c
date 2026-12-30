#include "mdg_out.h"

#include "mdg_stanza.h"
#include "regionq.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int out_is_empty_heap(const mdg_out *out)
{
    return out->mode == MDG_OUT_HEAP && out->items == NULL &&
           out->count == 0 && out->cap == 0 && out->arena == NULL &&
           out->shared == NULL;
}

int mdg_out_init_arena(mdg_out *out, rq_arena *arena)
{
    size_t *marker;
    uintptr_t lo;
    size_t cap;

    if (!out || !arena || !out_is_empty_heap(out)) {
        return -1;
    }
    if (rq_used(arena) != 0) {
        return -1;
    }
    cap = rq_capacity(arena);
    if (cap == 0) {
        return -1;
    }
    marker = rq_alloc(arena, sizeof *marker, 8);
    if (!marker) {
        return -1;
    }
    *marker = 0;
    lo = (uintptr_t)marker;
    if (lo > UINTPTR_MAX - cap) {
        return -1;
    }
    out->mode = MDG_OUT_ARENA;
    out->arena = arena;
    out->shared = NULL;
    out->own_lo = lo;
    out->own_hi = lo + cap;
    return 0;
}

int mdg_out_init_shared(mdg_out *out, rq_shared *shared)
{
    const void *root;
    uintptr_t lo;
    size_t cap;

    if (!out || !shared || !out_is_empty_heap(out)) {
        return -1;
    }
    root = rq_shared_root(shared);
    cap = rq_shared_capacity(shared);
    if (!root || cap == 0) {
        return -1;
    }
    lo = (uintptr_t)root;
    if (lo > UINTPTR_MAX - cap) {
        return -1;
    }
    rq_shared_retain(shared);
    out->mode = MDG_OUT_SHARED;
    out->shared = shared;
    out->arena = NULL;
    out->own_lo = lo;
    out->own_hi = lo + cap;
    return 0;
}

static int out_owns(const mdg_out *out, const sg_node *stanza)
{
    uintptr_t p;

    if (!stanza) {
        return 0;
    }
    p = (uintptr_t)stanza;
    return p >= out->own_lo && p < out->own_hi;
}

int mdg_out_add(mdg_out *out, mdg_conn_token conn, sg_node *stanza)
{
    mdg_out_item *grown;
    size_t ncap;

    if (!out) {
        return -1;
    }
    switch (out->mode) {
    case MDG_OUT_HEAP:
        if (out->arena != NULL || out->shared != NULL) {
            return -1;
        }
        break;
    case MDG_OUT_ARENA:
        if (out->arena == NULL || out->shared != NULL ||
            !out_owns(out, stanza)) {
            return -1;
        }
        break;
    case MDG_OUT_SHARED:
        if (out->shared == NULL || out->arena != NULL ||
            !out_owns(out, stanza)) {
            return -1;
        }
        break;
    default:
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
    if (out->mode == MDG_OUT_HEAP) {
        for (i = 0; i < out->count; i++) {
            mdg_sg_free(out->items[i].stanza);
        }
    } else if (out->mode == MDG_OUT_ARENA) {
        rq_arena_destroy(out->arena);
    } else if (out->mode == MDG_OUT_SHARED) {
        rq_shared_release(out->shared);
    }
    free(out->items);
    memset(out, 0, sizeof *out);
}
