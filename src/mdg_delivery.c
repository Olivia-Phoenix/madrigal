#include "mdg_delivery.h"

#include "mdg_stanza.h"
#include "op_hashtable.h"
#include "regionq.h"

#include <stdint.h>
#include <string.h>

static int sink_ready(const mdg_delivery_sink *sink)
{
    return sink && sink->table && sink->deliver;
}

static int lookup_handle(const mdg_delivery_sink *sink, mdg_conn_token token,
                         void **handle_out)
{
    void *value;
    size_t vallen = 0;
    void *handle = NULL;

    if (handle_out)
        *handle_out = NULL;
    if (!sink_ready(sink) || !token)
        return -1;
    value = op_hashtable_get_key_b(sink->table, &token, sizeof token, &vallen);
    if (!value || vallen != sizeof handle)
        return -1;
    memcpy(&handle, value, sizeof handle);
    if (handle_out)
        *handle_out = handle;
    return 0;
}

int mdg_delivery_sink_init(mdg_delivery_sink *sink, mdg_delivery_fn deliver,
                           void *ctx)
{
    if (!sink)
        return -1;
    memset(sink, 0, sizeof *sink);
    if (!deliver)
        return -1;
    sink->table = op_hashtable_create();
    if (!sink->table)
        return -1;
    sink->deliver = deliver;
    sink->ctx = ctx;
    return 0;
}

void mdg_delivery_sink_destroy(mdg_delivery_sink *sink)
{
    if (!sink)
        return;
    if (sink->table)
        op_hashtable_destroy(sink->table);
    memset(sink, 0, sizeof *sink);
}

int mdg_delivery_sink_register(mdg_delivery_sink *sink, mdg_conn_token token,
                               void *handle)
{
    if (!sink_ready(sink) || !token || !handle)
        return -1;
    if (lookup_handle(sink, token, NULL) == 0)
        return -1;
    return op_hashtable_add_b(sink->table, &token, sizeof token, &handle,
                              sizeof handle) == 0
               ? 0
               : -1;
}

int mdg_delivery_sink_unregister(mdg_delivery_sink *sink,
                                 mdg_conn_token token)
{
    if (!sink_ready(sink) || !token)
        return -1;
    return op_hashtable_del_b(sink->table, &token, sizeof token) == 0 ? 0 : -1;
}

int mdg_delivery_sink_lookup(const mdg_delivery_sink *sink,
                             mdg_conn_token token, void **handle_out)
{
    return lookup_handle(sink, token, handle_out);
}

int mdg_delivery_sink_deliver(mdg_delivery_sink *sink, mdg_conn_token token,
                              const sg_node *stanza)
{
    void *handle = NULL;

    if (!sink_ready(sink) || !stanza)
        return -1;
    if (lookup_handle(sink, token, &handle) != 0)
        return -1;
    sink->deliver(sink->ctx, handle, stanza);
    return 0;
}

int mdg_delivery_sink_deliver_out(mdg_delivery_sink *sink,
                                  const mdg_out *out)
{
    int rc = 0;
    size_t i;

    if (!sink_ready(sink) || !out)
        return -1;
    for (i = 0; i < out->count; i++) {
        if (mdg_delivery_sink_deliver(sink, out->items[i].conn,
                                      out->items[i].stanza) != 0)
            rc = -1;
    }
    return rc;
}

size_t mdg_delivery_sink_count(const mdg_delivery_sink *sink)
{
    if (!sink_ready(sink))
        return 0;
    return op_hashtable_entry_count(sink->table);
}

/* ---- frozen delivery batch builder ------------------------------------- */

static int add_aligned(size_t *total, size_t bytes)
{
    size_t rounded;

    if (bytes > SIZE_MAX - 7u)
        return 0;
    rounded = (bytes + 7u) & ~(size_t)7u;
    if (rounded > SIZE_MAX - *total)
        return 0;
    *total += rounded;
    return 1;
}

static int add_string(size_t *total, const char *s)
{
    if (!s)
        return 1;
    return add_aligned(total, strlen(s) + 1u);
}

/* Size of the extra allocations for one node excluding its own sg_node. */
static int node_extra_need(const sg_node *n, size_t *total)
{
    size_t i;

    if (!n || !n->local)
        return 0;
    if (!add_string(total, n->ns) || !add_string(total, n->local) ||
        !add_string(total, n->text))
        return 0;
    if (n->attr_count > 0) {
        if (!n->attrs || n->attr_count > SIZE_MAX / sizeof(sg_attr))
            return 0;
        if (!add_aligned(total, n->attr_count * sizeof(sg_attr)))
            return 0;
        for (i = 0; i < n->attr_count; i++) {
            if (!n->attrs[i].local || !n->attrs[i].value)
                return 0;
            if (!add_string(total, n->attrs[i].ns) ||
                !add_string(total, n->attrs[i].local) ||
                !add_string(total, n->attrs[i].value))
                return 0;
        }
    }
    if (n->child_count > 0) {
        if (!n->children || n->child_count > SIZE_MAX / sizeof(sg_node))
            return 0;
        if (!add_aligned(total, n->child_count * sizeof(sg_node)))
            return 0;
        for (i = 0; i < n->child_count; i++) {
            if (!node_extra_need(&n->children[i], total))
                return 0;
        }
    }
    return 1;
}

static int tree_need(const sg_node *root, size_t *total)
{
    if (!root || !add_aligned(total, sizeof(sg_node)))
        return 0;
    return node_extra_need(root, total);
}

static char *arena_dup_str(rq_arena *arena, const char *s)
{
    size_t n;
    char *d;

    if (!s)
        return NULL;
    n = strlen(s) + 1u;
    d = (char *)rq_alloc(arena, n, 8);
    if (d)
        memcpy(d, s, n);
    return d;
}

static int clone_node_to_arena(rq_arena *arena, const sg_node *src,
                               sg_node *dst)
{
    size_t i;

    memset(dst, 0, sizeof *dst);
    dst->local = arena_dup_str(arena, src->local);
    if (!dst->local)
        return 0;
    if (src->ns) {
        dst->ns = arena_dup_str(arena, src->ns);
        if (!dst->ns)
            return 0;
    }
    if (src->text) {
        dst->text = arena_dup_str(arena, src->text);
        if (!dst->text)
            return 0;
    }
    if (src->attr_count > 0) {
        sg_attr *attrs;

        if (!src->attrs || src->attr_count > SIZE_MAX / sizeof *attrs)
            return 0;
        attrs = (sg_attr *)rq_alloc(arena, src->attr_count * sizeof *attrs, 8);
        if (!attrs)
            return 0;
        memset(attrs, 0, src->attr_count * sizeof *attrs);
        dst->attrs = attrs;
        dst->attr_count = src->attr_count;
        for (i = 0; i < src->attr_count; i++) {
            if (!src->attrs[i].local || !src->attrs[i].value)
                return 0;
            if (src->attrs[i].ns) {
                attrs[i].ns = arena_dup_str(arena, src->attrs[i].ns);
                if (!attrs[i].ns)
                    return 0;
            }
            attrs[i].local = arena_dup_str(arena, src->attrs[i].local);
            attrs[i].value = arena_dup_str(arena, src->attrs[i].value);
            if (!attrs[i].local || !attrs[i].value)
                return 0;
        }
    }
    if (src->child_count > 0) {
        sg_node *kids;

        if (!src->children || src->child_count > SIZE_MAX / sizeof *kids)
            return 0;
        kids = (sg_node *)rq_alloc(arena, src->child_count * sizeof *kids, 8);
        if (!kids)
            return 0;
        memset(kids, 0, src->child_count * sizeof *kids);
        dst->children = kids;
        dst->child_count = src->child_count;
        for (i = 0; i < src->child_count; i++) {
            if (!clone_node_to_arena(arena, &src->children[i], &kids[i]))
                return 0;
        }
    }
    return 1;
}

static int clone_tree_to_arena(rq_arena *arena, const sg_node *src,
                               const sg_node **out)
{
    sg_node *root;

    *out = NULL;
    if (!src)
        return 0;
    root = (sg_node *)rq_alloc(arena, sizeof *root, 8);
    if (!root)
        return 0;
    if (!clone_node_to_arena(arena, src, root))
        return 0;
    *out = root;
    return 1;
}

int mdg_delivery_batch_build(const mdg_out *out, uint32_t worker_count,
                             mdg_delivery_route_fn route, void *ctx,
                             mdg_delivery_batch *batch)
{
    uint32_t counts[MDG_DELIVERY_MAX_WORKERS];
    uint32_t base[MDG_DELIVERY_MAX_WORKERS];
    uint32_t cursors[MDG_DELIVERY_MAX_WORKERS];
    size_t tree_total = 0, item_bytes, arena_need;
    uint64_t total = 0, running = 0;
    rq_arena *arena;
    rq_shared *shared;
    mdg_wm_delivery_item *items;
    size_t i;
    uint32_t w;

    if (!batch)
        return -1;
    memset(batch, 0, sizeof *batch);
    if (!out || !route || worker_count == 0 ||
        worker_count > MDG_DELIVERY_MAX_WORKERS)
        return -1;
    memset(counts, 0, sizeof counts);
    for (i = 0; i < out->count; i++) {
        mdg_conn_id conn = 0;
        uint32_t worker = 0;
        int rc = route(ctx, out->items[i].conn, &conn, &worker);

        if (rc < 0)
            return -1;
        if (rc == 0)
            continue;
        if (conn == MDG_WM_CONN_NONE || worker >= worker_count)
            return -1;
        if (!tree_need(out->items[i].stanza, &tree_total))
            return -1;
        counts[worker]++;
        total++;
        if (total > UINT32_MAX)
            return -1;
    }
    if (total == 0)
        return 0;
    if (total > SIZE_MAX / sizeof(mdg_wm_delivery_item))
        return -1;
    item_bytes = (size_t)total * sizeof(mdg_wm_delivery_item);
    if (item_bytes > UINT32_MAX)
        return -1;
    if (item_bytes > SIZE_MAX - 7u)
        return -1;
    item_bytes = (item_bytes + 7u) & ~(size_t)7u;
    if (tree_total > SIZE_MAX - item_bytes - 64u)
        return -1;
    arena_need = item_bytes + tree_total + 64u;

    arena = rq_arena_new(arena_need);
    if (!arena)
        return -1;
    items = (mdg_wm_delivery_item *)rq_alloc(
        arena, (size_t)total * sizeof(mdg_wm_delivery_item), 8);
    if (!items) {
        rq_arena_destroy(arena);
        return -1;
    }
    memset(items, 0, (size_t)total * sizeof *items);

    for (w = 0; w < worker_count; w++) {
        base[w] = (uint32_t)running;
        cursors[w] = base[w];
        running += counts[w];
    }
    for (i = 0; i < out->count; i++) {
        mdg_conn_id conn = 0;
        uint32_t worker = 0;
        int rc = route(ctx, out->items[i].conn, &conn, &worker);
        const sg_node *tree = NULL;
        uint32_t pos;

        if (rc < 0 || rc > 1 ||
            (rc == 1 && (conn == MDG_WM_CONN_NONE || worker >= worker_count))) {
            rq_arena_destroy(arena);
            return -1;
        }
        if (rc == 0)
            continue;
        if (cursors[worker] >= base[worker] + counts[worker]) {
            rq_arena_destroy(arena);
            return -1;
        }
        if (!clone_tree_to_arena(arena, out->items[i].stanza, &tree)) {
            rq_arena_destroy(arena);
            return -1;
        }
        pos = cursors[worker]++;
        items[pos].conn = conn;
        items[pos].stanza = tree;
    }
    for (w = 0; w < worker_count; w++) {
        if (cursors[w] != base[w] + counts[w]) {
            rq_arena_destroy(arena);
            return -1;
        }
        batch->slices[w].items_off =
            (uint32_t)((size_t)base[w] * sizeof(mdg_wm_delivery_item));
        batch->slices[w].items_count = counts[w];
    }
    rq_set_root(arena, items);
    shared = rq_shared_new(arena);
    if (!shared) {
        rq_arena_destroy(arena);
        return -1;
    }
    batch->shared = shared;
    batch->worker_count = worker_count;
    batch->total_items = (uint32_t)total;
    return 0;
}

void mdg_delivery_batch_release(mdg_delivery_batch *batch)
{
    if (!batch)
        return;
    if (batch->shared)
        rq_shared_release(batch->shared);
    memset(batch, 0, sizeof *batch);
}
