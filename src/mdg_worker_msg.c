#include "mdg_worker_msg.h"

#include "mdg_stanza.h"
#include "regionq.h"

#include <string.h>

#ifdef MDG_TEST_HOOKS
static int g_test_fail_alloc_after = -1;

void mdg_wm_test_fail_alloc_after(int count)
{
    g_test_fail_alloc_after = count;
}
#endif

static void *wm_alloc(rq_arena *arena, size_t size)
{
#ifdef MDG_TEST_HOOKS
    if (g_test_fail_alloc_after >= 0) {
        if (g_test_fail_alloc_after == 0) {
            g_test_fail_alloc_after = -1;
            return NULL;
        }
        g_test_fail_alloc_after--;
    }
#endif
    return rq_alloc(arena, size, 8);
}

static mdg_wm_status alloc_msg(rq_arena *arena, uint32_t kind, uint32_t worker,
                               mdg_conn_id conn, size_t total, mdg_wm **out,
                               mdg_wm **msg_out)
{
    mdg_wm *msg;

    if (!out)
        return MDG_WM_ERR_INVALID;
    *out = NULL;
    if (msg_out)
        *msg_out = NULL;
    if (!arena || !msg_out)
        return MDG_WM_ERR_INVALID;
    if (total < sizeof(mdg_wm) || total > UINT32_MAX)
        return MDG_WM_ERR_INVALID;
    msg = wm_alloc(arena, total);
    if (!msg)
        return MDG_WM_ERR_NOMEM;
    memset(msg, 0, total);
    msg->hdr.kind = kind;
    msg->hdr.worker = worker;
    msg->hdr.conn = conn;
    msg->hdr.size = (uint32_t)total;
    *msg_out = msg;
    return MDG_WM_OK;
}

static mdg_wm_status finish_msg(mdg_wm *msg, mdg_wm **out)
{
    mdg_wm_status st = mdg_wm_validate(msg, msg->hdr.size);

    if (st != MDG_WM_OK)
        return st;
    *out = msg;
    return MDG_WM_OK;
}

/* Checks an inline string field at msg->hdr.size bounds. len == 0 is an
 * absent optional string and requires off == 0. */
static int string_ok(const mdg_wm *msg, uint32_t off, uint32_t len,
                     int required)
{
    const unsigned char *base = (const unsigned char *)msg;
    size_t total = (size_t)msg->hdr.size;
    size_t o = (size_t)off;
    size_t l = (size_t)len;

    if (l == 0) {
        if (required)
            return 0;
        return off == 0;
    }
    if (l > MDG_WM_MAX_STRING)
        return 0;
    if (o < sizeof(mdg_wm) || o >= total)
        return 0;
    if (l >= total - o)
        return 0;
    if (base[o + l] != '\0')
        return 0;
    if (memchr(base + o, '\0', l) != NULL)
        return 0;
    return 1;
}

static const char *string_ptr(const mdg_wm *msg, uint32_t off, uint32_t len,
                              int required)
{
    if (!msg || !string_ok(msg, off, len, required))
        return NULL;
    if (len == 0)
        return NULL;
    return (const char *)msg + off;
}

static int delivery_view(const mdg_wm *msg,
                         const mdg_wm_delivery_item **items_out,
                         uint32_t *count_out)
{
    const mdg_wm_delivery *d;
    const void *root;
    const unsigned char *base;
    const mdg_wm_delivery_item *items;
    uintptr_t lo, hi;
    size_t cap, used, off, count, i;

    if (items_out)
        *items_out = NULL;
    if (count_out)
        *count_out = 0;
    if (!msg || msg->hdr.kind != MDG_WM_DELIVERY)
        return 0;
    d = &msg->u.delivery;
    if (!d->shared)
        return 0;
    root = rq_shared_root(d->shared);
    cap = rq_shared_capacity(d->shared);
    used = rq_shared_used(d->shared);
    if (!root || cap == 0 || used > cap)
        return 0;
    off = (size_t)d->items_off;
    if (off > used || off % MDG_WM_ITEM_ALIGN != 0)
        return 0;
    count = (size_t)d->items_count;
    if (count > (used - off) / sizeof(mdg_wm_delivery_item))
        return 0;
    lo = (uintptr_t)root;
    if (lo > UINTPTR_MAX - cap)
        return 0;
    hi = lo + cap;
    base = (const unsigned char *)root;
    items = (const mdg_wm_delivery_item *)(const void *)(base + off);
    for (i = 0; i < count; i++) {
        uintptr_t p;

        if (items[i].conn == MDG_WM_CONN_NONE || !items[i].stanza)
            return 0;
        p = (uintptr_t)items[i].stanza;
        if (p < lo || p >= hi)
            return 0;
    }
    if (items_out)
        *items_out = items;
    if (count_out)
        *count_out = d->items_count;
    return 1;
}

static int sp_add_aligned(size_t *total, size_t bytes)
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

static int sp_add_string(size_t *total, const char *s)
{
    if (!s)
        return 1;
    return sp_add_aligned(total, strlen(s) + 1u);
}

static int sp_node_extra_need(const sp_node *n, size_t *total)
{
    size_t i;

    if (!n || !n->local)
        return 0;
    if (!sp_add_string(total, n->local) || !sp_add_string(total, n->ns) ||
        !sp_add_string(total, n->text))
        return 0;
    if (n->attr_count > 0) {
        if (!n->attrs || n->attr_count > SIZE_MAX / sizeof(sp_attr))
            return 0;
        if (!sp_add_aligned(total, n->attr_count * sizeof(sp_attr)))
            return 0;
        for (i = 0; i < n->attr_count; i++) {
            const sp_attr *a = &n->attrs[i];

            if (!a->local || !a->value)
                return 0;
            if (!sp_add_string(total, a->name) ||
                !sp_add_string(total, a->ns) ||
                !sp_add_string(total, a->local) ||
                !sp_add_string(total, a->value))
                return 0;
        }
    }
    if (n->child_count > 0) {
        if (!n->children || n->child_count > SIZE_MAX / sizeof(sp_node))
            return 0;
        if (!sp_add_aligned(total, n->child_count * sizeof(sp_node)))
            return 0;
        for (i = 0; i < n->child_count; i++) {
            if (!sp_node_extra_need(&n->children[i], total))
                return 0;
        }
    }
    return 1;
}

static int sp_tree_need(const sp_node *root, size_t *total)
{
    if (!root || !sp_add_aligned(total, sizeof(sp_node)))
        return 0;
    return sp_node_extra_need(root, total);
}

static char *sp_arena_str(rq_arena *arena, const char *s)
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

static int sp_clone_into(rq_arena *arena, const sp_node *src, sp_node *dst)
{
    size_t i;

    memset(dst, 0, sizeof *dst);
    dst->local = sp_arena_str(arena, src->local);
    if (!dst->local)
        return 0;
    dst->ns = sp_arena_str(arena, src->ns);
    dst->text = sp_arena_str(arena, src->text);
    if ((src->ns && !dst->ns) || (src->text && !dst->text))
        return 0;
    if (src->attr_count > 0) {
        sp_attr *attrs;

        if (!src->attrs || src->attr_count > SIZE_MAX / sizeof *attrs)
            return 0;
        attrs = (sp_attr *)rq_alloc(arena, src->attr_count * sizeof *attrs, 8);
        if (!attrs)
            return 0;
        memset(attrs, 0, src->attr_count * sizeof *attrs);
        dst->attrs = attrs;
        dst->attr_count = src->attr_count;
        for (i = 0; i < src->attr_count; i++) {
            const sp_attr *a = &src->attrs[i];

            attrs[i].name = sp_arena_str(arena, a->name);
            attrs[i].ns = sp_arena_str(arena, a->ns);
            attrs[i].local = sp_arena_str(arena, a->local);
            attrs[i].value = sp_arena_str(arena, a->value);
            if ((a->name && !attrs[i].name) ||
                (a->ns && !attrs[i].ns) || !attrs[i].local ||
                !attrs[i].value)
                return 0;
        }
    }
    if (src->child_count > 0) {
        sp_node *kids;

        if (!src->children || src->child_count > SIZE_MAX / sizeof *kids)
            return 0;
        kids = (sp_node *)rq_alloc(arena, src->child_count * sizeof *kids, 8);
        if (!kids)
            return 0;
        memset(kids, 0, src->child_count * sizeof *kids);
        dst->children = kids;
        dst->child_count = src->child_count;
        for (i = 0; i < src->child_count; i++) {
            if (!sp_clone_into(arena, &src->children[i], &kids[i]))
                return 0;
        }
    }
    return 1;
}

mdg_wm_status mdg_wm_stanza_arena_bytes(const struct sp_node *src, size_t *out)
{
    size_t need = sizeof(mdg_wm);

    if (!out)
        return MDG_WM_ERR_INVALID;
    *out = 0;
    if (!src || !sp_tree_need(src, &need))
        return MDG_WM_ERR_INVALID;
    *out = need;
    return MDG_WM_OK;
}

mdg_wm_status mdg_wm_validate(const mdg_wm *msg, size_t avail)
{
    uint32_t kind;
    uint32_t size;

    if (!msg || avail < sizeof(mdg_wm_hdr))
        return MDG_WM_ERR_INVALID;
    kind = msg->hdr.kind;
    if (kind >= MDG_WM_KIND_COUNT)
        return MDG_WM_ERR_INVALID;
    size = msg->hdr.size;
    if (size < sizeof(mdg_wm) || (size_t)size > avail)
        return MDG_WM_ERR_INVALID;

    switch ((mdg_wm_kind)kind) {
    case MDG_WM_CONN_OPEN:
        if (size != sizeof(mdg_wm) || msg->hdr.conn == MDG_WM_CONN_NONE ||
            msg->u.conn_open.flags != 0 || msg->u.conn_open.reserved != 0 ||
            msg->u.conn_open.sock == MDG_WM_SOCK_NONE)
            return MDG_WM_ERR_INVALID;
        return MDG_WM_OK;
    case MDG_WM_CONN_READY:
        if (size != sizeof(mdg_wm) || msg->hdr.conn == MDG_WM_CONN_NONE ||
            msg->u.conn_ready.flags != 0 ||
            msg->u.conn_ready.reserved != 0)
            return MDG_WM_ERR_INVALID;
        return MDG_WM_OK;
    case MDG_WM_STANZA:
        if (size != sizeof(mdg_wm) || msg->hdr.conn == MDG_WM_CONN_NONE ||
            msg->u.stanza.reserved != 0)
            return MDG_WM_ERR_INVALID;
        if (msg->u.stanza.flags == 0) {
            if (!msg->u.stanza.root)
                return MDG_WM_ERR_INVALID;
        } else if (msg->u.stanza.flags == MDG_WM_STANZA_F_SP_ONLY) {
            if (msg->u.stanza.root || !msg->u.stanza.sp_root)
                return MDG_WM_ERR_INVALID;
        } else {
            return MDG_WM_ERR_INVALID;
        }
        return MDG_WM_OK;
    case MDG_WM_CONN_CLOSE:
        if (size != sizeof(mdg_wm) || msg->hdr.conn == MDG_WM_CONN_NONE ||
            msg->u.conn_close.reason >= (uint32_t)MDG_WM_CLOSE_REASON_COUNT ||
            msg->u.conn_close.flags != 0)
            return MDG_WM_ERR_INVALID;
        return MDG_WM_OK;
    case MDG_WM_BIND_REQ: {
        uint32_t aoff = msg->u.bind_req.authcid_off;
        uint32_t alen = msg->u.bind_req.authcid_len;
        uint32_t roff = msg->u.bind_req.resource_off;
        uint32_t rlen = msg->u.bind_req.resource_len;

        if (msg->hdr.conn == MDG_WM_CONN_NONE ||
            msg->u.bind_req.flags != 0 ||
            !string_ok(msg, aoff, alen, 1) ||
            !string_ok(msg, roff, rlen, 0))
            return MDG_WM_ERR_INVALID;
        /* Inline strings are packed in order with no gaps or trailing
         * bytes: authcid at sizeof(mdg_wm), then optional resource. */
        if ((size_t)aoff != sizeof(mdg_wm))
            return MDG_WM_ERR_INVALID;
        if (rlen == 0) {
            if ((size_t)size != sizeof(mdg_wm) + (size_t)alen + 1)
                return MDG_WM_ERR_INVALID;
        } else {
            size_t roff_expect = (size_t)aoff + (size_t)alen + 1;

            if ((size_t)roff != roff_expect ||
                (size_t)size != roff_expect + (size_t)rlen + 1)
                return MDG_WM_ERR_INVALID;
        }
        return MDG_WM_OK;
    }
    case MDG_WM_BIND_RESP: {
        uint32_t joff = msg->u.bind_resp.jid_off;
        uint32_t jlen = msg->u.bind_resp.jid_len;

        if (msg->hdr.conn == MDG_WM_CONN_NONE ||
            msg->u.bind_resp.status >= (uint32_t)MDG_WM_BIND_STATUS_COUNT)
            return MDG_WM_ERR_INVALID;
        if (msg->u.bind_resp.status == MDG_WM_BIND_OK) {
            if (!string_ok(msg, joff, jlen, 1) ||
                (size_t)joff != sizeof(mdg_wm) ||
                (size_t)size != sizeof(mdg_wm) + (size_t)jlen + 1)
                return MDG_WM_ERR_INVALID;
        } else {
            if (size != sizeof(mdg_wm) || !string_ok(msg, joff, jlen, 0))
                return MDG_WM_ERR_INVALID;
        }
        return MDG_WM_OK;
    }
    case MDG_WM_DELIVERY:
        if (size != sizeof(mdg_wm) || msg->hdr.conn != MDG_WM_CONN_NONE ||
            !delivery_view(msg, NULL, NULL))
            return MDG_WM_ERR_INVALID;
        return MDG_WM_OK;
    case MDG_WM_DRAIN_START:
        if (size != sizeof(mdg_wm) || msg->hdr.conn == MDG_WM_CONN_NONE ||
            msg->u.drain_start.flags != 0 ||
            msg->u.drain_start.reserved != 0)
            return MDG_WM_ERR_INVALID;
        return MDG_WM_OK;
    case MDG_WM_STOP:
        if (size != sizeof(mdg_wm) || msg->hdr.conn != MDG_WM_CONN_NONE ||
            msg->u.stop.reason >= (uint32_t)MDG_WM_STOP_REASON_COUNT ||
            msg->u.stop.flags != 0)
            return MDG_WM_ERR_INVALID;
        return MDG_WM_OK;
    case MDG_WM_KIND_COUNT:
    default:
        return MDG_WM_ERR_INVALID;
    }
}

mdg_wm_status mdg_wm_conn_open_create(rq_arena *arena, uint32_t worker,
                                      mdg_conn_id conn, intptr_t sock,
                                      mdg_wm **out)
{
    mdg_wm *msg = NULL;
    mdg_wm_status st;

    if (!out)
        return MDG_WM_ERR_INVALID;
    *out = NULL;
    if (!arena || conn == MDG_WM_CONN_NONE || sock == MDG_WM_SOCK_NONE)
        return MDG_WM_ERR_INVALID;
    st = alloc_msg(arena, MDG_WM_CONN_OPEN, worker, conn, sizeof(mdg_wm), out,
                   &msg);
    if (st != MDG_WM_OK)
        return st;
    msg->u.conn_open.sock = sock;
    return finish_msg(msg, out);
}

mdg_wm_status mdg_wm_conn_ready_create(rq_arena *arena, uint32_t worker,
                                       mdg_conn_id conn, mdg_wm **out)
{
    mdg_wm *msg = NULL;
    mdg_wm_status st;

    if (!out)
        return MDG_WM_ERR_INVALID;
    *out = NULL;
    if (!arena || conn == MDG_WM_CONN_NONE)
        return MDG_WM_ERR_INVALID;
    st = alloc_msg(arena, MDG_WM_CONN_READY, worker, conn, sizeof(mdg_wm), out,
                   &msg);
    if (st != MDG_WM_OK)
        return st;
    return finish_msg(msg, out);
}

mdg_wm_status mdg_wm_stanza_create(rq_arena *arena, uint32_t worker,
                                   mdg_conn_id conn, const struct sp_node *src,
                                   const char *override_from, mdg_wm **out)
{
    mdg_wm *msg = NULL;
    mdg_wm_status st;
    mdg_sg_status sgst;
    sg_node *root = NULL;

    if (!out)
        return MDG_WM_ERR_INVALID;
    *out = NULL;
    if (!arena || !src || conn == MDG_WM_CONN_NONE)
        return MDG_WM_ERR_INVALID;
    st = alloc_msg(arena, MDG_WM_STANZA, worker, conn, sizeof(mdg_wm), out,
                   &msg);
    if (st != MDG_WM_OK)
        return st;
    sgst = mdg_sg_from_sp_a(src, override_from, arena, &root);
    if (sgst != MDG_SG_OK) {
        return sgst == MDG_SG_ERR_NOMEM ? MDG_WM_ERR_NOMEM
                                        : MDG_WM_ERR_INVALID;
    }
    msg->u.stanza.root = root;
    return finish_msg(msg, out);
}

mdg_wm_status mdg_wm_stanza_create_sp(struct rq_arena *arena, uint32_t worker,
                                      mdg_conn_id conn,
                                      const struct sp_node *src,
                                      mdg_wm **out)
{
    mdg_wm *msg = NULL;
    mdg_wm_status st;
    sp_node *sp_root;

    if (!out)
        return MDG_WM_ERR_INVALID;
    *out = NULL;
    if (!arena || !src || conn == MDG_WM_CONN_NONE)
        return MDG_WM_ERR_INVALID;
    st = alloc_msg(arena, MDG_WM_STANZA, worker, conn, sizeof(mdg_wm), out,
                   &msg);
    if (st != MDG_WM_OK)
        return st;
    sp_root = (sp_node *)rq_alloc(arena, sizeof *sp_root, 8);
    if (!sp_root)
        return MDG_WM_ERR_NOMEM;
    if (!sp_clone_into(arena, src, sp_root))
        return MDG_WM_ERR_NOMEM;
    msg->u.stanza.sp_root = sp_root;
    msg->u.stanza.flags = MDG_WM_STANZA_F_SP_ONLY;
    return finish_msg(msg, out);
}

mdg_wm_status mdg_wm_conn_close_create(rq_arena *arena, uint32_t worker,
                                       mdg_conn_id conn,
                                       mdg_wm_close_reason reason,
                                       mdg_wm **out)
{
    mdg_wm *msg = NULL;
    mdg_wm_status st;

    if (!out)
        return MDG_WM_ERR_INVALID;
    *out = NULL;
    if (!arena || conn == MDG_WM_CONN_NONE ||
        (uint32_t)reason >= (uint32_t)MDG_WM_CLOSE_REASON_COUNT)
        return MDG_WM_ERR_INVALID;
    st = alloc_msg(arena, MDG_WM_CONN_CLOSE, worker, conn, sizeof(mdg_wm), out,
                   &msg);
    if (st != MDG_WM_OK)
        return st;
    msg->u.conn_close.reason = (uint32_t)reason;
    return finish_msg(msg, out);
}

mdg_wm_status mdg_wm_bind_req_create_id(rq_arena *arena, uint32_t worker,
                                        mdg_conn_id conn, const char *authcid,
                                        const char *resource,
                                        uint32_t request_id, mdg_wm **out)
{
    mdg_wm *msg = NULL;
    mdg_wm_status st;
    size_t alen, rlen = 0, total;
    unsigned char *base;

    if (!out)
        return MDG_WM_ERR_INVALID;
    *out = NULL;
    if (!arena || !authcid || authcid[0] == '\0' || conn == MDG_WM_CONN_NONE)
        return MDG_WM_ERR_INVALID;
    alen = strlen(authcid);
    if (alen > MDG_WM_MAX_STRING)
        return MDG_WM_ERR_INVALID;
    if (resource && resource[0] != '\0') {
        rlen = strlen(resource);
        if (rlen > MDG_WM_MAX_STRING)
            return MDG_WM_ERR_INVALID;
    }
    if (alen > SIZE_MAX - sizeof(mdg_wm) - 2 ||
        rlen > SIZE_MAX - sizeof(mdg_wm) - 2 - (alen + 1))
        return MDG_WM_ERR_INVALID;
    total = sizeof(mdg_wm) + alen + 1 + (rlen ? rlen + 1 : 0);
    st = alloc_msg(arena, MDG_WM_BIND_REQ, worker, conn, total, out, &msg);
    if (st != MDG_WM_OK)
        return st;
    base = (unsigned char *)msg;
    msg->u.bind_req.authcid_off = (uint32_t)sizeof(mdg_wm);
    msg->u.bind_req.authcid_len = (uint32_t)alen;
    msg->u.bind_req.request_id = request_id;
    memcpy(base + msg->u.bind_req.authcid_off, authcid, alen + 1);
    if (rlen) {
        msg->u.bind_req.resource_off =
            (uint32_t)(sizeof(mdg_wm) + alen + 1);
        msg->u.bind_req.resource_len = (uint32_t)rlen;
        memcpy(base + msg->u.bind_req.resource_off, resource, rlen + 1);
    }
    return finish_msg(msg, out);
}

mdg_wm_status mdg_wm_bind_req_create(rq_arena *arena, uint32_t worker,
                                     mdg_conn_id conn, const char *authcid,
                                     const char *resource, mdg_wm **out)
{
    return mdg_wm_bind_req_create_id(arena, worker, conn, authcid, resource, 0,
                                     out);
}

mdg_wm_status mdg_wm_bind_resp_create_id(rq_arena *arena, uint32_t worker,
                                         mdg_conn_id conn,
                                         mdg_wm_bind_status status,
                                         const char *jid,
                                         uint32_t request_id, mdg_wm **out)
{
    mdg_wm *msg = NULL;
    mdg_wm_status st;
    size_t jlen = 0, total;

    if (!out)
        return MDG_WM_ERR_INVALID;
    *out = NULL;
    if (!arena || conn == MDG_WM_CONN_NONE ||
        (uint32_t)status >= (uint32_t)MDG_WM_BIND_STATUS_COUNT)
        return MDG_WM_ERR_INVALID;
    if (status == MDG_WM_BIND_OK) {
        if (!jid || jid[0] == '\0')
            return MDG_WM_ERR_INVALID;
        jlen = strlen(jid);
        if (jlen > MDG_WM_MAX_STRING ||
            jlen > SIZE_MAX - sizeof(mdg_wm) - 1)
            return MDG_WM_ERR_INVALID;
        total = sizeof(mdg_wm) + jlen + 1;
    } else {
        if (jid && jid[0] != '\0')
            return MDG_WM_ERR_INVALID;
        total = sizeof(mdg_wm);
    }
    st = alloc_msg(arena, MDG_WM_BIND_RESP, worker, conn, total, out, &msg);
    if (st != MDG_WM_OK)
        return st;
    msg->u.bind_resp.status = (uint32_t)status;
    msg->u.bind_resp.request_id = request_id;
    if (jlen) {
        msg->u.bind_resp.jid_off = (uint32_t)sizeof(mdg_wm);
        msg->u.bind_resp.jid_len = (uint32_t)jlen;
        memcpy((unsigned char *)msg + msg->u.bind_resp.jid_off, jid, jlen + 1);
    }
    return finish_msg(msg, out);
}

mdg_wm_status mdg_wm_bind_resp_create(rq_arena *arena, uint32_t worker,
                                      mdg_conn_id conn,
                                      mdg_wm_bind_status status,
                                      const char *jid, mdg_wm **out)
{
    return mdg_wm_bind_resp_create_id(arena, worker, conn, status, jid, 0,
                                      out);
}

mdg_wm_status mdg_wm_delivery_create(rq_arena *arena, uint32_t worker,
                                     struct rq_shared *shared,
                                     uint32_t items_off, uint32_t items_count,
                                     mdg_wm **out)
{
    mdg_wm *msg = NULL;
    mdg_wm_status st;

    if (!out)
        return MDG_WM_ERR_INVALID;
    *out = NULL;
    if (!arena || !shared)
        return MDG_WM_ERR_INVALID;
    st = alloc_msg(arena, MDG_WM_DELIVERY, worker, MDG_WM_CONN_NONE,
                   sizeof(mdg_wm), out, &msg);
    if (st != MDG_WM_OK)
        return st;
    msg->u.delivery.shared = shared;
    msg->u.delivery.items_off = items_off;
    msg->u.delivery.items_count = items_count;
    st = mdg_wm_validate(msg, msg->hdr.size);
    if (st != MDG_WM_OK)
        return st;
    rq_shared_retain(shared);
    *out = msg;
    return MDG_WM_OK;
}

mdg_wm_status mdg_wm_drain_start_create(rq_arena *arena, uint32_t worker,
                                        mdg_conn_id conn, mdg_wm **out)
{
    mdg_wm *msg = NULL;
    mdg_wm_status st;

    if (!out)
        return MDG_WM_ERR_INVALID;
    *out = NULL;
    if (!arena || conn == MDG_WM_CONN_NONE)
        return MDG_WM_ERR_INVALID;
    st = alloc_msg(arena, MDG_WM_DRAIN_START, worker, conn, sizeof(mdg_wm),
                   out, &msg);
    if (st != MDG_WM_OK)
        return st;
    return finish_msg(msg, out);
}

mdg_wm_status mdg_wm_stop_create(rq_arena *arena, uint32_t worker,
                                 mdg_wm_stop_reason reason, mdg_wm **out)
{
    mdg_wm *msg = NULL;
    mdg_wm_status st;

    if (!out)
        return MDG_WM_ERR_INVALID;
    *out = NULL;
    if (!arena || (uint32_t)reason >= (uint32_t)MDG_WM_STOP_REASON_COUNT)
        return MDG_WM_ERR_INVALID;
    st = alloc_msg(arena, MDG_WM_STOP, worker, MDG_WM_CONN_NONE,
                   sizeof(mdg_wm), out, &msg);
    if (st != MDG_WM_OK)
        return st;
    msg->u.stop.reason = (uint32_t)reason;
    return finish_msg(msg, out);
}

intptr_t mdg_wm_conn_open_sock(const mdg_wm *msg)
{
    if (!msg || msg->hdr.kind != MDG_WM_CONN_OPEN)
        return MDG_WM_SOCK_NONE;
    return msg->u.conn_open.sock;
}

intptr_t mdg_wm_conn_open_take_sock(mdg_wm *msg)
{
    intptr_t sock;

    if (!msg || msg->hdr.kind != MDG_WM_CONN_OPEN)
        return MDG_WM_SOCK_NONE;
    sock = msg->u.conn_open.sock;
    if (sock == MDG_WM_SOCK_NONE)
        return MDG_WM_SOCK_NONE;
    msg->u.conn_open.sock = MDG_WM_SOCK_NONE;
    return sock;
}

const sg_node *mdg_wm_stanza_root(const mdg_wm *msg)
{
    if (!msg || msg->hdr.kind != MDG_WM_STANZA)
        return NULL;
    return msg->u.stanza.root;
}

const struct sp_node *mdg_wm_stanza_sp_root(const mdg_wm *msg)
{
    if (!msg || msg->hdr.kind != MDG_WM_STANZA)
        return NULL;
    return msg->u.stanza.sp_root;
}

mdg_wm_close_reason mdg_wm_conn_close_reason(const mdg_wm *msg)
{
    if (!msg || msg->hdr.kind != MDG_WM_CONN_CLOSE ||
        msg->u.conn_close.reason >= (uint32_t)MDG_WM_CLOSE_REASON_COUNT)
        return MDG_WM_CLOSE_REASON_COUNT;
    return (mdg_wm_close_reason)msg->u.conn_close.reason;
}

const char *mdg_wm_bind_req_authcid(const mdg_wm *msg)
{
    if (!msg || msg->hdr.kind != MDG_WM_BIND_REQ)
        return NULL;
    return string_ptr(msg, msg->u.bind_req.authcid_off,
                      msg->u.bind_req.authcid_len, 1);
}

const char *mdg_wm_bind_req_resource(const mdg_wm *msg)
{
    if (!msg || msg->hdr.kind != MDG_WM_BIND_REQ)
        return NULL;
    return string_ptr(msg, msg->u.bind_req.resource_off,
                      msg->u.bind_req.resource_len, 0);
}

uint32_t mdg_wm_bind_req_request_id(const mdg_wm *msg)
{
    if (!msg || msg->hdr.kind != MDG_WM_BIND_REQ)
        return 0;
    return msg->u.bind_req.request_id;
}

mdg_wm_bind_status mdg_wm_bind_resp_status(const mdg_wm *msg)
{
    if (!msg || msg->hdr.kind != MDG_WM_BIND_RESP ||
        msg->u.bind_resp.status >= (uint32_t)MDG_WM_BIND_STATUS_COUNT)
        return MDG_WM_BIND_STATUS_COUNT;
    return (mdg_wm_bind_status)msg->u.bind_resp.status;
}

const char *mdg_wm_bind_resp_jid(const mdg_wm *msg)
{
    if (!msg || msg->hdr.kind != MDG_WM_BIND_RESP ||
        msg->u.bind_resp.status != MDG_WM_BIND_OK)
        return NULL;
    return string_ptr(msg, msg->u.bind_resp.jid_off,
                      msg->u.bind_resp.jid_len, 1);
}

uint32_t mdg_wm_bind_resp_request_id(const mdg_wm *msg)
{
    if (!msg || msg->hdr.kind != MDG_WM_BIND_RESP)
        return 0;
    return msg->u.bind_resp.request_id;
}

const mdg_wm_delivery_item *mdg_wm_delivery_items(const mdg_wm *msg,
                                                  uint32_t *count_out)
{
    const mdg_wm_delivery_item *items = NULL;

    if (!delivery_view(msg, &items, count_out))
        return NULL;
    return items;
}

mdg_wm_stop_reason mdg_wm_stop_reason_get(const mdg_wm *msg)
{
    if (!msg || msg->hdr.kind != MDG_WM_STOP ||
        msg->u.stop.reason >= (uint32_t)MDG_WM_STOP_REASON_COUNT)
        return MDG_WM_STOP_REASON_COUNT;
    return (mdg_wm_stop_reason)msg->u.stop.reason;
}

void mdg_wm_release(mdg_wm *msg)
{
    if (!msg || msg->hdr.kind != MDG_WM_DELIVERY)
        return;
    if (msg->u.delivery.shared) {
        rq_shared_release(msg->u.delivery.shared);
        msg->u.delivery.shared = NULL;
    }
}
