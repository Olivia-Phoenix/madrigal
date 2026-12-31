#include "mdg_async.h"

#include "mdg_log.h"
#include "mdg_roster.h"
#include "mdg_settings.h"
#include "mdg_stanza.h"
#include "mdg_thread.h"
#include "mdg_worker_msg.h"
#include "regionq.h"
#include "xmpp_io.h"
#include "xmpp_persistence_async.h"
#include "xmpp_platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MDG_ASYNC_COMPONENT "mdg_async"
#define MDG_ASYNC_ROSTER_COMPONENT "mdg_roster"

#define MDG_ASYNC_REQ_ROSTER_GET 1u
#define MDG_ASYNC_RESP_ROSTER_GET 1u

typedef struct {
    uint32_t kind;
    uint32_t reserved;
    char owner[MDG_JID_MAX];
} mdg_async_roster_req;

typedef struct {
    uint32_t jid_len;
    uint32_t name_len;
    uint32_t group_count;
    uint32_t subscription;
    uint32_t ask;
    uint32_t reserved;
} mdg_async_roster_rec;

typedef struct mdg_async_pending {
    uint64_t token;
    mdg_conn_id conn;
    uint64_t session_serial;
    char bare[MDG_JID_MAX];
    char full[MDG_JID_MAX];
    sp_node *root;
    uint64_t deadline_ms;
    struct mdg_async_pending *next;
} mdg_async_pending;

typedef struct mdg_async_defer_node {
    sp_node *root;
    uint64_t bytes;
    struct mdg_async_defer_node *next;
} mdg_async_defer_node;

typedef struct mdg_async_defer_q {
    mdg_conn_id conn;
    mdg_async_defer_node *head;
    mdg_async_defer_node *tail;
    size_t count;
    uint64_t bytes;
    struct mdg_async_defer_q *next;
} mdg_async_defer_q;

struct mdg_async {
    xp_io *loop;
    xmp_async_service *svc;
    xmp_async_consumer *consumer;
    mdg_async_callbacks cb;
    unsigned timeout_ms;
    uint64_t next_token;
    mdg_async_pending *pending_head;
    mdg_async_defer_q *defer_head;
};

/* ---- small helpers ----------------------------------------------------- */

static void set_err(xmp_error *err, xmp_status code)
{
    if (err) {
        xmp_error_clear(err);
        err->code = code;
    }
}

static size_t round_up8(size_t n, int *ok)
{
    if (n > SIZE_MAX - 7u) {
        *ok = 0;
        return 0;
    }
    return (n + 7u) & ~(size_t)7u;
}

static int add_size(size_t *total, size_t add)
{
    if (*total > SIZE_MAX - add)
        return -1;
    *total += add;
    return 0;
}

static const char *error_id_of(const sp_node *root)
{
    const char *id = mdg_sp_attr(root, "id");

    return (id && id[0] != '\0') ? id : NULL;
}

/* ---- roster-get payload codec ----------------------------------------- */

size_t mdg_async_roster_payload_size(const xmp_roster_items *items,
                                     int *over_budget)
{
    size_t total = sizeof(mdg_async_roster_resp_hdr);
    size_t i;
    size_t j;
    int ok = 1;

    if (over_budget)
        *over_budget = 0;
    if (!items)
        return 0;
    if (items->count > (size_t)UINT32_MAX)
        return 0;
    if (items->count > 0 && !items->items)
        return 0;
    for (i = 0; i < items->count; i++) {
        const xmp_roster_item *item = &items->items[i];
        size_t len;
        size_t padded;
        int has_name;

        if (!item->jid)
            return 0;
        len = strlen(item->jid);
        if (len > (size_t)UINT32_MAX)
            return 0;
        if (add_size(&total, sizeof(mdg_async_roster_rec)) != 0)
            return 0;
        padded = round_up8(len + 1u, &ok);
        if (!ok || add_size(&total, padded) != 0)
            return 0;
        has_name = item->name && item->name[0] != '\0';
        if (has_name) {
            len = strlen(item->name);
            if (len > (size_t)UINT32_MAX)
                return 0;
            padded = round_up8(len + 1u, &ok);
            if (!ok || add_size(&total, padded) != 0)
                return 0;
        }
        if (item->group_count > (size_t)UINT32_MAX)
            return 0;
        if (item->group_count > 0 && !item->groups)
            return 0;
        for (j = 0; j < item->group_count; j++) {
            if (!item->groups[j])
                return 0;
            len = strlen(item->groups[j]);
            if (len > (size_t)UINT32_MAX)
                return 0;
            padded = round_up8(len + 1u, &ok);
            if (!ok || add_size(&total, padded) != 0)
                return 0;
        }
    }
    return total;
}

static size_t pack_string(unsigned char *buf, size_t off, const char *s,
                          size_t len)
{
    size_t bytes = len + 1u;
    size_t padded = (bytes + 7u) & ~(size_t)7u;

    memcpy(buf + off, s, bytes);
    if (padded > bytes)
        memset(buf + off + bytes, 0, padded - bytes);
    return off + padded;
}

int mdg_async_roster_pack(void *buf, size_t cap, const xmp_roster_items *items,
                          size_t *out_len)
{
    size_t need;
    size_t off;
    size_t i;
    size_t j;
    unsigned char *p = (unsigned char *)buf;
    mdg_async_roster_resp_hdr hdr;
    int over = 0;

    if (out_len)
        *out_len = 0;
    if (!buf || !out_len)
        return -1;
    need = mdg_async_roster_payload_size(items, &over);
    if (need == 0 || over || cap < need)
        return -1;
    memset(&hdr, 0, sizeof hdr);
    hdr.kind = MDG_ASYNC_RESP_ROSTER_GET;
    hdr.item_count = (uint32_t)items->count;
    hdr.flags = 0;
    memcpy(p, &hdr, sizeof hdr);
    off = sizeof hdr;
    for (i = 0; i < items->count; i++) {
        const xmp_roster_item *item = &items->items[i];
        mdg_async_roster_rec rec;
        size_t len;

        memset(&rec, 0, sizeof rec);
        len = strlen(item->jid);
        rec.jid_len = (uint32_t)len;
        rec.name_len = (item->name && item->name[0] != '\0')
                           ? (uint32_t)strlen(item->name)
                           : 0u;
        rec.group_count = (uint32_t)item->group_count;
        rec.subscription = (uint32_t)item->subscription;
        rec.ask = item->ask_subscribe ? 1u : 0u;
        rec.reserved = 0;
        memcpy(p + off, &rec, sizeof rec);
        off += sizeof rec;
        off = pack_string(p, off, item->jid, len);
        if (rec.name_len > 0)
            off = pack_string(p, off, item->name, rec.name_len);
        for (j = 0; j < item->group_count; j++) {
            len = strlen(item->groups[j]);
            off = pack_string(p, off, item->groups[j], len);
        }
    }
    *out_len = off;
    return 0;
}

static int unpack_string(const unsigned char *p, size_t len, size_t *off,
                         uint32_t slen, const char **out)
{
    size_t remaining;
    size_t bytes = (size_t)slen + 1u;
    size_t padded;
    int ok = 1;

    if (*off > len)
        return -1;
    remaining = len - *off;
    if ((size_t)slen >= remaining)
        return -1;
    padded = round_up8(bytes, &ok);
    if (!ok || padded > remaining)
        return -1;
    if (p[*off + slen] != '\0')
        return -1;
    if (out)
        *out = (const char *)(p + *off);
    *off += padded;
    return 0;
}

static int unpack_cstr(const unsigned char *p, size_t len, size_t *off,
                       const char **out)
{
    size_t remaining;
    size_t slen;
    size_t padded;
    int ok = 1;

    if (*off > len)
        return -1;
    remaining = len - *off;
    const unsigned char *nul = memchr(p + *off, '\0', remaining);

    if (!nul)
        return -1;
    slen = (size_t)(nul - (p + *off));
    padded = round_up8(slen + 1u, &ok);
    if (!ok || padded > remaining)
        return -1;
    if (out)
        *out = (const char *)(p + *off);
    *off += padded;
    return 0;
}

static int unpack_record(const unsigned char *p, size_t len, size_t *off,
                         mdg_async_roster_rec *rec)
{
    if (*off > len || len - *off < sizeof(*rec))
        return -1;
    memcpy(rec, p + *off, sizeof(*rec));
    *off += sizeof(*rec);
    return 0;
}

int mdg_async_roster_unpack(const void *payload, size_t len,
                            mdg_async_roster_decoded *out)
{
    const unsigned char *p = (const unsigned char *)payload;
    mdg_async_roster_resp_hdr hdr;
    size_t off;
    size_t i;
    size_t j;
    size_t total_groups = 0;
    xmp_roster_item *items_arr = NULL;
    char **group_pool = NULL;
    size_t pool_idx = 0;

    if (!out)
        return -1;
    memset(out, 0, sizeof *out);
    if (!payload || len < sizeof hdr)
        return -1;
    memcpy(&hdr, p, sizeof hdr);
    if (hdr.kind != MDG_ASYNC_RESP_ROSTER_GET || hdr.reserved != 0 ||
        (hdr.flags & ~MDG_ASYNC_ROSTER_FLAG_OVER_BUDGET) != 0)
        return -1;
    if ((hdr.flags & MDG_ASYNC_ROSTER_FLAG_OVER_BUDGET) != 0) {
        if (hdr.item_count != 0)
            return -1;
        out->over_budget = 1;
        return 0;
    }
    if (hdr.item_count > (len - sizeof hdr) / sizeof(mdg_async_roster_rec))
        return -1;

    /* Pass 1: validate structure, lengths and total group count. */
    off = sizeof hdr;
    for (i = 0; i < hdr.item_count; i++) {
        mdg_async_roster_rec rec;
        const char *s = NULL;

        if (unpack_record(p, len, &off, &rec) != 0)
            return -1;
        if (rec.reserved != 0 ||
            rec.subscription > (uint32_t)XMP_ROSTER_BOTH || rec.ask > 1u)
            return -1;
        if (unpack_string(p, len, &off, rec.jid_len, &s) != 0)
            return -1;
        if (rec.name_len > 0 &&
            unpack_string(p, len, &off, rec.name_len, &s) != 0)
            return -1;
        for (j = 0; j < (size_t)rec.group_count; j++) {
            if (unpack_cstr(p, len, &off, &s) != 0)
                return -1;
            if (total_groups == SIZE_MAX)
                return -1;
            total_groups++;
        }
    }

    /* Pass 2: decode into caller-view arrays pointing into the payload. */
    if (hdr.item_count > 0) {
        items_arr = (xmp_roster_item *)calloc(hdr.item_count,
                                              sizeof *items_arr);
        if (!items_arr)
            return -1;
    }
    if (total_groups > 0) {
        group_pool = (char **)calloc(total_groups, sizeof *group_pool);
        if (!group_pool) {
            free(items_arr);
            return -1;
        }
    }
    off = sizeof hdr;
    for (i = 0; i < hdr.item_count; i++) {
        mdg_async_roster_rec rec;
        const char *s = NULL;
        size_t g;

        /* Already validated in pass 1; still bounds-checked by helpers. */
        if (unpack_record(p, len, &off, &rec) != 0 ||
            unpack_string(p, len, &off, rec.jid_len, &s) != 0) {
            goto fail;
        }
        items_arr[i].jid = (char *)s;
        items_arr[i].name = NULL;
        if (rec.name_len > 0) {
            if (unpack_string(p, len, &off, rec.name_len, &s) != 0)
                goto fail;
            items_arr[i].name = (char *)s;
        }
        items_arr[i].group_count = (size_t)rec.group_count;
        items_arr[i].groups =
            rec.group_count > 0 ? &group_pool[pool_idx] : NULL;
        for (g = 0; g < (size_t)rec.group_count; g++) {
            if (unpack_cstr(p, len, &off, &s) != 0)
                goto fail;
            group_pool[pool_idx++] = (char *)s;
        }
        items_arr[i].subscription = (xmp_roster_subscription)rec.subscription;
        items_arr[i].ask_subscribe = rec.ask != 0;
    }
    out->items.items = items_arr;
    out->items.count = (size_t)hdr.item_count;
    out->group_pool = group_pool;
    out->over_budget = 0;
    return 0;

fail:
    free(items_arr);
    free(group_pool);
    return -1;
}

void mdg_async_roster_decoded_free(mdg_async_roster_decoded *dec)
{
    if (!dec)
        return;
    free(dec->items.items);
    free(dec->group_pool);
    memset(dec, 0, sizeof *dec);
}

/* ---- test-only gate hook (MDG_TEST_HOOKS) ------------------------------ */

#ifdef MDG_TEST_HOOKS
static int mdg_async_test_gate(void)
{
    const char *gate = getenv("MDG_TEST_ASYNC_GATE");
    char path[1024];
    FILE *f;
    uint64_t start;

    if (!gate || !gate[0])
        return 0;
    if (snprintf(path, sizeof path, "%s.reached", gate) >=
        (int)sizeof path)
        return 0;
    f = fopen(path, "wb");
    if (f)
        (void)fclose(f);
    start = xp_wall_ms();
    for (;;) {
        if (snprintf(path, sizeof path, "%s.release", gate) >=
            (int)sizeof path)
            break;
        f = fopen(path, "rb");
        if (f) {
            (void)fclose(f);
            break;
        }
        if (xp_wall_ms() - start > 5000u)
            break;
        mdg_thread_sleep_ms(1);
    }
    if (snprintf(path, sizeof path, "%s.fail", gate) >= (int)sizeof path)
        return 0;
    f = fopen(path, "rb");
    if (f) {
        (void)fclose(f);
        return 1;
    }
    return 0;
}
#else
#define mdg_async_test_gate() 0
#endif

/* ---- reader-thread execution callback ---------------------------------- */

static xmp_status mdg_async_exec(void *ctx, const xmp_async_request_view *req,
                                 xmp_txn *tx, xmp_async_response *resp,
                                 xmp_error *err)
{
    mdg_async_roster_req rq;
    xmp_roster_items items;
    xmp_status st;
    int over = 0;
    size_t need;

    (void)ctx;
    if (!req || !tx || !resp || req->op != XMP_ASYNC_OP_READ ||
        !req->payload || req->payload_len != sizeof(rq)) {
        set_err(err, XMP_INVALID_ARGUMENT);
        return XMP_INVALID_ARGUMENT;
    }
    memcpy(&rq, req->payload, sizeof rq);
    if (rq.kind != MDG_ASYNC_REQ_ROSTER_GET || rq.reserved != 0 ||
        rq.owner[0] == '\0' ||
        memchr(rq.owner, '\0', sizeof rq.owner) == NULL) {
        set_err(err, XMP_INVALID_ARGUMENT);
        return XMP_INVALID_ARGUMENT;
    }
    if (mdg_async_test_gate() != 0) {
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
    memset(&items, 0, sizeof items);
    st = xmp_roster_list(tx, rq.owner, &items, err);
    if (st != XMP_OK) {
        xmp_roster_items_free(&items);
        return st;
    }
    need = mdg_async_roster_payload_size(&items, &over);
    if (over || need == 0 || need > req->response_cap) {
        mdg_async_roster_resp_hdr hdr;
        void *buf;

        xmp_roster_items_free(&items);
        memset(&hdr, 0, sizeof hdr);
        hdr.kind = MDG_ASYNC_RESP_ROSTER_GET;
        hdr.flags = MDG_ASYNC_ROSTER_FLAG_OVER_BUDGET;
        buf = xmp_async_response_alloc_payload(resp, sizeof hdr);
        if (!buf) {
            set_err(err, XMP_NO_MEMORY);
            return XMP_NO_MEMORY;
        }
        memcpy(buf, &hdr, sizeof hdr);
        return XMP_OK;
    }
    {
        void *buf = xmp_async_response_alloc_payload(resp, need);
        size_t out_len = 0;
        int pack_rc;
        xmp_status status;

        if (!buf) {
            xmp_roster_items_free(&items);
            set_err(err, XMP_NO_MEMORY);
            return XMP_NO_MEMORY;
        }
        pack_rc = mdg_async_roster_pack(buf, need, &items, &out_len);
        xmp_roster_items_free(&items);
        if (pack_rc != 0 || out_len != need) {
            set_err(err, XMP_UNAVAILABLE);
            return XMP_UNAVAILABLE;
        }
        status = XMP_OK;
        return status;
    }
}

static void mdg_async_wake(void *ctx)
{
    if (ctx)
        xp_io_wake((xp_io *)ctx);
}

/* ---- pending table / continuations ------------------------------------- */

static void free_pending(mdg_async_pending *p)
{
    if (!p)
        return;
    mdg_sp_free(p->root);
    free(p);
}

static int pending_for_conn(const mdg_async *a, mdg_conn_id conn)
{
    const mdg_async_pending *p;

    if (!a)
        return 0;
    for (p = a->pending_head; p; p = p->next) {
        if (p->conn == conn)
            return 1;
    }
    return 0;
}

static unsigned pending_timeout_clamp(unsigned timeout_ms)
{
    if (timeout_ms == 0)
        return 1;
    return timeout_ms;
}

static void emit_roster_error(mdg_async *a, const mdg_async_pending *p,
                              const char *reason)
{
    rq_arena *arena;
    mdg_out out;
    sg_node *stanza = NULL;
    const char *id;

    arena = rq_arena_new(MDG_ROSTER_ARENA_CAP);
    if (!arena) {
        mdg_log(MDG_LOG_ERROR, MDG_ASYNC_ROSTER_COMPONENT,
                "async roster error build failed for %s", p->bare);
        return;
    }
    memset(&out, 0, sizeof out);
    if (mdg_out_init_arena(&out, arena) != 0) {
        rq_arena_destroy(arena);
        mdg_log(MDG_LOG_ERROR, MDG_ASYNC_ROSTER_COMPONENT,
                "async roster error build failed for %s", p->bare);
        return;
    }
    id = error_id_of(p->root);
    mdg_log(MDG_LOG_INFO, MDG_ASYNC_ROSTER_COMPONENT,
            "sending error to sender: internal-server-error (%s)", reason);
    if (mdg_sg_iq_error_a(id, p->bare, p->full, "wait",
                          "internal-server-error", p->root, arena,
                          &stanza) != MDG_SG_OK ||
        !stanza) {
        mdg_out_free(&out);
        mdg_log(MDG_LOG_ERROR, MDG_ASYNC_ROSTER_COMPONENT,
                "async roster error build failed for %s", p->bare);
        return;
    }
    if (mdg_out_add(&out, (mdg_conn_token)(uintptr_t)p->conn, stanza) != 0) {
        mdg_out_free(&out);
        mdg_log(MDG_LOG_ERROR, MDG_ASYNC_ROSTER_COMPONENT,
                "async roster error build failed for %s", p->bare);
        return;
    }
    if (a->cb.deliver_out)
        a->cb.deliver_out(a->cb.ctx, &out);
    mdg_out_free(&out);
}

static void emit_roster_success(mdg_async *a, const mdg_async_pending *p,
                                const xmp_roster_items *items)
{
    rq_arena *arena;
    mdg_out out;
    sg_node *result;
    const char *id;
    int fits;

    arena = rq_arena_new(MDG_ROSTER_ARENA_CAP);
    if (!arena) {
        mdg_log(MDG_LOG_ERROR, MDG_ASYNC_ROSTER_COMPONENT,
                "cannot build async roster result for %s", p->bare);
        return;
    }
    memset(&out, 0, sizeof out);
    if (mdg_out_init_arena(&out, arena) != 0) {
        rq_arena_destroy(arena);
        mdg_log(MDG_LOG_ERROR, MDG_ASYNC_ROSTER_COMPONENT,
                "cannot build async roster result for %s", p->bare);
        return;
    }
    id = error_id_of(p->root);
    result = mdg_roster_build_result_a(arena, id, p->bare, p->full, items);
    if (!result) {
        mdg_out_free(&out);
        mdg_log(MDG_LOG_ERROR, MDG_ASYNC_ROSTER_COMPONENT,
                "cannot build async roster result for %s", p->bare);
        return;
    }
    fits = (result->child_count >= 1 && result->children)
               ? mdg_sg_measure((const sg_node *)&result->children[0],
                                MDG_ROSTER_QUERY_XML_MAX)
               : -1;
    if (fits != 1) {
        if (fits == 0) {
            mdg_log(MDG_LOG_ERROR, MDG_ASYNC_ROSTER_COMPONENT,
                    "roster query exceeds serialized budget for %s",
                    p->bare);
        } else {
            mdg_log(MDG_LOG_ERROR, MDG_ASYNC_ROSTER_COMPONENT,
                    "roster query serialization failed for %s", p->bare);
        }
        mdg_out_free(&out);
        emit_roster_error(a, p, "roster query over budget");
        return;
    }
    if (mdg_out_add(&out, (mdg_conn_token)(uintptr_t)p->conn, result) != 0) {
        mdg_out_free(&out);
        mdg_log(MDG_LOG_ERROR, MDG_ASYNC_ROSTER_COMPONENT,
                "cannot build async roster result for %s", p->bare);
        return;
    }
    if (a->cb.deliver_out)
        a->cb.deliver_out(a->cb.ctx, &out);
    mdg_out_free(&out);
    mdg_log(MDG_LOG_DEBUG, MDG_ASYNC_ROSTER_COMPONENT,
            "serving roster get for %s", p->full);
}

/* ---- deferred stanza queues -------------------------------------------- */

static mdg_async_defer_q *defer_find(mdg_async *a, mdg_conn_id conn)
{
    mdg_async_defer_q *q;

    for (q = a->defer_head; q; q = q->next) {
        if (q->conn == conn)
            return q;
    }
    return NULL;
}

static void defer_free_queue(mdg_async_defer_q *q)
{
    mdg_async_defer_node *n = q->head;

    while (n) {
        mdg_async_defer_node *next = n->next;

        mdg_sp_free(n->root);
        free(n);
        n = next;
    }
    free(q);
}

static void defer_unlink(mdg_async *a, mdg_async_defer_q *q)
{
    mdg_async_defer_q **pp = &a->defer_head;

    while (*pp && *pp != q)
        pp = &(*pp)->next;
    if (*pp == q)
        *pp = q->next;
    defer_free_queue(q);
}

static void defer_drop_conn(mdg_async *a, mdg_conn_id conn)
{
    mdg_async_defer_q *q = defer_find(a, conn);

    if (q)
        defer_unlink(a, q);
}

static void replay_deferred(mdg_async *a, mdg_conn_id conn)
{
    for (;;) {
        mdg_async_defer_q *q;
        mdg_async_defer_node *n;
        sp_node *root;
        int rc;

        if (pending_for_conn(a, conn))
            break;
        q = defer_find(a, conn);
        if (!q)
            break;
        n = q->head;
        if (!n) {
            defer_unlink(a, q);
            break;
        }
        q->head = n->next;
        if (!q->head)
            q->tail = NULL;
        if (q->count > 0)
            q->count--;
        if (q->bytes >= n->bytes)
            q->bytes -= n->bytes;
        else
            q->bytes = 0;
        root = n->root;
        free(n);
        rc = a->cb.replay_stanza
                 ? a->cb.replay_stanza(a->cb.ctx, conn, root)
                 : 0;
        mdg_sp_free(root);
        if (rc < 0) {
            mdg_log(MDG_LOG_ERROR, MDG_ASYNC_COMPONENT,
                    "deferred stanza replay failed for conn %llu",
                    (unsigned long long)conn);
            defer_drop_conn(a, conn);
            break;
        }
        if (rc > 0)
            break;
    }
}

int mdg_async_defer_stanza(mdg_async *a, mdg_conn_id conn,
                           const sp_node *root)
{
    mdg_async_defer_q *q;
    mdg_async_defer_node *n;
    sp_node *clone = NULL;
    size_t bytes = 0;

    if (!a || conn == MDG_WM_CONN_NONE || !root)
        return -1;
    if (mdg_wm_stanza_arena_bytes(root, &bytes) != MDG_WM_OK)
        return -1;
    q = defer_find(a, conn);
    if (q) {
        if (q->count >= MDG_ASYNC_DEFER_MAX_STANZAS ||
            bytes > MDG_ASYNC_DEFER_MAX_BYTES ||
            q->bytes > MDG_ASYNC_DEFER_MAX_BYTES - bytes)
            return -1;
    } else if (bytes > MDG_ASYNC_DEFER_MAX_BYTES) {
        return -1;
    }
    if (mdg_sp_clone(root, &clone) != MDG_SG_OK || !clone)
        return -1;
    n = (mdg_async_defer_node *)calloc(1, sizeof *n);
    if (!n) {
        mdg_sp_free(clone);
        return -1;
    }
    n->root = clone;
    n->bytes = (uint64_t)bytes;
    if (!q) {
        q = (mdg_async_defer_q *)calloc(1, sizeof *q);
        if (!q) {
            mdg_sp_free(clone);
            free(n);
            return -1;
        }
        q->conn = conn;
        q->next = a->defer_head;
        a->defer_head = q;
    }
    if (q->tail)
        q->tail->next = n;
    else
        q->head = n;
    q->tail = n;
    q->count++;
    q->bytes += (uint64_t)bytes;
    return 0;
}

/* ---- completion processing -------------------------------------------- */

static void process_completion_fields(mdg_async *a, uint64_t token,
                                      xmp_status status, const xmp_error *err,
                                      const void *payload, size_t len)
{
    mdg_async_pending **pp = &a->pending_head;
    mdg_async_pending *p;
    mdg_conn_id conn;
    int current;

    (void)err;
    while (*pp && (*pp)->token != token)
        pp = &(*pp)->next;
    if (!*pp) {
        mdg_log(MDG_LOG_DEBUG, MDG_ASYNC_COMPONENT,
                "dropping unknown async completion token %llu",
                (unsigned long long)token);
        return;
    }
    p = *pp;
    *pp = p->next;
    conn = p->conn;
    current = a->cb.conn_current
                  ? a->cb.conn_current(a->cb.ctx, p->conn, p->session_serial,
                                       p->full)
                  : 0;
    if (!current) {
        mdg_log(MDG_LOG_DEBUG, MDG_ASYNC_COMPONENT,
                "dropping stale async roster completion for conn %llu",
                (unsigned long long)p->conn);
        free_pending(p);
        defer_drop_conn(a, conn);
        return;
    }
    if (status != XMP_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_ASYNC_ROSTER_COMPONENT,
                "roster store error during roster list (status %d)",
                (int)status);
        emit_roster_error(a, p, "roster list failed");
    } else {
        mdg_async_roster_decoded dec;

        memset(&dec, 0, sizeof dec);
        if (!payload || len == 0 ||
            mdg_async_roster_unpack(payload, len, &dec) != 0) {
            mdg_log(MDG_LOG_ERROR, MDG_ASYNC_COMPONENT,
                    "async roster response decode failed for %s", p->bare);
            emit_roster_error(a, p, "roster response invalid");
        } else if (dec.over_budget) {
            mdg_log(MDG_LOG_ERROR, MDG_ASYNC_ROSTER_COMPONENT,
                    "roster query exceeds serialized budget for %s",
                    p->bare);
            emit_roster_error(a, p, "roster query over budget");
        } else {
            emit_roster_success(a, p, &dec.items);
        }
        mdg_async_roster_decoded_free(&dec);
    }
    free_pending(p);
    replay_deferred(a, conn);
}

static void check_timeouts(mdg_async *a)
{
    uint64_t now;

    if (!a || !a->pending_head)
        return;
    for (;;) {
        mdg_async_pending **pp = &a->pending_head;
        mdg_async_pending *p = NULL;
        mdg_conn_id conn;
        int current;

        now = a->loop ? xp_io_now_ms(a->loop) : 0;
        while (*pp) {
            if ((*pp)->deadline_ms <= now) {
                p = *pp;
                *pp = p->next;
                break;
            }
            pp = &(*pp)->next;
        }
        if (!p)
            break;
        conn = p->conn;
        current = a->cb.conn_current
                      ? a->cb.conn_current(a->cb.ctx, p->conn,
                                           p->session_serial, p->full)
                      : 0;
        if (current) {
            mdg_log(MDG_LOG_ERROR, MDG_ASYNC_ROSTER_COMPONENT,
                    "async roster read timed out for %s", p->bare);
            emit_roster_error(a, p, "roster read timed out");
        } else {
            mdg_log(MDG_LOG_DEBUG, MDG_ASYNC_COMPONENT,
                    "dropping timed-out async roster get for stale conn %llu",
                    (unsigned long long)p->conn);
        }
        free_pending(p);
        if (current)
            replay_deferred(a, conn);
        else
            defer_drop_conn(a, conn);
    }
}

/* ---- public internal API ----------------------------------------------- */

mdg_async *mdg_async_create(xp_io *state_loop, xmp_persistence *store,
                            const mdg_async_callbacks *callbacks)
{
    mdg_async *a;
    xmp_async_config cfg;
    xmp_error err;

    if (!state_loop || !store || !callbacks || !callbacks->conn_current ||
        !callbacks->deliver_out || !callbacks->replay_stanza)
        return NULL;
    a = (mdg_async *)calloc(1, sizeof *a);
    if (!a)
        return NULL;
    a->loop = state_loop;
    a->cb = *callbacks;
    a->timeout_ms = MDG_ASYNC_PENDING_TIMEOUT_MS;
    a->next_token = 1;
#ifdef MDG_TEST_HOOKS
    {
        const char *tv = getenv("MDG_TEST_ASYNC_TIMEOUT_MS");

        if (tv && tv[0]) {
            char *end = NULL;
            unsigned long v = strtoul(tv, &end, 10);

            if (end && *end == '\0' && v >= 1ul && v <= 600000ul)
                a->timeout_ms = (unsigned)v;
        }
    }
#endif
    xmp_async_config_init(&cfg);
    cfg.reader_threads = 1;
    cfg.request_ring_cap = XMP_ASYNC_DEFAULT_RING_CAP;
    cfg.completion_ring_cap = XMP_ASYNC_DEFAULT_RING_CAP;
    cfg.exec = mdg_async_exec;
    cfg.exec_ctx = a;
    xmp_error_clear(&err);
    if (xmp_async_service_new(store, &cfg, &a->svc, &err) != XMP_OK ||
        !a->svc) {
        free(a);
        return NULL;
    }
    if (xmp_async_consumer_new(a->svc, 1, mdg_async_wake, state_loop,
                               &a->consumer, &err) != XMP_OK ||
        !a->consumer) {
        xmp_async_service_destroy(a->svc);
        free(a);
        return NULL;
    }
    return a;
}

void mdg_async_destroy(mdg_async *a)
{
    if (!a)
        return;
    if (a->svc) {
        xmp_async_service_destroy(a->svc);
        a->svc = NULL;
        a->consumer = NULL;
    }
    while (a->pending_head) {
        mdg_async_pending *p = a->pending_head;

        a->pending_head = p->next;
        free_pending(p);
    }
    while (a->defer_head) {
        mdg_async_defer_q *q = a->defer_head;

        a->defer_head = q->next;
        defer_free_queue(q);
    }
    free(a);
}

void mdg_async_poll(mdg_async *a)
{
    xmp_async_completion *c;

    if (!a || !a->consumer)
        return;
    while ((c = xmp_async_consumer_poll(a->consumer)) != NULL) {
        uint64_t token = xmp_async_completion_token(c);
        xmp_status status = xmp_async_completion_status(c);
        const xmp_error *ce = xmp_async_completion_error(c);
        xmp_error err_copy;
        size_t len = 0;
        const void *payload = xmp_async_completion_payload(c, &len);

        if (ce)
            err_copy = *ce;
        else
            xmp_error_clear(&err_copy);
        process_completion_fields(a, token, status, &err_copy, payload, len);
        xmp_async_completion_release(c);
    }
    check_timeouts(a);
}

unsigned mdg_async_next_timeout_ms(const mdg_async *a)
{
    uint64_t now;
    uint64_t best = 0;
    const mdg_async_pending *p;

    if (!a || !a->pending_head)
        return 0;
    now = a->loop ? xp_io_now_ms(a->loop) : 0;
    for (p = a->pending_head; p; p = p->next) {
        uint64_t rem = p->deadline_ms > now ? p->deadline_ms - now : 1u;

        if (best == 0 || rem < best)
            best = rem;
    }
    if (best == 0)
        best = 1;
    if (best > 0x7fffffffu)
        best = 0x7fffffffu;
    return (unsigned)best;
}

int mdg_async_conn_busy(const mdg_async *a, mdg_conn_id conn)
{
    if (!a)
        return 0;
    if (pending_for_conn(a, conn))
        return 1;
    for (const mdg_async_defer_q *q = a->defer_head; q; q = q->next) {
        if (q->conn == conn)
            return q->head != NULL;
    }
    return 0;
}

int mdg_async_submit_roster_get(mdg_async *a, mdg_conn_id conn,
                                uint64_t session_serial,
                                const char *sender_bare,
                                const char *sender_full,
                                const sp_node *root)
{
    mdg_async_pending *p;
    sp_node *clone = NULL;
    mdg_async_roster_req rq;
    xmp_error err;
    uint64_t token;
    size_t bare_len;
    size_t full_len;

    if (!a || !a->consumer || conn == MDG_WM_CONN_NONE || !sender_bare ||
        !sender_full || !root)
        return 0;
    bare_len = strlen(sender_bare);
    full_len = strlen(sender_full);
    if (bare_len == 0 || full_len == 0 || bare_len >= sizeof p->bare ||
        full_len >= sizeof p->full)
        return 0;
    if (pending_for_conn(a, conn))
        return 0;
    if (mdg_sp_clone(root, &clone) != MDG_SG_OK || !clone)
        return 0;
    p = (mdg_async_pending *)calloc(1, sizeof *p);
    if (!p) {
        mdg_sp_free(clone);
        return 0;
    }
    token = a->next_token++;
    if (token == 0) {
        a->next_token = 2;
        token = 1;
    }
    p->token = token;
    p->conn = conn;
    p->session_serial = session_serial;
    memcpy(p->bare, sender_bare, bare_len + 1u);
    memcpy(p->full, sender_full, full_len + 1u);
    p->root = clone;
    p->deadline_ms = xp_io_now_ms(a->loop) +
                     pending_timeout_clamp(a->timeout_ms);

    memset(&rq, 0, sizeof rq);
    rq.kind = MDG_ASYNC_REQ_ROSTER_GET;
    memcpy(rq.owner, sender_bare, bare_len + 1u);
    xmp_error_clear(&err);
    if (xmp_async_submit(a->consumer, XMP_ASYNC_OP_READ, token, &rq,
                         sizeof rq, MDG_ASYNC_ROSTER_RESPONSE_CAP,
                         &err) != XMP_OK) {
        mdg_log(MDG_LOG_DEBUG, MDG_ASYNC_COMPONENT,
                "async roster submit failed (status %d); using sync path",
                (int)err.code);
        mdg_sp_free(clone);
        free(p);
        return 0;
    }
    p->next = a->pending_head;
    a->pending_head = p;
    return 1;
}

void mdg_async_conn_dropped(mdg_async *a, mdg_conn_id conn)
{
    mdg_async_pending **pp;

    if (!a)
        return;
    pp = &a->pending_head;
    while (*pp) {
        mdg_async_pending *p = *pp;

        if (p->conn == conn) {
            *pp = p->next;
            free_pending(p);
        } else {
            pp = &p->next;
        }
    }
    defer_drop_conn(a, conn);
}

size_t mdg_async_pending_count(const mdg_async *a)
{
    size_t n = 0;
    const mdg_async_pending *p;

    if (!a)
        return 0;
    for (p = a->pending_head; p; p = p->next)
        n++;
    return n;
}

size_t mdg_async_deferred_count(const mdg_async *a, mdg_conn_id conn)
{
    const mdg_async_defer_q *q;

    if (!a)
        return 0;
    for (q = a->defer_head; q; q = q->next) {
        if (q->conn == conn)
            return q->count;
    }
    return 0;
}

/* ---- test-only hooks --------------------------------------------------- */

#ifdef MDG_TEST_HOOKS
uint64_t mdg_async_test_add_roster_pending(mdg_async *a, mdg_conn_id conn,
                                           uint64_t session_serial,
                                           const char *sender_bare,
                                           const char *sender_full,
                                           const sp_node *root)
{
    mdg_async_pending *p;
    sp_node *clone = NULL;
    uint64_t token;
    size_t bare_len;
    size_t full_len;

    if (!a || !sender_bare || !sender_full || !root)
        return 0;
    bare_len = strlen(sender_bare);
    full_len = strlen(sender_full);
    if (bare_len >= sizeof p->bare || full_len >= sizeof p->full)
        return 0;
    if (mdg_sp_clone(root, &clone) != MDG_SG_OK || !clone)
        return 0;
    p = (mdg_async_pending *)calloc(1, sizeof *p);
    if (!p) {
        mdg_sp_free(clone);
        return 0;
    }
    token = a->next_token++;
    if (token == 0) {
        a->next_token = 2;
        token = 1;
    }
    p->token = token;
    p->conn = conn;
    p->session_serial = session_serial;
    memcpy(p->bare, sender_bare, bare_len + 1u);
    memcpy(p->full, sender_full, full_len + 1u);
    p->root = clone;
    p->deadline_ms = (a->loop ? xp_io_now_ms(a->loop) : 0) +
                     pending_timeout_clamp(a->timeout_ms);
    p->next = a->pending_head;
    a->pending_head = p;
    return token;
}

void mdg_async_test_complete(mdg_async *a, uint64_t token, xmp_status status,
                             const xmp_error *err, const void *payload,
                             size_t len)
{
    if (!a)
        return;
    process_completion_fields(a, token, status, err, payload, len);
}

void mdg_async_test_expire_pending(mdg_async *a)
{
    mdg_async_pending *p;

    if (!a)
        return;
    for (p = a->pending_head; p; p = p->next)
        p->deadline_ms = 0;
}

void mdg_async_test_set_timeout_ms(mdg_async *a, unsigned timeout_ms)
{
    if (a)
        a->timeout_ms = timeout_ms;
}
#endif
