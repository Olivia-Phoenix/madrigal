#include "mdg_async.h"

#include "mdg_log.h"
#include "mdg_mam_async.h"
#include "mdg_message_async.h"
#include "mdg_muc_async.h"
#include "mdg_presence_async.h"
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

typedef struct mdg_async_req_hdr {
    uint32_t kind;        /* mdg_async_kind */
    uint32_t reserved;    /* must be 0 */
    uint32_t payload_len; /* op payload bytes following this header */
    uint32_t reserved2;   /* must be 0 */
} mdg_async_req_hdr;

typedef struct mdg_async_pending {
    uint64_t token;
    const mdg_async_op_desc *desc;
    mdg_conn_id conn;
    uint64_t session_serial;
    char bare[MDG_JID_MAX];
    char full[MDG_JID_MAX];
    sp_node *root;
    void *op_ctx;
    void (*free_op_ctx)(void *);
    mdg_async_key keys[MDG_ASYNC_MAX_KEYS];
    size_t key_count;
    int expired;
    int detached;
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
    xmp_persistence *store;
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

static unsigned pending_timeout_clamp(unsigned timeout_ms)
{
    if (timeout_ms == 0)
        return 1;
    return timeout_ms;
}

static int pending_is_write(const mdg_async_pending *p)
{
    return p && p->desc && p->desc->service_op == XMP_ASYNC_OP_WRITE;
}

static int desc_valid_basic(const mdg_async_op_desc *desc)
{
    if (!desc)
        return 0;
    if (desc->service_op != XMP_ASYNC_OP_READ &&
        desc->service_op != XMP_ASYNC_OP_WRITE)
        return 0;
    if (desc->response_cap == 0 ||
        desc->response_cap > XMP_ASYNC_MAX_RESPONSE_CAP)
        return 0;
    if (desc->request_cap >
        XMP_ASYNC_MAX_REQUEST_PAYLOAD - sizeof(mdg_async_req_hdr))
        return 0;
    return 1;
}

#ifdef MDG_TEST_HOOKS
static int g_test_fail_next_submit;
static size_t g_test_sync_write_count;

void mdg_async_test_fail_next_submit(int count)
{
    g_test_fail_next_submit = count > 0 ? count : 0;
}

void mdg_async_test_note_sync_write(void)
{
    g_test_sync_write_count++;
}

size_t mdg_async_test_sync_write_count(void)
{
    return g_test_sync_write_count;
}

void mdg_async_test_reset_sync_write_count(void)
{
    g_test_sync_write_count = 0;
}

int mdg_async_test_gate_op(const char *op_name)
{
    const char *gate = getenv("MDG_TEST_ASYNC_GATE");
    const char *sel = getenv("MDG_TEST_ASYNC_GATE_OP");
    char path[1024];
    FILE *f;
    uint64_t start;

    if (!gate || !gate[0])
        return 0;
    if (sel && sel[0] && (!op_name || strcmp(sel, op_name) != 0))
        return 0;
    if (snprintf(path, sizeof path, "%s.reached", gate) >=
        (int)sizeof path)
        return 0;
    f = fopen(path, "wb");
    if (f)
        (void)fclose(f);
    start = xp_io_now_ms(NULL);
    for (;;) {
        uint64_t now;

        if (snprintf(path, sizeof path, "%s.release", gate) >=
            (int)sizeof path)
            break;
        f = fopen(path, "rb");
        if (f) {
            (void)fclose(f);
            break;
        }
        now = xp_io_now_ms(NULL);
        if (now >= start && now - start > 5000u)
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

int mdg_async_test_gate(void)
{
    return mdg_async_test_gate_op("roster_get");
}

struct sg_node *mdg_async_test_build_write_result_a(
    struct rq_arena *arena, const struct sp_node *root, const char *from,
    const char *to)
{
    sg_node *iq;
    sg_node *child;
    const char *id = root ? mdg_sp_attr(root, "id") : NULL;

    if (!arena)
        return NULL;
    iq = mdg_sg_arena_node_new(arena, "jabber:client", "iq");
    if (!iq)
        return NULL;
    if (mdg_sg_arena_node_add_attr(arena, iq, "type", "result") != 0)
        return NULL;
    if (id && id[0] &&
        mdg_sg_arena_node_add_attr(arena, iq, "id", id) != 0)
        return NULL;
    if (from && from[0] &&
        mdg_sg_arena_node_add_attr(arena, iq, "from", from) != 0)
        return NULL;
    if (to && to[0] &&
        mdg_sg_arena_node_add_attr(arena, iq, "to", to) != 0)
        return NULL;
    child = mdg_sg_arena_node_new(arena, "urn:mdg:test-write", "done");
    if (!child)
        return NULL;
    if (mdg_sg_arena_node_add_child(arena, iq, child) != 0)
        return NULL;
    return iq;
}

static void test_write_timeout(mdg_async *a,
                               const mdg_async_pending_view *p)
{
    (void)a;
    mdg_log(MDG_LOG_DEBUG, MDG_ASYNC_COMPONENT,
            "test write timed out for %s", p->full);
}

static int test_write_continue(mdg_async *a, const mdg_async_pending_view *p,
                               xmp_status status, const xmp_error *err,
                               const void *payload, size_t len,
                               int reply_allowed)
{
    rq_arena *arena;
    mdg_out out;
    sg_node *iq;

    (void)status;
    (void)err;
    (void)payload;
    (void)len;
    if (!reply_allowed)
        return 0;
    arena = rq_arena_new(1024);
    if (!arena)
        return -1;
    memset(&out, 0, sizeof out);
    if (mdg_out_init_arena(&out, arena) != 0) {
        rq_arena_destroy(arena);
        return -1;
    }
    iq = mdg_async_test_build_write_result_a(arena, p->root, p->bare,
                                             p->full);
    if (!iq ||
        mdg_out_add(&out, (mdg_conn_token)(uintptr_t)p->conn, iq) != 0) {
        mdg_out_free(&out);
        return -1;
    }
    mdg_async_deliver_out(a, &out);
    mdg_out_free(&out);
    mdg_log(MDG_LOG_DEBUG, MDG_ASYNC_COMPONENT,
            "test write continuation delivered for %s", p->full);
    return 0;
}

static xmp_status test_write_exec(void *exec_ctx,
                                  const xmp_async_request_view *req,
                                  xmp_txn *tx, xmp_async_response *resp,
                                  xmp_error *err)
{
    (void)exec_ctx;
    (void)req;
    (void)resp;
    if (!tx) {
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
    if (mdg_async_test_gate_op("test_write") != 0) {
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
    return XMP_OK;
}

static const mdg_async_op_desc g_test_write_desc = {
    .kind = MDG_ASYNC_KIND_TEST_WRITE,
    .service_op = XMP_ASYNC_OP_WRITE,
    .request_cap = 256,
    .response_cap = 1024,
    .timeout_enabled = 1,
    .exec = test_write_exec,
    .continue_completion = test_write_continue,
    .on_timeout = test_write_timeout
};
#endif

const mdg_async_op_desc *mdg_async_op_desc_for(mdg_async_kind kind)
{
    switch ((int)kind) {
    case MDG_ASYNC_KIND_ROSTER_GET:
        return &mdg_async_desc_roster_get;
    case MDG_ASYNC_KIND_MAM_PREFS_SET:
        return &mdg_async_desc_mam_prefs_set;
    case MDG_ASYNC_KIND_ROSTER_SET:
        return &mdg_async_desc_roster_set;
    case MDG_ASYNC_KIND_PRESENCE_SUB:
        return &mdg_async_desc_presence_sub;
    case MDG_ASYNC_KIND_MESSAGE_ARCHIVE:
        return &mdg_async_desc_message_archive;
    case MDG_ASYNC_KIND_MESSAGE_OFFLINE_TAKE:
        return &mdg_async_desc_message_offline_take;
    case MDG_ASYNC_KIND_MUC_CONFIG:
        return &mdg_async_desc_muc_config;
    case MDG_ASYNC_KIND_MUC_ARCHIVE:
        return &mdg_async_desc_muc_archive;
    case MDG_ASYNC_KIND_MUC_LEAVE_BG:
        return &mdg_async_desc_muc_leave_bg;
    case MDG_ASYNC_KIND_MUC_SWEEP:
        return &mdg_async_desc_muc_sweep;
#ifdef MDG_TEST_HOOKS
    case MDG_ASYNC_KIND_TEST_WRITE:
        return &g_test_write_desc;
#endif
    default:
        return NULL;
    }
}

int mdg_async_key_valid(const mdg_async_key *k)
{
    if (!k)
        return 0;
    if (k->kind != MDG_ASYNC_KEY_GLOBAL &&
        k->kind != MDG_ASYNC_KEY_ACCOUNT && k->kind != MDG_ASYNC_KEY_ROOM &&
        k->kind != MDG_ASYNC_KEY_ARCHIVE)
        return 0;
    if (k->kind == MDG_ASYNC_KEY_GLOBAL ||
        k->kind == MDG_ASYNC_KEY_ARCHIVE)
        return k->len == 0;
    if (k->len == 0 || (size_t)k->len >= sizeof(k->value))
        return 0;
    if (memchr(k->value, '\0', sizeof k->value) == NULL)
        return 0;
    return strlen(k->value) == (size_t)k->len;
}

static int copy_keys(mdg_async_pending *p, const mdg_async_key *keys,
                     size_t key_count)
{
    size_t i;

    if (key_count > MDG_ASYNC_MAX_KEYS)
        return 0;
    if (key_count > 0 && !keys)
        return 0;
    for (i = 0; i < key_count; i++) {
        if (!mdg_async_key_valid(&keys[i]))
            return 0;
        memset(&p->keys[i], 0, sizeof p->keys[i]);
        p->keys[i].kind = keys[i].kind;
        p->keys[i].len = keys[i].len;
        if (keys[i].kind != MDG_ASYNC_KEY_GLOBAL &&
            keys[i].kind != MDG_ASYNC_KEY_ARCHIVE) {
            memcpy(p->keys[i].value, keys[i].value,
                   (size_t)keys[i].len + 1u);
        }
    }
    p->key_count = key_count;
    return 1;
}

static int keys_intersect(const mdg_async_pending *p,
                          const mdg_async_key *keys, size_t key_count)
{
    size_t i;
    size_t j;

    if (p->key_count == 0)
        return 1;
    for (i = 0; i < p->key_count; i++) {
        if (p->keys[i].kind == MDG_ASYNC_KEY_GLOBAL)
            return 1;
    }
    for (i = 0; i < key_count; i++) {
        if (keys[i].kind == MDG_ASYNC_KEY_GLOBAL)
            return 1;
    }
    for (i = 0; i < p->key_count; i++) {
        for (j = 0; j < key_count; j++) {
            if (p->keys[i].kind != keys[j].kind ||
                p->keys[i].len != keys[j].len)
                continue;
            if (p->keys[i].len == 0 ||
                memcmp(p->keys[i].value, keys[j].value,
                       (size_t)p->keys[i].len) == 0)
                return 1;
        }
    }
    return 0;
}

/* ---- pending entries --------------------------------------------------- */

static void pending_free(mdg_async_pending *p, int call_free_ctx)
{
    if (!p)
        return;
    if (call_free_ctx && p->free_op_ctx)
        p->free_op_ctx(p->op_ctx);
    mdg_sp_free(p->root);
    free(p);
}

static mdg_async_pending *pending_create(
    mdg_async *a, const mdg_async_op_desc *desc, uint64_t token,
    mdg_conn_id conn, uint64_t session_serial, const char *bare,
    const char *full, const sp_node *root, const mdg_async_key *keys,
    size_t key_count, void *op_ctx, void (*free_op_ctx)(void *))
{
    mdg_async_pending *p;
    sp_node *clone = NULL;
    size_t bare_len;
    size_t full_len;

    if (!a || !desc || !desc_valid_basic(desc) || conn == MDG_WM_CONN_NONE ||
        !bare || !full)
        return NULL;
    bare_len = strlen(bare);
    full_len = strlen(full);
    if (bare_len == 0 || full_len == 0 || bare_len >= MDG_JID_MAX ||
        full_len >= MDG_JID_MAX)
        return NULL;
    if (root) {
        if (mdg_sp_clone(root, &clone) != MDG_SG_OK || !clone)
            return NULL;
    }
    p = (mdg_async_pending *)calloc(1, sizeof *p);
    if (!p) {
        mdg_sp_free(clone);
        return NULL;
    }
    p->token = token;
    p->desc = desc;
    p->conn = conn;
    p->session_serial = session_serial;
    memcpy(p->bare, bare, bare_len + 1u);
    memcpy(p->full, full, full_len + 1u);
    p->root = clone;
    p->op_ctx = op_ctx;
    p->free_op_ctx = free_op_ctx;
    if (!copy_keys(p, keys, key_count)) {
        pending_free(p, 0);
        return NULL;
    }
    p->deadline_ms = (a->loop ? xp_io_now_ms(a->loop) : 0) +
                     pending_timeout_clamp(a->timeout_ms);
    return p;
}

static void pending_fill_view(const mdg_async_pending *p,
                              mdg_async_pending_view *v)
{
    memset(v, 0, sizeof *v);
    v->token = p->token;
    v->kind = p->desc->kind;
    v->conn = p->conn;
    v->session_serial = p->session_serial;
    v->bare = p->bare;
    v->full = p->full;
    v->op_ctx = p->op_ctx;
    v->expired = p->expired;
    v->detached = p->detached;
    v->root = p->root;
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

static uint64_t next_token(mdg_async *a)
{
    uint64_t token = a->next_token++;

    if (token == 0) {
        a->next_token = 2;
        token = 1;
    }
    return token;
}

/* ---- generic exec callback (persistence executor thread) --------------- */

static xmp_status mdg_async_exec(void *exec_ctx,
                                 const xmp_async_request_view *req,
                                 xmp_txn *tx, xmp_async_response *resp,
                                 xmp_error *err)
{
    mdg_async_req_hdr hdr;
    const mdg_async_op_desc *desc;
    xmp_async_request_view sub;

    if (!req || !tx || !resp || !req->payload ||
        req->payload_len < sizeof hdr) {
        set_err(err, XMP_INVALID_ARGUMENT);
        return XMP_INVALID_ARGUMENT;
    }
    memcpy(&hdr, req->payload, sizeof hdr);
    if (hdr.reserved != 0 || hdr.reserved2 != 0) {
        set_err(err, XMP_INVALID_ARGUMENT);
        return XMP_INVALID_ARGUMENT;
    }
    desc = mdg_async_op_desc_for((mdg_async_kind)hdr.kind);
    if (!desc || !desc->exec || !desc_valid_basic(desc) ||
        req->op != desc->service_op) {
        set_err(err, XMP_INVALID_ARGUMENT);
        return XMP_INVALID_ARGUMENT;
    }
    if (req->payload_len - sizeof hdr != (size_t)hdr.payload_len ||
        (size_t)hdr.payload_len > desc->request_cap) {
        set_err(err, XMP_INVALID_ARGUMENT);
        return XMP_INVALID_ARGUMENT;
    }
    sub = *req;
    sub.payload = (const unsigned char *)req->payload + sizeof hdr;
    sub.payload_len = (size_t)hdr.payload_len;
    return desc->exec(exec_ctx, &sub, tx, resp, err);
}

/* ---- service/submission ------------------------------------------------ */

static void mdg_async_wake(void *ctx)
{
    if (ctx)
        xp_io_wake((xp_io *)ctx);
}

static mdg_async_submit_rc submit_descriptor(
    mdg_async *a, const mdg_async_op_desc *desc, mdg_conn_id conn,
    uint64_t session_serial, const char *bare, const char *full,
    const sp_node *root, const mdg_async_key *keys, size_t key_count,
    void *op_ctx, void (*free_op_ctx)(void *), const void *payload,
    size_t payload_len)
{
    mdg_async_pending *p;
    mdg_async_req_hdr hdr;
    xmp_error err;
    xmp_status st;
    unsigned char *reqbuf;
    size_t total;
    uint64_t token;

    if (!a || !a->consumer || !desc || !desc_valid_basic(desc) || !desc->exec)
        return MDG_ASYNC_SUBMIT_ERROR;
#ifdef MDG_TEST_HOOKS
    if (g_test_fail_next_submit > 0) {
        g_test_fail_next_submit--;
        return MDG_ASYNC_SUBMIT_ERROR;
    }
#endif
    if (conn == MDG_WM_CONN_NONE || !bare || !full)
        return MDG_ASYNC_SUBMIT_ERROR;
    if (payload_len > 0 && !payload)
        return MDG_ASYNC_SUBMIT_ERROR;
    if (payload_len > desc->request_cap ||
        payload_len > XMP_ASYNC_MAX_REQUEST_PAYLOAD - sizeof hdr)
        return MDG_ASYNC_SUBMIT_ERROR;
    if (pending_for_conn(a, conn))
        return MDG_ASYNC_SUBMIT_BUSY;
    token = next_token(a);
    p = pending_create(a, desc, token, conn, session_serial, bare, full, root,
                       keys, key_count, op_ctx, free_op_ctx);
    if (!p)
        return MDG_ASYNC_SUBMIT_ERROR;
    total = sizeof hdr + payload_len;
    reqbuf = (unsigned char *)malloc(total);
    if (!reqbuf) {
        pending_free(p, 0);
        return MDG_ASYNC_SUBMIT_ERROR;
    }
    memset(&hdr, 0, sizeof hdr);
    hdr.kind = (uint32_t)desc->kind;
    hdr.payload_len = (uint32_t)payload_len;
    memcpy(reqbuf, &hdr, sizeof hdr);
    if (payload_len > 0)
        memcpy(reqbuf + sizeof hdr, payload, payload_len);
    xmp_error_clear(&err);
    st = xmp_async_submit(a->consumer, desc->service_op, token, reqbuf,
                          total, desc->response_cap, &err);
    free(reqbuf);
    if (st != XMP_OK) {
        mdg_log(MDG_LOG_DEBUG, MDG_ASYNC_COMPONENT,
                "async submit kind %u failed (status %d)", (unsigned)desc->kind,
                (int)st);
        pending_free(p, 0);
        return st == XMP_UNAVAILABLE ? MDG_ASYNC_SUBMIT_BUSY
                                     : MDG_ASYNC_SUBMIT_ERROR;
    }
    p->next = a->pending_head;
    a->pending_head = p;
    return MDG_ASYNC_SUBMIT_OK;
}

mdg_async_submit_rc mdg_async_submit_write(
    mdg_async *a, mdg_async_kind kind, mdg_conn_id conn,
    uint64_t session_serial, const char *bare, const char *full,
    const sp_node *root, const mdg_async_key *keys, size_t key_count,
    void *op_ctx, void (*free_op_ctx)(void *), const void *payload,
    size_t payload_len)
{
    const mdg_async_op_desc *desc;

    if (!a)
        return MDG_ASYNC_SUBMIT_ERROR;
    desc = mdg_async_op_desc_for(kind);
    if (!desc || desc->service_op != XMP_ASYNC_OP_WRITE)
        return MDG_ASYNC_SUBMIT_ERROR;
    return submit_descriptor(a, desc, conn, session_serial, bare, full, root,
                             keys, key_count, op_ctx, free_op_ctx, payload,
                             payload_len);
}

int mdg_async_submit_roster_get(mdg_async *a, mdg_conn_id conn,
                                uint64_t session_serial,
                                const char *sender_bare,
                                const char *sender_full,
                                const sp_node *root)
{
    size_t len;
    mdg_async_submit_rc rc;

    if (!a || conn == MDG_WM_CONN_NONE || !sender_bare || !sender_full ||
        !root)
        return 0;
    len = strlen(sender_bare) + 1u;
    if (len == 0 || len > MDG_ASYNC_ROSTER_REQUEST_CAP)
        return 0;
    rc = submit_descriptor(a, &mdg_async_desc_roster_get, conn,
                           session_serial, sender_bare, sender_full, root,
                           NULL, 0, NULL, NULL, sender_bare, len);
    if (rc != MDG_ASYNC_SUBMIT_OK) {
        mdg_log(MDG_LOG_DEBUG, MDG_ASYNC_COMPONENT,
                "async roster submit busy/error; using sync path");
        return 0;
    }
    return 1;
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

/* ---- completion and timeout processing --------------------------------- */

static void process_completion_fields(mdg_async *a, uint64_t token,
                                      xmp_status status, const xmp_error *err,
                                      const void *payload, size_t len)
{
    mdg_async_pending **pp = &a->pending_head;
    mdg_async_pending *p;
    mdg_async_pending_view view;
    mdg_conn_id conn;
    int current;
    int is_write;
    int reply_allowed;
    int rc = 0;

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
    is_write = pending_is_write(p);
    current = a->cb.conn_current
                  ? a->cb.conn_current(a->cb.ctx, p->conn, p->session_serial,
                                       p->full)
                  : 0;
    if (!is_write && !current) {
        mdg_log(MDG_LOG_DEBUG, MDG_ASYNC_COMPONENT,
                "dropping stale async completion for conn %llu",
                (unsigned long long)p->conn);
        pending_free(p, 1);
        defer_drop_conn(a, conn);
        return;
    }
    if (is_write && !current)
        p->detached = 1;
    pending_fill_view(p, &view);
    reply_allowed = !(p->expired || p->detached);
    if (p->desc->continue_completion) {
        rc = p->desc->continue_completion(a, &view, status, err, payload, len,
                                          reply_allowed);
        if (rc != 0) {
            mdg_log(MDG_LOG_ERROR, MDG_ASYNC_COMPONENT,
                    "async completion continuation failed (kind %u)",
                    (unsigned)p->desc->kind);
        }
    }
    {
        int detached = p->detached;

        pending_free(p, 1);
        if (detached)
            defer_drop_conn(a, conn);
        else
            replay_deferred(a, conn);
    }
}

static void check_timeouts(mdg_async *a)
{
    if (!a || !a->pending_head)
        return;
    for (;;) {
        mdg_async_pending **pp = &a->pending_head;
        mdg_async_pending *p = NULL;
        mdg_async_pending_view view;
        mdg_conn_id conn;
        uint64_t now = a->loop ? xp_io_now_ms(a->loop) : 0;
        int is_write;
        int current;

        while (*pp) {
            mdg_async_pending *cand = *pp;

            if (cand->desc && cand->desc->timeout_enabled && !cand->expired &&
                cand->deadline_ms <= now) {
                p = cand;
                break;
            }
            pp = &cand->next;
        }
        if (!p)
            break;
        conn = p->conn;
        is_write = pending_is_write(p);
        current = a->cb.conn_current
                      ? a->cb.conn_current(a->cb.ctx, p->conn,
                                           p->session_serial, p->full)
                      : 0;
        p->expired = 1;
        if (!current)
            p->detached = 1;
        if (is_write) {
            pending_fill_view(p, &view);
            if (p->desc->on_timeout)
                p->desc->on_timeout(a, &view);
            /* Keep the write entry, op_ctx and keys until completion. */
            continue;
        }
        /* Reads are dropped on timeout as in Phase 4.2. */
        *pp = p->next;
        if (current) {
            pending_fill_view(p, &view);
            if (p->desc->on_timeout)
                p->desc->on_timeout(a, &view);
        } else {
            mdg_log(MDG_LOG_DEBUG, MDG_ASYNC_COMPONENT,
                    "dropping timed-out async read for stale conn %llu",
                    (unsigned long long)p->conn);
        }
        pending_free(p, 1);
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
    a->store = store;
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
        pending_free(p, 1);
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
        uint64_t rem;

        if (!p->desc || !p->desc->timeout_enabled || p->expired)
            continue;
        rem = p->deadline_ms > now ? p->deadline_ms - now : 1u;
        if (best == 0 || rem < best)
            best = rem;
    }
    if (best == 0)
        return 0;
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

void mdg_async_deliver_out(mdg_async *a, const mdg_out *out)
{
    if (a && a->cb.deliver_out && out)
        a->cb.deliver_out(a->cb.ctx, out);
}

int mdg_async_push_roster(mdg_async *a, const char *owner_bare,
                          const xmp_roster_item *item,
                          mdg_conn_id exclude_conn, mdg_out *out)
{
    if (!a || !a->cb.roster_push)
        return 0;
    return a->cb.roster_push(a->cb.ctx, owner_bare, item, exclude_conn,
                             out);
}

struct mdg_presence *mdg_async_presence(mdg_async *a)
{
    if (!a || !a->cb.presence)
        return NULL;
    return a->cb.presence(a->cb.ctx);
}

struct mdg_roster *mdg_async_roster(mdg_async *a)
{
    if (!a || !a->cb.roster)
        return NULL;
    return a->cb.roster(a->cb.ctx);
}

struct mdg_message *mdg_async_messages(mdg_async *a)
{
    if (!a || !a->cb.messages)
        return NULL;
    return a->cb.messages(a->cb.ctx);
}

struct mdg_muc *mdg_async_muc(mdg_async *a)
{
    if (!a || !a->cb.muc)
        return NULL;
    return a->cb.muc(a->cb.ctx);
}

mdg_session *mdg_async_session_current(mdg_async *a, mdg_conn_id conn,
                                       uint64_t session_serial,
                                       const char *full)
{
    if (!a || !a->cb.session_current)
        return NULL;
    return a->cb.session_current(a->cb.ctx, conn, session_serial, full);
}

void mdg_async_session_leave_done(mdg_async *a, mdg_conn_id conn,
                                  uint64_t session_serial, const char *full)
{
    if (a && a->cb.session_leave_done)
        a->cb.session_leave_done(a->cb.ctx, conn, session_serial, full);
}

xmp_persistence *mdg_async_store(const mdg_async *a)
{
    return a ? a->store : NULL;
}

int mdg_async_offline_drain_update(mdg_async *a, mdg_conn_id conn,
                                   uint64_t session_serial, const char *bare,
                                   const char *full, int has_more)
{
    if (!a || !a->cb.offline_drain_update)
        return 0;
    return a->cb.offline_drain_update(a->cb.ctx, conn, session_serial, bare,
                                      full, has_more);
}

void mdg_async_conn_dropped(mdg_async *a, mdg_conn_id conn)
{
    mdg_async_pending **pp;

    if (!a)
        return;
    pp = &a->pending_head;
    while (*pp) {
        mdg_async_pending *p = *pp;

        if (p->conn != conn) {
            pp = &p->next;
            continue;
        }
        if (pending_is_write(p)) {
            p->detached = 1;
            pp = &p->next;
        } else {
            *pp = p->next;
            pending_free(p, 1);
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

size_t mdg_async_writes_pending(const mdg_async *a)
{
    size_t n = 0;
    const mdg_async_pending *p;

    if (!a)
        return 0;
    for (p = a->pending_head; p; p = p->next) {
        if (pending_is_write(p))
            n++;
    }
    return n;
}

int mdg_async_keys_blocked(const mdg_async *a, const mdg_async_key *keys,
                           size_t key_count)
{
    const mdg_async_pending *p;
    size_t i;

    if (!a || !keys || key_count == 0)
        return 0;
    for (i = 0; i < key_count; i++) {
        if (!mdg_async_key_valid(&keys[i]))
            return 0;
    }
    for (p = a->pending_head; p; p = p->next) {
        if (!pending_is_write(p))
            continue;
        if (keys_intersect(p, keys, key_count))
            return 1;
    }
    return 0;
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
uint64_t mdg_async_test_add_pending(
    mdg_async *a, const mdg_async_op_desc *desc, mdg_conn_id conn,
    uint64_t session_serial, const char *sender_bare, const char *sender_full,
    const sp_node *root, const mdg_async_key *keys, size_t key_count,
    void *op_ctx, void (*free_op_ctx)(void *))
{
    mdg_async_pending *p;
    uint64_t token;

    if (!a || !desc)
        return 0;
    token = next_token(a);
    p = pending_create(a, desc, token, conn, session_serial, sender_bare,
                       sender_full, root, keys, key_count, op_ctx,
                       free_op_ctx);
    if (!p)
        return 0;
    p->next = a->pending_head;
    a->pending_head = p;
    return token;
}

uint64_t mdg_async_test_add_roster_pending(mdg_async *a, mdg_conn_id conn,
                                           uint64_t session_serial,
                                           const char *sender_bare,
                                           const char *sender_full,
                                           const sp_node *root)
{
    return mdg_async_test_add_pending(a, &mdg_async_desc_roster_get, conn,
                                      session_serial, sender_bare,
                                      sender_full, root, NULL, 0, NULL,
                                      NULL);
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

int mdg_async_test_submit_write(mdg_async *a, mdg_conn_id conn,
                                uint64_t session_serial,
                                const char *sender_bare,
                                const char *sender_full,
                                const sp_node *root)
{
    mdg_async_key key;
    size_t len;
    mdg_async_submit_rc rc;

    if (!a || conn == MDG_WM_CONN_NONE || !sender_bare || !sender_full ||
        !root)
        return 0;
    len = strlen(sender_bare);
    if (len == 0 || len >= MDG_JID_MAX)
        return 0;
    memset(&key, 0, sizeof key);
    key.kind = MDG_ASYNC_KEY_ACCOUNT;
    key.len = (uint16_t)len;
    memcpy(key.value, sender_bare, len + 1u);
    rc = submit_descriptor(a, &g_test_write_desc, conn, session_serial,
                           sender_bare, sender_full, root, &key, 1, NULL,
                           NULL, NULL, 0);
    return rc == MDG_ASYNC_SUBMIT_OK ? 1 : 0;
}
#endif
