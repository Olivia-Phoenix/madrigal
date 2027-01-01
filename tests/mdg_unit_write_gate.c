#include "mdg_write_gate.h"

#include "mdg_async.h"
#include "mdg_mam.h"
#include "mdg_muc.h"
#include "mdg_stanza.h"
#include "mdg_test_support.h"
#include "mdg_test_template.h"
#include "xmpp_io.h"
#include "xmpp_persistence.h"
#include "xmpp_persistence_sqlite.h"
#include "xmpp_platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            g_failures++;                                                     \
        }                                                                     \
    } while (0)

typedef struct {
    int order[512];
    size_t order_count;
    int alloc_count;
    int free_count;
    int skipped;
    int stop_id;
} gate_ctx;

typedef struct {
    gate_ctx *owner;
    int id;
    int live;
} gate_item;

typedef struct {
    char dir[MDG_TEST_PATH_MAX];
    char db_path[MDG_TEST_PATH_MAX];
    xmp_persistence *store;
    xp_io *loop;
    mdg_async *async;
} fixture;

static void make_key(mdg_async_key *k, uint8_t kind, const char *value)
{
    size_t len = strlen(value);

    memset(k, 0, sizeof *k);
    k->kind = kind;
    k->len = (uint16_t)len;
    memcpy(k->value, value, len + 1u);
}

static int f_conn_current(void *ctx, mdg_conn_id conn,
                          uint64_t session_serial, const char *full)
{
    (void)ctx;
    (void)conn;
    (void)session_serial;
    (void)full;
    return 1;
}

static int f_replay(void *ctx, mdg_conn_id conn, const sp_node *root)
{
    (void)ctx;
    (void)conn;
    (void)root;
    return 0;
}

static void f_deliver(void *ctx, const mdg_out *out)
{
    (void)ctx;
    (void)out;
}

static void test_timeout_noop(mdg_async *a, const mdg_async_pending_view *p)
{
    (void)a;
    (void)p;
}

static const mdg_async_op_desc g_pending_write_desc = {
    .kind = MDG_ASYNC_KIND_MAM_PREFS_SET,
    .service_op = XMP_ASYNC_OP_WRITE,
    .request_cap = 64,
    .response_cap = 64,
    .timeout_enabled = 1,
    .exec = NULL,
    .continue_completion = NULL,
    .on_timeout = test_timeout_noop
};

static void fixture_init(fixture *f)
{
    xmp_error err;
    mdg_async_callbacks cb;

    memset(f, 0, sizeof *f);
    if (mdg_test_make_temp_dir(f->dir, sizeof f->dir) != 0) {
        CHECK(0);
        return;
    }
    if (mdg_test_path_join(f->db_path, sizeof f->db_path, f->dir,
                           "madrigal.sqlite") != 0) {
        CHECK(0);
        return;
    }
    if (mdg_test_template_persistence_copy("madrigal", f->db_path) != 0) {
        CHECK(0);
        return;
    }
    xmp_error_clear(&err);
    if (xmp_sqlite_open(f->db_path, &f->store, &err) != XMP_OK || !f->store) {
        CHECK(0);
        return;
    }
    f->loop = xp_io_create();
    if (!f->loop) {
        CHECK(0);
        return;
    }
    memset(&cb, 0, sizeof cb);
    cb.conn_current = f_conn_current;
    cb.replay_stanza = f_replay;
    cb.deliver_out = f_deliver;
    f->async = mdg_async_create(f->loop, f->store, &cb);
    CHECK(f->async != NULL);
}

static void fixture_destroy(fixture *f)
{
    if (f->async) {
        mdg_async_destroy(f->async);
        f->async = NULL;
    }
    if (f->loop) {
        xp_io_destroy(f->loop);
        f->loop = NULL;
    }
    if (f->store) {
        xmp_close(f->store);
        f->store = NULL;
    }
    mdg_test_remove_dir(f->dir);
    memset(f->dir, 0, sizeof f->dir);
}

static uint64_t fixture_add_write(fixture *f, mdg_conn_id conn,
                                  const char *account_key)
{
    sp_node *root = NULL;
    mdg_async_key keys[1];
    size_t key_count = 0;
    uint64_t token;
    static const char xml[] =
        "<iq type='set' id='w1'><q xmlns='urn:mdg:test'/></iq>";

    if (mdg_sp_parse_stanza(xml, sizeof xml - 1, &root) != MDG_SG_OK ||
        !root)
        return 0;
    if (account_key) {
        make_key(&keys[0], MDG_ASYNC_KEY_ACCOUNT, account_key);
        key_count = 1;
    }
    token = mdg_async_test_add_pending(
        f->async, &g_pending_write_desc, conn, 1, "alice@example.test",
        "alice@example.test/r1", root, keys, key_count, NULL, NULL);
    mdg_sp_free(root);
    return token;
}

static void fixture_complete(fixture *f, uint64_t token)
{
    mdg_async_test_complete(f->async, token, XMP_OK, NULL, NULL, 0);
}

static void fixture_expire_poll(fixture *f)
{
    mdg_async_test_expire_pending(f->async);
    mdg_async_poll(f->async);
}

static gate_item *make_item(gate_ctx *ctx, int id, int live)
{
    gate_item *it = (gate_item *)calloc(1, sizeof *it);

    if (!it)
        return NULL;
    it->owner = ctx;
    it->id = id;
    it->live = live;
    ctx->alloc_count++;
    return it;
}

static int action_cb(void *vp, void *action,
                     const mdg_async_pending_view *unused)
{
    gate_ctx *ctx = (gate_ctx *)vp;
    gate_item *it = (gate_item *)action;

    (void)unused;
    if (!it)
        return 0;
    if (!it->live) {
        ctx->skipped++;
        return 0;
    }
    if (ctx->order_count < sizeof ctx->order / sizeof ctx->order[0])
        ctx->order[ctx->order_count++] = it->id;
    return it->id == ctx->stop_id ? 1 : 0;
}

static void action_free(void *action)
{
    gate_item *it = (gate_item *)action;

    if (!it)
        return;
    if (it->owner)
        it->owner->free_count++;
    free(it);
}

static int enqueue_item(mdg_write_gate *gate, gate_ctx *ctx,
                        mdg_conn_id conn, const mdg_async_key *keys,
                        size_t key_count, int id, size_t bytes)
{
    gate_item *it = make_item(ctx, id, 1);

    if (!it)
        return -1;
    if (mdg_write_gate_defer_conn(gate, conn, keys, key_count, action_cb,
                                  ctx, it, action_free, bytes) != 0) {
        action_free(it);
        return -1;
    }
    return 0;
}

static int check_order(gate_ctx *ctx, const int *expected, size_t count)
{
    size_t i;

    if (ctx->order_count != count)
        return 0;
    for (i = 0; i < count; i++) {
        if (ctx->order[i] != expected[i])
            return 0;
    }
    return 1;
}

static void test_keyed_gate_blocks_conflicts_not_unrelated(void)
{
    fixture f;
    gate_ctx ctx;
    mdg_write_gate *gate;
    mdg_async_key key_a;
    mdg_async_key key_b;
    mdg_conn_id close_conn = 0;
    uint64_t token;
    static const int expect[3] = { 1, 2, 3 };

    fixture_init(&f);
    if (!f.async) {
        fixture_destroy(&f);
        return;
    }
    memset(&ctx, 0, sizeof ctx);
    gate = mdg_write_gate_create(f.async);
    CHECK(gate != NULL);
    if (!gate) {
        fixture_destroy(&f);
        return;
    }
    make_key(&key_a, MDG_ASYNC_KEY_ACCOUNT, "alice@example.test");
    make_key(&key_b, MDG_ASYNC_KEY_ACCOUNT, "bob@example.test");
    token = fixture_add_write(&f, (mdg_conn_id)0x10,
                              "alice@example.test");
    CHECK(token != 0);
    CHECK(mdg_async_writes_pending(f.async) == 1);
    CHECK(mdg_write_gate_blocked(gate, &key_a, 1) == 1);
    CHECK(mdg_write_gate_blocked(gate, &key_b, 1) == 0);

    CHECK(enqueue_item(gate, &ctx, (mdg_conn_id)0x101, &key_a, 1, 1,
                       100) == 0);
    CHECK(mdg_write_gate_blocked(gate, &key_b, 1) == 1);
    CHECK(enqueue_item(gate, &ctx, (mdg_conn_id)0x102, &key_a, 1, 2,
                       100) == 0);
    CHECK(enqueue_item(gate, &ctx, MDG_WM_CONN_NONE, &key_a, 1, 3, 100) ==
          0);
    CHECK(mdg_write_gate_count(gate) == 3);
    mdg_write_gate_replay(gate);
    CHECK(ctx.order_count == 0);
    CHECK(mdg_write_gate_count(gate) == 3);

    /* Expired write still blocks same-key actions until completion. */
    fixture_expire_poll(&f);
    CHECK(mdg_async_writes_pending(f.async) == 1);
    CHECK(mdg_write_gate_blocked(gate, &key_a, 1) == 1);
    CHECK(mdg_async_keys_blocked(f.async, &key_b, 1) == 0);
    mdg_write_gate_replay(gate);
    CHECK(ctx.order_count == 0);
    CHECK(mdg_write_gate_count(gate) == 3);

    fixture_complete(&f, token);
    CHECK(mdg_async_writes_pending(f.async) == 0);
    mdg_write_gate_replay(gate);
    CHECK(check_order(&ctx, expect, 3));
    CHECK(mdg_write_gate_count(gate) == 0);
    CHECK(mdg_write_gate_bytes(gate) == 0);
    CHECK(ctx.free_count == 3);
    CHECK(mdg_write_gate_take_close(gate, &close_conn) == 0);

    mdg_write_gate_destroy(gate);
    fixture_destroy(&f);
}

static void test_expired_write_still_blocks_same_key(void)
{
    fixture f;
    gate_ctx ctx;
    mdg_write_gate *gate;
    mdg_async_key key_a;
    mdg_async_key key_b;
    uint64_t token;
    static const int expect[1] = { 7 };

    fixture_init(&f);
    if (!f.async) {
        fixture_destroy(&f);
        return;
    }
    memset(&ctx, 0, sizeof ctx);
    gate = mdg_write_gate_create(f.async);
    CHECK(gate != NULL);
    if (!gate) {
        fixture_destroy(&f);
        return;
    }
    make_key(&key_a, MDG_ASYNC_KEY_ACCOUNT, "alice@example.test");
    make_key(&key_b, MDG_ASYNC_KEY_ACCOUNT, "bob@example.test");
    token = fixture_add_write(&f, (mdg_conn_id)0x20, "alice@example.test");
    CHECK(token != 0);
    fixture_expire_poll(&f);
    CHECK(mdg_async_writes_pending(f.async) == 1);
    CHECK(mdg_write_gate_blocked(gate, &key_a, 1) == 1);
    CHECK(mdg_write_gate_blocked(gate, &key_b, 1) == 0);
    CHECK(enqueue_item(gate, &ctx, (mdg_conn_id)0x201, &key_a, 1, 7, 64) ==
          0);
    mdg_write_gate_replay(gate);
    CHECK(ctx.order_count == 0);
    fixture_complete(&f, token);
    mdg_write_gate_replay(gate);
    CHECK(check_order(&ctx, expect, 1));
    CHECK(ctx.free_count == 1);
    mdg_write_gate_destroy(gate);
    fixture_destroy(&f);
}

static void test_keyed_mode_blocks_only_conflicts(void)
{
    fixture f;
    gate_ctx ctx;
    mdg_write_gate *gate;
    mdg_async_key key_a;
    mdg_async_key key_b;
    mdg_async_key key_c;
    mdg_async_key keys[3];
    uint64_t token;
    static const int expect_after_release[3] = { 2, 1, 3 };
    static const int expect_b_only[1] = { 2 };

    fixture_init(&f);
    if (!f.async) {
        fixture_destroy(&f);
        return;
    }
    memset(&ctx, 0, sizeof ctx);
    gate = mdg_write_gate_create(f.async);
    CHECK(gate != NULL);
    if (!gate) {
        fixture_destroy(&f);
        return;
    }
    make_key(&key_a, MDG_ASYNC_KEY_ACCOUNT, "a@example.test");
    make_key(&key_b, MDG_ASYNC_KEY_ACCOUNT, "b@example.test");
    make_key(&key_c, MDG_ASYNC_KEY_ACCOUNT, "c@example.test");
    token = fixture_add_write(&f, (mdg_conn_id)0x30, "a@example.test");
    CHECK(token != 0);
    CHECK(mdg_async_keys_blocked(f.async, &key_a, 1) == 1);

    keys[0] = key_b;
    CHECK(enqueue_item(gate, &ctx, (mdg_conn_id)0x301, keys, 1, 2, 64) == 0);
    keys[0] = key_a;
    CHECK(enqueue_item(gate, &ctx, (mdg_conn_id)0x302, keys, 1, 1, 64) == 0);
    keys[0] = key_c;
    CHECK(mdg_write_gate_blocked(gate, &key_c, 1) == 1);
    CHECK(enqueue_item(gate, &ctx, (mdg_conn_id)0x303, keys, 1, 3, 64) == 0);

    /* B is at the head and unblocked; A blocks the rest (FIFO prefix). */
    mdg_write_gate_replay(gate);
    CHECK(check_order(&ctx, expect_b_only, 1));
    CHECK(mdg_write_gate_count(gate) == 2);
    CHECK(mdg_write_gate_blocked(gate, &key_c, 1) == 1);

    fixture_complete(&f, token);
    mdg_write_gate_replay(gate);
    CHECK(check_order(&ctx, expect_after_release, 3));
    CHECK(ctx.free_count == 3);
    CHECK(mdg_write_gate_count(gate) == 0);

    mdg_write_gate_destroy(gate);
    fixture_destroy(&f);
}

static void test_overflow_fails_closed(void)
{
    fixture f;
    gate_ctx ctx;
    mdg_write_gate *gate;
    mdg_async_key key_a;
    uint64_t token;
    mdg_conn_id close_conn = 0;
    gate_item *rejected;
    int i;

    fixture_init(&f);
    if (!f.async) {
        fixture_destroy(&f);
        return;
    }
    memset(&ctx, 0, sizeof ctx);
    gate = mdg_write_gate_create(f.async);
    CHECK(gate != NULL);
    if (!gate) {
        fixture_destroy(&f);
        return;
    }
    make_key(&key_a, MDG_ASYNC_KEY_ACCOUNT, "a@example.test");
    token = fixture_add_write(&f, (mdg_conn_id)0x40, "a@example.test");
    CHECK(token != 0);

    CHECK(enqueue_item(gate, &ctx, (mdg_conn_id)0xa1, &key_a, 1, 1, 10) ==
          0);
    CHECK(enqueue_item(gate, &ctx, (mdg_conn_id)0xa1, &key_a, 1, 2, 10) ==
          0);
    CHECK(enqueue_item(gate, &ctx, (mdg_conn_id)0xb1, &key_a, 1, 3, 10) ==
          0);
    CHECK(enqueue_item(gate, &ctx, (mdg_conn_id)0xb1, &key_a, 1, 4, 10) ==
          0);
    for (i = 0; i < 252; i++) {
        CHECK(enqueue_item(gate, &ctx, MDG_WM_CONN_NONE, &key_a, 1,
                           100 + i, 10) == 0);
    }
    CHECK(mdg_write_gate_count(gate) ==
          MDG_WRITE_GATE_MAX_ACTIONS);

    /* 257th action overflows: conn 0xb1 is marked for close and only its
     * queued actions are dropped. */
    rejected = make_item(&ctx, 999, 1);
    CHECK(rejected != NULL);
    {
        int rc = mdg_write_gate_defer_conn(
            gate, (mdg_conn_id)0xb1, &key_a, 1, action_cb, &ctx, rejected,
            action_free, 10);

        CHECK(rc != 0);
        if (rc != 0)
            action_free(rejected);
    }
    CHECK(mdg_write_gate_count(gate) ==
          MDG_WRITE_GATE_MAX_ACTIONS - 2);
    CHECK(mdg_write_gate_take_close(gate, &close_conn) == 1);
    CHECK(close_conn == (mdg_conn_id)0xb1);
    CHECK(mdg_write_gate_take_close(gate, &close_conn) == 0);

    fixture_complete(&f, token);
    mdg_write_gate_replay(gate);
    CHECK(mdg_write_gate_count(gate) == 0);
    CHECK(ctx.order_count == 254);
    CHECK(ctx.order[0] == 1 && ctx.order[1] == 2);
    for (i = 0; i < 252; i++) {
        CHECK(ctx.order[2 + (size_t)i] == 100 + i);
    }
    CHECK(ctx.free_count == ctx.alloc_count);

    /* Single action above the byte cap also fails cleanly. */
    {
        gate_item *big = make_item(&ctx, 1000, 1);

        CHECK(big != NULL);
        CHECK(mdg_write_gate_defer_conn(
                  gate, (mdg_conn_id)0xc1, &key_a, 1, action_cb, &ctx, big,
                  action_free, MDG_WRITE_GATE_MAX_BYTES + 1) != 0);
        action_free(big);
        CHECK(mdg_write_gate_count(gate) == 0);
        CHECK(mdg_write_gate_take_close(gate, &close_conn) == 1);
        CHECK(close_conn == (mdg_conn_id)0xc1);
        CHECK(ctx.free_count == ctx.alloc_count);
    }
    mdg_write_gate_destroy(gate);
    fixture_destroy(&f);
}

static void test_stale_action_skipped(void)
{
    fixture f;
    gate_ctx ctx;
    mdg_write_gate *gate;
    gate_item *stale;
    static const int expect[2] = { 1, 3 };

    fixture_init(&f);
    if (!f.async) {
        fixture_destroy(&f);
        return;
    }
    memset(&ctx, 0, sizeof ctx);
    gate = mdg_write_gate_create(f.async);
    CHECK(gate != NULL);
    if (!gate) {
        fixture_destroy(&f);
        return;
    }
    CHECK(enqueue_item(gate, &ctx, (mdg_conn_id)0x501, NULL, 0, 1, 16) == 0);
    stale = make_item(&ctx, 2, 0); /* closed/superseded session */
    CHECK(stale != NULL);
    CHECK(mdg_write_gate_defer_conn(gate, (mdg_conn_id)0x502, NULL, 0,
                                    action_cb, &ctx, stale, action_free,
                                    16) == 0);
    CHECK(enqueue_item(gate, &ctx, (mdg_conn_id)0x503, NULL, 0, 3, 16) == 0);
    mdg_write_gate_replay(gate);
    CHECK(check_order(&ctx, expect, 2));
    CHECK(ctx.skipped == 1);
    CHECK(ctx.free_count == 3);
    CHECK(mdg_write_gate_count(gate) == 0);
    mdg_write_gate_destroy(gate);
    fixture_destroy(&f);
}

static void test_replay_stops_on_submit(void)
{
    fixture f;
    gate_ctx ctx;
    mdg_write_gate *gate;
    static const int expect[2] = { 1, 2 };

    fixture_init(&f);
    if (!f.async) {
        fixture_destroy(&f);
        return;
    }
    memset(&ctx, 0, sizeof ctx);
    gate = mdg_write_gate_create(f.async);
    CHECK(gate != NULL);
    if (!gate) {
        fixture_destroy(&f);
        return;
    }
    ctx.stop_id = 1;
    CHECK(enqueue_item(gate, &ctx, (mdg_conn_id)0x601, NULL, 0, 1, 16) == 0);
    CHECK(enqueue_item(gate, &ctx, (mdg_conn_id)0x602, NULL, 0, 2, 16) == 0);
    mdg_write_gate_replay(gate);
    CHECK(ctx.order_count == 1 && ctx.order[0] == 1);
    CHECK(mdg_write_gate_count(gate) == 1);
    ctx.stop_id = 0;
    mdg_write_gate_replay(gate);
    CHECK(check_order(&ctx, expect, 2));
    CHECK(mdg_write_gate_count(gate) == 0);
    CHECK(ctx.free_count == 2);
    mdg_write_gate_destroy(gate);
    fixture_destroy(&f);
}

static int keys_have(const mdg_async_key *keys, size_t n, uint8_t kind,
                     const char *value)
{
    size_t i;

    for (i = 0; i < n; i++) {
        if (keys[i].kind == kind && keys[i].len == strlen(value) &&
            strcmp(keys[i].value, value) == 0)
            return 1;
    }
    return 0;
}

static void test_key_extraction(void)
{
    mdg_session s;
    mdg_async_key keys[MDG_ASYNC_MAX_KEYS];
    sp_node *root = NULL;
    size_t n;

    memset(&s, 0, sizeof s);
    snprintf(s.bare, sizeof s.bare, "alice@example.test");
    snprintf(s.full, sizeof s.full, "alice@example.test/r1");

    n = mdg_write_keys_for_stanza(&s, NULL, keys);
    CHECK(n == 1);
    CHECK(keys_have(keys, n, MDG_ASYNC_KEY_ACCOUNT, "alice@example.test"));

    {
        static const char xml[] =
            "<message to='bob@example.test/x'><body>x</body></message>";

        CHECK(mdg_sp_parse_stanza(xml, sizeof xml - 1, &root) == MDG_SG_OK &&
              root != NULL);
    }
    n = mdg_write_keys_for_stanza(&s, root, keys);
    CHECK(n == 3);
    CHECK(keys_have(keys, n, MDG_ASYNC_KEY_ACCOUNT, "alice@example.test"));
    CHECK(keys_have(keys, n, MDG_ASYNC_KEY_ACCOUNT, "bob@example.test"));
    CHECK(keys_have(keys, n, MDG_ASYNC_KEY_ROOM, "bob@example.test"));
    mdg_sp_free(root);
    root = NULL;

    {
        static const char xml[] = "<iq type='get' id='q1'/>";

        CHECK(mdg_sp_parse_stanza(xml, sizeof xml - 1, &root) == MDG_SG_OK &&
              root != NULL);
    }
    n = mdg_write_keys_for_stanza(&s, root, keys);
    CHECK(n == 1);
    mdg_sp_free(root);
    root = NULL;

    {
        static const char xml[] =
            "<presence to='not a jid!!!'/>";

        CHECK(mdg_sp_parse_stanza(xml, sizeof xml - 1, &root) == MDG_SG_OK &&
              root != NULL);
    }
    n = mdg_write_keys_for_stanza(&s, root, keys);
    CHECK(n == 1);
    mdg_sp_free(root);
    CHECK(mdg_write_keys_for_stanza(NULL, NULL, keys) == 0);
}

static sp_node *parse_gate_xml(const char *xml)
{
    sp_node *root = NULL;

    if (mdg_sp_parse_stanza(xml, strlen(xml), &root) != MDG_SG_OK)
        return NULL;
    return root;
}

static uint64_t fixture_add_write_keys(fixture *f, mdg_conn_id conn,
                                       const mdg_async_key *keys,
                                       size_t key_count)
{
    sp_node *root = NULL;
    uint64_t token;
    static const char xml[] =
        "<iq type='set' id='w1'><q xmlns='urn:mdg:test'/></iq>";

    if (mdg_sp_parse_stanza(xml, sizeof xml - 1, &root) != MDG_SG_OK ||
        !root)
        return 0;
    token = mdg_async_test_add_pending(
        f->async, &g_pending_write_desc, conn, 1, "alice@example.test",
        "alice@example.test/r1", root, keys, key_count, NULL, NULL);
    mdg_sp_free(root);
    return token;
}

static void make_gate_session(mdg_session *s, const char *local,
                              const char *domain, const char *resource,
                              int *conn_marker)
{
    memset(s, 0, sizeof *s);
    s->conn = (mdg_conn_token)conn_marker;
    snprintf(s->localpart, sizeof s->localpart, "%s", local);
    snprintf(s->domain, sizeof s->domain, "%s", domain);
    snprintf(s->resource, sizeof s->resource, "%s", resource);
    snprintf(s->bare, sizeof s->bare, "%s@%s", local, domain);
    snprintf(s->full, sizeof s->full, "%s@%s/%s", local, domain, resource);
    s->active = 1;
}

static void muc_join_locked(mdg_muc *muc, const mdg_session *s,
                            const char *room, const char *nick)
{
    char xml[512];
    sp_node *root;
    mdg_out out;

    snprintf(xml, sizeof xml,
             "<presence to='%s/%s'>"
             "<x xmlns='http://jabber.org/protocol/muc'/></presence>",
             room, nick);
    root = parse_gate_xml(xml);
    CHECK(root != NULL);
    if (!root)
        return;
    memset(&out, 0, sizeof out);
    CHECK(mdg_muc_handle_presence(muc, s, root, &out) == 0);
    CHECK(out.count >= 1);
    mdg_out_free(&out);
    mdg_sp_free(root);
}

static void test_muc_event_keys(void)
{
    fixture f;
    mdg_mam mam;
    mdg_muc muc;
    mdg_session alice;
    mdg_session bob;
    mdg_async_key keys[MDG_ASYNC_MAX_KEYS];
    sp_node *root = NULL;
    size_t n;
    int conn_alice = 0;
    int conn_bob = 0;
    static const char *mam_xmls[] = {
        "<iq type='get' id='m1'><query xmlns='urn:xmpp:mam:2'/></iq>",
        "<iq type='get' id='m2'><metadata xmlns='urn:xmpp:mam:2'/></iq>",
        "<iq type='set' id='m3'><prefs xmlns='urn:xmpp:mam:2'/></iq>"
    };
    size_t i;

    fixture_init(&f);
    if (!f.store) {
        fixture_destroy(&f);
        return;
    }
    make_gate_session(&alice, "alice", "example.test", "r1", &conn_alice);
    make_gate_session(&bob, "bob", "example.test", "r1", &conn_bob);
    mdg_mam_init(&mam, f.store);
    mdg_muc_init(&muc, f.store, &mam, "example.test",
                 "conference.example.test");
    muc_join_locked(&muc, &alice, "r1@conference.example.test", "n1");
    muc_join_locked(&muc, &alice, "r2@conference.example.test", "n1");

    /* Room-targeted stanza: sender account + addressed account/room. */
    root = parse_gate_xml(
        "<message to='r1@conference.example.test/n1' type='groupchat'>"
        "<body>x</body></message>");
    CHECK(root != NULL);
    if (root) {
        n = mdg_write_keys_for_event(&muc, &alice, root, keys);
        CHECK(n == 3);
        CHECK(keys_have(keys, n, MDG_ASYNC_KEY_ACCOUNT,
                        "alice@example.test"));
        CHECK(keys_have(keys, n, MDG_ASYNC_KEY_ACCOUNT,
                        "r1@conference.example.test"));
        CHECK(keys_have(keys, n, MDG_ASYNC_KEY_ROOM,
                        "r1@conference.example.test"));
        CHECK(!keys_have(keys, n, MDG_ASYNC_KEY_ROOM,
                         "r2@conference.example.test"));
        mdg_sp_free(root);
        root = NULL;
    }
    /* Addressed bare equal to the sender account dedupes account keys. */
    root = parse_gate_xml("<message to='alice@example.test'/>");
    CHECK(root != NULL);
    if (root) {
        n = mdg_write_keys_for_stanza(&alice, root, keys);
        CHECK(n == 2);
        CHECK(keys_have(keys, n, MDG_ASYNC_KEY_ACCOUNT,
                        "alice@example.test"));
        CHECK(keys_have(keys, n, MDG_ASYNC_KEY_ROOM, "alice@example.test"));
        mdg_sp_free(root);
        root = NULL;
    }

    /* MAM IQ direct query/metadata/prefs adds the archive key. */
    for (i = 0; i < sizeof mam_xmls / sizeof mam_xmls[0]; i++) {
        root = parse_gate_xml(mam_xmls[i]);
        CHECK(root != NULL);
        if (!root)
            continue;
        n = mdg_write_keys_for_stanza(&alice, root, keys);
        CHECK(n == 2);
        CHECK(keys_have(keys, n, MDG_ASYNC_KEY_ACCOUNT,
                        "alice@example.test"));
        CHECK(keys_have(keys, n, MDG_ASYNC_KEY_ARCHIVE, ""));
        n = mdg_write_keys_for_event(&muc, &alice, root, keys);
        CHECK(n == 2);
        CHECK(keys_have(keys, n, MDG_ASYNC_KEY_ARCHIVE, ""));
        mdg_sp_free(root);
        root = NULL;
    }
    {
        static const char *non_mam[] = {
            "<iq type='get' id='n1'><query xmlns='urn:other'/></iq>",
            "<iq type='get' id='n2'><foo>"
            "<query xmlns='urn:xmpp:mam:2'/></foo></iq>"
        };

        for (i = 0; i < sizeof non_mam / sizeof non_mam[0]; i++) {
            root = parse_gate_xml(non_mam[i]);
            CHECK(root != NULL);
            if (!root)
                continue;
            n = mdg_write_keys_for_stanza(&alice, root, keys);
            CHECK(n == 1);
            CHECK(keys_have(keys, n, MDG_ASYNC_KEY_ACCOUNT,
                            "alice@example.test"));
            mdg_sp_free(root);
            root = NULL;
        }
    }

    /* Global unavailable and close events add occupied room keys. */
    root = parse_gate_xml("<presence type='unavailable'/>");
    CHECK(root != NULL);
    if (root) {
        n = mdg_write_keys_for_event(&muc, &alice, root, keys);
        CHECK(n == 3);
        CHECK(keys_have(keys, n, MDG_ASYNC_KEY_ACCOUNT,
                        "alice@example.test"));
        CHECK(keys_have(keys, n, MDG_ASYNC_KEY_ROOM,
                        "r1@conference.example.test"));
        CHECK(keys_have(keys, n, MDG_ASYNC_KEY_ROOM,
                        "r2@conference.example.test"));
        mdg_sp_free(root);
        root = NULL;
    }
    /* A MUC-targeted unavailable is not a global unavailable event. */
    root = parse_gate_xml(
        "<presence type='unavailable' "
        "to='r1@conference.example.test/n1'/>");
    CHECK(root != NULL);
    if (root) {
        n = mdg_write_keys_for_event(&muc, &alice, root, keys);
        CHECK(n == 3);
        CHECK(!keys_have(keys, n, MDG_ASYNC_KEY_ROOM,
                         "r2@conference.example.test"));
        mdg_sp_free(root);
        root = NULL;
    }
    n = mdg_write_keys_for_event(&muc, &alice, NULL, keys);
    CHECK(n == 3);
    CHECK(keys_have(keys, n, MDG_ASYNC_KEY_ACCOUNT, "alice@example.test"));
    CHECK(keys_have(keys, n, MDG_ASYNC_KEY_ROOM,
                    "r1@conference.example.test"));
    CHECK(keys_have(keys, n, MDG_ASYNC_KEY_ROOM,
                    "r2@conference.example.test"));
    n = mdg_write_keys_for_event(&muc, &bob, NULL, keys);
    CHECK(n == 1);
    CHECK(keys_have(keys, n, MDG_ASYNC_KEY_ACCOUNT, "bob@example.test"));

    /* More than four keys collapses the whole set to GLOBAL. */
    muc_join_locked(&muc, &alice, "r3@conference.example.test", "n1");
    muc_join_locked(&muc, &alice, "r4@conference.example.test", "n1");
    n = mdg_write_keys_for_event(&muc, &alice, NULL, keys);
    CHECK(n == 1);
    CHECK(keys[0].kind == MDG_ASYNC_KEY_GLOBAL);
    CHECK(keys[0].len == 0);
    /* A non-global stanza still carries its normal keys only. */
    root = parse_gate_xml(
        "<message to='r1@conference.example.test/n1' type='groupchat'>"
        "<body>x</body></message>");
    CHECK(root != NULL);
    if (root) {
        n = mdg_write_keys_for_event(&muc, &alice, root, keys);
        CHECK(n == 3);
        CHECK(keys[0].kind != MDG_ASYNC_KEY_GLOBAL);
        CHECK(keys_have(keys, n, MDG_ASYNC_KEY_ROOM,
                        "r1@conference.example.test"));
        mdg_sp_free(root);
        root = NULL;
    }

    /* Bind authcid/domain yields one account key. */
    n = mdg_write_keys_for_bind("alice", "example.test", keys);
    CHECK(n == 1);
    CHECK(keys_have(keys, n, MDG_ASYNC_KEY_ACCOUNT, "alice@example.test"));
    CHECK(mdg_write_keys_for_bind(NULL, "example.test", keys) == 0);
    CHECK(mdg_write_keys_for_bind("alice", NULL, keys) == 0);
    CHECK(mdg_write_keys_for_bind("", "example.test", keys) == 0);
    CHECK(mdg_write_keys_for_bind("alice", "", keys) == 0);

    mdg_muc_destroy(&muc);
    fixture_destroy(&f);
}

static void test_keyed_archive_key_blocks_mam_only(void)
{
    fixture f;
    gate_ctx ctx;
    mdg_write_gate *gate;
    mdg_async_key archive_key;
    mdg_async_key room_key;
    mdg_async_key account_key;
    mdg_session alice;
    sp_node *mam_root = NULL;
    sp_node *room_root = NULL;
    mdg_async_key mam_keys[MDG_ASYNC_MAX_KEYS];
    mdg_async_key room_msg_keys[MDG_ASYNC_MAX_KEYS];
    size_t n;
    uint64_t t1;
    uint64_t t2;
    int conn_alice = 0;
    static const int expect_room[1] = { 1 };
    static const int expect_both[2] = { 1, 2 };

    fixture_init(&f);
    if (!f.async) {
        fixture_destroy(&f);
        return;
    }
    memset(&ctx, 0, sizeof ctx);
    gate = mdg_write_gate_create(f.async);
    CHECK(gate != NULL);
    if (!gate) {
        fixture_destroy(&f);
        return;
    }
    make_key(&archive_key, MDG_ASYNC_KEY_ARCHIVE, "");
    make_key(&room_key, MDG_ASYNC_KEY_ROOM, "room@conference.example.test");
    make_key(&account_key, MDG_ASYNC_KEY_ACCOUNT, "alice@example.test");
    make_gate_session(&alice, "alice", "example.test", "r1", &conn_alice);
    mam_root = parse_gate_xml(
        "<iq type='get' id='mq'><query xmlns='urn:xmpp:mam:2'/></iq>");
    room_root = parse_gate_xml(
        "<message to='room@conference.example.test/n1' type='groupchat'>"
        "<body>x</body></message>");
    CHECK(mam_root != NULL && room_root != NULL);
    n = mdg_write_keys_for_stanza(&alice, mam_root, mam_keys);
    CHECK(n == 2);
    CHECK(keys_have(mam_keys, n, MDG_ASYNC_KEY_ARCHIVE, ""));
    n = mdg_write_keys_for_stanza(&alice, room_root, room_msg_keys);
    CHECK(n == 3);
    CHECK(!keys_have(room_msg_keys, n, MDG_ASYNC_KEY_ARCHIVE, ""));

    t1 = fixture_add_write_keys(&f, (mdg_conn_id)0x90, &archive_key, 1);
    CHECK(t1 != 0);
    CHECK(mdg_write_gate_blocked(gate, mam_keys, 2) == 1);
    CHECK(mdg_write_gate_blocked(gate, room_msg_keys, 3) == 0);
    CHECK(mdg_write_gate_blocked(gate, &room_key, 1) == 0);
    CHECK(mdg_write_gate_blocked(gate, &account_key, 1) == 0);
    CHECK(mdg_write_gate_blocked(gate, NULL, 0) == 0);

    /* Unrelated room action dispatches while archive write is pending. */
    CHECK(enqueue_item(gate, &ctx, (mdg_conn_id)0x91, &room_key, 1, 1, 64) ==
          0);
    mdg_write_gate_replay(gate);
    CHECK(check_order(&ctx, expect_room, 1));
    CHECK(mdg_write_gate_count(gate) == 0);

    /* MAM IQ action waits for the archive key. */
    CHECK(enqueue_item(gate, &ctx, (mdg_conn_id)0x92, mam_keys, 2, 2, 64) ==
          0);
    mdg_write_gate_replay(gate);
    CHECK(ctx.order_count == 1);
    CHECK(mdg_write_gate_count(gate) == 1);

    /* Two pending ARCHIVE writes may coexist; both keep the key. */
    t2 = fixture_add_write_keys(&f, (mdg_conn_id)0x93, &archive_key, 1);
    CHECK(t2 != 0);
    CHECK(mdg_async_writes_pending(f.async) == 2);
    fixture_complete(&f, t1);
    CHECK(mdg_async_writes_pending(f.async) == 1);
    CHECK(mdg_async_keys_blocked(f.async, mam_keys, 2) == 1);
    mdg_write_gate_replay(gate);
    CHECK(ctx.order_count == 1);
    fixture_complete(&f, t2);
    CHECK(mdg_async_writes_pending(f.async) == 0);
    CHECK(mdg_async_keys_blocked(f.async, mam_keys, 2) == 0);
    mdg_write_gate_replay(gate);
    CHECK(check_order(&ctx, expect_both, 2));
    CHECK(mdg_write_gate_count(gate) == 0);
    CHECK(ctx.free_count == 2);

    mdg_sp_free(mam_root);
    mdg_sp_free(room_root);
    mdg_write_gate_destroy(gate);
    fixture_destroy(&f);
}

int main(void)
{
    if (xp_io_global_init() != 0) {
        fprintf(stderr, "FAIL: platform I/O init failed\n");
        return 1;
    }
    test_keyed_gate_blocks_conflicts_not_unrelated();
    test_expired_write_still_blocks_same_key();
    test_keyed_mode_blocks_only_conflicts();
    test_overflow_fails_closed();
    test_stale_action_skipped();
    test_replay_stops_on_submit();
    test_key_extraction();
    test_muc_event_keys();
    test_keyed_archive_key_blocks_mam_only();
    xp_io_global_cleanup();
    if (g_failures) {
        fprintf(stderr, "mdg_unit_write_gate: %d failure(s)\n", g_failures);
        return 1;
    }
    return 0;
}
