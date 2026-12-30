#include "mdg_stanza.h"
#include "mdg_worker_msg.h"
#include "regionq.h"
#include "stanza_generator.h"
#include "stanza_parser.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__SANITIZE_ADDRESS__)
#include <sanitizer/asan_interface.h>
#define MDG_TEST_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#include <sanitizer/asan_interface.h>
#define MDG_TEST_ASAN 1
#endif
#endif

static int g_failures = 0;

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            g_failures++;                                                     \
        }                                                                     \
    } while (0)

#define CHECK_STR(actual, expected)                                           \
    do {                                                                      \
        const char *a_ = (actual);                                            \
        const char *e_ = (expected);                                          \
        if (!a_ || strcmp(a_, e_) != 0) {                                     \
            fprintf(stderr,                                                   \
                    "FAIL %s:%d: %s == \"%s\", expected \"%s\"\n", __FILE__,  \
                    __LINE__, #actual, a_ ? a_ : "(null)", e_);               \
            g_failures++;                                                     \
        }                                                                     \
    } while (0)

#define STREAM_HDR                                                            \
    "<stream:stream xmlns:stream='http://etherx.jabber.org/streams'"          \
    " xmlns='jabber:client' version='1.0'>"

static int feed_parse(const char *stanza_xml, sp_event_fn cb, void *ud)
{
    sp_parser *p = sp_parser_create(cb, ud);
    int ok = 0;

    if (!p) {
        return -1;
    }
    if (sp_parser_feed(p, (const unsigned char *)STREAM_HDR,
                       strlen(STREAM_HDR)) == SP_FEED_OK &&
        sp_parser_feed(p, (const unsigned char *)stanza_xml,
                       strlen(stanza_xml)) == SP_FEED_OK) {
        ok = 1;
    }
    sp_parser_destroy(p);
    return ok ? 0 : -1;
}

typedef struct {
    sp_node *tree;
    int saw_stanza;
    int saw_error;
} capture_ctx;

static int capture_cb(void *ud, const sp_event *ev)
{
    capture_ctx *ctx = ud;

    if (ev->kind == SP_EV_ERROR) {
        ctx->saw_error++;
        return 0;
    }
    if (ev->kind != SP_EV_STANZA) {
        return 0;
    }
    ctx->saw_stanza++;
    if (!ctx->tree) {
        if (mdg_sp_clone(ev->root, &ctx->tree) != MDG_SG_OK) {
            ctx->tree = NULL;
        }
    }
    return 0;
}

static sp_node *parse_sp(const char *xml)
{
    capture_ctx ctx;

    memset(&ctx, 0, sizeof ctx);
    if (feed_parse(xml, capture_cb, &ctx) != 0 || ctx.saw_error ||
        ctx.saw_stanza != 1 || !ctx.tree) {
        mdg_sp_free(ctx.tree);
        return NULL;
    }
    return ctx.tree;
}

static int generate_tree(const sg_node *tree, char *buf, size_t cap,
                         size_t *len)
{
    sg_buffer b;

    b.data = buf;
    b.len = 0;
    b.cap = cap;
    if (sg_other_top(&b, tree) != SG_OK || b.len + 1 > cap) {
        return -1;
    }
    buf[b.len] = '\0';
    *len = b.len;
    return 0;
}

static int layout_ok(void)
{
    return sizeof(mdg_wm_hdr) == 24 && offsetof(mdg_wm_hdr, conn) == 8 &&
           sizeof(mdg_wm) % 8 == 0 && offsetof(mdg_wm, u) % 8 == 0;
}

static void test_layout_and_conn_messages(void)
{
    rq_arena *arena;
    mdg_wm *msg = NULL;
    mdg_wm *sentinel = (mdg_wm *)&g_failures;
    intptr_t sock;

    CHECK(layout_ok());

    arena = rq_arena_new(1024);
    CHECK(arena != NULL);
    if (!arena) {
        return;
    }

    CHECK(mdg_wm_conn_open_create(arena, 2, 0x1122334455667788ULL, 42,
                                  &msg) == MDG_WM_OK);
    CHECK(msg != NULL);
    if (msg) {
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);
        CHECK(msg->hdr.kind == MDG_WM_CONN_OPEN);
        CHECK(msg->hdr.worker == 2);
        CHECK(msg->hdr.conn == 0x1122334455667788ULL);
        CHECK(msg->hdr.size == sizeof(mdg_wm));
        CHECK(mdg_wm_conn_open_sock(msg) == 42);
        sock = mdg_wm_conn_open_take_sock(msg);
        CHECK(sock == 42);
        CHECK(mdg_wm_conn_open_sock(msg) == MDG_WM_SOCK_NONE);
        CHECK(mdg_wm_conn_open_take_sock(msg) == MDG_WM_SOCK_NONE);
        /* Consumed socket fails validation (cannot be adopted twice). */
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
        CHECK(mdg_wm_stanza_root(msg) == NULL);
        CHECK(mdg_wm_bind_req_authcid(msg) == NULL);
        CHECK(mdg_wm_bind_resp_status(msg) == MDG_WM_BIND_STATUS_COUNT);
        CHECK(mdg_wm_stop_reason_get(msg) == MDG_WM_STOP_REASON_COUNT);
        {
            uint32_t n = 99;
            CHECK(mdg_wm_delivery_items(msg, &n) == NULL);
            CHECK(n == 0);
        }
    }
    rq_reset(arena);

    /* Invalid arguments leave *out cleared. */
    msg = sentinel;
    CHECK(mdg_wm_conn_open_create(arena, 0, 0, 7, &msg) ==
          MDG_WM_ERR_INVALID);
    CHECK(msg == NULL);
    msg = sentinel;
    CHECK(mdg_wm_conn_open_create(arena, 0, 1, MDG_WM_SOCK_NONE, &msg) ==
          MDG_WM_ERR_INVALID);
    CHECK(msg == NULL);
    msg = sentinel;
    CHECK(mdg_wm_conn_open_create(NULL, 0, 1, 7, &msg) == MDG_WM_ERR_INVALID);
    CHECK(msg == NULL);
    CHECK(mdg_wm_conn_open_create(arena, 0, 1, 7, NULL) == MDG_WM_ERR_INVALID);
    rq_reset(arena);

    msg = NULL;
    CHECK(mdg_wm_conn_ready_create(arena, 0, 7, &msg) == MDG_WM_OK);
    CHECK(msg != NULL);
    if (msg) {
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);
        CHECK(msg->hdr.kind == MDG_WM_CONN_READY);
        CHECK(msg->hdr.worker == 0);
        CHECK(msg->hdr.conn == 7);
        CHECK(msg->hdr.size == sizeof(mdg_wm));
        CHECK(mdg_wm_conn_open_sock(msg) == MDG_WM_SOCK_NONE);
        CHECK(mdg_wm_conn_open_take_sock(msg) == MDG_WM_SOCK_NONE);
        /* Reserved field corruption is rejected. */
        msg->u.conn_ready.reserved = 1;
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
        msg->u.conn_ready.reserved = 0;
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);
    }
    msg = sentinel;
    CHECK(mdg_wm_conn_ready_create(arena, 0, MDG_WM_CONN_NONE, &msg) ==
          MDG_WM_ERR_INVALID);
    CHECK(msg == NULL);
    rq_arena_destroy(arena);
    /* Arena reset/destroy poison the message (ASan diagnoses stale use). */
#ifdef MDG_TEST_ASAN
    if (msg) {
        CHECK(__asan_address_is_poisoned(msg) != 0);
    }
#endif
}

static void test_stanza_message(void)
{
    sp_node *src;
    rq_arena *arena;
    mdg_wm *msg = NULL;
    const sg_node *root;
    const sg_node *saved_root;
    char buf[1024];
    size_t len = 0;

    src = parse_sp("<message from='a@example.test/r' to='b@example.test'>"
                   "<body>hello</body></message>");
    CHECK(src != NULL);
    if (!src) {
        return;
    }
    arena = rq_arena_new(4096);
    CHECK(arena != NULL);
    if (!arena) {
        mdg_sp_free(src);
        return;
    }

    CHECK(mdg_wm_stanza_create(arena, 1, 9, src, NULL, &msg) == MDG_WM_OK);
    CHECK(msg != NULL);
    if (msg) {
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);
        CHECK(msg->hdr.kind == MDG_WM_STANZA);
        CHECK(msg->hdr.worker == 1);
        CHECK(msg->hdr.conn == 9);
        CHECK(msg->hdr.size == sizeof(mdg_wm));
        root = mdg_wm_stanza_root(msg);
        CHECK(root != NULL);
        if (root) {
            CHECK(generate_tree(root, buf, sizeof buf, &len) == 0);
            CHECK(strstr(buf, "<message") != NULL);
            CHECK(strstr(buf, "<body>hello</body>") != NULL);
        }
        /* Accessors are kind-specific. */
        CHECK(mdg_wm_conn_open_sock(msg) == MDG_WM_SOCK_NONE);
        CHECK(mdg_wm_bind_req_authcid(msg) == NULL);
        /* Validation catches a cleared tree pointer. */
        msg->u.stanza.root = NULL;
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
        msg->u.stanza.root = root;
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);
    }

    /* override_from is applied through mdg_sg_from_sp_a. */
    rq_reset(arena);
    msg = NULL;
    CHECK(mdg_wm_stanza_create(arena, 1, 9, src, "bound@example.test/res",
                               &msg) == MDG_WM_OK);
    CHECK(msg != NULL);
    if (msg) {
        root = mdg_wm_stanza_root(msg);
        CHECK(root != NULL);
        if (root) {
            CHECK(generate_tree(root, buf, sizeof buf, &len) == 0);
            CHECK(strstr(buf, "from=\"bound@example.test/res\"") != NULL);
        }
    }

    /* Invalid arguments. */
    msg = (mdg_wm *)&g_failures;
    CHECK(mdg_wm_stanza_create(arena, 1, 9, NULL, NULL, &msg) ==
          MDG_WM_ERR_INVALID);
    CHECK(msg == NULL);
    msg = (mdg_wm *)&g_failures;
    CHECK(mdg_wm_stanza_create(arena, 1, MDG_WM_CONN_NONE, src, NULL, &msg) ==
          MDG_WM_ERR_INVALID);
    CHECK(msg == NULL);
    CHECK(mdg_wm_stanza_create(NULL, 1, 9, src, NULL, &msg) ==
          MDG_WM_ERR_INVALID);

    /* Allocation failure injection: envelope allocation and tree build. */
    rq_reset(arena);
    msg = (mdg_wm *)&g_failures;
    mdg_wm_test_fail_alloc_after(0);
    CHECK(mdg_wm_stanza_create(arena, 1, 9, src, NULL, &msg) ==
          MDG_WM_ERR_NOMEM);
    CHECK(msg == NULL);
    mdg_wm_test_fail_alloc_after(-1);
    CHECK(rq_used(arena) == 0);

    mdg_sg_test_fail_arena_alloc_after(0);
    CHECK(mdg_wm_stanza_create(arena, 1, 9, src, NULL, &msg) ==
          MDG_WM_ERR_NOMEM);
    CHECK(msg == NULL);
    mdg_sg_test_fail_arena_alloc_after(-1);
    CHECK(rq_used(arena) > 0);

    /* Poison check for envelope and arena-owned tree after reset. */
    rq_reset(arena);
    msg = NULL;
    CHECK(mdg_wm_stanza_create(arena, 1, 9, src, NULL, &msg) == MDG_WM_OK);
    if (msg) {
        saved_root = mdg_wm_stanza_root(msg);
        rq_reset(arena);
#ifdef MDG_TEST_ASAN
        CHECK(__asan_address_is_poisoned(msg) != 0);
        if (saved_root) {
            CHECK(__asan_address_is_poisoned(saved_root) != 0);
        }
#endif
        (void)saved_root;
    }
    mdg_sp_free(src);
    rq_arena_destroy(arena);
}

static void test_close_drain_stop_messages(void)
{
    rq_arena *arena;
    mdg_wm *msg = NULL;
    int i;

    arena = rq_arena_new(1024);
    CHECK(arena != NULL);
    if (!arena) {
        return;
    }

    for (i = 0; i < (int)MDG_WM_CLOSE_REASON_COUNT; i++) {
        rq_reset(arena);
        msg = NULL;
        CHECK(mdg_wm_conn_close_create(arena, 4, 55,
                                       (mdg_wm_close_reason)i, &msg) ==
              MDG_WM_OK);
        CHECK(msg != NULL);
        if (msg) {
            CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);
            CHECK(msg->hdr.kind == MDG_WM_CONN_CLOSE);
            CHECK(msg->hdr.worker == 4);
            CHECK(msg->hdr.conn == 55);
            CHECK(mdg_wm_conn_close_reason(msg) == (mdg_wm_close_reason)i);
        }
    }
    rq_reset(arena);
    msg = (mdg_wm *)&g_failures;
    CHECK(mdg_wm_conn_close_create(arena, 4, 55,
                                   (mdg_wm_close_reason)99, &msg) ==
          MDG_WM_ERR_INVALID);
    CHECK(msg == NULL);
    msg = (mdg_wm *)&g_failures;
    CHECK(mdg_wm_conn_close_create(arena, 4, MDG_WM_CONN_NONE,
                                   MDG_WM_CLOSE_NORMAL, &msg) ==
          MDG_WM_ERR_INVALID);
    CHECK(msg == NULL);

    msg = NULL;
    CHECK(mdg_wm_conn_close_create(arena, 4, 55, MDG_WM_CLOSE_ERROR, &msg) ==
          MDG_WM_OK);
    if (msg) {
        uint32_t saved = msg->u.conn_close.reason;
        msg->u.conn_close.reason = 99;
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
        msg->u.conn_close.reason = saved;
        msg->u.conn_close.flags = 1;
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
        msg->u.conn_close.flags = 0;
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);
    }

    rq_reset(arena);
    msg = NULL;
    CHECK(mdg_wm_drain_start_create(arena, 3, 77, &msg) == MDG_WM_OK);
    CHECK(msg != NULL);
    if (msg) {
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);
        CHECK(msg->hdr.kind == MDG_WM_DRAIN_START);
        CHECK(msg->hdr.worker == 3);
        CHECK(msg->hdr.conn == 77);
        msg->u.drain_start.flags = 1;
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
        msg->u.drain_start.flags = 0;
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);
    }
    msg = (mdg_wm *)&g_failures;
    CHECK(mdg_wm_drain_start_create(arena, 3, MDG_WM_CONN_NONE, &msg) ==
          MDG_WM_ERR_INVALID);
    CHECK(msg == NULL);

    rq_reset(arena);
    msg = NULL;
    CHECK(mdg_wm_stop_create(arena, 1, MDG_WM_STOP_GRACEFUL, &msg) ==
          MDG_WM_OK);
    CHECK(msg != NULL);
    if (msg) {
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);
        CHECK(msg->hdr.kind == MDG_WM_STOP);
        CHECK(msg->hdr.worker == 1);
        CHECK(msg->hdr.conn == MDG_WM_CONN_NONE);
        CHECK(mdg_wm_stop_reason_get(msg) == MDG_WM_STOP_GRACEFUL);
        msg->u.stop.reason = 99;
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
        msg->u.stop.reason = MDG_WM_STOP_FORCE;
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);
        msg->u.stop.flags = 2;
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
        msg->u.stop.flags = 0;
        msg->hdr.conn = 1;
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
        msg->hdr.conn = MDG_WM_CONN_NONE;
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);
    }
    msg = (mdg_wm *)&g_failures;
    CHECK(mdg_wm_stop_create(arena, 1, (mdg_wm_stop_reason)42, &msg) ==
          MDG_WM_ERR_INVALID);
    CHECK(msg == NULL);

    rq_arena_destroy(arena);
}

static void test_bind_messages(void)
{
    rq_arena *arena;
    mdg_wm *msg = NULL;
    char longstr[MDG_WM_MAX_STRING + 8];
    char *base;
    char saved_char;

    memset(longstr, 'a', sizeof longstr - 1);
    longstr[sizeof longstr - 1] = '\0';

    arena = rq_arena_new(4096);
    CHECK(arena != NULL);
    if (!arena) {
        return;
    }

    CHECK(mdg_wm_bind_req_create(arena, 5, 11, "alice", "phone", &msg) ==
          MDG_WM_OK);
    CHECK(msg != NULL);
    if (msg) {
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);
        CHECK(msg->hdr.kind == MDG_WM_BIND_REQ);
        CHECK(msg->hdr.worker == 5);
        CHECK(msg->hdr.conn == 11);
        CHECK(msg->hdr.size ==
              sizeof(mdg_wm) + 6 + 6); /* "alice\0" + "phone\0" */
        CHECK_STR(mdg_wm_bind_req_authcid(msg), "alice");
        CHECK_STR(mdg_wm_bind_req_resource(msg), "phone");
        CHECK(msg->u.bind_req.authcid_off >= sizeof(mdg_wm));
        CHECK(msg->u.bind_req.resource_off >= sizeof(mdg_wm));
        CHECK(mdg_wm_bind_resp_status(msg) == MDG_WM_BIND_STATUS_COUNT);
        CHECK(mdg_wm_bind_resp_jid(msg) == NULL);

        base = (char *)msg;
        saved_char = base[msg->u.bind_req.authcid_off +
                          msg->u.bind_req.authcid_len];
        base[msg->u.bind_req.authcid_off + msg->u.bind_req.authcid_len] = 'x';
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
        CHECK(mdg_wm_bind_req_authcid(msg) == NULL);
        base[msg->u.bind_req.authcid_off + msg->u.bind_req.authcid_len] =
            saved_char;
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);

        base[msg->u.bind_req.authcid_off + 1] = '\0';
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
        base[msg->u.bind_req.authcid_off + 1] = 'l';
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);

        /* Oversized declared size with trailing bytes is rejected. */
        {
            uint32_t saved = msg->hdr.size;

            msg->hdr.size = saved + 1;
            CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
            msg->hdr.size = saved;
            CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);
        }

        /* Malformed offsets and lengths. */
        {
            uint32_t off = msg->u.bind_req.authcid_off;
            uint32_t len = msg->u.bind_req.authcid_len;
            uint32_t roff = msg->u.bind_req.resource_off;
            uint32_t rlen = msg->u.bind_req.resource_len;

            msg->u.bind_req.resource_off = off;
            CHECK(mdg_wm_validate(msg, rq_used(arena)) ==
                  MDG_WM_ERR_INVALID);
            msg->u.bind_req.resource_off = roff;

            msg->u.bind_req.authcid_off = (uint32_t)msg->hdr.size;
            CHECK(mdg_wm_validate(msg, rq_used(arena)) ==
                  MDG_WM_ERR_INVALID);
            msg->u.bind_req.authcid_off = (uint32_t)(sizeof(mdg_wm) - 1);
            CHECK(mdg_wm_validate(msg, rq_used(arena)) ==
                  MDG_WM_ERR_INVALID);
            msg->u.bind_req.authcid_off = off;
            msg->u.bind_req.authcid_len = msg->hdr.size;
            CHECK(mdg_wm_validate(msg, rq_used(arena)) ==
                  MDG_WM_ERR_INVALID);
            msg->u.bind_req.authcid_off = (uint32_t)msg->hdr.size - 1;
            msg->u.bind_req.authcid_len = 1;
            CHECK(mdg_wm_validate(msg, rq_used(arena)) ==
                  MDG_WM_ERR_INVALID);
            msg->u.bind_req.authcid_off = off;
            msg->u.bind_req.authcid_len = len;

            msg->u.bind_req.resource_len = msg->hdr.size;
            CHECK(mdg_wm_validate(msg, rq_used(arena)) ==
                  MDG_WM_ERR_INVALID);
            msg->u.bind_req.resource_off = roff;
            msg->u.bind_req.resource_len = rlen;
            msg->u.bind_req.resource_len = 0;
            msg->u.bind_req.resource_off = roff;
            CHECK(mdg_wm_validate(msg, rq_used(arena)) ==
                  MDG_WM_ERR_INVALID);
            msg->u.bind_req.resource_off = roff;
            msg->u.bind_req.resource_len = rlen;
            CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);
        }
    }

    /* Absent resource is encoded as off=0/len=0. */
    rq_reset(arena);
    msg = NULL;
    CHECK(mdg_wm_bind_req_create(arena, 5, 11, "alice", NULL, &msg) ==
          MDG_WM_OK);
    CHECK(msg != NULL);
    if (msg) {
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);
        CHECK_STR(mdg_wm_bind_req_authcid(msg), "alice");
        CHECK(mdg_wm_bind_req_resource(msg) == NULL);
        CHECK(msg->u.bind_req.resource_off == 0);
        CHECK(msg->u.bind_req.resource_len == 0);
    }
    rq_reset(arena);
    msg = NULL;
    CHECK(mdg_wm_bind_req_create(arena, 5, 11, "alice", "", &msg) ==
          MDG_WM_OK);
    CHECK(msg != NULL);
    if (msg) {
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);
        CHECK(mdg_wm_bind_req_resource(msg) == NULL);
    }

    /* Invalid bind requests. */
    msg = (mdg_wm *)&g_failures;
    CHECK(mdg_wm_bind_req_create(arena, 5, 11, NULL, NULL, &msg) ==
          MDG_WM_ERR_INVALID);
    CHECK(msg == NULL);
    msg = (mdg_wm *)&g_failures;
    CHECK(mdg_wm_bind_req_create(arena, 5, 11, "", NULL, &msg) ==
          MDG_WM_ERR_INVALID);
    CHECK(msg == NULL);
    msg = (mdg_wm *)&g_failures;
    CHECK(mdg_wm_bind_req_create(arena, 5, MDG_WM_CONN_NONE, "alice", NULL,
                                 &msg) == MDG_WM_ERR_INVALID);
    CHECK(msg == NULL);
    msg = (mdg_wm *)&g_failures;
    CHECK(mdg_wm_bind_req_create(arena, 5, 11, longstr, NULL, &msg) ==
          MDG_WM_ERR_INVALID);
    CHECK(msg == NULL);
    msg = (mdg_wm *)&g_failures;
    CHECK(mdg_wm_bind_req_create(arena, 5, 11, "alice", longstr, &msg) ==
          MDG_WM_ERR_INVALID);
    CHECK(msg == NULL);

    /* BIND response success/failure round trips. */
    rq_reset(arena);
    msg = NULL;
    CHECK(mdg_wm_bind_resp_create(arena, 5, 11, MDG_WM_BIND_OK,
                                  "alice@example.test/phone", &msg) ==
          MDG_WM_OK);
    CHECK(msg != NULL);
    if (msg) {
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);
        CHECK(msg->hdr.kind == MDG_WM_BIND_RESP);
        CHECK(msg->hdr.size == sizeof(mdg_wm) + 25);
        CHECK(mdg_wm_bind_resp_status(msg) == MDG_WM_BIND_OK);
        CHECK_STR(mdg_wm_bind_resp_jid(msg), "alice@example.test/phone");
        /* Corrupt JID offset/status. */
        {
            uint32_t off = msg->u.bind_resp.jid_off;
            uint32_t saved = msg->u.bind_resp.status;

            msg->u.bind_resp.jid_off = (uint32_t)msg->hdr.size;
            CHECK(mdg_wm_validate(msg, rq_used(arena)) ==
                  MDG_WM_ERR_INVALID);
            msg->u.bind_resp.jid_off = off;
            msg->u.bind_resp.status = 99;
            CHECK(mdg_wm_validate(msg, rq_used(arena)) ==
                  MDG_WM_ERR_INVALID);
            msg->u.bind_resp.status = MDG_WM_BIND_RESOURCE_CONSTRAINT;
            /* Failure status with a JID is inconsistent. */
            CHECK(mdg_wm_validate(msg, rq_used(arena)) ==
                  MDG_WM_ERR_INVALID);
            msg->u.bind_resp.status = saved;
            CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);
        }
        {
            uint32_t saved = msg->hdr.size;

            msg->hdr.size = saved + 1;
            CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
            msg->hdr.size = saved;
            CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);
        }
    }

    rq_reset(arena);
    msg = NULL;
    CHECK(mdg_wm_bind_resp_create(arena, 5, 11, MDG_WM_BIND_NOT_ALLOWED,
                                  NULL, &msg) == MDG_WM_OK);
    CHECK(msg != NULL);
    if (msg) {
        CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);
        CHECK(msg->hdr.size == sizeof(mdg_wm));
        CHECK(mdg_wm_bind_resp_status(msg) == MDG_WM_BIND_NOT_ALLOWED);
        CHECK(mdg_wm_bind_resp_jid(msg) == NULL);
    }

    msg = (mdg_wm *)&g_failures;
    CHECK(mdg_wm_bind_resp_create(arena, 5, 11, MDG_WM_BIND_OK, NULL,
                                  &msg) == MDG_WM_ERR_INVALID);
    CHECK(msg == NULL);
    msg = (mdg_wm *)&g_failures;
    CHECK(mdg_wm_bind_resp_create(arena, 5, 11, MDG_WM_BIND_OK, "", &msg) ==
          MDG_WM_ERR_INVALID);
    CHECK(msg == NULL);
    msg = (mdg_wm *)&g_failures;
    CHECK(mdg_wm_bind_resp_create(arena, 5, 11, MDG_WM_BIND_NOT_ALLOWED,
                                  "x@y/z", &msg) == MDG_WM_ERR_INVALID);
    CHECK(msg == NULL);
    msg = (mdg_wm *)&g_failures;
    CHECK(mdg_wm_bind_resp_create(arena, 5, 11,
                                  (mdg_wm_bind_status)77, NULL, &msg) ==
          MDG_WM_ERR_INVALID);
    CHECK(msg == NULL);

    /* Envelope allocation failure and small arena. */
    rq_reset(arena);
    msg = (mdg_wm *)&g_failures;
    mdg_wm_test_fail_alloc_after(0);
    CHECK(mdg_wm_bind_req_create(arena, 5, 11, "alice", "phone", &msg) ==
          MDG_WM_ERR_NOMEM);
    CHECK(msg == NULL);
    mdg_wm_test_fail_alloc_after(-1);
    CHECK(rq_used(arena) == 0);
    CHECK(mdg_wm_bind_req_create(arena, 5, 11, "alice", "phone", &msg) ==
          MDG_WM_OK);
    CHECK(msg != NULL);
    {
        rq_arena *tiny = rq_arena_new(64);
        char medium[41];

        memset(medium, 'b', sizeof medium - 1);
        medium[sizeof medium - 1] = '\0';
        CHECK(tiny != NULL);
        if (tiny) {
            /* 48-byte envelope + 41-byte string exceeds 64 bytes. */
            msg = (mdg_wm *)&g_failures;
            CHECK(mdg_wm_bind_req_create(tiny, 5, 11, medium, NULL,
                                         &msg) == MDG_WM_ERR_NOMEM);
            CHECK(msg == NULL);
            /* Prefill so even a fixed message cannot fit. */
            CHECK(rq_alloc(tiny, 32, 8) != NULL);
            msg = (mdg_wm *)&g_failures;
            CHECK(mdg_wm_conn_ready_create(tiny, 0, 1, &msg) ==
                  MDG_WM_ERR_NOMEM);
            CHECK(msg == NULL);
            rq_arena_destroy(tiny);
        }
    }

    rq_arena_destroy(arena);
}

static void test_delivery_message(void)
{
    sp_node *sp1 = NULL;
    sp_node *sp2 = NULL;
    rq_arena *shared_arena;
    rq_arena *arena;
    rq_shared *shared;
    mdg_wm_delivery_item *items;
    sg_node *tree1 = NULL;
    sg_node *tree2 = NULL;
    mdg_wm *msg = NULL;
    const mdg_wm_delivery_item *got;
    uint32_t count = 0;
    uint32_t used;

    sp1 = parse_sp("<message id='m1'><body>one</body></message>");
    sp2 = parse_sp("<presence id='p1'><show>away</show></presence>");
    CHECK(sp1 != NULL && sp2 != NULL);
    if (!sp1 || !sp2) {
        mdg_sp_free(sp1);
        mdg_sp_free(sp2);
        return;
    }
    shared_arena = rq_arena_new(4096);
    arena = rq_arena_new(256);
    CHECK(shared_arena != NULL && arena != NULL);
    if (!shared_arena || !arena) {
        mdg_sp_free(sp1);
        mdg_sp_free(sp2);
        rq_arena_destroy(shared_arena);
        rq_arena_destroy(arena);
        return;
    }

    items = rq_alloc(shared_arena, 2 * sizeof *items, 8);
    CHECK(items != NULL);
    if (!items) {
        mdg_sp_free(sp1);
        mdg_sp_free(sp2);
        rq_arena_destroy(shared_arena);
        rq_arena_destroy(arena);
        return;
    }
    CHECK(mdg_sg_from_sp_a(sp1, NULL, shared_arena, &tree1) == MDG_SG_OK);
    CHECK(mdg_sg_from_sp_a(sp2, NULL, shared_arena, &tree2) == MDG_SG_OK);
    CHECK(tree1 != NULL && tree2 != NULL);
    if (!tree1 || !tree2) {
        mdg_sp_free(sp1);
        mdg_sp_free(sp2);
        rq_arena_destroy(shared_arena);
        rq_arena_destroy(arena);
        return;
    }
    items[0].conn = 10;
    items[0].stanza = tree1;
    items[1].conn = 11;
    items[1].stanza = tree2;
    rq_set_root(shared_arena, items);
    shared = rq_shared_new(shared_arena);
    CHECK(shared != NULL);
    if (!shared) {
        mdg_sp_free(sp1);
        mdg_sp_free(sp2);
        rq_arena_destroy(shared_arena);
        rq_arena_destroy(arena);
        return;
    }
    CHECK(rq_shared_refs(shared) == 1);

    CHECK(mdg_wm_delivery_create(arena, 3, shared, 0, 2, &msg) == MDG_WM_OK);
    CHECK(msg != NULL);
    if (!msg) {
        rq_shared_release(shared);
        mdg_sp_free(sp1);
        mdg_sp_free(sp2);
        rq_arena_destroy(arena);
        return;
    }
    CHECK(rq_shared_refs(shared) == 2);
    CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);
    CHECK(msg->hdr.kind == MDG_WM_DELIVERY);
    CHECK(msg->hdr.worker == 3);
    CHECK(msg->hdr.conn == MDG_WM_CONN_NONE);
    CHECK(msg->hdr.size == sizeof(mdg_wm));
    got = mdg_wm_delivery_items(msg, &count);
    CHECK(got == items);
    CHECK(count == 2);
    if (got) {
        CHECK(got[0].conn == 10 && got[0].stanza == tree1);
        CHECK(got[1].conn == 11 && got[1].stanza == tree2);
    }
    CHECK(mdg_wm_conn_open_sock(msg) == MDG_WM_SOCK_NONE);

    /* Malformed delivery message fields. */
    msg->u.delivery.items_off = 1;
    CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
    msg->u.delivery.items_off = 0;
    used = (uint32_t)rq_shared_used(shared);
    msg->u.delivery.items_off = used;
    CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
    msg->u.delivery.items_off = used + 8;
    CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
    msg->u.delivery.items_off = 0;
    msg->u.delivery.items_count = used / (uint32_t)sizeof(*items) + 1;
    CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
    msg->u.delivery.items_count = UINT32_MAX;
    CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
    msg->u.delivery.items_count = 2;
    msg->hdr.conn = 5;
    CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
    msg->hdr.conn = MDG_WM_CONN_NONE;
    CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);

    /* Corrupt items inside the frozen shared arena. */
    items[0].conn = MDG_WM_CONN_NONE;
    CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
    CHECK(mdg_wm_delivery_items(msg, &count) == NULL);
    CHECK(count == 0);
    items[0].conn = 10;
    items[0].stanza = (const sg_node *)(uintptr_t)1;
    CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
    items[0].stanza = tree1;
    CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);

    /* Reject invalid delivery construction without taking a reference. */
    {
        mdg_wm *bad = (mdg_wm *)&g_failures;

        CHECK(mdg_wm_delivery_create(arena, 3, shared, 1, 2, &bad) ==
              MDG_WM_ERR_INVALID);
        CHECK(bad == NULL);
        bad = (mdg_wm *)&g_failures;
        CHECK(mdg_wm_delivery_create(arena, 3, shared, used, 2, &bad) ==
              MDG_WM_ERR_INVALID);
        CHECK(bad == NULL);
        bad = (mdg_wm *)&g_failures;
        CHECK(mdg_wm_delivery_create(arena, 3, shared, 0, UINT32_MAX,
                                     &bad) == MDG_WM_ERR_INVALID);
        CHECK(bad == NULL);
        CHECK(rq_shared_refs(shared) == 2);
        CHECK(mdg_wm_delivery_create(arena, 3, NULL, 0, 2, &bad) ==
              MDG_WM_ERR_INVALID);
        CHECK(bad == NULL);
        CHECK(mdg_wm_delivery_create(NULL, 3, shared, 0, 2, &bad) ==
              MDG_WM_ERR_INVALID);
        CHECK(bad == NULL);
    }

    /* release is idempotent and drops only the message's reference. */
    mdg_wm_release(msg);
    CHECK(msg->u.delivery.shared == NULL);
    CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
    mdg_wm_release(msg);
    mdg_wm_release(NULL);
    CHECK(rq_shared_refs(shared) == 1);
    rq_shared_release(shared);
#ifdef MDG_TEST_ASAN
    CHECK(__asan_address_is_poisoned(items) != 0);
    CHECK(__asan_address_is_poisoned(tree1) != 0);
    CHECK(__asan_address_is_poisoned(tree2) != 0);
#endif

    /* Allocation-failure injection for the delivery envelope. */
    {
        rq_arena *shared_arena2 = rq_arena_new(1024);
        rq_shared *shared2 = NULL;
        mdg_wm *m2 = (mdg_wm *)&g_failures;

        if (shared_arena2) {
            rq_set_root(shared_arena2, shared_arena2);
            shared2 = rq_shared_new(shared_arena2);
        }
        CHECK(shared2 != NULL);
        if (shared2) {
            mdg_wm_test_fail_alloc_after(0);
            CHECK(mdg_wm_delivery_create(arena, 3, shared2, 0, 0, &m2) ==
                  MDG_WM_ERR_NOMEM);
            CHECK(m2 == NULL);
            mdg_wm_test_fail_alloc_after(-1);
            CHECK(rq_shared_refs(shared2) == 1);
            rq_shared_release(shared2);
        }
    }

    rq_arena_destroy(arena);
    mdg_sp_free(sp1);
    mdg_sp_free(sp2);
}

static void test_corrupt_envelope(void)
{
    rq_arena *arena;
    mdg_wm *msg = NULL;
    uint32_t saved_size;
    uint32_t saved_kind;
    mdg_conn_id saved_conn;

    arena = rq_arena_new(256);
    CHECK(arena != NULL);
    if (!arena) {
        return;
    }
    CHECK(mdg_wm_conn_ready_create(arena, 0xFFFFFFFFu,
                                   0xFFFFFFFFFFFFFFFFULL, &msg) == MDG_WM_OK);
    CHECK(msg != NULL);
    if (!msg) {
        rq_arena_destroy(arena);
        return;
    }
    CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);
    saved_size = msg->hdr.size;
    saved_kind = msg->hdr.kind;
    saved_conn = msg->hdr.conn;

    /* Corrupt kind. */
    msg->hdr.kind = MDG_WM_KIND_COUNT;
    CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
    msg->hdr.kind = UINT32_MAX;
    CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
    msg->hdr.kind = saved_kind;
    CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);

    /* Truncated/oversized size fields and truncated avail views. */
    msg->hdr.size = (uint32_t)(sizeof(mdg_wm) - 1);
    CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
    msg->hdr.size = (uint32_t)(sizeof(mdg_wm) + 8);
    CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
    msg->hdr.size = UINT32_MAX;
    CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
    msg->hdr.size = saved_size;
    CHECK(mdg_wm_validate(msg, sizeof(mdg_wm) - 1) == MDG_WM_ERR_INVALID);
    CHECK(mdg_wm_validate(msg, 0) == MDG_WM_ERR_INVALID);
    CHECK(mdg_wm_validate(msg, sizeof(mdg_wm)) == MDG_WM_OK);
    CHECK(mdg_wm_validate(NULL, 100) == MDG_WM_ERR_INVALID);

    /* Connection-scoped kinds require a nonzero connection id. */
    msg->hdr.conn = MDG_WM_CONN_NONE;
    CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_ERR_INVALID);
    msg->hdr.conn = saved_conn;
    CHECK(mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);

    /* Truncated view of a bind message with inline strings. */
    rq_reset(arena);
    msg = NULL;
    CHECK(mdg_wm_bind_req_create(arena, 1, 2, "alice", "phone", &msg) ==
          MDG_WM_OK);
    if (msg) {
        CHECK(mdg_wm_validate(msg, msg->hdr.size - 1) == MDG_WM_ERR_INVALID);
        CHECK(mdg_wm_validate(msg, msg->hdr.size) == MDG_WM_OK);
    }

    rq_arena_destroy(arena);
}

int main(void)
{
    test_layout_and_conn_messages();
    test_stanza_message();
    test_close_drain_stop_messages();
    test_bind_messages();
    test_delivery_message();
    test_corrupt_envelope();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_unit_worker_msg: all checks passed\n");
    return 0;
}
