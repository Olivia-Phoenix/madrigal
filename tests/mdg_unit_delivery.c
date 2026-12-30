#include "mdg_conn.h"
#include "mdg_delivery.h"
#include "mdg_out.h"
#include "mdg_registry.h"
#include "mdg_router.h"
#include "mdg_stanza.h"
#include "stanza_generator.h"
#include "stanza_parser.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            g_failures++;                                                     \
        }                                                                     \
    } while (0)

#define STREAM_HDR                                                            \
    "<stream:stream xmlns:stream='http://etherx.jabber.org/streams'"          \
    " xmlns='jabber:client' version='1.0'>"

typedef struct {
    int calls;
    void *ctx_expect;
    int ctx_ok;
    void *handles[16];
    const sg_node *stanzas[16];
} capture;

static void capture_deliver(void *ctx, void *handle, const sg_node *stanza)
{
    capture *cap = ctx;

    if (!cap)
        return;
    if (cap->calls < (int)(sizeof cap->handles / sizeof cap->handles[0])) {
        cap->handles[cap->calls] = handle;
        cap->stanzas[cap->calls] = stanza;
    }
    if (cap->ctx_expect == NULL || ctx == cap->ctx_expect)
        cap->ctx_ok++;
    cap->calls++;
}

static void make_presence(sg_node **out, const char *id)
{
    *out = NULL;
    CHECK(mdg_sg_presence_new(NULL, id, "a@example.test/r", "a@example.test",
                              out) == MDG_SG_OK);
    CHECK(*out != NULL);
}

static void test_direct_sink_mapping(void)
{
    mdg_delivery_sink sink;
    capture cap;
    sg_node *s1 = NULL;
    sg_node *s2 = NULL;
    sg_node *s3 = NULL;
    mdg_out out;
    mdg_conn_token ta = (mdg_conn_token)(uintptr_t)0x1001;
    mdg_conn_token tb = (mdg_conn_token)(uintptr_t)0xffff0002u;
    mdg_conn_token tc = (mdg_conn_token)(uintptr_t)0x7fff0003u;
    void *ha = (void *)(uintptr_t)0x2001;
    void *hb = (void *)(uintptr_t)0xffff2002u;
    void *got = NULL;

    memset(&cap, 0, sizeof cap);
    cap.ctx_expect = &cap;
    memset(&sink, 0, sizeof sink);
    CHECK(mdg_delivery_sink_init(NULL, capture_deliver, &cap) == -1);
    CHECK(mdg_delivery_sink_init(&sink, NULL, &cap) == -1);
    CHECK(sink.table == NULL && sink.deliver == NULL);
    CHECK(mdg_delivery_sink_init(&sink, capture_deliver, &cap) == 0);
    CHECK(mdg_delivery_sink_count(&sink) == 0);

    CHECK(mdg_delivery_sink_register(&sink, NULL, ha) == -1);
    CHECK(mdg_delivery_sink_register(&sink, ta, NULL) == -1);
    CHECK(mdg_delivery_sink_register(NULL, ta, ha) == -1);
    CHECK(mdg_delivery_sink_register(&sink, ta, ha) == 0);
    CHECK(mdg_delivery_sink_register(&sink, tb, hb) == 0);
    CHECK(mdg_delivery_sink_register(&sink, ta, hb) == -1);
    CHECK(mdg_delivery_sink_count(&sink) == 2);

    CHECK(mdg_delivery_sink_lookup(&sink, ta, &got) == 0);
    CHECK(got == ha);
    got = NULL;
    CHECK(mdg_delivery_sink_lookup(&sink, tb, &got) == 0);
    CHECK(got == hb);
    CHECK(mdg_delivery_sink_lookup(&sink, tc, &got) == -1);
    CHECK(mdg_delivery_sink_lookup(&sink, NULL, &got) == -1);
    CHECK(mdg_delivery_sink_lookup(&sink, ta, NULL) == 0);
    CHECK(mdg_delivery_sink_lookup(NULL, ta, &got) == -1);

    make_presence(&s1, "s1");
    make_presence(&s2, "s2");
    CHECK(mdg_delivery_sink_deliver(&sink, ta, s1) == 0);
    CHECK(cap.calls == 1);
    CHECK(cap.handles[0] == ha);
    CHECK(cap.stanzas[0] == s1);
    CHECK(mdg_delivery_sink_deliver(&sink, tb, s1) == 0);
    CHECK(cap.calls == 2);
    CHECK(cap.handles[1] == hb);
    CHECK(cap.stanzas[1] == s1);
    CHECK(mdg_delivery_sink_deliver(&sink, tc, s1) == -1);
    CHECK(cap.calls == 2);
    CHECK(mdg_delivery_sink_deliver(&sink, NULL, s1) == -1);
    CHECK(mdg_delivery_sink_deliver(&sink, ta, NULL) == -1);
    CHECK(mdg_delivery_sink_deliver(NULL, ta, s1) == -1);
    CHECK(cap.calls == 2);

    /* deliver_out preserves item order and skips only unknown tokens. */
    make_presence(&s3, "s3");
    memset(&out, 0, sizeof out);
    CHECK(mdg_out_add(&out, ta, s1) == 0);
    CHECK(mdg_out_add(&out, tc, s2) == 0);
    CHECK(mdg_out_add(&out, tb, s3) == 0);
    CHECK(out.items[0].conn == ta && out.items[1].conn == tc &&
          out.items[2].conn == tb);
    CHECK(mdg_delivery_sink_deliver_out(&sink, &out) == -1);
    CHECK(cap.calls == 4);
    CHECK(cap.handles[2] == ha && cap.stanzas[2] == s1);
    CHECK(cap.handles[3] == hb && cap.stanzas[3] == s3);
    CHECK(mdg_delivery_sink_deliver_out(&sink, NULL) == -1);
    CHECK(mdg_delivery_sink_deliver_out(&sink, &out) == -1);
    mdg_out_free(&out);
    s1 = s2 = s3 = NULL;

    make_presence(&s1, "only");
    memset(&out, 0, sizeof out);
    CHECK(mdg_out_add(&out, ta, s1) == 0);
    cap.calls = 0;
    CHECK(mdg_delivery_sink_deliver_out(&sink, &out) == 0);
    CHECK(cap.calls == 1 && cap.handles[0] == ha);
    mdg_out_free(&out);

    CHECK(mdg_delivery_sink_unregister(&sink, ta) == 0);
    CHECK(mdg_delivery_sink_unregister(&sink, ta) == -1);
    CHECK(mdg_delivery_sink_unregister(&sink, tc) == -1);
    CHECK(mdg_delivery_sink_lookup(&sink, ta, &got) == -1);
    CHECK(mdg_delivery_sink_count(&sink) == 1);
    cap.calls = 0;
    CHECK(mdg_delivery_sink_deliver(&sink, ta, s1) == -1);
    CHECK(cap.calls == 0);
    CHECK(mdg_delivery_sink_deliver(&sink, tb, s1) == 0);
    CHECK(cap.calls == 1 && cap.handles[0] == hb);

    mdg_delivery_sink_destroy(&sink);
    CHECK(sink.table == NULL);
    mdg_delivery_sink_destroy(&sink);
    mdg_delivery_sink_destroy(NULL);
}

typedef struct {
    const mdg_router *router;
    const mdg_session *sender;
    mdg_route_result result;
    int status;
    int calls;
} route_ctx;

static int route_cb(void *ud, const sp_event *ev)
{
    route_ctx *ctx = ud;

    if (ev->kind == SP_EV_ERROR)
        return 0;
    if ((ev->kind == SP_EV_STANZA || ev->kind == SP_EV_OTHER_TOP) &&
        ev->root) {
        if (ctx->calls == 0) {
            ctx->status = mdg_router_handle(ctx->router, ctx->sender,
                                            ev->root, &ctx->result);
        }
        ctx->calls++;
    }
    return 0;
}

static int route_xml(const mdg_router *router, const mdg_session *sender,
                     const char *xml, mdg_route_result *out)
{
    sp_parser *p;
    route_ctx ctx;
    int ok = 0;

    memset(out, 0, sizeof *out);
    memset(&ctx, 0, sizeof ctx);
    ctx.router = router;
    ctx.sender = sender;
    ctx.status = -1;
    p = sp_parser_create(route_cb, &ctx);
    if (!p)
        return -1;
    if (sp_parser_feed(p, (const unsigned char *)STREAM_HDR,
                       strlen(STREAM_HDR)) == SP_FEED_OK &&
        sp_parser_feed(p, (const unsigned char *)xml, strlen(xml)) ==
            SP_FEED_OK &&
        ctx.calls == 1 && ctx.status == 0) {
        ok = 1;
    }
    sp_parser_destroy(p);
    if (!ok) {
        mdg_router_result_free(&ctx.result);
        return -1;
    }
    *out = ctx.result;
    return 0;
}

static void test_state_layer_fake_token(void)
{
    mdg_registry *reg;
    mdg_session *s = NULL;
    mdg_session *old = NULL;
    mdg_router router;
    mdg_route_result res;
    mdg_delivery_sink sink;
    capture cap;
    sg_node *stanza = NULL;
    mdg_out out;
    /* Invalid non-pointer address: any accidental dereference would crash. */
    mdg_conn_token fake = (mdg_conn_token)(uintptr_t)0x1;
    void *fake_handle = (void *)(uintptr_t)0x4242;

    reg = mdg_registry_create();
    CHECK(reg != NULL);
    if (!reg)
        return;
    CHECK(mdg_registry_bind(reg, "alice", "example.test", "ResA", fake, NULL,
                            NULL, &s, &old) == MDG_BIND_OK);
    CHECK(s != NULL && old == NULL);
    CHECK(s->conn == fake);
    mdg_session_activate(s);
    mdg_router_init(&router, reg, "example.test");

    /* State-layer routing captures sender->conn as an opaque token. */
    CHECK(route_xml(&router, s,
                    "<iq type='get' id='q1' to='nosuch@example.test'>"
                    "<ping xmlns='urn:xmpp:ping'/></iq>",
                    &res) == 0);
    CHECK(res.kind == MDG_ROUTE_ERROR_TO_SENDER);
    CHECK(res.target_conn == fake);
    CHECK(res.stanza != NULL);

    memset(&cap, 0, sizeof cap);
    cap.ctx_expect = &cap;
    memset(&sink, 0, sizeof sink);
    CHECK(mdg_delivery_sink_init(&sink, capture_deliver, &cap) == 0);
    CHECK(mdg_delivery_sink_register(&sink, fake, fake_handle) == 0);
    CHECK(mdg_delivery_sink_deliver(&sink, res.target_conn, res.stanza) == 0);
    CHECK(cap.calls == 1);
    CHECK(cap.handles[0] == fake_handle);
    CHECK(cap.stanzas[0] == res.stanza);
    mdg_router_result_free(&res);

    /* State-layer mdg_out and sink deliver_out preserve token identity. */
    make_presence(&stanza, "opaque");
    memset(&out, 0, sizeof out);
    CHECK(mdg_out_add(&out, s->conn, stanza) == 0);
    CHECK(out.items[0].conn == fake);
    CHECK(mdg_delivery_sink_deliver_out(&sink, &out) == 0);
    CHECK(cap.calls == 2);
    CHECK(cap.handles[1] == fake_handle);
    CHECK(cap.stanzas[1] == stanza);
    mdg_out_free(&out);

    mdg_delivery_sink_destroy(&sink);
    mdg_session_free(s);
    mdg_registry_destroy(reg);
}

int main(void)
{
    test_direct_sink_mapping();
    test_state_layer_fake_token();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_unit_delivery: all checks passed\n");
    return 0;
}
