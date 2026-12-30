#include "mdg_router.h"

#include "mdg_registry.h"
#include "mdg_stanza.h"
#include "regionq.h"
#include "stanza_generator.h"
#include "stanza_parser.h"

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
#define XML_NS "http://www.w3.org/XML/1998/namespace"
#define STANZAS_NS "urn:ietf:params:xml:ns:xmpp-stanzas"

typedef struct {
    mdg_registry *reg;
    mdg_session *alice; /* active sender */
    mdg_session *bob;   /* active target */
    mdg_session *carol; /* reserved: bound but never activated */
    int conn_alice;
    int conn_bob;
    int conn_carol;
    mdg_router router;
} fixture;

static void fixture_init(fixture *f)
{
    mdg_session *old = NULL;

    memset(f, 0, sizeof *f);
    f->reg = mdg_registry_create();
    CHECK(f->reg != NULL);
    if (!f->reg) {
        return;
    }
    CHECK(mdg_registry_bind(f->reg, "alice", "example.test", "ResA",
                            &f->conn_alice, NULL, NULL, &f->alice,
                            &old) == MDG_BIND_OK);
    CHECK(f->alice != NULL && old == NULL);
    CHECK(mdg_registry_bind(f->reg, "bob", "example.test", "ResB",
                            &f->conn_bob, NULL, NULL, &f->bob, &old) ==
          MDG_BIND_OK);
    CHECK(f->bob != NULL && old == NULL);
    CHECK(mdg_registry_bind(f->reg, "carol", "example.test", "ResC",
                            &f->conn_carol, NULL, NULL, &f->carol,
                            &old) == MDG_BIND_OK);
    CHECK(f->carol != NULL && old == NULL);
    CHECK(mdg_registry_count(f->reg) == 3);
    mdg_session_activate(f->alice);
    mdg_session_activate(f->bob);
    mdg_router_init(&f->router, f->reg, "example.test");
}

static void fixture_destroy(fixture *f)
{
    mdg_registry_destroy(f->reg);
    mdg_session_free(f->alice);
    mdg_session_free(f->bob);
    mdg_session_free(f->carol);
    memset(f, 0, sizeof *f);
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

    if (ev->kind == SP_EV_ERROR) {
        return 0;
    }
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
    if (!p) {
        return -1;
    }
    if (sp_parser_feed(p, (const unsigned char *)STREAM_HDR,
                       strlen(STREAM_HDR)) == SP_FEED_OK &&
        sp_parser_feed(p, (const unsigned char *)xml, strlen(xml)) ==
            SP_FEED_OK &&
        ctx.calls == 1 && ctx.status == 0 &&
        (ctx.result.kind == MDG_ROUTE_DROP ||
         ctx.result.kind == MDG_ROUTE_SERVER || ctx.result.stanza != NULL)) {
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

static int generate(const sg_node *tree, char *buf, size_t cap)
{
    sg_buffer b;

    b.data = buf;
    b.len = 0;
    b.cap = cap;
    if (sg_other_top(&b, tree) != SG_OK || b.len + 1 > cap) {
        return -1;
    }
    buf[b.len] = '\0';
    return 0;
}

static const char *sg_attr_val_ns(const sg_node *n, const char *ns,
                                  const char *local)
{
    size_t i;
    const char *want_ns = ns ? ns : "";

    if (!n) {
        return NULL;
    }
    for (i = 0; i < n->attr_count; i++) {
        const char *ans = n->attrs[i].ns ? n->attrs[i].ns : "";

        if (strcmp(ans, want_ns) == 0 && n->attrs[i].local &&
            strcmp(n->attrs[i].local, local) == 0) {
            return n->attrs[i].value;
        }
    }
    return NULL;
}

static const char *sg_attr_val(const sg_node *n, const char *local)
{
    return sg_attr_val_ns(n, "", local);
}

static size_t count_attr(const sg_node *n, const char *local)
{
    size_t i;
    size_t count = 0;

    if (!n) {
        return 0;
    }
    for (i = 0; i < n->attr_count; i++) {
        const char *ans = n->attrs[i].ns ? n->attrs[i].ns : "";

        if (ans[0] == '\0' && n->attrs[i].local &&
            strcmp(n->attrs[i].local, local) == 0) {
            count++;
        }
    }
    return count;
}

static size_t count_child(const sg_node *n, const char *ns, const char *local)
{
    size_t i;
    size_t count = 0;
    const char *want_ns = ns ? ns : "";

    if (!n) {
        return 0;
    }
    for (i = 0; i < n->child_count; i++) {
        const char *cns = n->children[i].ns ? n->children[i].ns : "";

        if (strcmp(cns, want_ns) == 0 && n->children[i].local &&
            strcmp(n->children[i].local, local) == 0) {
            count++;
        }
    }
    return count;
}

static void check_dropped(const mdg_route_result *res, const char *reason)
{
    CHECK(res->kind == MDG_ROUTE_DROP);
    CHECK(res->target_conn == NULL);
    CHECK(res->stanza == NULL);
    if (reason) {
        CHECK_STR(res->reason, reason);
    } else {
        CHECK(res->reason != NULL);
    }
}

static void check_server(const mdg_route_result *res, const char *reason)
{
    CHECK(res->kind == MDG_ROUTE_SERVER);
    CHECK(res->target_conn == NULL);
    CHECK(res->stanza == NULL);
    CHECK_STR(res->reason, reason);
}

/* Verifies the iq error envelope and trailing generated error child. Returns
 * the root node for additional child checks. */
static const sg_node *check_error_shape(const mdg_route_result *res,
                                        const fixture *f, const char *err_type,
                                        const char *condition, const char *from,
                                        const char *to, const char *id)
{
    const sg_node *root = res->stanza;
    const sg_node *err;
    const sg_node *cond;

    CHECK(res->kind == MDG_ROUTE_ERROR_TO_SENDER);
    CHECK(res->target_conn == &f->conn_alice);
    CHECK(res->reason != NULL);
    CHECK(root != NULL);
    if (!root) {
        return NULL;
    }
    CHECK_STR(root->ns, "jabber:client");
    CHECK_STR(root->local, "iq");
    CHECK_STR(sg_attr_val(root, "type"), "error");
    CHECK_STR(sg_attr_val(root, "from"), from);
    CHECK_STR(sg_attr_val(root, "to"), to);
    CHECK(count_attr(root, "from") == 1);
    CHECK(count_attr(root, "to") == 1);
    if (id) {
        CHECK_STR(sg_attr_val(root, "id"), id);
    } else {
        CHECK(sg_attr_val(root, "id") == NULL);
    }
    CHECK(root->attr_count == (id ? 4u : 3u));
    CHECK(root->child_count >= 1);
    if (root->child_count == 0) {
        return root;
    }
    err = &root->children[root->child_count - 1];
    CHECK_STR(err->ns, "jabber:client");
    CHECK_STR(err->local, "error");
    CHECK_STR(sg_attr_val(err, "type"), err_type);
    CHECK(err->child_count == 1);
    cond = err->child_count == 1 ? &err->children[0] : NULL;
    if (cond) {
        CHECK_STR(cond->ns, STANZAS_NS);
        CHECK_STR(cond->local, condition);
        CHECK(cond->attr_count == 0);
        CHECK(cond->child_count == 0);
    }
    return root;
}

static void test_non_iq_dropped(void)
{
    fixture f;
    mdg_route_result res;

    fixture_init(&f);
    if (!f.reg) {
        return;
    }

    CHECK(route_xml(&f.router, f.alice,
                    "<message from='alice@example.test/ResA'"
                    " to='bob@example.test/ResB'><body>hi</body></message>",
                    &res) == 0);
    check_dropped(&res, "ignored_kind");
    mdg_router_result_free(&res);

    CHECK(route_xml(&f.router, f.alice, "<presence/>", &res) == 0);
    check_dropped(&res, "ignored_kind");
    mdg_router_result_free(&res);

    /* Another jabber:client element is not an IQ. */
    CHECK(route_xml(&f.router, f.alice,
                    "<foo xmlns='jabber:client' type='get' id='x'/>",
                    &res) == 0);
    check_dropped(&res, "not_iq");
    mdg_router_result_free(&res);

    /* IQ outside jabber:client. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq xmlns='jabber:server' type='get' id='x'/>",
                    &res) == 0);
    check_dropped(&res, "not_iq");
    mdg_router_result_free(&res);

    /* Non-IQ other top-level element. */
    CHECK(route_xml(&f.router, f.alice, "<query xmlns='urn:example:q'/>",
                    &res) == 0);
    check_dropped(&res, "not_iq");
    mdg_router_result_free(&res);

    fixture_destroy(&f);
}

static void test_forward_get_preserves(void)
{
    fixture f;
    mdg_route_result res;
    const sg_node *tree;
    char out[4096];

    fixture_init(&f);
    if (!f.reg) {
        return;
    }

    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='bob@example.test/ResB' id='f1' type='get'"
                    " xml:lang='en' xmlns:ext='urn:example:ext'"
                    " ext:foo='bar'>"
                    "<query xmlns='urn:example:q' id='q1'>"
                    "<item name='one'>hello &amp; bye</item>"
                    "<plain xmlns=''>bare</plain>"
                    "</query>"
                    "<ext:meta xmlns:ext='urn:example:ext'>meta</ext:meta>"
                    "</iq>",
                    &res) == 0);
    CHECK(res.kind == MDG_ROUTE_FORWARD);
    CHECK(res.target_conn == &f.conn_bob);
    CHECK(res.stanza != NULL);
    CHECK_STR(res.reason, "forward");
    tree = res.stanza;
    if (tree) {
        CHECK_STR(tree->ns, "jabber:client");
        CHECK_STR(tree->local, "iq");
        CHECK_STR(sg_attr_val(tree, "from"), "alice@example.test/ResA");
        CHECK(count_attr(tree, "from") == 1);
        CHECK_STR(sg_attr_val(tree, "to"), "bob@example.test/ResB");
        CHECK_STR(sg_attr_val(tree, "id"), "f1");
        CHECK_STR(sg_attr_val(tree, "type"), "get");
        CHECK_STR(sg_attr_val_ns(tree, XML_NS, "lang"), "en");
        CHECK_STR(sg_attr_val_ns(tree, "urn:example:ext", "foo"), "bar");
        CHECK(tree->attr_count == 6);
        CHECK(tree->child_count == 2);
        if (tree->child_count == 2) {
            const sg_node *q = &tree->children[0];
            const sg_node *meta = &tree->children[1];

            CHECK_STR(q->ns, "urn:example:q");
            CHECK_STR(q->local, "query");
            CHECK_STR(sg_attr_val(q, "id"), "q1");
            CHECK(q->child_count == 2);
            if (q->child_count == 2) {
                CHECK_STR(q->children[0].local, "item");
                CHECK_STR(q->children[0].text, "hello & bye");
                CHECK_STR(sg_attr_val(&q->children[0], "name"), "one");
                CHECK_STR(q->children[1].ns, "");
                CHECK_STR(q->children[1].local, "plain");
                CHECK_STR(q->children[1].text, "bare");
            }
            CHECK_STR(meta->ns, "urn:example:ext");
            CHECK_STR(meta->local, "meta");
            CHECK_STR(meta->text, "meta");
        }
        CHECK(generate(tree, out, sizeof out) == 0);
        CHECK(strstr(out, "from=\"alice@example.test/ResA\"") != NULL);
        CHECK(strstr(out, "from=\"alice@example.test/ResA\"") ==
              strstr(out, "from="));
        CHECK(strstr(out, "to=\"bob@example.test/ResB\"") != NULL);
        CHECK(strstr(out, "id=\"f1\"") != NULL);
        CHECK(strstr(out, "type=\"get\"") != NULL);
        CHECK(strstr(out, "<item name=\"one\">hello &amp; bye</item>") !=
              NULL);
        CHECK(strstr(out, "<plain xmlns=\"\">bare</plain>") != NULL);
    }
    mdg_router_result_free(&res);
    CHECK(res.kind == MDG_ROUTE_DROP);
    CHECK(res.target_conn == NULL);
    CHECK(res.stanza == NULL);
    CHECK(res.reason == NULL);
    mdg_router_result_free(&res);
    mdg_router_result_free(NULL);

    fixture_destroy(&f);
}

static void test_forward_insert_from_and_canonical_to(void)
{
    fixture f;
    mdg_route_result res;
    const sg_node *tree;

    fixture_init(&f);
    if (!f.reg) {
        return;
    }

    /* Absent from is inserted as the sender's canonical full JID. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq to='bob@example.test/ResB' id='f2' type='set'>"
                    "<x xmlns='urn:x'/></iq>",
                    &res) == 0);
    CHECK(res.kind == MDG_ROUTE_FORWARD);
    CHECK(res.target_conn == &f.conn_bob);
    CHECK_STR(res.reason, "forward");
    tree = res.stanza;
    if (tree) {
        CHECK_STR(sg_attr_val(tree, "from"), "alice@example.test/ResA");
        CHECK(count_attr(tree, "from") == 1);
        CHECK_STR(sg_attr_val(tree, "to"), "bob@example.test/ResB");
        CHECK_STR(sg_attr_val(tree, "id"), "f2");
        CHECK_STR(sg_attr_val(tree, "type"), "set");
        CHECK(tree->attr_count == 4);
        CHECK(tree->child_count == 1);
        if (tree->child_count == 1) {
            CHECK_STR(tree->children[0].ns, "urn:x");
            CHECK_STR(tree->children[0].local, "x");
        }
    }
    mdg_router_result_free(&res);

    /* Canonicalized JID variants still match and raw to bytes are kept. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='ALICE@Example.Test/ResA'"
                    " to='BOB@Example.Test/ResB' id='f3' type='get'>"
                    "<q xmlns='urn:x'/></iq>",
                    &res) == 0);
    CHECK(res.kind == MDG_ROUTE_FORWARD);
    CHECK(res.target_conn == &f.conn_bob);
    tree = res.stanza;
    if (tree) {
        CHECK_STR(sg_attr_val(tree, "from"), "alice@example.test/ResA");
        CHECK_STR(sg_attr_val(tree, "to"), "BOB@Example.Test/ResB");
    }
    mdg_router_result_free(&res);

    fixture_destroy(&f);
}

static void test_self_loopback(void)
{
    fixture f;
    mdg_route_result res;
    const sg_node *tree;

    fixture_init(&f);
    if (!f.reg) {
        return;
    }

    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='alice@example.test/ResA' id='loop1' type='get'>"
                    "<ping xmlns='urn:xmpp:ping'/></iq>",
                    &res) == 0);
    CHECK(res.kind == MDG_ROUTE_FORWARD);
    CHECK(res.target_conn == &f.conn_alice);
    CHECK(res.target_conn != &f.conn_bob);
    CHECK_STR(res.reason, "forward");
    tree = res.stanza;
    if (tree) {
        CHECK_STR(sg_attr_val(tree, "from"), "alice@example.test/ResA");
        CHECK_STR(sg_attr_val(tree, "to"), "alice@example.test/ResA");
        CHECK_STR(sg_attr_val(tree, "id"), "loop1");
        CHECK(tree->child_count == 1);
        if (tree->child_count == 1) {
            CHECK_STR(tree->children[0].ns, "urn:xmpp:ping");
            CHECK_STR(tree->children[0].local, "ping");
        }
    }
    mdg_router_result_free(&res);

    /* Self result without from is still forwarded. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq to='alice@example.test/ResA' id='loop2'"
                    " type='result'/>",
                    &res) == 0);
    CHECK(res.kind == MDG_ROUTE_FORWARD);
    CHECK(res.target_conn == &f.conn_alice);
    tree = res.stanza;
    if (tree) {
        CHECK_STR(sg_attr_val(tree, "from"), "alice@example.test/ResA");
        CHECK_STR(sg_attr_val(tree, "type"), "result");
    }
    mdg_router_result_free(&res);

    fixture_destroy(&f);
}

static void test_forward_result_and_error(void)
{
    fixture f;
    mdg_route_result res;
    const sg_node *tree;

    fixture_init(&f);
    if (!f.reg) {
        return;
    }

    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='bob@example.test/ResB' id='r1' type='result'>"
                    "<ok xmlns='urn:x'/></iq>",
                    &res) == 0);
    CHECK(res.kind == MDG_ROUTE_FORWARD);
    CHECK(res.target_conn == &f.conn_bob);
    CHECK_STR(res.reason, "forward");
    tree = res.stanza;
    if (tree) {
        CHECK_STR(sg_attr_val(tree, "type"), "result");
        CHECK_STR(sg_attr_val(tree, "from"), "alice@example.test/ResA");
        CHECK_STR(sg_attr_val(tree, "to"), "bob@example.test/ResB");
        CHECK_STR(sg_attr_val(tree, "id"), "r1");
        CHECK(tree->child_count == 1);
    }
    mdg_router_result_free(&res);

    /* Inbound error stanza is forwarded intact (error child preserved). */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='bob@example.test/ResB' id='r2' type='error'>"
                    "<q xmlns='urn:x'/>"
                    "<error type='cancel'>"
                    "<service-unavailable"
                    " xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>"
                    "</error></iq>",
                    &res) == 0);
    CHECK(res.kind == MDG_ROUTE_FORWARD);
    CHECK(res.target_conn == &f.conn_bob);
    tree = res.stanza;
    if (tree) {
        CHECK_STR(sg_attr_val(tree, "type"), "error");
        CHECK(tree->child_count == 2);
        if (tree->child_count == 2) {
            CHECK_STR(tree->children[0].local, "q");
            CHECK_STR(tree->children[1].local, "error");
            CHECK_STR(sg_attr_val(&tree->children[1], "type"), "cancel");
        }
    }
    mdg_router_result_free(&res);

    fixture_destroy(&f);
}

static void test_malformed_from(void)
{
    fixture f;
    mdg_route_result res;
    const sg_node *root;

    fixture_init(&f);
    if (!f.reg) {
        return;
    }

    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='@example.test' to='bob@example.test/ResB'"
                    " id='mf1' type='get'><q xmlns='urn:x'/></iq>",
                    &res) == 0);
    root = check_error_shape(&res, &f, "modify", "jid-malformed",
                             "example.test", "alice@example.test/ResA",
                             "mf1");
    if (root) {
        CHECK(root->child_count == 2);
        if (root->child_count == 2) {
            CHECK_STR(root->children[0].ns, "urn:x");
            CHECK_STR(root->children[0].local, "q");
        }
    }
    mdg_router_result_free(&res);

    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='a@@example.test/ResA'"
                    " to='bob@example.test/ResB' id='mf2' type='set'>"
                    "<q xmlns='urn:x'/></iq>",
                    &res) == 0);
    root = check_error_shape(&res, &f, "modify", "jid-malformed",
                             "example.test", "alice@example.test/ResA",
                             "mf2");
    if (root) {
        CHECK(root->child_count == 2);
    }
    mdg_router_result_free(&res);

    /* Present-but-empty from is malformed, not absent. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='' to='bob@example.test/ResB' id='mf3'"
                    " type='get'/>",
                    &res) == 0);
    check_error_shape(&res, &f, "modify", "jid-malformed", "example.test",
                      "alice@example.test/ResA", "mf3");
    mdg_router_result_free(&res);

    /* Malformed from on result/error is dropped silently. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='@example.test' to='bob@example.test/ResB'"
                    " id='mf4' type='result'/>",
                    &res) == 0);
    check_dropped(&res, "bad_from_dropped");
    mdg_router_result_free(&res);

    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='@example.test' to='bob@example.test/ResB'"
                    " id='mf5' type='error'/>",
                    &res) == 0);
    check_dropped(&res, "bad_from_dropped");
    mdg_router_result_free(&res);

    fixture_destroy(&f);
}

static void test_mismatched_from(void)
{
    fixture f;
    mdg_route_result res;
    const sg_node *root;

    fixture_init(&f);
    if (!f.reg) {
        return;
    }

    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='bob@example.test/ResB'"
                    " to='bob@example.test/ResB' id='mm1' type='get'>"
                    "<q xmlns='urn:x'/></iq>",
                    &res) == 0);
    root = check_error_shape(&res, &f, "auth", "not-authorized",
                             "example.test", "alice@example.test/ResA",
                             "mm1");
    if (root) {
        CHECK(root->child_count == 2);
        if (root->child_count == 2) {
            CHECK_STR(root->children[0].ns, "urn:x");
            CHECK_STR(root->children[0].local, "q");
        }
    }
    mdg_router_result_free(&res);

    /* set with a different resource for the same account. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/Other'"
                    " to='bob@example.test/ResB' id='mm2' type='set'>"
                    "<q xmlns='urn:x'/></iq>",
                    &res) == 0);
    check_error_shape(&res, &f, "auth", "not-authorized", "example.test",
                      "alice@example.test/ResA", "mm2");
    mdg_router_result_free(&res);

    /* A bare from never matches the bound full JID. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test'"
                    " to='bob@example.test/ResB' id='mm3' type='get'/>",
                    &res) == 0);
    check_error_shape(&res, &f, "auth", "not-authorized", "example.test",
                      "alice@example.test/ResA", "mm3");
    mdg_router_result_free(&res);

    /* from is checked before id/to shape for get/set. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='bob@example.test/ResB' to='bob@' type='get'/>",
                    &res) == 0);
    check_error_shape(&res, &f, "auth", "not-authorized", "example.test",
                      "alice@example.test/ResA", NULL);
    mdg_router_result_free(&res);

    /* Mismatched from on result/error is dropped silently. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='bob@example.test/ResB'"
                    " to='bob@example.test/ResB' id='mm4' type='result'/>",
                    &res) == 0);
    check_dropped(&res, NULL);
    mdg_router_result_free(&res);

    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/Other'"
                    " to='bob@example.test/ResB' id='mm5' type='error'/>",
                    &res) == 0);
    check_dropped(&res, NULL);
    mdg_router_result_free(&res);

    fixture_destroy(&f);
}

static void test_malformed_to(void)
{
    fixture f;
    mdg_route_result res;
    const sg_node *root;

    fixture_init(&f);
    if (!f.reg) {
        return;
    }

    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA' to='bob@'"
                    " id='mt1' type='get'><q xmlns='urn:x'/></iq>",
                    &res) == 0);
    root = check_error_shape(&res, &f, "modify", "jid-malformed",
                             "example.test", "alice@example.test/ResA",
                             "mt1");
    if (root) {
        CHECK(root->child_count == 2);
        if (root->child_count == 2) {
            CHECK_STR(root->children[0].ns, "urn:x");
            CHECK_STR(root->children[0].local, "q");
        }
    }
    mdg_router_result_free(&res);

    /* Empty resource after '/' is malformed. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='bob@example.test/' id='mt2' type='set'>"
                    "<q xmlns='urn:x'/></iq>",
                    &res) == 0);
    root = check_error_shape(&res, &f, "modify", "jid-malformed",
                             "example.test", "alice@example.test/ResA",
                             "mt2");
    if (root) {
        CHECK(root->child_count == 2);
    }
    mdg_router_result_free(&res);

    /* Malformed to on result/error is dropped silently. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA' to='bob@'"
                    " id='mt3' type='result'/>",
                    &res) == 0);
    check_dropped(&res, NULL);
    mdg_router_result_free(&res);

    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA' to='@example.test'"
                    " id='mt4' type='error'/>",
                    &res) == 0);
    check_dropped(&res, NULL);
    mdg_router_result_free(&res);

    fixture_destroy(&f);
}

static void test_id_shape(void)
{
    fixture f;
    mdg_route_result res;
    const sg_node *root;

    fixture_init(&f);
    if (!f.reg) {
        return;
    }

    /* get without id. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='bob@example.test/ResB' type='get'>"
                    "<q xmlns='urn:x'/></iq>",
                    &res) == 0);
    root = check_error_shape(&res, &f, "modify", "bad-request",
                             "alice@example.test", "alice@example.test/ResA",
                             NULL);
    if (root) {
        CHECK(root->child_count == 2);
        if (root->child_count == 2) {
            CHECK_STR(root->children[0].ns, "urn:x");
            CHECK_STR(root->children[0].local, "q");
        }
    }
    mdg_router_result_free(&res);

    /* set with an empty id: no id attribute in the generated error. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='bob@example.test/ResB' id='' type='set'>"
                    "<q xmlns='urn:x'/></iq>",
                    &res) == 0);
    root = check_error_shape(&res, &f, "modify", "bad-request",
                             "alice@example.test", "alice@example.test/ResA",
                             NULL);
    if (root) {
        CHECK(root->child_count == 2);
    }
    mdg_router_result_free(&res);

    /* get with empty id and no payload. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='bob@example.test/ResB' id='' type='get'/>",
                    &res) == 0);
    root = check_error_shape(&res, &f, "modify", "bad-request",
                             "alice@example.test", "alice@example.test/ResA",
                             NULL);
    if (root) {
        CHECK(root->child_count == 1);
    }
    mdg_router_result_free(&res);

    /* result/error without an id are dropped. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='bob@example.test/ResB' type='result'/>",
                    &res) == 0);
    check_dropped(&res, NULL);
    mdg_router_result_free(&res);

    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='bob@example.test/ResB' id='' type='error'/>",
                    &res) == 0);
    check_dropped(&res, NULL);
    mdg_router_result_free(&res);

    fixture_destroy(&f);
}

static void test_type_shape(void)
{
    fixture f;
    mdg_route_result res;
    const sg_node *root;

    fixture_init(&f);
    if (!f.reg) {
        return;
    }

    /* Missing type. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='bob@example.test/ResB' id='ty1'>"
                    "<q xmlns='urn:x'/></iq>",
                    &res) == 0);
    root = check_error_shape(&res, &f, "modify", "bad-request",
                             "alice@example.test", "alice@example.test/ResA",
                             "ty1");
    if (root) {
        CHECK(root->child_count == 2);
        if (root->child_count == 2) {
            CHECK_STR(root->children[0].ns, "urn:x");
            CHECK_STR(root->children[0].local, "q");
        }
    }
    mdg_router_result_free(&res);

    /* Unknown type value. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='bob@example.test/ResB' id='ty2' type='foo'>"
                    "<q xmlns='urn:x'/></iq>",
                    &res) == 0);
    check_error_shape(&res, &f, "modify", "bad-request",
                      "alice@example.test", "alice@example.test/ResA",
                      "ty2");
    mdg_router_result_free(&res);

    /* Type values are case-sensitive; empty id is not echoed. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='bob@example.test/ResB' id='' type='RESULT'/>",
                    &res) == 0);
    root = check_error_shape(&res, &f, "modify", "bad-request",
                             "alice@example.test", "alice@example.test/ResA",
                             NULL);
    if (root) {
        CHECK(root->child_count == 1);
    }
    mdg_router_result_free(&res);

    /* Existing error children are not duplicated by the generated error. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='bob@example.test/ResB' id='ty3' type='bogus'>"
                    "<q xmlns='urn:x'/>"
                    "<error type='cancel'>"
                    "<service-unavailable"
                    " xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>"
                    "</error></iq>",
                    &res) == 0);
    root = check_error_shape(&res, &f, "modify", "bad-request",
                             "alice@example.test", "alice@example.test/ResA",
                             "ty3");
    if (root) {
        CHECK(root->child_count == 2);
        CHECK(count_child(root, "jabber:client", "error") == 1);
        if (root->child_count == 2) {
            CHECK_STR(root->children[0].local, "q");
        }
    }
    mdg_router_result_free(&res);

    /* Type shape is checked before from authorization. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='bob@example.test/ResB'"
                    " to='bob@example.test/ResB' id='ty4' type='bogus'/>",
                    &res) == 0);
    check_error_shape(&res, &f, "modify", "bad-request",
                      "alice@example.test", "alice@example.test/ResA",
                      "ty4");
    mdg_router_result_free(&res);

    fixture_destroy(&f);
}

static void test_to_absent(void)
{
    fixture f;
    mdg_route_result res;

    fixture_init(&f);
    if (!f.reg) {
        return;
    }

    /* No to attribute on get: server-handled. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA' id='ta1'"
                    " type='get'><ping xmlns='urn:xmpp:ping'/></iq>",
                    &res) == 0);
    check_server(&res, "server_no_to");
    mdg_router_result_free(&res);

    /* Empty to attribute behaves like absent on set. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA' to='' id='ta2'"
                    " type='set'><q xmlns='urn:x'/></iq>",
                    &res) == 0);
    check_server(&res, "server_no_to");
    mdg_router_result_free(&res);

    /* result/error with absent or empty to are dropped. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA' id='ta3'"
                    " type='result'/>",
                    &res) == 0);
    check_dropped(&res, "missing_to_dropped");
    mdg_router_result_free(&res);

    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA' to='' id='ta4'"
                    " type='error'/>",
                    &res) == 0);
    check_dropped(&res, "missing_to_dropped");
    mdg_router_result_free(&res);

    fixture_destroy(&f);
}

static void test_bare_and_domain_only_to(void)
{
    fixture f;
    mdg_route_result res;
    const sg_node *root;

    fixture_init(&f);
    if (!f.reg) {
        return;
    }

    /* Local bare JID: from = original to bytes. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='bob@example.test' id='bj1' type='get'>"
                    "<q xmlns='urn:x'/></iq>",
                    &res) == 0);
    root = check_error_shape(&res, &f, "cancel", "service-unavailable",
                             "bob@example.test", "alice@example.test/ResA",
                             "bj1");
    if (root) {
        CHECK(root->child_count == 2);
        if (root->child_count == 2) {
            CHECK_STR(root->children[0].ns, "urn:x");
            CHECK_STR(root->children[0].local, "q");
        }
    }
    mdg_router_result_free(&res);

    /* Own bare JID (canonical and non-canonical forms): server-handled. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='alice@example.test' id='bj2' type='get'>"
                    "<query xmlns='jabber:iq:roster'/></iq>",
                    &res) == 0);
    check_server(&res, "server_own_bare");
    mdg_router_result_free(&res);

    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='ALICE@Example.Test' id='bj3' type='set'>"
                    "<query xmlns='jabber:iq:roster'/></iq>",
                    &res) == 0);
    check_server(&res, "server_own_bare");
    mdg_router_result_free(&res);

    /* Local domain-only get/set: server-handled (disco/legacy server path). */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA' to='Example.TEST'"
                    " id='bj4' type='set'/>",
                    &res) == 0);
    check_server(&res, "server_domain");
    mdg_router_result_free(&res);

    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA' to='example.test'"
                    " id='bj4g' type='get'>"
                    "<query xmlns='http://jabber.org/protocol/disco#info'/>"
                    "</iq>",
                    &res) == 0);
    check_server(&res, "server_domain");
    mdg_router_result_free(&res);

    /* result/error to local bare or domain-only are dropped. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='bob@example.test' id='bj5' type='result'/>",
                    &res) == 0);
    check_dropped(&res, NULL);
    mdg_router_result_free(&res);

    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA' to='example.test'"
                    " id='bj6' type='error'/>",
                    &res) == 0);
    check_dropped(&res, NULL);
    mdg_router_result_free(&res);

    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA' to='example.test'"
                    " id='bj6r' type='result'/>",
                    &res) == 0);
    check_dropped(&res, NULL);
    mdg_router_result_free(&res);

    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='alice@example.test' id='bj7' type='result'/>",
                    &res) == 0);
    check_dropped(&res, NULL);
    mdg_router_result_free(&res);

    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='ALICE@Example.Test' id='bj8' type='error'/>",
                    &res) == 0);
    check_dropped(&res, NULL);
    mdg_router_result_free(&res);

    fixture_destroy(&f);
}

static void test_non_local_domain(void)
{
    fixture f;
    mdg_route_result res;
    const sg_node *root;

    fixture_init(&f);
    if (!f.reg) {
        return;
    }

    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='bob@remote.test/ResB' id='rd1' type='get'>"
                    "<q xmlns='urn:x'/></iq>",
                    &res) == 0);
    root = check_error_shape(&res, &f, "cancel", "remote-server-not-found",
                             "bob@remote.test/ResB",
                             "alice@example.test/ResA", "rd1");
    if (root) {
        CHECK(root->child_count == 2);
        if (root->child_count == 2) {
            CHECK_STR(root->children[0].ns, "urn:x");
            CHECK_STR(root->children[0].local, "q");
        }
    }
    mdg_router_result_free(&res);

    /* Remote domain-only JID takes the remote branch, not bare/domain-only. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA' to='remote.test'"
                    " id='rd2' type='set'/>",
                    &res) == 0);
    check_error_shape(&res, &f, "cancel", "remote-server-not-found",
                      "remote.test", "alice@example.test/ResA", "rd2");
    mdg_router_result_free(&res);

    /* A domain that only ends with the local domain is still remote. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='bob@example.test.evil/ResB' id='rd3' type='get'/>",
                    &res) == 0);
    check_error_shape(&res, &f, "cancel", "remote-server-not-found",
                      "bob@example.test.evil/ResB",
                      "alice@example.test/ResA", "rd3");
    mdg_router_result_free(&res);

    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='bob@remote.test/ResB' id='rd4' type='result'/>",
                    &res) == 0);
    check_dropped(&res, NULL);
    mdg_router_result_free(&res);

    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA' to='remote.test'"
                    " id='rd5' type='error'/>",
                    &res) == 0);
    check_dropped(&res, NULL);
    mdg_router_result_free(&res);

    fixture_destroy(&f);
}

static void test_unknown_local_full(void)
{
    fixture f;
    mdg_route_result res;
    const sg_node *root;

    fixture_init(&f);
    if (!f.reg) {
        return;
    }

    /* Unknown target: from in the error is the raw to bytes. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='NOBODY@Example.Test/ResX' id='un1' type='get'>"
                    "<q xmlns='urn:x'/></iq>",
                    &res) == 0);
    root = check_error_shape(&res, &f, "cancel", "service-unavailable",
                             "NOBODY@Example.Test/ResX",
                             "alice@example.test/ResA", "un1");
    if (root) {
        CHECK(root->child_count == 2);
        if (root->child_count == 2) {
            CHECK_STR(root->children[0].ns, "urn:x");
            CHECK_STR(root->children[0].local, "q");
        }
    }
    mdg_router_result_free(&res);

    /* A reserved (inactive) session is not routable. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='carol@example.test/ResC' id='un2' type='set'>"
                    "<q xmlns='urn:x'/></iq>",
                    &res) == 0);
    root = check_error_shape(&res, &f, "cancel", "service-unavailable",
                             "carol@example.test/ResC",
                             "alice@example.test/ResA", "un2");
    if (root) {
        CHECK(root->child_count == 2);
    }
    mdg_router_result_free(&res);

    /* result/error to an unknown or reserved full JID are dropped. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='nobody@example.test/ResX' id='un3' type='result'/>",
                    &res) == 0);
    check_dropped(&res, NULL);
    mdg_router_result_free(&res);

    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='carol@example.test/ResC' id='un4' type='error'/>",
                    &res) == 0);
    check_dropped(&res, NULL);
    mdg_router_result_free(&res);

    /* A released session is no longer routable. */
    mdg_registry_release(f.reg, f.bob);
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='bob@example.test/ResB' id='un5' type='get'/>",
                    &res) == 0);
    check_error_shape(&res, &f, "cancel", "service-unavailable",
                      "bob@example.test/ResB", "alice@example.test/ResA",
                      "un5");
    mdg_router_result_free(&res);

    fixture_destroy(&f);
}

static void test_invalid_args(void)
{
    fixture f;
    mdg_route_result res;
    sp_node dummy;

    fixture_init(&f);
    if (!f.reg) {
        return;
    }

    memset(&dummy, 0, sizeof dummy);
    dummy.local = "iq";
    dummy.ns = "jabber:client";
    dummy.text = "";

    memset(&res, 0x5a, sizeof res);
    CHECK(mdg_router_handle(NULL, f.alice, &dummy, &res) == -1);
    CHECK(res.kind == MDG_ROUTE_DROP);
    CHECK(res.target_conn == NULL);
    CHECK(res.stanza == NULL);

    memset(&res, 0x5a, sizeof res);
    CHECK(mdg_router_handle(&f.router, NULL, &dummy, &res) == -1);
    CHECK(res.kind == MDG_ROUTE_DROP);
    CHECK(res.stanza == NULL);

    memset(&res, 0x5a, sizeof res);
    CHECK(mdg_router_handle(&f.router, f.alice, NULL, &res) == -1);
    CHECK(res.kind == MDG_ROUTE_DROP);
    CHECK(res.stanza == NULL);

    CHECK(mdg_router_handle(&f.router, f.alice, &dummy, NULL) == -1);
    mdg_router_init(NULL, f.reg, "example.test");

    fixture_destroy(&f);
}

static void test_arena_ownership_and_cap(void)
{
    fixture f;
    mdg_route_result res;
    rq_arena *arena;
    sg_node *stanza;
    char *huge;
    sp_attr attrs[5];
    sp_node root;

    fixture_init(&f);
    if (!f.reg) {
        return;
    }

    /* Forwarded copies live in a result-owned arena. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='bob@example.test/ResB' id='ar1' type='get'>"
                    "<q xmlns='urn:x'/></iq>",
                    &res) == 0);
    CHECK(res.kind == MDG_ROUTE_FORWARD);
    CHECK(res.arena != NULL);
    CHECK(res.stanza != NULL);
    if (res.arena) {
        CHECK(rq_used(res.arena) > 0);
        CHECK(rq_root(res.arena) == NULL);
    }
    arena = res.arena;
    stanza = res.stanza;
    (void)arena;
    (void)stanza;
    mdg_router_result_free(&res);
    CHECK(res.arena == NULL && res.stanza == NULL);
#ifdef MDG_TEST_ASAN
    CHECK(__asan_address_is_poisoned(stanza) != 0);
#endif

    /* Error responses also use a result-owned arena. */
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='bob@example.test/ResB' id='ar2' type='get'>"
                    "<q xmlns='urn:x'/></iq>",
                    &res) == 0);
    mdg_router_result_free(&res);
    CHECK(route_xml(&f.router, f.alice,
                    "<iq from='alice@example.test/ResA'"
                    " to='bob@example.test/ResB' id='ar3' type='bogus'/>",
                    &res) == 0);
    CHECK(res.kind == MDG_ROUTE_ERROR_TO_SENDER);
    CHECK(res.arena != NULL);
    CHECK(res.stanza != NULL);
    mdg_router_result_free(&res);

    /* Oversized input is rejected cleanly before building a tree. */
    huge = (char *)malloc(2u * 1024u * 1024u);
    CHECK(huge != NULL);
    if (huge) {
        memset(huge, 'x', 2u * 1024u * 1024u - 1u);
        huge[2u * 1024u * 1024u - 1u] = '\0';
        memset(attrs, 0, sizeof attrs);
        attrs[0].name = "from";
        attrs[0].local = "from";
        attrs[0].ns = "";
        attrs[0].value = "alice@example.test/ResA";
        attrs[1].name = "to";
        attrs[1].local = "to";
        attrs[1].ns = "";
        attrs[1].value = "bob@example.test/ResB";
        attrs[2].name = "id";
        attrs[2].local = "id";
        attrs[2].ns = "";
        attrs[2].value = "big1";
        attrs[3].name = "type";
        attrs[3].local = "type";
        attrs[3].ns = "";
        attrs[3].value = "get";
        attrs[4].name = "x";
        attrs[4].local = "x";
        attrs[4].ns = "";
        attrs[4].value = huge;
        memset(&root, 0, sizeof root);
        root.ns = "jabber:client";
        root.local = "iq";
        root.text = "";
        root.attrs = attrs;
        root.attr_count = 5;
        memset(&res, 0, sizeof res);
        CHECK(mdg_router_handle(&f.router, f.alice, &root, &res) == -1);
        CHECK(res.kind == MDG_ROUTE_DROP);
        CHECK(res.stanza == NULL);
        CHECK(res.arena == NULL);
        CHECK_STR(res.reason, "alloc_failed");
        mdg_router_result_free(&res);
        free(huge);
    }

    fixture_destroy(&f);
}

int main(void)
{
    test_non_iq_dropped();
    test_forward_get_preserves();
    test_forward_insert_from_and_canonical_to();
    test_self_loopback();
    test_forward_result_and_error();
    test_malformed_from();
    test_mismatched_from();
    test_malformed_to();
    test_id_shape();
    test_type_shape();
    test_to_absent();
    test_bare_and_domain_only_to();
    test_non_local_domain();
    test_unknown_local_full();
    test_invalid_args();
    test_arena_ownership_and_cap();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_unit_router: all checks passed\n");
    return 0;
}
