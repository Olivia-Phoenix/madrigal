#include "mdg_out.h"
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
    const char *override_from;
    sg_node *tree;
    mdg_sg_status status;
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
        ctx->status = mdg_sg_from_sp(ev->root, ctx->override_from, &ctx->tree);
    }
    return 0;
}

static int capture_tree(const char *xml, const char *override_from,
                        sg_node **out)
{
    capture_ctx ctx;

    memset(&ctx, 0, sizeof ctx);
    ctx.override_from = override_from;
    if (feed_parse(xml, capture_cb, &ctx) != 0 || ctx.saw_error ||
        ctx.saw_stanza != 1 || ctx.status != MDG_SG_OK || !ctx.tree) {
        mdg_sg_free(ctx.tree);
        return -1;
    }
    *out = ctx.tree;
    return 0;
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

static const char *attr_value(const sg_node *n, const char *ns,
                              const char *local)
{
    size_t i;

    for (i = 0; i < n->attr_count; i++) {
        const char *ans = n->attrs[i].ns ? n->attrs[i].ns : "";
        const char *wanted = ns ? ns : "";

        if (strcmp(ans, wanted) == 0 && strcmp(n->attrs[i].local, local) == 0) {
            return n->attrs[i].value;
        }
    }
    return NULL;
}

static int node_equal(const sg_node *a, const sg_node *b)
{
    size_t i;

    if (!a || !b) {
        return a == b;
    }
    if (strcmp(a->ns ? a->ns : "", b->ns ? b->ns : "") != 0 ||
        strcmp(a->local, b->local) != 0 ||
        strcmp(a->text ? a->text : "", b->text ? b->text : "") != 0) {
        return 0;
    }
    if (a->attr_count != b->attr_count) {
        return 0;
    }
    for (i = 0; i < a->attr_count; i++) {
        const char *ans_a = a->attrs[i].ns ? a->attrs[i].ns : "";
        const char *ans_b = b->attrs[i].ns ? b->attrs[i].ns : "";
        if (strcmp(ans_a, ans_b) != 0 ||
            strcmp(a->attrs[i].local, b->attrs[i].local) != 0 ||
            strcmp(a->attrs[i].value, b->attrs[i].value) != 0) {
            return 0;
        }
    }
    if (a->child_count != b->child_count) {
        return 0;
    }
    for (i = 0; i < a->child_count; i++) {
        if (!node_equal(&a->children[i], &b->children[i])) {
            return 0;
        }
    }
    return 1;
}

static size_t count_substr(const char *haystack, const char *needle)
{
    size_t count = 0;
    size_t n = strlen(needle);

    while ((haystack = strstr(haystack, needle)) != NULL) {
        count++;
        haystack += n;
    }
    return count;
}

static const char *const IQ_FIXTURE =
    "<iq from='romeo@example.test/orig' to='juliet@example.test/Res'"
    " id='iq1' type='get' xml:lang='en' xmlns:ext='urn:example:ext'"
    " ext:foo='bar' ext:num='7'>"
    "<query xmlns='urn:example:query' id='q1'>"
    "<item name='one'>hello &amp; bye</item>"
    "<item name='two'/>"
    "<plain xmlns=''>bare</plain>"
    "</query>"
    "<ext:meta xmlns:ext='urn:example:ext'>meta text</ext:meta>"
    "</iq>";

static int g_helper_seen = 0;

static int helper_cb(void *ud, const sp_event *ev)
{
    const sp_node *iq = ev->root;
    const sp_node *q;

    (void)ud;
    if (ev->kind == SP_EV_ERROR) {
        CHECK(0);
        return 0;
    }
    if (ev->kind != SP_EV_STANZA) {
        return 0;
    }
    g_helper_seen++;
    CHECK_STR(mdg_sp_attr(iq, "id"), "iq1");
    CHECK_STR(mdg_sp_attr(iq, "type"), "get");
    CHECK(mdg_sp_attr(iq, "missing") == NULL);
    CHECK(mdg_sp_attr(iq, "lang") == NULL); /* xml:lang is namespaced */
    CHECK(mdg_sp_attr(NULL, "id") == NULL);
    CHECK(mdg_sp_attr(iq, NULL) == NULL);

    q = mdg_sp_child(iq, "urn:example:query", "query");
    CHECK(q != NULL);
    if (q) {
        CHECK_STR(mdg_sp_attr(q, "id"), "q1");
    }
    CHECK(mdg_sp_child(iq, NULL, "query") == NULL);
    CHECK(mdg_sp_child(iq, "", "query") == NULL);
    CHECK(mdg_sp_child(iq, "urn:example:query", "missing") == NULL);
    CHECK(mdg_sp_child(iq, "urn:example:ext", "meta") != NULL);
    CHECK(mdg_sp_child(iq, NULL, "plain") != NULL);
    CHECK(mdg_sp_child(iq, "", "plain") != NULL);
    CHECK(mdg_sp_child(NULL, "urn:example:query", "query") == NULL);
    CHECK(mdg_sp_child(iq, "urn:example:query", NULL) == NULL);
    return 0;
}

static void test_sp_helpers_run(void)
{
    static const char *const xml =
        "<iq id='iq1' type='get' xml:lang='en' xmlns:ext='urn:example:ext'"
        " ext:foo='bar'>"
        "<query xmlns='urn:example:query' id='q1'/>"
        "<ext:meta xmlns:ext='urn:example:ext'/>"
        "<plain xmlns=''>bare</plain>"
        "</iq>";

    g_helper_seen = 0;
    CHECK(feed_parse(xml, helper_cb, NULL) == 0);
    CHECK(g_helper_seen == 1);
}

static void test_conversion_preserves_tree(void)
{
    sg_node *tree = NULL;
    char out[4096];
    size_t len = 0;

    CHECK(capture_tree(IQ_FIXTURE, NULL, &tree) == 0);
    if (!tree) {
        return;
    }
    CHECK_STR(tree->ns, "jabber:client");
    CHECK_STR(tree->local, "iq");
    CHECK(tree->text == NULL);
    CHECK(tree->attr_count == 7);
    CHECK_STR(attr_value(tree, "", "from"), "romeo@example.test/orig");
    CHECK_STR(attr_value(tree, "", "to"), "juliet@example.test/Res");
    CHECK_STR(attr_value(tree, "", "id"), "iq1");
    CHECK_STR(attr_value(tree, "", "type"), "get");
    CHECK_STR(attr_value(tree, XML_NS, "lang"), "en");
    CHECK_STR(attr_value(tree, "urn:example:ext", "foo"), "bar");
    CHECK_STR(attr_value(tree, "urn:example:ext", "num"), "7");
    CHECK(attr_value(tree, "", "lang") == NULL);

    CHECK(tree->child_count == 2);
    if (tree->child_count == 2) {
        const sg_node *q = &tree->children[0];
        const sg_node *meta = &tree->children[1];

        CHECK_STR(q->ns, "urn:example:query");
        CHECK_STR(q->local, "query");
        CHECK_STR(attr_value(q, "", "id"), "q1");
        CHECK(q->child_count == 3);
        if (q->child_count == 3) {
            CHECK_STR(q->children[0].ns, "urn:example:query");
            CHECK_STR(q->children[0].local, "item");
            CHECK_STR(q->children[0].text, "hello & bye");
            CHECK_STR(attr_value(&q->children[0], "", "name"), "one");

            CHECK_STR(q->children[1].local, "item");
            CHECK_STR(attr_value(&q->children[1], "", "name"), "two");
            CHECK(q->children[1].text == NULL);
            CHECK(q->children[1].child_count == 0);

            CHECK_STR(q->children[2].ns, "");
            CHECK_STR(q->children[2].local, "plain");
            CHECK_STR(q->children[2].text, "bare");
        }

        CHECK_STR(meta->ns, "urn:example:ext");
        CHECK_STR(meta->local, "meta");
        CHECK_STR(meta->text, "meta text");
        CHECK(meta->child_count == 0);
    }

    CHECK(generate_tree(tree, out, sizeof out, &len) == 0);
    CHECK(strstr(out, "<iq xmlns=\"jabber:client\"") != NULL);
    CHECK(strstr(out, "from=\"romeo@example.test/orig\"") != NULL);
    CHECK(strstr(out, "to=\"juliet@example.test/Res\"") != NULL);
    CHECK(strstr(out, "id=\"iq1\"") != NULL);
    CHECK(strstr(out, "type=\"get\"") != NULL);
    CHECK(strstr(out, "xml:lang=\"en\"") != NULL);
    CHECK(strstr(out, "xmlns:a0=\"urn:example:ext\"") != NULL);
    CHECK(strstr(out, "a0:foo=\"bar\"") != NULL);
    CHECK(strstr(out, "a0:num=\"7\"") != NULL);
    CHECK(strstr(out, "<query xmlns=\"urn:example:query\" id=\"q1\">") != NULL);
    CHECK(strstr(out, "<item name=\"one\">hello &amp; bye</item>") != NULL);
    CHECK(strstr(out, "<item name=\"two\"/>") != NULL);
    CHECK(strstr(out, "<plain xmlns=\"\">bare</plain>") != NULL);
    CHECK(strstr(out, "<meta xmlns=\"urn:example:ext\">meta text</meta>") !=
          NULL);

    {
        sg_node *round = NULL;
        CHECK(capture_tree(out, NULL, &round) == 0);
        if (round) {
            CHECK(node_equal(tree, round));
            mdg_sg_free(round);
        }
    }
    mdg_sg_free(tree);

    mdg_sg_free(NULL);
}

static void test_override_from(void)
{
    static const char *const no_from =
        "<iq id='s1' type='set'><ping xmlns='urn:xmpp:ping'/></iq>";
    sg_node *tree = NULL;
    char out[2048];
    size_t len = 0;

    /* Replace an existing from attribute in place. */
    CHECK(capture_tree(IQ_FIXTURE, "new@example.test/new", &tree) == 0);
    if (tree) {
        CHECK(tree->attr_count == 7);
        CHECK_STR(attr_value(tree, "", "from"), "new@example.test/new");
        CHECK_STR(tree->attrs[0].local, "from");
        CHECK_STR(attr_value(tree, "", "to"), "juliet@example.test/Res");
        CHECK_STR(attr_value(tree, "", "id"), "iq1");
        CHECK(generate_tree(tree, out, sizeof out, &len) == 0);
        CHECK(strstr(out, "from=\"new@example.test/new\"") != NULL);
        CHECK(strstr(out, "romeo@example.test/orig") == NULL);
        mdg_sg_free(tree);
        tree = NULL;
    }

    /* Append from when absent. */
    CHECK(capture_tree(no_from, "alice@example.test/Res", &tree) == 0);
    if (tree) {
        CHECK(tree->attr_count == 3);
        CHECK_STR(attr_value(tree, "", "id"), "s1");
        CHECK_STR(attr_value(tree, "", "type"), "set");
        CHECK_STR(attr_value(tree, "", "from"), "alice@example.test/Res");
        CHECK_STR(tree->attrs[2].local, "from");
        CHECK(generate_tree(tree, out, sizeof out, &len) == 0);
        CHECK(strstr(out, "from=\"alice@example.test/Res\"") != NULL);
        mdg_sg_free(tree);
        tree = NULL;
    }

    /* NULL override preserves a missing from attribute. */
    CHECK(capture_tree(no_from, NULL, &tree) == 0);
    if (tree) {
        CHECK(tree->attr_count == 2);
        CHECK(attr_value(tree, "", "from") == NULL);
        mdg_sg_free(tree);
        tree = NULL;
    }

    CHECK(mdg_sg_from_sp(NULL, NULL, &tree) == MDG_SG_ERR_INVALID);
    CHECK(tree == NULL);
    {
        sp_node dummy;
        memset(&dummy, 0, sizeof dummy);
        dummy.local = "iq";
        dummy.ns = "jabber:client";
        dummy.text = "";
        CHECK(mdg_sg_from_sp(&dummy, NULL, NULL) == MDG_SG_ERR_INVALID);
    }
}

typedef struct {
    const char *id;
    const char *from;
    const char *to;
    const char *err_type;
    const char *condition;
    sg_node *tree;
    mdg_sg_status status;
    int saw;
} error_ctx;

static int error_cb(void *ud, const sp_event *ev)
{
    error_ctx *ctx = ud;

    if (ev->kind == SP_EV_ERROR) {
        return 0;
    }
    if (ev->kind != SP_EV_STANZA) {
        return 0;
    }
    ctx->saw++;
    ctx->status = mdg_sg_iq_error(ctx->id, ctx->from, ctx->to, ctx->err_type,
                                  ctx->condition, ev->root, &ctx->tree);
    return 0;
}

static int build_error(const char *xml, const char *id, const char *from,
                       const char *to, const char *err_type,
                       const char *condition, sg_node **out,
                       mdg_sg_status *status)
{
    error_ctx ctx;

    memset(&ctx, 0, sizeof ctx);
    ctx.id = id;
    ctx.from = from;
    ctx.to = to;
    ctx.err_type = err_type;
    ctx.condition = condition;
    if (feed_parse(xml, error_cb, &ctx) != 0 || ctx.saw != 1) {
        mdg_sg_free(ctx.tree);
        return -1;
    }
    *status = ctx.status;
    if (ctx.status != MDG_SG_OK || !ctx.tree) {
        mdg_sg_free(ctx.tree);
        return -1;
    }
    *out = ctx.tree;
    return 0;
}

static void test_iq_error(void)
{
    static const char *const orig =
        "<iq from='alice@example.test/a' to='bob@example.test/b' id='p1'"
        " type='get'>"
        "<query xmlns='urn:example:q'><x>1</x></query>"
        "<ping xmlns='urn:xmpp:ping'/>"
        "</iq>";
    static const char *const orig_with_error =
        "<iq from='a@b' to='c@d' id='p2' type='error'>"
        "<query xmlns='urn:example:q'/>"
        "<error type='cancel'>"
        "<condition xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>"
        "<text>old</text>"
        "</error>"
        "</iq>";
    sg_node *tree = NULL;
    mdg_sg_status status;
    char out[4096];
    size_t len = 0;

    CHECK(build_error(orig, "e1", "example.test", "alice@example.test/a",
                      "cancel", "service-unavailable", &tree,
                      &status) == 0);
    if (tree) {
        CHECK_STR(tree->ns, "jabber:client");
        CHECK_STR(tree->local, "iq");
        CHECK(tree->attr_count == 4);
        CHECK_STR(attr_value(tree, "", "type"), "error");
        CHECK_STR(attr_value(tree, "", "id"), "e1");
        CHECK_STR(attr_value(tree, "", "from"), "example.test");
        CHECK_STR(attr_value(tree, "", "to"), "alice@example.test/a");

        CHECK(tree->child_count == 3);
        if (tree->child_count == 3) {
            const sg_node *q = &tree->children[0];
            const sg_node *ping = &tree->children[1];
            const sg_node *err = &tree->children[2];
            const sg_node *cond;

            CHECK_STR(q->ns, "urn:example:q");
            CHECK_STR(q->local, "query");
            CHECK(q->child_count == 1);
            if (q->child_count == 1) {
                CHECK_STR(q->children[0].local, "x");
                CHECK_STR(q->children[0].text, "1");
            }
            CHECK_STR(ping->ns, "urn:xmpp:ping");
            CHECK_STR(ping->local, "ping");

            CHECK_STR(err->ns, "jabber:client");
            CHECK_STR(err->local, "error");
            CHECK(err->attr_count == 1);
            CHECK_STR(attr_value(err, "", "type"), "cancel");
            CHECK(err->child_count == 1);
            cond = err->child_count == 1 ? &err->children[0] : NULL;
            if (cond) {
                CHECK_STR(cond->ns, STANZAS_NS);
                CHECK_STR(cond->local, "service-unavailable");
                CHECK(cond->attr_count == 0);
                CHECK(cond->child_count == 0);
                CHECK(cond->text == NULL);
            }
        }

        CHECK(generate_tree(tree, out, sizeof out, &len) == 0);
        CHECK(strstr(out,
                     "<iq xmlns=\"jabber:client\" type=\"error\" id=\"e1\""
                     " from=\"example.test\" to=\"alice@example.test/a\">") !=
              NULL);
        CHECK(strstr(out,
                     "<query xmlns=\"urn:example:q\"><x>1</x></query>") !=
              NULL);
        CHECK(strstr(out, "<ping xmlns=\"urn:xmpp:ping\"/>") != NULL);
        CHECK(strstr(out,
                     "<error type=\"cancel\">"
                     "<service-unavailable"
                     " xmlns=\"urn:ietf:params:xml:ns:xmpp-stanzas\"/>"
                     "</error></iq>") != NULL);

        {
            sg_node *round = NULL;
            CHECK(capture_tree(out, NULL, &round) == 0);
            if (round) {
                CHECK(node_equal(tree, round));
                mdg_sg_free(round);
            }
        }
        mdg_sg_free(tree);
        tree = NULL;
    }

    /* Existing error child is dropped, not duplicated; NULL attrs omitted. */
    CHECK(build_error(orig_with_error, NULL, NULL, NULL, "modify",
                      "bad-request", &tree, &status) == 0);
    if (tree) {
        CHECK(tree->attr_count == 1);
        CHECK_STR(attr_value(tree, "", "type"), "error");
        CHECK(attr_value(tree, "", "id") == NULL);
        CHECK(attr_value(tree, "", "from") == NULL);
        CHECK(attr_value(tree, "", "to") == NULL);
        CHECK(tree->child_count == 2);
        if (tree->child_count == 2) {
            CHECK_STR(tree->children[0].local, "query");
            CHECK_STR(tree->children[1].local, "error");
            CHECK_STR(attr_value(&tree->children[1], "", "type"), "modify");
            CHECK(tree->children[1].child_count == 1);
            if (tree->children[1].child_count == 1) {
                CHECK_STR(tree->children[1].children[0].ns, STANZAS_NS);
                CHECK_STR(tree->children[1].children[0].local, "bad-request");
            }
        }
        CHECK(generate_tree(tree, out, sizeof out, &len) == 0);
        CHECK(strstr(out, "old") == NULL);
        CHECK(count_substr(out, "<error") == 1);
        CHECK(strstr(out, " id=") == NULL);
        CHECK(strstr(out, " from=") == NULL);
        CHECK(strstr(out, " to=") == NULL);
        CHECK(strstr(out, "<error type=\"modify\">") != NULL);
        CHECK(strstr(out,
                     "<bad-request"
                     " xmlns=\"urn:ietf:params:xml:ns:xmpp-stanzas\"/>") !=
              NULL);
        mdg_sg_free(tree);
        tree = NULL;
    }

    /* NULL original produces only the generated error child. */
    CHECK(mdg_sg_iq_error("only", "f", "t", "auth", "not-authorized",
                          NULL, &tree) == MDG_SG_OK);
    if (tree) {
        CHECK(tree->child_count == 1);
        CHECK(generate_tree(tree, out, sizeof out, &len) == 0);
        CHECK(strstr(out,
                     "<iq xmlns=\"jabber:client\" type=\"error\""
                     " id=\"only\" from=\"f\" to=\"t\">"
                     "<error type=\"auth\">"
                     "<not-authorized"
                     " xmlns=\"urn:ietf:params:xml:ns:xmpp-stanzas\"/>"
                     "</error></iq>") != NULL);
        mdg_sg_free(tree);
        tree = NULL;
    }

    /* Invalid arguments. */
    tree = NULL;
    CHECK(mdg_sg_iq_error("i", "f", "t", NULL, "bad-request", NULL,
                          &tree) == MDG_SG_ERR_INVALID);
    CHECK(tree == NULL);
    CHECK(mdg_sg_iq_error("i", "f", "t", "modify", NULL, NULL,
                          &tree) == MDG_SG_ERR_INVALID);
    CHECK(tree == NULL);
    CHECK(mdg_sg_iq_error("i", "f", "t", "modify", "", NULL,
                          &tree) == MDG_SG_ERR_INVALID);
    CHECK(tree == NULL);
    CHECK(mdg_sg_iq_error("i", "f", "t", "modify", "bad-request", NULL,
                          NULL) == MDG_SG_ERR_INVALID);
}

/* ---- clone, copy_with and presence builders --------------------------- */

static const char *sp_attr_ns_value(const sp_node *n, const char *ns,
                                    const char *local)
{
    size_t i;
    const char *want_ns = ns ? ns : "";

    for (i = 0; i < n->attr_count; i++) {
        const char *ans = n->attrs[i].ns ? n->attrs[i].ns : "";

        if (strcmp(ans, want_ns) == 0 && n->attrs[i].local &&
            strcmp(n->attrs[i].local, local) == 0) {
            return n->attrs[i].value;
        }
    }
    return NULL;
}

typedef struct {
    sp_node *clone;
    mdg_sg_status status;
    int saw;
} clone_ctx;

static int clone_cb(void *ud, const sp_event *ev)
{
    clone_ctx *ctx = ud;

    if (ev->kind == SP_EV_ERROR) {
        return 0;
    }
    if (ev->kind != SP_EV_STANZA) {
        return 0;
    }
    ctx->saw++;
    if (!ctx->clone) {
        ctx->status = mdg_sp_clone(ev->root, &ctx->clone);
    }
    return 0;
}

static int capture_clone(const char *xml, sp_node **out)
{
    sp_parser *p;
    clone_ctx ctx;
    int ok = 0;

    memset(&ctx, 0, sizeof ctx);
    ctx.status = MDG_SG_ERR_INVALID;
    p = sp_parser_create(clone_cb, &ctx);
    if (!p) {
        return -1;
    }
    if (sp_parser_feed(p, (const unsigned char *)STREAM_HDR,
                       strlen(STREAM_HDR)) == SP_FEED_OK &&
        sp_parser_feed(p, (const unsigned char *)xml, strlen(xml)) ==
            SP_FEED_OK &&
        ctx.saw == 1) {
        ok = 1;
    }
    sp_parser_destroy(p);
    if (!ok || ctx.status != MDG_SG_OK || !ctx.clone) {
        mdg_sp_free(ctx.clone);
        return -1;
    }
    *out = ctx.clone;
    return 0;
}

static void test_clone_roundtrip(void)
{
    static const char *const xml =
        "<presence id='p1' xml:lang='en'>"
        "<show>away</show>"
        "<status xml:lang='cs'>Pryc</status>"
        "<x:ext xmlns:x='urn:x' a='1'>txt</x:ext>"
        "</presence>";
    sp_node *clone = NULL;
    sg_node *from_clone = NULL;
    sg_node *fresh = NULL;
    char cloned_out[2048];
    char fresh_out[2048];
    size_t cloned_len = 0;
    size_t fresh_len = 0;

    CHECK(capture_clone(xml, &clone) == 0);
    if (clone) {
        CHECK_STR(clone->ns, "jabber:client");
        CHECK_STR(clone->local, "presence");
        CHECK_STR(clone->text, "");
        CHECK(clone->attr_count == 2);
        CHECK_STR(sp_attr_ns_value(clone, "", "id"), "p1");
        CHECK_STR(sp_attr_ns_value(clone, XML_NS, "lang"), "en");
        CHECK(clone->child_count == 3);
        if (clone->child_count == 3) {
            const sp_node *show = &clone->children[0];
            const sp_node *status = &clone->children[1];
            const sp_node *ext = &clone->children[2];

            CHECK_STR(show->ns, "jabber:client");
            CHECK_STR(show->local, "show");
            CHECK_STR(show->text, "away");
            CHECK(show->attr_count == 0);
            CHECK(show->child_count == 0);

            CHECK_STR(status->ns, "jabber:client");
            CHECK_STR(status->local, "status");
            CHECK_STR(status->text, "Pryc");
            CHECK(status->attr_count == 1);
            CHECK_STR(sp_attr_ns_value(status, XML_NS, "lang"), "cs");
            CHECK(status->child_count == 0);

            CHECK_STR(ext->ns, "urn:x");
            CHECK_STR(ext->local, "ext");
            CHECK_STR(ext->text, "txt");
            CHECK(ext->attr_count == 1);
            CHECK_STR(sp_attr_ns_value(ext, "", "a"), "1");
            CHECK(ext->child_count == 0);
        }
    }

    CHECK(capture_tree(xml, NULL, &fresh) == 0);
    if (clone && fresh) {
        CHECK(mdg_sg_from_sp(clone, NULL, &from_clone) == MDG_SG_OK);
        CHECK(from_clone != NULL);
        if (from_clone) {
            CHECK(node_equal(from_clone, fresh));
            CHECK(generate_tree(from_clone, cloned_out, sizeof cloned_out,
                                &cloned_len) == 0);
            CHECK(generate_tree(fresh, fresh_out, sizeof fresh_out,
                                &fresh_len) == 0);
            CHECK(cloned_len == fresh_len);
            CHECK_STR(cloned_out, fresh_out);
            CHECK(strstr(cloned_out, "id=\"p1\"") != NULL);
            CHECK(strstr(cloned_out, "xml:lang=\"en\"") != NULL);
            CHECK(strstr(cloned_out, "<show>away</show>") != NULL);
            CHECK(strstr(cloned_out, "xml:lang=\"cs\"") != NULL);
            CHECK(strstr(cloned_out, ">Pryc</status>") != NULL);
            CHECK(strstr(cloned_out, "\"urn:x\"") != NULL);
            CHECK(strstr(cloned_out, ">txt</") != NULL);
        }
    }

    {
        sp_node *bad = NULL;
        CHECK(mdg_sp_clone(NULL, &bad) == MDG_SG_ERR_INVALID);
        CHECK(bad == NULL);
        CHECK(mdg_sp_clone(clone, NULL) == MDG_SG_ERR_INVALID);
    }

    mdg_sg_free(from_clone);
    mdg_sg_free(fresh);
    mdg_sp_free(clone);
    mdg_sp_free(NULL);
}

typedef struct {
    const char *from;
    const char *to;
    sg_node *tree;
    mdg_sg_status status;
    int saw;
} copy_ctx;

static int copy_cb(void *ud, const sp_event *ev)
{
    copy_ctx *ctx = ud;

    if (ev->kind == SP_EV_ERROR) {
        return 0;
    }
    if (ev->kind != SP_EV_STANZA) {
        return 0;
    }
    ctx->saw++;
    ctx->status = mdg_sg_copy_with(ev->root, ctx->from, ctx->to, &ctx->tree);
    return 0;
}

static int build_copy(const char *xml, const char *from, const char *to,
                      sg_node **out, mdg_sg_status *status)
{
    sp_parser *p;
    copy_ctx ctx;
    int ok = 0;

    memset(&ctx, 0, sizeof ctx);
    ctx.from = from;
    ctx.to = to;
    p = sp_parser_create(copy_cb, &ctx);
    if (!p) {
        return -1;
    }
    if (sp_parser_feed(p, (const unsigned char *)STREAM_HDR,
                       strlen(STREAM_HDR)) == SP_FEED_OK &&
        sp_parser_feed(p, (const unsigned char *)xml, strlen(xml)) ==
            SP_FEED_OK &&
        ctx.saw == 1) {
        ok = 1;
    }
    sp_parser_destroy(p);
    if (!ok) {
        mdg_sg_free(ctx.tree);
        return -1;
    }
    *status = ctx.status;
    if (ctx.status != MDG_SG_OK || !ctx.tree) {
        mdg_sg_free(ctx.tree);
        return -1;
    }
    *out = ctx.tree;
    return 0;
}

static void test_copy_with(void)
{
    static const char *const xml =
        "<presence id='p' from='old@x/y' to='a@b/c' type='unavailable'>"
        "<status>bye</status></presence>";
    static const char *const no_to =
        "<presence id='q' from='old@x/y'/>";
    static const char *const bare = "<presence id='r'/>";
    sg_node *tree = NULL;
    mdg_sg_status status = MDG_SG_ERR_INVALID;
    char out[2048];
    size_t len = 0;

    /* Replace from and to; everything else preserved. */
    CHECK(build_copy(xml, "new@x/r", "t@b", &tree, &status) == 0);
    if (tree) {
        CHECK_STR(tree->ns, "jabber:client");
        CHECK_STR(tree->local, "presence");
        CHECK(tree->attr_count == 4);
        CHECK_STR(attr_value(tree, "", "id"), "p");
        CHECK_STR(attr_value(tree, "", "type"), "unavailable");
        CHECK_STR(attr_value(tree, "", "from"), "new@x/r");
        CHECK_STR(attr_value(tree, "", "to"), "t@b");
        CHECK(tree->child_count == 1);
        if (tree->child_count == 1) {
            CHECK_STR(tree->children[0].ns, "jabber:client");
            CHECK_STR(tree->children[0].local, "status");
            CHECK_STR(tree->children[0].text, "bye");
        }
        CHECK(generate_tree(tree, out, sizeof out, &len) == 0);
        CHECK(strstr(out, "from=\"new@x/r\"") != NULL);
        CHECK(strstr(out, "to=\"t@b\"") != NULL);
        CHECK(strstr(out, "old@x/y") == NULL);
        CHECK(strstr(out, "a@b/c") == NULL);
        CHECK(strstr(out, "<status>bye</status>") != NULL);
        mdg_sg_free(tree);
        tree = NULL;
    }

    /* NULL from and to: from stays, to is removed. */
    CHECK(build_copy(xml, NULL, NULL, &tree, &status) == 0);
    if (tree) {
        CHECK(tree->attr_count == 3);
        CHECK_STR(attr_value(tree, "", "id"), "p");
        CHECK_STR(attr_value(tree, "", "type"), "unavailable");
        CHECK_STR(attr_value(tree, "", "from"), "old@x/y");
        CHECK(attr_value(tree, "", "to") == NULL);
        CHECK(tree->child_count == 1);
        CHECK(generate_tree(tree, out, sizeof out, &len) == 0);
        CHECK(strstr(out, "from=\"old@x/y\"") != NULL);
        CHECK(strstr(out, "to=") == NULL);
        CHECK(strstr(out, "<status>bye</status>") != NULL);
        mdg_sg_free(tree);
        tree = NULL;
    }

    /* Non-NULL from with NULL to: to removed, from replaced. */
    CHECK(build_copy(xml, "f@x/r", NULL, &tree, &status) == 0);
    if (tree) {
        CHECK(tree->attr_count == 3);
        CHECK_STR(attr_value(tree, "", "from"), "f@x/r");
        CHECK(attr_value(tree, "", "to") == NULL);
        CHECK_STR(attr_value(tree, "", "id"), "p");
        CHECK_STR(attr_value(tree, "", "type"), "unavailable");
        CHECK(tree->child_count == 1);
        mdg_sg_free(tree);
        tree = NULL;
    }

    /* Adds to when absent; from stays when NULL. */
    CHECK(build_copy(no_to, NULL, "new@y", &tree, &status) == 0);
    if (tree) {
        CHECK(tree->attr_count == 3);
        CHECK_STR(attr_value(tree, "", "from"), "old@x/y");
        CHECK_STR(attr_value(tree, "", "to"), "new@y");
        CHECK_STR(attr_value(tree, "", "id"), "q");
        CHECK(tree->child_count == 0);
        mdg_sg_free(tree);
        tree = NULL;
    }

    /* Adds from and to when both absent; NULL to removes nothing. */
    CHECK(build_copy(bare, "new@x/r", NULL, &tree, &status) == 0);
    if (tree) {
        CHECK(tree->attr_count == 2);
        CHECK_STR(attr_value(tree, "", "id"), "r");
        CHECK_STR(attr_value(tree, "", "from"), "new@x/r");
        CHECK(attr_value(tree, "", "to") == NULL);
        mdg_sg_free(tree);
        tree = NULL;
    }
    CHECK(build_copy(bare, "new@x/r", "t@b", &tree, &status) == 0);
    if (tree) {
        CHECK(tree->attr_count == 3);
        CHECK_STR(attr_value(tree, "", "id"), "r");
        CHECK_STR(attr_value(tree, "", "from"), "new@x/r");
        CHECK_STR(attr_value(tree, "", "to"), "t@b");
        mdg_sg_free(tree);
        tree = NULL;
    }

    /* Invalid arguments. */
    tree = NULL;
    CHECK(mdg_sg_copy_with(NULL, NULL, NULL, &tree) == MDG_SG_ERR_INVALID);
    CHECK(tree == NULL);
    {
        sp_node dummy;
        memset(&dummy, 0, sizeof dummy);
        dummy.local = "presence";
        dummy.ns = "jabber:client";
        dummy.text = "";
        CHECK(mdg_sg_copy_with(&dummy, NULL, NULL, NULL) ==
              MDG_SG_ERR_INVALID);
    }
}

static void test_presence_new(void)
{
    sg_node *tree = NULL;
    char out[1024];
    size_t len = 0;

    CHECK(mdg_sg_presence_new(NULL, NULL, "a@b/r", "a@b", &tree) ==
          MDG_SG_OK);
    if (tree) {
        CHECK_STR(tree->ns, "jabber:client");
        CHECK_STR(tree->local, "presence");
        CHECK(tree->text == NULL);
        CHECK(tree->attr_count == 2);
        CHECK_STR(attr_value(tree, "", "from"), "a@b/r");
        CHECK_STR(attr_value(tree, "", "to"), "a@b");
        CHECK(attr_value(tree, "", "type") == NULL);
        CHECK(attr_value(tree, "", "id") == NULL);
        CHECK(tree->child_count == 0);
        CHECK(generate_tree(tree, out, sizeof out, &len) == 0);
        CHECK_STR(out,
                  "<presence xmlns=\"jabber:client\" from=\"a@b/r\""
                  " to=\"a@b\"/>");
        mdg_sg_free(tree);
        tree = NULL;
    }

    CHECK(mdg_sg_presence_new("unavailable", "i1", "c@d/r", "u@d", &tree) ==
          MDG_SG_OK);
    if (tree) {
        CHECK_STR(tree->ns, "jabber:client");
        CHECK_STR(tree->local, "presence");
        CHECK(tree->attr_count == 4);
        CHECK_STR(attr_value(tree, "", "type"), "unavailable");
        CHECK_STR(attr_value(tree, "", "id"), "i1");
        CHECK_STR(attr_value(tree, "", "from"), "c@d/r");
        CHECK_STR(attr_value(tree, "", "to"), "u@d");
        CHECK(tree->child_count == 0);
        CHECK(generate_tree(tree, out, sizeof out, &len) == 0);
        CHECK_STR(out,
                  "<presence xmlns=\"jabber:client\" type=\"unavailable\""
                  " id=\"i1\" from=\"c@d/r\" to=\"u@d\"/>");
        mdg_sg_free(tree);
        tree = NULL;
    }

    /* All arguments NULL produces a bare presence element. */
    CHECK(mdg_sg_presence_new(NULL, NULL, NULL, NULL, &tree) == MDG_SG_OK);
    if (tree) {
        CHECK(tree->attr_count == 0);
        CHECK(tree->child_count == 0);
        CHECK(generate_tree(tree, out, sizeof out, &len) == 0);
        CHECK_STR(out, "<presence xmlns=\"jabber:client\"/>");
        mdg_sg_free(tree);
        tree = NULL;
    }

    CHECK(mdg_sg_presence_new(NULL, NULL, NULL, NULL, NULL) ==
          MDG_SG_ERR_INVALID);
}

static void test_presence_error(void)
{
    sg_node *tree = NULL;
    char out[2048];
    size_t len = 0;

    CHECK(mdg_sg_presence_error("e1", "a@b", "a@b/r", "modify", "bad-request",
                                &tree) == MDG_SG_OK);
    if (tree) {
        const sg_node *err;
        const sg_node *cond;

        CHECK_STR(tree->ns, "jabber:client");
        CHECK_STR(tree->local, "presence");
        CHECK(tree->attr_count == 4);
        CHECK_STR(attr_value(tree, "", "type"), "error");
        CHECK_STR(attr_value(tree, "", "id"), "e1");
        CHECK_STR(attr_value(tree, "", "from"), "a@b");
        CHECK_STR(attr_value(tree, "", "to"), "a@b/r");
        CHECK(tree->child_count == 1);
        err = tree->child_count == 1 ? &tree->children[0] : NULL;
        CHECK(err != NULL);
        if (err) {
            CHECK_STR(err->ns, "jabber:client");
            CHECK_STR(err->local, "error");
            CHECK(err->attr_count == 1);
            CHECK_STR(attr_value(err, "", "type"), "modify");
            CHECK(err->child_count == 1);
            cond = err->child_count == 1 ? &err->children[0] : NULL;
            CHECK(cond != NULL);
            if (cond) {
                CHECK_STR(cond->ns, STANZAS_NS);
                CHECK_STR(cond->local, "bad-request");
                CHECK(cond->attr_count == 0);
                CHECK(cond->child_count == 0);
                CHECK(cond->text == NULL);
            }
        }
        CHECK(generate_tree(tree, out, sizeof out, &len) == 0);
        CHECK_STR(out,
                  "<presence xmlns=\"jabber:client\" type=\"error\""
                  " id=\"e1\" from=\"a@b\" to=\"a@b/r\">"
                  "<error type=\"modify\">"
                  "<bad-request"
                  " xmlns=\"urn:ietf:params:xml:ns:xmpp-stanzas\"/>"
                  "</error></presence>");
        mdg_sg_free(tree);
        tree = NULL;
    }

    /* NULL id/from/to are omitted. */
    CHECK(mdg_sg_presence_error(NULL, NULL, NULL, "cancel",
                                "service-unavailable", &tree) == MDG_SG_OK);
    if (tree) {
        CHECK(tree->attr_count == 1);
        CHECK_STR(attr_value(tree, "", "type"), "error");
        CHECK(attr_value(tree, "", "id") == NULL);
        CHECK(attr_value(tree, "", "from") == NULL);
        CHECK(attr_value(tree, "", "to") == NULL);
        CHECK(generate_tree(tree, out, sizeof out, &len) == 0);
        CHECK(strstr(out, " id=") == NULL);
        CHECK(strstr(out, " from=") == NULL);
        CHECK(strstr(out, " to=") == NULL);
        CHECK(strstr(out,
                     "<error type=\"cancel\">"
                     "<service-unavailable"
                     " xmlns=\"urn:ietf:params:xml:ns:xmpp-stanzas\"/>"
                     "</error></presence>") != NULL);
        mdg_sg_free(tree);
        tree = NULL;
    }

    /* Invalid arguments. */
    tree = NULL;
    CHECK(mdg_sg_presence_error("e", "f", "t", NULL, "bad-request", &tree) ==
          MDG_SG_ERR_INVALID);
    CHECK(tree == NULL);
    CHECK(mdg_sg_presence_error("e", NULL, NULL, NULL, "bad-request", &tree) ==
          MDG_SG_ERR_INVALID);
    CHECK(tree == NULL);
    CHECK(mdg_sg_presence_error("e", "f", "t", "", "bad-request", &tree) ==
          MDG_SG_ERR_INVALID);
    CHECK(tree == NULL);
    CHECK(mdg_sg_presence_error("e", "f", "t", "modify", NULL, &tree) ==
          MDG_SG_ERR_INVALID);
    CHECK(tree == NULL);
    CHECK(mdg_sg_presence_error("e", "f", "t", "modify", "", &tree) ==
          MDG_SG_ERR_INVALID);
    CHECK(tree == NULL);
    CHECK(mdg_sg_presence_error("e", "f", "t", "modify", "bad-request",
                                NULL) == MDG_SG_ERR_INVALID);
}

static void test_measure(void)
{
    sg_node *tree = NULL;
    char out[1024];
    size_t len = 0;

    CHECK(mdg_sg_presence_new("unavailable", "m1", "a@b/r", "c@d", &tree) ==
          MDG_SG_OK);
    if (tree) {
        CHECK(generate_tree(tree, out, sizeof out, &len) == 0);
        CHECK(len > 0);
        CHECK(mdg_sg_measure(tree, len) == 1);
        CHECK(mdg_sg_measure(tree, len + 1) == 1);
        CHECK(mdg_sg_measure(tree, len - 1) == 0);
        CHECK(mdg_sg_measure(tree, 0) == 0);
        CHECK(mdg_sg_measure(NULL, 10) == -1);
        mdg_sg_free(tree);
    }
}

static void test_out_list(void)
{
    mdg_out out;
    sg_node *a = NULL;
    sg_node *b = NULL;
    sg_node *spare = NULL;
    int conn_a = 0;
    int conn_b = 0;
    char buf[1024];
    size_t len = 0;

    memset(&out, 0, sizeof out);
    CHECK(out.items == NULL && out.count == 0);

    CHECK(mdg_sg_presence_new("unavailable", "o1", "a@b/r", "c@d", &a) ==
          MDG_SG_OK);
    CHECK(mdg_sg_presence_new("unavailable", "o2", "a@b/r", "e@d", &b) ==
          MDG_SG_OK);
    CHECK(a != NULL && b != NULL);
    CHECK(mdg_out_add(&out, &conn_a, a) == 0);
    CHECK(mdg_out_add(&out, &conn_b, b) == 0);
    CHECK(out.count == 2);
    if (out.count == 2) {
        CHECK(out.items[0].conn == &conn_a);
        CHECK(out.items[0].stanza == a);
        CHECK(out.items[1].conn == &conn_b);
        CHECK(out.items[1].stanza == b);
    }
    mdg_out_free(&out);
    CHECK(out.items == NULL && out.count == 0);
    mdg_out_free(&out);
    CHECK(out.items == NULL && out.count == 0);
    mdg_out_free(NULL);
    CHECK(mdg_out_add(NULL, NULL, NULL) == -1);

    /* A NULL out rejects the stanza and leaves it caller-owned and usable. */
    CHECK(mdg_sg_presence_new("unavailable", "o3", "a@b/r", "c@d", &spare) ==
          MDG_SG_OK);
    CHECK(spare != NULL);
    if (spare) {
        CHECK(mdg_out_add(NULL, &conn_a, spare) == -1);
        CHECK(generate_tree(spare, buf, sizeof buf, &len) == 0);
        CHECK(strstr(buf, "id=\"o3\"") != NULL);
        mdg_sg_free(spare);
    }

    /* Growth beyond the initial capacity preserves insertion order. */
    {
        enum { MANY = 20 };
        sg_node *many[MANY];
        size_t i;

        memset(many, 0, sizeof many);
        memset(&out, 0, sizeof out);
        for (i = 0; i < MANY; i++) {
            char id[16];

            snprintf(id, sizeof id, "g%zu", i);
            CHECK(mdg_sg_presence_new("unavailable", id, "a@b/r", "c@d",
                                      &many[i]) == MDG_SG_OK);
            CHECK(many[i] != NULL);
            if (!many[i]) {
                break;
            }
            CHECK(mdg_out_add(&out, &many[i], many[i]) == 0);
        }
        CHECK(out.count == MANY);
        for (i = 0; i < out.count; i++) {
            CHECK(out.items[i].conn == &many[i]);
            CHECK(out.items[i].stanza == many[i]);
        }
        mdg_out_free(&out);
    }
}

/* ---- message, serialization, blob, child helpers ---------------------- */

static void test_message_error(void)
{
    static const char *const expected =
        "<message xmlns=\"jabber:client\" type=\"error\" id=\"m1\""
        " from=\"alice@example.test/r1\" to=\"bob@example.test\">"
        "<error type=\"cancel\">"
        "<service-unavailable"
        " xmlns=\"urn:ietf:params:xml:ns:xmpp-stanzas\"/>"
        "</error></message>";
    sg_node *tree = NULL;
    char *bytes = NULL;
    size_t len = 0;

    CHECK(mdg_sg_message_error("m1", "alice@example.test/r1",
                               "bob@example.test", "cancel",
                               "service-unavailable", &tree) == MDG_SG_OK);
    if (tree) {
        const sg_node *err;
        const sg_node *cond;

        CHECK_STR(tree->ns, "jabber:client");
        CHECK_STR(tree->local, "message");
        CHECK(tree->attr_count == 4);
        CHECK_STR(attr_value(tree, "", "type"), "error");
        CHECK_STR(attr_value(tree, "", "id"), "m1");
        CHECK_STR(attr_value(tree, "", "from"), "alice@example.test/r1");
        CHECK_STR(attr_value(tree, "", "to"), "bob@example.test");
        CHECK(tree->child_count == 1);
        err = tree->child_count == 1 ? &tree->children[0] : NULL;
        CHECK(err != NULL);
        if (err) {
            CHECK_STR(err->ns, "jabber:client");
            CHECK_STR(err->local, "error");
            CHECK(err->attr_count == 1);
            CHECK_STR(attr_value(err, "", "type"), "cancel");
            CHECK(err->child_count == 1);
            cond = err->child_count == 1 ? &err->children[0] : NULL;
            CHECK(cond != NULL);
            if (cond) {
                CHECK_STR(cond->ns, STANZAS_NS);
                CHECK_STR(cond->local, "service-unavailable");
                CHECK(cond->attr_count == 0);
                CHECK(cond->child_count == 0);
                CHECK(cond->text == NULL);
            }
        }
        CHECK(mdg_sg_serialize(tree, &bytes, &len) == MDG_SG_OK);
        CHECK(bytes != NULL);
        if (bytes) {
            CHECK_STR(bytes, expected);
            CHECK(len == strlen(expected));
            CHECK(bytes[len] == '\0');
        }
        free(bytes);
        bytes = NULL;
        mdg_sg_free(tree);
        tree = NULL;
    }

    /* NULL id/from/to are omitted, preserving the generator attribute order. */
    CHECK(mdg_sg_message_error(NULL, NULL, NULL, "cancel",
                               "service-unavailable", &tree) == MDG_SG_OK);
    if (tree) {
        CHECK(tree->attr_count == 1);
        CHECK_STR(attr_value(tree, "", "type"), "error");
        CHECK(attr_value(tree, "", "id") == NULL);
        CHECK(attr_value(tree, "", "from") == NULL);
        CHECK(attr_value(tree, "", "to") == NULL);
        CHECK(tree->child_count == 1);
        if (tree->child_count == 1) {
            CHECK_STR(attr_value(&tree->children[0], "", "type"), "cancel");
            CHECK(tree->children[0].child_count == 1);
            if (tree->children[0].child_count == 1) {
                CHECK_STR(tree->children[0].children[0].ns, STANZAS_NS);
                CHECK_STR(tree->children[0].children[0].local,
                          "service-unavailable");
            }
        }
        CHECK(mdg_sg_serialize(tree, &bytes, &len) == MDG_SG_OK);
        if (bytes) {
            CHECK_STR(bytes,
                      "<message xmlns=\"jabber:client\" type=\"error\">"
                      "<error type=\"cancel\">"
                      "<service-unavailable"
                      " xmlns=\"urn:ietf:params:xml:ns:xmpp-stanzas\"/>"
                      "</error></message>");
        }
        free(bytes);
        bytes = NULL;
        mdg_sg_free(tree);
        tree = NULL;
    }

    /* Invalid arguments. */
    tree = NULL;
    CHECK(mdg_sg_message_error("m", "f", "t", NULL, "bad-request", &tree) ==
          MDG_SG_ERR_INVALID);
    CHECK(tree == NULL);
    CHECK(mdg_sg_message_error("m", "f", "t", "", "bad-request", &tree) ==
          MDG_SG_ERR_INVALID);
    CHECK(tree == NULL);
    CHECK(mdg_sg_message_error("m", "f", "t", "modify", NULL, &tree) ==
          MDG_SG_ERR_INVALID);
    CHECK(tree == NULL);
    CHECK(mdg_sg_message_error("m", "f", "t", "modify", "", &tree) ==
          MDG_SG_ERR_INVALID);
    CHECK(tree == NULL);
    CHECK(mdg_sg_message_error("m", "f", "t", "modify", "bad-request",
                               NULL) == MDG_SG_ERR_INVALID);
}

static void test_serialize_and_parse_roundtrip(void)
{
    sg_node *tree = NULL;
    char *bytes = NULL;
    size_t len = 0;
    sp_node *p = NULL;

    CHECK(mdg_sg_message_error("m1", "alice@example.test/r1",
                               "bob@example.test", "cancel",
                               "service-unavailable", &tree) == MDG_SG_OK);
    if (tree) {
        CHECK(mdg_sg_serialize(tree, NULL, &len) == MDG_SG_ERR_INVALID);
        CHECK(len == 0);
        CHECK(mdg_sg_serialize(tree, &bytes, NULL) == MDG_SG_ERR_INVALID);
        CHECK(bytes == NULL);

        CHECK(mdg_sg_serialize(tree, &bytes, &len) == MDG_SG_OK);
        CHECK(bytes != NULL && len > 0);
        if (bytes) {
            const sp_node *err;
            const sp_node *cond;

            CHECK(mdg_sp_parse_stanza(bytes, len, &p) == MDG_SG_OK);
            CHECK(p != NULL);
            if (p) {
                CHECK_STR(p->ns, "jabber:client");
                CHECK_STR(p->local, "message");
                CHECK_STR(mdg_sp_attr(p, "id"), "m1");
                CHECK_STR(mdg_sp_attr(p, "from"), "alice@example.test/r1");
                CHECK_STR(mdg_sp_attr(p, "to"), "bob@example.test");
                CHECK_STR(mdg_sp_attr(p, "type"), "error");

                err = mdg_sp_child(p, "jabber:client", "error");
                CHECK(err != NULL);
                if (err) {
                    CHECK_STR(mdg_sp_attr(err, "type"), "cancel");
                    cond = mdg_sp_child(err, STANZAS_NS,
                                        "service-unavailable");
                    CHECK(cond != NULL);
                    if (cond) {
                        CHECK_STR(cond->ns, STANZAS_NS);
                        CHECK_STR(cond->local, "service-unavailable");
                    }
                    CHECK(mdg_sp_child(err, "jabber:client",
                                       "service-unavailable") == NULL);
                }
            }
            mdg_sp_free(p);
            p = NULL;
        }
        free(bytes);
        bytes = NULL;
        mdg_sg_free(tree);
        tree = NULL;
    }

    /* Invalid arguments and corrupt/empty input. */
    CHECK(mdg_sg_serialize(NULL, &bytes, &len) == MDG_SG_ERR_INVALID);
    CHECK(bytes == NULL && len == 0);
    {
        char dummy = 0;
        char *b = &dummy;
        size_t l = 99;

        CHECK(mdg_sg_serialize(NULL, &b, &l) == MDG_SG_ERR_INVALID);
        CHECK(b == NULL);
        CHECK(l == 0);
    }

    p = NULL;
    CHECK(mdg_sp_parse_stanza("not xml", 7, &p) != MDG_SG_OK);
    CHECK(p == NULL);
    CHECK(mdg_sp_parse_stanza("", 0, &p) != MDG_SG_OK);
    CHECK(p == NULL);
    CHECK(mdg_sp_parse_stanza(NULL, 0, &p) != MDG_SG_OK);
    CHECK(p == NULL);
    CHECK(mdg_sp_parse_stanza("not xml", 7, NULL) == MDG_SG_ERR_INVALID);
}

static void test_remove_children(void)
{
    static const char *const xml =
        "<message xmlns='jabber:client' from='a@b/r' to='c@d' type='chat'"
        " id='x'>"
        "<body>hi</body>"
        "<stanza-id xmlns='urn:xmpp:sid:0' id='s1' by='a@b'/>"
        "<stanza-id xmlns='urn:xmpp:sid:0' id='s2' by='c@d'/>"
        "<stanza-id xmlns='urn:other' id='o1' by='x'/>"
        "</message>";
    sg_node *tree = NULL;
    char out[2048];
    size_t len = 0;

    CHECK(capture_tree(xml, NULL, &tree) == 0);
    if (!tree) {
        return;
    }
    CHECK(tree->child_count == 4);
    CHECK(mdg_sg_remove_children(tree, "urn:xmpp:sid:0", "stanza-id") == 2);
    CHECK(tree->child_count == 2);
    if (tree->child_count == 2) {
        CHECK_STR(tree->children[0].local, "body");
        CHECK_STR(tree->children[0].text, "hi");
        CHECK_STR(tree->children[1].ns, "urn:other");
        CHECK_STR(tree->children[1].local, "stanza-id");
        CHECK_STR(attr_value(&tree->children[1], "", "id"), "o1");
    }
    CHECK(generate_tree(tree, out, sizeof out, &len) == 0);
    CHECK(strstr(out, "<body>hi</body>") != NULL);
    CHECK(strstr(out, "urn:other") != NULL);
    CHECK(strstr(out, "urn:xmpp:sid:0") == NULL);
    CHECK(mdg_sg_remove_children(tree, "urn:xmpp:sid:0", "stanza-id") == 0);
    CHECK(tree->child_count == 2);
    CHECK(mdg_sg_remove_children(NULL, "urn:xmpp:sid:0", "stanza-id") == -1);
    CHECK(mdg_sg_remove_children(tree, NULL, "stanza-id") == -1);
    CHECK(mdg_sg_remove_children(tree, "urn:xmpp:sid:0", NULL) == -1);
    mdg_sg_free(tree);
}

static void test_append_stanza_id_and_delay(void)
{
    static const char *const tail =
        "<stanza-id xmlns=\"urn:xmpp:sid:0\" id=\"u1\""
        " by=\"bob@example.test\"/>"
        "<delay xmlns=\"urn:xmpp:delay\" from=\"example.test\""
        " stamp=\"2026-01-01T00:00:00Z\"/></message>";
    sg_node *tree = NULL;
    char out[2048];
    size_t len = 0;

    CHECK(capture_tree("<message from='a@b/r' to='c@d' type='chat' id='m1'/>",
                       NULL, &tree) == 0);
    if (tree) {
        const sg_node *sid;
        const sg_node *delay;

        CHECK(tree->child_count == 0);
        CHECK(mdg_sg_append_stanza_id(tree, "u1", "bob@example.test") == 0);
        CHECK(mdg_sg_append_delay(tree, "example.test",
                                  "2026-01-01T00:00:00Z") == 0);
        CHECK(tree->child_count == 2);
        sid = tree->child_count >= 1 ? &tree->children[0] : NULL;
        delay = tree->child_count >= 2 ? &tree->children[1] : NULL;
        CHECK(sid != NULL);
        if (sid) {
            CHECK_STR(sid->ns, "urn:xmpp:sid:0");
            CHECK_STR(sid->local, "stanza-id");
            CHECK(sid->attr_count == 2);
            CHECK_STR(attr_value(sid, "", "id"), "u1");
            CHECK_STR(attr_value(sid, "", "by"), "bob@example.test");
            CHECK(sid->child_count == 0);
        }
        CHECK(delay != NULL);
        if (delay) {
            CHECK_STR(delay->ns, "urn:xmpp:delay");
            CHECK_STR(delay->local, "delay");
            CHECK(delay->attr_count == 2);
            CHECK_STR(attr_value(delay, "", "from"), "example.test");
            CHECK_STR(attr_value(delay, "", "stamp"),
                      "2026-01-01T00:00:00Z");
            CHECK(delay->child_count == 0);
        }
        CHECK(generate_tree(tree, out, sizeof out, &len) == 0);
        CHECK(len >= strlen(tail));
        if (len >= strlen(tail)) {
            CHECK_STR(out + len - strlen(tail), tail);
        }

        CHECK(mdg_sg_append_stanza_id(NULL, "u", "b") == -1);
        CHECK(mdg_sg_append_stanza_id(tree, NULL, "b") == -1);
        CHECK(mdg_sg_append_stanza_id(tree, "u", NULL) == -1);
        CHECK(mdg_sg_append_delay(NULL, "f", "s") == -1);
        CHECK(mdg_sg_append_delay(tree, NULL, "s") == -1);
        CHECK(mdg_sg_append_delay(tree, "f", NULL) == -1);
        CHECK(tree->child_count == 2);
        mdg_sg_free(tree);
    }
}

/* ---- arena-backed builders and mdg_out ownership modes ----------------- */

static void test_arena_from_sp(void)
{
    sp_node *clone = NULL;
    rq_arena *arena;
    sg_node *tree = NULL;
    sg_node *heap = NULL;
    char arena_out[4096];
    char heap_out[4096];
    size_t arena_len = 0;
    size_t heap_len = 0;

    CHECK(capture_clone(IQ_FIXTURE, &clone) == 0);
    if (!clone) {
        return;
    }
    arena = rq_arena_new(16384);
    CHECK(arena != NULL);
    if (arena) {
        CHECK(mdg_sg_from_sp_a(clone, "new@example.test/new", arena, &tree) ==
              MDG_SG_OK);
        CHECK(tree != NULL);
        if (tree) {
            CHECK(mdg_sg_from_sp(clone, "new@example.test/new", &heap) ==
                  MDG_SG_OK);
            CHECK(heap != NULL);
            if (heap) {
                CHECK(node_equal(tree, heap));
                CHECK(generate_tree(tree, arena_out, sizeof arena_out,
                                    &arena_len) == 0);
                CHECK(generate_tree(heap, heap_out, sizeof heap_out,
                                    &heap_len) == 0);
                CHECK(arena_len == heap_len);
                CHECK_STR(arena_out, heap_out);
                CHECK(strstr(arena_out, "from=\"new@example.test/new\"") !=
                      NULL);
                mdg_sg_free(heap);
            }
            mdg_sg_free_a(tree);
        }
        /* Reset poisons every byte used by the tree (ASan diagnoses stale
         * pointers without dereferencing them here). */
        rq_reset(arena);
#ifdef MDG_TEST_ASAN
        if (tree) {
            CHECK(__asan_address_is_poisoned(tree) != 0);
        }
#endif
        mdg_sg_from_sp_a(clone, NULL, arena, &tree);
        if (tree) {
            CHECK(generate_tree(tree, arena_out, sizeof arena_out,
                                &arena_len) == 0);
        }
        rq_arena_destroy(arena);
#ifdef MDG_TEST_ASAN
        if (tree) {
            CHECK(__asan_address_is_poisoned(tree) != 0);
        }
#endif
    }
    mdg_sp_free(clone);
}

static void test_arena_copy_and_error(void)
{
    sp_node *src = NULL;
    rq_arena *arena;
    sg_node *arena_tree = NULL;
    sg_node *heap_tree = NULL;
    char a_buf[4096];
    char h_buf[4096];
    size_t a_len = 0;
    size_t h_len = 0;

    CHECK(capture_clone("<presence id='p' from='old@x/y' to='a@b/c'>"
                        "<status>bye</status></presence>",
                        &src) == 0);
    if (!src) {
        return;
    }
    arena = rq_arena_new(8192);
    CHECK(arena != NULL);
    if (arena) {
        CHECK(mdg_sg_copy_with_a(src, "f@x/r", "t@b", arena, &arena_tree) ==
              MDG_SG_OK);
        CHECK(mdg_sg_copy_with(src, "f@x/r", "t@b", &heap_tree) ==
              MDG_SG_OK);
        CHECK(arena_tree && heap_tree);
        if (arena_tree && heap_tree) {
            CHECK(node_equal(arena_tree, heap_tree));
            CHECK(generate_tree(arena_tree, a_buf, sizeof a_buf, &a_len) == 0);
            CHECK(generate_tree(heap_tree, h_buf, sizeof h_buf, &h_len) == 0);
            CHECK_STR(a_buf, h_buf);
            CHECK(strstr(a_buf, "from=\"f@x/r\"") != NULL);
            CHECK(strstr(a_buf, "to=\"t@b\"") != NULL);
        }
        mdg_sg_free(heap_tree);
        heap_tree = NULL;

        /* NULL to removes the attribute in arena mode too. */
        CHECK(mdg_sg_copy_with_a(src, NULL, NULL, arena, &arena_tree) ==
              MDG_SG_OK);
        CHECK(mdg_sg_copy_with(src, NULL, NULL, &heap_tree) == MDG_SG_OK);
        CHECK(arena_tree && heap_tree);
        if (arena_tree && heap_tree) {
            CHECK(node_equal(arena_tree, heap_tree));
            CHECK(generate_tree(arena_tree, a_buf, sizeof a_buf, &a_len) == 0);
            CHECK(strstr(a_buf, "to=") == NULL);
        }
        mdg_sg_free(heap_tree);
        heap_tree = NULL;
        rq_reset(arena);

        /* IQ error builder matches the heap builder node for node. */
        {
            static const char *const orig =
                "<iq from='alice@example.test/a'"
                " to='bob@example.test/b' id='p1' type='get'>"
                "<query xmlns='urn:example:q'><x>1</x></query>"
                "<ping xmlns='urn:xmpp:ping'/></iq>";
            sp_node *orig_sp = NULL;

            CHECK(capture_clone(orig, &orig_sp) == 0);
            if (orig_sp) {
                CHECK(mdg_sg_iq_error_a("p1", "example.test",
                                        "alice@example.test/a", "cancel",
                                        "service-unavailable", orig_sp,
                                        arena, &arena_tree) == MDG_SG_OK);
                CHECK(mdg_sg_iq_error("p1", "example.test",
                                      "alice@example.test/a", "cancel",
                                      "service-unavailable", orig_sp,
                                      &heap_tree) == MDG_SG_OK);
                CHECK(arena_tree && heap_tree);
                if (arena_tree && heap_tree) {
                    CHECK(node_equal(arena_tree, heap_tree));
                    CHECK(generate_tree(arena_tree, a_buf, sizeof a_buf,
                                        &a_len) == 0);
                    CHECK(generate_tree(heap_tree, h_buf, sizeof h_buf,
                                        &h_len) == 0);
                    CHECK_STR(a_buf, h_buf);
                }
                mdg_sg_free(heap_tree);
                heap_tree = NULL;
                mdg_sp_free(orig_sp);
            }
        }
        rq_arena_destroy(arena);
    }
    mdg_sp_free(src);
}

static void test_arena_alloc_failure_and_helpers(void)
{
    sp_node *clone = NULL;
    rq_arena *tiny;
    rq_arena *arena;
    sg_node *tree = NULL;
    sg_node *node;
    sg_node *child;
    char buf[1024];
    size_t len = 0;

    CHECK(capture_clone(IQ_FIXTURE, &clone) == 0);
    if (!clone) {
        return;
    }
    tiny = rq_arena_new(32);
    CHECK(tiny != NULL);
    if (tiny) {
        CHECK(mdg_sg_from_sp_a(clone, NULL, tiny, &tree) ==
              MDG_SG_ERR_NOMEM);
        CHECK(tree == NULL);
        CHECK(mdg_sg_iq_error_a("i", "f", "t", "modify", "bad-request",
                                clone, tiny, &tree) == MDG_SG_ERR_NOMEM);
        CHECK(tree == NULL);
        rq_arena_destroy(tiny);
    }
    CHECK(mdg_sg_from_sp_a(clone, NULL, NULL, &tree) ==
          MDG_SG_ERR_INVALID);
    CHECK(tree == NULL);

    arena = rq_arena_new(16384);
    CHECK(arena != NULL);
    if (arena) {
        mdg_sg_test_fail_arena_alloc_after(0);
        CHECK(mdg_sg_from_sp_a(clone, NULL, arena, &tree) ==
              MDG_SG_ERR_NOMEM);
        CHECK(tree == NULL);
        mdg_sg_test_fail_arena_alloc_after(-1);
        rq_reset(arena);
        CHECK(mdg_sg_from_sp_a(clone, NULL, arena, &tree) == MDG_SG_OK);
        CHECK(tree != NULL);

        rq_reset(arena);
        tree = NULL;
        node = mdg_sg_arena_node_new(arena, "jabber:client", "message");
        CHECK(node != NULL);
        if (node) {
            CHECK(mdg_sg_arena_node_set_text(arena, node, "hi") == 0);
            CHECK(mdg_sg_arena_node_add_attr(arena, node, "id", "h1") == 0);
            CHECK(mdg_sg_arena_node_add_attr(arena, node, "from",
                                             "a@b/r") == 0);
            child = mdg_sg_arena_node_new(arena, "jabber:client", "body");
            CHECK(child != NULL);
            if (child) {
                CHECK(mdg_sg_arena_node_set_text(arena, child, "text") == 0);
                CHECK(mdg_sg_arena_node_add_child(arena, node, child) == 0);
            }
            CHECK(generate_tree(node, buf, sizeof buf, &len) == 0);
            CHECK_STR(buf, "<message xmlns=\"jabber:client\" id=\"h1\""
                           " from=\"a@b/r\">hi<body>text</body></message>");
        }
        rq_arena_destroy(arena);
    }
    mdg_sp_free(clone);
}

static void test_out_ownership_modes(void)
{
    mdg_out out;
    rq_arena *arena;
    rq_arena *other_arena;
    rq_shared *shared;
    sp_node *clone = NULL;
    sg_node *tree = NULL;
    sg_node *tree2 = NULL;
    sg_node *outside = NULL;
    sg_node *heap = NULL;
    int conn = 0;

    CHECK(capture_clone("<message from='a@b/r' to='c@d'><body>x</body>"
                        "</message>",
                        &clone) == 0);
    arena = rq_arena_new(8192);
    other_arena = rq_arena_new(1024);
    CHECK(arena != NULL && other_arena != NULL && clone != NULL);
    if (!arena || !other_arena || !clone) {
        mdg_sp_free(clone);
        rq_arena_destroy(arena);
        rq_arena_destroy(other_arena);
        return;
    }

    memset(&out, 0, sizeof out);
    CHECK(out.mode == MDG_OUT_HEAP);
    CHECK(mdg_out_init_arena(&out, arena) == 0);
    CHECK(out.mode == MDG_OUT_ARENA && out.arena == arena);
    CHECK(mdg_sg_from_sp_a(clone, NULL, arena, &tree) == MDG_SG_OK);
    CHECK(mdg_sg_from_sp_a(clone, NULL, arena, &tree2) == MDG_SG_OK);
    CHECK(mdg_sg_from_sp_a(clone, NULL, other_arena, &outside) == MDG_SG_OK);
    CHECK(mdg_sg_from_sp(clone, NULL, &heap) == MDG_SG_OK);
    CHECK(tree && tree2 && outside && heap);

    /* Heap or other-arena stanzas are rejected by an arena-mode list. */
    CHECK(mdg_out_add(&out, &conn, heap) == -1);
    CHECK(mdg_out_add(&out, &conn, outside) == -1);
    CHECK(mdg_out_add(&out, &conn, NULL) == -1);
    CHECK(out.count == 0);
    CHECK(mdg_out_add(&out, &conn, tree) == 0);
    CHECK(mdg_out_add(&out, &conn, tree2) == 0);
    CHECK(out.count == 2);
    /* Mode cannot be switched while non-empty. */
    {
        rq_arena *tmp = rq_arena_new(256);
        if (tmp) {
            rq_set_root(tmp, tmp);
            {
                rq_shared *other = rq_shared_new(tmp);
                if (other) {
                    CHECK(mdg_out_init_shared(&out, other) == -1);
                    CHECK(out.mode == MDG_OUT_ARENA && out.count == 2);
                    rq_shared_release(other);
                }
            }
        }
    }
    mdg_out_free(&out);
    CHECK(out.mode == MDG_OUT_HEAP && out.items == NULL && out.count == 0 &&
          out.arena == NULL && out.shared == NULL);
#ifdef MDG_TEST_ASAN
    CHECK(__asan_address_is_poisoned(tree) != 0);
#endif
    mdg_sg_free(heap);
    arena = NULL;

    /* init_arena requires a fresh arena and an empty heap-mode list. */
    memset(&out, 0, sizeof out);
    CHECK(mdg_out_init_arena(&out, NULL) == -1);
    CHECK(mdg_out_init_shared(&out, NULL) == -1);
    {
        rq_arena *fresh = rq_arena_new(1024);
        if (fresh) {
            CHECK(rq_alloc(fresh, 8, 8) != NULL);
            CHECK(mdg_out_init_arena(&out, fresh) == -1);
            rq_arena_destroy(fresh);
        }
    }
    {
        sg_node *one = NULL;
        memset(&out, 0, sizeof out);
        CHECK(mdg_sg_presence_new(NULL, "h1", "a@b/r", "a@b", &one) ==
              MDG_SG_OK);
        {
            rq_arena *fresh = rq_arena_new(1024);
            if (fresh) {
                CHECK(mdg_out_add(&out, &conn, one) == 0);
                CHECK(mdg_out_init_arena(&out, fresh) == -1);
                CHECK(out.mode == MDG_OUT_HEAP && out.count == 1);
                rq_arena_destroy(fresh);
            }
        }
        mdg_out_free(&out);
    }

    /* Shared mode retains on init, releases on free. */
    arena = rq_arena_new(8192);
    CHECK(arena != NULL);
    if (arena) {
        CHECK(mdg_sg_from_sp_a(clone, NULL, arena, &tree) == MDG_SG_OK);
        rq_set_root(arena, tree);
        shared = rq_shared_new(arena);
    } else {
        shared = NULL;
    }
    CHECK(shared != NULL);
    if (shared) {
        memset(&out, 0, sizeof out);
        CHECK(rq_shared_refs(shared) == 1);
        CHECK(mdg_out_init_shared(&out, shared) == 0);
        CHECK(out.mode == MDG_OUT_SHARED && out.shared == shared);
        CHECK(rq_shared_refs(shared) == 2);
        CHECK(mdg_out_add(&out, &conn, tree) == 0);
        CHECK(mdg_out_add(&out, &conn, outside) == -1);
        CHECK(mdg_out_add(&out, &conn, heap) == -1);
        CHECK(out.count == 1);
        mdg_out_free(&out);
        CHECK(rq_shared_refs(shared) == 1);
        CHECK(out.mode == MDG_OUT_HEAP && out.items == NULL);
        mdg_out_free(&out);
        rq_shared_release(shared);
#ifdef MDG_TEST_ASAN
        CHECK(__asan_address_is_poisoned(tree) != 0);
#endif
    }
    mdg_sp_free(clone);
    rq_arena_destroy(other_arena);

    /* Invalid mode is rejected. */
    memset(&out, 0, sizeof out);
    out.mode = (mdg_out_mode)99;
    CHECK(mdg_out_add(&out, &conn, NULL) == -1);
    memset(&out, 0, sizeof out);
}

int main(void)
{
    test_sp_helpers_run();
    test_conversion_preserves_tree();
    test_override_from();
    test_iq_error();
    test_clone_roundtrip();
    test_copy_with();
    test_presence_new();
    test_presence_error();
    test_measure();
    test_message_error();
    test_serialize_and_parse_roundtrip();
    test_remove_children();
    test_append_stanza_id_and_delay();
    test_out_list();
    test_arena_from_sp();
    test_arena_copy_and_error();
    test_arena_alloc_failure_and_helpers();
    test_out_ownership_modes();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_unit_stanza: all checks passed\n");
    return 0;
}
