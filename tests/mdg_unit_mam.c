#include "mdg_mam.h"

#include "mdg_registry.h"
#include "mdg_stanza.h"
#include "mdg_test_support.h"
#include "mdg_test_template.h"
#include "stanza_parser.h"
#include "xmpp_persistence.h"
#include "xmpp_persistence_sqlite.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define STREAM_HDR                                                            \
    "<stream:stream xmlns:stream='http://etherx.jabber.org/streams'"          \
    " xmlns='jabber:client' version='1.0'>"
#define STANZAS_NS "urn:ietf:params:xml:ns:xmpp-stanzas"
#define RSM_NS "http://jabber.org/protocol/rsm"
#define XML_NS "http://www.w3.org/XML/1998/namespace"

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

typedef struct {
    char dir[MDG_TEST_PATH_MAX];
    char db_path[MDG_TEST_PATH_MAX];
    xmp_persistence *store;
    mdg_mam mam;
    mdg_session alice_r1;
    mdg_session alice_r2;
    mdg_session bob_r1;
    int conn_alice_r1;
    int conn_alice_r2;
    int conn_bob_r1;
} fixture;

static void make_session(mdg_session *s, const char *local, const char *domain,
                         const char *resource, void *conn)
{
    memset(s, 0, sizeof *s);
    s->conn = conn;
    snprintf(s->localpart, sizeof s->localpart, "%s", local);
    snprintf(s->domain, sizeof s->domain, "%s", domain);
    snprintf(s->resource, sizeof s->resource, "%s", resource);
    snprintf(s->bare, sizeof s->bare, "%s@%s", local, domain);
    snprintf(s->full, sizeof s->full, "%s@%s/%s", local, domain, resource);
    s->active = 1;
}

static int fixture_init(fixture *f)
{
    xmp_error err;

    memset(f, 0, sizeof *f);
    if (mdg_test_make_temp_dir(f->dir, sizeof f->dir) != 0) {
        CHECK(0);
        return -1;
    }
    if (mdg_test_path_join(f->db_path, sizeof f->db_path, f->dir,
                           "madrigal.sqlite") != 0) {
        CHECK(0);
        return -1;
    }
    if (mdg_test_template_persistence_copy("madrigal", f->db_path) != 0) {
        CHECK(0);
        return -1;
    }
    xmp_error_clear(&err);
    if (xmp_sqlite_open(f->db_path, &f->store, &err) != XMP_OK || !f->store) {
        CHECK(0);
        return -1;
    }
    make_session(&f->alice_r1, "alice", "example.test", "r1",
                 &f->conn_alice_r1);
    make_session(&f->alice_r2, "alice", "example.test", "r2",
                 &f->conn_alice_r2);
    make_session(&f->bob_r1, "bob", "example.test", "r1", &f->conn_bob_r1);
    mdg_mam_init(&f->mam, f->store);
    return 0;
}

static void fixture_destroy(fixture *f)
{
    xmp_close(f->store);
    mdg_test_remove_dir(f->dir);
    memset(f, 0, sizeof *f);
}

/* ---- parse helper: parse one complete stanza into an sp_node ----------- */

static int parse_sp(const char *xml, sp_node **out)
{
    *out = NULL;
    if (mdg_sp_parse_stanza(xml, strlen(xml), out) != MDG_SG_OK || !*out) {
        return -1;
    }
    return 0;
}

/* ---- handle helper: parse XML and invoke mdg_mam_handle ---------------- */

typedef struct {
    mdg_mam *mam;
    const mdg_session *sender;
    mdg_out result;
    int status;
    int calls;
} handle_ctx;

static int handle_cb(void *ud, const sp_event *ev)
{
    handle_ctx *ctx = ud;

    if (ev->kind == SP_EV_ERROR) {
        return 0;
    }
    if ((ev->kind == SP_EV_STANZA || ev->kind == SP_EV_OTHER_TOP) &&
        ev->root) {
        if (ctx->calls == 0) {
            ctx->status = mdg_mam_handle(ctx->mam, ctx->sender, ev->root,
                                         &ctx->result);
        }
        ctx->calls++;
    }
    return 0;
}

static int handle_xml(mdg_mam *m, const mdg_session *sender, const char *xml,
                      mdg_out *out)
{
    sp_parser *p;
    handle_ctx ctx;
    int ok = 0;

    memset(out, 0, sizeof *out);
    memset(&ctx, 0, sizeof ctx);
    ctx.mam = m;
    ctx.sender = sender;
    ctx.status = -1;
    p = sp_parser_create(handle_cb, &ctx);
    if (!p) {
        return -1;
    }
    if (sp_parser_feed(p, (const unsigned char *)STREAM_HDR,
                       strlen(STREAM_HDR)) == SP_FEED_OK &&
        sp_parser_feed(p, (const unsigned char *)xml, strlen(xml)) ==
            SP_FEED_OK &&
        ctx.calls == 1 && ctx.status == 0) {
        ok = 1;
    }
    sp_parser_destroy(p);
    if (!ok) {
        mdg_out_free(&ctx.result);
        return -1;
    }
    *out = ctx.result;
    return 0;
}

/* ---- structural assertions on sg_node trees ---------------------------- */

static int is_ns(const char *have, const char *want)
{
    const char *h = have ? have : "";

    return strcmp(h, want ? want : "") == 0;
}

static const sg_node *sg_child(const sg_node *n, const char *ns,
                               const char *local)
{
    size_t i;

    if (!n) {
        return NULL;
    }
    for (i = 0; i < n->child_count; i++) {
        const sg_node *c = &n->children[i];

        if (is_ns(c->ns, ns) && c->local && strcmp(c->local, local) == 0) {
            return c;
        }
    }
    return NULL;
}

static const char *sg_attr_val(const sg_node *n, const char *local)
{
    size_t i;

    if (!n) {
        return NULL;
    }
    for (i = 0; i < n->attr_count; i++) {
        const char *ans = n->attrs[i].ns ? n->attrs[i].ns : "";

        if (ans[0] == '\0' && n->attrs[i].local &&
            strcmp(n->attrs[i].local, local) == 0) {
            return n->attrs[i].value;
        }
    }
    return NULL;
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

static void check_iq_full(const sg_node *root, const char *type, const char *id,
                          const char *from, const char *to)
{
    CHECK(root != NULL);
    if (!root) {
        return;
    }
    CHECK_STR(root->ns, "jabber:client");
    CHECK_STR(root->local, "iq");
    CHECK_STR(sg_attr_val(root, "type"), type);
    CHECK(count_attr(root, "type") == 1);
    CHECK(count_attr(root, "from") == 1);
    CHECK(count_attr(root, "to") == 1);
    CHECK_STR(sg_attr_val(root, "from"), from);
    CHECK_STR(sg_attr_val(root, "to"), to);
    if (id) {
        CHECK_STR(sg_attr_val(root, "id"), id);
        CHECK(count_attr(root, "id") == 1);
    } else {
        CHECK(sg_attr_val(root, "id") == NULL);
        CHECK(count_attr(root, "id") == 0);
    }
}

static void expect_iq_error(const mdg_out *out, const mdg_session *sender,
                            const char *err_type, const char *condition,
                            const char *id, size_t payload_children)
{
    const sg_node *root;
    const sg_node *err;
    const sg_node *cond;

    CHECK(out->count == 1);
    if (out->count != 1) {
        return;
    }
    CHECK(out->items[0].conn == sender->conn);
    root = out->items[0].stanza;
    check_iq_full(root, "error", id, sender->bare, sender->full);
    if (!root) {
        return;
    }
    CHECK(root->child_count == payload_children + 1);
    err = sg_child(root, "jabber:client", "error");
    CHECK(err != NULL);
    if (!err) {
        return;
    }
    CHECK_STR(sg_attr_val(err, "type"), err_type);
    cond = sg_child(err, STANZAS_NS, condition);
    CHECK(cond != NULL);
}

/* ---- tests -------------------------------------------------------------- */

static void test_is_request_and_dispatch_validation(void)
{
    fixture f;
    mdg_out out;
    sp_node *sp = NULL;
    const sg_node *root;
    const sg_node *fin;
    const sg_node *set;

    if (fixture_init(&f) != 0) {
        return;
    }

    /* mdg_mam_is_request */
    CHECK(parse_sp("<iq type='set' id='q'><query xmlns='urn:xmpp:mam:2'/></iq>",
                   &sp) == 0);
    CHECK(sp != NULL && mdg_mam_is_request(sp) == 1);
    mdg_sp_free(sp);
    sp = NULL;
    CHECK(parse_sp("<iq type='get' id='m'><metadata xmlns='urn:xmpp:mam:2'/></iq>",
                   &sp) == 0);
    CHECK(sp != NULL && mdg_mam_is_request(sp) == 1);
    mdg_sp_free(sp);
    sp = NULL;
    CHECK(parse_sp("<iq type='get' id='r'><query xmlns='jabber:iq:roster'/></iq>",
                   &sp) == 0);
    CHECK(sp != NULL && mdg_mam_is_request(sp) == 0);
    mdg_sp_free(sp);
    sp = NULL;
    CHECK(parse_sp("<iq type='set' id='o'><other xmlns='urn:xmpp:mam:2'/></iq>",
                   &sp) == 0);
    CHECK(sp != NULL && mdg_mam_is_request(sp) == 0);
    mdg_sp_free(sp);
    sp = NULL;
    CHECK(parse_sp("<iq type='get' id='d'><metadata xmlns='jabber:x:data'/></iq>",
                   &sp) == 0);
    CHECK(sp != NULL && mdg_mam_is_request(sp) == 0);
    mdg_sp_free(sp);
    CHECK(mdg_mam_is_request(NULL) == 0);

    /* MAM child plus extra child -> bad-request, payload echoed (2 children) */
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='set' id='e1'>"
                     "<query xmlns='urn:xmpp:mam:2'/>"
                     "<query xmlns='jabber:iq:roster'/></iq>",
                     &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "e1", 2);
    mdg_out_free(&out);

    /* metadata with set -> bad-request */
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='set' id='e2'>"
                     "<metadata xmlns='urn:xmpp:mam:2'/></iq>",
                     &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "e2", 1);
    mdg_out_free(&out);

    /* query with result type -> bad-request */
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='result' id='e3'>"
                     "<query xmlns='urn:xmpp:mam:2'/></iq>",
                     &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "e3", 1);
    mdg_out_free(&out);

    /* missing type -> bad-request */
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq id='e4'><query xmlns='urn:xmpp:mam:2'/></iq>",
                     &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "e4", 1);
    mdg_out_free(&out);

    /* node attribute -> item-not-found */
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='set' id='e5'>"
                     "<query xmlns='urn:xmpp:mam:2' node='x'/></iq>",
                     &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "cancel", "item-not-found", "e5", 1);
    mdg_out_free(&out);

    /* unknown attribute -> bad-request */
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='set' id='e6'>"
                     "<query xmlns='urn:xmpp:mam:2' foo='1'/></iq>",
                     &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "e6", 1);
    mdg_out_free(&out);

    /* empty archive search -> result IQ with fin / empty RSM set */
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='set' id='q1'>"
                     "<query xmlns='urn:xmpp:mam:2'/></iq>",
                     &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        CHECK(out.items[0].conn == &f.conn_alice_r1);
        root = out.items[0].stanza;
        check_iq_full(root, "result", "q1", "alice@example.test",
                      "alice@example.test/r1");
        CHECK(root && root->child_count == 1);
        fin = sg_child(root, MDG_MAM_NS, "fin");
        CHECK(fin != NULL);
        CHECK_STR(sg_attr_val(fin, "complete"), "true");
        set = sg_child(fin, RSM_NS, "set");
        CHECK(set != NULL);
        CHECK(set && set->child_count == 0);
    }
    mdg_out_free(&out);

    fixture_destroy(&f);
}

int main(void)
{
    test_is_request_and_dispatch_validation();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_mam: all checks passed\n");
    return 0;
}
