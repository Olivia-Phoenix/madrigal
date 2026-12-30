#include "mdg_roster.h"

#include "mdg_registry.h"
#include "mdg_stanza.h"
#include "mdg_test_support.h"
#include "mdg_test_template.h"
#include "stanza_generator.h"
#include "stanza_parser.h"
#include "xmpp_persistence.h"
#include "xmpp_persistence_sqlite.h"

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
#define STANZAS_NS "urn:ietf:params:xml:ns:xmpp-stanzas"
#define ROSTER_NS "jabber:iq:roster"

typedef struct {
    char dir[MDG_TEST_PATH_MAX];
    char db_path[MDG_TEST_PATH_MAX];
    xmp_persistence *store;
    mdg_registry *reg;
    mdg_session *alice_r1;
    mdg_session *alice_r2;
    mdg_session *bob_r1;
    mdg_session *carol_r1;
    int conn_alice_r1;
    int conn_alice_r2;
    int conn_bob_r1;
    int conn_carol_r1;
    mdg_roster roster;
} fixture;

static void fixture_init(fixture *f)
{
    mdg_session *old = NULL;
    xmp_error err;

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
    if (xmp_sqlite_open(f->db_path, &f->store, &err) != XMP_OK ||
        !f->store) {
        CHECK(0);
        return;
    }
    f->reg = mdg_registry_create();
    CHECK(f->reg != NULL);
    if (!f->reg) {
        return;
    }
    CHECK(mdg_registry_bind(f->reg, "alice", "example.test", "r1",
                            &f->conn_alice_r1, NULL, NULL, &f->alice_r1,
                            &old) == MDG_BIND_OK);
    CHECK(f->alice_r1 != NULL && old == NULL);
    CHECK(mdg_registry_bind(f->reg, "alice", "example.test", "r2",
                            &f->conn_alice_r2, NULL, NULL, &f->alice_r2,
                            &old) == MDG_BIND_OK);
    CHECK(f->alice_r2 != NULL && old == NULL);
    CHECK(mdg_registry_bind(f->reg, "bob", "example.test", "r1",
                            &f->conn_bob_r1, NULL, NULL, &f->bob_r1,
                            &old) == MDG_BIND_OK);
    CHECK(f->bob_r1 != NULL && old == NULL);
    CHECK(mdg_registry_bind(f->reg, "carol", "example.test", "r1",
                            &f->conn_carol_r1, NULL, NULL, &f->carol_r1,
                            &old) == MDG_BIND_OK);
    CHECK(f->carol_r1 != NULL && old == NULL);
    mdg_session_activate(f->alice_r1);
    mdg_session_activate(f->alice_r2);
    mdg_session_activate(f->bob_r1);
    /* carol/r1 stays reserved. */
    mdg_roster_init(&f->roster, f->store, f->reg, "example.test");
}

static void fixture_destroy(fixture *f)
{
    mdg_registry_destroy(f->reg);
    mdg_session_free(f->alice_r1);
    mdg_session_free(f->alice_r2);
    mdg_session_free(f->bob_r1);
    mdg_session_free(f->carol_r1);
    xmp_close(f->store);
    mdg_test_remove_dir(f->dir);
    memset(f, 0, sizeof *f);
}

/* ---- handle helper: parse XML and invoke mdg_roster_handle ------------ */

typedef struct {
    mdg_roster *roster;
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
            ctx->status = mdg_roster_handle(ctx->roster, ctx->sender,
                                            ev->root, &ctx->result);
        }
        ctx->calls++;
    }
    return 0;
}

static int handle_xml(mdg_roster *r, const mdg_session *sender,
                      const char *xml, mdg_out *out)
{
    sp_parser *p;
    handle_ctx ctx;
    int ok = 0;

    memset(out, 0, sizeof *out);
    memset(&ctx, 0, sizeof ctx);
    ctx.roster = r;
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

/* ---- serialize and parse back into an owned tree ---------------------- */

static char *serialize_tree(const sg_node *tree)
{
    size_t cap = 1024;

    for (;;) {
        char *buf = malloc(cap);
        sg_buffer b;
        sg_status st;

        if (!buf) {
            return NULL;
        }
        b.data = buf;
        b.len = 0;
        b.cap = cap;
        st = sg_other_top(&b, tree);
        if (st == SG_OK && b.len < cap) {
            buf[b.len] = '\0';
            return buf;
        }
        free(buf);
        if (st != SG_OK && st != SG_ENOSPC) {
            return NULL;
        }
        if (cap > ((size_t)1 << 20)) {
            return NULL;
        }
        cap *= 2;
    }
}

static long serialized_len(const sg_node *node)
{
    size_t cap = 1024;

    for (;;) {
        char *buf = malloc(cap);
        sg_buffer b;
        sg_status st;

        if (!buf) {
            return -1;
        }
        b.data = buf;
        b.len = 0;
        b.cap = cap;
        st = sg_other_top(&b, node);
        free(buf);
        if (st == SG_OK && b.len < cap) {
            return (long)b.len;
        }
        if (st != SG_OK && st != SG_ENOSPC) {
            return -1;
        }
        if (cap > ((size_t)1 << 20)) {
            return -1;
        }
        cap *= 2;
    }
}

typedef struct {
    sg_node *tree;
    int calls;
    int status;
} parse_ctx;

static int parse_cb(void *ud, const sp_event *ev)
{
    parse_ctx *ctx = ud;

    if (ev->kind == SP_EV_ERROR) {
        return 0;
    }
    if ((ev->kind == SP_EV_STANZA || ev->kind == SP_EV_OTHER_TOP) &&
        ev->root) {
        if (ctx->calls == 0) {
            if (mdg_sg_from_sp(ev->root, NULL, &ctx->tree) == MDG_SG_OK &&
                ctx->tree) {
                ctx->status = 0;
            } else {
                ctx->status = -1;
            }
        }
        ctx->calls++;
    }
    return 0;
}

static int parse_xml_owned(const char *xml, sg_node **out)
{
    sp_parser *p;
    parse_ctx ctx;
    int ok = 0;

    *out = NULL;
    memset(&ctx, 0, sizeof ctx);
    ctx.status = -1;
    p = sp_parser_create(parse_cb, &ctx);
    if (!p) {
        return -1;
    }
    if (sp_parser_feed(p, (const unsigned char *)STREAM_HDR,
                       strlen(STREAM_HDR)) == SP_FEED_OK &&
        sp_parser_feed(p, (const unsigned char *)xml, strlen(xml)) ==
            SP_FEED_OK &&
        ctx.calls == 1 && ctx.status == 0 && ctx.tree != NULL) {
        ok = 1;
    }
    sp_parser_destroy(p);
    if (!ok) {
        mdg_sg_free(ctx.tree);
        return -1;
    }
    *out = ctx.tree;
    return 0;
}

typedef struct {
    sg_node *tree;
    char *xml;
} parsed_action;

static int parse_action(const mdg_out_item *a, parsed_action *out)
{
    memset(out, 0, sizeof *out);
    if (!a || !a->stanza) {
        return -1;
    }
    out->xml = serialize_tree(a->stanza);
    if (!out->xml) {
        return -1;
    }
    if (parse_xml_owned(out->xml, &out->tree) != 0) {
        free(out->xml);
        memset(out, 0, sizeof *out);
        return -1;
    }
    return 0;
}

static void parsed_action_free(parsed_action *p)
{
    if (!p) {
        return;
    }
    mdg_sg_free(p->tree);
    free(p->xml);
    memset(p, 0, sizeof *p);
}

/* ---- structural assertions on parsed trees ---------------------------- */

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

static void check_iq_common(const sg_node *root, const char *type,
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
}

static void check_iq_full(const sg_node *root, const char *type,
                          const char *id, const char *from, const char *to)
{
    check_iq_common(root, type, from, to);
    CHECK(root != NULL);
    if (!root) {
        return;
    }
    if (id) {
        CHECK_STR(sg_attr_val(root, "id"), id);
    } else {
        CHECK(sg_attr_val(root, "id") == NULL);
    }
    CHECK(count_attr(root, "id") == (id ? 1u : 0u));
    CHECK(root->attr_count == (id ? 4u : 3u));
}

static void check_error_fields(const parsed_action *p, const char *err_type,
                               const char *condition, const char *from,
                               const char *to, const char *id,
                               size_t payload_children)
{
    const sg_node *root = p->tree;
    const sg_node *err;
    const sg_node *cond;

    check_iq_full(root, "error", id, from, to);
    if (!root) {
        return;
    }
    CHECK(root->child_count == payload_children + 1);
    if (root->child_count == 0) {
        return;
    }
    err = &root->children[root->child_count - 1];
    CHECK_STR(err->ns, "jabber:client");
    CHECK_STR(err->local, "error");
    CHECK_STR(sg_attr_val(err, "type"), err_type);
    CHECK(err->attr_count == 1);
    CHECK(err->child_count == 1);
    if (err->child_count != 1) {
        return;
    }
    cond = &err->children[0];
    CHECK_STR(cond->ns, STANZAS_NS);
    CHECK_STR(cond->local, condition);
    CHECK(cond->attr_count == 0);
    CHECK(cond->child_count == 0);
}

static void check_item(const sg_node *item, const char *jid, const char *name,
                       const char *subscription, const char *ask,
                       const char *const *groups, size_t group_count)
{
    size_t i;

    CHECK(item != NULL);
    if (!item) {
        return;
    }
    CHECK_STR(item->ns, ROSTER_NS);
    CHECK_STR(item->local, "item");
    CHECK_STR(sg_attr_val(item, "jid"), jid);
    if (name) {
        CHECK_STR(sg_attr_val(item, "name"), name);
    } else {
        CHECK(sg_attr_val(item, "name") == NULL);
        CHECK(count_attr(item, "name") == 0);
    }
    if (subscription) {
        CHECK_STR(sg_attr_val(item, "subscription"), subscription);
    } else {
        CHECK(sg_attr_val(item, "subscription") == NULL);
        CHECK(count_attr(item, "subscription") == 0);
    }
    if (ask) {
        CHECK_STR(sg_attr_val(item, "ask"), ask);
    } else {
        CHECK(sg_attr_val(item, "ask") == NULL);
        CHECK(count_attr(item, "ask") == 0);
    }
    CHECK(item->attr_count ==
          (size_t)(1 + (name ? 1 : 0) + (subscription ? 1 : 0) +
                   (ask ? 1 : 0)));
    CHECK(item->child_count == group_count);
    for (i = 0; i < group_count && i < item->child_count; i++) {
        const sg_node *g = &item->children[i];

        CHECK_STR(g->ns, ROSTER_NS);
        CHECK_STR(g->local, "group");
        CHECK_STR(g->text, groups[i]);
        CHECK(g->attr_count == 0);
        CHECK(g->child_count == 0);
    }
}

/* Every output must be a roster push to one active alice resource carrying a
 * single subscription='remove' item for contact; the two push ids must be
 * id1 and id2 across the two resources. */
static void check_alice_remove_pushes(const fixture *f, const mdg_out *out,
                                      const char *contact, const char *id1,
                                      const char *id2)
{
    parsed_action p;
    int saw_r1 = 0;
    int saw_r2 = 0;
    int saw_id1 = 0;
    int saw_id2 = 0;
    size_t i;

    CHECK(out->count == 2);
    if (out->count != 2) {
        return;
    }
    for (i = 0; i < out->count; i++) {
        const sg_node *q;
        const char *id;
        const char *to;

        CHECK(out->items[i].conn == &f->conn_alice_r1 ||
              out->items[i].conn == &f->conn_alice_r2);
        if (out->items[i].conn == &f->conn_alice_r1) {
            saw_r1++;
            to = "alice@example.test/r1";
        } else {
            saw_r2++;
            to = "alice@example.test/r2";
        }
        CHECK(parse_action(&out->items[i], &p) == 0);
        if (p.tree) {
            check_iq_common(p.tree, "set", "alice@example.test", to);
            id = sg_attr_val(p.tree, "id");
            CHECK(id != NULL);
            if (id) {
                if (strcmp(id, id1) == 0) {
                    saw_id1++;
                } else if (strcmp(id, id2) == 0) {
                    saw_id2++;
                }
            }
            CHECK(p.tree->child_count == 1);
            if (p.tree->child_count == 1) {
                q = &p.tree->children[0];
                CHECK_STR(q->ns, ROSTER_NS);
                CHECK_STR(q->local, "query");
                CHECK(q->attr_count == 0);
                CHECK(q->child_count == 1);
                if (q->child_count == 1) {
                    check_item(&q->children[0], contact, NULL, "remove",
                               NULL, NULL, 0);
                }
            }
        }
        parsed_action_free(&p);
    }
    CHECK(saw_r1 == 1 && saw_r2 == 1);
    CHECK(saw_id1 == 1 && saw_id2 == 1);
}

/* ---- XML builders ------------------------------------------------------ */

static char *build_item_set_xml(const char *id, const char *jid,
                                const char *name, const char *const *groups,
                                size_t group_count)
{
    size_t cap = 256;
    size_t len = 0;
    size_t i;
    char *buf;
    int n;

    cap += strlen(id) + strlen(jid);
    if (name) {
        cap += strlen(name) + 16;
    }
    for (i = 0; i < group_count; i++) {
        cap += strlen(groups[i]) + 32;
    }
    buf = malloc(cap);
    if (!buf) {
        return NULL;
    }
    n = snprintf(buf, cap,
                 "<iq type='set' id='%s'><query xmlns='jabber:iq:roster'>"
                 "<item jid='%s'",
                 id, jid);
    if (n < 0 || (size_t)n >= cap) {
        free(buf);
        return NULL;
    }
    len = (size_t)n;
    if (name) {
        n = snprintf(buf + len, cap - len, " name='%s'", name);
        if (n < 0 || (size_t)n >= cap - len) {
            free(buf);
            return NULL;
        }
        len += (size_t)n;
    }
    n = snprintf(buf + len, cap - len, ">");
    if (n < 0 || (size_t)n >= cap - len) {
        free(buf);
        return NULL;
    }
    len += (size_t)n;
    for (i = 0; i < group_count; i++) {
        n = snprintf(buf + len, cap - len, "<group>%s</group>", groups[i]);
        if (n < 0 || (size_t)n >= cap - len) {
            free(buf);
            return NULL;
        }
        len += (size_t)n;
    }
    n = snprintf(buf + len, cap - len, "</item></query></iq>");
    if (n < 0 || (size_t)n >= cap - len) {
        free(buf);
        return NULL;
    }
    return buf;
}

/* ---- tests ------------------------------------------------------------- */

static void test_empty_get(void)
{
    fixture f;
    mdg_out res;
    parsed_action p;

    fixture_init(&f);
    if (!f.store || !f.reg) {
        return;
    }

    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='g1'>"
                     "<query xmlns='jabber:iq:roster'/></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f.conn_alice_r1);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            const sg_node *q;

            check_iq_full(p.tree, "result", "g1", "alice@example.test",
                          "alice@example.test/r1");
            CHECK(p.tree->child_count == 1);
            if (p.tree->child_count == 1) {
                q = &p.tree->children[0];
                CHECK_STR(q->ns, ROSTER_NS);
                CHECK_STR(q->local, "query");
                CHECK(q->attr_count == 0);
                CHECK(q->child_count == 0);
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);
    CHECK(res.items == NULL && res.count == 0);

    /* Text-only content in the query is ignored (no element children). */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='g2'>"
                     "<query xmlns='jabber:iq:roster'>text</query></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    mdg_out_free(&res);

    /* A ver attribute on the query is ignored (no roster versioning). */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='vg1'>"
                     "<query xmlns='jabber:iq:roster' ver='v9'/></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        const sg_node *q;

        CHECK(res.items[0].conn == &f.conn_alice_r1);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            check_iq_full(p.tree, "result", "vg1", "alice@example.test",
                          "alice@example.test/r1");
            CHECK(p.tree->child_count == 1);
            if (p.tree->child_count == 1) {
                q = &p.tree->children[0];
                CHECK_STR(q->ns, ROSTER_NS);
                CHECK_STR(q->local, "query");
                CHECK(q->attr_count == 0);
                CHECK(sg_attr_val(q, "ver") == NULL);
                CHECK(q->child_count == 0);
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    fixture_destroy(&f);
}

static void test_set_add_pushes(void)
{
    fixture f;
    mdg_out res;
    parsed_action p;
    const char *groups[2] = { "Friends", "Work" };
    int i;
    int saw_r1 = 0;
    int saw_r2 = 0;
    int saw_id1 = 0;
    int saw_id2 = 0;

    fixture_init(&f);
    if (!f.store || !f.reg) {
        return;
    }

    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='set' id='s1'>"
                     "<query xmlns='jabber:iq:roster'>"
                     "<item jid='Bob@Example.TEST' name='Bob'>"
                     "<group>Work</group><group>Friends</group>"
                     "<group>Work</group></item>"
                     "</query></iq>",
                     &res) == 0);
    CHECK(res.count == 3);
    if (res.count == 3) {
        const sg_node *q;

        /* First action: result IQ to the sender. */
        CHECK(res.items[0].conn == &f.conn_alice_r1);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            check_iq_full(p.tree, "result", "s1", "alice@example.test",
                          "alice@example.test/r1");
            CHECK(p.tree->child_count == 1);
            if (p.tree->child_count == 1) {
                q = &p.tree->children[0];
                CHECK_STR(q->ns, ROSTER_NS);
                CHECK_STR(q->local, "query");
                CHECK(q->child_count == 0);
            }
        }
        parsed_action_free(&p);

        /* Actions 1 and 2: pushes to alice/r1 and alice/r2 only. */
        for (i = 1; i < 3; i++) {
            const char *id;
            const char *expected_to;

            CHECK(res.items[i].conn == &f.conn_alice_r1 ||
                  res.items[i].conn == &f.conn_alice_r2);
            CHECK(res.items[i].conn != &f.conn_bob_r1);
            CHECK(res.items[i].conn != &f.conn_carol_r1);
            expected_to = (res.items[i].conn == &f.conn_alice_r1)
                              ? "alice@example.test/r1"
                              : "alice@example.test/r2";
            if (res.items[i].conn == &f.conn_alice_r1) {
                saw_r1 = 1;
            } else {
                saw_r2 = 1;
            }
            CHECK(parse_action(&res.items[i], &p) == 0);
            if (p.tree) {
                check_iq_common(p.tree, "set", "alice@example.test",
                                expected_to);
                id = sg_attr_val(p.tree, "id");
                CHECK(id != NULL);
                if (id) {
                    CHECK(strncmp(id, "mdg-roster-push-", 16) == 0);
                    if (strcmp(id, "mdg-roster-push-1") == 0) {
                        saw_id1++;
                    } else if (strcmp(id, "mdg-roster-push-2") == 0) {
                        saw_id2++;
                    }
                }
                CHECK(p.tree->child_count == 1);
                if (p.tree->child_count == 1) {
                    q = &p.tree->children[0];
                    CHECK_STR(q->ns, ROSTER_NS);
                    CHECK_STR(q->local, "query");
                    CHECK(q->attr_count == 0);
                    CHECK(q->child_count == 1);
                    if (q->child_count == 1) {
                        check_item(&q->children[0], "bob@example.test",
                                   "Bob", "none", NULL, groups, 2);
                    }
                }
            }
            parsed_action_free(&p);
        }
    }
    CHECK(saw_r1 && saw_r2);
    CHECK(saw_id1 == 1 && saw_id2 == 1);
    mdg_out_free(&res);

    /* Follow-up get returns the stored item with sorted groups. */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='g2'>"
                     "<query xmlns='jabber:iq:roster'/></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f.conn_alice_r1);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            const sg_node *q;

            check_iq_full(p.tree, "result", "g2", "alice@example.test",
                          "alice@example.test/r1");
            CHECK(p.tree->child_count == 1);
            if (p.tree->child_count == 1) {
                q = &p.tree->children[0];
                CHECK_STR(q->ns, ROSTER_NS);
                CHECK_STR(q->local, "query");
                CHECK(q->child_count == 1);
                if (q->child_count == 1) {
                    check_item(&q->children[0], "bob@example.test", "Bob",
                               "none", NULL, groups, 2);
                }
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    fixture_destroy(&f);
}

static void test_update_preserves_state(void)
{
    fixture f;
    mdg_out res;
    parsed_action p;
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_item stored;
    bool found = false;
    const char *new_groups[2] = { "Another", "NewGroup" };
    int i;

    fixture_init(&f);
    if (!f.store || !f.reg) {
        return;
    }

    /* Seed one item through the handler. */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='set' id='a1'>"
                     "<query xmlns='jabber:iq:roster'>"
                     "<item jid='bob@example.test' name='Old'>"
                     "<group>OldGroup</group></item>"
                     "</query></iq>",
                     &res) == 0);
    CHECK(res.count == 3);
    mdg_out_free(&res);

    /* Server-side state update in a write transaction. */
    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK);
    if (tx) {
        CHECK(xmp_roster_set_state(tx, "alice@example.test",
                                   "bob@example.test", XMP_ROSTER_TO, true,
                                   &err) == XMP_OK);
        CHECK(xmp_commit(tx, &err) == XMP_OK);
    }

    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='set' id='u1'>"
                     "<query xmlns='jabber:iq:roster'>"
                     "<item jid='bob@example.test' name='NewName'>"
                     "<group>NewGroup</group><group>Another</group>"
                     "<group>NewGroup</group></item>"
                     "</query></iq>",
                     &res) == 0);
    CHECK(res.count == 3);
    if (res.count == 3) {
        CHECK(res.items[0].conn == &f.conn_alice_r1);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            check_iq_full(p.tree, "result", "u1", "alice@example.test",
                          "alice@example.test/r1");
        }
        parsed_action_free(&p);

        for (i = 1; i < 3; i++) {
            const sg_node *q;

            CHECK(res.items[i].conn == &f.conn_alice_r1 ||
                  res.items[i].conn == &f.conn_alice_r2);
            CHECK(parse_action(&res.items[i], &p) == 0);
            if (p.tree) {
                check_iq_common(p.tree, "set", "alice@example.test",
                                res.items[i].conn == &f.conn_alice_r1
                                    ? "alice@example.test/r1"
                                    : "alice@example.test/r2");
                CHECK(p.tree->child_count == 1);
                if (p.tree->child_count == 1) {
                    q = &p.tree->children[0];
                    CHECK_STR(q->ns, ROSTER_NS);
                    CHECK_STR(q->local, "query");
                    CHECK(q->child_count == 1);
                    if (q->child_count == 1) {
                        check_item(&q->children[0], "bob@example.test",
                                   "NewName", "to", "subscribe", new_groups,
                                   2);
                    }
                }
            }
            parsed_action_free(&p);
        }
    }
    mdg_out_free(&res);

    /* Get reflects name, groups and preserved state. */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='g1'>"
                     "<query xmlns='jabber:iq:roster'/></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            const sg_node *q;

            check_iq_full(p.tree, "result", "g1", "alice@example.test",
                          "alice@example.test/r1");
            CHECK(p.tree->child_count == 1);
            if (p.tree->child_count == 1) {
                q = &p.tree->children[0];
                CHECK(q->child_count == 1);
                if (q->child_count == 1) {
                    check_item(&q->children[0], "bob@example.test",
                               "NewName", "to", "subscribe", new_groups, 2);
                }
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    /* Store itself reflects both. */
    xmp_error_clear(&err);
    memset(&stored, 0, sizeof stored);
    CHECK(xmp_read_begin(f.store, &tx, &err) == XMP_OK);
    if (tx) {
        CHECK(xmp_roster_get(tx, "alice@example.test", "bob@example.test",
                             &stored, &found, &err) == XMP_OK);
        CHECK(found);
        if (found) {
            CHECK_STR(stored.jid, "bob@example.test");
            CHECK_STR(stored.name, "NewName");
            CHECK(stored.subscription == XMP_ROSTER_TO);
            CHECK(stored.ask_subscribe);
            CHECK(stored.group_count == 2);
            if (stored.group_count == 2) {
                CHECK_STR(stored.groups[0], "Another");
                CHECK_STR(stored.groups[1], "NewGroup");
            }
            xmp_roster_item_free(&stored);
        }
        xmp_rollback(tx);
    }

    fixture_destroy(&f);
}

static void test_remove_and_missing(void)
{
    fixture f;
    mdg_out res;
    parsed_action p;
    int i;
    int saw_r1 = 0;
    int saw_r2 = 0;

    fixture_init(&f);
    if (!f.store || !f.reg) {
        return;
    }

    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='set' id='a1'>"
                     "<query xmlns='jabber:iq:roster'>"
                     "<item jid='bob@example.test' name='Bob'>"
                     "<group>Work</group></item>"
                     "</query></iq>",
                     &res) == 0);
    CHECK(res.count == 3);
    mdg_out_free(&res);

    CHECK(handle_xml(&f.roster, f.alice_r2,
                     "<iq type='set' id='rm1'>"
                     "<query xmlns='jabber:iq:roster'>"
                     "<item jid='bob@example.test' subscription='remove'/>"
                     "</query></iq>",
                     &res) == 0);
    CHECK(res.count == 3);
    if (res.count == 3) {
        const sg_node *q;

        CHECK(res.items[0].conn == &f.conn_alice_r2);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            check_iq_full(p.tree, "result", "rm1", "alice@example.test",
                          "alice@example.test/r2");
            CHECK(p.tree->child_count == 1);
            if (p.tree->child_count == 1) {
                q = &p.tree->children[0];
                CHECK_STR(q->ns, ROSTER_NS);
                CHECK_STR(q->local, "query");
                CHECK(q->child_count == 0);
            }
        }
        parsed_action_free(&p);

        for (i = 1; i < 3; i++) {
            CHECK(res.items[i].conn == &f.conn_alice_r1 ||
                  res.items[i].conn == &f.conn_alice_r2);
            if (res.items[i].conn == &f.conn_alice_r1) {
                saw_r1 = 1;
            } else {
                saw_r2 = 1;
            }
            CHECK(parse_action(&res.items[i], &p) == 0);
            if (p.tree) {
                check_iq_common(p.tree, "set", "alice@example.test",
                                res.items[i].conn == &f.conn_alice_r1
                                    ? "alice@example.test/r1"
                                    : "alice@example.test/r2");
                CHECK(p.tree->child_count == 1);
                if (p.tree->child_count == 1) {
                    q = &p.tree->children[0];
                    CHECK_STR(q->ns, ROSTER_NS);
                    CHECK_STR(q->local, "query");
                    CHECK(q->child_count == 1);
                    if (q->child_count == 1) {
                        check_item(&q->children[0], "bob@example.test", NULL,
                                   "remove", NULL, NULL, 0);
                    }
                }
            }
            parsed_action_free(&p);
        }
    }
    CHECK(saw_r1 && saw_r2);
    mdg_out_free(&res);

    /* Get is empty after removal. */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='g1'>"
                     "<query xmlns='jabber:iq:roster'/></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            const sg_node *q;

            check_iq_full(p.tree, "result", "g1", "alice@example.test",
                          "alice@example.test/r1");
            CHECK(p.tree->child_count == 1);
            if (p.tree->child_count == 1) {
                q = &p.tree->children[0];
                CHECK_STR(q->local, "query");
                CHECK(q->child_count == 0);
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    /* Removing again: single item-not-found error, payload echoed, no pushes. */
    CHECK(handle_xml(&f.roster, f.alice_r2,
                     "<iq type='set' id='rm2'>"
                     "<query xmlns='jabber:iq:roster'>"
                     "<item jid='bob@example.test' subscription='remove'/>"
                     "</query></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        const sg_node *q;

        CHECK(res.items[0].conn == &f.conn_alice_r2);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            check_error_fields(&p, "cancel", "item-not-found",
                               "alice@example.test", "alice@example.test/r2",
                               "rm2", 1);
            CHECK(p.tree->child_count == 2);
            if (p.tree->child_count == 2) {
                q = &p.tree->children[0];
                CHECK_STR(q->ns, ROSTER_NS);
                CHECK_STR(q->local, "query");
                CHECK(q->child_count == 1);
                if (q->child_count == 1) {
                    check_item(&q->children[0], "bob@example.test", NULL,
                               "remove", NULL, NULL, 0);
                }
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    fixture_destroy(&f);
}

static void test_fallback_non_roster(void)
{
    fixture f;
    mdg_out res;
    parsed_action p;

    fixture_init(&f);
    if (!f.store || !f.reg) {
        return;
    }

    /* No to attribute: error from is the sender's bare JID. */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='x1'><q xmlns='urn:x'/></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f.conn_alice_r1);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            check_error_fields(&p, "cancel", "service-unavailable",
                               "alice@example.test", "alice@example.test/r1",
                               "x1", 1);
            CHECK(p.tree->child_count == 2);
            if (p.tree->child_count == 2) {
                CHECK_STR(p.tree->children[0].ns, "urn:x");
                CHECK_STR(p.tree->children[0].local, "q");
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    /* Present to (own bare with case variant): error from is the raw to. */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='x2' to='ALICE@Example.Test'>"
                     "<q xmlns='urn:x'/></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f.conn_alice_r1);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            check_error_fields(&p, "cancel", "service-unavailable",
                               "ALICE@Example.Test",
                               "alice@example.test/r1", "x2", 1);
            CHECK(p.tree->child_count == 2);
            if (p.tree->child_count == 2) {
                CHECK_STR(p.tree->children[0].ns, "urn:x");
                CHECK_STR(p.tree->children[0].local, "q");
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    /* Empty IQ: same error with no payload echoed beyond the error child. */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='x3'/>", &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            check_error_fields(&p, "cancel", "service-unavailable",
                               "alice@example.test", "alice@example.test/r1",
                               "x3", 0);
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    fixture_destroy(&f);
}

static void expect_bad_request(fixture *f, const char *xml, const char *id,
                               size_t payload_children)
{
    mdg_out res;
    parsed_action p;

    memset(&p, 0, sizeof p);
    CHECK(handle_xml(&f->roster, f->alice_r1, xml, &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f->conn_alice_r1);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            check_error_fields(&p, "modify", "bad-request",
                               "alice@example.test", "alice@example.test/r1",
                               id, payload_children);
            if (payload_children >= 1 && p.tree->child_count >= 2) {
                CHECK_STR(p.tree->children[0].ns, ROSTER_NS);
                CHECK_STR(p.tree->children[0].local, "query");
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);
}

static void test_validation_errors(void)
{
    fixture f;
    mdg_out res;
    parsed_action p;
    char xml[4096];
    char big[1030];
    char groupsbuf[4096];
    size_t off;
    int i;

    fixture_init(&f);
    if (!f.store || !f.reg) {
        return;
    }

    expect_bad_request(&f,
        "<iq type='get' id='v1'><query xmlns='jabber:iq:roster'>"
        "<item jid='bob@example.test'/></query></iq>", "v1", 1);
    expect_bad_request(&f,
        "<iq type='set' id='v2'><query xmlns='jabber:iq:roster'/></iq>",
        "v2", 1);
    expect_bad_request(&f,
        "<iq type='set' id='v3'><query xmlns='jabber:iq:roster'>"
        "<item jid='a@example.test'/><item jid='b@example.test'/>"
        "</query></iq>", "v3", 1);
    /* Extra non-item child inside the query beside the item. */
    expect_bad_request(&f,
        "<iq type='set' id='v4'><query xmlns='jabber:iq:roster'>"
        "<item jid='bob@example.test'/><foo xmlns='urn:x'/>"
        "</query></iq>", "v4", 1);
    /* Query with a single non-item child. */
    expect_bad_request(&f,
        "<iq type='set' id='v4b'><query xmlns='jabber:iq:roster'>"
        "<foo xmlns='urn:x'/></query></iq>", "v4b", 1);
    /* Roster query plus another IQ element child. */
    expect_bad_request(&f,
        "<iq type='set' id='v5'><query xmlns='jabber:iq:roster'>"
        "<item jid='bob@example.test'/></query><x xmlns='urn:x'/></iq>",
        "v5", 2);
    expect_bad_request(&f,
        "<iq type='set' id='v6'><query xmlns='jabber:iq:roster'>"
        "<item name='x'/></query></iq>", "v6", 1);
    expect_bad_request(&f,
        "<iq type='set' id='v7'><query xmlns='jabber:iq:roster'>"
        "<item jid='@example.test'/></query></iq>", "v7", 1);
    expect_bad_request(&f,
        "<iq type='set' id='v8'><query xmlns='jabber:iq:roster'>"
        "<item jid='bob@example.test/res'/></query></iq>", "v8", 1);
    expect_bad_request(&f,
        "<iq type='set' id='v9'><query xmlns='jabber:iq:roster'>"
        "<item jid='example.test'/></query></iq>", "v9", 1);
    expect_bad_request(&f,
        "<iq type='set' id='v10'><query xmlns='jabber:iq:roster'>"
        "<item jid='bob@example.test' subscription='to'/></query></iq>",
        "v10", 1);
    expect_bad_request(&f,
        "<iq type='set' id='v11'><query xmlns='jabber:iq:roster'>"
        "<item jid='bob@example.test' ask='subscribe'/></query></iq>",
        "v11", 1);
    expect_bad_request(&f,
        "<iq type='set' id='v12'><query xmlns='jabber:iq:roster'>"
        "<item jid='@example.test' subscription='remove'/></query></iq>",
        "v12", 1);

    memset(big, 'n', 1025);
    big[1025] = '\0';
    snprintf(xml, sizeof xml,
             "<iq type='set' id='v13'><query xmlns='jabber:iq:roster'>"
             "<item jid='bob@example.test' name='%s'/></query></iq>",
             big);
    expect_bad_request(&f, xml, "v13", 1);

    expect_bad_request(&f,
        "<iq type='set' id='v14'><query xmlns='jabber:iq:roster'>"
        "<item jid='bob@example.test'><group/></item></query></iq>",
        "v14", 1);

    memset(big, 'g', 1025);
    big[1025] = '\0';
    snprintf(xml, sizeof xml,
             "<iq type='set' id='v15'><query xmlns='jabber:iq:roster'>"
             "<item jid='bob@example.test'><group>%s</group></item>"
             "</query></iq>",
             big);
    expect_bad_request(&f, xml, "v15", 1);

    groupsbuf[0] = '\0';
    off = 0;
    for (i = 0; i < 65; i++) {
        int n = snprintf(groupsbuf + off, sizeof groupsbuf - off,
                         "<group>g%d</group>", i);

        if (n < 0 || (size_t)n >= sizeof groupsbuf - off) {
            CHECK(0);
            break;
        }
        off += (size_t)n;
    }
    snprintf(xml, sizeof xml,
             "<iq type='set' id='v16'><query xmlns='jabber:iq:roster'>"
             "<item jid='bob@example.test'>%s</item></query></iq>",
             groupsbuf);
    expect_bad_request(&f, xml, "v16", 1);

    /* The roster stayed empty through every rejected request. */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='g1'>"
                     "<query xmlns='jabber:iq:roster'/></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            const sg_node *q;

            check_iq_full(p.tree, "result", "g1", "alice@example.test",
                          "alice@example.test/r1");
            CHECK(p.tree->child_count == 1);
            if (p.tree->child_count == 1) {
                q = &p.tree->children[0];
                CHECK_STR(q->local, "query");
                CHECK(q->child_count == 0);
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    fixture_destroy(&f);
}

static void test_remote_domain(void)
{
    fixture f;
    mdg_out res;
    parsed_action p;
    const char *groups[1] = { "G" };
    int i;

    fixture_init(&f);
    if (!f.store || !f.reg) {
        return;
    }

    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='set' id='rd1'>"
                     "<query xmlns='jabber:iq:roster'>"
                     "<item jid='Someone@Remote.TEST' name='Rem'>"
                     "<group>G</group></item>"
                     "</query></iq>",
                     &res) == 0);
    CHECK(res.count == 3);
    if (res.count == 3) {
        CHECK(res.items[0].conn == &f.conn_alice_r1);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            check_iq_full(p.tree, "result", "rd1", "alice@example.test",
                          "alice@example.test/r1");
        }
        parsed_action_free(&p);
        for (i = 1; i < 3; i++) {
            const sg_node *q;

            CHECK(res.items[i].conn == &f.conn_alice_r1 ||
                  res.items[i].conn == &f.conn_alice_r2);
            CHECK(parse_action(&res.items[i], &p) == 0);
            if (p.tree) {
                check_iq_common(p.tree, "set", "alice@example.test",
                                res.items[i].conn == &f.conn_alice_r1
                                    ? "alice@example.test/r1"
                                    : "alice@example.test/r2");
                CHECK(p.tree->child_count == 1);
                if (p.tree->child_count == 1) {
                    q = &p.tree->children[0];
                    CHECK_STR(q->ns, ROSTER_NS);
                    CHECK_STR(q->local, "query");
                    CHECK(q->child_count == 1);
                    if (q->child_count == 1) {
                        check_item(&q->children[0], "someone@remote.test",
                                   "Rem", "none", NULL, groups, 1);
                    }
                }
            }
            parsed_action_free(&p);
        }
    }
    mdg_out_free(&res);

    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='rd2'>"
                     "<query xmlns='jabber:iq:roster'/></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            const sg_node *q;

            check_iq_full(p.tree, "result", "rd2", "alice@example.test",
                          "alice@example.test/r1");
            CHECK(p.tree->child_count == 1);
            if (p.tree->child_count == 1) {
                q = &p.tree->children[0];
                CHECK_STR(q->local, "query");
                CHECK(q->child_count == 1);
                if (q->child_count == 1) {
                    check_item(&q->children[0], "someone@remote.test", "Rem",
                               "none", NULL, groups, 1);
                }
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    fixture_destroy(&f);
}

static void test_budgets(void)
{
    fixture f;
    mdg_out res;
    parsed_action p;
    char longname[1025];
    char groupbufs[12][1025];
    const char *groups12[12];
    char group4bufs[4][1025];
    const char *groups4[4];
    char jid[64];
    char id[32];
    char *xml;
    int i;
    int j;

    fixture_init(&f);
    if (!f.store || !f.reg) {
        return;
    }

    /* Raw-valid item over MDG_ROSTER_ITEM_XML_MAX: 12 groups x 1024 bytes. */
    memset(longname, 'n', 1024);
    longname[1024] = '\0';
    for (j = 0; j < 12; j++) {
        memset(groupbufs[j], 'a' + j, 1024);
        groupbufs[j][1024] = '\0';
        groups12[j] = groupbufs[j];
    }
    xml = build_item_set_xml("b1", "bob@example.test", longname, groups12,
                             12);
    CHECK(xml != NULL);
    if (xml) {
        CHECK(handle_xml(&f.roster, f.alice_r1, xml, &res) == 0);
        CHECK(res.count == 1);
        if (res.count == 1) {
            const sg_node *q;

            CHECK(res.items[0].conn == &f.conn_alice_r1);
            CHECK(parse_action(&res.items[0], &p) == 0);
            if (p.tree) {
                check_error_fields(&p, "wait", "resource-constraint",
                                   "alice@example.test",
                                   "alice@example.test/r1", "b1", 1);
                CHECK(p.tree->child_count == 2);
                if (p.tree->child_count == 2) {
                    q = &p.tree->children[0];
                    CHECK_STR(q->ns, ROSTER_NS);
                    CHECK_STR(q->local, "query");
                    CHECK(q->child_count == 1);
                    if (q->child_count == 1) {
                        check_item(&q->children[0], "bob@example.test",
                                   longname, NULL, NULL, groups12, 12);
                    }
                }
            }
            parsed_action_free(&p);
        }
        mdg_out_free(&res);
        free(xml);
    }

    /* Rejected item left the roster unchanged. */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='g0'>"
                     "<query xmlns='jabber:iq:roster'/></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            check_iq_full(p.tree, "result", "g0", "alice@example.test",
                          "alice@example.test/r1");
            CHECK(p.tree->child_count == 1);
            if (p.tree->child_count == 1) {
                CHECK(p.tree->children[0].child_count == 0);
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    /* Six under-item-budget items fill the query to just under 32 KiB. */
    for (j = 0; j < 4; j++) {
        memset(group4bufs[j], 'x', 1024);
        group4bufs[j][0] = (char)('a' + j);
        group4bufs[j][1024] = '\0';
        groups4[j] = group4bufs[j];
    }
    for (i = 0; i < 6; i++) {
        snprintf(jid, sizeof jid, "u%d@example.test", i);
        snprintf(id, sizeof id, "ok%d", i);
        xml = build_item_set_xml(id, jid, longname, groups4, 4);
        CHECK(xml != NULL);
        if (xml) {
            CHECK(handle_xml(&f.roster, f.alice_r1, xml, &res) == 0);
            CHECK(res.count == 3);
            if (res.count == 3) {
                CHECK(res.items[0].conn == &f.conn_alice_r1);
                CHECK(parse_action(&res.items[0], &p) == 0);
                if (p.tree) {
                    check_iq_full(p.tree, "result", id, "alice@example.test",
                                  "alice@example.test/r1");
                }
                parsed_action_free(&p);
            }
            mdg_out_free(&res);
            free(xml);
        }
    }

    /* Seventh item overflows the full-query budget: rejected, no pushes. */
    xml = build_item_set_xml("over", "u6@example.test", longname, groups4, 4);
    CHECK(xml != NULL);
    if (xml) {
        CHECK(handle_xml(&f.roster, f.alice_r1, xml, &res) == 0);
        CHECK(res.count == 1);
        if (res.count == 1) {
            CHECK(res.items[0].conn == &f.conn_alice_r1);
            CHECK(parse_action(&res.items[0], &p) == 0);
            if (p.tree) {
                check_error_fields(&p, "wait", "resource-constraint",
                                   "alice@example.test",
                                   "alice@example.test/r1", "over", 1);
            }
            parsed_action_free(&p);
        }
        mdg_out_free(&res);
        free(xml);
    }

    /* Earlier items remain via get and the get stays within budget. */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='g1'>"
                     "<query xmlns='jabber:iq:roster'/></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f.conn_alice_r1);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            const sg_node *q;

            check_iq_full(p.tree, "result", "g1", "alice@example.test",
                          "alice@example.test/r1");
            CHECK(p.tree->child_count == 1);
            if (p.tree->child_count == 1) {
                q = &p.tree->children[0];
                CHECK_STR(q->ns, ROSTER_NS);
                CHECK_STR(q->local, "query");
                CHECK(q->child_count == 6);
                for (j = 0; j < 6 && (size_t)j < q->child_count; j++) {
                    char expected_jid[64];

                    snprintf(expected_jid, sizeof expected_jid,
                             "u%d@example.test", j);
                    check_item(&q->children[j], expected_jid, longname,
                               "none", NULL, groups4, 4);
                }
                {
                    long qlen = serialized_len(q);

                    CHECK(qlen > 0);
                    CHECK(qlen <= (long)MDG_ROSTER_QUERY_XML_MAX);
                }
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    fixture_destroy(&f);
}

static void test_measure_helpers(void)
{
    char small_jid[] = "bob@example.test";
    xmp_roster_item small;
    xmp_roster_item big;
    xmp_roster_item five[5];
    xmp_roster_items query;
    static char big_name[1025];
    static char big_groups[64][1025];
    char *big_group_ptrs[64];
    static char name5[1025];
    static char groups5[5][6][1001];
    char *group5_ptrs[5][6];
    static char jids[5][32];
    int i;
    int j;

    memset(&small, 0, sizeof small);
    small.jid = small_jid;
    small.subscription = XMP_ROSTER_NONE;
    CHECK(mdg_roster_measure_item(&small) == 1);

    memset(big_name, 'x', 1024);
    big_name[1024] = '\0';
    for (j = 0; j < 64; j++) {
        memset(big_groups[j], 'a' + (j % 26), 1024);
        big_groups[j][1024] = '\0';
        big_group_ptrs[j] = big_groups[j];
    }
    memset(&big, 0, sizeof big);
    big.jid = small_jid;
    big.name = big_name;
    big.groups = big_group_ptrs;
    big.group_count = 64;
    big.subscription = XMP_ROSTER_NONE;
    CHECK(mdg_roster_measure_item(&big) == 0);

    memset(&query, 0, sizeof query);
    query.items = &small;
    query.count = 1;
    CHECK(mdg_roster_measure_query(&query) == 1);

    memset(name5, 'n', 1024);
    name5[1024] = '\0';
    memset(five, 0, sizeof five);
    for (i = 0; i < 5; i++) {
        snprintf(jids[i], sizeof jids[i], "u%d@example.test", i);
        for (j = 0; j < 6; j++) {
            memset(groups5[i][j], 'a' + j, 1000);
            groups5[i][j][1000] = '\0';
            group5_ptrs[i][j] = groups5[i][j];
        }
        five[i].jid = jids[i];
        five[i].name = name5;
        five[i].groups = group5_ptrs[i];
        five[i].group_count = 6;
        five[i].subscription = XMP_ROSTER_NONE;
        CHECK(mdg_roster_measure_item(&five[i]) == 1);
    }
    memset(&query, 0, sizeof query);
    query.items = five;
    query.count = 5;
    CHECK(mdg_roster_measure_query(&query) == 0);

    CHECK(mdg_roster_measure_item(NULL) == -1);
    CHECK(mdg_roster_measure_query(NULL) == -1);
}

static void test_get_over_budget_oob(void)
{
    fixture f;
    char longname[1025];
    char groupbufs[6][1001];
    const char *groups[6];
    char jid[32];
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_item stored;
    xmp_roster_items items;
    mdg_out res;
    parsed_action p;
    int i;
    int j;

    fixture_init(&f);
    if (!f.store || !f.reg) {
        return;
    }

    memset(longname, 'n', 1024);
    longname[1024] = '\0';
    for (j = 0; j < 6; j++) {
        memset(groupbufs[j], 'a' + j, 1000);
        groupbufs[j][1000] = '\0';
        groups[j] = groupbufs[j];
    }

    /* Seed an over-budget roster directly, bypassing the handler check. */
    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK);
    if (tx) {
        for (i = 0; i < 5; i++) {
            snprintf(jid, sizeof jid, "u%d@example.test", i);
            memset(&stored, 0, sizeof stored);
            CHECK(xmp_roster_set(tx, "alice@example.test", jid, longname,
                                 groups, 6, &stored, &err) == XMP_OK);
            xmp_roster_item_free(&stored);
        }
        CHECK(xmp_commit(tx, &err) == XMP_OK);
        tx = NULL;
    }

    /* Each seeded item fits its own budget; the query as a whole does not. */
    xmp_error_clear(&err);
    memset(&items, 0, sizeof items);
    CHECK(xmp_read_begin(f.store, &tx, &err) == XMP_OK);
    if (tx) {
        CHECK(xmp_roster_list(tx, "alice@example.test", &items, &err) ==
              XMP_OK);
        xmp_rollback(tx);
        tx = NULL;
    }
    CHECK(items.count == 5);
    CHECK(mdg_roster_measure_query(&items) == 0);
    for (i = 0; i < 5 && (size_t)i < items.count; i++) {
        CHECK(mdg_roster_measure_item(&items.items[i]) == 1);
    }
    xmp_roster_items_free(&items);

    /* A get returns one internal-server-error and no partial roster. */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='ob1'>"
                     "<query xmlns='jabber:iq:roster'/></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        const sg_node *q;

        CHECK(res.items[0].conn == &f.conn_alice_r1);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            check_error_fields(&p, "wait", "internal-server-error",
                               "alice@example.test",
                               "alice@example.test/r1", "ob1", 1);
            CHECK(p.tree->child_count == 2);
            if (p.tree->child_count == 2) {
                q = &p.tree->children[0];
                CHECK_STR(q->ns, ROSTER_NS);
                CHECK_STR(q->local, "query");
                CHECK(q->child_count == 0);
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    fixture_destroy(&f);
}

static void test_exported_push_and_result(void)
{
    fixture f;
    mdg_out out;
    parsed_action p;
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_item stored;
    const char *groups[1] = { "Friends" };
    sg_node *result;
    mdg_out res;
    int i;
    int saw_r1 = 0;
    int saw_r2 = 0;
    int saw_id1 = 0;
    int saw_id2 = 0;

    fixture_init(&f);
    if (!f.store || !f.reg) {
        return;
    }
    CHECK(f.roster.presence == NULL);

    xmp_error_clear(&err);
    memset(&stored, 0, sizeof stored);
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK);
    if (tx) {
        CHECK(xmp_roster_set(tx, "alice@example.test", "bob@example.test",
                             "Bob", groups, 1, &stored, &err) == XMP_OK);
        CHECK(xmp_commit(tx, &err) == XMP_OK);
    }

    memset(&out, 0, sizeof out);
    CHECK(mdg_roster_push_item(&f.roster, "alice@example.test", &stored, NULL,
                               &out) == 0);
    CHECK(out.count == 2);
    if (out.count == 2) {
        for (i = 0; i < 2; i++) {
            const sg_node *q;
            const char *id;

            CHECK(out.items[i].conn == &f.conn_alice_r1 ||
                  out.items[i].conn == &f.conn_alice_r2);
            if (out.items[i].conn == &f.conn_alice_r1) {
                saw_r1 = 1;
            } else {
                saw_r2 = 1;
            }
            CHECK(parse_action(&out.items[i], &p) == 0);
            if (p.tree) {
                check_iq_common(p.tree, "set", "alice@example.test",
                                out.items[i].conn == &f.conn_alice_r1
                                    ? "alice@example.test/r1"
                                    : "alice@example.test/r2");
                id = sg_attr_val(p.tree, "id");
                CHECK(id != NULL);
                if (id) {
                    if (strcmp(id, "mdg-roster-push-1") == 0) {
                        saw_id1++;
                    } else if (strcmp(id, "mdg-roster-push-2") == 0) {
                        saw_id2++;
                    }
                }
                CHECK(p.tree->child_count == 1);
                if (p.tree->child_count == 1) {
                    q = &p.tree->children[0];
                    CHECK_STR(q->ns, ROSTER_NS);
                    CHECK_STR(q->local, "query");
                    CHECK(q->attr_count == 0);
                    CHECK(q->child_count == 1);
                    if (q->child_count == 1) {
                        check_item(&q->children[0], "bob@example.test",
                                   "Bob", "none", NULL, groups, 1);
                    }
                }
            }
            parsed_action_free(&p);
        }
    }
    CHECK(saw_r1 && saw_r2);
    CHECK(saw_id1 == 1 && saw_id2 == 1);
    mdg_out_free(&out);

    /* Remove push: one item per active alice resource, ids continue. */
    memset(&out, 0, sizeof out);
    CHECK(mdg_roster_push_item(&f.roster, "alice@example.test", NULL,
                               "bob@example.test", &out) == 0);
    check_alice_remove_pushes(&f, &out, "bob@example.test",
                              "mdg-roster-push-3", "mdg-roster-push-4");
    mdg_out_free(&out);

    /* remove_contact wins when both item and remove_contact are non-NULL. */
    memset(&out, 0, sizeof out);
    CHECK(mdg_roster_push_item(&f.roster, "alice@example.test", &stored,
                               "bob@example.test", &out) == 0);
    check_alice_remove_pushes(&f, &out, "bob@example.test",
                              "mdg-roster-push-5", "mdg-roster-push-6");
    mdg_out_free(&out);

    result = mdg_roster_build_result("r", "a@b", "a@b/r", NULL);
    CHECK(result != NULL);
    if (result) {
        const sg_node *q;

        check_iq_full(result, "result", "r", "a@b", "a@b/r");
        CHECK(result->child_count == 1);
        if (result->child_count == 1) {
            q = &result->children[0];
            CHECK_STR(q->ns, ROSTER_NS);
            CHECK_STR(q->local, "query");
            CHECK(q->attr_count == 0);
            CHECK(q->child_count == 0);
        }
        mdg_sg_free(result);
    }

    mdg_roster_set_presence(&f.roster, NULL);
    CHECK(f.roster.presence == NULL);
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='g1'>"
                     "<query xmlns='jabber:iq:roster'/></iq>",
                     &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f.conn_alice_r1);
        CHECK(parse_action(&res.items[0], &p) == 0);
        if (p.tree) {
            const sg_node *q;

            check_iq_full(p.tree, "result", "g1", "alice@example.test",
                          "alice@example.test/r1");
            CHECK(p.tree->child_count == 1);
            if (p.tree->child_count == 1) {
                q = &p.tree->children[0];
                CHECK_STR(q->local, "query");
                CHECK(q->child_count == 1);
                if (q->child_count == 1) {
                    check_item(&q->children[0], "bob@example.test", "Bob",
                               "none", NULL, groups, 1);
                }
            }
        }
        parsed_action_free(&p);
    }
    mdg_out_free(&res);

    xmp_roster_item_free(&stored);
    fixture_destroy(&f);
}

static void test_invalid_args(void)
{
    fixture f;
    mdg_out res;
    mdg_out out;
    mdg_roster r2;
    sp_node dummy;
    xmp_roster_item item;

    fixture_init(&f);
    if (!f.store || !f.reg) {
        return;
    }

    memset(&dummy, 0, sizeof dummy);
    dummy.local = "iq";
    dummy.ns = "jabber:client";
    dummy.text = "";

    memset(&res, 0x5a, sizeof res);
    CHECK(mdg_roster_handle(NULL, f.alice_r1, &dummy, &res) == -1);
    CHECK(res.items == NULL && res.count == 0);

    memset(&res, 0x5a, sizeof res);
    CHECK(mdg_roster_handle(&f.roster, NULL, &dummy, &res) == -1);
    CHECK(res.items == NULL && res.count == 0);

    memset(&res, 0x5a, sizeof res);
    CHECK(mdg_roster_handle(&f.roster, f.alice_r1, NULL, &res) == -1);
    CHECK(res.items == NULL && res.count == 0);

    CHECK(mdg_roster_handle(&f.roster, f.alice_r1, &dummy, NULL) == -1);

    mdg_roster_init(&r2, NULL, f.reg, "example.test");
    memset(&res, 0x5a, sizeof res);
    CHECK(mdg_roster_handle(&r2, f.alice_r1, &dummy, &res) == -1);
    CHECK(res.items == NULL && res.count == 0);

    mdg_roster_init(NULL, f.store, f.reg, "example.test");
    mdg_out_free(NULL);
    memset(&res, 0, sizeof res);
    mdg_out_free(&res);
    CHECK(res.items == NULL && res.count == 0);

    /* Exported push guards reject without adding output. */
    memset(&item, 0, sizeof item);
    item.jid = "bob@example.test";
    item.subscription = XMP_ROSTER_NONE;
    memset(&out, 0, sizeof out);
    CHECK(mdg_roster_push_item(NULL, "alice@example.test", &item, NULL,
                               &out) == -1);
    CHECK(out.items == NULL && out.count == 0);
    CHECK(mdg_roster_push_item(&f.roster, NULL, &item, NULL, &out) == -1);
    CHECK(out.items == NULL && out.count == 0);
    CHECK(mdg_roster_push_item(&f.roster, "alice@example.test", &item, NULL,
                               NULL) == -1);
    CHECK(mdg_roster_push_item(&f.roster, "alice@example.test", NULL, NULL,
                               &out) == -1);
    CHECK(out.items == NULL && out.count == 0);
    mdg_out_free(&out);

    fixture_destroy(&f);
}

static void test_arena_ownership_and_failure(void)
{
    fixture f;
    mdg_out out;
    int n;

    fixture_init(&f);
    if (!f.store || !f.reg) {
        return;
    }

    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='set' id='ar1'>"
                     "<query xmlns='jabber:iq:roster'>"
                     "<item jid='bob@example.test' name='Bob'/>"
                     "</query></iq>",
                     &out) == 0);
    CHECK(out.count >= 1);
    CHECK(out.mode == MDG_OUT_ARENA && out.arena != NULL);
    mdg_out_free(&out);
    CHECK(out.mode == MDG_OUT_HEAP && out.arena == NULL);

    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='ar2'>"
                     "<query xmlns='jabber:iq:roster'/></iq>",
                     &out) == 0);
    CHECK(out.count == 1 && out.mode == MDG_OUT_ARENA && out.arena != NULL);
    mdg_out_free(&out);

    /* Validation errors are arena-backed too. */
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='ar3'>"
                     "<query xmlns='jabber:iq:roster'><item/></query></iq>",
                     &out) == 0);
    CHECK(out.count == 1 && out.mode == MDG_OUT_ARENA && out.arena != NULL);
    mdg_out_free(&out);

    /* Forced arena failures leave no stale arena and free cleanly. */
    for (n = 0; n < 48; n++) {
        int rc;

        mdg_sg_test_fail_arena_alloc_after(n);
        memset(&out, 0, sizeof out);
        rc = handle_xml(&f.roster, f.alice_r1,
                        "<iq type='get' id='ar4'>"
                        "<query xmlns='jabber:iq:roster'/></iq>",
                        &out);
        mdg_sg_test_fail_arena_alloc_after(-1);
        if (rc == 0) {
            CHECK(out.mode == MDG_OUT_ARENA && out.arena != NULL);
            mdg_out_free(&out);
        } else {
            CHECK(out.count == 0 && out.mode == MDG_OUT_HEAP &&
                  out.arena == NULL);
        }
    }
    CHECK(handle_xml(&f.roster, f.alice_r1,
                     "<iq type='get' id='ar5'>"
                     "<query xmlns='jabber:iq:roster'/></iq>",
                     &out) == 0);
    CHECK(out.count == 1 && out.mode == MDG_OUT_ARENA);
    mdg_out_free(&out);

    fixture_destroy(&f);
}

int main(void)
{
    test_empty_get();
    test_set_add_pushes();
    test_update_preserves_state();
    test_remove_and_missing();
    test_fallback_non_roster();
    test_validation_errors();
    test_remote_domain();
    test_budgets();
    test_measure_helpers();
    test_get_over_budget_oob();
    test_exported_push_and_result();
    test_invalid_args();
    test_arena_ownership_and_failure();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_unit_roster: all checks passed\n");
    return 0;
}
