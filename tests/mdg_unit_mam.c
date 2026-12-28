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

/* ---- seeding and query helpers ----------------------------------------- */

typedef struct {
    const char *uid;
    const char *with_jid;
    int64_t ts;
} seed_row;

static int seed_rows(fixture *f, const mdg_session *sender, const char *archive,
                     const seed_row *rows, size_t n)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    size_t i;

    xmp_error_clear(&err);
    if (xmp_write_begin(f->store, &tx, &err) != XMP_OK || !tx) {
        return -1;
    }
    for (i = 0; i < n; i++) {
        xmp_new_message msg;
        xmp_append_result res;
        char stanza[1024];
        int len;

        memset(&msg, 0, sizeof msg);
        memset(&res, 0, sizeof res);
        len = snprintf(stanza, sizeof stanza,
                       "<message xmlns='jabber:client' from='%s' to='%s' "
                       "type='chat' id='%s'><body>hello %s</body>"
                       "<stanza-id xmlns='urn:xmpp:sid:0' id='%s' by='%s'/>"
                       "</message>",
                       rows[i].with_jid, sender->full, rows[i].uid,
                       rows[i].uid, rows[i].uid, archive);
        if (len < 0 || (size_t)len >= sizeof stanza) {
            xmp_rollback(tx);
            return -1;
        }
        msg.kind = XMP_KIND_CHAT;
        msg.with_jid = rows[i].with_jid;
        msg.ts = rows[i].ts;
        msg.stanza.data = (const uint8_t *)stanza;
        msg.stanza.len = (size_t)len;
        msg.body = "hello";
        msg.mirror_of = NULL;
        msg.offline = false;
        xmp_error_clear(&err);
        if (xmp_append(tx, archive, rows[i].uid, &msg, &res, &err) != XMP_OK ||
            !res.stored) {
            xmp_rollback(tx);
            return -1;
        }
    }
    xmp_error_clear(&err);
    if (xmp_commit(tx, &err) != XMP_OK) {
        return -1;
    }
    return 0;
}

#define FORM_TYPE_FIELD                                                       \
    "<field var='FORM_TYPE' type='hidden'><value>urn:xmpp:mam:2</value>"      \
    "</field>"
#define FORM_OPEN "<x xmlns='jabber:x:data' type='submit'>" FORM_TYPE_FIELD
#define FORM_CLOSE "</x>"
#define RSM_OPEN "<set xmlns='http://jabber.org/protocol/rsm'>"
#define RSM_CLOSE "</set>"

/* Deterministic valid UUIDv4-shaped stanza ids for test rows. */
#define U1 "00000000-0000-4000-8000-000000000001"
#define U2 "00000000-0000-4000-8000-000000000002"
#define U3 "00000000-0000-4000-8000-000000000003"
#define U4 "00000000-0000-4000-8000-000000000004"
#define U5 "00000000-0000-4000-8000-000000000005"
#define U6 "00000000-0000-4000-8000-000000000006"
#define US "00000000-0000-4000-8000-00000000000a"
#define UF "00000000-0000-4000-8000-00000000000b"
#define UNOPE "00000000-0000-4000-8000-0000000000ff"

static void test_uid(char out[XMP_UID_BUF], unsigned n)
{
    snprintf(out, XMP_UID_BUF, "00000000-0000-4000-8000-%012x", n);
}

static int run_query(fixture *f, const mdg_session *sender, const char *id,
                     const char *inner, mdg_out *out)
{
    char xml[8192];

    snprintf(xml, sizeof xml,
             "<iq type='set' id='%s'><query xmlns='urn:xmpp:mam:2'>%s</query>"
             "</iq>",
             id, inner);
    return handle_xml(&f->mam, sender, xml, out);
}

/* One field var=value plus optional rsm max (max == 0 omits the set). */
static int query_one(fixture *f, const mdg_session *sender, const char *id,
                     const char *var, const char *value, unsigned max,
                     mdg_out *out)
{
    char rsm[64] = "";
    char inner[4096];

    if (max > 0) {
        snprintf(rsm, sizeof rsm, RSM_OPEN "<max>%u</max>" RSM_CLOSE, max);
    }
    if (var) {
        snprintf(inner, sizeof inner,
                 FORM_OPEN "<field var='%s'><value>%s</value></field>"
                 FORM_CLOSE "%s",
                 var, value, rsm);
    } else {
        snprintf(inner, sizeof inner, "%s", rsm);
    }
    return run_query(f, sender, id, inner, out);
}

static void expect_fin(const mdg_out *out, const mdg_session *sender,
                       const char *id, const char *first, const char *last,
                       int complete)
{
    const sg_node *root;
    const sg_node *fin;
    const sg_node *set;
    const sg_node *first_node;
    const sg_node *last_node;

    CHECK(out->count >= 1);
    if (out->count < 1) {
        return;
    }
    CHECK(out->items[out->count - 1].conn == sender->conn);
    root = out->items[out->count - 1].stanza;
    check_iq_full(root, "result", id, sender->bare, sender->full);
    if (!root) {
        return;
    }
    CHECK(root->child_count == 1);
    fin = sg_child(root, MDG_MAM_NS, "fin");
    CHECK(fin != NULL);
    if (!fin) {
        return;
    }
    if (complete == 1) {
        CHECK_STR(sg_attr_val(fin, "complete"), "true");
    } else if (complete == 0) {
        CHECK(sg_attr_val(fin, "complete") == NULL);
    } else {
        const char *c = sg_attr_val(fin, "complete");

        CHECK(c == NULL || strcmp(c, "false") == 0);
    }
    set = sg_child(fin, RSM_NS, "set");
    CHECK(set != NULL);
    if (!set) {
        return;
    }
    first_node = sg_child(set, RSM_NS, "first");
    last_node = sg_child(set, RSM_NS, "last");
    if (!first || !last) {
        CHECK(first == NULL && last == NULL);
        CHECK(set->child_count == 0);
    } else {
        CHECK(first_node != NULL && last_node != NULL);
        CHECK_STR(first_node ? first_node->text : NULL, first);
        CHECK_STR(last_node ? last_node->text : NULL, last);
        CHECK(set->child_count == 2);
        CHECK(sg_attr_val(first_node, "index") == NULL);
        CHECK(sg_child(set, RSM_NS, "count") == NULL);
    }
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

static void test_form_filters(void)
{
    fixture f;
    mdg_out out;
    mdg_session selfs;
    mdg_session fracs;
    int conn_self = 0;
    int conn_frac = 0;
    static const seed_row alice_rows[] = {
        {U1, "bob@example.test", 1700000001000LL},
        {U2, "carol@example.test", 1700000002000LL},
        {U3, "bob@example.test", 1700000003000LL},
        {U4, "bob@example.test", 1700000004000LL},
        {U5, "bob@example.test", 1700000005000LL},
        {U6, "bob@example.test", 1700000006000LL},
    };
    static const seed_row self_rows[] = {
        {US, "self@example.test", 1700000010000LL},
    };
    static const seed_row frac_rows[] = {
        {UF, "frac@example.test", 1700000002500LL},
    };
    static const char *const bad_times[] = {
        "2013-13-01T00:00:00Z",       "2013-01-01T00:00:00",
        "2013-01-01T00:00:60Z",       "2013-01-01T00:00:00.Z",
        "2013-01-01T00:00:00+25:00",  "2013-02-30T00:00:00Z",
        "2023-11-14T22:13:22.1234Z",  "2023-11-14T22:13:22,5Z",
    };
    size_t i;

    if (fixture_init(&f) != 0) {
        return;
    }
    make_session(&selfs, "self", "example.test", "r1", &conn_self);
    make_session(&fracs, "frac", "example.test", "r1", &conn_frac);
    CHECK(seed_rows(&f, &f.alice_r1, "alice@example.test", alice_rows, 6) ==
          0);
    CHECK(seed_rows(&f, &selfs, "self@example.test", self_rows, 1) == 0);
    CHECK(seed_rows(&f, &fracs, "frac@example.test", frac_rows, 1) == 0);

    /* with=bob, max=2 -> u1..u3 cut; max=10 -> u1..u6 complete */
    CHECK(query_one(&f, &f.alice_r1, "w1", "with", "bob@example.test", 2,
                    &out) == 0);
    expect_fin(&out, &f.alice_r1, "w1", U1, U3, 0);
    mdg_out_free(&out);
    CHECK(query_one(&f, &f.alice_r1, "w2", "with", "bob@example.test", 10,
                    &out) == 0);
    expect_fin(&out, &f.alice_r1, "w2", U1, U6, 1);
    mdg_out_free(&out);

    /* with own bare JID on a self-message archive */
    CHECK(query_one(&f, &selfs, "w3", "with", "self@example.test", 10,
                    &out) == 0);
    expect_fin(&out, &selfs, "w3", US, US, 1);
    mdg_out_free(&out);

    /* start inclusive: ts(u2) = 2023-11-14T22:13:22Z */
    CHECK(query_one(&f, &f.alice_r1, "t1", "start",
                    "2023-11-14T22:13:22Z", 10, &out) == 0);
    expect_fin(&out, &f.alice_r1, "t1", U2, U6, 1);
    mdg_out_free(&out);
    /* end inclusive: ts(u3) = 2023-11-14T22:13:23Z */
    CHECK(query_one(&f, &f.alice_r1, "t2", "end", "2023-11-14T22:13:23Z",
                    10, &out) == 0);
    expect_fin(&out, &f.alice_r1, "t2", U1, U3, 1);
    mdg_out_free(&out);
    /* start after end -> empty, complete */
    CHECK(run_query(&f, &f.alice_r1, "t3",
                    FORM_OPEN
                    "<field var='start'>"
                    "<value>2023-11-14T22:13:24Z</value></field>"
                    "<field var='end'>"
                    "<value>2023-11-14T22:13:23Z</value></field>" FORM_CLOSE,
                    &out) == 0);
    expect_fin(&out, &f.alice_r1, "t3", NULL, NULL, 1);
    mdg_out_free(&out);
    /* timezone offset +01:00: 23:13:22+01:00 == 22:13:22Z */
    CHECK(query_one(&f, &f.alice_r1, "t4", "start",
                    "2023-11-14T23:13:22+01:00", 10, &out) == 0);
    expect_fin(&out, &f.alice_r1, "t4", U2, U6, 1);
    mdg_out_free(&out);
    /* fractional seconds: .5 == 500 ms, .501 excludes the 500 ms row */
    CHECK(query_one(&f, &fracs, "t5", "start", "2023-11-14T22:13:22.5Z",
                    10, &out) == 0);
    expect_fin(&out, &fracs, "t5", UF, UF, 1);
    mdg_out_free(&out);
    CHECK(query_one(&f, &fracs, "t6", "start", "2023-11-14T22:13:22.501Z",
                    10, &out) == 0);
    expect_fin(&out, &fracs, "t6", NULL, NULL, 1);
    mdg_out_free(&out);

    /* after-id / before-id / ids */
    CHECK(query_one(&f, &f.alice_r1, "i1", "after-id", U1, 10, &out) == 0);
    expect_fin(&out, &f.alice_r1, "i1", U2, U6, 1);
    mdg_out_free(&out);
    CHECK(query_one(&f, &f.alice_r1, "i2", "before-id", U5, 10, &out) == 0);
    expect_fin(&out, &f.alice_r1, "i2", U1, U4, 1);
    mdg_out_free(&out);
    CHECK(run_query(&f, &f.alice_r1, "i3",
                    FORM_OPEN
                    "<field var='ids'><value>" U1 "</value><value>" U5
                    "</value>"
                    "</field>" FORM_CLOSE,
                    &out) == 0);
    expect_fin(&out, &f.alice_r1, "i3", U1, U5, 1);
    mdg_out_free(&out);

    /* unknown id filters -> item-not-found */
    CHECK(query_one(&f, &f.alice_r1, "i4", "after-id", UNOPE, 10, &out) ==
          0);
    expect_iq_error(&out, &f.alice_r1, "cancel", "item-not-found", "i4", 1);
    mdg_out_free(&out);
    CHECK(query_one(&f, &f.alice_r1, "i5", "before-id", UNOPE, 10, &out) ==
          0);
    expect_iq_error(&out, &f.alice_r1, "cancel", "item-not-found", "i5", 1);
    mdg_out_free(&out);
    CHECK(run_query(&f, &f.alice_r1, "i6",
                    FORM_OPEN
                    "<field var='ids'><value>nope</value></field>" FORM_CLOSE,
                    &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "cancel", "item-not-found", "i6", 1);
    mdg_out_free(&out);

    /* malformed DateTimes */
    for (i = 0; i < sizeof bad_times / sizeof bad_times[0]; i++) {
        CHECK(query_one(&f, &f.alice_r1, "bt", "start", bad_times[i], 10,
                        &out) == 0);
        expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "bt", 1);
        mdg_out_free(&out);
    }

    /* with must be a valid bare JID */
    CHECK(query_one(&f, &f.alice_r1, "bw1", "with", "bob@example.test/r1",
                    10, &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "bw1", 1);
    mdg_out_free(&out);
    CHECK(query_one(&f, &f.alice_r1, "bw2", "with", "", 10, &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "bw2", 1);
    mdg_out_free(&out);
    CHECK(query_one(&f, &f.alice_r1, "bw3", "with", "not a jid", 10,
                    &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "bw3", 1);
    mdg_out_free(&out);

    /* form validation */
    CHECK(run_query(&f, &f.alice_r1, "fe1",
                    "<x xmlns='jabber:x:data' type='form'>" FORM_TYPE_FIELD
                    "</x>",
                    &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "fe1", 1);
    mdg_out_free(&out);
    CHECK(run_query(&f, &f.alice_r1, "fe2",
                    "<x xmlns='jabber:x:data' type='submit'>"
                    "<field var='with'><value>bob@example.test</value>"
                    "</field></x>",
                    &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "fe2", 1);
    mdg_out_free(&out);
    CHECK(run_query(&f, &f.alice_r1, "fe3",
                    "<x xmlns='jabber:x:data' type='submit'>"
                    "<field var='FORM_TYPE'><value>urn:xmpp:mam:1</value>"
                    "</field></x>",
                    &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "fe3", 1);
    mdg_out_free(&out);
    CHECK(run_query(&f, &f.alice_r1, "fe4",
                    FORM_OPEN "<field var='include-groupchat'>"
                    "<value>true</value></field>" FORM_CLOSE,
                    &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "fe4", 1);
    mdg_out_free(&out);
    CHECK(run_query(&f, &f.alice_r1, "fe5",
                    FORM_OPEN
                    "<field var='with'><value>bob@example.test</value>"
                    "</field>"
                    "<field var='with'><value>bob@example.test</value>"
                    "</field>" FORM_CLOSE,
                    &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "fe5", 1);
    mdg_out_free(&out);
    /* field/@type is accepted and ignored */
    CHECK(run_query(&f, &f.alice_r1, "fe6",
                    FORM_OPEN
                    "<field var='with' type='jid-single'>"
                    "<value>bob@example.test</value></field>" FORM_CLOSE
                    RSM_OPEN "<max>10</max>" RSM_CLOSE,
                    &out) == 0);
    expect_fin(&out, &f.alice_r1, "fe6", U1, U6, 1);
    mdg_out_free(&out);
    CHECK(run_query(&f, &f.alice_r1, "fe7",
                    FORM_OPEN "<field var='with' foo='1'>"
                    "<value>bob@example.test</value></field>" FORM_CLOSE,
                    &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "fe7", 1);
    mdg_out_free(&out);
    CHECK(run_query(&f, &f.alice_r1, "fe8",
                    FORM_OPEN "<field><value>bob@example.test</value>"
                    "</field>" FORM_CLOSE,
                    &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "fe8", 1);
    mdg_out_free(&out);
    CHECK(run_query(&f, &f.alice_r1, "fe9",
                    FORM_OPEN "<field var='ids'><value/></field>" FORM_CLOSE,
                    &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "fe9", 1);
    mdg_out_free(&out);

    fixture_destroy(&f);
}

static void test_filters_errors(void)
{
    fixture f;
    mdg_out out;

    if (fixture_init(&f) != 0) {
        return;
    }

    /* field child that is not value */
    CHECK(run_query(&f, &f.alice_r1, "q1",
                    FORM_OPEN "<field var='with'><foo/></field>" FORM_CLOSE,
                    &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "q1", 1);
    mdg_out_free(&out);
    /* two value children on non-ids field */
    CHECK(run_query(&f, &f.alice_r1, "q2",
                    FORM_OPEN "<field var='with'><value>a@b.test</value>"
                    "<value>c@d.test</value></field>" FORM_CLOSE,
                    &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "q2", 1);
    mdg_out_free(&out);
    /* unknown child in query */
    CHECK(run_query(&f, &f.alice_r1, "q3", "<foo/>", &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "q3", 1);
    mdg_out_free(&out);
    /* second form / second set / duplicate flip-page */
    CHECK(run_query(&f, &f.alice_r1, "q4",
                    FORM_OPEN FORM_CLOSE FORM_OPEN FORM_CLOSE, &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "q4", 1);
    mdg_out_free(&out);
    CHECK(run_query(&f, &f.alice_r1, "q5",
                    RSM_OPEN RSM_CLOSE RSM_OPEN RSM_CLOSE, &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "q5", 1);
    mdg_out_free(&out);
    CHECK(run_query(&f, &f.alice_r1, "q6",
                    "<flip-page/><flip-page/>", &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "q6", 1);
    mdg_out_free(&out);
    /* flip-page with attribute or child */
    CHECK(run_query(&f, &f.alice_r1, "q7",
                    "<flip-page x='1'/>", &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "q7", 1);
    mdg_out_free(&out);
    CHECK(run_query(&f, &f.alice_r1, "q8",
                    "<flip-page><x/></flip-page>", &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "q8", 1);
    mdg_out_free(&out);

    fixture_destroy(&f);
}

static void test_rsm_and_query_errors(void)
{
    fixture f;
    mdg_out out;
    static const seed_row alice_rows[] = {
        {U1, "bob@example.test", 1700000001000LL},
        {U2, "carol@example.test", 1700000002000LL},
        {U3, "bob@example.test", 1700000003000LL},
        {U4, "bob@example.test", 1700000004000LL},
        {U5, "bob@example.test", 1700000005000LL},
        {U6, "bob@example.test", 1700000006000LL},
    };
    static const char *const bad_rsm[] = {
        "<max>0</max>",          "<max>-1</max>",
        "<max>+5</max>",         "<max>abc</max>",
        "<max></max>",           "<max> 5</max>",
        "<count>3</count>",      "<foo>1</foo>",
        "<max>1</max><max>2</max>",
        "<max x='1'>2</max>",
        "<after/>",              "<first>x</first>",
    };
    size_t i;

    if (fixture_init(&f) != 0) {
        return;
    }
    CHECK(seed_rows(&f, &f.alice_r1, "alice@example.test", alice_rows, 6) ==
          0);

    /* RSM paging */
    CHECK(run_query(&f, &f.alice_r1, "r1",
                    RSM_OPEN "<max>2</max>" RSM_CLOSE, &out) == 0);
    expect_fin(&out, &f.alice_r1, "r1", U1, U2, 0);
    mdg_out_free(&out);
    CHECK(run_query(&f, &f.alice_r1, "r2",
                    RSM_OPEN "<max>2</max><after>" U2 "</after>" RSM_CLOSE,
                    &out) == 0);
    expect_fin(&out, &f.alice_r1, "r2", U3, U4, 0);
    mdg_out_free(&out);
    CHECK(run_query(&f, &f.alice_r1, "r3",
                    RSM_OPEN "<max>10</max><after>" U4 "</after>" RSM_CLOSE,
                    &out) == 0);
    expect_fin(&out, &f.alice_r1, "r3", U5, U6, 1);
    mdg_out_free(&out);
    CHECK(run_query(&f, &f.alice_r1, "r4",
                    RSM_OPEN "<max>2</max><before>" U5 "</before>" RSM_CLOSE,
                    &out) == 0);
    expect_fin(&out, &f.alice_r1, "r4", U3, U4, 0);
    mdg_out_free(&out);
    CHECK(run_query(&f, &f.alice_r1, "r5",
                    RSM_OPEN "<max>10</max><before>" U5 "</before>" RSM_CLOSE,
                    &out) == 0);
    expect_fin(&out, &f.alice_r1, "r5", U1, U4, 1);
    mdg_out_free(&out);
    CHECK(run_query(&f, &f.alice_r1, "r6",
                    RSM_OPEN "<max>2</max><before/>" RSM_CLOSE, &out) == 0);
    expect_fin(&out, &f.alice_r1, "r6", U5, U6, 0);
    mdg_out_free(&out);
    CHECK(run_query(&f, &f.alice_r1, "r7",
                    RSM_OPEN "<max>10</max><before/>" RSM_CLOSE, &out) == 0);
    expect_fin(&out, &f.alice_r1, "r7", U1, U6, 1);
    mdg_out_free(&out);
    /* after and before together */
    CHECK(run_query(&f, &f.alice_r1, "re1",
                    RSM_OPEN "<after>" U2 "</after><before>" U5 "</before>"
                    RSM_CLOSE, &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "re1", 1);
    mdg_out_free(&out);
    /* unknown cursors */
    CHECK(run_query(&f, &f.alice_r1, "re2",
                    RSM_OPEN "<after>nope</after>" RSM_CLOSE, &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "cancel", "item-not-found", "re2", 1);
    mdg_out_free(&out);
    CHECK(run_query(&f, &f.alice_r1, "re3",
                    RSM_OPEN "<before>nope</before>" RSM_CLOSE, &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "cancel", "item-not-found", "re3", 1);
    mdg_out_free(&out);
    /* malformed RSM */
    for (i = 0; i < sizeof bad_rsm / sizeof bad_rsm[0]; i++) {
        char inner[256];

        snprintf(inner, sizeof inner, RSM_OPEN "%s" RSM_CLOSE, bad_rsm[i]);
        CHECK(run_query(&f, &f.alice_r1, "re", inner, &out) == 0);
        expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "re", 1);
        mdg_out_free(&out);
    }
    /* max=5000 accepted (clamped to 1000, fewer rows here) */
    CHECK(run_query(&f, &f.alice_r1, "rm",
                    RSM_OPEN "<max>5000</max>" RSM_CLOSE, &out) == 0);
    expect_fin(&out, &f.alice_r1, "rm", U1, U6, 1);
    mdg_out_free(&out);

    fixture_destroy(&f);
}

static void test_default_and_clamped_max(void)
{
    fixture f;
    mdg_out out;
    mdg_session carols;
    int conn_carol = 0;
    static char uids[1001][XMP_UID_BUF];
    static seed_row rows[1001];
    char u50[XMP_UID_BUF];
    char u1000[XMP_UID_BUF];
    char u1001[XMP_UID_BUF];
    char inner[256];
    size_t i;

    if (fixture_init(&f) != 0) {
        return;
    }
    make_session(&carols, "carol", "example.test", "r1", &conn_carol);
    for (i = 0; i < 1001; i++) {
        test_uid(uids[i], (unsigned)i + 1);
        rows[i].uid = uids[i];
        rows[i].with_jid = "bob@example.test";
        rows[i].ts = 1700000000000LL + (int64_t)i * 1000;
    }
    test_uid(u50, 50);
    test_uid(u1000, 1000);
    test_uid(u1001, 1001);
    CHECK(seed_rows(&f, &carols, "carol@example.test", rows, 1001) == 0);

    /* default limit 50 */
    CHECK(run_query(&f, &carols, "d1", "", &out) == 0);
    expect_fin(&out, &carols, "d1", U1, u50, 0);
    mdg_out_free(&out);
    /* max=5000 clamps to 1000 */
    CHECK(run_query(&f, &carols, "d2",
                    RSM_OPEN "<max>5000</max>" RSM_CLOSE, &out) == 0);
    expect_fin(&out, &carols, "d2", U1, u1000, 0);
    mdg_out_free(&out);
    /* remaining row completes */
    snprintf(inner, sizeof inner,
             RSM_OPEN "<max>5000</max><after>%s</after>" RSM_CLOSE, u1000);
    CHECK(run_query(&f, &carols, "d3", inner, &out) == 0);
    expect_fin(&out, &carols, "d3", u1001, u1001, 1);
    mdg_out_free(&out);

    fixture_destroy(&f);
}

int main(void)
{
    test_is_request_and_dispatch_validation();
    test_form_filters();
    test_filters_errors();
    test_rsm_and_query_errors();
    test_default_and_clamped_max();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_mam: all checks passed\n");
    return 0;
}
