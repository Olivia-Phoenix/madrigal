#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "mdg_mam.h"

#include "mdg_async.h"
#include "mdg_async_wire.h"
#include "mdg_mam_async.h"
#include "mdg_registry.h"
#include "mdg_stanza.h"
#include "mdg_test_support.h"
#include "mdg_test_template.h"
#include "mdg_thread.h"
#include "stanza_parser.h"
#include "xmpp_io.h"
#include "xmpp_persistence.h"
#include "xmpp_persistence_sqlite.h"
#include "xmpp_platform.h"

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

static const char *result_id(const mdg_out_item *it)
{
    const sg_node *root;
    const sg_node *res;

    if (!it || !it->stanza) {
        return NULL;
    }
    root = it->stanza;
    if (!root->local || strcmp(root->local, "message") != 0) {
        return NULL;
    }
    res = sg_child(root, MDG_MAM_NS, "result");
    return res ? sg_attr_val(res, "id") : NULL;
}

static int append_gc_row(fixture *f, const char *archive, const char *uid,
                         int64_t ts, const char *from, const char *room,
                         const char *body)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_new_message msg;
    xmp_append_result res;
    char stanza[1024];
    int len;

    len = snprintf(stanza, sizeof stanza,
                   "<message xmlns='jabber:client' from='%s' "
                   "type='groupchat' id='%s'><body>%s</body>"
                   "<stanza-id xmlns='urn:xmpp:sid:0' id='%s' by='%s'/>"
                   "</message>",
                   from, uid, body, uid, room);
    if (len < 0 || (size_t)len >= sizeof stanza) {
        return -1;
    }
    memset(&msg, 0, sizeof msg);
    memset(&res, 0, sizeof res);
    msg.kind = XMP_KIND_GROUPCHAT;
    msg.with_jid = room;
    msg.ts = ts;
    msg.stanza.data = (const uint8_t *)stanza;
    msg.stanza.len = (size_t)len;
    msg.body = body;
    msg.offline = false;
    xmp_error_clear(&err);
    if (xmp_write_begin(f->store, &tx, &err) != XMP_OK || !tx) {
        return -1;
    }
    xmp_error_clear(&err);
    if (xmp_append(tx, archive, uid, &msg, &res, &err) != XMP_OK ||
        !res.stored) {
        xmp_rollback(tx);
        return -1;
    }
    xmp_error_clear(&err);
    if (xmp_commit(tx, &err) != XMP_OK) {
        return -1;
    }
    return 0;
}

static int append_raw_row(fixture *f, const char *archive, const char *uid,
                          int64_t ts, const char *with_jid,
                          const char *stanza, bool offline)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_new_message msg;
    xmp_append_result res;

    memset(&msg, 0, sizeof msg);
    memset(&res, 0, sizeof res);
    msg.kind = XMP_KIND_CHAT;
    msg.with_jid = with_jid;
    msg.ts = ts;
    msg.stanza.data = (const uint8_t *)stanza;
    msg.stanza.len = stanza ? strlen(stanza) : 0;
    msg.body = "hello";
    msg.offline = offline;
    xmp_error_clear(&err);
    if (xmp_write_begin(f->store, &tx, &err) != XMP_OK || !tx) {
        return -1;
    }
    xmp_error_clear(&err);
    if (xmp_append(tx, archive, uid, &msg, &res, &err) != XMP_OK ||
        !res.stored) {
        xmp_rollback(tx);
        return -1;
    }
    xmp_error_clear(&err);
    if (xmp_commit(tx, &err) != XMP_OK) {
        return -1;
    }
    return 0;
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
    expect_fin(&out, &f.alice_r1, "fe4", U1, U6, 1);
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

    /* include-groupchat over a mixed chat + groupchat archive. */
    if (fixture_init(&f) != 0) {
        return;
    }
    CHECK(append_raw_row(&f, "alice@example.test", U1, 1700000001000LL,
                         "bob@example.test",
                         "<message xmlns='jabber:client' "
                         "from='bob@example.test' to='alice@example.test/r1' "
                         "type='chat' id='" U1 "'><body>hi</body>"
                         "<stanza-id xmlns='urn:xmpp:sid:0' id='" U1
                         "' by='alice@example.test'/></message>",
                         false) == 0);
    CHECK(append_gc_row(&f, "alice@example.test", U2, 1700000002000LL,
                        "room@conference.example.test/n1",
                        "room@conference.example.test", "group") == 0);

    /* default: exclude groupchat rows */
    CHECK(run_query(&f, &f.alice_r1, "ig1", "", &out) == 0);
    CHECK(out.count == 2);
    if (out.count == 2) {
        CHECK_STR(result_id(&out.items[0]), U1);
        expect_fin(&out, &f.alice_r1, "ig1", U1, U1, 1);
    }
    mdg_out_free(&out);
    /* include-groupchat=true / 1 / case-insensitive true: both rows in order */
    {
        static const char *const on_vals[] = { "true", "1", "TRUE" };
        size_t k;

        for (k = 0; k < sizeof on_vals / sizeof on_vals[0]; k++) {
            char inner[512];

            snprintf(inner, sizeof inner,
                     FORM_OPEN "<field var='include-groupchat'><value>%s"
                     "</value></field>" FORM_CLOSE,
                     on_vals[k]);
            CHECK(run_query(&f, &f.alice_r1, "ig2", inner, &out) == 0);
            CHECK(out.count == 3);
            if (out.count == 3) {
                CHECK_STR(result_id(&out.items[0]), U1);
                CHECK_STR(result_id(&out.items[1]), U2);
                expect_fin(&out, &f.alice_r1, "ig2", U1, U2, 1);
            }
            mdg_out_free(&out);
        }
    }
    /* include-groupchat=0 / false / case-insensitive FALSE: chat only */
    {
        static const char *const off_vals[] = { "0", "false", "FALSE" };
        size_t k;

        for (k = 0; k < sizeof off_vals / sizeof off_vals[0]; k++) {
            char inner[512];

            snprintf(inner, sizeof inner,
                     FORM_OPEN "<field var='include-groupchat'><value>%s"
                     "</value></field>" FORM_CLOSE,
                     off_vals[k]);
            CHECK(run_query(&f, &f.alice_r1, "ig3", inner, &out) == 0);
            CHECK(out.count == 2);
            if (out.count == 2) {
                CHECK_STR(result_id(&out.items[0]), U1);
                expect_fin(&out, &f.alice_r1, "ig3", U1, U1, 1);
            }
            mdg_out_free(&out);
        }
    }
    /* with = room bare matches the groupchat row when included, none when
     * excluded */
    CHECK(run_query(&f, &f.alice_r1, "ig4",
                    FORM_OPEN
                    "<field var='with'>"
                    "<value>room@conference.example.test</value></field>"
                    "<field var='include-groupchat'><value>true</value></field>"
                    FORM_CLOSE,
                    &out) == 0);
    CHECK(out.count == 2);
    if (out.count == 2) {
        CHECK_STR(result_id(&out.items[0]), U2);
        expect_fin(&out, &f.alice_r1, "ig4", U2, U2, 1);
    }
    mdg_out_free(&out);
    CHECK(run_query(&f, &f.alice_r1, "ig5",
                    FORM_OPEN
                    "<field var='with'>"
                    "<value>room@conference.example.test</value></field>"
                    FORM_CLOSE,
                    &out) == 0);
    expect_fin(&out, &f.alice_r1, "ig5", NULL, NULL, 1);
    mdg_out_free(&out);
    /* invalid value */
    CHECK(run_query(&f, &f.alice_r1, "ig6",
                    FORM_OPEN "<field var='include-groupchat'>"
                    "<value>maybe</value></field>" FORM_CLOSE,
                    &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "ig6", 1);
    mdg_out_free(&out);
    /* two values */
    CHECK(run_query(&f, &f.alice_r1, "ig7",
                    FORM_OPEN "<field var='include-groupchat'>"
                    "<value>true</value><value>false</value></field>"
                    FORM_CLOSE,
                    &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "ig7", 1);
    mdg_out_free(&out);
    /* no value child */
    CHECK(run_query(&f, &f.alice_r1, "ig8",
                    FORM_OPEN "<field var='include-groupchat'/>" FORM_CLOSE,
                    &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "ig8", 1);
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
    char inner[256];
    size_t i;
    int k;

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
    CHECK(seed_rows(&f, &carols, "carol@example.test", rows, 1001) == 0);

    /* default limit 50 */
    CHECK(run_query(&f, &carols, "d1", "", &out) == 0);
    CHECK(out.count == 51);
    expect_fin(&out, &carols, "d1", U1, u50, 0);
    mdg_out_free(&out);
    /* max=5000 is accepted: a larger page than the default, cut by the
     * 48 KiB response cap before the store's 1000 limit matters */
    CHECK(run_query(&f, &carols, "d2",
                    RSM_OPEN "<max>5000</max>" RSM_CLOSE, &out) == 0);
    k = (int)out.count - 1;
    CHECK(k > 50 && k < 1001);
    if (k > 50 && k < 1001) {
        expect_fin(&out, &carols, "d2", U1, uids[k - 1], 0);
    }
    mdg_out_free(&out);
    /* paging continues after the emitted prefix */
    if (k > 50 && k < 1001) {
        snprintf(inner, sizeof inner,
                 RSM_OPEN "<max>5000</max><after>%s</after>" RSM_CLOSE,
                 uids[k - 1]);
        CHECK(run_query(&f, &carols, "d3", inner, &out) == 0);
        CHECK(out.count >= 2);
        if (out.count >= 2) {
            CHECK_STR(result_id(&out.items[0]), uids[k]);
        }
        mdg_out_free(&out);
    }

    fixture_destroy(&f);
}

static void test_result_messages_shape(void)
{
    fixture f;
    mdg_out out;
    mdg_session daves;
    int conn_dave = 0;
    xmp_txn *tx = NULL;
    xmp_error err;
    bool redacted = false;
    static const seed_row rows[] = {
        {U1, "carol@example.test", 1700000000000LL},
        {U2, "carol@example.test", 1700000001000LL},
    };
    const sg_node *msg;
    const sg_node *res;
    const sg_node *fwd;
    const sg_node *delay;
    const sg_node *inner;
    const sg_node *body;
    const sg_node *sid;
    const sg_node *fin;

    if (fixture_init(&f) != 0) {
        return;
    }
    make_session(&daves, "dave", "example.test", "r1", &conn_dave);
    CHECK(seed_rows(&f, &daves, "dave@example.test", rows, 2) == 0);
    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx != NULL);
    if (tx) {
        xmp_error_clear(&err);
        CHECK(xmp_redact(tx, "dave@example.test", U2, &redacted, &err) ==
              XMP_OK);
        CHECK(redacted);
        xmp_error_clear(&err);
        CHECK(xmp_commit(tx, &err) == XMP_OK);
    }

    CHECK(handle_xml(&f.mam, &daves,
                     "<iq type='set' id='m1'>"
                     "<query xmlns='urn:xmpp:mam:2' queryid='q-1'>" RSM_OPEN
                     "<max>10</max>" RSM_CLOSE "</query></iq>",
                     &out) == 0);
    CHECK(out.count == 3);
    if (out.count == 3) {
        CHECK(out.items[0].conn == &conn_dave);
        msg = out.items[0].stanza;
        CHECK_STR(msg->ns, "jabber:client");
        CHECK_STR(msg->local, "message");
        CHECK_STR(sg_attr_val(msg, "from"), "dave@example.test");
        CHECK_STR(sg_attr_val(msg, "to"), "dave@example.test/r1");
        CHECK(sg_attr_val(msg, "type") == NULL);
        CHECK(sg_attr_val(msg, "id") == NULL);
        CHECK(msg->attr_count == 2);
        CHECK(msg->child_count == 1);
        res = sg_child(msg, MDG_MAM_NS, "result");
        CHECK(res != NULL);
        if (res) {
            CHECK_STR(sg_attr_val(res, "queryid"), "q-1");
            CHECK_STR(sg_attr_val(res, "id"), U1);
            CHECK(res->child_count == 1);
            fwd = sg_child(res, "urn:xmpp:forward:0", "forwarded");
            CHECK(fwd != NULL);
            if (fwd) {
                CHECK(fwd->child_count == 2);
                CHECK_STR(fwd->children[0].ns, "urn:xmpp:delay");
                delay = sg_child(fwd, "urn:xmpp:delay", "delay");
                CHECK(delay != NULL);
                CHECK_STR(sg_attr_val(delay, "stamp"),
                          "2023-11-14T22:13:20Z");
                inner = sg_child(fwd, "jabber:client", "message");
                CHECK(inner != NULL);
                if (inner) {
                    CHECK_STR(sg_attr_val(inner, "from"),
                              "carol@example.test");
                    CHECK_STR(sg_attr_val(inner, "to"),
                              "dave@example.test/r1");
                    CHECK_STR(sg_attr_val(inner, "type"), "chat");
                    CHECK_STR(sg_attr_val(inner, "id"), U1);
                    body = sg_child(inner, "jabber:client", "body");
                    CHECK(body != NULL);
                    CHECK_STR(body ? body->text : NULL, "hello " U1);
                    sid = sg_child(inner, "urn:xmpp:sid:0", "stanza-id");
                    CHECK(sid != NULL);
                    CHECK_STR(sid ? sg_attr_val(sid, "id") : NULL, U1);
                    CHECK_STR(sid ? sg_attr_val(sid, "by") : NULL,
                              "dave@example.test");
                }
            }
        }
        /* redacted row: forwarded has delay only */
        msg = out.items[1].stanza;
        res = sg_child(msg, MDG_MAM_NS, "result");
        CHECK(res != NULL);
        if (res) {
            CHECK_STR(sg_attr_val(res, "queryid"), "q-1");
            CHECK_STR(sg_attr_val(res, "id"), U2);
            fwd = sg_child(res, "urn:xmpp:forward:0", "forwarded");
            CHECK(fwd != NULL);
            if (fwd) {
                CHECK(fwd->child_count == 1);
                delay = sg_child(fwd, "urn:xmpp:delay", "delay");
                CHECK(delay != NULL);
                CHECK_STR(sg_attr_val(delay, "stamp"),
                          "2023-11-14T22:13:21Z");
                CHECK(sg_child(fwd, "jabber:client", "message") == NULL);
            }
        }
        expect_fin(&out, &daves, "m1", U1, U2, 1);
        fin = sg_child(out.items[2].stanza, MDG_MAM_NS, "fin");
        CHECK(fin != NULL);
        CHECK_STR(fin ? sg_attr_val(fin, "queryid") : NULL, "q-1");
    }
    mdg_out_free(&out);

    /* query without queryid: no queryid attribute anywhere */
    CHECK(handle_xml(&f.mam, &daves,
                     "<iq type='set' id='m2'>"
                     "<query xmlns='urn:xmpp:mam:2'>" RSM_OPEN
                     "<max>10</max>" RSM_CLOSE "</query></iq>",
                     &out) == 0);
    CHECK(out.count == 3);
    if (out.count == 3) {
        res = sg_child(out.items[0].stanza, MDG_MAM_NS, "result");
        CHECK(res != NULL && sg_attr_val(res, "queryid") == NULL);
        res = sg_child(out.items[1].stanza, MDG_MAM_NS, "result");
        CHECK(res != NULL && sg_attr_val(res, "queryid") == NULL);
        expect_fin(&out, &daves, "m2", U1, U2, 1);
        fin = sg_child(out.items[2].stanza, MDG_MAM_NS, "fin");
        CHECK(fin != NULL && sg_attr_val(fin, "queryid") == NULL);
    }
    mdg_out_free(&out);

    fixture_destroy(&f);
}

static void test_corrupt_blob_fails_whole_response(void)
{
    fixture f;
    mdg_out out;
    mdg_session eves;
    int conn_eve = 0;

    if (fixture_init(&f) != 0) {
        return;
    }
    make_session(&eves, "eve", "example.test", "r1", &conn_eve);
    CHECK(append_raw_row(&f, "eve@example.test", U1, 1700000000000LL,
                         "bob@example.test", "not xml", false) == 0);
    CHECK(query_one(&f, &eves, "c1", NULL, NULL, 10, &out) == 0);
    expect_iq_error(&out, &eves, "wait", "internal-server-error", "c1", 1);
    mdg_out_free(&out);

    fixture_destroy(&f);
}

static void test_flip_page_and_complete(void)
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

    if (fixture_init(&f) != 0) {
        return;
    }
    CHECK(seed_rows(&f, &f.alice_r1, "alice@example.test", alice_rows, 6) ==
          0);

    CHECK(run_query(&f, &f.alice_r1, "fl1",
                    RSM_OPEN "<max>2</max>" RSM_CLOSE "<flip-page/>",
                    &out) == 0);
    CHECK(out.count == 3);
    if (out.count == 3) {
        CHECK_STR(result_id(&out.items[0]), U2);
        CHECK_STR(result_id(&out.items[1]), U1);
        expect_fin(&out, &f.alice_r1, "fl1", U1, U2, 0);
    }
    mdg_out_free(&out);

    CHECK(run_query(&f, &f.alice_r1, "fl2",
                    RSM_OPEN "<max>2</max>" RSM_CLOSE, &out) == 0);
    CHECK(out.count == 3);
    if (out.count == 3) {
        CHECK_STR(result_id(&out.items[0]), U1);
        CHECK_STR(result_id(&out.items[1]), U2);
        expect_fin(&out, &f.alice_r1, "fl2", U1, U2, 0);
    }
    mdg_out_free(&out);

    CHECK(run_query(&f, &f.alice_r1, "fl3",
                    RSM_OPEN "<max>10</max>" RSM_CLOSE, &out) == 0);
    CHECK(out.count == 7);
    if (out.count == 7) {
        CHECK_STR(result_id(&out.items[0]), U1);
        CHECK_STR(result_id(&out.items[1]), U2);
        CHECK_STR(result_id(&out.items[2]), U3);
        CHECK_STR(result_id(&out.items[3]), U4);
        CHECK_STR(result_id(&out.items[4]), U5);
        CHECK_STR(result_id(&out.items[5]), U6);
        expect_fin(&out, &f.alice_r1, "fl3", U1, U6, 1);
    }
    mdg_out_free(&out);

    fixture_destroy(&f);
}

static void test_byte_cap_forward_and_backward(void)
{
    fixture f;
    mdg_out out;
    mdg_session bigs;
    int conn_big = 0;
    char uids[20][XMP_UID_BUF];
    char inner[1024];
    xmp_txn *tx = NULL;
    xmp_error err;
    size_t i;
    size_t sum = 0;
    size_t sum2 = 0;
    long next_len = 0;
    int k = 0;
    int m = 0;

    if (fixture_init(&f) != 0) {
        return;
    }
    make_session(&bigs, "big", "example.test", "r1", &conn_big);
    for (i = 0; i < 20; i++) {
        test_uid(uids[i], (unsigned)(101 + i));
    }
    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx != NULL);
    if (!tx) {
        fixture_destroy(&f);
        return;
    }
    for (i = 0; i < 20; i++) {
        char padding[4001];
        char stanza[4600];
        xmp_new_message msg;
        xmp_append_result res;
        int len;

        memset(padding, 'a', 4000);
        padding[4000] = '\0';
        len = snprintf(stanza, sizeof stanza,
                       "<message xmlns='jabber:client' "
                       "from='bob@example.test' to='big@example.test/r1' "
                       "type='chat' id='%s'><body>%s</body>"
                       "<stanza-id xmlns='urn:xmpp:sid:0' id='%s' "
                       "by='big@example.test'/></message>",
                       uids[i], padding, uids[i]);
        CHECK(len > 0 && (size_t)len < sizeof stanza);
        memset(&msg, 0, sizeof msg);
        memset(&res, 0, sizeof res);
        msg.kind = XMP_KIND_CHAT;
        msg.with_jid = "bob@example.test";
        msg.ts = 1700000000000LL + (int64_t)i * 1000;
        msg.stanza.data = (const uint8_t *)stanza;
        msg.stanza.len = (size_t)len;
        msg.offline = false;
        xmp_error_clear(&err);
        CHECK(xmp_append(tx, "big@example.test", uids[i], &msg, &res, &err) ==
                  XMP_OK &&
              res.stored);
    }
    xmp_error_clear(&err);
    CHECK(xmp_commit(tx, &err) == XMP_OK);

    /* forward: prefix fits under the cap */
    snprintf(inner, sizeof inner, RSM_OPEN "<max>20</max>" RSM_CLOSE);
    CHECK(run_query(&f, &bigs, "bc1", inner, &out) == 0);
    k = (int)out.count - 1;
    CHECK(k >= 1 && k < 20);
    sum = 0;
    for (i = 0; i < (size_t)k; i++) {
        long len = serialized_len(out.items[i].stanza);

        CHECK(len > 0);
        sum += (size_t)len;
        CHECK_STR(result_id(&out.items[i]), uids[i]);
    }
    CHECK(sum <= MDG_MAM_RESPONSE_XML_MAX);
    expect_fin(&out, &bigs, "bc1", uids[0], uids[k - 1], 0);
    mdg_out_free(&out);

    /* next result exists and would exceed the cap */
    CHECK(k < 20);
    if (k < 20) {
        snprintf(inner, sizeof inner,
                 FORM_OPEN "<field var='ids'><value>%s</value></field>"
                 FORM_CLOSE,
                 uids[k]);
        CHECK(run_query(&f, &bigs, "bc2", inner, &out) == 0);
        CHECK(out.count == 2);
        if (out.count == 2) {
            next_len = serialized_len(out.items[0].stanza);
            CHECK(next_len > 0);
            CHECK(sum + (size_t)next_len > MDG_MAM_RESPONSE_XML_MAX);
            expect_fin(&out, &bigs, "bc2", uids[k], uids[k], 1);
        }
        mdg_out_free(&out);

        /* after = last emitted continues contiguously */
        snprintf(inner, sizeof inner,
                 RSM_OPEN "<max>20</max><after>%s</after>" RSM_CLOSE,
                 uids[k - 1]);
        CHECK(run_query(&f, &bigs, "bc3", inner, &out) == 0);
        CHECK(out.count >= 2);
        if (out.count >= 2) {
            CHECK_STR(result_id(&out.items[0]), uids[k]);
        }
        mdg_out_free(&out);
    }

    /* backwards last page: keep the newest suffix */
    snprintf(inner, sizeof inner, RSM_OPEN "<max>20</max><before/>" RSM_CLOSE);
    CHECK(run_query(&f, &bigs, "bc4", inner, &out) == 0);
    m = (int)out.count - 1;
    CHECK(m >= 1 && m < 20);
    if (m >= 1 && m < 20) {
        sum2 = 0;
        for (i = 0; i < (size_t)m; i++) {
            long len = serialized_len(out.items[i].stanza);

            CHECK(len > 0);
            sum2 += (size_t)len;
            CHECK_STR(result_id(&out.items[i]), uids[20 - (size_t)m + i]);
        }
        CHECK(sum2 <= MDG_MAM_RESPONSE_XML_MAX);
        expect_fin(&out, &bigs, "bc4", uids[20 - (size_t)m], uids[19], 0);
    }
    mdg_out_free(&out);
    if (m >= 1 && m < 20) {
        snprintf(inner, sizeof inner,
                 FORM_OPEN "<field var='ids'><value>%s</value></field>"
                 FORM_CLOSE,
                 uids[19 - (size_t)m]);
        CHECK(run_query(&f, &bigs, "bc5", inner, &out) == 0);
        CHECK(out.count == 2);
        if (out.count == 2) {
            next_len = serialized_len(out.items[0].stanza);
            CHECK(next_len > 0);
            CHECK(sum2 + (size_t)next_len > MDG_MAM_RESPONSE_XML_MAX);
        }
        mdg_out_free(&out);
    }

    /* backwards with cursor: suffix adjacent to the cursor */
    snprintf(inner, sizeof inner,
             RSM_OPEN "<max>20</max><before>%s</before>" RSM_CLOSE, uids[19]);
    CHECK(run_query(&f, &bigs, "bc6", inner, &out) == 0);
    m = (int)out.count - 1;
    CHECK(m >= 1 && m < 19);
    if (m >= 1 && m < 19) {
        for (i = 0; i < (size_t)m; i++) {
            CHECK_STR(result_id(&out.items[i]), uids[19 - (size_t)m + i]);
        }
        expect_fin(&out, &bigs, "bc6", uids[19 - (size_t)m], uids[18], 0);
    }
    mdg_out_free(&out);

    /* a small matching set completes */
    snprintf(inner, sizeof inner,
             FORM_OPEN "<field var='after-id'><value>%s</value></field>"
             FORM_CLOSE RSM_OPEN "<max>20</max>" RSM_CLOSE,
             uids[14]);
    CHECK(run_query(&f, &bigs, "bc7", inner, &out) == 0);
    CHECK(out.count == 6);
    if (out.count == 6) {
        for (i = 0; i < 5; i++) {
            CHECK_STR(result_id(&out.items[i]), uids[15 + i]);
        }
        expect_fin(&out, &bigs, "bc7", uids[15], uids[19], 1);
    }
    mdg_out_free(&out);

    fixture_destroy(&f);
}

static int has_descendant_named(const sg_node *n, const char *local)
{
    size_t i;

    if (!n) {
        return 0;
    }
    for (i = 0; i < n->child_count; i++) {
        const sg_node *c = &n->children[i];

        if (c->local && strcmp(c->local, local) == 0) {
            return 1;
        }
        if (has_descendant_named(c, local)) {
            return 1;
        }
    }
    return 0;
}

static void test_form_discovery(void)
{
    fixture f;
    mdg_out out;
    const sg_node *root;
    const sg_node *query;
    const sg_node *x;
    static const char *const vars[] = {
        "FORM_TYPE", "with",    "start",     "end",
        "before-id", "after-id", "ids",      "include-groupchat",
    };
    static const char *const types[] = {
        "hidden", "jid-single", "text-single", "text-single",
        "text-single", "text-single", "list-multi", "boolean",
    };
    size_t i;

    if (fixture_init(&f) != 0) {
        return;
    }

    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='get' id='f1'>"
                     "<query xmlns='urn:xmpp:mam:2'/></iq>",
                     &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        CHECK(out.items[0].conn == &f.conn_alice_r1);
        root = out.items[0].stanza;
        check_iq_full(root, "result", "f1", "alice@example.test",
                      "alice@example.test/r1");
        CHECK(root && root->child_count == 1);
        query = sg_child(root, MDG_MAM_NS, "query");
        CHECK(query != NULL);
        if (query) {
            CHECK(query->child_count == 1);
            x = sg_child(query, "jabber:x:data", "x");
            CHECK(x != NULL);
            if (x) {
                CHECK_STR(sg_attr_val(x, "type"), "form");
                CHECK(x->child_count == 8);
                for (i = 0; i < 8 && i < x->child_count; i++) {
                    const sg_node *field = &x->children[i];

                    CHECK_STR(field->ns, "jabber:x:data");
                    CHECK_STR(field->local, "field");
                    CHECK_STR(sg_attr_val(field, "var"), vars[i]);
                    CHECK_STR(sg_attr_val(field, "type"), types[i]);
                }
                if (x->child_count == 8) {
                    const sg_node *ft = &x->children[0];
                    const sg_node *val =
                        sg_child(ft, "jabber:x:data", "value");

                    CHECK(val != NULL);
                    CHECK_STR(val ? val->text : NULL,
                              "urn:xmpp:mam:2");
                    CHECK(sg_child(&x->children[6], "jabber:x:data",
                                   "validate") == NULL);
                    {
                        const sg_node *idsf = &x->children[6];
                        const sg_node *validate =
                            sg_child(idsf,
                                     "http://jabber.org/protocol/"
                                     "xdata-validate",
                                     "validate");

                        CHECK(validate != NULL);
                        if (validate) {
                            CHECK_STR(sg_attr_val(validate, "datatype"),
                                      "xs:string");
                            CHECK(sg_child(validate,
                                           "http://jabber.org/protocol/"
                                           "xdata-validate",
                                           "open") != NULL);
                        }
                    }
                    {
                        const sg_node *gcf = &x->children[7];

                        CHECK_STR(gcf->ns, "jabber:x:data");
                        CHECK_STR(gcf->local, "field");
                        CHECK_STR(sg_attr_val(gcf, "var"),
                                  "include-groupchat");
                        CHECK_STR(sg_attr_val(gcf, "type"), "boolean");
                        CHECK(gcf->child_count == 0);
                    }
                }
                CHECK(!has_descendant_named(x, "required"));
            }
        }
    }
    mdg_out_free(&out);

    /* get query with queryid -> bad-request */
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='get' id='f2'>"
                     "<query xmlns='urn:xmpp:mam:2' queryid='x'/></iq>",
                     &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "f2", 1);
    mdg_out_free(&out);

    /* get query with a form or RSM child -> bad-request */
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='get' id='f3'>"
                     "<query xmlns='urn:xmpp:mam:2'>" FORM_OPEN FORM_CLOSE
                     "</query></iq>",
                     &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "f3", 1);
    mdg_out_free(&out);
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='get' id='f4'>"
                     "<query xmlns='urn:xmpp:mam:2'>" RSM_OPEN "<max>5</max>"
                     RSM_CLOSE "</query></iq>",
                     &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "f4", 1);
    mdg_out_free(&out);

    fixture_destroy(&f);
}

static void test_metadata(void)
{
    fixture f;
    mdg_out out;
    mdg_session eves;
    int conn_eve = 0;
    const sg_node *root;
    const sg_node *md;
    const sg_node *start;
    const sg_node *end;
    static const seed_row alice_rows[] = {
        {U1, "bob@example.test", 1700000001000LL},
        {U2, "carol@example.test", 1700000002000LL},
        {U3, "bob@example.test", 1700000003000LL},
        {U4, "bob@example.test", 1700000004000LL},
        {U5, "bob@example.test", 1700000005000LL},
        {U6, "bob@example.test", 1700000006000LL},
    };

    if (fixture_init(&f) != 0) {
        return;
    }
    make_session(&eves, "eve", "example.test", "r1", &conn_eve);
    CHECK(seed_rows(&f, &f.alice_r1, "alice@example.test", alice_rows, 6) ==
          0);

    /* empty archive -> empty metadata */
    CHECK(handle_xml(&f.mam, &eves,
                     "<iq type='get' id='md1'>"
                     "<metadata xmlns='urn:xmpp:mam:2'/></iq>",
                     &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        CHECK(out.items[0].conn == &conn_eve);
        root = out.items[0].stanza;
        check_iq_full(root, "result", "md1", "eve@example.test",
                      "eve@example.test/r1");
        CHECK(root && root->child_count == 1);
        md = sg_child(root, MDG_MAM_NS, "metadata");
        CHECK(md != NULL);
        CHECK(md && md->attr_count == 0 && md->child_count == 0);
    }
    mdg_out_free(&out);

    /* non-empty archive -> start/end */
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='get' id='md5'>"
                     "<metadata xmlns='urn:xmpp:mam:2'/></iq>",
                     &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        root = out.items[0].stanza;
        check_iq_full(root, "result", "md5", "alice@example.test",
                      "alice@example.test/r1");
        CHECK(root && root->child_count == 1);
        md = sg_child(root, MDG_MAM_NS, "metadata");
        CHECK(md != NULL);
        if (md) {
            CHECK(md->attr_count == 0);
            CHECK(md->child_count == 2);
            start = sg_child(md, MDG_MAM_NS, "start");
            end = sg_child(md, MDG_MAM_NS, "end");
            CHECK(start != NULL);
            CHECK(end != NULL);
            CHECK_STR(start ? sg_attr_val(start, "id") : NULL, U1);
            CHECK_STR(start ? sg_attr_val(start, "timestamp") : NULL,
                      "2023-11-14T22:13:21Z");
            CHECK_STR(end ? sg_attr_val(end, "id") : NULL, U6);
            CHECK_STR(end ? sg_attr_val(end, "timestamp") : NULL,
                      "2023-11-14T22:13:26Z");
            CHECK(start && start->child_count == 0);
            CHECK(end && end->child_count == 0);
        }
    }
    mdg_out_free(&out);

    /* malformed metadata */
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='get' id='md2'>"
                     "<metadata xmlns='urn:xmpp:mam:2' foo='1'/></iq>",
                     &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "md2", 1);
    mdg_out_free(&out);
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='get' id='md3'>"
                     "<metadata xmlns='urn:xmpp:mam:2'><start/></metadata>"
                     "</iq>",
                     &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "md3", 1);
    mdg_out_free(&out);
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='set' id='md4'>"
                     "<metadata xmlns='urn:xmpp:mam:2'/></iq>",
                     &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "md4", 1);
    mdg_out_free(&out);

    fixture_destroy(&f);
}

/* ---- MAM preferences ---------------------------------------------------- */

static void check_jid_list(const sg_node *prefs, const char *list_name,
                           const char *const *expected, size_t expected_n)
{
    const sg_node *list = sg_child(prefs, MDG_MAM_NS, list_name);

    CHECK(list != NULL);
    if (!list) {
        return;
    }
    CHECK(list->attr_count == 0);
    CHECK(list->child_count == expected_n);
    if (list->child_count == expected_n) {
        size_t i;

        for (i = 0; i < expected_n; i++) {
            const sg_node *j = &list->children[i];

            CHECK_STR(j->ns, MDG_MAM_NS);
            CHECK_STR(j->local, "jid");
            CHECK(j->attr_count == 0);
            CHECK(j->child_count == 0);
            CHECK_STR(j->text, expected[i]);
        }
    }
}

static void check_prefs_result(const mdg_out *out, const mdg_session *sender,
                               const char *id, const char *def,
                               const char *const *always, size_t always_n,
                               const char *const *never, size_t never_n)
{
    const sg_node *root;
    const sg_node *prefs;

    CHECK(out->count == 1);
    if (out->count != 1) {
        return;
    }
    CHECK(out->items[0].conn == sender->conn);
    root = out->items[0].stanza;
    check_iq_full(root, "result", id, sender->bare, sender->full);
    if (!root) {
        return;
    }
    CHECK(root->child_count == 1);
    prefs = sg_child(root, MDG_MAM_NS, "prefs");
    CHECK(prefs != NULL);
    if (!prefs) {
        return;
    }
    CHECK(prefs->attr_count == 1);
    CHECK_STR(sg_attr_val(prefs, "default"), def);
    CHECK(prefs->child_count == 2);
    if (prefs->child_count == 2) {
        CHECK_STR(prefs->children[0].ns, MDG_MAM_NS);
        CHECK_STR(prefs->children[0].local, "always");
        CHECK_STR(prefs->children[1].ns, MDG_MAM_NS);
        CHECK_STR(prefs->children[1].local, "never");
    }
    check_jid_list(prefs, "always", always, always_n);
    check_jid_list(prefs, "never", never, never_n);
}

static void test_prefs_get_default(void)
{
    fixture f;
    mdg_out out;

    if (fixture_init(&f) != 0) {
        return;
    }
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='get' id='p1' from='alice@example.test/r1' "
                     "to='alice@example.test'>"
                     "<prefs xmlns='urn:xmpp:mam:2'/></iq>",
                     &out) == 0);
    check_prefs_result(&out, &f.alice_r1, "p1", "always", NULL, 0, NULL, 0);
    mdg_out_free(&out);
    fixture_destroy(&f);
}

static void test_prefs_set_roundtrip_and_get(void)
{
    fixture f;
    mdg_out out;
    static const char *const always1[] = {
        "romeo@example.test/R2", "z@example.test"};
    static const char *const never1[] = {"montague@example.test"};

    if (fixture_init(&f) != 0) {
        return;
    }
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='set' id='s1'>"
                     "<prefs xmlns='urn:xmpp:mam:2' default='roster'>"
                     "<always><jid>z@EXAMPLE.test</jid>"
                     "<jid>romeo@example.test/R2</jid></always>"
                     "<never><jid>montague@example.test</jid></never>"
                     "</prefs></iq>",
                     &out) == 0);
    check_prefs_result(&out, &f.alice_r1, "s1", "roster", always1, 2,
                       never1, 1);
    mdg_out_free(&out);

    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='get' id='g1'>"
                     "<prefs xmlns='urn:xmpp:mam:2'/></iq>",
                     &out) == 0);
    check_prefs_result(&out, &f.alice_r1, "g1", "roster", always1, 2,
                       never1, 1);
    mdg_out_free(&out);

    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='set' id='s2'>"
                     "<prefs xmlns='urn:xmpp:mam:2' default='never'/>"
                     "</iq>",
                     &out) == 0);
    check_prefs_result(&out, &f.alice_r1, "s2", "never", NULL, 0, NULL, 0);
    mdg_out_free(&out);

    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='get' id='g2'>"
                     "<prefs xmlns='urn:xmpp:mam:2'/></iq>",
                     &out) == 0);
    check_prefs_result(&out, &f.alice_r1, "g2", "never", NULL, 0, NULL, 0);
    mdg_out_free(&out);

    fixture_destroy(&f);
}

static void test_prefs_set_canonical_collapse(void)
{
    fixture f;
    mdg_out out;
    static const char *const exp[] = {"a@example.test"};

    if (fixture_init(&f) != 0) {
        return;
    }
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='set' id='c1'>"
                     "<prefs xmlns='urn:xmpp:mam:2' default='always'>\n"
                     "  <always>\n"
                     "    <jid>a@example.test</jid>\n"
                     "    <jid>A@EXAMPLE.TEST</jid>\n"
                     "  </always>\n"
                     "</prefs></iq>",
                     &out) == 0);
    check_prefs_result(&out, &f.alice_r1, "c1", "always", exp, 1, NULL, 0);
    mdg_out_free(&out);
    fixture_destroy(&f);
}

static void test_prefs_set_rejections(void)
{
    fixture f;
    mdg_out out;
    static const char *const base_always[] = {"romeo@example.test/R2"};
    static const char *const base_never[] = {"montague@example.test"};
    static const char *const bad[] = {
        "<prefs xmlns='urn:xmpp:mam:2'/>",
        "<prefs xmlns='urn:xmpp:mam:2' default='sometimes'/>",
        "<prefs xmlns='urn:xmpp:mam:2' default='always' x='1'/>",
        "<prefs xmlns='urn:xmpp:mam:2' default='always'>"
        "<always/><always/></prefs>",
        "<prefs xmlns='urn:xmpp:mam:2' default='always'>"
        "<never/><never/></prefs>",
        "<prefs xmlns='urn:xmpp:mam:2' default='always'><foo/></prefs>",
        "<prefs xmlns='urn:xmpp:mam:2' default='always'>"
        "<always xmlns='urn:other'/></prefs>",
        "<prefs xmlns='urn:xmpp:mam:2' default='always'>"
        "<always><jid x='1'>a@example.test</jid></always></prefs>",
        "<prefs xmlns='urn:xmpp:mam:2' default='always'>"
        "<always><jid/></always></prefs>",
        "<prefs xmlns='urn:xmpp:mam:2' default='always'>"
        "<always><jid>not a jid</jid></always></prefs>",
        "<prefs xmlns='urn:xmpp:mam:2' default='always'>"
        "<always><jid>example.test</jid></always></prefs>",
        "<prefs xmlns='urn:xmpp:mam:2' default='always'>"
        "<always><jid>Romeo@EXAMPLE.test</jid></always>"
        "<never><jid>romeo@example.test</jid></never></prefs>",
        "<prefs xmlns='urn:xmpp:mam:2' default='always'>"
        "<always><jid>a@example.test<b/></jid></always></prefs>",
        "<prefs xmlns='urn:xmpp:mam:2' default='always'>junk</prefs>",
    };
    size_t i;

    if (fixture_init(&f) != 0) {
        return;
    }
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='set' id='base'>"
                     "<prefs xmlns='urn:xmpp:mam:2' default='roster'>"
                     "<always><jid>romeo@example.test/R2</jid></always>"
                     "<never><jid>montague@example.test</jid></never>"
                     "</prefs></iq>",
                     &out) == 0);
    check_prefs_result(&out, &f.alice_r1, "base", "roster", base_always, 1,
                       base_never, 1);
    mdg_out_free(&out);

    for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        char xml[2048];

        snprintf(xml, sizeof xml, "<iq type='set' id='r'>%s</iq>", bad[i]);
        CHECK(handle_xml(&f.mam, &f.alice_r1, xml, &out) == 0);
        expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "r", 1);
        mdg_out_free(&out);
        CHECK(handle_xml(&f.mam, &f.alice_r1,
                         "<iq type='get' id='rg'>"
                         "<prefs xmlns='urn:xmpp:mam:2'/></iq>",
                         &out) == 0);
        check_prefs_result(&out, &f.alice_r1, "rg", "roster", base_always, 1,
                           base_never, 1);
        mdg_out_free(&out);
    }

    /* 65 distinct JIDs in always -> bad-request, previous prefs intact. */
    {
        char prefs[4096];
        char xml[4200];
        size_t off;
        int k;

        off = (size_t)snprintf(prefs, sizeof prefs,
                               "<prefs xmlns='urn:xmpp:mam:2' "
                               "default='always'><always>");
        for (k = 1; k <= 65; k++) {
            off += (size_t)snprintf(prefs + off, sizeof prefs - off,
                                    "<jid>j%02d@example.test</jid>", k);
        }
        snprintf(prefs + off, sizeof prefs - off, "</always></prefs>");
        snprintf(xml, sizeof xml, "<iq type='set' id='r65'>%s</iq>", prefs);
        CHECK(handle_xml(&f.mam, &f.alice_r1, xml, &out) == 0);
        expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "r65", 1);
        mdg_out_free(&out);
        CHECK(handle_xml(&f.mam, &f.alice_r1,
                         "<iq type='get' id='rg2'>"
                         "<prefs xmlns='urn:xmpp:mam:2'/></iq>",
                         &out) == 0);
        check_prefs_result(&out, &f.alice_r1, "rg2", "roster", base_always, 1,
                           base_never, 1);
        mdg_out_free(&out);
    }

    /* 64 distinct JIDs accepted; response has sorted list. */
    {
        char prefs[4096];
        char xml[4200];
        size_t off;
        int k;

        off = (size_t)snprintf(prefs, sizeof prefs,
                               "<prefs xmlns='urn:xmpp:mam:2' "
                               "default='always'><always>");
        for (k = 1; k <= 64; k++) {
            off += (size_t)snprintf(prefs + off, sizeof prefs - off,
                                    "<jid>j%02d@example.test</jid>", k);
        }
        snprintf(prefs + off, sizeof prefs - off, "</always></prefs>");
        snprintf(xml, sizeof xml, "<iq type='set' id='k64'>%s</iq>", prefs);
        CHECK(handle_xml(&f.mam, &f.alice_r1, xml, &out) == 0);
        CHECK(out.count == 1);
        if (out.count == 1) {
            const sg_node *root = out.items[0].stanza;
            const sg_node *prefsn =
                root ? sg_child(root, MDG_MAM_NS, "prefs") : NULL;
            const sg_node *alw =
                prefsn ? sg_child(prefsn, MDG_MAM_NS, "always") : NULL;

            CHECK(alw != NULL && alw->child_count == 64);
            if (alw && alw->child_count == 64) {
                CHECK_STR(alw->children[0].text, "j01@example.test");
                CHECK_STR(alw->children[63].text, "j64@example.test");
            }
        }
        mdg_out_free(&out);
    }

    fixture_destroy(&f);
}

static void test_prefs_get_rejections(void)
{
    fixture f;
    mdg_out out;
    sp_node *sp = NULL;

    if (fixture_init(&f) != 0) {
        return;
    }
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='get' id='gr1'>"
                     "<prefs xmlns='urn:xmpp:mam:2' default='always'/></iq>",
                     &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "gr1", 1);
    mdg_out_free(&out);
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='get' id='gr2'>"
                     "<prefs xmlns='urn:xmpp:mam:2'><always/></prefs></iq>",
                     &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "gr2", 1);
    mdg_out_free(&out);
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='get' id='gr3'>"
                     "<prefs xmlns='urn:xmpp:mam:2'>"
                     "<jid>a@example.test</jid></prefs></iq>",
                     &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "gr3", 1);
    mdg_out_free(&out);
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='get' id='gr4'>"
                     "<prefs xmlns='urn:xmpp:mam:2'>text</prefs></iq>",
                     &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "gr4", 1);
    mdg_out_free(&out);

    CHECK(parse_sp("<iq type='get' id='p'>"
                   "<prefs xmlns='urn:xmpp:mam:2'/></iq>",
                   &sp) == 0);
    CHECK(sp != NULL && mdg_mam_is_request(sp) == 1);
    mdg_sp_free(sp);
    sp = NULL;
    CHECK(parse_sp("<iq type='get' id='p'>"
                   "<prefs xmlns='urn:other'/></iq>",
                   &sp) == 0);
    CHECK(sp != NULL && mdg_mam_is_request(sp) == 0);
    mdg_sp_free(sp);
    sp = NULL;
    CHECK(parse_sp("<iq type='get' id='p'>"
                   "<foo xmlns='urn:xmpp:mam:2'/></iq>",
                   &sp) == 0);
    CHECK(sp != NULL && mdg_mam_is_request(sp) == 0);
    mdg_sp_free(sp);
    sp = NULL;

    fixture_destroy(&f);
}

static void test_prefs_budget(void)
{
    fixture f;
    mdg_out out;
    static const char *const base_always[] = {"bob@example.test"};
    static char prefs[49152];
    static char xml[50176];
    size_t off;
    int k;

    if (fixture_init(&f) != 0) {
        return;
    }
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='set' id='bb'>"
                     "<prefs xmlns='urn:xmpp:mam:2' default='always'>"
                     "<always><jid>bob@example.test</jid></always>"
                     "</prefs></iq>",
                     &out) == 0);
    check_prefs_result(&out, &f.alice_r1, "bb", "always", base_always, 1,
                       NULL, 0);
    mdg_out_free(&out);

    off = (size_t)snprintf(prefs, sizeof prefs,
                           "<prefs xmlns='urn:xmpp:mam:2' "
                           "default='always'><always>");
    for (k = 0; k < 40; k++) {
        char a[901];
        int j;

        a[0] = 'u';
        a[1] = (char)('0' + (k / 10));
        a[2] = (char)('0' + (k % 10));
        for (j = 3; j < 900; j++) {
            a[j] = 'a';
        }
        a[900] = '\0';
        off += (size_t)snprintf(prefs + off, sizeof prefs - off,
                                "<jid>%s@example.test</jid>", a);
    }
    snprintf(prefs + off, sizeof prefs - off, "</always></prefs>");
    snprintf(xml, sizeof xml, "<iq type='set' id='bg'>%s</iq>", prefs);
    CHECK(handle_xml(&f.mam, &f.alice_r1, xml, &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "cancel", "resource-constraint", "bg",
                    1);
    mdg_out_free(&out);
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='get' id='bg2'>"
                     "<prefs xmlns='urn:xmpp:mam:2'/></iq>",
                     &out) == 0);
    check_prefs_result(&out, &f.alice_r1, "bg2", "always", base_always, 1,
                       NULL, 0);
    mdg_out_free(&out);

    fixture_destroy(&f);
}

static void test_prefs_mixed_children(void)
{
    fixture f;
    mdg_out out;

    if (fixture_init(&f) != 0) {
        return;
    }
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='get' id='mx1'>"
                     "<prefs xmlns='urn:xmpp:mam:2'/>"
                     "<query xmlns='urn:xmpp:mam:2'/></iq>",
                     &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "mx1", 2);
    mdg_out_free(&out);
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='get' id='mx2'>"
                     "<query xmlns='urn:xmpp:mam:2'/>"
                     "<prefs xmlns='urn:xmpp:mam:2'/></iq>",
                     &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "mx2", 2);
    mdg_out_free(&out);
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='get' id='mx3'>"
                     "<prefs xmlns='urn:xmpp:mam:2'/>"
                     "<query xmlns='jabber:iq:roster'/></iq>",
                     &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "mx3", 2);
    mdg_out_free(&out);
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='result' id='mx4'>"
                     "<prefs xmlns='urn:xmpp:mam:2'/></iq>",
                     &out) == 0);
    expect_iq_error(&out, &f.alice_r1, "modify", "bad-request", "mx4", 1);
    mdg_out_free(&out);
    fixture_destroy(&f);
}

static void test_arena_ownership_and_failure(void)
{
    fixture f;
    mdg_out out;
    int n;

    if (fixture_init(&f) != 0) {
        return;
    }
    CHECK(run_query(&f, &f.alice_r1, "ma1", "", &out) == 0);
    CHECK(out.count >= 1);
    CHECK(out.mode == MDG_OUT_ARENA && out.arena != NULL);
    mdg_out_free(&out);
    CHECK(out.mode == MDG_OUT_HEAP && out.arena == NULL);

    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='get' id='ma2'>"
                     "<prefs xmlns='urn:xmpp:mam:2'/></iq>",
                     &out) == 0);
    CHECK(out.count == 1 && out.mode == MDG_OUT_ARENA && out.arena != NULL);
    mdg_out_free(&out);

    /* Validation errors are arena-backed too. */
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='get' id='ma3'>"
                     "<query xmlns='urn:xmpp:mam:2' node='x'/></iq>",
                     &out) == 0);
    CHECK(out.count == 1 && out.mode == MDG_OUT_ARENA && out.arena != NULL);
    mdg_out_free(&out);

    /* Forced arena failures fail cleanly with no stale arena. */
    for (n = 0; n < 32; n++) {
        int rc;

        mdg_sg_test_fail_arena_alloc_after(n);
        memset(&out, 0, sizeof out);
        rc = handle_xml(&f.mam, &f.alice_r1,
                        "<iq type='get' id='ma4'>"
                        "<prefs xmlns='urn:xmpp:mam:2'/></iq>",
                        &out);
        mdg_sg_test_fail_arena_alloc_after(-1);
        if (rc == 0) {
            CHECK(out.count == 1);
            CHECK(out.mode == MDG_OUT_ARENA && out.arena != NULL);
        } else {
            CHECK(rc == -1);
            CHECK(out.count == 0 && out.mode == MDG_OUT_HEAP &&
                  out.arena == NULL);
        }
        mdg_out_free(&out);
    }
    CHECK(handle_xml(&f.mam, &f.alice_r1,
                     "<iq type='get' id='ma5'>"
                     "<prefs xmlns='urn:xmpp:mam:2'/></iq>",
                     &out) == 0);
    CHECK(out.count == 1 && out.mode == MDG_OUT_ARENA);
    mdg_out_free(&out);

    fixture_destroy(&f);
}

/* ---- MAM preferences async (Task 4.3 Task 3) --------------------------- */

static int serialize_sg_alloc(const sg_node *node, char **out, size_t *out_len)
{
    size_t cap = 1024;

    if (!node || !out)
        return -1;
    *out = NULL;
    if (out_len)
        *out_len = 0;
    for (;;) {
        char *buf = (char *)malloc(cap);
        sg_buffer b;
        sg_status st;

        if (!buf)
            return -1;
        b.data = buf;
        b.len = 0;
        b.cap = cap;
        st = sg_other_top(&b, node);
        if (st == SG_OK && b.len < cap) {
            buf[b.len] = '\0';
            *out = buf;
            if (out_len)
                *out_len = b.len;
            return 0;
        }
        free(buf);
        if (st != SG_ENOSPC || cap > ((size_t)1 << 20))
            return -1;
        cap *= 2;
    }
}

static int prefs_set_env(const char *name, const char *value)
{
#ifdef _WIN32
    return _putenv_s(name, value ? value : "") == 0 ? 0 : -1;
#else
    if (!value)
        return unsetenv(name) == 0 ? 0 : -1;
    return setenv(name, value, 1) == 0 ? 0 : -1;
#endif
}

static int prefs_file_exists(const char *path)
{
    FILE *f;

    if (!path || !path[0])
        return 0;
    f = fopen(path, "rb");
    if (!f)
        return 0;
    fclose(f);
    return 1;
}

typedef struct {
    char dir[MDG_TEST_PATH_MAX];
    char db_path[MDG_TEST_PATH_MAX];
    xmp_persistence *store;
    mdg_mam mam;
    mdg_session alice_r1;
    xp_io *loop;
    mdg_async *async;
    mdg_async_callbacks cb;
    int conn_current;
    size_t deliver_count;
    char *last_xml;
    size_t last_xml_len;
} async_fixture;

static int async_cb_conn_current(void *ctx, mdg_conn_id conn,
                                 uint64_t session_serial, const char *full)
{
    async_fixture *f = (async_fixture *)ctx;

    (void)conn;
    (void)session_serial;
    (void)full;
    return f->conn_current;
}

static int async_cb_replay(void *ctx, mdg_conn_id conn, const sp_node *root)
{
    (void)ctx;
    (void)conn;
    (void)root;
    return 0;
}

static void async_cb_deliver_out(void *ctx, const mdg_out *out)
{
    async_fixture *f = (async_fixture *)ctx;

    f->deliver_count++;
    free(f->last_xml);
    f->last_xml = NULL;
    f->last_xml_len = 0;
    if (out && out->count > 0 && out->items && out->items[0].stanza)
        (void)serialize_sg_alloc(out->items[0].stanza, &f->last_xml,
                                 &f->last_xml_len);
}

static int async_fixture_init(async_fixture *f)
{
    xmp_error err;

    memset(f, 0, sizeof *f);
    f->conn_current = 1;
    if (mdg_test_make_temp_dir(f->dir, sizeof f->dir) != 0) {
        CHECK(0);
        return -1;
    }
    if (mdg_test_path_join(f->db_path, sizeof f->db_path, f->dir,
                           "madrigal.sqlite") != 0) {
        CHECK(0);
        return -1;
    }
    if (mdg_test_template_persistence_copy("madrigal-async-mam", f->db_path) !=
        0) {
        CHECK(0);
        return -1;
    }
    xmp_error_clear(&err);
    if (xmp_sqlite_open(f->db_path, &f->store, &err) != XMP_OK || !f->store) {
        CHECK(0);
        return -1;
    }
    make_session(&f->alice_r1, "alice", "example.test", "r1",
                 (void *)(uintptr_t)0x51);
    mdg_mam_init(&f->mam, f->store);
    f->loop = xp_io_create();
    if (!f->loop) {
        CHECK(0);
        return -1;
    }
    f->cb.ctx = f;
    f->cb.conn_current = async_cb_conn_current;
    f->cb.replay_stanza = async_cb_replay;
    f->cb.deliver_out = async_cb_deliver_out;
    f->async = mdg_async_create(f->loop, f->store, &f->cb);
    CHECK(f->async != NULL);
    return f->async ? 0 : -1;
}

static void async_fixture_destroy(async_fixture *f)
{
    if (!f)
        return;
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
    free(f->last_xml);
    f->last_xml = NULL;
    f->last_xml_len = 0;
    if (f->dir[0])
        mdg_test_remove_dir(f->dir);
    memset(f->dir, 0, sizeof f->dir);
}

static int async_fixture_wait_clear(async_fixture *f, int timeout_ms)
{
    uint64_t deadline = xp_wall_ms() + (uint64_t)timeout_ms;

    for (;;) {
        mdg_async_poll(f->async);
        if (mdg_async_pending_count(f->async) == 0)
            return 1;
        if (xp_wall_ms() >= deadline)
            return 0;
        mdg_thread_sleep_ms(5);
    }
}

static int read_prefs_store(xmp_persistence *store, const char *owner,
                            xmp_mam_prefs *out, bool *found)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_status st;

    memset(out, 0, sizeof *out);
    if (found)
        *found = false;
    xmp_error_clear(&err);
    st = xmp_read_begin(store, &tx, &err);
    if (st != XMP_OK || !tx)
        return -1;
    st = xmp_mam_prefs_get(tx, owner, out, found, &err);
    xmp_rollback(tx);
    if (st != XMP_OK) {
        xmp_mam_prefs_free(out);
        return -1;
    }
    return 0;
}

static void expect_parsed_iq_error(const char *xml, const char *err_type,
                                   const char *condition, const char *id,
                                   const char *from, const char *to,
                                   size_t payload_children)
{
    sp_node *root = NULL;
    const sp_node *err;
    const sp_node *cond;
    const char *type;
    const char *gid;
    const char *gfrom;
    const char *gto;

    if (!xml) {
        CHECK(0);
        return;
    }
    if (parse_sp(xml, &root) != 0 || !root) {
        CHECK(0);
        return;
    }
    type = mdg_sp_attr(root, "type");
    gid = mdg_sp_attr(root, "id");
    gfrom = mdg_sp_attr(root, "from");
    gto = mdg_sp_attr(root, "to");
    CHECK_STR(type, "error");
    CHECK_STR(gid, id);
    CHECK_STR(gfrom, from);
    CHECK_STR(gto, to);
    CHECK(root->child_count == payload_children + 1);
    err = mdg_sp_child(root, "jabber:client", "error");
    CHECK(err != NULL);
    if (err) {
        CHECK_STR(mdg_sp_attr(err, "type"), err_type);
        cond = mdg_sp_child(err, STANZAS_NS, condition);
        CHECK(cond != NULL);
    }
    if (payload_children > 0)
        CHECK(mdg_sp_child(root, MDG_MAM_NS, "prefs") != NULL);
    mdg_sp_free(root);
}

static void make_prefs_view(xmp_mam_prefs *p, xmp_mam_default def,
                            char **always, size_t always_n, char **never,
                            size_t never_n)
{
    memset(p, 0, sizeof *p);
    p->default_pref = def;
    p->always.items = always;
    p->always.count = always_n;
    p->never.items = never;
    p->never.count = never_n;
}

static void test_async_prefs_codec_roundtrip(void)
{
    char *always[] = { (char *)"z@example.test", (char *)"a@example.test",
                       (char *)"romeo@example.test/R2",
                       (char *)"a@example.test" };
    char *never[] = { (char *)"b@example.test", (char *)"b@example.test" };
    const char *owner = "alice@example.test";
    xmp_mam_prefs p;
    char owner_out[MDG_JID_MAX];
    mdg_mam_prefs_spec req;
    mdg_mam_prefs_spec resp;
    unsigned char *buf;
    size_t need;
    size_t out_len = 0;
    uint32_t outcome = 99;

    make_prefs_view(&p, XMP_MAM_DEFAULT_ROSTER, always, 4, never, 2);
    need = mdg_mam_async_prefs_request_size(owner, &p);
    CHECK(need > 16 && need <= MDG_ASYNC_MAM_PREFS_REQUEST_CAP);
    buf = (unsigned char *)malloc(need ? need : 1);
    CHECK(buf != NULL);
    if (!buf)
        return;
    CHECK(mdg_mam_async_prefs_request_pack(buf, need, owner, &p, &out_len) ==
          0);
    CHECK(out_len == need);
    CHECK(mdg_mam_async_prefs_request_pack(buf, need - 1, owner, &p,
                                           &out_len) != 0);
    memset(&req, 0, sizeof req);
    CHECK(mdg_mam_async_prefs_request_unpack(buf, need, owner_out,
                                             sizeof owner_out, &req) == 0);
    CHECK_STR(owner_out, "alice@example.test");
    CHECK(req.default_pref == XMP_MAM_DEFAULT_ROSTER);
    CHECK(req.always_count == 3);
    if (req.always_count == 3) {
        CHECK_STR(req.always[0], "a@example.test");
        CHECK_STR(req.always[1], "romeo@example.test/R2");
        CHECK_STR(req.always[2], "z@example.test");
    }
    CHECK(req.never_count == 1);
    if (req.never_count == 1)
        CHECK_STR(req.never[0], "b@example.test");
    mdg_mam_prefs_spec_free(&req);

    need = mdg_mam_async_prefs_response_size(0, &p);
    CHECK(need > 16 && need <= MDG_ASYNC_MAM_PREFS_RESPONSE_CAP);
    CHECK(mdg_mam_async_prefs_response_pack(buf, need, 0, &p, &out_len) == 0);
    CHECK(out_len == need);
    memset(&resp, 0, sizeof resp);
    CHECK(mdg_mam_async_prefs_response_unpack(buf, need, &outcome, &resp) ==
          0);
    CHECK(outcome == 0);
    CHECK(resp.default_pref == XMP_MAM_DEFAULT_ROSTER);
    CHECK(resp.always_count == 3);
    CHECK(resp.never_count == 1);
    mdg_mam_prefs_spec_free(&resp);

    /* Empty lists and never default round-trip. */
    make_prefs_view(&p, XMP_MAM_DEFAULT_NEVER, NULL, 0, NULL, 0);
    need = mdg_mam_async_prefs_response_size(1, &p);
    CHECK(need == 16);
    CHECK(mdg_mam_async_prefs_response_pack(buf, need, 1, &p, &out_len) == 0);
    outcome = 99;
    memset(&resp, 0, sizeof resp);
    CHECK(mdg_mam_async_prefs_response_unpack(buf, need, &outcome, &resp) ==
          0);
    CHECK(outcome == 1);
    CHECK(resp.default_pref == XMP_MAM_DEFAULT_NEVER);
    CHECK(resp.always_count == 0 && resp.never_count == 0);
    mdg_mam_prefs_spec_free(&resp);
    free(buf);
}

static void put_u32_le(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v & 0xffu);
    p[1] = (unsigned char)((v >> 8) & 0xffu);
    p[2] = (unsigned char)((v >> 16) & 0xffu);
    p[3] = (unsigned char)((v >> 24) & 0xffu);
}

static size_t build_wire_owner_lists(unsigned char *buf, size_t cap,
                                     const char *owner,
                                     const char *const *always, size_t an,
                                     const char *const *never, size_t nn)
{
    mdg_aw_writer w;

    mdg_aw_writer_init(&w, buf, cap);
    CHECK(mdg_aw_put_u32(&w, 1) == 0);
    CHECK(mdg_aw_put_u32(&w, (uint32_t)XMP_MAM_DEFAULT_ALWAYS) == 0);
    CHECK(mdg_aw_put_u32(&w, (uint32_t)an) == 0);
    CHECK(mdg_aw_put_u32(&w, (uint32_t)nn) == 0);
    CHECK(mdg_aw_put_str(&w, owner) == 0);
    for (size_t i = 0; i < an; i++)
        CHECK(mdg_aw_put_str(&w, always[i]) == 0);
    for (size_t i = 0; i < nn; i++)
        CHECK(mdg_aw_put_str(&w, never[i]) == 0);
    return mdg_aw_writer_len(&w);
}

static void test_async_prefs_codec_corrupt(void)
{
    char *always[] = { (char *)"a@example.test" };
    char *never[] = { (char *)"b@example.test" };
    const char *owner = "alice@example.test";
    xmp_mam_prefs p;
    unsigned char *req;
    unsigned char *resp;
    unsigned char scratch[1024];
    size_t req_len;
    size_t resp_len;
    size_t need;
    size_t out_len = 0;
    char owner_out[MDG_JID_MAX];
    mdg_mam_prefs_spec spec;
    uint32_t outcome = 0;

    make_prefs_view(&p, XMP_MAM_DEFAULT_ALWAYS, always, 1, never, 1);
    need = mdg_mam_async_prefs_request_size(owner, &p);
    req = (unsigned char *)malloc(need ? need : 1);
    resp = (unsigned char *)malloc(MDG_ASYNC_MAM_PREFS_RESPONSE_CAP);
    CHECK(req != NULL && resp != NULL);
    if (!req || !resp) {
        free(req);
        free(resp);
        return;
    }
    CHECK(mdg_mam_async_prefs_request_pack(req, need, owner, &p, &out_len) ==
          0);
    req_len = out_len;
    CHECK(mdg_mam_async_prefs_response_pack(resp, need,
                                            MDG_MAM_PREFS_OUTCOME_OK, &p,
                                            &out_len) == 0);
    resp_len = out_len;

    CHECK(mdg_mam_async_prefs_request_unpack(NULL, 0, owner_out,
                                             sizeof owner_out, &spec) != 0);
    CHECK(mdg_mam_async_prefs_response_unpack(NULL, 0, &outcome, &spec) != 0);
    for (size_t cut = 0; cut < req_len; cut++) {
        memset(&spec, 0, sizeof spec);
        CHECK(mdg_mam_async_prefs_request_unpack(req, cut, owner_out,
                                                 sizeof owner_out,
                                                 &spec) != 0);
        mdg_mam_prefs_spec_free(&spec);
    }
    for (size_t cut = 0; cut < resp_len; cut++) {
        memset(&spec, 0, sizeof spec);
        CHECK(mdg_mam_async_prefs_response_unpack(resp, cut, &outcome,
                                                  &spec) != 0);
        mdg_mam_prefs_spec_free(&spec);
    }

    memcpy(scratch, req, req_len);
    put_u32_le(scratch + 0, 2);
    CHECK(mdg_mam_async_prefs_request_unpack(scratch, req_len, owner_out,
                                             sizeof owner_out, &spec) != 0);
    memcpy(scratch, req, req_len);
    put_u32_le(scratch + 4, 99);
    CHECK(mdg_mam_async_prefs_request_unpack(scratch, req_len, owner_out,
                                             sizeof owner_out, &spec) != 0);
    memcpy(scratch, req, req_len);
    put_u32_le(scratch + 8, 65);
    CHECK(mdg_mam_async_prefs_request_unpack(scratch, req_len, owner_out,
                                             sizeof owner_out, &spec) != 0);
    memcpy(scratch, req, req_len);
    put_u32_le(scratch + 12, 65);
    CHECK(mdg_mam_async_prefs_request_unpack(scratch, req_len, owner_out,
                                             sizeof owner_out, &spec) != 0);
    /* Trailing byte rejected. */
    memcpy(scratch, req, req_len);
    scratch[req_len] = 0;
    CHECK(mdg_mam_async_prefs_request_unpack(scratch, req_len + 1, owner_out,
                                             sizeof owner_out, &spec) != 0);
    /* Truncated owner output buffer rejected. */
    CHECK(mdg_mam_async_prefs_request_unpack(req, req_len, owner_out, 5,
                                             &spec) != 0);

    memcpy(scratch, resp, resp_len);
    put_u32_le(scratch + 0, 99);
    CHECK(mdg_mam_async_prefs_response_unpack(scratch, resp_len, &outcome,
                                              &spec) != 0);
    memcpy(scratch, resp, resp_len);
    put_u32_le(scratch + 4, 99);
    CHECK(mdg_mam_async_prefs_response_unpack(scratch, resp_len, &outcome,
                                              &spec) != 0);
    memcpy(scratch, resp, resp_len);
    put_u32_le(scratch + 8, 65);
    CHECK(mdg_mam_async_prefs_response_unpack(scratch, resp_len, &outcome,
                                              &spec) != 0);
    memcpy(scratch, resp, resp_len);
    put_u32_le(scratch + 12, 65);
    CHECK(mdg_mam_async_prefs_response_unpack(scratch, resp_len, &outcome,
                                              &spec) != 0);
    memcpy(scratch, resp, resp_len);
    scratch[resp_len] = 0;
    CHECK(mdg_mam_async_prefs_response_unpack(scratch, resp_len + 1, &outcome,
                                              &spec) != 0);

    /* Unsorted, duplicate and malformed JID strings rejected. */
    {
        const char *dup[] = { "a@example.test", "a@example.test" };
        const char *unsorted[] = { "b@example.test", "a@example.test" };
        const char *bad[] = { "not a jid" };
        size_t n;

        n = build_wire_owner_lists(scratch, sizeof scratch, owner, dup, 2,
                                   NULL, 0);
        CHECK(mdg_mam_async_prefs_request_unpack(scratch, n, owner_out,
                                                 sizeof owner_out, &spec) !=
              0);
        n = build_wire_owner_lists(scratch, sizeof scratch, owner, unsorted,
                                   2, NULL, 0);
        CHECK(mdg_mam_async_prefs_request_unpack(scratch, n, owner_out,
                                                 sizeof owner_out, &spec) !=
              0);
        n = build_wire_owner_lists(scratch, sizeof scratch, owner, bad, 1,
                                   NULL, 0);
        CHECK(mdg_mam_async_prefs_request_unpack(scratch, n, owner_out,
                                                 sizeof owner_out, &spec) !=
              0);
    }

    /* Oversize counts / JID length rejected by pack and size. */
    {
        char *many[65];
        char longjid[MDG_JID_MAX + 1];
        char *longlist[1];

        for (size_t i = 0; i < 65; i++)
            many[i] = always[0];
        make_prefs_view(&p, XMP_MAM_DEFAULT_ALWAYS, many, 65, NULL, 0);
        CHECK(mdg_mam_async_prefs_request_size(owner, &p) == 0);
        CHECK(mdg_mam_async_prefs_request_pack(req, 256, owner, &p,
                                               &out_len) != 0);
        CHECK(mdg_mam_async_prefs_response_size(0, &p) == 0);
        CHECK(mdg_mam_async_prefs_response_pack(resp, 256, 0, &p,
                                                &out_len) != 0);
        memset(longjid, 'a', MDG_JID_MAX);
        longjid[MDG_JID_MAX] = '\0';
        longlist[0] = longjid;
        make_prefs_view(&p, XMP_MAM_DEFAULT_ALWAYS, longlist, 1, NULL, 0);
        CHECK(mdg_mam_async_prefs_request_size(owner, &p) == 0);
        CHECK(mdg_mam_async_prefs_request_pack(req, 8192, owner, &p,
                                               &out_len) != 0);
    }
    free(req);
    free(resp);
}

static void test_async_prefs_exec_rollback(void)
{
    async_fixture f;
    sp_node *root = NULL;
    mdg_out sync_out;
    int submitted = -1;
    char gate[MDG_TEST_PATH_MAX + 32];
    char path[MDG_TEST_PATH_MAX + 64];
    xmp_mam_prefs dbprefs;
    bool found = true;

    if (async_fixture_init(&f) != 0) {
        async_fixture_destroy(&f);
        return;
    }
    snprintf(gate, sizeof gate, "%s/prefs_gate", f.dir);
    snprintf(path, sizeof path, "%s.release", gate);
    CHECK(mdg_test_write_file(path, "1") == 0);
    snprintf(path, sizeof path, "%s.fail", gate);
    CHECK(mdg_test_write_file(path, "1") == 0);
    CHECK(prefs_set_env("MDG_TEST_ASYNC_GATE", gate) == 0);
    CHECK(prefs_set_env("MDG_TEST_ASYNC_GATE_OP", "mam_prefs_set") == 0);

    CHECK(parse_sp("<iq type='set' id='ar1'>"
                   "<prefs xmlns='urn:xmpp:mam:2' default='roster'>"
                   "<always><jid>bob@example.test</jid></always>"
                   "</prefs></iq>",
                   &root) == 0);
    memset(&sync_out, 0, sizeof sync_out);
    CHECK(mdg_mam_async_prefs_set(f.async, (mdg_conn_id)0x51,
                                  &f.alice_r1, root, &sync_out,
                                  &submitted) == 0);
    CHECK(submitted == 1);
    CHECK(sync_out.count == 0 && sync_out.arena == NULL);
    mdg_out_free(&sync_out);
    CHECK(async_fixture_wait_clear(&f, 3000) == 1);
    CHECK(prefs_set_env("MDG_TEST_ASYNC_GATE", NULL) == 0);
    CHECK(prefs_set_env("MDG_TEST_ASYNC_GATE_OP", NULL) == 0);

    CHECK(f.deliver_count == 1);
    expect_parsed_iq_error(f.last_xml, "wait", "internal-server-error",
                           "ar1", "alice@example.test",
                           "alice@example.test/r1", 1);
    CHECK(mdg_async_pending_count(f.async) == 0);
    CHECK(mdg_async_writes_pending(f.async) == 0);
    CHECK(read_prefs_store(f.store, "alice@example.test", &dbprefs,
                           &found) == 0);
    CHECK(!found);
    xmp_mam_prefs_free(&dbprefs);
    mdg_sp_free(root);
    async_fixture_destroy(&f);
}

static void test_async_prefs_budget_precheck_no_tx(void)
{
    async_fixture f;
    sp_node *root = NULL;
    mdg_out sync_out;
    int submitted = -1;
    char gate[MDG_TEST_PATH_MAX + 32];
    char path[MDG_TEST_PATH_MAX + 64];
    static char prefs[49152];
    static char xml[50176];
    size_t off;
    int k;
    xmp_mam_prefs dbprefs;
    bool found = true;

    if (async_fixture_init(&f) != 0) {
        async_fixture_destroy(&f);
        return;
    }
    snprintf(gate, sizeof gate, "%s/prefs_budget_gate", f.dir);
    snprintf(path, sizeof path, "%s.release", gate);
    CHECK(mdg_test_write_file(path, "1") == 0);
    snprintf(path, sizeof path, "%s.fail", gate);
    CHECK(mdg_test_write_file(path, "1") == 0);
    CHECK(prefs_set_env("MDG_TEST_ASYNC_GATE", gate) == 0);
    CHECK(prefs_set_env("MDG_TEST_ASYNC_GATE_OP", "mam_prefs_set") == 0);

    off = (size_t)snprintf(prefs, sizeof prefs,
                           "<prefs xmlns='urn:xmpp:mam:2' "
                           "default='always'><always>");
    for (k = 0; k < 40; k++) {
        char a[901];
        int j;

        a[0] = 'u';
        a[1] = (char)('0' + (k / 10));
        a[2] = (char)('0' + (k % 10));
        for (j = 3; j < 900; j++)
            a[j] = 'a';
        a[900] = '\0';
        off += (size_t)snprintf(prefs + off, sizeof prefs - off,
                                "<jid>%s@example.test</jid>", a);
    }
    snprintf(prefs + off, sizeof prefs - off, "</always></prefs>");
    snprintf(xml, sizeof xml, "<iq type='set' id='abg'>%s</iq>", prefs);
    CHECK(parse_sp(xml, &root) == 0);
    memset(&sync_out, 0, sizeof sync_out);
    CHECK(mdg_mam_async_prefs_set(f.async, (mdg_conn_id)0x51,
                                  &f.alice_r1, root, &sync_out,
                                  &submitted) == 0);
    CHECK(submitted == 0);
    CHECK(sync_out.count == 1);
    if (sync_out.count == 1) {
        expect_iq_error(&sync_out, &f.alice_r1, "cancel",
                        "resource-constraint", "abg", 1);
    }
    mdg_out_free(&sync_out);
    CHECK(mdg_async_pending_count(f.async) == 0);
    CHECK(mdg_async_writes_pending(f.async) == 0);
    snprintf(path, sizeof path, "%s.reached", gate);
    CHECK(!prefs_file_exists(path));
    CHECK(prefs_set_env("MDG_TEST_ASYNC_GATE", NULL) == 0);
    CHECK(prefs_set_env("MDG_TEST_ASYNC_GATE_OP", NULL) == 0);
    CHECK(read_prefs_store(f.store, "alice@example.test", &dbprefs,
                           &found) == 0);
    CHECK(!found);
    xmp_mam_prefs_free(&dbprefs);
    mdg_sp_free(root);
    async_fixture_destroy(&f);
}

static void test_async_prefs_continuation_matches_sync(void)
{
    fixture sync_f;
    async_fixture af;
    sp_node *async_root = NULL;
    mdg_out out;
    char *sync_xml = NULL;
    size_t sync_len = 0;
    int submitted = -1;
    xmp_mam_prefs dbprefs;
    bool found = false;
    const char *req_xml =
        "<iq type='set' id='eq1'>"
        "<prefs xmlns='urn:xmpp:mam:2' default='roster'>"
        "<always><jid>z@example.test</jid>"
        "<jid>romeo@example.test/R2</jid>"
        "<jid>a@example.test</jid>"
        "<jid>a@example.test</jid></always>"
        "<never><jid>montague@example.test</jid></never>"
        "</prefs></iq>";

    if (fixture_init(&sync_f) != 0)
        return;
    CHECK(handle_xml(&sync_f.mam, &sync_f.alice_r1, req_xml, &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1)
        CHECK(serialize_sg_alloc(out.items[0].stanza, &sync_xml, &sync_len) ==
              0);
    mdg_out_free(&out);
    fixture_destroy(&sync_f);
    CHECK(sync_xml != NULL);

    if (async_fixture_init(&af) != 0) {
        free(sync_xml);
        async_fixture_destroy(&af);
        return;
    }
    CHECK(parse_sp(req_xml, &async_root) == 0);
    memset(&out, 0, sizeof out);
    CHECK(mdg_mam_async_prefs_set(af.async, (mdg_conn_id)0x52, &af.alice_r1,
                                  async_root, &out, &submitted) == 0);
    CHECK(submitted == 1);
    CHECK(out.count == 0);
    mdg_out_free(&out);
    CHECK(async_fixture_wait_clear(&af, 5000) == 1);
    CHECK(af.deliver_count == 1);
    if (af.last_xml && sync_xml) {
        CHECK(af.last_xml_len == sync_len);
        CHECK(strcmp(af.last_xml, sync_xml) == 0);
    } else {
        CHECK(0);
    }
    CHECK(read_prefs_store(af.store, "alice@example.test", &dbprefs,
                           &found) == 0);
    CHECK(found);
    CHECK(dbprefs.default_pref == XMP_MAM_DEFAULT_ROSTER);
    CHECK(dbprefs.always.count == 3);
    CHECK(dbprefs.never.count == 1);
    xmp_mam_prefs_free(&dbprefs);
    mdg_sp_free(async_root);
    free(sync_xml);
    async_fixture_destroy(&af);
}

typedef struct {
    int free_calls;
} async_prefs_track;

static void async_prefs_track_free(void *op_ctx)
{
    async_prefs_track *t = (async_prefs_track *)op_ctx;

    if (t)
        t->free_calls++;
}

static void test_async_prefs_late_after_timeout(void)
{
    async_fixture f;
    sp_node *root = NULL;
    xmp_mam_prefs p;
    char *always[] = { (char *)"bob@example.test" };
    char *never[] = { (char *)"carol@example.test" };
    unsigned char *resp = NULL;
    size_t resp_len = 0;
    mdg_async_key key;
    async_prefs_track track;
    uint64_t token;

    if (async_fixture_init(&f) != 0) {
        async_fixture_destroy(&f);
        return;
    }
    CHECK(parse_sp("<iq type='set' id='lt1'>"
                   "<prefs xmlns='urn:xmpp:mam:2' default='roster'>"
                   "<always><jid>bob@example.test</jid></always>"
                   "</prefs></iq>",
                   &root) == 0);
    make_prefs_view(&p, XMP_MAM_DEFAULT_ROSTER, always, 1, never, 1);
    resp_len = mdg_mam_async_prefs_response_size(MDG_MAM_PREFS_OUTCOME_OK,
                                                 &p);
    resp = (unsigned char *)malloc(resp_len ? resp_len : 1);
    CHECK(resp != NULL && root != NULL);
    if (!resp || !root) {
        free(resp);
        mdg_sp_free(root);
        async_fixture_destroy(&f);
        return;
    }
    {
        size_t out_len = 0;

        CHECK(mdg_mam_async_prefs_response_pack(
                  resp, resp_len, MDG_MAM_PREFS_OUTCOME_OK, &p,
                  &out_len) == 0);
        CHECK(out_len == resp_len);
    }
    memset(&key, 0, sizeof key);
    key.kind = MDG_ASYNC_KEY_ACCOUNT;
    key.len = (uint16_t)strlen("alice@example.test");
    memcpy(key.value, "alice@example.test", key.len + 1u);
    memset(&track, 0, sizeof track);
    mdg_async_test_set_timeout_ms(f.async, 5000);
    token = mdg_async_test_add_pending(
        f.async, &mdg_async_desc_mam_prefs_set, (mdg_conn_id)0x61, 77,
        "alice@example.test", "alice@example.test/r1", root, &key, 1,
        &track, async_prefs_track_free);
    CHECK(token != 0);
    CHECK(mdg_async_writes_pending(f.async) == 1);
    mdg_async_test_expire_pending(f.async);
    mdg_async_poll(f.async);
    CHECK(f.deliver_count == 1);
    expect_parsed_iq_error(f.last_xml, "wait", "internal-server-error",
                           "lt1", "alice@example.test",
                           "alice@example.test/r1", 1);
    CHECK(track.free_calls == 0);
    CHECK(mdg_async_pending_count(f.async) == 1);
    CHECK(mdg_async_writes_pending(f.async) == 1);

    /* Late completion commits/continues but suppresses the duplicate reply. */
    mdg_async_test_complete(f.async, token, XMP_OK, NULL, resp, resp_len);
    CHECK(f.deliver_count == 1);
    CHECK(track.free_calls == 1);
    CHECK(mdg_async_pending_count(f.async) == 0);
    CHECK(mdg_async_writes_pending(f.async) == 0);
    mdg_async_test_complete(f.async, token, XMP_OK, NULL, resp, resp_len);
    CHECK(f.deliver_count == 1);
    CHECK(track.free_calls == 1);

    /* Detached write suppresses reply and frees op_ctx once. */
    memset(&track, 0, sizeof track);
    token = mdg_async_test_add_pending(
        f.async, &mdg_async_desc_mam_prefs_set, (mdg_conn_id)0x62, 78,
        "alice@example.test", "alice@example.test/r2", root, &key, 1,
        &track, async_prefs_track_free);
    CHECK(token != 0);
    mdg_async_conn_dropped(f.async, (mdg_conn_id)0x62);
    CHECK(mdg_async_pending_count(f.async) == 1);
    mdg_async_test_complete(f.async, token, XMP_OK, NULL, resp, resp_len);
    CHECK(f.deliver_count == 1);
    CHECK(track.free_calls == 1);
    CHECK(mdg_async_pending_count(f.async) == 0);

    /* Non-OK completion without response payload maps wait/internal. */
    memset(&track, 0, sizeof track);
    token = mdg_async_test_add_pending(
        f.async, &mdg_async_desc_mam_prefs_set, (mdg_conn_id)0x63, 79,
        "alice@example.test", "alice@example.test/r3", root, &key, 1,
        &track, async_prefs_track_free);
    CHECK(token != 0);
    mdg_async_test_complete(f.async, token, XMP_UNAVAILABLE, NULL, NULL, 0);
    CHECK(f.deliver_count == 2);
    expect_parsed_iq_error(f.last_xml, "wait", "internal-server-error",
                           "lt1", "alice@example.test",
                           "alice@example.test/r3", 1);
    CHECK(track.free_calls == 1);
    CHECK(mdg_async_pending_count(f.async) == 0);

    /* Outcome budget maps cancel/resource-constraint. */
    {
        xmp_mam_prefs empty;
        unsigned char *bresp;
        size_t blen;

        make_prefs_view(&empty, XMP_MAM_DEFAULT_ALWAYS, NULL, 0, NULL, 0);
        blen = mdg_mam_async_prefs_response_size(
            MDG_MAM_PREFS_OUTCOME_BUDGET, &empty);
        bresp = (unsigned char *)malloc(blen ? blen : 1);
        CHECK(bresp != NULL);
        if (bresp) {
            size_t out_len = 0;

            CHECK(mdg_mam_async_prefs_response_pack(
                      bresp, blen, MDG_MAM_PREFS_OUTCOME_BUDGET, &empty,
                      &out_len) == 0);
            memset(&track, 0, sizeof track);
            token = mdg_async_test_add_pending(
                f.async, &mdg_async_desc_mam_prefs_set, (mdg_conn_id)0x64, 80,
                "alice@example.test", "alice@example.test/r4", root, &key, 1,
                &track, async_prefs_track_free);
            CHECK(token != 0);
            mdg_async_test_complete(f.async, token, XMP_OK, NULL, bresp,
                                    blen);
            CHECK(f.deliver_count == 3);
            expect_parsed_iq_error(f.last_xml, "cancel",
                                   "resource-constraint", "lt1",
                                   "alice@example.test",
                                   "alice@example.test/r4", 1);
            CHECK(track.free_calls == 1);
            free(bresp);
        }
    }
    free(resp);
    mdg_sp_free(root);
    async_fixture_destroy(&f);
}

int main(void)
{
    if (xp_io_global_init() != 0) {
        fprintf(stderr, "mdg_mam: platform init failed\n");
        return 1;
    }
    test_is_request_and_dispatch_validation();
    test_form_filters();
    test_filters_errors();
    test_rsm_and_query_errors();
    test_default_and_clamped_max();
    test_result_messages_shape();
    test_corrupt_blob_fails_whole_response();
    test_flip_page_and_complete();
    test_byte_cap_forward_and_backward();
    test_form_discovery();
    test_metadata();
    test_prefs_get_default();
    test_prefs_set_roundtrip_and_get();
    test_prefs_set_canonical_collapse();
    test_prefs_set_rejections();
    test_prefs_get_rejections();
    test_prefs_budget();
    test_prefs_mixed_children();
    test_arena_ownership_and_failure();
    test_async_prefs_codec_roundtrip();
    test_async_prefs_codec_corrupt();
    test_async_prefs_exec_rollback();
    test_async_prefs_budget_precheck_no_tx();
    test_async_prefs_continuation_matches_sync();
    test_async_prefs_late_after_timeout();
    xp_io_global_cleanup();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_mam: all checks passed\n");
    return 0;
}
