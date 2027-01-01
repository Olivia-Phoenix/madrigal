#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "mdg_muc.h"

#include "mdg_async.h"
#include "mdg_mam.h"
#include "mdg_muc_async.h"
#include "mdg_registry.h"
#include "mdg_stanza.h"
#include "mdg_test_support.h"
#include "mdg_test_template.h"
#include "mdg_thread.h"
#include "sqlite3.h"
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
    mdg_muc muc;
    mdg_session alice_r1;
    mdg_session bob_r1;
    mdg_session carol_r1;
    int conn_alice_r1;
    int conn_bob_r1;
    int conn_carol_r1;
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
    make_session(&f->bob_r1, "bob", "example.test", "r1", &f->conn_bob_r1);
    make_session(&f->carol_r1, "carol", "example.test", "r1",
                 &f->conn_carol_r1);
    mdg_mam_init(&f->mam, f->store);
    mdg_muc_init(&f->muc, f->store, &f->mam, "example.test",
                 "conference.example.test");
    return 0;
}

static void fixture_destroy(fixture *f)
{
    mdg_muc_destroy(&f->muc);
    xmp_close(f->store);
    mdg_test_remove_dir(f->dir);
    memset(f, 0, sizeof *f);
}

static int handle_presence(fixture *f, const mdg_session *sender,
                           const char *xml, mdg_out *out);
static void drop_out(mdg_out *out);
static void expect_pres_error(const mdg_out *out, const mdg_session *sender,
                              const char *from, const char *id,
                              const char *err_type, const char *cond);
static void expect_iq_err(const mdg_out *out, const mdg_session *sender,
                          const char *id, const char *err_type,
                          const char *cond, const char *from,
                          size_t payload);

/* ---- store seeding helpers --------------------------------------------- */

typedef struct {
    const char *var;
    const char *value;
} field_pair;

static int seed_room_raw(xmp_persistence *store, const char *room,
                         const char *owner, int64_t now, int64_t timeout_ms,
                         const field_pair *fields, size_t nfields,
                         int activate)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_room r;
    bool created = false;
    xmp_room_field f[8];
    size_t i;
    int rc = -1;

    memset(&r, 0, sizeof r);
    memset(f, 0, sizeof f);
    xmp_error_clear(&err);
    if (xmp_write_begin(store, &tx, &err) != XMP_OK || !tx) {
        return -1;
    }
    xmp_error_clear(&err);
    if (xmp_room_claim(tx, room, owner, now, timeout_ms, &r, &created,
                       &err) != XMP_OK) {
        goto out;
    }
    xmp_room_free(&r);
    if (activate) {
        xmp_room out;

        if (nfields > 8) {
            goto out;
        }
        for (i = 0; i < nfields; i++) {
            f[i].var = (char *)fields[i].var;
            f[i].value = (char *)fields[i].value;
        }
        memset(&out, 0, sizeof out);
        xmp_error_clear(&err);
        if (xmp_room_set_config(tx, room, f, nfields, &out, &err) != XMP_OK) {
            xmp_room_free(&out);
            goto out;
        }
        xmp_room_free(&out);
    }
    xmp_error_clear(&err);
    if (xmp_commit(tx, &err) != XMP_OK) {
        tx = NULL;
        goto out;
    }
    tx = NULL;
    rc = 0;
out:
    if (tx) {
        xmp_rollback(tx);
    }
    return rc;
}

static int store_room_exists(xmp_persistence *store, const char *room,
                             bool *found)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_room r;
    xmp_status st;

    memset(&r, 0, sizeof r);
    *found = false;
    xmp_error_clear(&err);
    if (xmp_read_begin(store, &tx, &err) != XMP_OK || !tx) {
        return -1;
    }
    xmp_error_clear(&err);
    st = xmp_room_get(tx, room, &r, found, &err);
    xmp_rollback(tx);
    xmp_room_free(&r);
    return st == XMP_OK ? 0 : -1;
}

/* ---- tests -------------------------------------------------------------- */

static void test_target_classification(void)
{
    fixture f;
    mdg_muc off;
    static const struct {
        const char *xml;
        int want;
    } cases[] = {
        { "<presence to='room@conference.example.test/nick'/>", 1 },
        { "<iq type='get' to='room@conference.example.test'/>", 1 },
        { "<message to='room@conference.example.test'/>", 1 },
        { "<presence to='alice@example.test/r1'/>", 0 },
        { "<presence to='room@other.example.test/nick'/>", 0 },
        { "<presence/>", 0 },
        { "<presence to='not a jid'/>", 0 },
    };
    size_t i;

    if (fixture_init(&f) != 0) {
        return;
    }
    for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        sp_node *sp = NULL;

        CHECK(mdg_sp_parse_stanza(cases[i].xml, strlen(cases[i].xml), &sp) ==
              MDG_SG_OK);
        CHECK(sp != NULL);
        CHECK(mdg_muc_is_target(&f.muc, sp) == cases[i].want);
        mdg_sp_free(sp);
    }
    {
        sp_node *sp = NULL;

        CHECK(mdg_sp_parse_stanza(
                  "<presence to='room@conference.example.test/nick'/>",
                  strlen("<presence to='room@conference.example.test/nick'/>"),
                  &sp) == MDG_SG_OK);
        mdg_muc_init(&off, f.store, &f.mam, "example.test", NULL);
        CHECK(mdg_muc_is_target(&off, sp) == 0);
        mdg_muc_destroy(&off);
        mdg_sp_free(sp);
    }
    fixture_destroy(&f);
}

static void test_restore_and_sweep(void)
{
    fixture f;
    mdg_out out;
    int64_t now = (int64_t)xp_wall_ms();
    int64_t future;
    bool found = false;
    static const field_pair persist_on[] = {
        { "muc#roomconfig_persistentroom", "1" },
    };
    static const field_pair persist_off[] = {
        { "muc#roomconfig_persistentroom", "0" },
    };

    if (fixture_init(&f) != 0) {
        return;
    }
    CHECK(seed_room_raw(f.store, "p@conference.example.test",
                        "alice@example.test", now, MDG_MUC_LOCK_TIMEOUT_MS,
                        persist_on, 1, 1) == 0);
    CHECK(seed_room_raw(f.store, "t@conference.example.test",
                        "alice@example.test", now, MDG_MUC_LOCK_TIMEOUT_MS,
                        persist_off, 1, 1) == 0);
    CHECK(seed_room_raw(f.store, "e@conference.example.test",
                        "alice@example.test", now - 1000000, 1000, NULL, 0,
                        0) == 0);
    CHECK(seed_room_raw(f.store, "u@conference.example.test",
                        "alice@example.test", now, MDG_MUC_LOCK_TIMEOUT_MS,
                        NULL, 0, 0) == 0);

    CHECK(mdg_muc_restore(&f.muc) == 0);
    CHECK(mdg_muc_room_count(&f.muc) == 1);
    CHECK(mdg_muc_room_exists(&f.muc, "p@conference.example.test") == 1);
    CHECK(mdg_muc_room_exists(&f.muc, "t@conference.example.test") == 0);
    CHECK(mdg_muc_room_exists(&f.muc, "e@conference.example.test") == 0);
    CHECK(mdg_muc_room_exists(&f.muc, "u@conference.example.test") == 0);

    /* Leftover unexpired locked row is unaddressable even by its named
     * owner (no occupant after restart). */
    CHECK(handle_presence(&f, &f.alice_r1,
                          "<presence to='u@conference.example.test/n1'>"
                          "<x xmlns='http://jabber.org/protocol/muc'/>"
                          "</presence>",
                          &out) == 0);
    expect_pres_error(&out, &f.alice_r1, "u@conference.example.test/n1",
                      NULL, "cancel", "item-not-found");
    drop_out(&out);

    CHECK(store_room_exists(f.store, "p@conference.example.test", &found) == 0);
    CHECK(found);
    CHECK(store_room_exists(f.store, "t@conference.example.test", &found) ==
          0);
    CHECK(!found);
    CHECK(store_room_exists(f.store, "e@conference.example.test", &found) ==
          0);
    CHECK(!found);
    CHECK(store_room_exists(f.store, "u@conference.example.test", &found) ==
          0);
    CHECK(found);
    CHECK(mdg_muc_occupant_count(&f.muc, "p@conference.example.test") == 0);

    /* Periodic sweep expires a locked room created after restore. */
    CHECK(seed_room_raw(f.store, "x@conference.example.test",
                        "alice@example.test", now, 1000, NULL, 0, 0) == 0);
    memset(&out, 0, sizeof out);
    future = now + 5000;
    CHECK(mdg_muc_sweep(&f.muc, future, &out) == 0);
    CHECK(out.count == 0);
    mdg_out_free(&out);
    CHECK(store_room_exists(f.store, "x@conference.example.test", &found) ==
          0);
    CHECK(!found);
    /* u is still unexpired at now+5000, then swept once its 300 s deadline
     * passes. */
    CHECK(store_room_exists(f.store, "u@conference.example.test", &found) ==
          0);
    CHECK(found);
    memset(&out, 0, sizeof out);
    CHECK(mdg_muc_sweep(&f.muc, now + MDG_MUC_LOCK_TIMEOUT_MS + 5000,
                        &out) == 0);
    CHECK(out.count == 0);
    drop_out(&out);
    CHECK(store_room_exists(f.store, "u@conference.example.test", &found) ==
          0);
    CHECK(!found);
    CHECK(mdg_muc_room_count(&f.muc) == 1);
    fixture_destroy(&f);
}

/* ---- presence test helpers ---------------------------------------------- */

typedef int (*muc_fn)(mdg_muc *, const mdg_session *, const sp_node *,
                      mdg_out *);

typedef struct {
    mdg_muc *muc;
    const mdg_session *sender;
    muc_fn fn;
    mdg_out out;
    int status;
    int calls;
} hctx;

static int hcb(void *ud, const sp_event *ev)
{
    hctx *ctx = ud;

    if (ev->kind == SP_EV_ERROR) {
        return 0;
    }
    if ((ev->kind == SP_EV_STANZA || ev->kind == SP_EV_OTHER_TOP) &&
        ev->root) {
        if (ctx->calls == 0) {
            ctx->status = ctx->fn(ctx->muc, ctx->sender, ev->root, &ctx->out);
        }
        ctx->calls++;
    }
    return 0;
}

static int handle_fn_xml(mdg_muc *m, const mdg_session *sender,
                         const char *xml, muc_fn fn, mdg_out *out)
{
    sp_parser *p;
    hctx ctx;
    int ok = 0;

    memset(out, 0, sizeof *out);
    memset(&ctx, 0, sizeof ctx);
    ctx.muc = m;
    ctx.sender = sender;
    ctx.fn = fn;
    ctx.status = -1;
    p = sp_parser_create(hcb, &ctx);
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
        mdg_out_free(&ctx.out);
        return -1;
    }
    *out = ctx.out;
    return 0;
}

static int handle_presence(fixture *f, const mdg_session *sender,
                           const char *xml, mdg_out *out)
{
    return handle_fn_xml(&f->muc, sender, xml, mdg_muc_handle_presence, out);
}

static int is_ns(const char *have, const char *want)
{
    const char *h = have ? have : "";

    return strcmp(h, want ? want : "") == 0;
}

static const sg_node *sf_child(const sg_node *n, const char *ns,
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

static const char *sf_attr(const sg_node *n, const char *local)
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

static int pres_has_code(const sg_node *pres, int code)
{
    const sg_node *x = sf_child(pres, MDG_MUC_USER_NS, "x");
    char want[8];
    size_t i;

    if (!x) {
        return 0;
    }
    snprintf(want, sizeof want, "%d", code);
    for (i = 0; i < x->child_count; i++) {
        const sg_node *c = &x->children[i];

        if (is_ns(c->ns, MDG_MUC_USER_NS) && c->local &&
            strcmp(c->local, "status") == 0 && c->text &&
            strcmp(c->text, want) == 0) {
            return 1;
        }
    }
    return 0;
}

static const sg_node *pres_item(const sg_node *pres)
{
    const sg_node *x = sf_child(pres, MDG_MUC_USER_NS, "x");

    return x ? sf_child(x, MDG_MUC_USER_NS, "item") : NULL;
}

static const sg_node *check_pres(const sg_node *p, const char *from,
                                 const char *to, int unavailable,
                                 const char *aff, const char *role)
{
    const sg_node *item;

    CHECK(p != NULL);
    if (!p) {
        return NULL;
    }
    CHECK_STR(p->ns, "jabber:client");
    CHECK_STR(p->local, "presence");
    CHECK_STR(sf_attr(p, "from"), from);
    CHECK_STR(sf_attr(p, "to"), to);
    if (unavailable) {
        CHECK_STR(sf_attr(p, "type"), "unavailable");
    } else {
        CHECK(sf_attr(p, "type") == NULL);
    }
    item = pres_item(p);
    CHECK(item != NULL);
    if (item) {
        CHECK_STR(sf_attr(item, "affiliation"), aff);
        CHECK_STR(sf_attr(item, "role"), role);
    }
    return item;
}

static void expect_pres_error(const mdg_out *out, const mdg_session *sender,
                              const char *from, const char *id,
                              const char *err_type, const char *cond)
{
    const sg_node *root;
    const sg_node *err;
    const sg_node *c;

    CHECK(out->count == 1);
    if (out->count != 1) {
        return;
    }
    CHECK(out->items[0].conn == sender->conn);
    root = out->items[0].stanza;
    CHECK_STR(root->ns, "jabber:client");
    CHECK_STR(root->local, "presence");
    CHECK_STR(sf_attr(root, "type"), "error");
    CHECK_STR(sf_attr(root, "from"), from);
    CHECK_STR(sf_attr(root, "to"), sender->full);
    if (id) {
        CHECK_STR(sf_attr(root, "id"), id);
    } else {
        CHECK(sf_attr(root, "id") == NULL);
    }
    err = sf_child(root, "jabber:client", "error");
    CHECK(err != NULL);
    if (!err) {
        return;
    }
    CHECK_STR(sf_attr(err, "type"), err_type);
    c = sf_child(err, STANZAS_NS, cond);
    CHECK(c != NULL);
}

static void join_ok(fixture *f, const mdg_session *sender, const char *room,
                    const char *nick, mdg_out *out)
{
    char xml[1024];

    snprintf(xml, sizeof xml,
             "<presence to='%s/%s'>"
             "<x xmlns='http://jabber.org/protocol/muc'/></presence>",
             room, nick);
    CHECK(handle_presence(f, sender, xml, out) == 0);
}

static void drop_out(mdg_out *out)
{
    mdg_out_free(out);
    memset(out, 0, sizeof *out);
}

static int handle_iq(fixture *f, const mdg_session *sender, const char *xml,
                     mdg_out *out);
static int handle_message(fixture *f, const mdg_session *sender,
                          const char *xml, mdg_out *out);

/* ---- presence tests ----------------------------------------------------- */

static void test_create_and_locked_refusal(void)
{
    fixture f;
    mdg_out out;
    const sg_node *item;
    bool found = false;

    if (fixture_init(&f) != 0) {
        return;
    }
    CHECK(handle_presence(&f, &f.alice_r1,
                          "<presence id='j1' to='room@conference.example.test/n1'>"
                          "<x xmlns='http://jabber.org/protocol/muc'/>"
                          "</presence>",
                          &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        CHECK(out.items[0].conn == &f.conn_alice_r1);
        item = check_pres(out.items[0].stanza,
                          "room@conference.example.test/n1",
                          "alice@example.test/r1", 0, "owner", "moderator");
        if (item) {
            CHECK_STR(sf_attr(item, "jid"), "alice@example.test/r1");
        }
        CHECK_STR(sf_attr(out.items[0].stanza, "id"), "j1");
        CHECK(pres_has_code(out.items[0].stanza, 110));
        CHECK(pres_has_code(out.items[0].stanza, 201));
        CHECK(!pres_has_code(out.items[0].stanza, 100));
    }
    drop_out(&out);
    CHECK(mdg_muc_room_exists(&f.muc, "room@conference.example.test") == 1);
    CHECK(mdg_muc_occupant_count(&f.muc,
                                 "room@conference.example.test") == 1);
    CHECK(store_room_exists(f.store, "room@conference.example.test",
                            &found) == 0);
    CHECK(found);

    /* Lock owner re-send: self presence 110 without 201. */
    CHECK(handle_presence(&f, &f.alice_r1,
                          "<presence to='room@conference.example.test/n1'>"
                          "<x xmlns='http://jabber.org/protocol/muc'/>"
                          "</presence>",
                          &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_pres(out.items[0].stanza, "room@conference.example.test/n1",
                   "alice@example.test/r1", 0, "owner", "moderator");
        CHECK(pres_has_code(out.items[0].stanza, 110));
        CHECK(!pres_has_code(out.items[0].stanza, 201));
    }
    drop_out(&out);

    /* Second user while locked -> item-not-found. */
    CHECK(handle_presence(&f, &f.bob_r1,
                          "<presence id='b1' to='room@conference.example.test/n2'>"
                          "<x xmlns='http://jabber.org/protocol/muc'/>"
                          "</presence>",
                          &out) == 0);
    expect_pres_error(&out, &f.bob_r1,
                      "room@conference.example.test/n2", "b1", "cancel",
                      "item-not-found");
    drop_out(&out);

    /* from validation. */
    CHECK(handle_presence(&f, &f.alice_r1,
                          "<presence from='not a jid' "
                          "to='room@conference.example.test/n1'>"
                          "<x xmlns='http://jabber.org/protocol/muc'/>"
                          "</presence>",
                          &out) == 0);
    expect_pres_error(&out, &f.alice_r1,
                      "room@conference.example.test/n1", NULL, "modify",
                      "jid-malformed");
    drop_out(&out);
    CHECK(handle_presence(&f, &f.alice_r1,
                          "<presence from='bob@example.test/r1' "
                          "to='room@conference.example.test/n1'>"
                          "<x xmlns='http://jabber.org/protocol/muc'/>"
                          "</presence>",
                          &out) == 0);
    expect_pres_error(&out, &f.alice_r1,
                      "room@conference.example.test/n1", NULL, "auth",
                      "not-authorized");
    drop_out(&out);

    /* bare join missing nick -> jid-malformed. */
    CHECK(handle_presence(&f, &f.bob_r1,
                          "<presence to='room@conference.example.test'>"
                          "<x xmlns='http://jabber.org/protocol/muc'/>"
                          "</presence>",
                          &out) == 0);
    expect_pres_error(&out, &f.bob_r1, "room@conference.example.test", NULL,
                      "modify", "jid-malformed");
    drop_out(&out);

    /* unknown x child -> bad-request. */
    CHECK(handle_presence(&f, &f.bob_r1,
                          "<presence to='room@conference.example.test/n2'>"
                          "<x xmlns='http://jabber.org/protocol/muc'>"
                          "<password>pw</password></x></presence>",
                          &out) == 0);
    expect_pres_error(&out, &f.bob_r1,
                      "room@conference.example.test/n2", NULL, "modify",
                      "bad-request");
    drop_out(&out);

    /* subscribe to room occupant -> service-unavailable. */
    CHECK(handle_presence(&f, &f.bob_r1,
                          "<presence type='subscribe' "
                          "to='room@conference.example.test/n2'/>",
                          &out) == 0);
    expect_pres_error(&out, &f.bob_r1,
                      "room@conference.example.test/n2", NULL, "cancel",
                      "service-unavailable");
    drop_out(&out);

    fixture_destroy(&f);
}

static void test_join_order_and_whois(void)
{
    fixture f;
    mdg_out out;
    const sg_node *item;
    static const field_pair persist[] = {
        { "muc#roomconfig_persistentroom", "1" },
    };
    static const field_pair open_whois[] = {
        { "muc#roomconfig_persistentroom", "1" },
        { "muc#roomconfig_whois", "anyone" },
    };

    /* Semi-anonymous default room. */
    if (fixture_init(&f) != 0) {
        return;
    }
    CHECK(seed_room_raw(f.store, "open@conference.example.test",
                        "owner@example.test", (int64_t)xp_wall_ms(),
                        MDG_MUC_LOCK_TIMEOUT_MS, persist, 1, 1) == 0);
    CHECK(mdg_muc_restore(&f.muc) == 0);
    join_ok(&f, &f.alice_r1, "open@conference.example.test", "n1", &out);
    CHECK(out.count == 2);
    if (out.count == 2) {
        item = check_pres(out.items[0].stanza,
                          "open@conference.example.test/n1",
                          "alice@example.test/r1", 0, "none", "participant");
        CHECK(item && sf_attr(item, "jid") == NULL);
        CHECK(pres_has_code(out.items[0].stanza, 110));
        CHECK(!pres_has_code(out.items[0].stanza, 100));
        CHECK_STR(out.items[1].stanza->local, "message");
        CHECK_STR(sf_attr(out.items[1].stanza, "from"),
                  "open@conference.example.test");
        CHECK_STR(sf_attr(out.items[1].stanza, "to"),
                  "alice@example.test/r1");
        CHECK_STR(sf_attr(out.items[1].stanza, "type"), "groupchat");
        CHECK(sf_child(out.items[1].stanza, "jabber:client", "subject") !=
              NULL);
        CHECK(sf_child(out.items[1].stanza, "urn:xmpp:delay", "delay") ==
              NULL);
    }
    drop_out(&out);

    join_ok(&f, &f.bob_r1, "open@conference.example.test", "n2", &out);
    CHECK(out.count == 4);
    if (out.count == 4) {
        CHECK(out.items[0].conn == &f.conn_bob_r1);
        item = check_pres(out.items[0].stanza,
                          "open@conference.example.test/n1",
                          "bob@example.test/r1", 0, "none", "participant");
        CHECK(item && sf_attr(item, "jid") == NULL);
        CHECK(!pres_has_code(out.items[0].stanza, 110));
        CHECK(out.items[1].conn == &f.conn_bob_r1);
        item = check_pres(out.items[1].stanza,
                          "open@conference.example.test/n2",
                          "bob@example.test/r1", 0, "none", "participant");
        CHECK(item && sf_attr(item, "jid") == NULL);
        CHECK(pres_has_code(out.items[1].stanza, 110));
        CHECK(out.items[2].conn == &f.conn_alice_r1);
        check_pres(out.items[2].stanza, "open@conference.example.test/n2",
                   "alice@example.test/r1", 0, "none", "participant");
        CHECK(out.items[3].conn == &f.conn_bob_r1);
        CHECK_STR(out.items[3].stanza->local, "message");
        CHECK(sf_child(out.items[3].stanza, "jabber:client", "subject") !=
              NULL);
    }
    drop_out(&out);

    /* Re-sync join by existing occupant: others, self, subject; no output to
     * alice. */
    join_ok(&f, &f.bob_r1, "open@conference.example.test", "n2", &out);
    CHECK(out.count == 3);
    if (out.count == 3) {
        CHECK(out.items[0].conn == &f.conn_bob_r1);
        CHECK_STR(sf_attr(out.items[0].stanza, "from"),
                  "open@conference.example.test/n1");
        CHECK_STR(sf_attr(out.items[1].stanza, "from"),
                  "open@conference.example.test/n2");
        CHECK(pres_has_code(out.items[1].stanza, 110));
        CHECK_STR(out.items[2].stanza->local, "message");
    }
    drop_out(&out);
    fixture_destroy(&f);

    /* Non-anonymous room: jid everywhere and status 100. */
    if (fixture_init(&f) != 0) {
        return;
    }
    CHECK(seed_room_raw(f.store, "anon@conference.example.test",
                        "owner@example.test", (int64_t)xp_wall_ms(),
                        MDG_MUC_LOCK_TIMEOUT_MS, open_whois, 2, 1) == 0);
    CHECK(mdg_muc_restore(&f.muc) == 0);
    join_ok(&f, &f.alice_r1, "anon@conference.example.test", "n1", &out);
    CHECK(out.count == 2);
    if (out.count == 2) {
        item = check_pres(out.items[0].stanza,
                          "anon@conference.example.test/n1",
                          "alice@example.test/r1", 0, "none", "participant");
        CHECK(item);
        CHECK_STR(item ? sf_attr(item, "jid") : NULL,
                  "alice@example.test/r1");
        CHECK(pres_has_code(out.items[0].stanza, 110));
        CHECK(pres_has_code(out.items[0].stanza, 100));
    }
    drop_out(&out);
    join_ok(&f, &f.bob_r1, "anon@conference.example.test", "n2", &out);
    CHECK(out.count == 4);
    if (out.count == 4) {
        item = check_pres(out.items[0].stanza,
                          "anon@conference.example.test/n1",
                          "bob@example.test/r1", 0, "none", "participant");
        CHECK_STR(item ? sf_attr(item, "jid") : NULL,
                  "alice@example.test/r1");
        item = check_pres(out.items[1].stanza,
                          "anon@conference.example.test/n2",
                          "bob@example.test/r1", 0, "none", "participant");
        CHECK_STR(item ? sf_attr(item, "jid") : NULL,
                  "bob@example.test/r1");
        CHECK(pres_has_code(out.items[1].stanza, 100));
        item = check_pres(out.items[2].stanza,
                          "anon@conference.example.test/n2",
                          "alice@example.test/r1", 0, "none", "participant");
        CHECK_STR(item ? sf_attr(item, "jid") : NULL,
                  "bob@example.test/r1");
    }
    drop_out(&out);
    fixture_destroy(&f);

    /* Members-only and outcast. */
    {
        static const field_pair mem_only[] = {
            { "muc#roomconfig_persistentroom", "1" },
            { "muc#roomconfig_membersonly", "1" },
        };
        xmp_txn *tx = NULL;
        xmp_error err;
        xmp_room r;
        memset(&r, 0, sizeof r);
        if (fixture_init(&f) != 0) {
            return;
        }
        CHECK(seed_room_raw(f.store, "mem@conference.example.test",
                            "owner@example.test", (int64_t)xp_wall_ms(),
                            MDG_MUC_LOCK_TIMEOUT_MS, mem_only, 2, 1) == 0);
        xmp_error_clear(&err);
        CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx);
        if (tx) {
            CHECK(xmp_room_set_affiliation(tx, "mem@conference.example.test",
                                           "alice@example.test",
                                           XMP_AFF_MEMBER, XMP_NICK_KEEP, NULL,
                                           &err) == XMP_OK);
            CHECK(xmp_room_set_affiliation(tx, "mem@conference.example.test",
                                           "carol@example.test",
                                           XMP_AFF_OUTCAST, XMP_NICK_KEEP,
                                           NULL, &err) == XMP_OK);
            xmp_error_clear(&err);
            CHECK(xmp_commit(tx, &err) == XMP_OK);
        }
        CHECK(mdg_muc_restore(&f.muc) == 0);
        CHECK(handle_presence(&f, &f.bob_r1,
                              "<presence to='mem@conference.example.test/n2'>"
                              "<x xmlns='http://jabber.org/protocol/muc'/>"
                              "</presence>",
                              &out) == 0);
        expect_pres_error(&out, &f.bob_r1,
                          "mem@conference.example.test/n2", NULL, "auth",
                          "registration-required");
        drop_out(&out);
        join_ok(&f, &f.alice_r1, "mem@conference.example.test", "n1", &out);
        CHECK(out.count == 2);
        if (out.count >= 1) {
            check_pres(out.items[0].stanza,
                       "mem@conference.example.test/n1",
                       "alice@example.test/r1", 0, "member", "participant");
        }
        drop_out(&out);
        CHECK(handle_presence(&f, &f.carol_r1,
                              "<presence to='mem@conference.example.test/n3'>"
                              "<x xmlns='http://jabber.org/protocol/muc'/>"
                              "</presence>",
                              &out) == 0);
        expect_pres_error(&out, &f.carol_r1,
                          "mem@conference.example.test/n3", NULL, "auth",
                          "forbidden");
        drop_out(&out);
        fixture_destroy(&f);
    }

    /* Reserved nickname. */
    {
        static const field_pair persist2[] = {
            { "muc#roomconfig_persistentroom", "1" },
        };
        xmp_txn *tx = NULL;
        xmp_error err;

        if (fixture_init(&f) != 0) {
            return;
        }
        CHECK(seed_room_raw(f.store, "res@conference.example.test",
                            "owner@example.test", (int64_t)xp_wall_ms(),
                            MDG_MUC_LOCK_TIMEOUT_MS, persist2, 1, 1) == 0);
        xmp_error_clear(&err);
        CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx);
        if (tx) {
            CHECK(xmp_room_set_affiliation(tx, "res@conference.example.test",
                                           "carol@example.test",
                                           XMP_AFF_MEMBER, XMP_NICK_SET,
                                           "Reserved", &err) == XMP_OK);
            xmp_error_clear(&err);
            CHECK(xmp_commit(tx, &err) == XMP_OK);
        }
        CHECK(mdg_muc_restore(&f.muc) == 0);
        CHECK(handle_presence(&f, &f.carol_r1,
                              "<presence to='res@conference.example.test/Other'>"
                              "<x xmlns='http://jabber.org/protocol/muc'/>"
                              "</presence>",
                              &out) == 0);
        expect_pres_error(&out, &f.carol_r1,
                          "res@conference.example.test/Other", NULL, "cancel",
                          "not-acceptable");
        drop_out(&out);
        join_ok(&f, &f.carol_r1, "res@conference.example.test", "Reserved",
                &out);
        CHECK(out.count == 2);
        drop_out(&out);
        fixture_destroy(&f);
    }

    /* Nick conflict and maxusers with admin admission. */
    {
        static const field_pair max1[] = {
            { "muc#roomconfig_persistentroom", "1" },
            { "muc#roomconfig_maxusers", "1" },
        };
        xmp_txn *tx = NULL;
        xmp_error err;

        if (fixture_init(&f) != 0) {
            return;
        }
        CHECK(seed_room_raw(f.store, "conf@conference.example.test",
                            "owner@example.test", (int64_t)xp_wall_ms(),
                            MDG_MUC_LOCK_TIMEOUT_MS, persist, 1, 1) == 0);
        CHECK(seed_room_raw(f.store, "full@conference.example.test",
                            "owner@example.test", (int64_t)xp_wall_ms(),
                            MDG_MUC_LOCK_TIMEOUT_MS, max1, 2, 1) == 0);
        xmp_error_clear(&err);
        CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx);
        if (tx) {
            CHECK(xmp_room_set_affiliation(tx, "full@conference.example.test",
                                           "bob@example.test", XMP_AFF_ADMIN,
                                           XMP_NICK_KEEP, NULL, &err) ==
                  XMP_OK);
            xmp_error_clear(&err);
            CHECK(xmp_commit(tx, &err) == XMP_OK);
        }
        CHECK(mdg_muc_restore(&f.muc) == 0);
        join_ok(&f, &f.alice_r1, "conf@conference.example.test", "n1", &out);
        drop_out(&out);
        CHECK(handle_presence(&f, &f.bob_r1,
                              "<presence to='conf@conference.example.test/n1'>"
                              "<x xmlns='http://jabber.org/protocol/muc'/>"
                              "</presence>",
                              &out) == 0);
        expect_pres_error(&out, &f.bob_r1,
                          "conf@conference.example.test/n1", NULL, "cancel",
                          "conflict");
        drop_out(&out);
        join_ok(&f, &f.alice_r1, "full@conference.example.test", "n1", &out);
        drop_out(&out);
        CHECK(handle_presence(&f, &f.carol_r1,
                              "<presence to='full@conference.example.test/n3'>"
                              "<x xmlns='http://jabber.org/protocol/muc'/>"
                              "</presence>",
                              &out) == 0);
        expect_pres_error(&out, &f.carol_r1,
                          "full@conference.example.test/n3", NULL, "wait",
                          "service-unavailable");
        drop_out(&out);
        join_ok(&f, &f.bob_r1, "full@conference.example.test", "n2", &out);
        CHECK(out.count == 4);
        drop_out(&out);
        fixture_destroy(&f);
    }
}

static void test_nick_change_leave_and_kick333(void)
{
    fixture f;
    mdg_out out;
    const sg_node *item;
    static const field_pair persist[] = {
        { "muc#roomconfig_persistentroom", "1" },
    };

    if (fixture_init(&f) != 0) {
        return;
    }
    CHECK(seed_room_raw(f.store, "r@conference.example.test",
                        "owner@example.test", (int64_t)xp_wall_ms(),
                        MDG_MUC_LOCK_TIMEOUT_MS, persist, 1, 1) == 0);
    CHECK(mdg_muc_restore(&f.muc) == 0);
    join_ok(&f, &f.alice_r1, "r@conference.example.test", "n1", &out);
    drop_out(&out);
    join_ok(&f, &f.bob_r1, "r@conference.example.test", "n2", &out);
    drop_out(&out);

    /* Nick change n1 -> n1b: pairs to alice then bob. */
    CHECK(handle_presence(&f, &f.alice_r1,
                          "<presence to='r@conference.example.test/n1b'/>",
                          &out) == 0);
    CHECK(out.count == 4);
    if (out.count == 4) {
        CHECK(out.items[0].conn == &f.conn_alice_r1);
        item = check_pres(out.items[0].stanza,
                          "r@conference.example.test/n1",
                          "alice@example.test/r1", 1, "none", "participant");
        CHECK_STR(item ? sf_attr(item, "nick") : NULL, "n1b");
        CHECK(pres_has_code(out.items[0].stanza, 303));
        CHECK(pres_has_code(out.items[0].stanza, 110));
        CHECK(out.items[1].conn == &f.conn_alice_r1);
        check_pres(out.items[1].stanza, "r@conference.example.test/n1b",
                   "alice@example.test/r1", 0, "none", "participant");
        CHECK(pres_has_code(out.items[1].stanza, 110));
        CHECK(out.items[2].conn == &f.conn_bob_r1);
        item = check_pres(out.items[2].stanza, "r@conference.example.test/n1",
                          "bob@example.test/r1", 1, "none", "participant");
        CHECK_STR(item ? sf_attr(item, "nick") : NULL, "n1b");
        CHECK(pres_has_code(out.items[2].stanza, 303));
        CHECK(!pres_has_code(out.items[2].stanza, 110));
        CHECK(out.items[3].conn == &f.conn_bob_r1);
        check_pres(out.items[3].stanza, "r@conference.example.test/n1b",
                   "bob@example.test/r1", 0, "none", "participant");
    }
    drop_out(&out);

    /* Conflict on changing to bob's nick. */
    CHECK(handle_presence(&f, &f.alice_r1,
                          "<presence to='r@conference.example.test/n2'/>",
                          &out) == 0);
    expect_pres_error(&out, &f.alice_r1, "r@conference.example.test/n2", NULL,
                      "cancel", "conflict");
    drop_out(&out);

    /* Non-occupant available without x -> kick 333. */
    CHECK(handle_presence(&f, &f.carol_r1,
                          "<presence to='r@conference.example.test/n3'/>",
                          &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        CHECK(out.items[0].conn == &f.conn_carol_r1);
        item = check_pres(out.items[0].stanza,
                          "r@conference.example.test/n3",
                          "carol@example.test/r1", 1, "none", "none");
        CHECK(sf_child(item, MDG_MUC_USER_NS, "reason") != NULL);
        CHECK(pres_has_code(out.items[0].stanza, 110));
        CHECK(pres_has_code(out.items[0].stanza, 307));
        CHECK(pres_has_code(out.items[0].stanza, 333));
    }
    drop_out(&out);

    /* Leave by alice. */
    CHECK(handle_presence(&f, &f.alice_r1,
                          "<presence type='unavailable' "
                          "to='r@conference.example.test/n1b'/>",
                          &out) == 0);
    CHECK(out.count == 2);
    if (out.count == 2) {
        CHECK(out.items[0].conn == &f.conn_alice_r1);
        check_pres(out.items[0].stanza, "r@conference.example.test/n1b",
                   "alice@example.test/r1", 1, "none", "none");
        CHECK(pres_has_code(out.items[0].stanza, 110));
        CHECK(out.items[1].conn == &f.conn_bob_r1);
        check_pres(out.items[1].stanza, "r@conference.example.test/n1b",
                   "bob@example.test/r1", 1, "none", "none");
        CHECK(!pres_has_code(out.items[1].stanza, 110));
    }
    drop_out(&out);
    CHECK(mdg_muc_occupant_count(&f.muc, "r@conference.example.test") == 1);

    /* Last occupant of a persistent room leaves: room stays. */
    CHECK(handle_presence(&f, &f.bob_r1,
                          "<presence type='unavailable' "
                          "to='r@conference.example.test/n2'/>",
                          &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_pres(out.items[0].stanza, "r@conference.example.test/n2",
                   "bob@example.test/r1", 1, "none", "none");
        CHECK(pres_has_code(out.items[0].stanza, 110));
    }
    drop_out(&out);
    CHECK(mdg_muc_room_exists(&f.muc, "r@conference.example.test") == 1);
    CHECK(mdg_muc_occupant_count(&f.muc, "r@conference.example.test") == 0);
    fixture_destroy(&f);
}

static void test_locked_room_leave_destroys(void)
{
    fixture f;
    mdg_out out;
    const sg_node *x;
    const sg_node *item;
    bool found = false;

    if (fixture_init(&f) != 0) {
        return;
    }
    CHECK(handle_presence(&f, &f.alice_r1,
                          "<presence to='room@conference.example.test/n1'>"
                          "<x xmlns='http://jabber.org/protocol/muc'/>"
                          "</presence>",
                          &out) == 0);
    drop_out(&out);
    CHECK(handle_presence(&f, &f.alice_r1,
                          "<presence type='unavailable' "
                          "to='room@conference.example.test/n1'/>",
                          &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        item = check_pres(out.items[0].stanza,
                          "room@conference.example.test/n1",
                          "alice@example.test/r1", 1, "none", "none");
        x = sf_child(out.items[0].stanza, MDG_MUC_USER_NS, "x");
        CHECK(x && sf_child(x, MDG_MUC_USER_NS, "destroy") != NULL);
        CHECK(!pres_has_code(out.items[0].stanza, 110));
        (void)item;
    }
    drop_out(&out);
    CHECK(mdg_muc_room_exists(&f.muc, "room@conference.example.test") == 0);
    CHECK(store_room_exists(f.store, "room@conference.example.test",
                            &found) == 0);
    CHECK(!found);
    fixture_destroy(&f);
}

static void test_sweep_expiry_notifies_owner(void)
{
    fixture f;
    mdg_out out;
    const sg_node *x;
    bool found = false;
    int64_t now = (int64_t)xp_wall_ms();

    if (fixture_init(&f) != 0) {
        return;
    }
    CHECK(handle_presence(&f, &f.alice_r1,
                          "<presence to='room@conference.example.test/n1'>"
                          "<x xmlns='http://jabber.org/protocol/muc'/>"
                          "</presence>",
                          &out) == 0);
    drop_out(&out);
    memset(&out, 0, sizeof out);
    CHECK(mdg_muc_sweep(&f.muc, now + MDG_MUC_LOCK_TIMEOUT_MS + 5000,
                        &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        CHECK(out.items[0].conn == &f.conn_alice_r1);
        check_pres(out.items[0].stanza, "room@conference.example.test/n1",
                   "alice@example.test/r1", 1, "none", "none");
        x = sf_child(out.items[0].stanza, MDG_MUC_USER_NS, "x");
        CHECK(x && sf_child(x, MDG_MUC_USER_NS, "destroy") != NULL);
    }
    drop_out(&out);
    CHECK(mdg_muc_room_exists(&f.muc, "room@conference.example.test") == 0);
    CHECK(store_room_exists(f.store, "room@conference.example.test",
                            &found) == 0);
    CHECK(!found);

    /* After expiry sweep the former owner sees a nonexistent room. */
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='get' id='ps1' "
                    "to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#owner'/>"
                    "</iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "ps1", "cancel", "item-not-found",
                  "room@conference.example.test", 1);
    drop_out(&out);
    CHECK(handle_message(&f, &f.alice_r1,
                         "<message to='room@conference.example.test' "
                         "type='groupchat' id='pm1'><body>x</body>"
                         "</message>",
                         &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        const sg_node *m = out.items[0].stanza;
        const sg_node *merr = sf_child(m, "jabber:client", "error");

        CHECK_STR(sf_attr(m, "from"), "room@conference.example.test");
        CHECK_STR(sf_attr(m, "to"), "alice@example.test/r1");
        CHECK_STR(sf_attr(m, "id"), "pm1");
        CHECK(merr != NULL);
        if (merr) {
            CHECK_STR(sf_attr(merr, "type"), "modify");
            CHECK(sf_child(merr, STANZAS_NS, "not-acceptable") != NULL);
        }
    }
    drop_out(&out);
    fixture_destroy(&f);
}

static void test_session_leave_and_shutdown(void)
{
    fixture f;
    mdg_out out;
    const sg_node *item;
    static const field_pair persist[] = {
        { "muc#roomconfig_persistentroom", "1" },
    };
    size_t i;

    if (fixture_init(&f) != 0) {
        return;
    }
    CHECK(seed_room_raw(f.store, "r1@conference.example.test",
                        "owner@example.test", (int64_t)xp_wall_ms(),
                        MDG_MUC_LOCK_TIMEOUT_MS, persist, 1, 1) == 0);
    CHECK(seed_room_raw(f.store, "r2@conference.example.test",
                        "owner@example.test", (int64_t)xp_wall_ms(),
                        MDG_MUC_LOCK_TIMEOUT_MS, persist, 1, 1) == 0);
    CHECK(mdg_muc_restore(&f.muc) == 0);
    join_ok(&f, &f.alice_r1, "r1@conference.example.test", "a1", &out);
    drop_out(&out);
    join_ok(&f, &f.bob_r1, "r1@conference.example.test", "b1", &out);
    drop_out(&out);
    join_ok(&f, &f.alice_r1, "r2@conference.example.test", "a2", &out);
    drop_out(&out);
    join_ok(&f, &f.bob_r1, "r2@conference.example.test", "b2", &out);
    drop_out(&out);

    memset(&out, 0, sizeof out);
    CHECK(mdg_muc_session_leave_all(&f.muc, &f.bob_r1, &out) == 0);
    CHECK(out.count == 2);
    for (i = 0; i < out.count && i < 2; i++) {
        CHECK(out.items[i].conn == &f.conn_alice_r1);
        check_pres(out.items[i].stanza,
                   i == 0 ? "r1@conference.example.test/b1"
                          : "r2@conference.example.test/b2",
                   "alice@example.test/r1", 1, "none", "none");
        CHECK(!pres_has_code(out.items[i].stanza, 110));
    }
    drop_out(&out);
    CHECK(mdg_muc_occupant_count(&f.muc, "r1@conference.example.test") == 1);
    CHECK(mdg_muc_occupant_count(&f.muc, "r2@conference.example.test") == 1);

    /* Idempotent when the session is in no room. */
    CHECK(mdg_muc_session_leave_all(&f.muc, &f.bob_r1, &out) == 0);
    CHECK(out.count == 0);
    drop_out(&out);

    memset(&out, 0, sizeof out);
    mdg_muc_shutdown(&f.muc, &out);
    CHECK(f.muc.shutting_down == 1);
    CHECK(out.count == 2);
    for (i = 0; i < out.count && i < 2; i++) {
        CHECK(out.items[i].conn == &f.conn_alice_r1);
        item = check_pres(out.items[i].stanza,
                          i == 0 ? "r1@conference.example.test/a1"
                                 : "r2@conference.example.test/a2",
                          "alice@example.test/r1", 1, "none", "none");
        (void)item;
        CHECK(pres_has_code(out.items[i].stanza, 110));
        CHECK(pres_has_code(out.items[i].stanza, 332));
    }
    drop_out(&out);

    /* leave_all is a no-op while shutting down. */
    CHECK(mdg_muc_session_leave_all(&f.muc, &f.alice_r1, &out) == 0);
    CHECK(out.count == 0);
    drop_out(&out);
    CHECK(mdg_muc_occupant_count(&f.muc, "r1@conference.example.test") == 1);
    CHECK(mdg_muc_occupant_count(&f.muc, "r2@conference.example.test") == 1);
    CHECK(mdg_muc_room_count(&f.muc) == 2);
    fixture_destroy(&f);
}

static void test_session_end_locked_room_store_failure(void)
{
    fixture f;
    mdg_out out;

    if (fixture_init(&f) != 0) {
        return;
    }
    join_ok(&f, &f.alice_r1, "room@conference.example.test", "n1", &out);
    drop_out(&out);
    CHECK(mdg_muc_occupant_count(&f.muc,
                                 "room@conference.example.test") == 1);
    f.muc.store = NULL;
    memset(&out, 0, sizeof out);
    CHECK(mdg_muc_session_leave_all(&f.muc, &f.alice_r1, &out) != 0);
    drop_out(&out);
    CHECK(mdg_muc_occupant_count(&f.muc,
                                 "room@conference.example.test") == 0);
    CHECK(mdg_muc_room_count(&f.muc) == 0);
    f.muc.store = f.store;
    fixture_destroy(&f);

    if (fixture_init(&f) != 0) {
        return;
    }
    join_ok(&f, &f.alice_r1, "r1@conference.example.test", "n1", &out);
    drop_out(&out);
    join_ok(&f, &f.alice_r1, "r2@conference.example.test", "n2", &out);
    drop_out(&out);
    CHECK(mdg_muc_room_count(&f.muc) == 2);
    f.muc.store = NULL;
    memset(&out, 0, sizeof out);
    CHECK(mdg_muc_session_leave_all(&f.muc, &f.alice_r1, &out) != 0);
    drop_out(&out);
    CHECK(mdg_muc_occupant_count(&f.muc,
                                 "r1@conference.example.test") == 0);
    CHECK(mdg_muc_occupant_count(&f.muc,
                                 "r2@conference.example.test") == 0);
    CHECK(mdg_muc_room_count(&f.muc) == 0);
    f.muc.store = f.store;
    fixture_destroy(&f);
}

/* ---- IQ test helpers ---------------------------------------------------- */

static int handle_iq(fixture *f, const mdg_session *sender, const char *xml,
                     mdg_out *out)
{
    return handle_fn_xml(&f->muc, sender, xml, mdg_muc_handle_iq, out);
}

static void check_iq_node(const sg_node *iq, const char *type, const char *id,
                          const char *from, const char *to)
{
    CHECK(iq != NULL);
    if (!iq) {
        return;
    }
    CHECK_STR(iq->ns, "jabber:client");
    CHECK_STR(iq->local, "iq");
    CHECK_STR(sf_attr(iq, "type"), type);
    if (id) {
        CHECK_STR(sf_attr(iq, "id"), id);
    } else {
        CHECK(sf_attr(iq, "id") == NULL);
    }
    CHECK_STR(sf_attr(iq, "from"), from);
    CHECK_STR(sf_attr(iq, "to"), to);
}

static void expect_iq_err(const mdg_out *out, const mdg_session *sender,
                          const char *id, const char *err_type,
                          const char *cond, const char *from,
                          size_t payload)
{
    const sg_node *root;
    const sg_node *err;
    const sg_node *c;

    CHECK(out->count == 1);
    if (out->count != 1) {
        return;
    }
    CHECK(out->items[0].conn == sender->conn);
    root = out->items[0].stanza;
    check_iq_node(root, "error", id, from, sender->full);
    CHECK(root && root->child_count == payload + 1);
    err = sf_child(root, "jabber:client", "error");
    CHECK(err != NULL);
    if (!err) {
        return;
    }
    CHECK_STR(sf_attr(err, "type"), err_type);
    c = sf_child(err, STANZAS_NS, cond);
    CHECK(c != NULL);
}

static void check_iq_ok(const mdg_out *out, size_t idx,
                        const mdg_session *sender, const char *id,
                        const char *from)
{
    CHECK(idx < out->count);
    if (idx >= out->count) {
        return;
    }
    CHECK(out->items[idx].conn == sender->conn);
    check_iq_node(out->items[idx].stanza, "result", id, from, sender->full);
}

static const sg_node *field_node(const sg_node *x, const char *var)
{
    size_t i;

    if (!x) {
        return NULL;
    }
    for (i = 0; i < x->child_count; i++) {
        const sg_node *f = &x->children[i];

        if (is_ns(f->ns, "jabber:x:data") && f->local &&
            strcmp(f->local, "field") == 0 && sf_attr(f, "var") &&
            strcmp(sf_attr(f, "var"), var) == 0) {
            return f;
        }
    }
    return NULL;
}

/* NULL when the field has no <value> child, "" for an empty value. */
static const char *field_value(const sg_node *x, const char *var)
{
    const sg_node *f = field_node(x, var);
    const sg_node *v;

    if (!f) {
        return NULL;
    }
    v = sf_child(f, "jabber:x:data", "value");
    if (!v) {
        return NULL;
    }
    return v->text ? v->text : "";
}

static int has_status_code(const sg_node *stanza, int code)
{
    const sg_node *x = sf_child(stanza, MDG_MUC_USER_NS, "x");
    char want[8];
    size_t i;

    if (!x) {
        return 0;
    }
    snprintf(want, sizeof want, "%d", code);
    for (i = 0; i < x->child_count; i++) {
        const sg_node *c = &x->children[i];

        if (is_ns(c->ns, MDG_MUC_USER_NS) && c->local &&
            strcmp(c->local, "status") == 0 && c->text &&
            strcmp(c->text, want) == 0) {
            return 1;
        }
    }
    return 0;
}

static int msg_has_code(const sg_node *msg, int code)
{
    return has_status_code(msg, code);
}

static void store_config_has(fixture *f, const char *room, const char *var,
                             const char *want)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_room_fields fields;
    size_t i;
    const char *got = NULL;
    int found = 0;

    memset(&fields, 0, sizeof fields);
    xmp_error_clear(&err);
    if (xmp_read_begin(f->store, &tx, &err) != XMP_OK || !tx) {
        CHECK(0);
        return;
    }
    xmp_error_clear(&err);
    CHECK(xmp_room_get_config(tx, room, &fields, &err) == XMP_OK);
    for (i = 0; i < fields.count; i++) {
        if (fields.items[i].var &&
            strcmp(fields.items[i].var, var) == 0) {
            found = 1;
            got = fields.items[i].value;
        }
    }
    if (want) {
        CHECK(found);
        CHECK_STR(got, want);
    } else {
        CHECK(!found);
    }
    xmp_room_fields_free(&fields);
    xmp_rollback(tx);
}

#define MUC_FORM_TYPE                                                         \
    "<field var='FORM_TYPE'>"                                                 \
    "<value>http://jabber.org/protocol/muc#roomconfig</value></field>"

static void submit_owner_iq(char *buf, size_t cap, const char *id,
                            const char *room, const char *fields)
{
    snprintf(buf, cap,
             "<iq type='set' id='%s' to='%s'>"
             "<query xmlns='http://jabber.org/protocol/muc#owner'>"
             "<x xmlns='jabber:x:data' type='submit'>%s</x>"
             "</query></iq>",
             id, room, fields);
}

static void test_config_defaults_and_instant(void)
{
    fixture f;
    mdg_out out;
    const sg_node *iq;
    const sg_node *q;
    const sg_node *x;
    bool found = false;
    static const char *const vars[] = {
        "FORM_TYPE",
        "muc#roomconfig_persistentroom",
        "muc#roomconfig_membersonly",
        "muc#roomconfig_moderatedroom",
        "muc#roomconfig_changesubject",
        "muc#roomconfig_whois",
        "muc#roomconfig_maxusers",
        "muc#roomconfig_roomname",
        "muc#roomconfig_roomdesc",
    };
    static const char *const types[] = {
        "hidden", "boolean", "boolean", "boolean",
        "boolean", "list-single", "text-single", "text-single",
        "text-single",
    };
    size_t i;
    char xml[4096];

    if (fixture_init(&f) != 0) {
        return;
    }
    join_ok(&f, &f.alice_r1, "room@conference.example.test", "n1", &out);
    drop_out(&out);

    /* Owner gets the default configuration form. */
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='get' id='cfg1' "
                    "to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#owner'/>"
                    "</iq>",
                    &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        iq = out.items[0].stanza;
        check_iq_node(iq, "result", "cfg1", "room@conference.example.test",
                      "alice@example.test/r1");
        q = sf_child(iq, MDG_MUC_OWNER_NS, "query");
        CHECK(q != NULL);
        x = q ? sf_child(q, "jabber:x:data", "x") : NULL;
        CHECK(x != NULL);
        CHECK_STR(x ? sf_attr(x, "type") : NULL, "form");
        if (x) {
            CHECK(x->child_count == 9);
            for (i = 0; i < 9 && i < x->child_count; i++) {
                CHECK_STR(sf_attr(&x->children[i], "var"), vars[i]);
                CHECK_STR(sf_attr(&x->children[i], "type"), types[i]);
            }
            CHECK_STR(field_value(x, "FORM_TYPE"),
                      "http://jabber.org/protocol/muc#roomconfig");
            CHECK_STR(field_value(x, "muc#roomconfig_persistentroom"), "0");
            CHECK_STR(field_value(x, "muc#roomconfig_membersonly"), "0");
            CHECK_STR(field_value(x, "muc#roomconfig_moderatedroom"), "0");
            CHECK_STR(field_value(x, "muc#roomconfig_changesubject"), "0");
            CHECK_STR(field_value(x, "muc#roomconfig_whois"), "moderators");
            CHECK_STR(field_value(x, "muc#roomconfig_maxusers"), "100");
            CHECK(field_value(x, "muc#roomconfig_roomname") == NULL);
            CHECK(field_value(x, "muc#roomconfig_roomdesc") == NULL);
        }
    }
    drop_out(&out);

    /* Locked room is addressable only by its occupant owner. */
    CHECK(handle_iq(&f, &f.bob_r1,
                    "<iq type='get' id='f1' "
                    "to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#owner'/>"
                    "</iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.bob_r1, "f1", "cancel", "item-not-found",
                  "room@conference.example.test", 1);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='get' id='nf' to='nope@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#owner'/>"
                    "</iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "nf", "cancel", "item-not-found",
                  "nope@conference.example.test", 1);
    drop_out(&out);

    /* Envelope errors. */
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='get' id='mf' from='bad jid' "
                    "to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#owner'/>"
                    "</iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "mf", "modify", "jid-malformed",
                  "room@conference.example.test", 1);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='get' to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#owner'/>"
                    "</iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.alice_r1, NULL, "modify", "bad-request",
                  "room@conference.example.test", 1);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='get' id='fu' "
                    "to='room@conference.example.test/n1'>"
                    "<query xmlns='http://jabber.org/protocol/muc#owner'/>"
                    "</iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "fu", "cancel", "service-unavailable",
                  "room@conference.example.test/n1", 1);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='get' id='ad' "
                    "to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                    "<item affiliation='member'/></query></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "ad", "cancel", "item-not-found",
                  "room@conference.example.test", 1);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='result' id='rs' "
                    "to='room@conference.example.test'/>",
                    &out) == 0);
    CHECK(out.count == 0);
    drop_out(&out);

    /* Instant room: empty submit activates with defaults. */
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='set' id='i1' to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                    "<x xmlns='jabber:x:data' type='submit'/>"
                    "</query></iq>",
                    &out) == 0);
    CHECK(out.count == 1);
    check_iq_ok(&out, 0, &f.alice_r1, "i1",
                "room@conference.example.test");
    drop_out(&out);
    {
        xmp_txn *tx = NULL;
        xmp_error err;
        xmp_room r;
        xmp_room_fields fields;

        memset(&r, 0, sizeof r);
        memset(&fields, 0, sizeof fields);
        xmp_error_clear(&err);
        CHECK(xmp_read_begin(f.store, &tx, &err) == XMP_OK && tx);
        if (tx) {
            xmp_error_clear(&err);
            CHECK(xmp_room_get(tx, "room@conference.example.test", &r,
                               &found, &err) == XMP_OK);
            CHECK(found);
            CHECK(r.state == XMP_ROOM_ACTIVE);
            xmp_error_clear(&err);
            CHECK(xmp_room_get_config(tx, "room@conference.example.test",
                                      &fields, &err) == XMP_OK);
            CHECK(fields.count == 6);
            xmp_room_fields_free(&fields);
            xmp_room_free(&r);
            xmp_rollback(tx);
        }
    }
    store_config_has(&f, "room@conference.example.test",
                     "muc#roomconfig_persistentroom", "0");
    store_config_has(&f, "room@conference.example.test",
                     "muc#roomconfig_whois", "moderators");
    store_config_has(&f, "room@conference.example.test",
                     "muc#roomconfig_maxusers", "100");
    store_config_has(&f, "room@conference.example.test",
                     "muc#roomconfig_roomname", NULL);
    store_config_has(&f, "room@conference.example.test", "FORM_TYPE", NULL);

    /* Active room: non-owner config access is forbidden. */
    CHECK(handle_iq(&f, &f.bob_r1,
                    "<iq type='get' id='f2' "
                    "to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#owner'/>"
                    "</iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.bob_r1, "f2", "auth", "forbidden",
                  "room@conference.example.test", 1);
    drop_out(&out);

    /* Second user can now join; non-persistent room is destroyed on last
     * leave. */
    join_ok(&f, &f.bob_r1, "room@conference.example.test", "n2", &out);
    CHECK(out.count == 4);
    drop_out(&out);
    CHECK(handle_presence(&f, &f.alice_r1,
                          "<presence type='unavailable' "
                          "to='room@conference.example.test/n1'/>",
                          &out) == 0);
    CHECK(out.count == 2);
    drop_out(&out);
    CHECK(handle_presence(&f, &f.bob_r1,
                          "<presence type='unavailable' "
                          "to='room@conference.example.test/n2'/>",
                          &out) == 0);
    CHECK(out.count == 1);
    drop_out(&out);
    CHECK(mdg_muc_room_exists(&f.muc, "room@conference.example.test") == 0);
    CHECK(store_room_exists(f.store, "room@conference.example.test",
                            &found) == 0);
    CHECK(!found);

    /* Cancel and destroy on a fresh room. */
    join_ok(&f, &f.alice_r1, "cancel@conference.example.test", "n1", &out);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='set' id='c1' "
                    "to='cancel@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                    "<x xmlns='jabber:x:data' type='cancel'/>"
                    "</query></iq>",
                    &out) == 0);
    CHECK(out.count == 2);
    if (out.count == 2) {
        check_iq_ok(&out, 0, &f.alice_r1, "c1",
                    "cancel@conference.example.test");
        check_pres(out.items[1].stanza,
                   "cancel@conference.example.test/n1",
                   "alice@example.test/r1", 1, "none", "none");
        q = sf_child(out.items[1].stanza, MDG_MUC_USER_NS, "x");
        CHECK(q && sf_child(q, MDG_MUC_USER_NS, "destroy") != NULL);
    }
    drop_out(&out);
    CHECK(mdg_muc_room_exists(&f.muc, "cancel@conference.example.test") == 0);
    CHECK(store_room_exists(f.store, "cancel@conference.example.test",
                            &found) == 0);
    CHECK(!found);

    /* Destroy with alternate venue and reason: presences then result IQ. */
    join_ok(&f, &f.alice_r1, "dstr@conference.example.test", "n1", &out);
    drop_out(&out);
    submit_owner_iq(xml, sizeof xml, "d0", "dstr@conference.example.test",
                    MUC_FORM_TYPE
                    "<field var='muc#roomconfig_persistentroom'>"
                    "<value>1</value></field>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    CHECK(out.count == 1);
    drop_out(&out);
    join_ok(&f, &f.bob_r1, "dstr@conference.example.test", "n2", &out);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='set' id='d1' "
                    "to='dstr@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                    "<destroy jid='alt@example.test'>"
                    "<reason>bye</reason></destroy></query></iq>",
                    &out) == 0);
    CHECK(out.count == 3);
    if (out.count == 3) {
        const sg_node *x1;
        const sg_node *d;

        CHECK(out.items[0].conn == &f.conn_alice_r1);
        check_pres(out.items[0].stanza,
                   "dstr@conference.example.test/n1",
                   "alice@example.test/r1", 1, "none", "none");
        x1 = sf_child(out.items[0].stanza, MDG_MUC_USER_NS, "x");
        d = x1 ? sf_child(x1, MDG_MUC_USER_NS, "destroy") : NULL;
        CHECK(d != NULL);
        CHECK_STR(d ? sf_attr(d, "jid") : NULL, "alt@example.test");
        CHECK(d && sf_child(d, MDG_MUC_USER_NS, "reason") &&
              strcmp(sf_child(d, MDG_MUC_USER_NS, "reason")->text,
                     "bye") == 0);
        CHECK(out.items[1].conn == &f.conn_bob_r1);
        check_pres(out.items[1].stanza,
                   "dstr@conference.example.test/n2",
                   "bob@example.test/r1", 1, "none", "none");
        check_iq_ok(&out, 2, &f.alice_r1, "d1",
                    "dstr@conference.example.test");
    }
    drop_out(&out);
    CHECK(mdg_muc_room_exists(&f.muc, "dstr@conference.example.test") == 0);
    CHECK(store_room_exists(f.store, "dstr@conference.example.test",
                            &found) == 0);
    CHECK(!found);
    fixture_destroy(&f);
}

static void test_config_validation_and_reconfigure(void)
{
    fixture f;
    mdg_out out;
    char xml[4096];
    char big[1100];
    bool found = false;
    static const struct {
        const char *fields;
    } bad[] = {
        { MUC_FORM_TYPE
          "<field var='muc#roomconfig_enablelogging'>"
          "<value>1</value></field>" },
        { MUC_FORM_TYPE
          "<field var='muc#roomconfig_persistentroom'><value>1</value>"
          "</field>"
          "<field var='muc#roomconfig_persistentroom'><value>1</value>"
          "</field>" },
        { MUC_FORM_TYPE
          "<field var='muc#roomconfig_persistentroom'><value>maybe</value>"
          "</field>" },
        { MUC_FORM_TYPE
          "<field var='muc#roomconfig_whois'><value>none</value></field>" },
        { MUC_FORM_TYPE
          "<field var='muc#roomconfig_maxusers'><value>0</value></field>" },
        { MUC_FORM_TYPE
          "<field var='muc#roomconfig_maxusers'><value>1001</value>"
          "</field>" },
        { MUC_FORM_TYPE
          "<field var='muc#roomconfig_maxusers'><value>abc</value></field>" },
        { MUC_FORM_TYPE
          "<field var='muc#roomconfig_persistentroom'><value>1</value>"
          "</field><field var='muc#roomconfig_persistentroom' "
          "type='bogus'><value>1</value></field>" },
    };
    size_t i;
    const sg_node *iq;
    const sg_node *x;
    const sg_node *q;

    if (fixture_init(&f) != 0) {
        return;
    }
    join_ok(&f, &f.alice_r1, "room@conference.example.test", "n1", &out);
    drop_out(&out);

    /* Valid locked-room submit with a subset of fields. */
    submit_owner_iq(xml, sizeof xml, "s1", "room@conference.example.test",
                    MUC_FORM_TYPE
                    "<field var='muc#roomconfig_persistentroom'>"
                    "<value>true</value></field>"
                    "<field var='muc#roomconfig_whois'>"
                    "<value>anyone</value></field>"
                    "<field var='muc#roomconfig_maxusers'>"
                    "<value>050</value></field>"
                    "<field var='muc#roomconfig_roomname'>"
                    "<value>Cave</value></field>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    CHECK(out.count == 1);
    check_iq_ok(&out, 0, &f.alice_r1, "s1",
                "room@conference.example.test");
    drop_out(&out);
    store_config_has(&f, "room@conference.example.test",
                     "muc#roomconfig_persistentroom", "1");
    store_config_has(&f, "room@conference.example.test",
                     "muc#roomconfig_whois", "anyone");
    store_config_has(&f, "room@conference.example.test",
                     "muc#roomconfig_maxusers", "50");
    store_config_has(&f, "room@conference.example.test",
                     "muc#roomconfig_roomname", "Cave");
    store_config_has(&f, "room@conference.example.test",
                     "muc#roomconfig_membersonly", "0");
    store_config_has(&f, "room@conference.example.test",
                     "muc#roomconfig_moderatedroom", "0");
    store_config_has(&f, "room@conference.example.test",
                     "muc#roomconfig_changesubject", "0");
    store_config_has(&f, "room@conference.example.test",
                     "muc#roomconfig_roomdesc", NULL);

    /* Form now shows the updated values. */
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='get' id='g1' "
                    "to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#owner'/>"
                    "</iq>",
                    &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        iq = out.items[0].stanza;
        q = sf_child(iq, MDG_MUC_OWNER_NS, "query");
        x = q ? sf_child(q, "jabber:x:data", "x") : NULL;
        CHECK(x != NULL);
        CHECK_STR(field_value(x, "muc#roomconfig_persistentroom"), "1");
        CHECK_STR(field_value(x, "muc#roomconfig_whois"), "anyone");
        CHECK_STR(field_value(x, "muc#roomconfig_maxusers"), "50");
        CHECK_STR(field_value(x, "muc#roomconfig_roomname"), "Cave");
        CHECK(field_value(x, "muc#roomconfig_roomdesc") == NULL);
    }
    drop_out(&out);

    /* Bob joins the persistent open room. */
    join_ok(&f, &f.bob_r1, "room@conference.example.test", "n2", &out);
    drop_out(&out);

    /* Invalid submits leave the configuration unchanged. */
    for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        submit_owner_iq(xml, sizeof xml, "bad", "room@conference.example.test",
                        bad[i].fields);
        CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
        expect_iq_err(&out, &f.alice_r1, "bad", "modify", "bad-request",
                      "room@conference.example.test", 1);
        drop_out(&out);
    }
    /* roomname too long (> 1024 bytes). */
    memset(big, 'a', 1025);
    big[1025] = '\0';
    snprintf(xml, sizeof xml,
             "<iq type='set' id='bad' to='room@conference.example.test'>"
             "<query xmlns='http://jabber.org/protocol/muc#owner'>"
             "<x xmlns='jabber:x:data' type='submit'>" MUC_FORM_TYPE
             "<field var='muc#roomconfig_roomname'><value>%s</value>"
             "</field></x></query></iq>",
             big);
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "bad", "modify", "bad-request",
                  "room@conference.example.test", 1);
    drop_out(&out);
    /* missing FORM_TYPE on active reconfigure. */
    submit_owner_iq(xml, sizeof xml, "bad", "room@conference.example.test",
                    "<field var='muc#roomconfig_persistentroom'>"
                    "<value>1</value></field>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "bad", "modify", "bad-request",
                  "room@conference.example.test", 1);
    drop_out(&out);
    /* wrong x type / extra query child. */
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='set' id='bad' "
                    "to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                    "<x xmlns='jabber:x:data' type='form'>" MUC_FORM_TYPE
                    "</x></query></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "bad", "modify", "bad-request",
                  "room@conference.example.test", 1);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='set' id='bad' "
                    "to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                    "<x xmlns='jabber:x:data' type='submit'>" MUC_FORM_TYPE
                    "</x><foo/></query></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "bad", "modify", "bad-request",
                  "room@conference.example.test", 1);
    drop_out(&out);
    store_config_has(&f, "room@conference.example.test",
                     "muc#roomconfig_whois", "anyone");

    /* Reconfigure whois back to moderators: result, then 104+173 notices to
     * alice and bob. */
    submit_owner_iq(xml, sizeof xml, "r1", "room@conference.example.test",
                    MUC_FORM_TYPE
                    "<field var='muc#roomconfig_persistentroom'>"
                    "<value>1</value></field>"
                    "<field var='muc#roomconfig_whois'>"
                    "<value>moderators</value></field>"
                    "<field var='muc#roomconfig_maxusers'>"
                    "<value>50</value></field>"
                    "<field var='muc#roomconfig_roomname'>"
                    "<value>Cave</value></field>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    CHECK(out.count == 3);
    if (out.count == 3) {
        int alice_notice = 0;
        int bob_notice = 0;

        check_iq_ok(&out, 0, &f.alice_r1, "r1",
                    "room@conference.example.test");
        for (i = 1; i < 3; i++) {
            const sg_node *m = out.items[i].stanza;

            CHECK_STR(m->local, "message");
            CHECK_STR(sf_attr(m, "from"), "room@conference.example.test");
            CHECK_STR(sf_attr(m, "type"), "groupchat");
            CHECK(msg_has_code(m, 104));
            CHECK(msg_has_code(m, 173));
            CHECK(!msg_has_code(m, 172));
            if (strcmp(sf_attr(m, "to"), "alice@example.test/r1") == 0) {
                alice_notice = 1;
            }
            if (strcmp(sf_attr(m, "to"), "bob@example.test/r1") == 0) {
                bob_notice = 1;
            }
        }
        CHECK(alice_notice && bob_notice);
    }
    drop_out(&out);
    store_config_has(&f, "room@conference.example.test",
                     "muc#roomconfig_whois", "moderators");

    /* Reconfigure to whois=anyone: 172 notice. */
    submit_owner_iq(xml, sizeof xml, "r2", "room@conference.example.test",
                    MUC_FORM_TYPE
                    "<field var='muc#roomconfig_persistentroom'>"
                    "<value>1</value></field>"
                    "<field var='muc#roomconfig_whois'>"
                    "<value>anyone</value></field>"
                    "<field var='muc#roomconfig_maxusers'>"
                    "<value>50</value></field>"
                    "<field var='muc#roomconfig_roomname'>"
                    "<value>Cave</value></field>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    CHECK(out.count == 3);
    for (i = 1; i < out.count; i++) {
        CHECK(msg_has_code(out.items[i].stanza, 104));
        CHECK(msg_has_code(out.items[i].stanza, 172));
    }
    drop_out(&out);

    /* Give carol membership in the store, then switch to members-only: bob
     * (none) is removed with 322 and alice gets a notice. */
    {
        xmp_txn *tx = NULL;
        xmp_error err;

        xmp_error_clear(&err);
        CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx);
        if (tx) {
            CHECK(xmp_room_set_affiliation(tx,
                                           "room@conference.example.test",
                                           "carol@example.test",
                                           XMP_AFF_MEMBER, XMP_NICK_KEEP, NULL,
                                           &err) == XMP_OK);
            xmp_error_clear(&err);
            CHECK(xmp_commit(tx, &err) == XMP_OK);
        }
    }
    submit_owner_iq(xml, sizeof xml, "r3", "room@conference.example.test",
                    MUC_FORM_TYPE
                    "<field var='muc#roomconfig_persistentroom'>"
                    "<value>1</value></field>"
                    "<field var='muc#roomconfig_membersonly'>"
                    "<value>1</value></field>"
                    "<field var='muc#roomconfig_whois'>"
                    "<value>moderators</value></field>"
                    "<field var='muc#roomconfig_maxusers'>"
                    "<value>50</value></field>"
                    "<field var='muc#roomconfig_roomname'>"
                    "<value>Cave</value></field>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    CHECK(out.count == 4);
    if (out.count == 4) {
        const sg_node *rit;

        CHECK(out.items[1].conn == &f.conn_bob_r1);
        rit = check_pres(out.items[1].stanza,
                         "room@conference.example.test/n2",
                         "bob@example.test/r1", 1, "none", "none");
        CHECK(pres_has_code(out.items[1].stanza, 110));
        CHECK(pres_has_code(out.items[1].stanza, 322));
        /* whois=moderators: removed participant's self hides jid; moderator
         * alice sees bob's real JID. */
        CHECK(rit && sf_attr(rit, "jid") == NULL);
        CHECK(out.items[2].conn == &f.conn_alice_r1);
        rit = check_pres(out.items[2].stanza,
                         "room@conference.example.test/n2",
                         "alice@example.test/r1", 1, "none", "none");
        CHECK(pres_has_code(out.items[2].stanza, 322));
        CHECK(!pres_has_code(out.items[2].stanza, 110));
        CHECK(rit && sf_attr(rit, "jid") &&
              strcmp(sf_attr(rit, "jid"), "bob@example.test/r1") == 0);
        CHECK(out.items[3].conn == &f.conn_alice_r1);
        CHECK_STR(out.items[3].stanza->local, "message");
        CHECK(msg_has_code(out.items[3].stanza, 104));
    }
    drop_out(&out);
    CHECK(handle_presence(&f, &f.bob_r1,
                          "<presence to='room@conference.example.test/n2'>"
                          "<x xmlns='http://jabber.org/protocol/muc'/>"
                          "</presence>",
                          &out) == 0);
    expect_pres_error(&out, &f.bob_r1,
                      "room@conference.example.test/n2", NULL, "auth",
                      "registration-required");
    drop_out(&out);

    /* Carol joins (member) then room becomes moderated: carol gets a role
     * change presence (visitor) and both occupants get 104 notices. */
    join_ok(&f, &f.carol_r1, "room@conference.example.test", "c1", &out);
    drop_out(&out);
    submit_owner_iq(xml, sizeof xml, "r4", "room@conference.example.test",
                    MUC_FORM_TYPE
                    "<field var='muc#roomconfig_persistentroom'>"
                    "<value>1</value></field>"
                    "<field var='muc#roomconfig_membersonly'>"
                    "<value>1</value></field>"
                    "<field var='muc#roomconfig_moderatedroom'>"
                    "<value>1</value></field>"
                    "<field var='muc#roomconfig_whois'>"
                    "<value>moderators</value></field>"
                    "<field var='muc#roomconfig_maxusers'>"
                    "<value>50</value></field>"
                    "<field var='muc#roomconfig_roomname'>"
                    "<value>Cave</value></field>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    CHECK(out.count == 5);
    if (out.count == 5) {
        int carol_role_pres = 0;

        check_iq_ok(&out, 0, &f.alice_r1, "r4",
                    "room@conference.example.test");
        for (i = 1; i < out.count; i++) {
            const sg_node *s = out.items[i].stanza;

            if (strcmp(s->local, "presence") == 0) {
                const sg_node *item = check_pres(
                    s, "room@conference.example.test/c1",
                    sf_attr(s, "to"), 0, "member", "visitor");

                if (item) {
                    carol_role_pres++;
                }
            } else {
                CHECK_STR(s->local, "message");
                CHECK(msg_has_code(s, 104));
            }
        }
        CHECK(carol_role_pres == 2);
    }
    drop_out(&out);

    /* Active cancel: result only, no change. */
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='set' id='c2' "
                    "to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                    "<x xmlns='jabber:x:data' type='cancel'/>"
                    "</query></iq>",
                    &out) == 0);
    CHECK(out.count == 1);
    check_iq_ok(&out, 0, &f.alice_r1, "c2",
                "room@conference.example.test");
    drop_out(&out);
    store_config_has(&f, "room@conference.example.test",
                     "muc#roomconfig_moderatedroom", "1");

    /* Non-owner destroy forbidden; destroy with password rejected. */
    CHECK(handle_iq(&f, &f.carol_r1,
                    "<iq type='set' id='d0' "
                    "to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                    "<destroy/></query></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.carol_r1, "d0", "auth", "forbidden",
                  "room@conference.example.test", 1);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='set' id='d1' "
                    "to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                    "<destroy><password>x</password></destroy></query></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "d1", "modify", "bad-request",
                  "room@conference.example.test", 1);
    drop_out(&out);
    fixture_destroy(&f);

    /* Zero-occupant persistent room reconfigured to non-persistent is
     * destroyed immediately. */
    if (fixture_init(&f) != 0) {
        return;
    }
    join_ok(&f, &f.alice_r1, "persist@conference.example.test", "n1", &out);
    drop_out(&out);
    submit_owner_iq(xml, sizeof xml, "p1", "persist@conference.example.test",
                    MUC_FORM_TYPE
                    "<field var='muc#roomconfig_persistentroom'>"
                    "<value>1</value></field>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    drop_out(&out);
    CHECK(handle_presence(&f, &f.alice_r1,
                          "<presence type='unavailable' "
                          "to='persist@conference.example.test/n1'/>",
                          &out) == 0);
    CHECK(out.count == 1);
    drop_out(&out);
    CHECK(mdg_muc_room_exists(&f.muc, "persist@conference.example.test") ==
          1);
    CHECK(mdg_muc_occupant_count(&f.muc,
                                 "persist@conference.example.test") == 0);
    submit_owner_iq(xml, sizeof xml, "p2", "persist@conference.example.test",
                    MUC_FORM_TYPE
                    "<field var='muc#roomconfig_persistentroom'>"
                    "<value>0</value></field>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    CHECK(out.count == 1);
    check_iq_ok(&out, 0, &f.alice_r1, "p2",
                "persist@conference.example.test");
    drop_out(&out);
    CHECK(mdg_muc_room_exists(&f.muc, "persist@conference.example.test") ==
          0);
    CHECK(store_room_exists(f.store, "persist@conference.example.test",
                            &found) == 0);
    CHECK(!found);
    fixture_destroy(&f);
}

/* ---- message test helpers ----------------------------------------------- */

static int handle_message(fixture *f, const mdg_session *sender,
                          const char *xml, mdg_out *out)
{
    return handle_fn_xml(&f->muc, sender, xml, mdg_muc_handle_message, out);
}

static int sg_count_children(const sg_node *n, const char *ns,
                             const char *local)
{
    size_t i;
    int count = 0;

    if (!n) {
        return 0;
    }
    for (i = 0; i < n->child_count; i++) {
        const sg_node *c = &n->children[i];

        if (is_ns(c->ns, ns) && c->local && strcmp(c->local, local) == 0) {
            count++;
        }
    }
    return count;
}

static const sg_node *sg_nth_child(const sg_node *n, const char *ns,
                                   const char *local, int nth)
{
    size_t i;

    if (!n) {
        return NULL;
    }
    for (i = 0; i < n->child_count; i++) {
        const sg_node *c = &n->children[i];

        if (is_ns(c->ns, ns) && c->local && strcmp(c->local, local) == 0) {
            if (nth == 0) {
                return c;
            }
            nth--;
        }
    }
    return NULL;
}

static const sp_node *sp_child_ns(const sp_node *n, const char *ns,
                                  const char *local, int nth)
{
    size_t i;

    if (!n) {
        return NULL;
    }
    for (i = 0; i < n->child_count; i++) {
        const sp_node *c = &n->children[i];
        const char *cns = c->ns ? c->ns : "";

        if (strcmp(cns, ns) == 0 && c->local &&
            strcmp(c->local, local) == 0) {
            if (nth == 0) {
                return c;
            }
            nth--;
        }
    }
    return NULL;
}

static void fetch_archive(fixture *f, const char *archive,
                          xmp_archive_page *page)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_archive_query q;

    memset(page, 0, sizeof *page);
    memset(&q, 0, sizeof q);
    q.include_groupchat = XMP_GC_NONE;
    q.limit = 100;
    xmp_error_clear(&err);
    if (xmp_read_begin(f->store, &tx, &err) != XMP_OK || !tx) {
        CHECK(0);
        return;
    }
    xmp_error_clear(&err);
    CHECK(xmp_page(tx, archive, &q, page, &err) == XMP_OK);
    xmp_rollback(tx);
}

static void get_room_archive(fixture *f, const char *room_bare,
                             char *out, size_t cap)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_room r;
    bool found = false;

    memset(&r, 0, sizeof r);
    out[0] = '\0';
    xmp_error_clear(&err);
    if (xmp_read_begin(f->store, &tx, &err) != XMP_OK || !tx) {
        CHECK(0);
        return;
    }
    xmp_error_clear(&err);
    CHECK(xmp_room_get(tx, room_bare, &r, &found, &err) == XMP_OK);
    CHECK(found);
    if (found && r.archive) {
        snprintf(out, cap, "%s", r.archive);
    }
    xmp_room_free(&r);
    xmp_rollback(tx);
}

static int parse_sp_blob(const xmp_archived_message *row, sp_node **out)
{
    *out = NULL;
    if (!row->stanza.data || row->stanza.len == 0) {
        return -1;
    }
    return mdg_sp_parse_stanza(row->stanza.data, row->stanza.len, out) ==
                   MDG_SG_OK &&
           *out
               ? 0
               : -1;
}

static void drop_room_setup(fixture *f, mdg_out *out, const char *room,
                            const char *owner_bare, const field_pair *fields,
                            size_t nfields)
{
    CHECK(seed_room_raw(f->store, room, owner_bare,
                        (int64_t)xp_wall_ms(), MDG_MUC_LOCK_TIMEOUT_MS, fields,
                        nfields, 1) == 0);
    CHECK(mdg_muc_restore(&f->muc) == 0);
    join_ok(f, &f->alice_r1, room, "n1", out);
    drop_out(out);
    join_ok(f, &f->bob_r1, room, "n2", out);
    drop_out(out);
}

/* ---- message tests ------------------------------------------------------ */

static void test_groupchat_archive_and_mirrors(void)
{
    fixture f;
    mdg_out out;
    static const field_pair persist[] = {
        { "muc#roomconfig_persistentroom", "1" },
    };
    static const field_pair anon[] = {
        { "muc#roomconfig_persistentroom", "1" },
        { "muc#roomconfig_whois", "anyone" },
    };
    const char *room = "room@conference.example.test";
    char archive[1024];
    char radir[64];
    char bdir[64];
    xmp_archive_page page;
    const sg_node *m0;
    const sg_node *m1;
    const sg_node *sid;
    const sg_node *body;
    const sg_node *x;
    const sg_node *item;
    sp_node *sp = NULL;

    if (fixture_init(&f) != 0) {
        return;
    }
    drop_room_setup(&f, &out, room, "owner@example.test", persist, 1);
    get_room_archive(&f, room, archive, sizeof archive);

    CHECK(handle_message(&f, &f.alice_r1,
                         "<message to='room@conference.example.test' "
                         "type='groupchat' id='m1'>"
                         "<body>hello</body>"
                         "<stanza-id xmlns='urn:xmpp:sid:0' id='client' "
                         "by='room@conference.example.test'/>"
                         "<x xmlns='http://jabber.org/protocol/muc#user'>"
                         "<item/></x></message>",
                         &out) == 0);
    CHECK(out.count == 2);
    if (out.count != 2) {
        drop_out(&out);
        fixture_destroy(&f);
        return;
    }
    CHECK(out.items[0].conn == &f.conn_alice_r1);
    CHECK(out.items[1].conn == &f.conn_bob_r1);
    m0 = out.items[0].stanza;
    m1 = out.items[1].stanza;
    CHECK_STR(m0->local, "message");
    CHECK_STR(sf_attr(m0, "from"), "room@conference.example.test/n1");
    CHECK_STR(sf_attr(m0, "to"), "alice@example.test/r1");
    CHECK_STR(sf_attr(m0, "type"), "groupchat");
    CHECK_STR(sf_attr(m0, "id"), "m1");
    CHECK_STR(sf_attr(m1, "to"), "bob@example.test/r1");
    CHECK_STR(sf_attr(m1, "from"), "room@conference.example.test/n1");
    body = sf_child(m0, "jabber:client", "body");
    CHECK(body && strcmp(body->text ? body->text : "", "hello") == 0);
    CHECK(sg_count_children(m0, "http://jabber.org/protocol/muc#user", "x") ==
          0);
    CHECK(sg_count_children(m0, "urn:xmpp:sid:0", "stanza-id") == 2);
    CHECK(sg_count_children(m1, "urn:xmpp:sid:0", "stanza-id") == 2);
    sid = sg_nth_child(m0, "urn:xmpp:sid:0", "stanza-id", 0);
    CHECK(sid && sf_attr(sid, "by") &&
          strcmp(sf_attr(sid, "by"), room) == 0);
    CHECK(sid && sf_attr(sid, "id") &&
          strcmp(sf_attr(sid, "id"), "client") != 0);
    {
        const sg_node *sid2 =
            sg_nth_child(m0, "urn:xmpp:sid:0", "stanza-id", 1);
        const sg_node *b_sid1 =
            sg_nth_child(m1, "urn:xmpp:sid:0", "stanza-id", 1);

        CHECK(sid2 && sf_attr(sid2, "by") &&
              strcmp(sf_attr(sid2, "by"), "alice@example.test") == 0);
        CHECK(sid2 && sf_attr(sid2, "id") && sf_attr(sid, "id") &&
              strcmp(sf_attr(sid2, "id"), sf_attr(sid, "id")) != 0);
        CHECK(b_sid1 && sf_attr(b_sid1, "by") &&
              strcmp(sf_attr(b_sid1, "by"), "bob@example.test") == 0);
        CHECK(b_sid1 && sf_attr(b_sid1, "id") && sf_attr(sid2, "id") &&
              strcmp(sf_attr(b_sid1, "id"), sf_attr(sid2, "id")) != 0);
        /* The room uid is the same on both copies. */
        {
            const sg_node *b_room =
                sg_nth_child(m1, "urn:xmpp:sid:0", "stanza-id", 0);

            CHECK(b_room && sf_attr(b_room, "id") && sf_attr(sid, "id") &&
                  strcmp(sf_attr(b_room, "id"), sf_attr(sid, "id")) == 0);
        }
    }

    /* Store: room archive row (room blob without the wire `to`) and one
     * mirror row per occupant bare. */
    fetch_archive(&f, archive, &page);
    CHECK(page.count == 1);
    if (page.count == 1) {
        char room_uid[XMP_UID_BUF];

        snprintf(room_uid, sizeof room_uid, "%s",
                 sf_attr(sg_nth_child(m0, "urn:xmpp:sid:0", "stanza-id", 0),
                         "id"));
        CHECK_STR(page.items[0].uid, room_uid);
        CHECK_STR(page.items[0].with_jid, "alice@example.test");
        CHECK_STR(page.items[0].body, "hello");
        CHECK(parse_sp_blob(&page.items[0], &sp) == 0);
        if (sp) {
            CHECK(sp_child_ns(sp, "urn:xmpp:sid:0", "stanza-id", 1) == NULL);
            CHECK(sp_child_ns(sp, "urn:xmpp:sid:0", "stanza-id", 0) != NULL);
            CHECK(mdg_sp_attr(sp, "to") == NULL);
            CHECK_STR(mdg_sp_attr(sp, "from"), "room@conference.example.test/n1");
            CHECK_STR(mdg_sp_attr(sp, "type"), "groupchat");
            mdg_sp_free(sp);
            sp = NULL;
        }
    }
    xmp_archive_page_free(&page);

    snprintf(radir, sizeof radir, "%s", "alice@example.test");
    snprintf(bdir, sizeof bdir, "%s", "bob@example.test");
    fetch_archive(&f, radir, &page);
    CHECK(page.count == 1);
    if (page.count == 1) {
        const sg_node *leaf_sid =
            sg_nth_child(m0, "urn:xmpp:sid:0", "stanza-id", 1);
        char leaf_uid[XMP_UID_BUF];

        snprintf(leaf_uid, sizeof leaf_uid, "%s", sf_attr(leaf_sid, "id"));
        CHECK_STR(page.items[0].uid, leaf_uid);
        CHECK_STR(page.items[0].with_jid, room);
        CHECK_STR(page.items[0].body, "hello");
        CHECK(parse_sp_blob(&page.items[0], &sp) == 0);
        if (sp) {
            CHECK(mdg_sp_attr(sp, "to") == NULL);
            CHECK(sp_child_ns(sp, "urn:xmpp:sid:0", "stanza-id", 1) != NULL);
            mdg_sp_free(sp);
            sp = NULL;
        }
    }
    xmp_archive_page_free(&page);
    fetch_archive(&f, bdir, &page);
    CHECK(page.count == 1);
    if (page.count == 1) {
        const sg_node *leaf_sid =
            sg_nth_child(m1, "urn:xmpp:sid:0", "stanza-id", 1);
        char leaf_uid[XMP_UID_BUF];

        snprintf(leaf_uid, sizeof leaf_uid, "%s", sf_attr(leaf_sid, "id"));
        CHECK_STR(page.items[0].uid, leaf_uid);
        CHECK_STR(page.items[0].with_jid, room);
    }
    xmp_archive_page_free(&page);
    drop_out(&out);

    /* Same bare joined with two nicks: one mirror row, same leaf uid on both
     * sessions. */
    join_ok(&f, &f.carol_r1, room, "c1", &out);
    drop_out(&out);
    {
        mdg_session carol2;
        int conn2 = 0;

        make_session(&carol2, "carol", "example.test", "r2", &conn2);
        join_ok(&f, &carol2, room, "c2", &out);
        drop_out(&out);
        CHECK(handle_message(&f, &f.alice_r1,
                             "<message to='room@conference.example.test' "
                             "type='groupchat' id='m2'><body>two</body>"
                             "</message>",
                             &out) == 0);
        CHECK(out.count == 4);
        if (out.count == 4) {
            const sg_node *c1_sid = NULL;
            const sg_node *c2_sid = NULL;
            size_t i;

            for (i = 0; i < out.count; i++) {
                const sg_node *s = out.items[i].stanza;

                if (out.items[i].conn == &f.conn_carol_r1) {
                    c1_sid = sg_nth_child(s, "urn:xmpp:sid:0", "stanza-id",
                                          1);
                } else if (out.items[i].conn == &conn2) {
                    c2_sid = sg_nth_child(s, "urn:xmpp:sid:0", "stanza-id",
                                          1);
                }
            }
            CHECK(c1_sid && c2_sid);
            if (c1_sid && c2_sid) {
                CHECK_STR(sf_attr(c1_sid, "id"), sf_attr(c2_sid, "id"));
                CHECK_STR(sf_attr(c1_sid, "by"), "carol@example.test");
                CHECK_STR(sf_attr(c2_sid, "by"), "carol@example.test");
            }
        }
        drop_out(&out);
        fetch_archive(&f, "carol@example.test", &page);
        CHECK(page.count == 1);
        xmp_archive_page_free(&page);
        fetch_archive(&f, archive, &page);
        CHECK(page.count == 2);
        xmp_archive_page_free(&page);
    }
    fixture_destroy(&f);

    /* Non-anonymous room: x item with real JID before the room stanza-id. */
    if (fixture_init(&f) != 0) {
        return;
    }
    drop_room_setup(&f, &out, room, "owner@example.test", anon, 2);
    CHECK(handle_message(&f, &f.alice_r1,
                         "<message to='room@conference.example.test' "
                         "type='groupchat' id='a1'><body>hi</body>"
                         "<x xmlns='http://jabber.org/protocol/muc#user'>"
                         "<item/></x></message>",
                         &out) == 0);
    CHECK(out.count == 2);
    if (out.count == 2) {
        m0 = out.items[0].stanza;
        CHECK(sg_count_children(m0, "http://jabber.org/protocol/muc#user",
                                "x") == 1);
        x = sf_child(m0, "http://jabber.org/protocol/muc#user", "x");
        item = x ? sf_child(x, "http://jabber.org/protocol/muc#user",
                            "item") : NULL;
        CHECK(item != NULL);
        CHECK_STR(item ? sf_attr(item, "jid") : NULL,
                  "alice@example.test/r1");
        CHECK_STR(item ? sf_attr(item, "affiliation") : NULL, "none");
        CHECK_STR(item ? sf_attr(item, "role") : NULL, "participant");
        CHECK(sg_count_children(m0, "urn:xmpp:sid:0", "stanza-id") == 2);
        /* x must precede the stanza-ids. */
        CHECK(m0->child_count >= 4);
        if (m0->child_count >= 4) {
            CHECK_STR(m0->children[m0->child_count - 3].local, "x");
            CHECK_STR(m0->children[m0->child_count - 2].local, "stanza-id");
            CHECK_STR(m0->children[m0->child_count - 1].local, "stanza-id");
        }
    }
    drop_out(&out);
    fixture_destroy(&f);
}

static void test_groupchat_plain_and_stripping(void)
{
    fixture f;
    mdg_out out;
    static const field_pair persist[] = {
        { "muc#roomconfig_persistentroom", "1" },
    };
    static const field_pair moderated[] = {
        { "muc#roomconfig_persistentroom", "1" },
        { "muc#roomconfig_moderatedroom", "1" },
    };
    const char *room = "room@conference.example.test";
    char archive[1024];
    xmp_archive_page page;
    const sg_node *m0;
    const sg_node *ext;

    if (fixture_init(&f) != 0) {
        return;
    }
    drop_room_setup(&f, &out, room, "owner@example.test", persist, 1);
    get_room_archive(&f, room, archive, sizeof archive);

    /* Body-less non-subject groupchat: reflected, stripped, not archived. */
    CHECK(handle_message(&f, &f.alice_r1,
                         "<message to='room@conference.example.test' "
                         "type='groupchat' id='p1'>"
                         "<x xmlns='urn:test:ext'><y xmlns='urn:test:ext'/>"
                         "</x>"
                         "<stanza-id xmlns='urn:xmpp:sid:0' id='c' "
                         "by='room@conference.example.test'/>"
                         "</message>",
                         &out) == 0);
    CHECK(out.count == 2);
    if (out.count == 2) {
        m0 = out.items[0].stanza;
        CHECK_STR(sf_attr(m0, "from"), "room@conference.example.test/n1");
        CHECK_STR(sf_attr(m0, "type"), "groupchat");
        CHECK(sg_count_children(m0, "urn:xmpp:sid:0", "stanza-id") == 0);
        ext = sf_child(m0, "urn:test:ext", "x");
        CHECK(ext != NULL);
        CHECK(ext && sf_child(ext, "urn:test:ext", "y") != NULL);
    }
    drop_out(&out);
    fetch_archive(&f, archive, &page);
    CHECK(page.count == 0);
    xmp_archive_page_free(&page);
    fetch_archive(&f, "alice@example.test", &page);
    CHECK(page.count == 0);
    xmp_archive_page_free(&page);

    /* Error cases. */
    /* Non-occupant sender. */
    CHECK(handle_message(&f, &f.carol_r1,
                         "<message to='room@conference.example.test' "
                         "type='groupchat' id='e1'><body>x</body></message>",
                         &out) == 0);
    {
        const sg_node *iq = out.count == 1 ? out.items[0].stanza : NULL;

        CHECK(out.count == 1);
        CHECK(out.items[0].conn == &f.conn_carol_r1);
        CHECK(iq && strcmp(iq->local, "message") == 0);
        CHECK_STR(sf_attr(iq, "type"), "error");
        CHECK_STR(sf_attr(iq, "from"), room);
        CHECK_STR(sf_attr(iq, "id"), "e1");
        CHECK(sf_child(iq, "jabber:client", "body") == NULL);
        {
            const sg_node *err = sf_child(iq, "jabber:client", "error");

            CHECK(err && sf_attr(err, "type") &&
                  strcmp(sf_attr(err, "type"), "modify") == 0);
            CHECK(err && sf_child(err, STANZAS_NS, "not-acceptable") != NULL);
        }
    }
    drop_out(&out);

    /* Non-groupchat type to room bare. */
    CHECK(handle_message(&f, &f.alice_r1,
                         "<message to='room@conference.example.test' "
                         "type='chat' id='e2'><body>x</body></message>",
                         &out) == 0);
    {
        const sg_node *iq = out.count == 1 ? out.items[0].stanza : NULL;
        const sg_node *err = iq ? sf_child(iq, "jabber:client", "error")
                                : NULL;

        CHECK(out.count == 1);
        CHECK_STR(sf_attr(iq, "type"), "error");
        CHECK_STR(sf_attr(iq, "from"), room);
        CHECK(err && sf_attr(err, "type") &&
              strcmp(sf_attr(err, "type"), "modify") == 0);
        CHECK(err && sf_child(err, STANZAS_NS, "bad-request") != NULL);
    }
    drop_out(&out);

    /* Private message targets (room/nick). */
    CHECK(handle_message(&f, &f.alice_r1,
                         "<message to='room@conference.example.test/n2' "
                         "type='chat' id='e3'><body>x</body></message>",
                         &out) == 0);
    {
        const sg_node *iq = out.count == 1 ? out.items[0].stanza : NULL;
        const sg_node *err = iq ? sf_child(iq, "jabber:client", "error")
                                : NULL;

        CHECK(out.count == 1);
        CHECK_STR(sf_attr(iq, "from"),
                  "room@conference.example.test/n2");
        CHECK(err && sf_attr(err, "type") &&
              strcmp(sf_attr(err, "type"), "cancel") == 0);
        CHECK(err && sf_child(err, STANZAS_NS, "feature-not-implemented") !=
              NULL);
    }
    drop_out(&out);
    CHECK(handle_message(&f, &f.alice_r1,
                         "<message to='room@conference.example.test/n2' "
                         "type='groupchat' id='e4'><body>x</body></message>",
                         &out) == 0);
    {
        const sg_node *iq = out.count == 1 ? out.items[0].stanza : NULL;
        const sg_node *err = iq ? sf_child(iq, "jabber:client", "error")
                                : NULL;

        CHECK(out.count == 1);
        CHECK(err && sf_attr(err, "type") &&
              strcmp(sf_attr(err, "type"), "modify") == 0);
        CHECK(err && sf_child(err, STANZAS_NS, "bad-request") != NULL);
    }
    drop_out(&out);

    /* Wrong from. */
    CHECK(handle_message(&f, &f.alice_r1,
                         "<message from='bob@example.test/r1' "
                         "to='room@conference.example.test' type='groupchat' "
                         "id='e5'><body>x</body></message>",
                         &out) == 0);
    {
        const sg_node *iq = out.count == 1 ? out.items[0].stanza : NULL;
        const sg_node *err = iq ? sf_child(iq, "jabber:client", "error")
                                : NULL;

        CHECK(out.count == 1);
        CHECK(err && sf_attr(err, "type") &&
              strcmp(sf_attr(err, "type"), "auth") == 0);
        CHECK(err && sf_child(err, STANZAS_NS, "not-authorized") != NULL);
    }
    drop_out(&out);

    /* Oversize body -> resource-constraint, nothing reflected/archived. */
    {
        char *big = malloc(40000);
        char *xml = malloc(42000);

        CHECK(big && xml);
        if (big && xml) {
            memset(big, 'a', 34000);
            big[34000] = '\0';
            snprintf(xml, 42000,
                     "<message to='room@conference.example.test' "
                     "type='groupchat' id='e6'><body>%s</body></message>",
                     big);
            CHECK(handle_message(&f, &f.alice_r1, xml, &out) == 0);
            CHECK(out.count == 1);
            if (out.count == 1) {
                const sg_node *iq = out.items[0].stanza;
                const sg_node *err =
                    iq ? sf_child(iq, "jabber:client", "error") : NULL;

                CHECK(err && sf_attr(err, "type") &&
                      strcmp(sf_attr(err, "type"), "cancel") == 0);
                CHECK(err &&
                      sf_child(err, STANZAS_NS, "resource-constraint") !=
                          NULL);
            }
            drop_out(&out);
        }
        free(big);
        free(xml);
    }
    fixture_destroy(&f);

    /* Moderated room: visitor cannot send groupchat. */
    if (fixture_init(&f) != 0) {
        return;
    }
    drop_room_setup(&f, &out, room, "owner@example.test", moderated, 2);
    CHECK(handle_message(&f, &f.bob_r1,
                         "<message to='room@conference.example.test' "
                         "type='groupchat' id='v1'><body>x</body></message>",
                         &out) == 0);
    {
        const sg_node *iq = out.count == 1 ? out.items[0].stanza : NULL;
        const sg_node *ierr = iq ? sf_child(iq, "jabber:client", "error")
                                 : NULL;

        CHECK(out.count == 1);
        CHECK(ierr && sf_attr(ierr, "type") &&
              strcmp(sf_attr(ierr, "type"), "auth") == 0);
        CHECK(ierr && sf_child(ierr, STANZAS_NS, "forbidden") != NULL);
    }
    drop_out(&out);
    fixture_destroy(&f);
}

static void test_subject_changes(void)
{
    fixture f;
    mdg_out out;
    static const field_pair persist[] = {
        { "muc#roomconfig_persistentroom", "1" },
    };
    static const field_pair cs_persist[] = {
        { "muc#roomconfig_persistentroom", "1" },
        { "muc#roomconfig_changesubject", "1" },
    };
    static const field_pair mod_cs[] = {
        { "muc#roomconfig_persistentroom", "1" },
        { "muc#roomconfig_moderatedroom", "1" },
        { "muc#roomconfig_changesubject", "1" },
    };
    const char *room = "room@conference.example.test";
    char archive[1024];
    xmp_archive_page page;
    const sg_node *m0;
    const sg_node *m1;
    const sg_node *subj;
    const sg_node *delay;
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_room rr;
    bool found = false;

    if (fixture_init(&f) != 0) {
        return;
    }
    drop_room_setup(&f, &out, room, "alice@example.test", persist, 1);
    get_room_archive(&f, room, archive, sizeof archive);

    /* Default room: participant bob may not change subject. */
    CHECK(handle_message(&f, &f.bob_r1,
                         "<message to='room@conference.example.test' "
                         "type='groupchat' id='s0'><subject>Nope</subject>"
                         "</message>",
                         &out) == 0);
    {
        const sg_node *iq = out.count == 1 ? out.items[0].stanza : NULL;
        const sg_node *ierr = iq ? sf_child(iq, "jabber:client", "error")
                                 : NULL;

        CHECK(out.count == 1);
        CHECK(ierr && sf_attr(ierr, "type") &&
              strcmp(sf_attr(ierr, "type"), "auth") == 0);
        CHECK(ierr && sf_child(ierr, STANZAS_NS, "forbidden") != NULL);
    }
    drop_out(&out);

    /* Owner/moderator changes subject: broadcast with room stanza-id, no
     * mirror, archived, stored. */
    CHECK(handle_message(&f, &f.alice_r1,
                         "<message to='room@conference.example.test' "
                         "type='groupchat' id='s1'><subject>Topic</subject>"
                         "</message>",
                         &out) == 0);
    CHECK(out.count == 2);
    if (out.count == 2) {
        size_t i;

        for (i = 0; i < 2; i++) {
            m0 = out.items[i].stanza;

            CHECK_STR(m0->local, "message");
            CHECK_STR(sf_attr(m0, "from"),
                      "room@conference.example.test/n1");
            CHECK_STR(sf_attr(m0, "type"), "groupchat");
            subj = sf_child(m0, "jabber:client", "subject");
            CHECK(subj && subj->text && strcmp(subj->text, "Topic") == 0);
            CHECK(sg_count_children(m0, "urn:xmpp:sid:0", "stanza-id") == 1);
        }
        CHECK(out.items[0].conn == &f.conn_alice_r1);
        CHECK(out.items[1].conn == &f.conn_bob_r1);
    }
    drop_out(&out);
    memset(&rr, 0, sizeof rr);
    xmp_error_clear(&err);
    CHECK(xmp_read_begin(f.store, &tx, &err) == XMP_OK && tx);
    if (tx) {
        xmp_error_clear(&err);
        CHECK(xmp_room_get(tx, room, &rr, &found, &err) == XMP_OK);
        CHECK(found);
        CHECK(rr.subject && strcmp(rr.subject, "Topic") == 0);
        CHECK(rr.has_subject_changed_ts);
        xmp_room_free(&rr);
        xmp_rollback(tx);
    }
    fetch_archive(&f, archive, &page);
    CHECK(page.count == 1);
    if (page.count == 1) {
        sp_node *sp = NULL;

        CHECK_STR(page.items[0].with_jid, "alice@example.test");
        CHECK(page.items[0].body == NULL);
        CHECK(parse_sp_blob(&page.items[0], &sp) == 0);
        if (sp) {
            CHECK(sp_child_ns(sp, "jabber:client", "subject", 0) != NULL);
            CHECK(sp_child_ns(sp, "jabber:client", "body", 0) == NULL);
            mdg_sp_free(sp);
        }
    }
    xmp_archive_page_free(&page);
    fetch_archive(&f, "alice@example.test", &page);
    CHECK(page.count == 0);
    xmp_archive_page_free(&page);

    /* New joiner receives the subject with a delay stamp. */
    join_ok(&f, &f.carol_r1, room, "c1", &out);
    CHECK(out.count >= 1);
    if (out.count >= 1) {
        const sg_node *last = out.items[out.count - 1].stanza;

        CHECK_STR(last->local, "message");
        CHECK_STR(sf_attr(last, "from"), room);
        subj = sf_child(last, "jabber:client", "subject");
        CHECK(subj && subj->text && strcmp(subj->text, "Topic") == 0);
        delay = sf_child(last, "urn:xmpp:delay", "delay");
        CHECK(delay != NULL);
        CHECK_STR(delay ? sf_attr(delay, "from") : NULL, room);
        CHECK(delay && sf_attr(delay, "stamp") &&
              strlen(sf_attr(delay, "stamp")) == 20);
    }
    drop_out(&out);

    /* Empty subject clears it. */
    CHECK(handle_message(&f, &f.alice_r1,
                         "<message to='room@conference.example.test' "
                         "type='groupchat' id='s2'><subject/></message>",
                         &out) == 0);
    CHECK(out.count == 3);
    if (out.count == 3) {
        m1 = out.items[0].stanza;
        subj = sf_child(m1, "jabber:client", "subject");
        CHECK(subj != NULL);
        CHECK(!subj || subj->text == NULL || subj->text[0] == '\0');
    }
    drop_out(&out);
    memset(&rr, 0, sizeof rr);
    xmp_error_clear(&err);
    CHECK(xmp_read_begin(f.store, &tx, &err) == XMP_OK && tx);
    if (tx) {
        xmp_error_clear(&err);
        CHECK(xmp_room_get(tx, room, &rr, &found, &err) == XMP_OK);
        CHECK(found);
        CHECK(rr.subject == NULL || rr.subject[0] == '\0');
        xmp_room_free(&rr);
        xmp_rollback(tx);
    }
    fixture_destroy(&f);

    /* changesubject=1: participant bob may change the subject. */
    if (fixture_init(&f) != 0) {
        return;
    }
    drop_room_setup(&f, &out, room, "alice@example.test", cs_persist, 2);
    CHECK(handle_message(&f, &f.bob_r1,
                         "<message to='room@conference.example.test' "
                         "type='groupchat' id='s3'><subject>By Bob</subject>"
                         "</message>",
                         &out) == 0);
    CHECK(out.count == 2);
    drop_out(&out);
    fixture_destroy(&f);

    /* Moderated + changesubject: visitor still cannot set subject. */
    if (fixture_init(&f) != 0) {
        return;
    }
    drop_room_setup(&f, &out, room, "alice@example.test", mod_cs, 3);
    CHECK(handle_message(&f, &f.bob_r1,
                         "<message to='room@conference.example.test' "
                         "type='groupchat' id='s4'><subject>No</subject>"
                         "</message>",
                         &out) == 0);
    {
        const sg_node *iq = out.count == 1 ? out.items[0].stanza : NULL;
        const sg_node *ierr = iq ? sf_child(iq, "jabber:client", "error")
                                 : NULL;

        CHECK(out.count == 1);
        CHECK(ierr && sf_attr(ierr, "type") &&
              strcmp(sf_attr(ierr, "type"), "auth") == 0);
        CHECK(ierr && sf_child(ierr, STANZAS_NS, "forbidden") != NULL);
    }
    drop_out(&out);
    fixture_destroy(&f);
}

/* ---- admin test helpers ------------------------------------------------- */

static xmp_affiliation store_aff(fixture *f, const char *room,
                                 const char *bare)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_affiliation a = XMP_AFF_NONE;

    xmp_error_clear(&err);
    if (xmp_read_begin(f->store, &tx, &err) != XMP_OK || !tx) {
        return XMP_AFF_NONE;
    }
    xmp_error_clear(&err);
    (void)xmp_room_affiliation(tx, room, bare, &a, &err);
    xmp_rollback(tx);
    return a;
}

static void store_set_aff(fixture *f, const char *room, const char *bare,
                          xmp_affiliation aff, xmp_nick_action na,
                          const char *nick)
{
    xmp_txn *tx = NULL;
    xmp_error err;

    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f->store, &tx, &err) == XMP_OK && tx);
    if (tx) {
        xmp_error_clear(&err);
        CHECK(xmp_room_set_affiliation(tx, room, bare, aff, na, nick, &err) ==
              XMP_OK);
        xmp_error_clear(&err);
        CHECK(xmp_commit(tx, &err) == XMP_OK);
    }
}

static void admin_set_xml(char *buf, size_t cap, const char *id,
                          const char *room, const char *items)
{
    snprintf(buf, cap,
             "<iq type='set' id='%s' to='%s'>"
             "<query xmlns='http://jabber.org/protocol/muc#admin'>%s</query>"
             "</iq>",
             id, room, items);
}

static const sg_node *admin_result_query(const mdg_out *out, size_t idx,
                                         const mdg_session *sender,
                                         const char *id, const char *room)
{
    const sg_node *iq;

    CHECK(idx < out->count);
    if (idx >= out->count) {
        return NULL;
    }
    CHECK(out->items[idx].conn == sender->conn);
    iq = out->items[idx].stanza;
    check_iq_node(iq, "result", id, room, sender->full);
    return sf_child(iq, MDG_MUC_ADMIN_NS, "query");
}

static const sg_node *query_find_item(const sg_node *query, const char *attr,
                                      const char *value)
{
    size_t i;

    if (!query) {
        return NULL;
    }
    for (i = 0; i < query->child_count; i++) {
        const sg_node *it = &query->children[i];
        const char *v = sf_attr(it, attr);

        if (is_ns(it->ns, MDG_MUC_ADMIN_NS) && it->local &&
            strcmp(it->local, "item") == 0 && v && strcmp(v, value) == 0) {
            return it;
        }
    }
    return NULL;
}

static void test_affiliation_lists_and_changes(void)
{
    fixture f;
    mdg_out out;
    const char *room = "room@conference.example.test";
    static const field_pair persist[] = {
        { "muc#roomconfig_persistentroom", "1" },
    };
    const sg_node *q;
    const sg_node *it;
    const sg_node *err;
    size_t i;

    if (fixture_init(&f) != 0) {
        return;
    }
    CHECK(seed_room_raw(f.store, room, "alice@example.test",
                        (int64_t)xp_wall_ms(), MDG_MUC_LOCK_TIMEOUT_MS, persist,
                        1, 1) == 0);
    store_set_aff(&f, room, "bob@example.test", XMP_AFF_ADMIN,
                  XMP_NICK_KEEP, NULL);
    store_set_aff(&f, room, "carol@example.test", XMP_AFF_MEMBER, XMP_NICK_SET,
                  "nC");
    store_set_aff(&f, room, "erin@example.test", XMP_AFF_OUTCAST,
                  XMP_NICK_KEEP, NULL);
    CHECK(mdg_muc_restore(&f.muc) == 0);
    join_ok(&f, &f.alice_r1, room, "nA", &out);
    drop_out(&out);
    join_ok(&f, &f.bob_r1, room, "nB", &out);
    drop_out(&out);
    join_ok(&f, &f.carol_r1, room, "nC", &out);
    drop_out(&out);

    /* Affiliation lists: member list sorted by jid, nick when reserved. */
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='set' id='m0' to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                    "<item affiliation='member' jid='dave@example.test'/>"
                    "</query></iq>",
                    &out) == 0);
    CHECK(out.count == 1);
    check_iq_ok(&out, 0, &f.alice_r1, "m0", room);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.bob_r1,
                    "<iq type='get' id='g1' to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                    "<item affiliation='member'/></query></iq>",
                    &out) == 0);
    CHECK(out.count == 1);
    q = admin_result_query(&out, 0, &f.bob_r1, "g1", room);
    CHECK(q && q->child_count == 2);
    if (q && q->child_count == 2) {
        it = &q->children[0];
        CHECK_STR(sf_attr(it, "jid"), "carol@example.test");
        CHECK_STR(sf_attr(it, "affiliation"), "member");
        CHECK_STR(sf_attr(it, "nick"), "nC");
        it = &q->children[1];
        CHECK_STR(sf_attr(it, "jid"), "dave@example.test");
        CHECK_STR(sf_attr(it, "affiliation"), "member");
        CHECK(sf_attr(it, "nick") == NULL);
    }
    drop_out(&out);

    /* Owner / admin / outcast lists. */
    CHECK(handle_iq(&f, &f.bob_r1,
                    "<iq type='get' id='g2' to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                    "<item affiliation='owner'/></query></iq>",
                    &out) == 0);
    q = admin_result_query(&out, 0, &f.bob_r1, "g2", room);
    CHECK(q && q->child_count == 1);
    if (q && q->child_count == 1) {
        CHECK_STR(sf_attr(&q->children[0], "jid"), "alice@example.test");
    }
    drop_out(&out);
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='get' id='g3' to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                    "<item affiliation='outcast'/></query></iq>",
                    &out) == 0);
    q = admin_result_query(&out, 0, &f.alice_r1, "g3", room);
    CHECK(q && q->child_count == 1);
    if (q && q->child_count == 1) {
        CHECK_STR(sf_attr(&q->children[0], "jid"), "erin@example.test");
    }
    drop_out(&out);

    /* Non-admin forbidden; invalid list queries bad-request. */
    CHECK(handle_iq(&f, &f.carol_r1,
                    "<iq type='get' id='g4' to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                    "<item affiliation='member'/></query></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.carol_r1, "g4", "auth", "forbidden", room, 1);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='get' id='g5' to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                    "<item affiliation='none'/></query></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "g5", "modify", "bad-request", room, 1);
    drop_out(&out);

    /* Role list: alice moderator sees carol as participant. */
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='get' id='g6' to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                    "<item role='participant'/></query></iq>",
                    &out) == 0);
    q = admin_result_query(&out, 0, &f.alice_r1, "g6", room);
    CHECK(q && q->child_count == 1);
    if (q && q->child_count == 1) {
        CHECK_STR(sf_attr(&q->children[0], "nick"), "nC");
        CHECK_STR(sf_attr(&q->children[0], "role"), "participant");
        CHECK_STR(sf_attr(&q->children[0], "affiliation"), "member");
        CHECK_STR(sf_attr(&q->children[0], "jid"), "carol@example.test/r1");
    }
    drop_out(&out);

    /* Grant membership with a reserved nick to a non-occupant. */
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='set' id='m1' to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                    "<item affiliation='member' jid='dave@example.test' "
                    "nick='Dave'/></query></iq>",
                    &out) == 0);
    CHECK(out.count == 1);
    check_iq_ok(&out, 0, &f.alice_r1, "m1", room);
    drop_out(&out);
    CHECK(store_aff(&f, room, "dave@example.test") == XMP_AFF_MEMBER);

    /* dave must use his reserved nick. */
    {
        mdg_session dave;
        int conn_d = 0;

        make_session(&dave, "dave", "example.test", "r1", &conn_d);
        CHECK(handle_presence(&f, &dave,
                              "<presence to='room@conference.example.test/Other'>"
                              "<x xmlns='http://jabber.org/protocol/muc'/>"
                              "</presence>",
                              &out) == 0);
        expect_pres_error(&out, &dave,
                          "room@conference.example.test/Other", NULL, "cancel",
                          "not-acceptable");
        drop_out(&out);
    }

    /* Hierarchy errors. */
    CHECK(handle_iq(&f, &f.bob_r1,
                    "<iq type='set' id='e1' to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                    "<item affiliation='admin' jid='dave@example.test'/>"
                    "</query></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.bob_r1, "e1", "auth", "forbidden", room, 1);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.bob_r1,
                    "<iq type='set' id='e2' to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                    "<item affiliation='outcast' jid='alice@example.test'/>"
                    "</query></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.bob_r1, "e2", "cancel", "not-allowed", room, 1);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='set' id='e3' to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                    "<item affiliation='outcast' jid='alice@example.test'/>"
                    "</query></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "e3", "cancel", "conflict", room, 1);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='set' id='e4' to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                    "<item affiliation='none' jid='alice@example.test'/>"
                    "</query></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "e4", "cancel", "conflict", room, 1);
    drop_out(&out);

    /* Malformed items. */
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='set' id='e5' to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                    "<item affiliation='member' jid='dave@example.test/r1'/>"
                    "</query></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "e5", "modify", "bad-request", room, 1);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='set' id='e6' to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                    "<item affiliation='outcast' jid='dave@example.test' "
                    "nick='x'/></query></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "e6", "modify", "bad-request", room, 1);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='set' id='e7' to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                    "<item affiliation='boss' jid='dave@example.test'/>"
                    "</query></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "e7", "modify", "bad-request", room, 1);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='set' id='e8' to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                    "<item affiliation='member' jid='dave@example.test'/>"
                    "<item affiliation='none' jid='dave@example.test'/>"
                    "</query></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "e8", "modify", "bad-request", room, 1);
    drop_out(&out);

    /* Multi-item all-or-nothing: valid ban of dave + forbidden admin grant by
     * bob; dave stays member. */
    CHECK(handle_iq(&f, &f.bob_r1,
                    "<iq type='set' id='e9' to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                    "<item affiliation='outcast' jid='dave@example.test'/>"
                    "<item affiliation='admin' jid='carol@example.test'/>"
                    "</query></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.bob_r1, "e9", "auth", "forbidden", room, 1);
    drop_out(&out);
    CHECK(store_aff(&f, room, "dave@example.test") == XMP_AFF_MEMBER);

    /* Ban an occupant: result IQ, self unavailable 110+301, then remaining
     * occupants with 301. */
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='set' id='b1' to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                    "<item affiliation='outcast' jid='carol@example.test'>"
                    "<reason>bye</reason></item></query></iq>",
                    &out) == 0);
    CHECK(out.count == 4);
    if (out.count == 4) {
        const sg_node *item2;

        check_iq_ok(&out, 0, &f.alice_r1, "b1", room);
        CHECK(out.items[1].conn == &f.conn_carol_r1);
        item2 = check_pres(out.items[1].stanza, "room@conference.example.test/nC",
                           "carol@example.test/r1", 1, "outcast", "none");
        CHECK(pres_has_code(out.items[1].stanza, 301));
        CHECK(!pres_has_code(out.items[1].stanza, 110));
        CHECK(item2 && sf_child(item2, MDG_MUC_USER_NS, "reason") != NULL);
        /* whois=moderators: self (participant) hides jid; moderator
         * recipients see the banned occupant's real JID. */
        CHECK(item2 && sf_attr(item2, "jid") == NULL);
        CHECK(out.items[2].conn == &f.conn_alice_r1);
        it = check_pres(out.items[2].stanza,
                        "room@conference.example.test/nC",
                        "alice@example.test/r1", 1, "outcast", "none");
        CHECK(pres_has_code(out.items[2].stanza, 301));
        CHECK(it && sf_attr(it, "jid") &&
              strcmp(sf_attr(it, "jid"), "carol@example.test/r1") == 0);
        CHECK(out.items[3].conn == &f.conn_bob_r1);
        it = check_pres(out.items[3].stanza,
                        "room@conference.example.test/nC",
                        "bob@example.test/r1", 1, "outcast", "none");
        CHECK(pres_has_code(out.items[3].stanza, 301));
        CHECK(it && sf_attr(it, "jid") &&
              strcmp(sf_attr(it, "jid"), "carol@example.test/r1") == 0);
    }
    drop_out(&out);
    CHECK(store_aff(&f, room, "carol@example.test") == XMP_AFF_OUTCAST);
    CHECK(mdg_muc_occupant_count(&f.muc, room) == 2);
    CHECK(handle_presence(&f, &f.carol_r1,
                          "<presence to='room@conference.example.test/nC2'>"
                          "<x xmlns='http://jabber.org/protocol/muc'/>"
                          "</presence>",
                          &out) == 0);
    expect_pres_error(&out, &f.carol_r1,
                      "room@conference.example.test/nC2", NULL, "auth",
                      "forbidden");
    drop_out(&out);

    /* Occupant affiliation change (owner demotes admin bob to member):
     * result IQ then presence updates to each occupant (110 on bob's copy). */
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='set' id='a1' to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                    "<item affiliation='member' jid='bob@example.test'/>"
                    "</query></iq>",
                    &out) == 0);
    CHECK(out.count == 3);
    if (out.count == 3) {
        const sg_node *p;

        check_iq_ok(&out, 0, &f.alice_r1, "a1", room);
        CHECK(out.items[1].conn == &f.conn_alice_r1);
        it = check_pres(out.items[1].stanza,
                        "room@conference.example.test/nB",
                        "alice@example.test/r1", 0, "member", "participant");
        CHECK(it && sf_attr(it, "jid") &&
              strcmp(sf_attr(it, "jid"), "bob@example.test/r1") == 0);
        CHECK(out.items[2].conn == &f.conn_bob_r1);
        it = check_pres(out.items[2].stanza,
                        "room@conference.example.test/nB",
                        "bob@example.test/r1", 0, "member", "participant");
        CHECK(it && sf_attr(it, "jid") == NULL);
        p = out.items[2].stanza;
        CHECK(pres_has_code(p, 110));
    }
    drop_out(&out);
    CHECK(store_aff(&f, room, "bob@example.test") == XMP_AFF_MEMBER);
    /* Bob lost admin privileges. */
    CHECK(handle_iq(&f, &f.bob_r1,
                    "<iq type='get' id='g7' to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                    "<item affiliation='member'/></query></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.bob_r1, "g7", "auth", "forbidden", room, 1);
    drop_out(&out);
    (void)err;
    (void)i;
    fixture_destroy(&f);
}

static void test_kick_ban_and_atomicity(void)
{
    fixture f;
    mdg_out out;
    char xml[2048];
    const char *room = "room@conference.example.test";
    static const field_pair persist[] = {
        { "muc#roomconfig_persistentroom", "1" },
    };
    const sg_node *iq;
    const sg_node *err;
    const sg_node *it;

    if (fixture_init(&f) != 0) {
        return;
    }
    drop_room_setup(&f, &out, room, "alice@example.test", persist, 1);
    join_ok(&f, &f.carol_r1, room, "n3", &out);
    drop_out(&out);

    /* Kick bob (n2): kicked unavailable, result IQ, remaining unavailables. */
    admin_set_xml(xml, sizeof xml, "k1", room,
                  "<item nick='n2' role='none'><reason>out</reason></item>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    CHECK(out.count == 4);
    if (out.count == 4) {
        check_pres(out.items[0].stanza, "room@conference.example.test/n2",
                   "bob@example.test/r1", 1, "none", "none");
        CHECK(pres_has_code(out.items[0].stanza, 110));
        CHECK(pres_has_code(out.items[0].stanza, 307));
        it = pres_item(out.items[0].stanza);
        CHECK(it && sf_child(it, MDG_MUC_USER_NS, "actor") &&
              strcmp(sf_attr(sf_child(it, MDG_MUC_USER_NS, "actor"), "nick"),
                     "n1") == 0);
        CHECK(it && sf_child(it, MDG_MUC_USER_NS, "reason") &&
              strcmp(sf_child(it, MDG_MUC_USER_NS, "reason")->text, "out") ==
                  0);
        /* whois=moderators: kicked participant's self-presence hides jid,
         * moderator alice sees bob's real JID, participant carol does not. */
        CHECK(it && sf_attr(it, "jid") == NULL);
        check_iq_ok(&out, 1, &f.alice_r1, "k1", room);
        CHECK(out.items[2].conn == &f.conn_alice_r1);
        it = check_pres(out.items[2].stanza,
                        "room@conference.example.test/n2",
                        "alice@example.test/r1", 1, "none", "none");
        CHECK(pres_has_code(out.items[2].stanza, 307));
        CHECK(!pres_has_code(out.items[2].stanza, 110));
        CHECK(it && sf_attr(it, "jid") &&
              strcmp(sf_attr(it, "jid"), "bob@example.test/r1") == 0);
        CHECK(out.items[3].conn == &f.conn_carol_r1);
        it = check_pres(out.items[3].stanza,
                        "room@conference.example.test/n2",
                        "carol@example.test/r1", 1, "none", "none");
        CHECK(it && sf_attr(it, "jid") == NULL);
    }
    drop_out(&out);
    CHECK(mdg_muc_occupant_count(&f.muc, room) == 2);

    /* Non-moderator cannot kick. */
    admin_set_xml(xml, sizeof xml, "k2", room,
                  "<item nick='n1' role='none'/>");
    CHECK(handle_iq(&f, &f.carol_r1, xml, &out) == 0);
    expect_iq_err(&out, &f.carol_r1, "k2", "auth", "forbidden", room, 1);
    drop_out(&out);
    /* Missing nick / self kick. */
    admin_set_xml(xml, sizeof xml, "k3", room,
                  "<item nick='nobody' role='none'/>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "k3", "cancel", "item-not-found", room,
                  1);
    drop_out(&out);
    admin_set_xml(xml, sizeof xml, "k4", room,
                  "<item nick='n1' role='none'/>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "k4", "cancel", "conflict", room, 1);
    drop_out(&out);

    /* Submitting a 'note' style unknown child is bad-request. */
    admin_set_xml(xml, sizeof xml, "k5", room,
                  "<item nick='n3' role='participant'><note>x</note></item>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "k5", "modify", "bad-request", room, 1);
    drop_out(&out);

    /* Mixed role + affiliation items -> bad-request. */
    admin_set_xml(xml, sizeof xml, "k6", room,
                  "<item nick='n3' role='participant'/>"
                  "<item affiliation='member' jid='dave@example.test'/>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "k6", "modify", "bad-request", room, 1);
    drop_out(&out);

    /* Carol (participant) still occupant; grant carol moderator then carol
     * cannot kick owner or demote owner. */
    admin_set_xml(xml, sizeof xml, "m1", room,
                  "<item nick='n3' role='moderator'/>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    CHECK(out.count == 3);
    if (out.count == 3) {
        check_iq_ok(&out, 0, &f.alice_r1, "m1", room);
    }
    drop_out(&out);
    admin_set_xml(xml, sizeof xml, "k7", room,
                  "<item nick='n1' role='none'/>");
    CHECK(handle_iq(&f, &f.carol_r1, xml, &out) == 0);
    expect_iq_err(&out, &f.carol_r1, "k7", "cancel", "not-allowed", room, 1);
    drop_out(&out);

    /* All-or-nothing multi-item roles: carol cannot demote owner; carol's own
     * demotion must not apply. */
    admin_set_xml(xml, sizeof xml, "k8", room,
                  "<item nick='n1' role='visitor'/>"
                  "<item nick='n3' role='participant'/>");
    CHECK(handle_iq(&f, &f.carol_r1, xml, &out) == 0);
    expect_iq_err(&out, &f.carol_r1, "k8", "cancel", "not-allowed", room, 1);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='get' id='g1' to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                    "<item role='moderator'/></query></iq>",
                    &out) == 0);
    {
        const sg_node *q = admin_result_query(&out, 0, &f.alice_r1, "g1", room);

        CHECK(q && query_find_item(q, "nick", "n3") != NULL);
    }
    drop_out(&out);

    /* Non-persistent room emptied by an owner-absent ban is destroyed. */
    fixture_destroy(&f);
    if (fixture_init(&f) != 0) {
        return;
    }
    {
        const char *room2 = "tmp@conference.example.test";

        join_ok(&f, &f.alice_r1, room2, "nA", &out);
        drop_out(&out);
        CHECK(handle_iq(&f, &f.alice_r1,
                        "<iq type='set' id='i1' to='tmp@conference.example.test'>"
                        "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                        "<x xmlns='jabber:x:data' type='submit'/></query></iq>",
                        &out) == 0);
        CHECK(out.count == 1);
        drop_out(&out);
        join_ok(&f, &f.bob_r1, room2, "nB", &out);
        drop_out(&out);
        CHECK(handle_presence(&f, &f.alice_r1,
                              "<presence type='unavailable' "
                              "to='tmp@conference.example.test/nA'/>",
                              &out) == 0);
        drop_out(&out);
        /* Only bob remains; owner alice (absent) bans bob -> room empty. */
        admin_set_xml(xml, sizeof xml, "b2", room2,
                      "<item affiliation='outcast' jid='bob@example.test'/>");
        CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
        CHECK(out.count == 2);
        if (out.count == 2) {
            check_iq_ok(&out, 0, &f.alice_r1, "b2", room2);
            check_pres(out.items[1].stanza,
                       "tmp@conference.example.test/nB",
                       "bob@example.test/r1", 1, "outcast", "none");
        }
        drop_out(&out);
        CHECK(mdg_muc_room_exists(&f.muc, room2) == 0);
        {
            bool found = false;

            CHECK(store_room_exists(f.store, room2, &found) == 0);
            CHECK(!found);
        }
    }
    (void)iq;
    (void)err;
    fixture_destroy(&f);
}

static void test_admin_last_owner_batch_rejected(void)
{
    fixture f;
    mdg_out out;
    const char *room = "room@conference.example.test";
    static const field_pair persist[] = {
        { "muc#roomconfig_persistentroom", "1" },
    };
    const sg_node *q;

    if (fixture_init(&f) != 0) {
        return;
    }
    CHECK(seed_room_raw(f.store, room, "alice@example.test",
                        (int64_t)xp_wall_ms(), MDG_MUC_LOCK_TIMEOUT_MS, persist,
                        1, 1) == 0);
    store_set_aff(&f, room, "bob@example.test", XMP_AFF_OWNER,
                  XMP_NICK_KEEP, NULL);
    CHECK(mdg_muc_restore(&f.muc) == 0);
    join_ok(&f, &f.alice_r1, room, "nA", &out);
    drop_out(&out);

    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='set' id='au1' "
                    "to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                    "<item jid='bob@example.test' affiliation='member'/>"
                    "<item jid='alice@example.test' affiliation='member'/>"
                    "</query></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "au1", "cancel", "conflict", room, 1);
    drop_out(&out);

    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='get' id='au2' "
                    "to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                    "<item affiliation='owner'/></query></iq>",
                    &out) == 0);
    q = admin_result_query(&out, 0, &f.alice_r1, "au2", room);
    CHECK(q && q->child_count == 2);
    if (q) {
        CHECK(query_find_item(q, "jid", "alice@example.test") != NULL);
        CHECK(query_find_item(q, "jid", "bob@example.test") != NULL);
    }
    drop_out(&out);
    fixture_destroy(&f);
}

static void test_voice_and_moderator_roles(void)
{
    fixture f;
    mdg_out out;
    char xml[2048];
    const char *room = "room@conference.example.test";
    static const field_pair mod_room[] = {
        { "muc#roomconfig_persistentroom", "1" },
        { "muc#roomconfig_moderatedroom", "1" },
    };

    if (fixture_init(&f) != 0) {
        return;
    }
    CHECK(seed_room_raw(f.store, room, "alice@example.test",
                        (int64_t)xp_wall_ms(), MDG_MUC_LOCK_TIMEOUT_MS,
                        mod_room, 2, 1) == 0);
    store_set_aff(&f, room, "bob@example.test", XMP_AFF_ADMIN,
                  XMP_NICK_KEEP, NULL);
    store_set_aff(&f, room, "carol@example.test", XMP_AFF_MEMBER,
                  XMP_NICK_KEEP, NULL);
    CHECK(mdg_muc_restore(&f.muc) == 0);
    join_ok(&f, &f.alice_r1, room, "nA", &out);
    drop_out(&out);
    join_ok(&f, &f.bob_r1, room, "nB", &out);
    drop_out(&out);
    join_ok(&f, &f.carol_r1, room, "nC", &out);
    CHECK(out.count == 6);
    if (out.count == 6) {
        const sg_node *it = check_pres(out.items[2].stanza,
                                       "room@conference.example.test/nC",
                                       "carol@example.test/r1", 0, "member",
                                       "visitor");

        CHECK(it != NULL);
        CHECK(pres_has_code(out.items[2].stanza, 110));
    }
    drop_out(&out);

    /* Visitor cannot send groupchat; grant voice then can. */
    CHECK(handle_message(&f, &f.carol_r1,
                         "<message to='room@conference.example.test' "
                         "type='groupchat'><body>x</body></message>",
                         &out) == 0);
    CHECK(out.count == 1);
    drop_out(&out);

    admin_set_xml(xml, sizeof xml, "v1", room,
                  "<item nick='nC' role='participant'><reason>ok</reason>"
                  "</item>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    CHECK(out.count == 4);
    if (out.count == 4) {
        const sg_node *it;

        check_iq_ok(&out, 0, &f.alice_r1, "v1", room);
        it = check_pres(out.items[1].stanza,
                        "room@conference.example.test/nC",
                        "alice@example.test/r1", 0, "member", "participant");
        CHECK(it && sf_attr(it, "jid") &&
              strcmp(sf_attr(it, "jid"), "carol@example.test/r1") == 0);
        it = check_pres(out.items[2].stanza,
                        "room@conference.example.test/nC",
                        "bob@example.test/r1", 0, "member", "participant");
        CHECK(it != NULL);
        it = check_pres(out.items[3].stanza,
                        "room@conference.example.test/nC",
                        "carol@example.test/r1", 0, "member", "participant");
        CHECK(it != NULL);
        CHECK(pres_has_code(out.items[3].stanza, 110));
        CHECK(it && sf_child(it, MDG_MUC_USER_NS, "reason") != NULL);
    }
    drop_out(&out);

    CHECK(handle_message(&f, &f.carol_r1,
                         "<message to='room@conference.example.test' "
                         "type='groupchat'><body>x</body></message>",
                         &out) == 0);
    CHECK(out.count == 3);
    drop_out(&out);

    /* Revoke voice -> visitor presence updates. */
    admin_set_xml(xml, sizeof xml, "v2", room,
                  "<item nick='nC' role='visitor'/>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    CHECK(out.count == 4);
    if (out.count == 4) {
        check_pres(out.items[1].stanza, "room@conference.example.test/nC",
                   "alice@example.test/r1", 0, "member", "visitor");
    }
    drop_out(&out);
    CHECK(handle_message(&f, &f.carol_r1,
                         "<message to='room@conference.example.test' "
                         "type='groupchat'><body>x</body></message>",
                         &out) == 0);
    CHECK(out.count == 1);
    drop_out(&out);

    /* No-op same role: result IQ only. */
    admin_set_xml(xml, sizeof xml, "v3", room,
                  "<item nick='nC' role='visitor'/>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    CHECK(out.count == 1);
    check_iq_ok(&out, 0, &f.alice_r1, "v3", room);
    drop_out(&out);

    /* Bob (admin) grants carol moderator; carol (member moderator) cannot
     * revoke voice from admin bob nor grant moderator to someone else. */
    admin_set_xml(xml, sizeof xml, "v4", room,
                  "<item nick='nC' role='moderator'/>");
    CHECK(handle_iq(&f, &f.bob_r1, xml, &out) == 0);
    CHECK(out.count == 4);
    drop_out(&out);
    admin_set_xml(xml, sizeof xml, "v5", room,
                  "<item nick='nB' role='visitor'/>");
    CHECK(handle_iq(&f, &f.carol_r1, xml, &out) == 0);
    expect_iq_err(&out, &f.carol_r1, "v5", "cancel", "not-allowed", room, 1);
    drop_out(&out);
    admin_set_xml(xml, sizeof xml, "v6", room,
                  "<item nick='nC' role='participant'/>");
    CHECK(handle_iq(&f, &f.carol_r1, xml, &out) == 0);
    expect_iq_err(&out, &f.carol_r1, "v6", "auth", "forbidden", room, 1);
    drop_out(&out);
    /* Admin (bob) cannot demote owner alice's role. */
    admin_set_xml(xml, sizeof xml, "v7", room,
                  "<item nick='nA' role='visitor'/>");
    CHECK(handle_iq(&f, &f.bob_r1, xml, &out) == 0);
    expect_iq_err(&out, &f.bob_r1, "v7", "cancel", "not-allowed", room, 1);
    drop_out(&out);
    /* Missing nick for role item: bad-request. */
    admin_set_xml(xml, sizeof xml, "v8", room,
                  "<item role='participant'/>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "v8", "modify", "bad-request", room, 1);
    drop_out(&out);
    /* Admin query on a locked/nonexistent room -> item-not-found. */
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='get' id='v9' to='nope@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                    "<item affiliation='member'/></query></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "v9", "cancel", "item-not-found",
                  "nope@conference.example.test", 1);
    drop_out(&out);
    fixture_destroy(&f);
}

/* ---- room MAM tests ----------------------------------------------------- */

static void check_mam_result_msg(const sg_node *msg, const char *room,
                                 const char *to_full, const char *uid,
                                 const char *from_occ, const char *body)
{
    const sg_node *res;
    const sg_node *fwd;
    const sg_node *delay;
    const sg_node *inner;
    const sg_node *b;
    const sg_node *sid;

    CHECK(msg != NULL);
    if (!msg) {
        return;
    }
    CHECK_STR(msg->ns, "jabber:client");
    CHECK_STR(msg->local, "message");
    CHECK_STR(sf_attr(msg, "from"), room);
    CHECK_STR(sf_attr(msg, "to"), to_full);
    CHECK(sf_attr(msg, "type") == NULL);
    CHECK(sf_attr(msg, "id") == NULL);
    CHECK(msg->attr_count == 2);
    res = sf_child(msg, MDG_MAM_NS, "result");
    CHECK(res != NULL);
    if (!res) {
        return;
    }
    CHECK_STR(sf_attr(res, "id"), uid);
    CHECK(sf_attr(res, "queryid") == NULL);
    fwd = sf_child(res, "urn:xmpp:forward:0", "forwarded");
    CHECK(fwd != NULL);
    if (!fwd) {
        return;
    }
    CHECK(fwd->child_count == 2);
    delay = sf_child(fwd, "urn:xmpp:delay", "delay");
    CHECK(delay != NULL);
    CHECK(sf_attr(delay, "stamp") != NULL);
    inner = sf_child(fwd, "jabber:client", "message");
    CHECK(inner != NULL);
    if (inner) {
        CHECK_STR(sf_attr(inner, "from"), from_occ);
        CHECK_STR(sf_attr(inner, "type"), "groupchat");
        CHECK(sf_attr(inner, "to") == NULL);
        b = sf_child(inner, "jabber:client", "body");
        CHECK(b != NULL);
        CHECK_STR(b ? b->text : NULL, body);
        sid = sf_child(inner, "urn:xmpp:sid:0", "stanza-id");
        CHECK(sid != NULL);
        CHECK_STR(sid ? sf_attr(sid, "by") : NULL, room);
        CHECK_STR(sid ? sf_attr(sid, "id") : NULL, uid);
    }
}

static void test_room_mam_and_access(void)
{
    fixture f;
    mdg_out out;
    const char *room = "room@conference.example.test";
    const char *members_room = "members@conference.example.test";
    static const field_pair persist[] = {
        { "muc#roomconfig_persistentroom", "1" },
    };
    static const field_pair members[] = {
        { "muc#roomconfig_persistentroom", "1" },
        { "muc#roomconfig_membersonly", "1" },
    };
    static const char *const vars[] = {
        "FORM_TYPE", "with",    "start",     "end",
        "before-id", "after-id", "ids",
    };
    static const char *const types[] = {
        "hidden", "jid-single", "text-single", "text-single",
        "text-single", "text-single", "list-multi",
    };
    char u1[XMP_UID_BUF];
    char u2[XMP_UID_BUF];
    char xml[2048];
    const sg_node *fin;
    const sg_node *set;
    const sg_node *first;
    const sg_node *last;
    const sg_node *query;
    const sg_node *x;
    const sg_node *md;
    const sg_node *start;
    const sg_node *end;
    size_t i;

    if (fixture_init(&f) != 0) {
        return;
    }
    CHECK(seed_room_raw(f.store, room, "alice@example.test",
                        (int64_t)xp_wall_ms(), MDG_MUC_LOCK_TIMEOUT_MS,
                        persist, 1, 1) == 0);
    CHECK(seed_room_raw(f.store, members_room, "alice@example.test",
                        (int64_t)xp_wall_ms(), MDG_MUC_LOCK_TIMEOUT_MS,
                        members, 2, 1) == 0);
    CHECK(mdg_muc_restore(&f.muc) == 0);
    join_ok(&f, &f.alice_r1, room, "n1", &out);
    drop_out(&out);
    join_ok(&f, &f.bob_r1, room, "n2", &out);
    drop_out(&out);

    /* Two groupchat messages archived in the room archive. */
    CHECK(handle_message(&f, &f.alice_r1,
                         "<message to='room@conference.example.test' "
                         "type='groupchat' id='g1'>"
                         "<body>one</body></message>",
                         &out) == 0);
    CHECK(out.count == 2);
    drop_out(&out);
    CHECK(handle_message(&f, &f.alice_r1,
                         "<message to='room@conference.example.test' "
                         "type='groupchat' id='g2'>"
                         "<body>two</body></message>",
                         &out) == 0);
    CHECK(out.count == 2);
    drop_out(&out);

    /* Room archive query: results from room bare, forwarded stored blobs. */
    u1[0] = '\0';
    u2[0] = '\0';
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='set' id='rq1' "
                    "to='room@conference.example.test'>"
                    "<query xmlns='urn:xmpp:mam:2'/></iq>",
                    &out) == 0);
    CHECK(out.count == 3);
    if (out.count == 3) {
        const sg_node *r0 = sf_child(out.items[0].stanza, MDG_MAM_NS, "result");
        const sg_node *r1 = sf_child(out.items[1].stanza, MDG_MAM_NS, "result");

        CHECK(out.items[0].conn == &f.conn_alice_r1);
        CHECK(out.items[1].conn == &f.conn_alice_r1);
        CHECK(out.items[2].conn == &f.conn_alice_r1);
        if (r0 && sf_attr(r0, "id")) {
            snprintf(u1, sizeof u1, "%s", sf_attr(r0, "id"));
        }
        if (r1 && sf_attr(r1, "id")) {
            snprintf(u2, sizeof u2, "%s", sf_attr(r1, "id"));
        }
        CHECK(u1[0] != '\0' && u2[0] != '\0' && strcmp(u1, u2) != 0);
        check_mam_result_msg(out.items[0].stanza, room,
                             "alice@example.test/r1", u1,
                             "room@conference.example.test/n1", "one");
        check_mam_result_msg(out.items[1].stanza, room,
                             "alice@example.test/r1", u2,
                             "room@conference.example.test/n1", "two");
        check_iq_node(out.items[2].stanza, "result", "rq1", room,
                      "alice@example.test/r1");
        fin = sf_child(out.items[2].stanza, MDG_MAM_NS, "fin");
        CHECK(fin != NULL);
        if (fin) {
            CHECK_STR(sf_attr(fin, "complete"), "true");
            set = sf_child(fin, "http://jabber.org/protocol/rsm", "set");
            CHECK(set != NULL);
            first = set ? sf_child(set, "http://jabber.org/protocol/rsm",
                                   "first")
                        : NULL;
            last = set ? sf_child(set, "http://jabber.org/protocol/rsm",
                                  "last")
                       : NULL;
            CHECK(first && last);
            if (first && last) {
                CHECK_STR(first->text, u1);
                CHECK_STR(last->text, u2);
            }
        }
    }
    drop_out(&out);

    /* RSM max=1 then after works. */
    snprintf(xml, sizeof xml,
             "<iq type='set' id='rq2' to='%s'>"
             "<query xmlns='urn:xmpp:mam:2'>"
             "<set xmlns='http://jabber.org/protocol/rsm'><max>1</max></set>"
             "</query></iq>",
             room);
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    CHECK(out.count == 2);
    if (out.count == 2) {
        check_mam_result_msg(out.items[0].stanza, room,
                             "alice@example.test/r1", u1,
                             "room@conference.example.test/n1", "one");
        check_iq_node(out.items[1].stanza, "result", "rq2", room,
                      "alice@example.test/r1");
        fin = sf_child(out.items[1].stanza, MDG_MAM_NS, "fin");
        CHECK(fin != NULL);
        if (fin) {
            const char *c = sf_attr(fin, "complete");

            CHECK(c == NULL || strcmp(c, "false") == 0);
            set = sf_child(fin, "http://jabber.org/protocol/rsm", "set");
            first = set ? sf_child(set, "http://jabber.org/protocol/rsm",
                                   "first")
                        : NULL;
            last = set ? sf_child(set, "http://jabber.org/protocol/rsm",
                                  "last")
                       : NULL;
            CHECK(first && last);
            if (first && last) {
                CHECK_STR(first->text, u1);
                CHECK_STR(last->text, u1);
            }
        }
    }
    drop_out(&out);

    snprintf(xml, sizeof xml,
             "<iq type='set' id='rq3' to='%s'>"
             "<query xmlns='urn:xmpp:mam:2'>"
             "<set xmlns='http://jabber.org/protocol/rsm'><max>10</max>"
             "<after>%s</after></set></query></iq>",
             room, u1);
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    CHECK(out.count == 2);
    if (out.count == 2) {
        check_mam_result_msg(out.items[0].stanza, room,
                             "alice@example.test/r1", u2,
                             "room@conference.example.test/n1", "two");
        check_iq_node(out.items[1].stanza, "result", "rq3", room,
                      "alice@example.test/r1");
        fin = sf_child(out.items[1].stanza, MDG_MAM_NS, "fin");
        CHECK(fin != NULL);
        if (fin) {
            CHECK_STR(sf_attr(fin, "complete"), "true");
            set = sf_child(fin, "http://jabber.org/protocol/rsm", "set");
            first = set ? sf_child(set, "http://jabber.org/protocol/rsm",
                                   "first")
                        : NULL;
            last = set ? sf_child(set, "http://jabber.org/protocol/rsm",
                                  "last")
                       : NULL;
            CHECK(first && last);
            if (first && last) {
                CHECK_STR(first->text, u2);
                CHECK_STR(last->text, u2);
            }
        }
    }
    drop_out(&out);

    /* Discovery form for the room archive: 7 fields, no include-groupchat. */
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='get' id='d1' "
                    "to='room@conference.example.test'>"
                    "<query xmlns='urn:xmpp:mam:2'/></iq>",
                    &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_iq_node(out.items[0].stanza, "result", "d1", room,
                      "alice@example.test/r1");
        query = sf_child(out.items[0].stanza, MDG_MAM_NS, "query");
        CHECK(query != NULL);
        x = query ? sf_child(query, "jabber:x:data", "x") : NULL;
        CHECK(x != NULL);
        if (x) {
            CHECK_STR(sf_attr(x, "type"), "form");
            CHECK(x->child_count == 7);
            for (i = 0; i < 7 && i < x->child_count; i++) {
                const sg_node *field = &x->children[i];

                CHECK_STR(field->ns, "jabber:x:data");
                CHECK_STR(field->local, "field");
                CHECK_STR(sf_attr(field, "var"), vars[i]);
                CHECK_STR(sf_attr(field, "type"), types[i]);
            }
            CHECK(field_node(x, "include-groupchat") == NULL);
        }
    }
    drop_out(&out);

    /* Room archive metadata: start/end ids of the room archive. */
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='get' id='md1' "
                    "to='room@conference.example.test'>"
                    "<metadata xmlns='urn:xmpp:mam:2'/></iq>",
                    &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_iq_node(out.items[0].stanza, "result", "md1", room,
                      "alice@example.test/r1");
        md = sf_child(out.items[0].stanza, MDG_MAM_NS, "metadata");
        CHECK(md != NULL);
        start = md ? sf_child(md, MDG_MAM_NS, "start") : NULL;
        end = md ? sf_child(md, MDG_MAM_NS, "end") : NULL;
        CHECK(start && end);
        if (start && end) {
            CHECK_STR(sf_attr(start, "id"), u1);
            CHECK_STR(sf_attr(end, "id"), u2);
            CHECK(sf_attr(start, "timestamp") != NULL);
            CHECK(sf_attr(end, "timestamp") != NULL);
        }
    }
    drop_out(&out);

    /* Unknown cursor error: from = room bare, id echoed, payload echoed. */
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='set' id='rqe' "
                    "to='room@conference.example.test'>"
                    "<query xmlns='urn:xmpp:mam:2'>"
                    "<set xmlns='http://jabber.org/protocol/rsm'>"
                    "<after>nope</after></set></query></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "rqe", "cancel", "item-not-found", room,
                  1);
    drop_out(&out);

    /* include-groupchat form field rejected for room queries. */
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='set' id='rqf' "
                    "to='room@conference.example.test'>"
                    "<query xmlns='urn:xmpp:mam:2'>"
                    "<x xmlns='jabber:x:data' type='submit'>"
                    "<field var='FORM_TYPE' type='hidden'>"
                    "<value>urn:xmpp:mam:2</value></field>"
                    "<field var='include-groupchat'><value>true</value>"
                    "</field></x></query></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "rqf", "modify", "bad-request", room, 1);
    drop_out(&out);

    /* with form field also rejected for room queries. */
    CHECK(handle_iq(&f, &f.bob_r1,
                    "<iq type='set' id='rw1' "
                    "to='room@conference.example.test'>"
                    "<query xmlns='urn:xmpp:mam:2'>"
                    "<x xmlns='jabber:x:data' type='submit'>"
                    "<field var='FORM_TYPE' type='hidden'>"
                    "<value>urn:xmpp:mam:2</value></field>"
                    "<field var='with'><value>alice@example.test</value>"
                    "</field></x></query></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.bob_r1, "rw1", "modify", "bad-request", room, 1);
    drop_out(&out);

    /* Non-MAM child to a room bare still service-unavailable. */
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='get' id='nm1' "
                    "to='room@conference.example.test'>"
                    "<query xmlns='jabber:iq:roster'/></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "nm1", "cancel", "service-unavailable",
                  room, 1);
    drop_out(&out);

    /* Nonexistent room -> item-not-found. */
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='get' id='acc1' "
                    "to='nope@conference.example.test'>"
                    "<query xmlns='urn:xmpp:mam:2'/></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "acc1", "cancel", "item-not-found",
                  "nope@conference.example.test", 1);
    drop_out(&out);

    /* Locked room -> item-not-found (even for the owner occupant). */
    CHECK(handle_presence(&f, &f.alice_r1,
                          "<presence to='locked@conference.example.test/l1'>"
                          "<x xmlns='http://jabber.org/protocol/muc'/>"
                          "</presence>",
                          &out) == 0);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='get' id='acc2' "
                    "to='locked@conference.example.test'>"
                    "<query xmlns='urn:xmpp:mam:2'/></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "acc2", "cancel", "item-not-found",
                  "locked@conference.example.test", 1);
    drop_out(&out);

    /* Members-only room: non-member bob forbidden on query/metadata/form. */
    CHECK(handle_iq(&f, &f.bob_r1,
                    "<iq type='set' id='acc3' "
                    "to='members@conference.example.test'>"
                    "<query xmlns='urn:xmpp:mam:2'/></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.bob_r1, "acc3", "auth", "forbidden", members_room,
                  1);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.bob_r1,
                    "<iq type='get' id='acc4' "
                    "to='members@conference.example.test'>"
                    "<metadata xmlns='urn:xmpp:mam:2'/></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.bob_r1, "acc4", "auth", "forbidden", members_room,
                  1);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.bob_r1,
                    "<iq type='get' id='acc5' "
                    "to='members@conference.example.test'>"
                    "<query xmlns='urn:xmpp:mam:2'/></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.bob_r1, "acc5", "auth", "forbidden", members_room,
                  1);
    drop_out(&out);

    /* Owner member alice may query the members-only room (empty archive). */
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='set' id='acc6' "
                    "to='members@conference.example.test'>"
                    "<query xmlns='urn:xmpp:mam:2'/></iq>",
                    &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        check_iq_node(out.items[0].stanza, "result", "acc6", members_room,
                      "alice@example.test/r1");
    }
    drop_out(&out);

    /* Outcast bob forbidden even in an open room. */
    store_set_aff(&f, room, "bob@example.test", XMP_AFF_OUTCAST,
                  XMP_NICK_KEEP, NULL);
    CHECK(handle_iq(&f, &f.bob_r1,
                    "<iq type='set' id='acc7' "
                    "to='room@conference.example.test'>"
                    "<query xmlns='urn:xmpp:mam:2'/></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.bob_r1, "acc7", "auth", "forbidden", room, 1);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.bob_r1,
                    "<iq type='get' id='acc8' "
                    "to='room@conference.example.test'>"
                    "<metadata xmlns='urn:xmpp:mam:2'/></iq>",
                    &out) == 0);
    expect_iq_err(&out, &f.bob_r1, "acc8", "auth", "forbidden", room, 1);
    drop_out(&out);

    fixture_destroy(&f);
}

static void test_oversize_presence_and_iq(void)
{
    fixture f;
    mdg_out out;
    char *xml;
    size_t cap;
    size_t pad = 33000;
    size_t n;

    if (fixture_init(&f) != 0) {
        return;
    }
    cap = pad + 512;
    xml = malloc(cap);
    if (!xml) {
        CHECK(0);
        fixture_destroy(&f);
        return;
    }

    /* Presence over MDG_MUC_XML_MAX (32768): rejected, no room created. */
    n = (size_t)snprintf(
        xml, cap, "<presence to='room@conference.example.test/n1'><foo>");
    memset(xml + n, 'a', pad);
    n += pad;
    n += (size_t)snprintf(xml + n, cap - n, "</foo></presence>");
    CHECK(n < cap);
    CHECK(handle_presence(&f, &f.alice_r1, xml, &out) == 0);
    expect_pres_error(&out, &f.alice_r1, "room@conference.example.test/n1",
                      NULL, "cancel", "resource-constraint");
    drop_out(&out);
    CHECK(mdg_muc_room_exists(&f.muc, "room@conference.example.test") == 0);

    /* IQ over MDG_MUC_XML_MAX: rejected with payload echoed. */
    n = (size_t)snprintf(
        xml, cap,
        "<iq type='get' id='big1' to='room@conference.example.test'>"
        "<query xmlns='http://jabber.org/protocol/muc#owner'>"
        "<x xmlns='jabber:x:data' type='form'><field var='v'><value>");
    memset(xml + n, 'b', pad);
    n += pad;
    n += (size_t)snprintf(xml + n, cap - n,
                          "</value></field></x></query></iq>");
    CHECK(n < cap);
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    expect_iq_err(&out, &f.alice_r1, "big1", "wait", "resource-constraint",
                  "room@conference.example.test", 1);
    drop_out(&out);

    free(xml);
    fixture_destroy(&f);
}

static void test_maxusers_none(void)
{
    fixture f;
    mdg_out out;
    const char *room = "room@conference.example.test";
    static const field_pair seed_none[] = {
        { "muc#roomconfig_persistentroom", "1" },
        { "muc#roomconfig_maxusers", "none" },
    };
    const sg_node *iq;
    const sg_node *q;
    const sg_node *x;
    char xml[4096];

    if (fixture_init(&f) != 0) {
        return;
    }
    join_ok(&f, &f.alice_r1, room, "n1", &out);
    drop_out(&out);
    submit_owner_iq(xml, sizeof xml, "m1", room,
                    MUC_FORM_TYPE
                    "<field var='muc#roomconfig_persistentroom'>"
                    "<value>1</value></field>"
                    "<field var='muc#roomconfig_maxusers'>"
                    "<value>1</value></field>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    CHECK(out.count == 1);
    check_iq_ok(&out, 0, &f.alice_r1, "m1", room);
    drop_out(&out);
    store_config_has(&f, room, "muc#roomconfig_maxusers", "1");

    /* room full at maxusers=1 */
    CHECK(handle_presence(&f, &f.bob_r1,
                          "<presence to='room@conference.example.test/n2'>"
                          "<x xmlns='http://jabber.org/protocol/muc'/>"
                          "</presence>",
                          &out) == 0);
    expect_pres_error(&out, &f.bob_r1, "room@conference.example.test/n2",
                      NULL, "wait", "service-unavailable");
    drop_out(&out);

    /* reconfigure to maxusers=none: stored as 'none', form shows 'none' */
    submit_owner_iq(xml, sizeof xml, "m2", room,
                    MUC_FORM_TYPE
                    "<field var='muc#roomconfig_persistentroom'>"
                    "<value>1</value></field>"
                    "<field var='muc#roomconfig_maxusers'>"
                    "<value>none</value></field>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    CHECK(out.count == 2);
    if (out.count == 2) {
        check_iq_ok(&out, 0, &f.alice_r1, "m2", room);
        CHECK_STR(out.items[1].stanza->local, "message");
        CHECK(msg_has_code(out.items[1].stanza, 104));
    }
    drop_out(&out);
    store_config_has(&f, room, "muc#roomconfig_maxusers", "none");
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='get' id='mg1' "
                    "to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#owner'/>"
                    "</iq>",
                    &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        iq = out.items[0].stanza;
        q = sf_child(iq, MDG_MUC_OWNER_NS, "query");
        x = q ? sf_child(q, "jabber:x:data", "x") : NULL;
        CHECK_STR(field_value(x, "muc#roomconfig_maxusers"), "none");
    }
    drop_out(&out);

    /* maxusers=none admits more than the previous numeric cap */
    join_ok(&f, &f.bob_r1, room, "n2", &out);
    drop_out(&out);
    join_ok(&f, &f.carol_r1, room, "n3", &out);
    drop_out(&out);
    CHECK(mdg_muc_occupant_count(&f.muc, room) == 3);
    fixture_destroy(&f);

    /* restore keeps maxusers=none and exposes it in the form */
    if (fixture_init(&f) != 0) {
        return;
    }
    CHECK(seed_room_raw(f.store, room, "alice@example.test",
                        (int64_t)xp_wall_ms(), MDG_MUC_LOCK_TIMEOUT_MS,
                        seed_none, 2, 1) == 0);
    CHECK(mdg_muc_restore(&f.muc) == 0);
    join_ok(&f, &f.alice_r1, room, "a1", &out);
    drop_out(&out);
    join_ok(&f, &f.bob_r1, room, "b1", &out);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='get' id='mg2' "
                    "to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#owner'/>"
                    "</iq>",
                    &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        iq = out.items[0].stanza;
        q = sf_child(iq, MDG_MUC_OWNER_NS, "query");
        x = q ? sf_child(q, "jabber:x:data", "x") : NULL;
        CHECK_STR(field_value(x, "muc#roomconfig_maxusers"), "none");
    }
    drop_out(&out);
    fixture_destroy(&f);
}

static void test_corrupt_stored_config_defaults(void)
{
    fixture f;
    mdg_out out;
    const char *room = "room@conference.example.test";
    char big_name[1100];
    char big_desc[1100];
    field_pair fields[8];
    const sg_node *iq;
    const sg_node *q;
    const sg_node *x;

    if (fixture_init(&f) != 0) {
        return;
    }
    memset(big_name, 'n', 1025);
    big_name[1025] = '\0';
    memset(big_desc, 'd', 1025);
    big_desc[1025] = '\0';
    fields[0].var = "muc#roomconfig_persistentroom";
    fields[0].value = "1";
    fields[1].var = "muc#roomconfig_membersonly";
    fields[1].value = "2";
    fields[2].var = "muc#roomconfig_moderatedroom";
    fields[2].value = "maybe";
    fields[3].var = "muc#roomconfig_changesubject";
    fields[3].value = "yes";
    fields[4].var = "muc#roomconfig_whois";
    fields[4].value = "nobody";
    fields[5].var = "muc#roomconfig_maxusers";
    fields[5].value = "5000";
    fields[6].var = "muc#roomconfig_roomname";
    fields[6].value = big_name;
    fields[7].var = "muc#roomconfig_roomdesc";
    fields[7].value = big_desc;

    CHECK(seed_room_raw(f.store, room, "alice@example.test",
                        (int64_t)xp_wall_ms(), MDG_MUC_LOCK_TIMEOUT_MS,
                        fields, 8, 1) == 0);
    CHECK(mdg_muc_restore(&f.muc) == 0);
    join_ok(&f, &f.alice_r1, room, "n1", &out);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='get' id='cg1' "
                    "to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#owner'/>"
                    "</iq>",
                    &out) == 0);
    CHECK(out.count == 1);
    if (out.count == 1) {
        iq = out.items[0].stanza;
        q = sf_child(iq, MDG_MUC_OWNER_NS, "query");
        x = q ? sf_child(q, "jabber:x:data", "x") : NULL;
        CHECK(x != NULL);
        CHECK_STR(field_value(x, "muc#roomconfig_persistentroom"), "1");
        CHECK_STR(field_value(x, "muc#roomconfig_membersonly"), "0");
        CHECK_STR(field_value(x, "muc#roomconfig_moderatedroom"), "0");
        CHECK_STR(field_value(x, "muc#roomconfig_changesubject"), "0");
        CHECK_STR(field_value(x, "muc#roomconfig_whois"), "moderators");
        CHECK_STR(field_value(x, "muc#roomconfig_maxusers"), "100");
        CHECK(field_value(x, "muc#roomconfig_roomname") == NULL);
        CHECK(field_value(x, "muc#roomconfig_roomdesc") == NULL);
    }
    drop_out(&out);
    fixture_destroy(&f);
}

static void test_moderation_jid_visibility(void)
{
    fixture f;
    mdg_out out;
    char xml[2048];
    const char *room = "room@conference.example.test";
    static const field_pair anyone[] = {
        { "muc#roomconfig_persistentroom", "1" },
        { "muc#roomconfig_whois", "anyone" },
    };

    if (fixture_init(&f) != 0) {
        return;
    }
    CHECK(seed_room_raw(f.store, room, "alice@example.test",
                        (int64_t)xp_wall_ms(), MDG_MUC_LOCK_TIMEOUT_MS,
                        anyone, 2, 1) == 0);
    CHECK(mdg_muc_restore(&f.muc) == 0);
    join_ok(&f, &f.alice_r1, room, "n1", &out);
    drop_out(&out);
    join_ok(&f, &f.bob_r1, room, "n2", &out);
    drop_out(&out);
    join_ok(&f, &f.carol_r1, room, "n3", &out);
    drop_out(&out);

    /* whois=anyone kick: every recipient gets the kicked occupant's real
     * JID, including the kicked participant's own copy. */
    admin_set_xml(xml, sizeof xml, "jk1", room,
                  "<item nick='n2' role='none'/>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    CHECK(out.count == 4);
    if (out.count == 4) {
        const sg_node *it2;

        it2 = pres_item(out.items[0].stanza);
        CHECK(it2 && sf_attr(it2, "jid") &&
              strcmp(sf_attr(it2, "jid"), "bob@example.test/r1") == 0);
        check_iq_ok(&out, 1, &f.alice_r1, "jk1", room);
        it2 = pres_item(out.items[2].stanza);
        CHECK(it2 && sf_attr(it2, "jid") &&
              strcmp(sf_attr(it2, "jid"), "bob@example.test/r1") == 0);
        it2 = pres_item(out.items[3].stanza);
        CHECK(it2 && sf_attr(it2, "jid") &&
              strcmp(sf_attr(it2, "jid"), "bob@example.test/r1") == 0);
    }
    drop_out(&out);

    /* whois=anyone ban of occupant carol: self and remaining see jid. */
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='set' id='jb1' "
                    "to='room@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                    "<item affiliation='outcast' "
                    "jid='carol@example.test'/></query></iq>",
                    &out) == 0);
    CHECK(out.count == 3);
    if (out.count == 3) {
        const sg_node *it2;

        check_iq_ok(&out, 0, &f.alice_r1, "jb1", room);
        it2 = pres_item(out.items[1].stanza);
        CHECK(it2 && sf_attr(it2, "jid") &&
              strcmp(sf_attr(it2, "jid"), "carol@example.test/r1") == 0);
        it2 = pres_item(out.items[2].stanza);
        CHECK(it2 && sf_attr(it2, "jid") &&
              strcmp(sf_attr(it2, "jid"), "carol@example.test/r1") == 0);
    }
    drop_out(&out);
    fixture_destroy(&f);

    /* whois=anyone members-only 322 removal also carries the removed
     * occupant's JID on self and remaining copies. */
    if (fixture_init(&f) != 0) {
        return;
    }
    CHECK(seed_room_raw(f.store, room, "alice@example.test",
                        (int64_t)xp_wall_ms(), MDG_MUC_LOCK_TIMEOUT_MS,
                        anyone, 2, 1) == 0);
    CHECK(mdg_muc_restore(&f.muc) == 0);
    join_ok(&f, &f.alice_r1, room, "n1", &out);
    drop_out(&out);
    join_ok(&f, &f.bob_r1, room, "n2", &out);
    drop_out(&out);
    submit_owner_iq(xml, sizeof xml, "j322", room,
                    MUC_FORM_TYPE
                    "<field var='muc#roomconfig_persistentroom'>"
                    "<value>1</value></field>"
                    "<field var='muc#roomconfig_membersonly'>"
                    "<value>1</value></field>"
                    "<field var='muc#roomconfig_whois'>"
                    "<value>anyone</value></field>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    CHECK(out.count >= 3);
    if (out.count >= 3) {
        const sg_node *it2;

        check_iq_ok(&out, 0, &f.alice_r1, "j322", room);
        it2 = pres_item(out.items[1].stanza);
        CHECK(it2 && sf_attr(it2, "jid") &&
              strcmp(sf_attr(it2, "jid"), "bob@example.test/r1") == 0);
        it2 = pres_item(out.items[2].stanza);
        CHECK(it2 && sf_attr(it2, "jid") &&
              strcmp(sf_attr(it2, "jid"), "bob@example.test/r1") == 0);
    }
    drop_out(&out);
    fixture_destroy(&f);
}

typedef struct {
    size_t count;
    char seen[8][MDG_JID_MAX];
    int stop_after;
    int stop_code;
} view_visit_ctx;

static int view_visit_cb(void *ud, const mdg_muc_room_view *view)
{
    view_visit_ctx *ctx = ud;

    if (ctx->count < 8 && view && view->bare) {
        snprintf(ctx->seen[ctx->count], sizeof ctx->seen[0], "%s",
                 view->bare);
    }
    ctx->count++;
    if (ctx->stop_after > 0 && (int)ctx->count >= ctx->stop_after) {
        return ctx->stop_code;
    }
    return 0;
}

static int seen_has(const view_visit_ctx *ctx, const char *bare)
{
    size_t i;

    for (i = 0; i < ctx->count && i < 8; i++) {
        if (strcmp(ctx->seen[i], bare) == 0) {
            return 1;
        }
    }
    return 0;
}

static void test_room_view_and_visit(void)
{
    fixture f;
    mdg_out out;
    mdg_muc_room_view v;
    view_visit_ctx vc;
    char xml[4096];
    const char *r1 = "view1@conference.example.test";
    const char *r2 = "view2@conference.example.test";
    const char *r3 = "view3@conference.example.test";
    const char *r4 = "view4@conference.example.test";
    const char *r5 = "view5@conference.example.test";

    if (fixture_init(&f) != 0) {
        return;
    }
    memset(&v, 0, sizeof v);
    CHECK(mdg_muc_room_view_get(NULL, r1, &v) == 0);
    CHECK(mdg_muc_room_view_get(&f.muc, NULL, &v) == 0);
    CHECK(mdg_muc_room_view_get(&f.muc, r1, NULL) == 0);
    CHECK(mdg_muc_room_view_get(&f.muc, r1, &v) == 0);

    /* Locked room is not visible through the view API. */
    join_ok(&f, &f.alice_r1, r1, "n1", &out);
    CHECK(out.count >= 1);
    drop_out(&out);
    CHECK(mdg_muc_room_view_get(&f.muc, r1, &v) == 0);
    CHECK(mdg_muc_room_view_get(&f.muc, "nope@conference.example.test",
                                &v) == 0);

    /* Activate r1 with full config and a subject. */
    submit_owner_iq(xml, sizeof xml, "vcfg", r1,
                    MUC_FORM_TYPE
                    "<field var='muc#roomconfig_persistentroom'>"
                    "<value>1</value></field>"
                    "<field var='muc#roomconfig_membersonly'>"
                    "<value>1</value></field>"
                    "<field var='muc#roomconfig_moderatedroom'>"
                    "<value>1</value></field>"
                    "<field var='muc#roomconfig_whois'>"
                    "<value>anyone</value></field>"
                    "<field var='muc#roomconfig_roomname'>"
                    "<value>View Room</value></field>"
                    "<field var='muc#roomconfig_roomdesc'>"
                    "<value>A room</value></field>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    drop_out(&out);
    CHECK(handle_message(&f, &f.alice_r1,
                         "<message to='view1@conference.example.test' "
                         "type='groupchat'><subject>Topic</subject>"
                         "</message>",
                         &out) == 0);
    drop_out(&out);

    memset(&v, 0, sizeof v);
    CHECK(mdg_muc_room_view_get(&f.muc, r1, &v) == 1);
    CHECK_STR(v.bare, r1);
    CHECK_STR(v.roomname, "View Room");
    CHECK_STR(v.roomdesc, "A room");
    CHECK_STR(v.subject, "Topic");
    CHECK(v.persistent == 1);
    CHECK(v.membersonly == 1);
    CHECK(v.moderated == 1);
    CHECK(v.whois_anyone == 1);
    CHECK(v.state == XMP_ROOM_ACTIVE);
    CHECK(v.occupant_count == 1);

    /* r2 stays locked. */
    join_ok(&f, &f.bob_r1, r2, "n2", &out);
    drop_out(&out);
    CHECK(mdg_muc_room_view_get(&f.muc, r2, &v) == 0);

    /* r4 active with defaults: absent pointers. */
    join_ok(&f, &f.bob_r1, r4, "n4", &out);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.bob_r1,
                    "<iq type='set' id='inst4' "
                    "to='view4@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                    "<x xmlns='jabber:x:data' type='submit'/>"
                    "</query></iq>",
                    &out) == 0);
    drop_out(&out);
    memset(&v, 0, sizeof v);
    CHECK(mdg_muc_room_view_get(&f.muc, r4, &v) == 1);
    CHECK(v.bare != NULL && strcmp(v.bare, r4) == 0);
    CHECK(v.roomname == NULL);
    CHECK(v.roomdesc == NULL);
    CHECK(v.subject == NULL);
    CHECK(v.persistent == 0);
    CHECK(v.membersonly == 0);
    CHECK(v.moderated == 0);
    CHECK(v.whois_anyone == 0);
    CHECK(v.occupant_count == 1);

    /* r3 persistent with zero occupants stays active. */
    join_ok(&f, &f.carol_r1, r3, "n3", &out);
    drop_out(&out);
    submit_owner_iq(xml, sizeof xml, "vcfg3", r3,
                    MUC_FORM_TYPE
                    "<field var='muc#roomconfig_persistentroom'>"
                    "<value>1</value></field>");
    CHECK(handle_iq(&f, &f.carol_r1, xml, &out) == 0);
    drop_out(&out);
    CHECK(handle_presence(&f, &f.carol_r1,
                          "<presence type='unavailable' "
                          "to='view3@conference.example.test/n3'/>",
                          &out) == 0);
    drop_out(&out);
    memset(&v, 0, sizeof v);
    CHECK(mdg_muc_room_view_get(&f.muc, r3, &v) == 1);
    CHECK(v.bare != NULL && strcmp(v.bare, r3) == 0);
    CHECK(v.state == XMP_ROOM_ACTIVE);
    CHECK(v.occupant_count == 0);
    CHECK(v.persistent == 1);

    /* r5 active non-persistent with no occupants is destroyed/absent. */
    join_ok(&f, &f.carol_r1, r5, "n5", &out);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.carol_r1,
                    "<iq type='set' id='inst5' "
                    "to='view5@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                    "<x xmlns='jabber:x:data' type='submit'/>"
                    "</query></iq>",
                    &out) == 0);
    drop_out(&out);
    CHECK(handle_presence(&f, &f.carol_r1,
                          "<presence type='unavailable' "
                          "to='view5@conference.example.test/n5'/>",
                          &out) == 0);
    drop_out(&out);
    CHECK(mdg_muc_room_view_get(&f.muc, r5, &v) == 0);

    /* Visit lists active rooms r1, r3, r4 and omits locked r2. */
    memset(&vc, 0, sizeof vc);
    CHECK(mdg_muc_visit_active_rooms(&f.muc, view_visit_cb, &vc) == 0);
    CHECK(vc.count == 3);
    CHECK(seen_has(&vc, r1));
    CHECK(seen_has(&vc, r3));
    CHECK(seen_has(&vc, r4));
    CHECK(!seen_has(&vc, r2));

    /* Early stop propagates the callback code. */
    memset(&vc, 0, sizeof vc);
    vc.stop_after = 1;
    vc.stop_code = 42;
    CHECK(mdg_muc_visit_active_rooms(&f.muc, view_visit_cb, &vc) == 42);
    CHECK(vc.count == 1);

    CHECK(mdg_muc_visit_active_rooms(NULL, view_visit_cb, &vc) == -1);
    CHECK(mdg_muc_visit_active_rooms(&f.muc, NULL, &vc) == -1);
    fixture_destroy(&f);
}

/* ---- M0 shared helper tests -------------------------------------------- */

static int test_sqlite_exec(const char *db_path, const char *sql)
{
    sqlite3 *db = NULL;
    char *errmsg = NULL;
    int rc;

    rc = sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READWRITE, NULL);
    if (rc != SQLITE_OK || !db) {
        if (db) {
            sqlite3_close(db);
        }
        return -1;
    }
    rc = sqlite3_exec(db, sql, NULL, NULL, &errmsg);
    sqlite3_free(errmsg);
    sqlite3_close(db);
    return rc == SQLITE_OK ? 0 : -1;
}

static void test_fill_cfg(mdg_muc_config *cfg, int persistent, int membersonly)
{
    memset(cfg, 0, sizeof *cfg);
    cfg->persistent = persistent;
    cfg->membersonly = membersonly;
    cfg->moderated = 0;
    cfg->changesubject = 0;
    cfg->whois_anyone = 0;
    cfg->maxusers = 50;
    cfg->maxusers_none = 0;
    cfg->has_roomname = 1;
    snprintf(cfg->roomname, sizeof cfg->roomname, "%s", "Cave");
    cfg->has_roomdesc = 0;
}

static void test_room_generation_and_deadline(void)
{
    fixture f;
    mdg_out out;
    const char *room = "gen@conference.example.test";
    uint64_t gen1;
    uint64_t gen2;
    uint64_t gen3;
    int has_deadline = -1;
    int64_t deadline_ms = -1;
    char xml[1024];

    if (fixture_init(&f) != 0) {
        return;
    }
    join_ok(&f, &f.alice_r1, room, "n1", &out);
    drop_out(&out);
    gen1 = mdg_muc_test_room_gen(&f.muc, room);
    CHECK(gen1 >= 1);
    CHECK(mdg_muc_test_room_lock_deadline(&f.muc, room, &has_deadline,
                                          &deadline_ms) == 0);
    CHECK(has_deadline == 1);
    CHECK(deadline_ms > 0);

    submit_owner_iq(xml, sizeof xml, "g1", room,
                    MUC_FORM_TYPE
                    "<field var='muc#roomconfig_persistentroom'>"
                    "<value>0</value></field>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    drop_out(&out);
    CHECK(mdg_muc_test_room_lock_deadline(&f.muc, room, &has_deadline,
                                          &deadline_ms) == 0);
    CHECK(has_deadline == 0);
    CHECK(deadline_ms == 0);

    CHECK(handle_presence(&f, &f.alice_r1,
                          "<presence type='unavailable' "
                          "to='gen@conference.example.test/n1'/>",
                          &out) == 0);
    drop_out(&out);
    CHECK(mdg_muc_room_exists(&f.muc, room) == 0);

    join_ok(&f, &f.alice_r1, room, "n1", &out);
    drop_out(&out);
    gen2 = mdg_muc_test_room_gen(&f.muc, room);
    CHECK(gen2 != gen1);
    CHECK(gen2 > gen1);
    CHECK(mdg_muc_test_bump_room_gen(&f.muc, room) == 0);
    gen3 = mdg_muc_test_room_gen(&f.muc, room);
    CHECK(gen3 != gen2);
    CHECK(gen3 > gen2);
    CHECK(mdg_muc_test_room_gen(&f.muc, "missing@conference.example.test") ==
          0);
    CHECK(mdg_muc_test_bump_room_gen(
              &f.muc, "missing@conference.example.test") == -1);
    CHECK(mdg_muc_test_room_lock_deadline(
              &f.muc, "missing@conference.example.test", &has_deadline,
              &deadline_ms) == -1);
    fixture_destroy(&f);
}

static void test_reconfigure_single_tx_victim_empty(void)
{
    fixture f;
    mdg_out out;
    mdg_muc_room_view view;
    const char *room = "victim@conference.example.test";
    const char *failroom = "failvictim@conference.example.test";
    char xml[2048];
    char sql[512];
    bool found = true;

    if (fixture_init(&f) != 0) {
        return;
    }
    join_ok(&f, &f.alice_r1, room, "n1", &out);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='set' id='i1' "
                    "to='victim@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                    "<x xmlns='jabber:x:data' type='submit'/>"
                    "</query></iq>",
                    &out) == 0);
    drop_out(&out);
    join_ok(&f, &f.bob_r1, room, "n2", &out);
    drop_out(&out);
    CHECK(handle_presence(&f, &f.alice_r1,
                          "<presence type='unavailable' "
                          "to='victim@conference.example.test/n1'/>",
                          &out) == 0);
    drop_out(&out);
    CHECK(mdg_muc_room_exists(&f.muc, room) == 1);
    CHECK(mdg_muc_occupant_count(&f.muc, room) == 1);

    submit_owner_iq(xml, sizeof xml, "v1", room,
                    MUC_FORM_TYPE
                    "<field var='muc#roomconfig_persistentroom'>"
                    "<value>0</value></field>"
                    "<field var='muc#roomconfig_membersonly'>"
                    "<value>1</value></field>"
                    "<field var='muc#roomconfig_whois'>"
                    "<value>moderators</value></field>"
                    "<field var='muc#roomconfig_maxusers'>"
                    "<value>50</value></field>"
                    "<field var='muc#roomconfig_roomname'>"
                    "<value>Cave</value></field>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    CHECK(out.count == 2);
    if (out.count == 2) {
        check_iq_ok(&out, 0, &f.alice_r1, "v1", room);
        CHECK(out.items[1].conn == &f.conn_bob_r1);
        check_pres(out.items[1].stanza, "victim@conference.example.test/n2",
                   "bob@example.test/r1", 1, "none", "none");
        CHECK(pres_has_code(out.items[1].stanza, 110));
        CHECK(pres_has_code(out.items[1].stanza, 322));
    }
    drop_out(&out);
    CHECK(mdg_muc_room_exists(&f.muc, room) == 0);
    CHECK(mdg_muc_occupant_count(&f.muc, room) == 0);
    CHECK(store_room_exists(f.store, room, &found) == 0);
    CHECK(!found);

    /* Failure-injected destroy rolls back configure and leaves RAM alone. */
    join_ok(&f, &f.alice_r1, failroom, "n1", &out);
    drop_out(&out);
    submit_owner_iq(xml, sizeof xml, "f0", failroom,
                    MUC_FORM_TYPE
                    "<field var='muc#roomconfig_persistentroom'>"
                    "<value>1</value></field>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    drop_out(&out);
    join_ok(&f, &f.bob_r1, failroom, "n2", &out);
    drop_out(&out);
    CHECK(handle_presence(&f, &f.alice_r1,
                          "<presence type='unavailable' "
                          "to='failvictim@conference.example.test/n1'/>",
                          &out) == 0);
    drop_out(&out);
    snprintf(sql, sizeof sql,
             "CREATE TRIGGER mdg_test_fail_room_destroy "
             "BEFORE DELETE ON rooms WHEN OLD.jid = '%s' "
             "BEGIN SELECT RAISE(ABORT, 'injected destroy failure'); END;",
             failroom);
    CHECK(test_sqlite_exec(f.db_path, sql) == 0);

    submit_owner_iq(xml, sizeof xml, "f1", failroom,
                    MUC_FORM_TYPE
                    "<field var='muc#roomconfig_persistentroom'>"
                    "<value>0</value></field>"
                    "<field var='muc#roomconfig_membersonly'>"
                    "<value>1</value></field>"
                    "<field var='muc#roomconfig_whois'>"
                    "<value>moderators</value></field>"
                    "<field var='muc#roomconfig_maxusers'>"
                    "<value>50</value></field>"
                    "<field var='muc#roomconfig_roomname'>"
                    "<value>Cave</value></field>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    CHECK(out.count == 1);
    expect_iq_err(&out, &f.alice_r1, "f1", "wait",
                  "internal-server-error", failroom, 1);
    drop_out(&out);
    CHECK(mdg_muc_room_exists(&f.muc, failroom) == 1);
    CHECK(mdg_muc_occupant_count(&f.muc, failroom) == 1);
    memset(&view, 0, sizeof view);
    CHECK(mdg_muc_room_view_get(&f.muc, failroom, &view) == 1);
    CHECK(view.persistent == 1);
    CHECK(view.membersonly == 0);
    CHECK(store_room_exists(f.store, failroom, &found) == 0);
    CHECK(found);
    store_config_has(&f, failroom, "muc#roomconfig_persistentroom", "1");
    store_config_has(&f, failroom, "muc#roomconfig_membersonly", "0");

    CHECK(test_sqlite_exec(
              f.db_path, "DROP TRIGGER mdg_test_fail_room_destroy;") == 0);
    submit_owner_iq(xml, sizeof xml, "f2", failroom,
                    MUC_FORM_TYPE
                    "<field var='muc#roomconfig_persistentroom'>"
                    "<value>0</value></field>"
                    "<field var='muc#roomconfig_membersonly'>"
                    "<value>1</value></field>"
                    "<field var='muc#roomconfig_whois'>"
                    "<value>moderators</value></field>"
                    "<field var='muc#roomconfig_maxusers'>"
                    "<value>50</value></field>"
                    "<field var='muc#roomconfig_roomname'>"
                    "<value>Cave</value></field>");
    CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
    CHECK(out.count == 2);
    drop_out(&out);
    CHECK(mdg_muc_room_exists(&f.muc, failroom) == 0);
    CHECK(store_room_exists(f.store, failroom, &found) == 0);
    CHECK(!found);
    fixture_destroy(&f);
}

static void test_muc_shared_txn_helpers(void)
{
    fixture f;
    xmp_txn *tx = NULL;
    xmp_error err;
    mdg_muc_room_dto dto;
    mdg_muc_outcome outcome = MDG_MUC_OP_STORE_FAILURE;
    const char *claim_room = "hclaim@conference.example.test";
    const char *destroy_room = "hdestroy@conference.example.test";
    const char *leave_room_name = "hleave@conference.example.test";
    const char *admin_room = "hadmin@conference.example.test";
    const char *res_room = "hres@conference.example.test";
    const char *arch_room = "harch@conference.example.test";
    const char *old_room = "hsweepold@conference.example.test";
    const char *new_room = "hsweepnew@conference.example.test";
    char archive[1024];
    int64_t now = (int64_t)xp_wall_ms();
    int64_t ts = 1700000000000LL;
    int rc;
    bool found = false;
    int destroyed = -1;
    char distinct[2][MDG_JID_MAX];
    char (*distinct_ptr)[MDG_JID_MAX] = distinct;
    mdg_muc_config cfg;
    mdg_muc_config cfg2;
    mdg_muc_admin_item items[2];
    mdg_muc_archive_req areq;
    mdg_muc_archive_resp aresp;
    mdg_muc_subject_req sreq;
    mdg_muc_subject_resp sresp;
    uint8_t *base = NULL;
    size_t base_len = 0;
    uint8_t *sbase = NULL;
    size_t sbase_len = 0;
    sp_node *root = NULL;
    sp_node *sroot = NULL;
    sp_node *bsp = NULL;
    sp_node *sbsp = NULL;
    sg_node *bsg = NULL;
    sg_node *sbsg = NULL;
    uint8_t *rbytes = NULL;
    size_t rlen = 0;
    uint8_t *lbytes = NULL;
    size_t llen = 0;
    uint8_t *srbytes = NULL;
    size_t srlen = 0;
    uint8_t *slbytes = NULL;
    size_t sllen = 0;
    xmp_archive_page page;
    xmp_affiliation_list alist;
    xmp_room raw_room;
    xmp_string_list removed;
    const char *msg_xml =
        "<message to='harch@conference.example.test' type='groupchat' "
        "id='m1'><body>hi</body>"
        "<stanza-id xmlns='urn:xmpp:sid:0' id='client' "
        "by='harch@conference.example.test'/></message>";
    const char *subj_xml =
        "<message to='harch@conference.example.test' type='groupchat' "
        "id='s1'><subject>Topic</subject></message>";

    if (fixture_init(&f) != 0) {
        return;
    }
    xmp_error_clear(&err);

    /* room_claim_txn: new room, then existing locked room. */
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx);
    rc = mdg_muc_room_claim_txn(tx, f.store, claim_room,
                                "alice@example.test", "n1", now,
                                MDG_MUC_LOCK_TIMEOUT_MS, &dto, &outcome,
                                &err);
    CHECK(rc == 0);
    CHECK(outcome == MDG_MUC_OP_OK);
    CHECK(dto.created == 1);
    CHECK(dto.state == XMP_ROOM_LOCKED);
    CHECK_STR(dto.jid, claim_room);
    CHECK(dto.archive[0] != '\0');
    CHECK(dto.owner_aff == XMP_AFF_OWNER);
    CHECK(dto.cfg.maxusers == MDG_MUC_MAXUSERS_DEFAULT);
    CHECK(!dto.has_subject_ts);
    CHECK(dto.has_lock_deadline == 1);
    CHECK(dto.lock_deadline_ms == now + MDG_MUC_LOCK_TIMEOUT_MS);
    CHECK(xmp_commit(tx, &err) == XMP_OK);
    tx = NULL;
    CHECK(store_room_exists(f.store, claim_room, &found) == 0);
    CHECK(found);

    memset(&dto, 0, sizeof dto);
    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx);
    rc = mdg_muc_room_claim_txn(tx, f.store, claim_room,
                                "alice@example.test", "n1", now + 5,
                                MDG_MUC_LOCK_TIMEOUT_MS, &dto, &outcome,
                                &err);
    CHECK(rc == 0);
    CHECK(outcome == MDG_MUC_OP_OK);
    CHECK(dto.created == 0);
    CHECK(dto.state == XMP_ROOM_LOCKED);
    CHECK(dto.owner_aff == XMP_AFF_OWNER);
    CHECK(dto.has_lock_deadline == 1);
    CHECK(dto.lock_deadline_ms == now + MDG_MUC_LOCK_TIMEOUT_MS);
    xmp_rollback(tx);
    tx = NULL;

    /* activate_txn persists config and clears the lock deadline. */
    test_fill_cfg(&cfg, 1, 0);
    /* Who defaults. */
    cfg.whois_anyone = 0;
    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx);
    CHECK(mdg_muc_activate_txn(tx, claim_room, &cfg, &err) == 0);
    CHECK(xmp_commit(tx, &err) == XMP_OK);
    tx = NULL;
    store_config_has(&f, claim_room, "muc#roomconfig_persistentroom", "1");
    store_config_has(&f, claim_room, "muc#roomconfig_membersonly", "0");
    store_config_has(&f, claim_room, "muc#roomconfig_whois", "moderators");
    store_config_has(&f, claim_room, "muc#roomconfig_maxusers", "50");
    store_config_has(&f, claim_room, "muc#roomconfig_roomname", "Cave");
    store_config_has(&f, claim_room, "muc#roomconfig_roomdesc", NULL);
    memset(&raw_room, 0, sizeof raw_room);
    xmp_error_clear(&err);
    CHECK(xmp_read_begin(f.store, &tx, &err) == XMP_OK && tx);
    CHECK(xmp_room_get(tx, claim_room, &raw_room, &found, &err) == XMP_OK);
    CHECK(found);
    CHECK(raw_room.state == XMP_ROOM_ACTIVE);
    CHECK(!raw_room.has_config_deadline_ts);
    xmp_rollback(tx);
    tx = NULL;
    xmp_room_free(&raw_room);

    /* reconfigure_txn: update, then configure + destroy in one tx. */
    cfg2 = cfg;
    cfg2.membersonly = 1;
    cfg2.whois_anyone = 1;
    cfg2.maxusers = 25;
    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx);
    CHECK(mdg_muc_reconfigure_txn(tx, claim_room, &cfg2, 0, &err) == 0);
    CHECK(xmp_commit(tx, &err) == XMP_OK);
    tx = NULL;
    store_config_has(&f, claim_room, "muc#roomconfig_membersonly", "1");
    store_config_has(&f, claim_room, "muc#roomconfig_whois", "anyone");
    store_config_has(&f, claim_room, "muc#roomconfig_maxusers", "25");
    CHECK(store_room_exists(f.store, claim_room, &found) == 0);
    CHECK(found);
    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx);
    CHECK(mdg_muc_reconfigure_txn(tx, claim_room, &cfg2, 1, &err) == 0);
    CHECK(xmp_commit(tx, &err) == XMP_OK);
    tx = NULL;
    CHECK(store_room_exists(f.store, claim_room, &found) == 0);
    CHECK(!found);

    /* destroy_txn and leave_destroy_txn. */
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx);
    CHECK(mdg_muc_room_claim_txn(tx, f.store, destroy_room,
                                 "alice@example.test", "n1", now,
                                 MDG_MUC_LOCK_TIMEOUT_MS, &dto, &outcome,
                                 &err) == 0);
    CHECK(mdg_muc_activate_txn(tx, destroy_room, &cfg, &err) == 0);
    CHECK(xmp_commit(tx, &err) == XMP_OK);
    tx = NULL;
    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx);
    CHECK(mdg_muc_destroy_txn(tx, destroy_room, &destroyed, &err) == 0);
    CHECK(destroyed == 1);
    CHECK(xmp_commit(tx, &err) == XMP_OK);
    tx = NULL;
    CHECK(store_room_exists(f.store, destroy_room, &found) == 0);
    CHECK(!found);
    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx);
    CHECK(mdg_muc_destroy_txn(tx, destroy_room, &destroyed, &err) == 0);
    CHECK(destroyed == 0);
    xmp_rollback(tx);
    tx = NULL;

    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx);
    CHECK(mdg_muc_room_claim_txn(tx, f.store, leave_room_name,
                                 "alice@example.test", "n1", now,
                                 MDG_MUC_LOCK_TIMEOUT_MS, &dto, &outcome,
                                 &err) == 0);
    CHECK(mdg_muc_activate_txn(tx, leave_room_name, &cfg, &err) == 0);
    CHECK(xmp_commit(tx, &err) == XMP_OK);
    tx = NULL;
    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx);
    CHECK(mdg_muc_leave_destroy_txn(tx, leave_room_name, &err) == 0);
    CHECK(xmp_commit(tx, &err) == XMP_OK);
    tx = NULL;
    CHECK(store_room_exists(f.store, leave_room_name, &found) == 0);
    CHECK(!found);

    /* admin_aff_txn batch and empty destroy. */
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx);
    CHECK(mdg_muc_room_claim_txn(tx, f.store, admin_room,
                                 "alice@example.test", "n1", now,
                                 MDG_MUC_LOCK_TIMEOUT_MS, &dto, &outcome,
                                 &err) == 0);
    CHECK(mdg_muc_activate_txn(tx, admin_room, &cfg, &err) == 0);
    CHECK(xmp_commit(tx, &err) == XMP_OK);
    tx = NULL;
    memset(items, 0, sizeof items);
    items[0].is_aff = 1;
    items[0].aff = XMP_AFF_MEMBER;
    snprintf(items[0].jid, sizeof items[0].jid, "%s", "bob@example.test");
    items[0].has_nick = 1;
    snprintf(items[0].nick, sizeof items[0].nick, "%s", "B");
    items[1].is_aff = 1;
    items[1].aff = XMP_AFF_OUTCAST;
    snprintf(items[1].jid, sizeof items[1].jid, "%s", "carol@example.test");
    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx);
    CHECK(mdg_muc_admin_aff_txn(tx, admin_room, items, 2, 0, &err) == 0);
    CHECK(xmp_commit(tx, &err) == XMP_OK);
    tx = NULL;
    CHECK(store_aff(&f, admin_room, "bob@example.test") == XMP_AFF_MEMBER);
    CHECK(store_aff(&f, admin_room, "carol@example.test") ==
          XMP_AFF_OUTCAST);
    memset(&alist, 0, sizeof alist);
    xmp_error_clear(&err);
    CHECK(xmp_read_begin(f.store, &tx, &err) == XMP_OK && tx);
    CHECK(xmp_room_list_affiliations(tx, admin_room, &alist, &err) ==
          XMP_OK);
    {
        size_t i;
        int saw_bob = 0;
        int saw_carol = 0;

        for (i = 0; i < alist.count; i++) {
            if (alist.items[i].jid &&
                strcmp(alist.items[i].jid, "bob@example.test") == 0) {
                saw_bob = 1;
                CHECK_STR(alist.items[i].reserved_nick, "B");
                CHECK(alist.items[i].affiliation == XMP_AFF_MEMBER);
            }
            if (alist.items[i].jid &&
                strcmp(alist.items[i].jid, "carol@example.test") == 0) {
                saw_carol = 1;
                CHECK(alist.items[i].affiliation == XMP_AFF_OUTCAST);
            }
        }
        CHECK(saw_bob && saw_carol);
    }
    xmp_affiliation_list_free(&alist);
    xmp_rollback(tx);
    tx = NULL;
    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx);
    CHECK(mdg_muc_admin_aff_txn(tx, admin_room, items, 0, 1, &err) == 0);
    CHECK(xmp_commit(tx, &err) == XMP_OK);
    tx = NULL;
    CHECK(store_room_exists(f.store, admin_room, &found) == 0);
    CHECK(!found);
    CHECK(mdg_muc_admin_aff_txn(NULL, admin_room, items, 1, 0, &err) != 0);

    /* room_claim_txn reserved nick outcomes. */
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx);
    CHECK(mdg_muc_room_claim_txn(tx, f.store, res_room,
                                 "alice@example.test", "n1", now,
                                 MDG_MUC_LOCK_TIMEOUT_MS, &dto, &outcome,
                                 &err) == 0);
    CHECK(mdg_muc_activate_txn(tx, res_room, &cfg, &err) == 0);
    CHECK(xmp_commit(tx, &err) == XMP_OK);
    tx = NULL;
    store_set_aff(&f, res_room, "carol@example.test", XMP_AFF_MEMBER,
                  XMP_NICK_SET, "Reserved");
    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx);
    rc = mdg_muc_room_claim_txn(tx, f.store, res_room,
                                "carol@example.test", "Other", now,
                                MDG_MUC_LOCK_TIMEOUT_MS, &dto, &outcome,
                                &err);
    CHECK(rc != 0);
    CHECK(outcome == MDG_MUC_OP_RESERVED_NICK_REQUIRED);
    xmp_rollback(tx);
    tx = NULL;
    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx);
    rc = mdg_muc_room_claim_txn(tx, f.store, res_room,
                                "carol@example.test", "Reserved", now,
                                MDG_MUC_LOCK_TIMEOUT_MS, &dto, &outcome,
                                &err);
    CHECK(rc == 0);
    CHECK(outcome == MDG_MUC_OP_OK);
    xmp_rollback(tx);
    tx = NULL;
    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx);
    rc = mdg_muc_room_claim_txn(tx, f.store, res_room,
                                "bob@example.test", "Reserved", now,
                                MDG_MUC_LOCK_TIMEOUT_MS, &dto, &outcome,
                                &err);
    CHECK(rc != 0);
    CHECK(outcome == MDG_MUC_OP_NICK_RESERVED);
    xmp_rollback(tx);
    tx = NULL;

    /* groupchat archive blob/parser helpers and archive txn. */
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx);
    CHECK(mdg_muc_room_claim_txn(tx, f.store, arch_room,
                                 "alice@example.test", "n1", now,
                                 MDG_MUC_LOCK_TIMEOUT_MS, &dto, &outcome,
                                 &err) == 0);
    CHECK(mdg_muc_activate_txn(tx, arch_room, &cfg, &err) == 0);
    CHECK(xmp_commit(tx, &err) == XMP_OK);
    tx = NULL;
    get_room_archive(&f, arch_room, archive, sizeof archive);
    CHECK(archive[0] != '\0');
    CHECK(mdg_sp_parse_stanza(msg_xml, strlen(msg_xml), &root) == MDG_SG_OK);
    CHECK(root != NULL);
    CHECK(mdg_muc_build_groupchat_base(
              root, "harch@conference.example.test/n1", 1,
              XMP_AFF_MEMBER, XMP_ROLE_PARTICIPANT,
              "alice@example.test/r1", &base, &base_len) == 0);
    CHECK(base != NULL && base_len > 0);
    CHECK(mdg_muc_parse_sg_bytes(base, base_len, &bsp, &bsg) == 0);
    CHECK(bsp != NULL && bsg != NULL);
    if (bsp && bsg) {
        CHECK_STR(mdg_sp_attr(bsp, "from"),
                  "harch@conference.example.test/n1");
        CHECK_STR(mdg_sp_attr(bsp, "type"), "groupchat");
        CHECK_STR(mdg_sp_attr(bsp, "id"), "m1");
        CHECK(sg_count_children(bsg, "urn:xmpp:sid:0", "stanza-id") == 0);
        CHECK(sg_count_children(bsg, MDG_MUC_USER_NS, "x") == 1);
    }
    snprintf(distinct[0], sizeof distinct[0], "%s", "alice@example.test");
    snprintf(distinct[1], sizeof distinct[1], "%s", "bob@example.test");
    memset(&areq, 0, sizeof areq);
    memset(&aresp, 0, sizeof aresp);
    snprintf(areq.room, sizeof areq.room, "%s", arch_room);
    snprintf(areq.archive, sizeof areq.archive, "%s", archive);
    snprintf(areq.sender_bare, sizeof areq.sender_bare, "%s",
             "alice@example.test");
    areq.whois_anyone = 1;
    areq.ts = ts;
    areq.base_blob = base;
    areq.base_len = base_len;
    areq.body = (char *)"hi";
    areq.distinct_bares = distinct_ptr;
    areq.distinct_count = 2;
    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx);
    CHECK(mdg_muc_groupchat_archive_txn(tx, f.store, &areq, &aresp,
                                        &err) == 0);
    CHECK(aresp.outcome == MDG_MUC_OP_OK);
    CHECK(strlen(aresp.room_uid) == 36);
    CHECK(aresp.count == 2);
    CHECK(aresp.leaf_uids != NULL);
    if (aresp.leaf_uids) {
        CHECK(strlen(aresp.leaf_uids[0]) == 36);
        CHECK(strlen(aresp.leaf_uids[1]) == 36);
        CHECK(strcmp(aresp.leaf_uids[0], aresp.room_uid) != 0);
        CHECK(strcmp(aresp.leaf_uids[1], aresp.room_uid) != 0);
        CHECK(strcmp(aresp.leaf_uids[0], aresp.leaf_uids[1]) != 0);
    }
    CHECK(xmp_commit(tx, &err) == XMP_OK);
    tx = NULL;

    fetch_archive(&f, archive, &page);
    CHECK(page.count == 1);
    if (page.count == 1) {
        CHECK_STR(page.items[0].uid, aresp.room_uid);
        CHECK_STR(page.items[0].with_jid, "alice@example.test");
        CHECK_STR(page.items[0].body, "hi");
        CHECK(page.items[0].ts == ts);
    }
    if (bsg && aresp.leaf_uids) {
        CHECK(mdg_muc_build_groupchat_blobs(
                  bsg, arch_room, aresp.room_uid, distinct[0],
                  aresp.leaf_uids[0], &rbytes, &rlen, &lbytes, &llen) == 0);
        CHECK(rbytes != NULL && rlen > 0);
        CHECK(lbytes != NULL && llen > 0);
        if (page.count == 1) {
            CHECK(page.items[0].stanza.len == rlen);
            CHECK(page.items[0].stanza.data != NULL);
            if (page.items[0].stanza.len == rlen &&
                page.items[0].stanza.data) {
                CHECK(memcmp(page.items[0].stanza.data, rbytes, rlen) == 0);
            }
        }
    }
    xmp_archive_page_free(&page);

    fetch_archive(&f, "alice@example.test", &page);
    CHECK(page.count == 1);
    if (page.count == 1 && aresp.leaf_uids) {
        CHECK_STR(page.items[0].uid, aresp.leaf_uids[0]);
        CHECK_STR(page.items[0].with_jid, arch_room);
        CHECK_STR(page.items[0].body, "hi");
        CHECK(page.items[0].ts == ts);
        CHECK(page.items[0].stanza.len == llen);
        if (page.items[0].stanza.len == llen && lbytes) {
            CHECK(memcmp(page.items[0].stanza.data, lbytes, llen) == 0);
        }
    }
    xmp_archive_page_free(&page);

    fetch_archive(&f, "bob@example.test", &page);
    CHECK(page.count == 1);
    if (page.count == 1 && aresp.leaf_uids) {
        CHECK_STR(page.items[0].uid, aresp.leaf_uids[1]);
        CHECK_STR(page.items[0].with_jid, arch_room);
        CHECK_STR(page.items[0].body, "hi");
    }
    xmp_archive_page_free(&page);

    /* subject_archive_txn updates subject and adds a room archive row. */
    CHECK(mdg_sp_parse_stanza(subj_xml, strlen(subj_xml), &sroot) ==
          MDG_SG_OK);
    CHECK(sroot != NULL);
    CHECK(mdg_muc_build_groupchat_base(
              sroot, "harch@conference.example.test/n1", 1,
              XMP_AFF_MEMBER, XMP_ROLE_PARTICIPANT,
              "alice@example.test/r1", &sbase, &sbase_len) == 0);
    CHECK(mdg_muc_parse_sg_bytes(sbase, sbase_len, &sbsp, &sbsg) == 0);
    memset(&sreq, 0, sizeof sreq);
    memset(&sresp, 0, sizeof sresp);
    snprintf(sreq.room, sizeof sreq.room, "%s", arch_room);
    snprintf(sreq.archive, sizeof sreq.archive, "%s", archive);
    snprintf(sreq.sender_bare, sizeof sreq.sender_bare, "%s",
             "alice@example.test");
    sreq.whois_anyone = 1;
    sreq.ts = ts + 1;
    sreq.base_blob = sbase;
    sreq.base_len = sbase_len;
    snprintf(sreq.subject, sizeof sreq.subject, "%s", "Topic");
    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx);
    CHECK(mdg_muc_subject_archive_txn(tx, f.store, &sreq, &sresp, &err) ==
          0);
    CHECK(sresp.outcome == MDG_MUC_OP_OK);
    CHECK(sresp.changed == 1);
    CHECK(strlen(sresp.room_uid) == 36);
    CHECK(xmp_commit(tx, &err) == XMP_OK);
    tx = NULL;
    memset(&raw_room, 0, sizeof raw_room);
    xmp_error_clear(&err);
    CHECK(xmp_read_begin(f.store, &tx, &err) == XMP_OK && tx);
    CHECK(xmp_room_get(tx, arch_room, &raw_room, &found, &err) == XMP_OK);
    CHECK(found);
    CHECK_STR(raw_room.subject, "Topic");
    CHECK(raw_room.has_subject_changed_ts);
    CHECK(raw_room.subject_changed_ts == ts + 1);
    xmp_rollback(tx);
    tx = NULL;
    xmp_room_free(&raw_room);
    fetch_archive(&f, archive, &page);
    CHECK(page.count == 2);
    if (page.count == 2) {
        size_t i;
        const xmp_archived_message *row = NULL;

        for (i = 0; i < page.count; i++) {
            if (strcmp(page.items[i].uid, sresp.room_uid) == 0) {
                row = &page.items[i];
            }
        }
        CHECK(row != NULL);
        if (row) {
            CHECK_STR(row->with_jid, "alice@example.test");
            CHECK(row->ts == ts + 1);
            CHECK(row->body == NULL);
            if (sbsg) {
                CHECK(mdg_muc_build_groupchat_blobs(
                          sbsg, arch_room, sresp.room_uid, NULL, NULL,
                          &srbytes, &srlen, &slbytes, &sllen) == 0);
                CHECK(slbytes == NULL);
                CHECK(sllen == 0);
                CHECK(row->stanza.len == srlen);
                if (row->stanza.len == srlen && srbytes) {
                    CHECK(memcmp(row->stanza.data, srbytes, srlen) == 0);
                }
            }
        }
    }
    xmp_archive_page_free(&page);

    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx);
    CHECK(mdg_muc_subject_archive_txn(tx, f.store, &sreq, &sresp, &err) ==
          0);
    CHECK(sresp.outcome == MDG_MUC_OP_OK);
    CHECK(sresp.changed == 0);
    xmp_rollback(tx);
    tx = NULL;

    free(srbytes);
    free(slbytes);
    mdg_sp_free(sbsp);
    mdg_sg_free(sbsg);
    free(sbase);
    mdg_sp_free(sroot);
    free(rbytes);
    free(lbytes);
    mdg_sp_free(bsp);
    mdg_sg_free(bsg);
    free(base);
    mdg_sp_free(root);
    mdg_muc_archive_resp_free(&aresp);

    /* sweep_txn removes only expired locked rooms. */
    CHECK(seed_room_raw(f.store, old_room, "alice@example.test",
                        now - 1000000, 1000, NULL, 0, 0) == 0);
    CHECK(seed_room_raw(f.store, new_room, "alice@example.test", now,
                        MDG_MUC_LOCK_TIMEOUT_MS, NULL, 0, 0) == 0);
    memset(&removed, 0, sizeof removed);
    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK && tx);
    CHECK(mdg_muc_sweep_txn(tx, now, &removed, &err) == 0);
    CHECK(removed.count == 1);
    if (removed.count == 1) {
        CHECK_STR(removed.items[0], old_room);
    }
    CHECK(xmp_commit(tx, &err) == XMP_OK);
    tx = NULL;
    xmp_string_list_free(&removed);
    CHECK(store_room_exists(f.store, old_room, &found) == 0);
    CHECK(!found);
    CHECK(store_room_exists(f.store, new_room, &found) == 0);
    CHECK(found);

    fixture_destroy(&f);
}

static int room_key_present(const mdg_async_key *keys, size_t n,
                            const char *room)
{
    size_t len = strlen(room);
    size_t i;

    for (i = 0; i < n; i++) {
        if (keys[i].kind == MDG_ASYNC_KEY_ROOM && keys[i].len == len &&
            strcmp(keys[i].value, room) == 0 &&
            mdg_async_key_valid(&keys[i])) {
            return 1;
        }
    }
    return 0;
}

static void test_muc_session_room_keys(void)
{
    fixture f;
    mdg_out out;
    mdg_async_key keys[MDG_ASYNC_MAX_KEYS];
    mdg_session alice_other;
    int other_conn = 0;
    size_t n;
    const char *room1 = "kr1@conference.example.test";
    const char *room2 = "kr2@conference.example.test";
    const char *room3 = "kr3@conference.example.test";

    if (fixture_init(&f) != 0) {
        return;
    }
    join_ok(&f, &f.alice_r1, room1, "a1", &out);
    drop_out(&out);
    CHECK(handle_iq(&f, &f.alice_r1,
                    "<iq type='set' id='ki1' "
                    "to='kr1@conference.example.test'>"
                    "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                    "<x xmlns='jabber:x:data' type='submit'/>"
                    "</query></iq>",
                    &out) == 0);
    drop_out(&out);
    join_ok(&f, &f.bob_r1, room1, "b1", &out);
    drop_out(&out);
    join_ok(&f, &f.alice_r1, room2, "a2", &out);
    drop_out(&out);
    join_ok(&f, &f.bob_r1, room3, "b3", &out);
    drop_out(&out);

    memset(keys, 0, sizeof keys);
    n = mdg_muc_session_room_keys(&f.muc, &f.alice_r1, keys,
                                  MDG_ASYNC_MAX_KEYS);
    CHECK(n == 2);
    CHECK(room_key_present(keys, n, room1));
    CHECK(room_key_present(keys, n, room2));
    CHECK(!room_key_present(keys, n, room3));

    n = mdg_muc_session_room_keys(&f.muc, &f.bob_r1, keys,
                                  MDG_ASYNC_MAX_KEYS);
    CHECK(n == 2);
    CHECK(room_key_present(keys, n, room1));
    CHECK(!room_key_present(keys, n, room2));
    CHECK(room_key_present(keys, n, room3));

    n = mdg_muc_session_room_keys(&f.muc, &f.carol_r1, keys,
                                  MDG_ASYNC_MAX_KEYS);
    CHECK(n == 0);

    /* Cap overflow returns SIZE_MAX so callers collapse to GLOBAL. */
    n = mdg_muc_session_room_keys(&f.muc, &f.alice_r1, keys, 1);
    CHECK(n == SIZE_MAX);
    n = mdg_muc_session_room_keys(&f.muc, &f.bob_r1, keys, 1);
    CHECK(n == SIZE_MAX);
    n = mdg_muc_session_room_keys(&f.muc, &f.alice_r1, keys, 0);
    CHECK(n == SIZE_MAX);
    n = mdg_muc_session_room_keys(&f.muc, &f.carol_r1, keys, 0);
    CHECK(n == 0);
    n = mdg_muc_session_room_keys(&f.muc, &f.alice_r1, keys, 2);
    CHECK(n == 2);
    CHECK(room_key_present(keys, n, room1));
    CHECK(room_key_present(keys, n, room2));

    /* Occupancy matches the session pointer, not the bare JID. */
    make_session(&alice_other, "alice", "example.test", "r2", &other_conn);
    n = mdg_muc_session_room_keys(&f.muc, &alice_other, keys,
                                  MDG_ASYNC_MAX_KEYS);
    CHECK(n == 0);
    CHECK(mdg_muc_session_room_keys(NULL, &f.alice_r1, keys,
                                    MDG_ASYNC_MAX_KEYS) == 0);
    CHECK(mdg_muc_session_room_keys(&f.muc, NULL, keys,
                                    MDG_ASYNC_MAX_KEYS) == 0);
    fixture_destroy(&f);
}

/* ---- M2 async MUC config/admin tests ---------------------------------- */

typedef struct {
    char label[8];
    unsigned char *bytes;
    size_t len;
} muc_cap_item;

typedef struct {
    muc_cap_item *items;
    size_t count;
    size_t cap;
} muc_capture;

static void cap_free(muc_capture *c)
{
    size_t i;

    if (!c)
        return;
    for (i = 0; i < c->count; i++)
        free(c->items[i].bytes);
    free(c->items);
    memset(c, 0, sizeof *c);
}

static void cap_reset(muc_capture *c)
{
    size_t i;

    for (i = 0; i < c->count; i++)
        free(c->items[i].bytes);
    free(c->items);
    memset(c, 0, sizeof *c);
}

static const char *cap_conn_label(fixture *f, mdg_conn_token conn)
{
    if (conn == f->alice_r1.conn)
        return "alice";
    if (conn == f->bob_r1.conn)
        return "bob";
    if (conn == f->carol_r1.conn)
        return "carol";
    return "other";
}

static void cap_append(fixture *f, muc_capture *c, const mdg_out *out)
{
    size_t i;

    if (!c || !out)
        return;
    for (i = 0; i < out->count; i++) {
        char *bytes = NULL;
        size_t len = 0;

        if (mdg_sg_serialize(out->items[i].stanza, &bytes, &len) !=
            MDG_SG_OK || !bytes) {
            free(bytes);
            CHECK(0);
            continue;
        }
        if (c->count == c->cap) {
            size_t ncap = c->cap ? c->cap * 2u : 8u;
            muc_cap_item *grown =
                realloc(c->items, ncap * sizeof *c->items);

            CHECK(grown != NULL);
            if (!grown) {
                free(bytes);
                return;
            }
            c->items = grown;
            c->cap = ncap;
        }
        memset(&c->items[c->count], 0, sizeof c->items[c->count]);
        snprintf(c->items[c->count].label,
                 sizeof c->items[c->count].label, "%s",
                 cap_conn_label(f, out->items[i].conn));
        c->items[c->count].bytes = (unsigned char *)bytes;
        c->items[c->count].len = len;
        c->count++;
    }
}

static int cap_equal(const muc_capture *a, const muc_capture *b)
{
    size_t i;

    if (a->count != b->count)
        return 0;
    for (i = 0; i < a->count; i++) {
        if (strcmp(a->items[i].label, b->items[i].label) != 0 ||
            a->items[i].len != b->items[i].len ||
            memcmp(a->items[i].bytes, b->items[i].bytes,
                   a->items[i].len) != 0)
            return 0;
    }
    return 1;
}

typedef struct {
    fixture *f;
    xp_io *loop;
    mdg_async *a;
    mdg_session *current;
    muc_capture *cap;
    int conn_current;
    int leave_done_count;
    mdg_conn_id leave_done_conn;
    uint64_t leave_done_serial;
    char leave_done_full[MDG_JID_MAX];
} muc_async_env;

static void env_session_leave_done(void *ctx, mdg_conn_id conn,
                                   uint64_t session_serial, const char *full)
{
    muc_async_env *e = (muc_async_env *)ctx;

    if (!e)
        return;
    e->leave_done_count++;
    e->leave_done_conn = conn;
    e->leave_done_serial = session_serial;
    snprintf(e->leave_done_full, sizeof e->leave_done_full, "%s",
             full ? full : "");
}

static int env_conn_current(void *ctx, mdg_conn_id conn,
                            uint64_t session_serial, const char *full)
{
    muc_async_env *e = (muc_async_env *)ctx;

    (void)conn;
    (void)session_serial;
    (void)full;
    return e ? e->conn_current : 0;
}

static int env_replay(void *ctx, mdg_conn_id conn, const sp_node *root)
{
    (void)ctx;
    (void)conn;
    (void)root;
    return 0;
}

static void env_deliver(void *ctx, const mdg_out *out)
{
    muc_async_env *e = (muc_async_env *)ctx;

    if (e && e->cap)
        cap_append(e->f, e->cap, out);
}

static struct mdg_muc *env_muc(void *ctx)
{
    muc_async_env *e = (muc_async_env *)ctx;

    return e && e->f ? &e->f->muc : NULL;
}

static mdg_session *env_session_current(void *ctx, mdg_conn_id conn,
                                        uint64_t session_serial,
                                        const char *full)
{
    muc_async_env *e = (muc_async_env *)ctx;

    (void)conn;
    if (!e || !e->current)
        return NULL;
    if (e->current->serial != session_serial)
        return NULL;
    if (full && strcmp(e->current->full, full) != 0)
        return NULL;
    return e->current;
}

static int env_init(muc_async_env *e, fixture *f, muc_capture *cap)
{
    mdg_async_callbacks cb;

    memset(e, 0, sizeof *e);
    e->f = f;
    e->cap = cap;
    e->conn_current = 1;
    e->loop = xp_io_create();
    if (!e->loop)
        return -1;
    memset(&cb, 0, sizeof cb);
    cb.ctx = e;
    cb.conn_current = env_conn_current;
    cb.replay_stanza = env_replay;
    cb.deliver_out = env_deliver;
    cb.muc = env_muc;
    cb.session_current = env_session_current;
    cb.session_leave_done = env_session_leave_done;
    e->a = mdg_async_create(e->loop, f->store, &cb);
    if (!e->a) {
        xp_io_destroy(e->loop);
        e->loop = NULL;
        return -1;
    }
    return 0;
}

static void env_destroy(muc_async_env *e)
{
    if (!e)
        return;
    if (e->a) {
        mdg_async_destroy(e->a);
        e->a = NULL;
    }
    if (e->loop) {
        xp_io_destroy(e->loop);
        e->loop = NULL;
    }
}

static void env_pump_done(muc_async_env *e, int timeout_ms)
{
    uint64_t deadline = xp_wall_ms() + (uint64_t)timeout_ms;

    for (;;) {
        mdg_async_poll(e->a);
        if (mdg_async_writes_pending(e->a) == 0) {
            mdg_async_poll(e->a);
            break;
        }
        if (xp_wall_ms() >= deadline)
            break;
        mdg_thread_sleep_ms(1);
    }
}

static int submit_async_iq_xml(muc_async_env *e, const mdg_session *sender,
                               const char *xml, mdg_out *sync_out,
                               int *submitted)
{
    sp_node *root = NULL;
    int rc;

    memset(sync_out, 0, sizeof *sync_out);
    *submitted = 0;
    if (mdg_sp_parse_stanza(xml, strlen(xml), &root) != MDG_SG_OK ||
        !root) {
        mdg_sp_free(root);
        return -1;
    }
    rc = mdg_muc_async_handle_iq(
        e->a, &e->f->muc, (mdg_conn_id)(uintptr_t)sender->conn, sender,
        root, sync_out, submitted);
    mdg_sp_free(root);
    return rc;
}

static void run_sync_iq_capture(fixture *f, const mdg_session *sender,
                                const char *xml, muc_capture *cap)
{
    mdg_out out;

    memset(&out, 0, sizeof out);
    CHECK(handle_iq(f, sender, xml, &out) == 0);
    cap_append(f, cap, &out);
    mdg_out_free(&out);
}

static void run_async_iq_capture(muc_async_env *e,
                                 const mdg_session *sender, const char *xml,
                                 muc_capture *cap)
{
    mdg_out sync;
    int submitted = 0;
    int rc;

    e->cap = cap;
    e->current = (mdg_session *)(uintptr_t)sender;
    rc = submit_async_iq_xml(e, sender, xml, &sync, &submitted);
    CHECK(rc > 0);
    if (rc > 0) {
        if (submitted) {
            env_pump_done(e, 5000);
        } else {
            cap_append(e->f, cap, &sync);
        }
    }
    mdg_out_free(&sync);
}

static int cfg_eq(const mdg_muc_config *a, const mdg_muc_config *b)
{
    return a->persistent == b->persistent &&
           a->membersonly == b->membersonly &&
           a->moderated == b->moderated &&
           a->changesubject == b->changesubject &&
           a->whois_anyone == b->whois_anyone &&
           a->maxusers == b->maxusers &&
           a->maxusers_none == b->maxusers_none &&
           a->has_roomname == b->has_roomname &&
           a->has_roomdesc == b->has_roomdesc &&
           strcmp(a->roomname, b->roomname) == 0 &&
           strcmp(a->roomdesc, b->roomdesc) == 0;
}

static int admin_item_eq(const mdg_muc_admin_item *a,
                         const mdg_muc_admin_item *b)
{
    return a->is_aff == b->is_aff && a->role == b->role &&
           a->aff == b->aff && strcmp(a->jid, b->jid) == 0 &&
           a->has_nick == b->has_nick &&
           strcmp(a->nick, b->nick) == 0 &&
           a->has_reason == b->has_reason &&
           strcmp(a->reason, b->reason) == 0;
}

static int cfg_req_eq(const mdg_muc_cfg_request *a,
                      const mdg_muc_cfg_request *b)
{
    uint32_t i;

    if (a->subop != b->subop || a->had_occupants != b->had_occupants ||
        a->send_self != b->send_self ||
        strcmp(a->room, b->room) != 0 ||
        strcmp(a->archive, b->archive) != 0 ||
        a->room_gen != b->room_gen ||
        strcmp(a->actor_bare, b->actor_bare) != 0 ||
        strcmp(a->actor_full, b->actor_full) != 0 ||
        strcmp(a->actor_nick, b->actor_nick) != 0 ||
        a->actor_aff != b->actor_aff || a->actor_role != b->actor_role ||
        !cfg_eq(&a->cfg, &b->cfg) || a->destroy != b->destroy ||
        a->has_destroy_alt != b->has_destroy_alt ||
        strcmp(a->destroy_alt, b->destroy_alt) != 0 ||
        a->has_destroy_reason != b->has_destroy_reason ||
        strcmp(a->destroy_reason, b->destroy_reason) != 0 ||
        a->item_count != b->item_count)
        return 0;
    for (i = 0; i < a->item_count; i++) {
        if (!admin_item_eq(&a->items[i], &b->items[i]))
            return 0;
    }
    return 1;
}

static int cfg_resp_eq(const mdg_muc_cfg_response *a,
                       const mdg_muc_cfg_response *b)
{
    return a->outcome == b->outcome && a->destroyed == b->destroyed &&
           a->created == b->created && a->changed == b->changed &&
           a->state_valid == b->state_valid && a->state == b->state &&
           cfg_eq(&a->cfg, &b->cfg) &&
           strcmp(a->room.jid, b->room.jid) == 0 &&
           strcmp(a->room.archive, b->room.archive) == 0 &&
           a->room.state == b->room.state &&
           a->room.created == b->room.created &&
           strcmp(a->room.subject, b->room.subject) == 0 &&
           a->room.has_subject_ts == b->room.has_subject_ts &&
           a->room.subject_ts == b->room.subject_ts &&
           cfg_eq(&a->room.cfg, &b->room.cfg) &&
           a->room.owner_aff == b->room.owner_aff &&
           a->room.has_lock_deadline == b->room.has_lock_deadline &&
           a->room.lock_deadline_ms == b->room.lock_deadline_ms;
}

static void fill_cfg_req_common(mdg_muc_cfg_request *r, uint8_t subop)
{
    memset(r, 0, sizeof *r);
    r->subop = subop;
    snprintf(r->room, sizeof r->room, "%s", "room@conference.example.test");
    snprintf(r->archive, sizeof r->archive, "%s",
             "room@conference.example.test#7");
    r->room_gen = 7;
    snprintf(r->actor_bare, sizeof r->actor_bare, "%s",
             "alice@example.test");
    snprintf(r->actor_full, sizeof r->actor_full, "%s",
             "alice@example.test/r1");
    snprintf(r->actor_nick, sizeof r->actor_nick, "%s", "n1");
    r->actor_aff = XMP_AFF_OWNER;
    r->actor_role = XMP_ROLE_MODERATOR;
    test_fill_cfg(&r->cfg, 1, 0);
    r->cfg.whois_anyone = 1;
    r->cfg.moderated = 1;
    r->cfg.changesubject = 1;
    r->cfg.has_roomdesc = 1;
    snprintf(r->cfg.roomdesc, sizeof r->cfg.roomdesc, "%s", "Desc");
}

static void make_aff_item(mdg_muc_admin_item *it, xmp_affiliation aff,
                          const char *jid, int has_nick, const char *nick,
                          int has_reason, const char *reason)
{
    memset(it, 0, sizeof *it);
    it->is_aff = 1;
    it->aff = aff;
    snprintf(it->jid, sizeof it->jid, "%s", jid);
    it->has_nick = has_nick;
    if (nick)
        snprintf(it->nick, sizeof it->nick, "%s", nick);
    it->has_reason = has_reason;
    if (reason)
        snprintf(it->reason, sizeof it->reason, "%s", reason);
}

static void make_role_item(mdg_muc_admin_item *it, xmp_role role,
                           const char *nick, int has_reason,
                           const char *reason)
{
    memset(it, 0, sizeof *it);
    it->is_aff = 0;
    it->role = role;
    it->has_nick = 1;
    snprintf(it->nick, sizeof it->nick, "%s", nick);
    it->has_reason = has_reason;
    if (reason)
        snprintf(it->reason, sizeof it->reason, "%s", reason);
}

static void test_async_muc_cfg_codec_roundtrip(void)
{
    unsigned char *buf = malloc(MDG_ASYNC_MUC_CONFIG_REQUEST_CAP);
    unsigned char *rbuf = malloc(MDG_ASYNC_MUC_CONFIG_RESPONSE_CAP);
    mdg_muc_admin_item items[2];
    uint8_t subops[] = {
        MDG_MUC_SUB_ACTIVATE,      MDG_MUC_SUB_RECONFIGURE,
        MDG_MUC_SUB_OWNER_DESTROY, MDG_MUC_SUB_CANCEL_DESTROY,
        MDG_MUC_SUB_ADMIN_AFF,     MDG_MUC_SUB_ADMIN_ROLE
    };
    size_t si;

    CHECK(buf != NULL && rbuf != NULL);
    if (!buf || !rbuf) {
        free(buf);
        free(rbuf);
        return;
    }
    for (si = 0; si < sizeof subops / sizeof subops[0]; si++) {
        mdg_muc_cfg_request r;
        mdg_muc_cfg_request u;
        size_t need;
        size_t packed = 0;

        fill_cfg_req_common(&r, subops[si]);
        if (subops[si] == MDG_MUC_SUB_RECONFIGURE) {
            r.cfg.persistent = 0;
            r.cfg.membersonly = 1;
            r.destroy = 1;
            r.had_occupants = 1;
        } else if (subops[si] == MDG_MUC_SUB_OWNER_DESTROY) {
            r.destroy = 1;
            r.has_destroy_alt = 1;
            snprintf(r.destroy_alt, sizeof r.destroy_alt, "%s",
                     "alt@example.test/room");
            r.has_destroy_reason = 1;
            snprintf(r.destroy_reason, sizeof r.destroy_reason, "%s", "bye");
        } else if (subops[si] == MDG_MUC_SUB_CANCEL_DESTROY) {
            r.send_self = 1;
        } else if (subops[si] == MDG_MUC_SUB_ADMIN_AFF) {
            r.destroy = 1;
            r.item_count = 2;
            make_aff_item(&items[0], XMP_AFF_MEMBER, "bob@example.test", 1,
                          "B", 1, "welcome");
            make_aff_item(&items[1], XMP_AFF_OUTCAST, "carol@example.test",
                          0, NULL, 0, NULL);
            r.items = items;
        } else if (subops[si] == MDG_MUC_SUB_ADMIN_ROLE) {
            r.item_count = 2;
            make_role_item(&items[0], XMP_ROLE_VISITOR, "n2", 1, "quiet");
            make_role_item(&items[1], XMP_ROLE_NONE, "n3", 0, NULL);
            r.items = items;
        }
        need = mdg_muc_cfg_request_size(&r);
        CHECK(need > 0);
        CHECK(mdg_muc_cfg_request_pack(buf, need, &r, &packed) == 0);
        CHECK(packed == need);
        memset(&u, 0, sizeof u);
        CHECK(mdg_muc_cfg_request_unpack(buf, need, &u) == 0);
        CHECK(cfg_req_eq(&r, &u));
        mdg_muc_cfg_request_free(&u);
    }
    {
        mdg_muc_cfg_response r;
        mdg_muc_cfg_response u;
        size_t need;
        size_t packed = 0;

        memset(&r, 0, sizeof r);
        r.outcome = MDG_MUC_OP_OK;
        r.destroyed = 1;
        r.changed = 1;
        r.state_valid = 1;
        r.state = XMP_ROOM_ACTIVE;
        test_fill_cfg(&r.cfg, 1, 1);
        r.cfg.whois_anyone = 1;
        snprintf(r.room.jid, sizeof r.room.jid, "%s",
                 "room@conference.example.test");
        snprintf(r.room.archive, sizeof r.room.archive, "%s",
                 "room@conference.example.test#3");
        r.room.state = XMP_ROOM_ACTIVE;
        r.room.created = 1;
        snprintf(r.room.subject, sizeof r.room.subject, "%s", "Topic");
        r.room.has_subject_ts = 1;
        r.room.subject_ts = 123456;
        r.room.cfg = r.cfg;
        r.room.owner_aff = XMP_AFF_OWNER;
        r.room.has_lock_deadline = 1;
        r.room.lock_deadline_ms = 999999;
        need = mdg_muc_cfg_response_size(&r);
        CHECK(need > 0);
        CHECK(mdg_muc_cfg_response_pack(rbuf, need, &r, &packed) == 0);
        CHECK(packed == need);
        memset(&u, 0, sizeof u);
        CHECK(mdg_muc_cfg_response_unpack(rbuf, need, &u) == 0);
        CHECK(cfg_resp_eq(&r, &u));
        mdg_muc_cfg_response_free(&u);
        /* Failure response without room DTO. */
        memset(&r, 0, sizeof r);
        r.outcome = MDG_MUC_OP_STORE_FAILURE;
        test_fill_cfg(&r.cfg, 0, 0);
        need = mdg_muc_cfg_response_size(&r);
        CHECK(need > 0);
        CHECK(mdg_muc_cfg_response_pack(rbuf, need, &r, &packed) == 0);
        memset(&u, 0, sizeof u);
        CHECK(mdg_muc_cfg_response_unpack(rbuf, need, &u) == 0);
        CHECK(cfg_resp_eq(&r, &u));
        mdg_muc_cfg_response_free(&u);
    }
    free(buf);
    free(rbuf);
}

static void expect_req_unpack_fail(const unsigned char *buf, size_t len)
{
    mdg_muc_cfg_request u;
    int rc = mdg_muc_cfg_request_unpack(buf, len, &u);

    if (rc == 0)
        mdg_muc_cfg_request_free(&u);
    CHECK(rc != 0);
}

static void expect_resp_unpack_fail(const unsigned char *buf, size_t len)
{
    mdg_muc_cfg_response u;
    int rc = mdg_muc_cfg_response_unpack(buf, len, &u);

    if (rc == 0)
        mdg_muc_cfg_response_free(&u);
    CHECK(rc != 0);
}

static void test_async_muc_cfg_codec_corrupt(void)
{
    mdg_muc_cfg_request r;
    mdg_muc_cfg_request bad;
    mdg_muc_admin_item items[65];
    size_t need;
    size_t packed = 0;
    unsigned char *buf;
    unsigned char *mut;
    unsigned char *resp_buf;
    size_t resp_need;
    size_t i;

    memset(&r, 0, sizeof r);
    fill_cfg_req_common(&r, MDG_MUC_SUB_RECONFIGURE);
    r.cfg.persistent = 0;
    r.cfg.membersonly = 1;
    r.destroy = 1;
    need = mdg_muc_cfg_request_size(&r);
    CHECK(need > 0);
    buf = malloc(need + 8);
    mut = malloc(need + 8);
    CHECK(buf != NULL && mut != NULL);
    if (!buf || !mut) {
        free(buf);
        free(mut);
        return;
    }
    CHECK(mdg_muc_cfg_request_pack(buf, need - 1, &r, &packed) != 0);
    CHECK(packed == 0);
    CHECK(mdg_muc_cfg_request_pack(buf, need, &r, &packed) == 0);
    CHECK(packed == need);
    for (i = 0; i < need; i++)
        expect_req_unpack_fail(buf, i);
    memcpy(mut, buf, need);
    mut[need] = 0;
    expect_req_unpack_fail(mut, need + 1);
    memcpy(mut, buf, need);
    {
        uint32_t v = 2;

        memcpy(mut, &v, sizeof v);
        expect_req_unpack_fail(mut, need);
        v = 99;
        memcpy(mut + 4, &v, sizeof v);
        expect_req_unpack_fail(mut, need);
        v = 0;
        memcpy(mut + 4, &v, sizeof v);
        expect_req_unpack_fail(mut, need);
        v = 0x80;
        memcpy(mut + 8, &v, sizeof v);
        expect_req_unpack_fail(mut, need);
        v = 1;
        memcpy(mut + 12, &v, sizeof v);
        expect_req_unpack_fail(mut, need);
    }

    /* Semantic validation of request fields. */
    fill_cfg_req_common(&bad, MDG_MUC_SUB_ACTIVATE);
    snprintf(bad.room, sizeof bad.room, "%s", "bad room");
    CHECK(mdg_muc_cfg_request_size(&bad) == 0);
    fill_cfg_req_common(&bad, MDG_MUC_SUB_ACTIVATE);
    bad.archive[0] = '\0';
    CHECK(mdg_muc_cfg_request_size(&bad) == 0);
    fill_cfg_req_common(&bad, MDG_MUC_SUB_ACTIVATE);
    snprintf(bad.actor_bare, sizeof bad.actor_bare, "%s",
             "alice@example.test/r1");
    CHECK(mdg_muc_cfg_request_size(&bad) == 0);
    fill_cfg_req_common(&bad, MDG_MUC_SUB_ACTIVATE);
    snprintf(bad.actor_full, sizeof bad.actor_full, "%s",
             "alice@example.test");
    CHECK(mdg_muc_cfg_request_size(&bad) == 0);
    fill_cfg_req_common(&bad, MDG_MUC_SUB_ACTIVATE);
    bad.actor_nick[0] = '\x01';
    CHECK(mdg_muc_cfg_request_size(&bad) == 0);
    fill_cfg_req_common(&bad, MDG_MUC_SUB_ACTIVATE);
    bad.actor_aff = (xmp_affiliation)99;
    CHECK(mdg_muc_cfg_request_size(&bad) == 0);
    fill_cfg_req_common(&bad, MDG_MUC_SUB_ACTIVATE);
    bad.actor_role = (xmp_role)99;
    CHECK(mdg_muc_cfg_request_size(&bad) == 0);
    fill_cfg_req_common(&bad, MDG_MUC_SUB_ACTIVATE);
    bad.flags = 0x80;
    CHECK(mdg_muc_cfg_request_size(&bad) == 0);
    fill_cfg_req_common(&bad, MDG_MUC_SUB_ACTIVATE);
    bad.cfg.maxusers = 0;
    CHECK(mdg_muc_cfg_request_size(&bad) == 0);
    fill_cfg_req_common(&bad, MDG_MUC_SUB_ACTIVATE);
    bad.cfg.maxusers = MDG_MUC_MAX_OCCUPANTS + 1u;
    CHECK(mdg_muc_cfg_request_size(&bad) == 0);
    fill_cfg_req_common(&bad, MDG_MUC_SUB_ACTIVATE);
    bad.cfg.has_roomname = 0;
    CHECK(mdg_muc_cfg_request_size(&bad) == 0);
    fill_cfg_req_common(&bad, MDG_MUC_SUB_ACTIVATE);
    memset(bad.cfg.roomname, 'a', MDG_MUC_TEXT_MAX + 1);
    CHECK(mdg_muc_cfg_request_size(&bad) == 0);
    fill_cfg_req_common(&bad, MDG_MUC_SUB_OWNER_DESTROY);
    bad.has_destroy_alt = 1;
    CHECK(mdg_muc_cfg_request_size(&bad) == 0);
    fill_cfg_req_common(&bad, MDG_MUC_SUB_OWNER_DESTROY);
    bad.has_destroy_reason = 1;
    CHECK(mdg_muc_cfg_request_size(&bad) == 0);
    fill_cfg_req_common(&bad, MDG_MUC_SUB_OWNER_DESTROY);
    snprintf(bad.destroy_alt, sizeof bad.destroy_alt, "%s", "bad jid");
    CHECK(mdg_muc_cfg_request_size(&bad) == 0);
    fill_cfg_req_common(&bad, MDG_MUC_SUB_ADMIN_AFF);
    bad.item_count = 0;
    bad.items = NULL;
    CHECK(mdg_muc_cfg_request_size(&bad) == 0);
    memset(items, 0, sizeof items);
    for (i = 0; i < 65; i++)
        make_aff_item(&items[i], XMP_AFF_MEMBER, "bob@example.test", 0,
                      NULL, 0, NULL);
    bad.item_count = 65;
    bad.items = items;
    CHECK(mdg_muc_cfg_request_size(&bad) == 0);
    bad.item_count = 1;
    bad.subop = MDG_MUC_SUB_ADMIN_ROLE;
    CHECK(mdg_muc_cfg_request_size(&bad) == 0);
    bad.subop = MDG_MUC_SUB_ADMIN_AFF;
    snprintf(items[0].jid, sizeof items[0].jid, "%s", "bad jid");
    CHECK(mdg_muc_cfg_request_size(&bad) == 0);
    make_aff_item(&items[0], XMP_AFF_OUTCAST, "bob@example.test", 1, "B",
                  0, NULL);
    CHECK(mdg_muc_cfg_request_size(&bad) == 0);
    make_aff_item(&items[0], XMP_AFF_MEMBER, "bob@example.test", 0, NULL,
                  1, "");
    CHECK(mdg_muc_cfg_request_size(&bad) == 0);
    memset(items, 0, sizeof items);
    make_role_item(&items[0], XMP_ROLE_VISITOR, "n2", 0, NULL);
    items[0].has_nick = 0;
    items[0].nick[0] = '\0';
    bad.subop = MDG_MUC_SUB_ADMIN_ROLE;
    bad.item_count = 1;
    CHECK(mdg_muc_cfg_request_size(&bad) == 0);

    /* Response corrupt/truncation/trailing and invalid fields/size. */
    memset(&bad, 0, sizeof bad);
    {
        mdg_muc_cfg_response rr;

        memset(&rr, 0, sizeof rr);
        rr.outcome = MDG_MUC_OP_OK;
        rr.state_valid = 1;
        rr.state = XMP_ROOM_ACTIVE;
        test_fill_cfg(&rr.cfg, 1, 0);
        resp_need = mdg_muc_cfg_response_size(&rr);
        CHECK(resp_need > 0);
        resp_buf = malloc(resp_need + 8);
        CHECK(resp_buf != NULL);
        if (!resp_buf) {
            free(buf);
            free(mut);
            return;
        }
        CHECK(mdg_muc_cfg_response_pack(resp_buf, resp_need - 1, &rr,
                                        &packed) != 0);
        CHECK(mdg_muc_cfg_response_pack(resp_buf, resp_need, &rr, &packed) ==
              0);
        for (i = 0; i < resp_need; i++)
            expect_resp_unpack_fail(resp_buf, i);
        memcpy(mut, resp_buf, resp_need);
        mut[resp_need] = 0;
        expect_resp_unpack_fail(mut, resp_need + 1);
        memcpy(mut, resp_buf, resp_need);
        {
            uint32_t v = 2;

            memcpy(mut, &v, sizeof v);
            expect_resp_unpack_fail(mut, resp_need);
            v = 99;
            memcpy(mut + 4, &v, sizeof v);
            expect_resp_unpack_fail(mut, resp_need);
            v = 0x80;
            memcpy(mut + 8, &v, sizeof v);
            expect_resp_unpack_fail(mut, resp_need);
            v = 2;
            memcpy(mut + 12, &v, sizeof v);
            expect_resp_unpack_fail(mut, resp_need);
            v = 0;
            memcpy(mut + 20, &v, sizeof v); /* cfg maxusers */
            expect_resp_unpack_fail(mut, resp_need);
        }
        rr.outcome = (mdg_muc_outcome)99;
        CHECK(mdg_muc_cfg_response_size(&rr) == 0);
        rr.outcome = MDG_MUC_OP_OK;
        rr.state_valid = 0;
        rr.state = XMP_ROOM_ACTIVE;
        CHECK(mdg_muc_cfg_response_size(&rr) == 0);
        rr.state = XMP_ROOM_LOCKED;
        rr.room.jid[0] = 'x';
        CHECK(mdg_muc_cfg_response_size(&rr) == 0);
        free(resp_buf);
    }
    free(buf);
    free(mut);
}


static void setup_active_persistent(fixture *f, const char *room,
                                    int with_carol)
{
    mdg_out out;
    char xml[2048];

    join_ok(f, &f->alice_r1, room, "n1", &out);
    drop_out(&out);
    submit_owner_iq(xml, sizeof xml, "act", room,
                    MUC_FORM_TYPE
                    "<field var='muc#roomconfig_persistentroom'>"
                    "<value>1</value></field>");
    CHECK(handle_iq(f, &f->alice_r1, xml, &out) == 0);
    drop_out(&out);
    join_ok(f, &f->bob_r1, room, "n2", &out);
    drop_out(&out);
    if (with_carol) {
        join_ok(f, &f->carol_r1, room, "n3", &out);
        drop_out(&out);
    }
}

static void setup_owner_gone_bob(fixture *f, const char *room, int persistent)
{
    mdg_out out;
    char xml[2048];
    char leave[512];

    join_ok(f, &f->alice_r1, room, "n1", &out);
    drop_out(&out);
    if (persistent) {
        submit_owner_iq(xml, sizeof xml, "op0", room,
                        MUC_FORM_TYPE
                        "<field var='muc#roomconfig_persistentroom'>"
                        "<value>1</value></field>");
    } else {
        snprintf(xml, sizeof xml,
                 "<iq type='set' id='op0' to='%s'>"
                 "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                 "<x xmlns='jabber:x:data' type='submit'/></query></iq>",
                 room);
    }
    CHECK(handle_iq(f, &f->alice_r1, xml, &out) == 0);
    drop_out(&out);
    join_ok(f, &f->bob_r1, room, "n2", &out);
    drop_out(&out);
    snprintf(leave, sizeof leave,
             "<presence type='unavailable' to='%s/n1'/>", room);
    CHECK(handle_presence(f, &f->alice_r1, leave, &out) == 0);
    drop_out(&out);
}

static void parity_begin(fixture *fs, fixture *fa, muc_async_env *ea,
                         muc_capture *cs, muc_capture *ca)
{
    memset(cs, 0, sizeof *cs);
    memset(ca, 0, sizeof *ca);
    if (fixture_init(fs) != 0 || fixture_init(fa) != 0)
        return;
    if (env_init(ea, fa, ca) != 0)
        CHECK(0);
}

static void parity_end(fixture *fs, fixture *fa, muc_async_env *ea,
                       muc_capture *cs, muc_capture *ca)
{
    env_destroy(ea);
    cap_free(cs);
    cap_free(ca);
    fixture_destroy(fs);
    fixture_destroy(fa);
}

static void test_async_muc_config_parity(void)
{
    fixture fs;
    fixture fa;
    muc_capture cs;
    muc_capture ca;
    muc_async_env ea;
    const char *room = "cfgpar@conference.example.test";
    char xml[4096];
    bool found = false;

    memset(&fs, 0, sizeof fs);
    memset(&fa, 0, sizeof fa);
    memset(&ea, 0, sizeof ea);
    parity_begin(&fs, &fa, &ea, &cs, &ca);
    if (!fs.store || !fa.store || !ea.a) {
        parity_end(&fs, &fa, &ea, &cs, &ca);
        return;
    }
    setup_active_persistent(&fs, room, 1);
    setup_active_persistent(&fa, room, 1);

    submit_owner_iq(xml, sizeof xml, "rq1", room,
                    MUC_FORM_TYPE
                    "<field var='muc#roomconfig_persistentroom'>"
                    "<value>1</value></field>"
                    "<field var='muc#roomconfig_whois'>"
                    "<value>anyone</value></field>"
                    "<field var='muc#roomconfig_maxusers'>"
                    "<value>40</value></field>"
                    "<field var='muc#roomconfig_roomname'>"
                    "<value>Hall</value></field>");
    run_sync_iq_capture(&fs, &fs.alice_r1, xml, &cs);
    run_async_iq_capture(&ea, &fa.alice_r1, xml, &ca);
    CHECK(cap_equal(&cs, &ca));
    store_config_has(&fs, room, "muc#roomconfig_whois", "anyone");
    store_config_has(&fa, room, "muc#roomconfig_whois", "anyone");
    store_config_has(&fa, room, "muc#roomconfig_maxusers", "40");
    cap_reset(&cs);
    cap_reset(&ca);

    snprintf(xml, sizeof xml,
             "<iq type='set' id='aff1' to='%s'>"
             "<query xmlns='http://jabber.org/protocol/muc#admin'>"
             "<item affiliation='member' jid='bob@example.test'>"
             "<reason>hi</reason></item></query></iq>",
             room);
    run_sync_iq_capture(&fs, &fs.alice_r1, xml, &cs);
    run_async_iq_capture(&ea, &fa.alice_r1, xml, &ca);
    CHECK(cap_equal(&cs, &ca));
    CHECK(store_aff(&fs, room, "bob@example.test") == XMP_AFF_MEMBER);
    CHECK(store_aff(&fa, room, "bob@example.test") == XMP_AFF_MEMBER);
    cap_reset(&cs);
    cap_reset(&ca);

    snprintf(xml, sizeof xml,
             "<iq type='set' id='role1' to='%s'>"
             "<query xmlns='http://jabber.org/protocol/muc#admin'>"
             "<item nick='n2' role='moderator'><reason>lead</reason></item>"
             "<item nick='n3' role='visitor'/></query></iq>",
             room);
    run_sync_iq_capture(&fs, &fs.alice_r1, xml, &cs);
    run_async_iq_capture(&ea, &fa.alice_r1, xml, &ca);
    CHECK(cap_equal(&cs, &ca));
    cap_reset(&cs);
    cap_reset(&ca);

    snprintf(xml, sizeof xml,
             "<iq type='set' id='d1' to='%s'>"
             "<query xmlns='http://jabber.org/protocol/muc#owner'>"
             "<destroy jid='alt@example.test/room'>"
             "<reason>bye</reason></destroy></query></iq>",
             room);
    run_sync_iq_capture(&fs, &fs.alice_r1, xml, &cs);
    run_async_iq_capture(&ea, &fa.alice_r1, xml, &ca);
    CHECK(cap_equal(&cs, &ca));
    CHECK(store_room_exists(fs.store, room, &found) == 0 && !found);
    found = true;
    CHECK(store_room_exists(fa.store, room, &found) == 0 && !found);
    CHECK(mdg_muc_room_exists(&fs.muc, room) == 0);
    CHECK(mdg_muc_room_exists(&fa.muc, room) == 0);
    cap_reset(&cs);
    cap_reset(&ca);
    parity_end(&fs, &fa, &ea, &cs, &ca);

    /* Activate locked room. */
    memset(&fs, 0, sizeof fs);
    memset(&fa, 0, sizeof fa);
    memset(&ea, 0, sizeof ea);
    parity_begin(&fs, &fa, &ea, &cs, &ca);
    if (fs.store && fa.store && ea.a) {
        mdg_out out1;
        mdg_out out2;
        int has_dl1 = -1, has_dl2 = -1;
        int64_t dl1 = -1, dl2 = -1;

        memset(&out1, 0, sizeof out1);
        memset(&out2, 0, sizeof out2);
        join_ok(&fs, &fs.alice_r1, "actpar@conference.example.test", "n1",
                &out1);
        drop_out(&out1);
        join_ok(&fa, &fa.alice_r1, "actpar@conference.example.test", "n1",
                &out2);
        drop_out(&out2);
        submit_owner_iq(xml, sizeof xml, "a1",
                        "actpar@conference.example.test",
                        MUC_FORM_TYPE
                        "<field var='muc#roomconfig_persistentroom'>"
                        "<value>1</value></field>"
                        "<field var='muc#roomconfig_whois'>"
                        "<value>anyone</value></field>"
                        "<field var='muc#roomconfig_maxusers'>"
                        "<value>40</value></field>");
        run_sync_iq_capture(&fs, &fs.alice_r1, xml, &cs);
        run_async_iq_capture(&ea, &fa.alice_r1, xml, &ca);
        CHECK(cap_equal(&cs, &ca));
        store_config_has(&fs, "actpar@conference.example.test",
                         "muc#roomconfig_persistentroom", "1");
        store_config_has(&fa, "actpar@conference.example.test",
                         "muc#roomconfig_persistentroom", "1");
        CHECK(mdg_muc_test_room_lock_deadline(
                  &fs.muc, "actpar@conference.example.test", &has_dl1,
                  &dl1) == 0 &&
              has_dl1 == 0);
        CHECK(mdg_muc_test_room_lock_deadline(
                  &fa.muc, "actpar@conference.example.test", &has_dl2,
                  &dl2) == 0 &&
              has_dl2 == 0);
    }
    parity_end(&fs, &fa, &ea, &cs, &ca);

    /* Reconfigure members-only victims on non-persistent room. */
    memset(&fs, 0, sizeof fs);
    memset(&fa, 0, sizeof fa);
    memset(&ea, 0, sizeof ea);
    parity_begin(&fs, &fa, &ea, &cs, &ca);
    if (fs.store && fa.store && ea.a) {
        fixture *arr[2];
        size_t k;

        arr[0] = &fs;
        arr[1] = &fa;
        for (k = 0; k < 2; k++) {
            mdg_out o;
            char x[512];

            memset(&o, 0, sizeof o);
            snprintf(x, sizeof x,
                     "<iq type='set' id='i0' to='%s'>"
                     "<query "
                     "xmlns='http://jabber.org/protocol/muc#owner'>"
                     "<x xmlns='jabber:x:data' type='submit'/></query></iq>",
                     "vicpar@conference.example.test");
            join_ok(arr[k], &arr[k]->alice_r1,
                    "vicpar@conference.example.test", "n1", &o);
            drop_out(&o);
            CHECK(handle_iq(arr[k], &arr[k]->alice_r1, x, &o) == 0);
            drop_out(&o);
            join_ok(arr[k], &arr[k]->bob_r1,
                    "vicpar@conference.example.test", "n2", &o);
            drop_out(&o);
            join_ok(arr[k], &arr[k]->carol_r1,
                    "vicpar@conference.example.test", "n3", &o);
            drop_out(&o);
        }
        submit_owner_iq(xml, sizeof xml, "v1",
                        "vicpar@conference.example.test",
                        MUC_FORM_TYPE
                        "<field var='muc#roomconfig_persistentroom'>"
                        "<value>0</value></field>"
                        "<field var='muc#roomconfig_membersonly'>"
                        "<value>1</value></field>"
                        "<field var='muc#roomconfig_whois'>"
                        "<value>moderators</value></field>"
                        "<field var='muc#roomconfig_maxusers'>"
                        "<value>50</value></field>");
        run_sync_iq_capture(&fs, &fs.alice_r1, xml, &cs);
        run_async_iq_capture(&ea, &fa.alice_r1, xml, &ca);
        CHECK(cap_equal(&cs, &ca));
        CHECK(mdg_muc_occupant_count(
                  &fs.muc, "vicpar@conference.example.test") == 1);
        CHECK(mdg_muc_occupant_count(
                  &fa.muc, "vicpar@conference.example.test") == 1);
        store_config_has(&fa, "vicpar@conference.example.test",
                         "muc#roomconfig_membersonly", "1");
    }
    parity_end(&fs, &fa, &ea, &cs, &ca);

    /* Q2 victim-empty single-tx destroy. */
    memset(&fs, 0, sizeof fs);
    memset(&fa, 0, sizeof fa);
    memset(&ea, 0, sizeof ea);
    parity_begin(&fs, &fa, &ea, &cs, &ca);
    if (fs.store && fa.store && ea.a) {
        setup_owner_gone_bob(&fs, "q2par@conference.example.test", 0);
        setup_owner_gone_bob(&fa, "q2par@conference.example.test", 0);
        submit_owner_iq(xml, sizeof xml, "q1",
                        "q2par@conference.example.test",
                        MUC_FORM_TYPE
                        "<field var='muc#roomconfig_persistentroom'>"
                        "<value>0</value></field>"
                        "<field var='muc#roomconfig_membersonly'>"
                        "<value>1</value></field>"
                        "<field var='muc#roomconfig_whois'>"
                        "<value>moderators</value></field>"
                        "<field var='muc#roomconfig_maxusers'>"
                        "<value>50</value></field>");
        run_sync_iq_capture(&fs, &fs.alice_r1, xml, &cs);
        run_async_iq_capture(&ea, &fa.alice_r1, xml, &ca);
        CHECK(cap_equal(&cs, &ca));
        CHECK(store_room_exists(fs.store,
                                "q2par@conference.example.test",
                                &found) == 0 &&
              !found);
        found = true;
        CHECK(store_room_exists(fa.store,
                                "q2par@conference.example.test",
                                &found) == 0 &&
              !found);
        CHECK(mdg_muc_room_exists(&fs.muc,
                                  "q2par@conference.example.test") == 0);
        CHECK(mdg_muc_room_exists(&fa.muc,
                                  "q2par@conference.example.test") == 0);
    }
    parity_end(&fs, &fa, &ea, &cs, &ca);

    /* Cancel locked room. */
    memset(&fs, 0, sizeof fs);
    memset(&fa, 0, sizeof fa);
    memset(&ea, 0, sizeof ea);
    parity_begin(&fs, &fa, &ea, &cs, &ca);
    if (fs.store && fa.store && ea.a) {
        mdg_out o1, o2;
        char x[512];

        join_ok(&fs, &fs.alice_r1, "canpar@conference.example.test", "n1",
                &o1);
        drop_out(&o1);
        join_ok(&fa, &fa.alice_r1, "canpar@conference.example.test", "n1",
                &o2);
        drop_out(&o2);
        snprintf(x, sizeof x,
                 "<iq type='set' id='c1' to='%s'>"
                 "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                 "<x xmlns='jabber:x:data' type='cancel'/></query></iq>",
                 "canpar@conference.example.test");
        run_sync_iq_capture(&fs, &fs.alice_r1, x, &cs);
        run_async_iq_capture(&ea, &fa.alice_r1, x, &ca);
        CHECK(cap_equal(&cs, &ca));
        CHECK(mdg_muc_room_exists(&fs.muc,
                                  "canpar@conference.example.test") == 0);
        CHECK(mdg_muc_room_exists(&fa.muc,
                                  "canpar@conference.example.test") == 0);
        found = true;
        CHECK(store_room_exists(fs.store,
                                "canpar@conference.example.test",
                                &found) == 0 &&
              !found);
    }
    parity_end(&fs, &fa, &ea, &cs, &ca);

    /* Admin validation error is handled synchronously by the wrapper. */
    memset(&fs, 0, sizeof fs);
    memset(&fa, 0, sizeof fa);
    memset(&ea, 0, sizeof ea);
    parity_begin(&fs, &fa, &ea, &cs, &ca);
    if (fs.store && fa.store && ea.a) {
        setup_active_persistent(&fs, "rolepar@conference.example.test", 1);
        setup_active_persistent(&fa, "rolepar@conference.example.test", 1);
        snprintf(xml, sizeof xml,
                 "<iq type='set' id='rk1' to='%s'>"
                 "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                 "<item nick='n3' role='visitor'><reason>out</reason></item>"
                 "</query></iq>",
                 "rolepar@conference.example.test");
        run_sync_iq_capture(&fs, &fs.bob_r1, xml, &cs);
        run_async_iq_capture(&ea, &fa.bob_r1, xml, &ca);
        CHECK(cap_equal(&cs, &ca));
        CHECK(mdg_muc_occupant_count(
                  &fa.muc, "rolepar@conference.example.test") == 3);
        CHECK(mdg_muc_room_exists(&fa.muc,
                                  "rolepar@conference.example.test") == 1);
    }
    parity_end(&fs, &fa, &ea, &cs, &ca);

    /* Admin affiliation outcast-to-empty destroy. */
    memset(&fs, 0, sizeof fs);
    memset(&fa, 0, sizeof fa);
    memset(&ea, 0, sizeof ea);
    parity_begin(&fs, &fa, &ea, &cs, &ca);
    if (fs.store && fa.store && ea.a) {
        setup_owner_gone_bob(&fs, "affpar@conference.example.test", 0);
        setup_owner_gone_bob(&fa, "affpar@conference.example.test", 0);
        snprintf(xml, sizeof xml,
                 "<iq type='set' id='ak1' to='%s'>"
                 "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                 "<item affiliation='outcast' jid='bob@example.test'/>"
                 "</query></iq>",
                 "affpar@conference.example.test");
        run_sync_iq_capture(&fs, &fs.alice_r1, xml, &cs);
        run_async_iq_capture(&ea, &fa.alice_r1, xml, &ca);
        CHECK(cap_equal(&cs, &ca));
        CHECK(mdg_muc_room_exists(&fs.muc,
                                  "affpar@conference.example.test") == 0);
        CHECK(mdg_muc_room_exists(&fa.muc,
                                  "affpar@conference.example.test") == 0);
        found = true;
        CHECK(store_room_exists(fs.store,
                                "affpar@conference.example.test",
                                &found) == 0 &&
              !found);
    }
    parity_end(&fs, &fa, &ea, &cs, &ca);
}


static int g_m2_req_free_count;

static void m2_free_req_ctx(void *vp)
{
    mdg_muc_cfg_request *r = (mdg_muc_cfg_request *)vp;

    if (!r)
        return;
    g_m2_req_free_count++;
    mdg_muc_cfg_request_free(r);
    free(r);
}

static int prepare_cfg_req_xml(fixture *f, const mdg_session *sender,
                               const char *xml, mdg_muc_cfg_request *req)
{
    sp_node *root = NULL;
    mdg_out sync;
    int pr;

    memset(req, 0, sizeof *req);
    memset(&sync, 0, sizeof sync);
    if (mdg_sp_parse_stanza(xml, strlen(xml), &root) != MDG_SG_OK ||
        !root) {
        mdg_sp_free(root);
        return -1;
    }
    pr = mdg_muc_cfg_prepare_iq(&f->muc, sender, root, req, &sync);
    mdg_out_free(&sync);
    mdg_sp_free(root);
    return pr;
}

static uint64_t add_muc_pending_synth(muc_async_env *e,
                                      const mdg_session *sender,
                                      const char *xml,
                                      const mdg_muc_cfg_request *req)
{
    sp_node *root = NULL;
    mdg_muc_cfg_request *ctx;
    uint64_t token;
    uint32_t i;

    if (mdg_sp_parse_stanza(xml, strlen(xml), &root) != MDG_SG_OK ||
        !root) {
        mdg_sp_free(root);
        return 0;
    }
    ctx = (mdg_muc_cfg_request *)calloc(1, sizeof *ctx);
    CHECK(ctx != NULL);
    if (!ctx) {
        mdg_sp_free(root);
        return 0;
    }
    *ctx = *req;
    ctx->items = NULL;
    if (req->item_count > 0) {
        ctx->items =
            (mdg_muc_admin_item *)calloc(req->item_count,
                                         sizeof *ctx->items);
        CHECK(ctx->items != NULL);
        if (!ctx->items) {
            free(ctx);
            mdg_sp_free(root);
            return 0;
        }
        for (i = 0; i < req->item_count; i++)
            ctx->items[i] = req->items[i];
    }
    token = mdg_async_test_add_pending(
        e->a, &mdg_async_desc_muc_config,
        (mdg_conn_id)(uintptr_t)sender->conn, sender->serial, sender->bare,
        sender->full, root, NULL, 0, ctx, m2_free_req_ctx);
    mdg_sp_free(root);
    return token;
}

static unsigned char *pack_committed_resp(const mdg_muc_cfg_request *req,
                                          int destroyed, size_t *len_out)
{
    mdg_muc_cfg_response resp;
    unsigned char *buf;
    size_t need;
    size_t packed = 0;

    memset(&resp, 0, sizeof resp);
    resp.outcome = MDG_MUC_OP_OK;
    resp.cfg = req->cfg;
    resp.state_valid = 1;
    resp.state = XMP_ROOM_ACTIVE;
    resp.destroyed = destroyed ? 1 : 0;
    need = mdg_muc_cfg_response_size(&resp);
    CHECK(need > 0);
    buf = (unsigned char *)malloc(need);
    CHECK(buf != NULL);
    if (!buf)
        return NULL;
    CHECK(mdg_muc_cfg_response_pack(buf, need, &resp, &packed) == 0);
    CHECK(packed == need);
    *len_out = need;
    return buf;
}

static int cap_bytes_contains(const muc_capture *c, size_t idx,
                              const char *needle)
{
    char *copy;
    int found;

    if (!c || idx >= c->count)
        return 0;
    copy = (char *)malloc(c->items[idx].len + 1u);
    if (!copy)
        return 0;
    memcpy(copy, c->items[idx].bytes, c->items[idx].len);
    copy[c->items[idx].len] = '\0';
    found = strstr(copy, needle) != NULL;
    free(copy);
    return found;
}

static void test_async_muc_config_rollback(void)
{
    fixture f;
    muc_capture cap;
    muc_async_env e;
    char xml[2048];
    char sql[512];
    const char *room = "rollback@conference.example.test";
    bool found = false;
    mdg_muc_room_view view;

    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    if (fixture_init(&f) != 0)
        return;
    CHECK(env_init(&e, &f, &cap) == 0);
    setup_owner_gone_bob(&f, room, 1);

    snprintf(sql, sizeof sql,
             "CREATE TRIGGER mdg_test_fail_cfg_destroy "
             "BEFORE DELETE ON rooms WHEN OLD.jid = '%s' "
             "BEGIN SELECT RAISE(ABORT, 'injected destroy failure'); END;",
             room);
    CHECK(test_sqlite_exec(f.db_path, sql) == 0);
    submit_owner_iq(xml, sizeof xml, "rfail", room,
                    MUC_FORM_TYPE
                    "<field var='muc#roomconfig_persistentroom'>"
                    "<value>0</value></field>"
                    "<field var='muc#roomconfig_membersonly'>"
                    "<value>1</value></field>"
                    "<field var='muc#roomconfig_whois'>"
                    "<value>moderators</value></field>"
                    "<field var='muc#roomconfig_maxusers'>"
                    "<value>50</value></field>");
    run_async_iq_capture(&e, &f.alice_r1, xml, &cap);
    CHECK(cap.count == 1);
    if (cap.count == 1) {
        CHECK_STR(cap.items[0].label, "alice");
        CHECK(cap_bytes_contains(&cap, 0, "type=\"error\""));
        CHECK(cap_bytes_contains(&cap, 0, "internal-server-error"));
        CHECK(cap_bytes_contains(&cap, 0, "id=\"rfail\""));
        CHECK(cap_bytes_contains(&cap, 0, "from=\"rollback@conference.example.test\""));
    }
    CHECK(store_room_exists(f.store, room, &found) == 0 && found);
    store_config_has(&f, room, "muc#roomconfig_persistentroom", "1");
    store_config_has(&f, room, "muc#roomconfig_membersonly", "0");
    memset(&view, 0, sizeof view);
    CHECK(mdg_muc_room_view_get(&f.muc, room, &view) == 1);
    CHECK(view.persistent == 1 && view.membersonly == 0);
    CHECK(mdg_muc_occupant_count(&f.muc, room) == 1);
    CHECK(test_sqlite_exec(
              f.db_path, "DROP TRIGGER mdg_test_fail_cfg_destroy;") == 0);
    cap_reset(&cap);

    /* Retry after dropping the trigger commits the single-tx reconfigure. */
    submit_owner_iq(xml, sizeof xml, "rok", room,
                    MUC_FORM_TYPE
                    "<field var='muc#roomconfig_persistentroom'>"
                    "<value>0</value></field>"
                    "<field var='muc#roomconfig_membersonly'>"
                    "<value>1</value></field>"
                    "<field var='muc#roomconfig_whois'>"
                    "<value>moderators</value></field>"
                    "<field var='muc#roomconfig_maxusers'>"
                    "<value>50</value></field>");
    run_async_iq_capture(&e, &f.alice_r1, xml, &cap);
    CHECK(cap.count == 2);
    found = true;
    CHECK(store_room_exists(f.store, room, &found) == 0 && !found);
    CHECK(mdg_muc_room_exists(&f.muc, room) == 0);
    cap_reset(&cap);
    env_destroy(&e);
    fixture_destroy(&f);

    /* Admin affiliation transaction failure rolls back with one IQ error. */
    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    if (fixture_init(&f) != 0)
        return;
    CHECK(env_init(&e, &f, &cap) == 0);
    setup_active_persistent(&f, "affroll@conference.example.test", 0);
    snprintf(sql, sizeof sql,
             "CREATE TRIGGER mdg_test_fail_aff_insert "
             "BEFORE INSERT ON room_affiliations "
             "WHEN NEW.room = 'affroll@conference.example.test' "
             "BEGIN SELECT RAISE(ABORT, 'injected aff failure'); END;");
    CHECK(test_sqlite_exec(f.db_path, sql) == 0);
    snprintf(xml, sizeof xml,
             "<iq type='set' id='affbad' to='%s'>"
             "<query xmlns='http://jabber.org/protocol/muc#admin'>"
             "<item affiliation='member' jid='bob@example.test'/>"
             "</query></iq>",
             "affroll@conference.example.test");
    run_async_iq_capture(&e, &f.alice_r1, xml, &cap);
    CHECK(cap.count == 1);
    if (cap.count == 1) {
        CHECK_STR(cap.items[0].label, "alice");
        CHECK(cap_bytes_contains(&cap, 0, "internal-server-error"));
        CHECK(cap_bytes_contains(&cap, 0, "id=\"affbad\""));
    }
    CHECK(store_aff(&f, "affroll@conference.example.test",
                    "bob@example.test") == XMP_AFF_NONE);
    CHECK(mdg_muc_occupant_count(&f.muc,
                                 "affroll@conference.example.test") == 2);
    CHECK(test_sqlite_exec(
              f.db_path, "DROP TRIGGER mdg_test_fail_aff_insert;") == 0);
    cap_reset(&cap);
    env_destroy(&e);
    fixture_destroy(&f);
}

static void test_async_muc_config_continuation_semantics(void)
{
    fixture f;
    muc_capture cap;
    muc_async_env e;
    mdg_muc_cfg_request req;
    mdg_muc_room_view view;
    unsigned char *payload = NULL;
    size_t plen = 0;
    uint64_t token;
    char xml[2048];
    const char *room = "sem@conference.example.test";
    int i;

    /* Timeout then late completion: one error, shared config/notices applied,
     * no duplicate initiator IQ, op_ctx freed once. */
    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    if (fixture_init(&f) == 0) {
        CHECK(env_init(&e, &f, &cap) == 0);
        setup_active_persistent(&f, room, 1);
        submit_owner_iq(xml, sizeof xml, "late1", room,
                        MUC_FORM_TYPE
                        "<field var='muc#roomconfig_persistentroom'>"
                        "<value>1</value></field>"
                        "<field var='muc#roomconfig_whois'>"
                        "<value>anyone</value></field>"
                        "<field var='muc#roomconfig_maxusers'>"
                        "<value>50</value></field>");
        CHECK(prepare_cfg_req_xml(&f, &f.alice_r1, xml, &req) == 1);
        payload = pack_committed_resp(&req, req.destroy, &plen);
        e.cap = &cap;
        e.current = &f.alice_r1;
        g_m2_req_free_count = 0;
        token = add_muc_pending_synth(&e, &f.alice_r1, xml, &req);
        CHECK(token != 0);
        mdg_async_test_expire_pending(e.a);
        mdg_async_poll(e.a);
        CHECK(cap.count == 1);
        if (cap.count == 1) {
            CHECK_STR(cap.items[0].label, "alice");
            CHECK(cap_bytes_contains(&cap, 0, "internal-server-error"));
            CHECK(cap_bytes_contains(&cap, 0, "id=\"late1\""));
        }
        store_config_has(&f, room, "muc#roomconfig_whois", "moderators");
        mdg_async_test_complete(e.a, token, XMP_OK, NULL, payload, plen);
        CHECK(cap.count == 3);
        if (cap.count == 3) {
            CHECK(strcmp(cap.items[1].label, "alice") != 0);
            CHECK(strcmp(cap.items[2].label, "alice") != 0);
            CHECK(cap_bytes_contains(&cap, 1, "172"));
            CHECK(cap_bytes_contains(&cap, 2, "172"));
            CHECK(!cap_bytes_contains(&cap, 1, "type=\"result\""));
        }
        memset(&view, 0, sizeof view);
        CHECK(mdg_muc_room_view_get(&f.muc, room, &view) == 1);
        CHECK(view.whois_anyone == 1);
        CHECK(g_m2_req_free_count == 1);
        mdg_async_test_complete(e.a, token, XMP_OK, NULL, payload, plen);
        CHECK(cap.count == 3);
        CHECK(g_m2_req_free_count == 1);
        mdg_muc_cfg_request_free(&req);
        free(payload);
        payload = NULL;
        cap_reset(&cap);
        env_destroy(&e);
        fixture_destroy(&f);
    }

    /* Detached/superseded initiator: shared notices to others, stale conn
     * outputs suppressed, replacement session is not initiator. */
    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    if (fixture_init(&f) == 0) {
        mdg_session replacement;
        int replacement_conn = 0;

        CHECK(env_init(&e, &f, &cap) == 0);
        setup_active_persistent(&f, "det@conference.example.test", 1);
        submit_owner_iq(xml, sizeof xml, "det1",
                        "det@conference.example.test",
                        MUC_FORM_TYPE
                        "<field var='muc#roomconfig_persistentroom'>"
                        "<value>1</value></field>"
                        "<field var='muc#roomconfig_whois'>"
                        "<value>anyone</value></field>"
                        "<field var='muc#roomconfig_maxusers'>"
                        "<value>50</value></field>");
        CHECK(prepare_cfg_req_xml(&f, &f.alice_r1, xml, &req) == 1);
        payload = pack_committed_resp(&req, 0, &plen);
        e.cap = &cap;
        e.current = &f.alice_r1;
        g_m2_req_free_count = 0;
        token = add_muc_pending_synth(&e, &f.alice_r1, xml, &req);
        CHECK(token != 0);
        make_session(&replacement, "alice", "example.test", "r1",
                     &replacement_conn);
        e.conn_current = 0;
        e.current = &replacement;
        mdg_async_test_complete(e.a, token, XMP_OK, NULL, payload, plen);
        CHECK(cap.count == 2);
        for (i = 0; i < (int)cap.count; i++) {
            CHECK(strcmp(cap.items[i].label, "alice") != 0);
            CHECK(cap_bytes_contains(&cap, (size_t)i, "172"));
        }
        memset(&view, 0, sizeof view);
        CHECK(mdg_muc_room_view_get(&f.muc, "det@conference.example.test",
                                    &view) == 1);
        CHECK(view.whois_anyone == 1);
        CHECK(g_m2_req_free_count == 1);
        mdg_async_test_complete(e.a, token, XMP_OK, NULL, payload, plen);
        CHECK(cap.count == 2);
        CHECK(g_m2_req_free_count == 1);
        mdg_muc_cfg_request_free(&req);
        free(payload);
        payload = NULL;
        cap_reset(&cap);
        env_destroy(&e);
        fixture_destroy(&f);
    }

    /* Failed completion emits one mapped error and changes nothing. */
    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    if (fixture_init(&f) == 0) {
        mdg_muc_cfg_response failresp;

        CHECK(env_init(&e, &f, &cap) == 0);
        setup_active_persistent(&f, "failc@conference.example.test", 1);
        submit_owner_iq(xml, sizeof xml, "failc1",
                        "failc@conference.example.test",
                        MUC_FORM_TYPE
                        "<field var='muc#roomconfig_persistentroom'>"
                        "<value>1</value></field>"
                        "<field var='muc#roomconfig_whois'>"
                        "<value>anyone</value></field>"
                        "<field var='muc#roomconfig_maxusers'>"
                        "<value>50</value></field>");
        CHECK(prepare_cfg_req_xml(&f, &f.alice_r1, xml, &req) == 1);
        memset(&failresp, 0, sizeof failresp);
        failresp.outcome = MDG_MUC_OP_STORE_FAILURE;
        failresp.cfg = req.cfg;
        plen = mdg_muc_cfg_response_size(&failresp);
        payload = (unsigned char *)malloc(plen);
        CHECK(payload != NULL);
        {
            size_t packed = 0;

            CHECK(mdg_muc_cfg_response_pack(payload, plen, &failresp,
                                            &packed) == 0);
        }
        e.cap = &cap;
        e.current = &f.alice_r1;
        g_m2_req_free_count = 0;
        token = add_muc_pending_synth(&e, &f.alice_r1, xml, &req);
        CHECK(token != 0);
        mdg_async_test_complete(e.a, token, XMP_UNAVAILABLE, NULL, payload,
                                plen);
        CHECK(cap.count == 1);
        if (cap.count == 1) {
            CHECK_STR(cap.items[0].label, "alice");
            CHECK(cap_bytes_contains(&cap, 0, "internal-server-error"));
            CHECK(cap_bytes_contains(&cap, 0, "id=\"failc1\""));
        }
        store_config_has(&f, "failc@conference.example.test",
                         "muc#roomconfig_whois", "moderators");
        CHECK(g_m2_req_free_count == 1);
        mdg_muc_cfg_request_free(&req);
        free(payload);
        payload = NULL;
        cap_reset(&cap);
        env_destroy(&e);
        fixture_destroy(&f);
    }

    /* Stale generation (bump) drops RAM/fanout and emits stale IQ error when
     * attached; detached stale completion emits nothing. */
    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    if (fixture_init(&f) == 0) {
        uint64_t token2;

        CHECK(env_init(&e, &f, &cap) == 0);
        setup_active_persistent(&f, "stale@conference.example.test", 1);
        submit_owner_iq(xml, sizeof xml, "stale1",
                        "stale@conference.example.test",
                        MUC_FORM_TYPE
                        "<field var='muc#roomconfig_persistentroom'>"
                        "<value>1</value></field>"
                        "<field var='muc#roomconfig_whois'>"
                        "<value>anyone</value></field>"
                        "<field var='muc#roomconfig_maxusers'>"
                        "<value>50</value></field>");
        CHECK(prepare_cfg_req_xml(&f, &f.alice_r1, xml, &req) == 1);
        payload = pack_committed_resp(&req, 0, &plen);
        e.cap = &cap;
        e.current = &f.alice_r1;
        g_m2_req_free_count = 0;
        token = add_muc_pending_synth(&e, &f.alice_r1, xml, &req);
        CHECK(token != 0);
        CHECK(mdg_muc_test_bump_room_gen(
                  &f.muc, "stale@conference.example.test") == 0);
        mdg_async_test_complete(e.a, token, XMP_OK, NULL, payload, plen);
        CHECK(cap.count == 1);
        if (cap.count == 1) {
            CHECK_STR(cap.items[0].label, "alice");
            CHECK(cap_bytes_contains(&cap, 0, "item-not-found"));
            CHECK(cap_bytes_contains(&cap, 0, "id=\"stale1\""));
        }
        store_config_has(&f, "stale@conference.example.test",
                         "muc#roomconfig_whois", "moderators");
        CHECK(g_m2_req_free_count == 1);
        cap_reset(&cap);

        token2 = add_muc_pending_synth(&e, &f.alice_r1, xml, &req);
        CHECK(token2 != 0);
        CHECK(mdg_muc_test_bump_room_gen(
                  &f.muc, "stale@conference.example.test") == 0);
        e.conn_current = 0;
        e.current = NULL;
        mdg_async_test_complete(e.a, token2, XMP_OK, NULL, payload, plen);
        CHECK(cap.count == 0);
        CHECK(g_m2_req_free_count == 2);
        store_config_has(&f, "stale@conference.example.test",
                         "muc#roomconfig_whois", "moderators");
        mdg_muc_cfg_request_free(&req);
        free(payload);
        payload = NULL;
        cap_reset(&cap);
        env_destroy(&e);
        fixture_destroy(&f);
    }

    /* Drop/recreate stale completion leaves the new room untouched. */
    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    if (fixture_init(&f) == 0) {
        mdg_out out;
        uint64_t gen_before;
        uint64_t gen_after;

        CHECK(env_init(&e, &f, &cap) == 0);
        setup_active_persistent(&f, "recreate@conference.example.test", 1);
        submit_owner_iq(xml, sizeof xml, "old1",
                        "recreate@conference.example.test",
                        MUC_FORM_TYPE
                        "<field var='muc#roomconfig_persistentroom'>"
                        "<value>1</value></field>"
                        "<field var='muc#roomconfig_whois'>"
                        "<value>anyone</value></field>"
                        "<field var='muc#roomconfig_maxusers'>"
                        "<value>50</value></field>");
        CHECK(prepare_cfg_req_xml(&f, &f.alice_r1, xml, &req) == 1);
        payload = pack_committed_resp(&req, 0, &plen);
        e.cap = &cap;
        e.current = &f.alice_r1;
        g_m2_req_free_count = 0;
        token = add_muc_pending_synth(&e, &f.alice_r1, xml, &req);
        CHECK(token != 0);
        gen_before = mdg_muc_test_room_gen(
            &f.muc, "recreate@conference.example.test");
        memset(&out, 0, sizeof out);
        CHECK(handle_presence(&f, &f.alice_r1,
                              "<presence type='unavailable' "
                              "to='recreate@conference.example.test/n1'/>",
                              &out) == 0);
        drop_out(&out);
        memset(&out, 0, sizeof out);
        CHECK(handle_iq(&f, &f.alice_r1,
                        "<iq type='set' id='nd' "
                        "to='recreate@conference.example.test'>"
                        "<query "
                        "xmlns='http://jabber.org/protocol/muc#owner'>"
                        "<destroy/></query></iq>",
                        &out) == 0);
        drop_out(&out);
        join_ok(&f, &f.alice_r1, "recreate@conference.example.test", "n1",
                &out);
        drop_out(&out);
        memset(&out, 0, sizeof out);
        CHECK(handle_iq(&f, &f.alice_r1,
                        "<iq type='set' id='newinst' "
                        "to='recreate@conference.example.test'>"
                        "<query "
                        "xmlns='http://jabber.org/protocol/muc#owner'>"
                        "<x xmlns='jabber:x:data' type='submit'/>"
                        "</query></iq>",
                        &out) == 0);
        drop_out(&out);
        gen_after = mdg_muc_test_room_gen(
            &f.muc, "recreate@conference.example.test");
        CHECK(gen_after != gen_before && gen_after != 0);
        mdg_async_test_complete(e.a, token, XMP_OK, NULL, payload, plen);
        CHECK(cap.count == 1);
        if (cap.count == 1) {
            CHECK_STR(cap.items[0].label, "alice");
            CHECK(cap_bytes_contains(&cap, 0, "item-not-found"));
            CHECK(cap_bytes_contains(&cap, 0, "id=\"old1\""));
        }
        memset(&view, 0, sizeof view);
        CHECK(mdg_muc_room_view_get(
                  &f.muc, "recreate@conference.example.test", &view) == 1);
        CHECK(view.state == XMP_ROOM_ACTIVE);
        CHECK(view.whois_anyone == 0);
        CHECK(mdg_muc_occupant_count(
                  &f.muc, "recreate@conference.example.test") == 1);
        CHECK(mdg_muc_test_room_gen(
                  &f.muc, "recreate@conference.example.test") == gen_after);
        CHECK(g_m2_req_free_count == 1);
        mdg_muc_cfg_request_free(&req);
        free(payload);
        payload = NULL;
        cap_reset(&cap);
        env_destroy(&e);
        fixture_destroy(&f);
    }
}

/* ---- M3 async MUC join/leave/subject tests ----------------------------- */

static void m3_set_env(const char *name, const char *value)
{
#ifdef _WIN32
    _putenv_s(name, value ? value : "");
#else
    if (value)
        setenv(name, value, 1);
    else
        unsetenv(name);
#endif
}

static void m3_gate_init(fixture *f, char *gate, size_t gate_cap,
                         const char *op)
{
    CHECK(mdg_test_path_join(gate, gate_cap, f->dir, "m3_gate") == 0);
    m3_set_env("MDG_TEST_ASYNC_GATE", gate);
    m3_set_env("MDG_TEST_ASYNC_GATE_OP", op);
}

static void m3_gate_clear(const char *gate)
{
    char path[1024];

    if (gate) {
        if (snprintf(path, sizeof path, "%s.release", gate) <
            (int)sizeof path)
            remove(path);
        if (snprintf(path, sizeof path, "%s.reached", gate) <
            (int)sizeof path)
            remove(path);
        if (snprintf(path, sizeof path, "%s.fail", gate) <
            (int)sizeof path)
            remove(path);
    }
    m3_set_env("MDG_TEST_ASYNC_GATE", NULL);
    m3_set_env("MDG_TEST_ASYNC_GATE_OP", NULL);
}

static int m3_file_exists(const char *path)
{
    FILE *fp = fopen(path, "rb");

    if (!fp)
        return 0;
    fclose(fp);
    return 1;
}

static int m3_gate_write(const char *gate, const char *suffix)
{
    char path[1024];

    if (snprintf(path, sizeof path, "%s.%s", gate, suffix) >=
        (int)sizeof path)
        return -1;
    return mdg_test_write_file(path, "1");
}

static int m3_wait_gate(muc_async_env *e, const char *gate,
                        const char *suffix, int timeout_ms)
{
    char path[1024];
    uint64_t deadline = xp_wall_ms() + (uint64_t)timeout_ms;

    if (snprintf(path, sizeof path, "%s.%s", gate, suffix) >=
        (int)sizeof path)
        return 0;
    for (;;) {
        if (e && e->a)
            mdg_async_poll(e->a);
        if (m3_file_exists(path))
            return 1;
        if (xp_wall_ms() >= deadline)
            return 0;
        mdg_thread_sleep_ms(1);
    }
}

static int submit_async_presence_xml(muc_async_env *e,
                                     const mdg_session *sender,
                                     const char *xml, mdg_out *sync_out,
                                     int *submitted)
{
    sp_node *root = NULL;
    int rc;

    memset(sync_out, 0, sizeof *sync_out);
    *submitted = 0;
    if (mdg_sp_parse_stanza(xml, strlen(xml), &root) != MDG_SG_OK ||
        !root) {
        mdg_sp_free(root);
        return -1;
    }
    rc = mdg_muc_async_handle_presence(
        e->a, &e->f->muc, (mdg_conn_id)(uintptr_t)sender->conn, sender,
        root, sync_out, submitted);
    mdg_sp_free(root);
    return rc;
}

static int submit_async_message_xml(muc_async_env *e,
                                    const mdg_session *sender,
                                    const char *xml, mdg_out *sync_out,
                                    int *submitted)
{
    sp_node *root = NULL;
    int rc;

    memset(sync_out, 0, sizeof *sync_out);
    *submitted = 0;
    if (mdg_sp_parse_stanza(xml, strlen(xml), &root) != MDG_SG_OK ||
        !root) {
        mdg_sp_free(root);
        return -1;
    }
    rc = mdg_muc_async_handle_message(
        e->a, &e->f->muc, (mdg_conn_id)(uintptr_t)sender->conn, sender,
        root, sync_out, submitted);
    mdg_sp_free(root);
    return rc;
}

static void run_sync_presence_capture(fixture *f,
                                      const mdg_session *sender,
                                      const char *xml, muc_capture *cap)
{
    mdg_out out;

    memset(&out, 0, sizeof out);
    CHECK(handle_presence(f, sender, xml, &out) == 0);
    cap_append(f, cap, &out);
    drop_out(&out);
}

static void run_async_presence_capture(muc_async_env *e,
                                       const mdg_session *sender,
                                       const char *xml, muc_capture *cap)
{
    mdg_out sync;
    int submitted = 0;
    int rc;

    e->cap = cap;
    e->current = (mdg_session *)(uintptr_t)sender;
    rc = submit_async_presence_xml(e, sender, xml, &sync, &submitted);
    CHECK(rc > 0);
    if (rc > 0) {
        if (submitted)
            env_pump_done(e, 5000);
        else
            cap_append(e->f, cap, &sync);
    }
    mdg_out_free(&sync);
}

static void run_sync_message_capture(fixture *f,
                                     const mdg_session *sender,
                                     const char *xml, muc_capture *cap)
{
    mdg_out out;

    memset(&out, 0, sizeof out);
    CHECK(handle_message(f, sender, xml, &out) == 0);
    cap_append(f, cap, &out);
    drop_out(&out);
}

static void run_async_message_capture(muc_async_env *e,
                                      const mdg_session *sender,
                                      const char *xml, muc_capture *cap)
{
    mdg_out sync;
    int submitted = 0;
    int rc;

    e->cap = cap;
    e->current = (mdg_session *)(uintptr_t)sender;
    rc = submit_async_message_xml(e, sender, xml, &sync, &submitted);
    CHECK(rc > 0);
    if (rc > 0) {
        if (submitted)
            env_pump_done(e, 5000);
        else
            cap_append(e->f, cap, &sync);
    }
    mdg_out_free(&sync);
}

static int m3_archive_rows(fixture *f, const char *room)
{
    char archive[1024];
    xmp_archive_page page;
    int count;

    get_room_archive(f, room, archive, sizeof archive);
    fetch_archive(f, archive, &page);
    count = (int)page.count;
    xmp_archive_page_free(&page);
    return count;
}

static void m3_store_subject(fixture *f, const char *room, char *out,
                             size_t cap)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_room r;
    bool found = false;

    memset(&r, 0, sizeof r);
    if (out && cap)
        out[0] = '\0';
    xmp_error_clear(&err);
    if (xmp_read_begin(f->store, &tx, &err) != XMP_OK || !tx)
        return;
    xmp_error_clear(&err);
    CHECK(xmp_room_get(tx, room, &r, &found, &err) == XMP_OK);
    CHECK(found);
    if (found && r.subject && out && cap)
        snprintf(out, cap, "%s", r.subject);
    xmp_room_free(&r);
    xmp_rollback(tx);
}

static void test_async_muc_m3_codecs(void)
{
    mdg_muc_cfg_request cr;
    mdg_muc_leave_bg_request lr;
    mdg_muc_leave_bg_response lresp;
    mdg_muc_archive_async_request ar;
    mdg_muc_archive_async_response arsp;
    unsigned char *buf = malloc(MDG_ASYNC_MUC_CONFIG_REQUEST_CAP);
    unsigned char *lbuf = malloc(MDG_ASYNC_MUC_LEAVE_BG_REQUEST_CAP);
    unsigned char *abuf = malloc(MDG_ASYNC_MUC_ARCHIVE_REQUEST_CAP);
    unsigned char *tmp;
    sp_node *root = NULL;
    uint8_t *base = NULL;
    size_t base_len = 0;
    size_t need;
    size_t packed;
    size_t i;
    uint32_t v;

    CHECK(buf && lbuf && abuf);
    if (!buf || !lbuf || !abuf) {
        free(buf);
        free(lbuf);
        free(abuf);
        return;
    }
    /* JOIN_CREATE request roundtrip and bounds. */
    memset(&cr, 0, sizeof cr);
    fill_cfg_req_common(&cr, MDG_MUC_SUB_JOIN_CREATE);
    cr.archive[0] = '\0';
    cr.room_gen = 0;
    cr.now_ms = 123456;
    cr.lock_timeout_ms = MDG_MUC_LOCK_TIMEOUT_MS;
    snprintf(cr.actor_nick, sizeof cr.actor_nick, "%s", "n1");
    test_fill_cfg(&cr.cfg, 0, 0);
    need = mdg_muc_cfg_request_size(&cr);
    CHECK(need > 0);
    CHECK(mdg_muc_cfg_request_pack(buf, need, &cr, &packed) == 0 &&
          packed == need);
    {
        mdg_muc_cfg_request ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_cfg_request_unpack(buf, need, &ur) == 0);
        CHECK(ur.now_ms == 123456);
        CHECK(ur.lock_timeout_ms == MDG_MUC_LOCK_TIMEOUT_MS);
        CHECK(cfg_req_eq(&cr, &ur));
        mdg_muc_cfg_request_free(&ur);
    }
    cr.lock_timeout_ms = 0;
    CHECK(mdg_muc_cfg_request_size(&cr) == 0);
    cr.lock_timeout_ms = 1;
    cr.actor_nick[0] = '\0';
    CHECK(mdg_muc_cfg_request_size(&cr) == 0);
    cr.actor_nick[0] = 'n';
    cr.archive[0] = 'x';
    CHECK(mdg_muc_cfg_request_size(&cr) != 0);
    cr.subop = MDG_MUC_SUB_ACTIVATE;
    cr.now_ms = 0;
    cr.lock_timeout_ms = 0;
    CHECK(mdg_muc_cfg_request_size(&cr) != 0);
    cr.archive[0] = '\0';
    CHECK(mdg_muc_cfg_request_size(&cr) == 0);

    /* LEAVE_BG request/response roundtrip and corrupt bounds. */
    for (i = MDG_MUC_LEAVE_CLIENT_EMPTY;
         i <= MDG_MUC_LEAVE_COMPENSATE; i++) {
        mdg_muc_leave_bg_request ur;

        memset(&lr, 0, sizeof lr);
        lr.mode = (uint8_t)i;
        lr.send_self = i == MDG_MUC_LEAVE_CLIENT_EMPTY ? 1 : 0;
        snprintf(lr.room, sizeof lr.room, "%s",
                 "leave@conference.example.test");
        snprintf(lr.archive, sizeof lr.archive, "%s",
                 "leave@conference.example.test#1");
        lr.room_gen = 4;
        snprintf(lr.leaver_bare, sizeof lr.leaver_bare, "%s",
                 "alice@example.test");
        snprintf(lr.leaver_full, sizeof lr.leaver_full, "%s",
                 "alice@example.test/r1");
        snprintf(lr.nick, sizeof lr.nick, "%s", "n1");
        lr.aff = XMP_AFF_OWNER;
        lr.role = XMP_ROLE_MODERATOR;
        lr.chain_flags = (uint8_t)(i & 1);
        need = mdg_muc_leave_bg_request_size(&lr);
        CHECK(need > 0);
        CHECK(mdg_muc_leave_bg_request_pack(lbuf, need, &lr, &packed) == 0 &&
              packed == need);
        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_leave_bg_request_unpack(lbuf, need, &ur) == 0);
        CHECK(ur.mode == lr.mode && ur.send_self == lr.send_self &&
              ur.chain_flags == lr.chain_flags &&
              ur.room_gen == lr.room_gen && ur.aff == lr.aff &&
              ur.role == lr.role &&
              strcmp(ur.room, lr.room) == 0 &&
              strcmp(ur.archive, lr.archive) == 0 &&
              strcmp(ur.leaver_bare, lr.leaver_bare) == 0 &&
              strcmp(ur.leaver_full, lr.leaver_full) == 0 &&
              strcmp(ur.nick, lr.nick) == 0);
        mdg_muc_leave_bg_request_free(&ur);
    }
    need = mdg_muc_leave_bg_request_size(&lr);
    tmp = malloc(need + 2);
    CHECK(tmp != NULL);
    if (tmp) {
        CHECK(mdg_muc_leave_bg_request_pack(lbuf, need, &lr, &packed) == 0);
        for (i = 0; i < need; i++)
            CHECK(mdg_muc_leave_bg_request_unpack(lbuf, i, &lr) != 0);
        memcpy(tmp, lbuf, need);
        tmp[need] = 0;
        CHECK(mdg_muc_leave_bg_request_unpack(tmp, need + 1, &lr) != 0);
        memcpy(tmp, lbuf, need);
        v = 2;
        memcpy(tmp, &v, sizeof v);
        CHECK(mdg_muc_leave_bg_request_unpack(tmp, need, &lr) != 0);
        memcpy(tmp, lbuf, need);
        v = 9;
        memcpy(tmp + 4, &v, sizeof v);
        CHECK(mdg_muc_leave_bg_request_unpack(tmp, need, &lr) != 0);
        memcpy(tmp, lbuf, need);
        v = 1;
        memcpy(tmp + 12, &v, sizeof v);
        CHECK(mdg_muc_leave_bg_request_unpack(tmp, need, &lr) != 0);
        memcpy(tmp, lbuf, need);
        v = 2;
        memcpy(tmp + 8, &v, sizeof v);
        CHECK(mdg_muc_leave_bg_request_unpack(tmp, need, &lr) != 0);
        memcpy(tmp, lbuf, need);
        v = 256;
        memcpy(tmp + 16, &v, sizeof v);
        CHECK(mdg_muc_leave_bg_request_unpack(tmp, need, &lr) != 0);
        free(tmp);
    }
    memset(&lr, 0, sizeof lr);
    lr.mode = MDG_MUC_LEAVE_CLIENT_EMPTY;
    lr.send_self = 1;
    snprintf(lr.room, sizeof lr.room, "%s", "leave@conference.example.test");
    snprintf(lr.archive, sizeof lr.archive, "%s",
             "leave@conference.example.test#1");
    snprintf(lr.leaver_bare, sizeof lr.leaver_bare, "%s",
             "alice@example.test");
    snprintf(lr.leaver_full, sizeof lr.leaver_full, "%s",
             "alice@example.test/r1");
    CHECK(mdg_muc_leave_bg_request_size(&lr) != 0);
    lr.archive[0] = '\0';
    CHECK(mdg_muc_leave_bg_request_size(&lr) == 0);
    lr.archive[0] = 'x';
    lr.reserved = 1;
    CHECK(mdg_muc_leave_bg_request_size(&lr) == 0);
    lr.reserved = 0;
    lr.leaver_full[0] = '\0';
    CHECK(mdg_muc_leave_bg_request_size(&lr) == 0);
    memset(&lresp, 0, sizeof lresp);
    lresp.outcome = MDG_MUC_OP_OK;
    lresp.flags = MDG_MUC_LEAVE_BG_RESP_FLAG_DESTROYED;
    need = mdg_muc_leave_bg_response_size(&lresp);
    CHECK(need == 16);
    CHECK(mdg_muc_leave_bg_response_pack(lbuf, need, &lresp, &packed) == 0);
    {
        mdg_muc_leave_bg_response ur;

        CHECK(mdg_muc_leave_bg_response_unpack(lbuf, need, &ur) == 0);
        CHECK(ur.outcome == MDG_MUC_OP_OK &&
              ur.flags == MDG_MUC_LEAVE_BG_RESP_FLAG_DESTROYED);
    }
    CHECK(mdg_muc_leave_bg_response_unpack(lbuf, need - 1, &lresp) != 0);
    lresp.flags = 0x80;
    CHECK(mdg_muc_leave_bg_response_size(&lresp) == 0);

    /* SUBJECT archive request/response roundtrip and bounds. */
    CHECK(mdg_sp_parse_stanza(
              "<message xmlns='jabber:client' type='groupchat' id='s1'>"
              "<subject>Hello</subject></message>",
              strlen("<message xmlns='jabber:client' type='groupchat' "
                     "id='s1'><subject>Hello</subject></message>"),
              &root) == MDG_SG_OK &&
          root);
    CHECK(mdg_muc_build_groupchat_base(
              root, "subj@conference.example.test/n1", 1,
              XMP_AFF_MEMBER, XMP_ROLE_PARTICIPANT,
              "alice@example.test/r1", &base, &base_len) == 0);
    mdg_sp_free(root);
    memset(&ar, 0, sizeof ar);
    ar.subop = MDG_MUC_SUB_SUBJECT;
    snprintf(ar.room, sizeof ar.room, "%s",
             "subj@conference.example.test");
    snprintf(ar.archive, sizeof ar.archive, "%s",
             "subj@conference.example.test#1");
    ar.room_gen = 2;
    snprintf(ar.sender_bare, sizeof ar.sender_bare, "%s",
             "alice@example.test");
    ar.whois_anyone = 1;
    ar.ts = 123456789;
    ar.base_blob = base;
    ar.base_len = base_len;
    snprintf(ar.subject, sizeof ar.subject, "%s", "Hello");
    need = mdg_muc_archive_async_request_size(&ar);
    CHECK(need > 0);
    CHECK(mdg_muc_archive_async_request_pack(abuf, need, &ar, &packed) ==
              0 &&
          packed == need);
    {
        mdg_muc_archive_async_request ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_archive_async_request_unpack(abuf, need, &ur) == 0);
        CHECK(ur.subop == MDG_MUC_SUB_SUBJECT && ur.whois_anyone == 1 &&
              ur.ts == 123456789 && ur.room_gen == 2 &&
              ur.base_len == base_len &&
              memcmp(ur.base_blob, base, base_len) == 0 &&
              strcmp(ur.room, ar.room) == 0 &&
              strcmp(ur.archive, ar.archive) == 0 &&
              strcmp(ur.sender_bare, ar.sender_bare) == 0 &&
              strcmp(ur.subject, ar.subject) == 0);
        mdg_muc_archive_async_request_free(&ur);
    }
    tmp = malloc(need + 2);
    CHECK(tmp != NULL);
    if (tmp) {
        for (i = 0; i < need; i++) {
            mdg_muc_archive_async_request ur;

            CHECK(mdg_muc_archive_async_request_unpack(abuf, i, &ur) != 0);
            mdg_muc_archive_async_request_free(&ur);
        }
        memcpy(tmp, abuf, need);
        tmp[need] = 0;
        {
            mdg_muc_archive_async_request ur;

            CHECK(mdg_muc_archive_async_request_unpack(tmp, need + 1,
                                                       &ur) != 0);
            mdg_muc_archive_async_request_free(&ur);
        }
        memcpy(tmp, abuf, need);
        v = 2;
        memcpy(tmp, &v, sizeof v);
        {
            mdg_muc_archive_async_request ur;

            CHECK(mdg_muc_archive_async_request_unpack(tmp, need, &ur) !=
                  0);
            mdg_muc_archive_async_request_free(&ur);
        }
        free(tmp);
    }
    {
        mdg_muc_archive_async_request bad = ar;
        mdg_muc_archive_async_request ur;

        bad.subop = MDG_MUC_SUB_ACTIVATE;
        CHECK(mdg_muc_archive_async_request_size(&bad) == 0);
        bad = ar;
        bad.whois_anyone = 2;
        CHECK(mdg_muc_archive_async_request_size(&bad) == 0);
        bad = ar;
        bad.room[0] = '@';
        CHECK(mdg_muc_archive_async_request_size(&bad) == 0);
        bad = ar;
        bad.base_len = 0;
        CHECK(mdg_muc_archive_async_request_size(&bad) == 0);
        bad = ar;
        memset(bad.subject, 'a', MDG_MUC_TEXT_MAX + 1);
        CHECK(mdg_muc_archive_async_request_size(&bad) == 0);
        bad = ar;
        bad.ts = -1;
        CHECK(mdg_muc_archive_async_request_size(&bad) == 0);
        bad = ar;
        bad.archive[0] = '\0';
        CHECK(mdg_muc_archive_async_request_size(&bad) == 0);
        bad = ar;
        bad.sender_bare[0] = '\0';
        CHECK(mdg_muc_archive_async_request_size(&bad) == 0);
        memset(&ur, 0, sizeof ur);
    }
    mdg_muc_archive_async_request_free(&ar);
    memset(&arsp, 0, sizeof arsp);
    arsp.outcome = MDG_MUC_OP_OK;
    snprintf(arsp.room_uid, sizeof arsp.room_uid, "%s",
             "11111111-2222-3333-4444-555555555555");
    arsp.changed = 1;
    need = mdg_muc_archive_async_response_size(&arsp);
    CHECK(need > 0);
    CHECK(mdg_muc_archive_async_response_pack(abuf, need, &arsp, &packed) ==
              0 &&
          packed == need);
    {
        mdg_muc_archive_async_response ur;

        CHECK(mdg_muc_archive_async_response_unpack(abuf, need, &ur) == 0);
        CHECK(ur.outcome == MDG_MUC_OP_OK && ur.changed == 1 &&
              strcmp(ur.room_uid, arsp.room_uid) == 0);
    }
    {
        mdg_muc_archive_async_response ur;

        CHECK(mdg_muc_archive_async_response_unpack(abuf, need - 1, &ur) !=
              0);
    }
    arsp.outcome = MDG_MUC_OP_STORE_FAILURE;
    CHECK(mdg_muc_archive_async_response_size(&arsp) == 0);
    arsp.room_uid[0] = '\0';
    CHECK(mdg_muc_archive_async_response_size(&arsp) != 0);
    free(buf);
    free(lbuf);
    free(abuf);
}

static void cap_mask_ids(unsigned char *bytes, size_t len)
{
    size_t i = 0;

    while (i + 4u <= len) {
        char quote;

        if (memcmp(bytes + i, "id='", 4) == 0)
            quote = '\'';
        else if (memcmp(bytes + i, "id=\"", 4) == 0)
            quote = '"';
        else {
            i++;
            continue;
        }
        i += 4u;
        while (i < len && bytes[i] != (unsigned char)quote) {
            bytes[i] = '*';
            i++;
        }
        if (i < len)
            i++;
    }
}

static int cap_equal_mask_id(const muc_capture *a, const muc_capture *b)
{
    size_t i;

    if (a->count != b->count)
        return 0;
    for (i = 0; i < a->count; i++) {
        unsigned char *ab;
        unsigned char *bb;
        int same;

        if (strcmp(a->items[i].label, b->items[i].label) != 0 ||
            a->items[i].len != b->items[i].len)
            return 0;
        ab = (unsigned char *)malloc(a->items[i].len + 1u);
        bb = (unsigned char *)malloc(b->items[i].len + 1u);
        if (!ab || !bb) {
            free(ab);
            free(bb);
            return 0;
        }
        memcpy(ab, a->items[i].bytes, a->items[i].len);
        memcpy(bb, b->items[i].bytes, b->items[i].len);
        cap_mask_ids(ab, a->items[i].len);
        cap_mask_ids(bb, b->items[i].len);
        same = memcmp(ab, bb, a->items[i].len) == 0;
        free(ab);
        free(bb);
        if (!same)
            return 0;
    }
    return 1;
}

static void test_async_muc_join_leave_subject_parity(void)
{
    fixture fs;
    fixture fa;
    muc_capture cs;
    muc_capture ca;
    muc_async_env ea;
    mdg_out out;
    char xml[1024];
    bool found = false;
    const char *room = "joinpar@conference.example.test";

    /* New room creation parity. */
    memset(&fs, 0, sizeof fs);
    memset(&fa, 0, sizeof fa);
    memset(&ea, 0, sizeof ea);
    memset(&cs, 0, sizeof cs);
    memset(&ca, 0, sizeof ca);
    if (fixture_init(&fs) == 0 && fixture_init(&fa) == 0 &&
        env_init(&ea, &fa, &ca) == 0) {
        snprintf(xml, sizeof xml,
                 "<presence id='j1' to='%s/n1'>"
                 "<x xmlns='http://jabber.org/protocol/muc'/></presence>",
                 room);
        run_sync_presence_capture(&fs, &fs.alice_r1, xml, &cs);
        run_async_presence_capture(&ea, &fa.alice_r1, xml, &ca);
        CHECK(cap_equal(&cs, &ca));
        CHECK(mdg_muc_room_exists(&fs.muc, room) == 1);
        CHECK(mdg_muc_room_exists(&fa.muc, room) == 1);
        CHECK(mdg_muc_occupant_count(&fa.muc, room) == 1);
        CHECK(store_room_exists(fs.store, room, &found) == 0 && found);
        found = false;
        CHECK(store_room_exists(fa.store, room, &found) == 0 && found);
    }
    cap_reset(&cs);
    cap_reset(&ca);
    env_destroy(&ea);
    fixture_destroy(&fs);
    fixture_destroy(&fa);

    /* Existing active join and locked resync parity. */
    memset(&fs, 0, sizeof fs);
    memset(&fa, 0, sizeof fa);
    memset(&ea, 0, sizeof ea);
    memset(&cs, 0, sizeof cs);
    memset(&ca, 0, sizeof ca);
    if (fixture_init(&fs) == 0 && fixture_init(&fa) == 0 &&
        env_init(&ea, &fa, &ca) == 0) {
        setup_active_persistent(&fs, room, 0);
        setup_active_persistent(&fa, room, 0);
        snprintf(xml, sizeof xml,
                 "<presence id='j2' to='%s/n2'>"
                 "<x xmlns='http://jabber.org/protocol/muc'/></presence>",
                 room);
        run_sync_presence_capture(&fs, &fs.bob_r1, xml, &cs);
        run_async_presence_capture(&ea, &fa.bob_r1, xml, &ca);
        CHECK(cap_equal(&cs, &ca));
        CHECK(mdg_muc_occupant_count(&fa.muc, room) == 2);
        cap_reset(&cs);
        cap_reset(&ca);

        snprintf(xml, sizeof xml,
                 "<presence id='j3' to='%s/n1'>"
                 "<x xmlns='http://jabber.org/protocol/muc'/></presence>",
                 "lockedres@conference.example.test");
        join_ok(&fs, &fs.alice_r1, "lockedres@conference.example.test",
                "n1", &out);
        drop_out(&out);
        join_ok(&fa, &fa.alice_r1, "lockedres@conference.example.test",
                "n1", &out);
        drop_out(&out);
        run_sync_presence_capture(&fs, &fs.alice_r1, xml, &cs);
        run_async_presence_capture(&ea, &fa.alice_r1, xml, &ca);
        CHECK(cap_equal(&cs, &ca));
    }
    cap_reset(&cs);
    cap_reset(&ca);
    env_destroy(&ea);
    fixture_destroy(&fs);
    fixture_destroy(&fa);

    /* Reserved nick precedence parity. */
    memset(&fs, 0, sizeof fs);
    memset(&fa, 0, sizeof fa);
    memset(&ea, 0, sizeof ea);
    memset(&cs, 0, sizeof cs);
    memset(&ca, 0, sizeof ca);
    if (fixture_init(&fs) == 0 && fixture_init(&fa) == 0 &&
        env_init(&ea, &fa, &ca) == 0) {
        join_ok(&fs, &fs.alice_r1, room, "n1", &out);
        drop_out(&out);
        join_ok(&fa, &fa.alice_r1, room, "n1", &out);
        drop_out(&out);
        {
            char iqxml[1024];

            submit_owner_iq(iqxml, sizeof iqxml, "i1", room,
                            MUC_FORM_TYPE
                            "<field var='muc#roomconfig_persistentroom'>"
                            "<value>1</value></field>");
            CHECK(handle_iq(&fs, &fs.alice_r1, iqxml, &out) == 0);
            drop_out(&out);
            CHECK(handle_iq(&fa, &fa.alice_r1, iqxml, &out) == 0);
            drop_out(&out);
        }
        store_set_aff(&fs, room, "carol@example.test", XMP_AFF_MEMBER,
                      XMP_NICK_SET, "Reserved");
        store_set_aff(&fa, room, "carol@example.test", XMP_AFF_MEMBER,
                      XMP_NICK_SET, "Reserved");
        snprintf(xml, sizeof xml,
                 "<presence to='%s/Other'>"
                 "<x xmlns='http://jabber.org/protocol/muc'/></presence>",
                 room);
        run_sync_presence_capture(&fs, &fs.carol_r1, xml, &cs);
        run_async_presence_capture(&ea, &fa.carol_r1, xml, &ca);
        CHECK(cap_equal(&cs, &ca));
        CHECK(cap_bytes_contains(&ca, 0, "not-acceptable"));
        cap_reset(&cs);
        cap_reset(&ca);
        snprintf(xml, sizeof xml,
                 "<presence to='%s/Reserved'>"
                 "<x xmlns='http://jabber.org/protocol/muc'/></presence>",
                 room);
        run_sync_presence_capture(&fs, &fs.bob_r1, xml, &cs);
        run_async_presence_capture(&ea, &fa.bob_r1, xml, &ca);
        CHECK(cap_equal(&cs, &ca));
        CHECK(cap_bytes_contains(&ca, 0, "conflict"));
        CHECK(mdg_muc_occupant_count(&fa.muc, room) == 1);
        cap_reset(&cs);
        cap_reset(&ca);

        /* Locked leave parity. */
        snprintf(xml, sizeof xml,
                 "<presence type='unavailable' to='%s/n1'/>",
                 "lockpar@conference.example.test");
        join_ok(&fs, &fs.alice_r1, "lockpar@conference.example.test",
                "n1", &out);
        drop_out(&out);
        join_ok(&fa, &fa.alice_r1, "lockpar@conference.example.test",
                "n1", &out);
        drop_out(&out);
        run_sync_presence_capture(&fs, &fs.alice_r1, xml, &cs);
        run_async_presence_capture(&ea, &fa.alice_r1, xml, &ca);
        CHECK(cap_equal(&cs, &ca));
        CHECK(mdg_muc_room_exists(&fa.muc,
                                  "lockpar@conference.example.test") == 0);
        cap_reset(&cs);
        cap_reset(&ca);

        /* Active non-persistent last-member leave parity. */
        snprintf(xml, sizeof xml,
                 "<presence type='unavailable' to='%s/n1'/>",
                 "emptypar@conference.example.test");
        join_ok(&fs, &fs.alice_r1, "emptypar@conference.example.test", "n1",
                &out);
        drop_out(&out);
        join_ok(&fa, &fa.alice_r1, "emptypar@conference.example.test", "n1",
                &out);
        drop_out(&out);
        {
            char iqxml[1024];

            snprintf(iqxml, sizeof iqxml,
                     "<iq type='set' id='i1' "
                     "to='emptypar@conference.example.test'>"
                     "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                     "<x xmlns='jabber:x:data' type='submit'/></query></iq>");
            CHECK(handle_iq(&fs, &fs.alice_r1, iqxml, &out) == 0);
            drop_out(&out);
            CHECK(handle_iq(&fa, &fa.alice_r1, iqxml, &out) == 0);
            drop_out(&out);
        }
        run_sync_presence_capture(&fs, &fs.alice_r1, xml, &cs);
        run_async_presence_capture(&ea, &fa.alice_r1, xml, &ca);
        CHECK(cap_equal(&cs, &ca));
        CHECK(mdg_muc_room_exists(&fa.muc,
                                  "emptypar@conference.example.test") == 0);
        cap_reset(&cs);
        cap_reset(&ca);

        /* Subject change and unchanged-subject parity. */
        {
            const char *sroom = "subjpar@conference.example.test";

            setup_active_persistent(&fs, sroom, 0);
            setup_active_persistent(&fa, sroom, 0);
            snprintf(xml, sizeof xml,
                     "<message to='%s' type='groupchat' id='s1'>"
                     "<subject>Hello</subject></message>",
                     sroom);
            run_sync_message_capture(&fs, &fs.alice_r1, xml, &cs);
            run_async_message_capture(&ea, &fa.alice_r1, xml, &ca);
            CHECK(cap_equal_mask_id(&cs, &ca));
            {
                mdg_muc_room_view vs;
                mdg_muc_room_view va;
                char subj_s[128];
                char subj_a[128];

                memset(&vs, 0, sizeof vs);
                memset(&va, 0, sizeof va);
                CHECK(mdg_muc_room_view_get(&fs.muc, sroom, &vs) == 1);
                CHECK(mdg_muc_room_view_get(&fa.muc, sroom, &va) == 1);
                CHECK_STR(vs.subject, "Hello");
                CHECK_STR(va.subject, "Hello");
                m3_store_subject(&fs, sroom, subj_s, sizeof subj_s);
                m3_store_subject(&fa, sroom, subj_a, sizeof subj_a);
                CHECK_STR(subj_s, "Hello");
                CHECK_STR(subj_a, "Hello");
                CHECK(m3_archive_rows(&fs, sroom) == 1);
                CHECK(m3_archive_rows(&fa, sroom) == 1);
            }
            cap_reset(&cs);
            cap_reset(&ca);
            snprintf(xml, sizeof xml,
                     "<message to='%s' type='groupchat' id='s2'>"
                     "<subject>Hello</subject></message>",
                     sroom);
            run_sync_message_capture(&fs, &fs.alice_r1, xml, &cs);
            run_async_message_capture(&ea, &fa.alice_r1, xml, &ca);
            CHECK(cap_equal_mask_id(&cs, &ca));
            CHECK(m3_archive_rows(&fs, sroom) == 2);
            CHECK(m3_archive_rows(&fa, sroom) == 2);
        }
    }
    cap_reset(&cs);
    cap_reset(&ca);
    env_destroy(&ea);
    fixture_destroy(&fs);
    fixture_destroy(&fa);
}

static void test_async_muc_m3_edges(void)
{
    fixture f;
    muc_capture cap;
    muc_async_env e;
    char gate[1024];
    char xml[1024];
    mdg_out out;

    /* Join timeout late: timeout error once, room applied, self suppressed. */
    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    gate[0] = '\0';
    if (fixture_init(&f) == 0 && env_init(&e, &f, &cap) == 0) {
        m3_gate_init(&f, gate, sizeof gate, "muc_join");
        snprintf(xml, sizeof xml,
                 "<presence id='jt1' to='%s/n1'>"
                 "<x xmlns='http://jabber.org/protocol/muc'/></presence>",
                 "jointimeout@conference.example.test");
        e.cap = &cap;
        e.current = &f.alice_r1;
        CHECK(submit_async_presence_xml(&e, &f.alice_r1, xml, &out,
                                        &(int){0}) > 0);
        mdg_out_free(&out);
        CHECK(m3_wait_gate(&e, gate, "reached", 3000) == 1);
        mdg_async_test_expire_pending(e.a);
        mdg_async_poll(e.a);
        CHECK(cap.count == 1 &&
              cap_bytes_contains(&cap, 0, "internal-server-error"));
        CHECK(m3_gate_write(gate, "release") == 0);
        env_pump_done(&e, 5000);
        CHECK(cap.count == 1);
        CHECK(mdg_muc_room_exists(&f.muc,
                                  "jointimeout@conference.example.test") ==
              1);
        CHECK(mdg_muc_occupant_count(
                  &f.muc, "jointimeout@conference.example.test") == 1);
        m3_gate_clear(gate);
    }
    cap_reset(&cap);
    env_destroy(&e);
    fixture_destroy(&f);

    /* Detached new-room join submits compensation destroy, no RAM/output. */
    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    gate[0] = '\0';
    if (fixture_init(&f) == 0 && env_init(&e, &f, &cap) == 0) {
        bool found = true;

        m3_gate_init(&f, gate, sizeof gate, "muc_join");
        snprintf(xml, sizeof xml,
                 "<presence id='jc1' to='%s/n1'>"
                 "<x xmlns='http://jabber.org/protocol/muc'/></presence>",
                 "joincomp@conference.example.test");
        e.cap = &cap;
        e.current = &f.alice_r1;
        {
            int submitted = 0;

            CHECK(submit_async_presence_xml(&e, &f.alice_r1, xml, &out,
                                            &submitted) > 0);
            CHECK(submitted == 1);
            mdg_out_free(&out);
        }
        CHECK(m3_wait_gate(&e, gate, "reached", 3000) == 1);
        e.conn_current = 0;
        e.current = NULL;
        CHECK(m3_gate_write(gate, "release") == 0);
        env_pump_done(&e, 5000);
        CHECK(cap.count == 0);
        CHECK(mdg_muc_room_exists(&f.muc,
                                  "joincomp@conference.example.test") == 0);
        CHECK(store_room_exists(f.store,
                                "joincomp@conference.example.test",
                                &found) == 0);
        CHECK(!found);
        m3_gate_clear(gate);
    }
    cap_reset(&cap);
    env_destroy(&e);
    fixture_destroy(&f);

    /* Join gate failure rollback maps presence wait/internal, no room. */
    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    gate[0] = '\0';
    if (fixture_init(&f) == 0 && env_init(&e, &f, &cap) == 0) {
        bool found = true;

        m3_gate_init(&f, gate, sizeof gate, "muc_join");
        CHECK(m3_gate_write(gate, "release") == 0);
        CHECK(m3_gate_write(gate, "fail") == 0);
        snprintf(xml, sizeof xml,
                 "<presence to='%s/n1'>"
                 "<x xmlns='http://jabber.org/protocol/muc'/></presence>",
                 "joinfail@conference.example.test");
        run_async_presence_capture(&e, &f.alice_r1, xml, &cap);
        CHECK(cap.count == 1 &&
              cap_bytes_contains(&cap, 0, "internal-server-error"));
        CHECK(mdg_muc_room_exists(&f.muc,
                                  "joinfail@conference.example.test") == 0);
        CHECK(store_room_exists(f.store,
                                "joinfail@conference.example.test",
                                &found) == 0 &&
              !found);
        m3_gate_clear(gate);
    }
    cap_reset(&cap);
    env_destroy(&e);
    fixture_destroy(&f);

    /* Locked leave timeout late: error once, release drops room, no duplicate
     * destroy presence. */
    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    gate[0] = '\0';
    if (fixture_init(&f) == 0 && env_init(&e, &f, &cap) == 0) {
        m3_gate_init(&f, gate, sizeof gate, "muc_leave");
        join_ok(&f, &f.alice_r1, "lvtimeout@conference.example.test", "n1",
                &out);
        drop_out(&out);
        snprintf(xml, sizeof xml,
                 "<presence type='unavailable' "
                 "to='lvtimeout@conference.example.test/n1'/>");
        e.cap = &cap;
        e.current = &f.alice_r1;
        {
            int submitted = 0;

            CHECK(submit_async_presence_xml(&e, &f.alice_r1, xml, &out,
                                            &submitted) > 0);
            CHECK(submitted == 1);
            mdg_out_free(&out);
        }
        CHECK(m3_wait_gate(&e, gate, "reached", 3000) == 1);
        mdg_async_test_expire_pending(e.a);
        mdg_async_poll(e.a);
        CHECK(cap.count == 1 &&
              cap_bytes_contains(&cap, 0, "internal-server-error"));
        CHECK(m3_gate_write(gate, "release") == 0);
        env_pump_done(&e, 5000);
        CHECK(cap.count == 1);
        CHECK(mdg_muc_room_exists(&f.muc,
                                  "lvtimeout@conference.example.test") == 0);
        m3_gate_clear(gate);
    }
    cap_reset(&cap);
    env_destroy(&e);
    fixture_destroy(&f);

    /* Locked leave failure rollback keeps room and emits presence error. */
    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    gate[0] = '\0';
    if (fixture_init(&f) == 0 && env_init(&e, &f, &cap) == 0) {
        m3_gate_init(&f, gate, sizeof gate, "muc_leave");
        join_ok(&f, &f.alice_r1, "lvfail@conference.example.test", "n1",
                &out);
        drop_out(&out);
        CHECK(m3_gate_write(gate, "release") == 0);
        CHECK(m3_gate_write(gate, "fail") == 0);
        snprintf(xml, sizeof xml,
                 "<presence type='unavailable' "
                 "to='lvfail@conference.example.test/n1'/>");
        run_async_presence_capture(&e, &f.alice_r1, xml, &cap);
        CHECK(cap.count == 1 &&
              cap_bytes_contains(&cap, 0, "internal-server-error"));
        CHECK(mdg_muc_room_exists(&f.muc,
                                  "lvfail@conference.example.test") == 1);
        CHECK(mdg_muc_occupant_count(
                  &f.muc, "lvfail@conference.example.test") == 1);
        m3_gate_clear(gate);
    }
    cap_reset(&cap);
    env_destroy(&e);
    fixture_destroy(&f);

    /* Active-empty leave failure still drops RAM room and emits self 110. */
    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    gate[0] = '\0';
    if (fixture_init(&f) == 0 && env_init(&e, &f, &cap) == 0) {
        bool found = false;

        m3_gate_init(&f, gate, sizeof gate, "muc_leave_bg");
        join_ok(&f, &f.alice_r1, "empfail@conference.example.test", "n1",
                &out);
        drop_out(&out);
        CHECK(handle_iq(&f, &f.alice_r1,
                        "<iq type='set' id='e0' "
                        "to='empfail@conference.example.test'>"
                        "<query "
                        "xmlns='http://jabber.org/protocol/muc#owner'>"
                        "<x xmlns='jabber:x:data' type='submit'/></query>"
                        "</iq>",
                        &out) == 0);
        drop_out(&out);
        CHECK(m3_gate_write(gate, "release") == 0);
        CHECK(m3_gate_write(gate, "fail") == 0);
        snprintf(xml, sizeof xml,
                 "<presence type='unavailable' "
                 "to='empfail@conference.example.test/n1'/>");
        run_async_presence_capture(&e, &f.alice_r1, xml, &cap);
        CHECK(cap.count == 1);
        CHECK(mdg_muc_room_exists(&f.muc,
                                  "empfail@conference.example.test") == 0);
        CHECK(store_room_exists(f.store,
                                "empfail@conference.example.test",
                                &found) == 0 &&
              found);
        m3_gate_clear(gate);
    }
    cap_reset(&cap);
    env_destroy(&e);
    fixture_destroy(&f);

    /* Subject rollback failure keeps old subject/archive/no broadcast. */
    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    gate[0] = '\0';
    if (fixture_init(&f) == 0 && env_init(&e, &f, &cap) == 0) {
        const char *sroom = "subjfail@conference.example.test";
        char subj[64];
        mdg_muc_room_view view;

        m3_gate_init(&f, gate, sizeof gate, "muc_subject");
        setup_active_persistent(&f, sroom, 0);
        snprintf(xml, sizeof xml,
                 "<message to='%s' type='groupchat' id='s0'>"
                 "<subject>Old</subject></message>",
                 sroom);
        CHECK(handle_message(&f, &f.alice_r1, xml, &out) == 0);
        drop_out(&out);
        CHECK(m3_gate_write(gate, "release") == 0);
        CHECK(m3_gate_write(gate, "fail") == 0);
        snprintf(xml, sizeof xml,
                 "<message to='%s' type='groupchat' id='sf'>"
                 "<subject>New</subject></message>",
                 sroom);
        run_async_message_capture(&e, &f.alice_r1, xml, &cap);
        CHECK(cap.count == 1 &&
              cap_bytes_contains(&cap, 0, "internal-server-error"));
        memset(&view, 0, sizeof view);
        CHECK(mdg_muc_room_view_get(&f.muc, sroom, &view) == 1);
        CHECK_STR(view.subject, "Old");
        m3_store_subject(&f, sroom, subj, sizeof subj);
        CHECK_STR(subj, "Old");
        CHECK(m3_archive_rows(&f, sroom) == 1);
        m3_gate_clear(gate);
    }
    cap_reset(&cap);
    env_destroy(&e);
    fixture_destroy(&f);

    /* Subject timeout late: one error, broadcast to other occupants only,
     * RAM/DB updated. */
    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    gate[0] = '\0';
    if (fixture_init(&f) == 0 && env_init(&e, &f, &cap) == 0) {
        const char *sroom = "subjtimeout@conference.example.test";
        char subj[64];
        mdg_muc_room_view view;

        m3_gate_init(&f, gate, sizeof gate, "muc_subject");
        setup_active_persistent(&f, sroom, 0);
        snprintf(xml, sizeof xml,
                 "<message to='%s' type='groupchat' id='st0'>"
                 "<subject>Old</subject></message>",
                 sroom);
        CHECK(handle_message(&f, &f.alice_r1, xml, &out) == 0);
        drop_out(&out);
        snprintf(xml, sizeof xml,
                 "<message to='%s' type='groupchat' id='st1'>"
                 "<subject>New</subject></message>",
                 sroom);
        e.cap = &cap;
        e.current = &f.alice_r1;
        {
            int submitted = 0;

            CHECK(submit_async_message_xml(&e, &f.alice_r1, xml, &out,
                                           &submitted) > 0);
            CHECK(submitted == 1);
            mdg_out_free(&out);
        }
        CHECK(m3_wait_gate(&e, gate, "reached", 3000) == 1);
        mdg_async_test_expire_pending(e.a);
        mdg_async_poll(e.a);
        CHECK(cap.count == 1 &&
              cap_bytes_contains(&cap, 0, "internal-server-error"));
        CHECK(m3_gate_write(gate, "release") == 0);
        env_pump_done(&e, 5000);
        CHECK(cap.count == 2);
        if (cap.count == 2) {
            CHECK_STR(cap.items[1].label, "bob");
            CHECK(cap_bytes_contains(&cap, 1, "New"));
        }
        memset(&view, 0, sizeof view);
        CHECK(mdg_muc_room_view_get(&f.muc, sroom, &view) == 1);
        CHECK_STR(view.subject, "New");
        m3_store_subject(&f, sroom, subj, sizeof subj);
        CHECK_STR(subj, "New");
        CHECK(m3_archive_rows(&f, sroom) == 2);
        m3_gate_clear(gate);
    }
    cap_reset(&cap);
    env_destroy(&e);
    fixture_destroy(&f);

    /* Subject stale generation drops RAM broadcast and emits stale error. */
    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    gate[0] = '\0';
    if (fixture_init(&f) == 0 && env_init(&e, &f, &cap) == 0) {
        const char *sroom = "subjstale@conference.example.test";
        mdg_muc_room_view view;

        m3_gate_init(&f, gate, sizeof gate, "muc_subject");
        setup_active_persistent(&f, sroom, 0);
        snprintf(xml, sizeof xml,
                 "<message to='%s' type='groupchat' id='sst0'>"
                 "<subject>Old</subject></message>",
                 sroom);
        CHECK(handle_message(&f, &f.alice_r1, xml, &out) == 0);
        drop_out(&out);
        snprintf(xml, sizeof xml,
                 "<message to='%s' type='groupchat' id='sst1'>"
                 "<subject>New</subject></message>",
                 sroom);
        e.cap = &cap;
        e.current = &f.alice_r1;
        {
            int submitted = 0;

            CHECK(submit_async_message_xml(&e, &f.alice_r1, xml, &out,
                                           &submitted) > 0);
            CHECK(submitted == 1);
            mdg_out_free(&out);
        }
        CHECK(m3_wait_gate(&e, gate, "reached", 3000) == 1);
        CHECK(mdg_muc_test_bump_room_gen(&f.muc, sroom) == 0);
        CHECK(m3_gate_write(gate, "release") == 0);
        env_pump_done(&e, 5000);
        CHECK(cap.count == 1 &&
              cap_bytes_contains(&cap, 0, "not-acceptable"));
        memset(&view, 0, sizeof view);
        CHECK(mdg_muc_room_view_get(&f.muc, sroom, &view) == 1);
        CHECK_STR(view.subject, "Old");
        m3_gate_clear(gate);
    }
    cap_reset(&cap);
    env_destroy(&e);
    fixture_destroy(&f);
}


/* ---- M3 additional codec bounds and edge tests -------------------------- */

static void test_async_muc_m3_codec_bounds(void)
{
    mdg_muc_cfg_request jr;
    mdg_muc_leave_bg_request lr;
    mdg_muc_leave_bg_response lresp;
    mdg_muc_archive_async_request ar;
    mdg_muc_archive_async_response arsp;
    unsigned char *buf;
    unsigned char *tmp;
    size_t need;
    size_t packed;
    size_t i;
    uint32_t v;

    buf = (unsigned char *)malloc(MDG_ASYNC_MUC_ARCHIVE_REQUEST_CAP);
    tmp = (unsigned char *)malloc(MDG_ASYNC_MUC_ARCHIVE_REQUEST_CAP + 2u);
    CHECK(buf && tmp);
    if (!buf || !tmp) {
        free(buf);
        free(tmp);
        return;
    }
    fill_cfg_req_common(&jr, MDG_MUC_SUB_JOIN_CREATE);
    jr.archive[0] = '\0';
    jr.room_gen = 0;
    jr.now_ms = 7;
    jr.lock_timeout_ms = MDG_MUC_LOCK_TIMEOUT_MS;
    need = mdg_muc_cfg_request_size(&jr);
    CHECK(need > 0);
    CHECK(mdg_muc_cfg_request_pack(buf, need, &jr, &packed) == 0 &&
          packed == need);
    for (i = 0; i < need; i++) {
        mdg_muc_cfg_request ur;

        CHECK(mdg_muc_cfg_request_unpack(buf, i, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    tmp[need] = 0;
    {
        mdg_muc_cfg_request ur;

        CHECK(mdg_muc_cfg_request_unpack(tmp, need + 1, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    v = 2;
    memcpy(tmp, &v, sizeof v);
    {
        mdg_muc_cfg_request ur;

        CHECK(mdg_muc_cfg_request_unpack(tmp, need, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    v = 99;
    memcpy(tmp + 4, &v, sizeof v);
    {
        mdg_muc_cfg_request ur;

        CHECK(mdg_muc_cfg_request_unpack(tmp, need, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    v = 0x80;
    memcpy(tmp + 8, &v, sizeof v);
    {
        mdg_muc_cfg_request ur;

        CHECK(mdg_muc_cfg_request_unpack(tmp, need, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    v = 1;
    memcpy(tmp + 12, &v, sizeof v);
    {
        mdg_muc_cfg_request ur;

        CHECK(mdg_muc_cfg_request_unpack(tmp, need, &ur) != 0);
    }
    jr.now_ms = -1;
    CHECK(mdg_muc_cfg_request_size(&jr) == 0);
    jr.now_ms = 7;
    jr.lock_timeout_ms = 0;
    CHECK(mdg_muc_cfg_request_size(&jr) == 0);
    fill_cfg_req_common(&jr, MDG_MUC_SUB_JOIN_CREATE);
    jr.room_gen = 0;
    jr.now_ms = 7;
    jr.lock_timeout_ms = MDG_MUC_LOCK_TIMEOUT_MS;
    jr.actor_aff = XMP_AFF_NONE;
    jr.actor_role = XMP_ROLE_NONE;
    CHECK(mdg_muc_cfg_request_size(&jr) != 0);

    memset(&lr, 0, sizeof lr);
    lr.mode = MDG_MUC_LEAVE_CLIENT_EMPTY;
    lr.send_self = 1;
    snprintf(lr.room, sizeof lr.room, "%s",
             "bounds@conference.example.test");
    snprintf(lr.archive, sizeof lr.archive, "%s",
             "bounds@conference.example.test#1");
    snprintf(lr.leaver_bare, sizeof lr.leaver_bare, "%s",
             "alice@example.test");
    snprintf(lr.leaver_full, sizeof lr.leaver_full, "%s",
             "alice@example.test/r1");
    need = mdg_muc_leave_bg_request_size(&lr);
    CHECK(need > 0);
    CHECK(mdg_muc_leave_bg_request_pack(buf, need, &lr, &packed) == 0 &&
          packed == need);
    for (i = 0; i < need; i++) {
        mdg_muc_leave_bg_request ur;

        CHECK(mdg_muc_leave_bg_request_unpack(buf, i, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    tmp[need] = 0;
    {
        mdg_muc_leave_bg_request ur;

        CHECK(mdg_muc_leave_bg_request_unpack(tmp, need + 1, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    v = 9;
    memcpy(tmp + 4, &v, sizeof v);
    {
        mdg_muc_leave_bg_request ur;

        CHECK(mdg_muc_leave_bg_request_unpack(tmp, need, &ur) != 0);
    }
    lr.mode = MDG_MUC_LEAVE_CLIENT_EMPTY;
    lr.send_self = 1;
    memset(&lresp, 0, sizeof lresp);
    lresp.outcome = MDG_MUC_OP_OK;
    lresp.flags = MDG_MUC_LEAVE_BG_RESP_FLAG_DESTROYED;
    need = mdg_muc_leave_bg_response_size(&lresp);
    CHECK(need == 16);
    CHECK(mdg_muc_leave_bg_response_pack(buf, need, &lresp, &packed) == 0);
    for (i = 0; i < need; i++) {
        mdg_muc_leave_bg_response ur;

        CHECK(mdg_muc_leave_bg_response_unpack(buf, i, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    tmp[need] = 0;
    {
        mdg_muc_leave_bg_response ur;

        CHECK(mdg_muc_leave_bg_response_unpack(tmp, need + 1, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    v = 2;
    memcpy(tmp, &v, sizeof v);
    {
        mdg_muc_leave_bg_response ur;

        CHECK(mdg_muc_leave_bg_response_unpack(tmp, need, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    v = 99;
    memcpy(tmp + 4, &v, sizeof v);
    {
        mdg_muc_leave_bg_response ur;

        CHECK(mdg_muc_leave_bg_response_unpack(tmp, need, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    v = 0x80;
    memcpy(tmp + 8, &v, sizeof v);
    {
        mdg_muc_leave_bg_response ur;

        CHECK(mdg_muc_leave_bg_response_unpack(tmp, need, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    v = 1;
    memcpy(tmp + 12, &v, sizeof v);
    {
        mdg_muc_leave_bg_response ur;

        CHECK(mdg_muc_leave_bg_response_unpack(tmp, need, &ur) != 0);
    }
    lresp.flags = 0x80;
    CHECK(mdg_muc_leave_bg_response_size(&lresp) == 0);
    lresp.flags = 0;
    lresp.outcome = (mdg_muc_outcome)99;
    CHECK(mdg_muc_leave_bg_response_size(&lresp) == 0);

    memset(&ar, 0, sizeof ar);
    ar.subop = MDG_MUC_SUB_SUBJECT;
    snprintf(ar.room, sizeof ar.room, "%s",
             "sbound@conference.example.test");
    snprintf(ar.archive, sizeof ar.archive, "%s",
             "sbound@conference.example.test#1");
    snprintf(ar.sender_bare, sizeof ar.sender_bare, "%s",
             "alice@example.test");
    ar.ts = 1;
    ar.base_len = 4;
    ar.base_blob = (uint8_t *)malloc(4);
    CHECK(ar.base_blob != NULL);
    memcpy(ar.base_blob, "<x/>", 4);
    need = mdg_muc_archive_async_request_size(&ar);
    CHECK(need > 0);
    CHECK(mdg_muc_archive_async_request_pack(buf, need, &ar, &packed) ==
              0 &&
          packed == need);
    memcpy(tmp, buf, need);
    v = 99;
    memcpy(tmp + 4, &v, sizeof v);
    {
        mdg_muc_archive_async_request ur;

        CHECK(mdg_muc_archive_async_request_unpack(tmp, need, &ur) != 0);
        mdg_muc_archive_async_request_free(&ur);
    }
    memcpy(tmp, buf, need);
    v = 2;
    memcpy(tmp + 8, &v, sizeof v);
    {
        mdg_muc_archive_async_request ur;

        CHECK(mdg_muc_archive_async_request_unpack(tmp, need, &ur) != 0);
        mdg_muc_archive_async_request_free(&ur);
    }
    memcpy(tmp, buf, need);
    v = 1;
    memcpy(tmp + 12, &v, sizeof v);
    {
        mdg_muc_archive_async_request ur;

        CHECK(mdg_muc_archive_async_request_unpack(tmp, need, &ur) != 0);
        mdg_muc_archive_async_request_free(&ur);
    }
    ar.base_len = MDG_MUC_ASYNC_BLOB_MAX + 1u;
    CHECK(mdg_muc_archive_async_request_size(&ar) == 0);
    ar.base_len = 4;
    mdg_muc_archive_async_request_free(&ar);

    memset(&arsp, 0, sizeof arsp);
    arsp.outcome = MDG_MUC_OP_OK;
    snprintf(arsp.room_uid, sizeof arsp.room_uid, "%s",
             "11111111-2222-3333-4444-555555555555");
    arsp.changed = 1;
    need = mdg_muc_archive_async_response_size(&arsp);
    CHECK(need > 0);
    CHECK(mdg_muc_archive_async_response_pack(buf, need, &arsp, &packed) ==
              0 &&
          packed == need);
    for (i = 0; i < need; i++) {
        mdg_muc_archive_async_response ur;

        CHECK(mdg_muc_archive_async_response_unpack(buf, i, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    tmp[need] = 0;
    {
        mdg_muc_archive_async_response ur;

        CHECK(mdg_muc_archive_async_response_unpack(tmp, need + 1, &ur) !=
              0);
    }
    memcpy(tmp, buf, need);
    v = 99;
    memcpy(tmp + 4, &v, sizeof v);
    {
        mdg_muc_archive_async_response ur;

        CHECK(mdg_muc_archive_async_response_unpack(tmp, need, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    v = 2;
    memcpy(tmp + 8, &v, sizeof v);
    {
        mdg_muc_archive_async_response ur;

        CHECK(mdg_muc_archive_async_response_unpack(tmp, need, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    v = 1;
    memcpy(tmp + 12, &v, sizeof v);
    {
        mdg_muc_archive_async_response ur;

        CHECK(mdg_muc_archive_async_response_unpack(tmp, need, &ur) != 0);
    }
    free(buf);
    free(tmp);
}

static int g_m3_cfg_free_count;

static void m3_free_cfg_ctx(void *vp)
{
    mdg_muc_cfg_request *r = (mdg_muc_cfg_request *)vp;

    if (!r)
        return;
    g_m3_cfg_free_count++;
    mdg_muc_cfg_request_free(r);
    free(r);
}

static uint64_t add_m3_cfg_pending(muc_async_env *e,
                                   const mdg_session *sender,
                                   const char *xml,
                                   const mdg_muc_cfg_request *req)
{
    sp_node *root = NULL;
    mdg_muc_cfg_request *ctx;
    uint64_t token;

    if (!e || !e->a || !sender || !xml || !req)
        return 0;
    if (mdg_sp_parse_stanza(xml, strlen(xml), &root) != MDG_SG_OK ||
        !root) {
        mdg_sp_free(root);
        return 0;
    }
    ctx = (mdg_muc_cfg_request *)calloc(1, sizeof *ctx);
    CHECK(ctx != NULL);
    if (!ctx) {
        mdg_sp_free(root);
        return 0;
    }
    *ctx = *req;
    ctx->items = NULL;
    token = mdg_async_test_add_pending(
        e->a, &mdg_async_desc_muc_config,
        (mdg_conn_id)(uintptr_t)sender->conn, sender->serial, sender->bare,
        sender->full, root, NULL, 0, ctx, m3_free_cfg_ctx);
    mdg_sp_free(root);
    if (token == 0)
        m3_free_cfg_ctx(ctx);
    return token;
}

static void test_async_muc_m3_compensation_failure_and_duplicate(void)
{
    fixture f;
    muc_capture cap;
    muc_async_env e;
    mdg_muc_cfg_request req;
    mdg_muc_cfg_response resp;
    mdg_muc_config cfg;
    unsigned char *payload = NULL;
    size_t plen = 0;
    size_t packed = 0;
    uint64_t token;
    uint64_t fake;
    uint64_t now = xp_wall_ms();
    bool found = false;
    char xml[1024];
    char archive[MDG_JID_MAX + 24];
    const char *room = "compfail@conference.example.test";

    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    if (fixture_init(&f) != 0)
        return;
    CHECK(seed_room_raw(f.store, room, "alice@example.test", (int64_t)now,
                        MDG_MUC_LOCK_TIMEOUT_MS, NULL, 0, 0) == 0);
    get_room_archive(&f, room, archive, sizeof archive);
    CHECK(archive[0] != '\0');
    CHECK(env_init(&e, &f, &cap) == 0);

    test_fill_cfg(&cfg, 0, 0);
    memset(&req, 0, sizeof req);
    req.subop = MDG_MUC_SUB_JOIN_CREATE;
    snprintf(req.room, sizeof req.room, "%s", room);
    req.archive[0] = '\0';
    req.room_gen = 0;
    req.now_ms = (int64_t)now;
    req.lock_timeout_ms = MDG_MUC_LOCK_TIMEOUT_MS;
    snprintf(req.actor_bare, sizeof req.actor_bare, "%s",
             "alice@example.test");
    snprintf(req.actor_full, sizeof req.actor_full, "%s",
             "alice@example.test/r1");
    snprintf(req.actor_nick, sizeof req.actor_nick, "%s", "n1");
    req.actor_aff = XMP_AFF_NONE;
    req.actor_role = XMP_ROLE_NONE;
    req.cfg = cfg;

    memset(&resp, 0, sizeof resp);
    resp.outcome = MDG_MUC_OP_OK;
    resp.created = 1;
    resp.state_valid = 1;
    resp.state = XMP_ROOM_LOCKED;
    resp.cfg = cfg;
    snprintf(resp.room.jid, sizeof resp.room.jid, "%s", room);
    snprintf(resp.room.archive, sizeof resp.room.archive, "%s", archive);
    resp.room.state = XMP_ROOM_LOCKED;
    resp.room.created = 1;
    resp.room.cfg = cfg;
    resp.room.owner_aff = XMP_AFF_OWNER;
    resp.room.has_lock_deadline = 1;
    resp.room.lock_deadline_ms = (int64_t)now + MDG_MUC_LOCK_TIMEOUT_MS;
    plen = mdg_muc_cfg_response_size(&resp);
    CHECK(plen > 0);
    payload = (unsigned char *)malloc(plen);
    CHECK(payload != NULL);
    if (!payload) {
        cap_reset(&cap);
        env_destroy(&e);
        fixture_destroy(&f);
        return;
    }
    CHECK(mdg_muc_cfg_response_pack(payload, plen, &resp, &packed) == 0 &&
          packed == plen);

    snprintf(xml, sizeof xml,
             "<presence id='cf1' to='%s/n1'>"
             "<x xmlns='http://jabber.org/protocol/muc'/></presence>",
             room);
    g_m3_cfg_free_count = 0;
    token = add_m3_cfg_pending(&e, &f.alice_r1, xml, &req);
    CHECK(token != 0);
    fake = mdg_async_test_add_pending(
        e.a, &mdg_async_desc_muc_leave_bg,
        (mdg_conn_id)(uintptr_t)f.alice_r1.conn, f.alice_r1.serial,
        f.alice_r1.bare, f.alice_r1.full, NULL, NULL, 0, NULL, NULL);
    CHECK(fake != 0);
    e.cap = &cap;
    e.conn_current = 0;
    e.current = NULL;
    mdg_async_test_complete(e.a, token, XMP_OK, NULL, payload, plen);
    CHECK(cap.count == 0);
    CHECK(g_m3_cfg_free_count == 1);
    CHECK(mdg_muc_room_exists(&f.muc, room) == 0);
    CHECK(store_room_exists(f.store, room, &found) == 0 && found);
    mdg_async_test_complete(e.a, token, XMP_OK, NULL, payload, plen);
    CHECK(cap.count == 0);
    CHECK(g_m3_cfg_free_count == 1);
    CHECK(mdg_async_writes_pending(e.a) == 1);
    free(payload);
    cap_reset(&cap);
    env_destroy(&e);
    fixture_destroy(&f);
}

static void test_async_muc_m3_detached_current_and_superseded(void)
{
    fixture f;
    muc_capture cap;
    muc_async_env e;
    char gate[1024];
    char xml[1024];
    mdg_out out;

    /* Detached-but-current join applies room + owner, self suppressed. */
    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    gate[0] = '\0';
    if (fixture_init(&f) == 0 && env_init(&e, &f, &cap) == 0) {
        const char *room = "detcur@conference.example.test";
        int submitted = 0;

        m3_gate_init(&f, gate, sizeof gate, "muc_join");
        snprintf(xml, sizeof xml,
                 "<presence id='dc1' to='%s/n1'>"
                 "<x xmlns='http://jabber.org/protocol/muc'/></presence>",
                 room);
        e.cap = &cap;
        e.current = &f.alice_r1;
        CHECK(submit_async_presence_xml(&e, &f.alice_r1, xml, &out,
                                        &submitted) > 0);
        CHECK(submitted == 1);
        mdg_out_free(&out);
        CHECK(m3_wait_gate(&e, gate, "reached", 3000) == 1);
        e.conn_current = 0;
        CHECK(m3_gate_write(gate, "release") == 0);
        env_pump_done(&e, 5000);
        CHECK(cap.count == 0);
        CHECK(mdg_muc_room_exists(&f.muc, room) == 1);
        CHECK(mdg_muc_occupant_count(&f.muc, room) == 1);
        memset(&out, 0, sizeof out);
        CHECK(mdg_muc_session_leave_all(&f.muc, &f.alice_r1, &out) == 0);
        drop_out(&out);
        CHECK(mdg_muc_room_exists(&f.muc, room) == 0);
        m3_gate_clear(gate);
    }
    cap_reset(&cap);
    env_destroy(&e);
    fixture_destroy(&f);

    /* Superseded replacement is not initiator; subject reaches other only. */
    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    gate[0] = '\0';
    if (fixture_init(&f) == 0 && env_init(&e, &f, &cap) == 0) {
        const char *sroom = "subjsup@conference.example.test";
        mdg_muc_room_view view;
        mdg_session replacement;
        int replacement_conn = 0;
        int submitted = 0;

        m3_gate_init(&f, gate, sizeof gate, "muc_subject");
        setup_active_persistent(&f, sroom, 0);
        snprintf(xml, sizeof xml,
                 "<message to='%s' type='groupchat' id='old'>"
                 "<subject>Old</subject></message>",
                 sroom);
        CHECK(handle_message(&f, &f.alice_r1, xml, &out) == 0);
        drop_out(&out);
        cap_reset(&cap);
        snprintf(xml, sizeof xml,
                 "<message to='%s' type='groupchat' id='new'>"
                 "<subject>New</subject></message>",
                 sroom);
        e.cap = &cap;
        e.current = &f.alice_r1;
        CHECK(submit_async_message_xml(&e, &f.alice_r1, xml, &out,
                                       &submitted) > 0);
        CHECK(submitted == 1);
        mdg_out_free(&out);
        CHECK(m3_wait_gate(&e, gate, "reached", 3000) == 1);
        make_session(&replacement, "alice", "example.test", "r1",
                     &replacement_conn);
        replacement.serial = 77;
        e.conn_current = 0;
        e.current = &replacement;
        CHECK(m3_gate_write(gate, "release") == 0);
        env_pump_done(&e, 5000);
        CHECK(cap.count == 1);
        if (cap.count == 1) {
            CHECK_STR(cap.items[0].label, "bob");
            CHECK(cap_bytes_contains(&cap, 0, "New"));
        }
        memset(&view, 0, sizeof view);
        CHECK(mdg_muc_room_view_get(&f.muc, sroom, &view) == 1);
        CHECK_STR(view.subject, "New");
        m3_gate_clear(gate);
    }
    cap_reset(&cap);
    env_destroy(&e);
    fixture_destroy(&f);
}

static void test_async_muc_m3_join_variants(void)
{
    fixture fs;
    fixture fa;
    muc_capture cs;
    muc_capture ca;
    muc_async_env ea;
    mdg_out out;
    char xml[1024];
    static const field_pair persist[] = {
        { "muc#roomconfig_persistentroom", "1" }
    };
    static const field_pair members[] = {
        { "muc#roomconfig_persistentroom", "1" },
        { "muc#roomconfig_membersonly", "1" }
    };
    static const field_pair maxone[] = {
        { "muc#roomconfig_persistentroom", "1" },
        { "muc#roomconfig_maxusers", "1" }
    };

    /* Existing active room accepts a new occupant. */
    memset(&fs, 0, sizeof fs);
    memset(&fa, 0, sizeof fa);
    memset(&ea, 0, sizeof ea);
    memset(&cs, 0, sizeof cs);
    memset(&ca, 0, sizeof ca);
    if (fixture_init(&fs) == 0 && fixture_init(&fa) == 0 &&
        env_init(&ea, &fa, &ca) == 0) {
        const char *room = "actjoin@conference.example.test";

        setup_active_persistent(&fs, room, 0);
        setup_active_persistent(&fa, room, 0);
        snprintf(xml, sizeof xml,
                 "<presence id='aj' to='%s/n3'>"
                 "<x xmlns='http://jabber.org/protocol/muc'/></presence>",
                 room);
        run_sync_presence_capture(&fs, &fs.carol_r1, xml, &cs);
        run_async_presence_capture(&ea, &fa.carol_r1, xml, &ca);
        CHECK(cap_equal(&cs, &ca));
        CHECK(mdg_muc_occupant_count(&fs.muc, room) == 3);
        CHECK(mdg_muc_occupant_count(&fa.muc, room) == 3);
    }
    cap_reset(&cs);
    cap_reset(&ca);
    env_destroy(&ea);
    fixture_destroy(&fs);
    fixture_destroy(&fa);

    /* Outcast rejection parity. */
    memset(&fs, 0, sizeof fs);
    memset(&fa, 0, sizeof fa);
    memset(&ea, 0, sizeof ea);
    memset(&cs, 0, sizeof cs);
    memset(&ca, 0, sizeof ca);
    if (fixture_init(&fs) == 0 && fixture_init(&fa) == 0 &&
        env_init(&ea, &fa, &ca) == 0) {
        const char *room = "outjoin@conference.example.test";

        setup_active_persistent(&fs, room, 0);
        setup_active_persistent(&fa, room, 0);
        store_set_aff(&fs, room, "carol@example.test", XMP_AFF_OUTCAST,
                      0, NULL);
        store_set_aff(&fa, room, "carol@example.test", XMP_AFF_OUTCAST,
                      0, NULL);
        snprintf(xml, sizeof xml,
                 "<presence id='oj' to='%s/n3'>"
                 "<x xmlns='http://jabber.org/protocol/muc'/></presence>",
                 room);
        run_sync_presence_capture(&fs, &fs.carol_r1, xml, &cs);
        run_async_presence_capture(&ea, &fa.carol_r1, xml, &ca);
        CHECK(cap_equal(&cs, &ca));
        CHECK(cap_bytes_contains(&ca, 0, "forbidden"));
    }
    cap_reset(&cs);
    cap_reset(&ca);
    env_destroy(&ea);
    fixture_destroy(&fs);
    fixture_destroy(&fa);

    /* Members-only rejection parity on a DB-only active room. */
    memset(&fs, 0, sizeof fs);
    memset(&fa, 0, sizeof fa);
    memset(&ea, 0, sizeof ea);
    memset(&cs, 0, sizeof cs);
    memset(&ca, 0, sizeof ca);
    if (fixture_init(&fs) == 0 && fixture_init(&fa) == 0 &&
        env_init(&ea, &fa, &ca) == 0) {
        const char *room = "memjoin@conference.example.test";

        CHECK(seed_room_raw(fs.store, room, "alice@example.test",
                            (int64_t)xp_wall_ms(),
                            MDG_MUC_LOCK_TIMEOUT_MS, members, 2, 1) == 0);
        CHECK(seed_room_raw(fa.store, room, "alice@example.test",
                            (int64_t)xp_wall_ms(),
                            MDG_MUC_LOCK_TIMEOUT_MS, members, 2, 1) == 0);
        snprintf(xml, sizeof xml,
                 "<presence id='mj' to='%s/n3'>"
                 "<x xmlns='http://jabber.org/protocol/muc'/></presence>",
                 room);
        run_sync_presence_capture(&fs, &fs.carol_r1, xml, &cs);
        run_async_presence_capture(&ea, &fa.carol_r1, xml, &ca);
        CHECK(cap_equal(&cs, &ca));
        CHECK(cap_bytes_contains(&ca, 0, "registration-required"));
        CHECK(mdg_muc_room_exists(&fa.muc, room) == 1);
        CHECK(mdg_muc_occupant_count(&fa.muc, room) == 0);
    }
    cap_reset(&cs);
    cap_reset(&ca);
    env_destroy(&ea);
    fixture_destroy(&fs);
    fixture_destroy(&fa);

    /* Nick in use and maxusers rejection parity. */
    memset(&fs, 0, sizeof fs);
    memset(&fa, 0, sizeof fa);
    memset(&ea, 0, sizeof ea);
    memset(&cs, 0, sizeof cs);
    memset(&ca, 0, sizeof ca);
    if (fixture_init(&fs) == 0 && fixture_init(&fa) == 0 &&
        env_init(&ea, &fa, &ca) == 0) {
        const char *room = "errjoin@conference.example.test";
        const char *fullroom = "fulljoin@conference.example.test";

        setup_active_persistent(&fs, room, 0);
        setup_active_persistent(&fa, room, 0);
        snprintf(xml, sizeof xml,
                 "<presence id='nj' to='%s/n1'>"
                 "<x xmlns='http://jabber.org/protocol/muc'/></presence>",
                 room);
        run_sync_presence_capture(&fs, &fs.carol_r1, xml, &cs);
        run_async_presence_capture(&ea, &fa.carol_r1, xml, &ca);
        CHECK(cap_equal(&cs, &ca));
        CHECK(cap_bytes_contains(&ca, 0, "conflict"));
        cap_reset(&cs);
        cap_reset(&ca);

        CHECK(seed_room_raw(fs.store, fullroom, "alice@example.test",
                            (int64_t)xp_wall_ms(),
                            MDG_MUC_LOCK_TIMEOUT_MS, maxone, 2, 1) == 0);
        CHECK(seed_room_raw(fa.store, fullroom, "alice@example.test",
                            (int64_t)xp_wall_ms(),
                            MDG_MUC_LOCK_TIMEOUT_MS, maxone, 2, 1) == 0);
        join_ok(&fs, &fs.alice_r1, fullroom, "n1", &out);
        drop_out(&out);
        join_ok(&fa, &fa.alice_r1, fullroom, "n1", &out);
        drop_out(&out);
        snprintf(xml, sizeof xml,
                 "<presence id='fj' to='%s/n3'>"
                 "<x xmlns='http://jabber.org/protocol/muc'/></presence>",
                 fullroom);
        run_sync_presence_capture(&fs, &fs.carol_r1, xml, &cs);
        run_async_presence_capture(&ea, &fa.carol_r1, xml, &ca);
        CHECK(cap_equal(&cs, &ca));
        CHECK(cap_bytes_contains(&ca, 0, "service-unavailable"));
    }
    cap_reset(&cs);
    cap_reset(&ca);
    env_destroy(&ea);
    fixture_destroy(&fs);
    fixture_destroy(&fa);

    /* DB-only active and locked joins match sync. */
    memset(&fs, 0, sizeof fs);
    memset(&fa, 0, sizeof fa);
    memset(&ea, 0, sizeof ea);
    memset(&cs, 0, sizeof cs);
    memset(&ca, 0, sizeof ca);
    if (fixture_init(&fs) == 0 && fixture_init(&fa) == 0 &&
        env_init(&ea, &fa, &ca) == 0) {
        const char *actroom = "dbact@conference.example.test";
        const char *lockroom = "dblock@conference.example.test";

        CHECK(seed_room_raw(fs.store, actroom, "alice@example.test",
                            (int64_t)xp_wall_ms(),
                            MDG_MUC_LOCK_TIMEOUT_MS, persist, 1, 1) == 0);
        CHECK(seed_room_raw(fa.store, actroom, "alice@example.test",
                            (int64_t)xp_wall_ms(),
                            MDG_MUC_LOCK_TIMEOUT_MS, persist, 1, 1) == 0);
        snprintf(xml, sizeof xml,
                 "<presence id='dba' to='%s/n1'>"
                 "<x xmlns='http://jabber.org/protocol/muc'/></presence>",
                 actroom);
        run_sync_presence_capture(&fs, &fs.alice_r1, xml, &cs);
        run_async_presence_capture(&ea, &fa.alice_r1, xml, &ca);
        CHECK(cap_equal(&cs, &ca));
        CHECK(mdg_muc_room_exists(&fa.muc, actroom) == 1);
        CHECK(mdg_muc_occupant_count(&fa.muc, actroom) == 1);
        cap_reset(&cs);
        cap_reset(&ca);

        CHECK(seed_room_raw(fs.store, lockroom, "alice@example.test",
                            (int64_t)xp_wall_ms(),
                            MDG_MUC_LOCK_TIMEOUT_MS, NULL, 0, 0) == 0);
        CHECK(seed_room_raw(fa.store, lockroom, "alice@example.test",
                            (int64_t)xp_wall_ms(),
                            MDG_MUC_LOCK_TIMEOUT_MS, NULL, 0, 0) == 0);
        snprintf(xml, sizeof xml,
                 "<presence id='dbl' to='%s/n1'>"
                 "<x xmlns='http://jabber.org/protocol/muc'/></presence>",
                 lockroom);
        run_sync_presence_capture(&fs, &fs.alice_r1, xml, &cs);
        run_async_presence_capture(&ea, &fa.alice_r1, xml, &ca);
        CHECK(cap_equal(&cs, &ca));
        CHECK(cap_bytes_contains(&ca, 0, "item-not-found"));
    }
    cap_reset(&cs);
    cap_reset(&ca);
    env_destroy(&ea);
    fixture_destroy(&fs);
    fixture_destroy(&fa);
}


static void test_async_muc_m3_stale_generations(void)
{
    fixture f;
    muc_capture cap;
    muc_async_env e;
    char gate[1024];
    char xml[1024];
    mdg_out out;
    int submitted = 0;
    bool found = true;

    /* Stale active-room join emits initiator error only, no occupant/fanout. */
    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    gate[0] = '\0';
    if (fixture_init(&f) == 0 && env_init(&e, &f, &cap) == 0) {
        const char *room = "jstale@conference.example.test";

        m3_gate_init(&f, gate, sizeof gate, "muc_join");
        setup_active_persistent(&f, room, 0);
        cap_reset(&cap);
        snprintf(xml, sizeof xml,
                 "<presence id='sj' to='%s/n3'>"
                 "<x xmlns='http://jabber.org/protocol/muc'/></presence>",
                 room);
        e.cap = &cap;
        e.current = &f.carol_r1;
        CHECK(submit_async_presence_xml(&e, &f.carol_r1, xml, &out,
                                        &submitted) > 0);
        CHECK(submitted == 1);
        mdg_out_free(&out);
        CHECK(m3_wait_gate(&e, gate, "reached", 3000) == 1);
        CHECK(mdg_muc_test_bump_room_gen(&f.muc, room) == 0);
        CHECK(m3_gate_write(gate, "release") == 0);
        env_pump_done(&e, 5000);
        CHECK(cap.count == 1);
        if (cap.count == 1) {
            CHECK_STR(cap.items[0].label, "carol");
            CHECK(cap_bytes_contains(&cap, 0, "item-not-found"));
        }
        CHECK(mdg_muc_occupant_count(&f.muc, room) == 2);
        m3_gate_clear(gate);
    }
    cap_reset(&cap);
    env_destroy(&e);
    fixture_destroy(&f);

    /* Stale locked leave drops nothing in RAM and emits stale error only. */
    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    gate[0] = '\0';
    submitted = 0;
    found = true;
    if (fixture_init(&f) == 0 && env_init(&e, &f, &cap) == 0) {
        const char *room = "lstale@conference.example.test";

        m3_gate_init(&f, gate, sizeof gate, "muc_leave");
        join_ok(&f, &f.alice_r1, room, "n1", &out);
        drop_out(&out);
        cap_reset(&cap);
        snprintf(xml, sizeof xml,
                 "<presence id='sl' type='unavailable' to='%s/n1'/>",
                 room);
        e.cap = &cap;
        e.current = &f.alice_r1;
        CHECK(submit_async_presence_xml(&e, &f.alice_r1, xml, &out,
                                        &submitted) > 0);
        CHECK(submitted == 1);
        mdg_out_free(&out);
        CHECK(m3_wait_gate(&e, gate, "reached", 3000) == 1);
        CHECK(mdg_muc_test_bump_room_gen(&f.muc, room) == 0);
        CHECK(m3_gate_write(gate, "release") == 0);
        env_pump_done(&e, 5000);
        CHECK(cap.count == 1);
        if (cap.count == 1) {
            CHECK_STR(cap.items[0].label, "alice");
            CHECK(cap_bytes_contains(&cap, 0, "item-not-found"));
        }
        CHECK(mdg_muc_room_exists(&f.muc, room) == 1);
        CHECK(store_room_exists(f.store, room, &found) == 0 && !found);
        m3_gate_clear(gate);
    }
    cap_reset(&cap);
    env_destroy(&e);
    fixture_destroy(&f);

    /* Stale active-empty leave keeps RAM room, emits no output. */
    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    gate[0] = '\0';
    submitted = 0;
    found = true;
    if (fixture_init(&f) == 0 && env_init(&e, &f, &cap) == 0) {
        const char *room = "estale@conference.example.test";

        m3_gate_init(&f, gate, sizeof gate, "muc_leave_bg");
        join_ok(&f, &f.alice_r1, room, "n1", &out);
        drop_out(&out);
        snprintf(xml, sizeof xml,
                 "<iq type='set' id='eact' to='%s'>"
                 "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                 "<x xmlns='jabber:x:data' type='submit'/></query></iq>",
                 room);
        CHECK(handle_iq(&f, &f.alice_r1, xml, &out) == 0);
        drop_out(&out);
        cap_reset(&cap);
        snprintf(xml, sizeof xml,
                 "<presence id='se' type='unavailable' to='%s/n1'/>",
                 room);
        e.cap = &cap;
        e.current = &f.alice_r1;
        CHECK(submit_async_presence_xml(&e, &f.alice_r1, xml, &out,
                                        &submitted) > 0);
        CHECK(submitted == 1);
        mdg_out_free(&out);
        CHECK(m3_wait_gate(&e, gate, "reached", 3000) == 1);
        CHECK(mdg_muc_test_bump_room_gen(&f.muc, room) == 0);
        CHECK(m3_gate_write(gate, "release") == 0);
        env_pump_done(&e, 5000);
        CHECK(cap.count == 0);
        CHECK(mdg_muc_room_exists(&f.muc, room) == 1);
        CHECK(store_room_exists(f.store, room, &found) == 0 && !found);
        m3_gate_clear(gate);
    }
    cap_reset(&cap);
    env_destroy(&e);
    fixture_destroy(&f);
}


/* ---- M4 groupchat archive codec tests ----------------------------------- */

static char (*m4_make_bares(size_t n))[MDG_JID_MAX]
{
    char (*b)[MDG_JID_MAX];
    size_t i;

    if (n == 0)
        return NULL;
    b = (char (*)[MDG_JID_MAX])calloc(n, sizeof *b);
    CHECK(b != NULL);
    if (!b)
        return NULL;
    for (i = 0; i < n; i++)
        snprintf(b[i], sizeof b[i], "user%zu@example.test", i);
    return b;
}

static char (*m4_make_uids(size_t n))[XMP_UID_BUF]
{
    char (*u)[XMP_UID_BUF];
    size_t i;

    if (n == 0)
        return NULL;
    u = (char (*)[XMP_UID_BUF])calloc(n, sizeof *u);
    CHECK(u != NULL);
    if (!u)
        return NULL;
    for (i = 0; i < n; i++)
        snprintf(u[i], sizeof u[i], "00000000-0000-0000-0000-%012zu", i);
    return u;
}

static const char *m4_base_xml =
    "<message xmlns='jabber:client' type='groupchat'>"
    "<body>hello</body></message>";

static void m4_fill_groupchat_req(mdg_muc_archive_async_request *r,
                                  char (*bares)[MDG_JID_MAX], size_t count,
                                  char *body, size_t body_len,
                                  uint8_t *base, size_t base_len)
{
    memset(r, 0, sizeof *r);
    r->subop = MDG_MUC_SUB_GROUPCHAT;
    r->flags = body ? MDG_MUC_ARCHIVE_REQ_FLAG_HAS_BODY : 0;
    snprintf(r->room, sizeof r->room, "%s", "gcodec@conference.example.test");
    snprintf(r->archive, sizeof r->archive, "%s",
             "gcodec@conference.example.test#3");
    r->room_gen = 9;
    snprintf(r->sender_bare, sizeof r->sender_bare, "%s",
             "alice@example.test");
    r->whois_anyone = 1;
    r->ts = 123456789;
    r->base_blob = base;
    r->base_len = base_len;
    r->body = body;
    r->body_len = body_len;
    r->distinct_bares = bares;
    r->distinct_count = (uint32_t)count;
}

static void test_async_muc_groupchat_codec_roundtrip(void)
{
    unsigned char *buf;
    unsigned char *base;
    char (*bares)[MDG_JID_MAX];
    char (*uids)[XMP_UID_BUF];
    mdg_muc_archive_async_request r;
    mdg_muc_archive_async_request ur;
    mdg_muc_archive_async_response resp;
    mdg_muc_archive_async_response uresp;
    size_t base_len = strlen(m4_base_xml);
    size_t need;
    size_t packed = 0;
    size_t counts[3] = { 0, 1, MDG_MUC_MAX_OCCUPANTS };
    size_t ci;
    size_t i;

    buf = (unsigned char *)malloc(MDG_ASYNC_MUC_ARCHIVE_REQUEST_CAP);
    base = (unsigned char *)malloc(MDG_MUC_ASYNC_BLOB_MAX + 1u);
    CHECK(buf && base);
    if (!buf || !base) {
        free(buf);
        free(base);
        return;
    }
    memcpy(base, m4_base_xml, base_len);

    for (ci = 0; ci < 3; ci++) {
        size_t count = counts[ci];

        bares = m4_make_bares(count);
        CHECK(bares || count == 0);
        memset(&r, 0, sizeof r);
        m4_fill_groupchat_req(&r, bares, count, (char *)"hello", 5,
                              base, base_len);
        need = mdg_muc_archive_async_request_size(&r);
        CHECK(need > 0 && need <= MDG_ASYNC_MUC_ARCHIVE_REQUEST_CAP);
        CHECK(mdg_muc_archive_async_request_pack(buf, need, &r, &packed) ==
                  0 &&
              packed == need);
        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_archive_async_request_unpack(buf, need, &ur) == 0);
        CHECK(ur.subop == MDG_MUC_SUB_GROUPCHAT);
        CHECK(ur.flags == r.flags);
        CHECK(ur.room_gen == r.room_gen);
        CHECK(ur.whois_anyone == 1 && ur.ts == r.ts);
        CHECK_STR(ur.room, r.room);
        CHECK_STR(ur.archive, r.archive);
        CHECK_STR(ur.sender_bare, r.sender_bare);
        CHECK(ur.base_len == base_len &&
              memcmp(ur.base_blob, base, base_len) == 0);
        CHECK(ur.body != NULL && ur.body_len == 5 &&
              strcmp(ur.body, "hello") == 0);
        CHECK(ur.distinct_count == count);
        if (count == 0)
            CHECK(ur.distinct_bares == NULL);
        else {
            CHECK(ur.distinct_bares != NULL);
            if (ur.distinct_bares) {
                for (i = 0; i < count; i++)
                    CHECK_STR(ur.distinct_bares[i], bares[i]);
            }
        }
        mdg_muc_archive_async_request_free(&ur);
        free(bares);
    }

    /* Absent body vs empty body are distinct. */
    bares = m4_make_bares(1);
    m4_fill_groupchat_req(&r, bares, 1, NULL, 0, base, base_len);
    need = mdg_muc_archive_async_request_size(&r);
    CHECK(need > 0);
    CHECK(mdg_muc_archive_async_request_pack(buf, need, &r, &packed) == 0);
    memset(&ur, 0, sizeof ur);
    CHECK(mdg_muc_archive_async_request_unpack(buf, need, &ur) == 0);
    CHECK(ur.flags == 0 && ur.body == NULL && ur.body_len == 0);
    mdg_muc_archive_async_request_free(&ur);
    m4_fill_groupchat_req(&r, bares, 1, (char *)"", 0, base, base_len);
    need = mdg_muc_archive_async_request_size(&r);
    CHECK(need > 0);
    CHECK(mdg_muc_archive_async_request_pack(buf, need, &r, &packed) == 0);
    memset(&ur, 0, sizeof ur);
    CHECK(mdg_muc_archive_async_request_unpack(buf, need, &ur) == 0);
    CHECK(ur.flags == MDG_MUC_ARCHIVE_REQ_FLAG_HAS_BODY &&
          ur.body != NULL && ur.body_len == 0 && ur.body[0] == '\0');
    mdg_muc_archive_async_request_free(&ur);
    free(bares);

    /* Response map roundtrip. */
    for (ci = 0; ci < 3; ci++) {
        size_t count = counts[ci];

        bares = m4_make_bares(count);
        uids = m4_make_uids(count);
        memset(&resp, 0, sizeof resp);
        resp.outcome = MDG_MUC_OP_OK;
        snprintf(resp.room_uid, sizeof resp.room_uid, "%s",
                 "11111111-2222-3333-4444-555555555555");
        resp.subop = MDG_MUC_SUB_GROUPCHAT;
        resp.leaf_count = (uint32_t)count;
        resp.leaf_bares = bares;
        resp.leaf_uids = uids;
        need = mdg_muc_archive_async_response_size(&resp);
        CHECK(need > 0 && need <= MDG_ASYNC_MUC_ARCHIVE_RESPONSE_CAP);
        CHECK(mdg_muc_archive_async_response_pack(buf, need, &resp,
                                                  &packed) == 0 &&
              packed == need);
        memset(&uresp, 0, sizeof uresp);
        CHECK(mdg_muc_archive_async_response_unpack(buf, need, &uresp) == 0);
        CHECK(uresp.outcome == MDG_MUC_OP_OK);
        CHECK(uresp.subop == MDG_MUC_SUB_GROUPCHAT);
        CHECK_STR(uresp.room_uid, resp.room_uid);
        CHECK(uresp.leaf_count == count);
        if (count == 0)
            CHECK(uresp.leaf_bares == NULL && uresp.leaf_uids == NULL);
        else {
            CHECK(uresp.leaf_bares && uresp.leaf_uids);
            if (uresp.leaf_bares && uresp.leaf_uids) {
                for (i = 0; i < count; i++) {
                    CHECK_STR(uresp.leaf_bares[i], bares[i]);
                    CHECK_STR(uresp.leaf_uids[i], uids[i]);
                }
            }
        }
        mdg_muc_archive_async_response_free(&uresp);
        free(bares);
        free(uids);
    }

    /* Size/boundary validation. */
    bares = m4_make_bares(MDG_MUC_MAX_OCCUPANTS + 1);
    m4_fill_groupchat_req(&r, bares, MDG_MUC_MAX_OCCUPANTS + 1,
                          (char *)"hello", 5, base, base_len);
    CHECK(mdg_muc_archive_async_request_size(&r) == 0);

    m4_fill_groupchat_req(&r, bares, MDG_MUC_MAX_OCCUPANTS,
                          (char *)"hello", 5, base, base_len);
    CHECK(mdg_muc_archive_async_request_size(&r) > 0);
    snprintf(bares[MDG_MUC_MAX_OCCUPANTS - 1], sizeof bares[0], "%s",
             bares[0]);
    CHECK(mdg_muc_archive_async_request_size(&r) == 0);

    bares[1][0] = '\0';
    CHECK(mdg_muc_archive_async_request_size(&r) == 0);
    snprintf(bares[1], sizeof bares[0], "%s", "user1@example.test/r");
    CHECK(mdg_muc_archive_async_request_size(&r) == 0);
    snprintf(bares[1], sizeof bares[0], "%s", "user1@example.test");
    m4_fill_groupchat_req(&r, bares, 2, (char *)"hello", 5, base, base_len);
    CHECK(mdg_muc_archive_async_request_size(&r) > 0);
    r.body = NULL;
    CHECK(mdg_muc_archive_async_request_size(&r) == 0);
    r.body = (char *)"hello";
    r.flags = 0;
    CHECK(mdg_muc_archive_async_request_size(&r) == 0);
    r.flags = MDG_MUC_ARCHIVE_REQ_FLAG_HAS_BODY;
    r.body_len = MDG_MUC_ASYNC_BODY_MAX + 1;
    CHECK(mdg_muc_archive_async_request_size(&r) == 0);
    {
        char *bigbody = (char *)malloc(MDG_MUC_ASYNC_BODY_MAX + 1u);

        CHECK(bigbody != NULL);
        if (bigbody) {
            memset(bigbody, 'b', MDG_MUC_ASYNC_BODY_MAX);
            bigbody[MDG_MUC_ASYNC_BODY_MAX] = '\0';
            r.body = bigbody;
            r.body_len = MDG_MUC_ASYNC_BODY_MAX;
            CHECK(mdg_muc_archive_async_request_size(&r) > 0);
            r.body_len = MDG_MUC_ASYNC_BODY_MAX + 1u;
            CHECK(mdg_muc_archive_async_request_size(&r) == 0);
            free(bigbody);
        }
    }
    m4_fill_groupchat_req(&r, bares, 2, (char *)"hello", 5, base, base_len);
    r.base_len = MDG_MUC_ASYNC_BLOB_MAX;
    CHECK(mdg_muc_archive_async_request_size(&r) > 0);
    r.base_len = MDG_MUC_ASYNC_BLOB_MAX + 1u;
    CHECK(mdg_muc_archive_async_request_size(&r) == 0);
    m4_fill_groupchat_req(&r, bares, 2, (char *)"hello", 5, base, base_len);
    r.distinct_bares = NULL;
    CHECK(mdg_muc_archive_async_request_size(&r) == 0);
    m4_fill_groupchat_req(&r, bares, 2, (char *)"hello", 5, base, base_len);
    r.reserved = 1;
    CHECK(mdg_muc_archive_async_request_size(&r) == 0);
    m4_fill_groupchat_req(&r, NULL, 0, (char *)"hello", 5, base, base_len);
    r.subop = MDG_MUC_SUB_SUBJECT;
    CHECK(mdg_muc_archive_async_request_size(&r) == 0);
    free(bares);

    memset(&resp, 0, sizeof resp);
    resp.outcome = MDG_MUC_OP_OK;
    resp.subop = MDG_MUC_SUB_GROUPCHAT;
    snprintf(resp.room_uid, sizeof resp.room_uid, "%s",
             "11111111-2222-3333-4444-555555555555");
    resp.leaf_count = 1;
    CHECK(mdg_muc_archive_async_response_size(&resp) == 0);
    uids = m4_make_uids(1);
    bares = m4_make_bares(1);
    resp.leaf_bares = bares;
    resp.leaf_uids = uids;
    CHECK(mdg_muc_archive_async_response_size(&resp) > 0);
    resp.changed = 1;
    CHECK(mdg_muc_archive_async_response_size(&resp) == 0);
    resp.changed = 0;
    bares[0][0] = '\0';
    CHECK(mdg_muc_archive_async_response_size(&resp) == 0);
    snprintf(bares[0], sizeof bares[0], "%s", "user1@example.test/x");
    CHECK(mdg_muc_archive_async_response_size(&resp) == 0);
    snprintf(bares[0], sizeof bares[0], "%s", "user0@example.test");
    uids[0][0] = '\0';
    CHECK(mdg_muc_archive_async_response_size(&resp) == 0);
    snprintf(uids[0], sizeof uids[0], "%s",
             "00000000-0000-0000-0000-000000000000");
    resp.leaf_count = MDG_MUC_MAX_OCCUPANTS + 1;
    CHECK(mdg_muc_archive_async_response_size(&resp) == 0);
    resp.leaf_count = 1;
    resp.outcome = MDG_MUC_OP_STORE_FAILURE;
    CHECK(mdg_muc_archive_async_response_size(&resp) == 0);
    resp.leaf_count = 0;
    resp.leaf_bares = NULL;
    resp.leaf_uids = NULL;
    resp.outcome = MDG_MUC_OP_OK;
    resp.room_uid[0] = '\0';
    CHECK(mdg_muc_archive_async_response_size(&resp) == 0);
    snprintf(resp.room_uid, sizeof resp.room_uid, "%s",
             "11111111-2222-3333-4444-555555555555");
    resp.subop = MDG_MUC_SUB_SUBJECT;
    resp.leaf_count = 1;
    resp.leaf_bares = bares;
    resp.leaf_uids = uids;
    CHECK(mdg_muc_archive_async_response_size(&resp) == 0);
    free(bares);
    free(uids);
    free(buf);
    free(base);
}

static void test_async_muc_groupchat_codec_corrupt(void)
{
    unsigned char *buf;
    unsigned char *tmp;
    unsigned char *base;
    char (*bares)[MDG_JID_MAX];
    char (*uids)[XMP_UID_BUF];
    mdg_muc_archive_async_request r;
    mdg_muc_archive_async_request ur;
    mdg_muc_archive_async_response resp;
    mdg_muc_archive_async_response uresp;
    size_t base_len = strlen(m4_base_xml);
    size_t need;
    size_t packed = 0;
    size_t i;
    size_t off;
    uint32_t v;

    buf = (unsigned char *)malloc(MDG_ASYNC_MUC_ARCHIVE_REQUEST_CAP + 1u);
    tmp = (unsigned char *)malloc(MDG_ASYNC_MUC_ARCHIVE_REQUEST_CAP + 2u);
    base = (unsigned char *)malloc(base_len);
    CHECK(buf && tmp && base);
    if (!buf || !tmp || !base) {
        free(buf);
        free(tmp);
        free(base);
        return;
    }
    memcpy(base, m4_base_xml, base_len);
    bares = m4_make_bares(2);
    m4_fill_groupchat_req(&r, bares, 2, (char *)"hello", 5, base, base_len);
    need = mdg_muc_archive_async_request_size(&r);
    CHECK(need > 0);
    CHECK(mdg_muc_archive_async_request_pack(buf, need, &r, &packed) == 0 &&
          packed == need);
    for (i = 0; i < need; i++) {
        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_archive_async_request_unpack(buf, i, &ur) != 0);
        mdg_muc_archive_async_request_free(&ur);
    }
    memcpy(tmp, buf, need);
    tmp[need] = 0;
    memset(&ur, 0, sizeof ur);
    CHECK(mdg_muc_archive_async_request_unpack(tmp, need + 1, &ur) != 0);
    mdg_muc_archive_async_request_free(&ur);
    memcpy(tmp, buf, need);
    v = 2;
    memcpy(tmp, &v, sizeof v);
    memset(&ur, 0, sizeof ur);
    CHECK(mdg_muc_archive_async_request_unpack(tmp, need, &ur) != 0);
    mdg_muc_archive_async_request_free(&ur);
    memcpy(tmp, buf, need);
    v = 99;
    memcpy(tmp + 4, &v, sizeof v);
    memset(&ur, 0, sizeof ur);
    CHECK(mdg_muc_archive_async_request_unpack(tmp, need, &ur) != 0);
    mdg_muc_archive_async_request_free(&ur);
    memcpy(tmp, buf, need);
    v = 2;
    memcpy(tmp + 8, &v, sizeof v);
    memset(&ur, 0, sizeof ur);
    CHECK(mdg_muc_archive_async_request_unpack(tmp, need, &ur) != 0);
    mdg_muc_archive_async_request_free(&ur);
    memcpy(tmp, buf, need);
    v = 0x80;
    memcpy(tmp + 12, &v, sizeof v);
    memset(&ur, 0, sizeof ur);
    CHECK(mdg_muc_archive_async_request_unpack(tmp, need, &ur) != 0);
    mdg_muc_archive_async_request_free(&ur);
    memcpy(tmp, buf, need);
    v = 0;
    memcpy(tmp + 12, &v, sizeof v);
    memset(&ur, 0, sizeof ur);
    CHECK(mdg_muc_archive_async_request_unpack(tmp, need, &ur) != 0);
    mdg_muc_archive_async_request_free(&ur);
    off = 16u;
    off += 4u + strlen(r.room);
    off += 4u + strlen(r.archive);
    off += 8u;
    off += 4u + strlen(r.sender_bare);
    off += 8u;
    off += 4u + r.body_len;
    off += 4u + r.base_len;
    memcpy(tmp, buf, need);
    v = MDG_MUC_MAX_OCCUPANTS + 1u;
    memcpy(tmp + off, &v, sizeof v);
    memset(&ur, 0, sizeof ur);
    CHECK(mdg_muc_archive_async_request_unpack(tmp, need, &ur) != 0);
    mdg_muc_archive_async_request_free(&ur);
    memset(buf, 0, 16);
    memset(&ur, 0, sizeof ur);
    CHECK(mdg_muc_archive_async_request_unpack(
              buf, MDG_ASYNC_MUC_ARCHIVE_REQUEST_CAP + 1u, &ur) != 0);
    mdg_muc_archive_async_request_free(&ur);

    uids = m4_make_uids(2);
    memset(&resp, 0, sizeof resp);
    resp.outcome = MDG_MUC_OP_OK;
    resp.subop = MDG_MUC_SUB_GROUPCHAT;
    snprintf(resp.room_uid, sizeof resp.room_uid, "%s",
             "11111111-2222-3333-4444-555555555555");
    resp.leaf_count = 2;
    resp.leaf_bares = bares;
    resp.leaf_uids = uids;
    need = mdg_muc_archive_async_response_size(&resp);
    CHECK(need > 0);
    CHECK(mdg_muc_archive_async_response_pack(buf, need, &resp, &packed) ==
              0 &&
          packed == need);
    for (i = 0; i < need; i++) {
        memset(&uresp, 0, sizeof uresp);
        CHECK(mdg_muc_archive_async_response_unpack(buf, i, &uresp) != 0);
        mdg_muc_archive_async_response_free(&uresp);
    }
    memcpy(tmp, buf, need);
    tmp[need] = 0;
    memset(&uresp, 0, sizeof uresp);
    CHECK(mdg_muc_archive_async_response_unpack(tmp, need + 1, &uresp) !=
          0);
    mdg_muc_archive_async_response_free(&uresp);
    memcpy(tmp, buf, need);
    v = 2;
    memcpy(tmp, &v, sizeof v);
    memset(&uresp, 0, sizeof uresp);
    CHECK(mdg_muc_archive_async_response_unpack(tmp, need, &uresp) != 0);
    mdg_muc_archive_async_response_free(&uresp);
    memcpy(tmp, buf, need);
    v = 99;
    memcpy(tmp + 4, &v, sizeof v);
    memset(&uresp, 0, sizeof uresp);
    CHECK(mdg_muc_archive_async_response_unpack(tmp, need, &uresp) != 0);
    mdg_muc_archive_async_response_free(&uresp);
    memcpy(tmp, buf, need);
    v = 1;
    memcpy(tmp + 8, &v, sizeof v);
    memset(&uresp, 0, sizeof uresp);
    CHECK(mdg_muc_archive_async_response_unpack(tmp, need, &uresp) != 0);
    mdg_muc_archive_async_response_free(&uresp);
    memcpy(tmp, buf, need);
    v = 0x80;
    memcpy(tmp + 12, &v, sizeof v);
    memset(&uresp, 0, sizeof uresp);
    CHECK(mdg_muc_archive_async_response_unpack(tmp, need, &uresp) != 0);
    mdg_muc_archive_async_response_free(&uresp);
    memcpy(tmp, buf, need);
    v = 0;
    memcpy(tmp + 12, &v, sizeof v);
    memset(&uresp, 0, sizeof uresp);
    CHECK(mdg_muc_archive_async_response_unpack(tmp, need, &uresp) != 0);
    mdg_muc_archive_async_response_free(&uresp);
    off = 16u + 4u + strlen(resp.room_uid);
    memcpy(tmp, buf, need);
    v = MDG_MUC_MAX_OCCUPANTS + 1u;
    memcpy(tmp + off, &v, sizeof v);
    memset(&uresp, 0, sizeof uresp);
    CHECK(mdg_muc_archive_async_response_unpack(tmp, need, &uresp) != 0);
    mdg_muc_archive_async_response_free(&uresp);
    {
        unsigned char *big =
            (unsigned char *)malloc(MDG_ASYNC_MUC_ARCHIVE_RESPONSE_CAP + 1u);

        CHECK(big != NULL);
        if (big) {
            memset(big, 0, 16);
            memset(&uresp, 0, sizeof uresp);
            CHECK(mdg_muc_archive_async_response_unpack(
                      big, MDG_ASYNC_MUC_ARCHIVE_RESPONSE_CAP + 1u,
                      &uresp) != 0);
            mdg_muc_archive_async_response_free(&uresp);
            free(big);
        }
    }
    free(bares);
    free(uids);
    free(buf);
    free(tmp);
    free(base);
}


/* ---- M4 groupchat archive txn/continuation tests ------------------------ */

typedef struct {
    char archive[MDG_JID_MAX + 24];
    char room_uid[XMP_UID_BUF];
    unsigned char *room_blob;
    size_t room_blob_len;
    char leaf_uid[3][XMP_UID_BUF];
    unsigned char *leaf_blob[3];
    size_t leaf_blob_len[3];
} m4_db_snapshot;

static int m4_sql_count(const char *db_path, const char *sql)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    int count = -1;

    if (sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READONLY, NULL) !=
        SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        return -1;
    }
    sqlite3_busy_timeout(db, 2000);
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_ROW)
        count = sqlite3_column_int(st, 0);
    sqlite3_finalize(st);
    sqlite3_close(db);
    return count;
}

static int m4_mirror_origin(const char *db_path, const char *user,
                            char *archive, size_t archive_cap, char *uid,
                            size_t uid_cap)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    int found = 0;

    if (archive && archive_cap)
        archive[0] = '\0';
    if (uid && uid_cap)
        uid[0] = '\0';
    if (sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READONLY, NULL) !=
        SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        return -1;
    }
    sqlite3_busy_timeout(db, 2000);
    if (sqlite3_prepare_v2(
            db,
            "SELECT origin_archive, origin_uid FROM messages "
            "WHERE archive=?1 AND origin_uid IS NOT NULL "
            "ORDER BY rowid DESC LIMIT 1",
            -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, user, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW) {
            const unsigned char *a = sqlite3_column_text(st, 0);
            const unsigned char *u = sqlite3_column_text(st, 1);

            if (a && archive && archive_cap)
                snprintf(archive, archive_cap, "%s", (const char *)a);
            if (u && uid && uid_cap)
                snprintf(uid, uid_cap, "%s", (const char *)u);
            found = 1;
        }
    }
    sqlite3_finalize(st);
    sqlite3_close(db);
    return found;
}

static void m4_mask_uid(unsigned char *bytes, size_t len, const char *uid,
                        char fill)
{
    size_t ul;
    size_t i;

    if (!bytes || !uid)
        return;
    ul = strlen(uid);
    if (ul == 0 || ul > len)
        return;
    for (i = 0; i + ul <= len; i++) {
        if (memcmp(bytes + i, uid, ul) == 0) {
            memset(bytes + i, fill, ul);
            i += ul - 1u;
        }
    }
}

static int m4_blob_equal_masked(const unsigned char *a, size_t alen,
                                const char *aroom, const char *aleaf,
                                const unsigned char *b, size_t blen,
                                const char *broom, const char *bleaf)
{
    unsigned char *ac;
    unsigned char *bc;
    int same;

    if (alen != blen || !a || !b)
        return 0;
    ac = (unsigned char *)malloc(alen ? alen : 1u);
    bc = (unsigned char *)malloc(blen ? blen : 1u);
    if (!ac || !bc) {
        free(ac);
        free(bc);
        return 0;
    }
    memcpy(ac, a, alen);
    memcpy(bc, b, blen);
    m4_mask_uid(ac, alen, aroom, 'R');
    m4_mask_uid(bc, blen, broom, 'R');
    if (aleaf) {
        m4_mask_uid(ac, alen, aleaf, 'L');
        m4_mask_uid(bc, blen, bleaf, 'L');
    }
    same = memcmp(ac, bc, alen) == 0;
    free(ac);
    free(bc);
    return same;
}

static int m4_cap_leaf_uid(const muc_capture *cap, size_t idx, char *out,
                           size_t cap_out)
{
    sp_node *sp = NULL;
    const sp_node *sid;
    const char *id;
    int found = 0;

    if (out && cap_out)
        out[0] = '\0';
    if (!cap || idx >= cap->count || !out || cap_out == 0)
        return -1;
    if (mdg_sp_parse_stanza(cap->items[idx].bytes, cap->items[idx].len,
                            &sp) != MDG_SG_OK ||
        !sp)
        return -1;
    sid = sp_child_ns(sp, "urn:xmpp:sid:0", "stanza-id", 1);
    id = sid ? mdg_sp_attr(sid, "id") : NULL;
    if (id && id[0]) {
        snprintf(out, cap_out, "%s", id);
        found = 1;
    }
    mdg_sp_free(sp);
    return found ? 0 : -1;
}

static void m4_db_snapshot_free(m4_db_snapshot *s)
{
    size_t i;

    if (!s)
        return;
    free(s->room_blob);
    for (i = 0; i < 3; i++)
        free(s->leaf_blob[i]);
    memset(s, 0, sizeof *s);
}

static void m4_capture_db(fixture *f, const char *room,
                          const char *const *users, size_t nusers,
                          m4_db_snapshot *out)
{
    xmp_archive_page page;
    size_t i;

    memset(out, 0, sizeof *out);
    get_room_archive(f, room, out->archive, sizeof out->archive);
    CHECK(out->archive[0] != '\0');
    fetch_archive(f, out->archive, &page);
    CHECK(page.count == 1);
    if (page.count == 1) {
        snprintf(out->room_uid, sizeof out->room_uid, "%s",
                 page.items[0].uid);
        CHECK(strlen(out->room_uid) == 36);
        CHECK_STR(page.items[0].with_jid, "alice@example.test");
        CHECK_STR(page.items[0].body, "hello");
        out->room_blob_len = page.items[0].stanza.len;
        out->room_blob = (unsigned char *)malloc(out->room_blob_len);
        CHECK(out->room_blob != NULL);
        if (out->room_blob)
            memcpy(out->room_blob, page.items[0].stanza.data,
                   out->room_blob_len);
    }
    xmp_archive_page_free(&page);
    for (i = 0; i < nusers && i < 3; i++) {
        char origin_archive[MDG_JID_MAX + 24];
        char origin_uid[XMP_UID_BUF];

        fetch_archive(f, users[i], &page);
        CHECK(page.count == 1);
        if (page.count == 1) {
            snprintf(out->leaf_uid[i], sizeof out->leaf_uid[i], "%s",
                     page.items[0].uid);
            CHECK(strlen(out->leaf_uid[i]) == 36);
            CHECK(strcmp(out->leaf_uid[i], out->room_uid) != 0);
            CHECK_STR(page.items[0].with_jid, room);
            CHECK_STR(page.items[0].body, "hello");
            out->leaf_blob_len[i] = page.items[0].stanza.len;
            out->leaf_blob[i] =
                (unsigned char *)malloc(out->leaf_blob_len[i]);
            CHECK(out->leaf_blob[i] != NULL);
            if (out->leaf_blob[i])
                memcpy(out->leaf_blob[i], page.items[0].stanza.data,
                       out->leaf_blob_len[i]);
            CHECK(m4_mirror_origin(f->db_path, users[i], origin_archive,
                                   sizeof origin_archive, origin_uid,
                                   sizeof origin_uid) == 1);
            CHECK_STR(origin_archive, out->archive);
            CHECK_STR(origin_uid, out->room_uid);
        }
        xmp_archive_page_free(&page);
    }
}

static void m4_parse_and_check_blob(const unsigned char *bytes, size_t len,
                                    const char *what, int anon,
                                    const char *room, const char *sender)
{
    sp_node *sp = NULL;
    const sp_node *sid0;
    const sp_node *sid1;
    const sp_node *x;
    const sp_node *item;

    CHECK(bytes && len > 0);
    if (!bytes || len == 0)
        return;
    CHECK(mdg_sp_parse_stanza(bytes, len, &sp) == MDG_SG_OK && sp);
    if (!sp)
        return;
    CHECK_STR(mdg_sp_attr(sp, "type"), "groupchat");
    CHECK_STR(mdg_sp_attr(sp, "from"), sender);
    CHECK(mdg_sp_attr(sp, "to") == NULL);
    sid0 = sp_child_ns(sp, "urn:xmpp:sid:0", "stanza-id", 0);
    sid1 = sp_child_ns(sp, "urn:xmpp:sid:0", "stanza-id", 1);
    CHECK(sid0 != NULL);
    if (strcmp(what, "room") == 0) {
        CHECK(sid1 == NULL);
        CHECK_STR(sid0 ? mdg_sp_attr(sid0, "by") : NULL, room);
        CHECK(sid0 && mdg_sp_attr(sid0, "id"));
    } else {
        CHECK(sid1 != NULL);
        CHECK_STR(sid0 ? mdg_sp_attr(sid0, "by") : NULL, room);
        CHECK(sid1 && mdg_sp_attr(sid1, "by") &&
              strcmp(mdg_sp_attr(sid1, "by"), room) != 0);
        CHECK(sid1 && mdg_sp_attr(sid1, "id") && sid0 &&
              mdg_sp_attr(sid0, "id") &&
              strcmp(mdg_sp_attr(sid1, "id"),
                     mdg_sp_attr(sid0, "id")) != 0);
    }
    x = sp_child_ns(sp, MDG_MUC_USER_NS, "x", 0);
    if (anon) {
        CHECK(x != NULL);
        item = x ? sp_child_ns(x, MDG_MUC_USER_NS, "item", 0) : NULL;
        CHECK(item != NULL);
        CHECK_STR(item ? mdg_sp_attr(item, "jid") : NULL,
                  "alice@example.test/r1");
        CHECK_STR(item ? mdg_sp_attr(item, "affiliation") : NULL, "none");
        CHECK_STR(item ? mdg_sp_attr(item, "role") : NULL, "participant");
    } else {
        CHECK(x == NULL);
    }
    mdg_sp_free(sp);
}

static void test_async_muc_groupchat_txn_and_fanout_parity(void)
{
    fixture fs;
    fixture fa;
    muc_capture cs;
    muc_capture ca;
    muc_async_env ea;
    mdg_out out;
    char xml[2048];
    char luid[3][XMP_UID_BUF];
    const char *users[3] = { "alice@example.test", "bob@example.test",
                             "carol@example.test" };
    const char *room = "gpar@conference.example.test";
    static const field_pair anon_fields[] = {
        { "muc#roomconfig_persistentroom", "1" },
        { "muc#roomconfig_whois", "anyone" }
    };

    memset(&fs, 0, sizeof fs);
    memset(&fa, 0, sizeof fa);
    memset(&cs, 0, sizeof cs);
    memset(&ca, 0, sizeof ca);
    memset(&ea, 0, sizeof ea);
    if (fixture_init(&fs) == 0 && fixture_init(&fa) == 0) {
        mdg_session bob2s;
        mdg_session bob2a;
        int conn2s = 0;
        int conn2a = 0;
        m4_db_snapshot ss;
        m4_db_snapshot sa;
        size_t i;

        setup_active_persistent(&fs, room, 1);
        setup_active_persistent(&fa, room, 1);
        make_session(&bob2s, "bob", "example.test", "r2", &conn2s);
        make_session(&bob2a, "bob", "example.test", "r2", &conn2a);
        join_ok(&fs, &bob2s, room, "n4", &out);
        drop_out(&out);
        join_ok(&fa, &bob2a, room, "n4", &out);
        drop_out(&out);
        if (env_init(&ea, &fa, &ca) == 0) {
            snprintf(xml, sizeof xml,
                     "<message to='%s' type='groupchat' id='m4par'>"
                     "<body>hello</body>"
                     "<stanza-id xmlns='urn:xmpp:sid:0' id='client' "
                     "by='%s'/>"
                     "<x xmlns='http://jabber.org/protocol/muc#user'>"
                     "<item/></x></message>",
                     room, room);
            run_sync_message_capture(&fs, &fs.alice_r1, xml, &cs);
            run_async_message_capture(&ea, &fa.alice_r1, xml, &ca);
            CHECK(cs.count == 4);
            CHECK(ca.count == 4);
            CHECK(cap_equal_mask_id(&cs, &ca));
            if (ca.count == 4) {
                CHECK_STR(ca.items[0].label, "alice");
                CHECK_STR(ca.items[1].label, "bob");
                CHECK_STR(ca.items[2].label, "carol");
                CHECK_STR(ca.items[3].label, "other");
                for (i = 0; i < 4; i++)
                    CHECK(cap_bytes_contains(
                        &ca, i, "urn:xmpp:sid:0"));
                CHECK(m4_cap_leaf_uid(&ca, 0, luid[0],
                                      sizeof luid[0]) == 0);
                CHECK(m4_cap_leaf_uid(&ca, 1, luid[1],
                                      sizeof luid[1]) == 0);
                CHECK(m4_cap_leaf_uid(&ca, 2, luid[2],
                                      sizeof luid[2]) == 0);
                {
                    char lu4[XMP_UID_BUF];

                    CHECK(m4_cap_leaf_uid(&ca, 3, lu4, sizeof lu4) == 0);
                    CHECK_STR(lu4, luid[1]);
                }
            }
            memset(&ss, 0, sizeof ss);
            memset(&sa, 0, sizeof sa);
            m4_capture_db(&fs, room, users, 3, &ss);
            m4_capture_db(&fa, room, users, 3, &sa);
            CHECK(m4_blob_equal_masked(
                ss.room_blob, ss.room_blob_len, ss.room_uid, NULL,
                sa.room_blob, sa.room_blob_len, sa.room_uid, NULL));
            m4_parse_and_check_blob(ss.room_blob, ss.room_blob_len, "room",
                                    0, room, "gpar@conference.example.test/n1");
            m4_parse_and_check_blob(sa.room_blob, sa.room_blob_len, "room",
                                    0, room, "gpar@conference.example.test/n1");
            CHECK(strcmp(ss.leaf_uid[0], ss.leaf_uid[1]) != 0);
            CHECK(strcmp(ss.leaf_uid[1], ss.leaf_uid[2]) != 0);
            CHECK(strcmp(ss.leaf_uid[0], ss.leaf_uid[2]) != 0);
            CHECK(strcmp(sa.leaf_uid[0], sa.leaf_uid[1]) != 0);
            CHECK(strcmp(sa.leaf_uid[1], sa.leaf_uid[2]) != 0);
            CHECK(strcmp(sa.leaf_uid[0], sa.leaf_uid[2]) != 0);
            for (i = 0; i < 3; i++) {
                CHECK(m4_blob_equal_masked(
                    ss.leaf_blob[i], ss.leaf_blob_len[i], ss.room_uid,
                    ss.leaf_uid[i], sa.leaf_blob[i], sa.leaf_blob_len[i],
                    sa.room_uid, sa.leaf_uid[i]));
                m4_parse_and_check_blob(
                    ss.leaf_blob[i], ss.leaf_blob_len[i], "leaf", 0, room,
                    "gpar@conference.example.test/n1");
                m4_parse_and_check_blob(
                    sa.leaf_blob[i], sa.leaf_blob_len[i], "leaf", 0, room,
                    "gpar@conference.example.test/n1");
                CHECK_STR(luid[i], sa.leaf_uid[i]);
            }
            m4_db_snapshot_free(&ss);
            m4_db_snapshot_free(&sa);
            cap_reset(&cs);
            cap_reset(&ca);
        }
        env_destroy(&ea);
        cap_reset(&cs);
        cap_reset(&ca);
    }
    fixture_destroy(&fs);
    fixture_destroy(&fa);

    /* Anonymized (whois=anyone) room parity. */
    memset(&fs, 0, sizeof fs);
    memset(&fa, 0, sizeof fa);
    memset(&cs, 0, sizeof cs);
    memset(&ca, 0, sizeof ca);
    memset(&ea, 0, sizeof ea);
    if (fixture_init(&fs) == 0 && fixture_init(&fa) == 0 &&
        env_init(&ea, &fa, &ca) == 0) {
        const char *aroom = "ganon@conference.example.test";
        const char *ausers[2] = { "alice@example.test",
                                  "bob@example.test" };
        m4_db_snapshot ss;
        m4_db_snapshot sa;

        drop_room_setup(&fs, &out, aroom, "owner@example.test",
                        anon_fields, 2);
        drop_room_setup(&fa, &out, aroom, "owner@example.test",
                        anon_fields, 2);
        snprintf(xml, sizeof xml,
                 "<message to='%s' type='groupchat' id='m4anon'>"
                 "<body>hello</body>"
                 "<x xmlns='http://jabber.org/protocol/muc#user'>"
                 "<item/></x></message>",
                 aroom);
        run_sync_message_capture(&fs, &fs.alice_r1, xml, &cs);
        run_async_message_capture(&ea, &fa.alice_r1, xml, &ca);
        CHECK(cs.count == 2 && ca.count == 2);
        CHECK(cap_equal_mask_id(&cs, &ca));
        memset(&ss, 0, sizeof ss);
        memset(&sa, 0, sizeof sa);
        m4_capture_db(&fs, aroom, ausers, 2, &ss);
        m4_capture_db(&fa, aroom, ausers, 2, &sa);
        m4_parse_and_check_blob(ss.room_blob, ss.room_blob_len, "room", 1,
                                aroom, "ganon@conference.example.test/n1");
        m4_parse_and_check_blob(sa.room_blob, sa.room_blob_len, "room", 1,
                                aroom, "ganon@conference.example.test/n1");
        m4_parse_and_check_blob(ss.leaf_blob[0], ss.leaf_blob_len[0],
                                "leaf", 1, aroom,
                                "ganon@conference.example.test/n1");
        m4_parse_and_check_blob(sa.leaf_blob[0], sa.leaf_blob_len[0],
                                "leaf", 1, aroom,
                                "ganon@conference.example.test/n1");
        CHECK(m4_blob_equal_masked(
            ss.leaf_blob[0], ss.leaf_blob_len[0], ss.room_uid,
            ss.leaf_uid[0], sa.leaf_blob[0], sa.leaf_blob_len[0],
            sa.room_uid, sa.leaf_uid[0]));
        m4_db_snapshot_free(&ss);
        m4_db_snapshot_free(&sa);
        cap_reset(&cs);
        cap_reset(&ca);
    }
    env_destroy(&ea);
    cap_reset(&cs);
    cap_reset(&ca);
    fixture_destroy(&fs);
    fixture_destroy(&fa);
}

static void test_async_muc_groupchat_rollback_hook(void)
{
    fixture f;
    muc_capture cap;
    muc_async_env e;
    char xml[1024];
    char archive[MDG_JID_MAX + 24];
    char uid1[XMP_UID_BUF];
    char uid2[XMP_UID_BUF];
    const char *room = "groll@conference.example.test";
    int phase;

    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    if (fixture_init(&f) != 0)
        return;
    setup_active_persistent(&f, room, 0);
    if (env_init(&e, &f, &cap) != 0) {
        fixture_destroy(&f);
        return;
    }
    get_room_archive(&f, room, archive, sizeof archive);
    CHECK(archive[0] != '\0');
    snprintf(xml, sizeof xml,
             "<message to='%s' type='groupchat' id='gok1'>"
             "<body>hello</body></message>",
             room);
    run_async_message_capture(&e, &f.alice_r1, xml, &cap);
    CHECK(cap.count == 2);
    cap_reset(&cap);
    {
        xmp_archive_page page;

        fetch_archive(&f, archive, &page);
        CHECK(page.count == 1);
        if (page.count == 1)
            snprintf(uid1, sizeof uid1, "%s", page.items[0].uid);
        else
            uid1[0] = '\0';
        xmp_archive_page_free(&page);
        CHECK(m4_sql_count(f.db_path,
                           "SELECT COUNT(*) FROM messages") == 3);
    }
    CHECK(mdg_muc_test_fail_archive_phase(4) != 0);
    for (phase = 1; phase <= 3; phase++) {
        CHECK(mdg_muc_test_fail_archive_phase(phase) == 0);
        cap_reset(&cap);
        snprintf(xml, sizeof xml,
                 "<message to='%s' type='groupchat' id='gok2'>"
                 "<body>hello</body></message>",
                 room);
        run_async_message_capture(&e, &f.alice_r1, xml, &cap);
        CHECK(cap.count == 1);
        if (cap.count == 1) {
            CHECK_STR(cap.items[0].label, "alice");
            CHECK(cap_bytes_contains(&cap, 0, "internal-server-error"));
            CHECK(cap_bytes_contains(&cap, 0, "gok2"));
        }
        CHECK(m4_sql_count(f.db_path,
                           "SELECT COUNT(*) FROM messages") == 3);
    }
    CHECK(mdg_muc_test_fail_archive_phase(0) == 0);
    cap_reset(&cap);
    snprintf(xml, sizeof xml,
             "<message to='%s' type='groupchat' id='gok2'>"
             "<body>hello</body></message>",
             room);
    run_async_message_capture(&e, &f.alice_r1, xml, &cap);
    CHECK(cap.count == 2);
    {
        xmp_archive_page page;

        fetch_archive(&f, archive, &page);
        CHECK(page.count == 2);
        if (page.count == 2) {
            snprintf(uid2, sizeof uid2, "%s", page.items[1].uid);
            CHECK(strcmp(uid1, uid2) != 0);
        }
        xmp_archive_page_free(&page);
        CHECK(m4_sql_count(f.db_path,
                           "SELECT COUNT(*) FROM messages") == 6);
    }
    cap_reset(&cap);
    env_destroy(&e);
    fixture_destroy(&f);
}

static int g_m4_ctx_free_count;

static void m4_free_archive_ctx(void *vp)
{
    mdg_muc_archive_async_request *r =
        (mdg_muc_archive_async_request *)vp;

    if (!r)
        return;
    g_m4_ctx_free_count++;
    mdg_muc_archive_async_request_free(r);
    free(r);
}

static mdg_muc_archive_async_request *m4_clone_archive_req(
    const mdg_muc_archive_async_request *src)
{
    mdg_muc_archive_async_request *r;
    size_t i;

    r = (mdg_muc_archive_async_request *)calloc(1, sizeof *r);
    CHECK(r != NULL);
    if (!r)
        return NULL;
    *r = *src;
    r->base_blob = NULL;
    r->body = NULL;
    r->distinct_bares = NULL;
    r->base_blob = (uint8_t *)malloc(src->base_len);
    if (!r->base_blob) {
        free(r);
        return NULL;
    }
    memcpy(r->base_blob, src->base_blob, src->base_len);
    if (src->body) {
        r->body = (char *)malloc(src->body_len + 1u);
        if (!r->body) {
            m4_free_archive_ctx(r);
            return NULL;
        }
        memcpy(r->body, src->body, src->body_len + 1u);
    }
    if (src->distinct_count > 0) {
        r->distinct_bares = (char (*)[MDG_JID_MAX])calloc(
            src->distinct_count, sizeof *r->distinct_bares);
        if (!r->distinct_bares) {
            m4_free_archive_ctx(r);
            return NULL;
        }
        for (i = 0; i < src->distinct_count; i++) {
            snprintf(r->distinct_bares[i], sizeof r->distinct_bares[i],
                     "%s", src->distinct_bares[i]);
        }
    }
    return r;
}

static void m4_build_groupchat_req(fixture *f, const char *room,
                                   const char **users, size_t nusers,
                                   const char *msg_id,
                                   mdg_muc_archive_async_request *req)
{
    char xml[1024];
    char archive[MDG_JID_MAX + 24];
    char from[MDG_JID_MAX + 4];
    char (*bares)[MDG_JID_MAX] = NULL;
    uint8_t *base = NULL;
    size_t base_len = 0;
    sp_node *root = NULL;
    size_t i;

    memset(req, 0, sizeof *req);
    get_room_archive(f, room, archive, sizeof archive);
    CHECK(archive[0] != '\0');
    snprintf(xml, sizeof xml,
             "<message to='%s' type='groupchat' id='%s'>"
             "<body>hello</body></message>",
             room, msg_id);
    snprintf(from, sizeof from, "%s/n1", room);
    CHECK(mdg_sp_parse_stanza(xml, strlen(xml), &root) == MDG_SG_OK &&
          root != NULL);
    if (root) {
        CHECK(mdg_muc_build_groupchat_base(
                  root, from, 0, XMP_AFF_NONE, XMP_ROLE_PARTICIPANT,
                  "alice@example.test/r1", &base, &base_len) == 0);
        mdg_sp_free(root);
    }
    if (nusers > 0) {
        bares = (char (*)[MDG_JID_MAX])calloc(nusers, sizeof *bares);
        CHECK(bares != NULL);
        if (bares) {
            for (i = 0; i < nusers; i++)
                snprintf(bares[i], sizeof bares[i], "%s", users[i]);
        }
    }
    req->subop = MDG_MUC_SUB_GROUPCHAT;
    req->flags = MDG_MUC_ARCHIVE_REQ_FLAG_HAS_BODY;
    snprintf(req->room, sizeof req->room, "%s", room);
    snprintf(req->archive, sizeof req->archive, "%s", archive);
    req->room_gen = mdg_muc_test_room_gen(&f->muc, room);
    snprintf(req->sender_bare, sizeof req->sender_bare, "%s",
             "alice@example.test");
    req->whois_anyone = 0;
    req->ts = 1234567;
    req->base_blob = base;
    req->base_len = base_len;
    req->body = (char *)malloc(6u);
    CHECK(req->body != NULL);
    if (req->body) {
        memcpy(req->body, "hello", 6u);
        req->body_len = 5;
    }
    req->distinct_bares = bares;
    req->distinct_count = (uint32_t)nusers;
}

static void test_async_muc_groupchat_continuation_edges(void)
{
    fixture f;
    muc_capture cap;
    muc_async_env e;
    mdg_out out;
    mdg_muc_archive_async_request req;
    mdg_muc_archive_async_response resp;
    unsigned char *payload = NULL;
    size_t plen = 0;
    size_t packed = 0;
    char room_uid[XMP_UID_BUF];
    char leaf_uids[2][XMP_UID_BUF];
    char (*leaf_bares)[MDG_JID_MAX] = NULL;
    const char *users[2] = { "alice@example.test", "bob@example.test" };
    const char *room = "gedge@conference.example.test";
    uint64_t token;
    int submitted = 0;
    char xml[1024];

    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    if (fixture_init(&f) != 0)
        return;
    setup_active_persistent(&f, room, 0);
    if (env_init(&e, &f, &cap) != 0) {
        fixture_destroy(&f);
        return;
    }
    m4_build_groupchat_req(&f, room, users, 2, "gedge1", &req);
    snprintf(room_uid, sizeof room_uid, "%s",
             "11111111-2222-3333-4444-555555555555");
    snprintf(leaf_uids[0], sizeof leaf_uids[0], "%s",
             "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
    snprintf(leaf_uids[1], sizeof leaf_uids[1], "%s",
             "ffffffff-1111-2222-3333-444444444444");
    leaf_bares = (char (*)[MDG_JID_MAX])calloc(2, sizeof *leaf_bares);
    CHECK(leaf_bares != NULL);
    if (!leaf_bares) {
        mdg_muc_archive_async_request_free(&req);
        env_destroy(&e);
        fixture_destroy(&f);
        return;
    }
    snprintf(leaf_bares[0], sizeof leaf_bares[0], "%s", users[0]);
    snprintf(leaf_bares[1], sizeof leaf_bares[1], "%s", users[1]);
    memset(&resp, 0, sizeof resp);
    resp.outcome = MDG_MUC_OP_OK;
    resp.subop = MDG_MUC_SUB_GROUPCHAT;
    snprintf(resp.room_uid, sizeof resp.room_uid, "%s", room_uid);
    resp.leaf_count = 2;
    resp.leaf_bares = leaf_bares;
    resp.leaf_uids = leaf_uids;
    plen = mdg_muc_archive_async_response_size(&resp);
    CHECK(plen > 0);
    payload = (unsigned char *)malloc(plen);
    CHECK(payload != NULL);
    if (payload)
        CHECK(mdg_muc_archive_async_response_pack(payload, plen, &resp,
                                                  &packed) == 0 &&
              packed == plen);

    /* Missing-map recipient skipped; stale generation yields no output. */
    {
        mdg_muc_archive_async_response partial = resp;
        char (*pb)[MDG_JID_MAX] = leaf_bares;
        char (*pu)[XMP_UID_BUF] = leaf_uids;

        partial.leaf_count = 1;
        partial.leaf_bares = (char (*)[MDG_JID_MAX])calloc(
            1, sizeof partial.leaf_bares[0]);
        partial.leaf_uids = (char (*)[XMP_UID_BUF])calloc(
            1, sizeof partial.leaf_uids[0]);
        if (partial.leaf_bares && partial.leaf_uids) {
            snprintf(partial.leaf_bares[0], sizeof partial.leaf_bares[0],
                     "%s", users[1]);
            snprintf(partial.leaf_uids[0], sizeof partial.leaf_uids[0],
                     "%s", leaf_uids[1]);
            memset(&out, 0, sizeof out);
            CHECK(mdg_muc_archive_apply_groupchat_async(
                      &f.muc, &req, &partial, &out) == 1);
            CHECK(out.count == 1);
            if (out.count == 1)
                CHECK(out.items[0].conn == &f.conn_bob_r1);
            drop_out(&out);
        }
        free(partial.leaf_bares);
        free(partial.leaf_uids);
        (void)pb;
        (void)pu;
        CHECK(mdg_muc_test_bump_room_gen(&f.muc, room) == 0);
        memset(&out, 0, sizeof out);
        CHECK(mdg_muc_archive_apply_groupchat_async(
                  &f.muc, &req, &resp, &out) == 0);
        CHECK(out.count == 0);
        drop_out(&out);
        req.room_gen = mdg_muc_test_room_gen(&f.muc, room);
    }

    /* Duplicate completion ignored; op_ctx freed once. */
    snprintf(xml, sizeof xml,
             "<message to='%s' type='groupchat' id='gedge1'>"
             "<body>hello</body></message>",
             room);
    if (payload) {
        mdg_muc_archive_async_request *ctx = m4_clone_archive_req(&req);

        CHECK(ctx != NULL);
        if (ctx) {
            g_m4_ctx_free_count = 0;
            cap_reset(&cap);
            e.cap = &cap;
            e.conn_current = 1;
            e.current = &f.alice_r1;
            token = mdg_async_test_add_pending(
                e.a, &mdg_async_desc_muc_archive,
                (mdg_conn_id)(uintptr_t)f.alice_r1.conn,
                f.alice_r1.serial, f.alice_r1.bare, f.alice_r1.full, NULL,
                NULL, 0, ctx, m4_free_archive_ctx);
            CHECK(token != 0);
            mdg_async_test_complete(e.a, token, XMP_OK, NULL, payload,
                                    plen);
            CHECK(cap.count == 2);
            CHECK(g_m4_ctx_free_count == 1);
            mdg_async_test_complete(e.a, token, XMP_OK, NULL, payload,
                                    plen);
            CHECK(cap.count == 2);
            CHECK(g_m4_ctx_free_count == 1);
        }
    }

    /* Timeout once, then late completion fans out to other occupants. */
    if (payload) {
        mdg_muc_archive_async_request *ctx = m4_clone_archive_req(&req);

        CHECK(ctx != NULL);
        if (ctx) {
            g_m4_ctx_free_count = 0;
            cap_reset(&cap);
            e.cap = &cap;
            e.conn_current = 1;
            e.current = &f.alice_r1;
            token = mdg_async_test_add_pending(
                e.a, &mdg_async_desc_muc_archive,
                (mdg_conn_id)(uintptr_t)f.alice_r1.conn,
                f.alice_r1.serial, f.alice_r1.bare, f.alice_r1.full, NULL,
                NULL, 0, ctx, m4_free_archive_ctx);
            CHECK(token != 0);
            mdg_async_test_expire_pending(e.a);
            mdg_async_poll(e.a);
            CHECK(cap.count == 1);
            if (cap.count == 1) {
                CHECK_STR(cap.items[0].label, "alice");
                CHECK(cap_bytes_contains(&cap, 0,
                                         "internal-server-error"));
            }
            mdg_async_test_complete(e.a, token, XMP_OK, NULL, payload,
                                    plen);
            CHECK(cap.count == 2);
            if (cap.count == 2) {
                CHECK_STR(cap.items[1].label, "bob");
                CHECK(cap_bytes_contains(&cap, 1, "hello"));
            }
            CHECK(g_m4_ctx_free_count == 1);
        }
    }

    /* Detached/superseded sender: other occupant gets copy, no error. */
    if (payload) {
        mdg_muc_archive_async_request *ctx = m4_clone_archive_req(&req);
        mdg_session replacement;
        int rconn = 0;

        CHECK(ctx != NULL);
        if (ctx) {
            make_session(&replacement, "alice", "example.test", "r1",
                         &rconn);
            replacement.serial = 99;
            g_m4_ctx_free_count = 0;
            cap_reset(&cap);
            e.cap = &cap;
            e.conn_current = 0;
            e.current = &replacement;
            token = mdg_async_test_add_pending(
                e.a, &mdg_async_desc_muc_archive,
                (mdg_conn_id)(uintptr_t)f.alice_r1.conn,
                f.alice_r1.serial, f.alice_r1.bare, f.alice_r1.full, NULL,
                NULL, 0, ctx, m4_free_archive_ctx);
            CHECK(token != 0);
            mdg_async_test_complete(e.a, token, XMP_OK, NULL, payload,
                                    plen);
            CHECK(cap.count == 1);
            if (cap.count == 1) {
                CHECK_STR(cap.items[0].label, "bob");
                CHECK(cap_bytes_contains(&cap, 0, "hello"));
                CHECK(!cap_bytes_contains(&cap, 0, "internal-server-error"));
            }
            CHECK(g_m4_ctx_free_count == 1);
        }
    }

    /* Wrapper submit path also handles valid body (ready). */
    cap_reset(&cap);
    e.cap = &cap;
    e.conn_current = 1;
    e.current = &f.alice_r1;
    {
        char msg[1024];
        mdg_out sync;

        snprintf(msg, sizeof msg,
                 "<message to='%s' type='groupchat' id='gedge2'>"
                 "<body>hello</body></message>",
                 room);
        CHECK(submit_async_message_xml(&e, &f.alice_r1, msg, &sync,
                                       &submitted) > 0);
        CHECK(submitted == 1);
        mdg_out_free(&sync);
        env_pump_done(&e, 5000);
        CHECK(cap.count == 2);
        cap_reset(&cap);
    }

    /* Submit failure maps a sync wait/internal error and writes no rows. */
    {
        char msg[1024];
        char archive[MDG_JID_MAX + 24];
        mdg_out sync;
        uint64_t fake;
        xmp_archive_page page;

        fake = mdg_async_test_add_pending(
            e.a, &mdg_async_desc_muc_leave_bg,
            (mdg_conn_id)(uintptr_t)f.alice_r1.conn, f.alice_r1.serial,
            f.alice_r1.bare, f.alice_r1.full, NULL, NULL, 0, NULL, NULL);
        CHECK(fake != 0);
        snprintf(msg, sizeof msg,
                 "<message to='%s' type='groupchat' id='gedge3'>"
                 "<body>hello</body></message>",
                 room);
        CHECK(submit_async_message_xml(&e, &f.alice_r1, msg, &sync,
                                       &submitted) > 0);
        CHECK(submitted == 0);
        CHECK(sync.count == 1);
        mdg_out_free(&sync);
        get_room_archive(&f, room, archive, sizeof archive);
        fetch_archive(&f, archive, &page);
        CHECK(page.count == 1);
        xmp_archive_page_free(&page);
    }
    free(payload);
    free(leaf_bares);
    mdg_muc_archive_async_request_free(&req);
    env_destroy(&e);
    fixture_destroy(&f);
}


/* ---- M5 async MUC sweep codec tests ------------------------------------ */

static void test_async_muc_sweep_codec_roundtrip(void)
{
    mdg_muc_sweep_request req;
    mdg_muc_sweep_response resp;
    unsigned char buf[MDG_ASYNC_MUC_SWEEP_REQUEST_CAP];
    size_t need;
    size_t packed = 0;

    memset(&req, 0, sizeof req);
    req.now_ms = 123456789;
    need = mdg_muc_sweep_request_size(&req);
    CHECK(need > 0 && need <= MDG_ASYNC_MUC_SWEEP_REQUEST_CAP);
    CHECK(mdg_muc_sweep_request_pack(buf, need, &req, &packed) == 0 &&
          packed == need);
    {
        mdg_muc_sweep_request ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_sweep_request_unpack(buf, need, &ur) == 0);
        CHECK(ur.now_ms == req.now_ms);
    }
    req.now_ms = 0;
    need = mdg_muc_sweep_request_size(&req);
    CHECK(need > 0);
    CHECK(mdg_muc_sweep_request_pack(buf, need, &req, &packed) == 0);
    {
        mdg_muc_sweep_request ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_sweep_request_unpack(buf, need, &ur) == 0);
        CHECK(ur.now_ms == 0);
    }
    req.now_ms = INT64_MAX;
    need = mdg_muc_sweep_request_size(&req);
    CHECK(need > 0);
    CHECK(mdg_muc_sweep_request_pack(buf, need, &req, &packed) == 0);
    {
        mdg_muc_sweep_request ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_sweep_request_unpack(buf, need, &ur) == 0);
        CHECK(ur.now_ms == INT64_MAX);
    }
    req.now_ms = -1;
    CHECK(mdg_muc_sweep_request_size(&req) == 0);

    memset(&resp, 0, sizeof resp);
    resp.outcome = MDG_MUC_OP_OK;
    resp.removed_count = 0;
    need = mdg_muc_sweep_response_size(&resp);
    CHECK(need > 0 && need <= MDG_ASYNC_MUC_SWEEP_RESPONSE_CAP);
    CHECK(mdg_muc_sweep_response_pack(buf, need, &resp, &packed) == 0 &&
          packed == need);
    {
        mdg_muc_sweep_response ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_sweep_response_unpack(buf, need, &ur) == 0);
        CHECK(ur.outcome == MDG_MUC_OP_OK && ur.removed_count == 0);
    }
    resp.removed_count = 7;
    need = mdg_muc_sweep_response_size(&resp);
    CHECK(need > 0);
    CHECK(mdg_muc_sweep_response_pack(buf, need, &resp, &packed) == 0);
    {
        mdg_muc_sweep_response ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_sweep_response_unpack(buf, need, &ur) == 0);
        CHECK(ur.outcome == MDG_MUC_OP_OK && ur.removed_count == 7);
    }
    resp.removed_count = UINT32_MAX;
    CHECK(mdg_muc_sweep_response_size(&resp) > 0);
    resp.outcome = MDG_MUC_OP_STORE_FAILURE;
    resp.removed_count = 0;
    need = mdg_muc_sweep_response_size(&resp);
    CHECK(need > 0);
    CHECK(mdg_muc_sweep_response_pack(buf, need, &resp, &packed) == 0);
    {
        mdg_muc_sweep_response ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_sweep_response_unpack(buf, need, &ur) == 0);
        CHECK(ur.outcome == MDG_MUC_OP_STORE_FAILURE &&
              ur.removed_count == 0);
    }
    resp.removed_count = 1;
    CHECK(mdg_muc_sweep_response_size(&resp) == 0);
    resp.outcome = (mdg_muc_outcome)99;
    resp.removed_count = 0;
    CHECK(mdg_muc_sweep_response_size(&resp) == 0);
}

static void test_async_muc_sweep_codec_corrupt(void)
{
    mdg_muc_sweep_request req;
    mdg_muc_sweep_response resp;
    unsigned char buf[MDG_ASYNC_MUC_SWEEP_REQUEST_CAP + 2u];
    unsigned char tmp[MDG_ASYNC_MUC_SWEEP_REQUEST_CAP + 2u];
    size_t need;
    size_t packed = 0;
    size_t i;
    uint32_t v;

    memset(&req, 0, sizeof req);
    req.now_ms = 987654321;
    need = mdg_muc_sweep_request_size(&req);
    CHECK(need > 0);
    CHECK(mdg_muc_sweep_request_pack(buf, need, &req, &packed) == 0);
    for (i = 0; i < need; i++) {
        mdg_muc_sweep_request ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_sweep_request_unpack(buf, i, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    tmp[need] = 0;
    {
        mdg_muc_sweep_request ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_sweep_request_unpack(tmp, need + 1, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    v = 2;
    memcpy(tmp, &v, sizeof v);
    {
        mdg_muc_sweep_request ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_sweep_request_unpack(tmp, need, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    v = 1;
    memcpy(tmp + 4, &v, sizeof v);
    {
        mdg_muc_sweep_request ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_sweep_request_unpack(tmp, need, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    memset(tmp + 8, 0xff, 8);
    {
        mdg_muc_sweep_request ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_sweep_request_unpack(tmp, need, &ur) != 0);
    }
    memset(buf, 0, MDG_ASYNC_MUC_SWEEP_REQUEST_CAP + 1u);
    {
        mdg_muc_sweep_request ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_sweep_request_unpack(
                  buf, MDG_ASYNC_MUC_SWEEP_REQUEST_CAP + 1u, &ur) != 0);
    }

    memset(&resp, 0, sizeof resp);
    resp.outcome = MDG_MUC_OP_OK;
    resp.removed_count = 3;
    need = mdg_muc_sweep_response_size(&resp);
    CHECK(need > 0);
    CHECK(mdg_muc_sweep_response_pack(buf, need, &resp, &packed) == 0);
    for (i = 0; i < need; i++) {
        mdg_muc_sweep_response ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_sweep_response_unpack(buf, i, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    tmp[need] = 0;
    {
        mdg_muc_sweep_response ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_sweep_response_unpack(tmp, need + 1, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    v = 2;
    memcpy(tmp, &v, sizeof v);
    {
        mdg_muc_sweep_response ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_sweep_response_unpack(tmp, need, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    v = 99;
    memcpy(tmp + 4, &v, sizeof v);
    {
        mdg_muc_sweep_response ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_sweep_response_unpack(tmp, need, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    v = 1;
    memcpy(tmp + 12, &v, sizeof v);
    {
        mdg_muc_sweep_response ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_sweep_response_unpack(tmp, need, &ur) != 0);
    }
    memset(&resp, 0, sizeof resp);
    resp.outcome = MDG_MUC_OP_STORE_FAILURE;
    resp.removed_count = 0;
    need = mdg_muc_sweep_response_size(&resp);
    CHECK(need > 0);
    CHECK(mdg_muc_sweep_response_pack(buf, need, &resp, &packed) == 0);
    memcpy(tmp, buf, need);
    v = 1;
    memcpy(tmp + 8, &v, sizeof v);
    {
        mdg_muc_sweep_response ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_sweep_response_unpack(tmp, need, &ur) != 0);
    }
    memset(buf, 0, MDG_ASYNC_MUC_SWEEP_RESPONSE_CAP + 1u);
    {
        mdg_muc_sweep_response ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_sweep_response_unpack(
                  buf, MDG_ASYNC_MUC_SWEEP_RESPONSE_CAP + 1u, &ur) != 0);
    }
}


/* ---- M5 async MUC sweep parity/continuation tests ---------------------- */

static void m5_set_lock_ms(const char *ms)
{
    m3_set_env("MDG_TEST_MUC_LOCK_MS", ms);
}

static void m5_make_locked(fixture *f, const mdg_session *s, const char *room,
                           const char *nick)
{
    mdg_out out;

    memset(&out, 0, sizeof out);
    join_ok(f, s, room, nick, &out);
    drop_out(&out);
}

static void m5_make_active(fixture *f, const char *room, const char *nick)
{
    mdg_out out;
    char xml[1024];

    join_ok(f, &f->alice_r1, room, nick, &out);
    drop_out(&out);
    snprintf(xml, sizeof xml,
             "<iq type='set' id='act' to='%s'>"
             "<query xmlns='http://jabber.org/protocol/muc#owner'>"
             "<x xmlns='jabber:x:data' type='submit'/></query></iq>",
             room);
    CHECK(handle_iq(f, &f->alice_r1, xml, &out) == 0);
    drop_out(&out);
}

static void m5_setup_sweep_fixture(fixture *f, const char *zroom,
                                   const char *aroom, const char *active,
                                   const char *unexpired, const char *dbonly)
{
    int64_t now = (int64_t)xp_wall_ms();

    m5_set_lock_ms("100");
    m5_make_locked(f, &f->alice_r1, zroom, "n1");
    m5_make_locked(f, &f->bob_r1, aroom, "n2");
    m5_set_lock_ms("600000");
    m5_make_locked(f, &f->alice_r1, unexpired, "u1");
    m5_make_active(f, active, "a1");
    CHECK(seed_room_raw(f->store, dbonly, "alice@example.test", now - 1000,
                        100, NULL, 0, 0) == 0);
    m5_set_lock_ms(NULL);
}

static void test_async_muc_sweep_txn_parity(void)
{
    fixture fs;
    fixture fa;
    muc_capture cs;
    muc_capture ca;
    muc_async_env ea;
    mdg_out out;
    const char *zroom = "zsweep@conference.example.test";
    const char *aroom = "asweep@conference.example.test";
    const char *active = "active@conference.example.test";
    const char *unexpired = "fresh@conference.example.test";
    const char *dbonly = "dbsweep@conference.example.test";
    int64_t future;
    int submitted = 0;
    bool found = true;

    memset(&fs, 0, sizeof fs);
    memset(&fa, 0, sizeof fa);
    memset(&cs, 0, sizeof cs);
    memset(&ca, 0, sizeof ca);
    memset(&ea, 0, sizeof ea);
    if (fixture_init(&fs) != 0 || fixture_init(&fa) != 0)
        return;
    m5_setup_sweep_fixture(&fs, zroom, aroom, active, unexpired, dbonly);
    m5_setup_sweep_fixture(&fa, zroom, aroom, active, unexpired, dbonly);
    future = (int64_t)xp_wall_ms() + 200000;
    CHECK(env_init(&ea, &fa, &ca) == 0);
    memset(&out, 0, sizeof out);
    CHECK(mdg_muc_sweep(&fs.muc, future, &out) == 0);
    cap_append(&fs, &cs, &out);
    drop_out(&out);
    CHECK(cs.count == 2);
    if (cs.count == 2) {
        CHECK_STR(cs.items[0].label, "bob");
        CHECK_STR(cs.items[1].label, "alice");
    }
    ea.cap = &ca;
    CHECK(mdg_muc_async_sweep(ea.a, &fa.muc, future, &submitted) == 1);
    CHECK(submitted == 1);
    env_pump_done(&ea, 5000);
    CHECK(ca.count == 2);
    CHECK(cap_equal(&cs, &ca));
    if (ca.count == 2) {
        CHECK_STR(ca.items[0].label, "bob");
        CHECK_STR(ca.items[1].label, "alice");
        CHECK(cap_bytes_contains(&ca, 0, "unavailable"));
        CHECK(cap_bytes_contains(&ca, 1, "unavailable"));
    }
    CHECK(mdg_muc_room_exists(&fs.muc, zroom) == 0);
    CHECK(mdg_muc_room_exists(&fa.muc, zroom) == 0);
    CHECK(mdg_muc_room_exists(&fs.muc, aroom) == 0);
    CHECK(mdg_muc_room_exists(&fa.muc, aroom) == 0);
    CHECK(mdg_muc_room_exists(&fa.muc, active) == 1);
    CHECK(mdg_muc_room_exists(&fa.muc, unexpired) == 1);
    CHECK(mdg_muc_occupant_count(&fa.muc, active) == 1);
    CHECK(mdg_muc_occupant_count(&fa.muc, unexpired) == 1);
    CHECK(store_room_exists(fs.store, dbonly, &found) == 0 && !found);
    found = true;
    CHECK(store_room_exists(fa.store, dbonly, &found) == 0 && !found);
    found = true;
    CHECK(store_room_exists(fa.store, zroom, &found) == 0 && !found);
    found = true;
    CHECK(store_room_exists(fa.store, aroom, &found) == 0 && !found);
    CHECK(store_room_exists(fa.store, active, &found) == 0 && found);
    CHECK(store_room_exists(fa.store, unexpired, &found) == 0 && found);
    cap_reset(&cs);
    cap_reset(&ca);
    env_destroy(&ea);
    fixture_destroy(&fs);
    fixture_destroy(&fa);
}

static int g_m5_ctx_free_count;

static void m5_free_sweep_ctx(void *vp)
{
    mdg_muc_sweep_ctx *ctx = (mdg_muc_sweep_ctx *)vp;

    if (!ctx)
        return;
    g_m5_ctx_free_count++;
    free(ctx->candidates);
    free(ctx);
}

static void test_async_muc_sweep_continuation_commit_only(void)
{
    fixture f;
    muc_capture cap;
    muc_async_env e;
    char gate[1024];
    const char *room = "gsweep@conference.example.test";
    const char *room2 = "gsweep2@conference.example.test";
    const char *room3 = "gsweep3@conference.example.test";
    const char *room4 = "gsweep4@conference.example.test";
    int64_t future;
    int submitted = 0;
    bool found = true;

    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    gate[0] = '\0';
    if (fixture_init(&f) != 0)
        return;
    m5_set_lock_ms("100");
    m5_make_locked(&f, &f.alice_r1, room, "n1");
    m5_set_lock_ms(NULL);
    future = (int64_t)xp_wall_ms() + 100000;
    if (env_init(&e, &f, &cap) != 0) {
        fixture_destroy(&f);
        return;
    }

    /* Held sweep: no RAM drop/presence until release; no timeout expiry. */
    m3_gate_init(&f, gate, sizeof gate, "muc_sweep");
    CHECK(mdg_muc_async_sweep(e.a, &f.muc, future, &submitted) == 1);
    CHECK(submitted == 1);
    CHECK(m3_wait_gate(&e, gate, "reached", 3000) == 1);
    CHECK(cap.count == 0);
    CHECK(mdg_muc_room_exists(&f.muc, room) == 1);
    CHECK(mdg_async_writes_pending(e.a) == 1);
    mdg_async_test_expire_pending(e.a);
    mdg_async_poll(e.a);
    CHECK(cap.count == 0);
    CHECK(mdg_muc_room_exists(&f.muc, room) == 1);
    CHECK(mdg_async_writes_pending(e.a) == 1);
    CHECK(m3_gate_write(gate, "release") == 0);
    env_pump_done(&e, 5000);
    CHECK(cap.count == 1);
    if (cap.count == 1) {
        CHECK_STR(cap.items[0].label, "alice");
        CHECK(cap_bytes_contains(&cap, 0, "unavailable"));
        CHECK(cap_bytes_contains(&cap, 0, "destroy"));
    }
    CHECK(mdg_muc_room_exists(&f.muc, room) == 0);
    found = true;
    CHECK(store_room_exists(f.store, room, &found) == 0 && !found);
    CHECK(mdg_async_writes_pending(e.a) == 0);
    m3_gate_clear(gate);
    cap_reset(&cap);

    /* Gate fail rollback: RAM/DB intact, no output; retry succeeds. */
    m5_set_lock_ms("100");
    m5_make_locked(&f, &f.alice_r1, room2, "n2");
    m5_set_lock_ms(NULL);
    m3_gate_init(&f, gate, sizeof gate, "muc_sweep");
    CHECK(m3_gate_write(gate, "release") == 0);
    CHECK(m3_gate_write(gate, "fail") == 0);
    CHECK(mdg_muc_async_sweep(e.a, &f.muc, future, &submitted) == 1);
    CHECK(submitted == 1);
    env_pump_done(&e, 5000);
    CHECK(cap.count == 0);
    CHECK(mdg_muc_room_exists(&f.muc, room2) == 1);
    CHECK(store_room_exists(f.store, room2, &found) == 0 && found);
    CHECK(mdg_async_writes_pending(e.a) == 0);
    m3_gate_clear(gate);
    CHECK(mdg_muc_async_sweep(e.a, &f.muc, future, &submitted) == 1);
    CHECK(submitted == 1);
    env_pump_done(&e, 5000);
    CHECK(cap.count == 1);
    CHECK(mdg_muc_room_exists(&f.muc, room2) == 0);
    found = true;
    CHECK(store_room_exists(f.store, room2, &found) == 0 && !found);
    cap_reset(&cap);

    /* Stale generation candidate is skipped: no RAM drop or output. */
    m5_set_lock_ms("100");
    m5_make_locked(&f, &f.alice_r1, room3, "n3");
    m5_set_lock_ms(NULL);
    m3_gate_init(&f, gate, sizeof gate, "muc_sweep");
    CHECK(mdg_muc_async_sweep(e.a, &f.muc, future, &submitted) == 1);
    CHECK(submitted == 1);
    CHECK(m3_wait_gate(&e, gate, "reached", 3000) == 1);
    CHECK(mdg_muc_test_bump_room_gen(&f.muc, room3) == 0);
    CHECK(m3_gate_write(gate, "release") == 0);
    env_pump_done(&e, 5000);
    CHECK(cap.count == 0);
    CHECK(mdg_muc_room_exists(&f.muc, room3) == 1);
    found = true;
    CHECK(store_room_exists(f.store, room3, &found) == 0 && !found);
    m3_gate_clear(gate);
    cap_reset(&cap);

    /* Synthetic duplicate completion applies once; op_ctx freed once. */
    m5_set_lock_ms("100");
    m5_make_locked(&f, &f.alice_r1, room4, "n4");
    m5_set_lock_ms(NULL);
    {
        mdg_muc_sweep_ctx *ctx =
            (mdg_muc_sweep_ctx *)calloc(1, sizeof *ctx);
        mdg_muc_sweep_response resp;
        unsigned char *payload;
        size_t plen;
        size_t packed = 0;
        uint64_t token;

        CHECK(ctx != NULL);
        if (ctx) {
            ctx->now_ms = future;
            ctx->candidate_count = 1;
            ctx->candidates = (mdg_muc_sweep_candidate *)calloc(
                1, sizeof *ctx->candidates);
            CHECK(ctx->candidates != NULL);
            if (ctx->candidates) {
                snprintf(ctx->candidates[0].bare,
                         sizeof ctx->candidates[0].bare, "%s", room4);
                ctx->candidates[0].gen =
                    mdg_muc_test_room_gen(&f.muc, room4);
            }
            memset(&resp, 0, sizeof resp);
            resp.outcome = MDG_MUC_OP_OK;
            resp.removed_count = 1;
            plen = mdg_muc_sweep_response_size(&resp);
            CHECK(plen > 0);
            payload = (unsigned char *)malloc(plen);
            CHECK(payload != NULL);
            if (payload) {
                CHECK(mdg_muc_sweep_response_pack(payload, plen, &resp,
                                                  &packed) == 0 &&
                      packed == plen);
                g_m5_ctx_free_count = 0;
                cap_reset(&cap);
                e.cap = &cap;
                e.conn_current = 1;
                e.current = &f.alice_r1;
                token = mdg_async_test_add_pending(
                    e.a, &mdg_async_desc_muc_sweep,
                    (mdg_conn_id)(uintptr_t)f.alice_r1.conn,
                    f.alice_r1.serial, f.alice_r1.bare, f.alice_r1.full,
                    NULL, NULL, 0, ctx, m5_free_sweep_ctx);
                CHECK(token != 0);
                mdg_async_test_complete(e.a, token, XMP_OK, NULL, payload,
                                        plen);
                CHECK(cap.count == 1);
                CHECK(g_m5_ctx_free_count == 1);
                CHECK(mdg_muc_room_exists(&f.muc, room4) == 0);
                mdg_async_test_complete(e.a, token, XMP_OK, NULL, payload,
                                        plen);
                CHECK(cap.count == 1);
                CHECK(g_m5_ctx_free_count == 1);
                mdg_async_test_complete(e.a, token + 12345u, XMP_OK, NULL,
                                        payload, plen);
                CHECK(cap.count == 1);
                CHECK(g_m5_ctx_free_count == 1);
                free(payload);
            } else {
                free(ctx->candidates);
                free(ctx);
            }
        }
    }
    cap_reset(&cap);
    env_destroy(&e);
    fixture_destroy(&f);
}


/* ---- M6 background leave chain / deferred release tests ---------------- */

static void m6_activate(fixture *f, const mdg_session *s, const char *room,
                        int persistent)
{
    char xml[2048];
    mdg_out out;
    char fields[512];

    fields[0] = '\0';
    if (persistent) {
        snprintf(fields, sizeof fields,
                 MUC_FORM_TYPE
                 "<field var='muc#roomconfig_persistentroom'>"
                 "<value>1</value></field>");
    }
    snprintf(xml, sizeof xml,
             "<iq type='set' id='m6a' to='%s'>"
             "<query xmlns='http://jabber.org/protocol/muc#owner'>"
             "<x xmlns='jabber:x:data' type='submit'>%s</x>"
             "</query></iq>",
             room, fields);
    memset(&out, 0, sizeof out);
    CHECK(handle_iq(f, s, xml, &out) == 0);
    drop_out(&out);
}

static void m6_join_active_shared(fixture *f, const char *room,
                                  const char *anick, const char *bnick)
{
    mdg_out out;

    memset(&out, 0, sizeof out);
    join_ok(f, &f->alice_r1, room, anick, &out);
    drop_out(&out);
    m6_activate(f, &f->alice_r1, room, 1);
    memset(&out, 0, sizeof out);
    join_ok(f, &f->bob_r1, room, bnick, &out);
    drop_out(&out);
}

static void test_async_muc_background_leave_codec_corrupt(void)
{
    mdg_muc_leave_bg_request req;
    mdg_muc_leave_bg_response resp;
    unsigned char buf[MDG_ASYNC_MUC_LEAVE_BG_REQUEST_CAP + 4u];
    unsigned char tmp[MDG_ASYNC_MUC_LEAVE_BG_REQUEST_CAP + 4u];
    size_t need;
    size_t packed = 0;
    size_t i;
    uint32_t v;

    memset(&req, 0, sizeof req);
    req.mode = MDG_MUC_LEAVE_BACKGROUND;
    req.send_self = 0;
    snprintf(req.room, sizeof req.room, "%s",
             "bgcodec@conference.example.test");
    snprintf(req.archive, sizeof req.archive, "%s#7",
             "bgcodec@conference.example.test");
    req.room_gen = 99;
    snprintf(req.leaver_bare, sizeof req.leaver_bare, "%s",
             "alice@example.test");
    snprintf(req.leaver_full, sizeof req.leaver_full, "%s",
             "alice@example.test/r1");
    snprintf(req.nick, sizeof req.nick, "%s", "n1");
    req.aff = XMP_AFF_MEMBER;
    req.role = XMP_ROLE_PARTICIPANT;
    req.chain_flags = 0;
    need = mdg_muc_leave_bg_request_size(&req);
    CHECK(need > 0 && need <= MDG_ASYNC_MUC_LEAVE_BG_REQUEST_CAP);
    CHECK(mdg_muc_leave_bg_request_pack(buf, need, &req, &packed) == 0 &&
          packed == need);
    {
        mdg_muc_leave_bg_request ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_leave_bg_request_unpack(buf, need, &ur) == 0);
        CHECK(ur.mode == MDG_MUC_LEAVE_BACKGROUND && ur.send_self == 0 &&
              ur.room_gen == 99 && ur.aff == XMP_AFF_MEMBER &&
              ur.role == XMP_ROLE_PARTICIPANT &&
              strcmp(ur.room, req.room) == 0 &&
              strcmp(ur.archive, req.archive) == 0 &&
              strcmp(ur.leaver_bare, req.leaver_bare) == 0 &&
              strcmp(ur.leaver_full, req.leaver_full) == 0 &&
              strcmp(ur.nick, req.nick) == 0);
        mdg_muc_leave_bg_request_free(&ur);
    }
    for (i = 0; i < need; i++) {
        mdg_muc_leave_bg_request ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_leave_bg_request_unpack(buf, i, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    tmp[need] = 0;
    {
        mdg_muc_leave_bg_request ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_leave_bg_request_unpack(tmp, need + 1, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    v = 2;
    memcpy(tmp, &v, sizeof v);
    {
        mdg_muc_leave_bg_request ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_leave_bg_request_unpack(tmp, need, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    v = 0;
    memcpy(tmp + 4, &v, sizeof v);
    {
        mdg_muc_leave_bg_request ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_leave_bg_request_unpack(tmp, need, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    v = 2;
    memcpy(tmp + 8, &v, sizeof v);
    {
        mdg_muc_leave_bg_request ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_leave_bg_request_unpack(tmp, need, &ur) != 0);
    }
    memcpy(tmp, buf, need);
    v = 1;
    memcpy(tmp + 12, &v, sizeof v);
    {
        mdg_muc_leave_bg_request ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_leave_bg_request_unpack(tmp, need, &ur) != 0);
    }
    memset(buf, 0, MDG_ASYNC_MUC_LEAVE_BG_REQUEST_CAP + 1u);
    {
        mdg_muc_leave_bg_request ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_leave_bg_request_unpack(
                  buf, MDG_ASYNC_MUC_LEAVE_BG_REQUEST_CAP + 1u, &ur) != 0);
    }
    req.mode = MDG_MUC_LEAVE_BACKGROUND;
    req.send_self = 2;
    CHECK(mdg_muc_leave_bg_request_size(&req) == 0);
    req.send_self = 0;
    req.room[0] = '\0';
    CHECK(mdg_muc_leave_bg_request_size(&req) == 0);
    snprintf(req.room, sizeof req.room, "%s",
             "bgcodec@conference.example.test");
    req.chain_flags = 1;
    req.aff = XMP_AFF_OUTCAST;
    req.role = XMP_ROLE_VISITOR;
    need = mdg_muc_leave_bg_request_size(&req);
    CHECK(need > 0);

    memset(&resp, 0, sizeof resp);
    resp.outcome = MDG_MUC_OP_OK;
    resp.flags = MDG_MUC_LEAVE_BG_RESP_FLAG_DESTROYED;
    need = mdg_muc_leave_bg_response_size(&resp);
    CHECK(need == 16);
    CHECK(mdg_muc_leave_bg_response_pack(tmp, need, &resp, &packed) == 0 &&
          packed == need);
    {
        mdg_muc_leave_bg_response ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_leave_bg_response_unpack(tmp, need, &ur) == 0);
        CHECK(ur.outcome == MDG_MUC_OP_OK &&
              ur.flags == MDG_MUC_LEAVE_BG_RESP_FLAG_DESTROYED);
    }
    for (i = 0; i < need; i++) {
        mdg_muc_leave_bg_response ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_leave_bg_response_unpack(tmp, i, &ur) != 0);
    }
    v = 1;
    memcpy(tmp + 12, &v, sizeof v);
    {
        mdg_muc_leave_bg_response ur;

        memset(&ur, 0, sizeof ur);
        CHECK(mdg_muc_leave_bg_response_unpack(tmp, need, &ur) != 0);
    }
    resp.flags = 0x80;
    CHECK(mdg_muc_leave_bg_response_size(&resp) == 0);
    resp.flags = 0;
    resp.outcome = (mdg_muc_outcome)99;
    CHECK(mdg_muc_leave_bg_response_size(&resp) == 0);
}

static void test_async_muc_leave_all_sync_out(void)
{
    fixture f;
    muc_capture cap;
    muc_capture sc;
    muc_async_env e;
    char gate[1024];
    mdg_out sync;
    size_t pending = 0;
    bool found = true;
    const char *shared = "m6shared@conference.example.test";
    const char *pempty = "m6pempty@conference.example.test";
    const char *locked = "m6locked@conference.example.test";
    const char *empty = "m6empty@conference.example.test";
    mdg_async_key probe;

    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&sc, 0, sizeof sc);
    memset(&e, 0, sizeof e);
    gate[0] = '\0';
    if (fixture_init(&f) != 0)
        return;
    m6_join_active_shared(&f, shared, "n1", "n2");
    join_ok(&f, &f.alice_r1, pempty, "n1", &sync);
    drop_out(&sync);
    m6_activate(&f, &f.alice_r1, pempty, 1);
    join_ok(&f, &f.alice_r1, locked, "n1", &sync);
    drop_out(&sync);
    join_ok(&f, &f.alice_r1, empty, "n1", &sync);
    drop_out(&sync);
    m6_activate(&f, &f.alice_r1, empty, 0);
    if (env_init(&e, &f, &cap) != 0) {
        fixture_destroy(&f);
        return;
    }
    m3_gate_init(&f, gate, sizeof gate, "muc_leave_bg");
    e.cap = &cap;
    e.current = &f.alice_r1;
    CHECK(mdg_muc_async_leave_all(e.a, &f.muc, &f.alice_r1, 0, 0, &sync,
                                  &pending) == 0);
    CHECK(pending == 1);
    CHECK(m3_wait_gate(&e, gate, "reached", 3000) == 1);
    /* RAM-only leaves are in sync_out; destroy-needed rooms wait for commit. */
    cap_append(&f, &sc, &sync);
    CHECK(sc.count == 1);
    if (sc.count == 1) {
        CHECK_STR(sc.items[0].label, "bob");
        CHECK(cap_bytes_contains(&sc, 0, "unavailable"));
        CHECK(cap_bytes_contains(&sc, 0, shared));
    }
    drop_out(&sync);
    CHECK(mdg_muc_occupant_count(&f.muc, shared) == 1);
    CHECK(mdg_muc_occupant_count(&f.muc, pempty) == 0);
    CHECK(mdg_muc_room_exists(&f.muc, pempty) == 1);
    CHECK(mdg_muc_occupant_count(&f.muc, locked) == 1);
    CHECK(mdg_muc_occupant_count(&f.muc, empty) == 1);
    memset(&probe, 0, sizeof probe);
    probe.kind = MDG_ASYNC_KEY_ACCOUNT;
    probe.len = (uint16_t)strlen("alice@example.test");
    memcpy(probe.value, "alice@example.test", probe.len + 1u);
    CHECK(mdg_async_keys_blocked(e.a, &probe, 1) == 1);
    probe.kind = MDG_ASYNC_KEY_ROOM;
    probe.len = (uint16_t)strlen(locked);
    memcpy(probe.value, locked, probe.len + 1u);
    CHECK(mdg_async_keys_blocked(e.a, &probe, 1) == 1);
    probe.kind = MDG_ASYNC_KEY_ROOM;
    probe.len = (uint16_t)strlen(empty);
    memcpy(probe.value, empty, probe.len + 1u);
    CHECK(mdg_async_keys_blocked(e.a, &probe, 1) == 1);
    probe.kind = MDG_ASYNC_KEY_ACCOUNT;
    probe.len = (uint16_t)strlen("carol@example.test");
    memcpy(probe.value, "carol@example.test", probe.len + 1u);
    CHECK(mdg_async_keys_blocked(e.a, &probe, 1) == 0);
    /* Timeout-disabled chain entry remains pending across synthetic expiry. */
    mdg_async_test_expire_pending(e.a);
    mdg_async_poll(e.a);
    CHECK(mdg_async_writes_pending(e.a) == 1);
    CHECK(e.leave_done_count == 0);
    CHECK(m3_gate_write(gate, "release") == 0);
    env_pump_done(&e, 5000);
    CHECK(e.leave_done_count == 0);
    CHECK(mdg_muc_room_exists(&f.muc, locked) == 0);
    CHECK(mdg_muc_room_exists(&f.muc, empty) == 0);
    CHECK(mdg_muc_occupant_count(&f.muc, shared) == 1);
    CHECK(mdg_muc_room_exists(&f.muc, pempty) == 1);
    CHECK(store_room_exists(f.store, locked, &found) == 0 && !found);
    found = true;
    CHECK(store_room_exists(f.store, empty, &found) == 0 && !found);
    /* Second call has no occupied rooms: empty queue, pending 0. */
    CHECK(mdg_muc_async_leave_all(e.a, &f.muc, &f.alice_r1, 0, 0, &sync,
                                  &pending) == 0);
    CHECK(pending == 0 && sync.count == 0);
    drop_out(&sync);
    /* Bob/carol have no rooms. */
    CHECK(mdg_muc_async_leave_all(e.a, &f.muc, &f.bob_r1, 0, 0, &sync,
                                  &pending) == 0);
    CHECK(pending == 0 && sync.count == 0);
    drop_out(&sync);
    m3_gate_clear(gate);
    cap_reset(&cap);
    cap_reset(&sc);
    env_destroy(&e);
    fixture_destroy(&f);
}

static void test_async_muc_leave_chain_background(void)
{
    fixture f;
    muc_capture cap;
    muc_async_env e;
    char gate[1024];
    mdg_out sync;
    size_t pending = 0;
    bool found = true;
    const char *shared = "m6bgshared@conference.example.test";
    const char *locked = "m6bglocked@conference.example.test";
    const char *empty1 = "m6bgempty1@conference.example.test";
    const char *empty2 = "m6bgempty2@conference.example.test";
    mdg_async_key probe;

    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    gate[0] = '\0';
    if (fixture_init(&f) != 0)
        return;
    m6_join_active_shared(&f, shared, "n1", "n2");
    join_ok(&f, &f.alice_r1, locked, "n1", &sync);
    drop_out(&sync);
    join_ok(&f, &f.alice_r1, empty1, "n1", &sync);
    drop_out(&sync);
    m6_activate(&f, &f.alice_r1, empty1, 0);
    join_ok(&f, &f.alice_r1, empty2, "n1", &sync);
    drop_out(&sync);
    m6_activate(&f, &f.alice_r1, empty2, 0);
    if (env_init(&e, &f, &cap) != 0) {
        fixture_destroy(&f);
        return;
    }
    m3_gate_init(&f, gate, sizeof gate, "muc_leave_bg");
    e.cap = &cap;
    e.current = &f.alice_r1;
    CHECK(mdg_muc_async_leave_all(e.a, &f.muc, &f.alice_r1, 0, 1, &sync,
                                  &pending) == 0);
    CHECK(pending == 1);
    CHECK(m3_wait_gate(&e, gate, "reached", 3000) == 1);
    /* Held first room: no RAM/DB drop, no output, no deferred release. */
    CHECK(sync.count == 1);
    drop_out(&sync);
    CHECK(cap.count == 0);
    CHECK(e.leave_done_count == 0);
    CHECK(mdg_muc_room_exists(&f.muc, locked) == 1);
    CHECK(mdg_muc_room_exists(&f.muc, empty1) == 1);
    CHECK(mdg_muc_room_exists(&f.muc, empty2) == 1);
    mdg_async_test_expire_pending(e.a);
    mdg_async_poll(e.a);
    CHECK(mdg_async_writes_pending(e.a) == 1);
    CHECK(e.leave_done_count == 0);
    /* Closed/detached closing session: continuation must still apply via the
     * snapshot and release once, without a live session pointer. */
    e.conn_current = 0;
    e.current = NULL;
    /* 2 room keys + account fit: unrelated account not blocked. */
    memset(&probe, 0, sizeof probe);
    probe.kind = MDG_ASYNC_KEY_ACCOUNT;
    probe.len = (uint16_t)strlen("carol@example.test");
    memcpy(probe.value, "carol@example.test", probe.len + 1u);
    CHECK(mdg_async_keys_blocked(e.a, &probe, 1) == 0);
    /* Release lets each room chain one op at a time to completion. */
    CHECK(m3_gate_write(gate, "release") == 0);
    {
        uint64_t deadline = xp_wall_ms() + 5000;

        for (;;) {
            mdg_async_poll(e.a);
            CHECK(mdg_async_pending_count(e.a) <= 1);
            if (mdg_async_writes_pending(e.a) == 0)
                break;
            if (xp_wall_ms() >= deadline)
                break;
            mdg_thread_sleep_ms(1);
        }
    }
    CHECK(mdg_async_writes_pending(e.a) == 0);
    CHECK(e.leave_done_count == 1);
    CHECK(e.leave_done_conn == (mdg_conn_id)(uintptr_t)f.alice_r1.conn);
    CHECK(e.leave_done_serial == f.alice_r1.serial);
    CHECK_STR(e.leave_done_full, "alice@example.test/r1");
    CHECK(mdg_muc_room_exists(&f.muc, locked) == 0);
    CHECK(mdg_muc_room_exists(&f.muc, empty1) == 0);
    CHECK(mdg_muc_room_exists(&f.muc, empty2) == 0);
    CHECK(mdg_muc_occupant_count(&f.muc, shared) == 1);
    CHECK(mdg_muc_room_exists(&f.muc, shared) == 1);
    CHECK(store_room_exists(f.store, locked, &found) == 0 && !found);
    found = true;
    CHECK(store_room_exists(f.store, empty1, &found) == 0 && !found);
    CHECK(store_room_exists(f.store, empty2, &found) == 0 && !found);
    m3_gate_clear(gate);
    cap_reset(&cap);
    env_destroy(&e);
    fixture_destroy(&f);
}

static void test_async_muc_leave_chain_failures_and_global_key(void)
{
    fixture f;
    muc_capture cap;
    muc_async_env e;
    char gate[1024];
    mdg_out sync;
    size_t pending = 0;
    bool found = true;
    char room[64];
    int i;

    /* Gate failure: rollback DB persists, fail-safe drops RAM, chain
     * finishes and releases defer_release once; no presence outputs. */
    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    gate[0] = '\0';
    if (fixture_init(&f) == 0 && env_init(&e, &f, &cap) == 0) {
        const char *r1 = "m6fail1@conference.example.test";
        const char *r2 = "m6fail2@conference.example.test";

        join_ok(&f, &f.alice_r1, r1, "n1", &sync);
        drop_out(&sync);
        join_ok(&f, &f.alice_r1, r2, "n1", &sync);
        drop_out(&sync);
        m6_activate(&f, &f.alice_r1, r2, 0);
        m3_gate_init(&f, gate, sizeof gate, "muc_leave_bg");
        CHECK(m3_gate_write(gate, "release") == 0);
        CHECK(m3_gate_write(gate, "fail") == 0);
        e.cap = &cap;
        e.current = &f.alice_r1;
        CHECK(mdg_muc_async_leave_all(e.a, &f.muc, &f.alice_r1, 0, 1, &sync,
                                      &pending) == 0);
        CHECK(pending == 1);
        drop_out(&sync);
        env_pump_done(&e, 5000);
        CHECK(cap.count == 0);
        CHECK(e.leave_done_count == 1);
        CHECK(mdg_muc_room_exists(&f.muc, r1) == 0);
        CHECK(mdg_muc_room_exists(&f.muc, r2) == 0);
        CHECK(store_room_exists(f.store, r1, &found) == 0 && found);
        found = true;
        CHECK(store_room_exists(f.store, r2, &found) == 0 && found);
        m3_gate_clear(gate);
    }
    cap_reset(&cap);
    env_destroy(&e);
    fixture_destroy(&f);

    /* Next-submit failure: first room commits+deletes DB; remaining rooms
     * are dropped fail-safe with DB rows retained; release callback once. */
    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    gate[0] = '\0';
    if (fixture_init(&f) == 0 && env_init(&e, &f, &cap) == 0) {
        const char *r1 = "m6next1@conference.example.test";
        const char *r2 = "m6next2@conference.example.test";
        const char *r3 = "m6next3@conference.example.test";

        join_ok(&f, &f.alice_r1, r1, "n1", &sync);
        drop_out(&sync);
        join_ok(&f, &f.alice_r1, r2, "n1", &sync);
        drop_out(&sync);
        join_ok(&f, &f.alice_r1, r3, "n1", &sync);
        drop_out(&sync);
        m6_activate(&f, &f.alice_r1, r2, 0);
        m6_activate(&f, &f.alice_r1, r3, 0);
        m3_gate_init(&f, gate, sizeof gate, "muc_leave_bg");
        e.cap = &cap;
        e.current = &f.alice_r1;
        CHECK(mdg_muc_async_leave_all(e.a, &f.muc, &f.alice_r1, 0, 1, &sync,
                                      &pending) == 0);
        CHECK(pending == 1);
        CHECK(m3_wait_gate(&e, gate, "reached", 3000) == 1);
        mdg_async_test_fail_next_submit(1);
        CHECK(m3_gate_write(gate, "release") == 0);
        env_pump_done(&e, 5000);
        CHECK(e.leave_done_count == 1);
        CHECK(mdg_muc_room_exists(&f.muc, r1) == 0);
        CHECK(mdg_muc_room_exists(&f.muc, r2) == 0);
        CHECK(mdg_muc_room_exists(&f.muc, r3) == 0);
        CHECK(store_room_exists(f.store, r1, &found) == 0 && !found);
        found = true;
        CHECK(store_room_exists(f.store, r2, &found) == 0 && found);
        found = true;
        CHECK(store_room_exists(f.store, r3, &found) == 0 && found);
        drop_out(&sync);
        m3_gate_clear(gate);
    }
    cap_reset(&cap);
    env_destroy(&e);
    fixture_destroy(&f);

    /* Initial submit failure: fail-safe all rooms, pending 0, no callback. */
    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    if (fixture_init(&f) == 0 && env_init(&e, &f, &cap) == 0) {
        const char *r1 = "m6init1@conference.example.test";

        join_ok(&f, &f.alice_r1, r1, "n1", &sync);
        drop_out(&sync);
        e.cap = &cap;
        e.current = &f.alice_r1;
        mdg_async_test_fail_next_submit(1);
        CHECK(mdg_muc_async_leave_all(e.a, &f.muc, &f.alice_r1, 0, 1, &sync,
                                      &pending) == 0);
        CHECK(pending == 0);
        CHECK(e.leave_done_count == 0);
        CHECK(mdg_muc_room_exists(&f.muc, r1) == 0);
        CHECK(store_room_exists(f.store, r1, &found) == 0 && found);
    }
    cap_reset(&cap);
    env_destroy(&e);
    fixture_destroy(&f);

    /* Four destroy-needed rooms collapse chain keys to a single GLOBAL key. */
    memset(&f, 0, sizeof f);
    memset(&cap, 0, sizeof cap);
    memset(&e, 0, sizeof e);
    gate[0] = '\0';
    if (fixture_init(&f) == 0 && env_init(&e, &f, &cap) == 0) {
        mdg_async_key probe;

        for (i = 0; i < 4; i++) {
            snprintf(room, sizeof room, "m6g%d@conference.example.test", i);
            join_ok(&f, &f.alice_r1, room, "n1", &sync);
            drop_out(&sync);
            m6_activate(&f, &f.alice_r1, room, 0);
        }
        m3_gate_init(&f, gate, sizeof gate, "muc_leave_bg");
        e.cap = &cap;
        e.current = &f.alice_r1;
        CHECK(mdg_muc_async_leave_all(e.a, &f.muc, &f.alice_r1, 0, 1, &sync,
                                      &pending) == 0);
        CHECK(pending == 1);
        CHECK(m3_wait_gate(&e, gate, "reached", 3000) == 1);
        memset(&probe, 0, sizeof probe);
        probe.kind = MDG_ASYNC_KEY_ACCOUNT;
        probe.len = (uint16_t)strlen("carol@example.test");
        memcpy(probe.value, "carol@example.test", probe.len + 1u);
        CHECK(mdg_async_keys_blocked(e.a, &probe, 1) == 1);
        CHECK(m3_gate_write(gate, "release") == 0);
        env_pump_done(&e, 5000);
        CHECK(e.leave_done_count == 1);
        for (i = 0; i < 4; i++) {
            snprintf(room, sizeof room,
                     "m6g%d@conference.example.test", i);
            CHECK(mdg_muc_room_exists(&f.muc, room) == 0);
            found = true;
            CHECK(store_room_exists(f.store, room, &found) == 0 && !found);
        }
        drop_out(&sync);
        m3_gate_clear(gate);
    }
    cap_reset(&cap);
    env_destroy(&e);
    fixture_destroy(&f);
}

static void test_async_muc_leave_all_sync_parity(void)
{
    fixture fs;
    fixture fa;
    muc_capture cs;
    muc_capture ca;
    muc_async_env e;
    mdg_out outs;
    mdg_out outa;
    size_t pending = 0;
    bool found = true;
    const char *shared = "m6parshared@conference.example.test";
    const char *locked = "m6parlocked@conference.example.test";
    const char *empty = "m6parempty@conference.example.test";

    memset(&fs, 0, sizeof fs);
    memset(&fa, 0, sizeof fa);
    memset(&cs, 0, sizeof cs);
    memset(&ca, 0, sizeof ca);
    memset(&e, 0, sizeof e);
    if (fixture_init(&fs) != 0 || fixture_init(&fa) != 0)
        return;
    m6_join_active_shared(&fs, shared, "n1", "n2");
    m6_join_active_shared(&fa, shared, "n1", "n2");
    join_ok(&fs, &fs.alice_r1, locked, "n1", &outs);
    drop_out(&outs);
    join_ok(&fa, &fa.alice_r1, locked, "n1", &outs);
    drop_out(&outs);
    join_ok(&fs, &fs.alice_r1, empty, "n1", &outs);
    drop_out(&outs);
    m6_activate(&fs, &fs.alice_r1, empty, 0);
    join_ok(&fa, &fa.alice_r1, empty, "n1", &outs);
    drop_out(&outs);
    m6_activate(&fa, &fa.alice_r1, empty, 0);
    if (env_init(&e, &fa, &ca) != 0) {
        fixture_destroy(&fs);
        fixture_destroy(&fa);
        return;
    }
    CHECK(mdg_muc_session_leave_all(&fs.muc, &fs.alice_r1, &outs) == 0);
    cap_append(&fs, &cs, &outs);
    drop_out(&outs);
    e.cap = &ca;
    e.current = &fa.alice_r1;
    CHECK(mdg_muc_async_leave_all(e.a, &fa.muc, &fa.alice_r1, 0, 0, &outa,
                                  &pending) == 0);
    CHECK(pending == 1);
    cap_append(&fa, &ca, &outa);
    drop_out(&outa);
    env_pump_done(&e, 5000);
    /* Sync locked leave emits destroy to leaver; async background omits it
     * (send_self=0); both emit the shared active-room unavailable to bob. */
    CHECK(cs.count == 2);
    CHECK(ca.count == 1);
    if (ca.count == 1) {
        CHECK_STR(ca.items[0].label, "bob");
        CHECK(cap_bytes_contains(&ca, 0, "unavailable"));
        CHECK(cap_bytes_contains(&ca, 0, shared));
    }
    if (cs.count == 2) {
        CHECK_STR(cs.items[0].label, "bob");
        CHECK(cs.items[0].len == ca.items[0].len);
        CHECK(memcmp(cs.items[0].bytes, ca.items[0].bytes,
                     ca.items[0].len) == 0);
        CHECK_STR(cs.items[1].label, "alice");
        CHECK(cap_bytes_contains(&cs, 1, "destroy"));
    }
    CHECK(mdg_muc_room_exists(&fs.muc, shared) == 1);
    CHECK(mdg_muc_room_exists(&fa.muc, shared) == 1);
    CHECK(mdg_muc_room_exists(&fs.muc, locked) == 0);
    CHECK(mdg_muc_room_exists(&fa.muc, locked) == 0);
    CHECK(mdg_muc_room_exists(&fs.muc, empty) == 0);
    CHECK(mdg_muc_room_exists(&fa.muc, empty) == 0);
    CHECK(store_room_exists(fs.store, locked, &found) == 0 && !found);
    found = true;
    CHECK(store_room_exists(fa.store, locked, &found) == 0 && !found);
    found = true;
    CHECK(store_room_exists(fs.store, empty, &found) == 0 && !found);
    found = true;
    CHECK(store_room_exists(fa.store, empty, &found) == 0 && !found);
    cap_reset(&cs);
    cap_reset(&ca);
    env_destroy(&e);
    fixture_destroy(&fs);
    fixture_destroy(&fa);
}


int main(void)
{
    if (xp_io_global_init() != 0) {
        fprintf(stderr, "mdg_muc: platform I/O init failed\n");
        return 1;
    }
    test_room_generation_and_deadline();
    test_reconfigure_single_tx_victim_empty();
    test_muc_shared_txn_helpers();
    test_muc_session_room_keys();
    test_async_muc_cfg_codec_roundtrip();
    test_async_muc_cfg_codec_corrupt();
    test_async_muc_config_parity();
    test_async_muc_config_rollback();
    test_async_muc_config_continuation_semantics();
    test_async_muc_m3_codecs();
    test_async_muc_join_leave_subject_parity();
    test_async_muc_m3_edges();
    test_async_muc_m3_codec_bounds();
    test_async_muc_m3_compensation_failure_and_duplicate();
    test_async_muc_m3_detached_current_and_superseded();
    test_async_muc_m3_join_variants();
    test_async_muc_m3_stale_generations();
    test_async_muc_groupchat_codec_roundtrip();
    test_async_muc_groupchat_codec_corrupt();
    test_async_muc_groupchat_txn_and_fanout_parity();
    test_async_muc_groupchat_rollback_hook();
    test_async_muc_groupchat_continuation_edges();
    test_async_muc_sweep_codec_roundtrip();
    test_async_muc_sweep_codec_corrupt();
    test_async_muc_sweep_txn_parity();
    test_async_muc_sweep_continuation_commit_only();
    test_async_muc_background_leave_codec_corrupt();
    test_async_muc_leave_all_sync_out();
    test_async_muc_leave_chain_background();
    test_async_muc_leave_chain_failures_and_global_key();
    test_async_muc_leave_all_sync_parity();
    test_room_view_and_visit();
    test_target_classification();
    test_restore_and_sweep();
    test_create_and_locked_refusal();
    test_join_order_and_whois();
    test_nick_change_leave_and_kick333();
    test_locked_room_leave_destroys();
    test_sweep_expiry_notifies_owner();
    test_session_leave_and_shutdown();
    test_session_end_locked_room_store_failure();
    test_config_defaults_and_instant();
    test_config_validation_and_reconfigure();
    test_groupchat_archive_and_mirrors();
    test_groupchat_plain_and_stripping();
    test_subject_changes();
    test_affiliation_lists_and_changes();
    test_admin_last_owner_batch_rejected();
    test_kick_ban_and_atomicity();
    test_voice_and_moderator_roles();
    test_room_mam_and_access();
    test_oversize_presence_and_iq();
    test_maxusers_none();
    test_corrupt_stored_config_defaults();
    test_moderation_jid_visibility();

    xp_io_global_cleanup();
    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_muc: all checks passed\n");
    return 0;
}
