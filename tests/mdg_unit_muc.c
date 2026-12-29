#include "mdg_muc.h"

#include "mdg_mam.h"
#include "mdg_registry.h"
#include "mdg_stanza.h"
#include "mdg_test_support.h"
#include "mdg_test_template.h"
#include "stanza_parser.h"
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

int main(void)
{
    test_target_classification();
    test_restore_and_sweep();
    test_create_and_locked_refusal();
    test_join_order_and_whois();
    test_nick_change_leave_and_kick333();
    test_locked_room_leave_destroys();
    test_sweep_expiry_notifies_owner();
    test_session_leave_and_shutdown();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_muc: all checks passed\n");
    return 0;
}
