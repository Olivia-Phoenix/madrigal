#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "mdg_presence.h"

#include "mdg_async.h"
#include "mdg_async_wire.h"
#include "mdg_auth.h"
#include "mdg_presence_async.h"
#include "mdg_registry.h"
#include "mdg_roster.h"
#include "mdg_stanza.h"
#include "mdg_test_support.h"
#include "mdg_test_template.h"
#include "mdg_thread.h"
#include "stanza_generator.h"
#include "stanza_parser.h"
#include "xmpp_i18n.h"
#include "xmpp_io.h"
#include "xmpp_persistence.h"
#include "xmpp_persistence_sqlite.h"
#include "xmpp_platform.h"

#include <stdbool.h>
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

/* ---- subscription transition tables ------------------------------------ */

static mdg_sub_bits bits_from_str(const char *s)
{
    mdg_sub_bits b;

    b.to = (unsigned char)(s[0] - '0');
    b.from = (unsigned char)(s[1] - '0');
    b.ask = (unsigned char)(s[2] - '0');
    b.pending_in = (unsigned char)(s[3] - '0');
    return b;
}

static void bits_to_str(mdg_sub_bits b, char out[5])
{
    out[0] = b.to ? '1' : '0';
    out[1] = b.from ? '1' : '0';
    out[2] = b.ask ? '1' : '0';
    out[3] = b.pending_in ? '1' : '0';
    out[4] = '\0';
}

static void check_bits(const char *name, const char *in, mdg_sub_bits got,
                       const char *expected)
{
    char actual[5];

    bits_to_str(got, actual);
    if (strcmp(actual, expected) != 0) {
        fprintf(stderr, "FAIL %s on %s: state %s, expected %s\n", name, in,
                actual, expected);
        g_failures++;
    }
}

typedef struct {
    const char *in;
    int route;
    const char *state;
} out_expect;

typedef struct {
    const char *in;
    int deliver;
    int auto_subscribed;
    const char *state;
} in_expect;

static const out_expect OUT_SUBSCRIBE[] = {
    {"0000", 1, "0010"}, {"0010", 1, "0010"}, {"0001", 1, "0011"},
    {"0011", 1, "0011"}, {"1000", 1, "1000"}, {"1001", 1, "1001"},
    {"0100", 1, "0110"}, {"0110", 1, "0110"}, {"1100", 1, "1100"},
    {"0101", 1, "0111"}, {"1010", 1, "1010"},
};

static const out_expect OUT_SUBSCRIBED[] = {
    {"0000", 0, "0000"}, {"0010", 0, "0010"}, {"0001", 1, "0100"},
    {"0011", 1, "0110"}, {"1000", 0, "1000"}, {"1001", 1, "1100"},
    {"0100", 0, "0100"}, {"0110", 0, "0110"}, {"1100", 0, "1100"},
    {"0101", 0, "0101"}, {"1010", 0, "1010"},
};

static const out_expect OUT_UNSUBSCRIBE[] = {
    {"0000", 1, "0000"}, {"0010", 1, "0000"}, {"0001", 1, "0001"},
    {"0011", 1, "0001"}, {"1000", 1, "0000"}, {"1001", 1, "0001"},
    {"0100", 1, "0100"}, {"0110", 1, "0100"}, {"1100", 1, "0100"},
    {"0101", 1, "0101"}, {"1010", 1, "0000"},
};

static const out_expect OUT_UNSUBSCRIBED[] = {
    {"0000", 0, "0000"}, {"0010", 0, "0010"}, {"0001", 1, "0000"},
    {"0011", 1, "0010"}, {"1000", 0, "1000"}, {"1001", 1, "1000"},
    {"0100", 1, "0000"}, {"0110", 1, "0010"}, {"1100", 1, "1000"},
    {"0101", 1, "0000"}, {"1010", 0, "1010"},
};

static const in_expect IN_SUBSCRIBE[] = {
    {"0000", 1, 0, "0001"}, {"0010", 1, 0, "0011"}, {"0001", 0, 0, "0001"},
    {"0011", 0, 0, "0011"}, {"1000", 1, 0, "1001"}, {"1001", 0, 0, "1001"},
    {"0100", 0, 1, "0100"}, {"0110", 0, 1, "0110"}, {"1100", 0, 1, "1100"},
    {"0101", 0, 1, "0101"}, {"1010", 1, 0, "1011"},
};

static const in_expect IN_SUBSCRIBED[] = {
    {"0000", 0, 0, "0000"}, {"0010", 1, 0, "1000"}, {"0001", 0, 0, "0001"},
    {"0011", 1, 0, "1001"}, {"1000", 0, 0, "1000"}, {"1001", 0, 0, "1001"},
    {"0100", 0, 0, "0100"}, {"0110", 1, 0, "1100"}, {"1100", 0, 0, "1100"},
    {"0101", 0, 0, "0101"}, {"1010", 0, 0, "1010"},
};

static const in_expect IN_UNSUBSCRIBE[] = {
    {"0000", 0, 0, "0000"}, {"0010", 0, 0, "0010"}, {"0001", 1, 0, "0000"},
    {"0011", 1, 0, "0010"}, {"1000", 0, 0, "1000"}, {"1001", 1, 0, "1000"},
    {"0100", 1, 0, "0000"}, {"0110", 1, 0, "0010"}, {"1100", 1, 0, "1000"},
    {"0101", 1, 0, "0000"}, {"1010", 0, 0, "1010"},
};

static const in_expect IN_UNSUBSCRIBED[] = {
    {"0000", 0, 0, "0000"}, {"0010", 1, 0, "0000"}, {"0001", 0, 0, "0001"},
    {"0011", 1, 0, "0001"}, {"1000", 1, 0, "0000"}, {"1001", 1, 0, "0001"},
    {"0100", 0, 0, "0100"}, {"0110", 1, 0, "0100"}, {"1100", 1, 0, "0100"},
    {"0101", 0, 0, "0101"}, {"1010", 1, 0, "0000"},
};

static void run_out_table(mdg_sub_kind kind, const char *name,
                          const out_expect *cases, size_t count)
{
    size_t i;

    for (i = 0; i < count; i++) {
        mdg_sub_bits in = bits_from_str(cases[i].in);
        mdg_sub_out_result r = mdg_sub_outbound(kind, in);

        if (r.route != cases[i].route) {
            fprintf(stderr, "FAIL %s on %s: route %d, expected %d\n", name,
                    cases[i].in, r.route, cases[i].route);
            g_failures++;
        }
        check_bits(name, cases[i].in, r.state, cases[i].state);
    }
}

static void run_in_table(mdg_sub_kind kind, const char *name,
                         const in_expect *cases, size_t count)
{
    size_t i;

    for (i = 0; i < count; i++) {
        mdg_sub_bits in = bits_from_str(cases[i].in);
        mdg_sub_in_result r = mdg_sub_inbound(kind, in);

        if (r.deliver != cases[i].deliver) {
            fprintf(stderr, "FAIL %s on %s: deliver %d, expected %d\n", name,
                    cases[i].in, r.deliver, cases[i].deliver);
            g_failures++;
        }
        if (r.auto_subscribed != cases[i].auto_subscribed) {
            fprintf(stderr,
                    "FAIL %s on %s: auto_subscribed %d, expected %d\n", name,
                    cases[i].in, r.auto_subscribed, cases[i].auto_subscribed);
            g_failures++;
        }
        check_bits(name, cases[i].in, r.state, cases[i].state);
    }
}

static void test_outbound_table(void)
{
    run_out_table(MDG_SUB_SUBSCRIBE, "outbound subscribe", OUT_SUBSCRIBE,
                  sizeof OUT_SUBSCRIBE / sizeof OUT_SUBSCRIBE[0]);
    run_out_table(MDG_SUB_SUBSCRIBED, "outbound subscribed", OUT_SUBSCRIBED,
                  sizeof OUT_SUBSCRIBED / sizeof OUT_SUBSCRIBED[0]);
    run_out_table(MDG_SUB_UNSUBSCRIBE, "outbound unsubscribe",
                  OUT_UNSUBSCRIBE,
                  sizeof OUT_UNSUBSCRIBE / sizeof OUT_UNSUBSCRIBE[0]);
    run_out_table(MDG_SUB_UNSUBSCRIBED, "outbound unsubscribed",
                  OUT_UNSUBSCRIBED,
                  sizeof OUT_UNSUBSCRIBED / sizeof OUT_UNSUBSCRIBED[0]);
}

static void test_inbound_table(void)
{
    run_in_table(MDG_SUB_SUBSCRIBE, "inbound subscribe", IN_SUBSCRIBE,
                 sizeof IN_SUBSCRIBE / sizeof IN_SUBSCRIBE[0]);
    run_in_table(MDG_SUB_SUBSCRIBED, "inbound subscribed", IN_SUBSCRIBED,
                 sizeof IN_SUBSCRIBED / sizeof IN_SUBSCRIBED[0]);
    run_in_table(MDG_SUB_UNSUBSCRIBE, "inbound unsubscribe", IN_UNSUBSCRIBE,
                 sizeof IN_UNSUBSCRIBE / sizeof IN_UNSUBSCRIBE[0]);
    run_in_table(MDG_SUB_UNSUBSCRIBED, "inbound unsubscribed",
                 IN_UNSUBSCRIBED,
                 sizeof IN_UNSUBSCRIBED / sizeof IN_UNSUBSCRIBED[0]);
}

/* ---- priority parsing -------------------------------------------------- */

typedef struct {
    int calls;
    int status;
    int value;
} prio_ctx;

static int prio_cb(void *ud, const sp_event *ev)
{
    prio_ctx *ctx = ud;

    if (ev->kind == SP_EV_ERROR) {
        return 0;
    }
    if ((ev->kind == SP_EV_STANZA || ev->kind == SP_EV_OTHER_TOP) &&
        ev->root) {
        if (ctx->calls == 0) {
            ctx->value = mdg_presence_parse_priority(ev->root);
            ctx->status = 0;
        }
        ctx->calls++;
    }
    return 0;
}

static int parse_priority(const char *stanza_xml, int *value)
{
    sp_parser *p;
    prio_ctx ctx;
    int ok = 0;

    memset(&ctx, 0, sizeof ctx);
    ctx.status = -1;
    p = sp_parser_create(prio_cb, &ctx);
    if (!p) {
        return -1;
    }
    if (sp_parser_feed(p, (const unsigned char *)STREAM_HDR,
                       strlen(STREAM_HDR)) == SP_FEED_OK &&
        sp_parser_feed(p, (const unsigned char *)stanza_xml,
                       strlen(stanza_xml)) == SP_FEED_OK &&
        ctx.calls == 1 && ctx.status == 0) {
        ok = 1;
        *value = ctx.value;
    }
    sp_parser_destroy(p);
    return ok ? 0 : -1;
}

static void check_priority(const char *xml, int expected)
{
    int value = -999;

    if (parse_priority(xml, &value) != 0) {
        fprintf(stderr, "FAIL priority parse for: %s\n", xml);
        g_failures++;
        return;
    }
    if (value != expected) {
        fprintf(stderr, "FAIL priority for %s: got %d, expected %d\n", xml,
                value, expected);
        g_failures++;
    }
}

static void test_priority(void)
{
    CHECK(mdg_presence_parse_priority(NULL) == 0);

    check_priority("<presence><priority>0</priority></presence>", 0);
    check_priority("<presence><priority>-1</priority></presence>", -1);
    check_priority("<presence><priority>127</priority></presence>", 127);
    check_priority("<presence><priority>-128</priority></presence>", -128);
    check_priority("<presence><priority>128</priority></presence>", 127);
    check_priority("<presence><priority>-129</priority></presence>", -128);
    check_priority("<presence><priority>200</priority></presence>", 127);
    check_priority("<presence><priority>-200</priority></presence>", -128);
    check_priority("<presence><priority>+5</priority></presence>", 5);
    check_priority("<presence><priority>-0</priority></presence>", 0);
    check_priority("<presence><priority>"
                   "9999999999999999999999999999999999999999"
                   "</priority></presence>", 127);
    check_priority("<presence><priority>"
                   "-9999999999999999999999999999999999999999"
                   "</priority></presence>", -128);
    check_priority("<presence><priority>"
                   "9999999999999999999999999999999999999999x"
                   "</priority></presence>", 0);
    check_priority("<presence><priority></priority></presence>", 0);
    check_priority("<presence><priority/></presence>", 0);
    check_priority("<presence><priority>+</priority></presence>", 0);
    check_priority("<presence><priority>-</priority></presence>", 0);
    check_priority("<presence><priority> 5</priority></presence>", 0);
    check_priority("<presence><priority>5 </priority></presence>", 0);
    check_priority("<presence><priority>abc</priority></presence>", 0);
    check_priority("<presence><priority>5+3</priority></presence>", 0);
    check_priority("<presence><priority>12 3</priority></presence>", 0);
    check_priority("<presence><priority>5<x xmlns='urn:x'/></priority>"
                   "</presence>", 0);
    check_priority("<presence/>", 0);
    check_priority("<presence><show>chat</show></presence>", 0);
    check_priority("<presence><priority>5</priority>"
                   "<priority>9</priority></presence>", 5);
    check_priority("<presence><priority>oops</priority>"
                   "<priority>9</priority></presence>", 0);
    check_priority("<presence><priority xmlns='jabber:server'>5</priority>"
                   "</presence>", 0);
    check_priority("<presence><priority xmlns='jabber:client'>5</priority>"
                   "</presence>", 5);
    check_priority("<presence><x xmlns='urn:x'><priority>5</priority></x>"
                   "</presence>", 0);
    check_priority("<presence><x xmlns='urn:x'/><priority>7</priority>"
                   "</presence>", 7);
}

/* ---- init / destroy ---------------------------------------------------- */

static void test_init_destroy(void)
{
    char dir[MDG_TEST_PATH_MAX];
    char db_path[MDG_TEST_PATH_MAX];
    xmp_persistence *store = NULL;
    xmp_error err;
    mdg_registry *reg = NULL;
    mdg_roster roster;
    mdg_presence presence;

    mdg_presence_destroy(NULL);

    memset(dir, 0, sizeof dir);
    CHECK(mdg_test_make_temp_dir(dir, sizeof dir) == 0);
    if (dir[0] == '\0') {
        return;
    }
    CHECK(mdg_test_path_join(db_path, sizeof db_path, dir,
                             "madrigal.sqlite") == 0);
    xmp_error_clear(&err);
    CHECK(xmp_sqlite_open(db_path, &store, &err) == XMP_OK);
    CHECK(store != NULL);
    reg = mdg_registry_create();
    CHECK(reg != NULL);
    if (store && reg) {
        memset(&roster, 0, sizeof roster);
        memset(&presence, 0x5a, sizeof presence);
        mdg_roster_init(&roster, store, reg, "example.test");
        mdg_presence_init(&presence, store, NULL, reg, &roster,
                          "example.test");
        CHECK(presence.store == store);
        CHECK(presence.auth_db == NULL);
        CHECK(presence.registry == reg);
        CHECK(presence.roster == &roster);
        CHECK(presence.local_domain != NULL &&
              strcmp(presence.local_domain, "example.test") == 0);
        CHECK(presence.states != NULL);
        CHECK(presence.gen_id == 1);
        mdg_presence_destroy(&presence);
        CHECK(presence.store == NULL);
        CHECK(presence.auth_db == NULL);
        CHECK(presence.registry == NULL);
        CHECK(presence.roster == NULL);
        CHECK(presence.local_domain == NULL);
        CHECK(presence.states == NULL);
        CHECK(presence.gen_id == 0);
        mdg_presence_destroy(&presence);
        mdg_presence_init(NULL, store, NULL, reg, &roster, "example.test");
    }
    mdg_registry_destroy(reg);
    if (store) {
        xmp_close(store);
    }
    mdg_test_remove_dir(dir);
}

/* ---- live presence fixture and helpers --------------------------------- */

#define STANZAS_NS "urn:ietf:params:xml:ns:xmpp-stanzas"

typedef struct {
    char dir[MDG_TEST_PATH_MAX];
    char db_path[MDG_TEST_PATH_MAX];
    char auth_path[MDG_TEST_PATH_MAX];
    xmp_persistence *store;
    xa_db *auth;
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
    mdg_presence presence;
    xp_io *loop;
    mdg_async *async;
    mdg_async_callbacks cb;
    size_t delivered_count;
    char *delivered_xml[16];
    mdg_conn_token delivered_conn[12];
} fixture;

static char *serialize_tree(const sg_node *tree);

static int seed_presence_accounts(xa_db *db, void *ctx)
{
    static const char *const jids[] = {
        "alice@example.test",
        "bob@example.test",
        "carol@example.test",
        "dave@example.test",
    };
    xa_error xa_err;
    char pw[MDG_RESOURCE_MAX];
    int64_t now = (int64_t)xp_wall_ms();
    size_t i;
    int ok = 1;

    (void)ctx;
    if (xi_opaque_prepare("adminpw", pw, sizeof pw) != XI_OK) {
        return -1;
    }
    xa_error_clear(&xa_err);
    if (xa_bootstrap(db, "admin@example.test", pw, now, &xa_err) != XA_OK) {
        ok = 0;
    }
    memset(pw, 0, sizeof pw);
    if (ok && xi_opaque_prepare("secret", pw, sizeof pw) != XI_OK) {
        ok = 0;
    }
    for (i = 0; ok && i < sizeof jids / sizeof jids[0]; i++) {
        xa_error_clear(&xa_err);
        if (xa_account_create(db, "admin@example.test", jids[i], NULL, pw,
                              now, &xa_err) != XA_OK) {
            ok = 0;
        }
    }
    memset(pw, 0, sizeof pw);
    if (ok) {
        xa_error_clear(&xa_err);
        if (xa_account_disable(db, "admin@example.test", "dave@example.test",
                               now + 1, &xa_err) != XA_OK) {
            ok = 0;
        }
    }
    return ok ? 0 : -1;
}

static void fixture_init(fixture *f)
{
    mdg_session *old = NULL;
    char err[512];
    xmp_error xerr;

    memset(f, 0, sizeof *f);
    if (mdg_test_make_temp_dir(f->dir, sizeof f->dir) != 0) {
        CHECK(0);
        return;
    }
    if (mdg_test_path_join(f->db_path, sizeof f->db_path, f->dir,
                           "madrigal.sqlite") != 0 ||
        mdg_test_path_join(f->auth_path, sizeof f->auth_path, f->dir,
                           "auth.sqlite") != 0) {
        CHECK(0);
        return;
    }
    if (mdg_test_template_persistence_copy("madrigal", f->db_path) != 0) {
        CHECK(0);
        return;
    }
    xmp_error_clear(&xerr);
    if (xmp_sqlite_open(f->db_path, &f->store, &xerr) != XMP_OK ||
        !f->store) {
        CHECK(0);
        return;
    }
    if (mdg_test_template_auth_copy("presence-unit", f->auth_path,
                                    seed_presence_accounts, NULL) != 0) {
        CHECK(0);
        return;
    }
    err[0] = '\0';
    if (mdg_auth_open(f->auth_path, &f->auth, err, sizeof err) != 0 ||
        !f->auth) {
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
    /* carol/r1 stays reserved unless a test activates it. */
    mdg_roster_init(&f->roster, f->store, f->reg, "example.test");
    mdg_presence_init(&f->presence, f->store, f->auth, f->reg, &f->roster,
                      "example.test");
    mdg_roster_set_presence(&f->roster, &f->presence);
}

static void fixture_destroy(fixture *f)
{
    size_t di;

    for (di = 0; di < 16; di++) {
        free(f->delivered_xml[di]);
        f->delivered_xml[di] = NULL;
    }
    if (f->async) {
        mdg_async_destroy(f->async);
        f->async = NULL;
    }
    if (f->loop) {
        xp_io_destroy(f->loop);
        f->loop = NULL;
    }
    mdg_presence_destroy(&f->presence);
    mdg_registry_destroy(f->reg);
    mdg_session_free(f->alice_r1);
    mdg_session_free(f->alice_r2);
    mdg_session_free(f->bob_r1);
    mdg_session_free(f->carol_r1);
    mdg_auth_close(f->auth);
    if (f->store) {
        xmp_close(f->store);
    }
    if (f->dir[0] != '\0') {
        mdg_test_remove_dir(f->dir);
    }
    memset(f, 0, sizeof *f);
}

typedef struct {
    mdg_presence *presence;
    const mdg_session *sender;
    mdg_out result;
    int status;
    int calls;
} pres_ctx;

static int pres_cb(void *ud, const sp_event *ev)
{
    pres_ctx *ctx = ud;

    if (ev->kind == SP_EV_ERROR) {
        return 0;
    }
    if ((ev->kind == SP_EV_STANZA || ev->kind == SP_EV_OTHER_TOP) &&
        ev->root) {
        if (ctx->calls == 0) {
            ctx->status = mdg_presence_handle(ctx->presence, ctx->sender,
                                              ev->root, &ctx->result);
        }
        ctx->calls++;
    }
    return 0;
}

static int presence_handle_with(mdg_presence *pr, const mdg_session *sender,
                                const char *xml, mdg_out *out)
{
    sp_parser *p;
    pres_ctx ctx;
    int ok = 0;

    memset(out, 0, sizeof *out);
    memset(&ctx, 0, sizeof ctx);
    ctx.presence = pr;
    ctx.sender = sender;
    ctx.status = -1;
    p = sp_parser_create(pres_cb, &ctx);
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

static int presence_handle_xml(fixture *f, const mdg_session *sender,
                               const char *xml, mdg_out *out)
{
    return presence_handle_with(&f->presence, sender, xml, out);
}

static void seed_item(fixture *f, const char *owner, const char *contact,
                      xmp_roster_subscription sub, int ask)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_item item;

    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f->store, &tx, &err) == XMP_OK);
    if (!tx) {
        return;
    }
    memset(&item, 0, sizeof item);
    CHECK(xmp_roster_set(tx, owner, contact, NULL, NULL, 0, &item, &err) ==
          XMP_OK);
    xmp_roster_item_free(&item);
    if (sub != XMP_ROSTER_NONE || ask) {
        CHECK(xmp_roster_set_state(tx, owner, contact, sub,
                                   ask ? true : false, &err) == XMP_OK);
    }
    CHECK(xmp_commit(tx, &err) == XMP_OK);
}

static void seed_pending(fixture *f, const char *owner, const char *contact,
                         int on)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    bool removed = false;

    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f->store, &tx, &err) == XMP_OK);
    if (!tx) {
        return;
    }
    if (on) {
        CHECK(xmp_roster_pending_add(tx, owner, contact, &err) == XMP_OK);
    } else {
        CHECK(xmp_roster_pending_remove(tx, owner, contact, &removed,
                                        &err) == XMP_OK);
    }
    CHECK(xmp_commit(tx, &err) == XMP_OK);
}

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

typedef struct {
    sp_node *tree;
    int calls;
    int status;
} sp_owned_ctx;

static int sp_owned_cb(void *ud, const sp_event *ev)
{
    sp_owned_ctx *ctx = ud;

    if (ev->kind == SP_EV_ERROR) {
        return 0;
    }
    if ((ev->kind == SP_EV_STANZA || ev->kind == SP_EV_OTHER_TOP) &&
        ev->root) {
        if (ctx->calls == 0) {
            if (mdg_sp_clone(ev->root, &ctx->tree) == MDG_SG_OK &&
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

static int parse_sp_owned(const char *xml, sp_node **out)
{
    sp_parser *p;
    sp_owned_ctx ctx;
    int ok = 0;

    *out = NULL;
    memset(&ctx, 0, sizeof ctx);
    ctx.status = -1;
    p = sp_parser_create(sp_owned_cb, &ctx);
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
        mdg_sp_free(ctx.tree);
        return -1;
    }
    *out = ctx.tree;
    return 0;
}

static sp_node *out_tree(const mdg_out_item *it)
{
    char *xml;
    sp_node *tree = NULL;

    if (!it || !it->stanza) {
        return NULL;
    }
    xml = serialize_tree(it->stanza);
    if (!xml) {
        return NULL;
    }
    if (parse_sp_owned(xml, &tree) != 0) {
        tree = NULL;
    }
    free(xml);
    return tree;
}

static const sp_node *child_named(const sp_node *n, const char *local)
{
    size_t i;

    if (!n) {
        return NULL;
    }
    for (i = 0; i < n->child_count; i++) {
        const sp_node *c = &n->children[i];

        if (c->local && strcmp(c->local, local) == 0) {
            return c;
        }
    }
    return NULL;
}

static const char *child_text(const sp_node *n, const char *local)
{
    const sp_node *c = child_named(n, local);

    return c && c->text ? c->text : NULL;
}

static void check_presence_attrs(const sp_node *t, const char *type,
                                 const char *from, const char *to,
                                 const char *id)
{
    CHECK(t != NULL);
    if (!t) {
        return;
    }
    CHECK_STR(t->ns, "jabber:client");
    CHECK_STR(t->local, "presence");
    if (type) {
        CHECK_STR(mdg_sp_attr(t, "type"), type);
    } else {
        CHECK(mdg_sp_attr(t, "type") == NULL);
    }
    if (from) {
        CHECK_STR(mdg_sp_attr(t, "from"), from);
    } else {
        CHECK(mdg_sp_attr(t, "from") == NULL);
    }
    if (to) {
        CHECK_STR(mdg_sp_attr(t, "to"), to);
    } else {
        CHECK(mdg_sp_attr(t, "to") == NULL);
    }
    if (id) {
        CHECK_STR(mdg_sp_attr(t, "id"), id);
    } else {
        CHECK(mdg_sp_attr(t, "id") == NULL);
    }
}

static void check_error_item(const mdg_out_item *it, const void *conn,
                             const char *type, const char *condition,
                             const char *from, const char *to,
                             const char *id)
{
    sp_node *t;

    CHECK(it->conn == conn);
    t = out_tree(it);
    CHECK(t != NULL);
    if (!t) {
        return;
    }
    check_presence_attrs(t, "error", from, to, id);
    CHECK(t->child_count == 1);
    if (t->child_count == 1) {
        const sp_node *e = &t->children[0];

        CHECK_STR(e->ns, "jabber:client");
        CHECK_STR(e->local, "error");
        CHECK_STR(mdg_sp_attr(e, "type"), type);
        CHECK(e->child_count == 1);
        if (e->child_count == 1) {
            const sp_node *c = &e->children[0];

            CHECK_STR(c->ns, STANZAS_NS);
            CHECK_STR(c->local, condition);
            CHECK(c->child_count == 0);
        }
    }
    mdg_sp_free(t);
}

static void check_generated_unavailable(const mdg_out_item *it,
                                        const void *conn, const char *from,
                                        const char *to)
{
    sp_node *t;

    CHECK(it->conn == conn);
    t = out_tree(it);
    CHECK(t != NULL);
    if (!t) {
        return;
    }
    check_presence_attrs(t, "unavailable", from, to, NULL);
    CHECK(t->child_count == 0);
    mdg_sp_free(t);
}

static void check_roster_push(const mdg_out_item *it, const void *conn,
                              const char *id, const char *from, const char *to,
                              const char *jid, const char *sub,
                              int expect_ask)
{
    sp_node *t;

    CHECK(it != NULL);
    if (!it) {
        return;
    }
    CHECK(it->conn == conn);
    t = out_tree(it);
    CHECK(t != NULL);
    if (!t) {
        return;
    }
    CHECK_STR(t->ns, "jabber:client");
    CHECK_STR(t->local, "iq");
    CHECK_STR(mdg_sp_attr(t, "type"), "set");
    CHECK_STR(mdg_sp_attr(t, "id"), id);
    CHECK_STR(mdg_sp_attr(t, "from"), from);
    CHECK_STR(mdg_sp_attr(t, "to"), to);
    CHECK(t->child_count == 1);
    if (t->child_count == 1) {
        const sp_node *q = &t->children[0];

        CHECK_STR(q->ns, "jabber:iq:roster");
        CHECK_STR(q->local, "query");
        CHECK(q->child_count == 1);
        if (q->child_count == 1) {
            const sp_node *item = &q->children[0];

            CHECK_STR(item->ns, "jabber:iq:roster");
            CHECK_STR(item->local, "item");
            CHECK_STR(mdg_sp_attr(item, "jid"), jid);
            CHECK_STR(mdg_sp_attr(item, "subscription"), sub);
            if (expect_ask) {
                CHECK_STR(mdg_sp_attr(item, "ask"), "subscribe");
            } else {
                CHECK(mdg_sp_attr(item, "ask") == NULL);
            }
        }
    }
    mdg_sp_free(t);
}

static void make_available(fixture *f, const mdg_session *session)
{
    mdg_out res;

    CHECK(presence_handle_xml(f, session, "<presence/>", &res) == 0);
    mdg_out_free(&res);
}

static void remove_item(fixture *f, const char *owner, const char *contact)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    bool removed = false;

    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f->store, &tx, &err) == XMP_OK);
    if (!tx) {
        return;
    }
    CHECK(xmp_roster_remove(tx, owner, contact, &removed, &err) == XMP_OK);
    CHECK(xmp_commit(tx, &err) == XMP_OK);
}

static void check_item_state(fixture *f, const char *owner, const char *contact,
                             int expect_found, xmp_roster_subscription sub,
                             int expect_ask)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_item item;
    bool found = false;

    memset(&item, 0, sizeof item);
    xmp_error_clear(&err);
    CHECK(xmp_read_begin(f->store, &tx, &err) == XMP_OK);
    if (!tx) {
        return;
    }
    CHECK(xmp_roster_get(tx, owner, contact, &item, &found, &err) == XMP_OK);
    xmp_rollback(tx);
    CHECK((int)found == expect_found);
    if (found && expect_found) {
        CHECK(item.subscription == sub);
        CHECK((item.ask_subscribe ? 1 : 0) == expect_ask);
    }
    xmp_roster_item_free(&item);
}

typedef struct {
    mdg_roster *roster;
    const mdg_session *sender;
    mdg_out result;
    int status;
    int calls;
} rost_ctx;

static int rost_cb(void *ud, const sp_event *ev)
{
    rost_ctx *ctx = ud;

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

static int roster_handle_xml(fixture *f, const mdg_session *sender,
                             const char *xml, mdg_out *out)
{
    sp_parser *p;
    rost_ctx ctx;
    int ok = 0;

    memset(out, 0, sizeof *out);
    memset(&ctx, 0, sizeof ctx);
    ctx.roster = &f->roster;
    ctx.sender = sender;
    ctx.status = -1;
    p = sp_parser_create(rost_cb, &ctx);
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

static long roster_item_count(fixture *f, const char *owner)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_items items;
    long count = -1;

    memset(&items, 0, sizeof items);
    xmp_error_clear(&err);
    if (xmp_read_begin(f->store, &tx, &err) != XMP_OK || !tx) {
        return -1;
    }
    if (xmp_roster_list(tx, owner, &items, &err) == XMP_OK) {
        count = (long)items.count;
    }
    xmp_rollback(tx);
    xmp_roster_items_free(&items);
    return count;
}

static long roster_item_len(fixture *f, const char *owner,
                            const char *contact)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_item item;
    xmp_roster_items list;
    bool found = false;
    sg_node *iq;
    long len = -1;

    memset(&item, 0, sizeof item);
    memset(&list, 0, sizeof list);
    xmp_error_clear(&err);
    if (xmp_read_begin(f->store, &tx, &err) != XMP_OK || !tx) {
        return -1;
    }
    if (xmp_roster_get(tx, owner, contact, &item, &found, &err) == XMP_OK &&
        found) {
        list.items = &item;
        list.count = 1;
        iq = mdg_roster_build_result(NULL, NULL, NULL, &list);
        if (iq && iq->child_count == 1) {
            sg_node *q = &((sg_node *)iq->children)[0];

            if (q->child_count == 1) {
                sg_node *inode = &((sg_node *)q->children)[0];
                char *s = serialize_tree(inode);

                if (s) {
                    len = (long)strlen(s);
                    free(s);
                }
            }
        }
        mdg_sg_free(iq);
    }
    xmp_rollback(tx);
    xmp_roster_item_free(&item);
    return len;
}

static long roster_query_len(fixture *f, const char *owner)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_items items;
    sg_node *iq;
    long len = -1;

    memset(&items, 0, sizeof items);
    xmp_error_clear(&err);
    if (xmp_read_begin(f->store, &tx, &err) != XMP_OK || !tx) {
        return -1;
    }
    if (xmp_roster_list(tx, owner, &items, &err) != XMP_OK) {
        xmp_rollback(tx);
        return -1;
    }
    xmp_rollback(tx);
    iq = mdg_roster_build_result(NULL, NULL, NULL, &items);
    xmp_roster_items_free(&items);
    if (iq && iq->child_count == 1) {
        sg_node *q = &((sg_node *)iq->children)[0];
        char *s = serialize_tree(q);

        if (s) {
            len = (long)strlen(s);
            free(s);
        }
    }
    mdg_sg_free(iq);
    return len;
}

static long pending_count(fixture *f, const char *owner)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_string_list list;
    long count = -1;

    memset(&list, 0, sizeof list);
    xmp_error_clear(&err);
    if (xmp_read_begin(f->store, &tx, &err) != XMP_OK || !tx) {
        return -1;
    }
    if (xmp_roster_pending_list(tx, owner, &list, &err) == XMP_OK) {
        count = (long)list.count;
    }
    xmp_rollback(tx);
    xmp_string_list_free(&list);
    return count;
}

static void check_pending(fixture *f, const char *owner, const char *contact,
                          int expect)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_string_list list;
    size_t i;
    int found = 0;

    memset(&list, 0, sizeof list);
    xmp_error_clear(&err);
    CHECK(xmp_read_begin(f->store, &tx, &err) == XMP_OK);
    if (!tx) {
        return;
    }
    CHECK(xmp_roster_pending_list(tx, owner, &list, &err) == XMP_OK);
    xmp_rollback(tx);
    for (i = 0; i < list.count; i++) {
        if (list.items[i] && strcmp(list.items[i], contact) == 0) {
            found = 1;
        }
    }
    CHECK(found == expect);
    xmp_string_list_free(&list);
}

static void set_item_raw(fixture *f, const char *owner, const char *contact,
                         const char *name, const char *const *groups,
                         size_t group_count)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_item stored;

    memset(&stored, 0, sizeof stored);
    xmp_error_clear(&err);
    CHECK(xmp_write_begin(f->store, &tx, &err) == XMP_OK);
    if (!tx) {
        return;
    }
    CHECK(xmp_roster_set(tx, owner, contact, name, groups, group_count,
                         &stored, &err) == XMP_OK);
    xmp_roster_item_free(&stored);
    CHECK(xmp_commit(tx, &err) == XMP_OK);
}

static char *make_fill_text(size_t len, char ch)
{
    char *s = malloc(len + 1);

    if (!s) {
        return NULL;
    }
    memset(s, ch, len);
    s[len] = '\0';
    return s;
}

static char *make_group_text(size_t index, size_t len)
{
    char *s = make_fill_text(len, 'a');
    char prefix[4];
    size_t plen;

    if (!s) {
        return NULL;
    }
    if (len >= 4) {
        plen = (size_t)snprintf(prefix, sizeof prefix, "g%02u",
                                (unsigned)(index % 100));
        memcpy(s, prefix, plen);
    } else {
        s[0] = (char)('A' + (int)(index % 26));
    }
    return s;
}

static void check_simple_presence(const mdg_out_item *it, const void *conn,
                                  const char *type, const char *from,
                                  const char *to, const char *id)
{
    sp_node *t;

    CHECK(it != NULL);
    if (!it) {
        return;
    }
    CHECK(it->conn == conn);
    t = out_tree(it);
    CHECK(t != NULL);
    if (!t) {
        return;
    }
    check_presence_attrs(t, type, from, to, id);
    CHECK(t->child_count == 0);
    mdg_sp_free(t);
}

static void check_roster_push_auto(const mdg_out_item *it, const void *conn,
                                   const char *from, const char *to,
                                   const char *jid, const char *sub,
                                   int expect_ask, char *id_out,
                                   size_t id_cap)
{
    sp_node *t;
    const char *id;

    CHECK(it != NULL);
    if (!it) {
        return;
    }
    CHECK(it->conn == conn);
    t = out_tree(it);
    CHECK(t != NULL);
    if (!t) {
        return;
    }
    CHECK_STR(t->ns, "jabber:client");
    CHECK_STR(t->local, "iq");
    CHECK_STR(mdg_sp_attr(t, "type"), "set");
    id = mdg_sp_attr(t, "id");
    CHECK(id != NULL && strncmp(id, "mdg-roster-push-", 16) == 0);
    if (id_out && id_cap > 0) {
        (void)snprintf(id_out, id_cap, "%s", id ? id : "");
    }
    CHECK_STR(mdg_sp_attr(t, "from"), from);
    CHECK_STR(mdg_sp_attr(t, "to"), to);
    CHECK(t->child_count == 1);
    if (t->child_count == 1) {
        const sp_node *q = &t->children[0];

        CHECK_STR(q->ns, "jabber:iq:roster");
        CHECK_STR(q->local, "query");
        CHECK(q->child_count == 1);
        if (q->child_count == 1) {
            const sp_node *item = &q->children[0];

            CHECK_STR(item->ns, "jabber:iq:roster");
            CHECK_STR(item->local, "item");
            CHECK_STR(mdg_sp_attr(item, "jid"), jid);
            CHECK_STR(mdg_sp_attr(item, "subscription"), sub);
            if (expect_ask) {
                CHECK_STR(mdg_sp_attr(item, "ask"), "subscribe");
            } else {
                CHECK(mdg_sp_attr(item, "ask") == NULL);
            }
        }
    }
    mdg_sp_free(t);
}

static void check_roster_result(const mdg_out_item *it, const void *conn,
                                const char *id, const char *from,
                                const char *to)
{
    sp_node *t;

    CHECK(it != NULL);
    if (!it) {
        return;
    }
    CHECK(it->conn == conn);
    t = out_tree(it);
    CHECK(t != NULL);
    if (!t) {
        return;
    }
    CHECK_STR(t->ns, "jabber:client");
    CHECK_STR(t->local, "iq");
    CHECK_STR(mdg_sp_attr(t, "type"), "result");
    if (id) {
        CHECK_STR(mdg_sp_attr(t, "id"), id);
    } else {
        CHECK(mdg_sp_attr(t, "id") == NULL);
    }
    CHECK_STR(mdg_sp_attr(t, "from"), from);
    CHECK_STR(mdg_sp_attr(t, "to"), to);
    CHECK(t->child_count == 1);
    if (t->child_count == 1) {
        const sp_node *q = &t->children[0];

        CHECK_STR(q->ns, "jabber:iq:roster");
        CHECK_STR(q->local, "query");
        CHECK(q->child_count == 0);
    }
    mdg_sp_free(t);
}

static void check_remove_error(const mdg_out_item *it, const void *conn,
                               const char *err_type, const char *condition,
                               const char *from, const char *to,
                               const char *id, const char *contact)
{
    sp_node *t;

    CHECK(it != NULL);
    if (!it) {
        return;
    }
    CHECK(it->conn == conn);
    t = out_tree(it);
    CHECK(t != NULL);
    if (!t) {
        return;
    }
    CHECK_STR(t->ns, "jabber:client");
    CHECK_STR(t->local, "iq");
    CHECK_STR(mdg_sp_attr(t, "type"), "error");
    CHECK_STR(mdg_sp_attr(t, "id"), id);
    CHECK_STR(mdg_sp_attr(t, "from"), from);
    CHECK_STR(mdg_sp_attr(t, "to"), to);
    CHECK(t->child_count == 2);
    if (t->child_count == 2) {
        const sp_node *q = &t->children[0];
        const sp_node *errn = &t->children[1];

        CHECK_STR(q->ns, "jabber:iq:roster");
        CHECK_STR(q->local, "query");
        CHECK(q->child_count == 1);
        if (q->child_count == 1) {
            const sp_node *item = &q->children[0];

            CHECK_STR(item->ns, "jabber:iq:roster");
            CHECK_STR(item->local, "item");
            CHECK_STR(mdg_sp_attr(item, "jid"), contact);
            CHECK_STR(mdg_sp_attr(item, "subscription"), "remove");
        }
        CHECK_STR(errn->ns, "jabber:client");
        CHECK_STR(errn->local, "error");
        CHECK_STR(mdg_sp_attr(errn, "type"), err_type);
        CHECK(errn->child_count == 1);
        if (errn->child_count == 1) {
            const sp_node *c = &errn->children[0];

            CHECK_STR(c->ns, STANZAS_NS);
            CHECK_STR(c->local, condition);
        }
    }
    mdg_sp_free(t);
}

static void check_alice_remove_pushes(const mdg_out_item *items,
                                      const fixture *f, const char *contact)
{
    char ids[2][48];
    size_t i;

    CHECK(items[0].conn == &f->conn_alice_r1 ||
          items[0].conn == &f->conn_alice_r2);
    CHECK(items[1].conn == &f->conn_alice_r1 ||
          items[1].conn == &f->conn_alice_r2);
    CHECK(items[0].conn != items[1].conn);
    for (i = 0; i < 2; i++) {
        const char *to = items[i].conn == &f->conn_alice_r1
                             ? "alice@example.test/r1"
                             : "alice@example.test/r2";

        check_roster_push_auto(&items[i], items[i].conn,
                               "alice@example.test", to, contact, "remove",
                               0, ids[i], sizeof ids[i]);
    }
    CHECK((strcmp(ids[0], "mdg-roster-push-1") == 0 &&
           strcmp(ids[1], "mdg-roster-push-2") == 0) ||
          (strcmp(ids[0], "mdg-roster-push-2") == 0 &&
           strcmp(ids[1], "mdg-roster-push-1") == 0));
}

/* Sets owner's item contact to `target_len` serialized bytes. Uses a
 * 1024-byte name and 7 groups (six full, one tuned). */
static void seed_item_with_len(fixture *f, const char *owner,
                               const char *contact, xmp_roster_subscription sub,
                               int ask, long target_len)
{
    char *groups[7];
    char *name;
    char *last;
    long base_len;
    long new_last;
    size_t i;

    seed_item(f, owner, contact, sub, ask);
    memset(groups, 0, sizeof groups);
    name = make_fill_text(1024, 'n');
    CHECK(name != NULL);
    groups[0] = make_fill_text(1024, 'a');
    groups[1] = make_fill_text(1024, 'b');
    groups[2] = make_fill_text(1024, 'c');
    groups[3] = make_fill_text(1024, 'd');
    groups[4] = make_fill_text(1024, 'e');
    groups[5] = make_fill_text(1024, 'f');
    last = make_fill_text(1, 'z');
    CHECK(last != NULL);
    groups[6] = last;
    set_item_raw(f, owner, contact, name,
                 (const char *const *)groups, 7);
    base_len = roster_item_len(f, owner, contact);
    CHECK(base_len > 0);
    new_last = 1 + (target_len - base_len);
    CHECK(new_last >= 1 && new_last <= 1024);
    if (new_last >= 1 && new_last <= 1024) {
        free(groups[6]);
        groups[6] = make_fill_text((size_t)new_last, 'z');
        CHECK(groups[6] != NULL);
        set_item_raw(f, owner, contact, name,
                     (const char *const *)groups, 7);
        CHECK(roster_item_len(f, owner, contact) == target_len);
    }
    for (i = 0; i < 7; i++) {
        free(groups[i]);
    }
    free(name);
}

/* Grow owner's roster query to fit within the query budget while leaving a
 * gap of 40 bytes, using items inside the item budget. */
static void fill_roster_near_query_budget(fixture *f, const char *owner)
{
    char *name;
    char *base_groups[4];
    char **groups = NULL;
    size_t i;
    long q;
    long target = (long)MDG_ROSTER_QUERY_XML_MAX - 40;
    size_t lo = 0;
    size_t hi = 7000;
    size_t best = 0;

    name = make_fill_text(1024, 'n');
    CHECK(name != NULL);
    for (i = 0; i < 4; i++) {
        base_groups[i] = make_group_text(i, 1024);
        CHECK(base_groups[i] != NULL);
    }
    for (i = 0; i < 5; i++) {
        char jid[48];

        (void)snprintf(jid, sizeof jid, "big%02u@example.test",
                       (unsigned)i);
        set_item_raw(f, owner, jid, name,
                     (const char *const *)base_groups, 4);
    }
    for (i = 0; i < 4; i++) {
        free(base_groups[i]);
    }
    set_item_raw(f, owner, "zfill@example.test", NULL, NULL, 0);
    q = roster_query_len(f, owner);
    CHECK(q > 0 && q < target);

    groups = calloc(64, sizeof *groups);
    CHECK(groups != NULL);
    if (groups) {
        while (lo <= hi) {
            size_t mid = lo + (hi - lo) / 2;
            size_t remaining = mid;
            size_t count = 0;
            long got;

            while (remaining > 0 && count < 64) {
                size_t len = remaining > 1024 ? 1024 : remaining;

                groups[count] = make_group_text(count, len);
                CHECK(groups[count] != NULL);
                remaining -= len;
                count++;
            }
            set_item_raw(f, owner, "zfill@example.test", NULL,
                         (const char *const *)groups, count);
            got = roster_query_len(f, owner);
            for (i = 0; i < count; i++) {
                free(groups[i]);
                groups[i] = NULL;
            }
            if (got >= 0 && got <= target) {
                best = mid;
                lo = mid + 1;
            } else {
                hi = mid - 1;
            }
        }
        /* Apply the chosen best size and verify. */
        {
            size_t remaining = best;
            size_t count = 0;

            while (remaining > 0 && count < 64) {
                size_t len = remaining > 1024 ? 1024 : remaining;

                groups[count] = make_group_text(count, len);
                CHECK(groups[count] != NULL);
                remaining -= len;
                count++;
            }
            set_item_raw(f, owner, "zfill@example.test", NULL,
                         (const char *const *)groups, count);
            for (i = 0; i < count; i++) {
                free(groups[i]);
            }
        }
        free(groups);
    }
    free(name);
    q = roster_query_len(f, owner);
    CHECK(q <= (long)MDG_ROSTER_QUERY_XML_MAX);
    CHECK(q >= (long)MDG_ROSTER_QUERY_XML_MAX - 60);
    CHECK(roster_item_len(f, owner, "zfill@example.test") <=
          (long)MDG_ROSTER_ITEM_XML_MAX);
    CHECK(roster_item_len(f, owner, "big00@example.test") <=
          (long)MDG_ROSTER_ITEM_XML_MAX);
}

/* Parse + normalize + serialize XML to its normalized byte length. */
typedef struct {
    const char *from;
    sg_node *tree;
    int calls;
    int status;
} norm_ctx;

static int norm_cb(void *ud, const sp_event *ev)
{
    norm_ctx *ctx = ud;

    if (ev->kind == SP_EV_ERROR) {
        return 0;
    }
    if ((ev->kind == SP_EV_STANZA || ev->kind == SP_EV_OTHER_TOP) &&
        ev->root) {
        if (ctx->calls == 0) {
            if (mdg_sg_copy_with(ev->root, ctx->from, NULL, &ctx->tree) ==
                    MDG_SG_OK &&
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

static long normalized_len(const char *from, const char *xml)
{
    sp_parser *p;
    norm_ctx ctx;
    long len = -1;

    memset(&ctx, 0, sizeof ctx);
    ctx.from = from;
    ctx.status = -1;
    p = sp_parser_create(norm_cb, &ctx);
    if (!p) {
        return -1;
    }
    if (sp_parser_feed(p, (const unsigned char *)STREAM_HDR,
                       strlen(STREAM_HDR)) == SP_FEED_OK &&
        sp_parser_feed(p, (const unsigned char *)xml, strlen(xml)) ==
            SP_FEED_OK &&
        ctx.calls == 1 && ctx.status == 0 && ctx.tree) {
        char *s = serialize_tree(ctx.tree);

        if (s) {
            len = (long)strlen(s);
            free(s);
        }
    }
    sp_parser_destroy(p);
    mdg_sg_free(ctx.tree);
    return len;
}

static char *build_status_xml(const char *id, size_t len)
{
    static const char suffix[] = "</status></presence>";
    size_t cap = strlen(id) + len + 64;
    char *xml = malloc(cap);
    int n;

    if (!xml) {
        return NULL;
    }
    n = snprintf(xml, cap, "<presence id='%s'><status>", id);
    if (n < 0 || (size_t)n >= cap || len == 0) {
        free(xml);
        return NULL;
    }
    memset(xml + n, 'a', len);
    n += (int)len;
    if ((size_t)n + sizeof suffix > cap) {
        free(xml);
        return NULL;
    }
    memcpy(xml + n, suffix, sizeof suffix);
    return xml;
}

/* ---- live presence tests ----------------------------------------------- */

static void test_initial_broadcast(void)
{
    fixture f;
    mdg_out res;
    sp_node *t;
    int i;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }

    seed_item(&f, "alice@example.test", "bob@example.test",
              XMP_ROSTER_BOTH, 0);
    seed_item(&f, "bob@example.test", "alice@example.test",
              XMP_ROSTER_BOTH, 0);
    seed_pending(&f, "alice@example.test", "carol@example.test", 1);

    /* bob/r1 initial: only its own echo. */
    CHECK(presence_handle_xml(&f, f.bob_r1,
                              "<presence><show>away</show></presence>",
                              &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f.conn_bob_r1);
        t = out_tree(&res.items[0]);
        CHECK(t != NULL);
        if (t) {
            check_presence_attrs(t, NULL, "bob@example.test/r1",
                                 "bob@example.test/r1", NULL);
            CHECK_STR(child_text(t, "show"), "away");
            CHECK(t->child_count == 1);
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&res);

    /* alice/r2 initial: bob's stored presence, pending re-delivery, own echo
     * and broadcast to subscribed contact bob. */
    CHECK(presence_handle_xml(&f, f.alice_r2,
                              "<presence><status>r2here</status></presence>",
                              &res) == 0);
    CHECK(res.count == 4);
    if (res.count == 4) {
        CHECK(res.items[0].conn == &f.conn_alice_r2);
        t = out_tree(&res.items[0]);
        if (t) {
            check_presence_attrs(t, NULL, "bob@example.test/r1",
                                 "alice@example.test/r2", NULL);
            CHECK_STR(child_text(t, "show"), "away");
        }
        mdg_sp_free(t);

        CHECK(res.items[1].conn == &f.conn_alice_r2);
        t = out_tree(&res.items[1]);
        if (t) {
            check_presence_attrs(t, "subscribe", "carol@example.test",
                                 "alice@example.test/r2", "mdg-presence-1");
            CHECK(t->child_count == 0);
        }
        mdg_sp_free(t);

        CHECK(res.items[2].conn == &f.conn_alice_r2);
        t = out_tree(&res.items[2]);
        if (t) {
            check_presence_attrs(t, NULL, "alice@example.test/r2",
                                 "alice@example.test/r2", NULL);
            CHECK_STR(child_text(t, "status"), "r2here");
        }
        mdg_sp_free(t);

        CHECK(res.items[3].conn == &f.conn_bob_r1);
        t = out_tree(&res.items[3]);
        if (t) {
            check_presence_attrs(t, NULL, "alice@example.test/r2",
                                 "bob@example.test", NULL);
            CHECK_STR(child_text(t, "status"), "r2here");
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&res);

    /* alice/r1 initial with show/status/priority/extension payload. */
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence id='p1'><show>chat</show><status>hi</status>"
              "<priority>5</priority><x:ext xmlns:x='urn:x'/></presence>",
              &res) == 0);
    CHECK(res.count == 6);
    if (res.count == 6) {
        int saw_r1 = 0;
        int saw_r2 = 0;
        int saw_bob = 0;

        /* 1: alice/r2's stored presence to alice/r1. */
        CHECK(res.items[0].conn == &f.conn_alice_r1);
        t = out_tree(&res.items[0]);
        if (t) {
            check_presence_attrs(t, NULL, "alice@example.test/r2",
                                 "alice@example.test/r1", NULL);
            CHECK_STR(child_text(t, "status"), "r2here");
        }
        mdg_sp_free(t);

        /* 2: bob/r1's stored presence to alice/r1. */
        CHECK(res.items[1].conn == &f.conn_alice_r1);
        t = out_tree(&res.items[1]);
        if (t) {
            check_presence_attrs(t, NULL, "bob@example.test/r1",
                                 "alice@example.test/r1", NULL);
            CHECK_STR(child_text(t, "show"), "away");
        }
        mdg_sp_free(t);

        /* 3: pending carol subscribe to alice/r1. */
        CHECK(res.items[2].conn == &f.conn_alice_r1);
        t = out_tree(&res.items[2]);
        if (t) {
            check_presence_attrs(t, "subscribe", "carol@example.test",
                                 "alice@example.test/r1", "mdg-presence-2");
            CHECK(t->child_count == 0);
        }
        mdg_sp_free(t);

        /* 4-6: own echo, copy to alice/r2, copy to bob/r1 as a set. */
        for (i = 3; i < 6; i++) {
            const char *to = NULL;
            const sp_node *ext;

            if (res.items[i].conn == &f.conn_alice_r1) {
                saw_r1++;
                to = "alice@example.test/r1";
            } else if (res.items[i].conn == &f.conn_alice_r2) {
                saw_r2++;
                to = "alice@example.test/r2";
            } else if (res.items[i].conn == &f.conn_bob_r1) {
                saw_bob++;
                to = "bob@example.test";
            } else {
                CHECK(0);
                continue;
            }
            t = out_tree(&res.items[i]);
            CHECK(t != NULL);
            if (t) {
                check_presence_attrs(t, NULL, "alice@example.test/r1", to,
                                     "p1");
                CHECK_STR(child_text(t, "show"), "chat");
                CHECK_STR(child_text(t, "status"), "hi");
                CHECK_STR(child_text(t, "priority"), "5");
                CHECK(t->child_count == 4);
                ext = child_named(t, "ext");
                CHECK(ext != NULL);
                if (ext) {
                    CHECK_STR(ext->ns, "urn:x");
                    CHECK_STR(ext->local, "ext");
                }
            }
            mdg_sp_free(t);
        }
        CHECK(saw_r1 == 1 && saw_r2 == 1 && saw_bob == 1);
    }
    mdg_out_free(&res);

    fixture_destroy(&f);
}

static void test_subsequent_broadcast(void)
{
    fixture f;
    mdg_out res;
    sp_node *t;
    int i;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    seed_item(&f, "alice@example.test", "bob@example.test",
              XMP_ROSTER_BOTH, 0);
    seed_item(&f, "bob@example.test", "alice@example.test",
              XMP_ROSTER_BOTH, 0);
    seed_pending(&f, "alice@example.test", "carol@example.test", 1);

    CHECK(presence_handle_xml(&f, f.bob_r1,
                              "<presence><show>away</show></presence>",
                              &res) == 0);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(&f, f.alice_r2,
                              "<presence><status>r2</status></presence>",
                              &res) == 0);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(&f, f.alice_r1, "<presence/>", &res) == 0);
    mdg_out_free(&res);

    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence><show>dnd</show></presence>",
                              &res) == 0);
    CHECK(res.count == 3);
    if (res.count == 3) {
        CHECK(res.items[2].conn == &f.conn_bob_r1);
        for (i = 0; i < 3; i++) {
            const char *to_expected;

            if (res.items[i].conn == &f.conn_alice_r1) {
                to_expected = "alice@example.test/r1";
            } else if (res.items[i].conn == &f.conn_alice_r2) {
                to_expected = "alice@example.test/r2";
            } else {
                CHECK(res.items[i].conn == &f.conn_bob_r1);
                to_expected = "bob@example.test";
            }
            t = out_tree(&res.items[i]);
            if (t) {
                check_presence_attrs(t, NULL, "alice@example.test/r1",
                                     to_expected, NULL);
                CHECK_STR(child_text(t, "show"), "dnd");
                CHECK(t->child_count == 1);
            }
            mdg_sp_free(t);
        }
    }
    mdg_out_free(&res);

    fixture_destroy(&f);
}

static void test_contact_not_subscribed(void)
{
    fixture f;
    mdg_out res;
    size_t i;
    int bob_out = 0;

    /* alice -> bob 'to' only: bob is not subscribed to alice's presence. */
    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    seed_item(&f, "alice@example.test", "bob@example.test",
              XMP_ROSTER_TO, 0);
    CHECK(presence_handle_xml(&f, f.bob_r1,
                              "<presence><show>away</show></presence>",
                              &res) == 0);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(&f, f.alice_r1, "<presence id='c1'/>",
                              &res) == 0);
    CHECK(res.count == 2);
    for (i = 0; i < res.count; i++) {
        if (res.items[i].conn == &f.conn_bob_r1) {
            bob_out++;
        }
    }
    CHECK(bob_out == 0);
    mdg_out_free(&res);
    fixture_destroy(&f);

    /* alice -> bob 'none' and a pending row on bob only: no broadcast. */
    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    seed_item(&f, "alice@example.test", "bob@example.test",
              XMP_ROSTER_NONE, 0);
    seed_pending(&f, "bob@example.test", "alice@example.test", 1);
    CHECK(presence_handle_xml(&f, f.bob_r1,
                              "<presence><show>away</show></presence>",
                              &res) == 0);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(&f, f.alice_r1, "<presence id='c2'/>",
                              &res) == 0);
    CHECK(res.count == 1);
    bob_out = 0;
    for (i = 0; i < res.count; i++) {
        if (res.items[i].conn == &f.conn_bob_r1) {
            bob_out++;
        }
    }
    CHECK(bob_out == 0);
    mdg_out_free(&res);
    fixture_destroy(&f);
}

static void test_unavailable_broadcast(void)
{
    fixture f;
    mdg_out res;
    sp_node *t;
    size_t i;
    int saw_r1 = 0;
    int saw_r2 = 0;
    int saw_bob = 0;
    int saw_carol = 0;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    mdg_session_activate(f.carol_r1);
    seed_item(&f, "alice@example.test", "bob@example.test",
              XMP_ROSTER_FROM, 0);
    seed_item(&f, "alice@example.test", "carol@example.test",
              XMP_ROSTER_FROM, 0);

    CHECK(presence_handle_xml(&f, f.bob_r1,
                              "<presence><show>away</show></presence>",
                              &res) == 0);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(&f, f.carol_r1,
                              "<presence><show>xa</show></presence>",
                              &res) == 0);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(&f, f.alice_r2,
                              "<presence><status>r2</status></presence>",
                              &res) == 0);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence><status>here</status></presence>",
                              &res) == 0);
    mdg_out_free(&res);

    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='unavailable'><status>bye</status></presence>",
              &res) == 0);
    CHECK(res.count == 4);
    if (res.count == 4) {
        CHECK(res.items[2].conn == &f.conn_bob_r1);
        CHECK(res.items[3].conn == &f.conn_carol_r1);
        for (i = 0; i < res.count; i++) {
            const char *to_expected = NULL;

            if (res.items[i].conn == &f.conn_alice_r1) {
                saw_r1++;
                to_expected = "alice@example.test/r1";
            } else if (res.items[i].conn == &f.conn_alice_r2) {
                saw_r2++;
                to_expected = "alice@example.test/r2";
            } else if (res.items[i].conn == &f.conn_bob_r1) {
                saw_bob++;
                to_expected = "bob@example.test";
            } else if (res.items[i].conn == &f.conn_carol_r1) {
                saw_carol++;
                to_expected = "carol@example.test";
            } else {
                CHECK(0);
                continue;
            }
            t = out_tree(&res.items[i]);
            if (t) {
                check_presence_attrs(t, "unavailable",
                                     "alice@example.test/r1", to_expected,
                                     NULL);
                CHECK_STR(child_text(t, "status"), "bye");
                CHECK(t->child_count == 1);
            }
            mdg_sp_free(t);
        }
        CHECK(saw_r1 == 1 && saw_r2 == 1 && saw_bob == 1 && saw_carol == 1);
    }
    mdg_out_free(&res);

    /* Second unavailable emits nothing. */
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='unavailable'><status>again</status></presence>",
              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);

    /* A later initial presence is initial again (peers' presence delivered). */
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence><status>back</status></presence>",
                              &res) == 0);
    CHECK(res.count == 5);
    if (res.count == 5) {
        CHECK(res.items[0].conn == &f.conn_alice_r1);
        t = out_tree(&res.items[0]);
        if (t) {
            check_presence_attrs(t, NULL, "alice@example.test/r2",
                                 "alice@example.test/r1", NULL);
            CHECK_STR(child_text(t, "status"), "r2");
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&res);

    fixture_destroy(&f);
}

static void test_unavailable_not_available(void)
{
    fixture f;
    mdg_out res;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    seed_item(&f, "alice@example.test", "bob@example.test",
              XMP_ROSTER_FROM, 0);
    CHECK(presence_handle_xml(&f, f.bob_r1,
                              "<presence><show>away</show></presence>",
                              &res) == 0);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(&f, f.alice_r2,
                              "<presence><status>r2</status></presence>",
                              &res) == 0);
    mdg_out_free(&res);

    /* alice/r1 was never available: no own/contact broadcast. */
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='unavailable'><status>bye</status></presence>",
              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);

    fixture_destroy(&f);
}

static void test_session_end(void)
{
    fixture f;
    mdg_out res;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    seed_item(&f, "alice@example.test", "bob@example.test",
              XMP_ROSTER_BOTH, 0);
    seed_item(&f, "bob@example.test", "alice@example.test",
              XMP_ROSTER_BOTH, 0);

    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence><status>a1</status></presence>",
                              &res) == 0);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(&f, f.alice_r2,
                              "<presence><status>a2</status></presence>",
                              &res) == 0);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(&f, f.bob_r1,
                              "<presence><status>b1</status></presence>",
                              &res) == 0);
    mdg_out_free(&res);

    memset(&res, 0, sizeof res);
    CHECK(mdg_presence_session_end(&f.presence, f.alice_r1, &res) == 0);
    CHECK(res.count == 2);
    if (res.count == 2) {
        check_generated_unavailable(&res.items[0], &f.conn_alice_r2,
                                    "alice@example.test/r1",
                                    "alice@example.test/r2");
        check_generated_unavailable(&res.items[1], &f.conn_bob_r1,
                                    "alice@example.test/r1",
                                    "bob@example.test");
    }
    mdg_out_free(&res);

    /* Idempotent: a second call emits nothing. */
    memset(&res, 0, sizeof res);
    CHECK(mdg_presence_session_end(&f.presence, f.alice_r1, &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);

    /* Unknown/never-available session emits nothing. */
    memset(&res, 0, sizeof res);
    CHECK(mdg_presence_session_end(&f.presence, f.carol_r1, &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);

    fixture_destroy(&f);
}

static void test_session_end_collection_failure_removes_entry(void)
{
    fixture f;
    mdg_out res;
    int available = 0;
    int priority = 0;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    seed_item(&f, "alice@example.test", "bob@example.test",
              XMP_ROSTER_BOTH, 0);
    seed_item(&f, "bob@example.test", "alice@example.test",
              XMP_ROSTER_BOTH, 0);
    CHECK(presence_handle_xml(&f, f.alice_r1, "<presence/>", &res) == 0);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(&f, f.bob_r1, "<presence/>", &res) == 0);
    mdg_out_free(&res);

    mdg_test_fail_presence_alloc_after(0);
    memset(&res, 0, sizeof res);
    CHECK(mdg_presence_session_end(&f.presence, f.alice_r1, &res) == -1);
    mdg_out_free(&res);
    CHECK(mdg_presence_session_status(&f.presence, f.alice_r1, &available,
                                      &priority) == 0);

    mdg_test_fail_presence_alloc_after(-1);
    memset(&res, 0, sizeof res);
    CHECK(mdg_presence_session_end(&f.presence, f.alice_r1, &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);

    fixture_destroy(&f);
}

static void test_session_end_supersession(void)
{
    fixture f;
    mdg_out res;
    mdg_session *repl = NULL;
    mdg_session *old = NULL;
    mdg_session *third = NULL;
    mdg_session *old2 = NULL;
    int conn_repl = 0;
    int conn_third = 0;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    seed_item(&f, "alice@example.test", "bob@example.test",
              XMP_ROSTER_BOTH, 0);
    seed_item(&f, "bob@example.test", "alice@example.test",
              XMP_ROSTER_BOTH, 0);

    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence><status>a1</status></presence>",
                              &res) == 0);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(&f, f.alice_r2,
                              "<presence><status>a2</status></presence>",
                              &res) == 0);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(&f, f.bob_r1,
                              "<presence><status>b1</status></presence>",
                              &res) == 0);
    mdg_out_free(&res);

    CHECK(mdg_registry_bind(f.reg, "alice", "example.test", "r1",
                            &conn_repl, NULL, NULL, &repl, &old) ==
          MDG_BIND_OK);
    CHECK(repl != NULL && old == f.alice_r1);
    if (!repl) {
        fixture_destroy(&f);
        return;
    }
    mdg_session_activate(repl);

    /* Replacement not yet available: old unavailable goes out to alice/r2
     * and bob/r1; replacement receives nothing. */
    memset(&res, 0, sizeof res);
    CHECK(mdg_presence_session_end(&f.presence, old, &res) == 0);
    CHECK(res.count == 2);
    if (res.count == 2) {
        check_generated_unavailable(&res.items[0], &f.conn_alice_r2,
                                    "alice@example.test/r1",
                                    "alice@example.test/r2");
        check_generated_unavailable(&res.items[1], &f.conn_bob_r1,
                                    "alice@example.test/r1",
                                    "bob@example.test");
        CHECK(res.items[0].conn != &conn_repl);
        CHECK(res.items[1].conn != &conn_repl);
    }
    if (res.count >= 1) {
        CHECK(res.items[0].conn != &conn_repl);
    }
    mdg_out_free(&res);
    mdg_session_free(old);
    f.alice_r1 = repl;

    /* Make the replacement available. */
    CHECK(presence_handle_xml(&f, repl,
                              "<presence><show>chat</show></presence>",
                              &res) == 0);
    CHECK(res.count >= 1);
    mdg_out_free(&res);

    /* Supersede again with a third session already available: the ending
     * replacement's unavailable is suppressed entirely. */
    CHECK(mdg_registry_bind(f.reg, "alice", "example.test", "r1",
                            &conn_third, NULL, NULL, &third, &old2) ==
          MDG_BIND_OK);
    CHECK(third != NULL && old2 == repl);
    if (!third) {
        fixture_destroy(&f);
        return;
    }
    mdg_session_activate(third);
    CHECK(presence_handle_xml(&f, third,
                              "<presence><show>dnd</show></presence>",
                              &res) == 0);
    mdg_out_free(&res);

    memset(&res, 0, sizeof res);
    CHECK(mdg_presence_session_end(&f.presence, repl, &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);
    mdg_session_free(repl);
    f.alice_r1 = third;

    fixture_destroy(&f);
}

static void test_from_rules(void)
{
    fixture f;
    mdg_out res;
    sp_node *t;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }

    /* Canonical-equal from with different case is accepted. */
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence from='ALICE@Example.Test/r1' id='f1'/>", &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f.conn_alice_r1);
        t = out_tree(&res.items[0]);
        if (t) {
            check_presence_attrs(t, NULL, "alice@example.test/r1",
                                 "alice@example.test/r1", "f1");
            CHECK(t->child_count == 0);
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&res);

    /* Bare own JID is not the sender's full JID. */
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence from='alice@example.test' id='f2'/>", &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_error_item(&res.items[0], &f.conn_alice_r1, "auth",
                         "not-authorized", "alice@example.test",
                         "alice@example.test/r1", "f2");
    }
    mdg_out_free(&res);

    /* Another resource of the same account is not the sender's full JID. */
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence from='alice@example.test/r2' id='f2b'/>", &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_error_item(&res.items[0], &f.conn_alice_r1, "auth",
                         "not-authorized", "alice@example.test",
                         "alice@example.test/r1", "f2b");
    }
    mdg_out_free(&res);

    /* Malformed from. */
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence from='bad@@x' id='f3'/>",
                              &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_error_item(&res.items[0], &f.conn_alice_r1, "modify",
                         "jid-malformed", "alice@example.test",
                         "alice@example.test/r1", "f3");
    }
    mdg_out_free(&res);

    /* type='error' is dropped silently. */
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence type='error' id='e1'/>", &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);

    /* Unknown type -> bad-request, id echoed. */
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence type='bogus' id='f5'/>", &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_error_item(&res.items[0], &f.conn_alice_r1, "modify",
                         "bad-request", "alice@example.test",
                         "alice@example.test/r1", "f5");
    }
    mdg_out_free(&res);

    /* Unknown type without id: error has no id attribute. */
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence type='bogus'/>", &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_error_item(&res.items[0], &f.conn_alice_r1, "modify",
                         "bad-request", "alice@example.test",
                         "alice@example.test/r1", NULL);
    }
    mdg_out_free(&res);

    /* from domain case variant accepted too. */
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence from='alice@EXAMPLE.TEST/r1' id='f6'/>", &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f.conn_alice_r1);
        t = out_tree(&res.items[0]);
        if (t) {
            check_presence_attrs(t, NULL, "alice@example.test/r1",
                                 "alice@example.test/r1", "f6");
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&res);

    /* NULL arguments are the only -1 returns. */
    {
        sp_node dummy;

        memset(&dummy, 0, sizeof dummy);
        dummy.local = "presence";
        dummy.ns = "jabber:client";
        dummy.text = "";
        memset(&res, 0, sizeof res);
        CHECK(mdg_presence_handle(NULL, f.alice_r1, &dummy, &res) == -1);
        CHECK(mdg_presence_handle(&f.presence, NULL, &dummy, &res) == -1);
        CHECK(mdg_presence_handle(&f.presence, f.alice_r1, NULL, &res) == -1);
        CHECK(mdg_presence_handle(&f.presence, f.alice_r1, &dummy, NULL) ==
              -1);
        CHECK(mdg_presence_session_end(NULL, f.alice_r1, &res) == -1);
        CHECK(mdg_presence_session_end(&f.presence, NULL, &res) == -1);
        CHECK(mdg_presence_session_end(&f.presence, f.alice_r1, NULL) == -1);
        mdg_out_free(&res);
    }

    fixture_destroy(&f);
}

static void test_budget_and_store_failure(void)
{
    fixture f;
    mdg_presence bad;
    mdg_out res;
    sp_node *t;
    const char *base = "<presence id='b1'><status>a</status></presence>";
    long base_len;
    long over_total = (long)MDG_PRESENCE_XML_MAX + 1;
    long under_total = (long)MDG_PRESENCE_XML_MAX - 1;
    char *xml;
    size_t i;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    /* Peer alice/r2 available so a later initial presence has an extra. */
    CHECK(presence_handle_xml(&f, f.alice_r2,
                              "<presence><status>r2</status></presence>",
                              &res) == 0);
    mdg_out_free(&res);

    base_len = normalized_len(f.alice_r1->full, base);
    CHECK(base_len > 0 && base_len < under_total);
    if (base_len > 0 && base_len < under_total) {
        size_t over_len = (size_t)(over_total - base_len + 1);

        xml = build_status_xml("b1", over_len);
        CHECK(xml != NULL);
        if (xml) {
            CHECK(presence_handle_xml(&f, f.alice_r1, xml, &res) == 0);
            CHECK(res.count == 1);
            if (res.count == 1) {
                check_error_item(&res.items[0], &f.conn_alice_r1, "cancel",
                                 "resource-constraint", "alice@example.test",
                                 "alice@example.test/r1", "b1");
            }
            mdg_out_free(&res);
            free(xml);
        }
    }

    /* Rejected over-budget stanza left the entry unavailable: the next valid
     * presence is still initial and gets alice/r2's stored presence. */
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence id='ok'><status>ok</status></presence>",
                              &res) == 0);
    CHECK(res.count == 3);
    if (res.count == 3) {
        CHECK(res.items[0].conn == &f.conn_alice_r1);
        t = out_tree(&res.items[0]);
        if (t) {
            check_presence_attrs(t, NULL, "alice@example.test/r2",
                                 "alice@example.test/r1", NULL);
            CHECK_STR(child_text(t, "status"), "r2");
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&res);

    /* Just-under-budget stanza is accepted (subsequent broadcast). */
    if (base_len > 0 && base_len < under_total) {
        size_t under_len = (size_t)(under_total - base_len + 1);

        xml = build_status_xml("b0", under_len);
        CHECK(xml != NULL);
        if (xml) {
            CHECK(presence_handle_xml(&f, f.alice_r1, xml, &res) == 0);
            CHECK(res.count == 2);
            for (i = 0; i < res.count; i++) {
                const char *to = (res.items[i].conn == &f.conn_alice_r1)
                                     ? "alice@example.test/r1"
                                     : "alice@example.test/r2";

                CHECK(res.items[i].conn == &f.conn_alice_r1 ||
                      res.items[i].conn == &f.conn_alice_r2);
                t = out_tree(&res.items[i]);
                if (t) {
                    check_presence_attrs(t, NULL, "alice@example.test/r1",
                                         to, "b0");
                    CHECK(child_text(t, "status") != NULL &&
                          strlen(child_text(t, "status")) == under_len);
                }
                mdg_sp_free(t);
            }
            mdg_out_free(&res);
            free(xml);
        }
    }

    /* Scratch presence with store == NULL: store failure error, no entry. */
    mdg_presence_init(&bad, NULL, f.auth, f.reg, &f.roster, "example.test");
    CHECK(presence_handle_with(&bad, f.alice_r1, "<presence/>", &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_error_item(&res.items[0], &f.conn_alice_r1, "wait",
                         "internal-server-error", "alice@example.test",
                         "alice@example.test/r1", NULL);
    }
    mdg_out_free(&res);
    memset(&res, 0, sizeof res);
    CHECK(mdg_presence_session_end(&bad, f.alice_r1, &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);
    mdg_presence_destroy(&bad);

    /* Session-end roster-read failure: own-resource only, not contacts. */
    seed_item(&f, "alice@example.test", "bob@example.test",
              XMP_ROSTER_BOTH, 0);
    CHECK(presence_handle_xml(&f, f.bob_r1,
                              "<presence><show>away</show></presence>",
                              &res) == 0);
    mdg_out_free(&res);
    f.presence.store = NULL;
    memset(&res, 0, sizeof res);
    CHECK(mdg_presence_session_end(&f.presence, f.alice_r1, &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_generated_unavailable(&res.items[0], &f.conn_alice_r2,
                                    "alice@example.test/r1",
                                    "alice@example.test/r2");
    }
    mdg_out_free(&res);
    memset(&res, 0, sizeof res);
    CHECK(mdg_presence_session_end(&f.presence, f.alice_r1, &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);
    f.presence.store = f.store;

    fixture_destroy(&f);
}

/* ---- directed presence and probe tests --------------------------------- */

static void test_directed_available_unavailable(void)
{
    fixture f;
    mdg_out res;
    sp_node *t = NULL;
    size_t i;

    /* Part A: directed bare/full delivery, no stray broadcast, session end. */
    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.alice_r2);
    mdg_session_activate(f.carol_r1);
    make_available(&f, f.carol_r1);
    make_available(&f, f.bob_r1);

    /* alice/r1 is not available yet: directed available to carol bare. */
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence to='carol@example.test'><show>away</show></presence>",
              &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f.conn_carol_r1);
        t = out_tree(&res.items[0]);
        CHECK(t != NULL);
        if (t) {
            check_presence_attrs(t, NULL, "alice@example.test/r1",
                                 "carol@example.test", NULL);
            CHECK_STR(child_text(t, "show"), "away");
            CHECK(t->child_count == 1);
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&res);

    /* Directed full JID to bob/r1 only. */
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence to='bob@example.test/r1'><status>hi</status>"
              "</presence>", &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f.conn_bob_r1);
        t = out_tree(&res.items[0]);
        CHECK(t != NULL);
        if (t) {
            check_presence_attrs(t, NULL, "alice@example.test/r1",
                                 "bob@example.test/r1", NULL);
            CHECK_STR(child_text(t, "status"), "hi");
            CHECK(t->child_count == 1);
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&res);

    /* alice/r1 initial broadcast: r2's stored presence to r1, own echo and
     * copy to r2; carol/bob get nothing. */
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence><show>chat</show></presence>",
                              &res) == 0);
    CHECK(res.count == 3);
    if (res.count == 3) {
        int saw_r1 = 0, saw_r2 = 0, saw_other = 0;

        for (i = 0; i < res.count; i++) {
            t = out_tree(&res.items[i]);
            if (res.items[i].conn == &f.conn_alice_r1) {
                saw_r1++;
                if (t && strcmp(child_text(t, "show") ? child_text(t, "show")
                                                      : "",
                                "chat") == 0) {
                    check_presence_attrs(t, NULL, "alice@example.test/r1",
                                         "alice@example.test/r1", NULL);
                    CHECK_STR(child_text(t, "show"), "chat");
                } else if (t) {
                    check_presence_attrs(t, NULL, "alice@example.test/r2",
                                         "alice@example.test/r1", NULL);
                }
            } else if (res.items[i].conn == &f.conn_alice_r2) {
                saw_r2++;
                if (t) {
                    check_presence_attrs(t, NULL, "alice@example.test/r1",
                                         "alice@example.test/r2", NULL);
                    CHECK_STR(child_text(t, "show"), "chat");
                }
            } else {
                saw_other++;
            }
            mdg_sp_free(t);
        }
        CHECK(saw_r1 == 2 && saw_r2 == 1 && saw_other == 0);
    }
    mdg_out_free(&res);

    /* Session end: alice/r2 (own) + carol bare + bob full; each once. */
    memset(&res, 0, sizeof res);
    CHECK(mdg_presence_session_end(&f.presence, f.alice_r1, &res) == 0);
    CHECK(res.count == 3);
    if (res.count == 3) {
        int saw_r2 = 0, saw_carol = 0, saw_bob = 0, saw_other = 0;

        for (i = 0; i < res.count; i++) {
            if (res.items[i].conn == &f.conn_alice_r2) {
                saw_r2++;
                check_generated_unavailable(&res.items[i],
                                            &f.conn_alice_r2,
                                            "alice@example.test/r1",
                                            "alice@example.test/r2");
            } else if (res.items[i].conn == &f.conn_carol_r1) {
                saw_carol++;
                check_generated_unavailable(&res.items[i],
                                            &f.conn_carol_r1,
                                            "alice@example.test/r1",
                                            "carol@example.test");
            } else if (res.items[i].conn == &f.conn_bob_r1) {
                saw_bob++;
                check_generated_unavailable(&res.items[i],
                                            &f.conn_bob_r1,
                                            "alice@example.test/r1",
                                            "bob@example.test/r1");
            } else {
                saw_other++;
            }
        }
        CHECK(saw_r2 == 1 && saw_carol == 1 && saw_bob == 1 &&
              saw_other == 0);
    }
    mdg_out_free(&res);
    fixture_destroy(&f);

    /* Part B: directed unavailable delivers and removes the directed entry. */
    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    mdg_session_activate(f.carol_r1);
    make_available(&f, f.carol_r1);
    make_available(&f, f.bob_r1);
    make_available(&f, f.alice_r1);
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence to='carol@example.test'/>",
                              &res) == 0);
    CHECK(res.count == 1);
    mdg_out_free(&res);
    /* Repeating the same target delivers again and does not duplicate the
     * recorded entry. */
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence to='carol@example.test'/>",
                              &res) == 0);
    CHECK(res.count == 1);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence to='bob@example.test/r1'/>",
                              &res) == 0);
    CHECK(res.count == 1);
    mdg_out_free(&res);

    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='unavailable' to='carol@example.test'>"
              "<status>bye</status></presence>", &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f.conn_carol_r1);
        t = out_tree(&res.items[0]);
        CHECK(t != NULL);
        if (t) {
            check_presence_attrs(t, "unavailable", "alice@example.test/r1",
                                 "carol@example.test", NULL);
            CHECK_STR(child_text(t, "status"), "bye");
            CHECK(t->child_count == 1);
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&res);

    /* carol was removed from the list: session end sends only to bob. */
    memset(&res, 0, sizeof res);
    CHECK(mdg_presence_session_end(&f.presence, f.alice_r1, &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_generated_unavailable(&res.items[0], &f.conn_bob_r1,
                                    "alice@example.test/r1",
                                    "bob@example.test/r1");
    }
    mdg_out_free(&res);

    /* Directed unavailable still delivers even if target not recorded. */
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='unavailable' to='carol@example.test'>"
              "<status>again</status></presence>", &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f.conn_carol_r1);
        t = out_tree(&res.items[0]);
        if (t) {
            check_presence_attrs(t, "unavailable", "alice@example.test/r1",
                                 "carol@example.test", NULL);
            CHECK_STR(child_text(t, "status"), "again");
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&res);
    fixture_destroy(&f);

    /* Part C1: bare unavailable removes only the bare directed entry. */
    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    mdg_session_activate(f.carol_r1);
    make_available(&f, f.carol_r1);
    make_available(&f, f.alice_r1);
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence to='carol@example.test'/>",
                              &res) == 0);
    CHECK(res.count == 1);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence to='carol@example.test/r1'/>",
                              &res) == 0);
    CHECK(res.count == 1);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='unavailable' to='carol@example.test'/>",
              &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f.conn_carol_r1);
        t = out_tree(&res.items[0]);
        if (t) {
            check_presence_attrs(t, "unavailable", "alice@example.test/r1",
                                 "carol@example.test", NULL);
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&res);
    memset(&res, 0, sizeof res);
    CHECK(mdg_presence_session_end(&f.presence, f.alice_r1, &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_generated_unavailable(&res.items[0], &f.conn_carol_r1,
                                    "alice@example.test/r1",
                                    "carol@example.test/r1");
    }
    mdg_out_free(&res);
    fixture_destroy(&f);

    /* Part C2: full unavailable removes only the full directed entry. */
    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    mdg_session_activate(f.carol_r1);
    make_available(&f, f.carol_r1);
    make_available(&f, f.alice_r1);
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence to='carol@example.test'/>",
                              &res) == 0);
    CHECK(res.count == 1);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence to='carol@example.test/r1'/>",
                              &res) == 0);
    CHECK(res.count == 1);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='unavailable' to='carol@example.test/r1'/>",
              &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f.conn_carol_r1);
        t = out_tree(&res.items[0]);
        if (t) {
            check_presence_attrs(t, "unavailable", "alice@example.test/r1",
                                 "carol@example.test/r1", NULL);
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&res);
    memset(&res, 0, sizeof res);
    CHECK(mdg_presence_session_end(&f.presence, f.alice_r1, &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_generated_unavailable(&res.items[0], &f.conn_carol_r1,
                                    "alice@example.test/r1",
                                    "carol@example.test");
    }
    mdg_out_free(&res);
    fixture_destroy(&f);

    /* Part D1: never-available sender: client unavailable goes only to
     * recorded directed targets. */
    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    seed_item(&f, "alice@example.test", "bob@example.test",
              XMP_ROSTER_FROM, 0);
    mdg_session_activate(f.carol_r1);
    make_available(&f, f.carol_r1);
    make_available(&f, f.bob_r1);
    make_available(&f, f.alice_r2);
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence to='carol@example.test'/>",
                              &res) == 0);
    CHECK(res.count == 1);
    mdg_out_free(&res);

    /* Never-available sender with directed targets: no roster read is needed
     * even with store NULL, and only the directed target is delivered. */
    f.presence.store = NULL;
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='unavailable'><status>gone</status></presence>",
              &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f.conn_carol_r1);
        t = out_tree(&res.items[0]);
        if (t) {
            check_presence_attrs(t, "unavailable", "alice@example.test/r1",
                                 "carol@example.test", NULL);
            CHECK_STR(child_text(t, "status"), "gone");
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&res);

    /* Now neither available nor directed: early-return before any roster
     * read (store NULL would otherwise produce an internal-server-error). */
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='unavailable'><status>again</status></presence>",
              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);
    f.presence.store = f.store;
    fixture_destroy(&f);

    /* Part D2: session end for a never-available sender with a directed
     * target emits only to that target. */
    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    seed_item(&f, "alice@example.test", "bob@example.test",
              XMP_ROSTER_FROM, 0);
    mdg_session_activate(f.carol_r1);
    make_available(&f, f.carol_r1);
    make_available(&f, f.bob_r1);
    make_available(&f, f.alice_r2);
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence to='carol@example.test'/>",
                              &res) == 0);
    CHECK(res.count == 1);
    mdg_out_free(&res);
    memset(&res, 0, sizeof res);
    CHECK(mdg_presence_session_end(&f.presence, f.alice_r1, &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_generated_unavailable(&res.items[0], &f.conn_carol_r1,
                                    "alice@example.test/r1",
                                    "carol@example.test");
    }
    mdg_out_free(&res);
    fixture_destroy(&f);

    /* Part E: directed target also a contact recipient: contact bare wins
     * and the session gets one stanza. */
    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    seed_item(&f, "alice@example.test", "bob@example.test",
              XMP_ROSTER_FROM, 0);
    make_available(&f, f.bob_r1);
    make_available(&f, f.alice_r1);
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence to='bob@example.test/r1'/>",
                              &res) == 0);
    CHECK(res.count == 1);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='unavailable'><status>bye</status></presence>",
              &res) == 0);
    CHECK(res.count == 2);
    if (res.count == 2) {
        int saw_r1 = 0, saw_bob = 0, saw_other = 0;

        for (i = 0; i < res.count; i++) {
            if (res.items[i].conn == &f.conn_alice_r1) {
                saw_r1++;
            } else if (res.items[i].conn == &f.conn_bob_r1) {
                saw_bob++;
                t = out_tree(&res.items[i]);
                if (t) {
                    check_presence_attrs(t, "unavailable",
                                         "alice@example.test/r1",
                                         "bob@example.test", NULL);
                    CHECK_STR(child_text(t, "status"), "bye");
                }
                mdg_sp_free(t);
            } else {
                saw_other++;
            }
        }
        CHECK(saw_r1 == 1 && saw_bob == 1 && saw_other == 0);
    }
    mdg_out_free(&res);
    fixture_destroy(&f);
}

static void test_directed_self(void)
{
    fixture f;
    mdg_out res;
    sp_node *t = NULL;
    size_t i;

    /* Own bare directed available reaches both own resources, not recorded. */
    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.alice_r1);
    make_available(&f, f.alice_r2);
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence to='alice@example.test'><show>away</show>"
              "</presence>", &res) == 0);
    CHECK(res.count == 2);
    if (res.count == 2) {
        int saw_r1 = 0, saw_r2 = 0;

        for (i = 0; i < res.count; i++) {
            t = out_tree(&res.items[i]);
            if (res.items[i].conn == &f.conn_alice_r1) {
                saw_r1++;
            } else if (res.items[i].conn == &f.conn_alice_r2) {
                saw_r2++;
            }
            if (t) {
                check_presence_attrs(t, NULL, "alice@example.test/r1",
                                     "alice@example.test", NULL);
                CHECK_STR(child_text(t, "show"), "away");
            }
            mdg_sp_free(t);
        }
        CHECK(saw_r1 == 1 && saw_r2 == 1);
    }
    mdg_out_free(&res);

    /* Own full directed available targets only the matching resource. */
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence to='alice@example.test/r2'><status>s</status>"
              "</presence>", &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f.conn_alice_r2);
        t = out_tree(&res.items[0]);
        if (t) {
            check_presence_attrs(t, NULL, "alice@example.test/r1",
                                 "alice@example.test/r2", NULL);
            CHECK_STR(child_text(t, "status"), "s");
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&res);

    /* Nothing was recorded: session end emits one unavailable to r2. */
    memset(&res, 0, sizeof res);
    CHECK(mdg_presence_session_end(&f.presence, f.alice_r1, &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_generated_unavailable(&res.items[0], &f.conn_alice_r2,
                                    "alice@example.test/r1",
                                    "alice@example.test/r2");
    }
    mdg_out_free(&res);
    fixture_destroy(&f);

    /* Directed unavailable to own bare reaches both; full targets only the
     * matching available session. */
    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.alice_r1);
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence to='alice@example.test/r2'/>",
                              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);
    make_available(&f, f.alice_r2);
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence to='alice@example.test/r2'/>",
                              &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f.conn_alice_r2);
        t = out_tree(&res.items[0]);
        if (t) {
            check_presence_attrs(t, NULL, "alice@example.test/r1",
                                 "alice@example.test/r2", NULL);
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&res);

    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence to='alice@example.test' type='unavailable'>"
              "<status>x</status></presence>", &res) == 0);
    CHECK(res.count == 2);
    if (res.count == 2) {
        int saw_r1 = 0, saw_r2 = 0;

        for (i = 0; i < res.count; i++) {
            t = out_tree(&res.items[i]);
            if (res.items[i].conn == &f.conn_alice_r1) {
                saw_r1++;
            } else if (res.items[i].conn == &f.conn_alice_r2) {
                saw_r2++;
            }
            if (t) {
                check_presence_attrs(t, "unavailable", "alice@example.test/r1",
                                     "alice@example.test", NULL);
                CHECK_STR(child_text(t, "status"), "x");
            }
            mdg_sp_free(t);
        }
        CHECK(saw_r1 == 1 && saw_r2 == 1);
    }
    mdg_out_free(&res);

    /* No self-directed entry recorded: session end goes only to r2. */
    memset(&res, 0, sizeof res);
    CHECK(mdg_presence_session_end(&f.presence, f.alice_r1, &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_generated_unavailable(&res.items[0], &f.conn_alice_r2,
                                    "alice@example.test/r1",
                                    "alice@example.test/r2");
    }
    mdg_out_free(&res);
    fixture_destroy(&f);
}

static void test_directed_limits_and_targets(void)
{
    fixture f;
    mdg_out res;
    mdg_session *caps[5];
    int conns[5];
    int seen[5];
    size_t i;

    /* Validation, errors and silent drops. */
    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence to='ghost@example.test'/>",
                              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);

    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence to='dave@example.test'/>",
                              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);

    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence to='example.test'/>", &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);

    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence to='bob@other.test' id='d1'/>",
                              &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_error_item(&res.items[0], &f.conn_alice_r1, "cancel",
                         "remote-server-not-found", "bob@other.test",
                         "alice@example.test/r1", "d1");
    }
    mdg_out_free(&res);

    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence to='bad@@' id='d2'/>", &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_error_item(&res.items[0], &f.conn_alice_r1, "modify",
                         "jid-malformed", "alice@example.test",
                         "alice@example.test/r1", "d2");
    }
    mdg_out_free(&res);

    /* Account with no available resources and full JID whose active session
     * is not available: directed presence is dropped and not recorded. Make
     * alice/r1 available with alice/r2 available as a control recipient so
     * session end has a real delivery, then bring both targets available and
     * confirm session end does not reach them. */
    make_available(&f, f.alice_r1);
    make_available(&f, f.alice_r2);
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence to='carol@example.test'/>",
                              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence to='bob@example.test/r1'/>",
                              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence to='bob@example.test/nope'/>",
                              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);
    mdg_session_activate(f.carol_r1);
    make_available(&f, f.carol_r1);
    make_available(&f, f.bob_r1);
    memset(&res, 0, sizeof res);
    CHECK(mdg_presence_session_end(&f.presence, f.alice_r1, &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_generated_unavailable(&res.items[0], &f.conn_alice_r2,
                                    "alice@example.test/r1",
                                    "alice@example.test/r2");
    }
    mdg_out_free(&res);
    fixture_destroy(&f);

    /* Directed list cap: lowered to 4, 5 targets, first 4 recorded. */
    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    CHECK(f.presence.directed_max == MDG_PRESENCE_DIRECTED_MAX);
    f.presence.directed_max = 4;
    memset(caps, 0, sizeof caps);
    memset(conns, 0, sizeof conns);
    memset(seen, 0, sizeof seen);
    for (i = 0; i < 5; i++) {
        char resource[32];
        mdg_session *old = NULL;
        int n;

        n = snprintf(resource, sizeof resource, "r%lucap",
                     (unsigned long)(i + 1));
        CHECK(n > 0 && (size_t)n < sizeof resource);
        CHECK(mdg_registry_bind(f.reg, "carol", "example.test", resource,
                                &conns[i], NULL, NULL, &caps[i],
                                &old) == MDG_BIND_OK);
        CHECK(caps[i] != NULL && old == NULL);
        if (!caps[i]) {
            break;
        }
        mdg_session_activate(caps[i]);
        CHECK(presence_handle_xml(&f, caps[i], "<presence/>", &res) == 0);
        mdg_out_free(&res);
    }
    make_available(&f, f.alice_r1);
    for (i = 0; i < 5 && caps[i]; i++) {
        char xml[96];
        int n;

        n = snprintf(xml, sizeof xml, "<presence to='carol@example.test/%s'/>",
                     caps[i]->resource);
        CHECK(n > 0 && (size_t)n < sizeof xml);
        CHECK(presence_handle_xml(&f, f.alice_r1, xml, &res) == 0);
        CHECK(res.count == 1);
        if (res.count == 1) {
            sp_node *t = out_tree(&res.items[0]);

            CHECK(res.items[0].conn == &conns[i]);
            if (t) {
                check_presence_attrs(t, NULL, "alice@example.test/r1",
                                     caps[i]->full, NULL);
            }
            mdg_sp_free(t);
        }
        mdg_out_free(&res);
    }
    memset(&res, 0, sizeof res);
    CHECK(mdg_presence_session_end(&f.presence, f.alice_r1, &res) == 0);
    CHECK(res.count == 4);
    if (res.count == 4) {
        size_t j;

        for (j = 0; j < res.count; j++) {
            size_t idx;
            int matched = -1;
            sp_node *t = out_tree(&res.items[j]);

            for (idx = 0; idx < 5; idx++) {
                if (res.items[j].conn == &conns[idx]) {
                    matched = (int)idx;
                    break;
                }
            }
            CHECK(matched >= 0 && matched < 4);
            if (matched >= 0 && matched < 4) {
                seen[matched]++;
                if (t) {
                    check_presence_attrs(t, "unavailable",
                                         "alice@example.test/r1",
                                         caps[matched]->full, NULL);
                    CHECK(t->child_count == 0);
                }
            }
            mdg_sp_free(t);
        }
        for (j = 0; j < 4; j++) {
            CHECK(seen[j] == 1);
        }
        CHECK(seen[4] == 0);
    }
    mdg_out_free(&res);
    for (i = 0; i < 5 && caps[i]; i++) {
        mdg_registry_release(f.reg, caps[i]);
        mdg_session_free(caps[i]);
    }
    fixture_destroy(&f);

    /* Zero cap: directed presence still reaches the target, but nothing is
     * recorded, so session end emits no unavailable for it. */
    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    f.presence.directed_max = 0;
    mdg_session_activate(f.carol_r1);
    make_available(&f, f.carol_r1);
    make_available(&f, f.alice_r1);
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence to='carol@example.test'/>",
                              &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        sp_node *t = out_tree(&res.items[0]);

        CHECK(res.items[0].conn == &f.conn_carol_r1);
        if (t) {
            check_presence_attrs(t, NULL, "alice@example.test/r1",
                                 "carol@example.test", NULL);
            CHECK(t->child_count == 0);
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&res);
    memset(&res, 0, sizeof res);
    CHECK(mdg_presence_session_end(&f.presence, f.alice_r1, &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);
    fixture_destroy(&f);
}

static void test_directed_large_set(void)
{
    enum { N = 40, DROP = 17 };
    fixture f;
    mdg_out res;
    mdg_session *caps[N];
    int conns[N];
    size_t i;

    /* Exercises the hashed representation above the direct-list threshold:
     * build past the threshold, reject a duplicate, remove one target, and
     * confirm session-end delivery preserves the remaining insertion order. */
    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    memset(caps, 0, sizeof caps);
    memset(conns, 0, sizeof conns);
    for (i = 0; i < N; i++) {
        char resource[32];
        mdg_session *old = NULL;
        int n;

        n = snprintf(resource, sizeof resource, "r%lularge",
                     (unsigned long)(i + 1));
        CHECK(n > 0 && (size_t)n < sizeof resource);
        CHECK(mdg_registry_bind(f.reg, "carol", "example.test", resource,
                                &conns[i], NULL, NULL, &caps[i],
                                &old) == MDG_BIND_OK);
        CHECK(caps[i] != NULL && old == NULL);
        if (!caps[i]) {
            break;
        }
        mdg_session_activate(caps[i]);
        CHECK(presence_handle_xml(&f, caps[i], "<presence/>", &res) == 0);
        mdg_out_free(&res);
    }
    make_available(&f, f.alice_r1);
    for (i = 0; i < N && caps[i]; i++) {
        char xml[96];
        int n;

        n = snprintf(xml, sizeof xml,
                     "<presence to='carol@example.test/%s'/>",
                     caps[i]->resource);
        CHECK(n > 0 && (size_t)n < sizeof xml);
        CHECK(presence_handle_xml(&f, f.alice_r1, xml, &res) == 0);
        CHECK(res.count == 1);
        if (res.count == 1) {
            CHECK(res.items[0].conn == &conns[i]);
        }
        mdg_out_free(&res);
    }
    if (caps[0]) {
        char xml[96];
        int n;

        n = snprintf(xml, sizeof xml,
                     "<presence to='carol@example.test/%s'/>",
                     caps[0]->resource);
        CHECK(n > 0 && (size_t)n < sizeof xml);
        CHECK(presence_handle_xml(&f, f.alice_r1, xml, &res) == 0);
        CHECK(res.count == 1);
        mdg_out_free(&res);
    }
    if (caps[DROP]) {
        char xml[128];
        int n;

        n = snprintf(xml, sizeof xml,
                     "<presence type='unavailable'"
                     " to='carol@example.test/%s'/>",
                     caps[DROP]->resource);
        CHECK(n > 0 && (size_t)n < sizeof xml);
        CHECK(presence_handle_xml(&f, f.alice_r1, xml, &res) == 0);
        CHECK(res.count == 1);
        mdg_out_free(&res);
    }
    memset(&res, 0, sizeof res);
    CHECK(mdg_presence_session_end(&f.presence, f.alice_r1, &res) == 0);
    CHECK(res.count == N - 1);
    if (res.count == N - 1) {
        size_t j;

        for (j = 0; j < res.count; j++) {
            size_t expected = j < DROP ? j : j + 1;
            int matched = -1;
            size_t idx;

            for (idx = 0; idx < N; idx++) {
                if (res.items[j].conn == &conns[idx]) {
                    matched = (int)idx;
                    break;
                }
            }
            CHECK(matched == (int)expected);
        }
    }
    mdg_out_free(&res);
    for (i = 0; i < N && caps[i]; i++) {
        mdg_registry_release(f.reg, caps[i]);
        mdg_session_free(caps[i]);
    }
    fixture_destroy(&f);
}

static void test_probe_bare_and_full(void)
{
    fixture f;
    mdg_out res;
    sp_node *t = NULL;
    size_t i;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.alice_r1);
    make_available(&f, f.alice_r2);
    seed_item(&f, "bob@example.test", "alice@example.test",
              XMP_ROSTER_FROM, 0);
    CHECK(presence_handle_xml(
              &f, f.bob_r1,
              "<presence id='b1'><show>away</show><status>out</status>"
              "</presence>", &res) == 0);
    CHECK(res.count == 3); /* bob echo + copies to alice/r1 and alice/r2 */
    mdg_out_free(&res);

    /* Authorized bare probe carries bob/r1's stored presence. */
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='probe' id='q1' to='bob@example.test'/>",
              &res) == 0);
    CHECK(res.count == 2);
    if (res.count == 2) {
        int saw_r1 = 0, saw_r2 = 0, saw_other = 0;

        for (i = 0; i < res.count; i++) {
            t = out_tree(&res.items[i]);
            if (res.items[i].conn == &f.conn_alice_r1) {
                saw_r1++;
            } else if (res.items[i].conn == &f.conn_alice_r2) {
                saw_r2++;
            } else {
                saw_other++;
            }
            if (t) {
                check_presence_attrs(t, NULL, "bob@example.test/r1",
                                     "alice@example.test", "b1");
                CHECK_STR(child_text(t, "show"), "away");
                CHECK_STR(child_text(t, "status"), "out");
                CHECK(t->child_count == 2);
            }
            mdg_sp_free(t);
        }
        CHECK(saw_r1 == 1 && saw_r2 == 1 && saw_other == 0);
    }
    mdg_out_free(&res);

    /* Bob offline: bare probe gets generated unavailable with probe id. */
    CHECK(presence_handle_xml(&f, f.bob_r1,
                              "<presence type='unavailable'/>", &res) == 0);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='probe' id='q1' to='bob@example.test'/>",
              &res) == 0);
    CHECK(res.count == 2);
    if (res.count == 2) {
        int saw_r1 = 0, saw_r2 = 0;

        for (i = 0; i < res.count; i++) {
            t = out_tree(&res.items[i]);
            if (res.items[i].conn == &f.conn_alice_r1) {
                saw_r1++;
            } else if (res.items[i].conn == &f.conn_alice_r2) {
                saw_r2++;
            }
            if (t) {
                check_presence_attrs(t, "unavailable", "bob@example.test",
                                     "alice@example.test", "q1");
                CHECK(t->child_count == 0);
            }
            mdg_sp_free(t);
        }
        CHECK(saw_r1 == 1 && saw_r2 == 1);
    }
    mdg_out_free(&res);

    /* Full-JID probe: mere available when bob/r1 available, unavailable
     * from bob bare when offline. */
    CHECK(presence_handle_xml(&f, f.bob_r1, "<presence/>", &res) == 0);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='probe' id='q1' to='bob@example.test/r1'/>",
              &res) == 0);
    CHECK(res.count == 2);
    if (res.count == 2) {
        int saw_r1 = 0, saw_r2 = 0;

        for (i = 0; i < res.count; i++) {
            t = out_tree(&res.items[i]);
            if (res.items[i].conn == &f.conn_alice_r1) {
                saw_r1++;
            } else if (res.items[i].conn == &f.conn_alice_r2) {
                saw_r2++;
            }
            if (t) {
                check_presence_attrs(t, NULL, "bob@example.test/r1",
                                     "alice@example.test", "q1");
                CHECK(t->child_count == 0);
            }
            mdg_sp_free(t);
        }
        CHECK(saw_r1 == 1 && saw_r2 == 1);
    }
    mdg_out_free(&res);

    CHECK(presence_handle_xml(&f, f.bob_r1,
                              "<presence type='unavailable'/>", &res) == 0);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='probe' id='q1' to='bob@example.test/r1'/>",
              &res) == 0);
    CHECK(res.count == 2);
    if (res.count == 2) {
        int saw_r1 = 0, saw_r2 = 0;

        for (i = 0; i < res.count; i++) {
            t = out_tree(&res.items[i]);
            if (res.items[i].conn == &f.conn_alice_r1) {
                saw_r1++;
            } else if (res.items[i].conn == &f.conn_alice_r2) {
                saw_r2++;
            }
            if (t) {
                check_presence_attrs(t, "unavailable", "bob@example.test",
                                     "alice@example.test", "q1");
                CHECK(t->child_count == 0);
            }
            mdg_sp_free(t);
        }
        CHECK(saw_r1 == 1 && saw_r2 == 1);
    }
    mdg_out_free(&res);

    /* Unauthorized probe (bob->alice 'to' only): denied path clears alice's
     * stale ask/to, delivers unsubscribed before pushing the roster item. */
    seed_item(&f, "bob@example.test", "alice@example.test",
              XMP_ROSTER_TO, 0);
    seed_item(&f, "alice@example.test", "bob@example.test",
              XMP_ROSTER_TO, 1);
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='probe' id='q1' to='bob@example.test'/>",
              &res) == 0);
    CHECK(res.count == 4);
    if (res.count == 4) {
        int saw_r1 = 0, saw_r2 = 0, saw_p1 = 0, saw_p2 = 0;
        int saw_id1 = 0, saw_id2 = 0;

        for (i = 0; i < 2; i++) {
            t = out_tree(&res.items[i]);
            if (res.items[i].conn == &f.conn_alice_r1) {
                saw_r1++;
            } else if (res.items[i].conn == &f.conn_alice_r2) {
                saw_r2++;
            }
            if (t) {
                check_presence_attrs(t, "unsubscribed", "bob@example.test",
                                     "alice@example.test", "q1");
                CHECK(t->child_count == 0);
            }
            mdg_sp_free(t);
        }
        for (i = 2; i < 4; i++) {
            int is_r1 = res.items[i].conn == &f.conn_alice_r1;
            int is_r2 = res.items[i].conn == &f.conn_alice_r2;
            sp_node *pt = out_tree(&res.items[i]);
            const char *got_id = pt ? mdg_sp_attr(pt, "id") : NULL;
            const char *id_expected = NULL;

            if (is_r1) {
                saw_p1++;
            } else if (is_r2) {
                saw_p2++;
            } else {
                CHECK(0);
            }
            if (got_id && strcmp(got_id, "mdg-roster-push-1") == 0) {
                id_expected = "mdg-roster-push-1";
                saw_id1++;
            } else if (got_id && strcmp(got_id, "mdg-roster-push-2") == 0) {
                id_expected = "mdg-roster-push-2";
                saw_id2++;
            }
            mdg_sp_free(pt);
            CHECK(id_expected != NULL);
            if (id_expected) {
                check_roster_push(&res.items[i],
                                  is_r1 ? &f.conn_alice_r1
                                        : &f.conn_alice_r2,
                                  id_expected, "alice@example.test",
                                  is_r1 ? "alice@example.test/r1"
                                        : "alice@example.test/r2",
                                  "bob@example.test", "none", 0);
            }
        }
        CHECK(saw_r1 == 1 && saw_r2 == 1 && saw_p1 == 1 && saw_p2 == 1);
        CHECK(saw_id1 == 1 && saw_id2 == 1);
    }
    mdg_out_free(&res);
    check_item_state(&f, "alice@example.test", "bob@example.test", 1,
                     XMP_ROSTER_NONE, 0);
    check_item_state(&f, "bob@example.test", "alice@example.test", 1,
                     XMP_ROSTER_TO, 0);

    /* Already none without ask: no outputs at all. */
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='probe' id='q1' to='bob@example.test'/>",
              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);

    /* Directed authorization: bob/r1 available and sent directed presence
     * to alice/r1; full probe replies bare available. */
    CHECK(presence_handle_xml(&f, f.bob_r1, "<presence/>", &res) == 0);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(
              &f, f.bob_r1,
              "<presence to='alice@example.test/r1'/>", &res) == 0);
    CHECK(res.count == 1);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='probe' id='q1' to='bob@example.test/r1'/>",
              &res) == 0);
    CHECK(res.count == 2);
    if (res.count == 2) {
        int saw_r1 = 0, saw_r2 = 0;

        for (i = 0; i < res.count; i++) {
            t = out_tree(&res.items[i]);
            if (res.items[i].conn == &f.conn_alice_r1) {
                saw_r1++;
            } else if (res.items[i].conn == &f.conn_alice_r2) {
                saw_r2++;
            }
            if (t) {
                check_presence_attrs(t, NULL, "bob@example.test/r1",
                                     "alice@example.test", "q1");
                CHECK(t->child_count == 0);
            }
            mdg_sp_free(t);
        }
        CHECK(saw_r1 == 1 && saw_r2 == 1);
    }
    mdg_out_free(&res);

    /* After directed unavailable the directed entry is gone: probe runs the
     * denied path with no state change and emits nothing. */
    CHECK(presence_handle_xml(
              &f, f.bob_r1,
              "<presence type='unavailable' to='alice@example.test/r1'/>",
              &res) == 0);
    CHECK(res.count == 1);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='probe' id='q1' to='bob@example.test/r1'/>",
              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);

    fixture_destroy(&f);
}

static void test_probe_directed_target_not_globally_available(void)
{
    fixture f;
    mdg_out res;
    sp_node *t = NULL;
    int available = 0;
    int priority = 0;
    size_t i;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    seed_item(&f, "alice@example.test", "bob@example.test", XMP_ROSTER_TO, 0);
    CHECK(presence_handle_xml(&f, f.alice_r1, "<presence/>", &res) == 0);
    mdg_out_free(&res);

    /* Bob never sends global available presence, only directed presence. */
    CHECK(presence_handle_xml(
              &f, f.bob_r1,
              "<presence to='alice@example.test/r1'><status>hi</status>"
              "</presence>",
              &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f.conn_alice_r1);
        t = out_tree(&res.items[0]);
        if (t) {
            check_presence_attrs(t, NULL, "bob@example.test/r1",
                                 "alice@example.test/r1", NULL);
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&res);
    CHECK(mdg_presence_session_status(&f.presence, f.bob_r1, &available,
                                      &priority) == 1);
    CHECK(available == 0);

    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='probe' id='p1' to='bob@example.test/r1'/>",
              &res) == 0);
    CHECK(res.count == 1);
    for (i = 0; i < res.count; i++) {
        const char *type = NULL;

        CHECK(res.items[i].conn == &f.conn_alice_r1);
        t = out_tree(&res.items[i]);
        if (t) {
            type = mdg_sp_attr(t, "type");
            CHECK(type == NULL || strcmp(type, "unsubscribed") != 0);
            check_presence_attrs(t, "unavailable", "bob@example.test",
                                 "alice@example.test", "p1");
            CHECK(t->child_count == 0);
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&res);
    check_item_state(&f, "alice@example.test", "bob@example.test", 1,
                     XMP_ROSTER_TO, 0);

    fixture_destroy(&f);
}

static void test_probe_self(void)
{
    fixture f;
    mdg_out res;
    sp_node *t = NULL;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence id='p1'><show>chat</show><status>self</status>"
              "</presence>", &res) == 0);
    CHECK(res.count == 1);
    mdg_out_free(&res);
    seed_item(&f, "alice@example.test", "alice@example.test",
              XMP_ROSTER_BOTH, 0);
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='probe' id='s1' to='alice@example.test'/>",
              &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        CHECK(res.items[0].conn == &f.conn_alice_r1);
        t = out_tree(&res.items[0]);
        CHECK(t != NULL);
        if (t) {
            check_presence_attrs(t, NULL, "alice@example.test/r1",
                                 "alice@example.test", "p1");
            CHECK_STR(child_text(t, "show"), "chat");
            CHECK_STR(child_text(t, "status"), "self");
            CHECK(t->child_count == 2);
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&res);

    /* Without a self item the probe is denied with no state change. */
    remove_item(&f, "alice@example.test", "alice@example.test");
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='probe' id='s1' to='alice@example.test'/>",
              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);

    fixture_destroy(&f);
}

static void test_probe_errors(void)
{
    fixture f;
    mdg_out res;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence type='probe' id='e1'/>", &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_error_item(&res.items[0], &f.conn_alice_r1, "modify",
                         "bad-request", "alice@example.test",
                         "alice@example.test/r1", "e1");
    }
    mdg_out_free(&res);

    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence type='probe' id='e2' to=''/>",
                              &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_error_item(&res.items[0], &f.conn_alice_r1, "modify",
                         "bad-request", "alice@example.test",
                         "alice@example.test/r1", "e2");
    }
    mdg_out_free(&res);

    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='probe' id='e3' to='bob@other.test'/>",
              &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_error_item(&res.items[0], &f.conn_alice_r1, "cancel",
                         "remote-server-not-found", "bob@other.test",
                         "alice@example.test/r1", "e3");
    }
    mdg_out_free(&res);

    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='probe' id='e4' to='bad@@'/>", &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_error_item(&res.items[0], &f.conn_alice_r1, "modify",
                         "jid-malformed", "alice@example.test",
                         "alice@example.test/r1", "e4");
    }
    mdg_out_free(&res);

    /* Nonexistent account, local domain-only and no requester resources. */
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='probe' id='e5' to='ghost@example.test'/>",
              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);

    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='probe' id='e6' to='example.test'/>", &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);

    /* Null store: one store-failure error, from the raw to. */
    make_available(&f, f.alice_r1);
    {
        mdg_presence bad;
        mdg_out bad_res;

        mdg_presence_init(&bad, NULL, f.auth, f.reg, &f.roster,
                          "example.test");
        CHECK(presence_handle_with(
                  &bad, f.alice_r1,
                  "<presence type='probe' id='pe1' to='bob@example.test'/>",
                  &bad_res) == 0);
        CHECK(bad_res.count == 1);
        if (bad_res.count == 1) {
            check_error_item(&bad_res.items[0], &f.conn_alice_r1, "wait",
                             "internal-server-error", "bob@example.test",
                             "alice@example.test/r1", "pe1");
        }
        mdg_out_free(&bad_res);
        mdg_presence_destroy(&bad);
    }

    fixture_destroy(&f);
}

static void test_probe_second_resource_denied(void)
{
    fixture f;
    mdg_out res;
    char ids[2][48];
    size_t i;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    /* alice/r1 available, alice/r2 active but never available; bob's roster
     * item for alice is absent. */
    make_available(&f, f.alice_r1);
    seed_item(&f, "alice@example.test", "bob@example.test", XMP_ROSTER_TO, 0);

    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='probe' id='pr1' to='bob@example.test'/>",
              &res) == 0);
    CHECK(res.count == 3);
    memset(ids, 0, sizeof ids);
    if (res.count == 3) {
        int saw_push_r1 = 0;
        int saw_push_r2 = 0;

        /* 1: generated unsubscribed only to the available resource. */
        check_simple_presence(&res.items[0], &f.conn_alice_r1,
                              "unsubscribed", "bob@example.test",
                              "alice@example.test", "pr1");
        /* 2: roster push to both active alice resources. */
        for (i = 1; i < 3; i++) {
            int is_r1 = res.items[i].conn == &f.conn_alice_r1;
            int is_r2 = res.items[i].conn == &f.conn_alice_r2;

            if (is_r1) {
                saw_push_r1++;
            } else if (is_r2) {
                saw_push_r2++;
            } else {
                CHECK(0);
            }
            if (is_r1 || is_r2) {
                check_roster_push_auto(
                    &res.items[i],
                    is_r1 ? &f.conn_alice_r1 : &f.conn_alice_r2,
                    "alice@example.test",
                    is_r1 ? "alice@example.test/r1"
                          : "alice@example.test/r2",
                    "bob@example.test", "none", 0, ids[i - 1],
                    sizeof ids[0]);
            }
        }
        CHECK(saw_push_r1 == 1 && saw_push_r2 == 1);
        CHECK((strcmp(ids[0], "mdg-roster-push-1") == 0 &&
               strcmp(ids[1], "mdg-roster-push-2") == 0) ||
              (strcmp(ids[0], "mdg-roster-push-2") == 0 &&
               strcmp(ids[1], "mdg-roster-push-1") == 0));
    }
    mdg_out_free(&res);
    check_item_state(&f, "alice@example.test", "bob@example.test", 1,
                     XMP_ROSTER_NONE, 0);
    fixture_destroy(&f);
}

/* ---- subscription tests ------------------------------------------------ */

static void test_subscribe_delivery_and_pending(void)
{
    fixture f;
    mdg_out res;
    char ida[48];
    char idb[48];

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.alice_r1);
    make_available(&f, f.bob_r1);

    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='subscribe' id='s1' to='bob@example.test'/>",
              &res) == 0);
    CHECK(res.count == 3);
    if (res.count == 3) {
        int saw_push_r1 = 0;
        int saw_push_r2 = 0;

        check_simple_presence(&res.items[0], &f.conn_bob_r1, "subscribe",
                              "alice@example.test", "bob@example.test",
                              "s1");
        CHECK(res.items[1].conn == &f.conn_alice_r1 ||
              res.items[1].conn == &f.conn_alice_r2);
        CHECK(res.items[2].conn == &f.conn_alice_r1 ||
              res.items[2].conn == &f.conn_alice_r2);
        CHECK(res.items[1].conn != res.items[2].conn);
        if (res.items[1].conn == &f.conn_alice_r1) {
            saw_push_r1++;
            check_roster_push_auto(&res.items[1], &f.conn_alice_r1,
                                   "alice@example.test",
                                   "alice@example.test/r1",
                                   "bob@example.test", "none", 1, ida,
                                   sizeof ida);
        } else {
            check_roster_push_auto(&res.items[1], &f.conn_alice_r2,
                                   "alice@example.test",
                                   "alice@example.test/r2",
                                   "bob@example.test", "none", 1, ida,
                                   sizeof ida);
            saw_push_r2++;
        }
        if (res.items[2].conn == &f.conn_alice_r1) {
            saw_push_r1++;
            check_roster_push_auto(&res.items[2], &f.conn_alice_r1,
                                   "alice@example.test",
                                   "alice@example.test/r1",
                                   "bob@example.test", "none", 1, idb,
                                   sizeof idb);
        } else {
            saw_push_r2++;
            check_roster_push_auto(&res.items[2], &f.conn_alice_r2,
                                   "alice@example.test",
                                   "alice@example.test/r2",
                                   "bob@example.test", "none", 1, idb,
                                   sizeof idb);
        }
        CHECK(saw_push_r1 == 1 && saw_push_r2 == 1);
        CHECK((strcmp(ida, "mdg-roster-push-1") == 0 &&
               strcmp(idb, "mdg-roster-push-2") == 0) ||
              (strcmp(ida, "mdg-roster-push-2") == 0 &&
               strcmp(idb, "mdg-roster-push-1") == 0));
    }
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 3);
    check_item_state(&f, "alice@example.test", "bob@example.test", 1,
                     XMP_ROSTER_NONE, 1);
    check_item_state(&f, "bob@example.test", "alice@example.test", 0,
                     XMP_ROSTER_NONE, 0);
    check_pending(&f, "bob@example.test", "alice@example.test", 1);
    CHECK(pending_count(&f, "bob@example.test") == 1);

    /* Duplicate subscribe: sender unchanged and recipient already pending. */
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='subscribe' id='s1' to='bob@example.test'/>",
              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);
    check_item_state(&f, "alice@example.test", "bob@example.test", 1,
                     XMP_ROSTER_NONE, 1);
    check_pending(&f, "bob@example.test", "alice@example.test", 1);
    CHECK(pending_count(&f, "bob@example.test") == 1);
    CHECK(f.roster.push_id == 3);

    fixture_destroy(&f);
}

static void test_subscribe_offline_then_initial(void)
{
    fixture f;
    mdg_out res;
    sp_node *t;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.alice_r1);

    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='subscribe' id='s1' to='bob@example.test'/>",
              &res) == 0);
    CHECK(res.count == 2);
    if (res.count == 2) {
        size_t i;

        for (i = 0; i < 2; i++) {
            const void *conn = res.items[i].conn;
            const char *to = conn == &f.conn_alice_r1
                                 ? "alice@example.test/r1"
                                 : "alice@example.test/r2";

            CHECK(conn == &f.conn_alice_r1 || conn == &f.conn_alice_r2);
            CHECK(res.items[i].conn != res.items[1 - i].conn);
            check_roster_push_auto(&res.items[i], conn,
                                   "alice@example.test", to,
                                   "bob@example.test", "none", 1, NULL, 0);
        }
    }
    mdg_out_free(&res);
    check_pending(&f, "bob@example.test", "alice@example.test", 1);
    CHECK(pending_count(&f, "bob@example.test") == 1);

    CHECK(presence_handle_xml(&f, f.bob_r1,
                              "<presence><status>bobhere</status></presence>",
                              &res) == 0);
    CHECK(res.count == 2);
    if (res.count == 2) {
        check_simple_presence(&res.items[0], &f.conn_bob_r1, "subscribe",
                              "alice@example.test", "bob@example.test/r1",
                              "mdg-presence-1");
        CHECK(res.items[1].conn == &f.conn_bob_r1);
        t = out_tree(&res.items[1]);
        CHECK(t != NULL);
        if (t) {
            check_presence_attrs(t, NULL, "bob@example.test/r1",
                                 "bob@example.test/r1", NULL);
            CHECK_STR(child_text(t, "status"), "bobhere");
            CHECK(t->child_count == 1);
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&res);

    /* Again while bob is available: bob's pending row already exists, and
     * alice's state is unchanged, so nothing is emitted. */
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='subscribe' id='s2' to='bob@example.test'/>",
              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);
    check_item_state(&f, "alice@example.test", "bob@example.test", 1,
                     XMP_ROSTER_NONE, 1);
    check_pending(&f, "bob@example.test", "alice@example.test", 1);
    CHECK(pending_count(&f, "bob@example.test") == 1);

    fixture_destroy(&f);
}

static void test_approve_flow(void)
{
    fixture f;
    mdg_out res;
    sp_node *t;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.alice_r1);
    make_available(&f, f.alice_r2);
    CHECK(presence_handle_xml(&f, f.bob_r1,
                              "<presence><status>bobpres</status></presence>",
                              &res) == 0);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='subscribe' id='s1' to='bob@example.test'/>",
              &res) == 0);
    CHECK(res.count == 3);
    mdg_out_free(&res);

    CHECK(presence_handle_xml(
              &f, f.bob_r1,
              "<presence type='subscribed' id='a1' to='alice@example.test'/>",
              &res) == 0);
    CHECK(res.count == 7);
    if (res.count == 7) {
        char ids[2][48];
        size_t i;

        /* 1: copy of subscribed to both alice resources. */
        for (i = 0; i < 2; i++) {
            const void *conn = res.items[i].conn;

            CHECK(conn == &f.conn_alice_r1 || conn == &f.conn_alice_r2);
            check_simple_presence(&res.items[i], conn, "subscribed",
                                  "bob@example.test", "alice@example.test",
                                  "a1");
        }
        CHECK(res.items[0].conn != res.items[1].conn);
        /* 2: bob item push to bob/r1. */
        check_roster_push_auto(&res.items[2], &f.conn_bob_r1,
                               "bob@example.test", "bob@example.test/r1",
                               "alice@example.test", "from", 0, ids[0],
                               sizeof ids[0]);
        CHECK_STR(ids[0], "mdg-roster-push-3");
        /* 3: alice item push to both alice resources. */
        CHECK(res.items[3].conn == &f.conn_alice_r1 ||
              res.items[3].conn == &f.conn_alice_r2);
        CHECK(res.items[4].conn == &f.conn_alice_r1 ||
              res.items[4].conn == &f.conn_alice_r2);
        CHECK(res.items[3].conn != res.items[4].conn);
        for (i = 3; i < 5; i++) {
            const char *to = res.items[i].conn == &f.conn_alice_r1
                                 ? "alice@example.test/r1"
                                 : "alice@example.test/r2";

            check_roster_push_auto(&res.items[i], res.items[i].conn,
                                   "alice@example.test", to,
                                   "bob@example.test", "to", 0, ids[i - 3],
                                   sizeof ids[0]);
        }
        CHECK((strcmp(ids[0], "mdg-roster-push-4") == 0 &&
               strcmp(ids[1], "mdg-roster-push-5") == 0) ||
              (strcmp(ids[0], "mdg-roster-push-5") == 0 &&
               strcmp(ids[1], "mdg-roster-push-4") == 0));
        /* 4: bob's stored presence to both alice resources. */
        CHECK(res.items[5].conn == &f.conn_alice_r1 ||
              res.items[5].conn == &f.conn_alice_r2);
        CHECK(res.items[6].conn == &f.conn_alice_r1 ||
              res.items[6].conn == &f.conn_alice_r2);
        CHECK(res.items[5].conn != res.items[6].conn);
        for (i = 5; i < 7; i++) {
            t = out_tree(&res.items[i]);
            CHECK(t != NULL);
            if (t) {
                check_presence_attrs(t, NULL, "bob@example.test/r1",
                                     "alice@example.test", NULL);
                CHECK_STR(child_text(t, "status"), "bobpres");
                CHECK(t->child_count == 1);
            }
            mdg_sp_free(t);
        }
    }
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 6);
    check_item_state(&f, "bob@example.test", "alice@example.test", 1,
                     XMP_ROSTER_FROM, 0);
    check_item_state(&f, "alice@example.test", "bob@example.test", 1,
                     XMP_ROSTER_TO, 0);
    check_pending(&f, "bob@example.test", "alice@example.test", 0);
    CHECK(pending_count(&f, "bob@example.test") == 0);

    /* Second subscribed from bob is ignored (route == 0). */
    CHECK(presence_handle_xml(
              &f, f.bob_r1,
              "<presence type='subscribed' id='a2' to='alice@example.test'/>",
              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);

    /* Alice has no pending inbound from bob: subscribed is ignored. */
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='subscribed' id='a3' to='bob@example.test'/>",
              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);
    check_item_state(&f, "bob@example.test", "alice@example.test", 1,
                     XMP_ROSTER_FROM, 0);
    check_item_state(&f, "alice@example.test", "bob@example.test", 1,
                     XMP_ROSTER_TO, 0);

    fixture_destroy(&f);
}

static void test_pending_only_then_approve(void)
{
    fixture f;
    mdg_out res;
    sp_node *t;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.alice_r1);
    make_available(&f, f.alice_r2);
    make_available(&f, f.bob_r1);
    mdg_session_activate(f.carol_r1);
    make_available(&f, f.carol_r1);
    seed_pending(&f, "bob@example.test", "alice@example.test", 1);
    seed_pending(&f, "bob@example.test", "carol@example.test", 1);

    CHECK(presence_handle_xml(
              &f, f.bob_r1,
              "<presence type='subscribed' id='p1' to='alice@example.test'/>",
              &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_roster_push(&res.items[0], &f.conn_bob_r1,
                          "mdg-roster-push-1", "bob@example.test",
                          "bob@example.test/r1", "alice@example.test", "from",
                          0);
        t = out_tree(&res.items[0]);
        if (t && t->child_count == 1) {
            const sp_node *q = &t->children[0];

            if (q->child_count == 1) {
                const sp_node *item = &q->children[0];

                CHECK(mdg_sp_attr(item, "name") == NULL);
                CHECK(item->child_count == 0);
            }
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&res);
    check_item_state(&f, "bob@example.test", "alice@example.test", 1,
                     XMP_ROSTER_FROM, 0);
    check_item_state(&f, "alice@example.test", "bob@example.test", 0,
                     XMP_ROSTER_NONE, 0);
    check_pending(&f, "bob@example.test", "alice@example.test", 0);
    check_pending(&f, "bob@example.test", "carol@example.test", 1);

    CHECK(presence_handle_xml(
              &f, f.bob_r1,
              "<presence type='subscribed' id='p2' to='carol@example.test'/>",
              &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_roster_push(&res.items[0], &f.conn_bob_r1,
                          "mdg-roster-push-2", "bob@example.test",
                          "bob@example.test/r1", "carol@example.test", "from",
                          0);
        t = out_tree(&res.items[0]);
        if (t && t->child_count == 1) {
            const sp_node *q = &t->children[0];

            if (q->child_count == 1) {
                const sp_node *item = &q->children[0];

                CHECK(mdg_sp_attr(item, "name") == NULL);
                CHECK(item->child_count == 0);
            }
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&res);
    check_item_state(&f, "bob@example.test", "carol@example.test", 1,
                     XMP_ROSTER_FROM, 0);
    check_item_state(&f, "carol@example.test", "bob@example.test", 0,
                     XMP_ROSTER_NONE, 0);
    check_pending(&f, "bob@example.test", "carol@example.test", 0);
    CHECK(pending_count(&f, "bob@example.test") == 0);

    fixture_destroy(&f);
}

static void test_auto_approve_already_subscribed(void)
{
    fixture f;
    mdg_out res;
    sp_node *t;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    seed_item(&f, "bob@example.test", "alice@example.test",
              XMP_ROSTER_FROM, 0);
    make_available(&f, f.alice_r1);
    make_available(&f, f.alice_r2);
    CHECK(presence_handle_xml(&f, f.bob_r1,
                              "<presence><status>bobpres</status></presence>",
                              &res) == 0);
    mdg_out_free(&res);

    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='subscribe' id='auto1' to='bob@example.test'/>",
              &res) == 0);
    CHECK(res.count == 6);
    if (res.count == 6) {
        char ids[2][48];
        size_t i;

        /* 1: generated subscribed from bob bare to both alice resources. */
        for (i = 0; i < 2; i++) {
            CHECK(res.items[i].conn == &f.conn_alice_r1 ||
                  res.items[i].conn == &f.conn_alice_r2);
            check_simple_presence(&res.items[i], res.items[i].conn,
                                  "subscribed", "bob@example.test",
                                  "alice@example.test", NULL);
        }
        CHECK(res.items[0].conn != res.items[1].conn);
        /* 2: push alice item bob to both active alice resources. */
        for (i = 2; i < 4; i++) {
            const char *to = res.items[i].conn == &f.conn_alice_r1
                                 ? "alice@example.test/r1"
                                 : "alice@example.test/r2";

            CHECK(res.items[i].conn == &f.conn_alice_r1 ||
                  res.items[i].conn == &f.conn_alice_r2);
            check_roster_push_auto(&res.items[i], res.items[i].conn,
                                   "alice@example.test", to,
                                   "bob@example.test", "to", 0, ids[i - 2],
                                   sizeof ids[0]);
        }
        CHECK(res.items[2].conn != res.items[3].conn);
        CHECK((strcmp(ids[0], "mdg-roster-push-1") == 0 &&
               strcmp(ids[1], "mdg-roster-push-2") == 0) ||
              (strcmp(ids[0], "mdg-roster-push-2") == 0 &&
               strcmp(ids[1], "mdg-roster-push-1") == 0));
        /* 3: bob's stored presence to both alice resources. */
        for (i = 4; i < 6; i++) {
            CHECK(res.items[i].conn == &f.conn_alice_r1 ||
                  res.items[i].conn == &f.conn_alice_r2);
            t = out_tree(&res.items[i]);
            CHECK(t != NULL);
            if (t) {
                check_presence_attrs(t, NULL, "bob@example.test/r1",
                                     "alice@example.test", NULL);
                CHECK_STR(child_text(t, "status"), "bobpres");
                CHECK(t->child_count == 1);
            }
            mdg_sp_free(t);
        }
        CHECK(res.items[4].conn != res.items[5].conn);
    }
    {
        size_t i;
        int bob_out = 0;

        for (i = 0; i < res.count; i++) {
            if (res.items[i].conn == &f.conn_bob_r1) {
                bob_out++;
            }
        }
        CHECK(bob_out == 0);
    }
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 3);
    check_item_state(&f, "alice@example.test", "bob@example.test", 1,
                     XMP_ROSTER_TO, 0);
    check_item_state(&f, "bob@example.test", "alice@example.test", 1,
                     XMP_ROSTER_FROM, 0);
    check_pending(&f, "bob@example.test", "alice@example.test", 0);
    CHECK(pending_count(&f, "bob@example.test") == 0);

    /* Already both: subscribe yields zero outputs. */
    seed_item(&f, "alice@example.test", "bob@example.test",
              XMP_ROSTER_BOTH, 0);
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='subscribe' id='auto2' to='bob@example.test'/>",
              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 3);
    check_item_state(&f, "alice@example.test", "bob@example.test", 1,
                     XMP_ROSTER_BOTH, 0);
    check_item_state(&f, "bob@example.test", "alice@example.test", 1,
                     XMP_ROSTER_FROM, 0);

    fixture_destroy(&f);
}

static void test_deny_flow(void)
{
    fixture f;
    mdg_out res;
    char ids[2][48];

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.alice_r1);
    make_available(&f, f.alice_r2);
    make_available(&f, f.bob_r1);
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='subscribe' id='s1' to='bob@example.test'/>",
              &res) == 0);
    mdg_out_free(&res);

    CHECK(presence_handle_xml(
              &f, f.bob_r1,
              "<presence type='unsubscribed' id='d1' to='alice@example.test'/>",
              &res) == 0);
    CHECK(res.count == 4);
    if (res.count == 4) {
        size_t i;

        for (i = 0; i < 2; i++) {
            CHECK(res.items[i].conn == &f.conn_alice_r1 ||
                  res.items[i].conn == &f.conn_alice_r2);
            check_simple_presence(&res.items[i], res.items[i].conn,
                                  "unsubscribed", "bob@example.test",
                                  "alice@example.test", "d1");
        }
        CHECK(res.items[0].conn != res.items[1].conn);
        for (i = 2; i < 4; i++) {
            const char *to = res.items[i].conn == &f.conn_alice_r1
                                 ? "alice@example.test/r1"
                                 : "alice@example.test/r2";

            CHECK(res.items[i].conn == &f.conn_alice_r1 ||
                  res.items[i].conn == &f.conn_alice_r2);
            check_roster_push_auto(&res.items[i], res.items[i].conn,
                                   "alice@example.test", to,
                                   "bob@example.test", "none", 0, ids[i - 2],
                                   sizeof ids[0]);
        }
        CHECK(res.items[2].conn != res.items[3].conn);
        CHECK((strcmp(ids[0], "mdg-roster-push-3") == 0 &&
               strcmp(ids[1], "mdg-roster-push-4") == 0) ||
              (strcmp(ids[0], "mdg-roster-push-4") == 0 &&
               strcmp(ids[1], "mdg-roster-push-3") == 0));
        for (i = 0; i < 4; i++) {
            CHECK(res.items[i].conn != &f.conn_bob_r1);
        }
    }
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 5);
    check_item_state(&f, "bob@example.test", "alice@example.test", 0,
                     XMP_ROSTER_NONE, 0);
    check_item_state(&f, "alice@example.test", "bob@example.test", 1,
                     XMP_ROSTER_NONE, 0);
    check_pending(&f, "bob@example.test", "alice@example.test", 0);
    CHECK(pending_count(&f, "bob@example.test") == 0);

    CHECK(presence_handle_xml(
              &f, f.bob_r1,
              "<presence type='unsubscribed' id='d2' to='alice@example.test'/>",
              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 5);
    check_item_state(&f, "alice@example.test", "bob@example.test", 1,
                     XMP_ROSTER_NONE, 0);

    fixture_destroy(&f);
}

static void test_unsubscribe_flow(void)
{
    fixture f;
    mdg_out res;
    char ids[2][48];
    sp_node *t;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    seed_item(&f, "alice@example.test", "bob@example.test",
              XMP_ROSTER_BOTH, 0);
    seed_item(&f, "bob@example.test", "alice@example.test",
              XMP_ROSTER_BOTH, 0);
    make_available(&f, f.alice_r1);
    make_available(&f, f.alice_r2);
    make_available(&f, f.bob_r1);

    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='unsubscribe' id='u1' to='bob@example.test'/>",
              &res) == 0);
    CHECK(res.count == 6);
    if (res.count == 6) {
        size_t i;

        /* 1: copy unsubscribe to bob/r1. */
        check_simple_presence(&res.items[0], &f.conn_bob_r1, "unsubscribe",
                              "alice@example.test", "bob@example.test",
                              "u1");
        /* 2: push bob item alice = to. */
        check_roster_push_auto(&res.items[1], &f.conn_bob_r1,
                               "bob@example.test", "bob@example.test/r1",
                               "alice@example.test", "to", 0, ids[0],
                               sizeof ids[0]);
        CHECK_STR(ids[0], "mdg-roster-push-1");
        /* 3: generated unavailable from bob/r1 to alice resources. */
        for (i = 2; i < 4; i++) {
            CHECK(res.items[i].conn == &f.conn_alice_r1 ||
                  res.items[i].conn == &f.conn_alice_r2);
            check_generated_unavailable(&res.items[i], res.items[i].conn,
                                        "bob@example.test/r1",
                                        "alice@example.test");
        }
        CHECK(res.items[2].conn != res.items[3].conn);
        /* 4: push alice item bob = from. */
        for (i = 4; i < 6; i++) {
            const char *to = res.items[i].conn == &f.conn_alice_r1
                                 ? "alice@example.test/r1"
                                 : "alice@example.test/r2";

            CHECK(res.items[i].conn == &f.conn_alice_r1 ||
                  res.items[i].conn == &f.conn_alice_r2);
            check_roster_push_auto(&res.items[i], res.items[i].conn,
                                   "alice@example.test", to,
                                   "bob@example.test", "from", 0, ids[i - 4],
                                   sizeof ids[0]);
        }
        CHECK(res.items[4].conn != res.items[5].conn);
        CHECK((strcmp(ids[0], "mdg-roster-push-2") == 0 &&
               strcmp(ids[1], "mdg-roster-push-3") == 0) ||
              (strcmp(ids[0], "mdg-roster-push-3") == 0 &&
               strcmp(ids[1], "mdg-roster-push-2") == 0));
    }
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 4);
    check_item_state(&f, "alice@example.test", "bob@example.test", 1,
                     XMP_ROSTER_FROM, 0);
    check_item_state(&f, "bob@example.test", "alice@example.test", 1,
                     XMP_ROSTER_TO, 0);

    /* Reverse-direction unsubscribe (bob -> alice). */
    CHECK(presence_handle_xml(
              &f, f.bob_r1,
              "<presence type='unsubscribe' id='u2' to='alice@example.test'/>",
              &res) == 0);
    CHECK(res.count == 7);
    if (res.count == 7) {
        size_t i;
        int saw_ar1 = 0;
        int saw_ar2 = 0;

        /* 1: copy unsubscribe to both alice resources. */
        for (i = 0; i < 2; i++) {
            CHECK(res.items[i].conn == &f.conn_alice_r1 ||
                  res.items[i].conn == &f.conn_alice_r2);
            check_simple_presence(&res.items[i], res.items[i].conn,
                                  "unsubscribe", "bob@example.test",
                                  "alice@example.test", "u2");
        }
        CHECK(res.items[0].conn != res.items[1].conn);
        /* 2: push alice item bob = none (ids 4,5). */
        for (i = 2; i < 4; i++) {
            const char *to = res.items[i].conn == &f.conn_alice_r1
                                 ? "alice@example.test/r1"
                                 : "alice@example.test/r2";

            CHECK(res.items[i].conn == &f.conn_alice_r1 ||
                  res.items[i].conn == &f.conn_alice_r2);
            check_roster_push_auto(&res.items[i], res.items[i].conn,
                                   "alice@example.test", to,
                                   "bob@example.test", "none", 0, ids[i - 2],
                                   sizeof ids[0]);
        }
        CHECK(res.items[2].conn != res.items[3].conn);
        CHECK((strcmp(ids[0], "mdg-roster-push-4") == 0 &&
               strcmp(ids[1], "mdg-roster-push-5") == 0) ||
              (strcmp(ids[0], "mdg-roster-push-5") == 0 &&
               strcmp(ids[1], "mdg-roster-push-4") == 0));
        /* 3: unavailable from each alice resource to bob. */
        for (i = 4; i < 6; i++) {
            CHECK(res.items[i].conn == &f.conn_bob_r1);
            t = out_tree(&res.items[i]);
            CHECK(t != NULL);
            if (t) {
                const char *from = mdg_sp_attr(t, "from");

                CHECK(from != NULL);
                check_presence_attrs(t, "unavailable", from,
                                     "bob@example.test", NULL);
                CHECK(t->child_count == 0);
                if (from && strcmp(from, "alice@example.test/r1") == 0) {
                    saw_ar1++;
                } else if (from && strcmp(from, "alice@example.test/r2") ==
                                       0) {
                    saw_ar2++;
                } else {
                    CHECK(0);
                }
            }
            mdg_sp_free(t);
        }
        CHECK(saw_ar1 == 1 && saw_ar2 == 1);
        /* 4: push bob item alice = none (id 6). */
        check_roster_push_auto(&res.items[6], &f.conn_bob_r1,
                               "bob@example.test", "bob@example.test/r1",
                               "alice@example.test", "none", 0, ids[0],
                               sizeof ids[0]);
        CHECK_STR(ids[0], "mdg-roster-push-6");
    }
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 7);
    check_item_state(&f, "alice@example.test", "bob@example.test", 1,
                     XMP_ROSTER_NONE, 0);
    check_item_state(&f, "bob@example.test", "alice@example.test", 1,
                     XMP_ROSTER_NONE, 0);

    /* No from/to/pending state anywhere: route only, no visible change, and
     * inbound unsubscribe has nothing to deliver. */
    CHECK(presence_handle_xml(
              &f, f.bob_r1,
              "<presence type='unsubscribe' id='u3' to='alice@example.test'/>",
              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 7);

    fixture_destroy(&f);
}

static void test_unsubscribed_revocation(void)
{
    fixture f;
    mdg_out res;
    char ids[2][48];

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    seed_item(&f, "alice@example.test", "bob@example.test",
              XMP_ROSTER_BOTH, 0);
    seed_item(&f, "bob@example.test", "alice@example.test",
              XMP_ROSTER_BOTH, 0);
    make_available(&f, f.alice_r1);
    make_available(&f, f.alice_r2);
    make_available(&f, f.bob_r1);

    CHECK(presence_handle_xml(
              &f, f.bob_r1,
              "<presence type='unsubscribed' id='r1' to='alice@example.test'/>",
              &res) == 0);
    CHECK(res.count == 7);
    if (res.count == 7) {
        size_t i;

        /* 1: unavailable from bob/r1 to both alice resources. */
        for (i = 0; i < 2; i++) {
            CHECK(res.items[i].conn == &f.conn_alice_r1 ||
                  res.items[i].conn == &f.conn_alice_r2);
            check_generated_unavailable(&res.items[i], res.items[i].conn,
                                        "bob@example.test/r1",
                                        "alice@example.test");
        }
        CHECK(res.items[0].conn != res.items[1].conn);
        /* 2: copy unsubscribed to both alice resources. */
        for (i = 2; i < 4; i++) {
            CHECK(res.items[i].conn == &f.conn_alice_r1 ||
                  res.items[i].conn == &f.conn_alice_r2);
            check_simple_presence(&res.items[i], res.items[i].conn,
                                  "unsubscribed", "bob@example.test",
                                  "alice@example.test", "r1");
        }
        CHECK(res.items[2].conn != res.items[3].conn);
        /* 3: push bob item alice = to (id 1). */
        check_roster_push_auto(&res.items[4], &f.conn_bob_r1,
                               "bob@example.test", "bob@example.test/r1",
                               "alice@example.test", "to", 0, ids[0],
                               sizeof ids[0]);
        CHECK_STR(ids[0], "mdg-roster-push-1");
        /* 4: push alice item bob = from (ids 2,3). */
        for (i = 5; i < 7; i++) {
            const char *to = res.items[i].conn == &f.conn_alice_r1
                                 ? "alice@example.test/r1"
                                 : "alice@example.test/r2";

            CHECK(res.items[i].conn == &f.conn_alice_r1 ||
                  res.items[i].conn == &f.conn_alice_r2);
            check_roster_push_auto(&res.items[i], res.items[i].conn,
                                   "alice@example.test", to,
                                   "bob@example.test", "from", 0, ids[i - 5],
                                   sizeof ids[0]);
        }
        CHECK(res.items[5].conn != res.items[6].conn);
        CHECK((strcmp(ids[0], "mdg-roster-push-2") == 0 &&
               strcmp(ids[1], "mdg-roster-push-3") == 0) ||
              (strcmp(ids[0], "mdg-roster-push-3") == 0 &&
               strcmp(ids[1], "mdg-roster-push-2") == 0));
    }
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 4);
    check_item_state(&f, "bob@example.test", "alice@example.test", 1,
                     XMP_ROSTER_TO, 0);
    check_item_state(&f, "alice@example.test", "bob@example.test", 1,
                     XMP_ROSTER_FROM, 0);

    CHECK(presence_handle_xml(
              &f, f.bob_r1,
              "<presence type='unsubscribed' id='r2' to='alice@example.test'/>",
              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 4);
    check_item_state(&f, "bob@example.test", "alice@example.test", 1,
                     XMP_ROSTER_TO, 0);
    check_item_state(&f, "alice@example.test", "bob@example.test", 1,
                     XMP_ROSTER_FROM, 0);

    fixture_destroy(&f);
}

static void test_self_subscription(void)
{
    fixture f;
    mdg_out res;
    char ids[2][48];
    size_t i;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }

    /* subscribe to own bare: creates both, pushes to r1 and r2. */
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='subscribe' id='self1' "
              "to='alice@example.test'/>",
              &res) == 0);
    CHECK(res.count == 2);
    if (res.count == 2) {
        for (i = 0; i < 2; i++) {
            const char *to = res.items[i].conn == &f.conn_alice_r1
                                 ? "alice@example.test/r1"
                                 : "alice@example.test/r2";

            CHECK(res.items[i].conn == &f.conn_alice_r1 ||
                  res.items[i].conn == &f.conn_alice_r2);
            check_roster_push_auto(&res.items[i], res.items[i].conn,
                                   "alice@example.test", to,
                                   "alice@example.test", "both", 0,
                                   ids[i], sizeof ids[0]);
        }
        CHECK(res.items[0].conn != res.items[1].conn);
    }
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 3);
    check_item_state(&f, "alice@example.test", "alice@example.test", 1,
                     XMP_ROSTER_BOTH, 0);
    check_pending(&f, "alice@example.test", "alice@example.test", 0);
    CHECK(pending_count(&f, "alice@example.test") == 0);

    /* Resend to own full JID: already both, zero outputs. */
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='subscribe' id='self1b' "
              "to='alice@example.test/r1'/>",
              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 3);

    /* Self subscribed: item none + ask -> to, ask cleared. */
    seed_item(&f, "alice@example.test", "alice@example.test",
              XMP_ROSTER_NONE, 1);
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='subscribed' id='self2' "
              "to='alice@example.test'/>",
              &res) == 0);
    CHECK(res.count == 2);
    for (i = 0; res.count == 2 && i < 2; i++) {
        const char *to = res.items[i].conn == &f.conn_alice_r1
                             ? "alice@example.test/r1"
                             : "alice@example.test/r2";

        CHECK(res.items[i].conn == &f.conn_alice_r1 ||
              res.items[i].conn == &f.conn_alice_r2);
        check_roster_push_auto(&res.items[i], res.items[i].conn,
                               "alice@example.test", to,
                               "alice@example.test", "to", 0, ids[i],
                               sizeof ids[0]);
    }
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 5);
    check_item_state(&f, "alice@example.test", "alice@example.test", 1,
                     XMP_ROSTER_TO, 0);

    /* Self unsubscribe clears to/from/ask and pending self, pushes. */
    seed_item(&f, "alice@example.test", "alice@example.test",
              XMP_ROSTER_BOTH, 0);
    seed_pending(&f, "alice@example.test", "alice@example.test", 1);
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='unsubscribe' id='self3' "
              "to='alice@example.test'/>",
              &res) == 0);
    CHECK(res.count == 2);
    for (i = 0; res.count == 2 && i < 2; i++) {
        const char *to = res.items[i].conn == &f.conn_alice_r1
                             ? "alice@example.test/r1"
                             : "alice@example.test/r2";

        CHECK(res.items[i].conn == &f.conn_alice_r1 ||
              res.items[i].conn == &f.conn_alice_r2);
        check_roster_push_auto(&res.items[i], res.items[i].conn,
                               "alice@example.test", to,
                               "alice@example.test", "none", 0, ids[i],
                               sizeof ids[0]);
    }
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 7);
    check_item_state(&f, "alice@example.test", "alice@example.test", 1,
                     XMP_ROSTER_NONE, 0);
    check_pending(&f, "alice@example.test", "alice@example.test", 0);
    CHECK(pending_count(&f, "alice@example.test") == 0);

    /* Self unsubscribed clears bits and pending self, pushes. */
    seed_item(&f, "alice@example.test", "alice@example.test",
              XMP_ROSTER_FROM, 0);
    seed_pending(&f, "alice@example.test", "alice@example.test", 1);
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='unsubscribed' id='self4' "
              "to='alice@example.test'/>",
              &res) == 0);
    CHECK(res.count == 2);
    for (i = 0; res.count == 2 && i < 2; i++) {
        const char *to = res.items[i].conn == &f.conn_alice_r1
                             ? "alice@example.test/r1"
                             : "alice@example.test/r2";

        CHECK(res.items[i].conn == &f.conn_alice_r1 ||
              res.items[i].conn == &f.conn_alice_r2);
        check_roster_push_auto(&res.items[i], res.items[i].conn,
                               "alice@example.test", to,
                               "alice@example.test", "none", 0, ids[i],
                               sizeof ids[0]);
    }
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 9);
    check_item_state(&f, "alice@example.test", "alice@example.test", 1,
                     XMP_ROSTER_NONE, 0);
    check_pending(&f, "alice@example.test", "alice@example.test", 0);

    /* Absent self item + self unsubscribe: zero outputs, no item created. */
    remove_item(&f, "alice@example.test", "alice@example.test");
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='unsubscribe' id='self5' "
              "to='alice@example.test'/>",
              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 9);
    check_item_state(&f, "alice@example.test", "alice@example.test", 0,
                     XMP_ROSTER_NONE, 0);

    fixture_destroy(&f);
}

static void test_subscription_targets(void)
{
    fixture f;
    mdg_out res;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.bob_r1);

    /* Unknown local account: subscribe errors, others silent. */
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='subscribe' id='g1' to='ghost@example.test'/>",
              &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_error_item(&res.items[0], &f.conn_alice_r1, "cancel",
                         "service-unavailable", "ghost@example.test",
                         "alice@example.test/r1", "g1");
    }
    mdg_out_free(&res);
    CHECK(roster_item_count(&f, "alice@example.test") == 0);
    CHECK(pending_count(&f, "ghost@example.test") == 0);

    /* Disabled account is not active. */
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='subscribe' id='g2' to='dave@example.test'/>",
              &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_error_item(&res.items[0], &f.conn_alice_r1, "cancel",
                         "service-unavailable", "dave@example.test",
                         "alice@example.test/r1", "g2");
    }
    mdg_out_free(&res);
    CHECK(roster_item_count(&f, "alice@example.test") == 0);

    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='subscribed' id='g3' to='ghost@example.test'/>",
              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='unsubscribe' id='g4' to='ghost@example.test'/>",
              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='unsubscribed' id='g5' "
              "to='ghost@example.test'/>",
              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);
    CHECK(roster_item_count(&f, "alice@example.test") == 0);
    CHECK(pending_count(&f, "ghost@example.test") == 0);

    /* Remote target. */
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='subscribe' id='r1' to='bob@other.test'/>",
              &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_error_item(&res.items[0], &f.conn_alice_r1, "cancel",
                         "remote-server-not-found", "bob@other.test",
                         "alice@example.test/r1", "r1");
    }
    mdg_out_free(&res);
    CHECK(roster_item_count(&f, "alice@example.test") == 0);
    CHECK(pending_count(&f, "bob@example.test") == 0);

    /* Missing / empty to. */
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='subscribe' id='nt1'/>", &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_error_item(&res.items[0], &f.conn_alice_r1, "modify",
                         "bad-request", "alice@example.test",
                         "alice@example.test/r1", "nt1");
    }
    mdg_out_free(&res);
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='subscribe' id='nt2' to=''/>", &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_error_item(&res.items[0], &f.conn_alice_r1, "modify",
                         "bad-request", "alice@example.test",
                         "alice@example.test/r1", "nt2");
    }
    mdg_out_free(&res);
    CHECK(roster_item_count(&f, "alice@example.test") == 0);

    /* Local domain-only to drops silently; missing to errors for other types. */
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='subscribe' id='dd1' to='example.test'/>",
              &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);
    {
        static const char *types[] = {"subscribed", "unsubscribe",
                                      "unsubscribed"};
        size_t ti;

        for (ti = 0; ti < sizeof types / sizeof types[0]; ti++) {
            char xml[160];
            char id[16];

            snprintf(id, sizeof id, "mt%u", (unsigned)(ti + 1));
            snprintf(xml, sizeof xml, "<presence type='%s' id='%s'/>",
                     types[ti], id);
            CHECK(presence_handle_xml(&f, f.alice_r1, xml, &res) == 0);
            CHECK(res.count == 1);
            if (res.count == 1) {
                check_error_item(&res.items[0], &f.conn_alice_r1, "modify",
                                 "bad-request", "alice@example.test",
                                 "alice@example.test/r1", id);
            }
            mdg_out_free(&res);
        }
    }
    CHECK(roster_item_count(&f, "alice@example.test") == 0);

    /* Full local target behaves as bare, copy to = bare target. */
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='subscribe' id='full1' "
              "to='bob@example.test/r1'/>",
              &res) == 0);
    CHECK(res.count == 3);
    if (res.count == 3) {
        size_t i;

        check_simple_presence(&res.items[0], &f.conn_bob_r1, "subscribe",
                              "alice@example.test", "bob@example.test",
                              "full1");
        for (i = 1; i < 3; i++) {
            const char *to = res.items[i].conn == &f.conn_alice_r1
                                 ? "alice@example.test/r1"
                                 : "alice@example.test/r2";

            CHECK(res.items[i].conn == &f.conn_alice_r1 ||
                  res.items[i].conn == &f.conn_alice_r2);
            check_roster_push_auto(&res.items[i], res.items[i].conn,
                                   "alice@example.test", to,
                                   "bob@example.test", "none", 1, NULL, 0);
        }
        CHECK(res.items[1].conn != res.items[2].conn);
    }
    mdg_out_free(&res);
    check_item_state(&f, "alice@example.test", "bob@example.test", 1,
                     XMP_ROSTER_NONE, 1);
    check_item_state(&f, "alice@example.test", "bob@example.test/r1", 0,
                     XMP_ROSTER_NONE, 0);
    check_pending(&f, "bob@example.test", "alice@example.test", 1);
    CHECK(pending_count(&f, "bob@example.test") == 1);

    fixture_destroy(&f);
}

static void test_budget_rejection(void)
{
    fixture f;
    mdg_out res;

    /* Query budget overflow. */
    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.bob_r1);
    fill_roster_near_query_budget(&f, "alice@example.test");
    {
        long before_count = roster_item_count(&f, "alice@example.test");

        CHECK(presence_handle_xml(
                  &f, f.alice_r1,
                  "<presence type='subscribe' id='bq1' "
                  "to='carol@example.test'/>",
                  &res) == 0);
        CHECK(res.count == 1);
        if (res.count == 1) {
            check_error_item(&res.items[0], &f.conn_alice_r1, "cancel",
                             "resource-constraint", "carol@example.test",
                             "alice@example.test/r1", "bq1");
        }
        mdg_out_free(&res);
        CHECK(roster_item_count(&f, "alice@example.test") == before_count);
        check_item_state(&f, "alice@example.test", "carol@example.test", 0,
                         XMP_ROSTER_NONE, 0);
        check_pending(&f, "carol@example.test", "alice@example.test", 0);
        CHECK(pending_count(&f, "carol@example.test") == 0);
    }
    /* A normal roster get still succeeds (stored roster fits the budget). */
    CHECK(roster_handle_xml(
              &f, f.alice_r1,
              "<iq type='get' id='rg1'><query xmlns='jabber:iq:roster'/></iq>",
              &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        sp_node *t = out_tree(&res.items[0]);

        CHECK(t != NULL);
        if (t) {
            CHECK_STR(t->local, "iq");
            CHECK_STR(mdg_sp_attr(t, "type"), "result");
            CHECK_STR(mdg_sp_attr(t, "id"), "rg1");
        }
        mdg_sp_free(t);
    }
    mdg_out_free(&res);
    fixture_destroy(&f);

    /* Item budget overflow when subscribe adds ask='subscribe'. */
    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    seed_item_with_len(&f, "alice@example.test", "bob@example.test",
                       XMP_ROSTER_NONE, 0,
                       (long)MDG_ROSTER_ITEM_XML_MAX - 8);
    CHECK(presence_handle_xml(
              &f, f.alice_r1,
              "<presence type='subscribe' id='bi1' to='bob@example.test'/>",
              &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_error_item(&res.items[0], &f.conn_alice_r1, "cancel",
                         "resource-constraint", "bob@example.test",
                         "alice@example.test/r1", "bi1");
    }
    mdg_out_free(&res);
    check_item_state(&f, "alice@example.test", "bob@example.test", 1,
                     XMP_ROSTER_NONE, 0);
    CHECK(roster_item_len(&f, "alice@example.test", "bob@example.test") ==
          (long)MDG_ROSTER_ITEM_XML_MAX - 8);
    check_pending(&f, "bob@example.test", "alice@example.test", 0);
    CHECK(pending_count(&f, "bob@example.test") == 0);
    fixture_destroy(&f);
}

static void test_store_failure_atomicity(void)
{
    fixture f;
    mdg_presence bad;
    mdg_out res;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    mdg_presence_init(&bad, NULL, f.auth, f.reg, &f.roster, "example.test");

    /* Available broadcast through a NULL-store presence: one error. */
    CHECK(presence_handle_with(&bad, f.alice_r1,
                               "<presence id='sf1'/>", &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_error_item(&res.items[0], &f.conn_alice_r1, "wait",
                         "internal-server-error", "alice@example.test",
                         "alice@example.test/r1", "sf1");
    }
    mdg_out_free(&res);
    CHECK(roster_item_count(&f, "alice@example.test") == 0);
    CHECK(pending_count(&f, "bob@example.test") == 0);
    memset(&res, 0, sizeof res);
    CHECK(mdg_presence_session_end(&bad, f.alice_r1, &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);

    /* Subscribe through the same NULL-store presence: one error, no writes. */
    CHECK(presence_handle_with(
              &bad, f.alice_r1,
              "<presence type='subscribe' id='sf2' to='bob@example.test'/>",
              &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_error_item(&res.items[0], &f.conn_alice_r1, "wait",
                         "internal-server-error", "bob@example.test",
                         "alice@example.test/r1", "sf2");
    }
    mdg_out_free(&res);
    CHECK(roster_item_count(&f, "alice@example.test") == 0);
    CHECK(pending_count(&f, "bob@example.test") == 0);
    mdg_presence_destroy(&bad);

    /* Session-end fallback with a NULL store: own-resource only. */
    seed_item(&f, "alice@example.test", "bob@example.test",
              XMP_ROSTER_BOTH, 0);
    CHECK(presence_handle_xml(&f, f.alice_r2,
                              "<presence><status>r2</status></presence>",
                              &res) == 0);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(&f, f.bob_r1,
                              "<presence><status>bp</status></presence>",
                              &res) == 0);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence><status>r1</status></presence>",
                              &res) == 0);
    mdg_out_free(&res);
    f.presence.store = NULL;
    memset(&res, 0, sizeof res);
    CHECK(mdg_presence_session_end(&f.presence, f.alice_r1, &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_generated_unavailable(&res.items[0], &f.conn_alice_r2,
                                    "alice@example.test/r1",
                                    "alice@example.test/r2");
    }
    mdg_out_free(&res);
    memset(&res, 0, sizeof res);
    CHECK(mdg_presence_session_end(&f.presence, f.alice_r1, &res) == 0);
    CHECK(res.count == 0);
    mdg_out_free(&res);
    f.presence.store = f.store;

    fixture_destroy(&f);
}

/* ---- roster removal side effects --------------------------------------- */

static const char *remove_bob_xml(const char *id)
{
    static char buf[512];

    snprintf(buf, sizeof buf,
             "<iq type='set' id='%s'><query xmlns='jabber:iq:roster'>"
             "<item jid='bob@example.test' subscription='remove'/>"
             "</query></iq>",
             id);
    return buf;
}

static void test_remove_plain(void)
{
    fixture f;
    mdg_out res;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    seed_item(&f, "alice@example.test", "bob@example.test",
              XMP_ROSTER_NONE, 0);
    seed_item(&f, "bob@example.test", "alice@example.test",
              XMP_ROSTER_NONE, 0);
    make_available(&f, f.bob_r1);

    CHECK(roster_handle_xml(&f, f.alice_r1, remove_bob_xml("rmp"), &res) == 0);
    CHECK(res.count == 3);
    if (res.count == 3) {
        check_roster_result(&res.items[0], &f.conn_alice_r1, "rmp",
                            "alice@example.test", "alice@example.test/r1");
        check_alice_remove_pushes(&res.items[1], &f, "bob@example.test");
    }
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 3);
    check_item_state(&f, "alice@example.test", "bob@example.test", 0,
                     XMP_ROSTER_NONE, 0);
    check_item_state(&f, "bob@example.test", "alice@example.test", 1,
                     XMP_ROSTER_NONE, 0);
    check_pending(&f, "bob@example.test", "alice@example.test", 0);
    fixture_destroy(&f);
}

static void test_remove_to(void)
{
    fixture f;
    mdg_out res;
    char id[48];

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    seed_item(&f, "alice@example.test", "bob@example.test", XMP_ROSTER_TO, 0);
    seed_item(&f, "bob@example.test", "alice@example.test", XMP_ROSTER_FROM,
              0);
    make_available(&f, f.alice_r1);
    make_available(&f, f.bob_r1);

    CHECK(roster_handle_xml(&f, f.alice_r1, remove_bob_xml("rmt"), &res) ==
          0);
    CHECK(res.count == 6);
    if (res.count == 6) {
        check_roster_result(&res.items[0], &f.conn_alice_r1, "rmt",
                            "alice@example.test", "alice@example.test/r1");
        check_alice_remove_pushes(&res.items[1], &f, "bob@example.test");
        check_simple_presence(&res.items[3], &f.conn_bob_r1, "unsubscribe",
                              "alice@example.test", "bob@example.test", NULL);
        check_roster_push_auto(&res.items[4], &f.conn_bob_r1,
                               "bob@example.test", "bob@example.test/r1",
                               "alice@example.test", "none", 0, id,
                               sizeof id);
        CHECK_STR(id, "mdg-roster-push-3");
        check_generated_unavailable(&res.items[5], &f.conn_alice_r1,
                                    "bob@example.test/r1",
                                    "alice@example.test");
    }
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 4);
    check_item_state(&f, "alice@example.test", "bob@example.test", 0,
                     XMP_ROSTER_NONE, 0);
    check_item_state(&f, "bob@example.test", "alice@example.test", 1,
                     XMP_ROSTER_NONE, 0);
    check_pending(&f, "bob@example.test", "alice@example.test", 0);
    fixture_destroy(&f);
}

static void test_remove_from(void)
{
    fixture f;
    mdg_out res;
    char id[48];

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    seed_item(&f, "alice@example.test", "bob@example.test", XMP_ROSTER_FROM,
              0);
    seed_item(&f, "bob@example.test", "alice@example.test", XMP_ROSTER_TO, 0);
    make_available(&f, f.alice_r1);
    make_available(&f, f.bob_r1);

    CHECK(roster_handle_xml(&f, f.alice_r1, remove_bob_xml("rmfr"), &res) ==
          0);
    CHECK(res.count == 6);
    if (res.count == 6) {
        check_roster_result(&res.items[0], &f.conn_alice_r1, "rmfr",
                            "alice@example.test", "alice@example.test/r1");
        check_alice_remove_pushes(&res.items[1], &f, "bob@example.test");
        check_generated_unavailable(&res.items[3], &f.conn_bob_r1,
                                    "alice@example.test/r1",
                                    "bob@example.test");
        check_simple_presence(&res.items[4], &f.conn_bob_r1, "unsubscribed",
                              "alice@example.test", "bob@example.test", NULL);
        check_roster_push_auto(&res.items[5], &f.conn_bob_r1,
                               "bob@example.test", "bob@example.test/r1",
                               "alice@example.test", "none", 0, id,
                               sizeof id);
        CHECK_STR(id, "mdg-roster-push-3");
    }
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 4);
    check_item_state(&f, "alice@example.test", "bob@example.test", 0,
                     XMP_ROSTER_NONE, 0);
    check_item_state(&f, "bob@example.test", "alice@example.test", 1,
                     XMP_ROSTER_NONE, 0);
    fixture_destroy(&f);
}

static void test_remove_both(void)
{
    fixture f;
    mdg_out res;
    char id[48];

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    seed_item(&f, "alice@example.test", "bob@example.test", XMP_ROSTER_BOTH,
              0);
    seed_item(&f, "bob@example.test", "alice@example.test", XMP_ROSTER_BOTH,
              0);
    make_available(&f, f.alice_r1);
    make_available(&f, f.bob_r1);

    CHECK(roster_handle_xml(&f, f.alice_r1, remove_bob_xml("rmb"), &res) ==
          0);
    CHECK(res.count == 9);
    if (res.count == 9) {
        check_roster_result(&res.items[0], &f.conn_alice_r1, "rmb",
                            "alice@example.test", "alice@example.test/r1");
        check_alice_remove_pushes(&res.items[1], &f, "bob@example.test");
        check_simple_presence(&res.items[3], &f.conn_bob_r1, "unsubscribe",
                              "alice@example.test", "bob@example.test", NULL);
        check_roster_push_auto(&res.items[4], &f.conn_bob_r1,
                               "bob@example.test", "bob@example.test/r1",
                               "alice@example.test", "to", 0, id,
                               sizeof id);
        CHECK_STR(id, "mdg-roster-push-3");
        check_generated_unavailable(&res.items[5], &f.conn_alice_r1,
                                    "bob@example.test/r1",
                                    "alice@example.test");
        check_generated_unavailable(&res.items[6], &f.conn_bob_r1,
                                    "alice@example.test/r1",
                                    "bob@example.test");
        check_simple_presence(&res.items[7], &f.conn_bob_r1, "unsubscribed",
                              "alice@example.test", "bob@example.test", NULL);
        check_roster_push_auto(&res.items[8], &f.conn_bob_r1,
                               "bob@example.test", "bob@example.test/r1",
                               "alice@example.test", "none", 0, id,
                               sizeof id);
        CHECK_STR(id, "mdg-roster-push-4");
    }
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 5);
    check_item_state(&f, "alice@example.test", "bob@example.test", 0,
                     XMP_ROSTER_NONE, 0);
    check_item_state(&f, "bob@example.test", "alice@example.test", 1,
                     XMP_ROSTER_NONE, 0);
    fixture_destroy(&f);
}

static void test_remove_ask(void)
{
    fixture f;
    mdg_out res;

    /* Ask only, contact has no item: pending row cleared, unsubscribe sent. */
    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    seed_item(&f, "alice@example.test", "bob@example.test",
              XMP_ROSTER_NONE, 1);
    seed_pending(&f, "bob@example.test", "alice@example.test", 1);
    make_available(&f, f.bob_r1);

    CHECK(roster_handle_xml(&f, f.alice_r1, remove_bob_xml("rma1"), &res) ==
          0);
    CHECK(res.count == 4);
    if (res.count == 4) {
        check_roster_result(&res.items[0], &f.conn_alice_r1, "rma1",
                            "alice@example.test", "alice@example.test/r1");
        check_alice_remove_pushes(&res.items[1], &f, "bob@example.test");
        check_simple_presence(&res.items[3], &f.conn_bob_r1, "unsubscribe",
                              "alice@example.test", "bob@example.test", NULL);
    }
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 3);
    check_item_state(&f, "alice@example.test", "bob@example.test", 0,
                     XMP_ROSTER_NONE, 0);
    check_item_state(&f, "bob@example.test", "alice@example.test", 0,
                     XMP_ROSTER_NONE, 0);
    check_pending(&f, "bob@example.test", "alice@example.test", 0);
    CHECK(pending_count(&f, "bob@example.test") == 0);
    fixture_destroy(&f);

    /* Contact has a none item plus pending row: pending cleared silently. */
    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    seed_item(&f, "alice@example.test", "bob@example.test",
              XMP_ROSTER_NONE, 1);
    seed_item(&f, "bob@example.test", "alice@example.test", XMP_ROSTER_NONE,
              0);
    seed_pending(&f, "bob@example.test", "alice@example.test", 1);
    make_available(&f, f.bob_r1);

    CHECK(roster_handle_xml(&f, f.alice_r1, remove_bob_xml("rma2"), &res) ==
          0);
    CHECK(res.count == 4);
    if (res.count == 4) {
        check_roster_result(&res.items[0], &f.conn_alice_r1, "rma2",
                            "alice@example.test", "alice@example.test/r1");
        check_alice_remove_pushes(&res.items[1], &f, "bob@example.test");
        check_simple_presence(&res.items[3], &f.conn_bob_r1, "unsubscribe",
                              "alice@example.test", "bob@example.test", NULL);
    }
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 3);
    check_item_state(&f, "bob@example.test", "alice@example.test", 1,
                     XMP_ROSTER_NONE, 0);
    check_pending(&f, "bob@example.test", "alice@example.test", 0);
    CHECK(pending_count(&f, "bob@example.test") == 0);
    fixture_destroy(&f);
}

static void test_remove_pending_in_only(void)
{
    fixture f;
    mdg_out res;
    char id[48];

    /* Contact asked for a subscription (ask=1): denied and pushed. */
    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    seed_item(&f, "alice@example.test", "bob@example.test",
              XMP_ROSTER_NONE, 0);
    seed_pending(&f, "alice@example.test", "bob@example.test", 1);
    seed_item(&f, "bob@example.test", "alice@example.test", XMP_ROSTER_NONE,
              1);
    make_available(&f, f.bob_r1);

    CHECK(roster_handle_xml(&f, f.alice_r1, remove_bob_xml("rpi1"), &res) ==
          0);
    CHECK(res.count == 5);
    if (res.count == 5) {
        check_roster_result(&res.items[0], &f.conn_alice_r1, "rpi1",
                            "alice@example.test", "alice@example.test/r1");
        check_alice_remove_pushes(&res.items[1], &f, "bob@example.test");
        check_simple_presence(&res.items[3], &f.conn_bob_r1, "unsubscribed",
                              "alice@example.test", "bob@example.test", NULL);
        check_roster_push_auto(&res.items[4], &f.conn_bob_r1,
                               "bob@example.test", "bob@example.test/r1",
                               "alice@example.test", "none", 0, id,
                               sizeof id);
        CHECK_STR(id, "mdg-roster-push-3");
    }
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 4);
    check_item_state(&f, "alice@example.test", "bob@example.test", 0,
                     XMP_ROSTER_NONE, 0);
    check_pending(&f, "alice@example.test", "bob@example.test", 0);
    CHECK(pending_count(&f, "alice@example.test") == 0);
    check_item_state(&f, "bob@example.test", "alice@example.test", 1,
                     XMP_ROSTER_NONE, 0);
    fixture_destroy(&f);

    /* Contact has no state at all: pending row cleared, nothing delivered. */
    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    seed_item(&f, "alice@example.test", "bob@example.test",
              XMP_ROSTER_NONE, 0);
    seed_pending(&f, "alice@example.test", "bob@example.test", 1);
    make_available(&f, f.bob_r1);

    CHECK(roster_handle_xml(&f, f.alice_r1, remove_bob_xml("rpi2"), &res) ==
          0);
    CHECK(res.count == 3);
    if (res.count == 3) {
        check_roster_result(&res.items[0], &f.conn_alice_r1, "rpi2",
                            "alice@example.test", "alice@example.test/r1");
        check_alice_remove_pushes(&res.items[1], &f, "bob@example.test");
    }
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 3);
    check_pending(&f, "alice@example.test", "bob@example.test", 0);
    CHECK(pending_count(&f, "alice@example.test") == 0);
    check_item_state(&f, "bob@example.test", "alice@example.test", 0,
                     XMP_ROSTER_NONE, 0);
    fixture_destroy(&f);
}

static void test_remove_self(void)
{
    fixture f;
    mdg_out res;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    seed_item(&f, "alice@example.test", "alice@example.test",
              XMP_ROSTER_BOTH, 0);
    seed_pending(&f, "alice@example.test", "alice@example.test", 1);

    CHECK(roster_handle_xml(
              &f, f.alice_r1,
              "<iq type='set' id='rms'><query xmlns='jabber:iq:roster'>"
              "<item jid='alice@example.test' subscription='remove'/>"
              "</query></iq>",
              &res) == 0);
    CHECK(res.count == 3);
    if (res.count == 3) {
        check_roster_result(&res.items[0], &f.conn_alice_r1, "rms",
                            "alice@example.test", "alice@example.test/r1");
        check_alice_remove_pushes(&res.items[1], &f, "alice@example.test");
    }
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 3);
    check_item_state(&f, "alice@example.test", "alice@example.test", 0,
                     XMP_ROSTER_NONE, 0);
    check_pending(&f, "alice@example.test", "alice@example.test", 0);
    CHECK(pending_count(&f, "alice@example.test") == 0);
    fixture_destroy(&f);
}

static void test_remove_unknown_and_remote(void)
{
    fixture f;
    mdg_out res;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }

    CHECK(roster_handle_xml(
              &f, f.alice_r1,
              "<iq type='set' id='rmu'><query xmlns='jabber:iq:roster'>"
              "<item jid='ghost@example.test' subscription='remove'/>"
              "</query></iq>",
              &res) == 0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_remove_error(&res.items[0], &f.conn_alice_r1, "cancel",
                           "item-not-found", "alice@example.test",
                           "alice@example.test/r1", "rmu",
                           "ghost@example.test");
    }
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 1);
    CHECK(roster_item_count(&f, "alice@example.test") == 0);

    seed_item(&f, "alice@example.test", "bob@other.test", XMP_ROSTER_NONE, 0);
    CHECK(roster_handle_xml(
              &f, f.alice_r1,
              "<iq type='set' id='rmr'><query xmlns='jabber:iq:roster'>"
              "<item jid='bob@other.test' subscription='remove'/>"
              "</query></iq>",
              &res) == 0);
    CHECK(res.count == 3);
    if (res.count == 3) {
        check_roster_result(&res.items[0], &f.conn_alice_r1, "rmr",
                            "alice@example.test", "alice@example.test/r1");
        check_alice_remove_pushes(&res.items[1], &f, "bob@other.test");
    }
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 3);
    check_item_state(&f, "alice@example.test", "bob@other.test", 0,
                     XMP_ROSTER_NONE, 0);
    fixture_destroy(&f);
}

static void test_remove_store_failure(void)
{
    fixture f;
    mdg_presence bad;
    mdg_out res;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }
    seed_item(&f, "alice@example.test", "bob@example.test",
              XMP_ROSTER_NONE, 0);
    mdg_presence_init(&bad, NULL, f.auth, f.reg, &f.roster, "example.test");
    mdg_roster_set_presence(&f.roster, &bad);

    CHECK(roster_handle_xml(&f, f.alice_r1, remove_bob_xml("rmf"), &res) ==
          0);
    CHECK(res.count == 1);
    if (res.count == 1) {
        check_remove_error(&res.items[0], &f.conn_alice_r1, "wait",
                           "internal-server-error", "alice@example.test",
                           "alice@example.test/r1", "rmf",
                           "bob@example.test");
    }
    mdg_out_free(&res);
    CHECK(f.roster.push_id == 1);
    check_item_state(&f, "alice@example.test", "bob@example.test", 1,
                     XMP_ROSTER_NONE, 0);
    mdg_roster_set_presence(&f.roster, &f.presence);
    mdg_presence_destroy(&bad);
    fixture_destroy(&f);
}

/* ---- bare target and session status queries ---------------------------- */

typedef struct {
    mdg_session *seen[4];
    size_t count;
    int ret;
} target_ctx;

static int target_collect_cb(void *ctx, mdg_session *session)
{
    target_ctx *t = ctx;

    if (t->count < sizeof t->seen / sizeof t->seen[0]) {
        t->seen[t->count] = session;
    }
    t->count++;
    return t->ret;
}

static int collect_targets(const fixture *f, const char *bare, int mode,
                           target_ctx *out)
{
    memset(out, 0, sizeof *out);
    return mdg_presence_bare_targets(&f->presence, bare, mode,
                                     target_collect_cb, out);
}

static int target_contains(const target_ctx *t, const mdg_session *session)
{
    size_t i;

    for (i = 0; i < t->count && i < sizeof t->seen / sizeof t->seen[0]; i++) {
        if (t->seen[i] == session) {
            return 1;
        }
    }
    return 0;
}

static void test_bare_targets_and_status(void)
{
    fixture f;
    mdg_out res;
    target_ctx t;
    int av = 77;
    int pr = 77;

    fixture_init(&f);
    if (!f.store || !f.auth || !f.reg) {
        fixture_destroy(&f);
        return;
    }

    CHECK(mdg_presence_session_status(&f.presence, f.alice_r1, &av, &pr) == 0);
    CHECK(av == 0 && pr == 0);
    CHECK(collect_targets(&f, "alice@example.test", MDG_PRESENCE_TARGET_ALL,
                          &t) == 0);
    CHECK(t.count == 0);
    CHECK(collect_targets(&f, "alice@example.test", MDG_PRESENCE_TARGET_MOST,
                          &t) == 0);
    CHECK(t.count == 0);

    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence><priority>5</priority></presence>",
                              &res) == 0);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(&f, f.alice_r2,
                              "<presence><priority>10</priority></presence>",
                              &res) == 0);
    mdg_out_free(&res);

    CHECK(collect_targets(&f, "alice@example.test", MDG_PRESENCE_TARGET_ALL,
                          &t) == 0);
    CHECK(t.count == 2);
    CHECK(target_contains(&t, f.alice_r1));
    CHECK(target_contains(&t, f.alice_r2));
    CHECK(collect_targets(&f, "alice@example.test", MDG_PRESENCE_TARGET_MOST,
                          &t) == 0);
    CHECK(t.count == 1 && t.seen[0] == f.alice_r2);
    CHECK(collect_targets(&f, "bob@example.test", MDG_PRESENCE_TARGET_ALL,
                          &t) == 0);
    CHECK(t.count == 0);
    CHECK(collect_targets(&f, "bob@example.test", MDG_PRESENCE_TARGET_MOST,
                          &t) == 0);
    CHECK(t.count == 0);
    av = pr = -1;
    CHECK(mdg_presence_session_status(&f.presence, f.alice_r2, &av, &pr) == 1);
    CHECK(av == 1 && pr == 10);
    CHECK(mdg_presence_session_status(&f.presence, f.alice_r2, NULL, NULL) ==
          1);
    av = pr = 9;
    CHECK(mdg_presence_session_status(NULL, f.alice_r2, &av, &pr) == 0);
    CHECK(av == 0 && pr == 0);
    av = pr = 9;
    CHECK(mdg_presence_session_status(&f.presence, NULL, &av, &pr) == 0);
    CHECK(av == 0 && pr == 0);

    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence><priority>10</priority></presence>",
                              &res) == 0);
    mdg_out_free(&res);
    CHECK(collect_targets(&f, "alice@example.test", MDG_PRESENCE_TARGET_MOST,
                          &t) == 0);
    CHECK(t.count == 2);
    CHECK(target_contains(&t, f.alice_r1));
    CHECK(target_contains(&t, f.alice_r2));

    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence><priority>-1</priority></presence>",
                              &res) == 0);
    mdg_out_free(&res);
    CHECK(collect_targets(&f, "alice@example.test", MDG_PRESENCE_TARGET_MOST,
                          &t) == 0);
    CHECK(t.count == 1 && t.seen[0] == f.alice_r2);
    CHECK(collect_targets(&f, "alice@example.test", MDG_PRESENCE_TARGET_ALL,
                          &t) == 0);
    CHECK(t.count == 1 && t.seen[0] == f.alice_r2);

    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence type='unavailable'/>", &res) == 0);
    mdg_out_free(&res);
    CHECK(presence_handle_xml(&f, f.alice_r2,
                              "<presence type='unavailable'/>", &res) == 0);
    mdg_out_free(&res);
    CHECK(collect_targets(&f, "alice@example.test", MDG_PRESENCE_TARGET_ALL,
                          &t) == 0);
    CHECK(t.count == 0);
    CHECK(collect_targets(&f, "alice@example.test", MDG_PRESENCE_TARGET_MOST,
                          &t) == 0);
    CHECK(t.count == 0);
    av = pr = -1;
    CHECK(mdg_presence_session_status(&f.presence, f.alice_r1, &av, &pr) == 1);
    CHECK(av == 0 && pr == 0);

    CHECK(presence_handle_xml(&f, f.alice_r1,
                              "<presence><priority>5</priority></presence>",
                              &res) == 0);
    mdg_out_free(&res);
    memset(&t, 0, sizeof t);
    t.ret = 7;
    CHECK(mdg_presence_bare_targets(&f.presence, "alice@example.test",
                                    MDG_PRESENCE_TARGET_ALL,
                                    target_collect_cb, &t) == 7);
    memset(&t, 0, sizeof t);
    CHECK(mdg_presence_bare_targets(NULL, "alice@example.test",
                                    MDG_PRESENCE_TARGET_ALL,
                                    target_collect_cb, &t) == 0);
    CHECK(t.count == 0);
    CHECK(mdg_presence_bare_targets(&f.presence, NULL,
                                    MDG_PRESENCE_TARGET_ALL,
                                    target_collect_cb, &t) == 0);
    CHECK(t.count == 0);
    CHECK(mdg_presence_bare_targets(&f.presence, "alice@example.test",
                                    MDG_PRESENCE_TARGET_ALL, NULL, &t) == 0);
    CHECK(t.count == 0);
    CHECK(mdg_presence_bare_targets(&f.presence, "alice@example.test", 99,
                                    target_collect_cb, &t) == 0);
    CHECK(t.count == 0);

    fixture_destroy(&f);
}

/* ---- async presence subscription/remove tests (Task 5) ----------------- */

static mdg_conn_id pres_conn_id(mdg_conn_token token)
{
    return (mdg_conn_id)(uintptr_t)token;
}

static int pres_async_conn_current(void *ctx, mdg_conn_id conn,
                                   uint64_t serial, const char *full)
{
    (void)ctx;
    (void)conn;
    (void)serial;
    (void)full;
    return 1;
}

static int pres_async_replay(void *ctx, mdg_conn_id conn,
                             const sp_node *root)
{
    (void)ctx;
    (void)conn;
    (void)root;
    return 0;
}

static void pres_async_deliver(void *ctx, const mdg_out *out)
{
    fixture *f = (fixture *)ctx;
    size_t i;

    if (!out || !out->items)
        return;
    for (i = 0; i < out->count; i++) {
        if (f->delivered_count < 16) {
            f->delivered_xml[f->delivered_count] =
                serialize_tree(out->items[i].stanza);
            f->delivered_conn[f->delivered_count] = out->items[i].conn;
        }
        f->delivered_count++;
    }
}

static struct mdg_presence *pres_async_presence_cb(void *ctx)
{
    return &((fixture *)ctx)->presence;
}

static struct mdg_roster *pres_async_roster_cb(void *ctx)
{
    return &((fixture *)ctx)->roster;
}

static void fixture_async_init(fixture *f)
{
    fixture_init(f);
    if (!f->store || !f->auth || !f->reg)
        return;
    f->loop = xp_io_create();
    if (!f->loop)
        return;
    f->cb.ctx = f;
    f->cb.conn_current = pres_async_conn_current;
    f->cb.replay_stanza = pres_async_replay;
    f->cb.deliver_out = pres_async_deliver;
    f->cb.presence = pres_async_presence_cb;
    f->cb.roster = pres_async_roster_cb;
    f->async = mdg_async_create(f->loop, f->store, &f->cb);
}

static int pres_async_wait_clear(fixture *f, int timeout_ms)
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

static void pres_clear_delivered(fixture *f)
{
    size_t i;

    for (i = 0; i < 16; i++) {
        free(f->delivered_xml[i]);
        f->delivered_xml[i] = NULL;
    }
    memset(f->delivered_conn, 0, sizeof f->delivered_conn);
    f->delivered_count = 0;
}

static void put_u32_le_p(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v & 0xffu);
    p[1] = (unsigned char)((v >> 8) & 0xffu);
    p[2] = (unsigned char)((v >> 16) & 0xffu);
    p[3] = (unsigned char)((v >> 24) & 0xffu);
}

static void test_async_presence_codec_roundtrip(void)
{
    mdg_async_presence_request req;
    mdg_async_presence_request rq;
    mdg_async_presence_response resp;
    mdg_async_presence_response rp;
    unsigned char *buf;
    size_t need;
    size_t out_len = 0;
    char jid_s[] = "bob@example.test";
    char jid_c[] = "alice@example.test";
    char name[] = "Bob";
    char *groups[2] = { "Friends", "Work" };
    xmp_roster_item item_s;
    xmp_roster_item item_c;

    memset(&req, 0, sizeof req);
    req.op = MDG_PRESENCE_OP_PAIR_SUB;
    req.kind = MDG_SUB_SUBSCRIBE;
    req.contact_active = 0;
    req.sender_bare = (char *)"alice@example.test";
    req.contact_bare = (char *)"bob@example.test";
    req.root_id = (char *)"p1";
    need = mdg_async_presence_request_size(&req);
    CHECK(need > 24 && need <= MDG_ASYNC_PRESENCE_REQUEST_CAP);
    buf = (unsigned char *)malloc(need ? need : 1);
    CHECK(buf != NULL);
    if (!buf)
        return;
    CHECK(mdg_async_presence_request_pack(buf, need, &req, &out_len) == 0);
    CHECK(out_len == need);
    CHECK(mdg_async_presence_request_pack(buf, need - 1, &req, &out_len) !=
          0);
    memset(&rq, 0, sizeof rq);
    CHECK(mdg_async_presence_request_unpack(buf, need, &rq) == 0);
    CHECK(rq.op == MDG_PRESENCE_OP_PAIR_SUB);
    CHECK(rq.kind == MDG_SUB_SUBSCRIBE);
    CHECK_STR(rq.sender_bare, "alice@example.test");
    CHECK_STR(rq.contact_bare, "bob@example.test");
    CHECK_STR(rq.root_id, "p1");
    mdg_async_presence_request_free(&rq);
    free(buf);

    memset(&item_s, 0, sizeof item_s);
    item_s.jid = jid_s;
    item_s.name = name;
    item_s.groups = groups;
    item_s.group_count = 2;
    item_s.subscription = XMP_ROSTER_NONE;
    item_s.ask_subscribe = true;
    memset(&item_c, 0, sizeof item_c);
    item_c.jid = jid_c;
    item_c.groups = groups;
    item_c.group_count = 1;
    item_c.subscription = XMP_ROSTER_FROM;

    memset(&resp, 0, sizeof resp);
    resp.op = MDG_PRESENCE_OP_PAIR_SUB;
    resp.outcome = MDG_PRESENCE_TXN_OK;
    resp.kind = MDG_SUB_SUBSCRIBE;
    resp.contact_bare = (char *)"bob@example.test";
    resp.flags = MDG_PRESENCE_ASYNC_FLAG_VIS_S |
                 MDG_PRESENCE_ASYNC_FLAG_DELIVER |
                 MDG_PRESENCE_ASYNC_FLAG_SENDER_PRE_FROM |
                 MDG_PRESENCE_ASYNC_FLAG_HAS_FINAL_S;
    resp.final_s_present = 1;
    resp.final_s = item_s;
    need = mdg_async_presence_response_size(&resp);
    CHECK(need > 32 && need <= MDG_ASYNC_PRESENCE_RESPONSE_CAP);
    buf = (unsigned char *)malloc(need ? need : 1);
    CHECK(buf != NULL);
    if (buf) {
        CHECK(mdg_async_presence_response_pack(buf, need, &resp, &out_len) ==
              0);
        CHECK(out_len == need);
        CHECK(mdg_async_presence_response_pack(buf, need - 1, &resp,
                                               &out_len) != 0);
        memset(&rp, 0, sizeof rp);
        CHECK(mdg_async_presence_response_unpack(buf, need, &rp) == 0);
        CHECK(rp.op == MDG_PRESENCE_OP_PAIR_SUB);
        CHECK(rp.outcome == MDG_PRESENCE_TXN_OK);
        CHECK(rp.flags == resp.flags);
        CHECK_STR(rp.contact_bare, "bob@example.test");
        CHECK(rp.final_s_present && !rp.final_c_present);
        CHECK_STR(rp.final_s.jid, "bob@example.test");
        CHECK_STR(rp.final_s.name, "Bob");
        CHECK(rp.final_s.group_count == 2);
        CHECK(rp.final_s.ask_subscribe);
        mdg_async_presence_response_free(&rp);
        free(buf);
    }

    /* Remove response with four step snapshots. */
    memset(&resp, 0, sizeof resp);
    resp.op = MDG_PRESENCE_OP_ROSTER_REMOVE;
    resp.outcome = MDG_PRESENCE_TXN_OK;
    resp.kind = 0;
    resp.contact_bare = (char *)"bob@example.test";
    resp.flags = MDG_PRESENCE_ASYNC_FLAG_CONTACT_ACTIVE |
                 MDG_PRESENCE_ASYNC_FLAG_HAS_FINAL_C;
    resp.final_c_present = 1;
    resp.final_c = item_c;
    resp.step_count = 4;
    resp.steps[0].ran = 1;
    resp.steps[0].delivered = 1;
    resp.steps[0].vis = 1;
    resp.steps[0].pre_from = 1;
    resp.steps[0].snapshot = item_c;
    resp.steps[1].ran = 1;
    resp.steps[2].ran = 1;
    resp.steps[2].delivered = 1;
    resp.steps[3].ran = 1;
    need = mdg_async_presence_response_size(&resp);
    CHECK(need > 32 && need <= MDG_ASYNC_PRESENCE_RESPONSE_CAP);
    buf = (unsigned char *)malloc(need ? need : 1);
    CHECK(buf != NULL);
    if (buf) {
        CHECK(mdg_async_presence_response_pack(buf, need, &resp, &out_len) ==
              0);
        memset(&rp, 0, sizeof rp);
        CHECK(mdg_async_presence_response_unpack(buf, out_len, &rp) == 0);
        CHECK(rp.op == MDG_PRESENCE_OP_ROSTER_REMOVE);
        CHECK(rp.flags & MDG_PRESENCE_ASYNC_FLAG_CONTACT_ACTIVE);
        CHECK(rp.step_count == 4);
        CHECK(rp.steps[0].ran && rp.steps[0].delivered &&
              rp.steps[0].vis && rp.steps[0].pre_from);
        CHECK_STR(rp.steps[0].snapshot.jid, "alice@example.test");
        CHECK(rp.steps[1].ran && !rp.steps[1].vis);
        CHECK(rp.steps[2].ran && rp.steps[2].delivered);
        CHECK(rp.steps[3].ran);
        mdg_async_presence_response_free(&rp);
        free(buf);
    }

    /* Over-cap response (two finals + four snapshots of a 64-group item). */
    {
        static char group_bufs[64][1025];
        char *group_ptrs[64];
        xmp_roster_item big;
        int i;

        for (i = 0; i < 64; i++) {
            memset(group_bufs[i], 'a' + (i % 26), 1024);
            group_bufs[i][0] = (char)('A' + (i / 26));
            group_bufs[i][1] = (char)('0' + (i % 10));
            group_bufs[i][2] = (char)('a' + (i % 26));
            group_bufs[i][1024] = '\0';
            group_ptrs[i] = group_bufs[i];
        }
        memset(&big, 0, sizeof big);
        big.jid = jid_s;
        big.groups = group_ptrs;
        big.group_count = 64;
        memset(&resp, 0, sizeof resp);
        resp.op = MDG_PRESENCE_OP_ROSTER_REMOVE;
        resp.outcome = MDG_PRESENCE_TXN_OK;
        resp.contact_bare = (char *)"bob@example.test";
        resp.flags = MDG_PRESENCE_ASYNC_FLAG_HAS_FINAL_S |
                     MDG_PRESENCE_ASYNC_FLAG_HAS_FINAL_C;
        resp.final_s_present = 1;
        resp.final_c_present = 1;
        resp.final_s = big;
        resp.final_c = big;
        resp.step_count = 4;
        for (i = 0; i < 4; i++) {
            resp.steps[i].ran = 1;
            resp.steps[i].vis = 1;
            resp.steps[i].snapshot = big;
        }
        CHECK(mdg_async_presence_response_size(&resp) == 0);
    }
}

static void test_async_presence_codec_corrupt(void)
{
    mdg_async_presence_request req;
    mdg_async_presence_response resp;
    mdg_async_presence_request rq;
    mdg_async_presence_response rp;
    unsigned char reqbuf[256];
    unsigned char respbuf[512];
    unsigned char scratch[1024];
    size_t req_len = 0;
    size_t resp_len = 0;
    char jid[] = "bob@example.test";
    char *groups[1] = { "Friends" };
    xmp_roster_item item;

    memset(&req, 0, sizeof req);
    req.op = MDG_PRESENCE_OP_SELF_SUB;
    req.kind = MDG_SUB_SUBSCRIBE;
    req.sender_bare = (char *)"alice@example.test";
    req.contact_bare = (char *)"alice@example.test";
    req.root_id = (char *)"s1";
    CHECK(mdg_async_presence_request_pack(reqbuf, sizeof reqbuf, &req,
                                          &req_len) == 0);
    memset(&item, 0, sizeof item);
    item.jid = jid;
    item.groups = groups;
    item.group_count = 1;
    memset(&resp, 0, sizeof resp);
    resp.op = MDG_PRESENCE_OP_SELF_SUB;
    resp.outcome = MDG_PRESENCE_TXN_OK;
    resp.kind = MDG_SUB_SUBSCRIBE;
    resp.contact_bare = (char *)"alice@example.test";
    resp.flags = MDG_PRESENCE_ASYNC_FLAG_VIS |
                 MDG_PRESENCE_ASYNC_FLAG_HAS_FINAL_S;
    resp.final_s_present = 1;
    resp.final_s = item;
    CHECK(mdg_async_presence_response_pack(respbuf, sizeof respbuf, &resp,
                                           &resp_len) == 0);

    CHECK(mdg_async_presence_request_unpack(NULL, 0, &rq) != 0);
    CHECK(mdg_async_presence_response_unpack(NULL, 0, &rp) != 0);
    for (size_t cut = 0; cut < req_len; cut++) {
        memset(&rq, 0, sizeof rq);
        CHECK(mdg_async_presence_request_unpack(reqbuf, cut, &rq) != 0);
        mdg_async_presence_request_free(&rq);
    }
    for (size_t cut = 0; cut < resp_len; cut++) {
        memset(&rp, 0, sizeof rp);
        CHECK(mdg_async_presence_response_unpack(respbuf, cut, &rp) != 0);
        mdg_async_presence_response_free(&rp);
    }
    memcpy(scratch, reqbuf, req_len);
    put_u32_le_p(scratch + 0, 2);
    CHECK(mdg_async_presence_request_unpack(scratch, req_len, &rq) != 0);
    memcpy(scratch, reqbuf, req_len);
    put_u32_le_p(scratch + 4, 99);
    CHECK(mdg_async_presence_request_unpack(scratch, req_len, &rq) != 0);
    memcpy(scratch, reqbuf, req_len);
    put_u32_le_p(scratch + 8, 99);
    CHECK(mdg_async_presence_request_unpack(scratch, req_len, &rq) != 0);
    memcpy(scratch, reqbuf, req_len);
    put_u32_le_p(scratch + 12, 2);
    CHECK(mdg_async_presence_request_unpack(scratch, req_len, &rq) != 0);
    memcpy(scratch, reqbuf, req_len);
    put_u32_le_p(scratch + 16, 1);
    CHECK(mdg_async_presence_request_unpack(scratch, req_len, &rq) != 0);
    memcpy(scratch, reqbuf, req_len);
    scratch[req_len] = 0;
    CHECK(mdg_async_presence_request_unpack(scratch, req_len + 1, &rq) != 0);
    memcpy(scratch, reqbuf, req_len);
    scratch[24 + 4] = '@';
    CHECK(mdg_async_presence_request_unpack(scratch, req_len, &rq) != 0);

    memcpy(scratch, respbuf, resp_len);
    put_u32_le_p(scratch + 0, 2);
    CHECK(mdg_async_presence_response_unpack(scratch, resp_len, &rp) != 0);
    memcpy(scratch, respbuf, resp_len);
    put_u32_le_p(scratch + 4, 99);
    CHECK(mdg_async_presence_response_unpack(scratch, resp_len, &rp) != 0);
    memcpy(scratch, respbuf, resp_len);
    put_u32_le_p(scratch + 8, 99);
    CHECK(mdg_async_presence_response_unpack(scratch, resp_len, &rp) != 0);
    memcpy(scratch, respbuf, resp_len);
    put_u32_le_p(scratch + 12, 99);
    CHECK(mdg_async_presence_response_unpack(scratch, resp_len, &rp) != 0);
    memcpy(scratch, respbuf, resp_len);
    put_u32_le_p(scratch + 16, 0x400);
    CHECK(mdg_async_presence_response_unpack(scratch, resp_len, &rp) != 0);
    memcpy(scratch, respbuf, resp_len);
    put_u32_le_p(scratch + 20, 5);
    CHECK(mdg_async_presence_response_unpack(scratch, resp_len, &rp) != 0);
    memcpy(scratch, respbuf, resp_len);
    put_u32_le_p(scratch + 24, 1);
    CHECK(mdg_async_presence_response_unpack(scratch, resp_len, &rp) != 0);
    memcpy(scratch, respbuf, resp_len);
    scratch[resp_len] = 0;
    CHECK(mdg_async_presence_response_unpack(scratch, resp_len + 1, &rp) !=
          0);
}

static void test_async_presence_txn_helpers(void)
{
    fixture f;
    xmp_txn *tx = NULL;
    xmp_error err;
    mdg_presence_self_sub_result self;
    mdg_presence_pair_sub_result pair;
    mdg_presence_remove_result rem;
    int outcome;

    /* Pair subscribe, normal and auto-approve, plus budget rollback. */
    fixture_init(&f);
    if (f.store && f.auth && f.reg) {
        xmp_error_clear(&err);
        CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK);
        if (tx) {
            outcome = mdg_presence_pair_sub_txn(
                tx, "alice@example.test", "bob@example.test",
                MDG_SUB_SUBSCRIBE, &pair, &err);
            CHECK(outcome == MDG_PRESENCE_TXN_OK);
            CHECK(pair.deliver == 1 && pair.vis_s == 1 &&
                  pair.auto_approve == 0);
            CHECK(pair.final_s.jid != NULL);
            CHECK_STR(pair.final_s.jid, "bob@example.test");
            CHECK(pair.final_s.ask_subscribe);
            CHECK(xmp_commit(tx, &err) == XMP_OK);
            mdg_presence_pair_sub_result_free(&pair);
        }
        check_item_state(&f, "alice@example.test", "bob@example.test", 1,
                         XMP_ROSTER_NONE, 1);
        check_pending(&f, "bob@example.test", "alice@example.test", 1);
    }
    fixture_destroy(&f);
    fixture_init(&f);
    if (f.store && f.auth && f.reg) {
        seed_item(&f, "bob@example.test", "alice@example.test",
                  XMP_ROSTER_FROM, 0);
        xmp_error_clear(&err);
        CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK);
        if (tx) {
            outcome = mdg_presence_pair_sub_txn(
                tx, "alice@example.test", "bob@example.test",
                MDG_SUB_SUBSCRIBE, &pair, &err);
            CHECK(outcome == MDG_PRESENCE_TXN_OK);
            CHECK(pair.auto_approve == 1 && pair.vis_s == 1);
            CHECK(xmp_commit(tx, &err) == XMP_OK);
            mdg_presence_pair_sub_result_free(&pair);
        }
        check_item_state(&f, "alice@example.test", "bob@example.test", 1,
                         XMP_ROSTER_TO, 0);
    }
    fixture_destroy(&f);

    /* Pair subscribed/unsubscribe/unsubscribed txn parity. */
    fixture_init(&f);
    if (f.store && f.auth && f.reg) {
        seed_item(&f, "bob@example.test", "alice@example.test",
                  XMP_ROSTER_NONE, 1);
        seed_pending(&f, "alice@example.test", "bob@example.test", 1);
        xmp_error_clear(&err);
        CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK);
        if (tx) {
            outcome = mdg_presence_pair_sub_txn(
                tx, "alice@example.test", "bob@example.test",
                MDG_SUB_SUBSCRIBED, &pair, &err);
            CHECK(outcome == MDG_PRESENCE_TXN_OK);
            CHECK(pair.deliver == 1 && pair.vis_s == 1 &&
                  pair.vis_c == 1);
            CHECK(xmp_commit(tx, &err) == XMP_OK);
            mdg_presence_pair_sub_result_free(&pair);
        }
        check_item_state(&f, "alice@example.test", "bob@example.test", 1,
                         XMP_ROSTER_FROM, 0);
        check_item_state(&f, "bob@example.test", "alice@example.test", 1,
                         XMP_ROSTER_TO, 0);
    }
    fixture_destroy(&f);
    fixture_init(&f);
    if (f.store && f.auth && f.reg) {
        seed_item(&f, "alice@example.test", "bob@example.test",
                  XMP_ROSTER_TO, 0);
        seed_item(&f, "bob@example.test", "alice@example.test",
                  XMP_ROSTER_FROM, 0);
        xmp_error_clear(&err);
        CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK);
        if (tx) {
            outcome = mdg_presence_pair_sub_txn(
                tx, "alice@example.test", "bob@example.test",
                MDG_SUB_UNSUBSCRIBE, &pair, &err);
            CHECK(outcome == MDG_PRESENCE_TXN_OK);
            CHECK(pair.deliver == 1 && pair.vis_s == 1 &&
                  pair.vis_c == 1);
            CHECK(xmp_commit(tx, &err) == XMP_OK);
            mdg_presence_pair_sub_result_free(&pair);
        }
        check_item_state(&f, "alice@example.test", "bob@example.test", 1,
                         XMP_ROSTER_NONE, 0);
        check_item_state(&f, "bob@example.test", "alice@example.test", 1,
                         XMP_ROSTER_NONE, 0);
    }
    fixture_destroy(&f);
    fixture_init(&f);
    if (f.store && f.auth && f.reg) {
        seed_item(&f, "alice@example.test", "bob@example.test",
                  XMP_ROSTER_FROM, 0);
        seed_item(&f, "bob@example.test", "alice@example.test",
                  XMP_ROSTER_TO, 0);
        xmp_error_clear(&err);
        CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK);
        if (tx) {
            outcome = mdg_presence_pair_sub_txn(
                tx, "alice@example.test", "bob@example.test",
                MDG_SUB_UNSUBSCRIBED, &pair, &err);
            CHECK(outcome == MDG_PRESENCE_TXN_OK);
            CHECK(pair.deliver == 1 && pair.vis_s == 1 &&
                  pair.vis_c == 1);
            CHECK(xmp_commit(tx, &err) == XMP_OK);
            mdg_presence_pair_sub_result_free(&pair);
        }
        check_item_state(&f, "alice@example.test", "bob@example.test", 1,
                         XMP_ROSTER_NONE, 0);
        check_item_state(&f, "bob@example.test", "alice@example.test", 1,
                         XMP_ROSTER_NONE, 0);
    }
    fixture_destroy(&f);

    /* Self subscription + helper outcomes. */
    fixture_init(&f);
    if (f.store && f.auth && f.reg) {
        xmp_error_clear(&err);
        CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK);
        if (tx) {
            outcome = mdg_presence_self_sub_txn(
                tx, "alice@example.test", "alice@example.test",
                MDG_SUB_SUBSCRIBE, &self, &err);
            CHECK(outcome == MDG_PRESENCE_TXN_OK);
            CHECK(self.vis == 1 && self.final_item.jid != NULL);
            CHECK_STR(self.final_item.jid, "alice@example.test");
            CHECK(xmp_commit(tx, &err) == XMP_OK);
            mdg_presence_self_sub_result_free(&self);
            /* Second identical subscribe is a no-op. */
            CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK);
            if (tx) {
                outcome = mdg_presence_self_sub_txn(
                    tx, "alice@example.test", "alice@example.test",
                    MDG_SUB_SUBSCRIBE, &self, &err);
                CHECK(outcome == MDG_PRESENCE_TXN_NOOP);
                xmp_rollback(tx);
                mdg_presence_self_sub_result_free(&self);
            }
        }
        check_item_state(&f, "alice@example.test", "alice@example.test", 1,
                         XMP_ROSTER_BOTH, 0);
    }
    fixture_destroy(&f);

    /* Pair budget rollback. */
    fixture_init(&f);
    if (f.store && f.auth && f.reg) {
        fill_roster_near_query_budget(&f, "alice@example.test");
        xmp_error_clear(&err);
        CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK);
        if (tx) {
            outcome = mdg_presence_pair_sub_txn(
                tx, "alice@example.test", "carol@example.test",
                MDG_SUB_SUBSCRIBE, &pair, &err);
            CHECK(outcome == MDG_PRESENCE_TXN_BUDGET);
            xmp_rollback(tx);
            mdg_presence_pair_sub_result_free(&pair);
        }
        check_item_state(&f, "alice@example.test", "carol@example.test",
                         0, XMP_ROSTER_NONE, 0);
        CHECK(pending_count(&f, "carol@example.test") == 0);
    }
    fixture_destroy(&f);

    /* Denied probe write and remove: absent, inactive, normal, budget. */
    fixture_init(&f);
    if (f.store && f.auth && f.reg) {
        seed_item(&f, "alice@example.test", "bob@example.test",
                  XMP_ROSTER_TO, 0);
        xmp_error_clear(&err);
        CHECK(xmp_write_begin(f.store, &tx, &err) == XMP_OK);
        if (tx) {
            outcome = mdg_presence_denied_probe_txn(
                tx, "alice@example.test", "bob@example.test", &self, &err);
            CHECK(outcome == MDG_PRESENCE_TXN_OK);
            CHECK(self.vis == 1 && self.final_item.jid != NULL);
            CHECK(xmp_commit(tx, &err) == XMP_OK);
            mdg_presence_self_sub_result_free(&self);
        }
        check_item_state(&f, "alice@example.test", "bob@example.test", 1,
                         XMP_ROSTER_NONE, 0);
    }
    fixture_destroy(&f);
    fixture_init(&f);
    if (f.store && f.auth && f.reg) {
        xmp_error_clear(&err);
        outcome = mdg_presence_remove_txn(
            f.store, f.auth, "example.test", "alice@example.test",
            "bob@example.test", &rem, &err);
        CHECK(outcome == MDG_PRESENCE_TXN_ITEM_NOT_FOUND);
        mdg_presence_remove_result_free(&rem);
        seed_item(&f, "alice@example.test", "dave@example.test",
                  XMP_ROSTER_TO, 0);
        outcome = mdg_presence_remove_txn(
            f.store, f.auth, "example.test", "alice@example.test",
            "dave@example.test", &rem, &err);
        CHECK(outcome == MDG_PRESENCE_TXN_OK);
        CHECK(rem.contact_active == 0);
        mdg_presence_remove_result_free(&rem);
        check_item_state(&f, "alice@example.test", "dave@example.test", 0,
                         XMP_ROSTER_NONE, 0);
        seed_item(&f, "alice@example.test", "bob@example.test",
                  XMP_ROSTER_BOTH, 0);
        seed_item(&f, "bob@example.test", "alice@example.test",
                  XMP_ROSTER_BOTH, 0);
        outcome = mdg_presence_remove_txn(
            f.store, f.auth, "example.test", "alice@example.test",
            "bob@example.test", &rem, &err);
        CHECK(outcome == MDG_PRESENCE_TXN_OK);
        CHECK(rem.contact_active == 1 && rem.steps[0].ran &&
              rem.steps[2].ran);
        mdg_presence_remove_result_free(&rem);
    }
    fixture_destroy(&f);
    fixture_init(&f);
    if (f.store && f.auth && f.reg) {
        seed_item(&f, "alice@example.test", "bob@example.test",
                  XMP_ROSTER_BOTH, 0);
        seed_item(&f, "bob@example.test", "alice@example.test",
                  XMP_ROSTER_BOTH, 0);
        for (int bi = 0; bi < 5; bi++) {
            char bigjid[64];

            snprintf(bigjid, sizeof bigjid, "big%02d@example.test", bi);
            seed_item_with_len(&f, "bob@example.test", bigjid,
                               XMP_ROSTER_NONE, 0, 8000);
        }
        outcome = mdg_presence_remove_txn(
            f.store, f.auth, "example.test", "alice@example.test",
            "bob@example.test", &rem, &err);
        CHECK(outcome == MDG_PRESENCE_TXN_BUDGET);
        mdg_presence_remove_result_free(&rem);
        check_item_state(&f, "alice@example.test", "bob@example.test", 1,
                         XMP_ROSTER_BOTH, 0);
        check_item_state(&f, "bob@example.test", "alice@example.test", 1,
                         XMP_ROSTER_BOTH, 0);
    }
    fixture_destroy(&f);
}

enum {
    PRES_SC_PAIR_SUB = 0,
    PRES_SC_PAIR_SUBSCRIBED,
    PRES_SC_PAIR_UNSUB,
    PRES_SC_PAIR_UNSUBSCRIBED,
    PRES_SC_AUTO_APPROVE,
    PRES_SC_SELF_SUB,
    PRES_SC_DENIED_PROBE,
    PRES_SC_REMOVE_BOTH,
    PRES_SC_REMOVE_INACTIVE
};

static const char *scenario_xml(int sc)
{
    switch (sc) {
    case PRES_SC_PAIR_SUB:
        return "<presence type='subscribe' id='sc1' "
               "to='bob@example.test'/>";
    case PRES_SC_PAIR_SUBSCRIBED:
        return "<presence type='subscribed' id='sc2' "
               "to='bob@example.test'/>";
    case PRES_SC_PAIR_UNSUB:
        return "<presence type='unsubscribe' id='sc3' "
               "to='bob@example.test'/>";
    case PRES_SC_PAIR_UNSUBSCRIBED:
        return "<presence type='unsubscribed' id='sc4' "
               "to='bob@example.test'/>";
    case PRES_SC_AUTO_APPROVE:
        return "<presence type='subscribe' id='sc5' "
               "to='bob@example.test'/>";
    case PRES_SC_SELF_SUB:
        return "<presence type='subscribe' id='sc6' "
               "to='alice@example.test'/>";
    case PRES_SC_DENIED_PROBE:
        return "<presence type='probe' id='sc7' to='bob@example.test'/>";
    case PRES_SC_REMOVE_BOTH:
        return "<iq type='set' id='sc8'><query xmlns='jabber:iq:roster'>"
               "<item jid='bob@example.test' subscription='remove'/>"
               "</query></iq>";
    case PRES_SC_REMOVE_INACTIVE:
        return "<iq type='set' id='sc9'><query xmlns='jabber:iq:roster'>"
               "<item jid='dave@example.test' subscription='remove'/>"
               "</query></iq>";
    default:
        return "";
    }
}

static void scenario_setup(fixture *f, int sc)
{
    switch (sc) {
    case PRES_SC_PAIR_SUB:
        make_available(f, f->bob_r1);
        break;
    case PRES_SC_PAIR_SUBSCRIBED:
        seed_item(f, "bob@example.test", "alice@example.test",
                  XMP_ROSTER_NONE, 1);
        seed_pending(f, "alice@example.test", "bob@example.test", 1);
        make_available(f, f->alice_r1);
        make_available(f, f->bob_r1);
        break;
    case PRES_SC_PAIR_UNSUB:
        seed_item(f, "alice@example.test", "bob@example.test",
                  XMP_ROSTER_TO, 0);
        seed_item(f, "bob@example.test", "alice@example.test",
                  XMP_ROSTER_FROM, 0);
        make_available(f, f->alice_r1);
        make_available(f, f->bob_r1);
        break;
    case PRES_SC_PAIR_UNSUBSCRIBED:
        seed_item(f, "alice@example.test", "bob@example.test",
                  XMP_ROSTER_FROM, 0);
        seed_item(f, "bob@example.test", "alice@example.test",
                  XMP_ROSTER_TO, 0);
        make_available(f, f->alice_r1);
        make_available(f, f->bob_r1);
        break;
    case PRES_SC_AUTO_APPROVE:
        seed_item(f, "bob@example.test", "alice@example.test",
                  XMP_ROSTER_FROM, 0);
        make_available(f, f->alice_r1);
        make_available(f, f->bob_r1);
        break;
    case PRES_SC_SELF_SUB:
        break;
    case PRES_SC_DENIED_PROBE:
        seed_item(f, "alice@example.test", "bob@example.test",
                  XMP_ROSTER_TO, 0);
        seed_item(f, "bob@example.test", "alice@example.test",
                  XMP_ROSTER_TO, 0);
        make_available(f, f->alice_r1);
        break;
    case PRES_SC_REMOVE_BOTH:
        seed_item(f, "alice@example.test", "bob@example.test",
                  XMP_ROSTER_BOTH, 0);
        seed_item(f, "bob@example.test", "alice@example.test",
                  XMP_ROSTER_BOTH, 0);
        make_available(f, f->alice_r1);
        make_available(f, f->bob_r1);
        break;
    case PRES_SC_REMOVE_INACTIVE:
        seed_item(f, "alice@example.test", "dave@example.test",
                  XMP_ROSTER_TO, 0);
        make_available(f, f->alice_r1);
        break;
    }
}

static void test_async_presence_continuation_matches_sync(void)
{
    int sc;

    for (sc = PRES_SC_PAIR_SUB; sc <= PRES_SC_REMOVE_INACTIVE; sc++) {
        fixture fs;
        fixture fa;
        mdg_out res;
        char *expected[16];
        size_t expected_count = 0;
        size_t i;
        sp_node *root = NULL;
        mdg_out sync_out;
        int submitted = 0;
        int handled;
        const char *xml = scenario_xml(sc);

        memset(expected, 0, sizeof expected);
        fixture_init(&fs);
        if (!fs.store || !fs.auth || !fs.reg) {
            fixture_destroy(&fs);
            continue;
        }
        scenario_setup(&fs, sc);
        if (sc >= PRES_SC_REMOVE_BOTH) {
            char contact[MDG_JID_MAX];

            snprintf(contact, sizeof contact, "%s",
                     sc == PRES_SC_REMOVE_BOTH ? "bob@example.test"
                                               : "dave@example.test");
            CHECK(roster_handle_xml(&fs, fs.alice_r1, xml, &res) == 0);
            (void)contact;
        } else {
            CHECK(presence_handle_xml(&fs, fs.alice_r1, xml, &res) == 0);
        }
        for (i = 0; i < res.count && i < 16; i++)
            expected[expected_count++] = serialize_tree(res.items[i].stanza);
        mdg_out_free(&res);
        fixture_destroy(&fs);

        fixture_async_init(&fa);
        if (!fa.async) {
            for (i = 0; i < expected_count; i++)
                free(expected[i]);
            fixture_destroy(&fa);
            continue;
        }
        scenario_setup(&fa, sc);
        CHECK(parse_sp_owned(xml, &root) == 0);
        memset(&sync_out, 0, sizeof sync_out);
        if (!root) {
            handled = -1;
        } else if (sc >= PRES_SC_REMOVE_BOTH) {
            const char *contact = sc == PRES_SC_REMOVE_BOTH
                                      ? "bob@example.test"
                                      : "dave@example.test";

            handled = mdg_roster_async_remove(
                fa.async, pres_conn_id(fa.alice_r1->conn), fa.alice_r1, root,
                contact, &sync_out, &submitted);
        } else {
            handled = mdg_presence_async_handle(
                fa.async, pres_conn_id(fa.alice_r1->conn), fa.alice_r1, root,
                &sync_out, &submitted);
        }
        CHECK(handled == 1);
        CHECK(submitted == 1);
        CHECK(sync_out.count == 0);
        mdg_out_free(&sync_out);
        if (submitted)
            CHECK(pres_async_wait_clear(&fa, 4000) == 1);
        CHECK(fa.delivered_count == expected_count);
        for (i = 0; i < expected_count && i < fa.delivered_count; i++) {
            CHECK(expected[i] != NULL && fa.delivered_xml[i] != NULL);
            if (expected[i] && fa.delivered_xml[i] &&
                strcmp(expected[i], fa.delivered_xml[i]) != 0) {
                fprintf(stderr,
                        "scenario %d item %lu mismatch\nsync=[%s]\nasync=[%s]\n",
                        sc, (unsigned long)i, expected[i],
                        fa.delivered_xml[i]);
            }
            CHECK(expected[i] && fa.delivered_xml[i] &&
                  strcmp(expected[i], fa.delivered_xml[i]) == 0);
        }
        mdg_sp_free(root);
        for (i = 0; i < expected_count; i++)
            free(expected[i]);
        fixture_destroy(&fa);
    }
}

static int wait_path_exists(const char *path, int timeout_ms)
{
    uint64_t deadline = xp_wall_ms() + (uint64_t)timeout_ms;

    for (;;) {
        FILE *fp = fopen(path, "rb");

        if (fp) {
            fclose(fp);
            return 1;
        }
        if (xp_wall_ms() >= deadline)
            return 0;
        mdg_thread_sleep_ms(5);
    }
}

static void set_test_env(const char *name, const char *value)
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

static void test_async_presence_expired_late_and_failure(void)
{
    fixture f;

    fixture_async_init(&f);
    if (!f.async) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.alice_r1);
    make_available(&f, f.alice_r2);
    make_available(&f, f.bob_r1);
    {
        char gate[MDG_TEST_PATH_MAX + 32];
        char reached[MDG_TEST_PATH_MAX + 64];
        char release[MDG_TEST_PATH_MAX + 64];
        sp_node *root = NULL;
        mdg_out sync_out;
        int submitted = 0;
        int handled;
        size_t i;
        size_t alice_r1_items = 0;

        snprintf(gate, sizeof gate, "%s/presence_gate", f.dir);
        snprintf(reached, sizeof reached, "%s.reached", gate);
        snprintf(release, sizeof release, "%s.release", gate);
        set_test_env("MDG_TEST_ASYNC_GATE", gate);
        set_test_env("MDG_TEST_ASYNC_GATE_OP", "presence_sub");
        CHECK(parse_sp_owned(
                  "<presence type='subscribe' id='late1' "
                  "to='bob@example.test'/>",
                  &root) == 0);
        memset(&sync_out, 0, sizeof sync_out);
        handled = mdg_presence_async_handle(
            f.async, pres_conn_id(f.alice_r1->conn), f.alice_r1, root,
            &sync_out, &submitted);
        CHECK(handled == 1 && submitted == 1);
        mdg_out_free(&sync_out);
        CHECK(wait_path_exists(reached, 3000) == 1);
        mdg_async_test_set_timeout_ms(f.async, 5000);
        mdg_async_test_expire_pending(f.async);
        mdg_async_poll(f.async);
        CHECK(f.delivered_count == 1);
        CHECK(f.delivered_conn[0] == f.alice_r1->conn);
        CHECK(mdg_test_write_file(release, "1") == 0);
        CHECK(pres_async_wait_clear(&f, 4000) == 1);
        set_test_env("MDG_TEST_ASYNC_GATE", NULL);
        set_test_env("MDG_TEST_ASYNC_GATE_OP", NULL);
        for (i = 0; i < f.delivered_count && i < 12; i++) {
            if (f.delivered_conn[i] == f.alice_r1->conn)
                alice_r1_items++;
        }
        CHECK(alice_r1_items == 1);
        CHECK(f.delivered_count >= 2);
        /* Other resources/contacts receive post-commit output. */
        {
            int bob_notified = 0;
            int alice_r2_pushed = 0;

            for (i = 1; i < f.delivered_count && i < 12; i++) {
                sp_node *t = NULL;

                if (!f.delivered_xml[i] ||
                    parse_sp_owned(f.delivered_xml[i], &t) != 0 || !t)
                    continue;
                if (f.delivered_conn[i] == f.bob_r1->conn &&
                    mdg_sp_attr(t, "type") &&
                    strcmp(mdg_sp_attr(t, "type"), "subscribe") == 0)
                    bob_notified = 1;
                if (f.delivered_conn[i] == f.alice_r2->conn &&
                    t->local && strcmp(t->local, "iq") == 0)
                    alice_r2_pushed = 1;
                mdg_sp_free(t);
            }
            CHECK(bob_notified == 1);
            CHECK(alice_r2_pushed == 1);
        }
        mdg_sp_free(root);
    }
    pres_clear_delivered(&f);

    /* Gate failure: mapped presence error, DB unchanged, no pushes. */
    {
        char gate[MDG_TEST_PATH_MAX + 32];
        char release[MDG_TEST_PATH_MAX + 64];
        char fail[MDG_TEST_PATH_MAX + 64];
        sp_node *root = NULL;
        mdg_out sync_out;
        int submitted = 0;
        int handled;

        snprintf(gate, sizeof gate, "%s/presence_fail_gate", f.dir);
        snprintf(release, sizeof release, "%s.release", gate);
        snprintf(fail, sizeof fail, "%s.fail", gate);
        CHECK(mdg_test_write_file(release, "1") == 0);
        CHECK(mdg_test_write_file(fail, "1") == 0);
        set_test_env("MDG_TEST_ASYNC_GATE", gate);
        set_test_env("MDG_TEST_ASYNC_GATE_OP", "presence_sub");
        CHECK(parse_sp_owned(
                  "<presence type='subscribe' id='fail1' "
                  "to='carol@example.test'/>",
                  &root) == 0);
        memset(&sync_out, 0, sizeof sync_out);
        handled = mdg_presence_async_handle(
            f.async, pres_conn_id(f.alice_r1->conn), f.alice_r1, root,
            &sync_out, &submitted);
        CHECK(handled == 1 && submitted == 1);
        mdg_out_free(&sync_out);
        CHECK(pres_async_wait_clear(&f, 4000) == 1);
        set_test_env("MDG_TEST_ASYNC_GATE", NULL);
        set_test_env("MDG_TEST_ASYNC_GATE_OP", NULL);
        CHECK(f.delivered_count == 1);
        CHECK(f.delivered_conn[0] == f.alice_r1->conn);
        CHECK(f.delivered_xml[0] &&
              strstr(f.delivered_xml[0], "internal-server-error") != NULL);
        check_item_state(&f, "alice@example.test", "carol@example.test", 0,
                         XMP_ROSTER_NONE, 0);
        CHECK(pending_count(&f, "carol@example.test") == 0);
        mdg_sp_free(root);
    }
    fixture_destroy(&f);
}

typedef struct {
    int free_calls;
} pres_async_track;

static void pres_async_track_free(void *op_ctx)
{
    pres_async_track *t = (pres_async_track *)op_ctx;

    if (t)
        t->free_calls++;
}

static void test_async_presence_detached_and_duplicate(void)
{
    fixture f;
    sp_node *root = NULL;
    mdg_async_presence_response resp;
    unsigned char *payload;
    size_t need;
    size_t payload_len = 0;
    char jid[] = "bob@example.test";
    xmp_roster_item item;
    mdg_async_key key;
    pres_async_track track;
    uint64_t token;

    fixture_async_init(&f);
    if (!f.async) {
        fixture_destroy(&f);
        return;
    }
    make_available(&f, f.alice_r1);
    make_available(&f, f.alice_r2);
    make_available(&f, f.bob_r1);
    pres_clear_delivered(&f);
    CHECK(parse_sp_owned("<presence type='subscribe' id='dup1' "
                         "to='bob@example.test'/>",
                         &root) == 0);
    memset(&item, 0, sizeof item);
    item.jid = jid;
    item.subscription = XMP_ROSTER_NONE;
    item.ask_subscribe = true;
    memset(&resp, 0, sizeof resp);
    resp.op = MDG_PRESENCE_OP_PAIR_SUB;
    resp.outcome = MDG_PRESENCE_TXN_OK;
    resp.kind = MDG_SUB_SUBSCRIBE;
    resp.contact_bare = (char *)"bob@example.test";
    resp.flags = MDG_PRESENCE_ASYNC_FLAG_VIS_S |
                 MDG_PRESENCE_ASYNC_FLAG_DELIVER |
                 MDG_PRESENCE_ASYNC_FLAG_HAS_FINAL_S;
    resp.final_s_present = 1;
    resp.final_s = item;
    need = mdg_async_presence_response_size(&resp);
    payload = (unsigned char *)malloc(need ? need : 1);
    CHECK(payload != NULL && root != NULL && need > 0);
    if (!payload || !root) {
        free(payload);
        mdg_sp_free(root);
        fixture_destroy(&f);
        return;
    }
    CHECK(mdg_async_presence_response_pack(payload, need, &resp,
                                           &payload_len) == 0);
    CHECK(payload_len == need);
    memset(&key, 0, sizeof key);
    key.kind = MDG_ASYNC_KEY_ACCOUNT;
    key.len = (uint16_t)strlen("alice@example.test");
    memcpy(key.value, "alice@example.test", key.len + 1u);

    /* Detached initiator: contact notification and other resource push remain,
     * stale initiator output is filtered, op_ctx freed once. */
    memset(&track, 0, sizeof track);
    token = mdg_async_test_add_pending(
        f.async, &mdg_async_desc_presence_sub,
        pres_conn_id(f.alice_r1->conn), f.alice_r1->serial,
        f.alice_r1->bare, f.alice_r1->full, root, &key, 1, &track,
        pres_async_track_free);
    CHECK(token != 0);
    mdg_async_conn_dropped(f.async, pres_conn_id(f.alice_r1->conn));
    CHECK(mdg_async_pending_count(f.async) == 1);
    mdg_async_test_complete(f.async, token, XMP_OK, NULL, payload,
                            payload_len);
    CHECK(track.free_calls == 1);
    CHECK(mdg_async_pending_count(f.async) == 0);
    CHECK(f.delivered_count == 2);
    {
        size_t i;
        int bob_notified = 0;
        int alice_r2_pushed = 0;
        int alice_r1_got = 0;

        for (i = 0; i < f.delivered_count && i < 12; i++) {
            if (f.delivered_conn[i] == f.bob_r1->conn)
                bob_notified = 1;
            if (f.delivered_conn[i] == f.alice_r2->conn &&
                f.delivered_xml[i] &&
                strstr(f.delivered_xml[i], "jabber:iq:roster") != NULL)
                alice_r2_pushed = 1;
            if (f.delivered_conn[i] == f.alice_r1->conn)
                alice_r1_got = 1;
        }
        CHECK(bob_notified == 1);
        CHECK(alice_r2_pushed == 1);
        CHECK(alice_r1_got == 0);
    }
    pres_clear_delivered(&f);

    /* Duplicate completion token after a normal completion is ignored and does
     * not free op_ctx or emit output twice. */
    memset(&track, 0, sizeof track);
    token = mdg_async_test_add_pending(
        f.async, &mdg_async_desc_presence_sub,
        pres_conn_id(f.alice_r1->conn), f.alice_r1->serial,
        f.alice_r1->bare, f.alice_r1->full, root, &key, 1, &track,
        pres_async_track_free);
    CHECK(token != 0);
    mdg_async_test_complete(f.async, token, XMP_OK, NULL, payload,
                            payload_len);
    CHECK(track.free_calls == 1);
    CHECK(f.delivered_count == 3);
    CHECK(mdg_async_pending_count(f.async) == 0);
    pres_clear_delivered(&f);
    mdg_async_test_complete(f.async, token, XMP_OK, NULL, payload,
                            payload_len);
    CHECK(track.free_calls == 1);
    CHECK(f.delivered_count == 0);

    free(payload);
    mdg_sp_free(root);
    fixture_destroy(&f);
}

int main(void)
{
    if (xp_io_global_init() != 0) {
        fprintf(stderr, "mdg_presence: platform init failed\n");
        return 1;
    }
    test_outbound_table();
    test_inbound_table();
    test_priority();
    test_init_destroy();
    test_initial_broadcast();
    test_subsequent_broadcast();
    test_contact_not_subscribed();
    test_unavailable_broadcast();
    test_unavailable_not_available();
    test_session_end();
    test_session_end_collection_failure_removes_entry();
    test_session_end_supersession();
    test_from_rules();
    test_budget_and_store_failure();
    test_directed_available_unavailable();
    test_directed_self();
    test_directed_limits_and_targets();
    test_directed_large_set();
    test_probe_bare_and_full();
    test_probe_directed_target_not_globally_available();
    test_probe_self();
    test_probe_errors();
    test_probe_second_resource_denied();
    test_subscribe_delivery_and_pending();
    test_subscribe_offline_then_initial();
    test_approve_flow();
    test_pending_only_then_approve();
    test_auto_approve_already_subscribed();
    test_deny_flow();
    test_unsubscribe_flow();
    test_unsubscribed_revocation();
    test_self_subscription();
    test_subscription_targets();
    test_budget_rejection();
    test_store_failure_atomicity();
    test_remove_plain();
    test_remove_to();
    test_remove_from();
    test_remove_both();
    test_remove_ask();
    test_remove_pending_in_only();
    test_remove_self();
    test_remove_unknown_and_remote();
    test_remove_store_failure();
    test_bare_targets_and_status();
    test_async_presence_codec_roundtrip();
    test_async_presence_codec_corrupt();
    test_async_presence_txn_helpers();
    test_async_presence_continuation_matches_sync();
    test_async_presence_expired_late_and_failure();
    test_async_presence_detached_and_duplicate();
    xp_io_global_cleanup();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_unit_presence: all checks passed\n");
    return 0;
}
