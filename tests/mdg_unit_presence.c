#include "mdg_presence.h"

#include "mdg_registry.h"
#include "mdg_roster.h"
#include "mdg_test_support.h"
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

int main(void)
{
    test_outbound_table();
    test_inbound_table();
    test_priority();
    test_init_destroy();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_unit_presence: all checks passed\n");
    return 0;
}
