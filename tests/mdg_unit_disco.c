#include "mdg_disco.h"

#include "mdg_jid.h"
#include "mdg_mam.h"
#include "mdg_muc.h"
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

#define STANZAS_NS "urn:ietf:params:xml:ns:xmpp-stanzas"
#define MAM_NS "urn:xmpp:mam:2"
#define SID_NS "urn:xmpp:sid:0"
#define MUC_NS "http://jabber.org/protocol/muc"
#define MUC_OWNER_NS "http://jabber.org/protocol/muc#owner"
#define MUC_ROOMINFO_NS "http://jabber.org/protocol/muc#roominfo"
#define XDATA_NS "jabber:x:data"
#define MUC_FORM_TYPE_FIELD                                                   \
    "<field var='FORM_TYPE'>"                                                 \
    "<value>http://jabber.org/protocol/muc#roomconfig</value></field>"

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
    mdg_registry *reg;
    mdg_session *alice_r2;
    mdg_session *alice_r1;
    mdg_session *bob_r1;
    int conn_alice_r2;
    int conn_alice_r1;
    int conn_bob_r1;
    const mdg_session *sender; /* alice r1 */
    mdg_disco d;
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
    /* Bind r2 before r1 so the visitor order is not already sorted. */
    CHECK(mdg_registry_bind(f->reg, "alice", "example.test", "r2",
                            &f->conn_alice_r2, NULL, NULL, &f->alice_r2,
                            &old) == MDG_BIND_OK);
    CHECK(f->alice_r2 != NULL && old == NULL);
    CHECK(mdg_registry_bind(f->reg, "alice", "example.test", "r1",
                            &f->conn_alice_r1, NULL, NULL, &f->alice_r1,
                            &old) == MDG_BIND_OK);
    CHECK(f->alice_r1 != NULL && old == NULL);
    CHECK(mdg_registry_bind(f->reg, "bob", "example.test", "r1",
                            &f->conn_bob_r1, NULL, NULL, &f->bob_r1,
                            &old) == MDG_BIND_OK);
    CHECK(f->bob_r1 != NULL && old == NULL);
    if (f->alice_r2) {
        mdg_session_activate(f->alice_r2);
    }
    if (f->alice_r1) {
        mdg_session_activate(f->alice_r1);
    }
    if (f->bob_r1) {
        mdg_session_activate(f->bob_r1);
    }
    f->sender = f->alice_r1;
    mdg_disco_init(&f->d, "example.test", NULL, f->reg);
}

static void fixture_destroy(fixture *f)
{
    if (f->reg) {
        mdg_registry_destroy(f->reg);
    }
    mdg_session_free(f->alice_r2);
    mdg_session_free(f->alice_r1);
    mdg_session_free(f->bob_r1);
    memset(f, 0, sizeof *f);
}

/* ---- parse and handle helpers ------------------------------------------- */

static int parse_sp(const char *xml, sp_node **out)
{
    *out = NULL;
    if (mdg_sp_parse_stanza(xml, strlen(xml), out) != MDG_SG_OK || !*out) {
        return -1;
    }
    return 0;
}

static int handle_server_xml(mdg_disco *d, const mdg_session *sender,
                             mdg_disco_target target, const char *xml,
                             mdg_out *out)
{
    sp_node *sp = NULL;
    int rc;

    memset(out, 0, sizeof *out);
    if (parse_sp(xml, &sp) != 0) {
        return -1;
    }
    rc = mdg_disco_handle_server(d, sender, sp, target, out);
    mdg_sp_free(sp);
    return rc;
}

/* ---- sg_node assertions -------------------------------------------------- */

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

static void check_iq_full(const sg_node *root, const char *type,
                          const char *id, const char *from, const char *to)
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

static const sg_node *expect_result_query(const mdg_out *out,
                                          const mdg_session *sender,
                                          const char *id, const char *from,
                                          const char *query_ns)
{
    const sg_node *root;
    const sg_node *query;

    CHECK(out->count == 1);
    if (out->count != 1) {
        return NULL;
    }
    CHECK(out->items[0].conn == sender->conn);
    root = out->items[0].stanza;
    check_iq_full(root, "result", id, from, sender->full);
    if (!root) {
        return NULL;
    }
    CHECK(root->child_count == 1);
    query = sg_child(root, query_ns, "query");
    CHECK(query != NULL);
    if (!query) {
        return NULL;
    }
    CHECK(query->attr_count == 0);
    return query;
}

static const sg_node *expect_iq_error(const mdg_out *out,
                                      const mdg_session *sender,
                                      const char *from, const char *err_type,
                                      const char *condition, const char *id,
                                      size_t payload_children)
{
    const sg_node *root;
    const sg_node *err;
    const sg_node *cond;

    CHECK(out->count == 1);
    if (out->count != 1) {
        return NULL;
    }
    CHECK(out->items[0].conn == sender->conn);
    root = out->items[0].stanza;
    check_iq_full(root, "error", id, from, sender->full);
    if (!root) {
        return NULL;
    }
    CHECK(root->child_count == payload_children + 1);
    err = sg_child(root, "jabber:client", "error");
    CHECK(err != NULL);
    if (!err) {
        return root;
    }
    CHECK_STR(sg_attr_val(err, "type"), err_type);
    cond = sg_child(err, STANZAS_NS, condition);
    CHECK(cond != NULL);
    return root;
}

static void check_identity(const char *label, const sg_node *query,
                           const char *category, const char *type,
                           const char *name, size_t want_attrs)
{
    const sg_node *id;

    id = sg_child(query, MDG_DISCO_INFO_NS, "identity");
    if (!id) {
        fprintf(stderr, "FAIL [%s]: missing identity\n", label);
        g_failures++;
        return;
    }
    CHECK(id->attr_count == want_attrs);
    CHECK_STR(sg_attr_val(id, "category"), category);
    CHECK_STR(sg_attr_val(id, "type"), type);
    if (name) {
        CHECK_STR(sg_attr_val(id, "name"), name);
    } else {
        CHECK(sg_attr_val(id, "name") == NULL);
    }
}

static void check_features(const char *label, const sg_node *query,
                           const char *const *features, size_t n)
{
    size_t i;
    size_t count = 0;

    if (!query) {
        return;
    }
    for (i = 0; i < query->child_count; i++) {
        const sg_node *c = &query->children[i];

        if (c->local && strcmp(c->local, "feature") == 0) {
            if (count >= n) {
                fprintf(stderr, "FAIL [%s]: extra feature\n", label);
                g_failures++;
                continue;
            }
            CHECK_STR(c->ns, MDG_DISCO_INFO_NS);
            CHECK(c->attr_count == 1);
            CHECK_STR(sg_attr_val(c, "var"), features[count]);
            count++;
        }
    }
    CHECK(count == n);
}

static void check_item_list(const char *label, const sg_node *query,
                            const char *const *jids, size_t n)
{
    size_t i;
    size_t count = 0;

    if (!query) {
        return;
    }
    for (i = 0; i < query->child_count; i++) {
        const sg_node *c = &query->children[i];

        CHECK_STR(c->ns, MDG_DISCO_ITEMS_NS);
        CHECK_STR(c->local, "item");
        CHECK(count_attr(c, "jid") == 1);
        if (count >= n) {
            fprintf(stderr, "FAIL [%s]: extra item\n", label);
            g_failures++;
            count++;
            continue;
        }
        CHECK_STR(sg_attr_val(c, "jid"), jids[count]);
        CHECK(c->attr_count == 1);
        CHECK(c->child_count == 0);
        count++;
    }
    CHECK(count == n);
}

static const char *const k_base_features[] = {
    MDG_DISCO_INFO_NS, MDG_DISCO_ITEMS_NS, MAM_NS,
    "urn:xmpp:mam:2#extended", SID_NS,
};

static const char *const k_muc_features[] = {
    MDG_DISCO_INFO_NS, MDG_DISCO_ITEMS_NS, MAM_NS,
    "urn:xmpp:mam:2#extended", SID_NS,
    "urn:xmpp:mam:2#groupchat-available",
};

/* ---- tests --------------------------------------------------------------- */

static void test_disco_is_query(void)
{
    sp_node *sp = NULL;

    CHECK(mdg_disco_is_query(NULL) == 0);

    CHECK(parse_sp("<iq type='get' id='q1'>"
                   "<query xmlns='" MDG_DISCO_INFO_NS "'/></iq>",
                   &sp) == 0);
    CHECK(sp && mdg_disco_is_query(sp) == 1);
    mdg_sp_free(sp);

    CHECK(parse_sp("<iq type='get' id='q2'>"
                   "<query xmlns='" MDG_DISCO_ITEMS_NS "'/></iq>",
                   &sp) == 0);
    CHECK(sp && mdg_disco_is_query(sp) == 1);
    mdg_sp_free(sp);

    CHECK(parse_sp("<iq type='get' id='q3'>"
                   "<query xmlns='" MDG_DISCO_INFO_NS "'/>"
                   "<x xmlns='urn:x'/></iq>",
                   &sp) == 0);
    CHECK(sp && mdg_disco_is_query(sp) == 1);
    mdg_sp_free(sp);

    CHECK(parse_sp("<iq type='get' id='q4'>"
                   "<query xmlns='urn:x'/></iq>",
                   &sp) == 0);
    CHECK(sp && mdg_disco_is_query(sp) == 0);
    mdg_sp_free(sp);

    CHECK(parse_sp("<iq type='get' id='q5'><x xmlns='urn:x'/></iq>",
                   &sp) == 0);
    CHECK(sp && mdg_disco_is_query(sp) == 0);
    mdg_sp_free(sp);

    CHECK(parse_sp("<iq type='get' id='q6'/>", &sp) == 0);
    CHECK(sp && mdg_disco_is_query(sp) == 0);
    mdg_sp_free(sp);

    CHECK(parse_sp("<iq type='get' id='q7'><query/></iq>", &sp) == 0);
    CHECK(sp && mdg_disco_is_query(sp) == 0);
    mdg_sp_free(sp);

    CHECK(parse_sp("<message xmlns='jabber:client'>"
                   "<query xmlns='" MDG_DISCO_INFO_NS "'/></message>",
                   &sp) == 0);
    CHECK(sp && mdg_disco_is_query(sp) == 0);
    mdg_sp_free(sp);
}

static void test_disco_server_info_muc_disabled(void)
{
    fixture f;
    mdg_out out;
    const sg_node *query;
    const sg_node *id;

    fixture_init(&f);
    if (!f.reg || !f.sender) {
        fixture_destroy(&f);
        return;
    }
    CHECK(handle_server_xml(&f.d, f.sender, MDG_DISCO_SERVER_DOMAIN,
                            "<iq from='alice@example.test/r1'"
                            " to='example.test' type='get' id='si1'>"
                            "<query xmlns='" MDG_DISCO_INFO_NS "'/></iq>",
                            &out) == 0);
    query = expect_result_query(&out, f.sender, "si1", "example.test",
                                MDG_DISCO_INFO_NS);
    if (query) {
        CHECK(query->child_count == 6);
        check_identity("server info", query, "server", "im", "example.test",
                       3);
        check_features("server info", query, k_base_features,
                       sizeof k_base_features / sizeof k_base_features[0]);
        id = sg_child(query, MDG_DISCO_INFO_NS, "feature");
        if (id) {
            CHECK(strcmp(sg_attr_val(id, "var"),
                         "urn:xmpp:mam:2#groupchat-available") != 0);
        }
    }
    mdg_out_free(&out);

    /* Non-canonical request domain still answers from the canonical domain. */
    CHECK(handle_server_xml(&f.d, f.sender, MDG_DISCO_SERVER_DOMAIN,
                            "<iq from='alice@example.test/r1'"
                            " to='Example.TEST' type='get' id='si2'>"
                            "<query xmlns='" MDG_DISCO_INFO_NS "'/></iq>",
                            &out) == 0);
    expect_result_query(&out, f.sender, "si2", "example.test",
                        MDG_DISCO_INFO_NS);
    mdg_out_free(&out);

    fixture_destroy(&f);
}

static void test_disco_server_items_muc_disabled(void)
{
    fixture f;
    mdg_out out;
    const sg_node *query;

    fixture_init(&f);
    if (!f.reg || !f.sender) {
        fixture_destroy(&f);
        return;
    }
    CHECK(handle_server_xml(&f.d, f.sender, MDG_DISCO_SERVER_DOMAIN,
                            "<iq from='alice@example.test/r1'"
                            " to='example.test' type='get' id='st1'>"
                            "<query xmlns='" MDG_DISCO_ITEMS_NS "'/></iq>",
                            &out) == 0);
    query = expect_result_query(&out, f.sender, "st1", "example.test",
                                MDG_DISCO_ITEMS_NS);
    if (query) {
        CHECK(query->child_count == 0);
    }
    mdg_out_free(&out);
    fixture_destroy(&f);
}

static void test_disco_account_info_and_items(void)
{
    fixture f;
    mdg_out out;
    const sg_node *query;
    static const char *const items[] = {
        "alice@example.test/r1",
        "alice@example.test/r2",
    };

    fixture_init(&f);
    if (!f.reg || !f.sender) {
        fixture_destroy(&f);
        return;
    }

    /* Account info with absent to. */
    CHECK(handle_server_xml(&f.d, f.sender, MDG_DISCO_OWN_ACCOUNT,
                            "<iq from='alice@example.test/r1'"
                            " type='get' id='ai1'>"
                            "<query xmlns='" MDG_DISCO_INFO_NS "'/></iq>",
                            &out) == 0);
    query = expect_result_query(&out, f.sender, "ai1", "alice@example.test",
                                MDG_DISCO_INFO_NS);
    if (query) {
        CHECK(query->child_count == 6);
        check_identity("account info", query, "account", "registered", NULL,
                       2);
        check_features("account info", query, k_base_features,
                       sizeof k_base_features / sizeof k_base_features[0]);
    }
    mdg_out_free(&out);

    /* Account info addressed to own bare JID. */
    CHECK(handle_server_xml(&f.d, f.sender, MDG_DISCO_OWN_ACCOUNT,
                            "<iq from='alice@example.test/r1'"
                            " to='alice@example.test' type='get' id='ai2'>"
                            "<query xmlns='" MDG_DISCO_INFO_NS "'/></iq>",
                            &out) == 0);
    expect_result_query(&out, f.sender, "ai2", "alice@example.test",
                        MDG_DISCO_INFO_NS);
    mdg_out_free(&out);

    /* Account items with absent to: sorted active resources, no bob. The
     * fixture binds r2 before r1, so output order must come from the sort. */
    CHECK(handle_server_xml(&f.d, f.sender, MDG_DISCO_OWN_ACCOUNT,
                            "<iq from='alice@example.test/r1'"
                            " type='get' id='at1'>"
                            "<query xmlns='" MDG_DISCO_ITEMS_NS "'/></iq>",
                            &out) == 0);
    query = expect_result_query(&out, f.sender, "at1", "alice@example.test",
                                MDG_DISCO_ITEMS_NS);
    check_item_list("account items", query, items, 2);
    mdg_out_free(&out);

    /* Account items addressed to own bare JID. */
    CHECK(handle_server_xml(&f.d, f.sender, MDG_DISCO_OWN_ACCOUNT,
                            "<iq from='alice@example.test/r1'"
                            " to='alice@example.test' type='get' id='at2'>"
                            "<query xmlns='" MDG_DISCO_ITEMS_NS "'/></iq>",
                            &out) == 0);
    query = expect_result_query(&out, f.sender, "at2", "alice@example.test",
                                MDG_DISCO_ITEMS_NS);
    check_item_list("account items to bare", query, items, 2);
    mdg_out_free(&out);

    fixture_destroy(&f);
}

static void test_disco_muc_enabled_features(void)
{
    fixture f;
    mdg_muc muc;
    mdg_disco d;
    mdg_out out;
    const sg_node *query;
    static const char *const muc_items[] = { "muc.example.test" };
    static const char *const account_items[] = {
        "alice@example.test/r1",
        "alice@example.test/r2",
    };

    fixture_init(&f);
    if (!f.reg || !f.sender) {
        fixture_destroy(&f);
        return;
    }
    memset(&muc, 0, sizeof muc);
    muc.enabled = 1;
    snprintf(muc.muc_domain, sizeof muc.muc_domain, "%s", "muc.example.test");
    mdg_disco_init(&d, "example.test", &muc, f.reg);

    CHECK(handle_server_xml(&d, f.sender, MDG_DISCO_SERVER_DOMAIN,
                            "<iq from='alice@example.test/r1'"
                            " to='example.test' type='get' id='mi1'>"
                            "<query xmlns='" MDG_DISCO_INFO_NS "'/></iq>",
                            &out) == 0);
    query = expect_result_query(&out, f.sender, "mi1", "example.test",
                                MDG_DISCO_INFO_NS);
    if (query) {
        CHECK(query->child_count == 7);
        check_identity("muc server info", query, "server", "im",
                       "example.test", 3);
        check_features("muc server info", query, k_muc_features,
                       sizeof k_muc_features / sizeof k_muc_features[0]);
    }
    mdg_out_free(&out);

    CHECK(handle_server_xml(&d, f.sender, MDG_DISCO_SERVER_DOMAIN,
                            "<iq from='alice@example.test/r1'"
                            " to='example.test' type='get' id='mi2'>"
                            "<query xmlns='" MDG_DISCO_ITEMS_NS "'/></iq>",
                            &out) == 0);
    query = expect_result_query(&out, f.sender, "mi2", "example.test",
                                MDG_DISCO_ITEMS_NS);
    check_item_list("muc server items", query, muc_items, 1);
    mdg_out_free(&out);

    CHECK(handle_server_xml(&d, f.sender, MDG_DISCO_OWN_ACCOUNT,
                            "<iq from='alice@example.test/r1'"
                            " type='get' id='mi3'>"
                            "<query xmlns='" MDG_DISCO_INFO_NS "'/></iq>",
                            &out) == 0);
    query = expect_result_query(&out, f.sender, "mi3",
                                "alice@example.test", MDG_DISCO_INFO_NS);
    if (query) {
        CHECK(query->child_count == 7);
        check_identity("muc account info", query, "account", "registered",
                       NULL, 2);
        check_features("muc account info", query, k_muc_features,
                       sizeof k_muc_features / sizeof k_muc_features[0]);
    }
    mdg_out_free(&out);

    CHECK(handle_server_xml(&d, f.sender, MDG_DISCO_OWN_ACCOUNT,
                            "<iq from='alice@example.test/r1'"
                            " type='get' id='mi4'>"
                            "<query xmlns='" MDG_DISCO_ITEMS_NS "'/></iq>",
                            &out) == 0);
    query = expect_result_query(&out, f.sender, "mi4",
                                "alice@example.test", MDG_DISCO_ITEMS_NS);
    check_item_list("muc account items", query, account_items, 2);
    mdg_out_free(&out);

    fixture_destroy(&f);
}

static void check_account_error(fixture *f, const char *xml,
                                const char *err_type, const char *condition,
                                const char *id, size_t payload_children)
{
    mdg_out out;

    CHECK(handle_server_xml(&f->d, f->sender, MDG_DISCO_OWN_ACCOUNT, xml,
                            &out) == 0);
    expect_iq_error(&out, f->sender, "alice@example.test", err_type, condition,
                    id, payload_children);
    mdg_out_free(&out);
}

static void test_disco_query_validation(void)
{
    fixture f;
    mdg_out out;
    const sg_node *root;

    fixture_init(&f);
    if (!f.reg || !f.sender) {
        fixture_destroy(&f);
        return;
    }

    /* set -> modify/bad-request, payload echoed. */
    check_account_error(&f,
                        "<iq from='alice@example.test/r1' type='set'"
                        " id='v1'><query xmlns='" MDG_DISCO_INFO_NS "'/>"
                        "</iq>",
                        "modify", "bad-request", "v1", 1);

    /* query with child element -> bad-request. */
    check_account_error(&f,
                        "<iq from='alice@example.test/r1' type='get'"
                        " id='v2'><query xmlns='" MDG_DISCO_INFO_NS "'>"
                        "<item jid='x@example.test'/></query></iq>",
                        "modify", "bad-request", "v2", 1);

    /* non-whitespace text -> bad-request. */
    check_account_error(&f,
                        "<iq from='alice@example.test/r1' type='get'"
                        " id='v3'><query xmlns='" MDG_DISCO_INFO_NS "'>"
                        "hi</query></iq>",
                        "modify", "bad-request", "v3", 1);

    /* node attribute (any value) -> item-not-found. */
    check_account_error(&f,
                        "<iq from='alice@example.test/r1' type='get'"
                        " id='v4'><query xmlns='" MDG_DISCO_INFO_NS "'"
                        " node='x'/></iq>",
                        "cancel", "item-not-found", "v4", 1);
    check_account_error(&f,
                        "<iq from='alice@example.test/r1' type='get'"
                        " id='v5'><query xmlns='" MDG_DISCO_INFO_NS "'"
                        " node=''/></iq>",
                        "cancel", "item-not-found", "v5", 1);

    /* unknown attribute -> bad-request. */
    check_account_error(&f,
                        "<iq from='alice@example.test/r1' type='get'"
                        " id='v6'><query xmlns='" MDG_DISCO_INFO_NS "'"
                        " foo='bar'/></iq>",
                        "modify", "bad-request", "v6", 1);

    /* Two IQ children where one is a disco query -> bad-request. */
    CHECK(handle_server_xml(&f.d, f.sender, MDG_DISCO_SERVER_DOMAIN,
                            "<iq from='alice@example.test/r1'"
                            " to='example.test' type='get' id='v7'>"
                            "<query xmlns='" MDG_DISCO_INFO_NS "'/>"
                            "<ping xmlns='urn:xmpp:ping'/></iq>",
                            &out) == 0);
    root = expect_iq_error(&out, f.sender, "example.test", "modify",
                           "bad-request", "v7", 2);
    if (root && root->child_count == 3) {
        CHECK(sg_child(root, MDG_DISCO_INFO_NS, "query") != NULL);
        CHECK(sg_child(root, "urn:xmpp:ping", "ping") != NULL);
    }
    mdg_out_free(&out);

    /* Two disco queries -> bad-request. */
    check_account_error(&f,
                        "<iq from='alice@example.test/r1' type='get'"
                        " id='v8'><query xmlns='" MDG_DISCO_INFO_NS "'/>"
                        "<query xmlns='" MDG_DISCO_ITEMS_NS "'/></iq>",
                        "modify", "bad-request", "v8", 2);

    /* No disco query at all -> bad-request. */
    check_account_error(&f,
                        "<iq from='alice@example.test/r1' type='get'"
                        " id='v9'><q xmlns='urn:x'/></iq>",
                        "modify", "bad-request", "v9", 1);

    /* Query in an unrelated namespace -> bad-request. */
    check_account_error(&f,
                        "<iq from='alice@example.test/r1' type='get'"
                        " id='v10'><query xmlns='urn:x'/></iq>",
                        "modify", "bad-request", "v10", 1);

    /* Whitespace-only query text is accepted. */
    CHECK(handle_server_xml(&f.d, f.sender, MDG_DISCO_OWN_ACCOUNT,
                            "<iq from='alice@example.test/r1' type='get'"
                            " id='v11'><query xmlns='" MDG_DISCO_ITEMS_NS "'>"
                            " \n </query></iq>",
                            &out) == 0);
    expect_result_query(&out, f.sender, "v11", "alice@example.test",
                        MDG_DISCO_ITEMS_NS);
    mdg_out_free(&out);

    fixture_destroy(&f);
}

static void test_disco_budget(void)
{
    fixture f;
    mdg_out out;
    mdg_session *extra[32];
    char res[1001];
    size_t i;

    memset(extra, 0, sizeof extra);
    fixture_init(&f);
    if (!f.reg || !f.sender) {
        fixture_destroy(&f);
        return;
    }
    memset(res, 'x', 996);
    for (i = 0; i < 32; i++) {
        mdg_session *old = NULL;
        mdg_bind_status st;

        snprintf(res + 996, 5, "%04u", (unsigned)i);
        st = mdg_registry_bind(f.reg, "alice", "example.test", res, NULL,
                               NULL, NULL, &extra[i], &old);
        if (st != MDG_BIND_OK || !extra[i] || old)
            CHECK(0);
        if (extra[i]) {
            mdg_session_activate(extra[i]);
        }
    }
    CHECK(handle_server_xml(&f.d, f.sender, MDG_DISCO_OWN_ACCOUNT,
                            "<iq from='alice@example.test/r1' type='get'"
                            " id='bg1'><query xmlns='" MDG_DISCO_ITEMS_NS "'/>"
                            "</iq>",
                            &out) == 0);
    expect_iq_error(&out, f.sender, "alice@example.test", "cancel",
                    "resource-constraint", "bg1", 1);
    mdg_out_free(&out);

    fixture_destroy(&f);
    for (i = 0; i < 32; i++) {
        mdg_session_free(extra[i]);
    }
}

/* ---- MUC service/room disco fixture and tests --------------------------- */

typedef struct {
    char dir[MDG_TEST_PATH_MAX];
    char db[MDG_TEST_PATH_MAX];
    xmp_persistence *store;
    mdg_mam mam;
    mdg_muc muc;
    mdg_registry *reg;
    mdg_session *alice;
    mdg_session *bob;
    int conn_alice;
    int conn_bob;
    mdg_disco d;
} muc_fixture;

static int mf_init(muc_fixture *f)
{
    xmp_error err;
    mdg_session *old = NULL;

    memset(f, 0, sizeof *f);
    if (mdg_test_make_temp_dir(f->dir, sizeof f->dir) != 0) {
        return -1;
    }
    if (mdg_test_path_join(f->db, sizeof f->db, f->dir, "madrigal.sqlite") !=
        0) {
        return -1;
    }
    if (mdg_test_template_persistence_copy("disco-unit", f->db) != 0) {
        return -1;
    }
    xmp_error_clear(&err);
    if (xmp_sqlite_open(f->db, &f->store, &err) != XMP_OK || !f->store) {
        return -1;
    }
    mdg_mam_init(&f->mam, f->store);
    mdg_muc_init(&f->muc, f->store, &f->mam, "example.test",
                 "conference.example.test");
    f->reg = mdg_registry_create();
    if (!f->reg) {
        return -1;
    }
    if (mdg_registry_bind(f->reg, "alice", "example.test", "r1",
                          &f->conn_alice, NULL, NULL, &f->alice,
                          &old) != MDG_BIND_OK ||
        !f->alice || old) {
        return -1;
    }
    mdg_session_activate(f->alice);
    old = NULL;
    if (mdg_registry_bind(f->reg, "bob", "example.test", "r1",
                          &f->conn_bob, NULL, NULL, &f->bob,
                          &old) != MDG_BIND_OK ||
        !f->bob || old) {
        return -1;
    }
    mdg_session_activate(f->bob);
    mdg_disco_init(&f->d, "example.test", &f->muc, f->reg);
    return 0;
}

static void mf_destroy(muc_fixture *f)
{
    mdg_muc_destroy(&f->muc);
    if (f->reg) {
        mdg_registry_destroy(f->reg);
    }
    mdg_session_free(f->alice);
    mdg_session_free(f->bob);
    if (f->store) {
        xmp_close(f->store);
    }
    if (f->dir[0]) {
        mdg_test_remove_dir(f->dir);
    }
    memset(f, 0, sizeof *f);
}

static int send_raw_iq(muc_fixture *f, mdg_session *s, const char *xml,
                       mdg_out *out)
{
    sp_node *sp = NULL;
    int rc;

    memset(out, 0, sizeof *out);
    if (parse_sp(xml, &sp) != 0) {
        return -1;
    }
    rc = mdg_muc_handle_iq(&f->muc, s, sp, out);
    mdg_sp_free(sp);
    return rc;
}

static int send_disco_iq(muc_fixture *f, mdg_session *s, const char *id,
                         const char *to, const char *ns, mdg_out *out)
{
    char xml[1024];

    snprintf(xml, sizeof xml,
             "<iq type='get' id='%s' from='%s' to='%s'>"
             "<query xmlns='%s'/></iq>", id, s->full, to, ns);
    return send_raw_iq(f, s, xml, out);
}

static void mf_join(muc_fixture *f, mdg_session *s, const char *room,
                    const char *nick, mdg_out *out)
{
    char xml[1024];
    sp_node *sp = NULL;

    snprintf(xml, sizeof xml,
             "<presence from='%s' to='%s/%s'>"
             "<x xmlns='" MUC_NS "'/></presence>",
             s->full, room, nick);
    memset(out, 0, sizeof *out);
    CHECK(parse_sp(xml, &sp) == 0);
    if (sp) {
        CHECK(mdg_muc_handle_presence(&f->muc, s, sp, out) == 0);
        mdg_sp_free(sp);
    }
    mdg_out_free(out);
    memset(out, 0, sizeof *out);
}

static void mf_owner_set(muc_fixture *f, mdg_session *s, const char *room,
                         const char *id, const char *fields, mdg_out *out)
{
    char xml[4096];

    snprintf(xml, sizeof xml,
             "<iq type='set' id='%s' from='%s' to='%s'>"
             "<query xmlns='" MUC_OWNER_NS "'>"
             "<x xmlns='" XDATA_NS "' type='submit'>%s</x>"
             "</query></iq>",
             id, s->full, room, fields ? fields : "");
    CHECK(send_raw_iq(f, s, xml, out) == 0);
    CHECK(out->count == 1);
    mdg_out_free(out);
    memset(out, 0, sizeof *out);
}

static void mf_set_subject(muc_fixture *f, mdg_session *s, const char *room,
                           const char *subject, mdg_out *out)
{
    char xml[2048];
    sp_node *sp = NULL;

    snprintf(xml, sizeof xml,
             "<message from='%s' to='%s' type='groupchat'>"
             "<subject>%s</subject></message>",
             s->full, room, subject);
    memset(out, 0, sizeof *out);
    CHECK(parse_sp(xml, &sp) == 0);
    if (sp) {
        CHECK(mdg_muc_handle_message(&f->muc, s, sp, out) == 0);
        mdg_sp_free(sp);
    }
    mdg_out_free(out);
    memset(out, 0, sizeof *out);
}

static void check_room_item_list(const char *label, const sg_node *query,
                                 const char *const *jids,
                                 const char *const *names, size_t n)
{
    size_t i;
    size_t count = 0;

    if (!query) {
        return;
    }
    for (i = 0; i < query->child_count; i++) {
        const sg_node *c = &query->children[i];

        CHECK_STR(c->ns, MDG_DISCO_ITEMS_NS);
        CHECK_STR(c->local, "item");
        CHECK(count_attr(c, "jid") == 1);
        CHECK(c->child_count == 0);
        if (count >= n) {
            fprintf(stderr, "FAIL [%s]: extra item\n", label);
            g_failures++;
            count++;
            continue;
        }
        CHECK_STR(sg_attr_val(c, "jid"), jids[count]);
        if (names && names[count]) {
            CHECK_STR(sg_attr_val(c, "name"), names[count]);
            CHECK(c->attr_count == 2);
        } else {
            CHECK(sg_attr_val(c, "name") == NULL);
            CHECK(c->attr_count == 1);
        }
        count++;
    }
    CHECK(count == n);
}

static const sg_node *sg_field(const sg_node *x, const char *var)
{
    size_t i;

    if (!x) {
        return NULL;
    }
    for (i = 0; i < x->child_count; i++) {
        const sg_node *f = &x->children[i];

        if (is_ns(f->ns, XDATA_NS) && f->local &&
            strcmp(f->local, "field") == 0 &&
            sg_attr_val(f, "var") && strcmp(sg_attr_val(f, "var"), var) == 0) {
            return f;
        }
    }
    return NULL;
}

static const char *sg_field_value(const sg_node *x, const char *var)
{
    const sg_node *f = sg_field(x, var);
    const sg_node *val;

    if (!f) {
        return NULL;
    }
    val = sg_child(f, XDATA_NS, "value");
    return val ? val->text : NULL;
}

static void check_roominfo_form(const char *label, const sg_node *query,
                                const char *desc, const char *subject,
                                const char *occupants)
{
    const sg_node *x = sg_child(query, XDATA_NS, "x");
    size_t want = 2 + (desc ? 1 : 0) + (subject ? 1 : 0);
    const sg_node *f;

    CHECK(x != NULL);
    if (!x) {
        return;
    }
    CHECK(x->attr_count == 1);
    CHECK_STR(sg_attr_val(x, "type"), "result");
    CHECK(x->child_count == want);
    f = sg_child(x, XDATA_NS, "field");
    CHECK(f != NULL);
    if (f) {
        CHECK(sg_field(x, "FORM_TYPE") == f);
        CHECK(f->attr_count == 2);
        CHECK_STR(sg_attr_val(f, "var"), "FORM_TYPE");
        CHECK_STR(sg_attr_val(f, "type"), "hidden");
        CHECK_STR(sg_field_value(x, "FORM_TYPE"), MUC_ROOMINFO_NS);
    }
    if (desc) {
        f = sg_field(x, "muc#roominfo_description");
        CHECK(f != NULL);
        if (f) {
            CHECK_STR(sg_attr_val(f, "type"), "text-single");
            CHECK_STR(sg_field_value(x, "muc#roominfo_description"), desc);
        }
    } else {
        CHECK(sg_field(x, "muc#roominfo_description") == NULL);
    }
    if (subject) {
        f = sg_field(x, "muc#roominfo_subject");
        CHECK(f != NULL);
        if (f) {
            CHECK_STR(sg_attr_val(f, "type"), "text-single");
            CHECK_STR(sg_field_value(x, "muc#roominfo_subject"), subject);
        }
    } else {
        CHECK(sg_field(x, "muc#roominfo_subject") == NULL);
    }
    f = sg_field(x, "muc#roominfo_occupants");
    CHECK(f != NULL);
    if (f) {
        CHECK_STR(sg_attr_val(f, "type"), "text-single");
        CHECK_STR(sg_field_value(x, "muc#roominfo_occupants"), occupants);
    }
    (void)label;
}

static const char *const k_service_features[] = {
    MDG_DISCO_INFO_NS,
    MDG_DISCO_ITEMS_NS,
    MUC_NS,
    MAM_NS,
    "urn:xmpp:mam:2#extended",
};

static const char *const k_room_full_features[] = {
    MDG_DISCO_INFO_NS,
    MUC_NS,
    MAM_NS,
    "urn:xmpp:mam:2#extended",
    SID_NS,
    "muc_public",
    "muc_membersonly",
    "muc_persistent",
    "muc_moderated",
    "muc_nonanonymous",
    "muc_unsecured",
};

static const char *const k_room_default_features[] = {
    MDG_DISCO_INFO_NS,
    MUC_NS,
    MAM_NS,
    "urn:xmpp:mam:2#extended",
    SID_NS,
    "muc_public",
    "muc_open",
    "muc_temporary",
    "muc_unmoderated",
    "muc_semianonymous",
    "muc_unsecured",
};

static void test_disco_muc_service_when_disabled(void)
{
    fixture f;
    mdg_muc muc;
    mdg_disco d;
    mdg_disco d2;
    mdg_out out;
    sp_node *sp = NULL;
    const char *xml =
        "<iq type='get' id='d0' from='alice@example.test/r1' "
        "to='conference.example.test'>"
        "<query xmlns='" MDG_DISCO_INFO_NS "'/></iq>";

    fixture_init(&f);
    if (!f.reg || !f.sender) {
        fixture_destroy(&f);
        return;
    }
    CHECK(parse_sp(xml, &sp) == 0);
    if (sp) {
        /* muc NULL (MUC disabled): service/room handler rejects. */
        CHECK(mdg_disco_handle_muc(&f.d, f.sender, sp,
                                   "conference.example.test", 0, &out) == 0);
        expect_iq_error(&out, f.sender, "conference.example.test", "cancel",
                        "service-unavailable", "d0", 1);
        mdg_out_free(&out);
        CHECK(mdg_disco_handle_muc(&f.d, f.sender, sp,
                                   "room@conference.example.test", 1,
                                   &out) == 0);
        expect_iq_error(&out, f.sender, "room@conference.example.test",
                        "cancel", "service-unavailable", "d0", 1);
        mdg_out_free(&out);

        /* Enabled zeroed muc: is_target false, handler no output. */
        memset(&muc, 0, sizeof muc);
        snprintf(muc.local_domain, sizeof muc.local_domain, "example.test");
        snprintf(muc.muc_domain, sizeof muc.muc_domain,
                 "conference.example.test");
        muc.enabled = 0;
        CHECK(mdg_muc_is_target(&muc, sp) == 0);
        CHECK(mdg_muc_handle_iq(&muc, f.sender, sp, &out) == 0);
        CHECK(out.count == 0);
        mdg_out_free(&out);

        mdg_disco_init(&d, "example.test", &muc, f.reg);
        CHECK(mdg_disco_handle_muc(&d, f.sender, sp,
                                   "conference.example.test", 0, &out) == 0);
        expect_iq_error(&out, f.sender, "conference.example.test", "cancel",
                        "service-unavailable", "d0", 1);
        mdg_out_free(&out);

        /* muc struct enabled but NULL in disco context. */
        muc.enabled = 1;
        mdg_disco_init(&d2, "example.test", NULL, f.reg);
        CHECK(mdg_disco_handle_muc(&d2, f.sender, sp,
                                   "conference.example.test", 0, &out) == 0);
        expect_iq_error(&out, f.sender, "conference.example.test", "cancel",
                        "service-unavailable", "d0", 1);
        mdg_out_free(&out);
        mdg_sp_free(sp);
    }
    fixture_destroy(&f);
}

static void test_disco_muc_service_info_and_items(void)
{
    muc_fixture f;
    mdg_out out;
    const sg_node *query;
    const char *r1 = "room1@conference.example.test";
    const char *r2 = "room2@conference.example.test";
    const char *r3 = "locked@conference.example.test";
    static const char *const jids[] = {
        "room1@conference.example.test",
        "room2@conference.example.test",
    };
    static const char *const names[] = { "Room One", NULL };

    if (mf_init(&f) != 0) {
        mf_destroy(&f);
        return;
    }
    /* Created in reverse order (room2 before room1) so the item list proves
     * the handler's sort rather than matching creation order. */
    mf_join(&f, f.bob, r2, "n2", &out);
    mf_owner_set(&f, f.bob, r2, "c2", NULL, &out);
    mf_join(&f, f.alice, r1, "n1", &out);
    mf_owner_set(&f, f.alice, r1, "c1",
                 MUC_FORM_TYPE_FIELD
                 "<field var='muc#roomconfig_roomname'>"
                 "<value>Room One</value></field>",
                 &out);
    mf_join(&f, f.bob, r3, "n3", &out);

    /* Service info through the real mdg_muc_handle_iq dispatch. */
    CHECK(send_disco_iq(&f, f.alice, "si1", "conference.example.test",
                        MDG_DISCO_INFO_NS, &out) == 0);
    query = expect_result_query(&out, f.alice, "si1",
                                "conference.example.test", MDG_DISCO_INFO_NS);
    if (query) {
        CHECK(query->child_count == 6);
        check_identity("service info", query, "conference", "text", NULL, 2);
        check_features("service info", query, k_service_features,
                       sizeof k_service_features / sizeof k_service_features[0]);
    }
    mdg_out_free(&out);

    /* Service items: sorted active rooms, roomname as name, locked absent. */
    CHECK(send_disco_iq(&f, f.alice, "si2", "conference.example.test",
                        MDG_DISCO_ITEMS_NS, &out) == 0);
    query = expect_result_query(&out, f.alice, "si2",
                                "conference.example.test", MDG_DISCO_ITEMS_NS);
    check_room_item_list("service items", query, jids, names, 2);
    mdg_out_free(&out);

    /* Direct handler call produces the same service info. */
    {
        sp_node *sp = NULL;

        CHECK(parse_sp("<iq type='get' id='si3' "
                       "from='alice@example.test/r1' "
                       "to='conference.example.test'>"
                       "<query xmlns='" MDG_DISCO_INFO_NS "'/></iq>",
                       &sp) == 0);
        if (sp) {
            CHECK(mdg_disco_handle_muc(&f.d, f.alice, sp,
                                       "conference.example.test", 0, &out) == 0);
            query = expect_result_query(&out, f.alice, "si3",
                                        "conference.example.test",
                                        MDG_DISCO_INFO_NS);
            if (query) {
                check_features("service info direct", query,
                               k_service_features,
                               sizeof k_service_features /
                                   sizeof k_service_features[0]);
            }
            mdg_out_free(&out);
            mdg_sp_free(sp);
        }
    }
    mf_destroy(&f);
}

static void test_disco_room_info_features(void)
{
    muc_fixture f;
    mdg_out out;
    const sg_node *query;
    const char *ra = "full@conference.example.test";
    const char *rb = "plain@conference.example.test";

    if (mf_init(&f) != 0) {
        mf_destroy(&f);
        return;
    }
    /* Room A: all flags on/anyone, name, desc, subject. */
    mf_join(&f, f.alice, ra, "n1", &out);
    mf_owner_set(&f, f.alice, ra, "ca",
                 MUC_FORM_TYPE_FIELD
                 "<field var='muc#roomconfig_persistentroom'>"
                 "<value>1</value></field>"
                 "<field var='muc#roomconfig_membersonly'>"
                 "<value>1</value></field>"
                 "<field var='muc#roomconfig_moderatedroom'>"
                 "<value>1</value></field>"
                 "<field var='muc#roomconfig_whois'>"
                 "<value>anyone</value></field>"
                 "<field var='muc#roomconfig_roomname'>"
                 "<value>Named Place</value></field>"
                 "<field var='muc#roomconfig_roomdesc'>"
                 "<value>Desc A</value></field>",
                 &out);
    mf_set_subject(&f, f.alice, ra, "Subj A", &out);

    /* Room B: defaults, two occupants. */
    mf_join(&f, f.bob, rb, "n2", &out);
    mf_owner_set(&f, f.bob, rb, "cb", NULL, &out);
    mf_join(&f, f.alice, rb, "n1", &out);
    CHECK(mdg_muc_occupant_count(&f.muc, rb) == 2);

    CHECK(send_disco_iq(&f, f.alice, "ri1", ra, MDG_DISCO_INFO_NS, &out) == 0);
    query = expect_result_query(&out, f.alice, "ri1", ra, MDG_DISCO_INFO_NS);
    if (query) {
        CHECK(query->child_count == 13);
        check_identity("room A info", query, "conference", "text",
                       "Named Place", 3);
        check_features("room A features", query, k_room_full_features,
                       sizeof k_room_full_features /
                           sizeof k_room_full_features[0]);
        check_roominfo_form("room A form", query, "Desc A", "Subj A", "1");
    }
    mdg_out_free(&out);

    CHECK(send_disco_iq(&f, f.alice, "ri2", rb, MDG_DISCO_INFO_NS, &out) == 0);
    query = expect_result_query(&out, f.alice, "ri2", rb, MDG_DISCO_INFO_NS);
    if (query) {
        CHECK(query->child_count == 13);
        check_identity("room B info", query, "conference", "text", NULL, 2);
        check_features("room B features", query, k_room_default_features,
                       sizeof k_room_default_features /
                           sizeof k_room_default_features[0]);
        check_roominfo_form("room B form", query, NULL, NULL, "2");
    }
    mdg_out_free(&out);
    mf_destroy(&f);
}

static void test_disco_room_errors_and_items(void)
{
    muc_fixture f;
    mdg_out out;
    const sg_node *root;
    const char *room = "err@conference.example.test";
    const char *locked = "lock@conference.example.test";
    const char *unknown = "nope@conference.example.test";
    char xml[1024];

    if (mf_init(&f) != 0) {
        mf_destroy(&f);
        return;
    }
    mf_join(&f, f.alice, room, "n1", &out);
    mf_owner_set(&f, f.alice, room, "c1", NULL, &out);
    mf_join(&f, f.bob, locked, "n2", &out);

    /* Unknown and locked rooms -> item-not-found with payload echo. */
    CHECK(send_disco_iq(&f, f.alice, "e1", unknown, MDG_DISCO_INFO_NS,
                        &out) == 0);
    root = expect_iq_error(&out, f.alice, unknown, "cancel", "item-not-found",
                           "e1", 1);
    if (root) {
        CHECK(sg_child(root, MDG_DISCO_INFO_NS, "query") != NULL);
    }
    mdg_out_free(&out);

    CHECK(send_disco_iq(&f, f.alice, "e2", locked, MDG_DISCO_INFO_NS,
                        &out) == 0);
    expect_iq_error(&out, f.alice, locked, "cancel", "item-not-found", "e2",
                    1);
    mdg_out_free(&out);

    CHECK(send_disco_iq(&f, f.alice, "e3", locked, MDG_DISCO_ITEMS_NS,
                        &out) == 0);
    expect_iq_error(&out, f.alice, locked, "cancel", "item-not-found", "e3",
                    1);
    mdg_out_free(&out);

    /* Room disco#items -> service-unavailable. */
    CHECK(send_disco_iq(&f, f.alice, "e4", room, MDG_DISCO_ITEMS_NS,
                        &out) == 0);
    expect_iq_error(&out, f.alice, room, "cancel", "service-unavailable",
                    "e4", 1);
    mdg_out_free(&out);

    /* Mixed disco query + owner query at room bare -> bad-request. */
    snprintf(xml, sizeof xml,
             "<iq type='get' id='e5' from='%s' to='%s'>"
             "<query xmlns='" MUC_OWNER_NS "'/>"
             "<query xmlns='" MDG_DISCO_INFO_NS "'/></iq>",
             f.alice->full, room);
    CHECK(send_raw_iq(&f, f.alice, xml, &out) == 0);
    root = expect_iq_error(&out, f.alice, room, "modify", "bad-request", "e5",
                           2);
    if (root) {
        CHECK(sg_child(root, MUC_OWNER_NS, "query") != NULL);
        CHECK(sg_child(root, MDG_DISCO_INFO_NS, "query") != NULL);
    }
    mdg_out_free(&out);

    /* Mixed disco query + MAM query at MUC service -> bad-request. */
    snprintf(xml, sizeof xml,
             "<iq type='get' id='e6' from='%s' "
             "to='conference.example.test'>"
             "<query xmlns='%s'/>"
             "<query xmlns='" MDG_DISCO_ITEMS_NS "'/></iq>",
             f.alice->full, MAM_NS);
    CHECK(send_raw_iq(&f, f.alice, xml, &out) == 0);
    expect_iq_error(&out, f.alice, "conference.example.test", "modify",
                    "bad-request", "e6", 2);
    mdg_out_free(&out);

    /* Service non-disco IQ keeps the legacy service-unavailable error. */
    snprintf(xml, sizeof xml,
             "<iq type='get' id='e7' from='%s' "
             "to='conference.example.test'>"
             "<query xmlns='" MUC_OWNER_NS "'/></iq>",
             f.alice->full);
    CHECK(send_raw_iq(&f, f.alice, xml, &out) == 0);
    expect_iq_error(&out, f.alice, "conference.example.test", "cancel",
                    "service-unavailable", "e7", 1);
    mdg_out_free(&out);

    /* Full occupant JID keeps service-unavailable even for a disco query. */
    snprintf(xml, sizeof xml,
             "<iq type='get' id='e8' from='%s' to='%s/n1'>"
             "<query xmlns='" MDG_DISCO_INFO_NS "'/></iq>",
             f.alice->full, room);
    CHECK(send_raw_iq(&f, f.alice, xml, &out) == 0);
    expect_iq_error(&out, f.alice, "err@conference.example.test/n1", "cancel",
                    "service-unavailable", "e8", 1);
    mdg_out_free(&out);

    /* Malformed disco queries: set and node. */
    snprintf(xml, sizeof xml,
             "<iq type='set' id='e9' from='%s' to='%s'>"
             "<query xmlns='" MDG_DISCO_INFO_NS "'/></iq>",
             f.alice->full, room);
    CHECK(send_raw_iq(&f, f.alice, xml, &out) == 0);
    expect_iq_error(&out, f.alice, room, "modify", "bad-request", "e9", 1);
    mdg_out_free(&out);

    snprintf(xml, sizeof xml,
             "<iq type='get' id='e10' from='%s' to='%s'>"
             "<query xmlns='" MDG_DISCO_INFO_NS "' node='x'/></iq>",
             f.alice->full, room);
    CHECK(send_raw_iq(&f, f.alice, xml, &out) == 0);
    expect_iq_error(&out, f.alice, room, "cancel", "item-not-found", "e10",
                    1);
    mdg_out_free(&out);

    mf_destroy(&f);
}

static void test_disco_room_list_budget(void)
{
    muc_fixture f;
    mdg_out out;
    char name[MDG_MUC_TEXT_MAX + 1];
    char fields[MDG_MUC_TEXT_MAX + 256];
    unsigned i;

    if (mf_init(&f) != 0) {
        mf_destroy(&f);
        return;
    }
    memset(name, 'x', MDG_MUC_TEXT_MAX);
    name[MDG_MUC_TEXT_MAX] = '\0';
    snprintf(fields, sizeof fields,
             MUC_FORM_TYPE_FIELD
             "<field var='muc#roomconfig_roomname'><value>%s</value></field>",
             name);
    for (i = 0; i < 35; i++) {
        char room[128];
        char id[16];

        snprintf(room, sizeof room, "long%02u@conference.example.test", i);
        snprintf(id, sizeof id, "c%u", i);
        mf_join(&f, f.alice, room, "a", &out);
        mf_owner_set(&f, f.alice, room, id, fields, &out);
    }
    CHECK(send_disco_iq(&f, f.alice, "bg1", "conference.example.test",
                        MDG_DISCO_ITEMS_NS, &out) == 0);
    expect_iq_error(&out, f.alice, "conference.example.test", "cancel",
                    "resource-constraint", "bg1", 1);
    mdg_out_free(&out);
    mf_destroy(&f);
}

static void test_disco_arena_ownership_and_failure(void)
{
    fixture f;
    mdg_out out;
    int n;

    fixture_init(&f);
    if (!f.reg || !f.sender) {
        fixture_destroy(&f);
        return;
    }
    memset(&out, 0, sizeof out);
    CHECK(handle_server_xml(&f.d, f.sender, MDG_DISCO_OWN_ACCOUNT,
                            "<iq from='alice@example.test/r1' type='get'"
                            " id='am1'><query xmlns='" MDG_DISCO_INFO_NS
                            "'/></iq>",
                            &out) == 0);
    CHECK(out.count == 1);
    CHECK(out.mode == MDG_OUT_ARENA);
    CHECK(out.arena != NULL);
    mdg_out_free(&out);
    CHECK(out.mode == MDG_OUT_HEAP && out.arena == NULL);

    /* Validation errors are also arena-backed. */
    CHECK(handle_server_xml(&f.d, f.sender, MDG_DISCO_OWN_ACCOUNT,
                            "<iq from='alice@example.test/r1' type='bogus'"
                            " id='am2'><query xmlns='" MDG_DISCO_INFO_NS
                            "'/></iq>",
                            &out) == 0);
    CHECK(out.count == 1);
    CHECK(out.mode == MDG_OUT_ARENA && out.arena != NULL);
    mdg_out_free(&out);

    /* Forced arena allocation failures fail cleanly with no stale arena. */
    for (n = 0; n < 24; n++) {
        int rc;

        mdg_sg_test_fail_arena_alloc_after(n);
        memset(&out, 0, sizeof out);
        rc = handle_server_xml(&f.d, f.sender, MDG_DISCO_OWN_ACCOUNT,
                               "<iq from='alice@example.test/r1' type='get'"
                               " id='am3'><query xmlns='" MDG_DISCO_INFO_NS
                               "'/></iq>",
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
    fixture_destroy(&f);
}

int main(void)
{
    test_disco_is_query();
    test_disco_server_info_muc_disabled();
    test_disco_server_items_muc_disabled();
    test_disco_account_info_and_items();
    test_disco_muc_enabled_features();
    test_disco_query_validation();
    test_disco_budget();
    test_disco_muc_service_when_disabled();
    test_disco_muc_service_info_and_items();
    test_disco_room_info_features();
    test_disco_room_errors_and_items();
    test_disco_room_list_budget();
    test_disco_arena_ownership_and_failure();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_unit_disco: all checks passed\n");
    return 0;
}
