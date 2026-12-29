#include "mdg_disco.h"

#include "mdg_jid.h"
#include "mdg_registry.h"
#include "mdg_stanza.h"
#include "stanza_parser.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define STANZAS_NS "urn:ietf:params:xml:ns:xmpp-stanzas"
#define MAM_NS "urn:xmpp:mam:2"
#define SID_NS "urn:xmpp:sid:0"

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

    /* Account items with absent to: sorted active resources, no bob. */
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

int main(void)
{
    test_disco_is_query();
    test_disco_server_info_muc_disabled();
    test_disco_server_items_muc_disabled();
    test_disco_account_info_and_items();
    test_disco_muc_enabled_features();
    test_disco_query_validation();
    test_disco_budget();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_unit_disco: all checks passed\n");
    return 0;
}
