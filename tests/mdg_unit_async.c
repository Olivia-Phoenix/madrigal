#include "mdg_async.h"

#include "mdg_roster.h"
#include "mdg_stanza.h"
#include "mdg_test_support.h"
#include "mdg_test_template.h"
#include "mdg_thread.h"
#include "stanza_generator.h"
#include "stanza_parser.h"
#include "xmpp_io.h"
#include "xmpp_persistence.h"
#include "xmpp_persistence_sqlite.h"
#include "xmpp_platform.h"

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

typedef struct fixture fixture;

struct fixture {
    char dir[MDG_TEST_PATH_MAX];
    char db_path[MDG_TEST_PATH_MAX];
    xmp_persistence *store;
    xp_io *loop;
    mdg_async *async;
    mdg_async_callbacks cb;
    int conn_current;
    int replay_return;
    size_t deliver_count;
    size_t replay_count;
    int events[64];
    size_t event_count;
    char replay_ids[8][32];
    int last_is_error;
    char last_id[64];
    char last_from[MDG_JID_MAX];
    char last_to[MDG_JID_MAX];
    char last_iq_type[32];
    char last_err_type[32];
    char last_condition[64];
    int last_child_count;
    int last_has_query_echo;
    int last_query_child_count;
    int last_query_item_count;
    char last_item_jid[MDG_JID_MAX];
    char last_item_name[64];
};

static const char *sg_attr_str(const sg_node *n, const char *local)
{
    size_t i;

    if (!n || !local)
        return NULL;
    for (i = 0; i < n->attr_count; i++) {
        const sg_attr *a = &n->attrs[i];

        if (a->local && strcmp(a->local, local) == 0)
            return a->value;
    }
    return NULL;
}

static void copy_str(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0)
        return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    snprintf(dst, cap, "%s", src);
}

static void event_push(fixture *f, int ev)
{
    if (f->event_count < sizeof f->events / sizeof f->events[0])
        f->events[f->event_count++] = ev;
}

static void inspect_out(fixture *f, const mdg_out *out)
{
    const sg_node *root;

    f->deliver_count++;
    event_push(f, 1);
    memset(&f->last_is_error, 0, sizeof(int));
    f->last_id[0] = '\0';
    f->last_from[0] = '\0';
    f->last_to[0] = '\0';
    f->last_iq_type[0] = '\0';
    f->last_err_type[0] = '\0';
    f->last_condition[0] = '\0';
    f->last_child_count = 0;
    f->last_has_query_echo = 0;
    f->last_query_child_count = 0;
    f->last_query_item_count = 0;
    f->last_item_jid[0] = '\0';
    f->last_item_name[0] = '\0';
    if (!out || out->count == 0 || !out->items)
        return;
    root = out->items[0].stanza;
    if (!root)
        return;
    copy_str(f->last_id, sizeof f->last_id, sg_attr_str(root, "id"));
    copy_str(f->last_from, sizeof f->last_from, sg_attr_str(root, "from"));
    copy_str(f->last_to, sizeof f->last_to, sg_attr_str(root, "to"));
    copy_str(f->last_iq_type, sizeof f->last_iq_type,
             sg_attr_str(root, "type"));
    f->last_child_count = (int)root->child_count;
    if (root->local && strcmp(root->local, "iq") == 0 &&
        f->last_iq_type[0] && strcmp(f->last_iq_type, "error") == 0) {
        size_t i;

        f->last_is_error = 1;
        for (i = 0; i < root->child_count; i++) {
            const sg_node *c = &root->children[i];

            if (c->local && strcmp(c->local, "error") == 0) {
                copy_str(f->last_err_type, sizeof f->last_err_type,
                         sg_attr_str(c, "type"));
                if (c->child_count > 0 && c->children) {
                    copy_str(f->last_condition, sizeof f->last_condition,
                             c->children[0].local);
                }
            } else if (c->local && strcmp(c->local, "query") == 0) {
                f->last_has_query_echo = 1;
                f->last_query_child_count = (int)c->child_count;
            }
        }
    } else if (root->child_count > 0 && root->children &&
               root->children[0].local &&
               strcmp(root->children[0].local, "query") == 0) {
        const sg_node *q = &root->children[0];

        f->last_query_item_count = (int)q->child_count;
        if (q->child_count > 0 && q->children) {
            const sg_node *item = &q->children[0];

            copy_str(f->last_item_jid, sizeof f->last_item_jid,
                     sg_attr_str(item, "jid"));
            copy_str(f->last_item_name, sizeof f->last_item_name,
                     sg_attr_str(item, "name"));
        }
    }
}

static int cb_conn_current(void *ctx, mdg_conn_id conn,
                           uint64_t session_serial, const char *full)
{
    fixture *f = (fixture *)ctx;

    (void)conn;
    (void)session_serial;
    (void)full;
    return f->conn_current;
}

static int cb_replay(void *ctx, mdg_conn_id conn, const sp_node *root)
{
    fixture *f = (fixture *)ctx;

    event_push(f, 2);
    if (f->replay_count < sizeof f->replay_ids / sizeof f->replay_ids[0]) {
        const char *id = root ? mdg_sp_attr(root, "id") : NULL;

        copy_str(f->replay_ids[f->replay_count],
                 sizeof f->replay_ids[f->replay_count], id);
    }
    (void)conn;
    f->replay_count++;
    return f->replay_return;
}

static void cb_deliver_out(void *ctx, const mdg_out *out)
{
    inspect_out((fixture *)ctx, out);
}

static void fixture_init(fixture *f)
{
    xmp_error err;

    memset(f, 0, sizeof *f);
    f->conn_current = 1;
    f->replay_return = 0;
    if (mdg_test_make_temp_dir(f->dir, sizeof f->dir) != 0) {
        CHECK(0);
        return;
    }
    if (mdg_test_path_join(f->db_path, sizeof f->db_path, f->dir,
                           "madrigal.sqlite") != 0) {
        CHECK(0);
        return;
    }
    if (mdg_test_template_persistence_copy("madrigal-async", f->db_path) !=
        0) {
        CHECK(0);
        return;
    }
    xmp_error_clear(&err);
    if (xmp_sqlite_open(f->db_path, &f->store, &err) != XMP_OK || !f->store) {
        CHECK(0);
        return;
    }
    f->loop = xp_io_create();
    if (!f->loop) {
        CHECK(0);
        return;
    }
    f->cb.ctx = f;
    f->cb.conn_current = cb_conn_current;
    f->cb.replay_stanza = cb_replay;
    f->cb.deliver_out = cb_deliver_out;
    f->async = mdg_async_create(f->loop, f->store, &f->cb);
    CHECK(f->async != NULL);
}

static void fixture_destroy(fixture *f)
{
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
    mdg_test_remove_dir(f->dir);
    memset(f->dir, 0, sizeof f->dir);
}

static sp_node *parse_xml(const char *xml)
{
    sp_node *root = NULL;

    if (mdg_sp_parse_stanza(xml, strlen(xml), &root) != MDG_SG_OK || !root) {
        CHECK(0);
        mdg_sp_free(root);
        return NULL;
    }
    return root;
}

static const char *ROSTER_GET_XML =
    "<iq type='get' id='g1'><query xmlns='jabber:iq:roster'/></iq>";

static void test_codec_roundtrip(void)
{
    char jid0[] = "bob@example.test";
    char name0[] = "Bob";
    char g0[] = "Friends";
    char g1[] = "Work";
    char *groups0[2] = { g0, g1 };
    char jid1[] = "carol@example.test";
    xmp_roster_item arr[2];
    xmp_roster_items items;
    unsigned char *buf;
    size_t need;
    size_t out_len = 0;
    int over = -1;
    mdg_async_roster_decoded dec;

    memset(arr, 0, sizeof arr);
    arr[0].jid = jid0;
    arr[0].name = name0;
    arr[0].groups = groups0;
    arr[0].group_count = 2;
    arr[0].subscription = XMP_ROSTER_BOTH;
    arr[0].ask_subscribe = true;
    arr[1].jid = jid1;
    arr[1].name = NULL;
    arr[1].groups = NULL;
    arr[1].group_count = 0;
    arr[1].subscription = XMP_ROSTER_TO;
    arr[1].ask_subscribe = false;
    items.items = arr;
    items.count = 2;

    need = mdg_async_roster_payload_size(&items, &over);
    CHECK(over == 0);
    CHECK(need > sizeof(mdg_async_roster_resp_hdr) &&
          need < MDG_ASYNC_ROSTER_RESPONSE_CAP);
    buf = (unsigned char *)malloc(need);
    CHECK(buf != NULL);
    if (!buf)
        return;
    CHECK(mdg_async_roster_pack(buf, need, &items, &out_len) == 0);
    CHECK(out_len == need);
    CHECK(mdg_async_roster_pack(buf, need - 1, &items, &out_len) != 0);
    memset(&dec, 0, sizeof dec);
    CHECK(mdg_async_roster_unpack(buf, need, &dec) == 0);
    CHECK(dec.over_budget == 0);
    CHECK(dec.items.count == 2);
    if (dec.items.count == 2) {
        CHECK_STR(dec.items.items[0].jid, "bob@example.test");
        CHECK_STR(dec.items.items[0].name, "Bob");
        CHECK(dec.items.items[0].group_count == 2);
        if (dec.items.items[0].group_count == 2) {
            CHECK_STR(dec.items.items[0].groups[0], "Friends");
            CHECK_STR(dec.items.items[0].groups[1], "Work");
        }
        CHECK(dec.items.items[0].subscription == XMP_ROSTER_BOTH);
        CHECK(dec.items.items[0].ask_subscribe);
        CHECK_STR(dec.items.items[1].jid, "carol@example.test");
        CHECK(dec.items.items[1].name == NULL);
        CHECK(dec.items.items[1].group_count == 0);
        CHECK(dec.items.items[1].subscription == XMP_ROSTER_TO);
        CHECK(!dec.items.items[1].ask_subscribe);
    }
    mdg_async_roster_decoded_free(&dec);

    /* Empty roster. */
    memset(&items, 0, sizeof items);
    need = mdg_async_roster_payload_size(&items, &over);
    CHECK(over == 0);
    CHECK(need == sizeof(mdg_async_roster_resp_hdr));
    CHECK(mdg_async_roster_pack(buf, need, &items, &out_len) == 0);
    memset(&dec, 0, sizeof dec);
    CHECK(mdg_async_roster_unpack(buf, out_len, &dec) == 0);
    CHECK(dec.items.count == 0 && !dec.over_budget);
    mdg_async_roster_decoded_free(&dec);
    free(buf);

    /* Over-budget marker payload. */
    {
        mdg_async_roster_resp_hdr hdr;
        unsigned char marker[sizeof hdr];

        memset(&hdr, 0, sizeof hdr);
        hdr.kind = 1;
        hdr.item_count = 0;
        hdr.flags = 1;
        memcpy(marker, &hdr, sizeof hdr);
        memset(&dec, 0, sizeof dec);
        CHECK(mdg_async_roster_unpack(marker, sizeof marker, &dec) == 0);
        CHECK(dec.over_budget == 1);
        CHECK(dec.items.count == 0);
        mdg_async_roster_decoded_free(&dec);
    }
}

static void test_codec_corrupt(void)
{
    char jid0[] = "bob@example.test";
    char name0[] = "Bob";
    char g0[] = "Friends";
    char *groups0[1] = { g0 };
    xmp_roster_item arr[1];
    xmp_roster_items items;
    unsigned char *base;
    unsigned char copy[256];
    size_t need;
    size_t out_len = 0;
    int over = 0;
    mdg_async_roster_decoded dec;

    memset(arr, 0, sizeof arr);
    arr[0].jid = jid0;
    arr[0].name = name0;
    arr[0].groups = groups0;
    arr[0].group_count = 1;
    arr[0].subscription = XMP_ROSTER_BOTH;
    arr[0].ask_subscribe = true;
    items.items = arr;
    items.count = 1;
    need = mdg_async_roster_payload_size(&items, &over);
    CHECK(need > 0 && need <= sizeof copy);
    base = (unsigned char *)malloc(need);
    CHECK(base != NULL);
    if (!base)
        return;
    CHECK(mdg_async_roster_pack(base, need, &items, &out_len) == 0);
    memcpy(copy, base, need);

    memset(&dec, 0, sizeof dec);
    CHECK(mdg_async_roster_unpack(NULL, 0, &dec) != 0);
    CHECK(mdg_async_roster_unpack(base, 4, &dec) != 0);

    /* Bad kind, flags, reserved, item_count. */
    {
        uint32_t v;

        memcpy(copy, base, need);
        v = 99;
        memcpy(copy + 0, &v, sizeof v);
        CHECK(mdg_async_roster_unpack(copy, need, &dec) != 0);
        memcpy(copy, base, need);
        v = 2;
        memcpy(copy + 8, &v, sizeof v);
        CHECK(mdg_async_roster_unpack(copy, need, &dec) != 0);
        memcpy(copy, base, need);
        v = 7;
        memcpy(copy + 12, &v, sizeof v);
        CHECK(mdg_async_roster_unpack(copy, need, &dec) != 0);
        memcpy(copy, base, need);
        v = 1000;
        memcpy(copy + 4, &v, sizeof v);
        CHECK(mdg_async_roster_unpack(copy, need, &dec) != 0);
    }
    /* Truncated record/strings. */
    CHECK(mdg_async_roster_unpack(base, sizeof(mdg_async_roster_resp_hdr),
                                  &dec) != 0);
    CHECK(mdg_async_roster_unpack(base, need - 1, &dec) != 0);
    /* Bad subscription / ask / reserved in first record (record at 16). */
    {
        uint32_t v;

        memcpy(copy, base, need);
        v = 99;
        memcpy(copy + 16 + 12, &v, sizeof v);
        CHECK(mdg_async_roster_unpack(copy, need, &dec) != 0);
        memcpy(copy, base, need);
        v = 2;
        memcpy(copy + 16 + 16, &v, sizeof v);
        CHECK(mdg_async_roster_unpack(copy, need, &dec) != 0);
        memcpy(copy, base, need);
        v = 1;
        memcpy(copy + 16 + 20, &v, sizeof v);
        CHECK(mdg_async_roster_unpack(copy, need, &dec) != 0);
        /* Huge jid length. */
        memcpy(copy, base, need);
        v = 0xffffffffu;
        memcpy(copy + 16, &v, sizeof v);
        CHECK(mdg_async_roster_unpack(copy, need, &dec) != 0);
        /* Huge group count. */
        memcpy(copy, base, need);
        v = 0xffffffffu;
        memcpy(copy + 16 + 8, &v, sizeof v);
        CHECK(mdg_async_roster_unpack(copy, need, &dec) != 0);
    }
    /* Missing NUL terminator in jid string. */
    memcpy(copy, base, need);
    copy[16 + 24 + 16] = 'x';
    CHECK(mdg_async_roster_unpack(copy, need, &dec) != 0);
    free(base);
}

static void test_roster_async_eligibility(void)
{
    sp_node *root;

    root = parse_xml(ROSTER_GET_XML);
    if (root) {
        CHECK(mdg_roster_is_async_get(root) == 1);
        mdg_sp_free(root);
    }
    root = parse_xml(
        "<iq type='get' id='g2'><query xmlns='jabber:iq:roster'>"
        "<item jid='a@example.test'/></query></iq>");
    if (root) {
        CHECK(mdg_roster_is_async_get(root) == 0);
        mdg_sp_free(root);
    }
    root = parse_xml(
        "<iq type='set' id='g3'><query xmlns='jabber:iq:roster'>"
        "<item jid='a@example.test'/></query></iq>");
    if (root) {
        CHECK(mdg_roster_is_async_get(root) == 0);
        mdg_sp_free(root);
    }
    root = parse_xml("<iq type='get' id='g4'/>");
    if (root) {
        CHECK(mdg_roster_is_async_get(root) == 0);
        mdg_sp_free(root);
    }
    root = parse_xml(
        "<iq type='get' id='g5'><query xmlns='jabber:iq:roster'/>"
        "<query xmlns='urn:x'/></iq>");
    if (root) {
        CHECK(mdg_roster_is_async_get(root) == 0);
        mdg_sp_free(root);
    }
    CHECK(mdg_roster_is_async_get(NULL) == 0);
}

static size_t build_item_payload(unsigned char **out_buf)
{
    char jid[] = "bob@example.test";
    char name[] = "Bob";
    char grp[] = "Friends";
    char *groups[1] = { grp };
    xmp_roster_item item;
    xmp_roster_items items;
    int over = 0;
    size_t need;
    size_t out_len = 0;
    unsigned char *buf;

    memset(&item, 0, sizeof item);
    item.jid = jid;
    item.name = name;
    item.groups = groups;
    item.group_count = 1;
    item.subscription = XMP_ROSTER_NONE;
    item.ask_subscribe = false;
    items.items = &item;
    items.count = 1;
    need = mdg_async_roster_payload_size(&items, &over);
    CHECK(over == 0 && need > 0);
    buf = (unsigned char *)malloc(need);
    CHECK(buf != NULL);
    if (!buf) {
        *out_buf = NULL;
        return 0;
    }
    CHECK(mdg_async_roster_pack(buf, need, &items, &out_len) == 0);
    *out_buf = buf;
    return out_len;
}

static void test_pending_completion_mapping(void)
{
    fixture f;
    sp_node *root;
    unsigned char *payload;
    size_t payload_len;
    uint64_t token;
    xmp_error err;

    fixture_init(&f);
    if (!f.async) {
        fixture_destroy(&f);
        return;
    }
    root = parse_xml(ROSTER_GET_XML);
    payload_len = build_item_payload(&payload);
    CHECK(root != NULL && payload != NULL);

    /* Success completion. */
    token = mdg_async_test_add_roster_pending(
        f.async, (mdg_conn_id)0x42, 7, "alice@example.test",
        "alice@example.test/r1", root);
    CHECK(token != 0);
    CHECK(mdg_async_pending_count(f.async) == 1);
    mdg_async_test_complete(f.async, token, XMP_OK, NULL, payload,
                            payload_len);
    CHECK(f.deliver_count == 1);
    CHECK(f.last_is_error == 0);
    CHECK_STR(f.last_id, "g1");
    CHECK_STR(f.last_iq_type, "result");
    CHECK_STR(f.last_from, "alice@example.test");
    CHECK_STR(f.last_to, "alice@example.test/r1");
    CHECK(f.last_query_item_count == 1);
    CHECK_STR(f.last_item_jid, "bob@example.test");
    CHECK_STR(f.last_item_name, "Bob");
    CHECK(mdg_async_pending_count(f.async) == 0);

    /* Duplicate and unknown completion tokens are ignored cleanly. */
    mdg_async_test_complete(f.async, token, XMP_OK, NULL, payload,
                            payload_len);
    mdg_async_test_complete(f.async, (uint64_t)0xdeadbeefu, XMP_OK, NULL,
                            payload, payload_len);
    CHECK(f.deliver_count == 1);

    /* Service error / cancellation completion -> wait/internal-server-error. */
    token = mdg_async_test_add_roster_pending(
        f.async, (mdg_conn_id)0x43, 8, "alice@example.test",
        "alice@example.test/r2", root);
    CHECK(token != 0);
    xmp_error_clear(&err);
    err.code = XMP_UNAVAILABLE;
    mdg_async_test_complete(f.async, token, XMP_UNAVAILABLE, &err, NULL, 0);
    CHECK(f.deliver_count == 2);
    CHECK(f.last_is_error == 1);
    CHECK_STR(f.last_id, "g1");
    CHECK_STR(f.last_iq_type, "error");
    CHECK_STR(f.last_from, "alice@example.test");
    CHECK_STR(f.last_to, "alice@example.test/r2");
    CHECK_STR(f.last_err_type, "wait");
    CHECK_STR(f.last_condition, "internal-server-error");
    CHECK(f.last_child_count == 2);
    CHECK(f.last_has_query_echo == 1 && f.last_query_child_count == 0);
    CHECK(mdg_async_pending_count(f.async) == 0);

    /* Over-budget response -> internal-server-error. */
    {
        mdg_async_roster_resp_hdr hdr;

        memset(&hdr, 0, sizeof hdr);
        hdr.kind = 1;
        hdr.flags = 1;
        token = mdg_async_test_add_roster_pending(
            f.async, (mdg_conn_id)0x44, 9, "alice@example.test",
            "alice@example.test/r3", root);
        CHECK(token != 0);
        mdg_async_test_complete(f.async, token, XMP_OK, NULL, &hdr,
                                sizeof hdr);
        CHECK(f.deliver_count == 3);
        CHECK(f.last_is_error == 1);
        CHECK_STR(f.last_condition, "internal-server-error");
    }

    /* Malformed response payload -> internal-server-error. */
    token = mdg_async_test_add_roster_pending(
        f.async, (mdg_conn_id)0x45, 10, "alice@example.test",
        "alice@example.test/r4", root);
    CHECK(token != 0);
    mdg_async_test_complete(f.async, token, XMP_OK, NULL, "xx", 2);
    CHECK(f.deliver_count == 4);
    CHECK(f.last_is_error == 1);
    CHECK_STR(f.last_condition, "internal-server-error");

    /* Stale/closed session: completion dropped without output. */
    f.conn_current = 0;
    token = mdg_async_test_add_roster_pending(
        f.async, (mdg_conn_id)0x46, 11, "alice@example.test",
        "alice@example.test/r5", root);
    CHECK(token != 0);
    mdg_async_test_complete(f.async, token, XMP_OK, NULL, payload,
                            payload_len);
    CHECK(f.deliver_count == 4);
    CHECK(mdg_async_pending_count(f.async) == 0);
    f.conn_current = 1;

    free(payload);
    mdg_sp_free(root);
    fixture_destroy(&f);
}

static void test_deferred_replay_and_drop(void)
{
    fixture f;
    sp_node *root;
    sp_node *d1;
    sp_node *d2;
    unsigned char *payload;
    size_t payload_len;
    uint64_t token;

    fixture_init(&f);
    if (!f.async) {
        fixture_destroy(&f);
        return;
    }
    root = parse_xml(ROSTER_GET_XML);
    d1 = parse_xml("<iq type='get' id='d1'><query xmlns='x'/></iq>");
    d2 = parse_xml("<iq type='get' id='d2'><query xmlns='x'/></iq>");
    payload_len = build_item_payload(&payload);
    CHECK(root && d1 && d2 && payload);

    token = mdg_async_test_add_roster_pending(
        f.async, (mdg_conn_id)0x66, 21, "alice@example.test",
        "alice@example.test/r1", root);
    CHECK(token != 0);
    CHECK(mdg_async_defer_stanza(f.async, (mdg_conn_id)0x66, d1) == 0);
    CHECK(mdg_async_defer_stanza(f.async, (mdg_conn_id)0x66, d2) == 0);
    CHECK(mdg_async_deferred_count(f.async, (mdg_conn_id)0x66) == 2);
    CHECK(mdg_async_conn_busy(f.async, (mdg_conn_id)0x66));
    CHECK(!mdg_async_conn_busy(f.async, (mdg_conn_id)0x67));

    f.event_count = 0;
    mdg_async_test_complete(f.async, token, XMP_OK, NULL, payload,
                            payload_len);
    CHECK(f.deliver_count == 1);
    CHECK(f.replay_count == 2);
    CHECK(f.event_count == 3);
    if (f.event_count == 3) {
        CHECK(f.events[0] == 1);
        CHECK(f.events[1] == 2);
        CHECK(f.events[2] == 2);
    }
    CHECK_STR(f.replay_ids[0], "d1");
    CHECK_STR(f.replay_ids[1], "d2");
    CHECK(mdg_async_deferred_count(f.async, (mdg_conn_id)0x66) == 0);
    CHECK(!mdg_async_conn_busy(f.async, (mdg_conn_id)0x66));

    /* Connection drop clears pending and queued deferred clones. */
    token = mdg_async_test_add_roster_pending(
        f.async, (mdg_conn_id)0x77, 22, "alice@example.test",
        "alice@example.test/r2", root);
    CHECK(token != 0);
    CHECK(mdg_async_defer_stanza(f.async, (mdg_conn_id)0x77, d1) == 0);
    mdg_async_conn_dropped(f.async, (mdg_conn_id)0x77);
    CHECK(mdg_async_pending_count(f.async) == 0);
    CHECK(mdg_async_deferred_count(f.async, (mdg_conn_id)0x77) == 0);
    CHECK(!mdg_async_conn_busy(f.async, (mdg_conn_id)0x77));
    size_t before_deliver = f.deliver_count;
    size_t before_replay = f.replay_count;
    mdg_async_test_complete(f.async, token, XMP_OK, NULL, payload,
                            payload_len);
    CHECK(f.deliver_count == before_deliver);
    CHECK(f.replay_count == before_replay);

    free(payload);
    mdg_sp_free(root);
    mdg_sp_free(d1);
    mdg_sp_free(d2);
    fixture_destroy(&f);
}

static void test_timeout_and_destroy_cleanup(void)
{
    fixture f;
    sp_node *root;
    sp_node *d1;
    unsigned char *payload;
    size_t payload_len;
    uint64_t token;

    fixture_init(&f);
    if (!f.async) {
        fixture_destroy(&f);
        return;
    }
    root = parse_xml(ROSTER_GET_XML);
    d1 = parse_xml("<iq type='get' id='late'><query xmlns='x'/></iq>");
    payload_len = build_item_payload(&payload);
    CHECK(root && d1 && payload);
    mdg_async_test_set_timeout_ms(f.async, 5000);
    token = mdg_async_test_add_roster_pending(
        f.async, (mdg_conn_id)0x88, 31, "alice@example.test",
        "alice@example.test/r1", root);
    CHECK(token != 0);
    CHECK(mdg_async_defer_stanza(f.async, (mdg_conn_id)0x88, d1) == 0);
    {
        unsigned ms = mdg_async_next_timeout_ms(f.async);

        CHECK(ms > 0 && ms <= 5000);
    }
    mdg_async_test_expire_pending(f.async);
    mdg_async_poll(f.async);
    CHECK(f.deliver_count == 1);
    CHECK(f.last_is_error == 1);
    CHECK_STR(f.last_err_type, "wait");
    CHECK_STR(f.last_condition, "internal-server-error");
    CHECK(f.replay_count == 1);
    CHECK_STR(f.replay_ids[0], "late");
    CHECK(mdg_async_pending_count(f.async) == 0);
    CHECK(mdg_async_deferred_count(f.async, (mdg_conn_id)0x88) == 0);
    CHECK(mdg_async_next_timeout_ms(f.async) == 0);
    /* Late completion for the timed-out token is dropped. */
    mdg_async_test_complete(f.async, token, XMP_OK, NULL, payload,
                            payload_len);
    CHECK(f.deliver_count == 1);
    CHECK(f.replay_count == 1);
    free(payload);
    mdg_sp_free(root);
    mdg_sp_free(d1);
    fixture_destroy(&f);

    /* Destroy with pending/deferred entries: no leak/UAF under ASan. */
    fixture_init(&f);
    if (!f.async) {
        fixture_destroy(&f);
        return;
    }
    root = parse_xml(ROSTER_GET_XML);
    d1 = parse_xml("<iq type='get' id='orphan'><query xmlns='x'/></iq>");
    CHECK(root && d1);
    token = mdg_async_test_add_roster_pending(
        f.async, (mdg_conn_id)0x99, 41, "alice@example.test",
        "alice@example.test/r1", root);
    CHECK(token != 0);
    CHECK(mdg_async_defer_stanza(f.async, (mdg_conn_id)0x99, d1) == 0);
    mdg_sp_free(root);
    mdg_sp_free(d1);
    fixture_destroy(&f);
}

int main(void)
{
    if (xp_io_global_init() != 0) {
        fprintf(stderr, "FAIL: platform I/O init failed\n");
        return 1;
    }
    test_codec_roundtrip();
    test_codec_corrupt();
    test_roster_async_eligibility();
    test_pending_completion_mapping();
    test_deferred_replay_and_drop();
    test_timeout_and_destroy_cleanup();
    xp_io_global_cleanup();
    if (g_failures) {
        fprintf(stderr, "mdg_unit_async: %d failure(s)\n", g_failures);
        return 1;
    }
    return 0;
}
