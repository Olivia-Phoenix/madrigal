#include "mdg_async.h"

#include "mdg_async_ops.h"
#include "mdg_async_wire.h"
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

/* ---- generic op framework / wire primitive tests ----------------------- */

typedef struct {
    int cont_calls;
    int free_calls;
    int timeout_calls;
    int last_reply_allowed;
    int last_expired;
    int last_detached;
    mdg_async_kind last_kind;
    mdg_conn_id last_conn;
    uint64_t last_serial;
    char last_bare[MDG_JID_MAX];
    char last_full[MDG_JID_MAX];
    xmp_status last_status;
    int last_error_code;
    size_t last_len;
    unsigned char last_bytes[8];
    int last_root_has_id;
} test_op_ctx;

static int test_desc_continue(mdg_async *a, const mdg_async_pending_view *p,
                              xmp_status status, const xmp_error *err,
                              const void *payload, size_t len, int reply_allowed)
{
    test_op_ctx *o = (test_op_ctx *)p->op_ctx;

    (void)a;
    if (!o)
        return -1;
    o->cont_calls++;
    o->last_reply_allowed = reply_allowed;
    o->last_expired = p->expired;
    o->last_detached = p->detached;
    o->last_kind = p->kind;
    o->last_conn = p->conn;
    o->last_serial = p->session_serial;
    snprintf(o->last_bare, sizeof o->last_bare, "%s", p->bare ? p->bare : "");
    snprintf(o->last_full, sizeof o->last_full, "%s", p->full ? p->full : "");
    o->last_status = status;
    o->last_error_code = err ? (int)err->code : 0;
    o->last_len = len;
    memset(o->last_bytes, 0, sizeof o->last_bytes);
    if (payload && len > 0) {
        size_t n = len < sizeof o->last_bytes ? len : sizeof o->last_bytes;

        memcpy(o->last_bytes, payload, n);
    }
    o->last_root_has_id =
        p->root && mdg_sp_attr(p->root, "id") &&
        strcmp(mdg_sp_attr(p->root, "id"), "g1") == 0;
    return 0;
}

static void test_desc_timeout(mdg_async *a, const mdg_async_pending_view *p)
{
    test_op_ctx *o = (test_op_ctx *)p->op_ctx;

    (void)a;
    if (!o)
        return;
    o->timeout_calls++;
    o->last_expired = p->expired;
    o->last_detached = p->detached;
}

static void test_free_op_ctx(void *vp)
{
    test_op_ctx *o = (test_op_ctx *)vp;

    if (o)
        o->free_calls++;
}

static const mdg_async_op_desc g_test_write_desc = {
    .kind = MDG_ASYNC_KIND_MAM_PREFS_SET,
    .service_op = XMP_ASYNC_OP_WRITE,
    .request_cap = 64,
    .response_cap = 64,
    .timeout_enabled = 1,
    .exec = NULL,
    .continue_completion = test_desc_continue,
    .on_timeout = test_desc_timeout
};

static const mdg_async_op_desc g_test_write_notimeout_desc = {
    .kind = MDG_ASYNC_KIND_MESSAGE_OFFLINE_TAKE,
    .service_op = XMP_ASYNC_OP_WRITE,
    .request_cap = 64,
    .response_cap = 64,
    .timeout_enabled = 0,
    .exec = NULL,
    .continue_completion = test_desc_continue,
    .on_timeout = test_desc_timeout
};

static void make_key(mdg_async_key *k, uint8_t kind, const char *value)
{
    size_t len = strlen(value);

    memset(k, 0, sizeof *k);
    k->kind = kind;
    k->len = (uint16_t)len;
    memcpy(k->value, value, len + 1u);
}

static void test_wire_bounds(void)
{
    unsigned char buf[128];
    unsigned char small[8];
    unsigned char tmp[32];
    mdg_aw_writer w;
    mdg_aw_reader r;
    uint32_t u32 = 0;
    uint64_t u64 = 0;
    char s[32];
    unsigned char bytes[8];
    size_t blen = 99;
    size_t used;

    mdg_aw_writer_init(&w, buf, sizeof buf);
    CHECK(mdg_aw_put_u32(&w, 0x11223344u) == 0);
    CHECK(mdg_aw_put_u64(&w, 0x0102030405060708ull) == 0);
    CHECK(mdg_aw_put_str(&w, "hello") == 0);
    CHECK(mdg_aw_put_bytes(&w, "\0\1\2", 3) == 0);
    CHECK(mdg_aw_put_str(&w, "") == 0);
    CHECK(mdg_aw_put_bytes(&w, NULL, 0) == 0);
    CHECK(!mdg_aw_writer_overflow(&w));
    used = mdg_aw_writer_len(&w);
    CHECK(used > 0 && used <= sizeof buf);

    mdg_aw_reader_init(&r, buf, used);
    CHECK(mdg_aw_get_u32(&r, &u32) == 0 && u32 == 0x11223344u);
    CHECK(mdg_aw_get_u64(&r, &u64) == 0 &&
          u64 == 0x0102030405060708ull);
    CHECK(mdg_aw_get_str(&r, s, sizeof s) == 0 &&
          strcmp(s, "hello") == 0);
    blen = 99;
    CHECK(mdg_aw_get_bytes(&r, bytes, sizeof bytes, &blen) == 0 &&
          blen == 3 && bytes[0] == 0 && bytes[1] == 1 && bytes[2] == 2);
    CHECK(mdg_aw_get_str(&r, s, sizeof s) == 0 && s[0] == '\0');
    blen = 99;
    CHECK(mdg_aw_get_bytes(&r, bytes, sizeof bytes, &blen) == 0 &&
          blen == 0);
    CHECK(mdg_aw_reader_done(&r));
    CHECK(!mdg_aw_reader_error(&r));

    /* Trailing bytes are not a completed record. */
    mdg_aw_reader_init(&r, buf, used);
    CHECK(mdg_aw_get_u32(&r, &u32) == 0);
    CHECK(!mdg_aw_reader_done(&r));

    /* Truncation at every prefix fails without reading past len. */
    for (size_t cut = 0; cut < used; cut++) {
        int failed = 0;

        mdg_aw_reader_init(&r, buf, cut);
        if (cut < 4 || mdg_aw_get_u32(&r, &u32) != 0) {
            failed = 1;
        } else if (cut < 12 || mdg_aw_get_u64(&r, &u64) != 0) {
            failed = 1;
        } else if (mdg_aw_get_str(&r, s, sizeof s) != 0) {
            failed = 1;
        } else if (mdg_aw_get_bytes(&r, bytes, sizeof bytes, &blen) != 0) {
            failed = 1;
        } else if (mdg_aw_get_str(&r, s, sizeof s) != 0) {
            failed = 1;
        } else if (mdg_aw_get_bytes(&r, bytes, sizeof bytes, &blen) != 0) {
            failed = 1;
        } else if (!mdg_aw_reader_done(&r)) {
            failed = 1;
        }
        CHECK(failed);
    }

    /* Writer overflow leaves no partial bytes and sets error. */
    mdg_aw_writer_init(&w, small, 4);
    CHECK(mdg_aw_put_u32(&w, 7) == 0);
    CHECK(mdg_aw_writer_len(&w) == 4);
    CHECK(mdg_aw_put_u32(&w, 8) != 0);
    CHECK(mdg_aw_writer_overflow(&w));
    CHECK(mdg_aw_writer_len(&w) == 4);
    CHECK(mdg_aw_put_str(&w, "x") != 0);
    CHECK(mdg_aw_writer_len(&w) == 4);
    mdg_aw_reader_init(&r, small, 4);
    CHECK(mdg_aw_get_u32(&r, &u32) == 0 && u32 == 7);
    CHECK(mdg_aw_get_u32(&r, &u32) != 0);
    CHECK(mdg_aw_reader_error(&r));

    mdg_aw_writer_init(&w, small, 8);
    CHECK(mdg_aw_put_u32(&w, 1) == 0);
    CHECK(mdg_aw_put_str(&w, "abcdefgh") != 0);
    CHECK(mdg_aw_writer_overflow(&w));
    CHECK(mdg_aw_writer_len(&w) == 4);
    mdg_aw_reader_init(&r, small, mdg_aw_writer_len(&w));
    CHECK(mdg_aw_get_u32(&r, &u32) == 0);
    CHECK(mdg_aw_get_str(&r, s, sizeof s) != 0);

    mdg_aw_writer_init(&w, small, 4);
    CHECK(mdg_aw_put_u64(&w, 1) != 0);
    CHECK(mdg_aw_writer_overflow(&w) && mdg_aw_writer_len(&w) == 0);

    /* Bounded readers reject short caps, oversize and embedded NUL. */
    mdg_aw_writer_init(&w, buf, sizeof buf);
    CHECK(mdg_aw_put_str(&w, "hello") == 0);
    mdg_aw_reader_init(&r, buf, mdg_aw_writer_len(&w));
    CHECK(mdg_aw_get_str(&r, s, 5) != 0);
    mdg_aw_reader_init(&r, buf, mdg_aw_writer_len(&w));
    CHECK(mdg_aw_get_str(&r, s, 6) == 0 && strcmp(s, "hello") == 0);

    memset(tmp, 0, sizeof tmp);
    tmp[0] = 3;
    tmp[1] = 0;
    tmp[2] = 0;
    tmp[3] = 0;
    tmp[4] = 'a';
    tmp[5] = '\0';
    tmp[6] = 'b';
    mdg_aw_reader_init(&r, tmp, 7);
    CHECK(mdg_aw_get_str(&r, s, sizeof s) != 0);

    memset(tmp, 0, sizeof tmp);
    tmp[0] = 10;
    tmp[1] = 0;
    tmp[2] = 0;
    tmp[3] = 0;
    tmp[4] = 'a';
    tmp[5] = 'b';
    mdg_aw_reader_init(&r, tmp, 6);
    CHECK(mdg_aw_get_bytes(&r, bytes, sizeof bytes, &blen) != 0);

    mdg_aw_writer_init(&w, buf, sizeof buf);
    CHECK(mdg_aw_put_bytes(&w, "abcdefgh", 8) == 0);
    mdg_aw_reader_init(&r, buf, mdg_aw_writer_len(&w));
    CHECK(mdg_aw_get_bytes(&r, bytes, 4, &blen) != 0);
    mdg_aw_reader_init(&r, buf, mdg_aw_writer_len(&w));
    CHECK(mdg_aw_get_bytes(&r, bytes, sizeof bytes, &blen) == 0 &&
          blen == 8);
}

static void test_generic_pending_roundtrip(void)
{
    fixture f;
    test_op_ctx ctx;
    sp_node *root;
    sp_node *d1;
    mdg_async_key keys[2];
    unsigned char payload[4] = { 0x78, 0x56, 0x34, 0x12 };
    uint64_t token;
    mdg_async_key probe;

    fixture_init(&f);
    if (!f.async) {
        fixture_destroy(&f);
        return;
    }
    memset(&ctx, 0, sizeof ctx);
    root = parse_xml(ROSTER_GET_XML);
    d1 = parse_xml("<iq type='get' id='def1'><query xmlns='x'/></iq>");
    CHECK(root && d1);
    make_key(&keys[0], MDG_ASYNC_KEY_ACCOUNT, "alice@example.test");
    make_key(&keys[1], MDG_ASYNC_KEY_ACCOUNT, "bob@example.test");

    token = mdg_async_test_add_pending(
        f.async, &g_test_write_desc, (mdg_conn_id)0x51, 99,
        "alice@example.test", "alice@example.test/r1", root, keys, 2,
        &ctx, test_free_op_ctx);
    CHECK(token != 0);
    CHECK(mdg_async_pending_count(f.async) == 1);
    CHECK(mdg_async_writes_pending(f.async) == 1);
    make_key(&probe, MDG_ASYNC_KEY_ACCOUNT, "alice@example.test");
    CHECK(mdg_async_keys_blocked(f.async, &probe, 1) == 1);
    make_key(&probe, MDG_ASYNC_KEY_ACCOUNT, "bob@example.test");
    CHECK(mdg_async_keys_blocked(f.async, &probe, 1) == 1);
    make_key(&probe, MDG_ASYNC_KEY_ACCOUNT, "carol@example.test");
    CHECK(mdg_async_keys_blocked(f.async, &probe, 1) == 0);
    {
        mdg_async_key both[2];

        make_key(&both[0], MDG_ASYNC_KEY_ACCOUNT, "carol@example.test");
        make_key(&both[1], MDG_ASYNC_KEY_ROOM, "room@conference.test");
        CHECK(mdg_async_keys_blocked(f.async, both, 2) == 0);
        make_key(&both[1], MDG_ASYNC_KEY_ACCOUNT, "bob@example.test");
        CHECK(mdg_async_keys_blocked(f.async, both, 2) == 1);
        make_key(&both[0], MDG_ASYNC_KEY_GLOBAL, "");
        CHECK(mdg_async_keys_blocked(f.async, both, 1) == 1);
    }
    CHECK(mdg_async_conn_busy(f.async, (mdg_conn_id)0x51) == 1);
    CHECK(mdg_async_defer_stanza(f.async, (mdg_conn_id)0x51, d1) == 0);
    CHECK(mdg_async_deferred_count(f.async, (mdg_conn_id)0x51) == 1);

    mdg_async_test_complete(f.async, token, XMP_OK, NULL, payload,
                            sizeof payload);
    CHECK(ctx.cont_calls == 1);
    CHECK(ctx.free_calls == 1);
    CHECK(ctx.last_reply_allowed == 1);
    CHECK(ctx.last_expired == 0 && ctx.last_detached == 0);
    CHECK(ctx.last_kind == MDG_ASYNC_KIND_MAM_PREFS_SET);
    CHECK(ctx.last_conn == (mdg_conn_id)0x51);
    CHECK(ctx.last_serial == 99);
    CHECK_STR(ctx.last_bare, "alice@example.test");
    CHECK_STR(ctx.last_full, "alice@example.test/r1");
    CHECK(ctx.last_status == XMP_OK);
    CHECK(ctx.last_len == sizeof payload);
    CHECK(memcmp(ctx.last_bytes, payload, sizeof payload) == 0);
    CHECK(ctx.last_root_has_id == 1);
    CHECK(mdg_async_pending_count(f.async) == 0);
    CHECK(mdg_async_writes_pending(f.async) == 0);
    make_key(&probe, MDG_ASYNC_KEY_ACCOUNT, "alice@example.test");
    CHECK(mdg_async_keys_blocked(f.async, &probe, 1) == 0);
    CHECK(mdg_async_deferred_count(f.async, (mdg_conn_id)0x51) == 0);
    CHECK(f.replay_count == 1);
    CHECK_STR(f.replay_ids[0], "def1");

    /* Duplicate completion token is ignored without another callback/free. */
    mdg_async_test_complete(f.async, token, XMP_OK, NULL, payload,
                            sizeof payload);
    CHECK(ctx.cont_calls == 1);
    CHECK(ctx.free_calls == 1);
    CHECK(f.replay_count == 1);
    mdg_async_test_complete(f.async, (uint64_t)0xfeedu, XMP_OK, NULL, NULL,
                            0);
    CHECK(ctx.cont_calls == 1);
    CHECK(ctx.free_calls == 1);

    /* Unimplemented/read kinds are rejected by submit_write; caller keeps
     * op_ctx ownership and no pending entry is created. */
    {
        test_op_ctx fail_ctx;
        unsigned char small[2] = { 1, 2 };

        memset(&fail_ctx, 0, sizeof fail_ctx);
        CHECK(mdg_async_submit_write(
                  f.async, (mdg_async_kind)777, (mdg_conn_id)0x52,
                  7, "alice@example.test", "alice@example.test/r1", root,
                  keys, 1, &fail_ctx, test_free_op_ctx, small,
                  sizeof small) == MDG_ASYNC_SUBMIT_ERROR);
        CHECK(fail_ctx.free_calls == 0);
        CHECK(mdg_async_pending_count(f.async) == 0);
        CHECK(mdg_async_submit_write(
                  f.async, MDG_ASYNC_KIND_ROSTER_GET, (mdg_conn_id)0x53, 8,
                  "alice@example.test", "alice@example.test/r1", root, keys,
                  1, &fail_ctx, test_free_op_ctx, small, sizeof small) ==
              MDG_ASYNC_SUBMIT_ERROR);
        CHECK(fail_ctx.free_calls == 0);
        CHECK(mdg_async_pending_count(f.async) == 0);
    }

    mdg_sp_free(root);
    mdg_sp_free(d1);
    fixture_destroy(&f);
}

static void test_write_timeout_keeps_entry(void)
{
    fixture f;
    test_op_ctx ctx;
    sp_node *root;
    sp_node *d1;
    mdg_async_key keys[1];
    unsigned char payload[4] = { 1, 2, 3, 4 };
    uint64_t token;
    mdg_async_key probe;

    fixture_init(&f);
    if (!f.async) {
        fixture_destroy(&f);
        return;
    }
    memset(&ctx, 0, sizeof ctx);
    root = parse_xml(ROSTER_GET_XML);
    d1 = parse_xml("<iq type='set' id='w1'><query xmlns='x'/></iq>");
    CHECK(root && d1);
    make_key(&keys[0], MDG_ASYNC_KEY_ACCOUNT, "alice@example.test");
    mdg_async_test_set_timeout_ms(f.async, 5000);
    token = mdg_async_test_add_pending(
        f.async, &g_test_write_desc, (mdg_conn_id)0x61, 17,
        "alice@example.test", "alice@example.test/r1", root, keys, 1,
        &ctx, test_free_op_ctx);
    CHECK(token != 0);
    CHECK(mdg_async_defer_stanza(f.async, (mdg_conn_id)0x61, d1) == 0);
    make_key(&probe, MDG_ASYNC_KEY_ACCOUNT, "alice@example.test");
    CHECK(mdg_async_keys_blocked(f.async, &probe, 1) == 1);
    CHECK(mdg_async_next_timeout_ms(f.async) > 0);

    mdg_async_test_expire_pending(f.async);
    mdg_async_poll(f.async);
    CHECK(ctx.timeout_calls == 1);
    CHECK(ctx.last_expired == 1 && ctx.last_detached == 0);
    CHECK(ctx.cont_calls == 0);
    CHECK(ctx.free_calls == 0);
    CHECK(mdg_async_pending_count(f.async) == 1);
    CHECK(mdg_async_writes_pending(f.async) == 1);
    CHECK(mdg_async_keys_blocked(f.async, &probe, 1) == 1);
    CHECK(mdg_async_deferred_count(f.async, (mdg_conn_id)0x61) == 1);
    CHECK(mdg_async_next_timeout_ms(f.async) == 0);
    CHECK(f.replay_count == 0);
    /* A second poll must not fire on_timeout again. */
    mdg_async_poll(f.async);
    CHECK(ctx.timeout_calls == 1);

    mdg_async_test_complete(f.async, token, XMP_OK, NULL, payload,
                            sizeof payload);
    CHECK(ctx.cont_calls == 1);
    CHECK(ctx.last_reply_allowed == 0);
    CHECK(ctx.last_expired == 1 && ctx.last_detached == 0);
    CHECK(ctx.free_calls == 1);
    CHECK(mdg_async_pending_count(f.async) == 0);
    CHECK(mdg_async_writes_pending(f.async) == 0);
    CHECK(mdg_async_keys_blocked(f.async, &probe, 1) == 0);
    CHECK(mdg_async_deferred_count(f.async, (mdg_conn_id)0x61) == 0);
    CHECK(f.replay_count == 1);
    CHECK_STR(f.replay_ids[0], "w1");
    mdg_async_test_complete(f.async, token, XMP_OK, NULL, payload,
                            sizeof payload);
    CHECK(ctx.cont_calls == 1 && ctx.free_calls == 1);
    mdg_sp_free(root);
    mdg_sp_free(d1);
    fixture_destroy(&f);

    /* timeout_enabled == 0 keeps the entry without on_timeout until late
     * completion, which still gets reply_allowed == 1. */
    fixture_init(&f);
    if (!f.async) {
        fixture_destroy(&f);
        return;
    }
    memset(&ctx, 0, sizeof ctx);
    root = parse_xml(ROSTER_GET_XML);
    CHECK(root != NULL);
    token = mdg_async_test_add_pending(
        f.async, &g_test_write_notimeout_desc, (mdg_conn_id)0x62, 18,
        "alice@example.test", "alice@example.test/r1", root, keys, 1,
        &ctx, test_free_op_ctx);
    CHECK(token != 0);
    mdg_async_test_expire_pending(f.async);
    mdg_async_poll(f.async);
    CHECK(ctx.timeout_calls == 0);
    CHECK(mdg_async_pending_count(f.async) == 1);
    CHECK(mdg_async_next_timeout_ms(f.async) == 0);
    mdg_async_test_complete(f.async, token, XMP_OK, NULL, payload,
                            sizeof payload);
    CHECK(ctx.cont_calls == 1);
    CHECK(ctx.last_reply_allowed == 1);
    CHECK(ctx.free_calls == 1);
    CHECK(mdg_async_pending_count(f.async) == 0);
    mdg_sp_free(root);
    fixture_destroy(&f);
}

static void test_write_detach_and_duplicate(void)
{
    fixture f;
    test_op_ctx ctx;
    sp_node *root;
    sp_node *d1;
    mdg_async_key keys[2];
    unsigned char payload[4] = { 9, 8, 7, 6 };
    uint64_t token;
    mdg_async_key probe;

    fixture_init(&f);
    if (!f.async) {
        fixture_destroy(&f);
        return;
    }
    memset(&ctx, 0, sizeof ctx);
    root = parse_xml(ROSTER_GET_XML);
    d1 = parse_xml("<iq type='set' id='drop1'><query xmlns='x'/></iq>");
    CHECK(root && d1);
    make_key(&keys[0], MDG_ASYNC_KEY_ACCOUNT, "alice@example.test");
    make_key(&keys[1], MDG_ASYNC_KEY_ROOM, "room@conference.test");
    token = mdg_async_test_add_pending(
        f.async, &g_test_write_desc, (mdg_conn_id)0x71, 23,
        "alice@example.test", "alice@example.test/r1", root, keys, 2,
        &ctx, test_free_op_ctx);
    CHECK(token != 0);
    CHECK(mdg_async_defer_stanza(f.async, (mdg_conn_id)0x71, d1) == 0);
    CHECK(mdg_async_deferred_count(f.async, (mdg_conn_id)0x71) == 1);

    mdg_async_conn_dropped(f.async, (mdg_conn_id)0x71);
    CHECK(mdg_async_pending_count(f.async) == 1);
    CHECK(mdg_async_writes_pending(f.async) == 1);
    CHECK(mdg_async_deferred_count(f.async, (mdg_conn_id)0x71) == 0);
    CHECK(mdg_async_conn_busy(f.async, (mdg_conn_id)0x71) == 1);
    CHECK(ctx.free_calls == 0);
    make_key(&probe, MDG_ASYNC_KEY_ROOM, "room@conference.test");
    CHECK(mdg_async_keys_blocked(f.async, &probe, 1) == 1);

    mdg_async_test_complete(f.async, token, XMP_OK, NULL, payload,
                            sizeof payload);
    CHECK(ctx.cont_calls == 1);
    CHECK(ctx.last_reply_allowed == 0);
    CHECK(ctx.last_detached == 1 && ctx.last_expired == 0);
    CHECK(ctx.free_calls == 1);
    CHECK(mdg_async_pending_count(f.async) == 0);
    CHECK(mdg_async_writes_pending(f.async) == 0);
    CHECK(mdg_async_keys_blocked(f.async, &probe, 1) == 0);
    CHECK(f.replay_count == 0);

    /* Duplicate and unknown tokens do nothing. */
    mdg_async_test_complete(f.async, token, XMP_OK, NULL, payload,
                            sizeof payload);
    mdg_async_test_complete(f.async, (uint64_t)0x9999u, XMP_OK, NULL, NULL,
                            0);
    CHECK(ctx.cont_calls == 1);
    CHECK(ctx.free_calls == 1);
    CHECK(f.replay_count == 0);
    mdg_sp_free(root);
    mdg_sp_free(d1);
    fixture_destroy(&f);

    /* Destroy frees pending write op_ctx exactly once. */
    fixture_init(&f);
    if (!f.async) {
        fixture_destroy(&f);
        return;
    }
    memset(&ctx, 0, sizeof ctx);
    root = parse_xml(ROSTER_GET_XML);
    CHECK(root != NULL);
    token = mdg_async_test_add_pending(
        f.async, &g_test_write_desc, (mdg_conn_id)0x72, 24,
        "alice@example.test", "alice@example.test/r1", root, keys, 2,
        &ctx, test_free_op_ctx);
    CHECK(token != 0);
    mdg_sp_free(root);
    fixture_destroy(&f);
    CHECK(ctx.free_calls == 1);
    CHECK(ctx.cont_calls == 0 && ctx.timeout_calls == 0);
}

static void test_archive_key_valid_and_intersects(void)
{
    fixture f;
    test_op_ctx ctx1;
    test_op_ctx ctx2;
    test_op_ctx ctx3;
    sp_node *root;
    mdg_async_key archive_key;
    mdg_async_key probe;
    mdg_async_key keys[2];
    uint64_t t1;
    uint64_t t2;
    uint64_t t3;
    unsigned char payload[2] = { 0xaa, 0xbb };

    fixture_init(&f);
    if (!f.async) {
        fixture_destroy(&f);
        return;
    }
    root = parse_xml(ROSTER_GET_XML);
    CHECK(root != NULL);
    make_key(&archive_key, MDG_ASYNC_KEY_ARCHIVE, "");
    CHECK(mdg_async_key_valid(&archive_key));
    {
        mdg_async_key bad = archive_key;

        bad.len = 1;
        bad.value[0] = 'x';
        bad.value[1] = '\0';
        CHECK(!mdg_async_key_valid(&bad));
        bad = archive_key;
        bad.kind = 99;
        CHECK(!mdg_async_key_valid(&bad));
        make_key(&probe, MDG_ASYNC_KEY_ACCOUNT, "alice@example.test");
        CHECK(mdg_async_key_valid(&probe));
        make_key(&probe, MDG_ASYNC_KEY_GLOBAL, "");
        CHECK(mdg_async_key_valid(&probe));
    }

    memset(&ctx1, 0, sizeof ctx1);
    memset(&ctx2, 0, sizeof ctx2);
    mdg_async_test_set_timeout_ms(f.async, 5000);
    keys[0] = archive_key;
    t1 = mdg_async_test_add_pending(
        f.async, &g_test_write_desc, (mdg_conn_id)0x81, 31,
        "alice@example.test", "alice@example.test/r1", root, keys, 1, &ctx1,
        test_free_op_ctx);
    t2 = mdg_async_test_add_pending(
        f.async, &g_test_write_desc, (mdg_conn_id)0x82, 32,
        "bob@example.test", "bob@example.test/r1", root, keys, 1, &ctx2,
        test_free_op_ctx);
    CHECK(t1 != 0 && t2 != 0);
    CHECK(mdg_async_writes_pending(f.async) == 2);

    make_key(&probe, MDG_ASYNC_KEY_ARCHIVE, "");
    CHECK(mdg_async_keys_blocked(f.async, &probe, 1) == 1);
    make_key(&probe, MDG_ASYNC_KEY_ACCOUNT, "alice@example.test");
    CHECK(mdg_async_keys_blocked(f.async, &probe, 1) == 0);
    make_key(&probe, MDG_ASYNC_KEY_ROOM, "room@conference.test");
    CHECK(mdg_async_keys_blocked(f.async, &probe, 1) == 0);
    make_key(&probe, MDG_ASYNC_KEY_GLOBAL, "");
    CHECK(mdg_async_keys_blocked(f.async, &probe, 1) == 1);

    /* Timeout keeps both archive keys until late completion. */
    mdg_async_test_expire_pending(f.async);
    mdg_async_poll(f.async);
    CHECK(ctx1.timeout_calls == 1 && ctx2.timeout_calls == 1);
    CHECK(mdg_async_writes_pending(f.async) == 2);
    make_key(&probe, MDG_ASYNC_KEY_ARCHIVE, "");
    CHECK(mdg_async_keys_blocked(f.async, &probe, 1) == 1);
    mdg_async_test_complete(f.async, t1, XMP_OK, NULL, payload,
                            sizeof payload);
    CHECK(ctx1.free_calls == 1 && ctx1.cont_calls == 1);
    CHECK(ctx1.last_reply_allowed == 0 && ctx1.last_expired == 1);
    CHECK(mdg_async_writes_pending(f.async) == 1);
    CHECK(mdg_async_keys_blocked(f.async, &probe, 1) == 1);
    mdg_async_test_complete(f.async, t2, XMP_OK, NULL, payload,
                            sizeof payload);
    CHECK(ctx2.free_calls == 1 && ctx2.cont_calls == 1);
    CHECK(mdg_async_writes_pending(f.async) == 0);
    CHECK(mdg_async_keys_blocked(f.async, &probe, 1) == 0);

    /* A pending GLOBAL write still blocks archive and other key kinds. */
    memset(&ctx3, 0, sizeof ctx3);
    make_key(&keys[0], MDG_ASYNC_KEY_GLOBAL, "");
    t3 = mdg_async_test_add_pending(
        f.async, &g_test_write_desc, (mdg_conn_id)0x83, 33,
        "alice@example.test", "alice@example.test/r1", root, keys, 1, &ctx3,
        test_free_op_ctx);
    CHECK(t3 != 0);
    make_key(&probe, MDG_ASYNC_KEY_ARCHIVE, "");
    CHECK(mdg_async_keys_blocked(f.async, &probe, 1) == 1);
    make_key(&probe, MDG_ASYNC_KEY_ROOM, "room@conference.test");
    CHECK(mdg_async_keys_blocked(f.async, &probe, 1) == 1);
    mdg_async_test_complete(f.async, t3, XMP_OK, NULL, payload,
                            sizeof payload);
    CHECK(ctx3.free_calls == 1);
    CHECK(mdg_async_keys_blocked(f.async, &probe, 1) == 0);

    mdg_sp_free(root);
    fixture_destroy(&f);
}

static void test_submit_fail_hook(void)
{
    fixture f;
    sp_node *root;

    fixture_init(&f);
    if (!f.async) {
        fixture_destroy(&f);
        return;
    }
    root = parse_xml(ROSTER_GET_XML);
    CHECK(root != NULL);
    mdg_async_test_fail_next_submit(1);
    CHECK(mdg_async_submit_roster_get(
              f.async, (mdg_conn_id)0x91, 41, "alice@example.test",
              "alice@example.test/r1", root) == 0);
    CHECK(mdg_async_pending_count(f.async) == 0);
    CHECK(mdg_async_writes_pending(f.async) == 0);
    CHECK(mdg_async_submit_roster_get(
              f.async, (mdg_conn_id)0x91, 41, "alice@example.test",
              "alice@example.test/r1", root) == 1);
    CHECK(mdg_async_pending_count(f.async) == 1);
    mdg_sp_free(root);
    fixture_destroy(&f);
}

static void test_sync_write_tripwire(void)
{
    mdg_async_test_reset_sync_write_count();
    CHECK(mdg_async_test_sync_write_count() == 0);
    mdg_async_test_note_sync_write();
    mdg_async_test_note_sync_write();
    CHECK(mdg_async_test_sync_write_count() == 2);
    mdg_async_test_reset_sync_write_count();
    CHECK(mdg_async_test_sync_write_count() == 0);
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
    test_wire_bounds();
    test_generic_pending_roundtrip();
    test_write_timeout_keeps_entry();
    test_write_detach_and_duplicate();
    test_archive_key_valid_and_intersects();
    test_submit_fail_hook();
    test_sync_write_tripwire();
    xp_io_global_cleanup();
    if (g_failures) {
        fprintf(stderr, "mdg_unit_async: %d failure(s)\n", g_failures);
        return 1;
    }
    return 0;
}
