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

int main(void)
{
    test_target_classification();
    test_restore_and_sweep();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_muc: all checks passed\n");
    return 0;
}
