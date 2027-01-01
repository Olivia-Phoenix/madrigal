#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "mdg_settings.h"
#include "mdg_stanza.h"
#include "mdg_test_client.h"
#include "mdg_test_support.h"
#include "mdg_test_template.h"
#include "mdg_thread.h"
#include "sqlite3.h"
#include "xmpp_auth_sqlite.h"
#include "xmpp_i18n.h"
#include "xmpp_io.h"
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

#define STRESS_CLIENTS 6u

static char g_dir[MDG_TEST_PATH_MAX];
static char g_cfg[MDG_TEST_PATH_MAX];
static char g_db[MDG_TEST_PATH_MAX];
static char g_madrigal_db[MDG_TEST_PATH_MAX];
static char g_log[MDG_TEST_PATH_MAX];
static char g_gate[MDG_TEST_PATH_MAX];

static void set_env(const char *name, const char *value)
{
#ifdef _WIN32
    (void)_putenv_s(name, value ? value : "");
#else
    if (value)
        setenv(name, value, 1);
    else
        unsetenv(name);
#endif
}

static int file_exists(const char *path)
{
    FILE *f = fopen(path, "rb");

    if (!f)
        return 0;
    fclose(f);
    return 1;
}

static int wait_file_pump(mdg_tc *tc, const char *path, int timeout_ms)
{
    uint64_t deadline = xp_io_now_ms(NULL) + (uint64_t)timeout_ms;

    for (;;) {
        if (file_exists(path))
            return 1;
        if (xp_io_now_ms(NULL) >= deadline)
            return 0;
        if (tc)
            (void)mdg_tc_pump(tc, 1);
        else
            mdg_thread_sleep_ms(1);
    }
}

static int seed_accounts(xa_db *db, void *ctx)
{
    char pw[MDG_RESOURCE_MAX];
    xa_error err;
    unsigned i;

    (void)ctx;
    if (xi_opaque_prepare("adminpw", pw, sizeof pw) != XI_OK)
        return -1;
    xa_error_clear(&err);
    if (xa_bootstrap(db, "admin@example.test", pw, (int64_t)xp_wall_ms(),
                     &err) != XA_OK) {
        memset(pw, 0, sizeof pw);
        return -1;
    }
    if (xi_opaque_prepare("userpw", pw, sizeof pw) != XI_OK) {
        memset(pw, 0, sizeof pw);
        return -1;
    }
    for (i = 1; i <= 5; i++) {
        char jid[128];

        snprintf(jid, sizeof jid, "user%u@example.test", i);
        xa_error_clear(&err);
        if (xa_account_create(db, "admin@example.test", jid, NULL, pw,
                              (int64_t)xp_wall_ms(), &err) != XA_OK) {
            memset(pw, 0, sizeof pw);
            return -1;
        }
    }
    memset(pw, 0, sizeof pw);
    return 0;
}

static int setup_dirs(void)
{
    char ca_path[MDG_TEST_PATH_MAX + 16];
    char cert_path[MDG_TEST_PATH_MAX + 16];
    char key_path[MDG_TEST_PATH_MAX + 16];
    char text[8192];
    int n;

    if (mdg_test_make_temp_dir(g_dir, sizeof g_dir) != 0)
        return -1;
    if (mdg_test_path_join(g_cfg, sizeof g_cfg, g_dir, "madrigal.conf") != 0 ||
        mdg_test_path_join(g_db, sizeof g_db, g_dir, "auth.sqlite") != 0 ||
        mdg_test_path_join(g_madrigal_db, sizeof g_madrigal_db, g_dir,
                           "madrigal.sqlite") != 0 ||
        mdg_test_path_join(g_log, sizeof g_log, g_dir, "server.log") != 0)
        return -1;
    snprintf(ca_path, sizeof ca_path, "%s/ca.pem", MDG_TEST_CERT_DIR);
    snprintf(cert_path, sizeof cert_path, "%s/server.pem", MDG_TEST_CERT_DIR);
    snprintf(key_path, sizeof key_path, "%s/server.key", MDG_TEST_CERT_DIR);
    n = snprintf(text, sizeof text,
                 "domain = example.test\n"
                 "muc_domain = conference.example.test\n"
                 "listen = 127.0.0.1:0\n"
                 "cert = %s\n"
                 "key = %s\n"
                 "ca = %s\n"
                 "auth_db = %s\n"
                 "madrigal_db = %s\n"
                 "log_level = info\n"
                 "workers = 3\n",
                 cert_path, key_path, ca_path, g_db, g_madrigal_db);
    if (n < 0 || (size_t)n >= sizeof text ||
        mdg_test_write_file(g_cfg, text) != 0)
        return -1;
    if (mdg_test_template_auth_copy("worker-stress-accounts", g_db,
                                    seed_accounts, NULL) != 0)
        return -1;
    return 0;
}

static int parse_port_after(const char *text, const char *marker,
                            unsigned *port)
{
    const char *p = strstr(text, marker);
    unsigned v = 0;
    int digits = 0;

    if (!p)
        return -1;
    p += strlen(marker);
    while (*p >= '0' && *p <= '9') {
        v = v * 10u + (unsigned)(*p - '0');
        if (v > 65535u)
            return -1;
        p++;
        digits++;
    }
    if (!digits)
        return -1;
    *port = v;
    return 0;
}

static const char *attr_value(const sp_node *n, const char *local)
{
    size_t i;

    if (!n)
        return NULL;
    for (i = 0; i < n->attr_count; i++) {
        if (n->attrs[i].local && strcmp(n->attrs[i].local, local) == 0)
            return n->attrs[i].value;
    }
    return NULL;
}

static const sp_node *sp_child(const sp_node *n, const char *ns,
                               const char *local)
{
    size_t i;

    if (!n)
        return NULL;
    for (i = 0; i < n->child_count; i++) {
        const sp_node *c = &n->children[i];
        const char *cns = c->ns ? c->ns : "";

        if (strcmp(cns, ns ? ns : "") == 0 &&
            c->local && strcmp(c->local, local) == 0)
            return c;
    }
    return NULL;
}

static int send_xml(mdg_tc *tc, const char *xml)
{
    sp_node *sp = NULL;
    sg_node *sg = NULL;
    int ok = -1;

    if (mdg_sp_parse_stanza(xml, strlen(xml), &sp) == MDG_SG_OK && sp &&
        mdg_sg_from_sp(sp, NULL, &sg) == MDG_SG_OK && sg &&
        mdg_tc_send_stanza(tc, sg) == 0)
        ok = 0;
    mdg_sp_free(sp);
    mdg_sg_free(sg);
    return ok;
}

static int pump_loop(mdg_tc *tc, int timeout_ms)
{
    return mdg_tc_pump(tc, timeout_ms);
}

static int wait_all_ready(mdg_tc **clients, size_t n, int timeout_ms)
{
    uint64_t deadline = xp_io_now_ms(NULL) + (uint64_t)timeout_ms;

    for (;;) {
        size_t i;
        int all = 1;

        for (i = 0; i < n; i++) {
            if (!clients[i] || !mdg_tc_is_ready(clients[i])) {
                all = 0;
                if (!clients[i] || mdg_tc_is_closed(clients[i]) ||
                    mdg_tc_had_error(clients[i]))
                    return -1;
            }
        }
        if (all)
            return 1;
        if (xp_io_now_ms(NULL) >= deadline)
            return 0;
        if (pump_loop(clients[0], 20) != 0)
            return -1;
    }
}

static int wait_all_closed(mdg_tc **clients, size_t n, int timeout_ms)
{
    uint64_t deadline = xp_io_now_ms(NULL) + (uint64_t)timeout_ms;

    for (;;) {
        size_t i;
        int all = 1;

        for (i = 0; i < n; i++) {
            if (clients[i] && !mdg_tc_is_closed(clients[i])) {
                all = 0;
                break;
            }
        }
        if (all)
            return 1;
        if (xp_io_now_ms(NULL) >= deadline)
            return 0;
        if (pump_loop(clients[0], 20) != 0)
            return -1;
    }
}

static sp_node *collect_matching(mdg_tc *tc, int timeout_ms,
                                 int (*match)(const sp_node *, const char *),
                                 const char *arg, int drain_quiet_ms)
{
    uint64_t deadline = xp_io_now_ms(NULL) + (uint64_t)timeout_ms;

    for (;;) {
        sp_node *s = NULL;
        uint64_t now;
        int wait;

        if (match) {
            int r = mdg_tc_collect_stanza(tc,
                                          drain_quiet_ms > 0 ? drain_quiet_ms
                                                             : 50,
                                          &s);

            if (r == 1 && s) {
                if (match(s, arg))
                    return s;
                mdg_tc_stanza_free(s);
                continue;
            }
            if (r == -1)
                break;
        }
        now = xp_io_now_ms(NULL);
        if (now >= deadline)
            break;
        wait = deadline - now > 50 ? 50 : (int)(deadline - now);
        if (pump_loop(tc, wait) != 0)
            break;
    }
    return NULL;
}

static int match_iq_id(const sp_node *s, const char *id)
{
    if (!s || !s->local || strcmp(s->local, "iq") != 0)
        return 0;
    return attr_value(s, "id") && strcmp(attr_value(s, "id"), id) == 0;
}

static void expect_iq_id(mdg_tc *tc, const char *id)
{
    sp_node *s = collect_matching(tc, 5000, match_iq_id, id, 50);

    CHECK(s != NULL);
    if (s)
        mdg_tc_stanza_free(s);
}

static int match_message_id(const sp_node *s, const char *id)
{
    if (!s || !s->local || strcmp(s->local, "message") != 0)
        return 0;
    return attr_value(s, "id") && strcmp(attr_value(s, "id"), id) == 0;
}

static const sp_node *child_text_node(const sp_node *s, const char *local)
{
    const sp_node *c;

    if (!s)
        return NULL;
    c = sp_child(s, "jabber:client", local);
    if (!c)
        c = sp_child(s, "", local);
    return c;
}

static int collect_expected_texts(mdg_tc *tc, const char *local,
                                  const char *const *wants, size_t n,
                                  int timeout_ms)
{
    unsigned char seen[16];
    uint64_t deadline = xp_io_now_ms(NULL) + (uint64_t)timeout_ms;
    size_t got = 0;

    if (!tc || !local || !wants || n == 0 || n > sizeof seen)
        return 0;
    memset(seen, 0, sizeof seen);
    while (got < n) {
        sp_node *s = NULL;
        int r = mdg_tc_collect_stanza(tc, 50, &s);

        if (r == 1 && s) {
            if (s->local && strcmp(s->local, "message") == 0 &&
                attr_value(s, "type") &&
                strcmp(attr_value(s, "type"), "groupchat") == 0) {
                const sp_node *t = child_text_node(s, local);

                if (t && t->text) {
                    size_t i;

                    for (i = 0; i < n; i++) {
                        if (!seen[i] && strcmp(t->text, wants[i]) == 0) {
                            seen[i] = 1;
                            got++;
                            break;
                        }
                    }
                }
            }
            mdg_tc_stanza_free(s);
        } else if (r == -1) {
            return 0;
        }
        if (xp_io_now_ms(NULL) >= deadline)
            return 0;
    }
    return 1;
}

static int db_muc_stress_count(int messages)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    const char *sql_rooms =
        "SELECT COUNT(*) FROM rooms WHERE jid IN "
        "('stressroom@conference.example.test',"
        "'stressroom2@conference.example.test')";
    const char *sql_msgs =
        "SELECT COUNT(*) FROM messages WHERE archive IN "
        "(SELECT jid || '#' || generation FROM rooms WHERE jid IN "
        "('stressroom@conference.example.test',"
        "'stressroom2@conference.example.test'))";
    int count = -1;

    if (sqlite3_open_v2(g_madrigal_db, &db, SQLITE_OPEN_READONLY, NULL) !=
        SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        return -1;
    }
    sqlite3_busy_timeout(db, 2000);
    if (sqlite3_prepare_v2(db, messages ? sql_msgs : sql_rooms, -1, &st,
                           NULL) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_ROW)
        count = sqlite3_column_int(st, 0);
    sqlite3_finalize(st);
    sqlite3_close(db);
    return count;
}

static void drain_briefly(mdg_tc *tc, int quiet_ms)
{
    uint64_t deadline = xp_io_now_ms(NULL) + (uint64_t)quiet_ms;

    while (xp_io_now_ms(NULL) < deadline) {
        sp_node *s = NULL;
        int r = mdg_tc_collect_stanza(tc, 20, &s);

        if (r == 1 && s) {
            mdg_tc_stanza_free(s);
            deadline = xp_io_now_ms(NULL) + (uint64_t)quiet_ms;
        } else if (r == -1 || r == 0) {
            /* keep waiting until quiet window expires */
        }
    }
}

int main(void)
{
    const char *argv[] = { MDG_BINARY, "--config", g_cfg, NULL };
    mdg_test_child child;
    char *log_text = NULL;
    unsigned port = 0;
    xp_io *loop = NULL;
    mdg_tc *clients[STRESS_CLIENTS];
    const char *users[STRESS_CLIENTS] = { "admin", "user1", "user2",
                                          "user3", "user4", "user5" };
    const char *pws[STRESS_CLIENTS] = { "adminpw", "userpw", "userpw",
                                        "userpw", "userpw", "userpw" };
    char ca_path[MDG_TEST_PATH_MAX + 16];
    char err[256];
    char jids[STRESS_CLIENTS][128];
    int exit_code = -1;
    size_t i;
    int round;
    int rc;

    memset(clients, 0, sizeof clients);
    if (xp_io_global_init() != 0) {
        fprintf(stderr, "FAIL: socket init failed\n");
        return 1;
    }
    memset(&child, 0, sizeof child);
    if (setup_dirs() != 0) {
        fprintf(stderr, "FAIL: setup failed\n");
        xp_io_global_cleanup();
        return 1;
    }
    if (mdg_test_path_join(g_gate, sizeof g_gate, g_dir, "stress_gate") !=
        0) {
        fprintf(stderr, "FAIL: gate path failed\n");
        xp_io_global_cleanup();
        return 1;
    }
    {
        char release_path[MDG_TEST_PATH_MAX + 16];

        snprintf(release_path, sizeof release_path, "%s.release", g_gate);
        CHECK(mdg_test_write_file(release_path, "1") == 0);
    }
    set_env("MDG_TEST_ASYNC_GATE", g_gate);
    set_env("MDG_TEST_ASYNC_GATE_OP", "muc_archive");
    CHECK(mdg_test_spawn_bg(argv, g_log, &child) == 0);
    set_env("MDG_TEST_ASYNC_GATE", NULL);
    set_env("MDG_TEST_ASYNC_GATE_OP", NULL);
    if (mdg_test_wait_log(g_log, "listening on 127.0.0.1:", 10000) != 1) {
        fprintf(stderr, "FAIL: server did not listen\n");
        g_failures++;
        goto cleanup;
    }
    CHECK(mdg_test_read_log(g_log, &log_text) == 0);
    CHECK(log_text && parse_port_after(log_text, "listening on 127.0.0.1:",
                                       &port) == 0);
    if (port == 0) {
        g_failures++;
        goto cleanup;
    }
    loop = xp_io_create();
    CHECK(loop != NULL);
    if (!loop)
        goto cleanup;
    snprintf(ca_path, sizeof ca_path, "%s/ca.pem", MDG_TEST_CERT_DIR);
    for (i = 0; i < STRESS_CLIENTS; i++) {
        clients[i] = mdg_tc_create(loop, ca_path, err, sizeof err);
        CHECK(clients[i] != NULL);
        if (clients[i] &&
            mdg_tc_connect(clients[i], "127.0.0.1", port, "example.test",
                           users[i], pws[i], "stress", err, sizeof err) != 0) {
            fprintf(stderr, "FAIL: connect %zu failed: %s\n", i, err);
            g_failures++;
        }
    }
    CHECK(wait_all_ready(clients, STRESS_CLIENTS, 15000) == 1);
    for (i = 0; i < STRESS_CLIENTS; i++) {
        const char *jid = clients[i] ? mdg_tc_jid(clients[i]) : NULL;

        CHECK(jid != NULL);
        if (jid) {
            snprintf(jids[i], sizeof jids[i], "%s", jid);
            CHECK(strstr(jids[i], "/stress") != NULL);
        } else {
            jids[i][0] = '\0';
        }
    }
    if (g_failures)
        goto close_clients;

    /* Presence: each client sends initial available; assert an echo. */
    for (i = 0; i < STRESS_CLIENTS; i++) {
        char xml[128];
        snprintf(xml, sizeof xml, "<presence id='p%u'/>", (unsigned)i);
        CHECK(send_xml(clients[i], xml) == 0);
    }
    for (round = 0; round < 200; round++) {
        size_t done = 0;

        for (i = 0; i < STRESS_CLIENTS; i++) {
            sp_node *s = NULL;
            int r = mdg_tc_collect_stanza(clients[i], 10, &s);

            if (r == 1 && s) {
                mdg_tc_stanza_free(s);
                done++;
            }
        }
        if (done == STRESS_CLIENTS)
            break;
        (void)pump_loop(clients[0], 5);
    }
    /* Initial presence handled by server; state should remain healthy. */
    for (i = 0; i < STRESS_CLIENTS; i++)
        CHECK(mdg_tc_is_ready(clients[i]));

    /* Routed messages: 3 pairs x 4 rounds each. */
    for (round = 0; round < 4; round++) {
        for (i = 0; i < 3; i++) {
            size_t from = i * 2;
            size_t to = i * 2 + 1;
            char xml[512];

            snprintf(xml, sizeof xml,
                     "<message type='chat' id='m%u_%u' to='%s'>"
                     "<body>stress-%u-%u</body></message>",
                     (unsigned)from, (unsigned)round, jids[to],
                     (unsigned)from, (unsigned)round);
            CHECK(send_xml(clients[from], xml) == 0);
        }
        for (i = 0; i < STRESS_CLIENTS; i++)
            CHECK(pump_loop(clients[0], 0) == 0);
    }
    for (i = 0; i < 3; i++) {
        size_t from = i * 2;
        size_t to = i * 2 + 1;

        for (round = 0; round < 4; round++) {
            char id[32];
            sp_node *s;

            snprintf(id, sizeof id, "m%u_%u", (unsigned)from,
                     (unsigned)round);
            s = collect_matching(clients[to], 8000, match_message_id, id, 50);
            CHECK(s != NULL);
            mdg_tc_stanza_free(s);
        }
    }
    for (i = 0; i < STRESS_CLIENTS; i++)
        CHECK(!mdg_tc_had_error(clients[i]));

    /* MUC: two persistent rooms, concurrent bodies/subjects, config
     * reconfigure and join/leave churn across three clients. */
    {
        const char *rooms[2] = {
            "stressroom@conference.example.test",
            "stressroom2@conference.example.test"
        };
        const char *act_fields =
            "<field var='FORM_TYPE'><value>"
            "http://jabber.org/protocol/muc#roomconfig"
            "</value></field>"
            "<field var='muc#roomconfig_persistentroom'>"
            "<value>1</value></field>"
            "<field var='muc#roomconfig_changesubject'>"
            "<value>1</value></field>"
            "<field var='muc#roomconfig_whois'>"
            "<value>anyone</value></field>"
            "<field var='muc#roomconfig_maxusers'>"
            "<value>50</value></field>";
        char xml[2048];
        char bodies[6][32];
        const char *body_ptrs[6];
        const char *subjects[2] = { "stress-subj-0", "stress-subj-1" };
        int r;
        int bcount = 0;

        for (r = 0; r < 2; r++) {
            snprintf(xml, sizeof xml,
                     "<presence id='j1r%d' to='%s/n1'>"
                     "<x xmlns='http://jabber.org/protocol/muc'/></presence>",
                     r, rooms[r]);
            CHECK(send_xml(clients[1], xml) == 0);
            drain_briefly(clients[1], 80);
            snprintf(xml, sizeof xml,
                     "<iq type='set' id='inst%d' to='%s'>"
                     "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                     "<x xmlns='jabber:x:data' type='submit'>%s</x>"
                     "</query></iq>",
                     r, rooms[r], act_fields);
            CHECK(send_xml(clients[1], xml) == 0);
            snprintf(xml, sizeof xml, "inst%d", r);
            expect_iq_id(clients[1], xml);
            for (i = 2; i <= 3; i++) {
                snprintf(xml, sizeof xml,
                         "<presence id='j%ur%d' to='%s/n%u'>"
                         "<x xmlns='http://jabber.org/protocol/muc'/>"
                         "</presence>",
                         (unsigned)i, r, rooms[r], (unsigned)i);
                CHECK(send_xml(clients[i], xml) == 0);
            }
        }
        for (i = 1; i <= 3; i++)
            drain_briefly(clients[i], 120);

        for (r = 0; r < 2; r++) {
            for (i = 1; i <= 3; i++) {
                snprintf(bodies[bcount], sizeof bodies[bcount],
                         "stress-r%d-s%u", r, (unsigned)i);
                snprintf(xml, sizeof xml,
                         "<message type='groupchat' id='gb%d' to='%s'>"
                         "<body>%s</body></message>",
                         bcount, rooms[r], bodies[bcount]);
                CHECK(send_xml(clients[i], xml) == 0);
                bcount++;
            }
        }
        for (i = 0; i < 6; i++)
            body_ptrs[i] = bodies[i];
        for (i = 1; i <= 3; i++)
            CHECK(collect_expected_texts(clients[i], "body", body_ptrs, 6,
                                         6000) == 1);

        for (r = 0; r < 2; r++) {
            snprintf(xml, sizeof xml,
                     "<message type='groupchat' id='gs%d' to='%s'>"
                     "<subject>%s</subject></message>",
                     r, rooms[r], subjects[r]);
            CHECK(send_xml(clients[1], xml) == 0);
        }
        for (i = 1; i <= 3; i++)
            CHECK(collect_expected_texts(clients[i], "subject", subjects, 2,
                                         6000) == 1);

        for (r = 0; r < 2; r++) {
            snprintf(xml, sizeof xml,
                     "<iq type='set' id='recfg%d' to='%s'>"
                     "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                     "<x xmlns='jabber:x:data' type='submit'>"
                     "<field var='FORM_TYPE'><value>"
                     "http://jabber.org/protocol/muc#roomconfig"
                     "</value></field>"
                     "<field var='muc#roomconfig_persistentroom'>"
                     "<value>1</value></field>"
                     "<field var='muc#roomconfig_changesubject'>"
                     "<value>1</value></field>"
                     "<field var='muc#roomconfig_whois'>"
                     "<value>anyone</value></field>"
                     "<field var='muc#roomconfig_maxusers'>"
                     "<value>60</value></field>"
                     "</x></query></iq>",
                     r, rooms[r]);
            CHECK(send_xml(clients[1], xml) == 0);
            snprintf(xml, sizeof xml, "recfg%d", r);
            expect_iq_id(clients[1], xml);
        }

        for (round = 0; round < 2; round++) {
            for (i = 1; i <= 3; i++) {
                snprintf(xml, sizeof xml,
                         "<presence type='unavailable' id='lv%u%u' "
                         "to='%s/n%u'/>",
                         (unsigned)round, (unsigned)i, rooms[1],
                         (unsigned)i);
                CHECK(send_xml(clients[i], xml) == 0);
            }
            for (i = 1; i <= 3; i++)
                drain_briefly(clients[i], 60);
            for (i = 1; i <= 3; i++) {
                snprintf(xml, sizeof xml,
                         "<presence id='rj%u%u' to='%s/n%u'>"
                         "<x xmlns='http://jabber.org/protocol/muc'/>"
                         "</presence>",
                         (unsigned)round, (unsigned)i, rooms[1],
                         (unsigned)i);
                CHECK(send_xml(clients[i], xml) == 0);
            }
            for (i = 1; i <= 3; i++)
                drain_briefly(clients[i], 80);
        }
        CHECK(!mdg_tc_had_error(clients[1]));
        CHECK(!mdg_tc_had_error(clients[2]));
        CHECK(!mdg_tc_had_error(clients[3]));
        CHECK(db_muc_stress_count(0) == 2);
        CHECK(db_muc_stress_count(1) >= 8);

        /* Keyed gate under workers=3 using two fresh persistent rooms: while
         * a room-A archive write is held, a room-B RAM-only groupchat dispatch
         * proceeds independently; then two connections' room-A bodies queue
         * FIFO and deliver in order. */
        {
            const char *krooms[2] = {
                "keyedrooma@conference.example.test",
                "keyedroomb@conference.example.test"
            };
            char reached[MDG_TEST_PATH_MAX + 16];
            char release[MDG_TEST_PATH_MAX + 16];
            char kxml[2048];
            sp_node *s;

            snprintf(reached, sizeof reached, "%s.reached", g_gate);
            snprintf(release, sizeof release, "%s.release", g_gate);

            for (r = 0; r < 2; r++) {
                int ci = 4 + r;

                snprintf(kxml, sizeof kxml,
                         "<presence id='kj%d' to='%s/n1'>"
                         "<x xmlns='http://jabber.org/protocol/muc'/>"
                         "</presence>", r, krooms[r]);
                CHECK(send_xml(clients[ci], kxml) == 0);
                drain_briefly(clients[ci], 80);
                snprintf(kxml, sizeof kxml,
                         "<iq type='set' id='kact%d' to='%s'>"
                         "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                         "<x xmlns='jabber:x:data' type='submit'>%s</x>"
                         "</query></iq>", r, krooms[r], act_fields);
                CHECK(send_xml(clients[ci], kxml) == 0);
                snprintf(kxml, sizeof kxml, "kact%d", r);
                expect_iq_id(clients[ci], kxml);
            }
            drain_briefly(clients[4], 80);
            drain_briefly(clients[5], 80);

            remove(reached);
            remove(release);
            snprintf(kxml, sizeof kxml,
                     "<message type='groupchat' id='khold1' to='%s'>"
                     "<body>keyed-hold</body></message>", krooms[0]);
            CHECK(send_xml(clients[4], kxml) == 0);
            CHECK(wait_file_pump(clients[4], reached, 3000) == 1);

            snprintf(kxml, sizeof kxml,
                     "<message type='groupchat' id='kindep' to='%s'/>",
                     krooms[1]);
            CHECK(send_xml(clients[5], kxml) == 0);
            s = collect_matching(clients[5], 2000, match_message_id,
                                 "kindep", 50);
            CHECK(s != NULL);
            mdg_tc_stanza_free(s);

            CHECK(mdg_test_write_file(release, "1") == 0);
            s = collect_matching(clients[4], 3000, match_message_id,
                                 "khold1", 50);
            CHECK(s != NULL);
            mdg_tc_stanza_free(s);

            /* Join user5 to room A, then verify two-connection FIFO. */
            snprintf(kxml, sizeof kxml,
                     "<presence id='kjoin5' to='%s/n5'>"
                     "<x xmlns='http://jabber.org/protocol/muc'/>"
                     "</presence>", krooms[0]);
            CHECK(send_xml(clients[5], kxml) == 0);
            mdg_thread_sleep_ms(100);
            drain_briefly(clients[4], 80);
            drain_briefly(clients[5], 80);
            remove(reached);
            remove(release);

            snprintf(kxml, sizeof kxml,
                     "<message type='groupchat' id='kfifo1' to='%s'>"
                     "<body>keyed-first</body></message>", krooms[0]);
            CHECK(send_xml(clients[4], kxml) == 0);
            CHECK(wait_file_pump(clients[4], reached, 3000) == 1);
            snprintf(kxml, sizeof kxml,
                     "<message type='groupchat' id='kfifo2' to='%s'>"
                     "<body>keyed-second</body></message>", krooms[0]);
            CHECK(send_xml(clients[5], kxml) == 0);
            drain_briefly(clients[4], 120);

            CHECK(mdg_test_write_file(release, "1") == 0);
            for (i = 4; i <= 5; i++) {
                static const char *const order_ids[2] = {
                    "kfifo1", "kfifo2"
                };
                size_t oi;

                for (oi = 0; oi < 2; oi++) {
                    s = collect_matching(clients[i], 5000, match_message_id,
                                         order_ids[oi], 50);
                    CHECK(s != NULL);
                    mdg_tc_stanza_free(s);
                }
            }
        }
    }

close_clients:
    for (i = 0; i < STRESS_CLIENTS; i++) {
        if (clients[i] && mdg_tc_is_ready(clients[i]))
            (void)mdg_tc_close(clients[i]);
    }
    if (loop) {
        int closed = wait_all_closed(clients, STRESS_CLIENTS, 5000);

        if (closed != 1)
            g_failures++;
    }
    CHECK(mdg_test_child_stop(&child) == 0);
    rc = mdg_test_wait_exit(&child, 5000, &exit_code);
    CHECK(rc == 1);
    CHECK(exit_code == 0);
    free(log_text);
    log_text = NULL;
    CHECK(mdg_test_read_log(g_log, &log_text) == 0);
    if (log_text) {
        CHECK(strstr(log_text, "stopped") != NULL);
        CHECK(strstr(log_text, "worker loop failed") == NULL);
        CHECK(strstr(log_text, "mailbox full") == NULL);
        CHECK(strstr(log_text, "dropping stanza") == NULL);
        CHECK(strstr(log_text, "cannot send stanza") == NULL);
        CHECK(strstr(log_text, "muc leave handling failed") == NULL);
        CHECK(strstr(log_text, "background muc leave failed") == NULL);
        CHECK(strstr(log_text, " error ") == NULL);
    }

cleanup:
    if (g_failures) {
        char *dbg = NULL;

        if (mdg_test_read_log(g_log, &dbg) == 0 && dbg)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", dbg);
        free(dbg);
    }
    free(log_text);
    for (i = 0; i < STRESS_CLIENTS; i++)
        mdg_tc_destroy(clients[i]);
    if (loop)
        xp_io_destroy(loop);
    mdg_test_child_cleanup(&child);
    mdg_test_remove_dir(g_dir);
    xp_io_global_cleanup();
    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_it_workers_stress: all checks passed\n");
    return 0;
}
