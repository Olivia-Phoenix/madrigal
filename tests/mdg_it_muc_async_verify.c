#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "mdg_settings.h"
#include "mdg_stanza.h"
#include "mdg_test_client.h"
#include "mdg_test_support.h"
#include "mdg_test_template.h"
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

static char g_dir[MDG_TEST_PATH_MAX];
static char g_cfg[MDG_TEST_PATH_MAX];
static char g_db[MDG_TEST_PATH_MAX];
static char g_madrigal_db[MDG_TEST_PATH_MAX];
static char g_log[MDG_TEST_PATH_MAX];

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

static int seed_accounts(xa_db *db, void *ctx)
{
    static const char *const jids[] = { "alice@example.test",
                                        "bob@example.test" };
    char pw[MDG_RESOURCE_MAX];
    char userpw[MDG_RESOURCE_MAX];
    xa_error err;
    size_t i;

    (void)ctx;
    if (xi_opaque_prepare("adminpw", pw, sizeof pw) != XI_OK)
        return -1;
    xa_error_clear(&err);
    if (xa_bootstrap(db, "admin@example.test", pw,
                     (int64_t)xp_wall_ms(), &err) != XA_OK) {
        memset(pw, 0, sizeof pw);
        return -1;
    }
    memset(pw, 0, sizeof pw);
    if (xi_opaque_prepare("secret", userpw, sizeof userpw) != XI_OK)
        return -1;
    for (i = 0; i < sizeof jids / sizeof jids[0]; i++) {
        xa_error_clear(&err);
        if (xa_account_create(db, "admin@example.test", jids[i], NULL,
                              userpw, (int64_t)xp_wall_ms(), &err) !=
            XA_OK) {
            memset(userpw, 0, sizeof userpw);
            return -1;
        }
    }
    memset(userpw, 0, sizeof userpw);
    return 0;
}

static int setup_dirs(unsigned workers)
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
                 "log_level = debug\n"
                 "workers = %u\n",
                 cert_path, key_path, ca_path, g_db, g_madrigal_db, workers);
    if (n < 0 || (size_t)n >= sizeof text ||
        mdg_test_write_file(g_cfg, text) != 0)
        return -1;
    if (mdg_test_template_auth_copy("m7-verify-admin", g_db, seed_accounts,
                                    NULL) != 0)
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

static int parse_sync_writes(const char *log, size_t *out)
{
    const char *marker = "mdg_test_hook sync_writes=";
    const char *p;

    if (!log || !out)
        return -1;
    p = strstr(log, marker);
    if (!p)
        return -1;
    p += strlen(marker);
    *out = (size_t)strtoul(p, NULL, 10);
    return 0;
}

static int start_server(mdg_test_child *child, unsigned *port, int worker_mode)
{
    const char *argv[] = { MDG_BINARY, "run", "--config", g_cfg, NULL };
    char *log = NULL;
    int rc = -1;

    set_env("MDG_TEST_LOG_SYNC_WRITES", "1");
    if (worker_mode) {
        set_env("MDG_TEST_MUC_SWEEP_MS", "50");
        set_env("MDG_TEST_MUC_LOCK_MS", "150");
    } else {
        set_env("MDG_TEST_MUC_SWEEP_MS", NULL);
        set_env("MDG_TEST_MUC_LOCK_MS", NULL);
    }
    if (mdg_test_write_file(g_log, "") != 0)
        goto out;
    if (mdg_test_spawn_bg(argv, g_log, child) != 0)
        goto out;
    if (mdg_test_wait_log(g_log, "listening on 127.0.0.1:", 10000) != 1)
        goto out;
    if (mdg_test_read_log(g_log, &log) != 0 || !log ||
        parse_port_after(log, "listening on 127.0.0.1:", port) != 0)
        goto out;
    rc = 0;
out:
    set_env("MDG_TEST_LOG_SYNC_WRITES", NULL);
    set_env("MDG_TEST_MUC_SWEEP_MS", NULL);
    set_env("MDG_TEST_MUC_LOCK_MS", NULL);
    free(log);
    return rc;
}

static void stop_server(mdg_test_child *child, const char *label)
{
    int code = -1;

    if (child->running) {
        if (mdg_test_child_stop(child) != 0)
            g_failures++;
        else if (mdg_test_wait_exit(child, 10000, &code) != 1 || code != 0) {
            fprintf(stderr, "FAIL %s: exit code %d\n", label, code);
            g_failures++;
        }
    }
    mdg_test_child_cleanup(child);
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

static int wait_iq_result(mdg_tc *tc, const char *id, int timeout_ms)
{
    uint64_t deadline = xp_wall_ms() + (uint64_t)timeout_ms;

    for (;;) {
        sp_node *s = NULL;
        int r = mdg_tc_collect_stanza(tc, 50, &s);

        if (r == 1 && s) {
            int match = s->local && strcmp(s->local, "iq") == 0 &&
                        attr_value(s, "id") &&
                        strcmp(attr_value(s, "id"), id) == 0;
            int ok = match && attr_value(s, "type") &&
                     strcmp(attr_value(s, "type"), "result") == 0;

            if (match) {
                mdg_tc_stanza_free(s);
                return ok ? 0 : -1;
            }
            mdg_tc_stanza_free(s);
        } else if (r == -1) {
            return -1;
        }
        if (xp_wall_ms() >= deadline)
            return -1;
    }
}

static int wait_presence_from(mdg_tc *tc, const char *room,
                              const char *want_type, int timeout_ms)
{
    uint64_t deadline = xp_wall_ms() + (uint64_t)timeout_ms;
    size_t rlen = strlen(room);

    for (;;) {
        sp_node *s = NULL;
        int r = mdg_tc_collect_stanza(tc, 50, &s);

        if (r == 1 && s) {
            const char *from = attr_value(s, "from");
            const char *type = attr_value(s, "type");

            if (s->local && strcmp(s->local, "presence") == 0 && from &&
                strncmp(from, room, rlen) == 0 &&
                from[rlen] == '/') {
                int ok = want_type ? (type && strcmp(type, want_type) == 0)
                                   : (!type || strcmp(type, "available") == 0);
                if (ok) {
                    mdg_tc_stanza_free(s);
                    return 0;
                }
                if (type && strcmp(type, "error") == 0) {
                    mdg_tc_stanza_free(s);
                    return -1;
                }
            }
            mdg_tc_stanza_free(s);
        } else if (r == -1) {
            return -1;
        }
        if (xp_wall_ms() >= deadline)
            return -1;
    }
}

static int wait_message_id(mdg_tc *tc, const char *id, int timeout_ms)
{
    uint64_t deadline = xp_wall_ms() + (uint64_t)timeout_ms;

    for (;;) {
        sp_node *s = NULL;
        int r = mdg_tc_collect_stanza(tc, 50, &s);

        if (r == 1 && s) {
            if (s->local && strcmp(s->local, "message") == 0 &&
                attr_value(s, "id") &&
                strcmp(attr_value(s, "id"), id) == 0) {
                mdg_tc_stanza_free(s);
                return 0;
            }
            mdg_tc_stanza_free(s);
        } else if (r == -1) {
            return -1;
        }
        if (xp_wall_ms() >= deadline)
            return -1;
    }
}

static void muc_join(mdg_tc *tc, const char *room, const char *nick)
{
    char xml[512];

    snprintf(xml, sizeof xml,
             "<presence to='%s/%s'>"
             "<x xmlns='http://jabber.org/protocol/muc'/></presence>",
             room, nick);
    CHECK(send_xml(tc, xml) == 0);
    CHECK(wait_presence_from(tc, room, NULL, 5000) == 0);
}

static void muc_leave(mdg_tc *tc, const char *room, const char *nick)
{
    char xml[512];

    snprintf(xml, sizeof xml,
             "<presence type='unavailable' to='%s/%s'/>", room, nick);
    CHECK(send_xml(tc, xml) == 0);
    CHECK(wait_presence_from(tc, room, "unavailable", 5000) == 0);
}

static void send_owner_set(mdg_tc *tc, const char *id, const char *room,
                           const char *fields)
{
    char xml[4096];

    snprintf(xml, sizeof xml,
             "<iq type='set' id='%s' to='%s'>"
             "<query xmlns='http://jabber.org/protocol/muc#owner'>"
             "<x xmlns='jabber:x:data' type='submit'>"
             "<field var='FORM_TYPE'><value>"
             "http://jabber.org/protocol/muc#roomconfig"
             "</value></field>%s</x></query></iq>",
             id, room, fields);
    CHECK(send_xml(tc, xml) == 0);
    CHECK(wait_iq_result(tc, id, 5000) == 0);
}

static void send_owner_simple(mdg_tc *tc, const char *id, const char *room,
                              const char *inner)
{
    char xml[2048];

    snprintf(xml, sizeof xml,
             "<iq type='set' id='%s' to='%s'>"
             "<query xmlns='http://jabber.org/protocol/muc#owner'>"
             "%s</query></iq>",
             id, room, inner);
    CHECK(send_xml(tc, xml) == 0);
    CHECK(wait_iq_result(tc, id, 5000) == 0);
}

static void send_admin_set(mdg_tc *tc, const char *id, const char *room,
                           const char *items)
{
    char xml[4096];

    snprintf(xml, sizeof xml,
             "<iq type='set' id='%s' to='%s'>"
             "<query xmlns='http://jabber.org/protocol/muc#admin'>"
             "%s</query></iq>",
             id, room, items);
    CHECK(send_xml(tc, xml) == 0);
    CHECK(wait_iq_result(tc, id, 5000) == 0);
}

static void send_groupchat_body(mdg_tc *tc, const char *id, const char *room,
                                const char *body)
{
    char xml[1024];

    snprintf(xml, sizeof xml,
             "<message type='groupchat' id='%s' to='%s'>"
             "<body>%s</body></message>",
             id, room, body);
    CHECK(send_xml(tc, xml) == 0);
}

static void send_subject(mdg_tc *tc, const char *id, const char *room,
                         const char *subject)
{
    char xml[1024];

    snprintf(xml, sizeof xml,
             "<message type='groupchat' id='%s' to='%s'>"
             "<subject>%s</subject></message>",
             id, room, subject);
    CHECK(send_xml(tc, xml) == 0);
}

static const char *const g_owner_fields =
    "<field var='muc#roomconfig_persistentroom'><value>1</value></field>"
    "<field var='muc#roomconfig_whois'><value>anyone</value></field>"
    "<field var='muc#roomconfig_changesubject'><value>1</value></field>"
    "<field var='muc#roomconfig_maxusers'><value>50</value></field>";

static void run_worker_scenario(unsigned port)
{
    xp_io *loop = xp_io_create();
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    char err[256];
    char ca_path[MDG_TEST_PATH_MAX + 16];
    const char *room = "m7room@conference.example.test";
    const char *empty_room = "m7empty@conference.example.test";
    const char *cancel_room = "m7cancel@conference.example.test";
    const char *sweep_room = "m7sweep@conference.example.test";

    CHECK(loop != NULL);
    if (!loop)
        return;
    snprintf(ca_path, sizeof ca_path, "%s/ca.pem", MDG_TEST_CERT_DIR);
    a = mdg_tc_create(loop, ca_path, err, sizeof err);
    b = mdg_tc_create(loop, ca_path, err, sizeof err);
    CHECK(a && b);
    if (a && b &&
        mdg_tc_connect(a, "127.0.0.1", port, "example.test", "alice",
                       "secret", "r1", err, sizeof err) == 0 &&
        mdg_tc_wait_ready(a, 10000) == 1 &&
        mdg_tc_connect(b, "127.0.0.1", port, "example.test", "bob",
                       "secret", "r1", err, sizeof err) == 0 &&
        mdg_tc_wait_ready(b, 10000) == 1) {
        muc_join(a, room, "n1");
        send_owner_set(a, "m7cfg1", room, g_owner_fields);
        muc_join(b, room, "n2");
        send_admin_set(a, "m7aff", room,
                       "<item affiliation='member' "
                       "jid='bob@example.test'/>");
        send_admin_set(a, "m7role", room,
                       "<item nick='n2' role='moderator'/>");
        send_subject(a, "m7sub", room, "M7 subject");
        CHECK(wait_message_id(b, "m7sub", 5000) == 0);
        send_groupchat_body(b, "m7msg", room, "M7 body");
        CHECK(wait_message_id(a, "m7msg", 5000) == 0);
        send_owner_set(a, "m7cfg2", room, g_owner_fields);
        send_admin_set(a, "m7role2", room,
                       "<item nick='n2' role='participant'/>");

        /* Active-empty client leave (MUC_LEAVE_BG client empty path). */
        muc_join(a, empty_room, "n1");
        send_owner_set(a, "m7emptyact", empty_room,
                       "<field var='muc#roomconfig_changesubject'>"
                       "<value>1</value></field>");
        muc_leave(a, empty_room, "n1");

        /* Locked room cancel destroy. */
        muc_join(a, cancel_room, "n1");
        send_owner_simple(a, "m7cancel", cancel_room,
                          "<x xmlns='jabber:x:data' type='cancel'/>");

        /* Active room owner destroy. */
        send_owner_simple(a, "m7destroy", room, "<destroy/>");

        /* Need a fresh locked room for sweep (bob owns). */
        muc_join(b, sweep_room, "n1");
        CHECK(wait_presence_from(b, sweep_room, "unavailable", 5000) == 0);

        /* Close bob while still in one locked room: background leave chain. */
        muc_join(b, "m7close@conference.example.test", "n1");
        CHECK(mdg_tc_close(b) == 0);
        CHECK(mdg_tc_wait_closed(b, 10000) == 1);
        CHECK(mdg_test_wait_log(
                  g_log,
                  "deferred session cleanup finished for bob@example.test/r1",
                  5000) == 1);
        mdg_tc_destroy(b);
        b = NULL;
        mdg_tc_destroy(a);
        a = NULL;
    } else {
        CHECK(0);
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    xp_io_destroy(loop);
}

static void run_direct_scenario(unsigned port)
{
    xp_io *loop = xp_io_create();
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    char err[256];
    char ca_path[MDG_TEST_PATH_MAX + 16];
    const char *room = "m7direct@conference.example.test";

    CHECK(loop != NULL);
    if (!loop)
        return;
    snprintf(ca_path, sizeof ca_path, "%s/ca.pem", MDG_TEST_CERT_DIR);
    a = mdg_tc_create(loop, ca_path, err, sizeof err);
    b = mdg_tc_create(loop, ca_path, err, sizeof err);
    CHECK(a && b);
    if (a && b &&
        mdg_tc_connect(a, "127.0.0.1", port, "example.test", "alice",
                       "secret", "r1", err, sizeof err) == 0 &&
        mdg_tc_wait_ready(a, 10000) == 1 &&
        mdg_tc_connect(b, "127.0.0.1", port, "example.test", "bob",
                       "secret", "r1", err, sizeof err) == 0 &&
        mdg_tc_wait_ready(b, 10000) == 1) {
        muc_join(a, room, "n1");
        send_owner_set(a, "m7dcfg1", room, g_owner_fields);
        muc_join(b, room, "n2");
        send_admin_set(a, "m7daff", room,
                       "<item affiliation='member' "
                       "jid='bob@example.test'/>");
        send_subject(a, "m7dsub", room, "Direct subject");
        CHECK(wait_message_id(b, "m7dsub", 5000) == 0);
        send_groupchat_body(b, "m7dmsg", room, "Direct body");
        CHECK(wait_message_id(a, "m7dmsg", 5000) == 0);
        send_owner_simple(a, "m7ddestroy", room, "<destroy/>");
        CHECK(mdg_tc_close(a) == 0);
        CHECK(mdg_tc_wait_closed(a, 10000) == 1);
    } else {
        CHECK(0);
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    xp_io_destroy(loop);
}

int main(void)
{
    mdg_test_child child;
    unsigned port = 0;
    char *log = NULL;
    size_t sync_writes = (size_t)-1;

    if (xp_io_global_init() != 0) {
        fprintf(stderr, "FAIL: socket init failed\n");
        return 1;
    }

    /* Worker mode: all MUC ops including sweep, close chain and admin/config
     * archive paths must execute without any synchronous handler write. */
    memset(&child, 0, sizeof child);
    if (setup_dirs(2) != 0) {
        fprintf(stderr, "FAIL: setup failed\n");
        xp_io_global_cleanup();
        return 1;
    }
    if (start_server(&child, &port, 1) == 0) {
        run_worker_scenario(port);
        stop_server(&child, "m7 worker tripwire");
        CHECK(mdg_test_read_log(g_log, &log) == 0);
        CHECK(parse_sync_writes(log, &sync_writes) == 0);
        if (sync_writes != (size_t)-1) {
            CHECK(sync_writes == 0);
            if (sync_writes != 0)
                fprintf(stderr, "worker sync_writes=%zu\n", sync_writes);
        }
        if (log) {
            CHECK(strstr(log, "worker loop failed") == NULL);
            CHECK(strstr(log, "async muc sweep applied") != NULL);
            CHECK(strstr(log, "deferred session cleanup finished for "
                             "bob@example.test/r1") != NULL);
        }
        if (g_failures && log)
            fprintf(stderr, "--- worker server log ---\n%s\n--- end ---\n",
                    log);
    } else {
        CHECK(0);
    }
    free(log);
    log = NULL;
    mdg_test_remove_dir(g_dir);

    /* Direct mode: synchronous writers still increment the tripwire. */
    memset(&child, 0, sizeof child);
    port = 0;
    if (setup_dirs(1) != 0) {
        fprintf(stderr, "FAIL: direct setup failed\n");
        xp_io_global_cleanup();
        return 1;
    }
    if (start_server(&child, &port, 0) == 0) {
        run_direct_scenario(port);
        stop_server(&child, "m7 direct tripwire");
        CHECK(mdg_test_read_log(g_log, &log) == 0);
        sync_writes = (size_t)-1;
        CHECK(parse_sync_writes(log, &sync_writes) == 0);
        CHECK(sync_writes != (size_t)-1 && sync_writes > 0);
        if (log) {
            CHECK(strstr(log, "worker loop failed") == NULL);
            CHECK(strstr(log, "async muc sweep applied") == NULL);
        }
        if (g_failures && log)
            fprintf(stderr, "--- direct server log ---\n%s\n--- end ---\n",
                    log);
    } else {
        CHECK(0);
    }
    free(log);
    mdg_test_remove_dir(g_dir);
    xp_io_global_cleanup();
    if (g_failures) {
        fprintf(stderr, "mdg_it_muc_async_verify: %d failure(s)\n",
                g_failures);
        return 1;
    }
    printf("mdg_it_muc_async_verify: all checks passed\n");
    return 0;
}
