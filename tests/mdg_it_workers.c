#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "mdg_settings.h"
#include "mdg_stanza.h"
#include "mdg_test_client.h"
#include "mdg_test_support.h"
#include "mdg_test_template.h"
#include "mdg_thread.h"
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

#ifdef _WIN32
typedef SOCKET it_sock_t;
#define IT_SOCK_INVALID INVALID_SOCKET
#define IT_SOCK_CLOSE closesocket
typedef int it_socklen_t;
#else
typedef int it_sock_t;
#define IT_SOCK_INVALID (-1)
#define IT_SOCK_CLOSE close
typedef socklen_t it_socklen_t;
#endif

static char g_dir[MDG_TEST_PATH_MAX];
static char g_cfg[MDG_TEST_PATH_MAX];
static char g_db[MDG_TEST_PATH_MAX];
static char g_madrigal_db[MDG_TEST_PATH_MAX];
static char g_log[MDG_TEST_PATH_MAX];

static int seed_admin(xa_db *db, void *ctx)
{
    char pw[MDG_RESOURCE_MAX];
    xa_error err;
    int rc = -1;

    (void)ctx;
    if (xi_opaque_prepare("adminpw", pw, sizeof pw) == XI_OK) {
        xa_error_clear(&err);
        if (xa_bootstrap(db, "admin@example.test", pw,
                         (int64_t)xp_wall_ms(), &err) == XA_OK)
            rc = 0;
    }
    memset(pw, 0, sizeof pw);
    return rc;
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
                 "log_level = debug\n"
                 "workers = 2\n",
                 cert_path, key_path, ca_path, g_db, g_madrigal_db);
    if (n < 0 || (size_t)n >= sizeof text ||
        mdg_test_write_file(g_cfg, text) != 0)
        return -1;
    if (mdg_test_template_auth_copy("worker-it-admin", g_db, seed_admin,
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

static mdg_tc *new_client(xp_io *loop)
{
    char ca_path[MDG_TEST_PATH_MAX + 16];
    char err[256];
    mdg_tc *tc;

    snprintf(ca_path, sizeof ca_path, "%s/ca.pem", MDG_TEST_CERT_DIR);
    tc = mdg_tc_create(loop, ca_path, err, sizeof err);
    if (!tc)
        fprintf(stderr, "FAIL: cannot create client: %s\n", err);
    return tc;
}

static int connect_login(mdg_tc *tc, unsigned port, const char *password,
                         const char *resource)
{
    char err[256];

    if (!tc)
        return -1;
    if (mdg_tc_connect(tc, "127.0.0.1", port, "example.test", "admin",
                       password, resource, err, sizeof err) != 0) {
        fprintf(stderr, "FAIL: connect failed: %s\n", err);
        return -1;
    }
    return 0;
}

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

static char g_gate[MDG_TEST_PATH_MAX];

static char *gate_file(const char *suffix)
{
    static char path[MDG_TEST_PATH_MAX + 32];

    if (snprintf(path, sizeof path, "%s.%s", g_gate, suffix) >=
        (int)sizeof path)
        return NULL;
    return path;
}

static int file_exists(const char *path)
{
    FILE *fp = fopen(path, "rb");

    if (!fp)
        return 0;
    fclose(fp);
    return 1;
}

static int wait_file_pump(mdg_tc *tc, const char *path, int timeout_ms)
{
    uint64_t deadline = xp_wall_ms() + (uint64_t)timeout_ms;

    for (;;) {
        if (file_exists(path))
            return 1;
        if (xp_wall_ms() >= deadline)
            return 0;
        if (tc)
            (void)mdg_tc_pump(tc, 1);
        else
            mdg_thread_sleep_ms(1);
    }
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

static sp_node *collect_stanza(mdg_tc *tc, const char *label, int timeout_ms)
{
    sp_node *s = NULL;
    int r = mdg_tc_collect_stanza(tc, timeout_ms, &s);

    if (r == 1 && s)
        return s;
    fprintf(stderr, "FAIL [%s]: collect=%d\n", label, r);
    g_failures++;
    mdg_tc_stanza_free(s);
    return NULL;
}

static void drain_fast(mdg_tc *tc)
{
    sp_node *s = NULL;

    while (mdg_tc_collect_stanza(tc, 15, &s) == 1) {
        mdg_tc_stanza_free(s);
        s = NULL;
    }
}

static void muc_join_creator(mdg_tc *tc, const char *room, const char *nick)
{
    char xml[1024];
    int tries;

    snprintf(xml, sizeof xml,
             "<presence to='%s/%s'>"
             "<x xmlns='http://jabber.org/protocol/muc'/></presence>",
             room, nick);
    CHECK(send_xml(tc, xml) == 0);
    for (tries = 0; tries < 6; tries++) {
        sp_node *s = collect_stanza(tc, "muc creator join", 4000);

        if (!s)
            return;
        if (s->local && strcmp(s->local, "presence") == 0) {
            mdg_tc_stanza_free(s);
            return;
        }
        mdg_tc_stanza_free(s);
    }
    CHECK(0);
}

static void muc_owner_send(mdg_tc *tc, const char *id, const char *room,
                           const char *fields)
{
    char xml[4096];
    int tries;

    snprintf(xml, sizeof xml,
             "<iq type='set' id='%s' to='%s'>"
             "<query xmlns='http://jabber.org/protocol/muc#owner'>"
             "<x xmlns='jabber:x:data' type='submit'>%s</x>"
             "</query></iq>",
             id, room, fields ? fields : "");
    CHECK(send_xml(tc, xml) == 0);
    for (tries = 0; tries < 6; tries++) {
        sp_node *s = collect_stanza(tc, "muc owner result", 4000);

        if (!s)
            return;
        if (s->local && strcmp(s->local, "iq") == 0 &&
            mdg_sp_attr(s, "id") &&
            strcmp(mdg_sp_attr(s, "id"), id) == 0) {
            CHECK(mdg_sp_attr(s, "type") &&
                  strcmp(mdg_sp_attr(s, "type"), "result") == 0);
            mdg_tc_stanza_free(s);
            return;
        }
        mdg_tc_stanza_free(s);
    }
    CHECK(0);
}

static int log_pos(const char *needle)
{
    char *log = NULL;
    const char *p;
    int pos = -1;

    if (mdg_test_read_log(g_log, &log) != 0 || !log)
        return -1;
    p = strstr(log, needle);
    if (p)
        pos = (int)(p - log);
    free(log);
    return pos;
}

static it_sock_t connect_loopback(unsigned port)
{
    it_sock_t s;
    struct sockaddr_in addr;

    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == IT_SOCK_INVALID)
        return IT_SOCK_INVALID;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (connect(s, (struct sockaddr *)&addr, (it_socklen_t)sizeof addr) != 0) {
        IT_SOCK_CLOSE(s);
        return IT_SOCK_INVALID;
    }
    return s;
}

int main(void)
{
    const char *argv[4];
    mdg_test_child child;
    char *log_text = NULL;
    unsigned port = 0;
    it_sock_t c1 = IT_SOCK_INVALID;
    it_sock_t c2 = IT_SOCK_INVALID;
    int exit_code = -1;
    int rc;

    if (xp_io_global_init() != 0) {
        fprintf(stderr, "FAIL: socket init failed\n");
        return 1;
    }
    argv[0] = MDG_BINARY;
    argv[1] = "--config";
    argv[2] = g_cfg;
    argv[3] = NULL;
    memset(&child, 0, sizeof child);
    if (setup_dirs() != 0) {
        fprintf(stderr, "FAIL: setup failed\n");
        xp_io_global_cleanup();
        return 1;
    }
    if (mdg_test_path_join(g_gate, sizeof g_gate, g_dir, "async_gate") != 0 ||
        mdg_test_write_file(gate_file("release"), "1") != 0) {
        fprintf(stderr, "FAIL: gate setup failed\n");
        mdg_test_remove_dir(g_dir);
        xp_io_global_cleanup();
        return 1;
    }
    set_env("MDG_TEST_ASYNC_GATE", g_gate);
    set_env("MDG_TEST_ASYNC_GATE_OP", "");
    CHECK(mdg_test_spawn_bg(argv, g_log, &child) == 0);
    set_env("MDG_TEST_ASYNC_GATE", NULL);
    set_env("MDG_TEST_ASYNC_GATE_OP", NULL);
    if (mdg_test_wait_log(g_log, "listening on 127.0.0.1:", 10000) != 1) {
        fprintf(stderr, "FAIL: server did not listen\n");
        if (mdg_test_read_log(g_log, &log_text) == 0 && log_text)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n",
                    log_text);
        g_failures++;
        goto cleanup;
    }
    CHECK(mdg_test_read_log(g_log, &log_text) == 0);
    CHECK(log_text && parse_port_after(log_text, "listening on 127.0.0.1:",
                                       &port) == 0);
    if (port == 0) {
        fprintf(stderr, "FAIL: bad port\n");
        g_failures++;
        goto cleanup;
    }
    c1 = connect_loopback(port);
    CHECK(c1 != IT_SOCK_INVALID);
    if (mdg_test_wait_log(g_log, "worker 0 adopted connection", 10000) != 1)
        CHECK(0);
    c2 = connect_loopback(port);
    CHECK(c2 != IT_SOCK_INVALID);
    if (mdg_test_wait_log(g_log, "worker 1 adopted connection", 10000) != 1)
        CHECK(0);
    IT_SOCK_CLOSE(c1);
    c1 = IT_SOCK_INVALID;
    IT_SOCK_CLOSE(c2);
    c2 = IT_SOCK_INVALID;
    if (mdg_test_wait_log(g_log, "worker 0 connection closed", 10000) != 1)
        CHECK(0);
    if (mdg_test_wait_log(g_log, "worker 1 connection closed", 10000) != 1)
        CHECK(0);

    /* Real TLS/STARTTLS + SCRAM + bind login, supersede and cleanup. */
    {
        xp_io *loop = xp_io_create();
        mdg_tc *a = NULL;
        mdg_tc *b = NULL;
        mdg_tc *repl = NULL;
        mdg_tc *bad = NULL;
        mdg_tc *linger = NULL;
        it_sock_t garbage = IT_SOCK_INVALID;

        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            if (a && connect_login(a, port, "adminpw", "r1") == 0) {
                CHECK(mdg_tc_wait_ready(a, 10000) == 1);
                CHECK(strcmp(mdg_tc_jid(a), "admin@example.test/r1") == 0);
                CHECK(mdg_test_wait_log(
                          g_log, "bound admin@example.test/r1", 10000) == 1);
                CHECK(mdg_tc_close(a) == 0);
                CHECK(mdg_tc_wait_closed(a, 10000) == 1);
            } else {
                CHECK(0);
            }
            /* Same resource after clean close must not supersede. */
            b = new_client(loop);
            if (b && connect_login(b, port, "adminpw", "r1") == 0) {
                CHECK(mdg_tc_wait_ready(b, 10000) == 1);
                CHECK(strcmp(mdg_tc_jid(b), "admin@example.test/r1") == 0);
                CHECK(mdg_tc_close(b) == 0);
                CHECK(mdg_tc_wait_closed(b, 10000) == 1);
            } else {
                CHECK(0);
            }
            /* Resource conflict: replacement binds, old stream closes. */
            {
                mdg_tc *old = new_client(loop);

                if (old && connect_login(old, port, "adminpw", "same") == 0) {
                    CHECK(mdg_tc_wait_ready(old, 10000) == 1);
                    repl = new_client(loop);
                    if (repl &&
                        connect_login(repl, port, "adminpw", "same") == 0) {
                        CHECK(mdg_tc_wait_ready(repl, 10000) == 1);
                        CHECK(strcmp(mdg_tc_jid(repl),
                                     "admin@example.test/same") == 0);
                    } else {
                        CHECK(0);
                    }
                    CHECK(mdg_tc_wait_closed(old, 10000) == 1);
                    CHECK(!mdg_tc_had_error(old));
                    CHECK(mdg_test_wait_log(g_log, "superseding session "
                                                  "admin@example.test/same",
                                            10000) == 1);
                    if (repl) {
                        CHECK(mdg_tc_close(repl) == 0);
                        CHECK(mdg_tc_wait_closed(repl, 10000) == 1);
                    }
                } else {
                    CHECK(0);
                }
                mdg_tc_destroy(old);
            }
            /* Bad password fails SASL cleanly. */
            bad = new_client(loop);
            if (bad && connect_login(bad, port, "wrongpw", "bad") == 0) {
                CHECK(mdg_tc_wait_done(bad, 10000) == 1);
                CHECK(mdg_tc_is_ready(bad) == 0);
                CHECK(mdg_tc_auth_failed_count(bad) >= 1);
            } else {
                CHECK(0);
            }
            /* Garbage bytes (failed TLS/stream adoption path) do not kill
             * the server; a later login still works. */
            garbage = connect_loopback(port);
            CHECK(garbage != IT_SOCK_INVALID);
            if (garbage != IT_SOCK_INVALID) {
                static const char junk[] = "this is not tls or xmpp\r\n";
                (void)send(garbage, junk, (int)strlen(junk), 0);
                IT_SOCK_CLOSE(garbage);
                garbage = IT_SOCK_INVALID;
            }
            {
                mdg_tc *again = new_client(loop);

                if (again && connect_login(again, port, "adminpw", "r2") == 0)
                    CHECK(mdg_tc_wait_ready(again, 10000) == 1);
                else
                    CHECK(0);
                if (again) {
                    CHECK(mdg_tc_close(again) == 0);
                    CHECK(mdg_tc_wait_closed(again, 10000) == 1);
                }
                mdg_tc_destroy(again);
            }
            /* Leave a ready client open through shutdown: worker STOP must
             * close it within the bounded drain deadline and exit cleanly. */
            linger = new_client(loop);
            if (linger && connect_login(linger, port, "adminpw", "r3") == 0)
                CHECK(mdg_tc_wait_ready(linger, 10000) == 1);
            else
                CHECK(0);

            /* M6 background leave chain, deferred session release, close
             * with pending room write and same-full rebind. */
            {
                mdg_tc *m1 = new_client(loop);
                mdg_tc *m2 = new_client(loop);
                mdg_tc *m3 = NULL;
                sp_node *s = NULL;

                if (m1 && m2 &&
                    connect_login(m1, port, "adminpw", "r20") == 0 &&
                    mdg_tc_wait_ready(m1, 10000) == 1 &&
                    connect_login(m2, port, "adminpw", "r21") == 0 &&
                    mdg_tc_wait_ready(m2, 10000) == 1) {
                    CHECK(mdg_test_write_file(gate_file("release"), "1") ==
                          0);
                    send_xml(m1, "<presence/>");
                    send_xml(m2, "<presence/>");
                    mdg_thread_sleep_ms(60);
                    drain_fast(m1);
                    drain_fast(m2);
                    muc_join_creator(
                        m1, "m6glock@conference.example.test", "n1");
                    muc_join_creator(
                        m1, "m6gshared@conference.example.test", "n1");
                    drain_fast(m1);
                    muc_owner_send(m1, "m6ga",
                                   "m6gshared@conference.example.test",
                                   NULL);
                    drain_fast(m1);
                    CHECK(send_xml(
                              m2,
                              "<presence "
                              "to='m6gshared@conference.example.test/n2'>"
                              "<x xmlns='http://jabber.org/protocol/muc'/>"
                              "</presence>") == 0);
                    s = collect_stanza(m2, "m2 join shared", 4000);
                    if (s)
                        mdg_tc_stanza_free(s);
                    drain_fast(m1);
                    drain_fast(m2);

                    /* Global unavailable starts leave chain; RAM-only MUC
                     * unavailable reaches m2, locked destroy waits. */
                    remove(gate_file("release"));
                    remove(gate_file("reached"));
                    CHECK(send_xml(m1, "<presence type='unavailable'/>") ==
                          0);
                    CHECK(wait_file_pump(m2, gate_file("reached"), 3000) ==
                          1);
                    mdg_thread_sleep_ms(30);
                    CHECK(log_pos("destroyed locked room "
                                  "m6glock@conference.example.test") < 0);
                    {
                        int found_shared = 0;
                        int tries;

                        for (tries = 0; tries < 3 && !found_shared; tries++) {
                            s = collect_stanza(m2, "m2 shared unavailable",
                                               3000);
                            if (!s)
                                break;
                            if (s->local &&
                                strcmp(s->local, "presence") == 0 &&
                                mdg_sp_attr(s, "type") &&
                                strcmp(mdg_sp_attr(s, "type"),
                                       "unavailable") == 0 &&
                                mdg_sp_attr(s, "from") &&
                                strcmp(mdg_sp_attr(s, "from"),
                                       "m6gshared@conference.example.test/n1") ==
                                    0)
                                found_shared = 1;
                            mdg_tc_stanza_free(s);
                            s = NULL;
                        }
                        CHECK(found_shared == 1);
                    }
                    CHECK(mdg_test_write_file(gate_file("release"), "1") ==
                          0);
                    CHECK(mdg_test_wait_log(
                              g_log,
                              "destroyed locked room "
                              "m6glock@conference.example.test",
                              3000) == 1);

                    /* Session remains active: available and rejoin works. */
                    CHECK(send_xml(m1, "<presence/>") == 0);
                    mdg_thread_sleep_ms(40);
                    drain_fast(m1);
                    drain_fast(m2);
                    muc_join_creator(
                        m1, "m6rejoin@conference.example.test", "n1");

                    /* Close while a subject archive write is held: close
                     * waits for the write then chains both leave rooms. */
                    muc_join_creator(
                        m1, "m6pend@conference.example.test", "n1");
                    drain_fast(m1);
                    muc_owner_send(
                        m1, "m6pact",
                        "m6pend@conference.example.test",
                        "<field var='FORM_TYPE'><value>"
                        "http://jabber.org/protocol/muc#roomconfig"
                        "</value></field>"
                        "<field var='muc#roomconfig_changesubject'>"
                        "<value>1</value></field>");
                    drain_fast(m1);
                    remove(gate_file("release"));
                    remove(gate_file("reached"));
                    CHECK(send_xml(
                              m1,
                              "<message "
                              "to='m6pend@conference.example.test' "
                              "type='groupchat' id='m6sub'>"
                              "<subject>Held</subject></message>") == 0);
                    CHECK(wait_file_pump(m1, gate_file("reached"), 3000) ==
                          1);
                    CHECK(mdg_tc_close(m1) == 0);
                    CHECK(mdg_tc_wait_closed(m1, 10000) == 1);
                    CHECK(mdg_test_wait_log(
                              g_log,
                              "write gate deferred event kind 3", 3000) ==
                          1);
                    {
                        sp_node *early = NULL;

                        CHECK(mdg_tc_collect_stanza(m2, 80, &early) == 0);
                        mdg_tc_stanza_free(early);
                    }
                    CHECK(mdg_test_write_file(gate_file("release"), "1") ==
                          0);
                    CHECK(mdg_test_wait_log(
                              g_log,
                              "deferred session cleanup finished for "
                              "admin@example.test/r20",
                              5000) == 1);
                    {
                        sp_node *s2;
                        int got_unavail = 0;
                        int tries;

                        for (tries = 0; tries < 4 && !got_unavail; tries++) {
                            s2 = collect_stanza(
                                m2, "m2 deferred close presence", 4000);
                            if (!s2)
                                break;
                            if (s2->local &&
                                strcmp(s2->local, "presence") == 0 &&
                                mdg_sp_attr(s2, "type") &&
                                strcmp(mdg_sp_attr(s2, "type"),
                                       "unavailable") == 0 &&
                                mdg_sp_attr(s2, "from") &&
                                strcmp(mdg_sp_attr(s2, "from"),
                                       "admin@example.test/r20") == 0)
                                got_unavail = 1;
                            mdg_tc_stanza_free(s2);
                        }
                        CHECK(got_unavail == 1);
                    }
                    CHECK(mdg_test_wait_log(
                              g_log,
                              "destroyed locked room "
                              "m6rejoin@conference.example.test",
                              3000) == 1);

                    /* Same full JID rebinds cleanly after deferred finish. */
                    m3 = new_client(loop);
                    if (m3 &&
                        connect_login(m3, port, "adminpw", "r20") == 0) {
                        CHECK(mdg_tc_wait_ready(m3, 10000) == 1);
                        CHECK(mdg_tc_close(m3) == 0);
                        CHECK(mdg_tc_wait_closed(m3, 10000) == 1);
                    } else {
                        CHECK(0);
                    }
                    CHECK(mdg_tc_close(m2) == 0);
                    CHECK(mdg_tc_wait_closed(m2, 10000) == 1);
                    CHECK(mdg_test_wait_log(
                              g_log,
                              "deferred session cleanup finished for "
                              "admin@example.test/r21",
                              5000) == 1);

                    /* Failure rollback keeps room DB (unit-tested), logs
                     * fail-safe RAM drop, and still releases the session. */
                    {
                        mdg_tc *m4 = new_client(loop);

                        if (m4 &&
                            connect_login(m4, port, "adminpw", "r22") ==
                                0 &&
                            mdg_tc_wait_ready(m4, 10000) == 1) {
                            CHECK(mdg_test_write_file(
                                      gate_file("release"), "1") == 0);
                            muc_join_creator(
                                m4,
                                "m6failw@conference.example.test", "n1");
                            drain_fast(m4);
                            remove(gate_file("release"));
                            remove(gate_file("reached"));
                            CHECK(mdg_tc_close(m4) == 0);
                            CHECK(mdg_tc_wait_closed(m4, 10000) == 1);
                            CHECK(mdg_test_wait_log(
                                      g_log,
                                      "session end deferred for "
                                      "admin@example.test/r22",
                                      5000) == 1);
                            CHECK(wait_file_pump(
                                      NULL, gate_file("reached"), 3000) ==
                                  1);
                            CHECK(mdg_test_write_file(gate_file("fail"),
                                                      "1") == 0);
                            CHECK(mdg_test_write_file(gate_file("release"),
                                                      "1") == 0);
                            CHECK(mdg_test_wait_log(
                                      g_log,
                                      "background muc leave failed for "
                                      "m6failw@conference.example.test",
                                      3000) == 1);
                            CHECK(mdg_test_wait_log(
                                      g_log,
                                      "background leave failed for "
                                      "m6failw@conference.example.test",
                                      3000) == 1);
                            CHECK(mdg_test_wait_log(
                                      g_log,
                                      "deferred session cleanup finished for "
                                      "admin@example.test/r22",
                                      3000) == 1);
                            remove(gate_file("fail"));
                            CHECK(mdg_test_write_file(
                                      gate_file("release"), "1") == 0);
                        } else {
                            CHECK(0);
                        }
                        mdg_tc_destroy(m4);
                    }
                } else {
                    CHECK(0);
                }
                mdg_tc_destroy(m1);
                mdg_tc_destroy(m2);
                mdg_tc_destroy(m3);
            }
        }
        mdg_tc_destroy(a);
        mdg_tc_destroy(b);
        mdg_tc_destroy(repl);
        mdg_tc_destroy(bad);
        /* Give worker close events a moment to drain before stopping. */
        CHECK(mdg_test_wait_log(g_log, "bound admin@example.test/r2",
                                10000) == 1);
        CHECK(mdg_test_child_stop(&child) == 0);
        rc = mdg_test_wait_exit(&child, 5000, &exit_code);
        CHECK(rc == 1);
        CHECK(exit_code == 0);
        mdg_tc_destroy(linger);
        if (loop)
            xp_io_destroy(loop);
    }
    free(log_text);
    log_text = NULL;
    CHECK(mdg_test_read_log(g_log, &log_text) == 0);
    if (log_text) {
        CHECK(strstr(log_text, "stopped") != NULL);
        CHECK(strstr(log_text, "worker loop failed") == NULL);
    }

cleanup:
    if (g_failures) {
        char *dbg = NULL;

        if (mdg_test_read_log(g_log, &dbg) == 0 && dbg)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", dbg);
        free(dbg);
    }
    free(log_text);
    if (c1 != IT_SOCK_INVALID)
        IT_SOCK_CLOSE(c1);
    if (c2 != IT_SOCK_INVALID)
        IT_SOCK_CLOSE(c2);
    mdg_test_child_cleanup(&child);
    mdg_test_remove_dir(g_dir);
    xp_io_global_cleanup();
    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_it_workers: all checks passed\n");
    return 0;
}
