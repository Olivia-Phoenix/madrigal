#if !defined(_WIN32)
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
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
    (void)_putenv_s(name, value);
#else
    (void)setenv(name, value, 1);
#endif
}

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
    if (mdg_test_template_auth_copy("worker-sweep-admin", g_db, seed_admin,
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

int main(void)
{
    const char *argv[] = { MDG_BINARY, "--config", g_cfg, NULL };
    mdg_test_child child;
    char *log_text = NULL;
    unsigned port = 0;
    xp_io *loop = NULL;
    mdg_tc *tc = NULL;
    int exit_code = -1;
    int rc;
    char ca_path[MDG_TEST_PATH_MAX + 16];
    char err[256];

    if (xp_io_global_init() != 0) {
        fprintf(stderr, "FAIL: socket init failed\n");
        return 1;
    }
    set_env("MDG_TEST_MUC_SWEEP_MS", "50");
    set_env("MDG_TEST_MUC_LOCK_MS", "200");
    memset(&child, 0, sizeof child);
    if (setup_dirs() != 0) {
        fprintf(stderr, "FAIL: setup failed\n");
        xp_io_global_cleanup();
        return 1;
    }
    CHECK(mdg_test_spawn_bg(argv, g_log, &child) == 0);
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
    loop = xp_io_create();
    CHECK(loop != NULL);
    if (loop) {
        snprintf(ca_path, sizeof ca_path, "%s/ca.pem", MDG_TEST_CERT_DIR);
        tc = mdg_tc_create(loop, ca_path, err, sizeof err);
        CHECK(tc != NULL);
        if (tc &&
            mdg_tc_connect(tc, "127.0.0.1", port, "example.test", "admin",
                           "adminpw", "sw1", err, sizeof err) == 0) {
            CHECK(mdg_tc_wait_ready(tc, 10000) == 1);
            CHECK(send_xml(tc,
                           "<presence id='j1' "
                           "to='sweep@conference.example.test/n1'>"
                           "<x xmlns='http://jabber.org/protocol/muc'/>"
                           "</presence>") == 0);
            /* Locked-room self presence (201) is the first room stanza. */
            {
                sp_node *s = NULL;
                int saw_lock = 0;
                int saw_destroy = 0;
                int tries;

                for (tries = 0; tries < 5; tries++) {
                    int r = mdg_tc_collect_stanza(tc, 5000, &s);

                    if (r != 1) {
                        fprintf(stderr, "collect r=%d closed=%d err=%d\n", r,
                                mdg_tc_is_closed(tc), mdg_tc_had_error(tc));
                        break;
                    }
                    if (s->local && strcmp(s->local, "presence") == 0) {
                        const sp_node *x =
                            sp_child(s, "http://jabber.org/protocol/muc#user",
                                     "x");
                        const char *type = attr_value(s, "type");
                        const char *from = attr_value(s, "from");
                        const sp_node *destroy = x ? sp_child(x,
                            "http://jabber.org/protocol/muc#user",
                            "destroy") : NULL;
                        size_t ci;

                        if (x) {
                            for (ci = 0; ci < x->child_count; ci++) {
                                const sp_node *c = &x->children[ci];
                                const char *cns = c->ns ? c->ns : "";

                                if (strcmp(cns,
                                           "http://jabber.org/protocol/muc#user") == 0 &&
                                    c->local && strcmp(c->local, "status") == 0 &&
                                    c->text && strcmp(c->text, "201") == 0)
                                    saw_lock = 1;
                            }
                        }
                        if (type && strcmp(type, "unavailable") == 0 &&
                            from && strcmp(from, "sweep@conference.example.test/n1") == 0 &&
                            destroy)
                            saw_destroy = 1;
                    }
                    mdg_tc_stanza_free(s);
                    s = NULL;
                    if (saw_lock && saw_destroy)
                        break;
                }
                CHECK(saw_lock == 1);
                CHECK(saw_destroy == 1);
                if (s)
                    mdg_tc_stanza_free(s);
            }
            CHECK(mdg_tc_close(tc) == 0);
            CHECK(mdg_tc_wait_closed(tc, 10000) == 1);
        } else {
            CHECK(0);
        }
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
        CHECK(strstr(log_text, "muc sweep failed") == NULL);
        CHECK(strstr(log_text, "async muc sweep applied") != NULL);
    }

cleanup:
    if (g_failures) {
        char *dbg = NULL;

        if (mdg_test_read_log(g_log, &dbg) == 0 && dbg)
            fprintf(stderr, "--- server log ---\n%s\n--- end ---\n", dbg);
        free(dbg);
    }
    free(log_text);
    mdg_tc_destroy(tc);
    if (loop)
        xp_io_destroy(loop);
    mdg_test_child_cleanup(&child);
    mdg_test_remove_dir(g_dir);
    set_env("MDG_TEST_MUC_SWEEP_MS", "");
    set_env("MDG_TEST_MUC_LOCK_MS", "");
    xp_io_global_cleanup();
    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_it_worker_sweep: all checks passed\n");
    return 0;
}
