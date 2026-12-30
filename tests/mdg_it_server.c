#include "mdg_auth.h"
#include "mdg_settings.h"
#include "mdg_test_client.h"
#include "mdg_test_support.h"
#include "mdg_test_template.h"
#include "xmpp_auth_sqlite.h"
#include "xmpp_i18n.h"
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

static int setup_dir(const char *domain)
{
    char ca[MDG_TEST_PATH_MAX];
    char cert[MDG_TEST_PATH_MAX];
    char key[MDG_TEST_PATH_MAX];
    char ca_path[MDG_TEST_PATH_MAX + 16];
    char cert_path[MDG_TEST_PATH_MAX + 16];
    char key_path[MDG_TEST_PATH_MAX + 16];
    char text[8192];
    int n;

    if (mdg_test_make_temp_dir(g_dir, sizeof g_dir) != 0) {
        fprintf(stderr, "FAIL: cannot create temporary directory\n");
        g_failures++;
        return -1;
    }
    if (mdg_test_path_join(g_cfg, sizeof g_cfg, g_dir, "madrigal.conf") != 0 ||
        mdg_test_path_join(g_db, sizeof g_db, g_dir, "auth.sqlite") != 0 ||
        mdg_test_path_join(g_madrigal_db, sizeof g_madrigal_db, g_dir,
                           "madrigal.sqlite") != 0 ||
        mdg_test_path_join(g_log, sizeof g_log, g_dir, "server.log") != 0) {
        fprintf(stderr, "FAIL: temporary path too long\n");
        g_failures++;
        return -1;
    }
    snprintf(ca_path, sizeof ca_path, "%s/ca.pem", MDG_TEST_CERT_DIR);
    snprintf(cert_path, sizeof cert_path, "%s/server.pem", MDG_TEST_CERT_DIR);
    snprintf(key_path, sizeof key_path, "%s/server.key", MDG_TEST_CERT_DIR);
    snprintf(ca, sizeof ca, "%s", ca_path);
    snprintf(cert, sizeof cert, "%s", cert_path);
    snprintf(key, sizeof key, "%s", key_path);
    n = snprintf(text, sizeof text,
                 "domain = %s\n"
                 "listen = *:0\n"
                 "cert = %s\n"
                 "key = %s\n"
                 "ca = %s\n"
                 "auth_db = %s\n"
                 "madrigal_db = %s\n"
                 "log_level = debug\n",
                 domain, cert, key, ca, g_db, g_madrigal_db);
    if (n < 0 || (size_t)n >= sizeof text ||
        mdg_test_write_file(g_cfg, text) != 0) {
        fprintf(stderr, "FAIL: cannot write config file\n");
        g_failures++;
        return -1;
    }
    return 0;
}

static int seed_bootstrap(xa_db *db, const char *jid, const char *password)
{
    char pw[MDG_RESOURCE_MAX];
    xa_error err;
    int rc = -1;

    if (xi_opaque_prepare(password, pw, sizeof pw) == XI_OK) {
        xa_error_clear(&err);
        if (xa_bootstrap(db, jid, pw, (int64_t)xp_wall_ms(), &err) == XA_OK) {
            rc = 0;
        }
    }
    memset(pw, 0, sizeof pw);
    return rc;
}

static int seed_account_create(xa_db *db, const char *actor, const char *jid,
                               const char *password)
{
    char pw[MDG_RESOURCE_MAX];
    xa_error err;
    int rc = -1;

    if (xi_opaque_prepare(password, pw, sizeof pw) == XI_OK) {
        xa_error_clear(&err);
        if (xa_account_create(db, actor, jid, NULL, pw,
                              (int64_t)xp_wall_ms(), &err) == XA_OK) {
            rc = 0;
        }
    }
    memset(pw, 0, sizeof pw);
    return rc;
}

static int seed_server_it_admin(xa_db *db, void *ctx)
{
    (void)ctx;
    if (seed_bootstrap(db, "admin@example.test", "adminpw") != 0) {
        return -1;
    }
    return 0;
}

static int seed_server_it_other(xa_db *db, void *ctx)
{
    (void)ctx;
    if (seed_bootstrap(db, "admin@other.test", "adminpw") != 0) {
        return -1;
    }
    return 0;
}

static int seed_server_it_dual(xa_db *db, void *ctx)
{
    xa_error err;

    (void)ctx;
    if (seed_bootstrap(db, "admin@example.test", "adminpw") != 0 ||
        seed_account_create(db, "admin@example.test", "user@example.test",
                            "userpw") != 0 ||
        seed_account_create(db, "admin@example.test", "disabled@example.test",
                            "dispw") != 0) {
        return -1;
    }
    xa_error_clear(&err);
    if (xa_account_disable(db, "admin@example.test", "disabled@example.test",
                           (int64_t)xp_wall_ms(), &err) != XA_OK) {
        return -1;
    }
    return 0;
}

static void setup_admin(void)
{
    if (mdg_test_template_auth_copy("server-it-admin", g_db,
                                    seed_server_it_admin, NULL) != 0) {
        fprintf(stderr, "FAIL: cannot seed auth db\n");
        g_failures++;
    }
}

static size_t log_count_needle(const char *needle)
{
    char *log = NULL;
    size_t n = 0;
    size_t nlen = strlen(needle);

    if (mdg_test_read_log(g_log, &log) != 0 || !log) {
        free(log);
        return 0;
    }
    if (nlen > 0) {
        const char *p = log;

        while ((p = strstr(p, needle)) != NULL) {
            n++;
            p += nlen;
        }
    }
    free(log);
    return n;
}

static int log_contains_needle(const char *needle)
{
    return log_count_needle(needle) > 0;
}

static const char *sp_attr_local(const sp_node *n, const char *local)
{
    size_t i;

    if (!n) {
        return NULL;
    }
    for (i = 0; i < n->attr_count; i++) {
        if (n->attrs[i].local && strcmp(n->attrs[i].local, local) == 0) {
            return n->attrs[i].value;
        }
    }
    return NULL;
}

static int send_forward_iq(mdg_tc *sender, const char *id, const char *to,
                           const char *payload)
{
    sg_attr attrs[3];
    sg_node child;
    sg_node iq;

    memset(attrs, 0, sizeof attrs);
    attrs[0].local = "type";
    attrs[0].value = "get";
    attrs[1].local = "id";
    attrs[1].value = id;
    attrs[2].local = "to";
    attrs[2].value = to;
    memset(&child, 0, sizeof child);
    child.ns = "urn:mdg:test";
    child.local = "payload";
    child.text = payload;
    memset(&iq, 0, sizeof iq);
    iq.ns = "jabber:client";
    iq.local = "iq";
    iq.attrs = attrs;
    iq.attr_count = 3;
    iq.children = &child;
    iq.child_count = 1;
    return mdg_tc_send_stanza(sender, &iq);
}

/* Serialized size of send_forward_iq's stanza as the client encodes it
 * (without the server-inserted from attribute). Returns 0 on failure. */
static size_t measure_forward_iq(const char *id, const char *to,
                                 const char *payload)
{
    sg_attr attrs[3];
    sg_node child;
    sg_node iq;
    sg_buffer b;
    char *buf = malloc(128u * 1024u);

    if (!buf) {
        return 0;
    }
    memset(attrs, 0, sizeof attrs);
    attrs[0].local = "type";
    attrs[0].value = "get";
    attrs[1].local = "id";
    attrs[1].value = id;
    attrs[2].local = "to";
    attrs[2].value = to;
    memset(&child, 0, sizeof child);
    child.ns = "urn:mdg:test";
    child.local = "payload";
    child.text = payload;
    memset(&iq, 0, sizeof iq);
    iq.ns = "jabber:client";
    iq.local = "iq";
    iq.attrs = attrs;
    iq.attr_count = 3;
    iq.children = &child;
    iq.child_count = 1;
    b.data = buf;
    b.len = 0;
    b.cap = 128u * 1024u;
    if (sg_other_top(&b, &iq) != SG_OK) {
        free(buf);
        return 0;
    }
    free(buf);
    return b.len;
}

static void dump_log_if_failed(const char *label, int before)
{
    char *log = NULL;

    if (g_failures == before) {
        return;
    }
    fprintf(stderr, "--- %s: server log ---\n", label);
    if (mdg_test_read_log(g_log, &log) == 0 && log) {
        fprintf(stderr, "%s\n", log);
    }
    free(log);
    fprintf(stderr, "--- end server log ---\n");
}

static int parse_port_after(const char *text, const char *marker,
                            unsigned *out)
{
    const char *p = strstr(text, marker);
    char *end = NULL;
    unsigned long v;

    if (!p) {
        return -1;
    }
    p += strlen(marker);
    v = strtoul(p, &end, 10);
    if (end == p || v == 0 || v > 65535) {
        return -1;
    }
    *out = (unsigned)v;
    return 0;
}

static int start_server(mdg_test_child *child, unsigned *v4, unsigned *v6)
{
    const char *argv[] = { MDG_BINARY, "run", "--config", g_cfg, NULL };
    char *log = NULL;
    int rc = -1;

    if (mdg_test_spawn_bg(argv, g_log, child) != 0) {
        fprintf(stderr, "FAIL: cannot spawn server\n");
        g_failures++;
        return -1;
    }
    if (mdg_test_wait_log(g_log, "listening on 0.0.0.0:", 10000) != 1 ||
        mdg_test_wait_log(g_log, "listening on [::]:", 10000) != 1) {
        fprintf(stderr, "FAIL: server did not report both listeners\n");
        g_failures++;
        return -1;
    }
    if (mdg_test_read_log(g_log, &log) == 0 && log != NULL &&
        parse_port_after(log, "listening on 0.0.0.0:", v4) == 0 &&
        parse_port_after(log, "listening on [::]:", v6) == 0) {
        rc = 0;
    } else {
        fprintf(stderr, "FAIL: cannot parse listening ports\n");
        g_failures++;
    }
    free(log);
    return rc;
}

static void stop_server(mdg_test_child *child, const char *label)
{
    int code = -1;

    if (child->running) {
        if (mdg_test_child_stop(child) != 0) {
            fprintf(stderr, "FAIL %s: cannot signal server\n", label);
            g_failures++;
        } else {
            int r = mdg_test_wait_exit(child, 10000, &code);

            if (r != 1 || code != 0) {
                fprintf(stderr,
                        "FAIL %s: server stop wait=%d exit=%d\n", label, r,
                        code);
                g_failures++;
            }
        }
    }
    mdg_test_child_cleanup(child);
}

static mdg_tc *new_client(xp_io *loop)
{
    char ca_path[MDG_TEST_PATH_MAX + 16];
    char err[256];
    mdg_tc *tc;

    snprintf(ca_path, sizeof ca_path, "%s/ca.pem", MDG_TEST_CERT_DIR);
    tc = mdg_tc_create(loop, ca_path, err, sizeof err);
    if (!tc) {
        fprintf(stderr, "FAIL: cannot create client: %s\n", err);
        g_failures++;
    }
    return tc;
}

static int client_connect(mdg_tc *tc, const char *host, unsigned port,
                          const char *user, const char *password,
                          const char *resource, const char *label)
{
    char err[256];

    if (mdg_tc_connect(tc, host, port, "example.test", user, password,
                       resource, err, sizeof err) != 0) {
        fprintf(stderr, "FAIL %s: connect failed: %s\n", label, err);
        g_failures++;
        return -1;
    }
    return 0;
}

static int is_scram_sha256_mech(xm_sasl_mech mech)
{
    return mech == XM_SASL_SCRAM_SHA_256 || mech == XM_SASL_SCRAM_SHA_256_PLUS;
}

static int expect_ready(mdg_tc *tc, const char *label, int timeout_ms)
{
    int r = mdg_tc_wait_ready(tc, timeout_ms);

    if (r != 1) {
        fprintf(stderr,
                "FAIL %s: wait_ready=%d closed=%d error=%d text='%s'\n", label,
                r, mdg_tc_is_closed(tc), mdg_tc_had_error(tc),
                mdg_tc_error_text(tc));
        g_failures++;
        return -1;
    }
    return 0;
}

static void expect_login_failure(mdg_tc *tc, const char *label)
{
    int r = mdg_tc_wait_done(tc, 10000);

    if (r != 1) {
        fprintf(stderr, "FAIL %s: connection did not finish (r=%d)\n", label,
                r);
        g_failures++;
        return;
    }
    if (mdg_tc_is_ready(tc)) {
        fprintf(stderr, "FAIL %s: unexpectedly became READY\n", label);
        g_failures++;
        return;
    }
    if (!mdg_tc_is_closed(tc)) {
        fprintf(stderr, "FAIL %s: connection did not close\n", label);
        g_failures++;
        return;
    }
    if (!mdg_tc_had_error(tc) && mdg_tc_auth_failed_count(tc) == 0) {
        fprintf(stderr, "FAIL %s: no error or auth failure observed\n", label);
        g_failures++;
    }
}

/* ---- Scenario 1: startup refusals -------------------------------------- */

static void test_startup_refusals(void)
{
    mdg_test_process_result res;
    const char *argv_cfg[] = { MDG_BINARY, "--config", g_cfg, NULL };
    const char *argv_run[] = { MDG_BINARY, "run", "--config", g_cfg, NULL };

    /* Fresh database without bootstrap. */
    if (setup_dir("example.test") == 0) {
        if (mdg_test_run(argv_cfg, NULL, &res) != 0) {
            fprintf(stderr, "FAIL fresh db: cannot run server\n");
            g_failures++;
        } else {
            if (res.exit_code != 1) {
                fprintf(stderr, "FAIL fresh db: exit %d, expected 1\n",
                        res.exit_code);
                g_failures++;
            }
            if (strncmp(res.err, "madrigald: ", 11) != 0 ||
                strstr(res.err, "bootstrap") == NULL) {
                fprintf(stderr,
                        "FAIL fresh db: stderr lacks bootstrap message: '%s'\n",
                        res.err);
                g_failures++;
            }
            if (res.out_len != 0) {
                fprintf(stderr, "FAIL fresh db: unexpected stdout: '%s'\n",
                        res.out);
                g_failures++;
            }
            mdg_test_process_result_free(&res);
        }
        mdg_test_remove_dir(g_dir);
    }

    /* Default domain mismatch. */
    if (setup_dir("example.test") == 0) {
        if (mdg_test_template_auth_copy("server-it-other", g_db,
                                        seed_server_it_other, NULL) != 0) {
            fprintf(stderr, "FAIL: cannot seed auth db\n");
            g_failures++;
        }
        if (mdg_test_run(argv_run, NULL, &res) != 0) {
            fprintf(stderr, "FAIL domain mismatch: cannot run server\n");
            g_failures++;
        } else {
            if (res.exit_code != 1) {
                fprintf(stderr, "FAIL domain mismatch: exit %d, expected 1\n",
                        res.exit_code);
                g_failures++;
            }
            if (strncmp(res.err, "madrigald: ", 11) != 0 ||
                strstr(res.err, "example.test") == NULL ||
                strstr(res.err, "other.test") == NULL) {
                fprintf(stderr,
                        "FAIL domain mismatch: stderr should name both "
                        "domains: '%s'\n",
                        res.err);
                g_failures++;
            }
            if (res.out_len != 0) {
                fprintf(stderr,
                        "FAIL domain mismatch: unexpected stdout: '%s'\n",
                        res.out);
                g_failures++;
            }
            mdg_test_process_result_free(&res);
        }
        mdg_test_remove_dir(g_dir);
    }
}

/* ---- Scenario 2: dual-stack listeners and authentication --------------- */

static void test_dual_stack_and_auth(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *v4admin = NULL;
    mdg_tc *v6admin = NULL;
    mdg_tc *sha1 = NULL;
    mdg_tc *sha1plus = NULL;
    mdg_tc *sha1bad = NULL;
    mdg_tc *plain = NULL;
    mdg_tc *wrongpw = NULL;
    mdg_tc *unknown = NULL;
    mdg_tc *disabled = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;

    memset(&child, 0, sizeof child);
    if (setup_dir("example.test") != 0) {
        return;
    }
    if (mdg_test_template_auth_copy("server-it-auth", g_db,
                                    seed_server_it_dual, NULL) != 0) {
        fprintf(stderr, "FAIL: cannot seed auth db\n");
        g_failures++;
    }
    if (start_server(&child, &v4, &v6) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            v4admin = new_client(loop);
            if (v4admin &&
                client_connect(v4admin, "127.0.0.1", v4, "admin", "adminpw",
                               "r1", "ipv4 admin") == 0 &&
                expect_ready(v4admin, "ipv4 admin", 10000) == 0) {
                CHECK(strcmp(mdg_tc_jid(v4admin),
                             "admin@example.test/r1") == 0);
                CHECK(is_scram_sha256_mech(mdg_tc_mech(v4admin)));
            }
            v6admin = new_client(loop);
            if (v6admin &&
                client_connect(v6admin, "::1", v6, "admin", "adminpw", "r6",
                               "ipv6 admin") == 0 &&
                expect_ready(v6admin, "ipv6 admin", 10000) == 0) {
                CHECK(strcmp(mdg_tc_jid(v6admin),
                             "admin@example.test/r6") == 0);
                CHECK(is_scram_sha256_mech(mdg_tc_mech(v6admin)));
            }

            sha1 = new_client(loop);
            if (sha1) {
                mdg_tc_set_mechanism(sha1, "SCRAM-SHA-1");
            }
            if (sha1 && client_connect(sha1, "127.0.0.1", v4, "admin",
                                       "adminpw", "s1",
                                       "pinned sha1") == 0 &&
                expect_ready(sha1, "pinned sha1", 10000) == 0) {
                CHECK(strcmp(mdg_tc_jid(sha1), "admin@example.test/s1") == 0);
                CHECK(mdg_test_wait_log(
                          g_log,
                          "SASL mechanism SCRAM-SHA-1 accepted for admin",
                          10000) == 1);
            }
            sha1plus = new_client(loop);
            if (sha1plus) {
                mdg_tc_set_mechanism(sha1plus, "SCRAM-SHA-1-PLUS");
            }
            if (sha1plus &&
                client_connect(sha1plus, "127.0.0.1", v4, "admin", "adminpw",
                               "s2", "pinned sha1-plus") == 0 &&
                expect_ready(sha1plus, "pinned sha1-plus", 10000) == 0) {
                CHECK(strcmp(mdg_tc_jid(sha1plus), "admin@example.test/s2") ==
                      0);
                CHECK(mdg_test_wait_log(
                          g_log,
                          "SASL mechanism SCRAM-SHA-1-PLUS accepted for admin",
                          10000) == 1);
            }
            sha1bad = new_client(loop);
            if (sha1bad) {
                mdg_tc_set_mechanism(sha1bad, "SCRAM-SHA-1");
            }
            if (sha1bad &&
                client_connect(sha1bad, "127.0.0.1", v4, "admin", "wrongpw",
                               "s3", "pinned sha1 bad password") == 0) {
                expect_login_failure(sha1bad, "pinned sha1 bad password");
                CHECK(mdg_tc_mech(sha1bad) == XM_SASL_SCRAM_SHA_1);
            }
            plain = new_client(loop);
            if (plain) {
                mdg_tc_set_mechanism(plain, "PLAIN");
            }
            if (plain &&
                client_connect(plain, "127.0.0.1", v4, "admin", "adminpw",
                               "s4", "pinned plain") == 0) {
                expect_login_failure(plain, "pinned plain");
            }

            wrongpw = new_client(loop);
            if (wrongpw &&
                client_connect(wrongpw, "127.0.0.1", v4, "admin", "wrongpw",
                               "w1", "wrong password") == 0) {
                expect_login_failure(wrongpw, "wrong password");
            }
            unknown = new_client(loop);
            if (unknown &&
                client_connect(unknown, "127.0.0.1", v4, "nobody", "whatever",
                               "u1", "unknown user") == 0) {
                expect_login_failure(unknown, "unknown user");
            }
            disabled = new_client(loop);
            if (disabled &&
                client_connect(disabled, "127.0.0.1", v4, "disabled",
                               "dispw", "d1", "disabled account") == 0) {
                expect_login_failure(disabled, "disabled account");
            }
        }
    }
    mdg_tc_destroy(v4admin);
    mdg_tc_destroy(v6admin);
    mdg_tc_destroy(sha1);
    mdg_tc_destroy(sha1plus);
    mdg_tc_destroy(sha1bad);
    mdg_tc_destroy(plain);
    mdg_tc_destroy(wrongpw);
    mdg_tc_destroy(unknown);
    mdg_tc_destroy(disabled);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "dual-stack scenario");
    dump_log_if_failed("dual-stack and auth", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 3: resource binding and supersede ------------------------ */

static void check_generated_jid(const char *jid)
{
    const char *prefix = "admin@example.test/";
    const char *res;
    size_t i;

    CHECK(strncmp(jid, prefix, strlen(prefix)) == 0);
    res = jid + strlen(prefix);
    CHECK(strlen(res) == 8);
    for (i = 0; i < 8 && res[i] != '\0'; i++) {
        int ok = (res[i] >= 'a' && res[i] <= 'z') ||
                 (res[i] >= '0' && res[i] <= '9');

        if (!ok) {
            fprintf(stderr, "FAIL generated resource char '%c' in '%s'\n",
                    res[i], jid);
            g_failures++;
            break;
        }
    }
}

static void test_bind_rules(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *req = NULL;
    mdg_tc *gen = NULL;
    mdg_tc *overlong = NULL;
    mdg_tc *m1 = NULL;
    mdg_tc *m2 = NULL;
    mdg_tc *old = NULL;
    mdg_tc *repl = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;
    char long_res[1101];

    memset(&child, 0, sizeof child);
    memset(long_res, 'a', 1100);
    long_res[1100] = '\0';

    if (setup_dir("example.test") != 0) {
        return;
    }
    setup_admin();
    if (start_server(&child, &v4, &v6) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            req = new_client(loop);
            if (req && client_connect(req, "127.0.0.1", v4, "admin",
                                      "adminpw", "r1", "requested resource") ==
                           0 &&
                expect_ready(req, "requested resource", 10000) == 0) {
                CHECK(strcmp(mdg_tc_jid(req), "admin@example.test/r1") == 0);
            }

            gen = new_client(loop);
            if (gen && client_connect(gen, "127.0.0.1", v4, "admin",
                                      "adminpw", NULL, "generated resource") ==
                           0 &&
                expect_ready(gen, "generated resource", 10000) == 0) {
                check_generated_jid(mdg_tc_jid(gen));
            }

            overlong = new_client(loop);
            if (overlong &&
                client_connect(overlong, "127.0.0.1", v4, "admin",
                               "adminpw", long_res, "overlong resource") ==
                    0) {
                expect_login_failure(overlong, "overlong resource");
            }

            m1 = new_client(loop);
            if (m1 && client_connect(m1, "127.0.0.1", v4, "admin", "adminpw",
                                     "m1", "multi m1") == 0 &&
                expect_ready(m1, "multi m1", 10000) == 0) {
                CHECK(strcmp(mdg_tc_jid(m1), "admin@example.test/m1") == 0);
            }
            m2 = new_client(loop);
            if (m2 && client_connect(m2, "127.0.0.1", v4, "admin", "adminpw",
                                     "m2", "multi m2") == 0 &&
                expect_ready(m2, "multi m2", 10000) == 0) {
                CHECK(strcmp(mdg_tc_jid(m2), "admin@example.test/m2") == 0);
            }
            if (m1 && m2 && mdg_tc_is_ready(m1) && mdg_tc_is_ready(m2)) {
                CHECK(strcmp(mdg_tc_jid(m1), mdg_tc_jid(m2)) != 0);
            }

            old = new_client(loop);
            if (old && client_connect(old, "127.0.0.1", v4, "admin",
                                      "adminpw", "same", "supersede old") ==
                           0 &&
                expect_ready(old, "supersede old", 10000) == 0) {
                CHECK(strcmp(mdg_tc_jid(old), "admin@example.test/same") ==
                      0);
            }
            repl = new_client(loop);
            if (repl && client_connect(repl, "127.0.0.1", v4, "admin",
                                       "adminpw", "same", "supersede new") ==
                            0 &&
                expect_ready(repl, "supersede new", 10000) == 0) {
                CHECK(strcmp(mdg_tc_jid(repl), "admin@example.test/same") ==
                      0);
            }
            if (old && mdg_tc_is_ready(old)) {
                int r = mdg_tc_wait_closed(old, 10000);

                if (r != 1) {
                    fprintf(stderr, "FAIL supersede old: wait_closed=%d\n", r);
                    g_failures++;
                }
                CHECK(!mdg_tc_had_error(old));
                CHECK(mdg_tc_auth_failed_count(old) == 0);
            }
        }
    }
    mdg_tc_destroy(req);
    mdg_tc_destroy(gen);
    mdg_tc_destroy(overlong);
    mdg_tc_destroy(m1);
    mdg_tc_destroy(m2);
    mdg_tc_destroy(old);
    mdg_tc_destroy(repl);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "bind rules scenario");
    dump_log_if_failed("bind rules", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 4: disconnect cleanup ----------------------------------- */

static void test_disconnect_cleanup(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    mdg_tc *b = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;
    char *log = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dir("example.test") != 0) {
        return;
    }
    setup_admin();
    if (start_server(&child, &v4, &v6) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            if (a && client_connect(a, "127.0.0.1", v4, "admin", "adminpw",
                                    "r1", "cleanup a") == 0 &&
                expect_ready(a, "cleanup a", 10000) == 0) {
                CHECK(strcmp(mdg_tc_jid(a), "admin@example.test/r1") == 0);
                CHECK(mdg_tc_close(a) == 0);
                CHECK(mdg_tc_wait_closed(a, 10000) == 1);
                CHECK(mdg_test_wait_log_count(g_log, "connection closed", 1,
                                              10000) == 1);
            }

            b = new_client(loop);
            if (b && client_connect(b, "127.0.0.1", v4, "admin", "adminpw",
                                    "r1", "cleanup b") == 0 &&
                expect_ready(b, "cleanup b", 10000) == 0) {
                CHECK(strcmp(mdg_tc_jid(b), "admin@example.test/r1") == 0);
                if (mdg_test_read_log(g_log, &log) == 0 && log) {
                    CHECK(strstr(log, "supersed") == NULL);
                }
                free(log);
            }
        }
    }
    mdg_tc_destroy(a);
    mdg_tc_destroy(b);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "disconnect cleanup scenario");
    dump_log_if_failed("disconnect cleanup", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 5: graceful stop ---------------------------------------- */

static void test_graceful_stop(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *a = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;
    int code = -1;
    int wr = 0;
    char *log = NULL;

    memset(&child, 0, sizeof child);
    if (setup_dir("example.test") != 0) {
        return;
    }
    setup_admin();
    if (start_server(&child, &v4, &v6) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            a = new_client(loop);
            if (a && client_connect(a, "127.0.0.1", v4, "admin", "adminpw",
                                    "stopres", "stop client") == 0 &&
                expect_ready(a, "stop client", 10000) == 0) {
                CHECK(mdg_tc_jid(a)[0] != '\0');
                CHECK(mdg_test_child_stop(&child) == 0);
                {
                    int r = mdg_tc_wait_closed(a, 5000);

                    if (r != 1) {
                        fprintf(stderr,
                                "FAIL graceful stop: client wait_closed=%d\n",
                                r);
                        g_failures++;
                    }
                }
                wr = mdg_test_wait_exit(&child, 10000, &code);
                CHECK(wr == 1);
                CHECK(code == 0);
                if (mdg_test_read_log(g_log, &log) != 0 || !log) {
                    fprintf(stderr, "FAIL graceful stop: cannot read log\n");
                    g_failures++;
                } else {
                    CHECK(strstr(log, "shutting down") != NULL);
                    CHECK(strstr(log, "stopped") != NULL);
                }
                free(log);
            }
        }
    }
    mdg_tc_destroy(a);
    if (loop) {
        xp_io_destroy(loop);
    }
    mdg_test_child_cleanup(&child);
    dump_log_if_failed("graceful stop", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 6: outbound queue cap closes a non-reading peer --------- */

static void test_queue_cap_close(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop1 = NULL;
    xp_io *loop2 = NULL;
    mdg_tc *target = NULL;
    mdg_tc *sender = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;
    char payload[7001];
    char id[32];
    int i;
    int closed_by_cap = 0;

    memset(&child, 0, sizeof child);
    if (setup_dir("example.test") != 0) {
        return;
    }
    setup_admin();
    if (start_server(&child, &v4, &v6) == 0) {
        loop1 = xp_io_create();
        loop2 = xp_io_create();
        CHECK(loop1 != NULL);
        CHECK(loop2 != NULL);
        if (loop1) {
            target = new_client(loop1);
            if (target) {
                mdg_tc_disable_stream_management(target);
            }
            if (target &&
                client_connect(target, "127.0.0.1", v4, "admin", "adminpw",
                               "t", "queue target") == 0 &&
                expect_ready(target, "queue target", 10000) == 0) {
                CHECK(strcmp(mdg_tc_jid(target),
                             "admin@example.test/t") == 0);
            }
            /* loop1 is intentionally not pumped again until teardown, so the
             * target stops reading while the server keeps sending to it. */
        }
        if (loop2) {
            sender = new_client(loop2);
            if (sender) {
                mdg_tc_disable_stream_management(sender);
            }
            if (sender &&
                client_connect(sender, "127.0.0.1", v4, "admin", "adminpw",
                               "s", "queue sender") == 0 &&
                expect_ready(sender, "queue sender", 10000) == 0) {
                CHECK(strcmp(mdg_tc_jid(sender),
                             "admin@example.test/s") == 0);
            }
        }
        if (target && sender && mdg_tc_is_ready(target) &&
            mdg_tc_is_ready(sender)) {
            memset(payload, 'x', 7000);
            payload[7000] = '\0';
            for (i = 1; i <= 1200; i++) {
                size_t fwd_before;
                int tries;

                snprintf(id, sizeof id, "q%d", i);
                if (send_forward_iq(sender, id, "admin@example.test/t",
                                    payload) != 0) {
                    fprintf(stderr,
                            "FAIL queue cap: sender send failed at %d\n", i);
                    g_failures++;
                    break;
                }
                fwd_before = log_count_needle("forwarding stanza");
                for (tries = 0; tries < 2000; tries++) {
                    if (mdg_tc_pump(sender, 1) != 0) {
                        fprintf(stderr, "FAIL queue cap: sender loop error\n");
                        g_failures++;
                        tries = 2000;
                        break;
                    }
                    if (log_contains_needle("outbound queue stalled")) {
                        closed_by_cap = 1;
                        break;
                    }
                    if (log_count_needle("forwarding stanza") > fwd_before) {
                        break;
                    }
                }
                if (closed_by_cap) {
                    break;
                }
                if (tries >= 2000) {
                    fprintf(stderr,
                            "FAIL queue cap: request %d was not forwarded\n",
                            i);
                    g_failures++;
                    break;
                }
            }
            if (!closed_by_cap) {
                uint64_t deadline = xp_io_now_ms(loop2) + 15000;

                while (xp_io_now_ms(loop2) < deadline) {
                    if (mdg_tc_pump(sender, 1) != 0) {
                        fprintf(stderr, "FAIL queue cap: sender loop error\n");
                        g_failures++;
                        break;
                    }
                    if (log_contains_needle("outbound queue stalled")) {
                        closed_by_cap = 1;
                        break;
                    }
                }
            }
            if (!closed_by_cap) {
                fprintf(stderr,
                        "FAIL queue cap: server did not close the stalled "
                        "non-reading target\n");
                g_failures++;
            } else {
                int attempts;
                int got_after_cap = 0;

                CHECK(mdg_test_wait_log(g_log, "error mdg_server:", 10000) ==
                      1);
                CHECK(mdg_test_wait_log(g_log, "outbound queue stalled",
                                        10000) == 1);
                CHECK(mdg_tc_is_ready(sender));
                /* The server is still healthy and the target session was
                 * removed: a new IQ to it gets service-unavailable. A request
                 * sent just before the overflow was detected may also have
                 * been routed after the target was removed, so its error can
                 * arrive first; drain replies until the after-cap one. */
                snprintf(id, sizeof id, "after-cap");
                if (send_forward_iq(sender, id, "admin@example.test/t",
                                    "ping") != 0) {
                    fprintf(stderr,
                            "FAIL queue cap: cannot send after target "
                            "close\n");
                    g_failures++;
                } else {
                    for (attempts = 0; attempts < 4; attempts++) {
                        sp_node *reply = NULL;
                        const char *type;
                        const char *rid;

                        if (mdg_tc_collect_stanza(sender, 3000, &reply) != 1) {
                            fprintf(stderr,
                                    "FAIL queue cap: no error reply after "
                                    "target close\n");
                            g_failures++;
                            break;
                        }
                        type = sp_attr_local(reply, "type");
                        rid = sp_attr_local(reply, "id");
                        if (rid != NULL && strcmp(rid, "after-cap") == 0) {
                            CHECK(reply->local != NULL &&
                                  strcmp(reply->local, "iq") == 0);
                            CHECK(type != NULL &&
                                  strcmp(type, "error") == 0);
                            mdg_tc_stanza_free(reply);
                            got_after_cap = 1;
                            break;
                        }
                        /* Error for a request still in flight when the
                         * target's queue overflow closed its connection. */
                        CHECK(type != NULL && strcmp(type, "error") == 0);
                        mdg_tc_stanza_free(reply);
                    }
                    CHECK(got_after_cap);
                }
            }
        }
    }
    mdg_tc_destroy(sender);
    mdg_tc_destroy(target);
    if (loop2) {
        xp_io_destroy(loop2);
    }
    if (loop1) {
        xp_io_destroy(loop1);
    }
    stop_server(&child, "queue cap scenario");
    dump_log_if_failed("queue cap close", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 7: oversized inbound IQ is rejected, not fatal ---------- */

static void check_forward_iq(const char *label, mdg_tc *tc, const char *id,
                             const char *from, const char *to,
                             const char *payload)
{
    sp_node *s = NULL;
    int r = mdg_tc_collect_stanza(tc, 3000, &s);
    const char *got;

    if (r != 1 || !s) {
        fprintf(stderr, "FAIL %s: collect=%d (no stanza)\n", label, r);
        g_failures++;
        mdg_tc_stanza_free(s);
        return;
    }
    if (!s->local || strcmp(s->local, "iq") != 0 || !s->ns ||
        strcmp(s->ns, "jabber:client") != 0) {
        fprintf(stderr, "FAIL %s: root {%s}%s, want {jabber:client}iq\n", label,
                s->ns ? s->ns : "", s->local ? s->local : "(null)");
        g_failures++;
    }
    got = sp_attr_local(s, "type");
    if (!got || strcmp(got, "get") != 0) {
        fprintf(stderr, "FAIL %s: type='%s', want 'get'\n", label,
                got ? got : "(absent)");
        g_failures++;
    }
    got = sp_attr_local(s, "id");
    if (!got || strcmp(got, id) != 0) {
        fprintf(stderr, "FAIL %s: id='%s', want '%s'\n", label,
                got ? got : "(absent)", id);
        g_failures++;
    }
    got = sp_attr_local(s, "from");
    if (!got || strcmp(got, from) != 0) {
        fprintf(stderr, "FAIL %s: from='%s', want '%s'\n", label,
                got ? got : "(absent)", from);
        g_failures++;
    }
    got = sp_attr_local(s, "to");
    if (!got || strcmp(got, to) != 0) {
        fprintf(stderr, "FAIL %s: to='%s', want '%s'\n", label,
                got ? got : "(absent)", to);
        g_failures++;
    }
    if (s->child_count != 1 || !s->children[0].local ||
        strcmp(s->children[0].local, "payload") != 0 ||
        !s->children[0].text || strcmp(s->children[0].text, payload) != 0) {
        fprintf(stderr, "FAIL %s: payload child missing or wrong\n", label);
        g_failures++;
    }
    mdg_tc_stanza_free(s);
}

static void check_oversize_iq_error(const char *label, mdg_tc *tc,
                                    const char *id, const char *from,
                                    const char *to)
{
    sp_node *s = NULL;
    const char *got;
    int r = mdg_tc_collect_stanza(tc, 3000, &s);

    if (r != 1 || !s) {
        fprintf(stderr, "FAIL %s: collect=%d (no stanza)\n", label, r);
        g_failures++;
        mdg_tc_stanza_free(s);
        return;
    }
    if (!s->local || strcmp(s->local, "iq") != 0 || !s->ns ||
        strcmp(s->ns, "jabber:client") != 0) {
        fprintf(stderr, "FAIL %s: root {%s}%s, want {jabber:client}iq\n", label,
                s->ns ? s->ns : "", s->local ? s->local : "(null)");
        g_failures++;
    }
    got = sp_attr_local(s, "type");
    if (!got || strcmp(got, "error") != 0) {
        fprintf(stderr, "FAIL %s: type='%s', want 'error'\n", label,
                got ? got : "(absent)");
        g_failures++;
    }
    got = sp_attr_local(s, "id");
    if (!got || strcmp(got, id) != 0) {
        fprintf(stderr, "FAIL %s: id='%s', want '%s'\n", label,
                got ? got : "(absent)", id);
        g_failures++;
    }
    got = sp_attr_local(s, "from");
    if (!got || strcmp(got, from) != 0) {
        fprintf(stderr, "FAIL %s: from='%s', want '%s'\n", label,
                got ? got : "(absent)", from);
        g_failures++;
    }
    got = sp_attr_local(s, "to");
    if (!got || strcmp(got, to) != 0) {
        fprintf(stderr, "FAIL %s: to='%s', want '%s'\n", label,
                got ? got : "(absent)", to);
        g_failures++;
    }
    if (s->child_count != 1 || !s->children) {
        fprintf(stderr, "FAIL %s: error iq has %lu children, want 1\n", label,
                (unsigned long)s->child_count);
        g_failures++;
    } else {
        const sp_node *err = &s->children[0];

        got = sp_attr_local(err, "type");
        if (!err->local || strcmp(err->local, "error") != 0 ||
            !err->ns || strcmp(err->ns, "jabber:client") != 0 || !got ||
            strcmp(got, "cancel") != 0 || err->child_count != 1 ||
            !err->children) {
            fprintf(stderr, "FAIL %s: malformed error element\n", label);
            g_failures++;
        } else if (!err->children[0].local ||
                   strcmp(err->children[0].local,
                          "resource-constraint") != 0) {
            fprintf(stderr, "FAIL %s: missing resource-constraint\n", label);
            g_failures++;
        }
    }
    mdg_tc_stanza_free(s);
}

static void test_oversize_stanza_drop(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop = NULL;
    mdg_tc *target = NULL;
    mdg_tc *sender = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;
    char *payload = NULL;
    sp_node *s = NULL;
    int tries;
    int logged = 0;

    memset(&child, 0, sizeof child);
    if (setup_dir("example.test") != 0) {
        return;
    }
    setup_admin();
    if (start_server(&child, &v4, &v6) == 0) {
        loop = xp_io_create();
        CHECK(loop != NULL);
        if (loop) {
            target = new_client(loop);
            if (target &&
                client_connect(target, "127.0.0.1", v4, "admin", "adminpw",
                               "t", "oversize target") == 0 &&
                expect_ready(target, "oversize target", 10000) == 0) {
                CHECK(strcmp(mdg_tc_jid(target), "admin@example.test/t") == 0);
            }
            sender = new_client(loop);
            /* The near-64 KiB stanza consumes the client's whole XEP-0198
             * unacknowledged-byte budget when the server drops it, which
             * would block the follow-up small send; keep SM off on the
             * sender so this scenario targets the server staging buffer. */
            if (sender) {
                mdg_tc_disable_stream_management(sender);
            }
            if (sender &&
                client_connect(sender, "127.0.0.1", v4, "admin", "adminpw",
                               "s", "oversize sender") == 0 &&
                expect_ready(sender, "oversize sender", 10000) == 0) {
                CHECK(strcmp(mdg_tc_jid(sender), "admin@example.test/s") == 0);
            }
            if (target && sender && mdg_tc_is_ready(target) &&
                mdg_tc_is_ready(sender)) {
                /* Client staging is 64 KiB too, so size the stanza just
                 * under that cap; the server inserts a from attribute and
                 * the forwarded stanza then exceeds the server's 64 KiB
                 * XmppConnection staging buffer. Valid and within
                 * parser/generator limits. */
                size_t base =
                    measure_forward_iq("big-1", "admin@example.test/t", "x");
                size_t overhead = base > 1 ? base - 1 : 0;
                size_t plen = 0;

                if (overhead == 0 || overhead >= 65536u - 8u ||
                    (65536u - 8u) - overhead >= 65536u) {
                    fprintf(stderr,
                            "FAIL oversize: cannot size payload (overhead "
                            "%lu)\n",
                            (unsigned long)overhead);
                    g_failures++;
                } else {
                    plen = (65536u - 8u) - overhead;
                    payload = malloc(plen + 1);
                    if (!payload) {
                        fprintf(stderr, "FAIL oversize: out of memory\n");
                        g_failures++;
                    } else {
                        memset(payload, 'x', plen);
                        payload[plen] = '\0';
                    }
                }
                if (payload &&
                    send_forward_iq(sender, "big-1", "admin@example.test/t",
                                    payload) != 0) {
                    fprintf(stderr, "FAIL oversize: sender send failed\n");
                    g_failures++;
                }
                for (tries = 0; tries < 5000 && payload; tries++) {
                    if (log_contains_needle("iq too large")) {
                        logged = 1;
                        break;
                    }
                    if (mdg_tc_pump(sender, 1) != 0) {
                        fprintf(stderr, "FAIL oversize: loop error\n");
                        g_failures++;
                        break;
                    }
                }
                CHECK(logged);
                CHECK(!log_contains_needle("closing connection"));
                CHECK(!log_contains_needle("outbound queue"));
                CHECK(!mdg_tc_is_closed(target));
                CHECK(!mdg_tc_is_closed(sender));
                CHECK(!mdg_tc_had_error(target));
                CHECK(!mdg_tc_had_error(sender));

                /* Target gets no forwarded copy; sender gets a minimal
                 * resource-constraint error with no oversized echo. */
                CHECK(mdg_tc_collect_stanza(target, 250, &s) == 0);
                mdg_tc_stanza_free(s);
                s = NULL;
                check_oversize_iq_error("oversize reply", sender, "big-1",
                                        "admin@example.test/t",
                                        "admin@example.test/s");

                /* Both connections are healthy: a small exchange works. */
                if (send_forward_iq(sender, "small-1", "admin@example.test/t",
                                    "ping") != 0) {
                    fprintf(stderr, "FAIL oversize: small send failed\n");
                    g_failures++;
                }
                check_forward_iq("oversize small request", target, "small-1",
                                 "admin@example.test/s", "admin@example.test/t",
                                 "ping");
                if (send_forward_iq(target, "small-2", "admin@example.test/s",
                                    "pong") != 0) {
                    fprintf(stderr, "FAIL oversize: small reply failed\n");
                    g_failures++;
                }
                check_forward_iq("oversize small reply", sender, "small-2",
                                 "admin@example.test/t", "admin@example.test/s",
                                 "pong");
            }
        }
    }
    mdg_tc_stanza_free(s);
    free(payload);
    mdg_tc_destroy(sender);
    mdg_tc_destroy(target);
    if (loop) {
        xp_io_destroy(loop);
    }
    stop_server(&child, "oversize stanza scenario");
    dump_log_if_failed("oversize stanza drop", before);
    mdg_test_remove_dir(g_dir);
}

/* ---- Scenario 8: draining connection hits the drain deadline ---------- */

static void test_drain_timeout(void)
{
    int before = g_failures;
    mdg_test_child child;
    xp_io *loop1 = NULL;
    xp_io *loop2 = NULL;
    mdg_tc *target = NULL;
    mdg_tc *sender = NULL;
    mdg_tc *replacement = NULL;
    unsigned v4 = 0;
    unsigned v6 = 0;
    char payload[7001];
    char id[32];
    int i;
    int cap_hit = 0;

    memset(&child, 0, sizeof child);
    if (setup_dir("example.test") != 0) {
        return;
    }
    setup_admin();
    if (start_server(&child, &v4, &v6) == 0) {
        loop1 = xp_io_create();
        loop2 = xp_io_create();
        CHECK(loop1 != NULL && loop2 != NULL);
        if (loop1 && loop2) {
            target = new_client(loop1);
            if (target) {
                mdg_tc_disable_stream_management(target);
            }
            if (target &&
                client_connect(target, "127.0.0.1", v4, "admin", "adminpw",
                               "t", "drain target") == 0 &&
                expect_ready(target, "drain target", 10000) == 0) {
                CHECK(strcmp(mdg_tc_jid(target),
                             "admin@example.test/t") == 0);
                /* loop1 is not pumped again until teardown, so the target
                 * stops reading while the server keeps sending to it. */
            }
            sender = new_client(loop2);
            if (sender) {
                mdg_tc_disable_stream_management(sender);
            }
            if (sender &&
                client_connect(sender, "127.0.0.1", v4, "admin", "adminpw",
                               "s", "drain sender") == 0 &&
                expect_ready(sender, "drain sender", 10000) == 0) {
                CHECK(strcmp(mdg_tc_jid(sender),
                             "admin@example.test/s") == 0);
            }
            if (target && sender && mdg_tc_is_ready(target) &&
                mdg_tc_is_ready(sender)) {
                memset(payload, 'x', 7000);
                payload[7000] = '\0';
                for (i = 1; i <= 1200; i++) {
                    size_t fwd_before;
                    int tries;

                    snprintf(id, sizeof id, "d%d", i);
                    if (send_forward_iq(sender, id,
                                        "admin@example.test/t", payload) != 0) {
                        break;
                    }
                    /* Pace one request per observed forwarding so the
                     * target's staging buffer only stays full when its
                     * 256 KiB outbound queue has actually reached its cap. */
                    fwd_before = log_count_needle("forwarding stanza");
                    for (tries = 0; tries < 2000; tries++) {
                        if (mdg_tc_pump(sender, 1) != 0) {
                            tries = 2000;
                            break;
                        }
                        if (log_count_needle("forwarding stanza") >
                            fwd_before) {
                            break;
                        }
                    }
                    if (log_contains_needle("cannot send stanza")) {
                        cap_hit = 1;
                        break;
                    }
                }
                if (!cap_hit) {
                    int tries;

                    for (tries = 0; tries < 2000; tries++) {
                        if (log_contains_needle("cannot send stanza")) {
                            cap_hit = 1;
                            break;
                        }
                        if (mdg_tc_pump(sender, 1) != 0) {
                            break;
                        }
                    }
                }
                CHECK(cap_hit);
                if (cap_hit) {
                    size_t cap_count;
                    int refilled = 0;

                    /* Let in-flight ACKs settle and the kernel send buffer
                     * reach its steady full size, then fill the queue to
                     * its cap again. At this second cap no ACK can free the
                     * kernel send buffer (the peer never reads), so the
                     * connection stays blocked. */
                    (void)mdg_test_wait_log(g_log, "no such log line", 500);
                    cap_count = log_count_needle("cannot send stanza");
                    for (i = 1; i <= 1200 && !refilled; i++) {
                        size_t fwd_before;
                        int tries;

                        snprintf(id, sizeof id, "e%d", i);
                        if (send_forward_iq(sender, id,
                                            "admin@example.test/t",
                                            payload) != 0) {
                            break;
                        }
                        fwd_before = log_count_needle("forwarding stanza");
                        for (tries = 0; tries < 2000; tries++) {
                            if (mdg_tc_pump(sender, 1) != 0) {
                                tries = 2000;
                                break;
                            }
                            if (log_count_needle("forwarding stanza") >
                                fwd_before) {
                                break;
                            }
                        }
                        if (log_count_needle("cannot send stanza") >
                            cap_count) {
                            refilled = 1;
                        }
                    }
                    CHECK(refilled);
                    replacement = new_client(loop2);
                    if (replacement &&
                        client_connect(replacement, "127.0.0.1", v4,
                                       "admin", "adminpw", "t",
                                       "drain replacement") == 0 &&
                        expect_ready(replacement, "drain replacement",
                                     10000) == 0) {
                        /* The target never reads again, so its full outbound
                         * queue and pending send cannot drain: superseding it
                         * flushes the close bytes as far as possible and the
                         * drain deadline must close the connection. */
                        CHECK(mdg_test_wait_log(g_log,
                                                "drain deadline reached",
                                                15000) == 1);
                        CHECK(mdg_tc_is_ready(sender));
                        CHECK(send_forward_iq(sender, "drain-after",
                                              "admin@example.test/t",
                                              "ping") == 0);
                        check_forward_iq("drain-after target",
                                         replacement, "drain-after",
                                         "admin@example.test/s",
                                         "admin@example.test/t", "ping");
                    }
                }
            }
        }
    }
    mdg_tc_destroy(replacement);
    mdg_tc_destroy(sender);
    mdg_tc_destroy(target);
    if (loop2) {
        xp_io_destroy(loop2);
    }
    if (loop1) {
        xp_io_destroy(loop1);
    }
    stop_server(&child, "drain timeout scenario");
    dump_log_if_failed("drain timeout", before);
    mdg_test_remove_dir(g_dir);
}

static void test_run_timeout(void)
{
    int before = g_failures;
    const char *argv_run[] = { MDG_BINARY, "run", "--config", g_cfg, NULL };
    mdg_test_process_result res;

    if (setup_dir("example.test") != 0) {
        return;
    }
    setup_admin();
    if (mdg_test_run_timeout(argv_run, NULL, 600, &res) != -1) {
        fprintf(stderr, "FAIL run timeout: expected -1\n");
        g_failures++;
    } else {
        CHECK(res.timed_out == 1);
    }
    mdg_test_process_result_free(&res);
    dump_log_if_failed("run timeout", before);
    mdg_test_remove_dir(g_dir);
}

int main(void)
{
    if (xp_io_global_init() != 0) {
        fprintf(stderr, "cannot initialize platform I/O\n");
        return 2;
    }
    test_startup_refusals();
    test_run_timeout();
    test_dual_stack_and_auth();
    test_bind_rules();
    test_disconnect_cleanup();
    test_graceful_stop();
    test_queue_cap_close();
    test_drain_timeout();
    test_oversize_stanza_drop();
    xp_io_global_cleanup();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_it_server: all checks passed\n");
    return 0;
}
