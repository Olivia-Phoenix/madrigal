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
    if (mdg_test_wait_log(g_log, "worker 0 closed connection", 10000) != 1)
        CHECK(0);
    if (mdg_test_wait_log(g_log, "worker 1 closed connection", 10000) != 1)
        CHECK(0);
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
    }

cleanup:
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
