#include "mdg_log.h"
#include "mdg_settings.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#else
#include <sys/stat.h>
#endif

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
        if (strcmp((actual), (expected)) != 0) {                              \
            fprintf(stderr,                                                   \
                    "FAIL %s:%d: %s == \"%s\", expected \"%s\"\n", __FILE__,  \
                    __LINE__, #actual, (actual), (expected));                 \
            g_failures++;                                                     \
        }                                                                     \
    } while (0)

#define TMP_DIR "mdg_test_tmp"

static void write_file(const char *path, const char *content)
{
    FILE *f = fopen(path, "wb");
    size_t len = strlen(content);

    if (!f) {
        fprintf(stderr, "cannot create %s\n", path);
        exit(2);
    }
    if (len > 0 && fwrite(content, 1, len, f) != len) {
        fprintf(stderr, "cannot write %s\n", path);
        fclose(f);
        exit(2);
    }
    fclose(f);
}

static void write_cfg(const char *path, const char *content)
{
    write_file(path, content);
}

static mdg_settings *load_ok(const char *path)
{
    mdg_settings *s = NULL;
    char err[256];

    err[0] = '\0';
    if (mdg_settings_load_file(path, &s, err, sizeof err) != 0) {
        fprintf(stderr, "FAIL: load %s failed: %s\n", path, err);
        g_failures++;
        return NULL;
    }
    CHECK(err[0] == '\0');
    return s;
}

static void expect_parse_error(const char *content)
{
    mdg_settings *s = (mdg_settings *)0x1;
    char err[256];
    int rc;

    write_cfg(TMP_DIR "/err.conf", content);
    err[0] = '\0';
    rc = mdg_settings_load_file(TMP_DIR "/err.conf", &s, err, sizeof err);
    if (rc != -1) {
        fprintf(stderr, "FAIL: expected parse error for \"%s\"\n", content);
        g_failures++;
        mdg_settings_free(s);
        return;
    }
    CHECK(s == NULL);
    CHECK(err[0] != '\0');
}

static void expect_resolve_error(const char *content, int for_server)
{
    mdg_settings *s;
    mdg_config cfg;
    char err[256];
    int rc;

    write_cfg(TMP_DIR "/err.conf", content);
    s = load_ok(TMP_DIR "/err.conf");
    if (!s) {
        return;
    }
    err[0] = '\0';
    rc = mdg_config_resolve(s, for_server, &cfg, err, sizeof err);
    if (rc != -1) {
        fprintf(stderr, "FAIL: expected resolve error for \"%s\"\n", content);
        g_failures++;
    }
    CHECK(err[0] != '\0');
    mdg_settings_free(s);
}

static void make_tmp_dir(void)
{
#ifdef _WIN32
    (void)_mkdir(TMP_DIR);
#else
    (void)mkdir(TMP_DIR, 0700);
#endif
}

static void test_timestamps(void)
{
    static const struct {
        uint64_t ms;
        const char *text;
    } vectors[] = {
        { 0ULL, "1970-01-01T00:00:00.000Z" },
        { 1000ULL, "1970-01-01T00:00:01.000Z" },
        { 31535999999ULL, "1970-12-31T23:59:59.999Z" },
        { 951782400000ULL, "2000-02-29T00:00:00.000Z" },
        { 1709251199999ULL, "2024-02-29T23:59:59.999Z" },
        { 1798293801123ULL, "2026-12-26T14:03:21.123Z" },
        { 4107542400000ULL, "2100-03-01T00:00:00.000Z" },
        { 2147483647000ULL, "2038-01-19T03:14:07.000Z" },
    };
    char out[32];
    size_t i;

    for (i = 0; i < sizeof vectors / sizeof vectors[0]; i++) {
        memset(out, 'x', sizeof out);
        CHECK(mdg_log_format_timestamp(vectors[i].ms, out, sizeof out) == 24);
        CHECK_STR(out, vectors[i].text);
    }
    CHECK(mdg_log_format_timestamp(0ULL, out, 24) == 0);
    CHECK(mdg_log_format_timestamp(0ULL, out, 25) == 24);
    CHECK(mdg_log_format_timestamp(0ULL, NULL, 32) == 0);
    CHECK(mdg_log_format_timestamp(0ULL, out, 0) == 0);
}

static void test_log_levels(void)
{
    mdg_log_level lvl = MDG_LOG_ERROR;

    mdg_log_set_level(MDG_LOG_INFO);
    CHECK(mdg_log_get_level() == MDG_LOG_INFO);

    CHECK(mdg_log_level_parse("error", &lvl) == 0 && lvl == MDG_LOG_ERROR);
    CHECK(mdg_log_level_parse("warn", &lvl) == 0 && lvl == MDG_LOG_WARN);
    CHECK(mdg_log_level_parse("info", &lvl) == 0 && lvl == MDG_LOG_INFO);
    CHECK(mdg_log_level_parse("debug", &lvl) == 0 && lvl == MDG_LOG_DEBUG);

    CHECK(mdg_log_level_parse("ERROR", &lvl) == -1);
    CHECK(mdg_log_level_parse("Warning", &lvl) == -1);
    CHECK(mdg_log_level_parse("verbose", &lvl) == -1);
    CHECK(mdg_log_level_parse(" info", &lvl) == -1);
    CHECK(mdg_log_level_parse("info ", &lvl) == -1);
    CHECK(mdg_log_level_parse("", &lvl) == -1);
    CHECK(mdg_log_level_parse(NULL, &lvl) == -1);
    CHECK(mdg_log_level_parse("info", NULL) == -1);

    mdg_log_set_level(MDG_LOG_DEBUG);
    CHECK(mdg_log_get_level() == MDG_LOG_DEBUG);
    mdg_log(MDG_LOG_DEBUG, "unit", "debug %s", "filter");
    mdg_log(MDG_LOG_INFO, "unit", "log smoke %d", 42);
    mdg_log_set_level(MDG_LOG_ERROR);
    mdg_log(MDG_LOG_INFO, "unit", "must not appear");
    mdg_log_set_level(MDG_LOG_INFO);
}

static void test_full_config(void)
{
    static const char *const content =
        "# full configuration\r\n"
        "; semicolon comment\r\n"
        "\r\n"
        "domain = EXAMPLE.TEST\r\n"
        "listen = 127.0.0.1:5223\r\n"
        "cert = certs/my server.pem\r\n"
        "key = certs/server.key\r\n"
        "ca = certs/ca.pem\r\n"
        "crl = certs/crl.pem\r\n"
        "auth_db = data/auth.db\r\n"
        "madrigal_db = data/madrigal.db\r\n"
        "db_sync = normal\r\n"
        "log_level = debug\r\n";
    mdg_settings *s;
    mdg_config cfg;
    char err[256];

    write_cfg(TMP_DIR "/full.conf", content);
    s = load_ok(TMP_DIR "/full.conf");
    if (!s) {
        return;
    }
    CHECK_STR(mdg_settings_get(s, "domain"), "EXAMPLE.TEST");
    CHECK_STR(mdg_settings_get(s, "cert"), "certs/my server.pem");
    CHECK_STR(mdg_settings_get(s, "log_level"), "debug");
    CHECK_STR(mdg_settings_get(s, "crl"), "certs/crl.pem");
    CHECK(mdg_settings_get(s, "nonexistent") == NULL);
    CHECK(mdg_settings_get(s, "listen") != NULL);

    err[0] = '\0';
    CHECK(mdg_config_resolve(s, 1, &cfg, err, sizeof err) == 0);
    CHECK(err[0] == '\0');
    CHECK_STR(cfg.domain, "example.test");
    CHECK_STR(cfg.listen_host, "127.0.0.1");
    CHECK(cfg.listen_port == 5223u);
    CHECK_STR(cfg.cert, TMP_DIR "/certs/my server.pem");
    CHECK_STR(cfg.key, TMP_DIR "/certs/server.key");
    CHECK_STR(cfg.ca, TMP_DIR "/certs/ca.pem");
    CHECK_STR(cfg.crl, TMP_DIR "/certs/crl.pem");
    CHECK(cfg.has_crl == 1);
    CHECK_STR(cfg.auth_db, TMP_DIR "/data/auth.db");
    CHECK_STR(cfg.madrigal_db, TMP_DIR "/data/madrigal.db");
    CHECK(cfg.db_sync == MDG_DB_SYNC_NORMAL);
    CHECK(cfg.log_level == MDG_LOG_DEBUG);
    mdg_settings_free(s);
}

static void test_defaults_and_absolute_paths(void)
{
    static const char *const content =
        "domain = example.test\n"
        "cert = /etc/mdg/server.pem\n"
        "key = C:\\mdg\\server.key\n"
        "ca = C:/mdg/ca.pem\n"
        "auth_db = \\\\srv\\share\\auth.db\n"
        "madrigal_db = /var/lib/mdg/madrigal.db\n";
    mdg_settings *s;
    mdg_config cfg;
    char err[256];

    write_cfg(TMP_DIR "/abs.conf", content);
    s = load_ok(TMP_DIR "/abs.conf");
    if (!s) {
        return;
    }
    err[0] = '\0';
    CHECK(mdg_config_resolve(s, 1, &cfg, err, sizeof err) == 0);
    CHECK_STR(cfg.domain, "example.test");
    CHECK_STR(cfg.listen_host, "*");
    CHECK(cfg.listen_port == 5222u);
    CHECK_STR(cfg.cert, "/etc/mdg/server.pem");
    CHECK_STR(cfg.key, "C:\\mdg\\server.key");
    CHECK_STR(cfg.ca, "C:/mdg/ca.pem");
    CHECK(cfg.has_crl == 0);
    CHECK_STR(cfg.crl, "");
    CHECK_STR(cfg.auth_db, "\\\\srv\\share\\auth.db");
    CHECK_STR(cfg.madrigal_db, "/var/lib/mdg/madrigal.db");
    CHECK(cfg.db_sync == MDG_DB_SYNC_FULL);
    CHECK(cfg.log_level == MDG_LOG_INFO);
    mdg_settings_free(s);
}

static void test_config_without_directory(void)
{
    static const char *const content =
        "domain = example.test\n"
        "cert = rel/cert.pem\n"
        "key = rel/key.pem\n"
        "ca = rel/ca.pem\n"
        "auth_db = rel/auth.db\n"
        "madrigal_db = rel/madrigal.db\n";
    mdg_settings *s;
    mdg_config cfg;
    char err[256];

    write_cfg("mdg_bare.conf", content);
    s = load_ok("mdg_bare.conf");
    if (!s) {
        return;
    }
    err[0] = '\0';
    CHECK(mdg_config_resolve(s, 1, &cfg, err, sizeof err) == 0);
    CHECK_STR(cfg.cert, "rel/cert.pem");
    CHECK_STR(cfg.key, "rel/key.pem");
    CHECK_STR(cfg.ca, "rel/ca.pem");
    CHECK_STR(cfg.auth_db, "rel/auth.db");
    CHECK_STR(cfg.madrigal_db, "rel/madrigal.db");
    mdg_settings_free(s);
    remove("mdg_bare.conf");
}

static void check_listen(const char *listen, const char *host, unsigned port)
{
    char content[256];
    mdg_settings *s;
    mdg_config cfg;
    char err[256];

    snprintf(content, sizeof content,
             "domain = example.test\nlisten = %s\nauth_db = /var/db/a.db\n",
             listen);
    write_cfg(TMP_DIR "/listen.conf", content);
    s = load_ok(TMP_DIR "/listen.conf");
    if (!s) {
        return;
    }
    err[0] = '\0';
    if (mdg_config_resolve(s, 0, &cfg, err, sizeof err) != 0) {
        fprintf(stderr, "FAIL: listen '%s' rejected: %s\n", listen, err);
        g_failures++;
    } else {
        CHECK_STR(cfg.listen_host, host);
        CHECK(cfg.listen_port == port);
    }
    mdg_settings_free(s);
}

static void expect_bad_listen(const char *listen)
{
    char content[256];
    mdg_settings *s;
    mdg_config cfg;
    char err[256];
    int rc;

    snprintf(content, sizeof content,
             "domain = example.test\nlisten = %s\nauth_db = /var/db/a.db\n",
             listen);
    write_cfg(TMP_DIR "/listen.conf", content);
    s = load_ok(TMP_DIR "/listen.conf");
    if (!s) {
        return;
    }
    err[0] = '\0';
    rc = mdg_config_resolve(s, 0, &cfg, err, sizeof err);
    if (rc != -1 || err[0] == '\0') {
        fprintf(stderr, "FAIL: listen '%s' should be rejected\n", listen);
        g_failures++;
    }
    mdg_settings_free(s);
}

static void test_listen_forms(void)
{
    check_listen("5222", "*", 5222u);
    check_listen("0", "*", 0u);
    check_listen("65535", "*", 65535u);
    check_listen("*:5222", "*", 5222u);
    check_listen("*:0", "*", 0u);
    check_listen("localhost:5222", "localhost", 5222u);
    check_listen("192.0.2.5:5223", "192.0.2.5", 5223u);
    check_listen("[::1]:0", "::1", 0u);
    check_listen("[2001:db8::1]:5222", "2001:db8::1", 5222u);

    expect_bad_listen("-1");
    expect_bad_listen("65536");
    expect_bad_listen("999999");
    expect_bad_listen("abc");
    expect_bad_listen("localhost");
    expect_bad_listen(":5222");
    expect_bad_listen("*");
    expect_bad_listen("localhost:");
    expect_bad_listen("localhost:abc");
    expect_bad_listen("localhost:5222x");
    expect_bad_listen("[::1]");
    expect_bad_listen("[::1]:");
    expect_bad_listen("[::1]:70000");
    expect_bad_listen("[::1]5222");
    expect_bad_listen("[]:5222");
    expect_bad_listen("a:b:1");
    expect_bad_listen("2001:db8::1:5222");
    expect_bad_listen("a*b:5222");
    expect_bad_listen("host name:5222");
}

static void test_cli_mode(void)
{
    static const char *const minimal =
        "domain = example.test\n"
        "auth_db = /var/lib/mdg/auth.db\n";
    static const char *const with_optional =
        "domain = example.test\n"
        "auth_db = data/auth.db\n"
        "madrigal_db = data/madrigal.db\n"
        "cert = certs/server.pem\n"
        "listen = [::1]:0\n"
        "log_level = warn\n";
    mdg_settings *s;
    mdg_config cfg;
    char err[256];
    int rc;

    write_cfg(TMP_DIR "/cli.conf", minimal);
    s = load_ok(TMP_DIR "/cli.conf");
    if (s) {
        err[0] = '\0';
        CHECK(mdg_config_resolve(s, 0, &cfg, err, sizeof err) == 0);
        CHECK_STR(cfg.domain, "example.test");
        CHECK_STR(cfg.auth_db, "/var/lib/mdg/auth.db");
        CHECK_STR(cfg.listen_host, "*");
        CHECK(cfg.listen_port == 5222u);
        CHECK(cfg.log_level == MDG_LOG_INFO);
        CHECK(cfg.has_crl == 0);
        CHECK_STR(cfg.cert, "");
        CHECK_STR(cfg.key, "");
        CHECK_STR(cfg.ca, "");
        CHECK_STR(cfg.madrigal_db, "");
        CHECK(cfg.db_sync == MDG_DB_SYNC_FULL);

        err[0] = '\0';
        rc = mdg_config_resolve(s, 1, &cfg, err, sizeof err);
        CHECK(rc == -1);
        CHECK(err[0] != '\0');
        mdg_settings_free(s);
    }

    write_cfg(TMP_DIR "/cli2.conf", with_optional);
    s = load_ok(TMP_DIR "/cli2.conf");
    if (s) {
        err[0] = '\0';
        CHECK(mdg_config_resolve(s, 0, &cfg, err, sizeof err) == 0);
        CHECK_STR(cfg.cert, TMP_DIR "/certs/server.pem");
        CHECK_STR(cfg.madrigal_db, TMP_DIR "/data/madrigal.db");
        CHECK_STR(cfg.listen_host, "::1");
        CHECK(cfg.listen_port == 0u);
        CHECK(cfg.log_level == MDG_LOG_WARN);
        /* Server mode still rejects because key/ca are absent. */
        CHECK(mdg_config_resolve(s, 1, &cfg, err, sizeof err) == -1);
        CHECK(err[0] != '\0');
        mdg_settings_free(s);
    }

    /* Server mode requires madrigal_db. */
    {
        static const char *const no_madrigal =
            "domain = example.test\n"
            "auth_db = /var/db/a.db\n"
            "cert = /c\n"
            "key = /k\n"
            "ca = /a\n";
        mdg_config cfg2;

        write_cfg(TMP_DIR "/no_madrigal.conf", no_madrigal);
        s = load_ok(TMP_DIR "/no_madrigal.conf");
        if (s) {
            err[0] = '\0';
            rc = mdg_config_resolve(s, 1, &cfg2, err, sizeof err);
            CHECK(rc == -1);
            CHECK(strstr(err, "madrigal_db") != NULL);
            mdg_settings_free(s);
        }
    }

    /* CLI mode still validates present keys. */
    expect_resolve_error("domain = example.test\n"
                         "auth_db = /var/db/a.db\n"
                         "log_level = noisy\n",
                         0);
    expect_resolve_error("domain = example.test\n"
                         "auth_db = /var/db/a.db\n"
                         "listen = host:\n",
                         0);
    expect_resolve_error("domain = example.test\n"
                         "auth_db = /var/db/a.db\n"
                         "db_sync = off\n",
                         0);
}

static void test_errors(void)
{
    mdg_settings *s = NULL;
    char err[256];
    mdg_config cfg;

    /* Parse-time errors. */
    expect_parse_error("bogus = x\n");
    expect_parse_error("domain = example.test\ndomain = other.test\n");
    expect_parse_error("domain = example.test\nauth_db = /x\nbogus = 1\n");
    expect_parse_error("just a line\n");
    expect_parse_error("= value\n");
    expect_parse_error("Domain = example.test\n");
    expect_parse_error("domain = example.test\nbad key = value\n");
    expect_parse_error("domain = example.test\nauth_db = /x\ncrl =   \n");
    expect_parse_error("domain =\n");
    expect_parse_error("domain = example.test\nthis is not a setting\n");
    expect_parse_error("domain = example.test\nauth_db = /x\nkey-with-dash = v\n");

    /* Resolve-time errors. */
    expect_resolve_error("domain = bad..domain\n"
                         "cert = /c\nkey = /k\nca = /a\nauth_db = /d\n",
                         1);
    expect_resolve_error("domain = example.test\n", 0); /* missing auth_db */
    expect_resolve_error("auth_db = /var/db/a.db\n", 0); /* missing domain */
    expect_resolve_error("domain = example.test\n"
                         "auth_db = /var/db/a.db\n",
                         1); /* missing cert/key/ca */
    expect_resolve_error("domain = example.test\n"
                         "key = /k\nca = /a\nauth_db = /d\n",
                         1);
    expect_resolve_error("domain = example.test\n"
                         "cert = /c\nca = /a\nauth_db = /d\n",
                         1);
    expect_resolve_error("domain = example.test\n"
                         "cert = /c\nkey = /k\nauth_db = /d\n",
                         1);
    expect_resolve_error("domain = example.test\n"
                         "cert = /c\nkey = /k\nca = /a\nauth_db = /d\n"
                         "db_sync = FULL\n",
                         1);
    expect_resolve_error("domain = example.test\n"
                         "cert = /c\nkey = /k\nca = /a\nauth_db = /d\n"
                         "log_level = verbose\n",
                         1);
    expect_resolve_error("domain = example.test\n"
                         "cert = /c\nkey = /k\nca = /a\nauth_db = /d\n"
                         "log_level = INFO\n",
                         1);
    expect_resolve_error("domain = -bad.test\n"
                         "cert = /c\nkey = /k\nca = /a\nauth_db = /d\n",
                         1);

    /* Overlong relative path overflows MDG_PATH_MAX rather than truncating. */
    {
        char big[2048];
        size_t i;
        char content[2300];
        for (i = 0; i < sizeof big - 1; i++) {
            big[i] = 'a';
        }
        big[sizeof big - 1] = '\0';
        snprintf(content, sizeof content,
                 "domain = example.test\nauth_db = %s\n", big);
        expect_resolve_error(content, 0);
    }

    /* Missing file. */
    err[0] = '\0';
    CHECK(mdg_settings_load_file(TMP_DIR "/does_not_exist.conf", &s, err,
                                 sizeof err) == -1);
    CHECK(s == NULL);
    CHECK(err[0] != '\0');

    /* Tiny error buffer still NUL-terminated. */
    {
        char tiny[8];
        memset(tiny, 'x', sizeof tiny);
        s = NULL;
        CHECK(mdg_settings_load_file(TMP_DIR "/does_not_exist.conf", &s, tiny,
                                     sizeof tiny) == -1);
        CHECK(tiny[sizeof tiny - 1] == '\0');
        CHECK(strlen(tiny) == sizeof tiny - 1);
    }

    /* NULL arguments. */
    CHECK(mdg_settings_load_file(NULL, &s, err, sizeof err) == -1);
    CHECK(mdg_settings_load_file(TMP_DIR "/full.conf", NULL, err,
                                 sizeof err) == -1);
    CHECK(mdg_settings_get(NULL, "domain") == NULL);
    CHECK(mdg_config_resolve(NULL, 0, &cfg, err, sizeof err) == -1);
    mdg_settings_free(NULL);
}

static void test_muc_domain(void)
{
    mdg_settings *s;
    mdg_config cfg;
    char err[256];

    write_cfg(TMP_DIR "/muc.conf",
              "domain = example.test\n"
              "auth_db = /var/db/a.db\n"
              "muc_domain = Conference.Example.Test\n");
    s = load_ok(TMP_DIR "/muc.conf");
    if (s) {
        err[0] = '\0';
        CHECK(mdg_config_resolve(s, 0, &cfg, err, sizeof err) == 0);
        CHECK(cfg.has_muc_domain == 1);
        CHECK_STR(cfg.muc_domain, "conference.example.test");
        mdg_settings_free(s);
    }

    write_cfg(TMP_DIR "/muc2.conf",
              "domain = example.test\n"
              "auth_db = /var/db/a.db\n");
    s = load_ok(TMP_DIR "/muc2.conf");
    if (s) {
        err[0] = '\0';
        CHECK(mdg_config_resolve(s, 0, &cfg, err, sizeof err) == 0);
        CHECK(cfg.has_muc_domain == 0);
        mdg_settings_free(s);
    }

    expect_resolve_error("domain = example.test\n"
                         "auth_db = /var/db/a.db\n"
                         "muc_domain = example.test\n",
                         0);
    expect_resolve_error("domain = example.test\n"
                         "auth_db = /var/db/a.db\n"
                         "muc_domain = EXAMPLE.TEST\n",
                         0);
    expect_resolve_error("domain = example.test\n"
                         "auth_db = /var/db/a.db\n"
                         "muc_domain = bad..name\n",
                         0);
}

int main(void)
{
    make_tmp_dir();

    test_timestamps();
    test_log_levels();
    test_full_config();
    test_defaults_and_absolute_paths();
    test_config_without_directory();
    test_listen_forms();
    test_cli_mode();
    test_errors();
    test_muc_domain();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_unit_settings: all checks passed\n");
    return 0;
}
