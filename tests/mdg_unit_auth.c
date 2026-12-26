#include "mdg_auth.h"
#include "mdg_settings.h"
#include "mdg_test_support.h"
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
static char g_db_path[MDG_TEST_PATH_MAX];

static void prepare_localpart(const char *in, char *out, size_t cap)
{
    if (xi_localpart_prepare(in, out, cap) != XI_OK) {
        fprintf(stderr, "cannot prepare localpart '%s'\n", in);
        exit(2);
    }
}

static void prepare_password(const char *in, char *out, size_t cap)
{
    if (xi_opaque_prepare(in, out, cap) != XI_OK) {
        fprintf(stderr, "cannot prepare password '%s'\n", in);
        exit(2);
    }
}

static int fake_no_admin(void *ctx, xa_db *db, int *has_admin)
{
    (void)ctx;
    (void)db;
    *has_admin = 0;
    return 0;
}

static int fake_has_admin(void *ctx, xa_db *db, int *has_admin)
{
    int *marker = (int *)ctx;

    (void)db;
    if (marker) {
        *marker = 7;
    }
    *has_admin = 1;
    return 0;
}

static void test_open_failure(void)
{
    xa_db *db = NULL;
    char err[512];
    char missing_dir[MDG_TEST_PATH_MAX];
    char bad_path[MDG_TEST_PATH_MAX];

    CHECK(mdg_test_path_join(missing_dir, sizeof missing_dir, g_dir,
                             "missing") == 0);
    CHECK(mdg_test_path_join(bad_path, sizeof bad_path, missing_dir,
                             "auth.sqlite") == 0);
    err[0] = '\0';
    CHECK(mdg_auth_open(bad_path, &db, err, sizeof err) != 0);
    CHECK(db == NULL);
    CHECK(err[0] != '\0');

    CHECK(mdg_auth_open("", &db, err, sizeof err) != 0);
    CHECK(db == NULL);
    CHECK(err[0] != '\0');

    CHECK(mdg_auth_open(NULL, &db, err, sizeof err) != 0);
    CHECK(db == NULL);
    CHECK(err[0] != '\0');

    mdg_auth_close(NULL);
}

static void test_check_ready(void)
{
    xa_db *db = NULL;
    char err[512];
    char pw[MDG_RESOURCE_MAX];
    xa_error xa_err;
    int marker = 42;

    CHECK(mdg_auth_open(g_db_path, &db, err, sizeof err) == 0);
    CHECK(db != NULL);
    CHECK(err[0] == '\0');
    if (!db) {
        return;
    }

    /* Fresh database: no default domain yet. */
    err[0] = 'x';
    CHECK(mdg_auth_check_ready(db, "example.test", NULL, NULL, err,
                               sizeof err) != 0);
    CHECK(strstr(err, "bootstrap") != NULL);

    /* Bootstrap the admin account. */
    prepare_password("adminpw", pw, sizeof pw);
    xa_error_clear(&xa_err);
    CHECK(xa_bootstrap(db, "admin@example.test", pw,
                       (int64_t)xp_wall_ms(), &xa_err) == XA_OK);
    memset(pw, 0, sizeof pw);

    err[0] = 'x';
    CHECK(mdg_auth_check_ready(db, "example.test", NULL, NULL, err,
                               sizeof err) == 0);
    CHECK(err[0] == '\0');

    /* A different domain names both domains. */
    err[0] = '\0';
    CHECK(mdg_auth_check_ready(db, "other.test", NULL, NULL, err,
                               sizeof err) != 0);
    CHECK(strstr(err, "other.test") != NULL);
    CHECK(strstr(err, "example.test") != NULL);

    /* Domain comparison goes through canonical equality. */
    err[0] = 'x';
    CHECK(mdg_auth_check_ready(db, "EXAMPLE.TEST", NULL, NULL, err,
                               sizeof err) == 0);
    CHECK(err[0] == '\0');

    /* Injected admin check reporting no active admin. */
    err[0] = '\0';
    CHECK(mdg_auth_check_ready(db, "example.test", fake_no_admin, NULL, err,
                               sizeof err) != 0);
    CHECK(strstr(err, "no active admin") != NULL);
    CHECK(strstr(err, "bootstrap") != NULL);

    /* Injected admin check receiving its context. */
    err[0] = 'x';
    CHECK(mdg_auth_check_ready(db, "example.test", fake_has_admin, &marker, err,
                               sizeof err) == 0);
    CHECK(err[0] == '\0');
    CHECK(marker == 7);

    mdg_auth_close(db);
}

static void test_secret_lookup(void)
{
    xa_db *db = NULL;
    char err[512];
    char localpart[MDG_LOCALPART_MAX];
    xa_scram_verifier v;

    CHECK(mdg_auth_open(g_db_path, &db, err, sizeof err) == 0);
    if (!db) {
        return;
    }
    prepare_localpart("admin", localpart, sizeof localpart);

    memset(&v, 0x5a, sizeof v);
    CHECK(mdg_auth_secret_lookup(db, "example.test", localpart,
                                 XM_SASL_SCRAM_SHA_256, &v) == 0);
    CHECK(v.mech == XA_SCRAM_SHA_256);
    CHECK(v.iterations == XA_SCRAM_ITERATIONS);
    CHECK(v.salt_len == XA_SCRAM_SALT_LEN);
    CHECK(v.stored_key_len == 32);
    CHECK(v.server_key_len == 32);

    memset(&v, 0x5a, sizeof v);
    CHECK(mdg_auth_secret_lookup(db, "example.test", localpart,
                                 XM_SASL_SCRAM_SHA_1, &v) == 0);
    CHECK(v.mech == XA_SCRAM_SHA_1);
    CHECK(v.iterations == XA_SCRAM_ITERATIONS);
    CHECK(v.salt_len == XA_SCRAM_SALT_LEN);
    CHECK(v.stored_key_len == 20);
    CHECK(v.server_key_len == 20);

    /* Unsupported mechanisms fail. */
    CHECK(mdg_auth_secret_lookup(db, "example.test", localpart, XM_SASL_PLAIN,
                                 &v) != 0);
    CHECK(mdg_auth_secret_lookup(db, "example.test", localpart, XM_SASL_EXTERNAL,
                                 &v) != 0);
    CHECK(mdg_auth_secret_lookup(db, "example.test", localpart,
                                 XM_SASL_SCRAM_SHA_256_PLUS, &v) != 0);
    CHECK(mdg_auth_secret_lookup(db, "example.test", localpart,
                                 XM_SASL_SCRAM_SHA_1_PLUS, &v) != 0);

    /* Unknown account and unknown domain fail. */
    prepare_localpart("nobody", localpart, sizeof localpart);
    memset(&v, 0, sizeof v);
    CHECK(mdg_auth_secret_lookup(db, "example.test", localpart,
                                 XM_SASL_SCRAM_SHA_256, &v) != 0);
    prepare_localpart("admin", localpart, sizeof localpart);
    CHECK(mdg_auth_secret_lookup(db, "other.test", localpart,
                                 XM_SASL_SCRAM_SHA_256, &v) != 0);

    mdg_auth_close(db);
}

static void test_accounts(void)
{
    xa_db *db = NULL;
    char err[512];
    char localpart[MDG_LOCALPART_MAX];
    char pw[MDG_RESOURCE_MAX];
    xa_error xa_err;
    xa_scram_verifier v;
    int64_t now = (int64_t)xp_wall_ms();

    CHECK(mdg_auth_open(g_db_path, &db, err, sizeof err) == 0);
    if (!db) {
        return;
    }

    prepare_password("userpw", pw, sizeof pw);
    xa_error_clear(&xa_err);
    CHECK(xa_account_create(db, "admin@example.test", "user@example.test", NULL,
                            pw, now, &xa_err) == XA_OK);
    memset(pw, 0, sizeof pw);

    prepare_localpart("user", localpart, sizeof localpart);
    memset(&v, 0, sizeof v);
    CHECK(mdg_auth_secret_lookup(db, "example.test", localpart,
                                 XM_SASL_SCRAM_SHA_256, &v) == 0);
    CHECK(v.mech == XA_SCRAM_SHA_256);
    CHECK(v.stored_key_len == 32);

    xa_error_clear(&xa_err);
    CHECK(xa_account_disable(db, "admin@example.test", "user@example.test",
                             now + 1, &xa_err) == XA_OK);

    memset(&v, 0, sizeof v);
    CHECK(mdg_auth_secret_lookup(db, "example.test", localpart,
                                 XM_SASL_SCRAM_SHA_256, &v) != 0);
    CHECK(mdg_auth_secret_lookup(db, "example.test", localpart,
                                 XM_SASL_SCRAM_SHA_1, &v) != 0);

    xa_error_clear(&xa_err);
    CHECK(xa_account_enable(db, "admin@example.test", "user@example.test",
                            now + 2, &xa_err) == XA_OK);
    memset(&v, 0, sizeof v);
    CHECK(mdg_auth_secret_lookup(db, "example.test", localpart,
                                 XM_SASL_SCRAM_SHA_256, &v) == 0);

    /* The active admin remains in place, so the database is still ready. */
    CHECK(mdg_auth_check_ready(db, "example.test", NULL, NULL, err,
                               sizeof err) == 0);

    mdg_auth_close(db);
}

int main(void)
{
    if (mdg_test_make_temp_dir(g_dir, sizeof g_dir) != 0) {
        fprintf(stderr, "cannot create temporary directory\n");
        return 2;
    }
    if (mdg_test_path_join(g_db_path, sizeof g_db_path, g_dir,
                           "auth.sqlite") != 0) {
        fprintf(stderr, "temporary path too long\n");
        mdg_test_remove_dir(g_dir);
        return 2;
    }

    test_open_failure();
    test_check_ready();
    test_secret_lookup();
    test_accounts();

    mdg_test_remove_dir(g_dir);
    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_unit_auth: all checks passed\n");
    return 0;
}
