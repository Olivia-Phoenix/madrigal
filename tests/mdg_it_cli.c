#include "mdg_auth.h"
#include "mdg_settings.h"
#include "mdg_test_support.h"
#include "xmpp_auth_sqlite.h"
#include "xmpp_i18n.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;

static char g_dir[MDG_TEST_PATH_MAX];
static char g_cfg[MDG_TEST_PATH_MAX];
static char g_db_path[MDG_TEST_PATH_MAX];

static void expect_cli(const char *label, const char *const *argv,
                       const char *stdin_text, int want_exit,
                       const char *stderr_needle)
{
    mdg_test_process_result res;

    if (mdg_test_run(argv, stdin_text, &res) != 0) {
        fprintf(stderr, "FAIL %s: could not run child\n", label);
        g_failures++;
        return;
    }
    if (res.exit_code != want_exit) {
        fprintf(stderr,
                "FAIL %s: exit %d, expected %d\n--- stdout ---\n%s\n"
                "--- stderr ---\n%s\n",
                label, res.exit_code, want_exit, res.out, res.err);
        g_failures++;
        mdg_test_process_result_free(&res);
        return;
    }
    if (want_exit == 0) {
        if (res.err_len != 0) {
            fprintf(stderr, "FAIL %s: unexpected stderr: '%s'\n", label,
                    res.err);
            g_failures++;
        }
        if (res.out_len == 0) {
            fprintf(stderr, "FAIL %s: expected one line on stdout\n", label);
            g_failures++;
        } else if (res.out[res.out_len - 1] != '\n' ||
                   memchr(res.out, '\n', res.out_len - 1) != NULL) {
            fprintf(stderr, "FAIL %s: stdout is not one line: '%s'\n", label,
                    res.out);
            g_failures++;
        }
    } else {
        if (strncmp(res.err, "madrigald: ", 11) != 0) {
            fprintf(stderr,
                    "FAIL %s: stderr lacks 'madrigald: ' prefix: '%s'\n",
                    label, res.err);
            g_failures++;
        }
        if (res.out_len != 0) {
            fprintf(stderr, "FAIL %s: unexpected stdout: '%s'\n", label,
                    res.out);
            g_failures++;
        }
    }
    if (stderr_needle && strstr(res.err, stderr_needle) == NULL) {
        fprintf(stderr, "FAIL %s: stderr missing '%s': '%s'\n", label,
                stderr_needle, res.err);
        g_failures++;
    }
    mdg_test_process_result_free(&res);
}

static void expect_help(const char *label, const char *const *argv)
{
    mdg_test_process_result res;

    if (mdg_test_run(argv, NULL, &res) != 0) {
        fprintf(stderr, "FAIL %s: could not run child\n", label);
        g_failures++;
        return;
    }
    if (res.exit_code != 0) {
        fprintf(stderr, "FAIL %s: exit %d, expected 0\nstderr:\n%s\n", label,
                res.exit_code, res.err);
        g_failures++;
    } else {
        if (res.err_len != 0) {
            fprintf(stderr, "FAIL %s: unexpected stderr: '%s'\n", label,
                    res.err);
            g_failures++;
        }
        if (strstr(res.out, "Usage") == NULL) {
            fprintf(stderr, "FAIL %s: stdout lacks usage: '%s'\n", label,
                    res.out);
            g_failures++;
        }
    }
    mdg_test_process_result_free(&res);
}

/* Opens the auth DB independently and looks up a prepared localpart. Returns 0
 * when a SCRAM verifier was found; fills *out when non-NULL. */
static int lookup_verifier(const char *raw_localpart, xm_sasl_mech mech,
                           xa_scram_verifier *out)
{
    char localpart[MDG_LOCALPART_MAX];
    xa_db *db = NULL;
    xa_error xa_err;
    xa_scram_verifier v;
    int rc;

    if (xi_localpart_prepare(raw_localpart, localpart, sizeof localpart) !=
        XI_OK) {
        fprintf(stderr, "FAIL: cannot prepare localpart '%s'\n", raw_localpart);
        g_failures++;
        return -2;
    }
    xa_error_clear(&xa_err);
    if (xa_sqlite_open(g_db_path, &db, &xa_err) != XA_OK) {
        fprintf(stderr, "FAIL: cannot open auth db: %s\n", xa_err.detail);
        g_failures++;
        return -2;
    }
    memset(&v, 0, sizeof v);
    rc = mdg_auth_secret_lookup(db, "example.test", localpart, mech, &v);
    xa_close(db);
    if (out) {
        *out = v;
    }
    return rc;
}

int main(void)
{
    char config_text[MDG_TEST_PATH_MAX * 2];
    char bad_cfg[MDG_TEST_PATH_MAX];
    char missing_cfg[MDG_TEST_PATH_MAX];
    char run_cfg[MDG_TEST_PATH_MAX];
    xa_scram_verifier v;
    xa_scram_verifier old_v;
    xa_scram_verifier new_v;

    if (mdg_test_make_temp_dir(g_dir, sizeof g_dir) != 0) {
        fprintf(stderr, "cannot create temporary directory\n");
        return 2;
    }
    if (mdg_test_path_join(g_cfg, sizeof g_cfg, g_dir, "madrigal.conf") != 0 ||
        mdg_test_path_join(g_db_path, sizeof g_db_path, g_dir,
                           "auth.sqlite") != 0) {
        fprintf(stderr, "temporary path too long\n");
        mdg_test_remove_dir(g_dir);
        return 2;
    }
    snprintf(config_text, sizeof config_text,
             "domain = example.test\nauth_db = %s\n", g_db_path);
    if (mdg_test_write_file(g_cfg, config_text) != 0) {
        fprintf(stderr, "cannot write config\n");
        mdg_test_remove_dir(g_dir);
        return 2;
    }

    /* bootstrap */
    {
        const char *argv[] = { MDG_BINARY,  "bootstrap", "--config", g_cfg,
                               "--jid",     "admin@example.test", NULL };
        expect_cli("bootstrap", argv, "adminpw\n", 0, NULL);
        expect_cli("bootstrap twice", argv, "adminpw\n", 1, NULL);

        memset(&v, 0, sizeof v);
        if (lookup_verifier("admin", XM_SASL_SCRAM_SHA_256, &v) != 0) {
            fprintf(stderr, "FAIL: admin lookup failed after bootstrap\n");
            g_failures++;
        } else {
            if (v.mech != XA_SCRAM_SHA_256 || v.stored_key_len != 32 ||
                v.server_key_len != 32 || v.salt_len != XA_SCRAM_SALT_LEN ||
                v.iterations == 0) {
                fprintf(stderr, "FAIL: unexpected admin verifier fields\n");
                g_failures++;
            }
        }
        if (lookup_verifier("admin", XM_SASL_SCRAM_SHA_1, NULL) != 0) {
            fprintf(stderr, "FAIL: admin SHA-1 lookup failed\n");
            g_failures++;
        }
    }

    /* account add */
    {
        const char *argv[] = { MDG_BINARY, "account", "add", "--config", g_cfg,
                               "--actor",  "admin@example.test", "--jid",
                               "alice@example.test", NULL };
        expect_cli("account add", argv, "alicepw\n", 0, NULL);
        memset(&old_v, 0, sizeof old_v);
        if (lookup_verifier("alice", XM_SASL_SCRAM_SHA_256, &old_v) != 0) {
            fprintf(stderr, "FAIL: alice lookup failed after account add\n");
            g_failures++;
        }
    }

    /* account password changes the SHA-256 verifier */
    {
        const char *argv[] = { MDG_BINARY, "account", "password", "--config",
                               g_cfg,      "--actor", "admin@example.test",
                               "--jid",    "alice@example.test", NULL };
        expect_cli("account password", argv, "newalicepw\n", 0, NULL);
        memset(&new_v, 0, sizeof new_v);
        if (lookup_verifier("alice", XM_SASL_SCRAM_SHA_256, &new_v) != 0) {
            fprintf(stderr, "FAIL: alice lookup failed after password set\n");
            g_failures++;
        } else {
            if (old_v.stored_key_len != 32 || new_v.stored_key_len != 32 ||
                memcmp(old_v.stored_key, new_v.stored_key, 32) == 0 ||
                memcmp(old_v.salt, new_v.salt, XA_SCRAM_SALT_LEN) == 0) {
                fprintf(stderr, "FAIL: SHA-256 verifier did not change\n");
                g_failures++;
            }
        }
    }

    /* options in any order; trailing CRLF stripped; no trailing newline ok */
    {
        const char *argv[] = { MDG_BINARY, "account", "add", "--jid",
                               "bob@example.test", "--actor",
                               "admin@example.test", "--config", g_cfg, NULL };
        expect_cli("account add reordered", argv, "bobpw\r\n", 0, NULL);
        if (lookup_verifier("bob", XM_SASL_SCRAM_SHA_256, NULL) != 0) {
            fprintf(stderr, "FAIL: bob lookup failed after account add\n");
            g_failures++;
        }

        const char *pw_argv[] = { MDG_BINARY,  "account", "password",
                                  "--jid",     "bob@example.test",
                                  "--config",  g_cfg, "--actor",
                                  "admin@example.test", NULL };
        expect_cli("password without newline", pw_argv, "bobpw2", 0, NULL);
    }

    /* JID validation: off-domain target or actor, malformed JID */
    {
        const char *off_target[] = { MDG_BINARY, "bootstrap", "--config", g_cfg,
                                     "--jid",    "admin@other.test", NULL };
        expect_cli("bootstrap off-domain", off_target, "adminpw\n", 1,
                   "other.test");

        const char *bad_jid[] = { MDG_BINARY, "account", "add", "--config",
                                  g_cfg,      "--actor", "admin@example.test",
                                  "--jid",    "not a jid", NULL };
        expect_cli("malformed jid", bad_jid, "pw\n", 1, NULL);

        const char *off_actor[] = { MDG_BINARY, "account", "add", "--config",
                                    g_cfg,      "--actor", "admin@other.test",
                                    "--jid",    "carol@example.test", NULL };
        expect_cli("off-domain actor", off_actor, "pw\n", 1, "other.test");

        /* Non-admin actors are rejected by the auth API. */
        const char *non_admin[] = { MDG_BINARY, "account", "add", "--config",
                                    g_cfg,      "--actor", "bob@example.test",
                                    "--jid",    "carol@example.test", NULL };
        expect_cli("non-admin actor", non_admin, "pw\n", 1, NULL);
        if (lookup_verifier("carol", XM_SASL_SCRAM_SHA_256, NULL) == 0) {
            fprintf(stderr, "FAIL: carol should not have been created\n");
            g_failures++;
        }
    }

    /* malformed / missing configuration */
    {
        snprintf(config_text, sizeof config_text,
                 "domain = example.test\nauth_db = %s\nbogus = 1\n", g_db_path);
        if (mdg_test_path_join(bad_cfg, sizeof bad_cfg, g_dir, "bad.conf") !=
                0 ||
            mdg_test_write_file(bad_cfg, config_text) != 0) {
            fprintf(stderr, "FAIL: cannot write bad config\n");
            g_failures++;
        } else {
            const char *argv[] = { MDG_BINARY, "bootstrap", "--config",
                                   bad_cfg,   "--jid", "admin@example.test",
                                   NULL };
            expect_cli("unknown config key", argv, "pw\n", 1, "unknown key");
        }

        if (mdg_test_path_join(missing_cfg, sizeof missing_cfg, g_dir,
                               "missing.conf") != 0) {
            fprintf(stderr, "FAIL: temporary path too long\n");
            g_failures++;
        } else {
            const char *argv[] = { MDG_BINARY, "bootstrap", "--config",
                                   missing_cfg, "--jid",
                                   "admin@example.test", NULL };
            expect_cli("missing config", argv, "pw\n", 1, "missing.conf");
        }

        /* Server mode requires madrigal_db. */
        if (mdg_test_path_join(run_cfg, sizeof run_cfg, g_dir,
                               "no_madrigal.conf") != 0) {
            fprintf(stderr, "FAIL: temporary path too long\n");
            g_failures++;
        } else {
            snprintf(config_text, sizeof config_text,
                     "domain = example.test\nauth_db = %s\n"
                     "cert = /nope/cert.pem\nkey = /nope/key.pem\n"
                     "ca = /nope/ca.pem\n",
                     g_db_path);
            if (mdg_test_write_file(run_cfg, config_text) != 0) {
                fprintf(stderr, "FAIL: cannot write run config\n");
                g_failures++;
            } else {
                const char *argv[] = { MDG_BINARY, "run", "--config", run_cfg,
                                       NULL };
                expect_cli("run without madrigal_db", argv, NULL, 1,
                           "madrigal_db");
            }
        }
    }

    /* empty stdin: EOF, empty line, CRLF-only line */
    {
        const char *argv[] = { MDG_BINARY, "account", "add", "--config",
                               g_cfg,      "--actor", "admin@example.test",
                               "--jid",    "dave@example.test", NULL };
        expect_cli("empty stdin EOF", argv, NULL, 1, "password");
        expect_cli("empty stdin newline", argv, "\n", 1, "password");
        expect_cli("empty stdin CRLF", argv, "\r\n", 1, "password");
        if (lookup_verifier("dave", XM_SASL_SCRAM_SHA_256, NULL) == 0) {
            fprintf(stderr, "FAIL: dave should not have been created\n");
            g_failures++;
        }

        /* Line without trailing newline is accepted. */
        const char *ok_argv[] = { MDG_BINARY, "account", "add", "--config",
                                  g_cfg,      "--actor", "admin@example.test",
                                  "--jid",    "dave@example.test", NULL };
        expect_cli("line without newline", ok_argv, "davepw", 0, NULL);
        if (lookup_verifier("dave", XM_SASL_SCRAM_SHA_256, NULL) != 0) {
            fprintf(stderr, "FAIL: dave lookup failed\n");
            g_failures++;
        }
    }

    /* help output */
    {
        const char *help_long[] = { MDG_BINARY, "--help", NULL };
        const char *help_short[] = { MDG_BINARY, "-h", NULL };
        const char *help_word[] = { MDG_BINARY, "help", NULL };
        const char *help_boot[] = { MDG_BINARY, "bootstrap", "--help", NULL };
        const char *help_acct[] = { MDG_BINARY, "account", "-h", NULL };
        const char *help_add[] = { MDG_BINARY, "account", "add", "--help",
                                   NULL };
        const char *help_pw[] = { MDG_BINARY, "account", "password", "--help",
                                  NULL };

        expect_help("--help", help_long);
        expect_help("-h", help_short);
        expect_help("help", help_word);
        expect_help("bootstrap --help", help_boot);
        expect_help("account -h", help_acct);
        expect_help("account add --help", help_add);
        expect_help("account password --help", help_pw);
    }

    /* usage errors */
    {
        const char *noargs[] = { MDG_BINARY, NULL };
        const char *run_noargs[] = { MDG_BINARY, "run", NULL };
        const char *run_argv[] = { MDG_BINARY, "run", "--config", g_cfg, NULL };
        const char *dash_cfg_no_val[] = { MDG_BINARY, "--config", NULL };
        const char *unknown_cmd[] = { MDG_BINARY, "frobnicate", NULL };
        const char *account_only[] = { MDG_BINARY, "account", NULL };
        const char *account_bad[] = { MDG_BINARY, "account", "delete", NULL };
        const char *missing_jid[] = { MDG_BINARY, "bootstrap", "--config",
                                      g_cfg, NULL };
        const char *missing_actor[] = { MDG_BINARY, "account", "add",
                                        "--config",  g_cfg, "--jid",
                                        "carol@example.test", NULL };
        const char *unknown_opt[] = { MDG_BINARY, "bootstrap", "--config",
                                      g_cfg,      "--jid", "admin@example.test",
                                      "--bogus",  NULL };
        const char *dup_opt[] = { MDG_BINARY, "bootstrap", "--config", g_cfg,
                                  "--config",  g_cfg, "--jid",
                                  "admin@example.test", NULL };
        const char *missing_val[] = { MDG_BINARY, "bootstrap", "--config",
                                      g_cfg,      "--jid", NULL };

        expect_cli("no args", noargs, NULL, 2, "Usage");
        expect_cli("run without --config", run_noargs, NULL, 2, "Usage");
        expect_cli("--config without value", dash_cfg_no_val, NULL, 2, "Usage");
        /* g_cfg has no TLS keys, so the server configuration is rejected. */
        expect_cli("run with CLI-only config", run_argv, NULL, 1, "cert");
        expect_cli("unknown command", unknown_cmd, NULL, 2, "Usage");
        expect_cli("account without subcommand", account_only, NULL, 2,
                   "Usage");
        expect_cli("unknown account subcommand", account_bad, NULL, 2,
                   "Usage");
        expect_cli("missing --jid", missing_jid, "pw\n", 2, "Usage");
        expect_cli("missing --actor", missing_actor, "pw\n", 2, "Usage");
        expect_cli("unknown option", unknown_opt, "pw\n", 2, "Usage");
        expect_cli("duplicate option", dup_opt, "pw\n", 2, "Usage");
        expect_cli("missing option value", missing_val, "pw\n", 2, "Usage");
    }

    mdg_test_remove_dir(g_dir);
    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_it_cli: all checks passed\n");
    return 0;
}
