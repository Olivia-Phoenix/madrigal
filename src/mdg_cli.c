#include "mdg_cli.h"

#include "mdg_auth.h"
#include "mdg_server.h"
#include "mdg_settings.h"
#include "xmpp_i18n.h"
#include "xmpp_persistence.h"
#include "xmpp_persistence_sqlite.h"
#include "xmpp_platform.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#define MDG_CLI_RAW_PASSWORD_MAX 4096

typedef enum {
    MDG_CMD_RUN,
    MDG_CMD_BOOTSTRAP,
    MDG_CMD_ACCOUNT_ADD,
    MDG_CMD_ACCOUNT_PASSWORD
} mdg_command;

typedef struct {
    const char *config_path;
    const char *actor;
    const char *jid;
} mdg_cli_opts;

typedef enum {
    MDG_PARSE_OK,
    MDG_PARSE_HELP,
    MDG_PARSE_ERROR
} mdg_parse_result;

static void mdg_cli_usage(FILE *out)
{
    fputs("Usage: madrigald <command> [options]\n"
          "\n"
          "Commands:\n"
          "  run --config PATH\n"
          "      Run the server in the foreground (also accepted as\n"
          "      'madrigald --config PATH').\n"
          "  bootstrap --config PATH --jid JID\n"
          "      Create the first admin account in the auth database. Reads\n"
          "      the password from the first line of standard input.\n"
          "  account add --config PATH --actor JID --jid JID\n"
          "      Create an account. Reads the password from standard input.\n"
          "  account password --config PATH --actor JID --jid JID\n"
          "      Set an account password. Reads the password from standard\n"
          "      input.\n"
          "  help, --help, -h\n"
          "      Show this help text.\n"
          "\n"
          "Options:\n"
          "  --config PATH   Configuration file (domain and auth_db are\n"
          "                  required)\n"
          "  --actor JID     Bare JID of the acting admin account\n"
          "  --jid JID       Bare JID of the target account\n",
          out);
}

static void mdg_cli_err(const char *fmt, ...)
{
    va_list ap;

    fputs("madrigald: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}

static int mdg_cli_usage_error(const char *fmt, ...)
{
    va_list ap;

    fputs("madrigald: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    mdg_cli_usage(stderr);
    fflush(stderr);
    return 2;
}

static mdg_parse_result mdg_parse_options(int argc, char **argv, int start,
                                          int want_actor, int want_jid,
                                          mdg_cli_opts *opts)
{
    int i;

    memset(opts, 0, sizeof *opts);
    for (i = start; i < argc; i++) {
        const char *arg = argv[i];

        if (strcmp(arg, "--help") == 0 || strcmp(arg, "-h") == 0) {
            mdg_cli_usage(stdout);
            fflush(stdout);
            return MDG_PARSE_HELP;
        }
        if (strcmp(arg, "--config") == 0) {
            if (opts->config_path) {
                (void)mdg_cli_usage_error("duplicate option '--config'");
                return MDG_PARSE_ERROR;
            }
            if (i + 1 >= argc) {
                (void)mdg_cli_usage_error("option '--config' requires a value");
                return MDG_PARSE_ERROR;
            }
            opts->config_path = argv[++i];
        } else if (strcmp(arg, "--actor") == 0) {
            if (!want_actor) {
                (void)mdg_cli_usage_error("unknown option '--actor'");
                return MDG_PARSE_ERROR;
            }
            if (opts->actor) {
                (void)mdg_cli_usage_error("duplicate option '--actor'");
                return MDG_PARSE_ERROR;
            }
            if (i + 1 >= argc) {
                (void)mdg_cli_usage_error("option '--actor' requires a value");
                return MDG_PARSE_ERROR;
            }
            opts->actor = argv[++i];
        } else if (strcmp(arg, "--jid") == 0) {
            if (opts->jid) {
                (void)mdg_cli_usage_error("duplicate option '--jid'");
                return MDG_PARSE_ERROR;
            }
            if (i + 1 >= argc) {
                (void)mdg_cli_usage_error("option '--jid' requires a value");
                return MDG_PARSE_ERROR;
            }
            opts->jid = argv[++i];
        } else {
            (void)mdg_cli_usage_error("unknown option '%s'", arg);
            return MDG_PARSE_ERROR;
        }
    }
    if (!opts->config_path) {
        (void)mdg_cli_usage_error("missing required option '--config'");
        return MDG_PARSE_ERROR;
    }
    if (want_jid && !opts->jid) {
        (void)mdg_cli_usage_error("missing required option '--jid'");
        return MDG_PARSE_ERROR;
    }
    if (want_actor && !opts->actor) {
        (void)mdg_cli_usage_error("missing required option '--actor'");
        return MDG_PARSE_ERROR;
    }
    return MDG_PARSE_OK;
}

static void mdg_zeroize(void *buf, size_t len)
{
    volatile unsigned char *p = (volatile unsigned char *)buf;

    while (len > 0) {
        *p++ = 0;
        len--;
    }
}

static int mdg_validate_jid(const char *raw, const char *configured_domain,
                            char *canon_out, size_t canon_cap)
{
    char domain[XI_DOMAIN_BUF];
    int equal = 0;

    if (!raw || xi_jid_prepare(raw, canon_out, canon_cap, NULL, 0, domain,
                              sizeof domain) != XI_OK) {
        mdg_cli_err("invalid JID '%s'", raw ? raw : "");
        return -1;
    }
    if (xi_domain_equal(domain, configured_domain, &equal) != XI_OK ||
        !equal) {
        mdg_cli_err("JID '%s' is not in configured domain '%s'", canon_out,
                    configured_domain);
        return -1;
    }
    return 0;
}

/* Reads one password line: up to '\n' or EOF, with one trailing '\r' stripped
 * (also at end of input). Returns 0 on success, 1 for an empty password, -1
 * for a read error, -2 when the line is too long or contains a NUL byte. */
static int mdg_read_password_line(FILE *in, char *buf, size_t cap,
                                  size_t *len_out)
{
    size_t len = 0;

    *len_out = 0;
    if (!in || cap == 0) {
        return -1;
    }
    for (;;) {
        int c = fgetc(in);

        if (c == EOF) {
            if (ferror(in)) {
                return -1;
            }
            break;
        }
        if (c == '\n') {
            break;
        }
        if (c == '\0') {
            return -2;
        }
        if (len + 1 >= cap) {
            return -2;
        }
        buf[len++] = (char)c;
    }
    if (len > 0 && buf[len - 1] == '\r') {
        len--;
    }
    buf[len] = '\0';
    *len_out = len;
    return len == 0 ? 1 : 0;
}

static int mdg_run_command(mdg_command cmd, const mdg_cli_opts *opts, FILE *in)
{
    mdg_settings *settings = NULL;
    mdg_config cfg;
    char err[1024];
    xa_db *db = NULL;
    xa_error xa_err;
    xa_status xa_st;
    xi_status xi_st;
    char jid_canon[MDG_JID_MAX];
    char actor_canon[MDG_JID_MAX];
    char raw[MDG_CLI_RAW_PASSWORD_MAX];
    char prepared[MDG_RESOURCE_MAX];
    size_t raw_len = 0;
    int exit_code = 1;
    int rc;

    memset(raw, 0, sizeof raw);
    memset(prepared, 0, sizeof prepared);
    memset(jid_canon, 0, sizeof jid_canon);
    memset(actor_canon, 0, sizeof actor_canon);

    if (mdg_settings_load_file(opts->config_path, &settings, err,
                               sizeof err) != 0) {
        mdg_cli_err("%s", err);
        goto done;
    }
    if (mdg_config_resolve(settings, 0, &cfg, err, sizeof err) != 0) {
        mdg_cli_err("%s", err);
        goto done;
    }
    mdg_settings_free(settings);
    settings = NULL;

    if (mdg_auth_open(cfg.auth_db, &db, err, sizeof err) != 0) {
        mdg_cli_err("%s", err);
        goto done;
    }

    if (mdg_validate_jid(opts->jid, cfg.domain, jid_canon,
                         sizeof jid_canon) != 0) {
        goto done;
    }
    if (cmd != MDG_CMD_BOOTSTRAP &&
        mdg_validate_jid(opts->actor, cfg.domain, actor_canon,
                         sizeof actor_canon) != 0) {
        goto done;
    }

    rc = mdg_read_password_line(in, raw, sizeof raw, &raw_len);
    if (rc == 1) {
        mdg_cli_err("empty password on standard input");
        goto done;
    }
    if (rc == -2) {
        mdg_cli_err("password is too long or contains invalid characters");
        goto done;
    }
    if (rc != 0) {
        mdg_cli_err("cannot read password from standard input");
        goto done;
    }
    xi_st = xi_opaque_prepare(raw, prepared, sizeof prepared);
    mdg_zeroize(raw, sizeof raw);
    if (xi_st != XI_OK) {
        mdg_cli_err(xi_st == XI_ENOSPC ? "password is too long"
                                       : "invalid password");
        goto done;
    }

    xa_error_clear(&xa_err);
    switch (cmd) {
    case MDG_CMD_BOOTSTRAP:
        xa_st = xa_bootstrap(db, jid_canon, prepared,
                             (int64_t)xp_wall_ms(), &xa_err);
        break;
    case MDG_CMD_ACCOUNT_ADD:
        xa_st = xa_account_create(db, actor_canon, jid_canon, NULL, prepared,
                                  (int64_t)xp_wall_ms(), &xa_err);
        break;
    case MDG_CMD_ACCOUNT_PASSWORD:
        xa_st = xa_account_set_password(db, actor_canon, jid_canon, prepared,
                                        (int64_t)xp_wall_ms(), &xa_err);
        break;
    default:
        xa_st = XA_INVALID_ARGUMENT;
        break;
    }
    if (xa_st != XA_OK) {
        mdg_cli_err("%s", xa_err.detail[0] != '\0' ? xa_err.detail
                                                    : "operation failed");
        goto done;
    }

    switch (cmd) {
    case MDG_CMD_BOOTSTRAP:
        printf("bootstrapped admin account %s\n", jid_canon);
        break;
    case MDG_CMD_ACCOUNT_ADD:
        printf("created account %s\n", jid_canon);
        break;
    case MDG_CMD_ACCOUNT_PASSWORD:
        printf("updated password for %s\n", jid_canon);
        break;
    default:
        break;
    }
    fflush(stdout);
    exit_code = 0;

done:
    mdg_zeroize(raw, sizeof raw);
    mdg_zeroize(prepared, sizeof prepared);
    if (db) {
        mdg_auth_close(db);
    }
    mdg_settings_free(settings);
    return exit_code;
}

static int mdg_run_server(const mdg_cli_opts *opts)
{
    mdg_settings *settings = NULL;
    mdg_config cfg;
    char err[1024];
    xa_db *db = NULL;
    xmp_persistence *store = NULL;
    xmp_error xerr;
    mdg_server *srv = NULL;
    int code = 1;

    err[0] = '\0';
    if (mdg_settings_load_file(opts->config_path, &settings, err,
                               sizeof err) != 0) {
        mdg_cli_err("%s", err);
        goto done;
    }
    if (mdg_config_resolve(settings, 1, &cfg, err, sizeof err) != 0) {
        mdg_cli_err("%s", err);
        goto done;
    }
    mdg_settings_free(settings);
    settings = NULL;

    mdg_log_set_level(cfg.log_level);
    if (mdg_auth_open(cfg.auth_db, &db, err, sizeof err) != 0) {
        mdg_cli_err("%s", err);
        goto done;
    }
    if (mdg_auth_check_ready(db, cfg.domain, NULL, NULL, err, sizeof err) !=
        0) {
        mdg_cli_err("%s", err);
        goto done;
    }
    xmp_error_clear(&xerr);
    {
        xmp_sqlite_sync_mode sync =
            cfg.db_sync == MDG_DB_SYNC_NORMAL ? XMP_SQLITE_SYNC_NORMAL
                                              : XMP_SQLITE_SYNC_FULL;
        if (xmp_sqlite_open_with_sync(cfg.madrigal_db, sync, &store,
                                      &xerr) != XMP_OK) {
            mdg_cli_err("cannot open madrigal db '%s' (status %d)",
                        cfg.madrigal_db, (int)xerr.code);
            goto done;
        }
    }
    srv = mdg_server_create(&cfg, db, store, err, sizeof err);
    if (!srv) {
        mdg_cli_err("%s", err);
        goto done;
    }
    code = mdg_server_run(srv);
    mdg_server_destroy(srv);
    srv = NULL;

done:
    if (srv) {
        mdg_server_destroy(srv);
    }
    if (store) {
        xmp_close(store);
    }
    if (db) {
        mdg_auth_close(db);
    }
    mdg_settings_free(settings);
    return code;
}

int mdg_cli_main(int argc, char **argv, FILE *in)
{
    mdg_command cmd;
    int opt_start;
    int want_actor;
    int want_jid = 1;
    mdg_cli_opts opts;
    mdg_parse_result pr;

    if (argc < 2) {
        return mdg_cli_usage_error("missing command");
    }
    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0 ||
        strcmp(argv[1], "help") == 0) {
        if (argc != 2) {
            return mdg_cli_usage_error("unexpected argument '%s'", argv[2]);
        }
        mdg_cli_usage(stdout);
        fflush(stdout);
        return 0;
    }
    if (strcmp(argv[1], "run") == 0) {
        cmd = MDG_CMD_RUN;
        opt_start = 2;
        want_actor = 0;
        want_jid = 0;
    } else if (strcmp(argv[1], "--config") == 0) {
        cmd = MDG_CMD_RUN;
        opt_start = 1;
        want_actor = 0;
        want_jid = 0;
    } else if (strcmp(argv[1], "bootstrap") == 0) {
        cmd = MDG_CMD_BOOTSTRAP;
        opt_start = 2;
        want_actor = 0;
    } else if (strcmp(argv[1], "account") == 0) {
        if (argc < 3) {
            return mdg_cli_usage_error("missing account subcommand");
        }
        if (strcmp(argv[2], "--help") == 0 || strcmp(argv[2], "-h") == 0) {
            mdg_cli_usage(stdout);
            fflush(stdout);
            return 0;
        }
        if (strcmp(argv[2], "add") == 0) {
            cmd = MDG_CMD_ACCOUNT_ADD;
            opt_start = 3;
            want_actor = 1;
        } else if (strcmp(argv[2], "password") == 0) {
            cmd = MDG_CMD_ACCOUNT_PASSWORD;
            opt_start = 3;
            want_actor = 1;
        } else {
            return mdg_cli_usage_error("unknown account subcommand '%s'",
                                       argv[2]);
        }
    } else {
        return mdg_cli_usage_error("unknown command '%s'", argv[1]);
    }

    pr = mdg_parse_options(argc, argv, opt_start, want_actor, want_jid, &opts);
    if (pr == MDG_PARSE_HELP) {
        return 0;
    }
    if (pr == MDG_PARSE_ERROR) {
        return 2;
    }
    if (cmd == MDG_CMD_RUN) {
        return mdg_run_server(&opts);
    }
    return mdg_run_command(cmd, &opts, in);
}
