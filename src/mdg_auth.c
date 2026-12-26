#include "mdg_auth.h"
#include "xmpp_i18n.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static void mdg_auth_set_err(char *err, size_t err_cap, const char *fmt, ...)
{
    va_list ap;

    if (!err || err_cap == 0) {
        return;
    }
    va_start(ap, fmt);
    vsnprintf(err, err_cap, fmt, ap);
    va_end(ap);
    err[err_cap - 1] = '\0';
}

static void mdg_auth_clear_err(char *err, size_t err_cap)
{
    if (err && err_cap > 0) {
        err[0] = '\0';
    }
}

int mdg_auth_open(const char *path, xa_db **out, char *err, size_t err_cap)
{
    xa_error xa_err;
    xa_status st;

    mdg_auth_clear_err(err, err_cap);
    if (out) {
        *out = NULL;
    }
    if (!path || path[0] == '\0' || !out) {
        mdg_auth_set_err(err, err_cap, "invalid argument");
        return -1;
    }
    xa_error_clear(&xa_err);
    st = xa_sqlite_open(path, out, &xa_err);
    if (st != XA_OK) {
        *out = NULL;
        mdg_auth_set_err(err, err_cap, "cannot open auth database '%s': %s",
                         path,
                         xa_err.detail[0] != '\0' ? xa_err.detail
                                                  : "open failed");
        return -1;
    }
    return 0;
}

void mdg_auth_close(xa_db *db)
{
    xa_close(db);
}

int mdg_auth_secret_lookup(xa_db *db, const char *domain,
                           const char *prepared_localpart, xm_sasl_mech mech,
                           xa_scram_verifier *out)
{
    xa_scram_mech xa_mech;
    xa_error xa_err;
    xa_status st;

    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof *out);
    switch (mech) {
    case XM_SASL_SCRAM_SHA_256:
        xa_mech = XA_SCRAM_SHA_256;
        break;
    case XM_SASL_SCRAM_SHA_1:
        xa_mech = XA_SCRAM_SHA_1;
        break;
    default:
        return -1;
    }
    xa_error_clear(&xa_err);
    st = xa_auth_scram_lookup(db, prepared_localpart, domain, xa_mech, out,
                              &xa_err);
    if (st != XA_OK) {
        memset(out, 0, sizeof *out);
        return -1;
    }
    return 0;
}

int mdg_auth_check_ready(xa_db *db, const char *canonical_domain,
                         mdg_admin_check_fn admin_check, void *ctx, char *err,
                         size_t err_cap)
{
    char default_domain[XI_DOMAIN_BUF];
    xa_error xa_err;
    xa_status st;
    int equal = 0;
    int has_admin = 0;

    mdg_auth_clear_err(err, err_cap);
    if (!db || !canonical_domain || canonical_domain[0] == '\0') {
        mdg_auth_set_err(err, err_cap, "invalid argument");
        return -1;
    }

    xa_error_clear(&xa_err);
    st = xa_domain_default(db, default_domain, sizeof default_domain, &xa_err);
    if (st != XA_OK) {
        mdg_auth_set_err(err, err_cap,
                         "auth database is not bootstrapped; run madrigald "
                         "bootstrap");
        return -1;
    }
    if (xi_domain_equal(canonical_domain, default_domain, &equal) != XI_OK ||
        !equal) {
        mdg_auth_set_err(err, err_cap,
                         "configured domain '%s' does not match auth database "
                         "default domain '%s'",
                         canonical_domain, default_domain);
        return -1;
    }

    if (admin_check) {
        if (admin_check(ctx, db, &has_admin) != 0) {
            has_admin = 0;
        }
    } else {
        xa_error_clear(&xa_err);
        st = xa_has_active_admin(db, &has_admin, &xa_err);
        if (st != XA_OK) {
            has_admin = 0;
        }
    }
    if (!has_admin) {
        mdg_auth_set_err(err, err_cap,
                         "auth database has no active admin; run madrigald "
                         "bootstrap");
        return -1;
    }
    return 0;
}
