#ifndef MDG_AUTH_H
#define MDG_AUTH_H

#include "xmpp_auth.h"
#include "xmpp_auth_sqlite.h"
#include "xmpp_conn.h"

#include <stddef.h>

/* Opens (creating if needed) the auth database at path. Returns 0 on success
 * and stores the handle in *out; returns -1 on error and writes a
 * NUL-terminated message into err (when err && err_cap > 0). */
int mdg_auth_open(const char *path, xa_db **out, char *err, size_t err_cap);

/* Closes an auth database handle. Safe with NULL. */
void mdg_auth_close(xa_db *db);

/* Looks up the SCRAM verifier for a prepared localpart in domain. Returns 0
 * when a verifier was found; returns nonzero for an unknown or disabled
 * account, an unsupported mechanism, or an error. */
int mdg_auth_secret_lookup(xa_db *db, const char *domain,
                           const char *prepared_localpart, xm_sasl_mech mech,
                           xa_scram_verifier *out);

/* Injectable active-admin check used by mdg_auth_check_ready. Returns 0 and
 * sets *has_admin when the check ran. */
typedef int (*mdg_admin_check_fn)(void *ctx, xa_db *db, int *has_admin);

/* Checks that the auth database is ready for the server with the configured
 * canonical domain: a default domain exists, equals canonical_domain under
 * xi_domain_equal, and an active admin exists. Returns 0 when ready; returns
 * nonzero and writes a NUL-terminated message into err (when err &&
 * err_cap > 0) otherwise. */
int mdg_auth_check_ready(xa_db *db, const char *canonical_domain,
                         mdg_admin_check_fn admin_check, void *ctx, char *err,
                         size_t err_cap);

#endif
