#ifndef MDG_TEST_TEMPLATE_H
#define MDG_TEST_TEMPLATE_H

#include "xmpp_auth.h"

typedef int (*mdg_test_seed_fn)(xa_db *db, void *ctx);

/* Builds (once per process per key) an auth DB template by opening a fresh DB
 * via mdg_auth_open, calling seed(db, ctx), and closing it cleanly; copies the
 * template file to dest_path. Returns 0 on success, -1 on failure. */
int mdg_test_template_auth_copy(const char *key, const char *dest_path,
                                mdg_test_seed_fn seed, void *ctx);

/* Builds (once per process per key) an empty migrated persistence DB template
 * via xmp_sqlite_open, closes it cleanly, and copies it to dest_path. */
int mdg_test_template_persistence_copy(const char *key, const char *dest_path);

#endif
