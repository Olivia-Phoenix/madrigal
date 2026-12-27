#ifndef MDG_SERVER_H
#define MDG_SERVER_H

#include "mdg_settings.h"
#include "xmpp_auth.h"
#include "xmpp_persistence.h"

#include <stddef.h>

typedef struct mdg_server mdg_server;

/* Loads TLS material, creates the proactor, installs the stop handler, binds
 * the configured listener and starts accepting: one "listening on <host>:<port>"
 * log line per bound address. Returns NULL on failure and writes a
 * NUL-terminated message into err (when err && err_cap > 0). db and store are
 * borrowed and must stay open until mdg_server_destroy returns. */
mdg_server *mdg_server_create(const mdg_config *cfg, xa_db *db,
                              xmp_persistence *store, char *err,
                              size_t err_cap);

/* Runs the single-threaded loop until stopped, closes the listener and every
 * connection, drains until all stream close completions arrive or a 2 s
 * deadline expires (then force-closes the rest), and returns 0 on a clean
 * shutdown or 1 when the proactor reported an unrecoverable error. */
int mdg_server_run(mdg_server *srv);

/* Frees all server resources. Safe with NULL and after mdg_server_run. */
void mdg_server_destroy(mdg_server *srv);

#endif
