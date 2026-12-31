#ifndef MDG_ACCEPTOR_H
#define MDG_ACCEPTOR_H

#include "mdg_worker.h"
#include "xmpp_io.h"

#include <stddef.h>
#include <stdint.h>

typedef struct mdg_acceptor mdg_acceptor;

#define MDG_ACCEPTOR_MAX_SOCKS 8u

/* Binds the raw listener socket(s) for worker/mailbox mode (one dedicated
 * acceptor thread hands each accepted raw socket to a worker via
 * MDG_WM_CONN_OPEN + mdg_worker_post_open; the worker adopts it on its own
 * xp_io loop with xp_io_adopt_stream). host follows config listen syntax
 * ("*" = wildcard IPv4+IPv6); port 0 picks an ephemeral shared port. Returns
 * NULL on failure and writes a NUL-terminated error into err. */
mdg_acceptor *mdg_acceptor_create(const char *host, unsigned port, int backlog,
                                  mdg_worker **workers, uint32_t worker_count,
                                  char *err, size_t err_cap);
void mdg_acceptor_destroy(mdg_acceptor *a);

/* Starts the acceptor thread. Workers must already be created (their rings
 * and wake loops live); they may be started before or after this call. */
int mdg_acceptor_start(mdg_acceptor *a);

/* Stops/joins the acceptor thread (if running) and closes listener sockets.
 * Call before stopping/joining workers so no producer wakes a destroyed loop.
 * Idempotent. */
void mdg_acceptor_stop_join(mdg_acceptor *a);

size_t mdg_acceptor_address_count(const mdg_acceptor *a);
int mdg_acceptor_address(const mdg_acceptor *a, size_t index,
                         xp_io_address *out);

#endif
