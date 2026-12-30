#ifndef MDG_DELIVERY_H
#define MDG_DELIVERY_H

#include "mdg_conn.h"
#include "mdg_out.h"

#include <stddef.h>

/*
 * Delivery sink: the boundary between state-owner output (`mdg_out` items
 * carrying opaque `mdg_conn_token` values) and the transport backend.
 *
 * The direct single-thread backend implemented here maps a registered token
 * to an opaque transport handle (the server registers token -> mdg_conn *).
 * The sink never dereferences either the token or the handle; it only looks
 * up the handle and invokes the callback supplied by the transport owner in
 * the order items arrive. Unknown/stale tokens are skipped without touching
 * the state layer. A future worker/mailbox sink can implement the same
 * boundary by freezing batches instead of calling the direct callback.
 */
typedef void (*mdg_delivery_fn)(void *ctx, void *handle,
                                const sg_node *stanza);

typedef struct mdg_delivery_sink {
    void *table; /* opaque op_hashtable: token bytes -> handle bytes */
    mdg_delivery_fn deliver;
    void *ctx;
} mdg_delivery_sink;

/* Initializes a direct sink. Returns 0 on success or -1 on invalid arguments
 * or table allocation failure (sink is left zeroed). */
int mdg_delivery_sink_init(mdg_delivery_sink *sink, mdg_delivery_fn deliver,
                           void *ctx);

/* Frees the sink's mapping table and zeroes the sink. Safe with NULL. */
void mdg_delivery_sink_destroy(mdg_delivery_sink *sink);

/* Registers token -> handle. Returns 0 on success, -1 on invalid arguments
 * (NULL sink/token/handle, uninitialized sink), duplicate token or allocation
 * failure. Existing mapping is unchanged on failure. */
int mdg_delivery_sink_register(mdg_delivery_sink *sink, mdg_conn_token token,
                               void *handle);

/* Removes token. Returns 0 on success, -1 when unknown or invalid. */
int mdg_delivery_sink_unregister(mdg_delivery_sink *sink,
                                 mdg_conn_token token);

/* Looks up token. Returns 0 and stores the handle in *handle_out when found
 * (handle_out may be NULL to query existence), or -1 when unknown/invalid. */
int mdg_delivery_sink_lookup(const mdg_delivery_sink *sink,
                             mdg_conn_token token, void **handle_out);

/* Delivers one stanza to the transport handle registered for token via the
 * sink callback. Returns 0 when delivered, -1 for invalid arguments or an
 * unknown token (no callback is invoked). */
int mdg_delivery_sink_deliver(mdg_delivery_sink *sink, mdg_conn_token token,
                              const sg_node *stanza);

/* Delivers every mdg_out item in list order through the sink. Items for
 * unknown/stale tokens are skipped; remaining items are still delivered in
 * order. Returns 0 when every item was delivered or -1 if any item was
 * skipped/invalid. Does not free the out list. */
int mdg_delivery_sink_deliver_out(mdg_delivery_sink *sink,
                                  const mdg_out *out);

/* Number of registered tokens (0 for NULL/uninitialized sink). */
size_t mdg_delivery_sink_count(const mdg_delivery_sink *sink);

#endif
