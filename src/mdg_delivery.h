#ifndef MDG_DELIVERY_H
#define MDG_DELIVERY_H

#include "mdg_conn.h"
#include "mdg_out.h"
#include "mdg_worker_msg.h"

#include <stddef.h>

#define MDG_DELIVERY_MAX_WORKERS 64u

struct rq_shared;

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

/* ---- frozen state-owner delivery batches (Phase 3 mailbox mode) --------
 *
 * The state owner converts one mdg_out list into a single frozen rq_shared
 * arena containing per-worker slices of copied sg_node trees and opaque
 * connection ids. Each target worker gets an MDG_WM_DELIVERY message (with its
 * own retained shared ref) carrying its slice offset/count; workers serialize
 * and release. The builder keeps the initial shared ref until
 * mdg_delivery_batch_release(). */

typedef int (*mdg_delivery_route_fn)(void *ctx, mdg_conn_token token,
                                     mdg_conn_id *conn_out,
                                     uint32_t *worker_out);

typedef struct mdg_delivery_slice {
    uint32_t items_off;   /* byte offset from rq_shared_root(shared) */
    uint32_t items_count;
} mdg_delivery_slice;

typedef struct mdg_delivery_batch {
    struct rq_shared *shared; /* NULL when total_items == 0 */
    uint32_t worker_count;
    uint32_t total_items;
    mdg_delivery_slice slices[MDG_DELIVERY_MAX_WORKERS];
} mdg_delivery_batch;

/* Builds one frozen delivery batch from out. route(ctx, item.conn, &conn_id,
 * &worker) returns 1 for an active target, 0 to drop a stale/unknown token,
 * or -1 to fail the whole build (route may be called more than once per item
 * and must be deterministic). Only items whose worker is < worker_count and
 * conn_id != 0 are retained; stale items are dropped. Item order within each
 * worker slice follows out order. On failure batch is zeroed (no shared ref)
 * and -1 is returned. On success with no routable items returns 0 with
 * batch->shared == NULL and total_items == 0. */
int mdg_delivery_batch_build(const mdg_out *out, uint32_t worker_count,
                             mdg_delivery_route_fn route, void *ctx,
                             mdg_delivery_batch *batch);

/* Releases the batch's initial shared reference and zeroes the batch. Safe
 * with NULL and repeated calls. Does not touch queued MDG_WM_DELIVERY refs. */
void mdg_delivery_batch_release(mdg_delivery_batch *batch);

#endif
