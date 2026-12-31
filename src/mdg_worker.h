#ifndef MDG_WORKER_H
#define MDG_WORKER_H

#include "mdg_worker_msg.h"
#include "regionq.h"

#include <stddef.h>
#include <stdint.h>

struct rq_shared;
struct xa_db;
typedef struct xp_io xp_io;
struct xm_tls;
struct xm_rng;

/* Plain-ring mailbox capacities per producer -> consumer direction. */
#define MDG_WORKER_MAILBOX_CAP 64u
#define MDG_WORKER_BIND_TIMEOUT_DEFAULT_MS 2000u

typedef struct mdg_worker mdg_worker;

/* Delivery callback invoked on the worker thread after the worker serializes
 * an active delivery item. xml/len are valid only for the call. */
typedef void (*mdg_worker_delivery_fn)(void *ctx, uint32_t worker_index,
                                       mdg_conn_id conn_id,
                                       const unsigned char *xml, size_t len);

typedef struct mdg_worker_stats {
    uint64_t opens_processed;
    uint64_t adopted;
    uint64_t closed;
    uint64_t close_events_sent;
    uint64_t stale_dropped;
    uint64_t delivered;
    uint64_t serialize_errors;
    uint64_t delivery_errors;
    uint64_t control_messages;
    uint64_t bind_requests;
    uint64_t bind_timeouts;
    uint64_t bind_stale_replies;
    uint64_t stanzas_forwarded;
    uint64_t stanza_errors;
} mdg_worker_stats;

/* Creates a worker with its own xp_io loop and plain SPSC mailbox rings:
 *   acceptor -> worker : MDG_WM_CONN_OPEN (rq_handoff)
 *   state    -> worker : MDG_WM_DELIVERY / CONN_CLOSE / STOP (rq_handoff)
 *   worker   -> state  : MDG_WM_CONN_CLOSE events (rq_handoff + wake state_loop)
 * The worker never accesses madrigal state structures; state_loop must be a
 * live xp_io loop owned by the state owner. The loop is created here but used
 * exclusively by the worker thread after mdg_worker_start(). */
mdg_worker *mdg_worker_create(uint32_t index, xp_io *state_loop,
                              mdg_worker_delivery_fn on_delivery,
                              void *delivery_ctx);
/* Enables the real XM transport on this worker's connections: shared
 * immutable TLS/RNG, domain, and the thread-safe xa_db used for SCRAM lookup.
 * Pointers are borrowed and must outlive the worker. Call before start. */
int mdg_worker_configure_xm(mdg_worker *w, struct xa_db *auth_db,
                            const char *domain, struct xm_tls *tls,
                            struct xm_rng *rng);
/* Sets the bounded bind wait timeout (default 2000 ms). Call before start. */
void mdg_worker_set_bind_timeout_ms(mdg_worker *w, unsigned timeout_ms);
void mdg_worker_destroy(mdg_worker *w);

/* Starts/joins the worker thread. Call start once; join after STOP has been
 * posted (or the worker has otherwise finished). */
int mdg_worker_start(mdg_worker *w);
void mdg_worker_join(mdg_worker *w);

uint32_t mdg_worker_index(const mdg_worker *w);

/* Acceptor-side producer (single producer): hands an accepted raw socket to
 * the worker via a CONN_OPEN arena and wakes its loop. Returns 0 on success;
 * -1 on invalid arguments/allocation/ring full (the socket remains caller-owned
 * on failure, and is owned by the worker message on success). */
int mdg_worker_post_open(mdg_worker *w, mdg_conn_id conn_id, intptr_t sock);

/* State-owner-side producer (single producer on the state thread): queues
 * control/delivery messages and wakes the worker. post_delivery retains
 * shared on success (owned by the message until the worker releases it); on
 * failure no reference is taken. */
int mdg_worker_post_stop(mdg_worker *w, mdg_wm_stop_reason reason);
int mdg_worker_post_close(mdg_worker *w, mdg_conn_id conn_id,
                          mdg_wm_close_reason reason);
int mdg_worker_post_drain_start(mdg_worker *w, mdg_conn_id conn_id);
int mdg_worker_post_delivery(mdg_worker *w, struct rq_shared *shared,
                             uint32_t items_off, uint32_t items_count);
/* State-owner -> worker bind response on the dedicated wakeable wait ring.
 * Non-blocking (never waits for the worker): returns -1 on invalid/full ring.
 * The response echoes request_id and conn_id; stale/out-of-order responses are
 * skipped by the worker bind wait and counted in bind_stale_replies. */
int mdg_worker_post_bind_resp(mdg_worker *w, mdg_conn_id conn_id,
                              mdg_wm_bind_status status, const char *jid,
                              uint32_t request_id);

/* Worker-side bind round trip used by the XmppConnection bind callback (also
 * directly testable): sends MDG_WM_BIND_REQ with a fresh request id on the
 * worker->state ring, then waits with a bounded timeout on the dedicated bind
 * response ring for a matching (worker, conn, request_id) response. Reports
 * timeout/stale counters and copies the bound JID for OK. */
mdg_wm_bind_status mdg_worker_bind_request(mdg_worker *w, mdg_conn_id conn_id,
                                            const char *authcid,
                                            const char *resource,
                                            char *jid_out, size_t jid_cap);

/* State-owner-side consumer of the worker -> state ring. Returns an owned
 * arena whose root is the message (NULL when empty). */
rq_arena *mdg_worker_take_state_arena(mdg_worker *w);

void mdg_worker_get_stats(mdg_worker *w, mdg_worker_stats *out);

/* Test-only consumer pause: while paused the worker thread sleeps in its loop
 * without draining mailboxes or driving its xp_io loop. Used by backpressure
 * tests; defined by madrigal_core only when built with MDG_TEST_HOOKS and
 * absent from production builds. */
void mdg_worker_test_set_paused(mdg_worker *w, int paused);

#endif
