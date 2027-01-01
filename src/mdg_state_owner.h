#ifndef MDG_STATE_OWNER_H
#define MDG_STATE_OWNER_H

#include "mdg_delivery.h"
#include "mdg_out.h"
#include "mdg_worker.h"
#include "mdg_worker_msg.h"

#include <stdint.h>

typedef struct mdg_state_owner mdg_state_owner;

/* Invoked on the state-owner thread for each valid worker -> state message.
 * msg is valid only for the call; the state owner destroys its arena after
 * the callback returns, unless the callback transfers ownership to itself with
 * mdg_state_owner_take_event_arena() (used by the write-ordering gate to defer
 * the complete arena without copying). */
typedef void (*mdg_state_event_fn)(void *ctx, mdg_state_owner *owner,
                                   uint32_t worker_index, const mdg_wm *msg);

/* Inside an on_event callback: takes ownership of the current event's arena
 * (whose root remains the mdg_wm message) and returns it; the state owner will
 * not destroy it. Returns NULL outside the callback or if already taken. The
 * caller must later destroy it with rq_arena_destroy(). */
struct rq_arena *mdg_state_owner_take_event_arena(mdg_state_owner *owner);
typedef void (*mdg_state_tick_fn)(void *ctx, mdg_state_owner *owner);

/* Creates the state owner/control loop and worker slot table. worker_count
 * must be 1..MDG_DELIVERY_MAX_WORKERS. xp_io_global_init/rq_global_init must
 * already have been called once by the process owner. */
mdg_state_owner *mdg_state_owner_create(uint32_t worker_count,
                                        mdg_state_event_fn on_event,
                                        void *ctx);
void mdg_state_owner_destroy(mdg_state_owner *owner);

xp_io *mdg_state_owner_loop(const mdg_state_owner *owner);

/* Installs SIGINT/SIGTERM (POSIX) or console-control (Windows) handling on
 * the single state-owner/control loop. Only server mode should call this. */
int mdg_state_owner_install_stop_handler(mdg_state_owner *owner);

/* Registers a worker before mdg_state_owner_run. index must match
 * mdg_worker_index(worker) and be < worker_count. */
int mdg_state_owner_add_worker(mdg_state_owner *owner, uint32_t index,
                               mdg_worker *worker);

/* Runs the wakeable state-owner loop on the calling thread until stopped via
 * the installed stop handler or mdg_state_owner_request_stop(). Drains every
 * worker -> state ring after every wake and once more before returning. */
int mdg_state_owner_run(mdg_state_owner *owner);

/* Cross-thread safe stop request: sets a mutex-protected flag and calls
 * xp_io_wake (the only cross-thread xp_io call); the state-owner thread calls
 * xp_io_stop locally. */
void mdg_state_owner_request_stop(mdg_state_owner *owner);

/* Drains every worker -> state ring now (state-owner thread only). Callable
 * after workers are joined to release final close-event arenas. */
void mdg_state_owner_drain(mdg_state_owner *owner);

/* State-owner-thread producers. send_delivery retains shared on success (the
 * worker message owns that ref until the worker releases it). */
int mdg_state_owner_send_delivery(mdg_state_owner *owner,
                                  uint32_t worker_index, rq_shared *shared,
                                  uint32_t items_off, uint32_t items_count);
int mdg_state_owner_send_close(mdg_state_owner *owner,
                               uint32_t worker_index, mdg_conn_id conn_id,
                               mdg_wm_close_reason reason);
int mdg_state_owner_broadcast_stop(mdg_state_owner *owner,
                                   mdg_wm_stop_reason reason);

/* Builds one frozen delivery batch from out using route(ctx, token, ...) and
 * queues per-worker MDG_WM_DELIVERY messages. Stale/unknown tokens (route
 * returns 0) are dropped. Returns 0 when every non-empty worker slice was
 * queued, -1 on build failure or any full ring (validly queued slices still
 * proceed and their refs stay with the messages). */
int mdg_state_owner_queue_out(mdg_state_owner *owner, const mdg_out *out,
                              mdg_delivery_route_fn route, void *ctx);

/* Pending delivery queue: mdg_state_owner_queue_out never blocks or drops a
 * slice on a full worker ring. Slices that cannot be posted immediately are
 * retained in a per-worker FIFO pending queue (with a retained shared ref) and
 * retried by mdg_state_owner_flush_pending, on every state-loop iteration and
 * with a bounded state-loop timeout while anything is pending. */
int mdg_state_owner_flush_pending(mdg_state_owner *owner);
size_t mdg_state_owner_pending_items(const mdg_state_owner *owner,
                                     uint32_t worker_index);
int mdg_state_owner_has_pending(const mdg_state_owner *owner);

/* Optional per-iteration state-loop tick callback and bounded timeout (ms;
 * 0 disables the tick timeout). */
void mdg_state_owner_set_tick(mdg_state_owner *owner, mdg_state_tick_fn tick,
                              void *ctx);
void mdg_state_owner_set_tick_ms(mdg_state_owner *owner, unsigned tick_ms);

/* State-owner connection ownership table (worker_index + opaque user pointer,
 * e.g. the state-owned mdg_session *). In worker mode the opaque session conn
 * token is the connection id cast to mdg_conn_token; route_token maps such
 * tokens back to (conn_id, worker) for delivery batches. All calls are made
 * on the state-owner thread. */
int mdg_state_owner_conn_register(mdg_state_owner *owner,
                                  uint32_t worker_index, mdg_conn_id conn,
                                  void *user);
int mdg_state_owner_conn_set_user(mdg_state_owner *owner, mdg_conn_id conn,
                                  void *user);
int mdg_state_owner_conn_unregister(mdg_state_owner *owner,
                                    mdg_conn_id conn);
int mdg_state_owner_conn_lookup(const mdg_state_owner *owner,
                                mdg_conn_id conn, uint32_t *worker_out,
                                void **user_out);
/* Visits each registered connection entry. The callback must not mutate the
 * table; a nonzero return stops the walk and is returned to the caller. */
typedef int (*mdg_state_conn_visit_fn)(void *ctx, mdg_conn_id conn,
                                       uint32_t worker_index, void *user);
int mdg_state_owner_visit_conns(const mdg_state_owner *owner,
                                mdg_state_conn_visit_fn fn, void *ctx);
int mdg_state_owner_route_token(void *ctx, mdg_conn_token token,
                                mdg_conn_id *conn_out, uint32_t *worker_out);
/* mdg_state_owner_queue_out using mdg_state_owner_route_token as the route. */
int mdg_state_owner_queue_out_routed(mdg_state_owner *owner,
                                     const mdg_out *out);
/* Routes a single non-owning stanza tree to the worker owning token. */
int mdg_state_owner_queue_stanza_routed(mdg_state_owner *owner,
                                        mdg_conn_token token,
                                        const sg_node *stanza);

#endif
