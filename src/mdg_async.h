#ifndef MDG_ASYNC_H
#define MDG_ASYNC_H

#include "mdg_conn.h"
#include "mdg_out.h"
#include "mdg_worker_msg.h"
#include "xmpp_persistence.h"

#include <stddef.h>
#include <stdint.h>

struct xp_io;
typedef struct xp_io xp_io;

/*
 * Internal async DB service glue for madrigal's state-owner mode (Phase 4.2).
 *
 * Owned and used only by the state-owner thread except for the persistence
 * service's own reader thread, which runs mdg_async_exec() and calls the
 * completion wake callback (xp_io_wake on the state-owner loop). One service
 * consumer is registered per server; all submissions are XMP_ASYNC_OP_READ.
 *
 * Transitional invariant (until Phase 4.3 migrates writes): the async service
 * writer thread is idle and never receives a write request, so it never calls
 * xmp_write_begin/commit/rollback or touches the writer connection. Existing
 * synchronous writes still run on the state-owner thread through the
 * persistence handle (serialized by the persistence impl mutex). Never submit
 * an async WRITE while synchronous writes may use the same handle; with the
 * service writer thread idle there is no concurrent writer-connection access.
 *
 * Pending-operation table: keyed by unique monotonic completion token on the
 * state-owner side; entries snapshot opaque conn id, session serial, bare/full
 * JIDs and a heap deep copy of the original inbound root (for error payload
 * echo). No mdg_session pointer is retained across the async gap; completion
 * validation resolves the opaque conn id and compares the live session serial
 * and full JID before touching any state.
 *
 * Per-connection ordering rule: while a connection has a pending async read
 * or deferred stanzas, later inbound stanzas for that connection are deep
 * copied into a bounded per-connection FIFO and not dispatched until the
 * pending operation completes (or times out). Completion output is queued
 * before the deferred stanzas replay, so responses on one connection are
 * emitted in exact request arrival order; other connections are never
 * blocked.
 */

#define MDG_ASYNC_PENDING_TIMEOUT_MS 10000u
#define MDG_ASYNC_ROSTER_RESPONSE_CAP (128u * 1024u)
#define MDG_ASYNC_ROSTER_FLAG_OVER_BUDGET 0x1u
#define MDG_ASYNC_DEFER_MAX_STANZAS 64u
#define MDG_ASYNC_DEFER_MAX_BYTES (512u * 1024u)

typedef struct mdg_async mdg_async;

typedef struct mdg_async_callbacks {
    void *ctx;
    /* Returns nonzero when opaque conn still maps to a current active session
     * with matching serial and full JID snapshot. */
    int (*conn_current)(void *ctx, mdg_conn_id conn, uint64_t session_serial,
                        const char *full);
    /* Replays one deferred inbound stanza on the state-owner thread. Returns
     * 1 if dispatch submitted a new async operation (pause replay), 0 when it
     * completed synchronously, <0 on error. */
    int (*replay_stanza)(void *ctx, mdg_conn_id conn,
                         const struct sp_node *root);
    /* Delivers one completion output through the frozen delivery path. */
    void (*deliver_out)(void *ctx, const mdg_out *out);
} mdg_async_callbacks;

typedef struct {
    uint32_t kind;
    uint32_t item_count;
    uint32_t flags;
    uint32_t reserved;
} mdg_async_roster_resp_hdr;

typedef struct {
    xmp_roster_items items;
    char **group_pool;
    int over_budget;
} mdg_async_roster_decoded;

/* Creates the async service + consumer and the state-owner pending/deferred
 * tables. state_loop must stay alive until after mdg_async_destroy(). */
mdg_async *mdg_async_create(xp_io *state_loop, xmp_persistence *store,
                            const mdg_async_callbacks *callbacks);

/* Shuts down/destroys the service (joins reader threads, releases completion
 * arenas and pending/deferred clones). Never emits cancellation responses. */
void mdg_async_destroy(mdg_async *a);

/* State-owner loop: drains completions, runs continuations/replay and expires
 * timed-out pending operations. */
void mdg_async_poll(mdg_async *a);

/* Milliseconds until the next pending deadline (0 when none). */
unsigned mdg_async_next_timeout_ms(const mdg_async *a);

/* Nonzero when conn has a pending async op or deferred stanzas. */
int mdg_async_conn_busy(const mdg_async *a, mdg_conn_id conn);

/* Submits a roster get read for conn. Returns 1 when submitted (pending entry
 * created), 0 when not submitted (caller falls back to the synchronous path).
 * root is deep-copied for error echo; session identity fields are snapshotted. */
int mdg_async_submit_roster_get(mdg_async *a, mdg_conn_id conn,
                                uint64_t session_serial,
                                const char *sender_bare,
                                const char *sender_full,
                                const struct sp_node *root);

/* Clones and queues one inbound stanza behind the connection's pending async
 * op. Returns 0, or -1 on invalid argument/OOM/queue bound exceeded. */
int mdg_async_defer_stanza(mdg_async *a, mdg_conn_id conn,
                           const struct sp_node *root);

/* Drops pending entries and deferred stanzas for conn (session close,
 * supersede/rebind). A late completion for a dropped token is ignored. */
void mdg_async_conn_dropped(mdg_async *a, mdg_conn_id conn);

size_t mdg_async_pending_count(const mdg_async *a);
size_t mdg_async_deferred_count(const mdg_async *a, mdg_conn_id conn);

/* Roster-get response codec (internal, also unit-tested). Payload carries
 * length-prefixed NUL-terminated item/group strings bounded by the caller's
 * response capacity; over-budget rosters encode as a header-only marker
 * (flag MDG_ASYNC_ROSTER_FLAG_OVER_BUDGET). */
size_t mdg_async_roster_payload_size(const xmp_roster_items *items,
                                     int *over_budget);
int mdg_async_roster_pack(void *buf, size_t cap, const xmp_roster_items *items,
                          size_t *out_len);
int mdg_async_roster_unpack(const void *payload, size_t len,
                            mdg_async_roster_decoded *out);
void mdg_async_roster_decoded_free(mdg_async_roster_decoded *dec);

/* Test-only hooks (defined only when madrigal_core is built with
 * MDG_TEST_HOOKS). Add a pending roster get without submitting to the
 * service, feed a synthetic completion, expire pending deadlines, override
 * timeout. */
uint64_t mdg_async_test_add_roster_pending(mdg_async *a, mdg_conn_id conn,
                                           uint64_t session_serial,
                                           const char *sender_bare,
                                           const char *sender_full,
                                           const struct sp_node *root);
void mdg_async_test_complete(mdg_async *a, uint64_t token, xmp_status status,
                             const xmp_error *err, const void *payload,
                             size_t len);
void mdg_async_test_expire_pending(mdg_async *a);
void mdg_async_test_set_timeout_ms(mdg_async *a, unsigned timeout_ms);

#endif
