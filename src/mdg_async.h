#ifndef MDG_ASYNC_H
#define MDG_ASYNC_H

#include "mdg_async_ops.h"
#include "mdg_conn.h"
#include "mdg_out.h"
#include "mdg_registry.h"
#include "mdg_roster_async.h"
#include "mdg_worker_msg.h"
#include "xmpp_persistence.h"

#include <stddef.h>
#include <stdint.h>

struct xp_io;
typedef struct xp_io xp_io;
struct mdg_presence;
struct mdg_roster;
struct mdg_message;
struct mdg_muc;

/*
 * Internal async DB service glue for madrigal's state-owner mode.
 *
 * Owned and used only by the state-owner thread except for the persistence
 * service executor thread(s), which run the descriptor exec callback and call
 * the completion wake callback (xp_io_wake on the state-owner loop). One
 * service consumer is registered per server in worker/mailbox mode.
 *
 * Task 4.3 Task 1: generic op-descriptor/pending framework. Requests carry a
 * generic envelope followed by a handler payload bounded by the descriptor's
 * request_cap; responses are bounded by response_cap. Pending entries store the
 * descriptor, opaque conn id + session serial + bare/full snapshot, cloned root
 * stanza, optional ordering keys, op_ctx/free callback, lifecycle flags
 * (expired/detached) and deadline. No mdg_session/state pointer crosses the
 * async gap.
 *
 * Lifecycle: read ops (e.g. roster get) drop on timeout/close as in Phase 4.2.
 * Write ops keep their pending entry, keys and op_ctx from submission through
 * completion-continuation: timeout marks expired and calls on_timeout once
 * (unless timeout_enabled == 0), close/supersede marks detached and drops
 * deferred stanzas, and the later completion still runs continue_completion
 * with reply_allowed == 0 before removing the entry/freeing op_ctx/releasing
 * keys. Unknown/duplicate/late completion tokens are ignored.
 *
 * Final worker-mode write contract (Phase 4.3 Task 8): every persistence
 * write in production worker mode is submitted as an async WRITE on the
 * service writer thread. The state-owner write gate orders those writes by
 * account/room/archive key intersection (FIFO-prefix replay, fail-closed
 * GLOBAL), and handlers never run a synchronous write concurrently with a
 * pending async write. Direct workers=1 mode remains fully synchronous and
 * never submits async work.
 *
 * Per-connection ordering rule: while a connection has a pending async op or
 * deferred stanzas, later inbound stanzas for that connection are deep copied
 * into a bounded per-connection FIFO and not dispatched until the pending
 * operation completes (or a read times out). Completion output is queued
 * before deferred replay; other connections are never blocked.
 */

#define MDG_ASYNC_PENDING_TIMEOUT_MS 10000u
#define MDG_ASYNC_DEFER_MAX_STANZAS 64u
#define MDG_ASYNC_DEFER_MAX_BYTES (512u * 1024u)

/* M7 sync-write tripwire: test builds count synchronous handler writes; all
 * production builds compile to a no-op. */
#ifdef MDG_TEST_HOOKS
#define MDG_NOTE_SYNC_WRITE() mdg_async_test_note_sync_write()
#else
#define MDG_NOTE_SYNC_WRITE() ((void)0)
#endif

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
    /* Appends roster pushes for owner_bare to out on the state-owner thread,
     * skipping exclude_conn when not MDG_WM_CONN_NONE. Optional (may be NULL). */
    int (*roster_push)(void *ctx, const char *owner_bare,
                       const xmp_roster_item *item,
                       mdg_conn_id exclude_conn, mdg_out *out);
    /* Server presence/roster objects for presence/remove continuations and
     * state-owner prechecks. Optional (may be NULL in pure async unit tests). */
    struct mdg_presence *(*presence)(void *ctx);
    struct mdg_roster *(*roster)(void *ctx);
    struct mdg_message *(*messages)(void *ctx);
    /* MUC state on the state owner (optional/NULL in pure async unit tests). */
    struct mdg_muc *(*muc)(void *ctx);
    /* Resolves the current live session for an async continuation. */
    mdg_session *(*session_current)(void *ctx, mdg_conn_id conn,
                                    uint64_t session_serial,
                                    const char *full);
    /* Session leave-chain completion notification (optional; no-op until the
     * M6 deferred session release path). */
    void (*session_leave_done)(void *ctx, mdg_conn_id conn,
                               uint64_t session_serial, const char *full);
    /* State-owner update after an async offline-take completion: add the
     * session to the worker drain pull list when has_more && current &&
     * available, otherwise remove it. Optional (may be NULL in unit tests). */
    int (*offline_drain_update)(void *ctx, mdg_conn_id conn,
                                uint64_t session_serial, const char *bare,
                                const char *full, int has_more);
} mdg_async_callbacks;

/* Creates the async service + consumer and the state-owner pending/deferred
 * tables. state_loop must stay alive until after mdg_async_destroy(). */
mdg_async *mdg_async_create(xp_io *state_loop, xmp_persistence *store,
                            const mdg_async_callbacks *callbacks);

/* Shuts down/destroys the service (joins executor threads, releases completion
 * arenas), frees all pending entries/op contexts and deferred clones without
 * emitting replies. */
void mdg_async_destroy(mdg_async *a);

/* State-owner loop: drains completions, runs continuations/replay and expires
 * timed-out pending operations. */
void mdg_async_poll(mdg_async *a);

/* Milliseconds until the next pending deadline (0 when none; expired write
 * entries and timeout_enabled == 0 entries are ignored). */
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

/* Session close/supersede/rebind: reads are dropped; writes are marked
 * detached and kept until completion; deferred stanzas for conn are dropped.
 * Late completions for dropped read tokens are ignored. */
void mdg_async_conn_dropped(mdg_async *a, mdg_conn_id conn);

/* Completion-continuation delivery hook (state-owner thread). */
void mdg_async_deliver_out(mdg_async *a, const mdg_out *out);

/* Completion-continuation roster push hook (state-owner thread). Returns 0
 * even when no callback is installed (no pushes). */
int mdg_async_push_roster(mdg_async *a, const char *owner_bare,
                          const xmp_roster_item *item,
                          mdg_conn_id exclude_conn, mdg_out *out);
struct mdg_presence *mdg_async_presence(mdg_async *a);
struct mdg_roster *mdg_async_roster(mdg_async *a);
struct mdg_message *mdg_async_messages(mdg_async *a);
struct mdg_muc *mdg_async_muc(mdg_async *a);
mdg_session *mdg_async_session_current(mdg_async *a, mdg_conn_id conn,
                                       uint64_t session_serial,
                                       const char *full);
void mdg_async_session_leave_done(mdg_async *a, mdg_conn_id conn,
                                  uint64_t session_serial, const char *full);
xmp_persistence *mdg_async_store(const mdg_async *a);
int mdg_async_offline_drain_update(mdg_async *a, mdg_conn_id conn,
                                   uint64_t session_serial, const char *bare,
                                   const char *full, int has_more);

size_t mdg_async_pending_count(const mdg_async *a);
size_t mdg_async_deferred_count(const mdg_async *a, mdg_conn_id conn);

/* Test-only hooks (defined only when madrigal_core is built with
 * MDG_TEST_HOOKS). Add a pending roster get/generic op without submitting to
 * the service, feed a synthetic completion, expire pending deadlines, override
 * timeout, or use the file gate hook. */
uint64_t mdg_async_test_add_roster_pending(mdg_async *a, mdg_conn_id conn,
                                           uint64_t session_serial,
                                           const char *sender_bare,
                                           const char *sender_full,
                                           const struct sp_node *root);
uint64_t mdg_async_test_add_pending(
    mdg_async *a, const mdg_async_op_desc *desc, mdg_conn_id conn,
    uint64_t session_serial, const char *sender_bare, const char *sender_full,
    const struct sp_node *root, const mdg_async_key *keys, size_t key_count,
    void *op_ctx, void (*free_op_ctx)(void *));
void mdg_async_test_complete(mdg_async *a, uint64_t token, xmp_status status,
                             const xmp_error *err, const void *payload,
                             size_t len);
void mdg_async_test_expire_pending(mdg_async *a);
void mdg_async_test_set_timeout_ms(mdg_async *a, unsigned timeout_ms);
int mdg_async_test_gate(void);
int mdg_async_test_gate_op(const char *op_name);
void mdg_async_test_fail_next_submit(int count);
void mdg_async_test_note_sync_write(void);
size_t mdg_async_test_sync_write_count(void);
void mdg_async_test_reset_sync_write_count(void);
int mdg_async_test_submit_write(mdg_async *a, mdg_conn_id conn,
                                uint64_t session_serial,
                                const char *sender_bare,
                                const char *sender_full,
                                const struct sp_node *root);
struct rq_arena;
struct sg_node;
struct sg_node *mdg_async_test_build_write_result_a(
    struct rq_arena *arena, const struct sp_node *root, const char *from,
    const char *to);

#endif
