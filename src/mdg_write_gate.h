#ifndef MDG_WRITE_GATE_H
#define MDG_WRITE_GATE_H

#include "mdg_async.h"
#include "mdg_async_ops.h"
#include "mdg_conn.h"
#include "mdg_registry.h"
#include "mdg_stanza.h"
#include "mdg_worker_msg.h"

#include <stddef.h>
#include <stdint.h>

/*
 * State-owner write-ordering gate (Phase 4.3 Task 2/8).
 *
 * Actions carry normalized account/room/archive keys. While no action is
 * queued, an incoming action whose keys are not blocked by any pending WRITE
 * (including expired entries whose completion has not arrived) dispatches
 * immediately, so unrelated keys proceed independently. Once an action is
 * queued, every later action is deferred (FIFO-prefix semantics), and replay
 * executes queued actions strictly in FIFO-prefix order: it stops at the first
 * head whose keys are blocked and immediately after an action submits a new
 * write. The gate stores action ownership and releases it via free_action on
 * replay, conn drop or destroy.
 *
 * Queue bound: MDG_WRITE_GATE_MAX_ACTIONS actions / MDG_WRITE_GATE_MAX_BYTES
 * bytes. Overflow fails closed: defer_conn returns nonzero (caller keeps the
 * rejected action), marks the offending conn for close once the current write
 * clears, and drops only that conn's queued actions; other queued actions
 * replay in order. Base defer (no conn) rejects the action without touching
 * the queue. A pending write with zero keys or a GLOBAL key blocks all keyed
 * mode queries (fail closed).
 */

#define MDG_WRITE_GATE_MAX_ACTIONS 256u
#define MDG_WRITE_GATE_MAX_BYTES (1024u * 1024u)

typedef struct mdg_write_gate mdg_write_gate;

/* Action callback runs on the state-owner thread during replay. Return
 * nonzero to stop replay after this action (e.g. it submitted a write); the
 * gate also stops when mdg_async_writes_pending() increased. */
typedef int (*mdg_gate_action_fn)(void *ctx, void *action,
                                  const mdg_async_pending_view *unused);

mdg_write_gate *mdg_write_gate_create(mdg_async *async);
void mdg_write_gate_destroy(mdg_write_gate *g);

/* Queues action (ownership transfers only on return 0; on failure caller
 * still owns action). bytes counts toward MDG_WRITE_GATE_MAX_BYTES. */
int mdg_write_gate_defer(mdg_write_gate *g, const mdg_async_key *keys,
                         size_t key_count, mdg_gate_action_fn fn, void *ctx,
                         void *action, void (*free_action)(void *), size_t bytes);
/* Same, attributing the action to conn for overflow fail-closed cleanup/close
 * (pass MDG_WM_CONN_NONE when not connection-attributed). */
int mdg_write_gate_defer_conn(mdg_write_gate *g, mdg_conn_id conn,
                              const mdg_async_key *keys, size_t key_count,
                              mdg_gate_action_fn fn, void *ctx, void *action,
                              void (*free_action)(void *), size_t bytes);

/* Replays FIFO-prefix while the head is unblocked (mdg_async_keys_blocked
 * false for the head's keys). Stops after an action submits a new write
 * (callback returns nonzero or pending write count increases). */
void mdg_write_gate_replay(mdg_write_gate *g);

/* True when a new action must be deferred: the gate queue is non-empty, or
 * the action's keys intersect a pending write. Direct mode never creates a
 * gate. */
int mdg_write_gate_blocked(const mdg_write_gate *g,
                           const mdg_async_key *keys, size_t key_count);

/* Drops all queued actions attributed to conn (free_action called). */
void mdg_write_gate_drop_conn(mdg_write_gate *g, mdg_conn_id conn);

/* Pops one conn marked for close after overflow cleanup (0 when none). */
int mdg_write_gate_take_close(mdg_write_gate *g, mdg_conn_id *conn_out);

size_t mdg_write_gate_count(const mdg_write_gate *g);
size_t mdg_write_gate_bytes(const mdg_write_gate *g);

/* Over-approximates ordering keys for an inbound stanza: sender account key
 * plus, when `to` parses as a local-looking full/bare JID, both account and
 * room keys for its canonically parsed bare JID (deduplicated), plus the
 * archive key for a MAM IQ carrying a direct query/metadata/prefs child in
 * urn:xmpp:mam:2. Returns the number of keys written to out (0 on invalid
 * args). */
size_t mdg_write_keys_for_stanza(const mdg_session *s, const sp_node *root,
                                 mdg_async_key out[MDG_ASYNC_MAX_KEYS]);

/* Event ordering keys: stanza/event base keys plus occupied MUC room keys for
 * session-wide close/ready/session-end (root == NULL) or global unavailable
 * presence attempts. More than MDG_ASYNC_MAX_KEYS keys collapse to a single
 * GLOBAL key. */
size_t mdg_write_keys_for_event(const struct mdg_muc *muc,
                                const mdg_session *s, const sp_node *root,
                                mdg_async_key out[MDG_ASYNC_MAX_KEYS]);

/* Bind account key: one ACCOUNT key for `<authcid>@<domain>`. Returns 0 on
 * invalid/oversize inputs. */
size_t mdg_write_keys_for_bind(const char *authcid, const char *domain,
                               mdg_async_key out[MDG_ASYNC_MAX_KEYS]);

#endif
