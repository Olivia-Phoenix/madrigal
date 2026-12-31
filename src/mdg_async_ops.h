#ifndef MDG_ASYNC_OPS_H
#define MDG_ASYNC_OPS_H

#include "mdg_conn.h"
#include "mdg_settings.h"
#include "mdg_worker_msg.h"
#include "xmpp_persistence.h"
#include "xmpp_persistence_async.h"

#include <stddef.h>
#include <stdint.h>

/*
 * Shared operation-descriptor types for the generic state-owner async DB
 * framework (Phase 4.3 Task 1).
 *
 * Requests carry a small generic envelope (kind + reserved fields + payload
 * length) followed by the handler-specific payload bounded by the descriptor's
 * request_cap. Responses are handler-specific payloads bounded by
 * response_cap. Pending entries live only on the state-owner thread and keep
 * opaque conn/session snapshots, optional ordering keys, op_ctx (with a free
 * callback) and a cloned root stanza; no mdg_session/room pointers cross the
 * async gap.
 */

struct sp_node;
typedef struct mdg_async mdg_async;

typedef enum {
    MDG_ASYNC_KIND_ROSTER_GET = 1,
    MDG_ASYNC_KIND_MAM_PREFS_SET,
    MDG_ASYNC_KIND_ROSTER_SET,
    MDG_ASYNC_KIND_PRESENCE_SUB,
    MDG_ASYNC_KIND_MESSAGE_ARCHIVE,
    MDG_ASYNC_KIND_MESSAGE_OFFLINE_TAKE,
    MDG_ASYNC_KIND_MUC_CONFIG,
    MDG_ASYNC_KIND_MUC_ARCHIVE,
    MDG_ASYNC_KIND_MUC_LEAVE_BG,
    MDG_ASYNC_KIND_MUC_SWEEP,
#ifdef MDG_TEST_HOOKS
    MDG_ASYNC_KIND_TEST_WRITE = 1000
#endif
} mdg_async_kind;

#define MDG_ASYNC_KEY_GLOBAL 0u
#define MDG_ASYNC_KEY_ACCOUNT 1u
#define MDG_ASYNC_KEY_ROOM 2u
#define MDG_ASYNC_KEY_ARCHIVE 3u
#define MDG_ASYNC_MAX_KEYS 4u

typedef struct {
    uint8_t kind; /* MDG_ASYNC_KEY_GLOBAL/ACCOUNT/ROOM/ARCHIVE */
    uint16_t len; /* strlen(value); 0 for GLOBAL and ARCHIVE */
    char value[MDG_JID_MAX];
} mdg_async_key;

/* Validates key kind/len/value (NUL-terminated value, len == strlen, GLOBAL
 * and ARCHIVE require len 0). */
int mdg_async_key_valid(const mdg_async_key *key);

typedef struct mdg_async_pending_view {
    uint64_t token;
    mdg_async_kind kind;
    mdg_conn_id conn;
    uint64_t session_serial;
    const char *bare;
    const char *full;
    void *op_ctx;
    int expired;
    int detached;
    const struct sp_node *root; /* cloned inbound root snapshot (nullable) */
} mdg_async_pending_view;

/*
 * timeout_enabled == 0 keeps a pending entry until completion without emitting
 * a timeout (used by offline-take writes). All exec callbacks run on the
 * persistence executor thread with an already-open transaction and must not
 * touch state-owner-only state. continue_completion runs on the state-owner
 * thread; reply_allowed is zero when the pending write expired or became
 * detached (initiator output must be suppressed while shared side effects may
 * still run). Return nonzero from continue_completion on failure (logged).
 */
typedef struct mdg_async_op_desc {
    mdg_async_kind kind;
    xmp_async_op service_op;
    size_t request_cap;
    size_t response_cap;
    int timeout_enabled;
    xmp_status (*exec)(void *exec_ctx, const xmp_async_request_view *req,
                       xmp_txn *tx, xmp_async_response *resp,
                       xmp_error *err);
    int (*continue_completion)(mdg_async *a,
                               const mdg_async_pending_view *p,
                               xmp_status status, const xmp_error *err,
                               const void *payload, size_t len,
                               int reply_allowed);
    void (*on_timeout)(mdg_async *a, const mdg_async_pending_view *p);
} mdg_async_op_desc;

typedef enum {
    MDG_ASYNC_SUBMIT_OK = 0,
    MDG_ASYNC_SUBMIT_BUSY,
    MDG_ASYNC_SUBMIT_ERROR
} mdg_async_submit_rc;

/* Looks up a registered descriptor by kind (NULL when unimplemented). */
const mdg_async_op_desc *mdg_async_op_desc_for(mdg_async_kind kind);

/*
 * Submits a write operation. On MDG_ASYNC_SUBMIT_OK the framework owns op_ctx
 * and calls free_op_ctx(op_ctx) exactly once when the pending entry is removed
 * (completion or destroy); on BUSY/ERROR the caller still owns op_ctx and the
 * framework does not call free_op_ctx. payload is the handler-specific request
 * payload (generic envelope is added by the framework) bounded by
 * desc->request_cap. root (nullable) is deep-copied for error echo/id.
 */
mdg_async_submit_rc mdg_async_submit_write(
    mdg_async *a, mdg_async_kind kind, mdg_conn_id conn,
    uint64_t session_serial, const char *bare, const char *full,
    const struct sp_node *root, const mdg_async_key *keys, size_t key_count,
    void *op_ctx, void (*free_op_ctx)(void *), const void *payload,
    size_t payload_len);

/* Number of pending write operations (includes expired/detached entries whose
 * completion has not been processed yet). */
size_t mdg_async_writes_pending(const mdg_async *a);

/* Nonzero when any pending write holds a key matching keys[]. A global key or
 * a pending write with no keys blocks every non-empty query (fail closed). */
int mdg_async_keys_blocked(const mdg_async *a, const mdg_async_key *keys,
                           size_t key_count);

#endif
