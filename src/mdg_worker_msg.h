#ifndef MDG_WORKER_MSG_H
#define MDG_WORKER_MSG_H

/*
 * Internal worker <-> state-owner wire protocol (Phase 3, task 3.1).
 *
 * Every message is one contiguous, 8-byte-aligned allocation inside a
 * caller-provided rq_arena: an mdg_wm envelope followed by any inline string
 * payload. Nothing in this module heap-allocates per message or payload.
 * Moving a message across threads therefore means handing the owning rq_arena
 * through an rq_ring (or freezing it into an rq_shared delivered by
 * MDG_WM_DELIVERY). Offsets in payloads are relative to the start of the
 * mdg_wm envelope (bind strings) or to rq_shared_root(shared) (delivery item
 * arrays); they are validated before any dereference.
 *
 * Message directions and payload ownership:
 *   MDG_WM_CONN_OPEN    acceptor -> worker: accepted socket handle for target
 *                       worker hdr.worker and connection hdr.conn (nonzero).
 *                       The message owns the socket until the worker calls
 *                       mdg_wm_conn_open_take_sock(), which transfers ownership
 *                       and clears the field; dropping an untaken message
 *                       leaves the socket to the caller's cleanup policy.
 *   MDG_WM_CONN_READY   worker -> state owner: bind completed / stream ready.
 *   MDG_WM_STANZA       worker -> state owner: parsed stanza copied into an
 *                       arena-owned sp_node tree (MDG_WM_STANZA_F_SP_ONLY +
 *                       sp_root) for the existing state handlers, or legacy
 *                       arena sg_node root (flags == 0) for protocol tests.
 *   MDG_WM_CONN_CLOSE   worker -> state owner (closed/error) or state owner ->
 *                       worker (supersede/shutdown close request).
 *   MDG_WM_BIND_REQ     worker -> state owner: bound authcid and optional
 *                       requested resource (inline NUL-terminated strings).
 *   MDG_WM_BIND_RESP    state owner -> worker: bind status and, on success, the
 *                       bound full JID.
 *   MDG_WM_DELIVERY     state owner -> target worker hdr.worker: frozen
 *                       rq_shared delivery arena retained by this message.
 *                       Items are mdg_wm_delivery_item entries at items_off
 *                       bytes from rq_shared_root(shared). hdr.conn must be 0;
 *                       each item carries its own nonzero connection id.
 *                       Call mdg_wm_release() after consuming the batch.
 *   MDG_WM_DRAIN_START  worker -> state owner: the worker's outbound queue is
 *                       below low water and it can accept the next bounded
 *                       offline-message batch for conn; the state owner claims
 *                       and delivers the batch through MDG_WM_DELIVERY. The
 *                       message also remains valid state owner -> worker as a
 *                       drain/drive notification for older callers.
 *   MDG_WM_STOP         state owner/acceptor -> worker: shutdown request.
 *                       hdr.conn must be 0.
 *
 * Validation contract: mdg_wm_validate(msg, avail) accepts a message whose
 * header is at least readable and checks the kind, exact/declared size against
 * avail, connection-id presence rules, reserved fields, bind string offsets and
 * NUL termination, and delivery shared/item offset/count/pointer bounds. It
 * never reads past avail and returns MDG_WM_ERR_INVALID for corrupt input.
 * Accessors return NULL/NONE for the wrong kind or an out-of-range field and
 * never allocate.
 */

#include "stanza_generator.h"

#include <stddef.h>
#include <stdint.h>

struct rq_arena;
struct rq_shared;
struct sp_node;

/* Opaque connection handle used across the worker/state-owner boundary. */
typedef uint64_t mdg_conn_id;

#define MDG_WM_CONN_NONE ((mdg_conn_id)0)
#define MDG_WM_SOCK_NONE ((intptr_t)-1)
#define MDG_WM_MAX_STRING 1024u
#define MDG_WM_ITEM_ALIGN 8u

typedef enum {
    MDG_WM_CONN_OPEN = 0,
    MDG_WM_CONN_READY,
    MDG_WM_STANZA,
    MDG_WM_CONN_CLOSE,
    MDG_WM_BIND_REQ,
    MDG_WM_BIND_RESP,
    MDG_WM_DELIVERY,
    MDG_WM_DRAIN_START,
    MDG_WM_STOP,
    MDG_WM_KIND_COUNT
} mdg_wm_kind;

/* Fixed envelope header. size is the total byte size of the message including
 * the envelope and all inline data. */
typedef struct mdg_wm_hdr {
    uint32_t kind;
    uint32_t worker;
    mdg_conn_id conn;
    uint32_t size;
} mdg_wm_hdr;

/* Close reasons. */
typedef enum {
    MDG_WM_CLOSE_NORMAL = 0,
    MDG_WM_CLOSE_ERROR,
    MDG_WM_CLOSE_SUPERSEDED,
    MDG_WM_CLOSE_TIMEOUT,
    MDG_WM_CLOSE_SHUTDOWN,
    MDG_WM_CLOSE_REASON_COUNT
} mdg_wm_close_reason;

/* Bind status values match mdg_bind_status. */
typedef enum {
    MDG_WM_BIND_OK = 0,
    MDG_WM_BIND_NOT_ALLOWED,
    MDG_WM_BIND_RESOURCE_CONSTRAINT,
    MDG_WM_BIND_STATUS_COUNT
} mdg_wm_bind_status;

/* Shutdown reasons. */
typedef enum {
    MDG_WM_STOP_GRACEFUL = 0,
    MDG_WM_STOP_FORCE,
    MDG_WM_STOP_REASON_COUNT
} mdg_wm_stop_reason;

typedef enum {
    MDG_WM_OK = 0,
    MDG_WM_ERR_INVALID,
    MDG_WM_ERR_NOMEM
} mdg_wm_status;

/* Payloads: 8-byte members first, explicit reserved/flags padding where the
 * layout would otherwise rely on implicit tail padding. */

typedef struct mdg_wm_conn_open {
    intptr_t sock;     /* accepted socket handle; MDG_WM_SOCK_NONE once taken */
    uint32_t flags;    /* must be 0 */
    uint32_t reserved; /* must be 0 */
} mdg_wm_conn_open;

typedef struct mdg_wm_conn_ready {
    uint32_t flags;
    uint32_t reserved;
} mdg_wm_conn_ready;

#define MDG_WM_STANZA_F_SP_ONLY 0x1u

typedef struct mdg_wm_stanza {
    const sg_node *root;       /* arena-owned sg tree (flags == 0 form) */
    const struct sp_node *sp_root; /* arena-owned parsed sp tree (SP_ONLY) */
    uint32_t flags;
    uint32_t reserved;
} mdg_wm_stanza;

typedef struct mdg_wm_conn_close {
    uint32_t reason; /* mdg_wm_close_reason */
    uint32_t flags;
} mdg_wm_conn_close;

typedef struct mdg_wm_bind_req {
    uint32_t authcid_off;  /* offset from message start; NUL-terminated */
    uint32_t authcid_len;  /* bytes excluding NUL; nonzero */
    uint32_t resource_off; /* 0 when resource_len == 0 */
    uint32_t resource_len; /* 0 means no requested resource */
    uint32_t flags;        /* must be 0 */
    uint32_t request_id;   /* worker-chosen bind correlation id */
} mdg_wm_bind_req;

typedef struct mdg_wm_bind_resp {
    uint32_t status;     /* mdg_wm_bind_status */
    uint32_t jid_off;
    uint32_t jid_len;
    uint32_t request_id; /* echoes the request's request_id */
} mdg_wm_bind_resp;

/* One queued delivery target inside a frozen delivery shared arena. */
typedef struct mdg_wm_delivery_item {
    mdg_conn_id conn;     /* target connection, nonzero */
    const sg_node *stanza; /* tree inside the same frozen arena */
} mdg_wm_delivery_item;

typedef struct mdg_wm_delivery {
    struct rq_shared *shared; /* retained by this message until release */
    uint32_t items_off;       /* byte offset from rq_shared_root(shared) */
    uint32_t items_count;
} mdg_wm_delivery;

typedef struct mdg_wm_drain_start {
    uint32_t flags;
    uint32_t reserved;
} mdg_wm_drain_start;

typedef struct mdg_wm_stop {
    uint32_t reason; /* mdg_wm_stop_reason */
    uint32_t flags;
} mdg_wm_stop;

typedef struct mdg_wm {
    mdg_wm_hdr hdr;
    union {
        mdg_wm_conn_open conn_open;
        mdg_wm_conn_ready conn_ready;
        mdg_wm_stanza stanza;
        mdg_wm_conn_close conn_close;
        mdg_wm_bind_req bind_req;
        mdg_wm_bind_resp bind_resp;
        mdg_wm_delivery delivery;
        mdg_wm_drain_start drain_start;
        mdg_wm_stop stop;
    } u;
} mdg_wm;

/* Create/encode helpers. Each allocates the complete message (envelope plus
 * inline payload) from arena using rq_alloc; *out is set to NULL on entry and
 * on error. They validate their own result before returning MDG_WM_OK.
 * Return MDG_WM_ERR_INVALID for bad arguments/values and MDG_WM_ERR_NOMEM when
 * the arena cannot hold the message (partial allocations stay in the arena). */
mdg_wm_status mdg_wm_conn_open_create(struct rq_arena *arena, uint32_t worker,
                                      mdg_conn_id conn, intptr_t sock,
                                      mdg_wm **out);
mdg_wm_status mdg_wm_conn_ready_create(struct rq_arena *arena, uint32_t worker,
                                       mdg_conn_id conn, mdg_wm **out);
/* src is deep-copied into an arena-owned sg_node tree with
 * mdg_sg_from_sp_a(src, override_from, arena, &root). */
mdg_wm_status mdg_wm_stanza_create(struct rq_arena *arena, uint32_t worker,
                                   mdg_conn_id conn, const struct sp_node *src,
                                   const char *override_from, mdg_wm **out);
/* Arena-copies only the parsed sp_node tree (for existing state handlers) and
 * sets the SP_ONLY form. Size the arena from mdg_wm_stanza_arena_bytes(); the
 * clone is exact/bounded with overflow checks and fails with MDG_WM_ERR_NOMEM
 * when the arena is too small (no truncation). */
mdg_wm_status mdg_wm_stanza_create_sp(struct rq_arena *arena, uint32_t worker,
                                      mdg_conn_id conn,
                                      const struct sp_node *src,
                                      mdg_wm **out);
/* Computes the total arena bytes needed by mdg_wm_stanza_create_sp (message
 * envelope + cloned sp_node/attr/child/string allocations, 8-byte rounded). */
mdg_wm_status mdg_wm_stanza_arena_bytes(const struct sp_node *src,
                                        size_t *out);
mdg_wm_status mdg_wm_conn_close_create(struct rq_arena *arena, uint32_t worker,
                                       mdg_conn_id conn,
                                       mdg_wm_close_reason reason,
                                       mdg_wm **out);
/* authcid must be non-empty; resource NULL or "" means no requested resource. */
mdg_wm_status mdg_wm_bind_req_create(struct rq_arena *arena, uint32_t worker,
                                     mdg_conn_id conn, const char *authcid,
                                     const char *resource, mdg_wm **out);
/* Same as mdg_wm_bind_req_create with a nonzero correlation id. */
mdg_wm_status mdg_wm_bind_req_create_id(struct rq_arena *arena,
                                        uint32_t worker, mdg_conn_id conn,
                                        const char *authcid,
                                        const char *resource,
                                        uint32_t request_id, mdg_wm **out);
/* jid is required (non-empty) only when status == MDG_WM_BIND_OK. */
mdg_wm_status mdg_wm_bind_resp_create(struct rq_arena *arena, uint32_t worker,
                                      mdg_conn_id conn,
                                      mdg_wm_bind_status status,
                                      const char *jid, mdg_wm **out);
mdg_wm_status mdg_wm_bind_resp_create_id(struct rq_arena *arena,
                                         uint32_t worker, mdg_conn_id conn,
                                         mdg_wm_bind_status status,
                                         const char *jid,
                                         uint32_t request_id, mdg_wm **out);
/* shared is retained by the returned message (caller keeps its own ref);
 * items_off/items_count are validated against the frozen shared arena. */
mdg_wm_status mdg_wm_delivery_create(struct rq_arena *arena, uint32_t worker,
                                     struct rq_shared *shared,
                                     uint32_t items_off, uint32_t items_count,
                                     mdg_wm **out);
mdg_wm_status mdg_wm_drain_start_create(struct rq_arena *arena, uint32_t worker,
                                        mdg_conn_id conn, mdg_wm **out);
mdg_wm_status mdg_wm_stop_create(struct rq_arena *arena, uint32_t worker,
                                 mdg_wm_stop_reason reason, mdg_wm **out);

/* Validate a message against avail readable bytes from msg onward. */
mdg_wm_status mdg_wm_validate(const mdg_wm *msg, size_t avail);

/* Accessors (no allocation; return NULL/NONE on wrong kind or invalid field). */
intptr_t mdg_wm_conn_open_sock(const mdg_wm *msg);
/* Transfers socket ownership to the caller: sets the field to MDG_WM_SOCK_NONE
 * so a second call (or a dropped message) cannot adopt it twice. */
intptr_t mdg_wm_conn_open_take_sock(mdg_wm *msg);
const sg_node *mdg_wm_stanza_root(const mdg_wm *msg);
const struct sp_node *mdg_wm_stanza_sp_root(const mdg_wm *msg);
mdg_wm_close_reason mdg_wm_conn_close_reason(const mdg_wm *msg);
const char *mdg_wm_bind_req_authcid(const mdg_wm *msg);
const char *mdg_wm_bind_req_resource(const mdg_wm *msg);
uint32_t mdg_wm_bind_req_request_id(const mdg_wm *msg);
mdg_wm_bind_status mdg_wm_bind_resp_status(const mdg_wm *msg);
const char *mdg_wm_bind_resp_jid(const mdg_wm *msg);
uint32_t mdg_wm_bind_resp_request_id(const mdg_wm *msg);
/* Returns the validated item array inside shared; *count_out receives the item
 * count (0 on failure). The pointer is valid while the shared arena lives. */
const mdg_wm_delivery_item *mdg_wm_delivery_items(const mdg_wm *msg,
                                                  uint32_t *count_out);
mdg_wm_stop_reason mdg_wm_stop_reason_get(const mdg_wm *msg);

/* Releases the message's retained shared reference for MDG_WM_DELIVERY (other
 * kinds are a no-op) and clears the shared field. Idempotent; message memory
 * stays owned by its arena. */
void mdg_wm_release(mdg_wm *msg);

/* Test-only allocation-failure injection: fails after `count` further
 * allocations made by this module (0 fails the next one); negative disables.
 * Defined by madrigal_core only when built with MDG_TEST_HOOKS. */
void mdg_wm_test_fail_alloc_after(int count);

#endif
