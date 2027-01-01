#ifndef MDG_MUC_ASYNC_H
#define MDG_MUC_ASYNC_H

#include "mdg_async_ops.h"
#include "mdg_conn.h"
#include "mdg_muc.h"
#include "mdg_out.h"

#include <stddef.h>
#include <stdint.h>

#define MDG_MUC_ASYNC_REQ_VERSION 1u
#define MDG_MUC_ASYNC_RESP_VERSION 1u

#define MDG_ASYNC_MUC_CONFIG_REQUEST_CAP (512u * 1024u)
#define MDG_ASYNC_MUC_CONFIG_RESPONSE_CAP (64u * 1024u)
#define MDG_MUC_ASYNC_BLOB_MAX                                                \
    (MDG_MUC_MESSAGE_XML_MAX + 2u * MDG_JID_MAX + MDG_RESOURCE_MAX + 2048u)
#define MDG_MUC_ASYNC_BODY_MAX MDG_MUC_MESSAGE_XML_MAX
#define MDG_MUC_ARCHIVE_REQ_FLAG_HAS_BODY 0x01u
#define MDG_MUC_ARCHIVE_REQ_FLAG_ALL 0x01u
#define MDG_MUC_ARCHIVE_RESP_FLAG_GROUPCHAT 0x01u
#define MDG_MUC_ARCHIVE_RESP_FLAG_ALL 0x01u
#define MDG_ASYNC_MUC_ARCHIVE_REQUEST_CAP                                     \
    (128u * 1024u + MDG_MUC_MAX_OCCUPANTS * (MDG_JID_MAX + 1u))
#define MDG_ASYNC_MUC_ARCHIVE_RESPONSE_CAP                                    \
    (1024u + MDG_MUC_MAX_OCCUPANTS * (MDG_JID_MAX + XMP_UID_BUF + 2u))
#define MDG_ASYNC_MUC_LEAVE_BG_REQUEST_CAP (16u * 1024u)
#define MDG_ASYNC_MUC_LEAVE_BG_RESPONSE_CAP (8u * 1024u)
#define MDG_ASYNC_MUC_SWEEP_REQUEST_CAP 128u
#define MDG_ASYNC_MUC_SWEEP_RESPONSE_CAP 128u

typedef enum {
    MDG_MUC_SUB_JOIN_CREATE = 1,
    MDG_MUC_SUB_ACTIVATE,
    MDG_MUC_SUB_RECONFIGURE,
    MDG_MUC_SUB_OWNER_DESTROY,
    MDG_MUC_SUB_CANCEL_DESTROY,
    MDG_MUC_SUB_ADMIN_AFF,
    MDG_MUC_SUB_ADMIN_ROLE,
    MDG_MUC_SUB_CLIENT_LEAVE,
    MDG_MUC_SUB_GROUPCHAT,
    MDG_MUC_SUB_SUBJECT,
    MDG_MUC_SUB_CLIENT_LEAVE_EMPTY,
    MDG_MUC_SUB_BACKGROUND_LEAVE,
    MDG_MUC_SUB_COMPENSATE_DESTROY
} mdg_muc_subop;

#define MDG_MUC_CFG_REQ_FLAG_HAD_OCCUPANTS 0x01u
#define MDG_MUC_CFG_REQ_FLAG_SEND_SELF 0x02u
#define MDG_MUC_CFG_REQ_FLAG_DESTROY 0x04u
#define MDG_MUC_CFG_REQ_FLAG_HAS_DESTROY_ALT 0x08u
#define MDG_MUC_CFG_REQ_FLAG_HAS_DESTROY_REASON 0x10u
#define MDG_MUC_CFG_REQ_FLAG_ALL 0x1fu

#define MDG_MUC_CFG_RESP_FLAG_DESTROYED 0x01u
#define MDG_MUC_CFG_RESP_FLAG_CREATED 0x02u
#define MDG_MUC_CFG_RESP_FLAG_CHANGED 0x04u
#define MDG_MUC_CFG_RESP_FLAG_STATE_VALID 0x08u
#define MDG_MUC_CFG_RESP_FLAG_ROOM_VALID 0x10u
#define MDG_MUC_CFG_RESP_FLAG_ALL 0x1fu

typedef struct mdg_muc_cfg_request {
    uint8_t subop;
    uint8_t flags;
    uint8_t had_occupants;
    uint8_t send_self;
    char room[MDG_JID_MAX];
    char archive[MDG_JID_MAX + 24];
    uint64_t room_gen;
    int64_t now_ms;
    int64_t lock_timeout_ms;
    char actor_bare[MDG_JID_MAX];
    char actor_full[MDG_JID_MAX];
    char actor_nick[MDG_RESOURCE_MAX];
    xmp_affiliation actor_aff;
    xmp_role actor_role;
    mdg_muc_config cfg;
    int destroy;
    int has_destroy_alt;
    char destroy_alt[MDG_JID_MAX];
    int has_destroy_reason;
    char destroy_reason[MDG_MUC_TEXT_MAX + 1];
    uint32_t item_count;
    mdg_muc_admin_item *items;
} mdg_muc_cfg_request;

typedef struct mdg_muc_cfg_response {
    mdg_muc_outcome outcome;
    int destroyed;
    int created;
    int changed;
    int state_valid;
    xmp_room_state state;
    mdg_muc_config cfg;
    mdg_muc_room_dto room;
} mdg_muc_cfg_response;

typedef enum {
    MDG_MUC_LEAVE_CLIENT_EMPTY = 1,
    MDG_MUC_LEAVE_BACKGROUND = 2,
    MDG_MUC_LEAVE_COMPENSATE = 3
} mdg_muc_leave_mode;

typedef struct {
    uint8_t mode;
    uint8_t send_self;
    uint16_t reserved;
    char room[MDG_JID_MAX];
    char archive[MDG_JID_MAX + 24];
    uint64_t room_gen;
    char leaver_bare[MDG_JID_MAX];
    char leaver_full[MDG_JID_MAX];
    char nick[MDG_RESOURCE_MAX];
    xmp_affiliation aff;
    xmp_role role;
    uint8_t chain_flags;
} mdg_muc_leave_bg_request;

typedef struct {
    mdg_muc_outcome outcome;
    uint32_t flags;
} mdg_muc_leave_bg_response;

#define MDG_MUC_LEAVE_BG_RESP_FLAG_DESTROYED 0x1u
#define MDG_MUC_LEAVE_BG_RESP_FLAG_ALL 0x1u

typedef struct {
    uint8_t subop;
    uint8_t flags;
    uint16_t reserved;
    char room[MDG_JID_MAX];
    char archive[MDG_JID_MAX + 24];
    uint64_t room_gen;
    char sender_bare[MDG_JID_MAX];
    int whois_anyone;
    int64_t ts;
    uint8_t *base_blob;
    size_t base_len;
    char subject[MDG_MUC_TEXT_MAX + 1];
    char *body;
    size_t body_len;
    uint32_t distinct_count;
    char (*distinct_bares)[MDG_JID_MAX];
} mdg_muc_archive_async_request;

typedef struct {
    mdg_muc_outcome outcome;
    char room_uid[XMP_UID_BUF];
    int changed;
    uint8_t subop;
    uint16_t reserved;
    uint32_t leaf_count;
    char (*leaf_bares)[MDG_JID_MAX];
    char (*leaf_uids)[XMP_UID_BUF];
} mdg_muc_archive_async_response;

typedef struct {
    int64_t now_ms;
} mdg_muc_sweep_request;

typedef struct {
    mdg_muc_outcome outcome;
    uint32_t removed_count;
} mdg_muc_sweep_response;

typedef struct {
    int64_t now_ms;
    uint32_t candidate_count;
    mdg_muc_sweep_candidate *candidates;
} mdg_muc_sweep_ctx;

void mdg_muc_cfg_request_free(mdg_muc_cfg_request *r);
size_t mdg_muc_cfg_request_size(const mdg_muc_cfg_request *r);
int mdg_muc_cfg_request_pack(void *buf, size_t cap,
                             const mdg_muc_cfg_request *r,
                             size_t *out_len);
int mdg_muc_cfg_request_unpack(const void *payload, size_t len,
                               mdg_muc_cfg_request *out);

void mdg_muc_cfg_response_free(mdg_muc_cfg_response *r);
size_t mdg_muc_cfg_response_size(const mdg_muc_cfg_response *r);
int mdg_muc_cfg_response_pack(void *buf, size_t cap,
                              const mdg_muc_cfg_response *r,
                              size_t *out_len);
int mdg_muc_cfg_response_unpack(const void *payload, size_t len,
                                mdg_muc_cfg_response *out);

void mdg_muc_leave_bg_request_free(mdg_muc_leave_bg_request *r);
size_t mdg_muc_leave_bg_request_size(const mdg_muc_leave_bg_request *r);
int mdg_muc_leave_bg_request_pack(void *buf, size_t cap,
                                  const mdg_muc_leave_bg_request *r,
                                  size_t *out_len);
int mdg_muc_leave_bg_request_unpack(const void *payload, size_t len,
                                    mdg_muc_leave_bg_request *out);
void mdg_muc_leave_bg_response_free(mdg_muc_leave_bg_response *r);
size_t mdg_muc_leave_bg_response_size(
    const mdg_muc_leave_bg_response *r);
int mdg_muc_leave_bg_response_pack(void *buf, size_t cap,
                                   const mdg_muc_leave_bg_response *r,
                                   size_t *out_len);
int mdg_muc_leave_bg_response_unpack(const void *payload, size_t len,
                                     mdg_muc_leave_bg_response *out);

void mdg_muc_archive_async_request_free(
    mdg_muc_archive_async_request *r);
size_t mdg_muc_archive_async_request_size(
    const mdg_muc_archive_async_request *r);
int mdg_muc_archive_async_request_pack(
    void *buf, size_t cap, const mdg_muc_archive_async_request *r,
    size_t *out_len);
int mdg_muc_archive_async_request_unpack(
    const void *payload, size_t len, mdg_muc_archive_async_request *out);
void mdg_muc_archive_async_response_free(
    mdg_muc_archive_async_response *r);
size_t mdg_muc_archive_async_response_size(
    const mdg_muc_archive_async_response *r);
int mdg_muc_archive_async_response_pack(
    void *buf, size_t cap, const mdg_muc_archive_async_response *r,
    size_t *out_len);
int mdg_muc_archive_async_response_unpack(
    const void *payload, size_t len, mdg_muc_archive_async_response *out);

size_t mdg_muc_sweep_request_size(const mdg_muc_sweep_request *r);
int mdg_muc_sweep_request_pack(void *buf, size_t cap,
                               const mdg_muc_sweep_request *r,
                               size_t *out_len);
int mdg_muc_sweep_request_unpack(const void *payload, size_t len,
                                 mdg_muc_sweep_request *out);
size_t mdg_muc_sweep_response_size(const mdg_muc_sweep_response *r);
int mdg_muc_sweep_response_pack(void *buf, size_t cap,
                                const mdg_muc_sweep_response *r,
                                size_t *out_len);
int mdg_muc_sweep_response_unpack(const void *payload, size_t len,
                                  mdg_muc_sweep_response *out);

extern const mdg_async_op_desc mdg_async_desc_muc_config;
extern const mdg_async_op_desc mdg_async_desc_muc_leave_bg;
extern const mdg_async_op_desc mdg_async_desc_muc_archive;
extern const mdg_async_op_desc mdg_async_desc_muc_sweep;

/* Worker-mode MUC IQ/presence/message wrappers. Return 1 handled (submitted
 * or synchronous output in sync_out), 0 fallback to sync, <0 fatal. */
int mdg_muc_async_handle_iq(mdg_async *a, mdg_muc *m, mdg_conn_id conn,
                            const mdg_session *sender, const sp_node *root,
                            mdg_out *sync_out, int *submitted);
int mdg_muc_async_handle_presence(mdg_async *a, mdg_muc *m,
                                  mdg_conn_id conn,
                                  const mdg_session *sender,
                                  const sp_node *root, mdg_out *sync_out,
                                  int *submitted);
int mdg_muc_async_handle_message(mdg_async *a, mdg_muc *m,
                                 mdg_conn_id conn,
                                 const mdg_session *sender,
                                 const sp_node *root, mdg_out *sync_out,
                                 int *submitted);
/* Worker-mode async sweep submission. Returns 1 when submitted, 0 when no
 * async service/room/skip or submit failure (logs); never falls back sync. */
int mdg_muc_async_sweep(mdg_async *a, mdg_muc *m, int64_t now_ms,
                        int *submitted);

/* M6 session leave-all chain: RAM-only leaves are applied synchronously into
 * sync_out; destroy-needed occupied rooms are chained through timeout-disabled
 * MUC_LEAVE_BG ops with per-room commits and outputs via mdg_async_deliver_out.
 * *pending_out is 1 when a chain op was submitted (and defer_release requests
 * mdg_async_session_leave_done after the last room finishes), 0 otherwise.
 * Never falls back to synchronous DB writes; submit failure applies RAM
 * fail-safe drops and reports pending 0. Returns 0 or -1 on invalid args. */
int mdg_muc_async_leave_all(mdg_async *a, mdg_muc *m,
                            const mdg_session *sender, int send_self,
                            int defer_release, mdg_out *sync_out,
                            size_t *pending_out);

/* State-owner preparation / post-commit application helpers implemented in
 * mdg_muc.c. prepare returns 0 fallback sync, 1 request ready, 2 handled with
 * sync_out filled, <0 fatal. apply returns 1 applied, 0 stale generation,
 * <0 allocation/output failure. */
int mdg_muc_cfg_prepare_iq(mdg_muc *m, const mdg_session *sender,
                           const sp_node *root, mdg_muc_cfg_request *req,
                           mdg_out *sync_out);
int mdg_muc_cfg_apply_async(mdg_muc *m, const mdg_muc_cfg_request *req,
                            const mdg_muc_cfg_response *resp,
                            const mdg_session *initiator,
                            const sp_node *root, int reply_allowed,
                            mdg_out *out);

/* M3 join/leave/subject shared state-owner helpers (implemented in
 * mdg_muc.c). apply returns 1 applied, 0 stale generation, <0 failure;
 * join returns 1 applied, 2 created with initiator gone (compensate), 0 stale,
 * <0 failure. prepare_subject returns 1 ready, 0 fallback sync, <0 fatal. */
int mdg_muc_join_apply_async(mdg_muc *m, const mdg_muc_cfg_request *req,
                             const mdg_muc_cfg_response *resp,
                             const mdg_session *live,
                             const mdg_session *snapshot,
                             const sp_node *root, mdg_out *out);
int mdg_muc_leave_locked_apply_async(
    mdg_muc *m, const mdg_muc_cfg_request *req,
    const mdg_muc_cfg_response *resp, const mdg_session *snapshot,
    int reply_allowed, mdg_out *out);
int mdg_muc_leave_empty_apply_async(
    mdg_muc *m, const mdg_muc_leave_bg_request *req,
    const mdg_muc_leave_bg_response *resp, const mdg_session *live,
    const mdg_session *snapshot, mdg_out *out);
int mdg_muc_leave_bg_apply_async(
    mdg_muc *m, const mdg_muc_leave_bg_request *req,
    const mdg_muc_leave_bg_response *resp, const mdg_session *live,
    const mdg_session *snapshot, mdg_out *out);
int mdg_muc_leave_bg_fail_safe(mdg_muc *m,
                               const mdg_muc_leave_bg_request *req,
                               const mdg_session *live);
int mdg_muc_prepare_subject_async(mdg_muc *m, const mdg_session *sender,
                                  const sp_node *root,
                                  mdg_muc_archive_async_request *req);
int mdg_muc_archive_apply_subject_async(
    mdg_muc *m, const mdg_muc_archive_async_request *req,
    const mdg_muc_archive_async_response *resp, mdg_out *out);
/* M4 groupchat archive preparation/fanout (implemented in mdg_muc.c).
 * prepare returns 1 ready, 0 fallback sync, 2 sync cancel/resource-constraint
 * output in caller, <0 failure with req->room populated when possible. */
int mdg_muc_prepare_groupchat_async(mdg_muc *m, const mdg_session *sender,
                                    const sp_node *root,
                                    mdg_muc_archive_async_request *req);
int mdg_muc_archive_apply_groupchat_async(
    mdg_muc *m, const mdg_muc_archive_async_request *req,
    const mdg_muc_archive_async_response *resp, mdg_out *out);

#endif
