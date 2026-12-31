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

extern const mdg_async_op_desc mdg_async_desc_muc_config;

/* Worker-mode MUC IQ wrapper. Returns 1 handled (submitted or synchronous
 * output in sync_out), 0 fallback to the sync MUC handler, <0 fatal. */
int mdg_muc_async_handle_iq(mdg_async *a, mdg_muc *m, mdg_conn_id conn,
                            const mdg_session *sender, const sp_node *root,
                            mdg_out *sync_out, int *submitted);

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

#endif
