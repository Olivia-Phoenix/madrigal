#ifndef MDG_MESSAGE_ASYNC_H
#define MDG_MESSAGE_ASYNC_H

#include "mdg_async_ops.h"
#include "mdg_conn.h"
#include "mdg_message.h"
#include "mdg_out.h"
#include "xmpp_persistence.h"

#include <stddef.h>
#include <stdint.h>

#define MDG_ASYNC_MESSAGE_ARCHIVE_REQ_VERSION 1u
#define MDG_ASYNC_MESSAGE_ARCHIVE_RESP_VERSION 1u
#define MDG_ASYNC_MESSAGE_OFFLINE_REQ_VERSION 1u
#define MDG_ASYNC_MESSAGE_OFFLINE_RESP_VERSION 1u

#define MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_WRITE_SENDER 0x1u
#define MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_WRITE_RECIPIENT 0x2u
#define MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_RECIPIENT_VISIBLE 0x4u
#define MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_HIDDEN_OFFLINE 0x8u
#define MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_ALL 0xfu

#define MDG_ASYNC_MESSAGE_OFFLINE_FLAG_COMPLETE 0x1u
#define MDG_ASYNC_MESSAGE_OFFLINE_FLAG_HAS_ITEMS 0x2u
#define MDG_ASYNC_MESSAGE_OFFLINE_FLAG_ALL 0x3u
#define MDG_ASYNC_MESSAGE_OFFLINE_ITEM_FLAG_WITH_JID 0x1u
#define MDG_ASYNC_MESSAGE_OFFLINE_ITEM_FLAG_BODY 0x2u
#define MDG_ASYNC_MESSAGE_OFFLINE_ITEM_FLAG_ALL 0x3u

typedef struct {
    uint32_t msg_type;
    uint32_t has_resource;
    uint32_t offline;
    int64_t ts;
    char *sender_bare;
    char *sender_full;
    char *canonical_to;
    char *target_bare;
    char *body; /* NULL when empty/absent */
    unsigned char *stanza;
    size_t stanza_len;
} mdg_async_message_request;

typedef struct {
    uint32_t outcome;
    uint32_t flags;
    char sender_uid[XMP_UID_BUF];
    char recipient_uid[XMP_UID_BUF];
} mdg_async_message_response;

typedef struct {
    char *owner_bare;
    uint32_t max_items;
    uint32_t max_bytes;
} mdg_async_message_offline_request;

typedef struct {
    char sender_bare[MDG_JID_MAX];
    char sender_full[MDG_JID_MAX];
    char canonical_to[MDG_JID_MAX];
    char target_bare[MDG_JID_MAX];
    uint32_t msg_type;
    int has_resource;
    int offline;
} mdg_message_async_ctx;

void mdg_async_message_request_free(mdg_async_message_request *req);
size_t mdg_async_message_request_size(const mdg_async_message_request *req);
int mdg_async_message_request_pack(void *buf, size_t cap,
                                   const mdg_async_message_request *req,
                                   size_t *out_len);
int mdg_async_message_request_unpack(const void *payload, size_t len,
                                     mdg_async_message_request *out);

size_t mdg_async_message_response_size(const mdg_async_message_response *resp);
int mdg_async_message_response_pack(void *buf, size_t cap,
                                    const mdg_async_message_response *resp,
                                    size_t *out_len);
int mdg_async_message_response_unpack(const void *payload, size_t len,
                                      mdg_async_message_response *out);

void mdg_async_message_offline_request_free(
    mdg_async_message_offline_request *req);
size_t mdg_async_message_offline_request_size(
    const mdg_async_message_offline_request *req);
int mdg_async_message_offline_request_pack(
    void *buf, size_t cap, const mdg_async_message_offline_request *req,
    size_t *out_len);
int mdg_async_message_offline_request_unpack(
    const void *payload, size_t len, mdg_async_message_offline_request *out);

size_t mdg_async_message_offline_response_size(const xmp_archive_page *page);
int mdg_async_message_offline_response_pack(void *buf, size_t cap,
                                            const xmp_archive_page *page,
                                            size_t *out_len);
int mdg_async_message_offline_response_unpack(const void *payload, size_t len,
                                              xmp_archive_page *out);

extern const mdg_async_op_desc mdg_async_desc_message_archive;
extern const mdg_async_op_desc mdg_async_desc_message_offline_take;

/* Worker-mode archive routing: validates/routes synchronously; archive-worthy
 * messages submit an async WRITE (acct sender+target keys). Non-archive paths
 * return 0 so the caller runs mdg_message_handle synchronously under the gate.
 * Submit failure is mapped to sync_out wait/internal-server-error with no
 * sync fallback. Returns 1 handled, 0 fallback sync, -1 fatal. */
int mdg_message_async_handle(mdg_async *a, mdg_conn_id conn,
                             const mdg_session *sender, const sp_node *root,
                             mdg_out *sync_out, int *submitted);

/* Submits an async offline-take WRITE (timeout_enabled=0, acct:<bare> key) for
 * a worker-mode drain step. Returns 1 submitted, 0 on invalid/store/submit
 * failure (no sync fallback). */
int mdg_message_async_offline_take(mdg_async *a, mdg_conn_id conn,
                                   const mdg_session *session,
                                   size_t max_items, size_t max_bytes);

#endif
