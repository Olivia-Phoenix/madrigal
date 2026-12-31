#ifndef MDG_PRESENCE_ASYNC_H
#define MDG_PRESENCE_ASYNC_H

#include "mdg_async_ops.h"
#include "mdg_out.h"
#include "mdg_presence.h"

#include <stddef.h>
#include <stdint.h>

#define MDG_ASYNC_PRESENCE_RESPONSE_CAP (160u * 1024u)
#define MDG_ASYNC_PRESENCE_REQUEST_CAP (64u * 1024u)
#define MDG_ASYNC_PRESENCE_REQ_VERSION 1u
#define MDG_ASYNC_PRESENCE_RESP_VERSION 1u

#define MDG_PRESENCE_ASYNC_FLAG_VIS 0x1u
#define MDG_PRESENCE_ASYNC_FLAG_VIS_S 0x2u
#define MDG_PRESENCE_ASYNC_FLAG_VIS_C 0x4u
#define MDG_PRESENCE_ASYNC_FLAG_AUTO_APPROVE 0x8u
#define MDG_PRESENCE_ASYNC_FLAG_DELIVER 0x10u
#define MDG_PRESENCE_ASYNC_FLAG_SENDER_PRE_FROM 0x20u
#define MDG_PRESENCE_ASYNC_FLAG_CONTACT_PRE_FROM 0x40u
#define MDG_PRESENCE_ASYNC_FLAG_CONTACT_ACTIVE 0x80u
#define MDG_PRESENCE_ASYNC_FLAG_HAS_FINAL_S 0x100u
#define MDG_PRESENCE_ASYNC_FLAG_HAS_FINAL_C 0x200u
#define MDG_PRESENCE_ASYNC_FLAG_ALL 0x3ffu

#define MDG_PRESENCE_ASYNC_STEP_RAN 0x1u
#define MDG_PRESENCE_ASYNC_STEP_DELIVERED 0x2u
#define MDG_PRESENCE_ASYNC_STEP_VIS 0x4u
#define MDG_PRESENCE_ASYNC_STEP_PRE_FROM 0x8u
#define MDG_PRESENCE_ASYNC_STEP_HAS_SNAPSHOT 0x10u
#define MDG_PRESENCE_ASYNC_STEP_ALL 0x1fu

typedef struct {
    uint32_t op;
    uint32_t kind;
    uint32_t contact_active;
    char *sender_bare;
    char *contact_bare;
    char *root_id;
} mdg_async_presence_request;

typedef struct {
    uint32_t op;
    uint32_t outcome;
    uint32_t kind;
    uint32_t flags;
    char *contact_bare;
    int final_s_present;
    int final_c_present;
    xmp_roster_item final_s;
    xmp_roster_item final_c;
    size_t step_count;
    mdg_presence_remove_step steps[MDG_PRESENCE_REMOVE_STEPS];
} mdg_async_presence_response;

void mdg_async_presence_request_free(mdg_async_presence_request *req);
size_t mdg_async_presence_request_size(
    const mdg_async_presence_request *req);
int mdg_async_presence_request_pack(void *buf, size_t cap,
                                     const mdg_async_presence_request *req,
                                     size_t *out_len);
int mdg_async_presence_request_unpack(const void *payload, size_t len,
                                      mdg_async_presence_request *out);

void mdg_async_presence_response_free(mdg_async_presence_response *resp);
size_t mdg_async_presence_response_size(
    const mdg_async_presence_response *resp);
int mdg_async_presence_response_pack(void *buf, size_t cap,
                                     const mdg_async_presence_response *resp,
                                     size_t *out_len);
int mdg_async_presence_response_unpack(const void *payload, size_t len,
                                       mdg_async_presence_response *out);

extern const mdg_async_op_desc mdg_async_desc_presence_sub;

/* State-owner wrapper for bound presence subscription writes and denied
 * probe writes. Returns 1 when handled (submitted async with *submitted=1 or
 * synchronously produced an error in sync_out), 0 when the caller should use
 * the existing synchronous presence handler (read-only/validation path), -1 on
 * allocation/fatal failure. */
int mdg_presence_async_handle(mdg_async *a, mdg_conn_id conn,
                              const mdg_session *sender, const sp_node *root,
                              mdg_out *sync_out, int *submitted);

/* State-owner wrapper for delegated roster remove (subscription='remove').
 * Same return/submitted convention as mdg_presence_async_handle. */
int mdg_roster_async_remove(mdg_async *a, mdg_conn_id conn,
                            const mdg_session *sender, const sp_node *root,
                            const char *contact, mdg_out *sync_out,
                            int *submitted);

#endif
