#ifndef MDG_ROSTER_ASYNC_H
#define MDG_ROSTER_ASYNC_H

#include "mdg_async_ops.h"
#include "mdg_out.h"
#include "mdg_registry.h"
#include "mdg_roster.h"
#include "xmpp_persistence.h"

#include <stddef.h>
#include <stdint.h>

#define MDG_ASYNC_ROSTER_RESPONSE_CAP (128u * 1024u)
#define MDG_ASYNC_ROSTER_FLAG_OVER_BUDGET 0x1u
#define MDG_ASYNC_ROSTER_REQUEST_CAP MDG_JID_MAX
#define MDG_ASYNC_ROSTER_SET_RESPONSE_CAP (64u * 1024u)
#define MDG_ASYNC_ROSTER_SET_REQUEST_CAP (128u * 1024u)
#define MDG_ASYNC_ROSTER_SET_REQ_KIND 1u
#define MDG_ASYNC_ROSTER_SET_FLAG_HAS_ITEM 0x1u

/*
 * Roster-get async descriptor and bounded response codec. Payload carries
 * per-item records plus length-prefixed NUL-terminated item/group strings
 * bounded by the caller's response capacity; over-budget rosters encode as a
 * header-only marker (flag MDG_ASYNC_ROSTER_FLAG_OVER_BUDGET).
 */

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

size_t mdg_async_roster_payload_size(const xmp_roster_items *items,
                                     int *over_budget);
int mdg_async_roster_pack(void *buf, size_t cap, const xmp_roster_items *items,
                          size_t *out_len);
int mdg_async_roster_unpack(const void *payload, size_t len,
                            mdg_async_roster_decoded *out);
void mdg_async_roster_decoded_free(mdg_async_roster_decoded *dec);

extern const mdg_async_op_desc mdg_async_desc_roster_get;

/* ---- roster set add/update async descriptor + codec ------------------- */

typedef struct mdg_async_roster_set_request_decoded {
    char *owner;
    char *contact;
    char *name; /* NULL when absent/empty */
    char *groups[MDG_ROSTER_GROUPS_MAX];
    size_t group_count;
} mdg_async_roster_set_request_decoded;

typedef struct mdg_async_roster_set_response_decoded {
    uint32_t outcome;
    int32_t item_fits;
    int32_t query_fits;
    xmp_roster_item item; /* item.jid == NULL when no stored item packed */
} mdg_async_roster_set_response_decoded;

size_t mdg_async_roster_set_request_size(const char *owner,
                                         const char *contact,
                                         const char *name,
                                         const char *const *groups,
                                         size_t group_count);
int mdg_async_roster_set_request_pack(void *buf, size_t cap,
                                      const char *owner,
                                      const char *contact,
                                      const char *name,
                                      const char *const *groups,
                                      size_t group_count,
                                      size_t *out_len);
int mdg_async_roster_set_request_unpack(
    const void *payload, size_t len,
    mdg_async_roster_set_request_decoded *out);
void mdg_async_roster_set_request_decoded_free(
    mdg_async_roster_set_request_decoded *dec);

size_t mdg_async_roster_set_response_size(uint32_t outcome,
                                          int32_t item_fits,
                                          int32_t query_fits,
                                          const xmp_roster_item *item);
int mdg_async_roster_set_response_pack(void *buf, size_t cap,
                                       uint32_t outcome,
                                       int32_t item_fits,
                                       int32_t query_fits,
                                       const xmp_roster_item *item,
                                       size_t *out_len);
int mdg_async_roster_set_response_unpack(
    const void *payload, size_t len,
    mdg_async_roster_set_response_decoded *out);
void mdg_async_roster_set_response_decoded_free(
    mdg_async_roster_set_response_decoded *dec);

extern const mdg_async_op_desc mdg_async_desc_roster_set;

/* Async roster set add/update for worker mode. Only valid non-remove sets
 * are routed here; validation errors can also be emitted to sync_out for
 * defensive direct calls. *submitted is 1 only when an async WRITE was
 * submitted (sync_out empty). Returns 0 on handled/error output, -1 on
 * invalid arguments or allocation failure. */
int mdg_roster_async_set(mdg_async *a, mdg_conn_id conn,
                         const mdg_session *sender, const sp_node *root,
                         const sp_node *query, mdg_out *sync_out,
                         int *submitted);

/* Delegated roster remove (subscription='remove') implemented by
 * mdg_presence_async.c; see mdg_presence_async.h. */
int mdg_roster_async_remove(mdg_async *a, mdg_conn_id conn,
                            const mdg_session *sender, const sp_node *root,
                            const char *contact, mdg_out *sync_out,
                            int *submitted);

#endif
