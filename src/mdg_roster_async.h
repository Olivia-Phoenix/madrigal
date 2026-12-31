#ifndef MDG_ROSTER_ASYNC_H
#define MDG_ROSTER_ASYNC_H

#include "mdg_async_ops.h"
#include "xmpp_persistence.h"

#include <stddef.h>
#include <stdint.h>

#define MDG_ASYNC_ROSTER_RESPONSE_CAP (128u * 1024u)
#define MDG_ASYNC_ROSTER_FLAG_OVER_BUDGET 0x1u
#define MDG_ASYNC_ROSTER_REQUEST_CAP MDG_JID_MAX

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

#endif
