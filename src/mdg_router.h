#ifndef MDG_ROUTER_H
#define MDG_ROUTER_H

#include "mdg_registry.h"
#include "mdg_stanza.h"

struct rq_arena;

typedef enum {
    MDG_ROUTE_DROP = 0,
    MDG_ROUTE_FORWARD,
    MDG_ROUTE_ERROR_TO_SENDER,
    MDG_ROUTE_SERVER
} mdg_route_kind;

typedef struct {
    mdg_route_kind kind;
    mdg_conn_token target_conn; /* opaque conn token: FORWARD target session's
                                 * conn; ERROR_TO_SENDER sender's conn;
                                 * DROP/SERVER: NULL. Never dereferenced here. */
    sg_node *stanza;    /* FORWARD/ERROR_TO_SENDER: owned tree;
                           DROP/SERVER: NULL */
    const char *reason; /* static debug string, never freed */
    struct rq_arena *arena; /* owns stanza when non-NULL; freed by
                               mdg_router_result_free */
} mdg_route_result;

typedef struct {
    mdg_registry *registry;
    const char *local_domain; /* canonical U-label */
} mdg_router;

void mdg_router_init(mdg_router *r, mdg_registry *registry,
                     const char *canonical_local_domain);

/* sender must be an active session; root is an inbound STANZA event top-level
 * node. Returns 0 with out filled, -1 on allocation failure (out left DROP
 * with NULL stanza). */
int mdg_router_handle(const mdg_router *r, const mdg_session *sender,
                      const sp_node *root, mdg_route_result *out);

/* Frees stanza if any and zeroes out. Safe with NULL. */
void mdg_router_result_free(mdg_route_result *out);

#endif
