#ifndef MDG_ROSTER_H
#define MDG_ROSTER_H

#include "mdg_registry.h"
#include "mdg_stanza.h"
#include "xmpp_persistence.h"

#include <stddef.h>

#define MDG_ROSTER_NS "jabber:iq:roster"
#define MDG_ROSTER_NAME_MAX 1024u
#define MDG_ROSTER_GROUP_MAX 1024u
#define MDG_ROSTER_GROUPS_MAX 64u
#define MDG_ROSTER_ITEM_XML_MAX 8192u
#define MDG_ROSTER_QUERY_XML_MAX 32768u

typedef struct {
    void *conn;
    sg_node *stanza;
} mdg_roster_out;

typedef struct {
    mdg_roster_out *items;
    size_t count;
} mdg_roster_result;

typedef struct {
    xmp_persistence *store;
    mdg_registry *registry;
    const char *local_domain;
    unsigned long long push_id;
} mdg_roster;

void mdg_roster_init(mdg_roster *r, xmp_persistence *store,
                     mdg_registry *registry, const char *local_domain);
int mdg_roster_handle(mdg_roster *r, const mdg_session *sender,
                      const sp_node *root, mdg_roster_result *out);
void mdg_roster_result_free(mdg_roster_result *out);

#endif
