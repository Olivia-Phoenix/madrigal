#ifndef MDG_ROSTER_H
#define MDG_ROSTER_H

#include "mdg_out.h"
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
#define MDG_ROSTER_ARENA_CAP (MDG_ROSTER_QUERY_XML_MAX * 8u + 4096u)

struct rq_arena;

typedef struct mdg_presence mdg_presence;

typedef struct mdg_roster {
    xmp_persistence *store;
    mdg_registry *registry;
    const char *local_domain;
    unsigned long long push_id;
    mdg_presence *presence;
} mdg_roster;

void mdg_roster_init(mdg_roster *r, xmp_persistence *store,
                     mdg_registry *registry, const char *local_domain);
void mdg_roster_set_presence(mdg_roster *r, mdg_presence *p);
int mdg_roster_handle(mdg_roster *r, const mdg_session *sender,
                      const sp_node *root, mdg_out *out);

/* Build <iq type='result' id=... from=... to=...><query
 * xmlns='jabber:iq:roster'>items</query></iq>. items == NULL produces the
 * empty query used by set/remove results. id/from/to are omitted when NULL.
 * Caller frees with mdg_sg_free. Returns NULL on allocation failure or an
 * invalid item list. */
sg_node *mdg_roster_build_result(const char *id, const char *from,
                                 const char *to,
                                 const xmp_roster_items *items);

/* Arena-backed roster result builder (used by the async roster get
 * continuation). All nodes/strings are allocated from arena. */
sg_node *mdg_roster_build_result_a(struct rq_arena *arena, const char *id,
                                   const char *from, const char *to,
                                   const xmp_roster_items *items);

/* True when root is a valid roster get with the single empty query child
 * (the async-eligible path); malformed/other roster requests stay on the
 * synchronous handler. */
int mdg_roster_is_async_get(const sp_node *root);

/* Append one roster push per active resource of the given owner bare JID to
 * out, using the shared push_id counter (id 'mdg-roster-push-<n>',
 * from = owner_bare, to = target full JID). Only the bare JID string is read;
 * active resources are enumerated via the registry. remove_contact non-NULL
 * builds a subscription='remove' push for that contact and takes precedence
 * when both item and remove_contact are non-NULL; otherwise item supplies the
 * pushed roster item. Returns 0 or -1 on allocation failure/invalid arguments
 * (out may hold partial items; caller frees). */
int mdg_roster_push_item(mdg_roster *r, const char *owner_bare,
                         const xmp_roster_item *item,
                         const char *remove_contact, mdg_out *out);

/* Serialized-size checks using the roster budgets: 1 fits, 0 exceeds, -1 on
 * NULL argument, allocation or serialization failure. */
int mdg_roster_measure_item(const xmp_roster_item *item);
int mdg_roster_measure_query(const xmp_roster_items *items);

#endif
