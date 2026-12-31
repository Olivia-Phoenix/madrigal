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

/* Parsed/validated roster set item (pointers into the inbound stanza tree).
 * is_remove is set for subscription='remove' (contact valid); async eligibility
 * stays false for remove and malformed inputs. */
typedef struct mdg_roster_set_input {
    char contact[MDG_JID_MAX]; /* canonical bare JID */
    const char *name;          /* NULL when absent/empty */
    const char *groups[MDG_ROSTER_GROUPS_MAX];
    size_t group_count;
    int is_remove;
} mdg_roster_set_input;

enum {
    MDG_ROSTER_SET_PARSE_OK = 0,
    MDG_ROSTER_SET_PARSE_NEEDS_ONE_ITEM,
    MDG_ROSTER_SET_PARSE_CHILD_NOT_ITEM,
    MDG_ROSTER_SET_PARSE_MISSING_JID,
    MDG_ROSTER_SET_PARSE_BAD_JID,
    MDG_ROSTER_SET_PARSE_ASK_FORBIDDEN,
    MDG_ROSTER_SET_PARSE_SUB_FORBIDDEN,
    MDG_ROSTER_SET_PARSE_NAME_TOO_LONG,
    MDG_ROSTER_SET_PARSE_ITEM_INVALID,
    MDG_ROSTER_SET_PARSE_GROUP_INVALID,
    MDG_ROSTER_SET_PARSE_TOO_MANY_GROUPS
};

/* Shared validation/parse for roster set items; returns a parse enum and on
 * OK fills out (contact/name/groups pointers into the parsed tree). */
int mdg_roster_parse_set(const sp_node *query, mdg_roster_set_input *out);
const char *mdg_roster_set_parse_reason(int parse_rc);

/* True only for an IQ set with exactly one roster query, one non-remove valid
 * item; malformed/remove roster sets stay on the synchronous handler. */
int mdg_roster_is_async_set(const sp_node *root);

/* True only for a valid roster remove set; copies canonical bare contact into
 * out (when non-NULL). */
int mdg_roster_parse_remove_set(const sp_node *root,
                                char out[MDG_JID_MAX]);

/* Shared roster-set transaction outcome (also carried in the async response
 * header). */
enum mdg_roster_set_outcome {
    MDG_ROSTER_SET_OUTCOME_OK = 0,
    MDG_ROSTER_SET_OUTCOME_STORE_FAILED = 1,
    MDG_ROSTER_SET_OUTCOME_ITEM_BUDGET = 2,
    MDG_ROSTER_SET_OUTCOME_ITEM_ERROR = 3,
    MDG_ROSTER_SET_OUTCOME_LIST_FAILED = 4,
    MDG_ROSTER_SET_OUTCOME_QUERY_BUDGET = 5,
    MDG_ROSTER_SET_OUTCOME_QUERY_ERROR = 6
};

/* Shared sync/async transaction step: xmp_roster_set + item/query budget
 * checks and list read. Returns a mdg_roster_set_outcome value. stored_out is
 * zeroed on entry and owns the returned stored item whenever xmp_roster_set
 * succeeded (caller frees even on budget/query failures so async can pack
 * the DTO). list_fits_out receives the last budget fit (1/0/-1; 1 if none). */
int mdg_roster_set_txn(xmp_txn *tx, const char *owner, const char *contact,
                       const char *name, const char *const *groups,
                       size_t group_count, xmp_roster_item *stored_out,
                       int *list_fits_out, xmp_error *err);

/* Like mdg_roster_push_item, but skips the active session whose opaque conn
 * token equals exclude_token (MDG_CONN_TOKEN_NONE includes all). */
int mdg_roster_push_item_filtered(mdg_roster *r, const char *owner_bare,
                                  const xmp_roster_item *item,
                                  const char *remove_contact,
                                  mdg_conn_token exclude_token,
                                  mdg_out *out);

#endif
