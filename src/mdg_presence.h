#ifndef MDG_PRESENCE_H
#define MDG_PRESENCE_H

#include "mdg_registry.h"
#include "mdg_out.h"
#include "mdg_roster.h"
#include "xmpp_persistence.h"
#include "xmpp_auth.h"

#include <stddef.h>

#define MDG_PRESENCE_XML_MAX 32768u
#define MDG_PRESENCE_DIRECTED_MAX 1024u

typedef struct mdg_presence mdg_presence;
struct mdg_presence {
    xmp_persistence *store;
    xa_db *auth_db;
    mdg_registry *registry;
    mdg_roster *roster;
    const char *local_domain;
    void *states;              /* op_hashtable: mdg_session * -> entry *;
                                * may be NULL (lookups tolerate it) */
    unsigned long long gen_id; /* next mdg-presence-<n> number, starts at 1 */
    size_t directed_max;       /* per-resource directed cap; set to
                                * MDG_PRESENCE_DIRECTED_MAX by
                                * mdg_presence_init; tests may lower */
};

void mdg_presence_init(mdg_presence *p, xmp_persistence *store, xa_db *auth_db,
                       mdg_registry *registry, mdg_roster *roster,
                       const char *canonical_local_domain);
void mdg_presence_destroy(mdg_presence *p);
int mdg_presence_parse_priority(const sp_node *root);

/* Client-originated jabber:client presence from an active session. Appends
 * stanzas to out in emission order; returns 0 or -1 on allocation failure
 * (out may hold partial items; caller frees). Any NULL argument returns -1
 * (out untouched). */
int mdg_presence_handle(mdg_presence *p, const mdg_session *sender,
                        const sp_node *root, mdg_out *out);

/* The bound session is being released. Emits the generated unavailable
 * broadcast/direct to out and drops the session's live state. Idempotent for
 * an unknown session. Returns 0 on success or -1 on any NULL argument or
 * allocation failure (out may hold partial items; caller frees). */
int mdg_presence_session_end(mdg_presence *p, const mdg_session *session,
                             mdg_out *out);

/* Roster removal with subscription side effects (spec 3.3.5). Called by
 * mdg_roster when presence is wired; appends the result IQ, remove pushes and
 * side-effect notifications to out in emission order. Returns 0 or -1 on
 * allocation failure; on -1 out is freed/zeroed (no partial items). Any NULL
 * argument returns -1 without touching out. */
int mdg_presence_roster_remove(mdg_presence *p, mdg_roster *roster,
                               const mdg_session *sender, const sp_node *root,
                               const char *canonical_contact, mdg_out *out);

/* Read-only live presence queries. */
enum { MDG_PRESENCE_TARGET_MOST = 0, MDG_PRESENCE_TARGET_ALL = 1 };
typedef int (*mdg_presence_target_fn)(void *ctx, mdg_session *session);

/* Visits active sessions of canonical_bare that are available and have a
 * non-negative priority: ALL visits every such resource; MOST visits only
 * those whose priority equals the highest such priority among the account's
 * available resources. Visit order is unspecified. Stops and returns the
 * callback's nonzero result; returns 0 on completion or invalid/NULL args. */
int mdg_presence_bare_targets(const mdg_presence *p,
                              const char *canonical_bare, int mode,
                              mdg_presence_target_fn visit, void *ctx);

/* Reports the live state of a bound session's entry: *available = 1 iff it
 * has sent an available presence, *priority = its parsed priority (0 when no
 * entry). Returns 1 when an entry exists, 0 otherwise. NULL p/session returns
 * 0 and leaves outputs zeroed (out params may be NULL). */
int mdg_presence_session_status(const mdg_presence *p,
                                const mdg_session *session, int *available,
                                int *priority);

/* Test-only allocation-failure injection for the presence recipient list.
 * Fails after `count` further recipient insertions (0 fails the next one);
 * a negative count disables injection. Production never calls this. */
void mdg_test_fail_presence_alloc_after(int count);

typedef struct {
    unsigned char to, from, ask, pending_in;
} mdg_sub_bits;

typedef enum {
    MDG_SUB_SUBSCRIBE = 0,
    MDG_SUB_SUBSCRIBED,
    MDG_SUB_UNSUBSCRIBE,
    MDG_SUB_UNSUBSCRIBED
} mdg_sub_kind;

typedef struct {
    int route;
    mdg_sub_bits state;
} mdg_sub_out_result;

typedef struct {
    int deliver;
    int auto_subscribed;
    mdg_sub_bits state;
} mdg_sub_in_result;

mdg_sub_out_result mdg_sub_outbound(mdg_sub_kind kind, mdg_sub_bits in);
mdg_sub_in_result mdg_sub_inbound(mdg_sub_kind kind, mdg_sub_bits in);

#endif
