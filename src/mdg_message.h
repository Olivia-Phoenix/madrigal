#ifndef MDG_MESSAGE_H
#define MDG_MESSAGE_H

#include "mdg_presence.h"
#include "mdg_registry.h"
#include "mdg_out.h"
#include "stanza_parser.h"
#include "xmpp_auth.h"
#include "xmpp_persistence.h"

#include <stddef.h>

#define MDG_MESSAGE_XML_MAX 32768u
#define MDG_STANZA_ID_NS "urn:xmpp:sid:0"
#define MDG_DELAY_NS "urn:xmpp:delay"

typedef struct mdg_message {
    xmp_persistence *store;
    xa_db *auth_db;
    mdg_registry *registry;
    mdg_presence *presence;
    const char *local_domain;
} mdg_message;

void mdg_message_init(mdg_message *m, xmp_persistence *store, xa_db *auth_db,
                      mdg_registry *registry, mdg_presence *presence,
                      const char *canonical_local_domain);

/* Handles a client-originated jabber:client message from an active session.
 * Appends stanzas to out (error replies to sender->conn and/or deliveries to
 * target connections); returns 0 on success (including error-stanza and
 * silent-drop outcomes) or -1 on bad arguments or allocation failure (out may
 * hold partial items; caller frees). */
int mdg_message_handle(mdg_message *m, const mdg_session *sender,
                       const sp_node *root, mdg_out *out);

/* Stub until offline delivery is implemented: sets *has_more = 0 and returns
 * 0. */
int mdg_message_offline_step(mdg_message *m, const mdg_session *session,
                             size_t max_items, size_t max_bytes,
                             mdg_out *out, int *has_more);

#endif
