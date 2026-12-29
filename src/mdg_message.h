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
 * hold partial items; caller frees). Body-bearing normal/chat archiving
 * honors each owner's XEP-0441 preferences inside the archive write
 * transaction: sender row uses outgoing target canonical_to, recipient row
 * uses incoming target sender->full, self rows are evaluated once as
 * outgoing; a denied owner gets no visible row or server stanza-id, and a
 * denied offline recipient gets a hidden pending row (no stanza-id) delivered
 * once by mdg_message_offline_step and then deleted. */
int mdg_message_handle(mdg_message *m, const mdg_session *sender,
                       const sp_node *root, mdg_out *out);

/* Claims and builds one bounded batch of pending offline messages for
 * session->bare addressed to session->conn, in archive order, each with a
 * <delay/> stamped from the stored ts. Hidden pending rows (denied archive
 * owners) are delivered the same way without any server stanza-id and are
 * deleted by the take. *has_more receives 1 when pending rows
 * remain for the archive (0 on error or an empty queue). Returns 0 on success
 * (including an empty queue) or -1 on a store failure before any row was
 * claimed; a claimed batch is committed before its output is built. On a
 * store failure nothing is appended and *has_more is 0. Output items are
 * appended to out in order (caller frees). An allocation failure part-way
 * leaves already-appended items owned by out and is reported as -1 with
 * *has_more set to 0, and the remaining claimed rows dropped (claimed rows
 * are already committed: at-most-once delivery). A claimed row whose stored
 * blob fails to parse or convert is logged and skipped. */
int mdg_message_offline_step(mdg_message *m, const mdg_session *session,
                             size_t max_items, size_t max_bytes,
                             mdg_out *out, int *has_more);

#endif
