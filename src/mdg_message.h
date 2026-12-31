#ifndef MDG_MESSAGE_H
#define MDG_MESSAGE_H

#include "mdg_jid.h"
#include "mdg_presence.h"
#include "mdg_registry.h"
#include "mdg_out.h"
#include "stanza_parser.h"
#include "xmpp_auth.h"
#include "xmpp_persistence.h"

#include <stddef.h>
#include <stdint.h>

#define MDG_MESSAGE_XML_MAX 32768u
#define MDG_STANZA_ID_NS "urn:xmpp:sid:0"
#define MDG_DELAY_NS "urn:xmpp:delay"

#define MDG_ASYNC_MESSAGE_REQUEST_CAP (256u * 1024u)
#define MDG_ASYNC_MESSAGE_RESPONSE_CAP (8u * 1024u)
#define MDG_ASYNC_MESSAGE_OFFLINE_REQUEST_CAP (4u * 1024u)
#define MDG_ASYNC_MESSAGE_OFFLINE_RESPONSE_CAP (64u * 1024u)

#define MDG_MESSAGE_TYPE_NORMAL 0u
#define MDG_MESSAGE_TYPE_CHAT 1u
#define MDG_MESSAGE_TYPE_GROUPCHAT 2u
#define MDG_MESSAGE_TYPE_HEADLINE 3u
#define MDG_MESSAGE_TYPE_ERROR 4u

struct mdg_message;
typedef struct mdg_message mdg_message;

typedef enum {
    MDG_MESSAGE_ARCHIVE_OK = 0,
    MDG_MESSAGE_ARCHIVE_PREF_ERROR = 1,
    MDG_MESSAGE_ARCHIVE_UID_ERROR = 2,
    MDG_MESSAGE_ARCHIVE_BLOB_ERROR = 3,
    MDG_MESSAGE_ARCHIVE_APPEND_ERROR = 4,
    MDG_MESSAGE_ARCHIVE_DUPLICATE = 5,
    MDG_MESSAGE_ARCHIVE_STORE_ERROR = 6
} mdg_message_archive_outcome;

typedef struct {
    const char *sender_bare;
    const char *sender_full;
    const char *canonical_to;
    const char *target_bare;
    int offline;
    int64_t ts;
    const char *body;
    const sp_node *root;
} mdg_message_archive_req;

typedef struct {
    uint32_t outcome;
    char sender_uid[XMP_UID_BUF];
    char recipient_uid[XMP_UID_BUF];
    int write_sender;
    int write_recipient;
    int recipient_visible;
    int hidden_offline;
} mdg_message_archive_resp;

/* Shared validation/routing analysis matching mdg_message_handle. With
 * emit_out non-NULL (sync path), validation/plain/silent outcomes are emitted
 * to emit_out and 0 is returned; archive-eligible messages return 1 with plan
 * filled and target routing left in out_targets for the caller. With
 * emit_out NULL (async precheck), no output or logs are produced and any
 * non-archive outcome returns 0 (caller falls back to the sync handler). */
typedef struct {
    char sender_bare[MDG_JID_MAX];
    char sender_full[MDG_JID_MAX];
    char canonical_to[MDG_JID_MAX];
    char target_bare[MDG_JID_MAX];
    int msg_type;
    int has_resource;
    int offline;
    int archive;
    const char *body; /* valid only while the source sp_node root is alive */
} mdg_message_plan;

typedef struct {
    mdg_session **items;
    size_t count;
    size_t cap;
} mdg_message_targets;

int mdg_message_prepare_plan(struct mdg_message *m, const mdg_session *sender,
                             const sp_node *root, mdg_message_plan *plan,
                             mdg_message_targets *targets, mdg_out *emit_out);
void mdg_message_targets_free(mdg_message_targets *targets);

/* Pure archive transaction helper: evaluates both owners' XMP-0441 prefs and
 * roster defaults inside tx, generates uids via xmp_new_uid(store), builds the
 * sender/recipient blobs (visible or hidden plain) and appends rows. It never
 * commits or rolls back tx and does not touch presence/registry RAM. */
int mdg_message_archive_txn(xmp_txn *tx, xmp_persistence *store,
                            const mdg_message_archive_req *req,
                            mdg_message_archive_resp *resp, xmp_error *err);

/* Builds post-commit delivery outputs for an async archive continuation from
 * current registry/presence state (re-resolved targets). Offline decisions
 * emit nothing. Returns 0 or -1 on allocation failure. */
int mdg_message_archive_output(struct mdg_message *m, const char *sender_bare,
                               const char *sender_full, const char *canonical_to,
                               const char *target_bare, int msg_type,
                               int has_resource, int offline,
                               const sp_node *root,
                               const mdg_message_archive_resp *res,
                               mdg_out *out);

/* Shared offline take step on an open write transaction. Returns the
 * xmp_status from xmp_offline_take; *page is zeroed on entry. */
xmp_status mdg_message_offline_take_txn(xmp_txn *tx, const char *owner_bare,
                                        size_t max_items, size_t max_bytes,
                                        xmp_archive_page *page,
                                        xmp_error *err);

/* Builds delayed offline delivery messages from a committed page into out in
 * order, skipping corrupt/unparseable/invalid-timestamp rows. Hidden rows have
 * no stanza-id. Sets *has_more from page->complete; on allocation failure sets
 * has_more=0 and returns -1 (already-appended items stay owned by out). */
int mdg_message_offline_build_output(struct mdg_message *m,
                                     const char *session_bare,
                                     mdg_conn_token conn,
                                     const xmp_archive_page *page,
                                     mdg_out *out, int *has_more);

struct mdg_message {
    xmp_persistence *store;
    xa_db *auth_db;
    mdg_registry *registry;
    mdg_presence *presence;
    const char *local_domain;
};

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
