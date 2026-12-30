#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "mdg_message.h"

#include "mdg_jid.h"
#include "mdg_log.h"
#include "mdg_stanza.h"
#include "xmpp_platform.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MDG_MESSAGE_COMPONENT "mdg_message"

enum {
    MSG_TYPE_NORMAL = 0,
    MSG_TYPE_CHAT,
    MSG_TYPE_GROUPCHAT,
    MSG_TYPE_HEADLINE,
    MSG_TYPE_ERROR
};

typedef enum {
    ROUTE_SILENT = 0,
    ROUTE_DELIVER,
    ROUTE_OFFLINE
} route_kind;

typedef struct {
    mdg_session **items;
    size_t count;
    size_t cap;
} session_list;

void mdg_message_init(mdg_message *m, xmp_persistence *store, xa_db *auth_db,
                      mdg_registry *registry, mdg_presence *presence,
                      const char *canonical_local_domain)
{
    if (!m) {
        return;
    }
    memset(m, 0, sizeof *m);
    m->store = store;
    m->auth_db = auth_db;
    m->registry = registry;
    m->presence = presence;
    m->local_domain = canonical_local_domain;
}

static int message_type(const sp_node *root)
{
    const char *type = mdg_sp_attr(root, "type");

    if (type && strcmp(type, "chat") == 0) {
        return MSG_TYPE_CHAT;
    }
    if (type && strcmp(type, "groupchat") == 0) {
        return MSG_TYPE_GROUPCHAT;
    }
    if (type && strcmp(type, "headline") == 0) {
        return MSG_TYPE_HEADLINE;
    }
    if (type && strcmp(type, "error") == 0) {
        return MSG_TYPE_ERROR;
    }
    return MSG_TYPE_NORMAL;
}

static const sp_node *find_body(const sp_node *root)
{
    size_t i;

    if (!root || root->child_count == 0 || !root->children) {
        return NULL;
    }
    for (i = 0; i < root->child_count; i++) {
        const sp_node *c = &root->children[i];
        const char *local = c->local ? c->local : "";
        const char *ns = c->ns ? c->ns : "";

        if (strcmp(local, "body") == 0 &&
            (ns[0] == '\0' || strcmp(ns, "jabber:client") == 0)) {
            return c;
        }
    }
    return NULL;
}

static int has_body(const sp_node *root)
{
    return find_body(root) != NULL;
}

static const char *extract_body(const sp_node *root)
{
    const sp_node *b = find_body(root);

    if (!b || !b->text || b->text[0] == '\0') {
        return NULL;
    }
    return b->text;
}

static const char *raw_to_nonempty(const sp_node *root)
{
    const char *to = mdg_sp_attr(root, "to");

    return (to && to[0] != '\0') ? to : NULL;
}

static const char *error_from(const sp_node *root, const mdg_session *sender)
{
    const char *to = raw_to_nonempty(root);

    return to ? to : sender->bare;
}

static int emit_error(const mdg_session *sender, const sp_node *root,
                      const char *err_type, const char *condition,
                      const char *from, mdg_out *out)
{
    const char *id = mdg_sp_attr(root, "id");
    sg_node *sg = NULL;

    if (id && id[0] == '\0') {
        id = NULL;
    }
    mdg_log(MDG_LOG_INFO, MDG_MESSAGE_COMPONENT,
            "message error %s for %s", condition, sender->full);
    if (mdg_sg_message_error(id, from, sender->full, err_type, condition,
                             &sg) != MDG_SG_OK ||
        !sg) {
        mdg_sg_free(sg);
        return -1;
    }
    if (mdg_out_add(out, sender->conn, sg) != 0) {
        mdg_sg_free(sg);
        return -1;
    }
    return 0;
}

static void session_list_free(session_list *list)
{
    if (!list) {
        return;
    }
    free(list->items);
    list->items = NULL;
    list->count = 0;
    list->cap = 0;
}

static int session_list_push(session_list *list, mdg_session *session)
{
    mdg_session **grown;
    size_t ncap;

    if (list->count < list->cap) {
        list->items[list->count++] = session;
        return 0;
    }
    ncap = list->cap ? list->cap * 2 : 4;
    if (ncap < list->cap || ncap > SIZE_MAX / sizeof *grown) {
        return -1;
    }
    grown = realloc(list->items, ncap * sizeof *grown);
    if (!grown) {
        return -1;
    }
    list->items = grown;
    list->cap = ncap;
    list->items[list->count++] = session;
    return 0;
}

typedef struct {
    session_list *targets;
    int failed;
} collect_ctx;

static int collect_visit_cb(void *ud, mdg_session *session)
{
    collect_ctx *ctx = ud;

    if (session_list_push(ctx->targets, session) != 0) {
        ctx->failed = 1;
        return 1;
    }
    return 0;
}

static int append_plain_delivery(const mdg_session *sender,
                                 const sp_node *root,
                                 const char *canonical_to,
                                 const mdg_session *target, mdg_out *out)
{
    sg_node *copy = NULL;

    if (mdg_sg_copy_with(root, sender->full, canonical_to, &copy) !=
            MDG_SG_OK ||
        !copy) {
        mdg_sg_free(copy);
        mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                "allocation failure copying message for %s", target->full);
        return -1;
    }
    if (mdg_sg_remove_children(copy, MDG_STANZA_ID_NS, "stanza-id") < 0) {
        mdg_sg_free(copy);
        mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                "allocation failure stripping stanza-id for %s",
                target->full);
        return -1;
    }
    if (mdg_out_add(out, target->conn, copy) != 0) {
        mdg_sg_free(copy);
        mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                "allocation failure queueing message for %s", target->full);
        return -1;
    }
    return 0;
}

/* Copies root with normalized from/to, strips client stanza-ids and appends
 * the server stanza-id last. Shared by archive blobs and wire copies so the
 * two can never diverge. */
static int build_archived_node(const sp_node *root, const char *from,
                               const char *to, const char *uid,
                               const char *owner_bare, sg_node **out)
{
    sg_node *node = NULL;

    *out = NULL;
    if (mdg_sg_copy_with(root, from, to, &node) != MDG_SG_OK || !node) {
        mdg_sg_free(node);
        return -1;
    }
    if (mdg_sg_remove_children(node, MDG_STANZA_ID_NS, "stanza-id") < 0 ||
        mdg_sg_append_stanza_id(node, uid, owner_bare) != 0) {
        mdg_sg_free(node);
        return -1;
    }
    *out = node;
    return 0;
}

static int build_stanza_blob(const sp_node *root, const char *from,
                             const char *to, const char *uid,
                             const char *owner_bare, char **bytes,
                             size_t *len)
{
    sg_node *node = NULL;

    *bytes = NULL;
    *len = 0;
    if (build_archived_node(root, from, to, uid, owner_bare, &node) != 0) {
        return -1;
    }
    if (mdg_sg_serialize(node, bytes, len) != MDG_SG_OK) {
        mdg_sg_free(node);
        free(*bytes);
        *bytes = NULL;
        *len = 0;
        return -1;
    }
    mdg_sg_free(node);
    return 0;
}

/* Copies root with normalized from/to and strips every client stanza-id,
 * adding no server stanza-id. Used for hidden offline rows (recipient opted
 * out of archiving). */
static int build_plain_blob(const sp_node *root, const char *from,
                            const char *to, char **bytes, size_t *len)
{
    sg_node *node = NULL;

    *bytes = NULL;
    *len = 0;
    if (mdg_sg_copy_with(root, from, to, &node) != MDG_SG_OK || !node) {
        mdg_sg_free(node);
        return -1;
    }
    if (mdg_sg_remove_children(node, MDG_STANZA_ID_NS, "stanza-id") < 0) {
        mdg_sg_free(node);
        return -1;
    }
    if (mdg_sg_serialize(node, bytes, len) != MDG_SG_OK) {
        mdg_sg_free(node);
        free(*bytes);
        *bytes = NULL;
        *len = 0;
        return -1;
    }
    mdg_sg_free(node);
    return 0;
}

static int prefs_entry_matches(const char *entry, const char *target_full,
                               const char *target_bare)
{
    if (strchr(entry, '/')) {
        return target_full && strcmp(entry, target_full) == 0;
    }
    return target_bare && strcmp(entry, target_bare) == 0;
}

/* Evaluates one owner's XEP-0441 preferences for a message target inside the
 * caller's archive write transaction. Returns 0 with *allowed set, or -1 with
 * err filled on a store failure. Never entries win over always entries even
 * when an out-of-band edit put the same JID in both lists. */
static int archive_allowed(xmp_txn *tx, const char *owner_bare,
                           const char *target_full, const char *target_bare,
                           int *allowed, xmp_error *err)
{
    xmp_mam_prefs prefs;
    bool found = false;
    size_t i;
    int never_match = 0;
    int always_match = 0;

    *allowed = 0;
    memset(&prefs, 0, sizeof prefs);
    xmp_error_clear(err);
    if (xmp_mam_prefs_get(tx, owner_bare, &prefs, &found, err) != XMP_OK) {
        xmp_mam_prefs_free(&prefs);
        return -1;
    }
    for (i = 0; i < prefs.never.count; i++) {
        if (prefs_entry_matches(prefs.never.items[i], target_full,
                                target_bare)) {
            never_match = 1;
            break;
        }
    }
    if (!never_match) {
        for (i = 0; i < prefs.always.count; i++) {
            if (prefs_entry_matches(prefs.always.items[i], target_full,
                                    target_bare)) {
                always_match = 1;
                break;
            }
        }
    }
    if (never_match) {
        *allowed = 0;
    } else if (always_match) {
        *allowed = 1;
    } else if (prefs.default_pref == XMP_MAM_DEFAULT_ALWAYS) {
        *allowed = 1;
    } else if (prefs.default_pref == XMP_MAM_DEFAULT_NEVER) {
        *allowed = 0;
    } else {
        xmp_roster_item item;
        bool item_found = false;

        memset(&item, 0, sizeof item);
        xmp_error_clear(err);
        if (xmp_roster_get(tx, owner_bare, target_bare, &item, &item_found,
                           err) != XMP_OK) {
            xmp_roster_item_free(&item);
            xmp_mam_prefs_free(&prefs);
            return -1;
        }
        xmp_roster_item_free(&item);
        *allowed = item_found ? 1 : 0;
    }
    xmp_mam_prefs_free(&prefs);
    return 0;
}

static int route_bare(mdg_message *m, const mdg_session *sender,
                      const sp_node *root, const char *target_bare,
                      int msg_type, const char *raw_to, session_list *targets,
                      route_kind *route, mdg_out *out)
{
    collect_ctx ctx;
    int mode;

    *route = ROUTE_SILENT;
    if (msg_type == MSG_TYPE_GROUPCHAT) {
        return emit_error(sender, root, "cancel", "service-unavailable",
                          raw_to ? raw_to : sender->bare, out);
    }
    if (msg_type == MSG_TYPE_ERROR) {
        mdg_log(MDG_LOG_DEBUG, MDG_MESSAGE_COMPONENT,
                "silently dropping message error from %s to %s",
                sender->bare, target_bare);
        return 0;
    }

    mode = msg_type == MSG_TYPE_HEADLINE ? MDG_PRESENCE_TARGET_ALL
                                         : MDG_PRESENCE_TARGET_MOST;
    memset(&ctx, 0, sizeof ctx);
    ctx.targets = targets;
    (void)mdg_presence_bare_targets(m->presence, target_bare, mode,
                                    collect_visit_cb, &ctx);
    if (ctx.failed) {
        return -1;
    }
    if (targets->count > 0) {
        *route = ROUTE_DELIVER;
        return 0;
    }
    if (msg_type == MSG_TYPE_NORMAL || msg_type == MSG_TYPE_CHAT) {
        if (has_body(root)) {
            mdg_log(MDG_LOG_DEBUG, MDG_MESSAGE_COMPONENT,
                    "offline store for %s from %s (body %s)", target_bare,
                    sender->bare,
                    extract_body(root) ? "present" : "empty");
            *route = ROUTE_OFFLINE;
        } else {
            mdg_log(MDG_LOG_DEBUG, MDG_MESSAGE_COMPONENT,
                    "silently dropping body-less message from %s to %s: no "
                    "available resource",
                    sender->bare, target_bare);
        }
        return 0;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_MESSAGE_COMPONENT,
            "silently dropping headline from %s to %s: no available resource",
            sender->bare, target_bare);
    return 0;
}

static int deliver_plain_targets(const mdg_session *sender,
                                 const sp_node *root,
                                 const char *canonical_to,
                                 const session_list *targets, mdg_out *out)
{
    size_t i;

    for (i = 0; i < targets->count; i++) {
        if (append_plain_delivery(sender, root, canonical_to,
                                  targets->items[i], out) != 0) {
            return -1;
        }
    }
    return 0;
}

static int deliver_archived_targets(const mdg_session *sender,
                                    const sp_node *root,
                                    const char *canonical_to,
                                    const char *target_bare,
                                    const char *uid,
                                    const session_list *targets,
                                    mdg_out *out)
{
    size_t i;

    for (i = 0; i < targets->count; i++) {
        mdg_session *target = targets->items[i];
        sg_node *copy = NULL;

        if (build_archived_node(root, sender->full, canonical_to, uid,
                                target_bare, &copy) != 0) {
            mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                    "allocation failure building delivery for %s",
                    target->full);
            return -1;
        }
        if (mdg_out_add(out, target->conn, copy) != 0) {
            mdg_sg_free(copy);
            mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                    "allocation failure queueing message for %s",
                    target->full);
            return -1;
        }
    }
    return 0;
}

static int archive_and_deliver(mdg_message *m, const mdg_session *sender,
                               const sp_node *root, const char *canonical_to,
                               const char *target_bare, int offline,
                               const session_list *targets, route_kind route,
                               mdg_out *out)
{
    int is_self = strcmp(sender->bare, target_bare) == 0;
    char uid_s[XMP_UID_BUF];
    char uid_r[XMP_UID_BUF];
    char *sender_bytes = NULL;
    char *recv_bytes = NULL;
    size_t sender_len = 0;
    size_t recv_len = 0;
    const char *body = extract_body(root);
    int64_t now = (int64_t)xp_wall_ms();
    xmp_new_message sm;
    xmp_new_message rm;
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_append_result result;
    int failed = 0;
    int duplicate = 0;
    const char *duplicate_archive = NULL;
    int allow_sender = 0;
    int allow_recipient = 0;
    int recipient_visible;
    int write_sender;
    int write_recipient;
    int visible_rows;
    int hidden_offline;

    memset(uid_s, 0, sizeof uid_s);
    memset(uid_r, 0, sizeof uid_r);
    memset(&sm, 0, sizeof sm);
    memset(&rm, 0, sizeof rm);
    memset(&result, 0, sizeof result);

    if (!m->store) {
        mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                "archive failed for message from %s to %s: no store",
                sender->bare, target_bare);
        return emit_error(sender, root, "wait", "internal-server-error",
                          error_from(root, sender), out);
    }

    xmp_error_clear(&err);
    if (xmp_write_begin(m->store, &tx, &err) != XMP_OK || !tx) {
        if (tx) {
            xmp_rollback(tx);
            tx = NULL;
        }
        mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                "archive write failed for message from %s to %s "
                "(status %d)",
                sender->bare, target_bare, (int)err.code);
        return emit_error(sender, root, "wait", "internal-server-error",
                          error_from(root, sender), out);
    }

    if (is_self) {
        if (archive_allowed(tx, sender->bare, canonical_to, target_bare,
                            &allow_sender, &err) != 0) {
            xmp_rollback(tx);
            tx = NULL;
            mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                    "archive prefs lookup failed archiving message from %s "
                    "to %s (status %d)",
                    sender->bare, target_bare, (int)err.code);
            return emit_error(sender, root, "wait",
                              "internal-server-error",
                              error_from(root, sender), out);
        }
    } else {
        int rc = archive_allowed(tx, sender->bare, canonical_to, target_bare,
                                 &allow_sender, &err);

        if (rc == 0) {
            rc = archive_allowed(tx, target_bare, sender->full, sender->bare,
                                 &allow_recipient, &err);
        }
        if (rc != 0) {
            xmp_rollback(tx);
            tx = NULL;
            mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                    "archive prefs lookup failed archiving message from %s "
                    "to %s (status %d)",
                    sender->bare, target_bare, (int)err.code);
            return emit_error(sender, root, "wait",
                              "internal-server-error",
                              error_from(root, sender), out);
        }
    }

    recipient_visible = is_self ? allow_sender : allow_recipient;
    write_sender = !is_self && allow_sender;
    write_recipient = recipient_visible || offline;

    if (!write_sender && !write_recipient) {
        /* Online message denied for both owners: no archive work needed. */
        xmp_rollback(tx);
        tx = NULL;
        if (route == ROUTE_DELIVER) {
            if (deliver_plain_targets(sender, root, canonical_to, targets,
                                      out) != 0) {
                return -1;
            }
            mdg_log(MDG_LOG_DEBUG, MDG_MESSAGE_COMPONENT,
                    "delivered message from %s to %s (%lu resource(s))",
                    sender->bare, target_bare,
                    (unsigned long)targets->count);
        }
        return 0;
    }

    if (write_sender) {
        xmp_error_clear(&err);
        if (xmp_new_uid(m->store, uid_s, &err) != XMP_OK) {
            xmp_rollback(tx);
            tx = NULL;
            mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                    "uid generation failed archiving message from %s to %s "
                    "(status %d)",
                    sender->bare, target_bare, (int)err.code);
            return emit_error(sender, root, "wait",
                              "internal-server-error",
                              error_from(root, sender), out);
        }
    }
    if (write_recipient) {
        xmp_error_clear(&err);
        if (xmp_new_uid(m->store, uid_r, &err) != XMP_OK) {
            xmp_rollback(tx);
            tx = NULL;
            mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                    "uid generation failed archiving message from %s to %s "
                    "(status %d)",
                    sender->bare, target_bare, (int)err.code);
            return emit_error(sender, root, "wait",
                              "internal-server-error",
                              error_from(root, sender), out);
        }
    }

    if (write_sender &&
        build_stanza_blob(root, sender->full, canonical_to, uid_s,
                          sender->bare, &sender_bytes,
                          &sender_len) != 0) {
        xmp_rollback(tx);
        tx = NULL;
        mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                "allocation failure building archive blob for %s",
                sender->bare);
        return -1;
    }
    if (write_recipient) {
        int blob_rc;

        if (recipient_visible) {
            blob_rc = build_stanza_blob(root, sender->full, canonical_to,
                                        uid_r, target_bare, &recv_bytes,
                                        &recv_len);
        } else {
            blob_rc = build_plain_blob(root, sender->full, canonical_to,
                                       &recv_bytes, &recv_len);
        }
        if (blob_rc != 0) {
            free(sender_bytes);
            sender_bytes = NULL;
            xmp_rollback(tx);
            tx = NULL;
            mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                    "allocation failure building archive blob for %s",
                    target_bare);
            return -1;
        }
    }

    sm.kind = XMP_KIND_CHAT;
    sm.with_jid = target_bare;
    sm.ts = now;
    sm.stanza.data = (const uint8_t *)sender_bytes;
    sm.stanza.len = sender_len;
    sm.body = body;
    sm.mirror_of = NULL;
    sm.offline = false;
    sm.hidden = false;

    rm.kind = XMP_KIND_CHAT;
    rm.with_jid = sender->bare;
    rm.ts = now;
    rm.stanza.data = (const uint8_t *)recv_bytes;
    rm.stanza.len = recv_len;
    rm.body = body;
    rm.mirror_of = NULL;
    rm.offline = offline ? true : false;
    rm.hidden = (offline && !recipient_visible) ? true : false;

    if (write_sender) {
        xmp_error_clear(&err);
        if (xmp_append(tx, sender->bare, uid_s, &sm, &result, &err) !=
            XMP_OK) {
            failed = 1;
        } else if (!result.stored) {
            duplicate = 1;
            duplicate_archive = sender->bare;
            failed = 1;
        }
    }
    if (!failed && write_recipient) {
        xmp_error_clear(&err);
        if (xmp_append(tx, target_bare, uid_r, &rm, &result, &err) !=
            XMP_OK) {
            failed = 1;
        } else if (!result.stored) {
            duplicate = 1;
            duplicate_archive = target_bare;
            failed = 1;
        }
    }
    if (failed) {
        xmp_rollback(tx);
        tx = NULL;
    } else {
        xmp_error_clear(&err);
        if (xmp_commit(tx, &err) != XMP_OK) {
            failed = 1;
        }
        /* xmp_commit always consumes tx. */
        tx = NULL;
    }
    free(sender_bytes);
    free(recv_bytes);
    sender_bytes = NULL;
    recv_bytes = NULL;

    if (failed) {
        if (duplicate) {
            mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                    "archive write rejected duplicate uid for %s archiving "
                    "message from %s to %s",
                    duplicate_archive ? duplicate_archive : target_bare,
                    sender->bare, target_bare);
        } else {
            mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                    "archive write failed for message from %s to %s "
                    "(status %d)",
                    sender->bare, target_bare, (int)err.code);
        }
        return emit_error(sender, root, "wait", "internal-server-error",
                          error_from(root, sender), out);
    }

    visible_rows = (write_sender ? 1 : 0) +
                   ((write_recipient && recipient_visible) ? 1 : 0);
    hidden_offline = (write_recipient && !recipient_visible) ? 1 : 0;
    if (visible_rows > 0) {
        mdg_log(MDG_LOG_DEBUG, MDG_MESSAGE_COMPONENT,
                "archived message from %s to %s (%s)", sender->bare,
                target_bare, offline ? "offline" : "online");
    }
    if (hidden_offline) {
        mdg_log(MDG_LOG_DEBUG, MDG_MESSAGE_COMPONENT,
                "queued unarchived offline message from %s to %s",
                sender->bare, target_bare);
    }
    if (route == ROUTE_DELIVER) {
        if (recipient_visible) {
            if (deliver_archived_targets(sender, root, canonical_to,
                                         target_bare, uid_r, targets,
                                         out) != 0) {
                return -1;
            }
        } else {
            if (deliver_plain_targets(sender, root, canonical_to, targets,
                                      out) != 0) {
                return -1;
            }
        }
        mdg_log(MDG_LOG_DEBUG, MDG_MESSAGE_COMPONENT,
                "delivered message from %s to %s (%lu resource(s))",
                sender->bare, target_bare, (unsigned long)targets->count);
    }
    return 0;
}

int mdg_message_handle(mdg_message *m, const mdg_session *sender,
                       const sp_node *root, mdg_out *out)
{
    const char *from_attr;
    const char *to_attr;
    const char *raw_to;
    mdg_jid fj;
    mdg_jid tj;
    const char *target_bare;
    const char *canonical_to;
    int has_resource = 0;
    int target_has_localpart = 1;
    int is_self;
    int msg_type;
    sg_node *normalized = NULL;
    int measure;
    session_list targets;
    route_kind route = ROUTE_SILENT;
    int archive;
    int offline_decision;
    int rc;

    memset(&targets, 0, sizeof targets);

    if (!m || !sender || !root || !out || !m->local_domain) {
        return -1;
    }

    from_attr = mdg_sp_attr(root, "from");
    if (from_attr) {
        if (mdg_jid_parse(from_attr, &fj) != MDG_JID_OK) {
            return emit_error(sender, root, "modify", "jid-malformed",
                              sender->bare, out);
        }
        if (strcmp(fj.full, sender->full) != 0) {
            return emit_error(sender, root, "auth", "not-authorized",
                              sender->bare, out);
        }
    }

    msg_type = message_type(root);

    raw_to = raw_to_nonempty(root);
    to_attr = mdg_sp_attr(root, "to");
    if (!to_attr || to_attr[0] == '\0') {
        target_bare = sender->bare;
        canonical_to = sender->bare;
        has_resource = 0;
    } else {
        if (mdg_jid_parse(to_attr, &tj) != MDG_JID_OK) {
            return emit_error(sender, root, "modify", "jid-malformed",
                              sender->bare, out);
        }
        if (!mdg_domain_equal(tj.domain, m->local_domain)) {
            return emit_error(sender, root, "cancel",
                              "remote-server-not-found", raw_to, out);
        }
        target_bare = tj.bare;
        has_resource = tj.has_resource;
        target_has_localpart = tj.has_localpart;
        canonical_to = has_resource ? tj.full : tj.bare;
    }

    if (mdg_sg_copy_with(root, sender->full, canonical_to, &normalized) !=
            MDG_SG_OK ||
        !normalized) {
        mdg_sg_free(normalized);
        mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                "allocation failure normalizing message from %s",
                sender->full);
        return -1;
    }
    measure = mdg_sg_measure(normalized, MDG_MESSAGE_XML_MAX);
    mdg_sg_free(normalized);
    normalized = NULL;
    if (measure < 0) {
        mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                "failed to measure message from %s", sender->full);
        return -1;
    }
    if (measure == 0) {
        return emit_error(sender, root, "cancel", "resource-constraint",
                          error_from(root, sender), out);
    }

    is_self = strcmp(target_bare, sender->bare) == 0;
    if (!is_self) {
        int exists = 0;

        if (target_has_localpart) {
            xa_error xerr;

            xa_error_clear(&xerr);
            if (xa_account_exists(m->auth_db, target_bare, &exists, &xerr) !=
                XA_OK) {
                mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                        "account lookup failed for %s", target_bare);
                return emit_error(sender, root, "wait",
                                  "internal-server-error",
                                  error_from(root, sender), out);
            }
        }
        if (!exists) {
            if (msg_type == MSG_TYPE_HEADLINE || msg_type == MSG_TYPE_ERROR) {
                mdg_log(MDG_LOG_DEBUG, MDG_MESSAGE_COMPONENT,
                        "silently dropping message to unknown account %s",
                        target_bare);
                return 0;
            }
            return emit_error(sender, root, "cancel", "service-unavailable",
                              error_from(root, sender), out);
        }
    }

    if (has_resource) {
        mdg_session *target =
            mdg_registry_find_active(m->registry, canonical_to);

        if (target) {
            if (session_list_push(&targets, target) != 0) {
                session_list_free(&targets);
                return -1;
            }
            route = ROUTE_DELIVER;
        } else if (msg_type == MSG_TYPE_CHAT) {
            if (route_bare(m, sender, root, target_bare, msg_type, raw_to,
                           &targets, &route, out) != 0) {
                session_list_free(&targets);
                return -1;
            }
        } else {
            mdg_log(MDG_LOG_DEBUG, MDG_MESSAGE_COMPONENT,
                    "silently dropping message from %s to %s: no active "
                    "session",
                    sender->bare, canonical_to);
        }
    } else {
        if (route_bare(m, sender, root, target_bare, msg_type, raw_to,
                       &targets, &route, out) != 0) {
            session_list_free(&targets);
            return -1;
        }
    }

    archive = route != ROUTE_SILENT &&
              (msg_type == MSG_TYPE_NORMAL || msg_type == MSG_TYPE_CHAT) &&
              has_body(root);
    offline_decision = route == ROUTE_OFFLINE;

    if (!archive) {
        if (route == ROUTE_DELIVER) {
            if (deliver_plain_targets(sender, root, canonical_to, &targets,
                                      out) != 0) {
                session_list_free(&targets);
                return -1;
            }
            mdg_log(MDG_LOG_DEBUG, MDG_MESSAGE_COMPONENT,
                    "delivered message from %s to %s (%lu resource(s))",
                    sender->bare, target_bare,
                    (unsigned long)targets.count);
        }
        session_list_free(&targets);
        return 0;
    }

    rc = archive_and_deliver(m, sender, root, canonical_to, target_bare,
                             offline_decision, &targets, route, out);
    session_list_free(&targets);
    return rc;
}

static int format_delay_stamp(int64_t ts_ms, char *stamp, size_t cap)
{
    time_t t = (time_t)(ts_ms / 1000);
    struct tm tm;
    int n;

    memset(&tm, 0, sizeof tm);
#ifdef _WIN32
    if (gmtime_s(&tm, &t) != 0) {
        return -1;
    }
#else
    if (gmtime_r(&t, &tm) == NULL) {
        return -1;
    }
#endif
    n = snprintf(stamp, cap, "%04d-%02d-%02dT%02d:%02d:%02dZ",
                 tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour,
                 tm.tm_min, tm.tm_sec);
    if (n < 0 || (size_t)n >= cap) {
        return -1;
    }
    return 0;
}

int mdg_message_offline_step(mdg_message *m, const mdg_session *session,
                             size_t max_items, size_t max_bytes,
                             mdg_out *out, int *has_more)
{
    xmp_archive_page page;
    xmp_txn *tx = NULL;
    xmp_error err;
    size_t i;

    if (has_more) {
        *has_more = 0;
    }
    if (!m || !session || !out || !has_more || !m->store ||
        !m->local_domain || max_items == 0 || max_bytes == 0) {
        return -1;
    }

    memset(&page, 0, sizeof page);
    xmp_error_clear(&err);
    if (xmp_write_begin(m->store, &tx, &err) != XMP_OK || !tx) {
        if (tx) {
            xmp_rollback(tx);
        }
        mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                "offline delivery for %s failed to begin transaction "
                "(status %d)",
                session->bare, (int)err.code);
        return -1;
    }
    xmp_error_clear(&err);
    if (xmp_offline_take(tx, session->bare, max_items, max_bytes, &page,
                         &err) != XMP_OK) {
        xmp_rollback(tx);
        xmp_archive_page_free(&page);
        mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                "offline delivery for %s failed to take pending messages "
                "(status %d)",
                session->bare, (int)err.code);
        return -1;
    }
    xmp_error_clear(&err);
    if (xmp_commit(tx, &err) != XMP_OK) {
        /* xmp_commit always consumes tx. */
        xmp_archive_page_free(&page);
        mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                "offline delivery for %s failed to commit (status %d)",
                session->bare, (int)err.code);
        return -1;
    }
    *has_more = page.complete ? 0 : 1;

    for (i = 0; i < page.count; i++) {
        const xmp_archived_message *item = &page.items[i];
        sp_node *parsed = NULL;
        sg_node *node = NULL;
        char stamp[32];

        if (!item->stanza.data || item->stanza.len == 0) {
            continue;
        }
        if (mdg_sp_parse_stanza(item->stanza.data, item->stanza.len,
                                &parsed) != MDG_SG_OK ||
            !parsed) {
            mdg_sp_free(parsed);
            mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                    "offline message %s for %s failed to parse; skipped",
                    item->uid, session->bare);
            continue;
        }
        if (mdg_sg_from_sp(parsed, NULL, &node) != MDG_SG_OK || !node) {
            mdg_sp_free(parsed);
            mdg_sg_free(node);
            mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                    "offline message %s for %s failed to build stanza; "
                    "skipped",
                    item->uid, session->bare);
            continue;
        }
        mdg_sp_free(parsed);

        if (format_delay_stamp(item->ts, stamp, sizeof stamp) != 0) {
            mdg_sg_free(node);
            mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                    "offline message %s for %s has an invalid timestamp; "
                    "skipped",
                    item->uid, session->bare);
            continue;
        }
        if (mdg_sg_append_delay(node, m->local_domain, stamp) != 0) {
            mdg_sg_free(node);
            mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                    "allocation failure adding delay to offline message %s "
                    "for %s",
                    item->uid, session->bare);
            *has_more = 0;
            xmp_archive_page_free(&page);
            return -1;
        }
        if (mdg_out_add(out, session->conn, node) != 0) {
            mdg_sg_free(node);
            mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                    "allocation failure queueing offline message %s for %s",
                    item->uid, session->bare);
            *has_more = 0;
            xmp_archive_page_free(&page);
            return -1;
        }
    }

    xmp_archive_page_free(&page);
    return 0;
}
