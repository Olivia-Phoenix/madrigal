#include "mdg_message.h"

#include "mdg_jid.h"
#include "mdg_log.h"
#include "mdg_stanza.h"

#include <stdlib.h>
#include <string.h>

#define MDG_MESSAGE_COMPONENT "mdg_message"

enum {
    MSG_TYPE_NORMAL = 0,
    MSG_TYPE_CHAT,
    MSG_TYPE_GROUPCHAT,
    MSG_TYPE_HEADLINE,
    MSG_TYPE_ERROR
};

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

static int append_delivery(const mdg_session *sender, const sp_node *root,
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
    if (mdg_out_add(out, target->conn, copy) != 0) {
        mdg_sg_free(copy);
        mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_COMPONENT,
                "allocation failure queueing message for %s", target->full);
        return -1;
    }
    return 0;
}

typedef struct {
    const mdg_session *sender;
    const sp_node *root;
    const char *canonical_to;
    mdg_out *out;
    size_t delivered;
    int failed;
} deliver_ctx;

static int deliver_visit_cb(void *ud, mdg_session *session)
{
    deliver_ctx *ctx = ud;

    if (append_delivery(ctx->sender, ctx->root, ctx->canonical_to, session,
                        ctx->out) != 0) {
        ctx->failed = 1;
        return 1;
    }
    ctx->delivered++;
    return 0;
}

static int route_bare(mdg_message *m, const mdg_session *sender,
                      const sp_node *root, const char *target_bare,
                      const char *canonical_to, int msg_type,
                      const char *raw_to, mdg_out *out)
{
    deliver_ctx ctx;
    int mode;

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
    ctx.sender = sender;
    ctx.root = root;
    ctx.canonical_to = canonical_to;
    ctx.out = out;
    (void)mdg_presence_bare_targets(m->presence, target_bare, mode,
                                    deliver_visit_cb, &ctx);
    if (ctx.failed) {
        return -1;
    }
    if (ctx.delivered > 0) {
        mdg_log(MDG_LOG_DEBUG, MDG_MESSAGE_COMPONENT,
                "delivered message from %s to %s (%lu resource(s))",
                sender->bare, target_bare, (unsigned long)ctx.delivered);
        return 0;
    }

    if (msg_type == MSG_TYPE_NORMAL || msg_type == MSG_TYPE_CHAT) {
        if (has_body(root)) {
            mdg_log(MDG_LOG_DEBUG, MDG_MESSAGE_COMPONENT,
                    "offline store for %s from %s (body %s)", target_bare,
                    sender->bare, extract_body(root) ? "present" : "empty");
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
            if (append_delivery(sender, root, canonical_to, target, out) !=
                0) {
                return -1;
            }
            mdg_log(MDG_LOG_DEBUG, MDG_MESSAGE_COMPONENT,
                    "delivered message from %s to %s", sender->bare,
                    canonical_to);
            return 0;
        }
        if (msg_type == MSG_TYPE_CHAT) {
            return route_bare(m, sender, root, target_bare, canonical_to,
                              msg_type, raw_to, out);
        }
        mdg_log(MDG_LOG_DEBUG, MDG_MESSAGE_COMPONENT,
                "silently dropping message from %s to %s: no active session",
                sender->bare, canonical_to);
        return 0;
    }

    return route_bare(m, sender, root, target_bare, canonical_to, msg_type,
                      raw_to, out);
}

int mdg_message_offline_step(mdg_message *m, const mdg_session *session,
                             size_t max_items, size_t max_bytes,
                             mdg_out *out, int *has_more)
{
    (void)m;
    (void)session;
    (void)max_items;
    (void)max_bytes;
    (void)out;
    if (has_more) {
        *has_more = 0;
    }
    return 0;
}
