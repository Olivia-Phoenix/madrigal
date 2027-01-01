#include "mdg_roster.h"

#include "mdg_async.h"
#include "mdg_jid.h"
#include "mdg_log.h"
#include "mdg_presence.h"
#include "regionq.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MDG_ROSTER_COMPONENT "mdg_roster"
#define MDG_ROSTER_CLIENT_NS "jabber:client"

/* ---- sg_node builders (arena==NULL keeps the original heap ownership) -- */

static char *dup_str(const char *s)
{
    size_t n;
    char *d;

    if (!s) {
        return NULL;
    }
    n = strlen(s) + 1;
    d = malloc(n);
    if (d) {
        memcpy(d, s, n);
    }
    return d;
}

static char *dup_str_a(rq_arena *a, const char *s)
{
    if (a) {
        return mdg_sg_arena_strdup(a, s);
    }
    return dup_str(s);
}

static int fill_node(rq_arena *a, sg_node *n, const char *ns,
                     const char *local)
{
    n->ns = dup_str_a(a, ns ? ns : "");
    n->local = dup_str_a(a, local);
    if (!n->ns || !n->local) {
        return -1;
    }
    return 0;
}

static int alloc_attrs(rq_arena *a, sg_node *n, size_t count)
{
    if (count == 0) {
        return 0;
    }
    if (a) {
        sg_attr *attrs = mdg_sg_arena_alloc_attrs(a, count);

        if (!attrs) {
            return -1;
        }
        n->attrs = attrs;
        n->attr_count = count;
        return 0;
    }
    if (count > SIZE_MAX / sizeof(sg_attr)) {
        return -1;
    }
    n->attrs = calloc(count, sizeof(sg_attr));
    if (!n->attrs) {
        return -1;
    }
    n->attr_count = count;
    return 0;
}

static int set_attr(rq_arena *a, sg_node *n, size_t idx, const char *local,
                    const char *value)
{
    sg_attr *at = (sg_attr *)&n->attrs[idx];

    at->ns = dup_str_a(a, "");
    at->local = dup_str_a(a, local);
    at->value = dup_str_a(a, value);
    if (!at->ns || !at->local || !at->value) {
        return -1;
    }
    return 0;
}

static int alloc_children(rq_arena *a, sg_node *n, size_t count)
{
    if (count == 0) {
        return 0;
    }
    if (a) {
        sg_node *kids = mdg_sg_arena_alloc_nodes(a, count);

        if (!kids) {
            return -1;
        }
        n->children = kids;
        n->child_count = count;
        return 0;
    }
    if (count > SIZE_MAX / sizeof(sg_node)) {
        return -1;
    }
    n->children = calloc(count, sizeof(sg_node));
    if (!n->children) {
        return -1;
    }
    n->child_count = count;
    return 0;
}

static const char *subscription_name(xmp_roster_subscription s)
{
    switch (s) {
    case XMP_ROSTER_NONE:
        return "none";
    case XMP_ROSTER_TO:
        return "to";
    case XMP_ROSTER_FROM:
        return "from";
    case XMP_ROSTER_BOTH:
        return "both";
    }
    return "none";
}

static int fill_item_node(rq_arena *a, sg_node *n,
                          const xmp_roster_item *item)
{
    size_t attr_count = 2; /* jid, subscription */
    int has_name = item->name && item->name[0] != '\0';
    size_t idx = 0;
    size_t i;

    if (!item->jid) {
        return -1;
    }
    if (has_name) {
        attr_count++;
    }
    if (item->ask_subscribe) {
        attr_count++;
    }
    if (fill_node(a, n, MDG_ROSTER_NS, "item") != 0) {
        return -1;
    }
    if (alloc_attrs(a, n, attr_count) != 0) {
        return -1;
    }
    if (set_attr(a, n, idx++, "jid", item->jid) != 0) {
        return -1;
    }
    if (has_name && set_attr(a, n, idx++, "name", item->name) != 0) {
        return -1;
    }
    if (set_attr(a, n, idx++, "subscription",
                 subscription_name(item->subscription)) != 0) {
        return -1;
    }
    if (item->ask_subscribe &&
        set_attr(a, n, idx++, "ask", "subscribe") != 0) {
        return -1;
    }
    if (item->group_count > 0) {
        if (!item->groups) {
            return -1;
        }
        if (alloc_children(a, n, item->group_count) != 0) {
            return -1;
        }
        for (i = 0; i < item->group_count; i++) {
            sg_node *g = (sg_node *)&n->children[i];

            if (!item->groups[i] ||
                fill_node(a, g, MDG_ROSTER_NS, "group") != 0) {
                return -1;
            }
            g->text = dup_str_a(a, item->groups[i]);
            if (!g->text) {
                return -1;
            }
        }
    }
    return 0;
}

static int fill_remove_item_node(rq_arena *a, sg_node *n,
                                 const char *contact)
{
    if (fill_node(a, n, MDG_ROSTER_NS, "item") != 0) {
        return -1;
    }
    if (alloc_attrs(a, n, 2) != 0) {
        return -1;
    }
    if (set_attr(a, n, 0, "jid", contact) != 0) {
        return -1;
    }
    if (set_attr(a, n, 1, "subscription", "remove") != 0) {
        return -1;
    }
    return 0;
}

static int fill_query_node(rq_arena *a, sg_node *q,
                           const xmp_roster_items *items)
{
    size_t i;

    if (fill_node(a, q, MDG_ROSTER_NS, "query") != 0) {
        return -1;
    }
    if (!items || items->count == 0) {
        return 0;
    }
    if (!items->items) {
        return -1;
    }
    if (alloc_children(a, q, items->count) != 0) {
        return -1;
    }
    for (i = 0; i < items->count; i++) {
        if (fill_item_node(a, &((sg_node *)q->children)[i],
                           &items->items[i]) != 0) {
            return -1;
        }
    }
    return 0;
}

static int fill_push_query_node(rq_arena *a, sg_node *q,
                                const xmp_roster_item *item,
                                const char *remove_contact)
{
    if (fill_node(a, q, MDG_ROSTER_NS, "query") != 0) {
        return -1;
    }
    if (alloc_children(a, q, 1) != 0) {
        return -1;
    }
    if (remove_contact) {
        return fill_remove_item_node(a, &((sg_node *)q->children)[0],
                                     remove_contact);
    }
    return fill_item_node(a, &((sg_node *)q->children)[0], item);
}

static sg_node *iq_new(rq_arena *a, const char *type, const char *id,
                       const char *from, const char *to)
{
    sg_node *iq = a ? mdg_sg_arena_node_new(a, MDG_ROSTER_CLIENT_NS, "iq")
                    : calloc(1, sizeof *iq);
    size_t attr_count;
    size_t idx = 0;

    if (!iq) {
        return NULL;
    }
    if (!a && fill_node(a, iq, MDG_ROSTER_CLIENT_NS, "iq") != 0) {
        mdg_sg_free(iq);
        return NULL;
    }
    attr_count = 1 + (id ? 1u : 0u) + (from ? 1u : 0u) + (to ? 1u : 0u);
    if (alloc_attrs(a, iq, attr_count) != 0) {
        if (!a) {
            mdg_sg_free(iq);
        }
        return NULL;
    }
    if (set_attr(a, iq, idx++, "type", type) != 0 ||
        (id && set_attr(a, iq, idx++, "id", id) != 0) ||
        (from && set_attr(a, iq, idx++, "from", from) != 0) ||
        (to && set_attr(a, iq, idx++, "to", to) != 0)) {
        if (!a) {
            mdg_sg_free(iq);
        }
        return NULL;
    }
    return iq;
}

static sg_node *build_result_iq(rq_arena *a, const char *id, const char *from,
                                const char *to,
                                const xmp_roster_items *items)
{
    sg_node *iq = iq_new(a, "result", id, from, to);

    if (!iq) {
        return NULL;
    }
    if (alloc_children(a, iq, 1) != 0) {
        if (!a) {
            mdg_sg_free(iq);
        }
        return NULL;
    }
    if (fill_query_node(a, (sg_node *)&iq->children[0], items) != 0) {
        if (!a) {
            mdg_sg_free(iq);
        }
        return NULL;
    }
    return iq;
}

static sg_node *build_push_iq(rq_arena *a, const char *id, const char *from,
                              const char *to, const xmp_roster_item *item,
                              const char *remove_contact)
{
    sg_node *iq = iq_new(a, "set", id, from, to);

    if (!iq) {
        return NULL;
    }
    if (alloc_children(a, iq, 1) != 0) {
        if (!a) {
            mdg_sg_free(iq);
        }
        return NULL;
    }
    if (fill_push_query_node(a, (sg_node *)&iq->children[0], item,
                             remove_contact) != 0) {
        if (!a) {
            mdg_sg_free(iq);
        }
        return NULL;
    }
    return iq;
}

/* ---- errors and logging ----------------------------------------------- */

static const char *error_id(const sp_node *root)
{
    const char *id = mdg_sp_attr(root, "id");

    return (id && id[0] != '\0') ? id : NULL;
}

static void log_store_error(const char *what, xmp_status st)
{
    mdg_log(MDG_LOG_ERROR, MDG_ROSTER_COMPONENT,
            "roster store error during %s (status %d)", what, (int)st);
}

static int reject_error(rq_arena *a, mdg_out *out, const mdg_session *sender,
                        const sp_node *root, const char *from,
                        const char *err_type, const char *condition,
                        const char *reason)
{
    sg_node *stanza = NULL;
    mdg_sg_status st;

    mdg_log(MDG_LOG_INFO, MDG_ROSTER_COMPONENT,
            "sending error to sender: %s (%s)", condition, reason);
    if (a) {
        st = mdg_sg_iq_error_a(error_id(root), from, sender->full, err_type,
                               condition, root, a, &stanza);
    } else {
        st = mdg_sg_iq_error(error_id(root), from, sender->full, err_type,
                             condition, root, &stanza);
    }
    if (st != MDG_SG_OK || !stanza) {
        return -1;
    }
    if (mdg_out_add(out, sender->conn, stanza) != 0) {
        if (!a) {
            mdg_sg_free(stanza);
        }
        return -1;
    }
    return 0;
}

static int fail_with_error(rq_arena *a, mdg_out *out,
                           const mdg_session *sender, const sp_node *root,
                           const char *err_type, const char *condition,
                           const char *reason)
{
    if (reject_error(a, out, sender, root, sender->bare, err_type, condition,
                     reason) != 0) {
        mdg_out_free(out);
        return -1;
    }
    return 0;
}

/* ---- roster pushes ----------------------------------------------------- */

static int build_push_for_session(mdg_roster *r, const mdg_session *session,
                                  const char *owner_bare,
                                  const xmp_roster_item *item,
                                  const char *remove_contact,
                                  mdg_out *out)
{
    char id[48];
    sg_node *push;
    int n;

    n = snprintf(id, sizeof id, "mdg-roster-push-%llu", r->push_id++);
    if (n < 0 || (size_t)n >= sizeof id) {
        return -1;
    }
    {
        rq_arena *a = NULL;

        if (!out) {
            return -1;
        }
        if (out->mode == MDG_OUT_ARENA) {
            a = out->arena;
        } else if (out->mode != MDG_OUT_HEAP) {
            return -1;
        }
        push = build_push_iq(a, id, owner_bare, session->full, item,
                             remove_contact);
        if (!push) {
            return -1;
        }
        if (mdg_out_add(out, session->conn, push) != 0) {
            if (!a) {
                mdg_sg_free(push);
            }
            return -1;
        }
    }
    mdg_log(MDG_LOG_DEBUG, MDG_ROSTER_COMPONENT, "pushing roster to %s",
            session->full);
    return 0;
}

typedef struct {
    mdg_roster *r;
    const char *owner_bare;
    const xmp_roster_item *item;
    const char *remove_contact;
    mdg_conn_token exclude_token;
    mdg_out *out;
    int failed;
} push_visit_ctx;

static int push_visit(void *ctx, mdg_session *session)
{
    push_visit_ctx *p = ctx;

    if (p->exclude_token != MDG_CONN_TOKEN_NONE &&
        session->conn == p->exclude_token) {
        return 0;
    }
    if (build_push_for_session(p->r, session, p->owner_bare, p->item,
                               p->remove_contact, p->out) != 0) {
        p->failed = 1;
        return 1;
    }
    return 0;
}

static int push_to_owner_resources_ex(mdg_roster *r, const char *owner_bare,
                                      const xmp_roster_item *item,
                                      const char *remove_contact,
                                      mdg_conn_token exclude_token,
                                      mdg_out *out)
{
    push_visit_ctx ctx;

    ctx.r = r;
    ctx.owner_bare = owner_bare;
    ctx.item = item;
    ctx.remove_contact = remove_contact;
    ctx.exclude_token = exclude_token;
    ctx.out = out;
    ctx.failed = 0;
    if (r->registry) {
        (void)mdg_registry_visit_bare(r->registry, owner_bare, push_visit,
                                      &ctx);
    }
    return ctx.failed ? -1 : 0;
}

static int push_to_owner_resources(mdg_roster *r, const char *owner_bare,
                                   const xmp_roster_item *item,
                                   const char *remove_contact,
                                   mdg_out *out)
{
    return push_to_owner_resources_ex(r, owner_bare, item, remove_contact,
                                      MDG_CONN_TOKEN_NONE, out);
}

/* ---- shared roster set validation/parse ------------------------------- */

const char *mdg_roster_set_parse_reason(int parse_rc)
{
    switch (parse_rc) {
    case MDG_ROSTER_SET_PARSE_NEEDS_ONE_ITEM:
        return "roster set needs one item";
    case MDG_ROSTER_SET_PARSE_CHILD_NOT_ITEM:
        return "roster set child is not an item";
    case MDG_ROSTER_SET_PARSE_MISSING_JID:
        return "roster item missing jid";
    case MDG_ROSTER_SET_PARSE_BAD_JID:
        return "roster item jid invalid";
    case MDG_ROSTER_SET_PARSE_ASK_FORBIDDEN:
        return "roster item ask forbidden";
    case MDG_ROSTER_SET_PARSE_SUB_FORBIDDEN:
        return "roster item subscription forbidden";
    case MDG_ROSTER_SET_PARSE_NAME_TOO_LONG:
        return "roster item name too long";
    case MDG_ROSTER_SET_PARSE_ITEM_INVALID:
        return "roster item invalid";
    case MDG_ROSTER_SET_PARSE_GROUP_INVALID:
        return "roster item group invalid";
    case MDG_ROSTER_SET_PARSE_TOO_MANY_GROUPS:
        return "too many groups";
    default:
        return "roster set malformed";
    }
}

int mdg_roster_parse_set(const sp_node *query, mdg_roster_set_input *out)
{
    const sp_node *item;
    const char *jid_attr;
    const char *ask_attr;
    const char *sub_attr;
    const char *name_attr;
    mdg_jid parsed;
    size_t i;

    if (!out)
        return MDG_ROSTER_SET_PARSE_NEEDS_ONE_ITEM;
    memset(out, 0, sizeof *out);
    if (!query || query->child_count != 1 || !query->children)
        return MDG_ROSTER_SET_PARSE_NEEDS_ONE_ITEM;
    item = &query->children[0];
    if (!item->local || strcmp(item->local, "item") != 0 || !item->ns ||
        strcmp(item->ns, MDG_ROSTER_NS) != 0)
        return MDG_ROSTER_SET_PARSE_CHILD_NOT_ITEM;
    jid_attr = mdg_sp_attr(item, "jid");
    if (!jid_attr)
        return MDG_ROSTER_SET_PARSE_MISSING_JID;
    if (mdg_jid_parse(jid_attr, &parsed) != MDG_JID_OK ||
        !parsed.has_localpart || parsed.has_resource)
        return MDG_ROSTER_SET_PARSE_BAD_JID;
    memcpy(out->contact, parsed.bare, strlen(parsed.bare) + 1u);
    ask_attr = mdg_sp_attr(item, "ask");
    if (ask_attr)
        return MDG_ROSTER_SET_PARSE_ASK_FORBIDDEN;
    sub_attr = mdg_sp_attr(item, "subscription");
    if (sub_attr && strcmp(sub_attr, "remove") != 0)
        return MDG_ROSTER_SET_PARSE_SUB_FORBIDDEN;
    if (sub_attr) {
        out->is_remove = 1;
        return MDG_ROSTER_SET_PARSE_OK;
    }
    name_attr = mdg_sp_attr(item, "name");
    if (name_attr) {
        if (name_attr[0] == '\0')
            name_attr = NULL;
        else if (strlen(name_attr) > MDG_ROSTER_NAME_MAX)
            return MDG_ROSTER_SET_PARSE_NAME_TOO_LONG;
    }
    out->name = name_attr;
    if (item->child_count > 0 && !item->children)
        return MDG_ROSTER_SET_PARSE_ITEM_INVALID;
    for (i = 0; i < item->child_count; i++) {
        const sp_node *c = &item->children[i];
        const char *cns = c->ns ? c->ns : "";
        const char *clocal = c->local ? c->local : "";
        const char *text;
        size_t tlen;
        size_t j;
        int duplicate = 0;

        if (strcmp(cns, MDG_ROSTER_NS) != 0 ||
            strcmp(clocal, "group") != 0)
            continue;
        text = c->text ? c->text : "";
        tlen = strlen(text);
        if (tlen == 0 || tlen > MDG_ROSTER_GROUP_MAX)
            return MDG_ROSTER_SET_PARSE_GROUP_INVALID;
        for (j = 0; j < out->group_count; j++) {
            if (strcmp(out->groups[j], text) == 0) {
                duplicate = 1;
                break;
            }
        }
        if (duplicate)
            continue;
        if (out->group_count >= MDG_ROSTER_GROUPS_MAX)
            return MDG_ROSTER_SET_PARSE_TOO_MANY_GROUPS;
        out->groups[out->group_count++] = text;
    }
    return MDG_ROSTER_SET_PARSE_OK;
}

int mdg_roster_is_async_set(const sp_node *root)
{
    const sp_node *query;
    const char *type;
    mdg_roster_set_input in;

    if (!root || !root->local || strcmp(root->local, "iq") != 0)
        return 0;
    if (root->ns && strcmp(root->ns, MDG_ROSTER_CLIENT_NS) != 0)
        return 0;
    if (root->child_count != 1 || !root->children)
        return 0;
    type = mdg_sp_attr(root, "type");
    if (!type || strcmp(type, "set") != 0)
        return 0;
    query = &root->children[0];
    if (!query->ns || strcmp(query->ns, MDG_ROSTER_NS) != 0 ||
        !query->local || strcmp(query->local, "query") != 0)
        return 0;
    if (mdg_roster_parse_set(query, &in) != MDG_ROSTER_SET_PARSE_OK ||
        in.is_remove)
        return 0;
    return 1;
}

int mdg_roster_parse_remove_set(const sp_node *root,
                                char out[MDG_JID_MAX])
{
    const sp_node *query;
    const char *type;
    mdg_roster_set_input in;

    if (!root || !root->local || strcmp(root->local, "iq") != 0)
        return 0;
    if (root->ns && strcmp(root->ns, MDG_ROSTER_CLIENT_NS) != 0)
        return 0;
    if (root->child_count != 1 || !root->children)
        return 0;
    type = mdg_sp_attr(root, "type");
    if (!type || strcmp(type, "set") != 0)
        return 0;
    query = &root->children[0];
    if (!query->ns || strcmp(query->ns, MDG_ROSTER_NS) != 0 ||
        !query->local || strcmp(query->local, "query") != 0)
        return 0;
    if (mdg_roster_parse_set(query, &in) != MDG_ROSTER_SET_PARSE_OK ||
        !in.is_remove)
        return 0;
    if (out)
        memcpy(out, in.contact, strlen(in.contact) + 1u);
    return 1;
}

/* ---- handlers ---------------------------------------------------------- */

static int handle_get(mdg_roster *r, const mdg_session *sender,
                      const sp_node *root, const sp_node *query,
                      rq_arena *a, mdg_out *out)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_items items;
    xmp_status st;
    sg_node *result;
    int fits;

    if (query->child_count > 0) {
        return fail_with_error(a, out, sender, root, "modify", "bad-request",
                               "roster get query has children");
    }

    xmp_error_clear(&err);
    memset(&items, 0, sizeof items);
    st = xmp_read_begin(r->store, &tx, &err);
    if (st != XMP_OK || !tx) {
        log_store_error("roster read begin", st);
        return fail_with_error(a, out, sender, root, "wait",
                               "internal-server-error", "roster read failed");
    }
    st = xmp_roster_list(tx, sender->bare, &items, &err);
    xmp_rollback(tx);
    if (st != XMP_OK) {
        xmp_roster_items_free(&items);
        log_store_error("roster list", st);
        return fail_with_error(a, out, sender, root, "wait",
                               "internal-server-error", "roster list failed");
    }

    result = build_result_iq(a, error_id(root), sender->bare, sender->full,
                             &items);
    xmp_roster_items_free(&items);
    if (!result) {
        mdg_out_free(out);
        return -1;
    }
    fits = mdg_sg_measure((const sg_node *)&result->children[0],
                          MDG_ROSTER_QUERY_XML_MAX);
    if (fits != 1) {
        if (fits == 0) {
            mdg_log(MDG_LOG_ERROR, MDG_ROSTER_COMPONENT,
                    "roster query exceeds serialized budget for %s",
                    sender->bare);
        } else {
            mdg_log(MDG_LOG_ERROR, MDG_ROSTER_COMPONENT,
                    "roster query serialization failed for %s", sender->bare);
        }
        rq_reset(a);
        return fail_with_error(a, out, sender, root, "wait",
                               "internal-server-error",
                               "roster query over budget");
    }
    if (mdg_out_add(out, sender->conn, result) != 0) {
        mdg_out_free(out);
        return -1;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_ROSTER_COMPONENT, "serving roster get for %s",
            sender->full);
    return 0;
}

static int handle_remove(mdg_roster *r, const mdg_session *sender,
                         const sp_node *root, const char *contact,
                         rq_arena *a, mdg_out *out)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_status st;
    bool removed = false;
    sg_node *result;

    xmp_error_clear(&err);
    st = (MDG_NOTE_SYNC_WRITE(), xmp_write_begin(r->store, &tx, &err));
    if (st != XMP_OK || !tx) {
        log_store_error("roster remove begin", st);
        return fail_with_error(a, out, sender, root, "wait",
                               "internal-server-error",
                               "roster write failed");
    }
    st = xmp_roster_remove(tx, sender->bare, contact, &removed, &err);
    if (st != XMP_OK) {
        xmp_rollback(tx);
        log_store_error("roster remove", st);
        return fail_with_error(a, out, sender, root, "wait",
                               "internal-server-error", "roster remove failed");
    }
    if (!removed) {
        xmp_rollback(tx);
        return fail_with_error(a, out, sender, root, "cancel", "item-not-found",
                               "roster item absent");
    }
    st = xmp_commit(tx, &err);
    if (st != XMP_OK) {
        log_store_error("roster remove commit", st);
        return fail_with_error(a, out, sender, root, "wait",
                               "internal-server-error", "roster commit failed");
    }

    result = build_result_iq(a, error_id(root), sender->bare, sender->full,
                             NULL);
    if (!result) {
        mdg_out_free(out);
        return -1;
    }
    if (mdg_out_add(out, sender->conn, result) != 0) {
        mdg_out_free(out);
        return -1;
    }
    if (push_to_owner_resources(r, sender->bare, NULL, contact, out) != 0) {
        mdg_out_free(out);
        return -1;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_ROSTER_COMPONENT,
            "removed roster item %s for %s", contact, sender->bare);
    return 0;
}

int mdg_roster_set_txn(xmp_txn *tx, const char *owner, const char *contact,
                       const char *name, const char *const *groups,
                       size_t group_count, xmp_roster_item *stored_out,
                       int *list_fits_out, xmp_error *err)
{
    xmp_roster_items items;
    xmp_status st;
    int fits;

    if (stored_out)
        memset(stored_out, 0, sizeof *stored_out);
    if (list_fits_out)
        *list_fits_out = 1;
    if (!tx || !owner || !contact || !stored_out) {
        if (err) {
            xmp_error_clear(err);
            err->code = XMP_INVALID_ARGUMENT;
        }
        return MDG_ROSTER_SET_OUTCOME_STORE_FAILED;
    }
    st = xmp_roster_set(tx, owner, contact, name, groups, group_count,
                        stored_out, err);
    if (st != XMP_OK) {
        xmp_roster_item_free(stored_out);
        return MDG_ROSTER_SET_OUTCOME_STORE_FAILED;
    }
    fits = mdg_roster_measure_item(stored_out);
    if (fits != 1) {
        if (list_fits_out)
            *list_fits_out = fits;
        return fits == 0 ? MDG_ROSTER_SET_OUTCOME_ITEM_BUDGET
                         : MDG_ROSTER_SET_OUTCOME_ITEM_ERROR;
    }
    memset(&items, 0, sizeof items);
    st = xmp_roster_list(tx, owner, &items, err);
    if (st != XMP_OK) {
        xmp_roster_items_free(&items);
        if (list_fits_out)
            *list_fits_out = -1;
        return MDG_ROSTER_SET_OUTCOME_LIST_FAILED;
    }
    fits = mdg_roster_measure_query(&items);
    xmp_roster_items_free(&items);
    if (list_fits_out)
        *list_fits_out = fits;
    if (fits != 1)
        return fits == 0 ? MDG_ROSTER_SET_OUTCOME_QUERY_BUDGET
                         : MDG_ROSTER_SET_OUTCOME_QUERY_ERROR;
    return MDG_ROSTER_SET_OUTCOME_OK;
}

static int handle_set(mdg_roster *r, const mdg_session *sender,
                      const sp_node *root, const sp_node *query,
                      rq_arena *a, mdg_out *out)
{
    mdg_roster_set_input in;
    int parse_rc;
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_item stored;
    xmp_status st;
    sg_node *result;
    int fits = 1;
    int outcome;

    parse_rc = mdg_roster_parse_set(query, &in);
    if (parse_rc != MDG_ROSTER_SET_PARSE_OK) {
        return fail_with_error(a, out, sender, root, "modify", "bad-request",
                               mdg_roster_set_parse_reason(parse_rc));
    }
    if (in.is_remove) {
        if (r->presence != NULL) {
            return mdg_presence_roster_remove(r->presence, r, sender, root,
                                              in.contact, out);
        }
        return handle_remove(r, sender, root, in.contact, a, out);
    }

    xmp_error_clear(&err);
    memset(&stored, 0, sizeof stored);
    st = (MDG_NOTE_SYNC_WRITE(), xmp_write_begin(r->store, &tx, &err));
    if (st != XMP_OK || !tx) {
        log_store_error("roster set begin", st);
        return fail_with_error(a, out, sender, root, "wait",
                               "internal-server-error", "roster write failed");
    }
    outcome = mdg_roster_set_txn(tx, sender->bare, in.contact, in.name,
                                 in.groups, in.group_count, &stored, &fits,
                                 &err);
    if (outcome != MDG_ROSTER_SET_OUTCOME_OK) {
        xmp_rollback(tx);
        xmp_roster_item_free(&stored);
        switch (outcome) {
        case MDG_ROSTER_SET_OUTCOME_STORE_FAILED:
            log_store_error("roster set", err.code);
            return fail_with_error(a, out, sender, root, "wait",
                                   "internal-server-error",
                                   "roster set failed");
        case MDG_ROSTER_SET_OUTCOME_ITEM_BUDGET:
            return fail_with_error(a, out, sender, root, "wait",
                                   "resource-constraint",
                                   "roster item exceeds item budget");
        case MDG_ROSTER_SET_OUTCOME_ITEM_ERROR:
            mdg_log(MDG_LOG_ERROR, MDG_ROSTER_COMPONENT,
                    "roster item serialization failed for %s", sender->bare);
            return fail_with_error(a, out, sender, root, "wait",
                                   "internal-server-error",
                                   "roster item serialization failed");
        case MDG_ROSTER_SET_OUTCOME_LIST_FAILED:
            log_store_error("roster list", err.code);
            return fail_with_error(a, out, sender, root, "wait",
                                   "internal-server-error",
                                   "roster list failed");
        case MDG_ROSTER_SET_OUTCOME_QUERY_BUDGET:
            return fail_with_error(a, out, sender, root, "wait",
                                   "resource-constraint",
                                   "roster exceeds query budget");
        case MDG_ROSTER_SET_OUTCOME_QUERY_ERROR:
        default:
            mdg_log(MDG_LOG_ERROR, MDG_ROSTER_COMPONENT,
                    "roster query serialization failed for %s", sender->bare);
            return fail_with_error(a, out, sender, root, "wait",
                                   "internal-server-error",
                                   "roster query serialization failed");
        }
    }
    (void)fits;

    st = xmp_commit(tx, &err);
    if (st != XMP_OK) {
        log_store_error("roster commit", st);
        xmp_roster_item_free(&stored);
        return fail_with_error(a, out, sender, root, "wait",
                               "internal-server-error", "roster commit failed");
    }

    result = build_result_iq(a, error_id(root), sender->bare, sender->full,
                             NULL);
    if (!result) {
        xmp_roster_item_free(&stored);
        mdg_out_free(out);
        return -1;
    }
    if (mdg_out_add(out, sender->conn, result) != 0) {
        xmp_roster_item_free(&stored);
        mdg_out_free(out);
        return -1;
    }
    if (push_to_owner_resources(r, sender->bare, &stored, NULL, out) != 0) {
        xmp_roster_item_free(&stored);
        mdg_out_free(out);
        return -1;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_ROSTER_COMPONENT,
            "stored roster item %s for %s", in.contact, sender->bare);
    xmp_roster_item_free(&stored);
    return 0;
}

/* ---- public API -------------------------------------------------------- */

void mdg_roster_init(mdg_roster *r, xmp_persistence *store,
                     mdg_registry *registry, const char *local_domain)
{
    if (!r) {
        return;
    }
    r->store = store;
    r->registry = registry;
    r->local_domain = local_domain;
    r->push_id = 1;
    r->presence = NULL;
}

void mdg_roster_set_presence(mdg_roster *r, mdg_presence *p)
{
    if (!r) {
        return;
    }
    r->presence = p;
}

sg_node *mdg_roster_build_result(const char *id, const char *from,
                                 const char *to,
                                 const xmp_roster_items *items)
{
    return build_result_iq(NULL, id, from, to, items);
}

sg_node *mdg_roster_build_result_a(rq_arena *arena, const char *id,
                                   const char *from, const char *to,
                                   const xmp_roster_items *items)
{
    if (!arena)
        return NULL;
    return build_result_iq(arena, id, from, to, items);
}

int mdg_roster_is_async_get(const sp_node *root)
{
    const sp_node *query;
    const char *type;

    if (!root || !root->local || strcmp(root->local, "iq") != 0)
        return 0;
    if (root->ns && strcmp(root->ns, MDG_ROSTER_CLIENT_NS) != 0)
        return 0;
    if (root->child_count != 1 || !root->children)
        return 0;
    type = mdg_sp_attr(root, "type");
    if (!type || strcmp(type, "get") != 0)
        return 0;
    query = &root->children[0];
    if (!query->ns || strcmp(query->ns, MDG_ROSTER_NS) != 0 ||
        !query->local || strcmp(query->local, "query") != 0)
        return 0;
    if (query->child_count != 0)
        return 0;
    return 1;
}

int mdg_roster_push_item_filtered(mdg_roster *r, const char *owner_bare,
                                  const xmp_roster_item *item,
                                  const char *remove_contact,
                                  mdg_conn_token exclude_token,
                                  mdg_out *out)
{
    if (!r || !owner_bare || !out || (!item && !remove_contact)) {
        return -1;
    }
    return push_to_owner_resources_ex(r, owner_bare, item, remove_contact,
                                      exclude_token, out);
}

int mdg_roster_push_item(mdg_roster *r, const char *owner_bare,
                         const xmp_roster_item *item,
                         const char *remove_contact, mdg_out *out)
{
    return mdg_roster_push_item_filtered(r, owner_bare, item, remove_contact,
                                         MDG_CONN_TOKEN_NONE, out);
}

int mdg_roster_measure_item(const xmp_roster_item *item)
{
    sg_node *node;
    int fits;

    if (!item) {
        return -1;
    }
    node = calloc(1, sizeof *node);
    if (!node) {
        return -1;
    }
    if (fill_item_node(NULL, node, item) != 0) {
        mdg_sg_free(node);
        return -1;
    }
    fits = mdg_sg_measure(node, MDG_ROSTER_ITEM_XML_MAX);
    mdg_sg_free(node);
    return fits;
}

int mdg_roster_measure_query(const xmp_roster_items *items)
{
    sg_node *node;
    int fits;

    if (!items) {
        return -1;
    }
    node = calloc(1, sizeof *node);
    if (!node) {
        return -1;
    }
    if (fill_query_node(NULL, node, items) != 0) {
        mdg_sg_free(node);
        return -1;
    }
    fits = mdg_sg_measure(node, MDG_ROSTER_QUERY_XML_MAX);
    mdg_sg_free(node);
    return fits;
}

int mdg_roster_handle(mdg_roster *r, const mdg_session *sender,
                      const sp_node *root, mdg_out *out)
{
    const char *type;
    const sp_node *query = NULL;
    size_t i;
    rq_arena *a;
    int rc;

    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof *out);
    if (!r || !r->store || !sender || !root) {
        return -1;
    }
    if (root->child_count > 0 && !root->children) {
        return -1;
    }
    type = mdg_sp_attr(root, "type");
    if (!type) {
        type = "";
    }

    for (i = 0; i < root->child_count; i++) {
        const sp_node *child = &root->children[i];
        const char *cns = child->ns ? child->ns : "";
        const char *clocal = child->local ? child->local : "";

        if (!query && strcmp(cns, MDG_ROSTER_NS) == 0 &&
            strcmp(clocal, "query") == 0) {
            query = child;
        }
    }

    /* The subscription-removal path is owned by mdg_presence, which still
     * builds heap-mode stanzas; delegate before creating our arena. */
    if (query && r->presence && strcmp(type, "set") == 0 &&
        root->child_count == 1 && query->child_count == 1 &&
        query->children) {
        const sp_node *item = &query->children[0];
        const char *jid_attr;
        const char *ask_attr;
        const char *sub_attr;
        mdg_jid parsed;

        jid_attr = mdg_sp_attr(item, "jid");
        ask_attr = mdg_sp_attr(item, "ask");
        sub_attr = mdg_sp_attr(item, "subscription");
        if (item->local && strcmp(item->local, "item") == 0 && item->ns &&
            strcmp(item->ns, MDG_ROSTER_NS) == 0 && jid_attr && !ask_attr &&
            sub_attr && strcmp(sub_attr, "remove") == 0 &&
            mdg_jid_parse(jid_attr, &parsed) == MDG_JID_OK &&
            parsed.has_localpart && !parsed.has_resource) {
            return mdg_presence_roster_remove(r->presence, r, sender, root,
                                              parsed.bare, out);
        }
    }

    a = rq_arena_new(MDG_ROSTER_ARENA_CAP);
    if (!a) {
        return -1;
    }
    if (mdg_out_init_arena(out, a) != 0) {
        rq_arena_destroy(a);
        return -1;
    }

    if (!query) {
        const char *to = mdg_sp_attr(root, "to");
        const char *from = (to && to[0] != '\0') ? to : sender->bare;

        rc = reject_error(a, out, sender, root, from, "cancel",
                          "service-unavailable", "no roster query");
    } else if (root->child_count != 1) {
        rc = fail_with_error(a, out, sender, root, "modify", "bad-request",
                             "roster query with extra children");
    } else if (strcmp(type, "get") == 0) {
        rc = handle_get(r, sender, root, query, a, out);
    } else if (strcmp(type, "set") == 0) {
        rc = handle_set(r, sender, root, query, a, out);
    } else {
        rc = fail_with_error(a, out, sender, root, "modify", "bad-request",
                             "unsupported iq type");
    }
    if (rc != 0) {
        mdg_out_free(out);
    }
    return rc;
}
