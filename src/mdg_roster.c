#include "mdg_roster.h"

#include "mdg_jid.h"
#include "mdg_log.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MDG_ROSTER_COMPONENT "mdg_roster"
#define MDG_ROSTER_CLIENT_NS "jabber:client"

/* ---- sg_node builders (all strings heap-owned; freed by mdg_sg_free) ---- */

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

static int fill_node(sg_node *n, const char *ns, const char *local)
{
    n->ns = dup_str(ns ? ns : "");
    n->local = dup_str(local);
    if (!n->ns || !n->local) {
        return -1;
    }
    return 0;
}

static int alloc_attrs(sg_node *n, size_t count)
{
    if (count == 0) {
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

static int set_attr(sg_node *n, size_t idx, const char *local,
                    const char *value)
{
    sg_attr *a = (sg_attr *)&n->attrs[idx];

    a->ns = dup_str("");
    a->local = dup_str(local);
    a->value = dup_str(value);
    if (!a->ns || !a->local || !a->value) {
        return -1;
    }
    return 0;
}

static int alloc_children(sg_node *n, size_t count)
{
    if (count == 0) {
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

static int fill_item_node(sg_node *n, const xmp_roster_item *item)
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
    if (fill_node(n, MDG_ROSTER_NS, "item") != 0) {
        return -1;
    }
    if (alloc_attrs(n, attr_count) != 0) {
        return -1;
    }
    if (set_attr(n, idx++, "jid", item->jid) != 0) {
        return -1;
    }
    if (has_name && set_attr(n, idx++, "name", item->name) != 0) {
        return -1;
    }
    if (set_attr(n, idx++, "subscription",
                 subscription_name(item->subscription)) != 0) {
        return -1;
    }
    if (item->ask_subscribe &&
        set_attr(n, idx++, "ask", "subscribe") != 0) {
        return -1;
    }
    if (item->group_count > 0) {
        if (!item->groups) {
            return -1;
        }
        if (alloc_children(n, item->group_count) != 0) {
            return -1;
        }
        for (i = 0; i < item->group_count; i++) {
            sg_node *g = (sg_node *)&n->children[i];

            if (!item->groups[i] ||
                fill_node(g, MDG_ROSTER_NS, "group") != 0) {
                return -1;
            }
            g->text = dup_str(item->groups[i]);
            if (!g->text) {
                return -1;
            }
        }
    }
    return 0;
}

static int fill_remove_item_node(sg_node *n, const char *contact)
{
    if (fill_node(n, MDG_ROSTER_NS, "item") != 0) {
        return -1;
    }
    if (alloc_attrs(n, 2) != 0) {
        return -1;
    }
    if (set_attr(n, 0, "jid", contact) != 0) {
        return -1;
    }
    if (set_attr(n, 1, "subscription", "remove") != 0) {
        return -1;
    }
    return 0;
}

static int fill_query_node(sg_node *q, const xmp_roster_items *items)
{
    size_t i;

    if (fill_node(q, MDG_ROSTER_NS, "query") != 0) {
        return -1;
    }
    if (!items || items->count == 0) {
        return 0;
    }
    if (!items->items) {
        return -1;
    }
    if (alloc_children(q, items->count) != 0) {
        return -1;
    }
    for (i = 0; i < items->count; i++) {
        if (fill_item_node(&((sg_node *)q->children)[i],
                           &items->items[i]) != 0) {
            return -1;
        }
    }
    return 0;
}

static int fill_push_query_node(sg_node *q, const xmp_roster_item *item,
                                const char *remove_contact)
{
    if (fill_node(q, MDG_ROSTER_NS, "query") != 0) {
        return -1;
    }
    if (alloc_children(q, 1) != 0) {
        return -1;
    }
    if (remove_contact) {
        return fill_remove_item_node(&((sg_node *)q->children)[0],
                                     remove_contact);
    }
    return fill_item_node(&((sg_node *)q->children)[0], item);
}

static sg_node *iq_new(const char *type, const char *id, const char *from,
                       const char *to)
{
    sg_node *iq = calloc(1, sizeof *iq);
    size_t attr_count;
    size_t idx = 0;

    if (!iq) {
        return NULL;
    }
    if (fill_node(iq, MDG_ROSTER_CLIENT_NS, "iq") != 0) {
        mdg_sg_free(iq);
        return NULL;
    }
    attr_count = 1 + (id ? 1u : 0u) + (from ? 1u : 0u) + (to ? 1u : 0u);
    if (alloc_attrs(iq, attr_count) != 0) {
        mdg_sg_free(iq);
        return NULL;
    }
    if (set_attr(iq, idx++, "type", type) != 0 ||
        (id && set_attr(iq, idx++, "id", id) != 0) ||
        (from && set_attr(iq, idx++, "from", from) != 0) ||
        (to && set_attr(iq, idx++, "to", to) != 0)) {
        mdg_sg_free(iq);
        return NULL;
    }
    return iq;
}

static sg_node *build_result_iq(const char *id, const char *from,
                                const char *to, const xmp_roster_items *items)
{
    sg_node *iq = iq_new("result", id, from, to);

    if (!iq) {
        return NULL;
    }
    if (alloc_children(iq, 1) != 0) {
        mdg_sg_free(iq);
        return NULL;
    }
    if (fill_query_node((sg_node *)&iq->children[0], items) != 0) {
        mdg_sg_free(iq);
        return NULL;
    }
    return iq;
}

static sg_node *build_push_iq(const char *id, const char *from, const char *to,
                              const xmp_roster_item *item,
                              const char *remove_contact)
{
    sg_node *iq = iq_new("set", id, from, to);

    if (!iq) {
        return NULL;
    }
    if (alloc_children(iq, 1) != 0) {
        mdg_sg_free(iq);
        return NULL;
    }
    if (fill_push_query_node((sg_node *)&iq->children[0], item,
                             remove_contact) != 0) {
        mdg_sg_free(iq);
        return NULL;
    }
    return iq;
}

/* Returns 1 when node serializes within limit, 0 when it exceeds limit, and
 * -1 on allocation or generator failure. */
static int measure_against(const sg_node *node, size_t limit)
{
    char *buf = malloc(limit + 1);
    sg_buffer b;
    sg_status st;

    if (!buf) {
        return -1;
    }
    b.data = buf;
    b.len = 0;
    b.cap = limit + 1;
    st = sg_other_top(&b, node);
    free(buf);
    if (st == SG_ENOSPC) {
        return 0;
    }
    if (st != SG_OK) {
        return -1;
    }
    return b.len <= limit ? 1 : 0;
}

/* ---- result collection ------------------------------------------------- */

static int result_add(mdg_roster_result *out, void *conn, sg_node *stanza)
{
    mdg_roster_out *grown;

    if (out->count >= SIZE_MAX / sizeof *grown) {
        return -1;
    }
    grown = realloc(out->items, (out->count + 1) * sizeof *grown);
    if (!grown) {
        return -1;
    }
    out->items = grown;
    out->items[out->count].conn = conn;
    out->items[out->count].stanza = stanza;
    out->count++;
    return 0;
}

void mdg_roster_result_free(mdg_roster_result *out)
{
    size_t i;

    if (!out) {
        return;
    }
    for (i = 0; i < out->count; i++) {
        mdg_sg_free(out->items[i].stanza);
    }
    free(out->items);
    memset(out, 0, sizeof *out);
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

static int reject_error(mdg_roster_result *out, const mdg_session *sender,
                        const sp_node *root, const char *from,
                        const char *err_type, const char *condition,
                        const char *reason)
{
    sg_node *stanza = NULL;

    mdg_log(MDG_LOG_INFO, MDG_ROSTER_COMPONENT,
            "sending error to sender: %s (%s)", condition, reason);
    if (mdg_sg_iq_error(error_id(root), from, sender->full, err_type,
                        condition, root, &stanza) != MDG_SG_OK ||
        !stanza) {
        return -1;
    }
    if (result_add(out, sender->conn, stanza) != 0) {
        mdg_sg_free(stanza);
        return -1;
    }
    return 0;
}

static int fail_with_error(mdg_roster_result *out, const mdg_session *sender,
                           const sp_node *root, const char *err_type,
                           const char *condition, const char *reason)
{
    if (reject_error(out, sender, root, sender->bare, err_type, condition,
                     reason) != 0) {
        mdg_roster_result_free(out);
        return -1;
    }
    return 0;
}

/* ---- roster pushes ----------------------------------------------------- */

static int build_push_for_session(mdg_roster *r, const mdg_session *session,
                                  const mdg_session *owner,
                                  const xmp_roster_item *item,
                                  const char *remove_contact,
                                  mdg_roster_result *out)
{
    char id[48];
    sg_node *push;
    int n;

    n = snprintf(id, sizeof id, "mdg-roster-push-%llu", r->push_id++);
    if (n < 0 || (size_t)n >= sizeof id) {
        return -1;
    }
    push = build_push_iq(id, owner->bare, session->full, item,
                         remove_contact);
    if (!push) {
        return -1;
    }
    if (result_add(out, session->conn, push) != 0) {
        mdg_sg_free(push);
        return -1;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_ROSTER_COMPONENT, "pushing roster to %s",
            session->full);
    return 0;
}

typedef struct {
    mdg_roster *r;
    const mdg_session *owner;
    const xmp_roster_item *item;
    const char *remove_contact;
    mdg_roster_result *out;
    int failed;
} push_visit_ctx;

static int push_visit(void *ctx, mdg_session *session)
{
    push_visit_ctx *p = ctx;

    if (build_push_for_session(p->r, session, p->owner, p->item,
                               p->remove_contact, p->out) != 0) {
        p->failed = 1;
        return 1;
    }
    return 0;
}

static int push_to_owner_resources(mdg_roster *r, const mdg_session *owner,
                                   const xmp_roster_item *item,
                                   const char *remove_contact,
                                   mdg_roster_result *out)
{
    push_visit_ctx ctx;

    ctx.r = r;
    ctx.owner = owner;
    ctx.item = item;
    ctx.remove_contact = remove_contact;
    ctx.out = out;
    ctx.failed = 0;
    if (r->registry) {
        (void)mdg_registry_visit_bare(r->registry, owner->bare, push_visit,
                                      &ctx);
    }
    return ctx.failed ? -1 : 0;
}

/* ---- handlers ---------------------------------------------------------- */

static int handle_get(mdg_roster *r, const mdg_session *sender,
                      const sp_node *root, const sp_node *query,
                      mdg_roster_result *out)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_items items;
    xmp_status st;
    sg_node *result;
    int fits;

    if (query->child_count > 0) {
        return fail_with_error(out, sender, root, "modify", "bad-request",
                               "roster get query has children");
    }

    xmp_error_clear(&err);
    memset(&items, 0, sizeof items);
    st = xmp_read_begin(r->store, &tx, &err);
    if (st != XMP_OK || !tx) {
        log_store_error("roster read begin", st);
        return fail_with_error(out, sender, root, "wait",
                               "internal-server-error", "roster read failed");
    }
    st = xmp_roster_list(tx, sender->bare, &items, &err);
    xmp_rollback(tx);
    if (st != XMP_OK) {
        xmp_roster_items_free(&items);
        log_store_error("roster list", st);
        return fail_with_error(out, sender, root, "wait",
                               "internal-server-error", "roster list failed");
    }

    result = build_result_iq(error_id(root), sender->bare, sender->full,
                             &items);
    xmp_roster_items_free(&items);
    if (!result) {
        mdg_roster_result_free(out);
        return -1;
    }
    fits = measure_against((const sg_node *)&result->children[0],
                           MDG_ROSTER_QUERY_XML_MAX);
    if (fits != 1) {
        mdg_sg_free(result);
        if (fits == 0) {
            mdg_log(MDG_LOG_ERROR, MDG_ROSTER_COMPONENT,
                    "roster query exceeds serialized budget for %s",
                    sender->bare);
        } else {
            mdg_log(MDG_LOG_ERROR, MDG_ROSTER_COMPONENT,
                    "roster query serialization failed for %s", sender->bare);
        }
        return fail_with_error(out, sender, root, "wait",
                               "internal-server-error",
                               "roster query over budget");
    }
    if (result_add(out, sender->conn, result) != 0) {
        mdg_sg_free(result);
        mdg_roster_result_free(out);
        return -1;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_ROSTER_COMPONENT, "serving roster get for %s",
            sender->full);
    return 0;
}

static int handle_remove(mdg_roster *r, const mdg_session *sender,
                         const sp_node *root, const char *contact,
                         mdg_roster_result *out)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_status st;
    bool removed = false;
    sg_node *result;

    xmp_error_clear(&err);
    st = xmp_write_begin(r->store, &tx, &err);
    if (st != XMP_OK || !tx) {
        log_store_error("roster remove begin", st);
        return fail_with_error(out, sender, root, "wait",
                               "internal-server-error",
                               "roster write failed");
    }
    st = xmp_roster_remove(tx, sender->bare, contact, &removed, &err);
    if (st != XMP_OK) {
        xmp_rollback(tx);
        log_store_error("roster remove", st);
        return fail_with_error(out, sender, root, "wait",
                               "internal-server-error", "roster remove failed");
    }
    if (!removed) {
        xmp_rollback(tx);
        return fail_with_error(out, sender, root, "cancel", "item-not-found",
                               "roster item absent");
    }
    st = xmp_commit(tx, &err);
    if (st != XMP_OK) {
        log_store_error("roster remove commit", st);
        return fail_with_error(out, sender, root, "wait",
                               "internal-server-error", "roster commit failed");
    }

    result = build_result_iq(error_id(root), sender->bare, sender->full,
                             NULL);
    if (!result) {
        mdg_roster_result_free(out);
        return -1;
    }
    if (result_add(out, sender->conn, result) != 0) {
        mdg_sg_free(result);
        mdg_roster_result_free(out);
        return -1;
    }
    if (push_to_owner_resources(r, sender, NULL, contact, out) != 0) {
        mdg_roster_result_free(out);
        return -1;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_ROSTER_COMPONENT,
            "removed roster item %s for %s", contact, sender->bare);
    return 0;
}

static int handle_set(mdg_roster *r, const mdg_session *sender,
                      const sp_node *root, const sp_node *query,
                      mdg_roster_result *out)
{
    const sp_node *item;
    const char *jid_attr;
    const char *ask_attr;
    const char *sub_attr;
    const char *name_attr = NULL;
    const char *groups[MDG_ROSTER_GROUPS_MAX];
    size_t group_count = 0;
    mdg_jid parsed;
    const char *contact;
    size_t i;
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_item stored;
    xmp_roster_items items;
    xmp_status st;
    sg_node *item_node;
    sg_node *query_node;
    sg_node *result;
    int fits;

    if (query->child_count != 1 || !query->children) {
        return fail_with_error(out, sender, root, "modify", "bad-request",
                               "roster set needs one item");
    }
    item = &query->children[0];
    if (!item->local || strcmp(item->local, "item") != 0 || !item->ns ||
        strcmp(item->ns, MDG_ROSTER_NS) != 0) {
        return fail_with_error(out, sender, root, "modify", "bad-request",
                               "roster set child is not an item");
    }
    jid_attr = mdg_sp_attr(item, "jid");
    if (!jid_attr) {
        return fail_with_error(out, sender, root, "modify", "bad-request",
                               "roster item missing jid");
    }
    if (mdg_jid_parse(jid_attr, &parsed) != MDG_JID_OK ||
        !parsed.has_localpart || parsed.has_resource) {
        return fail_with_error(out, sender, root, "modify", "bad-request",
                               "roster item jid invalid");
    }
    ask_attr = mdg_sp_attr(item, "ask");
    if (ask_attr) {
        return fail_with_error(out, sender, root, "modify", "bad-request",
                               "roster item ask forbidden");
    }
    sub_attr = mdg_sp_attr(item, "subscription");
    if (sub_attr && strcmp(sub_attr, "remove") != 0) {
        return fail_with_error(out, sender, root, "modify", "bad-request",
                               "roster item subscription forbidden");
    }
    contact = parsed.bare;
    if (sub_attr) {
        return handle_remove(r, sender, root, contact, out);
    }

    name_attr = mdg_sp_attr(item, "name");
    if (name_attr) {
        if (name_attr[0] == '\0') {
            name_attr = NULL;
        } else if (strlen(name_attr) > MDG_ROSTER_NAME_MAX) {
            return fail_with_error(out, sender, root, "modify", "bad-request",
                                   "roster item name too long");
        }
    }

    if (item->child_count > 0) {
        if (!item->children) {
            return fail_with_error(out, sender, root, "modify",
                                   "bad-request", "roster item invalid");
        }
        for (i = 0; i < item->child_count; i++) {
            const sp_node *c = &item->children[i];
            const char *cns = c->ns ? c->ns : "";
            const char *clocal = c->local ? c->local : "";
            const char *text;
            size_t tlen;
            size_t j;
            int duplicate = 0;

            if (strcmp(cns, MDG_ROSTER_NS) != 0 ||
                strcmp(clocal, "group") != 0) {
                continue;
            }
            text = c->text ? c->text : "";
            tlen = strlen(text);
            if (tlen == 0 || tlen > MDG_ROSTER_GROUP_MAX) {
                return fail_with_error(out, sender, root, "modify",
                                       "bad-request",
                                       "roster item group invalid");
            }
            for (j = 0; j < group_count; j++) {
                if (strcmp(groups[j], text) == 0) {
                    duplicate = 1;
                    break;
                }
            }
            if (duplicate) {
                continue;
            }
            if (group_count >= MDG_ROSTER_GROUPS_MAX) {
                return fail_with_error(out, sender, root, "modify",
                                       "bad-request", "too many groups");
            }
            groups[group_count++] = text;
        }
    }

    xmp_error_clear(&err);
    memset(&stored, 0, sizeof stored);
    memset(&items, 0, sizeof items);
    st = xmp_write_begin(r->store, &tx, &err);
    if (st != XMP_OK || !tx) {
        log_store_error("roster set begin", st);
        return fail_with_error(out, sender, root, "wait",
                               "internal-server-error", "roster write failed");
    }
    st = xmp_roster_set(tx, sender->bare, contact, name_attr, groups,
                        group_count, &stored, &err);
    if (st != XMP_OK) {
        xmp_rollback(tx);
        xmp_roster_item_free(&stored);
        log_store_error("roster set", st);
        return fail_with_error(out, sender, root, "wait",
                               "internal-server-error", "roster set failed");
    }

    item_node = calloc(1, sizeof *item_node);
    if (!item_node || fill_item_node(item_node, &stored) != 0) {
        mdg_sg_free(item_node);
        xmp_rollback(tx);
        xmp_roster_item_free(&stored);
        return -1;
    }
    fits = measure_against(item_node, MDG_ROSTER_ITEM_XML_MAX);
    mdg_sg_free(item_node);
    if (fits != 1) {
        if (fits == 0) {
            xmp_rollback(tx);
            xmp_roster_item_free(&stored);
            return fail_with_error(out, sender, root, "wait",
                                   "resource-constraint",
                                   "roster item exceeds item budget");
        }
        xmp_rollback(tx);
        xmp_roster_item_free(&stored);
        mdg_log(MDG_LOG_ERROR, MDG_ROSTER_COMPONENT,
                "roster item serialization failed for %s", sender->bare);
        return fail_with_error(out, sender, root, "wait",
                               "internal-server-error",
                               "roster item serialization failed");
    }

    st = xmp_roster_list(tx, sender->bare, &items, &err);
    if (st != XMP_OK) {
        xmp_roster_items_free(&items);
        xmp_rollback(tx);
        xmp_roster_item_free(&stored);
        log_store_error("roster list", st);
        return fail_with_error(out, sender, root, "wait",
                               "internal-server-error", "roster list failed");
    }
    query_node = calloc(1, sizeof *query_node);
    if (!query_node || fill_query_node(query_node, &items) != 0) {
        mdg_sg_free(query_node);
        xmp_roster_items_free(&items);
        xmp_rollback(tx);
        xmp_roster_item_free(&stored);
        return -1;
    }
    fits = measure_against(query_node, MDG_ROSTER_QUERY_XML_MAX);
    mdg_sg_free(query_node);
    xmp_roster_items_free(&items);
    if (fits != 1) {
        if (fits == 0) {
            xmp_rollback(tx);
            xmp_roster_item_free(&stored);
            return fail_with_error(out, sender, root, "wait",
                                   "resource-constraint",
                                   "roster exceeds query budget");
        }
        xmp_rollback(tx);
        xmp_roster_item_free(&stored);
        mdg_log(MDG_LOG_ERROR, MDG_ROSTER_COMPONENT,
                "roster query serialization failed for %s", sender->bare);
        return fail_with_error(out, sender, root, "wait",
                               "internal-server-error",
                               "roster query serialization failed");
    }

    st = xmp_commit(tx, &err);
    if (st != XMP_OK) {
        log_store_error("roster commit", st);
        xmp_roster_item_free(&stored);
        return fail_with_error(out, sender, root, "wait",
                               "internal-server-error", "roster commit failed");
    }

    result = build_result_iq(error_id(root), sender->bare, sender->full,
                             NULL);
    if (!result) {
        xmp_roster_item_free(&stored);
        mdg_roster_result_free(out);
        return -1;
    }
    if (result_add(out, sender->conn, result) != 0) {
        mdg_sg_free(result);
        xmp_roster_item_free(&stored);
        mdg_roster_result_free(out);
        return -1;
    }
    if (push_to_owner_resources(r, sender, &stored, NULL, out) != 0) {
        xmp_roster_item_free(&stored);
        mdg_roster_result_free(out);
        return -1;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_ROSTER_COMPONENT,
            "stored roster item %s for %s", contact, sender->bare);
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
}

int mdg_roster_handle(mdg_roster *r, const mdg_session *sender,
                      const sp_node *root, mdg_roster_result *out)
{
    const char *type;
    const sp_node *query = NULL;
    size_t i;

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

    if (!query) {
        const char *to = mdg_sp_attr(root, "to");
        const char *from = (to && to[0] != '\0') ? to : sender->bare;

        if (reject_error(out, sender, root, from, "cancel",
                         "service-unavailable", "no roster query") != 0) {
            mdg_roster_result_free(out);
            return -1;
        }
        return 0;
    }
    if (root->child_count != 1) {
        return fail_with_error(out, sender, root, "modify", "bad-request",
                               "roster query with extra children");
    }
    if (strcmp(type, "get") == 0) {
        return handle_get(r, sender, root, query, out);
    }
    if (strcmp(type, "set") == 0) {
        return handle_set(r, sender, root, query, out);
    }
    return fail_with_error(out, sender, root, "modify", "bad-request",
                           "unsupported iq type");
}
