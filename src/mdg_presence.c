#include "mdg_presence.h"

#include "mdg_jid.h"
#include "mdg_log.h"
#include "mdg_stanza.h"
#include "op_hashtable.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MDG_PRESENCE_COMPONENT "mdg_presence"

typedef struct mdg_presence_entry {
    int available;
    int priority;
    sp_node *last_presence;
    char **directed;
    size_t directed_count;
} mdg_presence_entry;

static void entry_clear_directed(mdg_presence_entry *e)
{
    size_t i;

    if (!e) {
        return;
    }
    for (i = 0; i < e->directed_count; i++) {
        free(e->directed[i]);
    }
    free(e->directed);
    e->directed = NULL;
    e->directed_count = 0;
}

static void entry_free(mdg_presence_entry *e)
{
    if (!e) {
        return;
    }
    mdg_sp_free(e->last_presence);
    entry_clear_directed(e);
    free(e);
}

static int free_entry_cb(void *passthrough, void *key, size_t keylen,
                         void *value, size_t vallen)
{
    mdg_presence_entry *e = NULL;

    (void)passthrough;
    (void)key;
    (void)keylen;
    if (value && vallen == sizeof e) {
        memcpy(&e, value, sizeof e);
        entry_free(e);
    }
    return 0;
}

static mdg_presence_entry *entry_lookup(const mdg_presence *p,
                                        const mdg_session *session)
{
    void *val;
    size_t vallen = 0;
    mdg_presence_entry *e = NULL;

    if (!p || !p->states || !session) {
        return NULL;
    }
    val = op_hashtable_get_key_b((void *)p->states, &session, sizeof session,
                                 &vallen);
    if (!val || vallen != sizeof e) {
        return NULL;
    }
    memcpy(&e, val, sizeof e);
    return e;
}

static mdg_presence_entry *entry_get_or_create(mdg_presence *p,
                                               const mdg_session *session)
{
    mdg_presence_entry *e;

    if (!p || !session) {
        return NULL;
    }
    e = entry_lookup(p, session);
    if (e) {
        return e;
    }
    if (!p->states) {
        return NULL;
    }
    e = calloc(1, sizeof *e);
    if (!e) {
        return NULL;
    }
    if (op_hashtable_add_b(p->states, &session, sizeof session, &e,
                           sizeof e) != 0) {
        free(e);
        return NULL;
    }
    return e;
}

static void entry_remove(mdg_presence *p, const mdg_session *session)
{
    mdg_presence_entry *e;

    if (!p || !p->states || !session) {
        return;
    }
    e = entry_lookup(p, session);
    if (op_hashtable_del_b(p->states, &session, sizeof session) == 0) {
        entry_free(e);
    }
}

void mdg_presence_init(mdg_presence *p, xmp_persistence *store, xa_db *auth_db,
                       mdg_registry *registry, mdg_roster *roster,
                       const char *canonical_local_domain)
{
    if (!p) {
        return;
    }
    memset(p, 0, sizeof *p);
    p->store = store;
    p->auth_db = auth_db;
    p->registry = registry;
    p->roster = roster;
    p->local_domain = canonical_local_domain;
    p->states = op_hashtable_create();
    p->gen_id = 1;
}

void mdg_presence_destroy(mdg_presence *p)
{
    if (!p) {
        return;
    }
    if (p->states) {
        (void)op_hashtable_foreachpair(p->states, NULL, free_entry_cb);
        op_hashtable_destroy(p->states);
    }
    memset(p, 0, sizeof *p);
}

int mdg_presence_parse_priority(const sp_node *root)
{
    const sp_node *prio = NULL;
    const char *text;
    size_t i;
    int negative = 0;
    int value = 0;
    int limit;

    if (!root || root->child_count == 0 || !root->children) {
        return 0;
    }
    for (i = 0; i < root->child_count; i++) {
        const sp_node *c = &root->children[i];
        const char *local = c->local ? c->local : "";
        const char *ns = c->ns ? c->ns : "";

        if (strcmp(local, "priority") == 0 &&
            (ns[0] == '\0' || strcmp(ns, "jabber:client") == 0)) {
            prio = c;
            break;
        }
    }
    if (!prio) {
        return 0;
    }
    if (prio->child_count > 0) {
        return 0;
    }
    text = prio->text ? prio->text : "";
    if (*text == '+') {
        text++;
    } else if (*text == '-') {
        negative = 1;
        text++;
    }
    if (*text == '\0') {
        return 0;
    }
    limit = negative ? 128 : 127;
    for (; *text != '\0'; text++) {
        int digit;

        if (*text < '0' || *text > '9') {
            return 0;
        }
        digit = *text - '0';
        if (value > (limit - digit) / 10) {
            value = limit;
        } else {
            value = value * 10 + digit;
        }
    }
    return negative ? -value : value;
}

mdg_sub_out_result mdg_sub_outbound(mdg_sub_kind kind, mdg_sub_bits in)
{
    mdg_sub_out_result r;

    r.route = 0;
    r.state = in;
    switch (kind) {
    case MDG_SUB_SUBSCRIBE:
        r.route = 1;
        if (!in.to) {
            r.state.ask = 1;
        }
        break;
    case MDG_SUB_SUBSCRIBED:
        if (in.pending_in && !in.from) {
            r.route = 1;
            r.state.from = 1;
            r.state.pending_in = 0;
        }
        break;
    case MDG_SUB_UNSUBSCRIBE:
        r.route = 1;
        r.state.ask = 0;
        r.state.to = 0;
        break;
    case MDG_SUB_UNSUBSCRIBED:
        if (in.pending_in || in.from) {
            r.route = 1;
            r.state.from = 0;
            r.state.pending_in = 0;
        }
        break;
    }
    return r;
}

mdg_sub_in_result mdg_sub_inbound(mdg_sub_kind kind, mdg_sub_bits in)
{
    mdg_sub_in_result r;

    r.deliver = 0;
    r.auto_subscribed = 0;
    r.state = in;
    switch (kind) {
    case MDG_SUB_SUBSCRIBE:
        r.auto_subscribed = in.from ? 1 : 0;
        if (!in.from && !in.pending_in) {
            r.deliver = 1;
            r.state.pending_in = 1;
        }
        break;
    case MDG_SUB_SUBSCRIBED:
        if (in.ask && !in.to) {
            r.deliver = 1;
            r.state.to = 1;
            r.state.ask = 0;
        }
        break;
    case MDG_SUB_UNSUBSCRIBE:
        if (in.from || in.pending_in) {
            r.deliver = 1;
            r.state.from = 0;
            r.state.pending_in = 0;
        }
        break;
    case MDG_SUB_UNSUBSCRIBED:
        if (in.ask || in.to) {
            r.deliver = 1;
            r.state.to = 0;
            r.state.ask = 0;
        }
        break;
    }
    return r;
}

/* ---- live presence helpers --------------------------------------------- */

static int sub_has_to(xmp_roster_subscription s)
{
    return s == XMP_ROSTER_TO || s == XMP_ROSTER_BOTH;
}

static int sub_has_from(xmp_roster_subscription s)
{
    return s == XMP_ROSTER_FROM || s == XMP_ROSTER_BOTH;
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

static int append_to_resource(mdg_out *out, const mdg_session *target,
                              sg_node *stanza)
{
    if (!out || !target || !stanza || mdg_out_add(out, target->conn, stanza) != 0) {
        mdg_sg_free(stanza);
        return -1;
    }
    return 0;
}

static int append_copy(mdg_out *out, const mdg_session *target,
                       const sp_node *src, const char *from, const char *to)
{
    sg_node *sg = NULL;

    if (mdg_sg_copy_with(src, from, to, &sg) != MDG_SG_OK || !sg) {
        mdg_sg_free(sg);
        return -1;
    }
    return append_to_resource(out, target, sg);
}

static int append_simple(mdg_out *out, const mdg_session *target,
                         const char *type, const char *id, const char *from,
                         const char *to)
{
    sg_node *sg = NULL;

    if (mdg_sg_presence_new(type, id, from, to, &sg) != MDG_SG_OK || !sg) {
        mdg_sg_free(sg);
        return -1;
    }
    return append_to_resource(out, target, sg);
}

static int emit_presence_error(const mdg_session *sender, const sp_node *root,
                               const char *err_type, const char *condition,
                               const char *from, mdg_out *out)
{
    const char *id = mdg_sp_attr(root, "id");
    sg_node *sg = NULL;

    if (id && id[0] == '\0') {
        id = NULL;
    }
    mdg_log(MDG_LOG_INFO, MDG_PRESENCE_COMPONENT,
            "presence error %s for %s", condition, sender->full);
    if (mdg_sg_presence_error(id, from, sender->full, err_type, condition,
                              &sg) != MDG_SG_OK ||
        !sg) {
        mdg_sg_free(sg);
        return -1;
    }
    return append_to_resource(out, sender, sg);
}

static int emit_store_failure(const mdg_session *sender, const sp_node *root,
                              const char *from, const char *what, mdg_out *out)
{
    mdg_log(MDG_LOG_ERROR, MDG_PRESENCE_COMPONENT,
            "store failure handling presence from %s: %s", sender->full, what);
    return emit_presence_error(sender, root, "wait", "internal-server-error",
                               from, out);
}

static int session_is_available(const mdg_presence *p,
                                const mdg_session *session)
{
    mdg_presence_entry *e = entry_lookup(p, session);

    return e && e->available;
}

/* Appends stored last_presence of each available visited session to target. */
typedef struct {
    mdg_presence *p;
    mdg_out *out;
    const mdg_session *target;
    const mdg_session *exclude;
    int status;
} last_visit_ctx;

static int visit_append_last_cb(void *ud, mdg_session *s)
{
    last_visit_ctx *ctx = ud;
    mdg_presence_entry *e;

    if (ctx->status) {
        return 1;
    }
    if (ctx->exclude && s == ctx->exclude) {
        return 0;
    }
    e = entry_lookup(ctx->p, s);
    if (!e || !e->available || !e->last_presence) {
        return 0;
    }
    if (append_copy(ctx->out, ctx->target, e->last_presence, s->full,
                    ctx->target->full) != 0) {
        ctx->status = -1;
        return 1;
    }
    return 0;
}

/* Appends a copy of src to each available visited session. */
typedef struct {
    mdg_presence *p;
    mdg_out *out;
    const sp_node *src;
    const char *from;
    const char *fixed_to; /* NULL: recipient full JID */
    int status;
} append_visit_ctx;

static int visit_append_root_cb(void *ud, mdg_session *s)
{
    append_visit_ctx *ctx = ud;
    mdg_presence_entry *e;
    const char *to;

    if (ctx->status) {
        return 1;
    }
    e = entry_lookup(ctx->p, s);
    if (!e || !e->available) {
        return 0;
    }
    to = ctx->fixed_to ? ctx->fixed_to : s->full;
    if (append_copy(ctx->out, s, ctx->src, ctx->from, to) != 0) {
        ctx->status = -1;
        return 1;
    }
    return 0;
}

/* Deduplicated recipient session set for broadcasts and session end. */
typedef struct {
    mdg_session *session;
    char to[MDG_JID_MAX];
} recipient;

typedef struct {
    recipient *items;
    size_t count;
    size_t cap;
} recipient_list;

static void recipient_list_free(recipient_list *list)
{
    if (!list) {
        return;
    }
    free(list->items);
    memset(list, 0, sizeof *list);
}

static int recipient_list_add(recipient_list *list, mdg_session *session,
                              const char *to)
{
    size_t i;
    size_t need;
    recipient *grown;

    if (!list || !session || !to) {
        return -1;
    }
    need = strlen(to) + 1;
    if (need > sizeof list->items[0].to) {
        return -1;
    }
    for (i = 0; i < list->count; i++) {
        if (list->items[i].session == session) {
            return 0; /* keep the first (own/contact) entry's to */
        }
    }
    if (list->count == list->cap) {
        size_t ncap = list->cap ? list->cap * 2 : 8;

        if (ncap > SIZE_MAX / sizeof *grown) {
            return -1;
        }
        grown = realloc(list->items, ncap * sizeof *grown);
        if (!grown) {
            return -1;
        }
        list->items = grown;
        list->cap = ncap;
    }
    list->items[list->count].session = session;
    memcpy(list->items[list->count].to, to, need);
    list->count++;
    return 0;
}

typedef struct {
    mdg_presence *p;
    recipient_list *list;
    const char *to; /* NULL: session full JID */
    const mdg_session *exclude;
    int status;
} collect_ctx;

static int collect_available_cb(void *ud, mdg_session *s)
{
    collect_ctx *ctx = ud;
    const char *to;

    if (ctx->status) {
        return 1;
    }
    if (ctx->exclude && s == ctx->exclude) {
        return 0;
    }
    if (!session_is_available(ctx->p, s)) {
        return 0;
    }
    to = ctx->to ? ctx->to : s->full;
    if (recipient_list_add(ctx->list, s, to) != 0) {
        ctx->status = -1;
        return 1;
    }
    return 0;
}

static int collect_bare_available(mdg_presence *p, const char *bare,
                                  const char *to, const mdg_session *exclude,
                                  recipient_list *list)
{
    collect_ctx ctx;

    ctx.p = p;
    ctx.list = list;
    ctx.to = to;
    ctx.exclude = exclude;
    ctx.status = 0;
    mdg_registry_visit_bare(p->registry, bare, collect_available_cb, &ctx);
    return ctx.status;
}

static int contact_local_jid(mdg_presence *p, const char *contact_jid,
                             mdg_jid *out_jid)
{
    if (!p || !contact_jid || !out_jid) {
        return 0;
    }
    if (mdg_jid_parse(contact_jid, out_jid) != MDG_JID_OK ||
        !out_jid->has_localpart || out_jid->has_resource) {
        mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_COMPONENT,
                "skipping malformed roster contact '%s'", contact_jid);
        return 0;
    }
    if (!p->local_domain ||
        !mdg_domain_equal(out_jid->domain, p->local_domain)) {
        mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_COMPONENT,
                "skipping remote roster contact '%s'", contact_jid);
        return 0;
    }
    return 1;
}

/* Available resources of subscribed contacts (from/both), to = contact bare. */
static int collect_contacts(mdg_presence *p, const mdg_session *owner,
                            const xmp_roster_items *items,
                            recipient_list *list)
{
    size_t i;

    for (i = 0; i < items->count; i++) {
        const xmp_roster_item *item = &items->items[i];
        mdg_jid cj;

        if (!sub_has_from(item->subscription)) {
            continue;
        }
        if (!contact_local_jid(p, item->jid, &cj)) {
            continue;
        }
        if (strcmp(cj.bare, owner->bare) == 0) {
            continue;
        }
        if (collect_bare_available(p, cj.bare, cj.bare, NULL, list) != 0) {
            return -1;
        }
    }
    return 0;
}

static int collect_directed(mdg_presence *p, const mdg_presence_entry *e,
                            recipient_list *list)
{
    size_t i;

    for (i = 0; i < e->directed_count; i++) {
        mdg_jid j;

        if (mdg_jid_parse(e->directed[i], &j) != MDG_JID_OK) {
            continue;
        }
        if (!j.has_localpart) {
            continue;
        }
        if (j.has_resource) {
            mdg_session *s = mdg_registry_find_active(p->registry, j.full);

            if (!s || !session_is_available(p, s)) {
                continue;
            }
            if (recipient_list_add(list, s, j.full) != 0) {
                return -1;
            }
        } else {
            if (collect_bare_available(p, j.bare, j.bare, NULL, list) != 0) {
                return -1;
            }
        }
    }
    return 0;
}

static int handle_available_broadcast(mdg_presence *p,
                                      const mdg_session *sender,
                                      const sp_node *root, mdg_out *out)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_items items;
    xmp_string_list pending;
    mdg_presence_entry *entry;
    sp_node *new_last = NULL;
    int initial;
    size_t i;
    last_visit_ctx lctx;
    append_visit_ctx rctx;

    memset(&items, 0, sizeof items);
    memset(&pending, 0, sizeof pending);

    entry = entry_lookup(p, sender);
    initial = entry == NULL || !entry->available;

    if (!p->store) {
        return emit_store_failure(sender, root, sender->bare,
                                  "missing store", out);
    }
    xmp_error_clear(&err);
    if (xmp_read_begin(p->store, &tx, &err) != XMP_OK || !tx) {
        if (tx) {
            xmp_rollback(tx);
        }
        return emit_store_failure(sender, root, sender->bare,
                                  "read begin", out);
    }
    if (xmp_roster_list(tx, sender->bare, &items, &err) != XMP_OK) {
        xmp_roster_items_free(&items);
        xmp_rollback(tx);
        return emit_store_failure(sender, root, sender->bare,
                                  "roster list", out);
    }
    if (initial &&
        xmp_roster_pending_list(tx, sender->bare, &pending, &err) != XMP_OK) {
        xmp_roster_items_free(&items);
        xmp_string_list_free(&pending);
        xmp_rollback(tx);
        return emit_store_failure(sender, root, sender->bare,
                                  "pending list", out);
    }
    xmp_rollback(tx);
    tx = NULL;

    if (mdg_sp_clone(root, &new_last) != MDG_SG_OK || !new_last) {
        mdg_sp_free(new_last);
        xmp_roster_items_free(&items);
        xmp_string_list_free(&pending);
        mdg_log(MDG_LOG_ERROR, MDG_PRESENCE_COMPONENT,
                "cannot store presence from %s", sender->full);
        return emit_presence_error(sender, root, "wait",
                                   "internal-server-error", sender->bare, out);
    }
    entry = entry_get_or_create(p, sender);
    if (!entry) {
        mdg_sp_free(new_last);
        xmp_roster_items_free(&items);
        xmp_string_list_free(&pending);
        mdg_log(MDG_LOG_ERROR, MDG_PRESENCE_COMPONENT,
                "cannot create presence entry for %s", sender->full);
        return emit_presence_error(sender, root, "wait",
                                   "internal-server-error", sender->bare, out);
    }
    entry->available = 1;
    entry->priority = mdg_presence_parse_priority(root);
    mdg_sp_free(entry->last_presence);
    entry->last_presence = new_last;
    new_last = NULL;

    if (initial) {
        /* Other available resources of the sender's account. */
        lctx.p = p;
        lctx.out = out;
        lctx.target = sender;
        lctx.exclude = sender;
        lctx.status = 0;
        mdg_registry_visit_bare(p->registry, sender->bare,
                                visit_append_last_cb, &lctx);
        if (lctx.status) {
            goto fail_alloc;
        }

        /* Current presence of subscribed contacts (to/both). */
        for (i = 0; i < items.count; i++) {
            const xmp_roster_item *item = &items.items[i];
            mdg_jid cj;

            if (!sub_has_to(item->subscription)) {
                continue;
            }
            if (!contact_local_jid(p, item->jid, &cj)) {
                continue;
            }
            if (strcmp(cj.bare, sender->bare) == 0) {
                continue;
            }
            lctx.p = p;
            lctx.out = out;
            lctx.target = sender;
            lctx.exclude = NULL;
            lctx.status = 0;
            mdg_registry_visit_bare(p->registry, cj.bare,
                                    visit_append_last_cb, &lctx);
            if (lctx.status) {
                goto fail_alloc;
            }
        }

        /* Pending inbound subscription requests in sorted order. */
        for (i = 0; i < pending.count; i++) {
            char id[64];

            snprintf(id, sizeof id, "mdg-presence-%llu",
                     (unsigned long long)p->gen_id);
            p->gen_id++;
            if (append_simple(out, sender, "subscribe", id, pending.items[i],
                              sender->full) != 0) {
                goto fail_alloc;
            }
        }
    }

    /* Own available resources (echo + copies). */
    rctx.p = p;
    rctx.out = out;
    rctx.src = root;
    rctx.from = sender->full;
    rctx.fixed_to = NULL;
    rctx.status = 0;
    mdg_registry_visit_bare(p->registry, sender->bare, visit_append_root_cb,
                            &rctx);
    if (rctx.status) {
        goto fail_alloc;
    }

    /* Subscribed contacts (from/both) receive the broadcast at their bare JID. */
    for (i = 0; i < items.count; i++) {
        const xmp_roster_item *item = &items.items[i];
        mdg_jid cj;

        if (!sub_has_from(item->subscription)) {
            continue;
        }
        if (!contact_local_jid(p, item->jid, &cj)) {
            continue;
        }
        if (strcmp(cj.bare, sender->bare) == 0) {
            continue;
        }
        rctx.p = p;
        rctx.out = out;
        rctx.src = root;
        rctx.from = sender->full;
        rctx.fixed_to = cj.bare;
        rctx.status = 0;
        mdg_registry_visit_bare(p->registry, cj.bare, visit_append_root_cb,
                                &rctx);
        if (rctx.status) {
            goto fail_alloc;
        }
    }

    mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_COMPONENT, "presence %s from %s",
            initial ? "initial" : "update", sender->full);
    xmp_roster_items_free(&items);
    xmp_string_list_free(&pending);
    return 0;

fail_alloc:
    xmp_roster_items_free(&items);
    xmp_string_list_free(&pending);
    return -1;
}

static int handle_unavailable_broadcast(mdg_presence *p,
                                        const mdg_session *sender,
                                        const sp_node *root, mdg_out *out)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_items items;
    mdg_presence_entry *entry;
    recipient_list rl;
    int was_available;
    int had_directed;
    size_t i;
    int rc = 0;

    memset(&items, 0, sizeof items);
    memset(&rl, 0, sizeof rl);

    entry = entry_lookup(p, sender);
    was_available = entry && entry->available;
    had_directed = entry && entry->directed_count > 0;

    if (!p->store) {
        return emit_store_failure(sender, root, sender->bare,
                                  "missing store", out);
    }
    xmp_error_clear(&err);
    if (xmp_read_begin(p->store, &tx, &err) != XMP_OK || !tx) {
        if (tx) {
            xmp_rollback(tx);
        }
        return emit_store_failure(sender, root, sender->bare,
                                  "read begin", out);
    }
    if (xmp_roster_list(tx, sender->bare, &items, &err) != XMP_OK) {
        xmp_roster_items_free(&items);
        xmp_rollback(tx);
        return emit_store_failure(sender, root, sender->bare,
                                  "roster list", out);
    }
    xmp_rollback(tx);
    tx = NULL;

    if (was_available) {
        if (collect_bare_available(p, sender->bare, NULL, NULL, &rl) != 0) {
            rc = -1;
            goto done;
        }
        if (collect_contacts(p, sender, &items, &rl) != 0) {
            rc = -1;
            goto done;
        }
    }
    if (had_directed && collect_directed(p, entry, &rl) != 0) {
        rc = -1;
        goto done;
    }

    if (entry) {
        entry->available = 0;
        entry->priority = 0;
        mdg_sp_free(entry->last_presence);
        entry->last_presence = NULL;
        entry_clear_directed(entry);
    }

    for (i = 0; i < rl.count; i++) {
        if (append_copy(out, rl.items[i].session, root, sender->full,
                        rl.items[i].to) != 0) {
            rc = -1;
            goto done;
        }
    }
    mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_COMPONENT,
            "unavailable from %s to %lu session(s)", sender->full,
            (unsigned long)rl.count);

done:
    recipient_list_free(&rl);
    xmp_roster_items_free(&items);
    return rc;
}

static int type_is_known(const char *type)
{
    return strcmp(type, "unavailable") == 0 ||
           strcmp(type, "subscribe") == 0 ||
           strcmp(type, "subscribed") == 0 ||
           strcmp(type, "unsubscribe") == 0 ||
           strcmp(type, "unsubscribed") == 0 ||
           strcmp(type, "probe") == 0;
}

int mdg_presence_handle(mdg_presence *p, const mdg_session *sender,
                        const sp_node *root, mdg_out *out)
{
    const char *type;
    const char *from_attr;
    const char *raw_to;
    mdg_jid fj;
    sg_node *probe = NULL;
    int measure;

    if (!p || !sender || !root || !out) {
        return -1;
    }
    type = mdg_sp_attr(root, "type");
    if (type && strcmp(type, "error") == 0) {
        mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_COMPONENT,
                "dropping presence error from %s", sender->full);
        return 0;
    }
    if (type && !type_is_known(type)) {
        return emit_presence_error(sender, root, "modify", "bad-request",
                                   sender->bare, out);
    }

    from_attr = mdg_sp_attr(root, "from");
    if (from_attr) {
        if (mdg_jid_parse(from_attr, &fj) != MDG_JID_OK) {
            return emit_presence_error(sender, root, "modify",
                                       "jid-malformed", sender->bare, out);
        }
        if (!fj.has_resource || strcmp(fj.full, sender->full) != 0) {
            return emit_presence_error(sender, root, "auth",
                                       "not-authorized", sender->bare, out);
        }
    }

    raw_to = raw_to_nonempty(root);
    if (mdg_sg_copy_with(root, sender->full, raw_to, &probe) != MDG_SG_OK ||
        !probe) {
        mdg_sg_free(probe);
        return emit_presence_error(sender, root, "wait",
                                   "internal-server-error",
                                   error_from(root, sender), out);
    }
    measure = mdg_sg_measure(probe, MDG_PRESENCE_XML_MAX);
    mdg_sg_free(probe);
    if (measure < 0) {
        return emit_presence_error(sender, root, "wait",
                                   "internal-server-error",
                                   error_from(root, sender), out);
    }
    if (measure == 0) {
        return emit_presence_error(sender, root, "cancel",
                                   "resource-constraint",
                                   error_from(root, sender), out);
    }

    if (!type) {
        if (raw_to) {
            mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_COMPONENT,
                    "directed presence not handled yet from %s", sender->full);
            return 0;
        }
        return handle_available_broadcast(p, sender, root, out);
    }
    if (strcmp(type, "unavailable") == 0) {
        if (raw_to) {
            mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_COMPONENT,
                    "directed unavailable not handled yet from %s",
                    sender->full);
            return 0;
        }
        return handle_unavailable_broadcast(p, sender, root, out);
    }

    /* subscribe/subscribed/unsubscribe/unsubscribed/probe are later tasks. */
    mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_COMPONENT,
            "presence type '%s' not handled yet from %s", type, sender->full);
    return 0;
}

int mdg_presence_session_end(mdg_presence *p, const mdg_session *session,
                             mdg_out *out)
{
    mdg_presence_entry *entry;
    mdg_session *replacement = NULL;
    recipient_list rl;
    xmp_roster_items items;
    int roster_ok = 0;
    int was_available;
    int had_directed;
    size_t i;
    int rc = 0;

    if (!p || !session || !out) {
        return -1;
    }
    entry = entry_lookup(p, session);
    if (!entry) {
        return 0;
    }

    if (p->registry) {
        replacement = mdg_registry_find_active(p->registry, session->full);
        if (replacement && replacement != session) {
            mdg_presence_entry *re = entry_lookup(p, replacement);

            if (re && re->available) {
                entry_remove(p, session);
                mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_COMPONENT,
                        "suppressed stale unavailable for %s", session->full);
                return 0;
            }
        }
    }

    was_available = entry->available;
    had_directed = entry->directed_count > 0;
    if (!was_available && !had_directed) {
        entry_remove(p, session);
        return 0;
    }

    memset(&rl, 0, sizeof rl);
    memset(&items, 0, sizeof items);
    if (was_available) {
        if (p->store) {
            xmp_txn *tx = NULL;
            xmp_error err;

            xmp_error_clear(&err);
            if (xmp_read_begin(p->store, &tx, &err) == XMP_OK && tx) {
                if (xmp_roster_list(tx, session->bare, &items, &err) ==
                    XMP_OK) {
                    roster_ok = 1;
                }
                xmp_rollback(tx);
            }
        }
        if (!roster_ok) {
            mdg_log(MDG_LOG_ERROR, MDG_PRESENCE_COMPONENT,
                    "session end roster read failed for %s", session->full);
            xmp_roster_items_free(&items);
        }
    }

    if (was_available) {
        if (collect_bare_available(p, session->bare, NULL, session, &rl) !=
            0) {
            rc = -1;
            goto done;
        }
        if (roster_ok && collect_contacts(p, session, &items, &rl) != 0) {
            rc = -1;
            goto done;
        }
    }
    if (had_directed && collect_directed(p, entry, &rl) != 0) {
        rc = -1;
        goto done;
    }

    entry_remove(p, session);

    for (i = 0; i < rl.count; i++) {
        if (append_simple(out, rl.items[i].session, "unavailable", NULL,
                          session->full, rl.items[i].to) != 0) {
            rc = -1;
            goto done;
        }
    }
    mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_COMPONENT,
            "session end unavailable for %s to %lu session(s)", session->full,
            (unsigned long)rl.count);

done:
    recipient_list_free(&rl);
    xmp_roster_items_free(&items);
    return rc;
}
