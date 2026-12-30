#include "mdg_disco.h"

#include "mdg_log.h"
#include "mdg_stanza.h"
#include "regionq.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MDG_DISCO_COMPONENT "mdg_disco"
#define MDG_DISCO_ARENA_CAP (MDG_DISCO_XML_MAX * 8u + 4096u)
#define MDG_DISCO_CLIENT_NS "jabber:client"
#define MDG_DISCO_MAM_NS "urn:xmpp:mam:2"
#define MDG_DISCO_MAM_EXTENDED_NS "urn:xmpp:mam:2#extended"
#define MDG_DISCO_MAM_GROUPCHAT_AVAILABLE_NS \
    "urn:xmpp:mam:2#groupchat-available"
#define MDG_DISCO_SID_NS "urn:xmpp:sid:0"
#define MDG_DISCO_MUC_NS "http://jabber.org/protocol/muc"
#define MDG_DISCO_MUC_ROOMINFO_NS "http://jabber.org/protocol/muc#roominfo"
#define MDG_DISCO_DATA_NS "jabber:x:data"

/* ---- sg_node builders (nodes owned by the parent; freed by mdg_sg_free) - */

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

static sg_node *node_new(rq_arena *a, const char *ns, const char *local)
{
    return mdg_sg_arena_node_new(a, ns ? ns : "", local);
}

static int node_add_attr(rq_arena *a, sg_node *n, const char *local,
                         const char *value)
{
    return mdg_sg_arena_node_add_attr(a, n, local, value);
}

/* Appends child to parent (arena arrays grow geometrically; old array is
 * abandoned in the arena). */
static int node_add_child(rq_arena *a, sg_node *parent, sg_node *child)
{
    return mdg_sg_arena_node_add_child(a, parent, child);
}

static sg_node *iq_new(rq_arena *a, const char *type, const char *id,
                       const char *from, const char *to)
{
    sg_node *iq = node_new(a, MDG_DISCO_CLIENT_NS, "iq");

    if (!iq) {
        return NULL;
    }
    if (node_add_attr(a, iq, "type", type) != 0 ||
        (id && node_add_attr(a, iq, "id", id) != 0) ||
        (from && node_add_attr(a, iq, "from", from) != 0) ||
        (to && node_add_attr(a, iq, "to", to) != 0)) {
        return NULL;
    }
    return iq;
}

static int add_identity(rq_arena *a, sg_node *query, const char *category,
                        const char *type, const char *name)
{
    sg_node *id = node_new(a, MDG_DISCO_INFO_NS, "identity");

    if (!id) {
        return -1;
    }
    if (node_add_attr(a, id, "category", category) != 0 ||
        node_add_attr(a, id, "type", type) != 0 ||
        (name && node_add_attr(a, id, "name", name) != 0)) {
        return -1;
    }
    if (node_add_child(a, query, id) != 0) {
        return -1;
    }
    return 0;
}

static int add_feature(rq_arena *a, sg_node *query, const char *var)
{
    sg_node *f = node_new(a, MDG_DISCO_INFO_NS, "feature");

    if (!f) {
        return -1;
    }
    if (node_add_attr(a, f, "var", var) != 0) {
        return -1;
    }
    if (node_add_child(a, query, f) != 0) {
        return -1;
    }
    return 0;
}

static int add_item(rq_arena *a, sg_node *query, const char *jid,
                    const char *name)
{
    sg_node *item = node_new(a, MDG_DISCO_ITEMS_NS, "item");

    if (!item) {
        return -1;
    }
    if (node_add_attr(a, item, "jid", jid) != 0 ||
        (name && node_add_attr(a, item, "name", name) != 0)) {
        return -1;
    }
    if (node_add_child(a, query, item) != 0) {
        return -1;
    }
    return 0;
}

static int add_text_child(rq_arena *a, sg_node *parent, const char *ns,
                          const char *local, const char *text)
{
    sg_node *c = node_new(a, ns, local);

    if (!c) {
        return -1;
    }
    if (text && mdg_sg_arena_node_set_text(a, c, text) != 0) {
        return -1;
    }
    if (node_add_child(a, parent, c) != 0) {
        return -1;
    }
    return 0;
}

static int add_form_field(rq_arena *a, sg_node *x, const char *var,
                          const char *type, const char *value)
{
    sg_node *f = node_new(a, MDG_DISCO_DATA_NS, "field");

    if (!f) {
        return -1;
    }
    if (node_add_attr(a, f, "var", var) != 0 ||
        node_add_attr(a, f, "type", type) != 0) {
        return -1;
    }
    if (value &&
        add_text_child(a, f, MDG_DISCO_DATA_NS, "value", value) != 0) {
        return -1;
    }
    if (node_add_child(a, x, f) != 0) {
        return -1;
    }
    return 0;
}

/* ---- validation and error helpers --------------------------------------- */

static const char *error_id(const sp_node *root)
{
    const char *id = mdg_sp_attr(root, "id");

    return (id && id[0] != '\0') ? id : NULL;
}

static int is_ws(const char *s)
{
    if (!s) {
        return 1;
    }
    for (; *s; s++) {
        if (*s != ' ' && *s != '\t' && *s != '\r' && *s != '\n') {
            return 0;
        }
    }
    return 1;
}

static int disco_fail(rq_arena *a, mdg_out *out, const mdg_session *sender,
                      const sp_node *root, const char *wire_from,
                      const char *err_type, const char *condition,
                      const char *reason)
{
    sg_node *stanza = NULL;

    mdg_log(MDG_LOG_INFO, MDG_DISCO_COMPONENT,
            "sending error to sender: %s (%s)", condition, reason);
    if (mdg_sg_iq_error_a(error_id(root), wire_from, sender->full, err_type,
                          condition, root, a, &stanza) != MDG_SG_OK ||
        !stanza) {
        return -1;
    }
    if (mdg_out_add(out, sender->conn, stanza) != 0) {
        return -1;
    }
    return 0;
}

static int fail_with_error(rq_arena *a, mdg_out *out,
                           const mdg_session *sender, const sp_node *root,
                           const char *wire_from, const char *err_type,
                           const char *condition, const char *reason)
{
    if (disco_fail(a, out, sender, root, wire_from, err_type, condition,
                   reason) != 0) {
        mdg_out_free(out);
        return -1;
    }
    return 0;
}

/* Validates an IQ carrying a disco query. Returns 0 when valid (setting
 * *is_info and *query_ns), 1 when an error response was emitted, -1 on
 * allocation/build failure. */
static int validate_disco_query(rq_arena *a, mdg_out *out,
                                const mdg_session *sender, const sp_node *root,
                                const char *wire_from, int *is_info,
                                const char **query_ns)
{
    const char *type;
    const sp_node *child;
    const char *cns;
    int seen_node = 0;
    size_t i;

    if ((root->child_count > 0 && !root->children) ||
        (root->attr_count > 0 && !root->attrs)) {
        return -1;
    }
    type = mdg_sp_attr(root, "type");
    if (!type || strcmp(type, "get") != 0) {
        return fail_with_error(a, out, sender, root, wire_from, "modify",
                               "bad-request", "disco iq type") == 0
                   ? 1
                   : -1;
    }
    if (root->child_count != 1) {
        return fail_with_error(a, out, sender, root, wire_from, "modify",
                               "bad-request",
                               "disco iq must have exactly one child") == 0
                   ? 1
                   : -1;
    }
    child = &root->children[0];
    cns = child->ns ? child->ns : "";
    if (!child->local || strcmp(child->local, "query") != 0 ||
        (strcmp(cns, MDG_DISCO_INFO_NS) != 0 &&
         strcmp(cns, MDG_DISCO_ITEMS_NS) != 0)) {
        return fail_with_error(a, out, sender, root, wire_from, "modify",
                               "bad-request", "disco iq child") == 0
                   ? 1
                   : -1;
    }
    if (child->attr_count > 0 && !child->attrs) {
        return -1;
    }
    for (i = 0; i < child->attr_count; i++) {
        const sp_attr *at = &child->attrs[i];
        const char *ans = at->ns ? at->ns : "";

        if (ans[0] != '\0' || !at->local ||
            strcmp(at->local, "node") != 0) {
            return fail_with_error(a, out, sender, root, wire_from, "modify",
                                   "bad-request",
                                   "disco query attribute") == 0
                       ? 1
                       : -1;
        }
        if (seen_node) {
            return fail_with_error(a, out, sender, root, wire_from, "modify",
                                   "bad-request",
                                   "disco query duplicate attribute") == 0
                       ? 1
                       : -1;
        }
        seen_node = 1;
    }
    if (seen_node) {
        return fail_with_error(a, out, sender, root, wire_from, "cancel",
                               "item-not-found",
                               "disco node unsupported") == 0
                   ? 1
                   : -1;
    }
    if (child->child_count > 0) {
        if (!child->children) {
            return -1;
        }
        return fail_with_error(a, out, sender, root, wire_from, "modify",
                               "bad-request",
                               "disco query child element") == 0
                   ? 1
                   : -1;
    }
    if (!is_ws(child->text)) {
        return fail_with_error(a, out, sender, root, wire_from, "modify",
                               "bad-request", "disco query text") == 0
                   ? 1
                   : -1;
    }
    *is_info = strcmp(cns, MDG_DISCO_INFO_NS) == 0;
    *query_ns = cns;
    return 0;
}

/* ---- entity content ------------------------------------------------------ */

static int muc_enabled(const mdg_disco *d)
{
    return d && d->muc && d->muc->enabled && d->muc->muc_domain[0] != '\0';
}

static int add_common_features(rq_arena *a, sg_node *query,
                               const mdg_disco *d)
{
    if (add_feature(a, query, MDG_DISCO_INFO_NS) != 0 ||
        add_feature(a, query, MDG_DISCO_ITEMS_NS) != 0 ||
        add_feature(a, query, MDG_DISCO_MAM_NS) != 0 ||
        add_feature(a, query, MDG_DISCO_MAM_EXTENDED_NS) != 0 ||
        add_feature(a, query, MDG_DISCO_SID_NS) != 0) {
        return -1;
    }
    if (muc_enabled(d) &&
        add_feature(a, query, MDG_DISCO_MAM_GROUPCHAT_AVAILABLE_NS) != 0) {
        return -1;
    }
    return 0;
}

typedef struct {
    char **items;
    size_t count;
    size_t cap;
} disco_jids;

static void disco_jids_free(disco_jids *list)
{
    size_t i;

    for (i = 0; i < list->count; i++) {
        free(list->items[i]);
    }
    free(list->items);
    memset(list, 0, sizeof *list);
}

static int collect_jid_cb(void *ctx, mdg_session *session)
{
    disco_jids *list = (disco_jids *)ctx;
    char *copy;

    if (!session || session->full[0] == '\0') {
        return 0;
    }
    if (list->count == list->cap) {
        size_t ncap = list->cap ? list->cap * 2 : 8;
        char **grown;

        if (ncap < list->cap || ncap > (size_t)-1 / sizeof *grown) {
            return -1;
        }
        grown = realloc(list->items, ncap * sizeof *grown);
        if (!grown) {
            return -1;
        }
        list->items = grown;
        list->cap = ncap;
    }
    copy = dup_str(session->full);
    if (!copy) {
        return -1;
    }
    list->items[list->count++] = copy;
    return 0;
}

static int jid_cmp(const void *a, const void *b)
{
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;

    return strcmp(sa, sb);
}

static int build_account_items(rq_arena *a, mdg_disco *d,
                               const mdg_session *sender, sg_node *query)
{
    disco_jids list;
    size_t i;
    int rc = 0;

    if (!d->registry) {
        return 0;
    }
    memset(&list, 0, sizeof list);
    if (mdg_registry_visit_bare(d->registry, sender->bare, collect_jid_cb,
                                &list) != 0) {
        disco_jids_free(&list);
        return -1;
    }
    if (list.count > 1) {
        qsort(list.items, list.count, sizeof list.items[0], jid_cmp);
    }
    for (i = 0; i < list.count; i++) {
        if (add_item(a, query, list.items[i], NULL) != 0) {
            rc = -1;
            break;
        }
    }
    disco_jids_free(&list);
    return rc;
}

/* ---- public API ---------------------------------------------------------- */

void mdg_disco_init(mdg_disco *d, const char *local_domain,
                    const mdg_muc *muc, const mdg_registry *registry)
{
    if (!d) {
        return;
    }
    d->local_domain = local_domain;
    d->muc = muc;
    d->registry = registry;
}

int mdg_disco_is_query(const sp_node *root)
{
    size_t i;
    const char *rns;

    if (!root || !root->local || strcmp(root->local, "iq") != 0) {
        return 0;
    }
    rns = root->ns ? root->ns : "";
    if (rns[0] != '\0' && strcmp(rns, MDG_DISCO_CLIENT_NS) != 0) {
        return 0;
    }
    if (root->child_count > 0 && !root->children) {
        return 0;
    }
    for (i = 0; i < root->child_count; i++) {
        const sp_node *c = &root->children[i];
        const char *cns = c->ns ? c->ns : "";

        if (c->local && strcmp(c->local, "query") == 0 &&
            (strcmp(cns, MDG_DISCO_INFO_NS) == 0 ||
             strcmp(cns, MDG_DISCO_ITEMS_NS) == 0)) {
            return 1;
        }
    }
    return 0;
}

int mdg_disco_handle_server(mdg_disco *d, const mdg_session *sender,
                            const sp_node *root, mdg_disco_target target,
                            mdg_out *out)
{
    const char *wire_from;
    const char *query_ns = NULL;
    int is_info = 0;
    rq_arena *arena;
    sg_node *iq = NULL;
    sg_node *query = NULL;
    int fits;

    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof *out);
    if (!d || !sender || !root) {
        return -1;
    }
    if (target == MDG_DISCO_SERVER_DOMAIN) {
        if (!d->local_domain || d->local_domain[0] == '\0') {
            return -1;
        }
        wire_from = d->local_domain;
    } else if (target == MDG_DISCO_OWN_ACCOUNT) {
        if (sender->bare[0] == '\0') {
            return -1;
        }
        wire_from = sender->bare;
    } else {
        return -1;
    }
    arena = rq_arena_new(MDG_DISCO_ARENA_CAP);
    if (!arena) {
        return -1;
    }
    if (mdg_out_init_arena(out, arena) != 0) {
        rq_arena_destroy(arena);
        return -1;
    }
    {
        int vr = validate_disco_query(arena, out, sender, root, wire_from,
                                      &is_info, &query_ns);

        if (vr > 0) {
            return 0;
        }
        if (vr < 0) {
            mdg_out_free(out);
            return -1;
        }
    }

    iq = iq_new(arena, "result", error_id(root), wire_from, sender->full);
    if (!iq) {
        mdg_out_free(out);
        return -1;
    }
    query = node_new(arena, query_ns, "query");
    if (!query) {
        goto alloc_fail;
    }
    if (is_info) {
        if (target == MDG_DISCO_SERVER_DOMAIN) {
            if (add_identity(arena, query, "server", "im",
                             d->local_domain) != 0) {
                goto alloc_fail;
            }
        } else {
            if (add_identity(arena, query, "account", "registered",
                             NULL) != 0) {
                goto alloc_fail;
            }
        }
        if (add_common_features(arena, query, d) != 0) {
            goto alloc_fail;
        }
    } else {
        if (target == MDG_DISCO_SERVER_DOMAIN) {
            if (muc_enabled(d) &&
                add_item(arena, query, d->muc->muc_domain, NULL) != 0) {
                goto alloc_fail;
            }
        } else {
            if (build_account_items(arena, d, sender, query) != 0) {
                goto alloc_fail;
            }
        }
    }
    if (node_add_child(arena, iq, query) != 0) {
        goto alloc_fail;
    }
    query = NULL;

    fits = mdg_sg_measure(iq, MDG_DISCO_XML_MAX);
    if (fits < 0) {
        goto alloc_fail;
    }
    if (fits == 0) {
        mdg_log(MDG_LOG_ERROR, MDG_DISCO_COMPONENT,
                "disco result for %s exceeds budget", wire_from);
        rq_reset(arena);
        return fail_with_error(arena, out, sender, root, wire_from, "cancel",
                               "resource-constraint",
                               "disco result too large");
    }
    if (mdg_out_add(out, sender->conn, iq) != 0) {
        mdg_out_free(out);
        return -1;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_DISCO_COMPONENT, "serving disco %s for %s",
            is_info ? "info" : "items", wire_from);
    return 0;

alloc_fail:
    mdg_sg_free_a(query);
    mdg_sg_free_a(iq);
    mdg_out_free(out);
    return -1;
}

/* ---- MUC service and room disco ----------------------------------------- */

typedef struct {
    mdg_muc_room_view *views;
    size_t count;
    size_t cap;
} room_view_list;

static void room_view_list_free(room_view_list *list)
{
    free(list->views);
    memset(list, 0, sizeof *list);
}

static int collect_room_view(void *ctx, const mdg_muc_room_view *view)
{
    room_view_list *list = (room_view_list *)ctx;

    if (!view) {
        return 0;
    }
    if (list->count == list->cap) {
        size_t ncap = list->cap ? list->cap * 2 : 8;
        mdg_muc_room_view *grown;

        if (ncap < list->cap || ncap > (size_t)-1 / sizeof *grown) {
            return -1;
        }
        grown = realloc(list->views, ncap * sizeof *grown);
        if (!grown) {
            return -1;
        }
        list->views = grown;
        list->cap = ncap;
    }
    list->views[list->count++] = *view;
    return 0;
}

static int room_view_bare_cmp(const void *a, const void *b)
{
    const mdg_muc_room_view *va = (const mdg_muc_room_view *)a;
    const mdg_muc_room_view *vb = (const mdg_muc_room_view *)b;

    return strcmp(va->bare, vb->bare);
}

static int add_service_info(rq_arena *a, sg_node *query)
{
    if (add_identity(a, query, "conference", "text", NULL) != 0 ||
        add_feature(a, query, MDG_DISCO_INFO_NS) != 0 ||
        add_feature(a, query, MDG_DISCO_ITEMS_NS) != 0 ||
        add_feature(a, query, MDG_DISCO_MUC_NS) != 0 ||
        add_feature(a, query, MDG_DISCO_MAM_NS) != 0 ||
        add_feature(a, query, MDG_DISCO_MAM_EXTENDED_NS) != 0) {
        return -1;
    }
    return 0;
}

static int add_service_items(rq_arena *a, const mdg_muc *muc, sg_node *query)
{
    room_view_list list;
    size_t i;
    int rc = 0;

    memset(&list, 0, sizeof list);
    if (mdg_muc_visit_active_rooms(muc, collect_room_view, &list) != 0) {
        room_view_list_free(&list);
        return -1;
    }
    if (list.count > 1) {
        qsort(list.views, list.count, sizeof list.views[0],
              room_view_bare_cmp);
    }
    for (i = 0; i < list.count; i++) {
        if (add_item(a, query, list.views[i].bare, list.views[i].roomname) !=
            0) {
            rc = -1;
            break;
        }
    }
    room_view_list_free(&list);
    return rc;
}

static int add_room_info(rq_arena *a, const mdg_muc_room_view *v,
                         sg_node *query)
{
    char occupants[32];
    sg_node *x;

    if (add_identity(a, query, "conference", "text", v->roomname) != 0 ||
        add_feature(a, query, MDG_DISCO_INFO_NS) != 0 ||
        add_feature(a, query, MDG_DISCO_MUC_NS) != 0 ||
        add_feature(a, query, MDG_DISCO_MAM_NS) != 0 ||
        add_feature(a, query, MDG_DISCO_MAM_EXTENDED_NS) != 0 ||
        add_feature(a, query, MDG_DISCO_SID_NS) != 0 ||
        add_feature(a, query, "muc_public") != 0 ||
        add_feature(a, query,
                    v->membersonly ? "muc_membersonly" : "muc_open") != 0 ||
        add_feature(a, query,
                    v->persistent ? "muc_persistent" : "muc_temporary") !=
            0 ||
        add_feature(a, query,
                    v->moderated ? "muc_moderated" : "muc_unmoderated") != 0 ||
        add_feature(a, query,
                    v->whois_anyone ? "muc_nonanonymous"
                                    : "muc_semianonymous") != 0 ||
        add_feature(a, query, "muc_unsecured") != 0) {
        return -1;
    }
    snprintf(occupants, sizeof occupants, "%zu", v->occupant_count);
    x = node_new(a, MDG_DISCO_DATA_NS, "x");
    if (!x) {
        return -1;
    }
    if (node_add_attr(a, x, "type", "result") != 0 ||
        add_form_field(a, x, "FORM_TYPE", "hidden",
                       MDG_DISCO_MUC_ROOMINFO_NS) != 0 ||
        (v->roomdesc &&
         add_form_field(a, x, "muc#roominfo_description", "text-single",
                        v->roomdesc) != 0) ||
        (v->subject &&
         add_form_field(a, x, "muc#roominfo_subject", "text-single",
                        v->subject) != 0) ||
        add_form_field(a, x, "muc#roominfo_occupants", "text-single",
                       occupants) != 0) {
        return -1;
    }
    if (node_add_child(a, query, x) != 0) {
        return -1;
    }
    return 0;
}

int mdg_disco_handle_muc(mdg_disco *d, const mdg_session *sender,
                         const sp_node *root, const char *entity,
                         int is_room, mdg_out *out)
{
    const char *wire_from;
    const char *query_ns = NULL;
    int is_info = 0;
    mdg_muc_room_view view;
    rq_arena *arena;
    sg_node *iq = NULL;
    sg_node *query = NULL;
    int fits;
    int vr;

    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof *out);
    if (!d || !sender || !root || !entity || entity[0] == '\0') {
        return -1;
    }
    wire_from = entity;
    arena = rq_arena_new(MDG_DISCO_ARENA_CAP);
    if (!arena) {
        return -1;
    }
    if (mdg_out_init_arena(out, arena) != 0) {
        rq_arena_destroy(arena);
        return -1;
    }
    vr = validate_disco_query(arena, out, sender, root, wire_from, &is_info,
                              &query_ns);
    if (vr > 0) {
        return 0;
    }
    if (vr < 0) {
        mdg_out_free(out);
        return -1;
    }
    if (!muc_enabled(d)) {
        return fail_with_error(arena, out, sender, root, wire_from, "cancel",
                               "service-unavailable", "disco muc disabled");
    }
    memset(&view, 0, sizeof view);
    if (is_room) {
        if (!mdg_muc_room_view_get(d->muc, entity, &view)) {
            return fail_with_error(arena, out, sender, root, wire_from,
                                   "cancel", "item-not-found",
                                   "disco room not found");
        }
        if (!is_info) {
            return fail_with_error(arena, out, sender, root, wire_from,
                                   "cancel", "service-unavailable",
                                   "disco room items unsupported");
        }
    }

    iq = iq_new(arena, "result", error_id(root), wire_from, sender->full);
    if (!iq) {
        mdg_out_free(out);
        return -1;
    }
    query = node_new(arena, query_ns, "query");
    if (!query) {
        goto alloc_fail;
    }
    if (is_room) {
        if (add_room_info(arena, &view, query) != 0) {
            goto alloc_fail;
        }
    } else if (is_info) {
        if (add_service_info(arena, query) != 0) {
            goto alloc_fail;
        }
    } else {
        if (add_service_items(arena, d->muc, query) != 0) {
            goto alloc_fail;
        }
    }
    if (node_add_child(arena, iq, query) != 0) {
        goto alloc_fail;
    }
    query = NULL;

    fits = mdg_sg_measure(iq, MDG_DISCO_XML_MAX);
    if (fits < 0) {
        goto alloc_fail;
    }
    if (fits == 0) {
        mdg_log(MDG_LOG_ERROR, MDG_DISCO_COMPONENT,
                "disco result for %s exceeds budget", wire_from);
        rq_reset(arena);
        return fail_with_error(arena, out, sender, root, wire_from, "cancel",
                               "resource-constraint",
                               "disco result too large");
    }
    if (mdg_out_add(out, sender->conn, iq) != 0) {
        mdg_out_free(out);
        return -1;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_DISCO_COMPONENT, "serving disco %s for %s",
            is_info ? "info" : "items", wire_from);
    return 0;

alloc_fail:
    mdg_sg_free_a(query);
    mdg_sg_free_a(iq);
    mdg_out_free(out);
    return -1;
}
