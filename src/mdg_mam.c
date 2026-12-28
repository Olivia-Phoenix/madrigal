#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "mdg_mam.h"

#include "mdg_jid.h"
#include "mdg_log.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MDG_MAM_COMPONENT "mdg_mam"
#define MDG_MAM_CLIENT_NS "jabber:client"
#define MDG_MAM_FORWARD_NS "urn:xmpp:forward:0"
#define MDG_MAM_DELAY_NS "urn:xmpp:delay"
#define MDG_MAM_DATA_NS "jabber:x:data"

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

static sg_node *node_new(const char *ns, const char *local)
{
    sg_node *n = calloc(1, sizeof *n);

    if (!n) {
        return NULL;
    }
    n->ns = dup_str(ns ? ns : "");
    n->local = dup_str(local);
    if (!n->ns || !n->local) {
        mdg_sg_free(n);
        return NULL;
    }
    return n;
}

static int node_add_attr(sg_node *n, const char *local, const char *value)
{
    sg_attr *grown;
    sg_attr *a;

    grown = realloc((void *)n->attrs,
                    (n->attr_count + 1) * sizeof *grown);
    if (!grown) {
        return -1;
    }
    n->attrs = grown;
    a = (sg_attr *)&n->attrs[n->attr_count];
    memset(a, 0, sizeof *a);
    a->ns = dup_str("");
    a->local = dup_str(local);
    a->value = dup_str(value);
    if (!a->ns || !a->local || !a->value) {
        free((void *)a->ns);
        free((void *)a->local);
        free((void *)a->value);
        memset(a, 0, sizeof *a);
        return -1;
    }
    n->attr_count++;
    return 0;
}

/* Appends child to parent and frees only child's container struct; the child
 * pointer is invalid after this call (the node lives inside parent's array). */
static int node_add_child(sg_node *parent, sg_node *child)
{
    sg_node *grown;

    grown = realloc((void *)parent->children,
                    (parent->child_count + 1) * sizeof *grown);
    if (!grown) {
        return -1;
    }
    parent->children = grown;
    grown[parent->child_count] = *child;
    parent->child_count++;
    free(child);
    return 0;
}

static int node_add_text_child(sg_node *parent, const char *ns,
                               const char *local, const char *text)
{
    sg_node *c = node_new(ns, local);

    if (!c) {
        return -1;
    }
    if (text) {
        c->text = dup_str(text);
        if (!c->text) {
            mdg_sg_free(c);
            return -1;
        }
    }
    if (node_add_child(parent, c) != 0) {
        mdg_sg_free(c);
        return -1;
    }
    return 0;
}

static sg_node *iq_new(const char *type, const char *id, const char *from,
                       const char *to)
{
    sg_node *iq = node_new(MDG_MAM_CLIENT_NS, "iq");

    if (!iq) {
        return NULL;
    }
    if (node_add_attr(iq, "type", type) != 0 ||
        (id && node_add_attr(iq, "id", id) != 0) ||
        (from && node_add_attr(iq, "from", from) != 0) ||
        (to && node_add_attr(iq, "to", to) != 0)) {
        mdg_sg_free(iq);
        return NULL;
    }
    return iq;
}

/* ---- errors and logging ------------------------------------------------- */

static const char *error_id(const sp_node *root)
{
    const char *id = mdg_sp_attr(root, "id");

    return (id && id[0] != '\0') ? id : NULL;
}

static void log_store_error(const char *what, xmp_status st)
{
    mdg_log(MDG_LOG_ERROR, MDG_MAM_COMPONENT,
            "mam store error during %s (status %d)", what, (int)st);
}

static int mam_error(mdg_out *out, const mdg_session *sender,
                     const sp_node *root, const char *err_type,
                     const char *condition, const char *reason)
{
    sg_node *stanza = NULL;

    mdg_log(MDG_LOG_INFO, MDG_MAM_COMPONENT,
            "sending error to sender: %s (%s)", condition, reason);
    if (mdg_sg_iq_error(error_id(root), sender->bare, sender->full, err_type,
                        condition, root, &stanza) != MDG_SG_OK ||
        !stanza) {
        return -1;
    }
    if (mdg_out_add(out, sender->conn, stanza) != 0) {
        mdg_sg_free(stanza);
        return -1;
    }
    return 0;
}

static int fail_with_error(mdg_out *out, const mdg_session *sender,
                           const sp_node *root, const char *err_type,
                           const char *condition, const char *reason)
{
    if (mam_error(out, sender, root, err_type, condition, reason) != 0) {
        mdg_out_free(out);
        return -1;
    }
    return 0;
}

/* ---- response builders -------------------------------------------------- */

static sg_node *build_fin_iq(const char *id, const char *from, const char *to,
                             const char *queryid, bool complete,
                             const char *first_uid, const char *last_uid)
{
    sg_node *iq = iq_new("result", id, from, to);
    sg_node *fin = NULL;
    sg_node *set = NULL;

    if (!iq) {
        return NULL;
    }
    fin = node_new(MDG_MAM_NS, "fin");
    if (!fin) {
        mdg_sg_free(iq);
        return NULL;
    }
    if ((complete && node_add_attr(fin, "complete", "true") != 0) ||
        (queryid && node_add_attr(fin, "queryid", queryid) != 0)) {
        mdg_sg_free(fin);
        mdg_sg_free(iq);
        return NULL;
    }
    set = node_new(MDG_MAM_RSM_NS, "set");
    if (!set) {
        mdg_sg_free(fin);
        mdg_sg_free(iq);
        return NULL;
    }
    if (first_uid && last_uid) {
        if (node_add_text_child(set, MDG_MAM_RSM_NS, "first", first_uid) !=
                0 ||
            node_add_text_child(set, MDG_MAM_RSM_NS, "last", last_uid) != 0) {
            mdg_sg_free(set);
            mdg_sg_free(fin);
            mdg_sg_free(iq);
            return NULL;
        }
    }
    if (node_add_child(fin, set) != 0) {
        mdg_sg_free(set);
        mdg_sg_free(fin);
        mdg_sg_free(iq);
        return NULL;
    }
    if (node_add_child(iq, fin) != 0) {
        mdg_sg_free(fin);
        mdg_sg_free(iq);
        return NULL;
    }
    return iq;
}

/* ---- handlers ----------------------------------------------------------- */

static int handle_query_set(mdg_mam *m, const mdg_session *sender,
                            const sp_node *root, const sp_node *query,
                            mdg_out *out)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_archive_query q;
    xmp_archive_page page;
    xmp_status st;
    sg_node *iq;

    (void)query;
    memset(&q, 0, sizeof q);
    memset(&page, 0, sizeof page);
    q.include_groupchat = XMP_GC_EXCLUDE;
    q.limit = MDG_MAM_PAGE_MAX_DEFAULT;

    xmp_error_clear(&err);
    st = xmp_read_begin(m->store, &tx, &err);
    if (st != XMP_OK || !tx) {
        log_store_error("read begin", st);
        return fail_with_error(out, sender, root, "wait",
                               "internal-server-error", "mam read failed");
    }
    st = xmp_page(tx, sender->bare, &q, &page, &err);
    xmp_rollback(tx);
    if (st != XMP_OK) {
        xmp_archive_page_free(&page);
        if (st == XMP_NOT_FOUND) {
            return fail_with_error(out, sender, root, "cancel",
                                   "item-not-found", "mam cursor unknown");
        }
        log_store_error("page", st);
        return fail_with_error(out, sender, root, "wait",
                               "internal-server-error", "mam page failed");
    }

    iq = build_fin_iq(error_id(root), sender->bare, sender->full, NULL,
                      page.complete, NULL, NULL);
    xmp_archive_page_free(&page);
    if (!iq) {
        mdg_out_free(out);
        return -1;
    }
    if (mdg_out_add(out, sender->conn, iq) != 0) {
        mdg_sg_free(iq);
        mdg_out_free(out);
        return -1;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_MAM_COMPONENT, "serving mam query for %s",
            sender->full);
    return 0;
}

void mdg_mam_init(mdg_mam *m, xmp_persistence *store)
{
    if (!m) {
        return;
    }
    m->store = store;
}

int mdg_mam_is_request(const sp_node *iq)
{
    size_t i;

    if (!iq || (iq->child_count > 0 && !iq->children)) {
        return 0;
    }
    for (i = 0; i < iq->child_count; i++) {
        const sp_node *c = &iq->children[i];

        if (c->ns && strcmp(c->ns, MDG_MAM_NS) == 0 && c->local &&
            (strcmp(c->local, "query") == 0 ||
             strcmp(c->local, "metadata") == 0)) {
            return 1;
        }
    }
    return 0;
}

int mdg_mam_handle(mdg_mam *m, const mdg_session *sender,
                   const sp_node *root, mdg_out *out)
{
    const char *type;
    const sp_node *child;
    const char *cns;
    const char *clocal;
    int is_query;
    int is_meta;

    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof *out);
    if (!m || !m->store || !sender || !root) {
        return -1;
    }
    if (root->child_count > 0 && !root->children) {
        return -1;
    }
    if (root->child_count != 1) {
        return fail_with_error(out, sender, root, "modify", "bad-request",
                               "mam iq must have exactly one child");
    }
    child = &root->children[0];
    cns = child->ns ? child->ns : "";
    clocal = child->local ? child->local : "";
    is_query = strcmp(cns, MDG_MAM_NS) == 0 && strcmp(clocal, "query") == 0;
    is_meta = strcmp(cns, MDG_MAM_NS) == 0 &&
              strcmp(clocal, "metadata") == 0;
    if (!is_query && !is_meta) {
        return fail_with_error(out, sender, root, "modify", "bad-request",
                               "unexpected mam child");
    }

    /* Attribute scan. */
    {
        size_t i;
        int seen_queryid = 0;
        int seen_node = 0;

        if (child->attr_count > 0 && !child->attrs) {
            return -1;
        }
        for (i = 0; i < child->attr_count; i++) {
            const sp_attr *a = &child->attrs[i];
            const char *ans = a->ns ? a->ns : "";

            if (ans[0] != '\0' || !a->local) {
                return fail_with_error(out, sender, root, "modify",
                                       "bad-request", "mam attribute ns");
            }
            if (is_query && strcmp(a->local, "queryid") == 0 &&
                !seen_queryid) {
                seen_queryid = 1;
            } else if (is_query && strcmp(a->local, "node") == 0 &&
                       !seen_node) {
                seen_node = 1;
            } else {
                return fail_with_error(out, sender, root, "modify",
                                       "bad-request",
                                       "mam attribute rejected");
            }
        }
        if (seen_node) {
            return fail_with_error(out, sender, root, "cancel",
                                   "item-not-found", "mam node unsupported");
        }
    }

    type = mdg_sp_attr(root, "type");
    if (!type || (strcmp(type, "get") != 0 && strcmp(type, "set") != 0)) {
        return fail_with_error(out, sender, root, "modify", "bad-request",
                               "unsupported iq type");
    }
    if (is_meta) {
        if (strcmp(type, "set") == 0) {
            return fail_with_error(out, sender, root, "modify", "bad-request",
                                   "mam metadata set");
        }
        return fail_with_error(out, sender, root, "modify", "bad-request",
                               "mam metadata get unsupported");
    }
    if (strcmp(type, "get") == 0) {
        return fail_with_error(out, sender, root, "modify", "bad-request",
                               "mam query get unsupported");
    }
    return handle_query_set(m, sender, root, child, out);
}
