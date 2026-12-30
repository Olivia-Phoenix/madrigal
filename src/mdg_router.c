#include "mdg_router.h"

#include "mdg_jid.h"
#include "regionq.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define MDG_ROUTER_CLIENT_NS "jabber:client"
/* Hard per-request arena ceiling: inbound IQs are capped at MDG_IQ_XML_MAX
 * (32 KiB); 1 MiB leaves generous node/string/attribute overhead. */
#define MDG_ROUTER_ARENA_MAX (1024u * 1024u)

static int need_add(size_t *total, size_t raw)
{
    size_t rounded;

    if (raw > SIZE_MAX - 7u) {
        return 0;
    }
    rounded = (raw + 7u) & ~(size_t)7u;
    if (rounded > SIZE_MAX - *total) {
        return 0;
    }
    *total += rounded;
    return 1;
}

static int need_string(size_t *total, const char *s)
{
    if (!s) {
        return 1;
    }
    if (strlen(s) == SIZE_MAX) {
        return 0;
    }
    return need_add(total, strlen(s) + 1);
}

static int need_array(size_t *total, size_t count, size_t elem)
{
    if (count == 0) {
        return 1;
    }
    if (elem != 0 && count > SIZE_MAX / elem) {
        return 0;
    }
    if (count * elem > SIZE_MAX - sizeof(size_t)) {
        return 0;
    }
    return need_add(total, count * elem + sizeof(size_t));
}

static int sp_tree_need(const sp_node *n, size_t *total)
{
    size_t i;

    if (!n || !n->local) {
        return 0;
    }
    if (!need_add(total, sizeof(sg_node)) ||
        !need_string(total, n->ns ? n->ns : "") ||
        !need_string(total, n->local)) {
        return 0;
    }
    if (n->text && n->text[0] != '\0' && !need_string(total, n->text)) {
        return 0;
    }
    if (n->attr_count > 0) {
        if (!n->attrs || !need_array(total, n->attr_count, sizeof(sg_attr))) {
            return 0;
        }
        for (i = 0; i < n->attr_count; i++) {
            const sp_attr *a = &n->attrs[i];
            if (!a->local || !a->value ||
                !need_string(total, a->ns ? a->ns : "") ||
                !need_string(total, a->local) ||
                !need_string(total, a->value)) {
                return 0;
            }
        }
    }
    if (n->child_count > 0) {
        if (!n->children ||
            !need_array(total, n->child_count, sizeof(sg_node))) {
            return 0;
        }
        for (i = 0; i < n->child_count; i++) {
            if (!sp_tree_need(&n->children[i], total)) {
                return 0;
            }
        }
    }
    return 1;
}

static rq_arena *router_arena_new(const sp_node *root, int is_error,
                                  const char *extra_a, const char *extra_b,
                                  const char *extra_c)
{
    size_t need = 0;
    size_t extra;

    if (!sp_tree_need(root, &need)) {
        return NULL;
    }
    extra = is_error ? 4096u : 256u;
    if (!need_add(&need, extra)) {
        return NULL;
    }
    if (!need_string(&need, extra_a) || !need_string(&need, extra_b) ||
        !need_string(&need, extra_c)) {
        return NULL;
    }
    if (is_error) {
        /* id/from/to are copied on the error root and error strings on the
         * child; account for their local names and values twice. */
        if (!need_string(&need, extra_a) || !need_string(&need, extra_b) ||
            !need_string(&need, extra_c) || !need_add(&need, 128u)) {
            return NULL;
        }
    }
    if (need == 0 || need > MDG_ROUTER_ARENA_MAX) {
        return NULL;
    }
    return rq_arena_new(need);
}

static int result_drop(mdg_route_result *out, const char *reason)
{
    out->kind = MDG_ROUTE_DROP;
    out->target_conn = NULL;
    out->stanza = NULL;
    out->reason = reason;
    out->arena = NULL;
    return 0;
}

static int result_server(mdg_route_result *out, const char *reason)
{
    out->kind = MDG_ROUTE_SERVER;
    out->target_conn = NULL;
    out->stanza = NULL;
    out->reason = reason;
    out->arena = NULL;
    return 0;
}

static int result_alloc_failed(mdg_route_result *out)
{
    (void)result_drop(out, "alloc_failed");
    return -1;
}

/* The id echoed on server errors is omitted when missing or empty. */
static const char *error_id(const sp_node *root)
{
    const char *id = mdg_sp_attr(root, "id");

    return (id && id[0] != '\0') ? id : NULL;
}

static int result_error(mdg_route_result *out, const mdg_session *sender,
                        const sp_node *root, const char *from, const char *to,
                        const char *err_type, const char *condition,
                        const char *reason)
{
    rq_arena *arena;
    sg_node *stanza = NULL;
    mdg_sg_status st;

    arena = router_arena_new(root, 1, error_id(root), from, to);
    if (!arena) {
        return result_alloc_failed(out);
    }
    st = mdg_sg_iq_error_a(error_id(root), from, to, err_type, condition,
                           root, arena, &stanza);
    if (st != MDG_SG_OK || !stanza) {
        rq_arena_destroy(arena);
        return result_alloc_failed(out);
    }
    out->kind = MDG_ROUTE_ERROR_TO_SENDER;
    out->target_conn = sender->conn;
    out->stanza = stanza;
    out->reason = reason;
    out->arena = arena;
    return 0;
}

static int result_forward(mdg_route_result *out, const mdg_session *sender,
                          const mdg_session *target, const sp_node *root)
{
    rq_arena *arena;
    sg_node *stanza = NULL;
    mdg_sg_status st;

    arena = router_arena_new(root, 0, sender->full, NULL, NULL);
    if (!arena) {
        return result_alloc_failed(out);
    }
    st = mdg_sg_from_sp_a(root, sender->full, arena, &stanza);
    if (st != MDG_SG_OK || !stanza) {
        rq_arena_destroy(arena);
        return result_alloc_failed(out);
    }
    out->kind = MDG_ROUTE_FORWARD;
    out->target_conn = target->conn;
    out->stanza = stanza;
    out->reason = "forward";
    out->arena = arena;
    return 0;
}

void mdg_router_init(mdg_router *r, mdg_registry *registry,
                     const char *canonical_local_domain)
{
    if (!r) {
        return;
    }
    r->registry = registry;
    r->local_domain = canonical_local_domain;
}

int mdg_router_handle(const mdg_router *r, const mdg_session *sender,
                      const sp_node *root, mdg_route_result *out)
{
    const char *type;
    const char *from;
    const char *to;
    const char *id;
    const char *local_domain;
    const char *ns;
    const char *local;
    int is_result;

    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof *out);
    out->kind = MDG_ROUTE_DROP;
    if (!r || !sender || !root || !r->local_domain) {
        out->reason = "invalid_args";
        return -1;
    }
    local_domain = r->local_domain;

    /* Only <iq> in jabber:client is routed; message/presence are dropped as
     * ignored stanza kinds. */
    ns = root->ns ? root->ns : "";
    local = root->local ? root->local : "";
    if (strcmp(ns, MDG_ROUTER_CLIENT_NS) != 0) {
        return result_drop(out, "not_iq");
    }
    if (strcmp(local, "message") == 0 || strcmp(local, "presence") == 0) {
        return result_drop(out, "ignored_kind");
    }
    if (strcmp(local, "iq") != 0) {
        return result_drop(out, "not_iq");
    }

    /* Missing or invalid type cannot be a result/error: always bad-request. */
    type = mdg_sp_attr(root, "type");
    is_result = type && (strcmp(type, "result") == 0 ||
                         strcmp(type, "error") == 0);
    if (!type || (strcmp(type, "get") != 0 && strcmp(type, "set") != 0 &&
                  !is_result)) {
        return result_error(out, sender, root, sender->bare, sender->full,
                            "modify", "bad-request", "bad_type");
    }

    /* from: malformed or mismatched rejects get/set, drops result/error. */
    from = mdg_sp_attr(root, "from");
    if (from) {
        mdg_jid parsed_from;

        if (mdg_jid_parse(from, &parsed_from) != MDG_JID_OK) {
            if (is_result) {
                return result_drop(out, "bad_from_dropped");
            }
            return result_error(out, sender, root, local_domain,
                                sender->full, "modify", "jid-malformed",
                                "bad_from");
        }
        if (strcmp(parsed_from.full, sender->full) != 0) {
            if (is_result) {
                return result_drop(out, "mismatched_from_dropped");
            }
            return result_error(out, sender, root, local_domain,
                                sender->full, "auth", "not-authorized",
                                "mismatched_from");
        }
    }

    /* Shape: id must be present and non-empty. */
    id = mdg_sp_attr(root, "id");
    if (!id || id[0] == '\0') {
        if (is_result) {
            return result_drop(out, "missing_id_dropped");
        }
        return result_error(out, sender, root, sender->bare, sender->full,
                            "modify", "bad-request", "missing_id");
    }

    /* Addressing: absent/empty to on get/set is server-handled. */
    to = mdg_sp_attr(root, "to");
    if (!to || to[0] == '\0') {
        if (is_result) {
            return result_drop(out, "missing_to_dropped");
        }
        return result_server(out, "server_no_to");
    }

    {
        mdg_jid parsed_to;

        if (mdg_jid_parse(to, &parsed_to) != MDG_JID_OK) {
            if (is_result) {
                return result_drop(out, "bad_to_dropped");
            }
            return result_error(out, sender, root, local_domain,
                                sender->full, "modify", "jid-malformed",
                                "bad_to");
        }
        if (!mdg_domain_equal(parsed_to.domain, local_domain)) {
            if (is_result) {
                return result_drop(out, "remote_domain_dropped");
            }
            return result_error(out, sender, root, to, sender->full, "cancel",
                                "remote-server-not-found", "remote_domain");
        }
        if (!parsed_to.has_localpart && !parsed_to.has_resource) {
            if (is_result) {
                return result_drop(out, "bare_jid_dropped");
            }
            return result_server(out, "server_domain");
        }
        if (!parsed_to.has_localpart || !parsed_to.has_resource) {
            if (is_result) {
                return result_drop(out, "bare_jid_dropped");
            }
            if (parsed_to.has_localpart && !parsed_to.has_resource &&
                strcmp(parsed_to.bare, sender->bare) == 0) {
                return result_server(out, "server_own_bare");
            }
            return result_error(out, sender, root, to, sender->full, "cancel",
                                "service-unavailable", "bare_jid");
        }
        {
            mdg_session *target =
                mdg_registry_find_active(r->registry, parsed_to.full);

            if (target) {
                return result_forward(out, sender, target, root);
            }
        }
    }

    if (is_result) {
        return result_drop(out, "not_found_dropped");
    }
    return result_error(out, sender, root, to, sender->full, "cancel",
                        "service-unavailable", "not_found");
}

void mdg_router_result_free(mdg_route_result *out)
{
    if (!out) {
        return;
    }
    if (out->arena) {
        rq_arena_destroy(out->arena);
    } else {
        mdg_sg_free(out->stanza);
    }
    memset(out, 0, sizeof *out);
}
