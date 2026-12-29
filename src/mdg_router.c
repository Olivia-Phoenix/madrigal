#include "mdg_router.h"

#include "mdg_jid.h"

#include <string.h>

#define MDG_ROUTER_CLIENT_NS "jabber:client"

static int result_drop(mdg_route_result *out, const char *reason)
{
    out->kind = MDG_ROUTE_DROP;
    out->target_conn = NULL;
    out->stanza = NULL;
    out->reason = reason;
    return 0;
}

static int result_server(mdg_route_result *out, const char *reason)
{
    out->kind = MDG_ROUTE_SERVER;
    out->target_conn = NULL;
    out->stanza = NULL;
    out->reason = reason;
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
    sg_node *stanza = NULL;
    mdg_sg_status st;

    st = mdg_sg_iq_error(error_id(root), from, to, err_type, condition, root,
                         &stanza);
    if (st != MDG_SG_OK || !stanza) {
        return result_alloc_failed(out);
    }
    out->kind = MDG_ROUTE_ERROR_TO_SENDER;
    out->target_conn = sender->conn;
    out->stanza = stanza;
    out->reason = reason;
    return 0;
}

static int result_forward(mdg_route_result *out, const mdg_session *sender,
                          const mdg_session *target, const sp_node *root)
{
    sg_node *stanza = NULL;
    mdg_sg_status st;

    st = mdg_sg_from_sp(root, sender->full, &stanza);
    if (st != MDG_SG_OK || !stanza) {
        return result_alloc_failed(out);
    }
    out->kind = MDG_ROUTE_FORWARD;
    out->target_conn = target->conn;
    out->stanza = stanza;
    out->reason = "forward";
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
    mdg_sg_free(out->stanza);
    memset(out, 0, sizeof *out);
}
