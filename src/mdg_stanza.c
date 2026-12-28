#include "mdg_stanza.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define MDG_SG_STANZAS_NS "urn:ietf:params:xml:ns:xmpp-stanzas"
#define MDG_SG_CLIENT_NS "jabber:client"
#define MDG_SG_STANZA_ID_NS "urn:xmpp:sid:0"
#define MDG_SG_DELAY_NS "urn:xmpp:delay"
#define MDG_SG_STREAM_HDR                                                     \
    "<stream:stream xmlns:stream='http://etherx.jabber.org/streams'"          \
    " xmlns='jabber:client' version='1.0'>"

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

static void free_node_fields(sg_node *node)
{
    size_t i;

    free((void *)node->ns);
    free((void *)node->local);
    free((void *)node->text);
    if (node->attrs) {
        for (i = 0; i < node->attr_count; i++) {
            free((void *)node->attrs[i].ns);
            free((void *)node->attrs[i].local);
            free((void *)node->attrs[i].value);
        }
        free((void *)node->attrs);
    }
    if (node->children) {
        for (i = 0; i < node->child_count; i++) {
            free_node_fields((sg_node *)&node->children[i]);
        }
        free((void *)node->children);
    }
    memset(node, 0, sizeof *node);
}

void mdg_sg_free(sg_node *node)
{
    if (!node) {
        return;
    }
    free_node_fields(node);
    free(node);
}

static void free_sp_node_fields(sp_node *node)
{
    size_t i;

    free((void *)node->local);
    free((void *)node->ns);
    free((void *)node->text);
    if (node->attrs) {
        for (i = 0; i < node->attr_count; i++) {
            free((void *)node->attrs[i].name);
            free((void *)node->attrs[i].ns);
            free((void *)node->attrs[i].local);
            free((void *)node->attrs[i].value);
        }
        free((void *)node->attrs);
    }
    if (node->children) {
        for (i = 0; i < node->child_count; i++) {
            free_sp_node_fields((sp_node *)&node->children[i]);
        }
        free((void *)node->children);
    }
    memset(node, 0, sizeof *node);
}

void mdg_sp_free(sp_node *node)
{
    if (!node) {
        return;
    }
    free_sp_node_fields(node);
    free(node);
}

/* Fills an already-zeroed sp_node from src. On failure the caller frees dst
 * (and any partially filled fields/children) with free_sp_node_fields. */
static mdg_sg_status clone_sp_node(const sp_node *src, sp_node *dst)
{
    size_t i;

    if (!src->local || (src->attr_count > 0 && !src->attrs) ||
        (src->child_count > 0 && !src->children)) {
        return MDG_SG_ERR_INVALID;
    }

    dst->ns = dup_str(src->ns ? src->ns : "");
    dst->local = dup_str(src->local);
    dst->text = dup_str(src->text ? src->text : "");
    if (!dst->ns || !dst->local || !dst->text) {
        return MDG_SG_ERR_NOMEM;
    }

    if (src->attr_count > 0) {
        sp_attr *attrs;
        if (src->attr_count > SIZE_MAX / sizeof *attrs) {
            return MDG_SG_ERR_NOMEM;
        }
        attrs = calloc(src->attr_count, sizeof *attrs);
        if (!attrs) {
            return MDG_SG_ERR_NOMEM;
        }
        dst->attrs = attrs;
        dst->attr_count = src->attr_count;
        for (i = 0; i < src->attr_count; i++) {
            const sp_attr *sa = &src->attrs[i];
            if (!sa->local || !sa->value) {
                return MDG_SG_ERR_INVALID;
            }
            attrs[i].name = dup_str(sa->name ? sa->name : "");
            attrs[i].ns = dup_str(sa->ns ? sa->ns : "");
            attrs[i].local = dup_str(sa->local);
            attrs[i].value = dup_str(sa->value);
            if (!attrs[i].name || !attrs[i].ns || !attrs[i].local ||
                !attrs[i].value) {
                return MDG_SG_ERR_NOMEM;
            }
        }
    }

    if (src->child_count > 0) {
        sp_node *kids;
        if (src->child_count > SIZE_MAX / sizeof *kids) {
            return MDG_SG_ERR_NOMEM;
        }
        kids = calloc(src->child_count, sizeof *kids);
        if (!kids) {
            return MDG_SG_ERR_NOMEM;
        }
        dst->children = kids;
        dst->child_count = src->child_count;
        for (i = 0; i < src->child_count; i++) {
            mdg_sg_status st = clone_sp_node(&src->children[i], &kids[i]);
            if (st != MDG_SG_OK) {
                return st;
            }
        }
    }
    return MDG_SG_OK;
}

mdg_sg_status mdg_sp_clone(const sp_node *src, sp_node **out)
{
    sp_node *root;
    mdg_sg_status st;

    if (!out) {
        return MDG_SG_ERR_INVALID;
    }
    *out = NULL;
    if (!src) {
        return MDG_SG_ERR_INVALID;
    }
    root = calloc(1, sizeof *root);
    if (!root) {
        return MDG_SG_ERR_NOMEM;
    }
    st = clone_sp_node(src, root);
    if (st != MDG_SG_OK) {
        free_sp_node_fields(root);
        free(root);
        return st;
    }
    *out = root;
    return MDG_SG_OK;
}

const char *mdg_sp_attr(const sp_node *node, const char *local)
{
    size_t i;

    if (!node || !local || (node->attr_count > 0 && !node->attrs)) {
        return NULL;
    }
    for (i = 0; i < node->attr_count; i++) {
        const sp_attr *a = &node->attrs[i];
        const char *ns = a->ns ? a->ns : "";

        if (ns[0] == '\0' && a->local && strcmp(a->local, local) == 0) {
            return a->value;
        }
    }
    return NULL;
}

const sp_node *mdg_sp_child(const sp_node *node, const char *ns,
                            const char *local)
{
    const char *want_ns;
    size_t i;

    if (!node || !local || (node->child_count > 0 && !node->children)) {
        return NULL;
    }
    want_ns = ns ? ns : "";
    for (i = 0; i < node->child_count; i++) {
        const sp_node *child = &node->children[i];
        const char *child_ns = child->ns ? child->ns : "";

        if (strcmp(child_ns, want_ns) == 0 && child->local &&
            strcmp(child->local, local) == 0) {
            return child;
        }
    }
    return NULL;
}

/* Fills an already-zeroed sg_node from src. On failure the caller frees dst
 * (and any partially filled fields/children) with mdg_sg_free. */
static mdg_sg_status fill_node(const sp_node *src, sg_node *dst)
{
    size_t i;

    if (!src->local || (src->attr_count > 0 && !src->attrs) ||
        (src->child_count > 0 && !src->children)) {
        return MDG_SG_ERR_INVALID;
    }

    dst->ns = dup_str(src->ns ? src->ns : "");
    dst->local = dup_str(src->local);
    if (!dst->ns || !dst->local) {
        return MDG_SG_ERR_NOMEM;
    }
    if (src->text && src->text[0] != '\0') {
        dst->text = dup_str(src->text);
        if (!dst->text) {
            return MDG_SG_ERR_NOMEM;
        }
    }

    if (src->attr_count > 0) {
        sg_attr *attrs;
        if (src->attr_count > SIZE_MAX / sizeof *attrs) {
            return MDG_SG_ERR_NOMEM;
        }
        attrs = calloc(src->attr_count, sizeof *attrs);
        if (!attrs) {
            return MDG_SG_ERR_NOMEM;
        }
        dst->attrs = attrs;
        dst->attr_count = src->attr_count;
        for (i = 0; i < src->attr_count; i++) {
            const sp_attr *sa = &src->attrs[i];
            if (!sa->local || !sa->value) {
                return MDG_SG_ERR_INVALID;
            }
            attrs[i].ns = dup_str(sa->ns ? sa->ns : "");
            attrs[i].local = dup_str(sa->local);
            attrs[i].value = dup_str(sa->value);
            if (!attrs[i].ns || !attrs[i].local || !attrs[i].value) {
                return MDG_SG_ERR_NOMEM;
            }
        }
    }

    if (src->child_count > 0) {
        sg_node *kids;
        if (src->child_count > SIZE_MAX / sizeof *kids) {
            return MDG_SG_ERR_NOMEM;
        }
        kids = calloc(src->child_count, sizeof *kids);
        if (!kids) {
            return MDG_SG_ERR_NOMEM;
        }
        dst->children = kids;
        dst->child_count = src->child_count;
        for (i = 0; i < src->child_count; i++) {
            mdg_sg_status st = fill_node(&src->children[i], &kids[i]);
            if (st != MDG_SG_OK) {
                return st;
            }
        }
    }
    return MDG_SG_OK;
}

/* Sets or appends the unqualified attribute local. When value is NULL: if
 * remove_if_null is set, removes any existing attribute with that local name;
 * otherwise leaves the tree unchanged. */
static mdg_sg_status set_or_remove_attr(sg_node *root, const char *local,
                                        const char *value, int remove_if_null)
{
    size_t i;

    for (i = 0; i < root->attr_count; i++) {
        sg_attr *a = (sg_attr *)&root->attrs[i];
        const char *ns = a->ns ? a->ns : "";

        if (ns[0] == '\0' && a->local && strcmp(a->local, local) == 0) {
            sg_attr *attrs = (sg_attr *)root->attrs;

            if (!value) {
                if (!remove_if_null) {
                    return MDG_SG_OK;
                }
                free((void *)a->ns);
                free((void *)a->local);
                free((void *)a->value);
                if (i + 1 < root->attr_count) {
                    memmove(&attrs[i], &attrs[i + 1],
                            (root->attr_count - i - 1) * sizeof *attrs);
                }
                memset(&attrs[root->attr_count - 1], 0, sizeof *attrs);
                root->attr_count--;
                return MDG_SG_OK;
            }
            {
                char *copy = dup_str(value);
                if (!copy) {
                    return MDG_SG_ERR_NOMEM;
                }
                free((void *)a->value);
                a->value = copy;
            }
            return MDG_SG_OK;
        }
    }

    if (!value) {
        return MDG_SG_OK;
    }

    {
        size_t new_count = root->attr_count + 1;
        sg_attr *attrs;

        if (new_count > SIZE_MAX / sizeof *attrs) {
            return MDG_SG_ERR_NOMEM;
        }
        attrs = calloc(new_count, sizeof *attrs);
        if (!attrs) {
            return MDG_SG_ERR_NOMEM;
        }
        for (i = 0; i < root->attr_count; i++) {
            attrs[i] = root->attrs[i];
        }
        attrs[root->attr_count].ns = dup_str("");
        attrs[root->attr_count].local = dup_str(local);
        attrs[root->attr_count].value = dup_str(value);
        if (!attrs[root->attr_count].ns ||
            !attrs[root->attr_count].local ||
            !attrs[root->attr_count].value) {
            free((void *)attrs[root->attr_count].ns);
            free((void *)attrs[root->attr_count].local);
            free((void *)attrs[root->attr_count].value);
            free(attrs);
            return MDG_SG_ERR_NOMEM;
        }
        free((void *)root->attrs);
        root->attrs = attrs;
        root->attr_count = new_count;
    }
    return MDG_SG_OK;
}

/* Allocates a root and fills it from src. Caller sets *out = NULL first. */
static mdg_sg_status copy_root(const sp_node *src, sg_node **out)
{
    sg_node *root;
    mdg_sg_status st;

    if (!src) {
        return MDG_SG_ERR_INVALID;
    }
    root = calloc(1, sizeof *root);
    if (!root) {
        return MDG_SG_ERR_NOMEM;
    }
    st = fill_node(src, root);
    if (st != MDG_SG_OK) {
        mdg_sg_free(root);
        return st;
    }
    *out = root;
    return MDG_SG_OK;
}

mdg_sg_status mdg_sg_from_sp(const sp_node *src, const char *override_from,
                             sg_node **out)
{
    sg_node *root;
    mdg_sg_status st;

    if (!out) {
        return MDG_SG_ERR_INVALID;
    }
    *out = NULL;
    st = copy_root(src, &root);
    if (st != MDG_SG_OK) {
        return st;
    }
    if (override_from) {
        st = set_or_remove_attr(root, "from", override_from, 0);
        if (st != MDG_SG_OK) {
            mdg_sg_free(root);
            return st;
        }
    }
    *out = root;
    return MDG_SG_OK;
}

mdg_sg_status mdg_sg_copy_with(const sp_node *src, const char *from,
                               const char *to, sg_node **out)
{
    sg_node *root;
    mdg_sg_status st;

    if (!out) {
        return MDG_SG_ERR_INVALID;
    }
    *out = NULL;
    st = copy_root(src, &root);
    if (st != MDG_SG_OK) {
        return st;
    }
    if (from) {
        st = set_or_remove_attr(root, "from", from, 0);
        if (st != MDG_SG_OK) {
            mdg_sg_free(root);
            return st;
        }
    }
    st = set_or_remove_attr(root, "to", to, 1);
    if (st != MDG_SG_OK) {
        mdg_sg_free(root);
        return st;
    }
    *out = root;
    return MDG_SG_OK;
}

static int is_error_child(const sp_node *child)
{
    const char *ns = child->ns ? child->ns : "";

    if (!child->local || strcmp(child->local, "error") != 0) {
        return 0;
    }
    return ns[0] == '\0' || strcmp(ns, MDG_SG_CLIENT_NS) == 0;
}

static mdg_sg_status add_attr(sg_node *root, size_t *index,
                              const char *local, const char *value)
{
    sg_attr *a;

    if (!value) {
        return MDG_SG_OK;
    }
    a = (sg_attr *)&root->attrs[*index];
    a->ns = dup_str("");
    a->local = dup_str(local);
    a->value = dup_str(value);
    if (!a->ns || !a->local || !a->value) {
        return MDG_SG_ERR_NOMEM;
    }
    (*index)++;
    return MDG_SG_OK;
}

mdg_sg_status mdg_sg_iq_error(const char *id, const char *from, const char *to,
                              const char *err_type, const char *condition,
                              const sp_node *original_child, sg_node **out)
{
    sg_node *root;
    sg_node *kids;
    sg_attr *attrs;
    size_t attr_count = 1;
    size_t child_count = 1;
    size_t i;
    size_t idx = 0;
    size_t kid = 0;
    sg_node *err_node;
    sg_node *cond_node;
    sg_attr *err_attrs;
    mdg_sg_status st;

    if (!out) {
        return MDG_SG_ERR_INVALID;
    }
    *out = NULL;
    if (!err_type || !condition || condition[0] == '\0') {
        return MDG_SG_ERR_INVALID;
    }
    if (original_child &&
        (original_child->child_count > 0 && !original_child->children)) {
        return MDG_SG_ERR_INVALID;
    }

    root = calloc(1, sizeof *root);
    if (!root) {
        return MDG_SG_ERR_NOMEM;
    }
    root->ns = dup_str(MDG_SG_CLIENT_NS);
    root->local = dup_str("iq");
    if (!root->ns || !root->local) {
        mdg_sg_free(root);
        return MDG_SG_ERR_NOMEM;
    }

    if (id) {
        attr_count++;
    }
    if (from) {
        attr_count++;
    }
    if (to) {
        attr_count++;
    }
    attrs = calloc(attr_count, sizeof *attrs);
    if (!attrs) {
        mdg_sg_free(root);
        return MDG_SG_ERR_NOMEM;
    }
    root->attrs = attrs;
    root->attr_count = attr_count;

    st = add_attr(root, &idx, "type", "error");
    if (st == MDG_SG_OK) {
        st = add_attr(root, &idx, "id", id);
    }
    if (st == MDG_SG_OK) {
        st = add_attr(root, &idx, "from", from);
    }
    if (st == MDG_SG_OK) {
        st = add_attr(root, &idx, "to", to);
    }
    if (st != MDG_SG_OK) {
        mdg_sg_free(root);
        return st;
    }

    if (original_child) {
        for (i = 0; i < original_child->child_count; i++) {
            if (!is_error_child(&original_child->children[i])) {
                child_count++;
            }
        }
    }
    if (child_count > SIZE_MAX / sizeof *kids) {
        mdg_sg_free(root);
        return MDG_SG_ERR_NOMEM;
    }
    kids = calloc(child_count, sizeof *kids);
    if (!kids) {
        mdg_sg_free(root);
        return MDG_SG_ERR_NOMEM;
    }
    root->children = kids;
    root->child_count = child_count;

    if (original_child) {
        for (i = 0; i < original_child->child_count; i++) {
            const sp_node *child = &original_child->children[i];
            if (is_error_child(child)) {
                continue;
            }
            st = fill_node(child, &kids[kid]);
            if (st != MDG_SG_OK) {
                mdg_sg_free(root);
                return st;
            }
            kid++;
        }
    }

    err_node = &kids[kid];
    err_node->ns = dup_str(MDG_SG_CLIENT_NS);
    err_node->local = dup_str("error");
    if (!err_node->ns || !err_node->local) {
        mdg_sg_free(root);
        return MDG_SG_ERR_NOMEM;
    }
    err_attrs = calloc(1, sizeof(sg_attr));
    if (!err_attrs) {
        mdg_sg_free(root);
        return MDG_SG_ERR_NOMEM;
    }
    err_node->attrs = err_attrs;
    err_node->attr_count = 1;
    err_attrs[0].ns = dup_str("");
    err_attrs[0].local = dup_str("type");
    err_attrs[0].value = dup_str(err_type);
    if (!err_attrs[0].ns || !err_attrs[0].local || !err_attrs[0].value) {
        mdg_sg_free(root);
        return MDG_SG_ERR_NOMEM;
    }
    err_node->children = calloc(1, sizeof(sg_node));
    if (!err_node->children) {
        mdg_sg_free(root);
        return MDG_SG_ERR_NOMEM;
    }
    err_node->child_count = 1;
    cond_node = (sg_node *)&err_node->children[0];
    cond_node->ns = dup_str(MDG_SG_STANZAS_NS);
    cond_node->local = dup_str(condition);
    if (!cond_node->ns || !cond_node->local) {
        mdg_sg_free(root);
        return MDG_SG_ERR_NOMEM;
    }

    *out = root;
    return MDG_SG_OK;
}

/* Allocates a <local xmlns='jabber:client'> root with the given optional
 * attributes (type, id, from, to) and no children/attrs beyond those. */
static mdg_sg_status client_root(const char *local, const char *type,
                                 const char *id, const char *from,
                                 const char *to, sg_node **out)
{
    sg_node *root;
    sg_attr *attrs;
    size_t attr_count;
    size_t idx = 0;
    mdg_sg_status st;

    attr_count = (type ? 1u : 0u) + (id ? 1u : 0u) + (from ? 1u : 0u) +
                 (to ? 1u : 0u);
    root = calloc(1, sizeof *root);
    if (!root) {
        return MDG_SG_ERR_NOMEM;
    }
    root->ns = dup_str(MDG_SG_CLIENT_NS);
    root->local = dup_str(local);
    if (!root->ns || !root->local) {
        mdg_sg_free(root);
        return MDG_SG_ERR_NOMEM;
    }
    if (attr_count == 0) {
        *out = root;
        return MDG_SG_OK;
    }
    if (attr_count > SIZE_MAX / sizeof *attrs) {
        mdg_sg_free(root);
        return MDG_SG_ERR_NOMEM;
    }
    attrs = calloc(attr_count, sizeof *attrs);
    if (!attrs) {
        mdg_sg_free(root);
        return MDG_SG_ERR_NOMEM;
    }
    root->attrs = attrs;
    root->attr_count = attr_count;
    st = add_attr(root, &idx, "type", type);
    if (st == MDG_SG_OK) {
        st = add_attr(root, &idx, "id", id);
    }
    if (st == MDG_SG_OK) {
        st = add_attr(root, &idx, "from", from);
    }
    if (st == MDG_SG_OK) {
        st = add_attr(root, &idx, "to", to);
    }
    if (st != MDG_SG_OK) {
        mdg_sg_free(root);
        return st;
    }
    *out = root;
    return MDG_SG_OK;
}

mdg_sg_status mdg_sg_presence_new(const char *type, const char *id,
                                  const char *from, const char *to,
                                  sg_node **out)
{
    if (!out) {
        return MDG_SG_ERR_INVALID;
    }
    *out = NULL;
    return client_root("presence", type, id, from, to, out);
}

/* Attaches <error type='err_type'><condition xmlns=.../></error> as the only
 * child of root. On failure the caller frees root. */
static mdg_sg_status append_error_child(sg_node *root, const char *err_type,
                                        const char *condition)
{
    sg_node *err_node;
    sg_node *cond_node;
    sg_attr *err_attrs;

    root->children = calloc(1, sizeof(sg_node));
    if (!root->children) {
        return MDG_SG_ERR_NOMEM;
    }
    root->child_count = 1;
    err_node = (sg_node *)&root->children[0];
    err_node->ns = dup_str(MDG_SG_CLIENT_NS);
    err_node->local = dup_str("error");
    if (!err_node->ns || !err_node->local) {
        return MDG_SG_ERR_NOMEM;
    }
    err_attrs = calloc(1, sizeof(sg_attr));
    if (!err_attrs) {
        return MDG_SG_ERR_NOMEM;
    }
    err_node->attrs = err_attrs;
    err_node->attr_count = 1;
    err_attrs[0].ns = dup_str("");
    err_attrs[0].local = dup_str("type");
    err_attrs[0].value = dup_str(err_type);
    if (!err_attrs[0].ns || !err_attrs[0].local || !err_attrs[0].value) {
        return MDG_SG_ERR_NOMEM;
    }
    err_node->children = calloc(1, sizeof(sg_node));
    if (!err_node->children) {
        return MDG_SG_ERR_NOMEM;
    }
    err_node->child_count = 1;
    cond_node = (sg_node *)&err_node->children[0];
    cond_node->ns = dup_str(MDG_SG_STANZAS_NS);
    cond_node->local = dup_str(condition);
    if (!cond_node->ns || !cond_node->local) {
        return MDG_SG_ERR_NOMEM;
    }
    return MDG_SG_OK;
}

mdg_sg_status mdg_sg_presence_error(const char *id, const char *from,
                                    const char *to, const char *err_type,
                                    const char *condition, sg_node **out)
{
    sg_node *root;
    mdg_sg_status st;

    if (!out) {
        return MDG_SG_ERR_INVALID;
    }
    *out = NULL;
    if (!err_type || err_type[0] == '\0' || !condition ||
        condition[0] == '\0') {
        return MDG_SG_ERR_INVALID;
    }
    st = client_root("presence", "error", id, from, to, &root);
    if (st != MDG_SG_OK) {
        return st;
    }
    st = append_error_child(root, err_type, condition);
    if (st != MDG_SG_OK) {
        mdg_sg_free(root);
        return st;
    }

    *out = root;
    return MDG_SG_OK;
}

mdg_sg_status mdg_sg_message_error(const char *id, const char *from,
                                   const char *to, const char *err_type,
                                   const char *condition, sg_node **out)
{
    sg_node *root;
    mdg_sg_status st;

    if (!out) {
        return MDG_SG_ERR_INVALID;
    }
    *out = NULL;
    if (!err_type || err_type[0] == '\0' || !condition ||
        condition[0] == '\0') {
        return MDG_SG_ERR_INVALID;
    }
    st = client_root("message", "error", id, from, to, &root);
    if (st != MDG_SG_OK) {
        return st;
    }
    st = append_error_child(root, err_type, condition);
    if (st != MDG_SG_OK) {
        mdg_sg_free(root);
        return st;
    }

    *out = root;
    return MDG_SG_OK;
}

mdg_sg_status mdg_sg_serialize(const sg_node *node, char **bytes, size_t *len)
{
    char *buf = NULL;
    char *final;
    size_t cap = 256;
    sg_buffer b;
    sg_status st;

    if (bytes) {
        *bytes = NULL;
    }
    if (len) {
        *len = 0;
    }
    if (!node || !bytes || !len) {
        return MDG_SG_ERR_INVALID;
    }

    for (;;) {
        char *grown = realloc(buf, cap);

        if (!grown) {
            free(buf);
            return MDG_SG_ERR_NOMEM;
        }
        buf = grown;
        b.data = buf;
        b.len = 0;
        b.cap = cap;
        st = sg_other_top(&b, node);
        if (st == SG_OK) {
            break;
        }
        if (st != SG_ENOSPC) {
            free(buf);
            return MDG_SG_ERR_INVALID;
        }
        if (cap > SIZE_MAX / 2) {
            free(buf);
            return MDG_SG_ERR_NOMEM;
        }
        cap *= 2;
    }
    final = realloc(buf, b.len + 1);
    if (!final) {
        free(buf);
        return MDG_SG_ERR_NOMEM;
    }
    final[b.len] = '\0';
    *bytes = final;
    *len = b.len;
    return MDG_SG_OK;
}

typedef struct {
    sp_node *node;
    mdg_sg_status status;
    int failed;
} parse_stanza_ctx;

static int parse_stanza_cb(void *ud, const sp_event *ev)
{
    parse_stanza_ctx *ctx = ud;

    if (ev->kind == SP_EV_ERROR) {
        ctx->failed = 1;
        return 0;
    }
    if (ev->kind != SP_EV_STANZA) {
        return 0;
    }
    if (!ctx->node && !ctx->failed) {
        ctx->status = mdg_sp_clone(ev->root, &ctx->node);
        if (ctx->status != MDG_SG_OK) {
            ctx->failed = 1;
        }
    }
    return 0;
}

mdg_sg_status mdg_sp_parse_stanza(const void *bytes, size_t len, sp_node **out)
{
    sp_parser *p;
    parse_stanza_ctx ctx;
    sp_feed_result first;
    sp_feed_result second = SP_FEED_FATAL;

    if (!out) {
        return MDG_SG_ERR_INVALID;
    }
    *out = NULL;
    if (!bytes || len == 0) {
        return MDG_SG_ERR_INVALID;
    }
    memset(&ctx, 0, sizeof ctx);
    ctx.status = MDG_SG_ERR_INVALID;
    p = sp_parser_create(parse_stanza_cb, &ctx);
    if (!p) {
        return MDG_SG_ERR_NOMEM;
    }
    first = sp_parser_feed(p, (const unsigned char *)MDG_SG_STREAM_HDR,
                           strlen(MDG_SG_STREAM_HDR));
    if (first == SP_FEED_OK) {
        second = sp_parser_feed(p, (const unsigned char *)bytes, len);
    }
    sp_parser_destroy(p);
    if (first != SP_FEED_OK || second != SP_FEED_OK || ctx.failed ||
        !ctx.node) {
        mdg_sp_free(ctx.node);
        return ctx.status == MDG_SG_ERR_NOMEM ? MDG_SG_ERR_NOMEM
                                              : MDG_SG_ERR_INVALID;
    }
    *out = ctx.node;
    return MDG_SG_OK;
}

int mdg_sg_remove_children(sg_node *node, const char *ns, const char *local)
{
    sg_node *kids;
    size_t i;
    size_t kept = 0;
    int removed = 0;

    if (!node || !ns || !local) {
        return -1;
    }
    if (node->child_count > 0 && !node->children) {
        return -1;
    }
    kids = (sg_node *)node->children;
    for (i = 0; i < node->child_count; i++) {
        const char *child_ns = kids[i].ns ? kids[i].ns : "";

        if (kids[i].local && strcmp(child_ns, ns) == 0 &&
            strcmp(kids[i].local, local) == 0) {
            free_node_fields(&kids[i]);
            removed++;
        } else {
            if (kept != i) {
                kids[kept] = kids[i];
            }
            kept++;
        }
    }
    if (kept != node->child_count) {
        memset(&kids[kept], 0, (node->child_count - kept) * sizeof *kids);
        node->child_count = kept;
    }
    return removed;
}

/* Appends a child element with two unqualified attributes as the last child. */
static int append_two_attr_child(sg_node *msg, const char *ns,
                                 const char *local, const char *name1,
                                 const char *value1, const char *name2,
                                 const char *value2)
{
    sg_node *kids;
    sg_node *child;
    sg_attr *attrs;
    size_t new_count;

    if (!msg || !ns || !local || !name1 || !value1 || !name2 || !value2) {
        return -1;
    }
    if (msg->child_count > 0 && !msg->children) {
        return -1;
    }
    if (msg->child_count >= SIZE_MAX / sizeof *kids - 1) {
        return -1;
    }
    new_count = msg->child_count + 1;
    kids = calloc(new_count, sizeof *kids);
    if (!kids) {
        return -1;
    }
    if (msg->child_count > 0) {
        memcpy(kids, msg->children, msg->child_count * sizeof *kids);
    }
    child = &kids[msg->child_count];
    child->ns = dup_str(ns);
    child->local = dup_str(local);
    if (!child->ns || !child->local) {
        free_node_fields(child);
        free(kids);
        return -1;
    }
    attrs = calloc(2, sizeof *attrs);
    if (!attrs) {
        free_node_fields(child);
        free(kids);
        return -1;
    }
    child->attrs = attrs;
    child->attr_count = 2;
    attrs[0].ns = dup_str("");
    attrs[0].local = dup_str(name1);
    attrs[0].value = dup_str(value1);
    attrs[1].ns = dup_str("");
    attrs[1].local = dup_str(name2);
    attrs[1].value = dup_str(value2);
    if (!attrs[0].ns || !attrs[0].local || !attrs[0].value ||
        !attrs[1].ns || !attrs[1].local || !attrs[1].value) {
        free_node_fields(child);
        free(kids);
        return -1;
    }
    free((void *)msg->children);
    msg->children = kids;
    msg->child_count = new_count;
    return 0;
}

int mdg_sg_append_stanza_id(sg_node *msg, const char *id, const char *by)
{
    return append_two_attr_child(msg, MDG_SG_STANZA_ID_NS, "stanza-id", "id",
                                 id, "by", by);
}

int mdg_sg_append_delay(sg_node *msg, const char *from, const char *stamp)
{
    return append_two_attr_child(msg, MDG_SG_DELAY_NS, "delay", "from", from,
                                 "stamp", stamp);
}

int mdg_sg_measure(const sg_node *node, size_t limit)
{
    char *buf;
    sg_buffer b;
    sg_status st;

    if (!node || limit == SIZE_MAX) {
        return -1;
    }
    buf = malloc(limit + 1);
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
