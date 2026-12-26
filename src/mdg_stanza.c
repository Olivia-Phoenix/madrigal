#include "mdg_stanza.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define MDG_SG_STANZAS_NS "urn:ietf:params:xml:ns:xmpp-stanzas"
#define MDG_SG_CLIENT_NS "jabber:client"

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

static mdg_sg_status set_from_attr(sg_node *root, const char *value)
{
    size_t i;

    for (i = 0; i < root->attr_count; i++) {
        sg_attr *a = (sg_attr *)&root->attrs[i];
        const char *ns = a->ns ? a->ns : "";

        if (ns[0] == '\0' && a->local && strcmp(a->local, "from") == 0) {
            char *copy = dup_str(value);
            if (!copy) {
                return MDG_SG_ERR_NOMEM;
            }
            free((void *)a->value);
            a->value = copy;
            return MDG_SG_OK;
        }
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
        attrs[root->attr_count].local = dup_str("from");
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

mdg_sg_status mdg_sg_from_sp(const sp_node *src, const char *override_from,
                             sg_node **out)
{
    sg_node *root;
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
    st = fill_node(src, root);
    if (st != MDG_SG_OK) {
        mdg_sg_free(root);
        return st;
    }
    if (override_from) {
        st = set_from_attr(root, override_from);
        if (st != MDG_SG_OK) {
            mdg_sg_free(root);
            return st;
        }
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

static mdg_sg_status add_iq_attr(sg_node *root, size_t *index,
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

    st = add_iq_attr(root, &idx, "type", "error");
    if (st == MDG_SG_OK) {
        st = add_iq_attr(root, &idx, "id", id);
    }
    if (st == MDG_SG_OK) {
        st = add_iq_attr(root, &idx, "from", from);
    }
    if (st == MDG_SG_OK) {
        st = add_iq_attr(root, &idx, "to", to);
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
