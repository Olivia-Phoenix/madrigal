#include "mdg_stanza.h"

#include "regionq.h"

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

#ifdef MDG_TEST_HOOKS
static int g_test_fail_arena_alloc_after = -1;

void mdg_sg_test_fail_arena_alloc_after(int count)
{
    g_test_fail_arena_alloc_after = count;
}
#endif

static void *arena_alloc(rq_arena *arena, size_t size, size_t align)
{
#ifdef MDG_TEST_HOOKS
    if (g_test_fail_arena_alloc_after >= 0) {
        if (g_test_fail_arena_alloc_after == 0) {
            g_test_fail_arena_alloc_after = -1;
            return NULL;
        }
        g_test_fail_arena_alloc_after--;
    }
#endif
    return rq_alloc(arena, size, align);
}

/* Arrays allocated in an arena carry an 8-byte capacity header so the generic
 * node helpers can grow geometrically by abandoning the old array. */
static void *arena_array_alloc(rq_arena *arena, size_t count, size_t elem)
{
    size_t bytes;
    size_t *hdr;
    void *p;

    if (elem != 0 && count > SIZE_MAX / elem) {
        return NULL;
    }
    bytes = count * elem;
    if (bytes > SIZE_MAX - sizeof(size_t)) {
        return NULL;
    }
    hdr = arena_alloc(arena, bytes + sizeof(size_t), 8);
    if (!hdr) {
        return NULL;
    }
    hdr[0] = count;
    p = (void *)(hdr + 1);
    if (bytes != 0) {
        memset(p, 0, bytes);
    }
    return p;
}

static size_t arena_array_cap(const void *p)
{
    return ((const size_t *)p)[-1];
}

/* Allocation context: arena == NULL selects the original heap behavior. */
typedef struct {
    rq_arena *arena;
} sg_ctx;

static char *ctx_dup(const sg_ctx *c, const char *s)
{
    size_t n;
    char *d;

    if (!s) {
        return NULL;
    }
    n = strlen(s) + 1;
    if (c->arena) {
        d = arena_alloc(c->arena, n, 8);
        if (d) {
            memcpy(d, s, n);
        }
        return d;
    }
    d = malloc(n);
    if (d) {
        memcpy(d, s, n);
    }
    return d;
}

static void *ctx_alloc_zero(const sg_ctx *c, size_t bytes)
{
    void *p;

    if (c->arena) {
        p = arena_alloc(c->arena, bytes, 8);
        if (p) {
            memset(p, 0, bytes);
        }
        return p;
    }
    return calloc(1, bytes);
}

static void *ctx_alloc_array(const sg_ctx *c, size_t count, size_t elem)
{
    if (c->arena) {
        return arena_array_alloc(c->arena, count, elem);
    }
    if (count == 0) {
        return NULL;
    }
    if (elem != 0 && count > SIZE_MAX / elem) {
        return NULL;
    }
    return calloc(count, elem);
}

static void ctx_free(const sg_ctx *c, void *p)
{
    if (!c->arena) {
        free(p);
    }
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

void mdg_sg_free_a(sg_node *node)
{
    (void)node;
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
 * when in heap mode (mdg_sg_free); arena partials are reclaimed with the
 * arena. */
static mdg_sg_status fill_node_ctx(const sg_ctx *c, const sp_node *src,
                                   sg_node *dst)
{
    size_t i;

    if (!src->local || (src->attr_count > 0 && !src->attrs) ||
        (src->child_count > 0 && !src->children)) {
        return MDG_SG_ERR_INVALID;
    }

    dst->ns = ctx_dup(c, src->ns ? src->ns : "");
    dst->local = ctx_dup(c, src->local);
    if (!dst->ns || !dst->local) {
        return MDG_SG_ERR_NOMEM;
    }
    if (src->text && src->text[0] != '\0') {
        dst->text = ctx_dup(c, src->text);
        if (!dst->text) {
            return MDG_SG_ERR_NOMEM;
        }
    }

    if (src->attr_count > 0) {
        sg_attr *attrs;
        if (src->attr_count > SIZE_MAX / sizeof *attrs) {
            return MDG_SG_ERR_NOMEM;
        }
        attrs = ctx_alloc_array(c, src->attr_count, sizeof *attrs);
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
            attrs[i].ns = ctx_dup(c, sa->ns ? sa->ns : "");
            attrs[i].local = ctx_dup(c, sa->local);
            attrs[i].value = ctx_dup(c, sa->value);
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
        kids = ctx_alloc_array(c, src->child_count, sizeof *kids);
        if (!kids) {
            return MDG_SG_ERR_NOMEM;
        }
        dst->children = kids;
        dst->child_count = src->child_count;
        for (i = 0; i < src->child_count; i++) {
            mdg_sg_status st = fill_node_ctx(c, &src->children[i], &kids[i]);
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
static mdg_sg_status set_or_remove_attr_ctx(const sg_ctx *c, sg_node *root,
                                            const char *local,
                                            const char *value,
                                            int remove_if_null)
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
                ctx_free(c, (void *)a->ns);
                ctx_free(c, (void *)a->local);
                ctx_free(c, (void *)a->value);
                if (i + 1 < root->attr_count) {
                    memmove(&attrs[i], &attrs[i + 1],
                            (root->attr_count - i - 1) * sizeof *attrs);
                }
                memset(&attrs[root->attr_count - 1], 0, sizeof *attrs);
                root->attr_count--;
                return MDG_SG_OK;
            }
            {
                char *copy = ctx_dup(c, value);
                if (!copy) {
                    return MDG_SG_ERR_NOMEM;
                }
                ctx_free(c, (void *)a->value);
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
        attrs = ctx_alloc_array(c, new_count, sizeof *attrs);
        if (!attrs) {
            return MDG_SG_ERR_NOMEM;
        }
        for (i = 0; i < root->attr_count; i++) {
            attrs[i] = root->attrs[i];
        }
        attrs[root->attr_count].ns = ctx_dup(c, "");
        attrs[root->attr_count].local = ctx_dup(c, local);
        attrs[root->attr_count].value = ctx_dup(c, value);
        if (!attrs[root->attr_count].ns ||
            !attrs[root->attr_count].local ||
            !attrs[root->attr_count].value) {
            if (!c->arena) {
                free((void *)attrs[root->attr_count].ns);
                free((void *)attrs[root->attr_count].local);
                free((void *)attrs[root->attr_count].value);
                free(attrs);
            }
            return MDG_SG_ERR_NOMEM;
        }
        ctx_free(c, (void *)root->attrs);
        root->attrs = attrs;
        root->attr_count = new_count;
    }
    return MDG_SG_OK;
}

/* Allocates a root and fills it from src. Caller sets *out = NULL first. */
static mdg_sg_status copy_root_ctx(const sg_ctx *c, const sp_node *src,
                                   sg_node **out)
{
    sg_node *root;
    mdg_sg_status st;

    if (!src) {
        return MDG_SG_ERR_INVALID;
    }
    root = ctx_alloc_zero(c, sizeof *root);
    if (!root) {
        return MDG_SG_ERR_NOMEM;
    }
    st = fill_node_ctx(c, src, root);
    if (st != MDG_SG_OK) {
        if (!c->arena) {
            mdg_sg_free(root);
        }
        return st;
    }
    *out = root;
    return MDG_SG_OK;
}

mdg_sg_status mdg_sg_from_sp(const sp_node *src, const char *override_from,
                             sg_node **out)
{
    sg_ctx c = { NULL };
    sg_node *root;
    mdg_sg_status st;

    if (!out) {
        return MDG_SG_ERR_INVALID;
    }
    *out = NULL;
    st = copy_root_ctx(&c, src, &root);
    if (st != MDG_SG_OK) {
        return st;
    }
    if (override_from) {
        st = set_or_remove_attr_ctx(&c, root, "from", override_from, 0);
        if (st != MDG_SG_OK) {
            mdg_sg_free(root);
            return st;
        }
    }
    *out = root;
    return MDG_SG_OK;
}

mdg_sg_status mdg_sg_from_sp_a(const sp_node *src, const char *override_from,
                               rq_arena *arena, sg_node **out)
{
    sg_ctx c;
    sg_node *root;
    mdg_sg_status st;

    if (!out) {
        return MDG_SG_ERR_INVALID;
    }
    *out = NULL;
    if (!arena) {
        return MDG_SG_ERR_INVALID;
    }
    c.arena = arena;
    st = copy_root_ctx(&c, src, &root);
    if (st != MDG_SG_OK) {
        return st;
    }
    if (override_from) {
        st = set_or_remove_attr_ctx(&c, root, "from", override_from, 0);
        if (st != MDG_SG_OK) {
            return st;
        }
    }
    *out = root;
    return MDG_SG_OK;
}

mdg_sg_status mdg_sg_copy_with(const sp_node *src, const char *from,
                               const char *to, sg_node **out)
{
    sg_ctx c = { NULL };
    sg_node *root;
    mdg_sg_status st;

    if (!out) {
        return MDG_SG_ERR_INVALID;
    }
    *out = NULL;
    st = copy_root_ctx(&c, src, &root);
    if (st != MDG_SG_OK) {
        return st;
    }
    if (from) {
        st = set_or_remove_attr_ctx(&c, root, "from", from, 0);
        if (st != MDG_SG_OK) {
            mdg_sg_free(root);
            return st;
        }
    }
    st = set_or_remove_attr_ctx(&c, root, "to", to, 1);
    if (st != MDG_SG_OK) {
        mdg_sg_free(root);
        return st;
    }
    *out = root;
    return MDG_SG_OK;
}

mdg_sg_status mdg_sg_copy_with_a(const sp_node *src, const char *from,
                                 const char *to, rq_arena *arena,
                                 sg_node **out)
{
    sg_ctx c;
    sg_node *root;
    mdg_sg_status st;

    if (!out) {
        return MDG_SG_ERR_INVALID;
    }
    *out = NULL;
    if (!arena) {
        return MDG_SG_ERR_INVALID;
    }
    c.arena = arena;
    st = copy_root_ctx(&c, src, &root);
    if (st != MDG_SG_OK) {
        return st;
    }
    if (from) {
        st = set_or_remove_attr_ctx(&c, root, "from", from, 0);
        if (st != MDG_SG_OK) {
            return st;
        }
    }
    st = set_or_remove_attr_ctx(&c, root, "to", to, 1);
    if (st != MDG_SG_OK) {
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

static mdg_sg_status add_attr_ctx(const sg_ctx *c, sg_node *root,
                                  size_t *index, const char *local,
                                  const char *value)
{
    sg_attr *a;

    if (!value) {
        return MDG_SG_OK;
    }
    a = (sg_attr *)&root->attrs[*index];
    a->ns = ctx_dup(c, "");
    a->local = ctx_dup(c, local);
    a->value = ctx_dup(c, value);
    if (!a->ns || !a->local || !a->value) {
        return MDG_SG_ERR_NOMEM;
    }
    (*index)++;
    return MDG_SG_OK;
}

static mdg_sg_status iq_error_ctx(const sg_ctx *c, const char *id,
                                  const char *from, const char *to,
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

    root = ctx_alloc_zero(c, sizeof *root);
    if (!root) {
        return MDG_SG_ERR_NOMEM;
    }
    root->ns = ctx_dup(c, MDG_SG_CLIENT_NS);
    root->local = ctx_dup(c, "iq");
    if (!root->ns || !root->local) {
        if (!c->arena) {
            mdg_sg_free(root);
        }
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
    attrs = ctx_alloc_array(c, attr_count, sizeof *attrs);
    if (!attrs) {
        if (!c->arena) {
            mdg_sg_free(root);
        }
        return MDG_SG_ERR_NOMEM;
    }
    root->attrs = attrs;
    root->attr_count = attr_count;

    st = add_attr_ctx(c, root, &idx, "type", "error");
    if (st == MDG_SG_OK) {
        st = add_attr_ctx(c, root, &idx, "id", id);
    }
    if (st == MDG_SG_OK) {
        st = add_attr_ctx(c, root, &idx, "from", from);
    }
    if (st == MDG_SG_OK) {
        st = add_attr_ctx(c, root, &idx, "to", to);
    }
    if (st != MDG_SG_OK) {
        if (!c->arena) {
            mdg_sg_free(root);
        }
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
        if (!c->arena) {
            mdg_sg_free(root);
        }
        return MDG_SG_ERR_NOMEM;
    }
    kids = ctx_alloc_array(c, child_count, sizeof *kids);
    if (!kids) {
        if (!c->arena) {
            mdg_sg_free(root);
        }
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
            st = fill_node_ctx(c, child, &kids[kid]);
            if (st != MDG_SG_OK) {
                if (!c->arena) {
                    mdg_sg_free(root);
                }
                return st;
            }
            kid++;
        }
    }

    err_node = &kids[kid];
    err_node->ns = ctx_dup(c, MDG_SG_CLIENT_NS);
    err_node->local = ctx_dup(c, "error");
    if (!err_node->ns || !err_node->local) {
        if (!c->arena) {
            mdg_sg_free(root);
        }
        return MDG_SG_ERR_NOMEM;
    }
    err_attrs = ctx_alloc_array(c, 1, sizeof(sg_attr));
    if (!err_attrs) {
        if (!c->arena) {
            mdg_sg_free(root);
        }
        return MDG_SG_ERR_NOMEM;
    }
    err_node->attrs = err_attrs;
    err_node->attr_count = 1;
    err_attrs[0].ns = ctx_dup(c, "");
    err_attrs[0].local = ctx_dup(c, "type");
    err_attrs[0].value = ctx_dup(c, err_type);
    if (!err_attrs[0].ns || !err_attrs[0].local || !err_attrs[0].value) {
        if (!c->arena) {
            mdg_sg_free(root);
        }
        return MDG_SG_ERR_NOMEM;
    }
    err_node->children = ctx_alloc_array(c, 1, sizeof(sg_node));
    if (!err_node->children) {
        if (!c->arena) {
            mdg_sg_free(root);
        }
        return MDG_SG_ERR_NOMEM;
    }
    err_node->child_count = 1;
    cond_node = (sg_node *)&err_node->children[0];
    cond_node->ns = ctx_dup(c, MDG_SG_STANZAS_NS);
    cond_node->local = ctx_dup(c, condition);
    if (!cond_node->ns || !cond_node->local) {
        if (!c->arena) {
            mdg_sg_free(root);
        }
        return MDG_SG_ERR_NOMEM;
    }

    *out = root;
    return MDG_SG_OK;
}

mdg_sg_status mdg_sg_iq_error(const char *id, const char *from, const char *to,
                              const char *err_type, const char *condition,
                              const sp_node *original_child, sg_node **out)
{
    sg_ctx c = { NULL };

    return iq_error_ctx(&c, id, from, to, err_type, condition, original_child,
                        out);
}

mdg_sg_status mdg_sg_iq_error_a(const char *id, const char *from,
                                const char *to, const char *err_type,
                                const char *condition,
                                const sp_node *original_child,
                                rq_arena *arena, sg_node **out)
{
    sg_ctx c;

    if (!out) {
        return MDG_SG_ERR_INVALID;
    }
    *out = NULL;
    if (!arena) {
        return MDG_SG_ERR_INVALID;
    }
    c.arena = arena;
    return iq_error_ctx(&c, id, from, to, err_type, condition, original_child,
                        out);
}

/* Allocates a <local xmlns='jabber:client'> root with the given optional
 * attributes (type, id, from, to) and no children/attrs beyond those. */
static mdg_sg_status client_root_ctx(const sg_ctx *c, const char *local,
                                     const char *type, const char *id,
                                     const char *from, const char *to,
                                     sg_node **out)
{
    sg_node *root;
    sg_attr *attrs;
    size_t attr_count;
    size_t idx = 0;
    mdg_sg_status st;

    attr_count = (type ? 1u : 0u) + (id ? 1u : 0u) + (from ? 1u : 0u) +
                 (to ? 1u : 0u);
    root = ctx_alloc_zero(c, sizeof *root);
    if (!root) {
        return MDG_SG_ERR_NOMEM;
    }
    root->ns = ctx_dup(c, MDG_SG_CLIENT_NS);
    root->local = ctx_dup(c, local);
    if (!root->ns || !root->local) {
        if (!c->arena) {
            mdg_sg_free(root);
        }
        return MDG_SG_ERR_NOMEM;
    }
    if (attr_count == 0) {
        *out = root;
        return MDG_SG_OK;
    }
    if (attr_count > SIZE_MAX / sizeof *attrs) {
        if (!c->arena) {
            mdg_sg_free(root);
        }
        return MDG_SG_ERR_NOMEM;
    }
    attrs = ctx_alloc_array(c, attr_count, sizeof *attrs);
    if (!attrs) {
        if (!c->arena) {
            mdg_sg_free(root);
        }
        return MDG_SG_ERR_NOMEM;
    }
    root->attrs = attrs;
    root->attr_count = attr_count;
    st = add_attr_ctx(c, root, &idx, "type", type);
    if (st == MDG_SG_OK) {
        st = add_attr_ctx(c, root, &idx, "id", id);
    }
    if (st == MDG_SG_OK) {
        st = add_attr_ctx(c, root, &idx, "from", from);
    }
    if (st == MDG_SG_OK) {
        st = add_attr_ctx(c, root, &idx, "to", to);
    }
    if (st != MDG_SG_OK) {
        if (!c->arena) {
            mdg_sg_free(root);
        }
        return st;
    }
    *out = root;
    return MDG_SG_OK;
}

mdg_sg_status mdg_sg_presence_new(const char *type, const char *id,
                                  const char *from, const char *to,
                                  sg_node **out)
{
    sg_ctx c = { NULL };

    if (!out) {
        return MDG_SG_ERR_INVALID;
    }
    *out = NULL;
    return client_root_ctx(&c, "presence", type, id, from, to, out);
}

/* Attaches <error type='err_type'><condition xmlns=.../></error> as the only
 * child of root. On failure the caller frees root. */
static mdg_sg_status append_error_child_ctx(const sg_ctx *c, sg_node *root,
                                            const char *err_type,
                                            const char *condition)
{
    sg_node *err_node;
    sg_node *cond_node;
    sg_attr *err_attrs;

    root->children = ctx_alloc_array(c, 1, sizeof(sg_node));
    if (!root->children) {
        return MDG_SG_ERR_NOMEM;
    }
    root->child_count = 1;
    err_node = (sg_node *)&root->children[0];
    err_node->ns = ctx_dup(c, MDG_SG_CLIENT_NS);
    err_node->local = ctx_dup(c, "error");
    if (!err_node->ns || !err_node->local) {
        return MDG_SG_ERR_NOMEM;
    }
    err_attrs = ctx_alloc_array(c, 1, sizeof(sg_attr));
    if (!err_attrs) {
        return MDG_SG_ERR_NOMEM;
    }
    err_node->attrs = err_attrs;
    err_node->attr_count = 1;
    err_attrs[0].ns = ctx_dup(c, "");
    err_attrs[0].local = ctx_dup(c, "type");
    err_attrs[0].value = ctx_dup(c, err_type);
    if (!err_attrs[0].ns || !err_attrs[0].local || !err_attrs[0].value) {
        return MDG_SG_ERR_NOMEM;
    }
    err_node->children = ctx_alloc_array(c, 1, sizeof(sg_node));
    if (!err_node->children) {
        return MDG_SG_ERR_NOMEM;
    }
    err_node->child_count = 1;
    cond_node = (sg_node *)&err_node->children[0];
    cond_node->ns = ctx_dup(c, MDG_SG_STANZAS_NS);
    cond_node->local = ctx_dup(c, condition);
    if (!cond_node->ns || !cond_node->local) {
        return MDG_SG_ERR_NOMEM;
    }
    return MDG_SG_OK;
}

mdg_sg_status mdg_sg_presence_error(const char *id, const char *from,
                                    const char *to, const char *err_type,
                                    const char *condition, sg_node **out)
{
    sg_ctx c = { NULL };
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
    st = client_root_ctx(&c, "presence", "error", id, from, to, &root);
    if (st != MDG_SG_OK) {
        return st;
    }
    st = append_error_child_ctx(&c, root, err_type, condition);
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
    sg_ctx c = { NULL };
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
    st = client_root_ctx(&c, "message", "error", id, from, to, &root);
    if (st != MDG_SG_OK) {
        return st;
    }
    st = append_error_child_ctx(&c, root, err_type, condition);
    if (st != MDG_SG_OK) {
        mdg_sg_free(root);
        return st;
    }

    *out = root;
    return MDG_SG_OK;
}

/* ---- generic arena node helpers ----------------------------------------- */

char *mdg_sg_arena_strdup(rq_arena *arena, const char *s)
{
    size_t n;
    char *d;

    if (!arena || !s) {
        return NULL;
    }
    n = strlen(s) + 1;
    d = arena_alloc(arena, n, 8);
    if (d) {
        memcpy(d, s, n);
    }
    return d;
}

sg_attr *mdg_sg_arena_alloc_attrs(rq_arena *arena, size_t count)
{
    if (!arena) {
        return NULL;
    }
    return arena_array_alloc(arena, count, sizeof(sg_attr));
}

sg_node *mdg_sg_arena_alloc_nodes(rq_arena *arena, size_t count)
{
    if (!arena) {
        return NULL;
    }
    return arena_array_alloc(arena, count, sizeof(sg_node));
}

sg_node *mdg_sg_arena_node_new(rq_arena *arena, const char *ns,
                               const char *local)
{
    sg_node *n;

    if (!arena || !local) {
        return NULL;
    }
    n = arena_alloc(arena, sizeof *n, 8);
    if (!n) {
        return NULL;
    }
    memset(n, 0, sizeof *n);
    n->ns = mdg_sg_arena_strdup(arena, ns ? ns : "");
    n->local = mdg_sg_arena_strdup(arena, local);
    if (!n->ns || !n->local) {
        return NULL;
    }
    return n;
}

int mdg_sg_arena_node_set_text(rq_arena *arena, sg_node *node,
                               const char *text)
{
    char *copy;

    if (!arena || !node) {
        return -1;
    }
    if (!text) {
        node->text = NULL;
        return 0;
    }
    copy = mdg_sg_arena_strdup(arena, text);
    if (!copy) {
        return -1;
    }
    node->text = copy;
    return 0;
}

int mdg_sg_arena_node_add_attr(rq_arena *arena, sg_node *node,
                               const char *local, const char *value)
{
    sg_attr *a;
    size_t cap;

    if (!arena || !node || !local || !value) {
        return -1;
    }
    cap = node->attrs ? arena_array_cap(node->attrs) : 0;
    if (node->attr_count == cap) {
        size_t ncap = cap ? cap * 2 : 2;
        sg_attr *grown;

        if (ncap < cap || ncap > SIZE_MAX / sizeof *grown) {
            return -1;
        }
        grown = arena_array_alloc(arena, ncap, sizeof *grown);
        if (!grown) {
            return -1;
        }
        if (node->attr_count > 0) {
            memcpy(grown, node->attrs,
                   node->attr_count * sizeof *grown);
        }
        node->attrs = grown;
    }
    a = (sg_attr *)&node->attrs[node->attr_count];
    a->ns = mdg_sg_arena_strdup(arena, "");
    a->local = mdg_sg_arena_strdup(arena, local);
    a->value = mdg_sg_arena_strdup(arena, value);
    if (!a->ns || !a->local || !a->value) {
        return -1;
    }
    node->attr_count++;
    return 0;
}

int mdg_sg_arena_node_add_child(rq_arena *arena, sg_node *parent,
                                sg_node *child)
{
    size_t cap;

    if (!arena || !parent || !child) {
        return -1;
    }
    cap = parent->children ? arena_array_cap(parent->children) : 0;
    if (parent->child_count == cap) {
        size_t ncap = cap ? cap * 2 : 2;
        sg_node *grown;

        if (ncap < cap || ncap > SIZE_MAX / sizeof *grown) {
            return -1;
        }
        grown = arena_array_alloc(arena, ncap, sizeof *grown);
        if (!grown) {
            return -1;
        }
        if (parent->child_count > 0) {
            memcpy(grown, parent->children,
                   parent->child_count * sizeof *grown);
        }
        parent->children = grown;
    }
    ((sg_node *)parent->children)[parent->child_count] = *child;
    parent->child_count++;
    return 0;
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
    size_t len = 0;
    sg_status st;

    if (!node || limit == SIZE_MAX) {
        return -1;
    }
    st = sg_other_top_size(node, limit, &len);
    if (st == SG_ENOSPC) {
        return 0;
    }
    if (st != SG_OK) {
        return -1;
    }
    return len <= limit ? 1 : 0;
}
