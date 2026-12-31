#include "mdg_write_gate.h"

#include "mdg_jid.h"
#include "mdg_log.h"
#include "mdg_muc.h"

#include <stdlib.h>
#include <string.h>

#define MDG_GATE_COMPONENT "mdg_gate"

typedef struct mdg_gate_node {
    mdg_async_key keys[MDG_ASYNC_MAX_KEYS];
    size_t key_count;
    mdg_conn_id conn;
    mdg_gate_action_fn fn;
    void *ctx;
    void *action;
    void (*free_action)(void *);
    size_t bytes;
    struct mdg_gate_node *next;
} mdg_gate_node;

struct mdg_write_gate {
    mdg_async *async;
    int global_mode;
    mdg_gate_node *head;
    mdg_gate_node *tail;
    size_t count;
    size_t bytes;
    mdg_conn_id *close_conns;
    size_t close_count;
    size_t close_cap;
};

static int copy_keys(mdg_gate_node *n, const mdg_async_key *keys,
                     size_t key_count)
{
    size_t i;

    if (key_count > MDG_ASYNC_MAX_KEYS)
        return 0;
    if (key_count > 0 && !keys)
        return 0;
    for (i = 0; i < key_count; i++) {
        if (!mdg_async_key_valid(&keys[i]))
            return 0;
        memset(&n->keys[i], 0, sizeof n->keys[i]);
        n->keys[i].kind = keys[i].kind;
        n->keys[i].len = keys[i].len;
        if (keys[i].kind != MDG_ASYNC_KEY_GLOBAL &&
            keys[i].kind != MDG_ASYNC_KEY_ARCHIVE) {
            memcpy(n->keys[i].value, keys[i].value,
                   (size_t)keys[i].len + 1u);
        }
    }
    n->key_count = key_count;
    return 1;
}

static void free_node(mdg_gate_node *n, int call_free)
{
    if (!n)
        return;
    if (call_free && n->free_action)
        n->free_action(n->action);
    free(n);
}

mdg_write_gate *mdg_write_gate_create(mdg_async *async)
{
    mdg_write_gate *g = (mdg_write_gate *)calloc(1, sizeof *g);

    if (!g)
        return NULL;
    g->async = async;
    g->global_mode = 0;
    return g;
}

void mdg_write_gate_destroy(mdg_write_gate *g)
{
    mdg_gate_node *n;

    if (!g)
        return;
    n = g->head;
    while (n) {
        mdg_gate_node *next = n->next;

        free_node(n, 1);
        n = next;
    }
    free(g->close_conns);
    free(g);
}

static int record_close(mdg_write_gate *g, mdg_conn_id conn)
{
    size_t i;

    if (conn == MDG_WM_CONN_NONE)
        return 0;
    for (i = 0; i < g->close_count; i++) {
        if (g->close_conns[i] == conn)
            return 0;
    }
    if (g->close_count == g->close_cap) {
        size_t ncap = g->close_cap ? g->close_cap * 2u : 4u;
        mdg_conn_id *grown;

        if (ncap < g->close_cap || ncap > SIZE_MAX / sizeof *grown)
            return -1;
        grown = (mdg_conn_id *)realloc(g->close_conns,
                                       ncap * sizeof *grown);
        if (!grown)
            return -1;
        g->close_conns = grown;
        g->close_cap = ncap;
    }
    g->close_conns[g->close_count++] = conn;
    return 0;
}

void mdg_write_gate_drop_conn(mdg_write_gate *g, mdg_conn_id conn)
{
    mdg_gate_node **pp;

    if (!g || conn == MDG_WM_CONN_NONE)
        return;
    pp = &g->head;
    while (*pp) {
        mdg_gate_node *n = *pp;

        if (n->conn == conn) {
            *pp = n->next;
            if (g->count > 0)
                g->count--;
            if (g->bytes >= n->bytes)
                g->bytes -= n->bytes;
            else
                g->bytes = 0;
            free_node(n, 1);
        } else {
            pp = &n->next;
        }
    }
    g->tail = NULL;
    if (g->head) {
        mdg_gate_node *n = g->head;

        while (n->next)
            n = n->next;
        g->tail = n;
    }
}

static int gate_defer_conn(mdg_write_gate *g, mdg_conn_id conn,
                           const mdg_async_key *keys, size_t key_count,
                           mdg_gate_action_fn fn, void *ctx, void *action,
                           void (*free_action)(void *), size_t bytes)
{
    mdg_gate_node *n;
    int overflow;

    if (!g || !fn)
        return -1;
    if (key_count > MDG_ASYNC_MAX_KEYS || (key_count > 0 && !keys))
        return -1;
    for (size_t i = 0; i < key_count; i++) {
        if (!mdg_async_key_valid(&keys[i]))
            return -1;
    }
    overflow = (g->count >= MDG_WRITE_GATE_MAX_ACTIONS ||
                bytes > MDG_WRITE_GATE_MAX_BYTES ||
                g->bytes > MDG_WRITE_GATE_MAX_BYTES - bytes);
    if (overflow) {
        if (conn != MDG_WM_CONN_NONE) {
            (void)record_close(g, conn);
            mdg_write_gate_drop_conn(g, conn);
        }
        return -1;
    }
    n = (mdg_gate_node *)calloc(1, sizeof *n);
    if (!n)
        return -1;
    if (!copy_keys(n, keys, key_count)) {
        free(n);
        return -1;
    }
    n->conn = conn;
    n->fn = fn;
    n->ctx = ctx;
    n->action = action;
    n->free_action = free_action;
    n->bytes = bytes;
    if (g->tail)
        g->tail->next = n;
    else
        g->head = n;
    g->tail = n;
    g->count++;
    g->bytes += bytes;
    return 0;
}

int mdg_write_gate_defer(mdg_write_gate *g, const mdg_async_key *keys,
                         size_t key_count, mdg_gate_action_fn fn, void *ctx,
                         void *action, void (*free_action)(void *),
                         size_t bytes)
{
    return gate_defer_conn(g, MDG_WM_CONN_NONE, keys, key_count, fn, ctx,
                           action, free_action, bytes);
}

int mdg_write_gate_defer_conn(mdg_write_gate *g, mdg_conn_id conn,
                              const mdg_async_key *keys, size_t key_count,
                              mdg_gate_action_fn fn, void *ctx, void *action,
                              void (*free_action)(void *), size_t bytes)
{
    return gate_defer_conn(g, conn, keys, key_count, fn, ctx, action,
                           free_action, bytes);
}

static int head_blocked(const mdg_write_gate *g, const mdg_gate_node *n)
{
    if (!g->async)
        return 0;
    if (g->global_mode)
        return mdg_async_writes_pending(g->async) > 0;
    return mdg_async_keys_blocked(g->async, n->keys, n->key_count);
}

void mdg_write_gate_set_global(mdg_write_gate *g, int global)
{
    if (g)
        g->global_mode = global != 0;
}

int mdg_write_gate_blocked(const mdg_write_gate *g,
                           const mdg_async_key *keys, size_t key_count)
{
    if (!g)
        return 0;
    if (g->count > 0)
        return 1;
    if (!g->async)
        return 0;
    if (g->global_mode)
        return mdg_async_writes_pending(g->async) > 0;
    return mdg_async_keys_blocked(g->async, keys, key_count);
}

int mdg_write_gate_writes_pending(const mdg_write_gate *g)
{
    if (!g || !g->async)
        return 0;
    return mdg_async_writes_pending(g->async) > 0;
}

void mdg_write_gate_replay(mdg_write_gate *g)
{
    if (!g)
        return;
    for (;;) {
        mdg_gate_node *n = g->head;
        size_t before;
        size_t after;
        int rc;

        if (!n)
            break;
        if (head_blocked(g, n))
            break;
        g->head = n->next;
        if (!g->head)
            g->tail = NULL;
        if (g->count > 0)
            g->count--;
        if (g->bytes >= n->bytes)
            g->bytes -= n->bytes;
        else
            g->bytes = 0;
        before = g->async ? mdg_async_writes_pending(g->async) : 0;
        rc = n->fn ? n->fn(n->ctx, n->action, NULL) : 0;
        free_node(n, 1);
        after = g->async ? mdg_async_writes_pending(g->async) : 0;
        if (rc != 0 || after > before)
            break;
    }
}

int mdg_write_gate_take_close(mdg_write_gate *g, mdg_conn_id *conn_out)
{
    if (!g || !conn_out || g->close_count == 0)
        return 0;
    *conn_out = g->close_conns[0];
    if (g->close_count > 1) {
        memmove(&g->close_conns[0], &g->close_conns[1],
                (g->close_count - 1u) * sizeof g->close_conns[0]);
    }
    g->close_count--;
    return 1;
}

size_t mdg_write_gate_count(const mdg_write_gate *g)
{
    return g ? g->count : 0;
}

size_t mdg_write_gate_bytes(const mdg_write_gate *g)
{
    return g ? g->bytes : 0;
}

static int add_stanza_key(mdg_async_key out[MDG_ASYNC_MAX_KEYS], size_t *n,
                          uint8_t kind, const char *value)
{
    size_t i;
    size_t len;

    if (!value || !value[0] || *n >= MDG_ASYNC_MAX_KEYS)
        return 0;
    len = strlen(value);
    if (len >= MDG_JID_MAX)
        return 0;
    for (i = 0; i < *n; i++) {
        if (out[i].kind == kind && out[i].len == len &&
            memcmp(out[i].value, value, len) == 0)
            return 0;
    }
    memset(&out[*n], 0, sizeof out[*n]);
    out[*n].kind = kind;
    out[*n].len = (uint16_t)len;
    memcpy(out[*n].value, value, len + 1u);
    (*n)++;
    return 1;
}

static void set_global_key(mdg_async_key out[MDG_ASYNC_MAX_KEYS])
{
    memset(out, 0, MDG_ASYNC_MAX_KEYS * sizeof out[0]);
    out[0].kind = MDG_ASYNC_KEY_GLOBAL;
    out[0].len = 0;
}

static int is_mam_iq_root(const sp_node *root)
{
    size_t i;

    if (!root || !root->local || strcmp(root->local, "iq") != 0)
        return 0;
    if (root->child_count > 0 && !root->children)
        return 0;
    for (i = 0; i < root->child_count; i++) {
        const sp_node *c = &root->children[i];

        if (!c->ns || strcmp(c->ns, "urn:xmpp:mam:2") != 0 || !c->local)
            continue;
        if (strcmp(c->local, "query") == 0 ||
            strcmp(c->local, "metadata") == 0 ||
            strcmp(c->local, "prefs") == 0)
            return 1;
    }
    return 0;
}

size_t mdg_write_keys_for_stanza(const mdg_session *s, const sp_node *root,
                                 mdg_async_key out[MDG_ASYNC_MAX_KEYS])
{
    size_t n = 0;
    const char *to;

    if (!out)
        return 0;
    memset(out, 0, MDG_ASYNC_MAX_KEYS * sizeof out[0]);
    if (!s)
        return 0;
    (void)add_stanza_key(out, &n, MDG_ASYNC_KEY_ACCOUNT, s->bare);
    if (!root)
        return n;
    to = mdg_sp_attr(root, "to");
    if (to && to[0]) {
        mdg_jid parsed;

        if (mdg_jid_parse(to, &parsed) == MDG_JID_OK &&
            parsed.has_localpart && parsed.bare[0]) {
            (void)add_stanza_key(out, &n, MDG_ASYNC_KEY_ACCOUNT,
                                 parsed.bare);
            (void)add_stanza_key(out, &n, MDG_ASYNC_KEY_ROOM, parsed.bare);
        }
    }
    if (is_mam_iq_root(root)) {
        if (n >= MDG_ASYNC_MAX_KEYS) {
            set_global_key(out);
            return 1;
        }
        out[n].kind = MDG_ASYNC_KEY_ARCHIVE;
        out[n].len = 0;
        n++;
    }
    return n;
}

static int is_global_unavailable_presence(const struct mdg_muc *muc,
                                          const sp_node *root)
{
    const char *type;

    if (!root || !root->local || strcmp(root->local, "presence") != 0)
        return 0;
    type = mdg_sp_attr(root, "type");
    if (!type || strcmp(type, "unavailable") != 0)
        return 0;
    if (muc && mdg_muc_is_target(muc, root))
        return 0;
    return 1;
}

size_t mdg_write_keys_for_event(const struct mdg_muc *muc,
                                const mdg_session *s, const sp_node *root,
                                mdg_async_key out[MDG_ASYNC_MAX_KEYS])
{
    mdg_async_key room_keys[MDG_ASYNC_MAX_KEYS];
    size_t n;
    size_t room_n;
    size_t i;

    if (!out)
        return 0;
    n = mdg_write_keys_for_stanza(s, root, out);
    if (!muc || !s)
        return n;
    if (!(root == NULL || is_global_unavailable_presence(muc, root)))
        return n;
    room_n = mdg_muc_session_room_keys(muc, s, room_keys,
                                       MDG_ASYNC_MAX_KEYS);
    if (room_n == SIZE_MAX) {
        set_global_key(out);
        return 1;
    }
    for (i = 0; i < room_n; i++) {
        size_t j;
        int duplicate = 0;

        for (j = 0; j < n; j++) {
            if (out[j].kind == room_keys[i].kind &&
                out[j].len == room_keys[i].len &&
                (room_keys[i].len == 0 ||
                 memcmp(out[j].value, room_keys[i].value,
                        (size_t)room_keys[i].len) == 0)) {
                duplicate = 1;
                break;
            }
        }
        if (duplicate)
            continue;
        if (n >= MDG_ASYNC_MAX_KEYS) {
            set_global_key(out);
            return 1;
        }
        out[n++] = room_keys[i];
    }
    return n;
}

size_t mdg_write_keys_for_bind(const char *authcid, const char *domain,
                               mdg_async_key out[MDG_ASYNC_MAX_KEYS])
{
    char bare[MDG_JID_MAX];
    size_t alen;
    size_t dlen;
    size_t n = 0;

    if (!out)
        return 0;
    memset(out, 0, MDG_ASYNC_MAX_KEYS * sizeof out[0]);
    if (!authcid || !authcid[0] || !domain || !domain[0])
        return 0;
    alen = strlen(authcid);
    dlen = strlen(domain);
    if (alen > SIZE_MAX - dlen - 2u)
        return 0;
    if (alen + 1u + dlen >= sizeof bare)
        return 0;
    memcpy(bare, authcid, alen);
    bare[alen] = '@';
    memcpy(bare + alen + 1u, domain, dlen + 1u);
    (void)add_stanza_key(out, &n, MDG_ASYNC_KEY_ACCOUNT, bare);
    return n;
}
