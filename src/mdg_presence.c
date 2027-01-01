#include "mdg_presence.h"

#include "mdg_async.h"
#include "mdg_jid.h"
#include "mdg_log.h"
#include "mdg_stanza.h"
#include "op_hashtable.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MDG_PRESENCE_COMPONENT "mdg_presence"

/* Small directed target lists stay a plain vector (linear scan); the
   open-addressed set is built once the list crosses this threshold. */
#define DIRECTED_SET_THRESHOLD 32u

typedef struct mdg_presence_entry {
    int available;
    int priority;
    sp_node *last_presence;
    char **directed;
    char **directed_set; /* open-addressed set of directed[] string pointers */
    size_t directed_count;
    size_t directed_cap;     /* power of two, or 0 before first insert */
    size_t directed_set_cap; /* power of two, or 0 while using linear scan */
} mdg_presence_entry;

static size_t directed_hash(const char *target)
{
    uint64_t h = UINT64_C(1469598103934665603);
    const unsigned char *p = (const unsigned char *)target;

    while (*p) {
        h ^= (uint64_t)*p++;
        h *= UINT64_C(1099511628211);
    }
    return (size_t)h;
}

static size_t directed_set_find(const mdg_presence_entry *e,
                                const char *target)
{
    size_t mask;
    size_t idx;

    if (e->directed_set_cap == 0) {
        return SIZE_MAX;
    }
    mask = e->directed_set_cap - 1;
    idx = directed_hash(target) & mask;
    while (e->directed_set[idx]) {
        if (strcmp(e->directed_set[idx], target) == 0) {
            return idx;
        }
        idx = (idx + 1) & mask;
    }
    return SIZE_MAX;
}

static int directed_contains(const mdg_presence_entry *e, const char *target)
{
    size_t i;

    if (e->directed_set_cap != 0) {
        return directed_set_find(e, target) != SIZE_MAX;
    }
    for (i = 0; i < e->directed_count; i++) {
        if (strcmp(e->directed[i], target) == 0) {
            return 1;
        }
    }
    return 0;
}

static int directed_set_grow(mdg_presence_entry *e)
{
    size_t need = e->directed_count + 1;
    size_t new_cap;
    char **new_set;
    size_t i;

    if (e->directed_set_cap != 0) {
        new_cap = e->directed_set_cap * 2;
        if (new_cap < e->directed_set_cap) {
            return -1;
        }
    } else {
        new_cap = 16;
        while (new_cap / 2 < need) {
            if (new_cap > SIZE_MAX / 2) {
                return -1;
            }
            new_cap *= 2;
        }
    }
    if (new_cap > SIZE_MAX / sizeof *new_set) {
        return -1;
    }
    new_set = (char **)calloc(new_cap, sizeof *new_set);
    if (!new_set) {
        return -1;
    }
    for (i = 0; i < e->directed_count; i++) {
        size_t idx = directed_hash(e->directed[i]) & (new_cap - 1);

        while (new_set[idx]) {
            idx = (idx + 1) & (new_cap - 1);
        }
        new_set[idx] = e->directed[i];
    }
    free(e->directed_set);
    e->directed_set = new_set;
    e->directed_set_cap = new_cap;
    return 0;
}

static void entry_clear_directed(mdg_presence_entry *e)
{
    size_t i;

    if (!e) {
        return;
    }
    for (i = 0; i < e->directed_count; i++) {
        free(e->directed[i]);
    }
    free(e->directed_set);
    free(e->directed);
    e->directed = NULL;
    e->directed_set = NULL;
    e->directed_count = 0;
    e->directed_cap = 0;
    e->directed_set_cap = 0;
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

/* Tolerates NULL p, p->states (states may be NULL) and session. */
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
    p->directed_max = MDG_PRESENCE_DIRECTED_MAX;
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

/* Deduplicated recipient session set for broadcasts and session end. The
   `to` JID text is copied into a list-owned pool (inline buffer then 4 KiB
   chunks): callers pass pointers into stack-local parsed JIDs and loop-reused
   buffers, so borrowing is not safe. Membership lives in an open-addressed
   pointer set, keeping dedupe O(1) expected instead of a linear scan. */
#define RECIPIENT_CHUNK_CAP 4096u
#define RECIPIENT_INLINE_CAP 512u

typedef struct recipient_chunk {
    struct recipient_chunk *next;
    size_t used;
    char data[RECIPIENT_CHUNK_CAP];
} recipient_chunk;

typedef struct {
    mdg_session *session;
    const char *to;
} recipient;

typedef struct {
    recipient *items;
    size_t count;
    size_t cap;
    mdg_session **set; /* open-addressed pointer set for O(1) dedupe */
    size_t set_cap;    /* power of two, or 0 before first insert */
    char inline_data[RECIPIENT_INLINE_CAP];
    size_t inline_used;
    recipient_chunk *chunks;
} recipient_list;

static inline size_t recipient_session_hash(const mdg_session *session)
{
    uint64_t x = (uint64_t)(uintptr_t)session;
    x >>= 4;
    x *= UINT64_C(0x9e3779b97f4a7c15);
    x ^= x >> 32;
    return (size_t)x;
}

static int recipient_set_grow(recipient_list *list)
{
    size_t new_cap = list->set_cap ? list->set_cap * 2 : 32;
    mdg_session **new_set;
    size_t i;

    if (new_cap < list->set_cap || new_cap > SIZE_MAX / sizeof *new_set) {
        return -1;
    }
    new_set = (mdg_session **)calloc(new_cap, sizeof *new_set);
    if (!new_set) {
        return -1;
    }
    for (i = 0; i < list->count; i++) {
        mdg_session *s = list->items[i].session;
        size_t idx = recipient_session_hash(s) & (new_cap - 1);

        while (new_set[idx]) {
            idx = (idx + 1) & (new_cap - 1);
        }
        new_set[idx] = s;
    }
    free(list->set);
    list->set = new_set;
    list->set_cap = new_cap;
    return 0;
}

static void recipient_list_free(recipient_list *list)
{
    if (!list) {
        return;
    }
    while (list->chunks) {
        recipient_chunk *next = list->chunks->next;
        free(list->chunks);
        list->chunks = next;
    }
    free(list->set);
    free(list->items);
    memset(list, 0, sizeof *list);
}

#ifdef MDG_TEST_HOOKS
static int g_test_fail_alloc_after = -1;

void mdg_test_fail_presence_alloc_after(int count)
{
    g_test_fail_alloc_after = count;
}
#endif

static int recipient_list_add(recipient_list *list, mdg_session *session,
                              const char *to)
{
    size_t need;
    size_t set_idx;
    size_t set_mask;
    recipient *grown;
    recipient_chunk *chunk;
    char *copy;

    if (!list || !session || !to) {
        return -1;
    }
#ifdef MDG_TEST_HOOKS
    if (g_test_fail_alloc_after >= 0) {
        if (g_test_fail_alloc_after == 0) {
            g_test_fail_alloc_after = -1;
            return -1;
        }
        g_test_fail_alloc_after--;
    }
#endif
    if (list->set_cap == 0 || list->count + 1 > list->set_cap / 2) {
        if (recipient_set_grow(list) != 0) {
            return -1;
        }
    }
    set_mask = list->set_cap - 1;
    set_idx = recipient_session_hash(session) & set_mask;
    while (list->set[set_idx]) {
        if (list->set[set_idx] == session) {
            return 0; /* keep the first (own/contact) entry's to */
        }
        set_idx = (set_idx + 1) & set_mask;
    }
    need = strlen(to) + 1;
    if (need > RECIPIENT_CHUNK_CAP) {
        return -1;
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
    if (list->inline_used + need <= sizeof list->inline_data) {
        copy = list->inline_data + list->inline_used;
        list->inline_used += need;
    } else {
        chunk = list->chunks;
        if (!chunk || chunk->used + need > sizeof chunk->data) {
            chunk = (recipient_chunk *)malloc(sizeof *chunk);
            if (!chunk) {
                return -1;
            }
            chunk->next = list->chunks;
            chunk->used = 0;
            list->chunks = chunk;
        }
        copy = chunk->data + chunk->used;
        chunk->used += need;
    }
    memcpy(copy, to, need);
    list->set[set_idx] = session;
    list->items[list->count].session = session;
    list->items[list->count].to = copy;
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

/* ---- read-only target and status queries ------------------------------- */

typedef struct {
    const mdg_presence *p;
    mdg_presence_target_fn visit;
    void *visit_ctx;
    int max_priority;
    int called;
    int result;
} target_visit_ctx;

static int target_all_cb(void *ud, mdg_session *s)
{
    target_visit_ctx *tc = ud;
    mdg_presence_entry *e = entry_lookup(tc->p, s);
    int rv;

    if (!e || !e->available || e->priority < 0) {
        return 0;
    }
    rv = tc->visit(tc->visit_ctx, s);
    tc->called++;
    if (rv) {
        tc->result = rv;
        return rv;
    }
    return 0;
}

static int target_max_cb(void *ud, mdg_session *s)
{
    target_visit_ctx *tc = ud;
    mdg_presence_entry *e = entry_lookup(tc->p, s);

    if (e && e->available && e->priority >= 0 &&
        e->priority > tc->max_priority) {
        tc->max_priority = e->priority;
    }
    return 0;
}

static int target_most_cb(void *ud, mdg_session *s)
{
    target_visit_ctx *tc = ud;
    mdg_presence_entry *e = entry_lookup(tc->p, s);
    int rv;

    if (!e || !e->available || e->priority < 0 ||
        e->priority != tc->max_priority) {
        return 0;
    }
    rv = tc->visit(tc->visit_ctx, s);
    tc->called++;
    if (rv) {
        tc->result = rv;
        return rv;
    }
    return 0;
}

int mdg_presence_bare_targets(const mdg_presence *p,
                              const char *canonical_bare, int mode,
                              mdg_presence_target_fn visit, void *ctx)
{
    target_visit_ctx tc;

    if (!p || !canonical_bare || !visit) {
        return 0;
    }
    if (mode != MDG_PRESENCE_TARGET_MOST && mode != MDG_PRESENCE_TARGET_ALL) {
        return 0;
    }
    memset(&tc, 0, sizeof tc);
    tc.p = p;
    tc.visit = visit;
    tc.visit_ctx = ctx;
    if (mode == MDG_PRESENCE_TARGET_ALL) {
        (void)mdg_registry_visit_bare(p->registry, canonical_bare,
                                      target_all_cb, &tc);
        return tc.called ? tc.result : 0;
    }
    tc.max_priority = -1;
    (void)mdg_registry_visit_bare(p->registry, canonical_bare,
                                  target_max_cb, &tc);
    (void)mdg_registry_visit_bare(p->registry, canonical_bare,
                                  target_most_cb, &tc);
    return tc.called ? tc.result : 0;
}

int mdg_presence_session_status(const mdg_presence *p,
                                const mdg_session *session, int *available,
                                int *priority)
{
    mdg_presence_entry *e;

    if (available) {
        *available = 0;
    }
    if (priority) {
        *priority = 0;
    }
    if (!p || !session) {
        return 0;
    }
    e = entry_lookup(p, session);
    if (!e) {
        return 0;
    }
    if (available) {
        *available = e->available ? 1 : 0;
    }
    if (priority) {
        *priority = e->priority;
    }
    return 1;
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

static const char *attr_id_nonempty(const sp_node *root)
{
    const char *id = mdg_sp_attr(root, "id");

    return (id && id[0] != '\0') ? id : NULL;
}

static int account_exists(mdg_presence *p, const char *bare, int *exists)
{
    xa_error err;
    xa_status st;

    if (!p || !p->auth_db || !bare || !exists) {
        return -1;
    }
    *exists = 0;
    xa_error_clear(&err);
    st = xa_account_exists(p->auth_db, bare, exists, &err);
    if (st != XA_OK) {
        *exists = 0;
        return -1;
    }
    return 0;
}

static void sp_node_remove_attr(sp_node *node, const char *local)
{
    size_t i;
    sp_attr *attrs;

    if (!node || !local || node->attr_count == 0 || !node->attrs) {
        return;
    }
    attrs = (sp_attr *)node->attrs;
    for (i = 0; i < node->attr_count; i++) {
        const char *ns = attrs[i].ns ? attrs[i].ns : "";

        if (ns[0] == '\0' && attrs[i].local &&
            strcmp(attrs[i].local, local) == 0) {
            free((void *)attrs[i].name);
            free((void *)attrs[i].ns);
            free((void *)attrs[i].local);
            free((void *)attrs[i].value);
            if (i + 1 < node->attr_count) {
                memmove(&attrs[i], &attrs[i + 1],
                        (node->attr_count - i - 1) * sizeof *attrs);
            }
            memset(&attrs[node->attr_count - 1], 0, sizeof *attrs);
            node->attr_count--;
            return;
        }
    }
}

static int directed_add(mdg_presence *p, mdg_presence_entry *e,
                        const char *target)
{
    size_t idx;
    size_t mask;
    size_t len;
    size_t ncap;
    char *copy;
    char **grown;

    if (directed_contains(e, target)) {
        return 0;
    }
    if (e->directed_count >= p->directed_max) {
        mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_COMPONENT,
                "directed list full; not recording %s", target);
        return 0;
    }
    len = strlen(target) + 1;
    copy = malloc(len);
    if (!copy) {
        return -1;
    }
    memcpy(copy, target, len);
    if (e->directed_count == e->directed_cap) {
        ncap = e->directed_cap ? e->directed_cap * 2 : 8;
        if (ncap < e->directed_cap || ncap > SIZE_MAX / sizeof *grown) {
            free(copy);
            return -1;
        }
        grown = realloc(e->directed, ncap * sizeof *grown);
        if (!grown) {
            free(copy);
            return -1;
        }
        e->directed = grown;
        e->directed_cap = ncap;
    }
    if (e->directed_set_cap == 0) {
        if (e->directed_count + 1 > DIRECTED_SET_THRESHOLD &&
            directed_set_grow(e) != 0) {
            free(copy);
            return -1;
        }
    } else if (e->directed_count + 1 > e->directed_set_cap / 2) {
        if (directed_set_grow(e) != 0) {
            free(copy);
            return -1;
        }
    }
    if (e->directed_set_cap != 0) {
        mask = e->directed_set_cap - 1;
        idx = directed_hash(target) & mask;
        while (e->directed_set[idx]) {
            idx = (idx + 1) & mask;
        }
        e->directed_set[idx] = copy;
    }
    e->directed[e->directed_count++] = copy;
    return 0;
}

static void directed_remove(mdg_presence_entry *e, const char *target)
{
    size_t slot = SIZE_MAX;
    size_t i = 0;
    char *ptr = NULL;

    if (e->directed_set_cap != 0) {
        slot = directed_set_find(e, target);
        if (slot == SIZE_MAX) {
            return;
        }
        ptr = e->directed_set[slot];
        for (i = 0; i < e->directed_count; i++) {
            if (e->directed[i] == ptr) {
                break;
            }
        }
    } else {
        for (i = 0; i < e->directed_count; i++) {
            if (strcmp(e->directed[i], target) == 0) {
                ptr = e->directed[i];
                break;
            }
        }
    }
    if (i == e->directed_count) {
        return;
    }
    free(ptr);
    if (i + 1 < e->directed_count) {
        memmove(&e->directed[i], &e->directed[i + 1],
                (e->directed_count - i - 1) * sizeof e->directed[0]);
    }
    e->directed_count--;
    if (slot != SIZE_MAX) {
        size_t mask = e->directed_set_cap - 1;
        size_t hole = slot;
        size_t k = (hole + 1) & mask;

        while (e->directed_set[k]) {
            char *cur = e->directed_set[k];
            size_t home = directed_hash(cur) & mask;

            if (((hole - home) & mask) < ((k - home) & mask)) {
                e->directed_set[hole] = cur;
                hole = k;
            }
            k = (k + 1) & mask;
        }
        e->directed_set[hole] = NULL;
    }
    if (e->directed_count == 0) {
        free(e->directed);
        e->directed = NULL;
        free(e->directed_set);
        e->directed_set = NULL;
        e->directed_cap = 0;
        e->directed_set_cap = 0;
    }
}

static int handle_directed(mdg_presence *p, const mdg_session *sender,
                           const sp_node *root, const char *raw_to,
                           int unavailable, mdg_out *out)
{
    mdg_jid j;
    int exists = 0;
    int own;
    int delivered = 0;
    recipient_list rl;
    size_t i;
    int rc = 0;

    if (mdg_jid_parse(raw_to, &j) != MDG_JID_OK) {
        return emit_presence_error(sender, root, "modify", "jid-malformed",
                                   sender->bare, out);
    }
    if (!p->local_domain || !mdg_domain_equal(j.domain, p->local_domain)) {
        return emit_presence_error(sender, root, "cancel",
                                   "remote-server-not-found", raw_to, out);
    }
    if (!j.has_localpart) {
        mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_COMPONENT,
                "dropping directed presence to domain-only '%s'", raw_to);
        return 0;
    }
    own = strcmp(j.bare, sender->bare) == 0;
    if (!own) {
        if (account_exists(p, j.bare, &exists) != 0) {
            return emit_store_failure(sender, root, error_from(root, sender),
                                      "account exists", out);
        }
        if (!exists) {
            mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_COMPONENT,
                    "dropping directed presence to unknown account %s", j.bare);
            return 0;
        }
    }

    memset(&rl, 0, sizeof rl);
    if (j.has_resource) {
        mdg_session *s = mdg_registry_find_active(p->registry, j.full);

        if (s && session_is_available(p, s) &&
            recipient_list_add(&rl, s, j.full) != 0) {
            recipient_list_free(&rl);
            return -1;
        }
    } else {
        if (collect_bare_available(p, j.bare, j.bare, NULL, &rl) != 0) {
            recipient_list_free(&rl);
            return -1;
        }
    }
    for (i = 0; i < rl.count; i++) {
        if (append_copy(out, rl.items[i].session, root, sender->full,
                        rl.items[i].to) != 0) {
            rc = -1;
            goto done;
        }
        delivered = 1;
    }

    if (!unavailable) {
        if (delivered && !own) {
            const char *target = j.has_resource ? j.full : j.bare;
            mdg_presence_entry *e = entry_get_or_create(p, sender);

            if (!e || directed_add(p, e, target) != 0) {
                rc = -1;
                goto done;
            }
        }
    } else {
        mdg_presence_entry *e = entry_lookup(p, sender);

        if (e) {
            directed_remove(e, j.has_resource ? j.full : j.bare);
        }
    }
    mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_COMPONENT,
            "directed %s from %s to %s (%lu recipient(s))",
            unavailable ? "unavailable" : "available", sender->full, raw_to,
            (unsigned long)rl.count);

done:
    recipient_list_free(&rl);
    return rc;
}

/* Appends a copy of each available visited session's stored presence to all
 * probe reply targets. */
typedef struct {
    mdg_presence *p;
    mdg_out *out;
    const recipient_list *targets;
    int sent;
    int status;
} probe_bare_ctx;

static int probe_bare_visit_cb(void *ud, mdg_session *s)
{
    probe_bare_ctx *ctx = ud;
    mdg_presence_entry *e;
    size_t i;

    if (ctx->status) {
        return 1;
    }
    e = entry_lookup(ctx->p, s);
    if (!e || !e->available || !e->last_presence) {
        return 0;
    }
    for (i = 0; i < ctx->targets->count; i++) {
        const recipient_list *rl = ctx->targets;

        if (append_copy(ctx->out, rl->items[i].session, e->last_presence,
                        s->full, rl->items[i].to) != 0) {
            ctx->status = -1;
            return 1;
        }
    }
    ctx->sent++;
    return 0;
}

static int send_simple_to_targets(mdg_out *out, const recipient_list *rl,
                                  const char *type, const char *id,
                                  const char *from, const char *to)
{
    size_t i;

    for (i = 0; i < rl->count; i++) {
        if (append_simple(out, rl->items[i].session, type, id, from, to) != 0) {
            return -1;
        }
    }
    return 0;
}

static int full_directed_authorized(mdg_presence *p,
                                    const mdg_session *sender,
                                    const char *full)
{
    mdg_session *s = mdg_registry_find_active(p->registry, full);
    mdg_presence_entry *e;

    if (!s) {
        return 0;
    }
    e = entry_lookup(p, s);
    if (!e) {
        return 0;
    }
    return directed_contains(e, sender->bare) ||
           directed_contains(e, sender->full);
}

/* ---- subscription state and output helpers ----------------------------- */

typedef struct {
    int present;
    mdg_sub_bits bits;
} mdg_sub_state;

static int bits_have_roster(const mdg_sub_bits *b)
{
    return b->to || b->from || b->ask;
}

static int roster_bits_changed(const mdg_sub_state *from,
                               const mdg_sub_state *to)
{
    return from->bits.to != to->bits.to ||
           from->bits.from != to->bits.from ||
           from->bits.ask != to->bits.ask;
}

static int sub_visible_changed(const mdg_sub_state *from,
                               const mdg_sub_state *to)
{
    if (roster_bits_changed(from, to)) {
        return 1;
    }
    if (!from->present && bits_have_roster(&to->bits)) {
        return 1;
    }
    return 0;
}

static int load_sub_state(xmp_txn *tx, const char *owner, const char *contact,
                          mdg_sub_state *state, xmp_roster_item *item,
                          xmp_error *err)
{
    xmp_string_list pending;
    bool found = false;
    size_t i;

    memset(state, 0, sizeof *state);
    memset(item, 0, sizeof *item);
    memset(&pending, 0, sizeof pending);
    if (xmp_roster_get(tx, owner, contact, item, &found, err) != XMP_OK) {
        xmp_roster_item_free(item);
        return -1;
    }
    state->present = found ? 1 : 0;
    if (found) {
        state->bits.to = sub_has_to(item->subscription) ? 1 : 0;
        state->bits.from = sub_has_from(item->subscription) ? 1 : 0;
        state->bits.ask = item->ask_subscribe ? 1 : 0;
    }
    if (xmp_roster_pending_list(tx, owner, &pending, err) != XMP_OK) {
        xmp_string_list_free(&pending);
        xmp_roster_item_free(item);
        return -1;
    }
    for (i = 0; i < pending.count; i++) {
        if (pending.items[i] && strcmp(pending.items[i], contact) == 0) {
            state->bits.pending_in = 1;
            break;
        }
    }
    xmp_string_list_free(&pending);
    return 0;
}

static int apply_sub_state(xmp_txn *tx, const char *owner, const char *contact,
                           const mdg_sub_state *from, const mdg_sub_state *to,
                           xmp_roster_item *final_item, xmp_error *err)
{
    int roster_changed = roster_bits_changed(from, to);
    xmp_roster_item tmp;
    xmp_roster_subscription new_sub;
    bool new_ask;
    bool removed = false;
    bool found = false;

    if (final_item) {
        memset(final_item, 0, sizeof *final_item);
    }
    if (roster_changed) {
        new_sub = (xmp_roster_subscription)(
            (to->bits.to ? (int)XMP_ROSTER_TO : 0) |
            (to->bits.from ? (int)XMP_ROSTER_FROM : 0));
        new_ask = to->bits.ask ? true : false;
        if (!from->present) {
            memset(&tmp, 0, sizeof tmp);
            if (xmp_roster_set(tx, owner, contact, NULL, NULL, 0, &tmp,
                               err) != XMP_OK) {
                xmp_roster_item_free(&tmp);
                return -1;
            }
            xmp_roster_item_free(&tmp);
            if (new_sub != XMP_ROSTER_NONE || new_ask) {
                if (xmp_roster_set_state(tx, owner, contact, new_sub,
                                         new_ask, err) != XMP_OK) {
                    return -1;
                }
            }
        } else if (xmp_roster_set_state(tx, owner, contact, new_sub, new_ask,
                                        err) != XMP_OK) {
            return -1;
        }
    }
    if (from->bits.pending_in != to->bits.pending_in) {
        if (to->bits.pending_in) {
            if (xmp_roster_pending_add(tx, owner, contact, err) != XMP_OK) {
                return -1;
            }
        } else if (xmp_roster_pending_remove(tx, owner, contact, &removed,
                                             err) != XMP_OK) {
            return -1;
        }
    }
    if (final_item) {
        if (xmp_roster_get(tx, owner, contact, final_item, &found, err) !=
            XMP_OK) {
            xmp_roster_item_free(final_item);
            return -1;
        }
        if (!found) {
            memset(final_item, 0, sizeof *final_item);
        }
    }
    return 0;
}

/* 1 fits, 0 exceeds, -1 measurement/store failure. Only visible roster
 * changes are measured: pending-only writes do not change roster XML.
 * final_item is measured first when non-NULL, then the owner's full roster. */
static int measure_owner(const char *owner, xmp_txn *tx,
                         const xmp_roster_item *final_item, xmp_error *err)
{
    xmp_roster_items items;
    int fits;

    if (final_item) {
        fits = mdg_roster_measure_item(final_item);
        if (fits != 1) {
            return fits;
        }
    }
    memset(&items, 0, sizeof items);
    if (xmp_roster_list(tx, owner, &items, err) != XMP_OK) {
        xmp_roster_items_free(&items);
        return -1;
    }
    fits = mdg_roster_measure_query(&items);
    xmp_roster_items_free(&items);
    return fits;
}

/* Read owner's roster list in a read transaction and roll back. Zeroes items
 * on entry and frees/zeroes it on failure; returns 0 or -1. */
static int read_owner_roster(mdg_presence *p, const char *owner,
                             xmp_roster_items *items, xmp_error *err)
{
    xmp_txn *tx = NULL;
    xmp_status st;

    if (!items) {
        return -1;
    }
    memset(items, 0, sizeof *items);
    if (!p || !p->store || !owner || !err) {
        return -1;
    }
    xmp_error_clear(err);
    st = xmp_read_begin(p->store, &tx, err);
    if (st != XMP_OK || !tx) {
        if (tx) {
            xmp_rollback(tx);
        }
        return -1;
    }
    st = xmp_roster_list(tx, owner, items, err);
    xmp_rollback(tx);
    if (st != XMP_OK) {
        xmp_roster_items_free(items);
        return -1;
    }
    return 0;
}

static int append_copy_to_bare(mdg_presence *p, mdg_out *out,
                               const char *target_bare, const sp_node *src,
                               const char *from, const char *to)
{
    recipient_list rl;
    size_t i;
    int rc = 0;

    memset(&rl, 0, sizeof rl);
    if (collect_bare_available(p, target_bare, to, NULL, &rl) != 0) {
        recipient_list_free(&rl);
        return -1;
    }
    for (i = 0; i < rl.count; i++) {
        if (append_copy(out, rl.items[i].session, src, from,
                        rl.items[i].to) != 0) {
            rc = -1;
            break;
        }
    }
    recipient_list_free(&rl);
    return rc;
}

static int deliver_generated_unavailable(mdg_presence *p, mdg_out *out,
                                         const char *from_bare,
                                         const char *to_bare)
{
    recipient_list sources;
    recipient_list targets;
    size_t si;
    size_t ti;
    int rc = 0;

    memset(&sources, 0, sizeof sources);
    memset(&targets, 0, sizeof targets);
    if (collect_bare_available(p, to_bare, to_bare, NULL, &targets) != 0) {
        recipient_list_free(&targets);
        return -1;
    }
    if (targets.count == 0) {
        recipient_list_free(&targets);
        return 0;
    }
    if (collect_bare_available(p, from_bare, NULL, NULL, &sources) != 0) {
        recipient_list_free(&sources);
        recipient_list_free(&targets);
        return -1;
    }
    for (si = 0; si < sources.count && rc == 0; si++) {
        for (ti = 0; ti < targets.count; ti++) {
            if (append_simple(out, targets.items[ti].session, "unavailable",
                              NULL, sources.items[si].session->full,
                              to_bare) != 0) {
                rc = -1;
                break;
            }
        }
    }
    recipient_list_free(&sources);
    recipient_list_free(&targets);
    return rc;
}

static int deliver_presence_to_bare(mdg_presence *p, mdg_out *out,
                                    const char *from_bare, const char *to_bare)
{
    recipient_list targets;
    probe_bare_ctx ctx;

    memset(&targets, 0, sizeof targets);
    if (collect_bare_available(p, to_bare, to_bare, NULL, &targets) != 0) {
        recipient_list_free(&targets);
        return -1;
    }
    ctx.p = p;
    ctx.out = out;
    ctx.targets = &targets;
    ctx.sent = 0;
    ctx.status = 0;
    if (p->registry) {
        (void)mdg_registry_visit_bare(p->registry, from_bare,
                                      probe_bare_visit_cb, &ctx);
    }
    recipient_list_free(&targets);
    return ctx.status ? -1 : 0;
}

static int deliver_generated_simple(mdg_presence *p, mdg_out *out,
                                    const char *type, const char *from_bare,
                                    const char *to_bare)
{
    recipient_list targets;
    size_t i;
    int rc = 0;

    memset(&targets, 0, sizeof targets);
    if (collect_bare_available(p, to_bare, to_bare, NULL, &targets) != 0) {
        recipient_list_free(&targets);
        return -1;
    }
    for (i = 0; i < targets.count; i++) {
        if (append_simple(out, targets.items[i].session, type, NULL,
                          from_bare, to_bare) != 0) {
            rc = -1;
            break;
        }
    }
    recipient_list_free(&targets);
    return rc;
}

static int deliver_generated_subscribed(mdg_presence *p, mdg_out *out,
                                        const char *from_bare,
                                        const char *to_bare)
{
    return deliver_generated_simple(p, out, "subscribed", from_bare,
                                    to_bare);
}

static int handle_probe(mdg_presence *p, const mdg_session *sender,
                        const sp_node *root, const char *raw_to, mdg_out *out)
{
    const char *probe_id = attr_id_nonempty(root);
    mdg_jid j;
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_roster_item item;
    bool found = false;
    int authorized = 0;
    int own;
    int exists = 0;
    int rc = 0;

    if (!raw_to) {
        return emit_presence_error(sender, root, "modify", "bad-request",
                                   sender->bare, out);
    }
    if (mdg_jid_parse(raw_to, &j) != MDG_JID_OK) {
        return emit_presence_error(sender, root, "modify", "jid-malformed",
                                   sender->bare, out);
    }
    if (!p->local_domain || !mdg_domain_equal(j.domain, p->local_domain)) {
        return emit_presence_error(sender, root, "cancel",
                                   "remote-server-not-found", raw_to, out);
    }
    if (!j.has_localpart) {
        mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_COMPONENT,
                "dropping probe to domain-only '%s'", raw_to);
        return 0;
    }
    own = strcmp(j.bare, sender->bare) == 0;
    if (!own) {
        if (account_exists(p, j.bare, &exists) != 0) {
            return emit_store_failure(sender, root, error_from(root, sender),
                                      "account exists", out);
        }
        if (!exists) {
            mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_COMPONENT,
                    "dropping probe to unknown account %s", j.bare);
            return 0;
        }
    }
    if (!p->store) {
        return emit_store_failure(sender, root, error_from(root, sender),
                                  "missing store", out);
    }

    memset(&item, 0, sizeof item);
    xmp_error_clear(&err);
    if (xmp_read_begin(p->store, &tx, &err) != XMP_OK || !tx) {
        if (tx) {
            xmp_rollback(tx);
        }
        return emit_store_failure(sender, root, error_from(root, sender),
                                  "probe read begin", out);
    }
    if (xmp_roster_get(tx, j.bare, sender->bare, &item, &found, &err) !=
        XMP_OK) {
        xmp_roster_item_free(&item);
        xmp_rollback(tx);
        return emit_store_failure(sender, root, error_from(root, sender),
                                  "probe roster get", out);
    }
    authorized = found && sub_has_from(item.subscription);
    if (!authorized && j.has_resource &&
        full_directed_authorized(p, sender, j.full)) {
        authorized = 1;
    }
    xmp_rollback(tx);
    tx = NULL;
    xmp_roster_item_free(&item);
    memset(&item, 0, sizeof item);
    if (authorized) {
        recipient_list rl;

        memset(&rl, 0, sizeof rl);
        if (collect_bare_available(p, sender->bare, sender->bare, NULL,
                                   &rl) != 0) {
            recipient_list_free(&rl);
            return -1;
        }
        if (!j.has_resource) {
            probe_bare_ctx ctx;

            ctx.p = p;
            ctx.out = out;
            ctx.targets = &rl;
            ctx.sent = 0;
            ctx.status = 0;
            if (p->registry) {
                (void)mdg_registry_visit_bare(p->registry, j.bare,
                                              probe_bare_visit_cb, &ctx);
            }
            if (ctx.status) {
                rc = -1;
            } else if (ctx.sent == 0 &&
                       send_simple_to_targets(out, &rl, "unavailable",
                                              probe_id, j.bare,
                                              sender->bare) != 0) {
                rc = -1;
            }
        } else {
            mdg_session *x = mdg_registry_find_active(p->registry, j.full);

            if (x && session_is_available(p, x)) {
                if (send_simple_to_targets(out, &rl, NULL, probe_id, j.full,
                                           sender->bare) != 0) {
                    rc = -1;
                }
            } else if (send_simple_to_targets(out, &rl, "unavailable",
                                              probe_id, j.bare,
                                              sender->bare) != 0) {
                rc = -1;
            }
        }
        recipient_list_free(&rl);
        mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_COMPONENT,
                "probe reply for %s to %s", sender->full, j.bare);
        return rc;
    }

    /* Denied probe: apply inbound unsubscribed to the prober's item. */
    xmp_error_clear(&err);
    if ((MDG_NOTE_SYNC_WRITE(), xmp_write_begin(p->store, &tx, &err)) != XMP_OK || !tx) {
        if (tx) {
            xmp_rollback(tx);
        }
        return emit_store_failure(sender, root, error_from(root, sender),
                                  "probe write begin", out);
    }
    {
        mdg_presence_self_sub_result res;
        int outcome;

        memset(&res, 0, sizeof res);
        outcome = mdg_presence_denied_probe_txn(tx, sender->bare, j.bare,
                                                &res, &err);
        if (outcome != MDG_PRESENCE_TXN_OK) {
            xmp_rollback(tx);
            mdg_presence_self_sub_result_free(&res);
            if (outcome == MDG_PRESENCE_TXN_NOOP) {
                mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_COMPONENT,
                        "probe from %s to %s denied with no state change",
                        sender->full, j.bare);
                return 0;
            }
            return emit_store_failure(sender, root, error_from(root, sender),
                                      "prober roster", out);
        }
        if (!p->roster) {
            xmp_rollback(tx);
            mdg_presence_self_sub_result_free(&res);
            return emit_store_failure(sender, root, error_from(root, sender),
                                      "missing roster", out);
        }
        if (xmp_commit(tx, &err) != XMP_OK) {
            mdg_presence_self_sub_result_free(&res);
            return emit_store_failure(sender, root, error_from(root, sender),
                                      "probe commit", out);
        }
        rc = mdg_presence_denied_probe_output(p, p->roster, sender->bare,
                                              j.bare, root, &res, out);
        mdg_presence_self_sub_result_free(&res);
        if (rc == 0) {
            mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_COMPONENT,
                    "probe from %s to %s denied; prober item updated",
                    sender->full, j.bare);
        }
        return rc;
    }
}

static int handle_available_broadcast(mdg_presence *p,
                                      const mdg_session *sender,
                                      const sp_node *root, mdg_out *out)
{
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
    if (read_owner_roster(p, sender->bare, &items, &err) != 0) {
        return emit_store_failure(sender, root, sender->bare,
                                  "roster list", out);
    }
    if (initial) {
        xmp_txn *tx = NULL;

        xmp_error_clear(&err);
        if (xmp_read_begin(p->store, &tx, &err) != XMP_OK || !tx) {
            if (tx) {
                xmp_rollback(tx);
            }
            xmp_roster_items_free(&items);
            return emit_store_failure(sender, root, sender->bare,
                                      "read begin", out);
        }
        if (xmp_roster_pending_list(tx, sender->bare, &pending, &err) !=
            XMP_OK) {
            xmp_roster_items_free(&items);
            xmp_string_list_free(&pending);
            xmp_rollback(tx);
            return emit_store_failure(sender, root, sender->bare,
                                      "pending list", out);
        }
        xmp_rollback(tx);
    }

    if (mdg_sp_clone(root, &new_last) != MDG_SG_OK || !new_last) {
        mdg_sp_free(new_last);
        xmp_roster_items_free(&items);
        xmp_string_list_free(&pending);
        mdg_log(MDG_LOG_ERROR, MDG_PRESENCE_COMPONENT,
                "cannot store presence from %s", sender->full);
        return emit_presence_error(sender, root, "wait",
                                   "internal-server-error", sender->bare, out);
    }
    sp_node_remove_attr(new_last, "to");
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

    if (!was_available && !had_directed) {
        mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_COMPONENT,
                "unavailable from %s ignored (not available)", sender->full);
        return 0;
    }
    if (was_available) {
        if (!p->store) {
            return emit_store_failure(sender, root, sender->bare,
                                      "missing store", out);
        }
        if (read_owner_roster(p, sender->bare, &items, &err) != 0) {
            return emit_store_failure(sender, root, sender->bare,
                                      "roster list", out);
        }
    }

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

/* ---- shared subscription/remove transaction helpers -------------------- */

void mdg_presence_self_sub_result_free(mdg_presence_self_sub_result *r)
{
    if (!r)
        return;
    xmp_roster_item_free(&r->final_item);
    memset(r, 0, sizeof *r);
}

void mdg_presence_pair_sub_result_free(mdg_presence_pair_sub_result *r)
{
    if (!r)
        return;
    xmp_roster_item_free(&r->final_s);
    xmp_roster_item_free(&r->final_c);
    memset(r, 0, sizeof *r);
}

int mdg_presence_self_sub_txn(xmp_txn *tx, const char *owner,
                              const char *contact, mdg_sub_kind kind,
                              mdg_presence_self_sub_result *out,
                              xmp_error *err)
{
    mdg_sub_state state;
    mdg_sub_state target;
    xmp_roster_item loaded;
    int vis;

    if (!out)
        return MDG_PRESENCE_TXN_STORE_ERROR;
    memset(out, 0, sizeof *out);
    if (!tx || !owner || !contact) {
        out->outcome = MDG_PRESENCE_TXN_STORE_ERROR;
        return MDG_PRESENCE_TXN_STORE_ERROR;
    }
    memset(&loaded, 0, sizeof loaded);
    if (load_sub_state(tx, owner, contact, &state, &loaded, err) != 0) {
        out->outcome = MDG_PRESENCE_TXN_STORE_ERROR;
        return MDG_PRESENCE_TXN_STORE_ERROR;
    }
    xmp_roster_item_free(&loaded);
    target = state;
    switch (kind) {
    case MDG_SUB_SUBSCRIBE:
        target.bits.to = 1;
        target.bits.from = 1;
        target.bits.ask = 0;
        target.bits.pending_in = 0;
        break;
    case MDG_SUB_SUBSCRIBED:
        if (!(state.present && state.bits.ask && !state.bits.to)) {
            out->outcome = MDG_PRESENCE_TXN_NOOP;
            return MDG_PRESENCE_TXN_NOOP;
        }
        target.bits.to = 1;
        target.bits.ask = 0;
        break;
    case MDG_SUB_UNSUBSCRIBE:
    case MDG_SUB_UNSUBSCRIBED:
        if (!state.present) {
            out->outcome = MDG_PRESENCE_TXN_NOOP;
            return MDG_PRESENCE_TXN_NOOP;
        }
        target.bits.to = 0;
        target.bits.from = 0;
        target.bits.ask = 0;
        target.bits.pending_in = 0;
        break;
    }
    if (state.bits.to == target.bits.to &&
        state.bits.from == target.bits.from &&
        state.bits.ask == target.bits.ask &&
        state.bits.pending_in == target.bits.pending_in) {
        out->outcome = MDG_PRESENCE_TXN_NOOP;
        return MDG_PRESENCE_TXN_NOOP;
    }
    vis = sub_visible_changed(&state, &target);
    if (apply_sub_state(tx, owner, contact, &state, &target,
                        vis ? &out->final_item : NULL, err) != 0) {
        xmp_roster_item_free(&out->final_item);
        out->outcome = MDG_PRESENCE_TXN_STORE_ERROR;
        return MDG_PRESENCE_TXN_STORE_ERROR;
    }
    if (vis) {
        int fits = measure_owner(owner, tx, &out->final_item, err);

        if (fits != 1) {
            xmp_roster_item_free(&out->final_item);
            out->outcome = fits == 0 ? MDG_PRESENCE_TXN_BUDGET
                                     : MDG_PRESENCE_TXN_STORE_ERROR;
            return (int)out->outcome;
        }
    }
    out->vis = vis;
    out->outcome = MDG_PRESENCE_TXN_OK;
    return MDG_PRESENCE_TXN_OK;
}

int mdg_presence_pair_sub_txn(xmp_txn *tx, const char *sender_bare,
                              const char *contact_bare, mdg_sub_kind kind,
                              mdg_presence_pair_sub_result *out,
                              xmp_error *err)
{
    mdg_sub_state state_s;
    mdg_sub_state state_c;
    mdg_sub_state target_s;
    mdg_sub_state target_c;
    xmp_roster_item item_s;
    xmp_roster_item item_c;
    mdg_sub_out_result outr;
    mdg_sub_in_result inr;
    int auto_approve = 0;
    int vis_s = 0;
    int vis_c = 0;
    int fits;

    if (!out)
        return MDG_PRESENCE_TXN_STORE_ERROR;
    memset(out, 0, sizeof *out);
    out->kind = (uint32_t)kind;
    if (!tx || !sender_bare || !contact_bare) {
        out->outcome = MDG_PRESENCE_TXN_STORE_ERROR;
        return MDG_PRESENCE_TXN_STORE_ERROR;
    }
    memset(&state_s, 0, sizeof state_s);
    memset(&state_c, 0, sizeof state_c);
    memset(&item_s, 0, sizeof item_s);
    memset(&item_c, 0, sizeof item_c);
    if (load_sub_state(tx, sender_bare, contact_bare, &state_s, &item_s,
                       err) != 0) {
        out->outcome = MDG_PRESENCE_TXN_STORE_ERROR;
        return MDG_PRESENCE_TXN_STORE_ERROR;
    }
    xmp_roster_item_free(&item_s);
    if (load_sub_state(tx, contact_bare, sender_bare, &state_c, &item_c,
                       err) != 0) {
        out->outcome = MDG_PRESENCE_TXN_STORE_ERROR;
        return MDG_PRESENCE_TXN_STORE_ERROR;
    }
    xmp_roster_item_free(&item_c);

    outr = mdg_sub_outbound(kind, state_s.bits);
    if (!outr.route) {
        out->outcome = MDG_PRESENCE_TXN_NOOP;
        return MDG_PRESENCE_TXN_NOOP;
    }
    out->sender_pre_from = state_s.bits.from ? 1 : 0;
    out->contact_pre_from = state_c.bits.from ? 1 : 0;
    target_s = state_s;
    target_s.bits = outr.state;
    if (kind == MDG_SUB_SUBSCRIBE && state_c.bits.from) {
        auto_approve = 1;
        inr = mdg_sub_inbound(MDG_SUB_SUBSCRIBED, outr.state);
        target_s.bits = inr.state;
    } else {
        inr = mdg_sub_inbound(kind, state_c.bits);
        target_c = state_c;
        target_c.bits = inr.state;
    }
    out->auto_approve = auto_approve;
    out->deliver = inr.deliver;
    vis_s = sub_visible_changed(&state_s, &target_s);
    vis_c = auto_approve ? 0 : sub_visible_changed(&state_c, &target_c);

    if (apply_sub_state(tx, sender_bare, contact_bare, &state_s, &target_s,
                        vis_s ? &out->final_s : NULL, err) != 0) {
        mdg_presence_pair_sub_result_free(out);
        out->outcome = MDG_PRESENCE_TXN_STORE_ERROR;
        return MDG_PRESENCE_TXN_STORE_ERROR;
    }
    if (!auto_approve &&
        apply_sub_state(tx, contact_bare, sender_bare, &state_c, &target_c,
                        vis_c ? &out->final_c : NULL, err) != 0) {
        mdg_presence_pair_sub_result_free(out);
        out->outcome = MDG_PRESENCE_TXN_STORE_ERROR;
        return MDG_PRESENCE_TXN_STORE_ERROR;
    }
    if (vis_s) {
        fits = measure_owner(sender_bare, tx, &out->final_s, err);
        if (fits != 1) {
            mdg_presence_pair_sub_result_free(out);
            out->outcome = fits == 0 ? MDG_PRESENCE_TXN_BUDGET
                                     : MDG_PRESENCE_TXN_STORE_ERROR;
            return (int)out->outcome;
        }
    }
    if (vis_c) {
        fits = measure_owner(contact_bare, tx, &out->final_c, err);
        if (fits != 1) {
            mdg_presence_pair_sub_result_free(out);
            out->outcome = fits == 0 ? MDG_PRESENCE_TXN_BUDGET
                                     : MDG_PRESENCE_TXN_STORE_ERROR;
            return (int)out->outcome;
        }
    }
    out->vis_s = vis_s;
    out->vis_c = vis_c;
    out->outcome = MDG_PRESENCE_TXN_OK;
    return MDG_PRESENCE_TXN_OK;
}

int mdg_presence_denied_probe_txn(xmp_txn *tx, const char *sender_bare,
                                  const char *contact_bare,
                                  mdg_presence_self_sub_result *out,
                                  xmp_error *err)
{
    mdg_sub_state st;
    mdg_sub_state target;
    xmp_roster_item loaded;
    mdg_sub_in_result in;
    int vis;

    if (!out)
        return MDG_PRESENCE_TXN_STORE_ERROR;
    memset(out, 0, sizeof *out);
    if (!tx || !sender_bare || !contact_bare) {
        out->outcome = MDG_PRESENCE_TXN_STORE_ERROR;
        return MDG_PRESENCE_TXN_STORE_ERROR;
    }
    memset(&loaded, 0, sizeof loaded);
    if (load_sub_state(tx, sender_bare, contact_bare, &st, &loaded, err) !=
        0) {
        out->outcome = MDG_PRESENCE_TXN_STORE_ERROR;
        return MDG_PRESENCE_TXN_STORE_ERROR;
    }
    xmp_roster_item_free(&loaded);
    in = mdg_sub_inbound(MDG_SUB_UNSUBSCRIBED, st.bits);
    if (!in.deliver) {
        out->outcome = MDG_PRESENCE_TXN_NOOP;
        return MDG_PRESENCE_TXN_NOOP;
    }
    target = st;
    target.bits = in.state;
    vis = sub_visible_changed(&st, &target);
    if (apply_sub_state(tx, sender_bare, contact_bare, &st, &target,
                        vis ? &out->final_item : NULL, err) != 0) {
        xmp_roster_item_free(&out->final_item);
        out->outcome = MDG_PRESENCE_TXN_STORE_ERROR;
        return MDG_PRESENCE_TXN_STORE_ERROR;
    }
    out->vis = vis;
    out->outcome = MDG_PRESENCE_TXN_OK;
    return MDG_PRESENCE_TXN_OK;
}

int mdg_presence_self_sub_output(mdg_roster *roster, const char *owner_bare,
                                 const mdg_presence_self_sub_result *res,
                                 mdg_out *out)
{
    if (!res || res->outcome != MDG_PRESENCE_TXN_OK || !res->vis)
        return 0;
    if (!roster || !owner_bare || !out)
        return -1;
    return mdg_roster_push_item(roster, owner_bare, &res->final_item, NULL,
                                out);
}

int mdg_presence_denied_probe_output(mdg_presence *p, mdg_roster *roster,
                                     const char *sender_bare,
                                     const char *contact_bare,
                                     const sp_node *root,
                                     const mdg_presence_self_sub_result *res,
                                     mdg_out *out)
{
    recipient_list rl;
    const char *probe_id = attr_id_nonempty(root);
    int rc;

    if (!res || res->outcome != MDG_PRESENCE_TXN_OK)
        return 0;
    if (!p || !roster || !sender_bare || !contact_bare || !out)
        return -1;
    memset(&rl, 0, sizeof rl);
    if (collect_bare_available(p, sender_bare, sender_bare, NULL, &rl) != 0) {
        recipient_list_free(&rl);
        return -1;
    }
    rc = send_simple_to_targets(out, &rl, "unsubscribed", probe_id,
                                contact_bare, sender_bare);
    recipient_list_free(&rl);
    if (rc == 0 && res->vis) {
        rc = mdg_roster_push_item(roster, sender_bare, &res->final_item, NULL,
                                  out);
    }
    return rc;
}

int mdg_presence_pair_sub_output(mdg_presence *p, mdg_roster *roster,
                                 const char *sender_bare,
                                 const char *contact_bare,
                                 const sp_node *root,
                                 const mdg_presence_pair_sub_result *res,
                                 mdg_out *out)
{
    int rc = 0;

    if (!res || res->outcome != MDG_PRESENCE_TXN_OK)
        return 0;
    if (!p || !roster || !sender_bare || !contact_bare || !out)
        return -1;
    if (res->auto_approve) {
        if (res->deliver) {
            rc = deliver_generated_subscribed(p, out, contact_bare,
                                              sender_bare);
        }
        if (rc == 0 && res->vis_s) {
            rc = mdg_roster_push_item(roster, sender_bare, &res->final_s,
                                      NULL, out);
        }
        if (rc == 0 && res->deliver) {
            rc = deliver_presence_to_bare(p, out, contact_bare, sender_bare);
        }
        return rc;
    }
    switch ((mdg_sub_kind)res->kind) {
    case MDG_SUB_SUBSCRIBE:
        if (res->deliver) {
            rc = append_copy_to_bare(p, out, contact_bare, root, sender_bare,
                                     contact_bare);
        }
        if (rc == 0 && res->vis_s) {
            rc = mdg_roster_push_item(roster, sender_bare, &res->final_s,
                                      NULL, out);
        }
        break;
    case MDG_SUB_SUBSCRIBED:
        if (res->deliver) {
            rc = append_copy_to_bare(p, out, contact_bare, root, sender_bare,
                                     contact_bare);
        }
        if (rc == 0 && res->vis_s) {
            rc = mdg_roster_push_item(roster, sender_bare, &res->final_s,
                                      NULL, out);
        }
        if (rc == 0 && res->deliver && res->vis_c) {
            rc = mdg_roster_push_item(roster, contact_bare, &res->final_c,
                                      NULL, out);
        }
        if (rc == 0 && res->deliver) {
            rc = deliver_presence_to_bare(p, out, sender_bare, contact_bare);
        }
        break;
    case MDG_SUB_UNSUBSCRIBE:
        if (res->deliver) {
            rc = append_copy_to_bare(p, out, contact_bare, root, sender_bare,
                                     contact_bare);
        }
        if (rc == 0 && res->vis_c) {
            rc = mdg_roster_push_item(roster, contact_bare, &res->final_c,
                                      NULL, out);
        }
        if (rc == 0 && res->deliver && res->contact_pre_from) {
            rc = deliver_generated_unavailable(p, out, contact_bare,
                                               sender_bare);
        }
        if (rc == 0 && res->vis_s) {
            rc = mdg_roster_push_item(roster, sender_bare, &res->final_s,
                                      NULL, out);
        }
        break;
    case MDG_SUB_UNSUBSCRIBED:
        if (res->sender_pre_from) {
            rc = deliver_generated_unavailable(p, out, sender_bare,
                                               contact_bare);
        }
        if (rc == 0 && res->deliver) {
            rc = append_copy_to_bare(p, out, contact_bare, root, sender_bare,
                                     contact_bare);
        }
        if (rc == 0 && res->vis_s) {
            rc = mdg_roster_push_item(roster, sender_bare, &res->final_s,
                                      NULL, out);
        }
        if (rc == 0 && res->deliver && res->vis_c) {
            rc = mdg_roster_push_item(roster, contact_bare, &res->final_c,
                                      NULL, out);
        }
        break;
    }
    return rc;
}

static int handle_self_subscription(mdg_presence *p, const mdg_session *sender,
                                    const sp_node *root, const char *c_bare,
                                    mdg_sub_kind kind, mdg_out *out)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    mdg_presence_self_sub_result res;
    int outcome;
    int rc;

    memset(&res, 0, sizeof res);
    xmp_error_clear(&err);
    if ((MDG_NOTE_SYNC_WRITE(), xmp_write_begin(p->store, &tx, &err)) != XMP_OK || !tx) {
        if (tx) {
            xmp_rollback(tx);
        }
        return emit_store_failure(sender, root, error_from(root, sender),
                                  "self subscription begin", out);
    }
    outcome = mdg_presence_self_sub_txn(tx, sender->bare, c_bare, kind, &res,
                                        &err);
    if (outcome != MDG_PRESENCE_TXN_OK) {
        xmp_rollback(tx);
        if (outcome == MDG_PRESENCE_TXN_NOOP) {
            mdg_presence_self_sub_result_free(&res);
            return 0;
        }
        if (outcome == MDG_PRESENCE_TXN_BUDGET) {
            mdg_presence_self_sub_result_free(&res);
            return emit_presence_error(sender, root, "cancel",
                                       "resource-constraint",
                                       error_from(root, sender), out);
        }
        mdg_presence_self_sub_result_free(&res);
        return emit_store_failure(sender, root, error_from(root, sender),
                                  "self subscription", out);
    }
    if (xmp_commit(tx, &err) != XMP_OK) {
        mdg_presence_self_sub_result_free(&res);
        return emit_store_failure(sender, root, error_from(root, sender),
                                  "self subscription commit", out);
    }
    rc = mdg_presence_self_sub_output(p->roster, sender->bare, &res, out);
    mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_COMPONENT,
            "self subscription for %s (%s)", sender->bare,
            res.vis ? "changed" : "pending only");
    mdg_presence_self_sub_result_free(&res);
    return rc;
}

static int handle_subscription_pair(mdg_presence *p, const mdg_session *sender,
                                    const sp_node *root,
                                    mdg_sub_kind kind, const char *c_bare,
                                    mdg_out *out)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    mdg_presence_pair_sub_result res;
    int outcome;
    int rc;

    memset(&res, 0, sizeof res);
    xmp_error_clear(&err);
    if ((MDG_NOTE_SYNC_WRITE(), xmp_write_begin(p->store, &tx, &err)) != XMP_OK || !tx) {
        if (tx) {
            xmp_rollback(tx);
        }
        return emit_store_failure(sender, root, error_from(root, sender),
                                  "subscription write begin", out);
    }
    outcome = mdg_presence_pair_sub_txn(tx, sender->bare, c_bare, kind, &res,
                                        &err);
    if (outcome != MDG_PRESENCE_TXN_OK) {
        xmp_rollback(tx);
        if (outcome == MDG_PRESENCE_TXN_NOOP) {
            mdg_presence_pair_sub_result_free(&res);
            mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_COMPONENT,
                    "subscription stanza ignored for %s (route 0)",
                    sender->full);
            return 0;
        }
        if (outcome == MDG_PRESENCE_TXN_BUDGET) {
            mdg_presence_pair_sub_result_free(&res);
            return emit_presence_error(sender, root, "cancel",
                                       "resource-constraint",
                                       error_from(root, sender), out);
        }
        mdg_presence_pair_sub_result_free(&res);
        return emit_store_failure(sender, root, error_from(root, sender),
                                  "subscription", out);
    }
    if (xmp_commit(tx, &err) != XMP_OK) {
        mdg_presence_pair_sub_result_free(&res);
        return emit_store_failure(sender, root, error_from(root, sender),
                                  "subscription commit", out);
    }
    rc = mdg_presence_pair_sub_output(p, p->roster, sender->bare, c_bare,
                                      root, &res, out);
    if (rc == 0) {
        mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_COMPONENT,
                "subscription from %s to %s processed", sender->full,
                c_bare);
    }
    mdg_presence_pair_sub_result_free(&res);
    return rc;
}

static int handle_subscription(mdg_presence *p, const mdg_session *sender,
                               const sp_node *root, const char *type,
                               const char *raw_to, mdg_out *out)
{
    mdg_jid j;
    mdg_sub_kind kind;
    int own;
    int exists = 0;

    if (!raw_to) {
        return emit_presence_error(sender, root, "modify", "bad-request",
                                   sender->bare, out);
    }
    if (mdg_jid_parse(raw_to, &j) != MDG_JID_OK) {
        return emit_presence_error(sender, root, "modify", "jid-malformed",
                                   sender->bare, out);
    }
    if (!p->local_domain || !mdg_domain_equal(j.domain, p->local_domain)) {
        return emit_presence_error(sender, root, "cancel",
                                   "remote-server-not-found", raw_to, out);
    }
    if (!j.has_localpart) {
        mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_COMPONENT,
                "dropping subscription stanza to domain-only '%s'", raw_to);
        return 0;
    }
    if (strcmp(type, "subscribe") == 0) {
        kind = MDG_SUB_SUBSCRIBE;
    } else if (strcmp(type, "subscribed") == 0) {
        kind = MDG_SUB_SUBSCRIBED;
    } else if (strcmp(type, "unsubscribe") == 0) {
        kind = MDG_SUB_UNSUBSCRIBE;
    } else {
        kind = MDG_SUB_UNSUBSCRIBED;
    }
    own = strcmp(j.bare, sender->bare) == 0;
    if (!own) {
        if (account_exists(p, j.bare, &exists) != 0) {
            return emit_store_failure(sender, root, error_from(root, sender),
                                      "account exists", out);
        }
        if (!exists) {
            if (kind == MDG_SUB_SUBSCRIBE) {
                return emit_presence_error(sender, root, "cancel",
                                           "service-unavailable", raw_to,
                                           out);
            }
            mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_COMPONENT,
                    "dropping subscription to unknown account %s", j.bare);
            return 0;
        }
    }
    if (!p->store) {
        return emit_store_failure(sender, root, error_from(root, sender),
                                  "missing store", out);
    }
    if (!p->roster) {
        return emit_store_failure(sender, root, error_from(root, sender),
                                  "missing roster", out);
    }
    if (own) {
        return handle_self_subscription(p, sender, root, j.bare, kind, out);
    }
    return handle_subscription_pair(p, sender, root, kind, j.bare, out);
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
            return handle_directed(p, sender, root, raw_to, 0, out);
        }
        return handle_available_broadcast(p, sender, root, out);
    }
    if (strcmp(type, "unavailable") == 0) {
        if (raw_to) {
            return handle_directed(p, sender, root, raw_to, 1, out);
        }
        return handle_unavailable_broadcast(p, sender, root, out);
    }
    if (strcmp(type, "probe") == 0) {
        return handle_probe(p, sender, root, raw_to, out);
    }

    return handle_subscription(p, sender, root, type, raw_to, out);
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
            xmp_error err;

            if (read_owner_roster(p, session->bare, &items, &err) == 0) {
                roster_ok = 1;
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
    if (rc != 0) {
        entry_remove(p, session);
    }
    recipient_list_free(&rl);
    xmp_roster_items_free(&items);
    return rc;
}

/* ---- roster removal side effects --------------------------------------- */

static void remove_result_reset(mdg_presence_remove_result *r)
{
    size_t i;

    if (!r)
        return;
    xmp_roster_item_free(&r->final_sender);
    xmp_roster_item_free(&r->final_contact);
    for (i = 0; i < MDG_PRESENCE_REMOVE_STEPS; i++) {
        xmp_roster_item_free(&r->steps[i].snapshot);
    }
    memset(r, 0, sizeof *r);
}

void mdg_presence_remove_result_free(mdg_presence_remove_result *r)
{
    remove_result_reset(r);
}

static int contact_local_jid_cfg(const char *local_domain,
                                 const char *contact_jid, mdg_jid *out_jid)
{
    if (!contact_jid || !out_jid)
        return 0;
    if (mdg_jid_parse(contact_jid, out_jid) != MDG_JID_OK ||
        !out_jid->has_localpart || out_jid->has_resource)
        return 0;
    if (!local_domain || !mdg_domain_equal(out_jid->domain, local_domain))
        return 0;
    return 1;
}

static int account_exists_db(xa_db *auth_db, const char *bare, int *exists)
{
    xa_error err;
    xa_status st;

    if (!auth_db || !bare || !exists)
        return -1;
    *exists = 0;
    xa_error_clear(&err);
    st = xa_account_exists(auth_db, bare, exists, &err);
    if (st != XA_OK) {
        *exists = 0;
        return -1;
    }
    return 0;
}

int mdg_presence_remove_contact_active(mdg_presence *p,
                                       const char *sender_bare,
                                       const char *contact_bare, int *active)
{
    mdg_jid cj;
    int exists = 0;

    if (!p || !sender_bare || !contact_bare || !active)
        return -1;
    *active = 0;
    if (strcmp(contact_bare, sender_bare) == 0)
        return 0;
    if (!contact_local_jid_cfg(p->local_domain, contact_bare, &cj))
        return 0;
    if (account_exists_db(p->auth_db, cj.bare, &exists) != 0)
        return -1;
    *active = exists ? 1 : 0;
    return 0;
}

static int emit_roster_error(const mdg_session *sender, const sp_node *root,
                             const char *err_type, const char *condition,
                             mdg_out *out)
{
    sg_node *stanza = NULL;

    if (mdg_sg_iq_error(attr_id_nonempty(root), sender->bare, sender->full,
                        err_type, condition, root, &stanza) != MDG_SG_OK ||
        !stanza) {
        mdg_sg_free(stanza);
        return -1;
    }
    if (mdg_out_add(out, sender->conn, stanza) != 0) {
        mdg_sg_free(stanza);
        mdg_out_free(out);
        return -1;
    }
    return 0;
}

static int apply_remove_step(xmp_txn *tx, const char *contact,
                             const char *sender_bare, mdg_sub_kind kind,
                             mdg_sub_state *state_c,
                             mdg_presence_remove_step *step, xmp_error *err)
{
    mdg_sub_state target;
    mdg_sub_in_result in;
    int changed;
    int vis;

    step->ran = 1;
    step->delivered = 0;
    step->vis = 0;
    step->pre_from = state_c->bits.from ? 1 : 0;
    in = mdg_sub_inbound(kind, state_c->bits);
    step->delivered = in.deliver;
    target = *state_c;
    target.bits = in.state;
    changed = state_c->bits.to != target.bits.to ||
              state_c->bits.from != target.bits.from ||
              state_c->bits.ask != target.bits.ask ||
              state_c->bits.pending_in != target.bits.pending_in;
    if (!changed) {
        return 0;
    }
    vis = sub_visible_changed(state_c, &target);
    step->vis = vis;
    if (apply_sub_state(tx, contact, sender_bare, state_c, &target,
                        vis ? &step->snapshot : NULL, err) != 0) {
        return -1;
    }
    *state_c = target;
    return 0;
}

static int remove_fail(mdg_presence_remove_result *out, int outcome)
{
    remove_result_reset(out);
    if (out)
        out->outcome = (uint32_t)outcome;
    return outcome;
}

int mdg_presence_remove_tx_prechecked(xmp_txn *tx, int contact_active,
                                      const char *sender_bare,
                                      const char *contact_bare,
                                      mdg_presence_remove_result *out,
                                      xmp_error *err)
{
    mdg_sub_state state_s;
    mdg_sub_state state_c;
    xmp_roster_item item_s;
    xmp_roster_item item_c;
    bool removed = false;
    bool pending_removed = false;
    int fits = -1;

    if (!out)
        return MDG_PRESENCE_TXN_STORE_ERROR;
    memset(out, 0, sizeof *out);
    if (!tx || !sender_bare || !contact_bare)
        return remove_fail(out, MDG_PRESENCE_TXN_STORE_ERROR);
    memset(&state_s, 0, sizeof state_s);
    memset(&state_c, 0, sizeof state_c);
    memset(&item_s, 0, sizeof item_s);
    memset(&item_c, 0, sizeof item_c);
    if (load_sub_state(tx, sender_bare, contact_bare, &state_s, &item_s,
                       err) != 0) {
        return remove_fail(out, MDG_PRESENCE_TXN_STORE_ERROR);
    }
    xmp_roster_item_free(&item_s);
    if (!state_s.present)
        return remove_fail(out, MDG_PRESENCE_TXN_ITEM_NOT_FOUND);
    if (contact_active) {
        if (load_sub_state(tx, contact_bare, sender_bare, &state_c, &item_c,
                           err) != 0) {
            return remove_fail(out, MDG_PRESENCE_TXN_STORE_ERROR);
        }
        xmp_roster_item_free(&item_c);
    }
    if (xmp_roster_remove(tx, sender_bare, contact_bare, &removed, err) !=
        XMP_OK) {
        return remove_fail(out, MDG_PRESENCE_TXN_STORE_ERROR);
    }
    if (!removed)
        return remove_fail(out, MDG_PRESENCE_TXN_ITEM_NOT_FOUND);
    if (state_s.bits.pending_in) {
        if (xmp_roster_pending_remove(tx, sender_bare, contact_bare,
                                      &pending_removed, err) != XMP_OK) {
            return remove_fail(out, MDG_PRESENCE_TXN_STORE_ERROR);
        }
    }
    out->contact_active = contact_active ? 1 : 0;
    if (contact_active) {
        if (state_s.bits.to &&
            apply_remove_step(tx, contact_bare, sender_bare,
                              MDG_SUB_UNSUBSCRIBE, &state_c,
                              &out->steps[0], err) != 0) {
            return remove_fail(out, MDG_PRESENCE_TXN_STORE_ERROR);
        }
        if (state_s.bits.ask &&
            apply_remove_step(tx, contact_bare, sender_bare,
                              MDG_SUB_UNSUBSCRIBE, &state_c,
                              &out->steps[1], err) != 0) {
            return remove_fail(out, MDG_PRESENCE_TXN_STORE_ERROR);
        }
        if (state_s.bits.from &&
            apply_remove_step(tx, contact_bare, sender_bare,
                              MDG_SUB_UNSUBSCRIBED, &state_c,
                              &out->steps[2], err) != 0) {
            return remove_fail(out, MDG_PRESENCE_TXN_STORE_ERROR);
        }
        if (state_s.bits.pending_in &&
            apply_remove_step(tx, contact_bare, sender_bare,
                              MDG_SUB_UNSUBSCRIBED, &state_c,
                              &out->steps[3], err) != 0) {
            return remove_fail(out, MDG_PRESENCE_TXN_STORE_ERROR);
        }
        {
            xmp_roster_item item;
            bool found = false;

            memset(&item, 0, sizeof item);
            if (xmp_roster_get(tx, contact_bare, sender_bare, &item, &found,
                               err) != XMP_OK) {
                xmp_roster_item_free(&item);
                return remove_fail(out, MDG_PRESENCE_TXN_STORE_ERROR);
            }
            if (found)
                out->final_contact = item;
            fits = measure_owner(contact_bare, tx,
                                 found ? &out->final_contact : NULL, err);
            if (fits != 1) {
                remove_result_reset(out);
                out->outcome = fits == 0 ? MDG_PRESENCE_TXN_BUDGET
                                         : MDG_PRESENCE_TXN_STORE_ERROR;
                return (int)out->outcome;
            }
        }
    }
    out->outcome = MDG_PRESENCE_TXN_OK;
    return MDG_PRESENCE_TXN_OK;
}

int mdg_presence_remove_tx(xmp_txn *tx, xa_db *auth_db,
                           const char *local_domain,
                           const char *sender_bare, const char *contact_bare,
                           mdg_presence_remove_result *out, xmp_error *err)
{
    mdg_jid cj;
    int active = 0;
    int exists = 0;

    if (!out)
        return MDG_PRESENCE_TXN_STORE_ERROR;
    memset(out, 0, sizeof *out);
    if (!tx || !sender_bare || !contact_bare)
        return remove_fail(out, MDG_PRESENCE_TXN_STORE_ERROR);
    if (strcmp(contact_bare, sender_bare) != 0 &&
        contact_local_jid_cfg(local_domain, contact_bare, &cj)) {
        if (account_exists_db(auth_db, cj.bare, &exists) != 0)
            return remove_fail(out, MDG_PRESENCE_TXN_STORE_ERROR);
        if (exists)
            active = 1;
    }
    return mdg_presence_remove_tx_prechecked(tx, active, sender_bare,
                                             contact_bare, out, err);
}

int mdg_presence_remove_txn(xmp_persistence *store, xa_db *auth_db,
                            const char *local_domain,
                            const char *sender_bare, const char *contact_bare,
                            mdg_presence_remove_result *out, xmp_error *err)
{
    xmp_txn *tx = NULL;
    int outcome;

    if (!out)
        return MDG_PRESENCE_TXN_STORE_ERROR;
    memset(out, 0, sizeof *out);
    if (!store || !sender_bare || !contact_bare)
        return remove_fail(out, MDG_PRESENCE_TXN_STORE_ERROR);
    if (err)
        xmp_error_clear(err);
    if ((MDG_NOTE_SYNC_WRITE(), xmp_write_begin(store, &tx, err)) != XMP_OK || !tx) {
        if (tx)
            xmp_rollback(tx);
        return remove_fail(out, MDG_PRESENCE_TXN_STORE_ERROR);
    }
    outcome = mdg_presence_remove_tx(tx, auth_db, local_domain, sender_bare,
                                     contact_bare, out, err);
    if (outcome != MDG_PRESENCE_TXN_OK) {
        xmp_rollback(tx);
        return outcome;
    }
    if (xmp_commit(tx, err) != XMP_OK)
        return remove_fail(out, MDG_PRESENCE_TXN_STORE_ERROR);
    return MDG_PRESENCE_TXN_OK;
}

int mdg_presence_remove_output(mdg_presence *p, mdg_roster *roster,
                               const char *sender_bare, const char *sender_full,
                               const char *contact_bare, const sp_node *root,
                               mdg_conn_token result_conn,
                               const mdg_presence_remove_result *res,
                               mdg_out *out)
{
    sg_node *result;
    int rc = 0;

    if (!res || res->outcome != MDG_PRESENCE_TXN_OK)
        return 0;
    if (!p || !roster || !sender_bare || !sender_full || !contact_bare ||
        !root || !out)
        return -1;
    result = mdg_roster_build_result(attr_id_nonempty(root), sender_bare,
                                     sender_full, NULL);
    if (!result)
        return -1;
    if (mdg_out_add(out, result_conn, result) != 0) {
        mdg_sg_free(result);
        return -1;
    }
    if (mdg_roster_push_item(roster, sender_bare, NULL, contact_bare,
                             out) != 0) {
        return -1;
    }
    if (res->contact_active) {
        size_t i;

        for (i = 0; i < 2 && rc == 0; i++) {
            const mdg_presence_remove_step *step = &res->steps[i];

            if (!step->ran)
                continue;
            if (step->delivered) {
                rc = deliver_generated_simple(p, out, "unsubscribe",
                                              sender_bare, contact_bare);
            }
            if (rc == 0 && step->vis) {
                rc = mdg_roster_push_item(roster, contact_bare,
                                          &step->snapshot, NULL, out);
            }
            if (rc == 0 && step->pre_from) {
                rc = deliver_generated_unavailable(p, out, contact_bare,
                                                   sender_bare);
            }
        }
        if (rc == 0 && res->steps[2].ran) {
            const mdg_presence_remove_step *step = &res->steps[2];

            rc = deliver_generated_unavailable(p, out, sender_bare,
                                               contact_bare);
            if (rc == 0 && step->delivered) {
                rc = deliver_generated_simple(p, out, "unsubscribed",
                                              sender_bare, contact_bare);
            }
            if (rc == 0 && step->vis) {
                rc = mdg_roster_push_item(roster, contact_bare,
                                          &step->snapshot, NULL, out);
            }
        }
        if (rc == 0 && res->steps[3].ran) {
            const mdg_presence_remove_step *step = &res->steps[3];

            if (step->delivered) {
                rc = deliver_generated_simple(p, out, "unsubscribed",
                                              sender_bare, contact_bare);
            }
            if (rc == 0 && step->vis) {
                rc = mdg_roster_push_item(roster, contact_bare,
                                          &step->snapshot, NULL, out);
            }
        }
    }
    return rc;
}

int mdg_presence_roster_remove(mdg_presence *p, mdg_roster *roster,
                               const mdg_session *sender, const sp_node *root,
                               const char *canonical_contact, mdg_out *out)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    mdg_presence_remove_result res;
    int outcome;
    int rc;

    if (!p || !roster || !sender || !root || !canonical_contact || !out) {
        return -1;
    }
    memset(&res, 0, sizeof res);
    if (!p->store) {
        mdg_log(MDG_LOG_ERROR, MDG_PRESENCE_COMPONENT,
                "roster removal missing store for %s", sender->full);
        return emit_roster_error(sender, root, "wait",
                                 "internal-server-error", out);
    }
    xmp_error_clear(&err);
    if ((MDG_NOTE_SYNC_WRITE(), xmp_write_begin(p->store, &tx, &err)) != XMP_OK || !tx) {
        mdg_log(MDG_LOG_ERROR, MDG_PRESENCE_COMPONENT,
                "roster removal write begin failed for %s", sender->full);
        if (tx)
            xmp_rollback(tx);
        return emit_roster_error(sender, root, "wait",
                                 "internal-server-error", out);
    }
    outcome = mdg_presence_remove_tx(tx, p->auth_db, p->local_domain,
                                     sender->bare, canonical_contact, &res,
                                     &err);
    if (outcome != MDG_PRESENCE_TXN_OK) {
        xmp_rollback(tx);
        if (outcome == MDG_PRESENCE_TXN_ITEM_NOT_FOUND) {
            mdg_presence_remove_result_free(&res);
            return emit_roster_error(sender, root, "cancel",
                                     "item-not-found", out);
        }
        if (outcome == MDG_PRESENCE_TXN_BUDGET) {
            mdg_log(MDG_LOG_ERROR, MDG_PRESENCE_COMPONENT,
                    "roster removal side effects exceed budget for %s",
                    canonical_contact);
        } else {
            mdg_log(MDG_LOG_ERROR, MDG_PRESENCE_COMPONENT,
                    "roster removal side effects failed for %s",
                    canonical_contact);
        }
        mdg_presence_remove_result_free(&res);
        return emit_roster_error(sender, root, "wait",
                                 "internal-server-error", out);
    }
    if (xmp_commit(tx, &err) != XMP_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_PRESENCE_COMPONENT,
                "roster removal commit failed for %s", canonical_contact);
        mdg_presence_remove_result_free(&res);
        return emit_roster_error(sender, root, "wait",
                                 "internal-server-error", out);
    }
    rc = mdg_presence_remove_output(p, roster, sender->bare, sender->full,
                                    canonical_contact, root, sender->conn,
                                    &res, out);
    mdg_presence_remove_result_free(&res);
    if (rc != 0) {
        mdg_out_free(out);
        return -1;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_COMPONENT,
            "removed roster item %s for %s", canonical_contact, sender->bare);
    return 0;
}

int mdg_presence_prepare_async(mdg_presence *p, const mdg_session *sender,
                               const sp_node *root,
                               mdg_presence_async_prep *out)
{
    const char *type;
    const char *from_attr;
    const char *raw_to;
    mdg_jid fj;
    sg_node *probe = NULL;
    int measure;
    int kind;

    if (!p || !sender || !root || !out)
        return 0;
    memset(out, 0, sizeof *out);
    type = mdg_sp_attr(root, "type");
    if (!type || strcmp(type, "error") == 0 || !type_is_known(type))
        return 0;
    from_attr = mdg_sp_attr(root, "from");
    if (from_attr) {
        if (mdg_jid_parse(from_attr, &fj) != MDG_JID_OK ||
            !fj.has_resource || strcmp(fj.full, sender->full) != 0)
            return 0;
    }
    raw_to = raw_to_nonempty(root);
    if (mdg_sg_copy_with(root, sender->full, raw_to, &probe) != MDG_SG_OK ||
        !probe) {
        mdg_sg_free(probe);
        return 0;
    }
    measure = mdg_sg_measure(probe, MDG_PRESENCE_XML_MAX);
    mdg_sg_free(probe);
    if (measure != 1)
        return 0;
    if (strcmp(type, "subscribe") == 0) {
        kind = MDG_SUB_SUBSCRIBE;
    } else if (strcmp(type, "subscribed") == 0) {
        kind = MDG_SUB_SUBSCRIBED;
    } else if (strcmp(type, "unsubscribe") == 0) {
        kind = MDG_SUB_UNSUBSCRIBE;
    } else if (strcmp(type, "unsubscribed") == 0) {
        kind = MDG_SUB_UNSUBSCRIBED;
    } else if (strcmp(type, "probe") == 0) {
        mdg_jid j;
        int own;
        int exists = 0;
        int authorized = 0;
        xmp_txn *tx = NULL;
        xmp_error err;
        xmp_roster_item item;
        bool found = false;

        if (!raw_to || mdg_jid_parse(raw_to, &j) != MDG_JID_OK)
            return 0;
        if (!p->local_domain || !mdg_domain_equal(j.domain, p->local_domain))
            return 0;
        if (!j.has_localpart)
            return 0;
        own = strcmp(j.bare, sender->bare) == 0;
        if (!own) {
            if (account_exists(p, j.bare, &exists) != 0 || !exists)
                return 0;
        }
        if (!p->store)
            return 0;
        memset(&item, 0, sizeof item);
        xmp_error_clear(&err);
        if (xmp_read_begin(p->store, &tx, &err) != XMP_OK || !tx) {
            if (tx)
                xmp_rollback(tx);
            return 0;
        }
        if (xmp_roster_get(tx, j.bare, sender->bare, &item, &found, &err) !=
            XMP_OK) {
            xmp_roster_item_free(&item);
            xmp_rollback(tx);
            return 0;
        }
        authorized = found && sub_has_from(item.subscription);
        if (!authorized && j.has_resource &&
            full_directed_authorized(p, sender, j.full))
            authorized = 1;
        xmp_rollback(tx);
        xmp_roster_item_free(&item);
        if (authorized)
            return 0;
        if (!p->roster || !p->store)
            return 0;
        {
            mdg_sub_state st;
            mdg_sub_in_result in;
            xmp_roster_item loaded;
            bool deliver;

            memset(&st, 0, sizeof st);
            memset(&loaded, 0, sizeof loaded);
            tx = NULL;
            xmp_error_clear(&err);
            if (xmp_read_begin(p->store, &tx, &err) != XMP_OK || !tx) {
                if (tx)
                    xmp_rollback(tx);
                return 0;
            }
            if (load_sub_state(tx, sender->bare, j.bare, &st, &loaded,
                               &err) != 0) {
                xmp_roster_item_free(&loaded);
                xmp_rollback(tx);
                return 0;
            }
            xmp_roster_item_free(&loaded);
            xmp_rollback(tx);
            in = mdg_sub_inbound(MDG_SUB_UNSUBSCRIBED, st.bits);
            deliver = in.deliver != 0;
            if (!deliver)
                return 0;
        }
        out->op = MDG_PRESENCE_OP_DENIED_PROBE;
        out->kind = 0;
        memcpy(out->sender_bare, sender->bare, strlen(sender->bare) + 1u);
        memcpy(out->contact_bare, j.bare, strlen(j.bare) + 1u);
        out->root_id = attr_id_nonempty(root);
        return 1;
    } else {
        return 0;
    }

    {
        mdg_jid j;
        int own;
        int exists = 0;

        if (!raw_to || mdg_jid_parse(raw_to, &j) != MDG_JID_OK)
            return 0;
        if (!p->local_domain || !mdg_domain_equal(j.domain, p->local_domain))
            return 0;
        if (!j.has_localpart)
            return 0;
        own = strcmp(j.bare, sender->bare) == 0;
        if (!own) {
            if (account_exists(p, j.bare, &exists) != 0 || !exists)
                return 0;
        }
        if (!p->store || !p->roster)
            return 0;
        out->op = own ? MDG_PRESENCE_OP_SELF_SUB : MDG_PRESENCE_OP_PAIR_SUB;
        out->kind = (uint32_t)kind;
        memcpy(out->sender_bare, sender->bare, strlen(sender->bare) + 1u);
        memcpy(out->contact_bare, j.bare, strlen(j.bare) + 1u);
        out->root_id = attr_id_nonempty(root);
        return 1;
    }
}
