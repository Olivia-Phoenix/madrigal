#include "mdg_state_owner.h"

#include "mdg_log.h"
#include "op_hashtable.h"
#include "xmpp_io.h"
#include "xmpp_platform.h"

#include <stdlib.h>
#include <string.h>

#define MDG_STATE_OWNER_COMPONENT "mdg_state"

typedef struct mdg_state_conn_entry {
    uint32_t worker;
    uint32_t reserved;
    void *user;
} mdg_state_conn_entry;

typedef struct mdg_state_pending_delivery {
    rq_shared *shared;
    uint32_t items_off;
    uint32_t items_count;
    struct mdg_state_pending_delivery *next;
} mdg_state_pending_delivery;

struct mdg_state_owner {
    uint32_t worker_count;
    mdg_worker *workers[MDG_DELIVERY_MAX_WORKERS];
    void *conn_table; /* conn_id bytes -> mdg_state_conn_entry */
    mdg_state_pending_delivery *pending_head[MDG_DELIVERY_MAX_WORKERS];
    mdg_state_pending_delivery *pending_tail[MDG_DELIVERY_MAX_WORKERS];
    size_t pending_items[MDG_DELIVERY_MAX_WORKERS];
    size_t pending_total;
    xp_io *loop;
    mdg_state_event_fn on_event;
    void *ctx;
    mdg_state_tick_fn tick;
    void *tick_ctx;
    unsigned tick_ms;
    xp_mutex stop_mu;
    int stop_requested;
    rq_arena *event_arena; /* temporary ownership during on_event */
};

static void state_owner_on_completion(void *user, const xp_io_completion *cpl)
{
    (void)user;
    (void)cpl;
}

static int state_owner_stop_requested(mdg_state_owner *owner)
{
    int stop;

    xp_mutex_lock(&owner->stop_mu);
    stop = owner->stop_requested;
    xp_mutex_unlock(&owner->stop_mu);
    return stop;
}

mdg_state_owner *mdg_state_owner_create(uint32_t worker_count,
                                        mdg_state_event_fn on_event,
                                        void *ctx)
{
    mdg_state_owner *owner;

    if (worker_count == 0 || worker_count > MDG_DELIVERY_MAX_WORKERS)
        return NULL;
    owner = (mdg_state_owner *)calloc(1, sizeof *owner);
    if (!owner)
        return NULL;
    owner->worker_count = worker_count;
    owner->on_event = on_event;
    owner->ctx = ctx;
    xp_mutex_init(&owner->stop_mu);
    owner->loop = xp_io_create();
    if (!owner->loop) {
        xp_mutex_destroy(&owner->stop_mu);
        free(owner);
        return NULL;
    }
    owner->conn_table = op_hashtable_create();
    if (!owner->conn_table) {
        xp_io_destroy(owner->loop);
        xp_mutex_destroy(&owner->stop_mu);
        free(owner);
        return NULL;
    }
    return owner;
}

void mdg_state_owner_destroy(mdg_state_owner *owner)
{
    uint32_t w;

    if (!owner)
        return;
    for (w = 0; w < owner->worker_count; w++) {
        mdg_state_pending_delivery *p = owner->pending_head[w];

        while (p) {
            mdg_state_pending_delivery *next = p->next;

            if (p->shared)
                rq_shared_release(p->shared);
            free(p);
            p = next;
        }
        owner->pending_head[w] = NULL;
        owner->pending_tail[w] = NULL;
        owner->pending_items[w] = 0;
    }
    owner->pending_total = 0;
    if (owner->conn_table)
        op_hashtable_destroy(owner->conn_table);
    if (owner->loop)
        xp_io_destroy(owner->loop);
    xp_mutex_destroy(&owner->stop_mu);
    free(owner);
}

xp_io *mdg_state_owner_loop(const mdg_state_owner *owner)
{
    return owner ? owner->loop : NULL;
}

int mdg_state_owner_install_stop_handler(mdg_state_owner *owner)
{
    if (!owner || !owner->loop)
        return -1;
    return xp_io_install_stop_handler(owner->loop);
}

int mdg_state_owner_add_worker(mdg_state_owner *owner, uint32_t index,
                               mdg_worker *worker)
{
    if (!owner || !worker || index >= owner->worker_count ||
        mdg_worker_index(worker) != index || owner->workers[index])
        return -1;
    owner->workers[index] = worker;
    return 0;
}

rq_arena *mdg_state_owner_take_event_arena(mdg_state_owner *owner)
{
    rq_arena *arena;

    if (!owner)
        return NULL;
    arena = owner->event_arena;
    owner->event_arena = NULL;
    return arena;
}

void mdg_state_owner_drain(mdg_state_owner *owner)
{
    uint32_t w;

    if (!owner)
        return;
    for (w = 0; w < owner->worker_count; w++) {
        mdg_worker *worker = owner->workers[w];
        rq_arena *arena;

        if (!worker)
            continue;
        while ((arena = mdg_worker_take_state_arena(worker)) != NULL) {
            mdg_wm *msg = (mdg_wm *)rq_root(arena);

            if (msg &&
                mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK) {
                if (owner->on_event) {
                    owner->event_arena = arena;
                    owner->on_event(owner->ctx, owner, w, msg);
                    arena = owner->event_arena;
                    owner->event_arena = NULL;
                }
            }
            if (arena)
                rq_arena_destroy(arena);
        }
    }
}

int mdg_state_owner_run(mdg_state_owner *owner)
{
    int rc = 0;

    if (!owner || !owner->loop)
        return -1;
    for (;;) {
        int timeout = -1;

        mdg_state_owner_drain(owner);
        (void)mdg_state_owner_flush_pending(owner);
        if (owner->tick)
            owner->tick(owner->tick_ctx, owner);
        if (state_owner_stop_requested(owner)) {
            xp_io_stop(owner->loop);
            break;
        }
        if (xp_io_stopped(owner->loop))
            break;
        if (owner->tick_ms > 0)
            timeout = (int)owner->tick_ms;
        if (mdg_state_owner_has_pending(owner) &&
            (timeout < 0 || timeout > 2))
            timeout = 2;
        if (xp_io_run(owner->loop, timeout, state_owner_on_completion,
                      owner) != 0) {
            rc = -1;
            break;
        }
    }
    mdg_state_owner_drain(owner);
    (void)mdg_state_owner_flush_pending(owner);
    return rc;
}

void mdg_state_owner_request_stop(mdg_state_owner *owner)
{
    if (!owner || !owner->loop)
        return;
    xp_mutex_lock(&owner->stop_mu);
    owner->stop_requested = 1;
    xp_mutex_unlock(&owner->stop_mu);
    xp_io_wake(owner->loop);
}

int mdg_state_owner_send_delivery(mdg_state_owner *owner,
                                  uint32_t worker_index, rq_shared *shared,
                                  uint32_t items_off, uint32_t items_count)
{
    if (!owner || worker_index >= owner->worker_count ||
        !owner->workers[worker_index])
        return -1;
    return mdg_worker_post_delivery(owner->workers[worker_index], shared,
                                    items_off, items_count);
}

int mdg_state_owner_send_close(mdg_state_owner *owner, uint32_t worker_index,
                               mdg_conn_id conn_id,
                               mdg_wm_close_reason reason)
{
    if (!owner || worker_index >= owner->worker_count ||
        !owner->workers[worker_index])
        return -1;
    return mdg_worker_post_close(owner->workers[worker_index], conn_id,
                                 reason);
}

int mdg_state_owner_broadcast_stop(mdg_state_owner *owner,
                                   mdg_wm_stop_reason reason)
{
    int rc = 0;
    uint32_t w;

    if (!owner)
        return -1;
    for (w = 0; w < owner->worker_count; w++) {
        if (!owner->workers[w])
            continue;
        if (mdg_worker_post_stop(owner->workers[w], reason) != 0)
            rc = -1;
    }
    return rc;
}

static int pending_enqueue(mdg_state_owner *owner, uint32_t worker,
                           rq_shared *shared, uint32_t items_off,
                           uint32_t items_count)
{
    mdg_state_pending_delivery *node;

    if (!owner || worker >= owner->worker_count || !owner->workers[worker] ||
        !shared)
        return -1;
    node = (mdg_state_pending_delivery *)malloc(sizeof *node);
    if (!node)
        return -1;
    node->shared = shared;
    node->items_off = items_off;
    node->items_count = items_count;
    node->next = NULL;
    rq_shared_retain(shared);
    if (owner->pending_tail[worker])
        owner->pending_tail[worker]->next = node;
    else
        owner->pending_head[worker] = node;
    owner->pending_tail[worker] = node;
    owner->pending_items[worker] += items_count;
    owner->pending_total++;
    return 0;
}

static void pending_pop(mdg_state_owner *owner, uint32_t worker)
{
    mdg_state_pending_delivery *head = owner->pending_head[worker];

    if (!head)
        return;
    owner->pending_head[worker] = head->next;
    if (!owner->pending_head[worker])
        owner->pending_tail[worker] = NULL;
    if (owner->pending_items[worker] >= head->items_count)
        owner->pending_items[worker] -= head->items_count;
    else
        owner->pending_items[worker] = 0;
    if (owner->pending_total > 0)
        owner->pending_total--;
    if (head->shared)
        rq_shared_release(head->shared);
    free(head);
}

static void state_owner_flush_worker(mdg_state_owner *owner, uint32_t worker)
{
    mdg_worker *w;

    if (!owner || worker >= owner->worker_count)
        return;
    w = owner->workers[worker];
    while (owner->pending_head[worker]) {
        mdg_state_pending_delivery *head = owner->pending_head[worker];

        if (!w)
            break;
        if (mdg_worker_post_delivery(w, head->shared, head->items_off,
                                     head->items_count) != 0)
            break;
        pending_pop(owner, worker);
    }
}

int mdg_state_owner_flush_pending(mdg_state_owner *owner)
{
    uint32_t w;

    if (!owner)
        return -1;
    for (w = 0; w < owner->worker_count; w++)
        state_owner_flush_worker(owner, w);
    return owner->pending_total == 0 ? 0 : -1;
}

size_t mdg_state_owner_pending_items(const mdg_state_owner *owner,
                                     uint32_t worker_index)
{
    if (!owner || worker_index >= owner->worker_count)
        return 0;
    return owner->pending_items[worker_index];
}

int mdg_state_owner_has_pending(const mdg_state_owner *owner)
{
    return owner && owner->pending_total != 0;
}

void mdg_state_owner_set_tick(mdg_state_owner *owner, mdg_state_tick_fn tick,
                              void *ctx)
{
    if (!owner)
        return;
    owner->tick = tick;
    owner->tick_ctx = ctx;
}

void mdg_state_owner_set_tick_ms(mdg_state_owner *owner, unsigned tick_ms)
{
    if (!owner)
        return;
    owner->tick_ms = tick_ms;
}

int mdg_state_owner_queue_out(mdg_state_owner *owner, const mdg_out *out,
                              mdg_delivery_route_fn route, void *ctx)
{
    mdg_delivery_batch batch;
    uint32_t w;
    int rc = 0;

    if (!owner || !out || !route || owner->worker_count == 0)
        return -1;
    if (mdg_delivery_batch_build(out, owner->worker_count, route, ctx,
                                 &batch) != 0)
        return -1;
    if (batch.shared) {
        for (w = 0; w < owner->worker_count; w++) {
            if (batch.slices[w].items_count == 0)
                continue;
            if (pending_enqueue(owner, w, batch.shared,
                                batch.slices[w].items_off,
                                batch.slices[w].items_count) != 0) {
                rc = -1;
                continue;
            }
            state_owner_flush_worker(owner, w);
        }
    }
    mdg_delivery_batch_release(&batch);
    return rc;
}

int mdg_state_owner_conn_register(mdg_state_owner *owner,
                                  uint32_t worker_index, mdg_conn_id conn,
                                  void *user)
{
    mdg_state_conn_entry entry;

    if (!owner || !owner->conn_table || worker_index >= owner->worker_count ||
        !owner->workers[worker_index] || conn == MDG_WM_CONN_NONE)
        return -1;
    memset(&entry, 0, sizeof entry);
    entry.worker = worker_index;
    entry.user = user;
    return op_hashtable_add_b(owner->conn_table, &conn, sizeof conn, &entry,
                              sizeof entry) == 0
               ? 0
               : -1;
}

int mdg_state_owner_conn_set_user(mdg_state_owner *owner, mdg_conn_id conn,
                                  void *user)
{
    mdg_state_conn_entry entry;

    if (!owner || !owner->conn_table || conn == MDG_WM_CONN_NONE)
        return -1;
    if (mdg_state_owner_conn_lookup(owner, conn, &entry.worker, &entry.user) !=
        0)
        return -1;
    entry.reserved = 0;
    entry.user = user;
    return op_hashtable_add_b(owner->conn_table, &conn, sizeof conn, &entry,
                              sizeof entry) == 0
               ? 0
               : -1;
}

int mdg_state_owner_conn_unregister(mdg_state_owner *owner, mdg_conn_id conn)
{
    if (!owner || !owner->conn_table || conn == MDG_WM_CONN_NONE)
        return -1;
    return op_hashtable_del_b(owner->conn_table, &conn, sizeof conn) == 0 ? 0
                                                                         : -1;
}

int mdg_state_owner_conn_lookup(const mdg_state_owner *owner, mdg_conn_id conn,
                                uint32_t *worker_out, void **user_out)
{
    void *value;
    size_t vallen = 0;
    mdg_state_conn_entry entry;

    if (worker_out)
        *worker_out = 0;
    if (user_out)
        *user_out = NULL;
    if (!owner || !owner->conn_table || conn == MDG_WM_CONN_NONE)
        return -1;
    value = op_hashtable_get_key_b(owner->conn_table, &conn, sizeof conn,
                                   &vallen);
    if (!value || vallen != sizeof entry)
        return -1;
    memcpy(&entry, value, sizeof entry);
    if (worker_out)
        *worker_out = entry.worker;
    if (user_out)
        *user_out = entry.user;
    return 0;
}

typedef struct mdg_state_visit_ctx {
    mdg_state_conn_visit_fn fn;
    void *ctx;
} mdg_state_visit_ctx;

static int conn_visit_cb(void *pass, void *key, size_t key_len, void *val,
                         size_t val_len)
{
    mdg_state_visit_ctx *vc = (mdg_state_visit_ctx *)pass;
    mdg_state_conn_entry entry;
    mdg_conn_id conn;

    if (!vc || !vc->fn || key_len != sizeof conn ||
        val_len != sizeof entry)
        return 0;
    memcpy(&conn, key, sizeof conn);
    memcpy(&entry, val, sizeof entry);
    return vc->fn(vc->ctx, conn, entry.worker, entry.user);
}

int mdg_state_owner_visit_conns(const mdg_state_owner *owner,
                                mdg_state_conn_visit_fn fn, void *ctx)
{
    mdg_state_visit_ctx vc;

    if (!owner || !owner->conn_table || !fn)
        return -1;
    vc.fn = fn;
    vc.ctx = ctx;
    return op_hashtable_foreachpair(owner->conn_table, &vc,
                                    conn_visit_cb) == 0
               ? 0
               : -1;
}

int mdg_state_owner_route_token(void *ctx, mdg_conn_token token,
                                mdg_conn_id *conn_out, uint32_t *worker_out)
{
    mdg_state_owner *owner = (mdg_state_owner *)ctx;
    mdg_conn_id conn = (mdg_conn_id)(uintptr_t)token;
    uint32_t worker = 0;

    if (conn_out)
        *conn_out = MDG_WM_CONN_NONE;
    if (worker_out)
        *worker_out = 0;
    if (!owner || !conn_out || !worker_out || conn == MDG_WM_CONN_NONE)
        return 0;
    if (mdg_state_owner_conn_lookup(owner, conn, &worker, NULL) != 0)
        return 0;
    if (worker >= owner->worker_count || !owner->workers[worker])
        return 0;
    *conn_out = conn;
    *worker_out = worker;
    return 1;
}

int mdg_state_owner_queue_out_routed(mdg_state_owner *owner,
                                     const mdg_out *out)
{
    return mdg_state_owner_queue_out(owner, out,
                                     mdg_state_owner_route_token, owner);
}

int mdg_state_owner_queue_stanza_routed(mdg_state_owner *owner,
                                        mdg_conn_token token,
                                        const sg_node *stanza)
{
    mdg_out_item item;
    mdg_out view;

    if (!owner || !token || !stanza)
        return -1;
    /* Single-item stack list; the batch builder deep-copies the tree, so the
     * original tree stays caller-owned. */
    item.conn = token;
    item.stanza = (sg_node *)stanza;
    memset(&view, 0, sizeof view);
    view.items = &item;
    view.count = 1;
    view.cap = 1;
    view.mode = MDG_OUT_HEAP;
    return mdg_state_owner_queue_out(owner, &view,
                                     mdg_state_owner_route_token, owner);
}
