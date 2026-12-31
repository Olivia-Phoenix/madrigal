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

struct mdg_state_owner {
    uint32_t worker_count;
    mdg_worker *workers[MDG_DELIVERY_MAX_WORKERS];
    void *conn_table; /* conn_id bytes -> mdg_state_conn_entry */
    xp_io *loop;
    mdg_state_event_fn on_event;
    void *ctx;
    xp_mutex stop_mu;
    int stop_requested;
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
    if (!owner)
        return;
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
                if (owner->on_event)
                    owner->on_event(owner->ctx, owner, w, msg);
            }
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
        mdg_state_owner_drain(owner);
        if (state_owner_stop_requested(owner)) {
            xp_io_stop(owner->loop);
            break;
        }
        if (xp_io_stopped(owner->loop))
            break;
        if (xp_io_run(owner->loop, -1, state_owner_on_completion, owner) !=
            0) {
            rc = -1;
            break;
        }
    }
    mdg_state_owner_drain(owner);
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
            if (!owner->workers[w] ||
                mdg_worker_post_delivery(owner->workers[w], batch.shared,
                                         batch.slices[w].items_off,
                                         batch.slices[w].items_count) != 0)
                rc = -1;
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
