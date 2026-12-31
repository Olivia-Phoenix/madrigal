#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#else
#include <unistd.h>
#endif

#include "mdg_worker.h"

#include "mdg_delivery.h"
#include "mdg_log.h"
#include "mdg_stanza.h"
#include "mdg_thread.h"
#include "xmpp_io.h"
#include "xmpp_platform.h"

#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define MDG_WORKER_SOCK_INVALID INVALID_SOCKET
#else
#define MDG_WORKER_SOCK_INVALID (-1)
#endif

#define MDG_WORKER_COMPONENT "mdg_worker"
#define MDG_WORKER_RX_CAP 4096u

typedef struct mdg_worker_conn {
    mdg_conn_id id;
    mdg_worker *worker;
    xp_stream *stream;
    unsigned char *rx_buf;
    int adopt_pending;
    int closing;
    mdg_wm_close_reason close_reason;
    struct mdg_worker_conn *next;
} mdg_worker_conn;

struct mdg_worker {
    uint32_t index;
    xp_io *loop;
    xp_io *state_loop;
    rq_ring open_ring;  /* acceptor -> worker */
    rq_ring ctl_ring;   /* state owner -> worker */
    rq_ring state_ring; /* worker -> state owner */
    int rings_inited;
    mdg_thread_handle thread;
    int started;
    int joined;
    int stopping;
    mdg_worker_conn *conns;
    size_t conn_count;
    mdg_worker_delivery_fn deliver;
    void *deliver_ctx;
    xp_mutex stats_mu;
    mdg_worker_stats stats;
};

static void worker_sock_close(intptr_t sock)
{
    if (sock == MDG_WM_SOCK_NONE)
        return;
#ifdef _WIN32
    if ((SOCKET)sock != INVALID_SOCKET)
        (void)closesocket((SOCKET)sock);
#else
    if ((int)sock >= 0)
        (void)close((int)sock);
#endif
}

static void worker_stat_add(mdg_worker *w, uint64_t *field, uint64_t n)
{
    xp_mutex_lock(&w->stats_mu);
    *field += n;
    xp_mutex_unlock(&w->stats_mu);
}

static void worker_conn_remove(mdg_worker *w, mdg_worker_conn *conn)
{
    mdg_worker_conn **link = &w->conns;

    while (*link && *link != conn)
        link = &(*link)->next;
    if (*link == conn)
        *link = conn->next;
    if (w->conn_count > 0)
        w->conn_count--;
}

static mdg_worker_conn *worker_conn_find(mdg_worker *w, mdg_conn_id id)
{
    mdg_worker_conn *c;

    for (c = w->conns; c; c = c->next) {
        if (c->id == id)
            return c;
    }
    return NULL;
}

static void worker_send_close_event(mdg_worker *w, mdg_conn_id id,
                                    mdg_wm_close_reason reason)
{
    rq_arena *arena;
    mdg_wm *msg = NULL;

    if (!w || !w->state_loop)
        return;
    arena = rq_arena_new(1024);
    if (!arena)
        return;
    if (mdg_wm_conn_close_create(arena, w->index, id, reason, &msg) !=
        MDG_WM_OK) {
        rq_arena_destroy(arena);
        return;
    }
    rq_set_root(arena, msg);
    if (rq_handoff(&w->state_ring, &arena) != 0) {
        rq_arena_destroy(arena);
        return;
    }
    worker_stat_add(w, &w->stats.close_events_sent, 1);
    xp_io_wake(w->state_loop);
}

static void worker_conn_free(mdg_worker_conn *conn)
{
    if (!conn)
        return;
    free(conn->rx_buf);
    free(conn);
}

static void worker_submit_stream_close(mdg_worker *w, mdg_worker_conn *conn)
{
    xp_io_error e;

    if (!conn->stream)
        return;
    e = xp_io_close(w->loop, conn->stream, conn);
    if (e != XP_IO_ERR_NONE) {
        mdg_log(MDG_LOG_ERROR, MDG_WORKER_COMPONENT,
                "worker %u cannot close stream: %d", w->index, (int)e);
    }
}

static void worker_close_conn(mdg_worker *w, mdg_worker_conn *conn,
                              mdg_wm_close_reason reason)
{
    if (!w || !conn || conn->closing)
        return;
    conn->closing = 1;
    conn->close_reason = reason;
    worker_submit_stream_close(w, conn);
}

static void worker_start_recv(mdg_worker *w, mdg_worker_conn *conn)
{
    xp_io_error e;

    if (!conn->stream || conn->closing || w->stopping || !conn->rx_buf)
        return;
    e = xp_io_recv(w->loop, conn->stream, conn->rx_buf, MDG_WORKER_RX_CAP,
                   conn);
    if (e != XP_IO_ERR_NONE)
        worker_close_conn(w, conn, MDG_WM_CLOSE_ERROR);
}

static void worker_handle_open(mdg_worker *w, rq_arena *arena)
{
    mdg_wm *msg = (mdg_wm *)rq_root(arena);
    mdg_conn_id id;
    intptr_t sock;
    mdg_worker_conn *conn;
    xp_io_error e;

    if (!msg || mdg_wm_validate(msg, rq_used(arena)) != MDG_WM_OK ||
        msg->hdr.kind != MDG_WM_CONN_OPEN || msg->hdr.worker != w->index) {
        mdg_log(MDG_LOG_ERROR, MDG_WORKER_COMPONENT,
                "worker %u dropping invalid CONN_OPEN", w->index);
        rq_arena_destroy(arena);
        return;
    }
    id = msg->hdr.conn;
    sock = mdg_wm_conn_open_take_sock(msg);
    rq_arena_destroy(arena);
    worker_stat_add(w, &w->stats.opens_processed, 1);
    if (sock == MDG_WM_SOCK_NONE)
        return;
    if (w->stopping) {
        worker_sock_close(sock);
        return;
    }
    if (worker_conn_find(w, id)) {
        mdg_log(MDG_LOG_ERROR, MDG_WORKER_COMPONENT,
                "worker %u duplicate connection id; dropping socket",
                w->index);
        worker_sock_close(sock);
        return;
    }
    conn = (mdg_worker_conn *)calloc(1, sizeof *conn);
    if (!conn) {
        worker_sock_close(sock);
        return;
    }
    conn->id = id;
    conn->worker = w;
    conn->adopt_pending = 1;
    conn->close_reason = MDG_WM_CLOSE_NORMAL;
    conn->next = w->conns;
    w->conns = conn;
    w->conn_count++;
    e = xp_io_adopt_stream(w->loop, sock, conn);
    if (e != XP_IO_ERR_NONE) {
        if (e == XP_IO_ERR_INVALID)
            worker_sock_close(sock);
        worker_conn_remove(w, conn);
        worker_conn_free(conn);
        worker_send_close_event(w, id, MDG_WM_CLOSE_ERROR);
    }
}

static void worker_process_delivery(mdg_worker *w, mdg_wm *msg)
{
    const mdg_wm_delivery_item *items;
    uint32_t count = 0, i;

    items = mdg_wm_delivery_items(msg, &count);
    if (!items && count != 0)
        return;
    for (i = 0; i < count; i++) {
        mdg_worker_conn *conn = worker_conn_find(w, items[i].conn);
        char *bytes = NULL;
        size_t len = 0;

        if (!conn || conn->closing || !conn->stream) {
            worker_stat_add(w, &w->stats.stale_dropped, 1);
            continue;
        }
        if (mdg_sg_serialize(items[i].stanza, &bytes, &len) != MDG_SG_OK ||
            !bytes) {
            free(bytes);
            worker_stat_add(w, &w->stats.serialize_errors, 1);
            continue;
        }
        worker_stat_add(w, &w->stats.delivered, 1);
        if (w->deliver)
            w->deliver(w->deliver_ctx, w->index, items[i].conn,
                       (const unsigned char *)bytes, len);
        free(bytes);
    }
}

static void worker_handle_ctl(mdg_worker *w, rq_arena *arena)
{
    mdg_wm *msg = (mdg_wm *)rq_root(arena);

    if (!msg || mdg_wm_validate(msg, rq_used(arena)) != MDG_WM_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_WORKER_COMPONENT,
                "worker %u dropping invalid control message", w->index);
        rq_arena_destroy(arena);
        return;
    }
    worker_stat_add(w, &w->stats.control_messages, 1);
    switch ((mdg_wm_kind)msg->hdr.kind) {
    case MDG_WM_STOP: {
        mdg_worker_conn *c;
        mdg_wm_stop_reason reason =
            mdg_wm_stop_reason_get(msg);

        (void)reason;
        w->stopping = 1;
        for (c = w->conns; c; c = c->next)
            worker_close_conn(w, c, MDG_WM_CLOSE_SHUTDOWN);
        break;
    }
    case MDG_WM_CONN_CLOSE: {
        mdg_worker_conn *c = worker_conn_find(w, msg->hdr.conn);
        mdg_wm_close_reason reason = mdg_wm_conn_close_reason(msg);

        if (reason == MDG_WM_CLOSE_REASON_COUNT)
            reason = MDG_WM_CLOSE_NORMAL;
        if (c)
            worker_close_conn(w, c, reason);
        break;
    }
    case MDG_WM_DELIVERY:
        worker_process_delivery(w, msg);
        mdg_wm_release(msg);
        break;
    default:
        break;
    }
    rq_arena_destroy(arena);
}

static void worker_drain_mailboxes(mdg_worker *w)
{
    rq_arena *arena;

    while ((arena = rq_accept(&w->open_ring)) != NULL)
        worker_handle_open(w, arena);
    while ((arena = rq_accept(&w->ctl_ring)) != NULL)
        worker_handle_ctl(w, arena);
}

static void worker_on_adopt(mdg_worker *w, mdg_worker_conn *conn,
                            const xp_io_completion *cpl)
{
    conn->adopt_pending = 0;
    if (cpl->result == XP_IO_OK && cpl->stream) {
        conn->stream = cpl->stream;
        worker_stat_add(w, &w->stats.adopted, 1);
        mdg_log(MDG_LOG_DEBUG, MDG_WORKER_COMPONENT,
                "worker %u adopted connection %llu", w->index,
                (unsigned long long)conn->id);
        if (w->stopping || conn->closing) {
            if (!conn->closing) {
                conn->closing = 1;
                conn->close_reason = MDG_WM_CLOSE_SHUTDOWN;
            }
            worker_submit_stream_close(w, conn);
            return;
        }
        conn->rx_buf = (unsigned char *)malloc(MDG_WORKER_RX_CAP);
        if (!conn->rx_buf) {
            worker_close_conn(w, conn, MDG_WM_CLOSE_ERROR);
            return;
        }
        worker_start_recv(w, conn);
    } else {
        mdg_conn_id id = conn->id;

        worker_conn_remove(w, conn);
        worker_conn_free(conn);
        worker_stat_add(w, &w->stats.closed, 1);
        worker_send_close_event(w, id, MDG_WM_CLOSE_ERROR);
    }
}

static void worker_on_recv(mdg_worker *w, mdg_worker_conn *conn,
                           const xp_io_completion *cpl)
{
    if (!conn)
        return;
    if (cpl->result == XP_IO_OK) {
        if (cpl->bytes > 0 && !conn->closing && !w->stopping) {
            worker_start_recv(w, conn);
        }
    } else if (cpl->result == XP_IO_EOF) {
        worker_close_conn(w, conn, MDG_WM_CLOSE_NORMAL);
    } else if (cpl->result == XP_IO_ERROR) {
        worker_close_conn(w, conn, MDG_WM_CLOSE_ERROR);
    }
}

static void worker_on_close(mdg_worker *w, mdg_worker_conn *conn)
{
    mdg_conn_id id;
    mdg_wm_close_reason reason;

    if (!conn)
        return;
    id = conn->id;
    reason = conn->close_reason;
    conn->stream = NULL;
    worker_conn_remove(w, conn);
    worker_conn_free(conn);
    worker_stat_add(w, &w->stats.closed, 1);
    mdg_log(MDG_LOG_DEBUG, MDG_WORKER_COMPONENT,
            "worker %u closed connection %llu", w->index,
            (unsigned long long)id);
    worker_send_close_event(w, id, reason);
}

static void worker_on_completion(void *user, const xp_io_completion *cpl)
{
    mdg_worker *w = (mdg_worker *)user;
    mdg_worker_conn *conn = (mdg_worker_conn *)cpl->user;

    switch (cpl->op) {
    case XP_IO_OP_ADOPT:
        if (conn)
            worker_on_adopt(w, conn, cpl);
        break;
    case XP_IO_OP_RECV:
        worker_on_recv(w, conn, cpl);
        break;
    case XP_IO_OP_CLOSE:
        worker_on_close(w, conn);
        break;
    default:
        break;
    }
}

static void worker_final_cleanup(mdg_worker *w)
{
    mdg_worker_conn *c = w->conns;
    rq_arena *arena;

    while (c) {
        mdg_worker_conn *next = c->next;
        worker_conn_free(c);
        c = next;
    }
    w->conns = NULL;
    w->conn_count = 0;
    /* Any queued opens stay caller-owned after a hard worker failure; close
     * their raw sockets here because the arena message owned them. */
    while ((arena = rq_accept(&w->open_ring)) != NULL) {
        mdg_wm *msg = (mdg_wm *)rq_root(arena);

        if (msg && mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK &&
            msg->hdr.kind == MDG_WM_CONN_OPEN) {
            intptr_t sock = mdg_wm_conn_open_take_sock(msg);
            worker_sock_close(sock);
        }
        rq_arena_destroy(arena);
    }
    while ((arena = rq_accept(&w->ctl_ring)) != NULL) {
        mdg_wm *msg = (mdg_wm *)rq_root(arena);

        if (msg && mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK &&
            msg->hdr.kind == MDG_WM_DELIVERY)
            mdg_wm_release(msg);
        rq_arena_destroy(arena);
    }
}

static void worker_thread_main(void *arg)
{
    mdg_worker *w = (mdg_worker *)arg;

    for (;;) {
        int rc;

        worker_drain_mailboxes(w);
        if (w->stopping && w->conn_count == 0)
            break;
        rc = xp_io_run(w->loop, w->stopping ? 50 : -1, worker_on_completion,
                       w);
        if (rc != 0) {
            mdg_log(MDG_LOG_ERROR, MDG_WORKER_COMPONENT,
                    "worker %u loop failed", w->index);
            break;
        }
        worker_drain_mailboxes(w);
        if (w->stopping && w->conn_count == 0)
            break;
    }
    worker_final_cleanup(w);
}

mdg_worker *mdg_worker_create(uint32_t index, xp_io *state_loop,
                              mdg_worker_delivery_fn on_delivery,
                              void *delivery_ctx)
{
    mdg_worker *w;

    if (!state_loop)
        return NULL;
    w = (mdg_worker *)calloc(1, sizeof *w);
    if (!w)
        return NULL;
    w->index = index;
    w->state_loop = state_loop;
    w->deliver = on_delivery;
    w->deliver_ctx = delivery_ctx;
    xp_mutex_init(&w->stats_mu);
    if (rq_ring_init(&w->open_ring, MDG_WORKER_MAILBOX_CAP) != 0)
        goto fail;
    w->rings_inited = 1;
    if (rq_ring_init(&w->ctl_ring, MDG_WORKER_MAILBOX_CAP) != 0)
        goto fail;
    if (rq_ring_init(&w->state_ring, MDG_WORKER_MAILBOX_CAP) != 0)
        goto fail;
    w->loop = xp_io_create();
    if (!w->loop)
        goto fail;
    return w;

fail:
    if (w->loop)
        xp_io_destroy(w->loop);
    if (w->rings_inited) {
        rq_ring_destroy(&w->state_ring);
        rq_ring_destroy(&w->ctl_ring);
        rq_ring_destroy(&w->open_ring);
    }
    xp_mutex_destroy(&w->stats_mu);
    free(w);
    return NULL;
}

int mdg_worker_start(mdg_worker *w)
{
    if (!w || w->started)
        return -1;
    if (mdg_thread_start(&w->thread, worker_thread_main, w) != 0)
        return -1;
    w->started = 1;
    return 0;
}

void mdg_worker_join(mdg_worker *w)
{
    if (!w || !w->started || w->joined)
        return;
    mdg_thread_join(w->thread);
    w->joined = 1;
}

void mdg_worker_destroy(mdg_worker *w)
{
    if (!w)
        return;
    if (w->started && !w->joined)
        mdg_worker_join(w);
    worker_final_cleanup(w);
    if (w->loop)
        xp_io_destroy(w->loop);
    rq_ring_destroy(&w->state_ring);
    rq_ring_destroy(&w->ctl_ring);
    rq_ring_destroy(&w->open_ring);
    xp_mutex_destroy(&w->stats_mu);
    free(w);
}

uint32_t mdg_worker_index(const mdg_worker *w)
{
    return w ? w->index : 0;
}

int mdg_worker_post_open(mdg_worker *w, mdg_conn_id conn_id, intptr_t sock)
{
    rq_arena *arena;
    mdg_wm *msg = NULL;

    if (!w || conn_id == MDG_WM_CONN_NONE || sock == MDG_WM_SOCK_NONE)
        return -1;
    arena = rq_arena_new(1024);
    if (!arena)
        return -1;
    if (mdg_wm_conn_open_create(arena, w->index, conn_id, sock, &msg) !=
        MDG_WM_OK) {
        rq_arena_destroy(arena);
        return -1;
    }
    rq_set_root(arena, msg);
    if (rq_handoff(&w->open_ring, &arena) != 0) {
        rq_arena_destroy(arena);
        return -1;
    }
    xp_io_wake(w->loop);
    return 0;
}

static int worker_post_simple(mdg_worker *w, mdg_wm_kind kind,
                              mdg_conn_id conn, uint32_t reason)
{
    rq_arena *arena;
    mdg_wm *msg = NULL;
    mdg_wm_status st;

    if (!w)
        return -1;
    arena = rq_arena_new(1024);
    if (!arena)
        return -1;
    if (kind == MDG_WM_STOP) {
        st = mdg_wm_stop_create(arena, w->index,
                                (mdg_wm_stop_reason)reason, &msg);
    } else {
        st = mdg_wm_conn_close_create(arena, w->index, conn,
                                      (mdg_wm_close_reason)reason, &msg);
    }
    if (st != MDG_WM_OK) {
        rq_arena_destroy(arena);
        return -1;
    }
    rq_set_root(arena, msg);
    if (rq_handoff(&w->ctl_ring, &arena) != 0) {
        rq_arena_destroy(arena);
        return -1;
    }
    xp_io_wake(w->loop);
    return 0;
}

int mdg_worker_post_stop(mdg_worker *w, mdg_wm_stop_reason reason)
{
    return worker_post_simple(w, MDG_WM_STOP, MDG_WM_CONN_NONE,
                              (uint32_t)reason);
}

int mdg_worker_post_close(mdg_worker *w, mdg_conn_id conn_id,
                          mdg_wm_close_reason reason)
{
    if (conn_id == MDG_WM_CONN_NONE)
        return -1;
    return worker_post_simple(w, MDG_WM_CONN_CLOSE, conn_id,
                              (uint32_t)reason);
}

int mdg_worker_post_delivery(mdg_worker *w, struct rq_shared *shared,
                             uint32_t items_off, uint32_t items_count)
{
    rq_arena *arena;
    mdg_wm *msg = NULL;
    mdg_wm_status st;

    if (!w || !shared)
        return -1;
    arena = rq_arena_new(1024);
    if (!arena)
        return -1;
    st = mdg_wm_delivery_create(arena, w->index, shared, items_off,
                                items_count, &msg);
    if (st != MDG_WM_OK) {
        rq_arena_destroy(arena);
        return -1;
    }
    rq_set_root(arena, msg);
    if (rq_handoff(&w->ctl_ring, &arena) != 0) {
        mdg_wm_release(msg);
        rq_arena_destroy(arena);
        return -1;
    }
    xp_io_wake(w->loop);
    return 0;
}

rq_arena *mdg_worker_take_state_arena(mdg_worker *w)
{
    if (!w)
        return NULL;
    return rq_accept(&w->state_ring);
}

void mdg_worker_get_stats(mdg_worker *w, mdg_worker_stats *out)
{
    if (!w || !out)
        return;
    xp_mutex_lock(&w->stats_mu);
    *out = w->stats;
    xp_mutex_unlock(&w->stats_mu);
}
