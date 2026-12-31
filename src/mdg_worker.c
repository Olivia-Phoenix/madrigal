#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#else
#include <unistd.h>
#endif

#include "mdg_worker.h"

#include "mdg_auth.h"
#include "mdg_delivery.h"
#include "mdg_log.h"
#include "mdg_stanza.h"
#include "mdg_thread.h"
#include "xmpp_conn.h"
#include "xmpp_io.h"
#include "xmpp_platform.h"
#include "xmpp_server.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#define MDG_WORKER_COMPONENT "mdg_worker"
#define MDG_WORKER_RX_CAP 4096u
#define MDG_WORKER_IN_CAP 16384u
#define MDG_WORKER_IN_INIT 4096u
#define MDG_WORKER_OUT_CAP (256u * 1024u)
#define MDG_WORKER_OUT_INIT 4096u
#define MDG_WORKER_XM_OUT_CAP (64u * 1024u)
#define MDG_WORKER_XM_OUT_INIT 4096u
#define MDG_WORKER_WRITE_STALL_MS 5000u
#define MDG_WORKER_SHUTDOWN_DRAIN_MS 500u
#define MDG_WORKER_OFFLINE_LOW_WATER 16384u

typedef struct mdg_worker_out_chunk {
    struct mdg_worker_out_chunk *next;
    unsigned char *data;
    size_t len;
    size_t off;
    size_t cap;
} mdg_worker_out_chunk;

typedef struct mdg_worker_conn {
    mdg_conn_id id;
    mdg_worker *worker;
    xp_stream *stream;
    xm_conn *xm;
    /* Raw/test fallback path (worker created without configure_xm). */
    unsigned char *rx_buf;
    /* Real XM transport state (adapted from mdg_server.c mdg_conn). */
    mdg_worker_out_chunk *out_head;
    mdg_worker_out_chunk *out_tail;
    size_t out_len;
    unsigned char *in_buf;
    size_t in_cap;
    size_t in_off;
    size_t in_len;
    char *xm_out;
    size_t xm_out_cap;
    int recv_pending;
    int send_pending;
    int peer_closed;
    int peer_error;
    int xm_closed;
    int draining;
    int close_submitted;
    int needs_drive;
    int read_again;
    uint64_t write_blocked_ms;
    uint64_t drain_deadline_ms;
    xp_timer *timer;
    xa_scram_verifier scram;
    int adopt_pending;
    int closing;
    int adopted;
    int ready;
    int want_drain_request;
    mdg_wm_close_reason close_reason;
    struct mdg_worker_conn *next;
} mdg_worker_conn;

struct mdg_worker {
    uint32_t index;
    xp_io *loop;
    xp_io *state_loop;
    rq_ring open_ring;      /* acceptor -> worker */
    rq_ring ctl_ring;       /* state owner -> worker */
    rq_ring state_ring;     /* worker -> state owner */
    rq_ring bind_resp_ring; /* state owner -> blocked worker bind wait */
    int rings_inited;
    mdg_thread_handle thread;
    int started;
    int joined;
    int stopping;
    mdg_worker_conn *conns;
    size_t conn_count;
    mdg_worker_delivery_fn deliver;
    void *deliver_ctx;
    int real_xm;
    struct xa_db *auth_db;
    const char *domain;
    const xm_tls *tls;
    xm_rng *rng;
    uint32_t next_bind_request;
    unsigned bind_timeout_ms;
    xp_mutex stats_mu;
    mdg_worker_stats stats;
#ifdef MDG_TEST_HOOKS
    xp_mutex pause_mu;
    int test_paused;
#endif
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

static void worker_send_ready_event(mdg_worker *w, mdg_conn_id id)
{
    rq_arena *arena;
    mdg_wm *msg = NULL;

    if (!w || !w->state_loop)
        return;
    arena = rq_arena_new(1024);
    if (!arena)
        return;
    if (mdg_wm_conn_ready_create(arena, w->index, id, &msg) != MDG_WM_OK) {
        rq_arena_destroy(arena);
        return;
    }
    rq_set_root(arena, msg);
    if (rq_handoff(&w->state_ring, &arena) != 0) {
        rq_arena_destroy(arena);
        return;
    }
    xp_io_wake(w->state_loop);
}

static void worker_send_drain_request(mdg_worker *w, mdg_conn_id id)
{
    rq_arena *arena;
    mdg_wm *msg = NULL;

    if (!w || !w->state_loop || id == MDG_WM_CONN_NONE)
        return;
    arena = rq_arena_new(1024);
    if (!arena)
        return;
    if (mdg_wm_drain_start_create(arena, w->index, id, &msg) != MDG_WM_OK) {
        rq_arena_destroy(arena);
        return;
    }
    rq_set_root(arena, msg);
    if (rq_handoff(&w->state_ring, &arena) != 0) {
        rq_arena_destroy(arena);
        return;
    }
    xp_io_wake(w->state_loop);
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

/* ---- real XM transport (adapted from mdg_server.c mdg_conn) ------------- */

static void worker_conn_cancel_timer(mdg_worker_conn *c)
{
    if (c->timer) {
        xp_io_timer_cancel(c->worker->loop, c->timer);
        c->timer = NULL;
    }
}

static void worker_conn_arm_drain_deadline(mdg_worker_conn *c)
{
    if (c->drain_deadline_ms == 0) {
        uint64_t now = xp_io_now_ms(NULL);

        c->drain_deadline_ms =
            (now != 0 ? now : 1) + MDG_WORKER_WRITE_STALL_MS;
    }
}

static void worker_conn_arm_timer(mdg_worker_conn *c)
{
    uint64_t now = xp_io_now_ms(NULL);
    int ms;

    if (c->timer) {
        xp_io_timer_cancel(c->worker->loop, c->timer);
        c->timer = NULL;
    }
    ms = (c->xm && !c->xm_closed) ? xm_next_timeout_ms(c->xm) : -1;
    if (c->drain_deadline_ms == 0 && c->write_blocked_ms != 0) {
        uint64_t elapsed = now > c->write_blocked_ms
                               ? now - c->write_blocked_ms
                               : 0;
        uint64_t rem = elapsed >= MDG_WORKER_WRITE_STALL_MS
                           ? 0
                           : MDG_WORKER_WRITE_STALL_MS - elapsed;

        if (rem > 0x7fffffffu)
            rem = 0x7fffffffu;
        if (ms < 0 || (int)rem < ms)
            ms = (int)rem;
    }
    if (!c->close_submitted && c->drain_deadline_ms != 0) {
        uint64_t rem = c->drain_deadline_ms > now
                           ? c->drain_deadline_ms - now
                           : 0;
        if (rem > 0x7fffffffu)
            rem = 0x7fffffffu;
        if (ms < 0 || (int)rem < ms)
            ms = (int)rem;
    }
    if (ms >= 0) {
        uint64_t deadline = now + (uint64_t)(unsigned)ms;

        c->timer = xp_io_timer_add(c->worker->loop, deadline, c);
    }
}

static void worker_conn_out_clear(mdg_worker_conn *c)
{
    mdg_worker_out_chunk *chunk = c->out_head;

    while (chunk) {
        mdg_worker_out_chunk *next = chunk->next;

        free(chunk->data);
        free(chunk);
        chunk = next;
    }
    c->out_head = NULL;
    c->out_tail = NULL;
    c->out_len = 0;
}

static void worker_conn_transport_cleanup(mdg_worker_conn *c)
{
    worker_conn_cancel_timer(c);
    if (c->xm) {
        xm_destroy(c->xm);
        c->xm = NULL;
    }
    worker_conn_out_clear(c);
    free(c->xm_out);
    c->xm_out = NULL;
    c->xm_out_cap = 0;
    free(c->in_buf);
    c->in_buf = NULL;
    c->in_cap = c->in_off = c->in_len = 0;
    free(c->rx_buf);
    c->rx_buf = NULL;
}

static int worker_conn_in_reserve(mdg_worker_conn *c, size_t need)
{
    size_t ncap;
    unsigned char *grown;

    if (need <= c->in_cap)
        return 0;
    if (c->in_cap >= MDG_WORKER_IN_CAP)
        return -1;
    ncap = c->in_cap ? c->in_cap : MDG_WORKER_IN_INIT;
    while (ncap < need) {
        if (ncap >= MDG_WORKER_IN_CAP / 2) {
            ncap = MDG_WORKER_IN_CAP;
            break;
        }
        ncap *= 2;
    }
    grown = (unsigned char *)realloc(c->in_buf, ncap);
    if (!grown)
        return -1;
    c->in_buf = grown;
    c->in_cap = ncap;
    return 0;
}

static size_t worker_out_chunk_cap(size_t cur, size_t need)
{
    size_t cap = cur ? cur : MDG_WORKER_OUT_INIT;

    while (cap < need) {
        if (cap >= MDG_WORKER_OUT_CAP / 2) {
            cap = MDG_WORKER_OUT_CAP;
            break;
        }
        cap *= 2;
    }
    return cap;
}

static int worker_conn_out_append(mdg_worker_conn *c,
                                  const unsigned char *buf, size_t n)
{
    mdg_worker_out_chunk *chunk = c->out_tail;

    if (n == 0)
        return 0;
    if (chunk && chunk == c->out_head && !c->send_pending && chunk->off > 0) {
        size_t remaining = chunk->len - chunk->off;

        if (remaining > 0)
            memmove(chunk->data, chunk->data + chunk->off, remaining);
        chunk->len = remaining;
        chunk->off = 0;
    }
    if (!chunk || (chunk == c->out_head && c->send_pending)) {
        size_t cap = worker_out_chunk_cap(chunk ? chunk->cap : 0, n);
        mdg_worker_out_chunk *fresh =
            (mdg_worker_out_chunk *)calloc(1, sizeof *fresh);

        if (!fresh)
            return -1;
        fresh->data = (unsigned char *)malloc(cap);
        if (!fresh->data) {
            free(fresh);
            return -1;
        }
        fresh->cap = cap;
        if (chunk) {
            chunk->next = fresh;
            c->out_tail = fresh;
        } else {
            c->out_head = fresh;
            c->out_tail = fresh;
        }
        chunk = fresh;
    } else if (chunk->cap - chunk->len < n) {
        size_t cap = worker_out_chunk_cap(chunk->cap, chunk->len + n);
        unsigned char *grown = (unsigned char *)realloc(chunk->data, cap);

        if (!grown)
            return -1;
        chunk->data = grown;
        chunk->cap = cap;
    }
    memcpy(chunk->data + chunk->len, buf, n);
    chunk->len += n;
    c->out_len += n;
    return 0;
}

static int worker_conn_xm_out_grow(mdg_worker_conn *c)
{
    size_t ncap;
    size_t pending;
    char *grown;
    xm_status st;

    if (!c || !c->xm || c->xm_out_cap >= MDG_WORKER_XM_OUT_CAP)
        return -1;
    ncap = c->xm_out_cap ? c->xm_out_cap * 2 : MDG_WORKER_XM_OUT_INIT;
    if (ncap < c->xm_out_cap || ncap > MDG_WORKER_XM_OUT_CAP)
        ncap = MDG_WORKER_XM_OUT_CAP;
    pending = xm_out_pending(c->xm);
    if (pending > ncap)
        return -1;
    grown = (char *)malloc(ncap);
    if (!grown)
        return -1;
    if (pending > 0)
        memcpy(grown, c->xm_out, pending);
    st = xm_out_set_buffer(c->xm, grown, ncap);
    if (st != XM_OK) {
        free(grown);
        return -1;
    }
    free(c->xm_out);
    c->xm_out = grown;
    c->xm_out_cap = ncap;
    return 0;
}

static void worker_conn_submit_close(mdg_worker_conn *c)
{
    if (c->close_submitted)
        return;
    worker_conn_cancel_timer(c);
    worker_conn_out_clear(c);
    c->close_submitted = 1;
    if (c->stream) {
        xp_io_error e = xp_io_close(c->worker->loop, c->stream, c);

        if (e != XP_IO_ERR_NONE) {
            mdg_log(MDG_LOG_ERROR, MDG_WORKER_COMPONENT,
                    "worker %u cannot close stream: %d", c->worker->index,
                    (int)e);
        }
    }
}

static void worker_conn_try_send(mdg_worker_conn *c)
{
    mdg_worker_out_chunk *head;

    if (!c->stream || c->close_submitted || c->send_pending ||
        c->out_len == 0 || c->peer_error)
        return;
    while (c->out_head && c->out_head->off == c->out_head->len) {
        head = c->out_head;
        c->out_head = head->next;
        if (!c->out_head)
            c->out_tail = NULL;
        free(head->data);
        free(head);
    }
    head = c->out_head;
    if (!head)
        return;
    if (xp_io_send(c->worker->loop, c->stream, head->data + head->off,
                   head->len - head->off, c) == XP_IO_ERR_NONE) {
        c->send_pending = 1;
    } else {
        mdg_log(MDG_LOG_ERROR, MDG_WORKER_COMPONENT,
                "worker %u cannot submit send", c->worker->index);
        c->peer_error = 1;
        worker_conn_out_clear(c);
    }
}

static void worker_conn_drain_step(mdg_worker_conn *c)
{
    if (c->close_submitted)
        return;
    if (c->send_pending) {
        worker_conn_arm_timer(c);
        return;
    }
    if (c->out_len > 0 && c->stream && !c->peer_error) {
        worker_conn_try_send(c);
        if (c->close_submitted)
            return;
        if (c->send_pending) {
            worker_conn_arm_timer(c);
            return;
        }
        mdg_log(MDG_LOG_DEBUG, MDG_WORKER_COMPONENT,
                "worker %u cannot flush queued output; closing stream",
                c->worker->index);
    }
    worker_conn_submit_close(c);
}

static void worker_conn_try_recv(mdg_worker_conn *c)
{
    size_t unread;
    size_t free_space;

    if (!c->stream || !c->xm || c->xm_closed || c->draining ||
        c->close_submitted || c->recv_pending || c->peer_closed ||
        c->peer_error)
        return;
    unread = c->in_len - c->in_off;
    if (unread >= 1024)
        return;
    if (c->in_off > 0) {
        if (unread > 0)
            memmove(c->in_buf, c->in_buf + c->in_off, unread);
        c->in_off = 0;
        c->in_len = unread;
    }
    free_space = c->in_cap - c->in_len;
    if (free_space < 1024) {
        size_t need = c->in_len + 1024;

        if (need > MDG_WORKER_IN_CAP)
            need = MDG_WORKER_IN_CAP;
        if (worker_conn_in_reserve(c, need) != 0) {
            if (c->in_cap < MDG_WORKER_IN_CAP) {
                mdg_log(MDG_LOG_ERROR, MDG_WORKER_COMPONENT,
                        "worker %u cannot allocate receive buffer",
                        c->worker->index);
                c->peer_error = 1;
            }
            return;
        }
        free_space = c->in_cap - c->in_len;
        if (free_space < 1024)
            return;
    }
    if (xp_io_recv(c->worker->loop, c->stream, c->in_buf + c->in_len,
                   free_space, c) == XP_IO_ERR_NONE) {
        c->recv_pending = 1;
    } else {
        mdg_log(MDG_LOG_ERROR, MDG_WORKER_COMPONENT,
                "worker %u cannot submit receive", c->worker->index);
        c->peer_error = 1;
    }
}

static void worker_conn_force_close(mdg_worker_conn *c, const char *reason)
{
    if (c->close_submitted)
        return;
    mdg_log(MDG_LOG_DEBUG, MDG_WORKER_COMPONENT,
            "worker %u closing connection %llu: %s", c->worker->index,
            (unsigned long long)c->id, reason);
    worker_conn_cancel_timer(c);
    if (c->xm) {
        xm_destroy(c->xm);
        c->xm = NULL;
    }
    c->xm_closed = 1;
    c->draining = 1;
    worker_conn_submit_close(c);
}

static void worker_conn_finalize_closed(mdg_worker_conn *c)
{
    if (c->xm) {
        xm_destroy(c->xm);
        c->xm = NULL;
    }
    c->xm_closed = 1;
    worker_conn_cancel_timer(c);
    c->draining = 1;
    worker_conn_arm_drain_deadline(c);
    worker_conn_drain_step(c);
}

static void worker_conn_schedule(mdg_worker_conn *c)
{
    uint64_t now;
    xm_state state;

    if (!c->xm || c->xm_closed || c->draining || c->close_submitted)
        return;
    state = xm_conn_state(c->xm);
    if (c->drain_deadline_ms == 0 &&
        (state == XM_STATE_CLOSING || state == XM_STATE_FAILED)) {
        worker_conn_arm_drain_deadline(c);
    }
    if (!c->peer_error) {
        worker_conn_try_recv(c);
        if (!c->peer_error)
            worker_conn_try_send(c);
    }
    if (c->peer_error) {
        worker_conn_force_close(c, "transport error");
        return;
    }
    now = xp_io_now_ms(NULL);
    if (c->drain_deadline_ms == 0) {
        if (c->out_len < MDG_WORKER_OUT_CAP) {
            c->write_blocked_ms = 0;
        } else if (c->write_blocked_ms == 0 && c->send_pending) {
            c->write_blocked_ms = now != 0 ? now : 1;
        }
        if (c->write_blocked_ms != 0 && now >= c->write_blocked_ms &&
            now - c->write_blocked_ms >= MDG_WORKER_WRITE_STALL_MS) {
            mdg_log(MDG_LOG_ERROR, MDG_WORKER_COMPONENT,
                    "worker %u outbound queue stalled at %u bytes; closing "
                    "connection",
                    c->worker->index, (unsigned)MDG_WORKER_OUT_CAP);
            worker_conn_force_close(c, "outbound queue stalled");
            return;
        }
    }
    worker_conn_arm_timer(c);
}

static void worker_conn_drive(mdg_worker_conn *c, unsigned ready)
{
    int guard = 0;

    c->needs_drive = 0;
    if (c->close_submitted || !c->xm)
        return;
    while (c->xm && !c->xm_closed && guard < 256) {
        unsigned want = 0;
        unsigned r = ready | XM_IO_READ;
        xm_state state;

        c->read_again = 0;
        guard++;
        (void)xm_drive(c->xm, r, &want);
        ready = 0;
        if (c->xm_closed || !c->xm)
            break;
        state = xm_conn_state(c->xm);
        if (state != XM_STATE_CLOSING && state != XM_STATE_FAILED &&
            state != XM_STATE_CLOSED && (want & XM_IO_READ) != 0 &&
            !c->read_again) {
            continue;
        }
        break;
    }
    if (c->xm_closed) {
        worker_conn_finalize_closed(c);
        return;
    }
    if (c->xm)
        worker_conn_schedule(c);
}

static xm_io_status worker_conn_transport_read(void *ctx, unsigned char *buf,
                                               size_t cap, size_t *n)
{
    mdg_worker_conn *c = (mdg_worker_conn *)ctx;
    size_t avail = c->in_len - c->in_off;

    *n = 0;
    if (avail > 0) {
        size_t take = avail < cap ? avail : cap;

        memcpy(buf, c->in_buf + c->in_off, take);
        c->in_off += take;
        *n = take;
        return XM_IO_OK;
    }
    if (c->peer_error)
        return XM_IO_ERROR;
    if (c->peer_closed)
        return XM_IO_EOF;
    c->read_again = 1;
    return XM_IO_AGAIN;
}

static xm_io_status worker_conn_transport_write(void *ctx,
                                                const unsigned char *buf,
                                                size_t len, size_t *n)
{
    mdg_worker_conn *c = (mdg_worker_conn *)ctx;
    size_t room;
    size_t take;

    *n = 0;
    if (len == 0)
        return XM_IO_OK;
    if (c->peer_error)
        return XM_IO_ERROR;
    room = MDG_WORKER_OUT_CAP - c->out_len;
    take = len < room ? len : room;
    if (take > 0) {
        if (worker_conn_out_append(c, buf, take) != 0) {
            mdg_log(MDG_LOG_ERROR, MDG_WORKER_COMPONENT,
                    "worker %u cannot allocate output buffer",
                    c->worker->index);
            return XM_IO_ERROR;
        }
        *n = take;
        return XM_IO_OK;
    }
    if (c->write_blocked_ms == 0) {
        c->write_blocked_ms = xp_io_now_ms(NULL);
        if (c->write_blocked_ms == 0)
            c->write_blocked_ms = 1;
    }
    return XM_IO_AGAIN;
}

static const char *worker_mech_name(xm_sasl_mech mech)
{
    switch (mech) {
    case XM_SASL_SCRAM_SHA_256_PLUS:
        return "SCRAM-SHA-256-PLUS";
    case XM_SASL_SCRAM_SHA_256:
        return "SCRAM-SHA-256";
    case XM_SASL_SCRAM_SHA_1_PLUS:
        return "SCRAM-SHA-1-PLUS";
    case XM_SASL_SCRAM_SHA_1:
        return "SCRAM-SHA-1";
    case XM_SASL_EXTERNAL:
        return "EXTERNAL";
    case XM_SASL_PLAIN:
        return "PLAIN";
    default:
        return "unknown";
    }
}

static int worker_conn_secret(void *ctx, const char *authcid,
                              xm_sasl_mech mech, xm_secret *out)
{
    mdg_worker_conn *c = (mdg_worker_conn *)ctx;
    mdg_worker *w = c->worker;
    xm_sasl_mech lookup_mech;

    if (!authcid || !out || !w->auth_db)
        return 1;
    switch (mech) {
    case XM_SASL_SCRAM_SHA_256_PLUS:
        lookup_mech = XM_SASL_SCRAM_SHA_256;
        break;
    case XM_SASL_SCRAM_SHA_1_PLUS:
        lookup_mech = XM_SASL_SCRAM_SHA_1;
        break;
    case XM_SASL_SCRAM_SHA_256:
    case XM_SASL_SCRAM_SHA_1:
        lookup_mech = mech;
        break;
    default:
        return 1;
    }
    if (mdg_auth_secret_lookup(w->auth_db, w->domain, authcid, lookup_mech,
                               &c->scram) != 0)
        return 1;
    mdg_log(MDG_LOG_DEBUG, MDG_WORKER_COMPONENT,
            "worker %u SASL mechanism %s accepted for %s", w->index,
            worker_mech_name(mech), authcid);
    out->kind = XM_SECRET_SCRAM;
    out->salt = c->scram.salt;
    out->salt_len = c->scram.salt_len;
    out->iterations = (unsigned)c->scram.iterations;
    out->stored_key = c->scram.stored_key;
    out->stored_key_len = c->scram.stored_key_len;
    out->server_key = c->scram.server_key;
    out->server_key_len = c->scram.server_key_len;
    return 0;
}

static xm_bind_result worker_conn_bind(void *ctx, const char *authcid,
                                       const char *requested_resource,
                                       char *jid_out, size_t jid_cap)
{
    mdg_worker_conn *c = (mdg_worker_conn *)ctx;
    mdg_wm_bind_status st;

    if (!c || !c->worker)
        return XM_BIND_RESOURCE_CONSTRAINT;
    st = mdg_worker_bind_request(c->worker, c->id, authcid,
                                 requested_resource, jid_out, jid_cap);
    switch (st) {
    case MDG_WM_BIND_OK:
        return XM_BIND_OK;
    case MDG_WM_BIND_NOT_ALLOWED:
        return XM_BIND_NOT_ALLOWED;
    default:
        return XM_BIND_RESOURCE_CONSTRAINT;
    }
}

static void worker_forward_stanza(mdg_worker_conn *c, const sp_node *src)
{
    mdg_worker *w = c->worker;
    rq_arena *arena;
    mdg_wm *msg = NULL;
    size_t need = 0;

    if (!src || mdg_wm_stanza_arena_bytes(src, &need) != MDG_WM_OK) {
        worker_stat_add(w, &w->stats.stanza_errors, 1);
        mdg_log(MDG_LOG_ERROR, MDG_WORKER_COMPONENT,
                "worker %u invalid stanza tree on connection %llu", w->index,
                (unsigned long long)c->id);
        return;
    }
    arena = rq_arena_new(need);
    if (!arena) {
        worker_stat_add(w, &w->stats.stanza_errors, 1);
        mdg_log(MDG_LOG_ERROR, MDG_WORKER_COMPONENT,
                "worker %u cannot allocate %zu-byte stanza arena",
                w->index, need);
        return;
    }
    if (mdg_wm_stanza_create_sp(arena, w->index, c->id, src, &msg) !=
        MDG_WM_OK) {
        rq_arena_destroy(arena);
        worker_stat_add(w, &w->stats.stanza_errors, 1);
        mdg_log(MDG_LOG_ERROR, MDG_WORKER_COMPONENT,
                "worker %u cannot encode stanza on connection %llu",
                w->index, (unsigned long long)c->id);
        return;
    }
    rq_set_root(arena, msg);
    if (rq_handoff(&w->state_ring, &arena) != 0) {
        rq_arena_destroy(arena);
        worker_stat_add(w, &w->stats.stanza_errors, 1);
        mdg_log(MDG_LOG_ERROR, MDG_WORKER_COMPONENT,
                "worker %u state mailbox full; dropping stanza", w->index);
        return;
    }
    worker_stat_add(w, &w->stats.stanzas_forwarded, 1);
    xp_io_wake(w->state_loop);
}

static void worker_conn_event(void *user, const xm_event *ev)
{
    mdg_worker_conn *c = (mdg_worker_conn *)user;
    mdg_worker *w = c->worker;

    switch (ev->kind) {
    case XM_EV_READY:
        c->ready = 1;
        mdg_log(MDG_LOG_DEBUG, MDG_WORKER_COMPONENT,
                "worker %u connection %llu ready", w->index,
                (unsigned long long)c->id);
        worker_send_ready_event(w, c->id);
        break;
    case XM_EV_STANZA:
        if (ev->root)
            worker_forward_stanza(c, ev->root);
        break;
    case XM_EV_OTHER_TOP:
        mdg_log(MDG_LOG_DEBUG, MDG_WORKER_COMPONENT,
                "worker %u ignoring other top-level element", w->index);
        break;
    case XM_EV_AUTH_FAILED:
        mdg_log(MDG_LOG_INFO, MDG_WORKER_COMPONENT,
                "worker %u authentication failed (sasl %d, mech %d)",
                w->index, (int)ev->sasl, (int)ev->mech);
        break;
    case XM_EV_SM_ENABLED:
    case XM_EV_SM_ACKED:
    case XM_EV_SM_RESUMED:
    case XM_EV_SM_FAILED:
        mdg_log(MDG_LOG_DEBUG, MDG_WORKER_COMPONENT,
                "worker %u stream management event %d", w->index,
                (int)ev->kind);
        break;
    case XM_EV_DIALBACK_REQUEST:
    case XM_EV_DIALBACK_RESULT:
        break;
    case XM_EV_ERROR:
        c->close_reason = MDG_WM_CLOSE_ERROR;
        mdg_log(MDG_LOG_DEBUG, MDG_WORKER_COMPONENT,
                "worker %u connection error (failure %d, condition %d, sasl "
                "%d)%s%s",
                w->index, (int)ev->failure, (int)ev->condition, (int)ev->sasl,
                ev->text ? ": " : "", ev->text ? ev->text : "");
        break;
    case XM_EV_CLOSED:
        c->xm_closed = 1;
        mdg_log(MDG_LOG_DEBUG, MDG_WORKER_COMPONENT,
                "worker %u stream closed on connection %llu", w->index,
                (unsigned long long)c->id);
        break;
    default:
        break;
    }
}

static int worker_conn_send_stanza(mdg_worker_conn *c, const sg_node *stanza)
{
    xm_status st;

    if (!c || !c->xm || c->xm_closed || c->draining || c->close_submitted)
        return -1;
    for (;;) {
        size_t pending = xm_out_pending(c->xm);

        st = xm_send_stanza(c->xm, stanza);
        if (st == XM_OK) {
            c->needs_drive = 1;
            return 0;
        }
        if ((st != XM_EBUSY && st != XM_ENOSPC) ||
            (st == XM_EBUSY && pending == 0) ||
            c->xm_out_cap >= MDG_WORKER_XM_OUT_CAP)
            break;
        if (worker_conn_xm_out_grow(c) != 0)
            break;
    }
    mdg_log(MDG_LOG_ERROR, "mdg_server",
            "worker %u cannot send stanza (%d); dropping stanza",
            c->worker->index, (int)st);
    return -1;
}

static void worker_conn_service_needs_drive(mdg_worker *w,
                                            mdg_worker_conn *c)
{
    if (!c->needs_drive)
        return;
    c->needs_drive = 0;
    if (!w->real_xm) {
        if (c->stream && !c->close_submitted)
            worker_conn_submit_close(c);
        return;
    }
    if (c->xm && !c->xm_closed && !c->close_submitted)
        worker_conn_drive(c, 0);
    else if (c->stream && c->draining && !c->close_submitted)
        worker_conn_drain_step(c);
}

static void worker_service_needs_drive(mdg_worker *w)
{
    int guard;

    for (guard = 0; guard < 1024; guard++) {
        mdg_worker_conn *c;
        int any = 0;

        for (c = w->conns; c; c = c->next) {
            if (!c->needs_drive)
                continue;
            worker_conn_service_needs_drive(w, c);
            any = 1;
            break;
        }
        if (!any)
            break;
    }
}

static void worker_service_drain_requests(mdg_worker *w)
{
    mdg_worker_conn *c;

    if (!w->real_xm)
        return;
    for (c = w->conns; c; c = c->next) {
        size_t pending;

        if (!c->want_drain_request)
            continue;
        if (!c->ready || c->closing || !c->xm || c->xm_closed)
            continue;
        pending = xm_out_pending(c->xm) + c->out_len;
        if (pending >= MDG_WORKER_OFFLINE_LOW_WATER)
            continue;
        c->want_drain_request = 0;
        worker_send_drain_request(w, c->id);
    }
}

/* ---- connection close / bind wait -------------------------------------- */

static void worker_conn_request_close(mdg_worker_conn *c,
                                      mdg_wm_close_reason reason)
{
    mdg_worker *w = c->worker;

    if (c->closing)
        return;
    c->closing = 1;
    c->close_reason = reason;
    if (!w->real_xm) {
        if (c->stream && !c->close_submitted)
            worker_conn_submit_close(c);
        return;
    }
    if (c->xm && !c->xm_closed) {
        xm_status st = xm_close(c->xm);

        if (st != XM_OK && st != XM_EBUSY) {
            mdg_log(MDG_LOG_DEBUG, MDG_WORKER_COMPONENT,
                    "worker %u xm_close returned %d", w->index, (int)st);
        }
        if (reason == MDG_WM_CLOSE_SHUTDOWN &&
            c->drain_deadline_ms == 0) {
            uint64_t now = xp_io_now_ms(NULL);

            c->drain_deadline_ms =
                (now != 0 ? now : 1) + MDG_WORKER_SHUTDOWN_DRAIN_MS;
        }
        c->needs_drive = 1;
        worker_conn_drive(c, 0);
    } else if (c->stream && !c->close_submitted) {
        c->draining = 1;
        if (reason == MDG_WM_CLOSE_SHUTDOWN && c->drain_deadline_ms == 0) {
            uint64_t now = xp_io_now_ms(NULL);

            c->drain_deadline_ms =
                (now != 0 ? now : 1) + MDG_WORKER_SHUTDOWN_DRAIN_MS;
        }
        worker_conn_drain_step(c);
    }
}

static void worker_conn_free(mdg_worker_conn *conn)
{
    if (!conn)
        return;
    worker_conn_transport_cleanup(conn);
    free(conn);
}

int mdg_worker_configure_xm(mdg_worker *w, struct xa_db *auth_db,
                            const char *domain, struct xm_tls *tls,
                            struct xm_rng *rng)
{
    if (!w || w->started || !auth_db || !domain || !domain[0] || !tls || !rng)
        return -1;
    w->auth_db = auth_db;
    w->domain = domain;
    w->tls = tls;
    w->rng = rng;
    w->real_xm = 1;
    return 0;
}

void mdg_worker_set_bind_timeout_ms(mdg_worker *w, unsigned timeout_ms)
{
    if (!w || w->started)
        return;
    w->bind_timeout_ms = timeout_ms;
}

int mdg_worker_post_bind_resp(mdg_worker *w, mdg_conn_id conn_id,
                              mdg_wm_bind_status status, const char *jid,
                              uint32_t request_id)
{
    rq_arena *arena;
    mdg_wm *msg = NULL;

    if (!w || conn_id == MDG_WM_CONN_NONE)
        return -1;
    arena = rq_arena_new(1024);
    if (!arena)
        return -1;
    if (mdg_wm_bind_resp_create_id(arena, w->index, conn_id, status, jid,
                                   request_id, &msg) != MDG_WM_OK) {
        rq_arena_destroy(arena);
        return -1;
    }
    rq_set_root(arena, msg);
    if (rq_handoff(&w->bind_resp_ring, &arena) != 0) {
        rq_arena_destroy(arena);
        return -1;
    }
    return 0;
}

mdg_wm_bind_status mdg_worker_bind_request(mdg_worker *w, mdg_conn_id conn_id,
                                            const char *authcid,
                                            const char *resource,
                                            char *jid_out, size_t jid_cap)
{
    rq_arena *arena;
    mdg_wm *req = NULL;
    uint32_t request_id;
    uint64_t deadline;
    unsigned timeout_ms;

    if (!w || conn_id == MDG_WM_CONN_NONE || !authcid || !authcid[0] ||
        !jid_out || jid_cap == 0)
        return MDG_WM_BIND_RESOURCE_CONSTRAINT;
    if (jid_out && jid_cap > 0)
        jid_out[0] = '\0';
    do {
        request_id = ++w->next_bind_request;
    } while (request_id == 0);
    arena = rq_arena_new(2048);
    if (!arena)
        return MDG_WM_BIND_RESOURCE_CONSTRAINT;
    if (mdg_wm_bind_req_create_id(arena, w->index, conn_id, authcid, resource,
                                  request_id, &req) != MDG_WM_OK) {
        rq_arena_destroy(arena);
        return MDG_WM_BIND_RESOURCE_CONSTRAINT;
    }
    rq_set_root(arena, req);
    if (rq_handoff(&w->state_ring, &arena) != 0) {
        rq_arena_destroy(arena);
        return MDG_WM_BIND_RESOURCE_CONSTRAINT;
    }
    worker_stat_add(w, &w->stats.bind_requests, 1);
    xp_io_wake(w->state_loop);
    timeout_ms = w->bind_timeout_ms ? w->bind_timeout_ms
                                    : MDG_WORKER_BIND_TIMEOUT_DEFAULT_MS;
    deadline = xp_io_now_ms(NULL) + (uint64_t)timeout_ms;
    for (;;) {
        uint64_t now = xp_io_now_ms(NULL);
        uint64_t remaining;
        int rc;
        mdg_wm *resp;
        mdg_wm_bind_status status;
        const char *jid;

        if (now >= deadline) {
            worker_stat_add(w, &w->stats.bind_timeouts, 1);
            mdg_log(MDG_LOG_DEBUG, MDG_WORKER_COMPONENT,
                    "worker %u bind request %u timed out", w->index,
                    request_id);
            return MDG_WM_BIND_RESOURCE_CONSTRAINT;
        }
        remaining = deadline - now;
        rc = rq_accept_wait(&w->bind_resp_ring, &arena,
                            remaining > INT_MAX ? INT_MAX : (int)remaining);
        if (rc != 0) {
            worker_stat_add(w, &w->stats.bind_timeouts, 1);
            return MDG_WM_BIND_RESOURCE_CONSTRAINT;
        }
        resp = (mdg_wm *)rq_root(arena);
        if (!resp ||
            mdg_wm_validate(resp, rq_used(arena)) != MDG_WM_OK ||
            resp->hdr.kind != MDG_WM_BIND_RESP || resp->hdr.worker != w->index ||
            resp->hdr.conn != conn_id ||
            mdg_wm_bind_resp_request_id(resp) != request_id ||
            mdg_wm_bind_resp_status(resp) == MDG_WM_BIND_STATUS_COUNT) {
            worker_stat_add(w, &w->stats.bind_stale_replies, 1);
            rq_arena_destroy(arena);
            continue;
        }
        status = mdg_wm_bind_resp_status(resp);
        if (status == MDG_WM_BIND_OK) {
            size_t n;

            jid = mdg_wm_bind_resp_jid(resp);
            if (!jid) {
                rq_arena_destroy(arena);
                return MDG_WM_BIND_RESOURCE_CONSTRAINT;
            }
            n = strlen(jid) + 1u;
            if (n > jid_cap) {
                rq_arena_destroy(arena);
                return MDG_WM_BIND_RESOURCE_CONSTRAINT;
            }
            memcpy(jid_out, jid, n);
        }
        rq_arena_destroy(arena);
        return status;
    }
}

/* ---- mailbox handling --------------------------------------------------- */

static void worker_start_raw_recv(mdg_worker *w, mdg_worker_conn *conn)
{
    xp_io_error e;

    if (!conn->stream || conn->closing || w->stopping || !conn->rx_buf)
        return;
    e = xp_io_recv(w->loop, conn->stream, conn->rx_buf, MDG_WORKER_RX_CAP,
                   conn);
    if (e != XP_IO_ERR_NONE)
        worker_conn_request_close(conn, MDG_WM_CLOSE_ERROR);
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

        if (!conn || conn->closing || !conn->stream ||
            (w->real_xm && !conn->xm)) {
            worker_stat_add(w, &w->stats.stale_dropped, 1);
            continue;
        }
        if (w->real_xm) {
            if (worker_conn_send_stanza(conn, items[i].stanza) == 0) {
                worker_stat_add(w, &w->stats.delivered, 1);
                conn->want_drain_request = 1;
            } else {
                worker_stat_add(w, &w->stats.delivery_errors, 1);
            }
            continue;
        }
        {
            char *bytes = NULL;
            size_t len = 0;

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
        mdg_worker_conn *c, *next;

        w->stopping = 1;
        for (c = w->conns; c; c = next) {
            next = c->next;
            worker_conn_request_close(c, MDG_WM_CLOSE_SHUTDOWN);
        }
        break;
    }
    case MDG_WM_CONN_CLOSE: {
        mdg_worker_conn *c = worker_conn_find(w, msg->hdr.conn);
        mdg_wm_close_reason reason = mdg_wm_conn_close_reason(msg);

        if (reason == MDG_WM_CLOSE_REASON_COUNT)
            reason = MDG_WM_CLOSE_NORMAL;
        if (c)
            worker_conn_request_close(c, reason);
        break;
    }
    case MDG_WM_DELIVERY:
        worker_process_delivery(w, msg);
        mdg_wm_release(msg);
        break;
    case MDG_WM_DRAIN_START: {
        mdg_worker_conn *c = worker_conn_find(w, msg->hdr.conn);

        if (c && !c->closing) {
            /* Offline drain stanza/step handling lands in Phase 3.5; the
             * message path and state-owner trigger are wired here. */
            c->needs_drive = 1;
        }
        break;
    }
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

/* ---- completions -------------------------------------------------------- */

static void worker_on_adopt_raw(mdg_worker *w, mdg_worker_conn *conn,
                                const xp_io_completion *cpl)
{
    if (cpl->result == XP_IO_OK && cpl->stream) {
        conn->stream = cpl->stream;
        conn->adopted = 1;
        worker_stat_add(w, &w->stats.adopted, 1);
        mdg_log(MDG_LOG_DEBUG, MDG_WORKER_COMPONENT,
                "worker %u adopted connection %llu", w->index,
                (unsigned long long)conn->id);
        if (w->stopping || conn->closing) {
            if (!conn->closing) {
                conn->closing = 1;
                conn->close_reason = MDG_WM_CLOSE_SHUTDOWN;
            }
            worker_conn_submit_close(conn);
            return;
        }
        conn->rx_buf = (unsigned char *)malloc(MDG_WORKER_RX_CAP);
        if (!conn->rx_buf) {
            worker_conn_request_close(conn, MDG_WM_CLOSE_ERROR);
            return;
        }
        worker_start_raw_recv(w, conn);
    } else {
        mdg_conn_id id = conn->id;

        worker_conn_remove(w, conn);
        worker_conn_free(conn);
        worker_stat_add(w, &w->stats.closed, 1);
        worker_send_close_event(w, id, MDG_WM_CLOSE_ERROR);
    }
}

static void worker_on_adopt_xm(mdg_worker *w, mdg_worker_conn *conn,
                               const xp_io_completion *cpl)
{
    xm_server_config sc;

    if (cpl->result != XP_IO_OK || !cpl->stream) {
        mdg_conn_id id = conn->id;

        worker_conn_remove(w, conn);
        worker_conn_free(conn);
        worker_stat_add(w, &w->stats.closed, 1);
        worker_send_close_event(w, id, MDG_WM_CLOSE_ERROR);
        return;
    }
    conn->stream = cpl->stream;
    conn->xm_out_cap = MDG_WORKER_XM_OUT_INIT;
    conn->xm_out = (char *)malloc(conn->xm_out_cap);
    if (!conn->xm_out) {
        worker_conn_request_close(conn, MDG_WM_CLOSE_ERROR);
        return;
    }
    memset(&sc, 0, sizeof sc);
    sc.domain = w->domain;
    sc.role = XM_ROLE_C2S;
    sc.tls = w->tls;
    sc.rng = w->rng;
    sc.transport.ctx = conn;
    sc.transport.read = worker_conn_transport_read;
    sc.transport.write = worker_conn_transport_write;
    sc.event = worker_conn_event;
    sc.event_user = conn;
    sc.out_buf = conn->xm_out;
    sc.out_cap = conn->xm_out_cap;
    sc.timeout_ms = 0;
    sc.require_tls = 1;
    sc.direct_tls = 0;
    sc.verify_client = 0;
    sc.allow_plain = 0;
    sc.max_auth_attempts = 0;
    sc.dialback_secret = NULL;
    sc.secret = worker_conn_secret;
    sc.secret_ctx = conn;
    sc.bind = worker_conn_bind;
    sc.bind_ctx = conn;
    sc.peer_auth = NULL;
    sc.peer_auth_ctx = NULL;
    sc.domain_fn = NULL;
    sc.domain_ctx = NULL;
    sc.precis = 0;
    sc.stream_management = 0;
    sc.sm_resume = 0;
    sc.require_channel_binding = 0;
    sc.s2s_require_sasl = 0;
    if (xms_create(&sc, &conn->xm) != XM_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_WORKER_COMPONENT,
                "worker %u cannot create XM connection", w->index);
        worker_conn_request_close(conn, MDG_WM_CLOSE_ERROR);
        return;
    }
    conn->adopted = 1;
    worker_stat_add(w, &w->stats.adopted, 1);
    mdg_log(MDG_LOG_DEBUG, MDG_WORKER_COMPONENT,
            "worker %u adopted connection %llu", w->index,
            (unsigned long long)conn->id);
    if (w->stopping || conn->closing) {
        worker_conn_request_close(conn, conn->closing ? conn->close_reason
                                                      : MDG_WM_CLOSE_SHUTDOWN);
        return;
    }
    worker_conn_drive(conn, 0);
}

static void worker_on_adopt(mdg_worker *w, mdg_worker_conn *conn,
                            const xp_io_completion *cpl)
{
    conn->adopt_pending = 0;
    if (w->real_xm)
        worker_on_adopt_xm(w, conn, cpl);
    else
        worker_on_adopt_raw(w, conn, cpl);
}

static void worker_on_recv(mdg_worker *w, mdg_worker_conn *conn,
                           const xp_io_completion *cpl)
{
    if (!conn)
        return;
    if (!w->real_xm) {
        if (cpl->result == XP_IO_OK) {
            if (cpl->bytes > 0 && !conn->closing && !w->stopping)
                worker_start_raw_recv(w, conn);
        } else if (cpl->result == XP_IO_EOF) {
            worker_conn_request_close(conn, MDG_WM_CLOSE_NORMAL);
        } else if (cpl->result == XP_IO_ERROR) {
            worker_conn_request_close(conn, MDG_WM_CLOSE_ERROR);
        }
        return;
    }
    conn->recv_pending = 0;
    if (conn->close_submitted || conn->draining || !conn->xm)
        return;
    switch (cpl->result) {
    case XP_IO_OK:
        if (cpl->bytes > 0) {
            conn->in_len += cpl->bytes;
            worker_conn_drive(conn, XM_IO_READ);
        }
        break;
    case XP_IO_EOF:
        conn->peer_closed = 1;
        mdg_log(MDG_LOG_DEBUG, MDG_WORKER_COMPONENT,
                "worker %u peer closed connection %llu", w->index,
                (unsigned long long)conn->id);
        worker_conn_drive(conn, XM_IO_READ);
        break;
    case XP_IO_ERROR:
        conn->peer_error = 1;
        conn->close_reason = MDG_WM_CLOSE_ERROR;
        mdg_log(MDG_LOG_DEBUG, MDG_WORKER_COMPONENT,
                "worker %u receive failed on connection %llu", w->index,
                (unsigned long long)conn->id);
        worker_conn_drive(conn, XM_IO_READ);
        break;
    case XP_IO_CANCELLED:
    default:
        break;
    }
}

static void worker_on_send(mdg_worker *w, mdg_worker_conn *conn,
                           const xp_io_completion *cpl)
{
    if (!conn)
        return;
    conn->send_pending = 0;
    if (cpl->result == XP_IO_OK) {
        if (cpl->bytes > 0 && conn->out_head) {
            mdg_worker_out_chunk *head = conn->out_head;
            size_t avail = head->len - head->off;
            size_t take = cpl->bytes < avail ? cpl->bytes : avail;

            head->off += take;
            conn->out_len -= take;
            if (head->off == head->len) {
                conn->out_head = head->next;
                if (!conn->out_head)
                    conn->out_tail = NULL;
                free(head->data);
                free(head);
            }
        }
    } else if (cpl->result == XP_IO_ERROR) {
        mdg_log(MDG_LOG_DEBUG, MDG_WORKER_COMPONENT,
                "worker %u send failed on connection %llu", w->index,
                (unsigned long long)conn->id);
        conn->peer_error = 1;
        conn->close_reason = MDG_WM_CLOSE_ERROR;
        worker_conn_out_clear(conn);
    } else {
        return;
    }
    if (conn->close_submitted)
        return;
    if (conn->out_len < MDG_WORKER_OUT_CAP)
        conn->write_blocked_ms = 0;
    if (conn->peer_error) {
        if (conn->xm && !conn->xm_closed)
            worker_conn_drive(conn, XM_IO_READ);
        else if (conn->draining)
            worker_conn_drain_step(conn);
        return;
    }
    if (conn->xm && !conn->xm_closed)
        worker_conn_drive(conn, XM_IO_WRITE);
    else if (conn->draining)
        worker_conn_drain_step(conn);
}

static void worker_on_timer(mdg_worker_conn *conn)
{
    conn->timer = NULL;
    if (conn->close_submitted)
        return;
    if (conn->drain_deadline_ms != 0) {
        uint64_t now = xp_io_now_ms(NULL);

        if (now >= conn->drain_deadline_ms) {
            mdg_log(MDG_LOG_DEBUG, MDG_WORKER_COMPONENT,
                    "worker %u drain deadline reached; closing stream",
                    conn->worker->index);
            worker_conn_submit_close(conn);
        } else if (conn->draining) {
            worker_conn_drain_step(conn);
        } else if (conn->xm && !conn->xm_closed) {
            worker_conn_drive(conn, 0);
        }
    } else if (conn->xm && !conn->xm_closed) {
        worker_conn_drive(conn, 0);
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
            "worker %u connection closed %llu", w->index,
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
    case XP_IO_OP_SEND:
        if (w->real_xm)
            worker_on_send(w, conn, cpl);
        break;
    case XP_IO_OP_TIMER:
        if (conn)
            worker_on_timer(conn);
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
    while ((arena = rq_accept(&w->bind_resp_ring)) != NULL)
        rq_arena_destroy(arena);
}

static void worker_thread_main(void *arg)
{
    mdg_worker *w = (mdg_worker *)arg;

    for (;;) {
        int rc;
#ifdef MDG_TEST_HOOKS
        int paused;

        xp_mutex_lock(&w->pause_mu);
        paused = w->test_paused;
        xp_mutex_unlock(&w->pause_mu);
        if (paused) {
            mdg_thread_sleep_ms(1);
            continue;
        }
#endif

        worker_drain_mailboxes(w);
        worker_service_needs_drive(w);
        worker_service_drain_requests(w);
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
        worker_service_needs_drive(w);
        worker_service_drain_requests(w);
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
    w->bind_timeout_ms = MDG_WORKER_BIND_TIMEOUT_DEFAULT_MS;
    xp_mutex_init(&w->stats_mu);
#ifdef MDG_TEST_HOOKS
    xp_mutex_init(&w->pause_mu);
#endif
    if (rq_ring_init(&w->open_ring, MDG_WORKER_MAILBOX_CAP) != 0)
        goto fail;
    w->rings_inited = 1;
    if (rq_ring_init(&w->ctl_ring, MDG_WORKER_MAILBOX_CAP) != 0)
        goto fail;
    if (rq_ring_init(&w->state_ring, MDG_WORKER_MAILBOX_CAP) != 0)
        goto fail;
    if (rq_ring_init_wake(&w->bind_resp_ring, MDG_WORKER_MAILBOX_CAP) != 0)
        goto fail;
    w->loop = xp_io_create();
    if (!w->loop)
        goto fail;
    return w;

fail:
    if (w->loop)
        xp_io_destroy(w->loop);
    if (w->rings_inited) {
        rq_ring_destroy(&w->bind_resp_ring);
        rq_ring_destroy(&w->state_ring);
        rq_ring_destroy(&w->ctl_ring);
        rq_ring_destroy(&w->open_ring);
    }
    xp_mutex_destroy(&w->stats_mu);
#ifdef MDG_TEST_HOOKS
    xp_mutex_destroy(&w->pause_mu);
#endif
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
    rq_ring_destroy(&w->bind_resp_ring);
    rq_ring_destroy(&w->state_ring);
    rq_ring_destroy(&w->ctl_ring);
    rq_ring_destroy(&w->open_ring);
    xp_mutex_destroy(&w->stats_mu);
#ifdef MDG_TEST_HOOKS
    xp_mutex_destroy(&w->pause_mu);
#endif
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
    } else if (kind == MDG_WM_DRAIN_START) {
        st = mdg_wm_drain_start_create(arena, w->index, conn, &msg);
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

int mdg_worker_post_drain_start(mdg_worker *w, mdg_conn_id conn_id)
{
    if (conn_id == MDG_WM_CONN_NONE)
        return -1;
    return worker_post_simple(w, MDG_WM_DRAIN_START, conn_id, 0);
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

#ifdef MDG_TEST_HOOKS
void mdg_worker_test_set_paused(mdg_worker *w, int paused)
{
    if (!w)
        return;
    xp_mutex_lock(&w->pause_mu);
    w->test_paused = paused;
    xp_mutex_unlock(&w->pause_mu);
    if (w->loop)
        xp_io_wake(w->loop);
}
#endif
