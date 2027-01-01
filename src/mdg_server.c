#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#endif

#include "mdg_server.h"

#include "mdg_acceptor.h"
#include "mdg_async.h"
#include "mdg_auth.h"
#include "mdg_write_gate.h"
#include "mdg_delivery.h"
#include "mdg_disco.h"
#include "mdg_jid.h"
#include "mdg_log.h"
#include "mdg_mam.h"
#include "mdg_mam_async.h"
#include "mdg_message.h"
#include "mdg_message_async.h"
#include "mdg_presence_async.h"
#include "mdg_muc.h"
#include "mdg_muc_async.h"
#include "mdg_presence.h"
#include "mdg_registry.h"
#include "mdg_roster.h"
#include "mdg_roster_async.h"
#include "mdg_router.h"
#include "mdg_stanza.h"
#include "mdg_state_owner.h"
#include "mdg_thread.h"
#include "mdg_worker.h"
#include "regionq.h"
#include "xmpp_conn.h"
#include "xmpp_io.h"
#include "xmpp_platform.h"
#include "xmpp_server.h"

#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <sys/socket.h>
#endif

#define MDG_SRV_IN_CAP 16384u
#define MDG_SRV_OUT_CAP (256u * 1024u)
#define MDG_SRV_IN_INIT 4096u
#define MDG_SRV_OUT_INIT 4096u
#define MDG_SRV_XM_OUT_CAP (64u * 1024u)
#define MDG_SRV_XM_OUT_INIT 4096u
#define MDG_SRV_OFFLINE_LOW_WATER 16384u
#define MDG_SRV_OFFLINE_BATCH_ITEMS 16u
#define MDG_SRV_OFFLINE_BATCH_BYTES 24576u
#define MDG_IQ_XML_MAX 32768ul
#define MDG_SRV_MAX_FILE (1024u * 1024u)
#define MDG_SRV_DRAIN_MS 2000u
#define MDG_SRV_WRITE_STALL_MS 5000u
#define MDG_SRV_COMPONENT "mdg_server"

typedef struct mdg_conn mdg_conn;

typedef enum {
    MDG_TIMER_CONN,
    MDG_TIMER_DRAIN,
    MDG_TIMER_MUC
} mdg_timer_kind;

typedef struct {
    mdg_timer_kind kind;
    void *owner; /* mdg_conn * or mdg_server * */
} mdg_timer_node;

typedef struct mdg_out_chunk {
    struct mdg_out_chunk *next;
    unsigned char *data;
    size_t len;
    size_t off; /* bytes already sent from this chunk (head only) */
    size_t cap;
} mdg_out_chunk;

struct mdg_conn {
    mdg_server *srv;
    xp_stream *stream;
    xm_conn *xm;
    /* Transport-side cache of the state-owned session (direct single-thread
     * mode only). The reverse link is the opaque c->token in session->conn;
     * state/handler code never dereferences that token. */
    mdg_session *session;
    mdg_conn_token token;
    unsigned char *in_buf;
    size_t in_cap;
    size_t in_off;
    size_t in_len;
    mdg_out_chunk *out_head;
    mdg_out_chunk *out_tail;
    size_t out_len; /* total queued bytes across chunks */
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
    int offline_drain;
    int read_again; /* transport read returned would-block in this drive */
    uint64_t write_blocked_ms; /* nonzero while the out queue is at cap */
    uint64_t drain_deadline_ms; /* nonzero while draining toward a close */
    xp_timer *timer;
    mdg_timer_node timer_node;
    xa_scram_verifier scram;
    mdg_conn *next;
};

/* State-owner-only deferred session release table. Entries identify a
 * closing/unavailable session by opaque conn id + serial + full JID; the raw
 * session pointer stays server-owned and is never placed in async payloads or
 * op_ctx. */
typedef struct mdg_closing_session {
    mdg_conn_id conn;
    uint64_t session_serial;
    char bare[MDG_JID_MAX];
    char full[MDG_JID_MAX];
    uint32_t worker_index;
    mdg_session *session;
    int seen_close;
    struct mdg_closing_session *next;
} mdg_closing_session;

struct mdg_server {
    mdg_config cfg;
    xa_db *db;
    xmp_persistence *store;
    mdg_registry *registry;
    mdg_router router;
    mdg_roster roster;
    mdg_mam mam;
    mdg_muc muc;
    mdg_presence presence;
    mdg_message messages;
    mdg_delivery_sink sink;
    uint64_t next_conn_token;
    int worker_mode;
    int rq_inited;
    mdg_state_owner *state_owner;
    mdg_async *async;
    mdg_write_gate *write_gate;
    uint64_t next_session_serial;
    mdg_acceptor *acceptor;
    mdg_worker **workers;
    uint32_t worker_count;
    mdg_session **worker_drain_sessions;
    size_t worker_drain_count;
    size_t worker_drain_cap;
    mdg_closing_session *closing;
    uint64_t worker_next_muc_sweep_ms;
    xm_tls *tls;
    xm_rng *rng;
    xp_io *loop;
    xp_listener *listener;
    mdg_conn *conns;
    int stopping;
    int global_inited;
    xp_timer *drain_timer;
    mdg_timer_node drain_timer_node;
    xp_timer *muc_timer;
    mdg_timer_node muc_timer_node;
};

/* ---- small helpers ----------------------------------------------------- */

static void mdg_srv_set_err(char *err, size_t err_cap, const char *fmt, ...)
{
    va_list ap;

    if (!err || err_cap == 0) {
        return;
    }
    va_start(ap, fmt);
    vsnprintf(err, err_cap, fmt, ap);
    va_end(ap);
    err[err_cap - 1] = '\0';
}

static const char *mdg_io_error_name(xp_io_error e)
{
    switch (e) {
    case XP_IO_ERR_NONE: return "no error";
    case XP_IO_ERR_INVALID: return "invalid argument";
    case XP_IO_ERR_BUSY: return "busy";
    case XP_IO_ERR_ADDRESS_IN_USE: return "address already in use";
    case XP_IO_ERR_ACCESS: return "permission denied";
    case XP_IO_ERR_REFUSED: return "connection refused";
    case XP_IO_ERR_RESET: return "connection reset";
    case XP_IO_ERR_TIMEOUT: return "timed out";
    case XP_IO_ERR_NO_MEMORY: return "out of memory";
    case XP_IO_ERR_SYSTEM: return "system error";
    default: return "unknown error";
    }
}

static int mdg_read_pem_file(const char *path, const char *label,
                             unsigned char **out, size_t *out_len, char *err,
                             size_t err_cap)
{
    FILE *f;
    long size;
    unsigned char *buf;
    size_t got;

    *out = NULL;
    *out_len = 0;
    f = fopen(path, "rb");
    if (!f) {
        mdg_srv_set_err(err, err_cap, "cannot open %s file '%s': %s", label,
                        path, strerror(errno));
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        mdg_srv_set_err(err, err_cap, "cannot read %s file '%s'", label, path);
        return -1;
    }
    size = ftell(f);
    if (size < 0 || (unsigned long)size > MDG_SRV_MAX_FILE ||
        fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        mdg_srv_set_err(err, err_cap,
                        "%s file '%s' is unreadable or larger than %u bytes",
                        label, path, (unsigned)MDG_SRV_MAX_FILE);
        return -1;
    }
    buf = (unsigned char *)malloc((size_t)size + 1);
    if (!buf) {
        fclose(f);
        mdg_srv_set_err(err, err_cap, "out of memory");
        return -1;
    }
    got = size > 0 ? fread(buf, 1, (size_t)size, f) : 0;
    fclose(f);
    if (got != (size_t)size) {
        free(buf);
        mdg_srv_set_err(err, err_cap, "cannot read %s file '%s'", label, path);
        return -1;
    }
    buf[got] = '\0';
    *out = buf;
    *out_len = got;
    return 0;
}

/* ---- forward declarations --------------------------------------------- */

static void mdg_server_on_completion(void *user,
                                     const xp_io_completion *completion);
static void mdg_conn_drive(mdg_conn *c, unsigned ready);
static void mdg_conn_free(mdg_conn *c);
static void mdg_conn_deliver(mdg_conn *target, const sg_node *stanza);
static void mdg_server_sink_deliver(void *ctx, void *handle,
                                    const sg_node *stanza);
static void mdg_server_deliver_token(mdg_server *srv, mdg_conn_token token,
                                     const sg_node *stanza);
static void mdg_server_deliver_out(mdg_server *srv, const mdg_out *out);
static mdg_conn *mdg_server_find_conn(mdg_server *srv, mdg_conn_token token);
static void mdg_server_worker_delivery(void *ctx, uint32_t worker_index,
                                       mdg_conn_id conn_id,
                                       const unsigned char *xml, size_t len);
static void mdg_server_worker_event(void *ctx, mdg_state_owner *owner,
                                    uint32_t worker_index,
                                    const mdg_wm *msg);
static void mdg_server_worker_event_dispatch(mdg_server *srv,
                                             uint32_t worker_index,
                                             const mdg_wm *msg);
static int mdg_server_run_workers(mdg_server *srv);

/* ---- connection timers and buffers ------------------------------------ */

static void mdg_conn_cancel_timer(mdg_conn *c)
{
    if (c->timer) {
        xp_io_timer_cancel(c->srv->loop, c->timer);
        c->timer = NULL;
    }
}

static void mdg_conn_arm_drain_deadline(mdg_conn *c)
{
    if (c->drain_deadline_ms == 0) {
        uint64_t now = xp_io_now_ms(c->srv->loop);

        c->drain_deadline_ms =
            (now != 0 ? now : 1) + MDG_SRV_WRITE_STALL_MS;
    }
}

static void mdg_conn_arm_timer(mdg_conn *c)
{
    uint64_t now = xp_io_now_ms(c->srv->loop);
    int ms;

    if (c->timer) {
        xp_io_timer_cancel(c->srv->loop, c->timer);
        c->timer = NULL;
    }
    ms = (c->xm && !c->xm_closed) ? xm_next_timeout_ms(c->xm) : -1;
    if (c->drain_deadline_ms == 0 && c->write_blocked_ms != 0) {
        uint64_t elapsed = now > c->write_blocked_ms
                               ? now - c->write_blocked_ms
                               : 0;
        uint64_t rem = elapsed >= MDG_SRV_WRITE_STALL_MS
                           ? 0
                           : MDG_SRV_WRITE_STALL_MS - elapsed;

        if (rem > 0x7fffffffu) {
            rem = 0x7fffffffu;
        }
        if (ms < 0 || (int)rem < ms) {
            ms = (int)rem;
        }
    }
    if (!c->close_submitted && c->drain_deadline_ms != 0) {
        uint64_t rem = c->drain_deadline_ms > now
                           ? c->drain_deadline_ms - now
                           : 0;
        if (rem > 0x7fffffffu) {
            rem = 0x7fffffffu;
        }
        if (ms < 0 || (int)rem < ms) {
            ms = (int)rem;
        }
    }
    if (ms >= 0) {
        uint64_t deadline = now + (uint64_t)(unsigned)ms;

        c->timer = xp_io_timer_add(c->srv->loop, deadline, &c->timer_node);
    }
}

static void mdg_conn_out_clear(mdg_conn *c)
{
    mdg_out_chunk *chunk = c->out_head;

    while (chunk) {
        mdg_out_chunk *next = chunk->next;

        free(chunk->data);
        free(chunk);
        chunk = next;
    }
    c->out_head = NULL;
    c->out_tail = NULL;
    c->out_len = 0;
}

/* Grows the receive buffer up to MDG_SRV_IN_CAP. Only called when no recv is
 * outstanding (the allocator may move the buffer). Returns 0 on success or
 * when the existing buffer already fits. */
static int mdg_conn_in_reserve(mdg_conn *c, size_t need)
{
    size_t ncap;
    unsigned char *grown;

    if (need <= c->in_cap) {
        return 0;
    }
    if (c->in_cap >= MDG_SRV_IN_CAP) {
        return -1;
    }
    ncap = c->in_cap ? c->in_cap : MDG_SRV_IN_INIT;
    while (ncap < need) {
        if (ncap >= MDG_SRV_IN_CAP / 2) {
            ncap = MDG_SRV_IN_CAP;
            break;
        }
        ncap *= 2;
    }
    grown = (unsigned char *)realloc(c->in_buf, ncap);
    if (!grown) {
        return -1;
    }
    c->in_buf = grown;
    c->in_cap = ncap;
    return 0;
}

static size_t mdg_out_chunk_cap(size_t cur, size_t need)
{
    size_t cap = cur ? cur : MDG_SRV_OUT_INIT;

    while (cap < need) {
        if (cap >= MDG_SRV_OUT_CAP / 2) {
            cap = MDG_SRV_OUT_CAP;
            break;
        }
        cap *= 2;
    }
    return cap;
}

/* Appends bytes to the tail of the queued output. New chunks are allocated on
 * demand; the chunk currently pinned by an in-flight send is never moved. */
static int mdg_conn_out_append(mdg_conn *c, const unsigned char *buf, size_t n)
{
    mdg_out_chunk *chunk = c->out_tail;

    if (n == 0) {
        return 0;
    }
    if (chunk && chunk == c->out_head && !c->send_pending && chunk->off > 0) {
        size_t remaining = chunk->len - chunk->off;

        if (remaining > 0) {
            memmove(chunk->data, chunk->data + chunk->off, remaining);
        }
        chunk->len = remaining;
        chunk->off = 0;
    }
    if (!chunk || (chunk == c->out_head && c->send_pending)) {
        size_t cap = mdg_out_chunk_cap(chunk ? chunk->cap : 0, n);
        mdg_out_chunk *fresh = (mdg_out_chunk *)calloc(1, sizeof *fresh);

        if (!fresh) {
            return -1;
        }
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
        size_t cap = mdg_out_chunk_cap(chunk->cap, chunk->len + n);
        unsigned char *grown = (unsigned char *)realloc(chunk->data, cap);

        if (!grown) {
            return -1;
        }
        chunk->data = grown;
        chunk->cap = cap;
    }
    memcpy(chunk->data + chunk->len, buf, n);
    chunk->len += n;
    c->out_len += n;
    return 0;
}

/* Grows the XmppConnection output staging buffer geometrically up to
 * MDG_SRV_XM_OUT_CAP, preserving the bytes already pending. */
static int mdg_conn_xm_out_grow(mdg_conn *c)
{
    size_t ncap;
    size_t pending;
    char *grown;
    xm_status st;

    if (!c || !c->xm || c->xm_out_cap >= MDG_SRV_XM_OUT_CAP) {
        return -1;
    }
    ncap = c->xm_out_cap ? c->xm_out_cap * 2 : MDG_SRV_XM_OUT_INIT;
    if (ncap < c->xm_out_cap || ncap > MDG_SRV_XM_OUT_CAP) {
        ncap = MDG_SRV_XM_OUT_CAP;
    }
    pending = xm_out_pending(c->xm);
    if (pending > ncap) {
        return -1;
    }
    grown = (char *)malloc(ncap);
    if (!grown) {
        return -1;
    }
    if (pending > 0) {
        memcpy(grown, c->xm_out, pending);
    }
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

/* ---- lifecycle --------------------------------------------------------- */

static void mdg_conn_submit_close(mdg_conn *c)
{
    if (c->close_submitted) {
        return;
    }
    mdg_conn_cancel_timer(c);
    mdg_conn_out_clear(c);
    c->offline_drain = 0;
    c->close_submitted = 1;
    if (c->stream) {
        xp_io_error e = xp_io_close(c->srv->loop, c->stream, c);
        if (e != XP_IO_ERR_NONE) {
            mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                    "cannot close stream: %s", mdg_io_error_name(e));
        }
    }
}

static void mdg_conn_try_send(mdg_conn *c)
{
    mdg_out_chunk *head;

    if (!c->stream || c->close_submitted || c->send_pending ||
        c->out_len == 0 || c->peer_error) {
        return;
    }
    while (c->out_head && c->out_head->off == c->out_head->len) {
        head = c->out_head;
        c->out_head = head->next;
        if (!c->out_head) {
            c->out_tail = NULL;
        }
        free(head->data);
        free(head);
    }
    head = c->out_head;
    if (!head) {
        return;
    }
    if (xp_io_send(c->srv->loop, c->stream, head->data + head->off,
                   head->len - head->off, c) == XP_IO_ERR_NONE) {
        c->send_pending = 1;
    } else {
        mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT, "cannot submit send");
        c->peer_error = 1;
        mdg_conn_out_clear(c);
    }
}

static void mdg_conn_drain_step(mdg_conn *c)
{
    if (c->close_submitted) {
        return;
    }
    if (c->send_pending) {
        mdg_conn_arm_timer(c);
        return;
    }
    if (c->out_len > 0 && c->stream && !c->peer_error) {
        mdg_conn_try_send(c);
        if (c->close_submitted) {
            return;
        }
        if (c->send_pending) {
            mdg_conn_arm_timer(c);
            return;
        }
        mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
                "cannot flush queued output; closing stream");
    }
    mdg_conn_submit_close(c);
}

static void mdg_conn_try_recv(mdg_conn *c)
{
    size_t unread;
    size_t free_space;

    if (!c->stream || !c->xm || c->xm_closed || c->draining ||
        c->close_submitted || c->recv_pending || c->peer_closed ||
        c->peer_error) {
        return;
    }
    /* Compaction is only safe while no recv is outstanding: a pending recv
     * writes at in_buf + in_len, and in_len must stay fixed at that offset
     * until the completion arrives. */
    unread = c->in_len - c->in_off;
    if (unread >= 1024) {
        return;
    }
    if (c->in_off > 0) {
        if (unread > 0) {
            memmove(c->in_buf, c->in_buf + c->in_off, unread);
        }
        c->in_off = 0;
        c->in_len = unread;
    }
    free_space = c->in_cap - c->in_len;
    if (free_space < 1024) {
        size_t need = c->in_len + 1024;

        if (need > MDG_SRV_IN_CAP) {
            need = MDG_SRV_IN_CAP;
        }
        if (mdg_conn_in_reserve(c, need) != 0) {
            if (c->in_cap < MDG_SRV_IN_CAP) {
                mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                        "cannot allocate receive buffer");
                c->peer_error = 1;
            }
            return;
        }
        free_space = c->in_cap - c->in_len;
        if (free_space < 1024) {
            return;
        }
    }
    if (xp_io_recv(c->srv->loop, c->stream, c->in_buf + c->in_len,
                   free_space, c) == XP_IO_ERR_NONE) {
        c->recv_pending = 1;
    } else {
        mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT, "cannot submit receive");
        c->peer_error = 1;
    }
}

static void mdg_conn_release_session(mdg_conn *c)
{
    c->offline_drain = 0;
    if (c->session) {
        mdg_out out;
        mdg_out mout;

        memset(&mout, 0, sizeof mout);
        if (mdg_muc_session_leave_all(&c->srv->muc, c->session, &mout) != 0) {
            mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                    "muc leave handling failed");
        } else {
            mdg_server_deliver_out(c->srv, &mout);
        }
        mdg_out_free(&mout);
        memset(&out, 0, sizeof out);
        if (mdg_presence_session_end(&c->srv->presence, c->session, &out) !=
            0) {
            mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                    "presence handling failed");
        } else {
            mdg_server_deliver_out(c->srv, &out);
        }
        mdg_out_free(&out);
        mdg_registry_release(c->srv->registry, c->session);
        mdg_session_free(c->session);
        c->session = NULL;
    }
}

static void mdg_conn_force_close(mdg_conn *c, const char *reason)
{
    c->offline_drain = 0;
    if (c->close_submitted) {
        return;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT, "closing connection: %s",
            reason);
    mdg_conn_cancel_timer(c);
    if (c->xm) {
        xm_destroy(c->xm);
        c->xm = NULL;
    }
    c->xm_closed = 1;
    c->draining = 1;
    mdg_conn_release_session(c);
    mdg_conn_submit_close(c);
}

static void mdg_conn_finalize_closed(mdg_conn *c)
{
    c->offline_drain = 0;
    if (c->xm) {
        xm_destroy(c->xm);
        c->xm = NULL;
    }
    c->xm_closed = 1;
    mdg_conn_cancel_timer(c);
    mdg_conn_release_session(c);
    c->draining = 1;
    mdg_conn_arm_drain_deadline(c);
    mdg_conn_drain_step(c);
}

static void mdg_conn_drain_offline(mdg_conn *c)
{
    mdg_server *srv = c->srv;

    while (c->offline_drain && c->session && c->xm && !c->xm_closed &&
           !c->draining && !c->close_submitted &&
           xm_out_pending(c->xm) + c->out_len < MDG_SRV_OFFLINE_LOW_WATER) {
        int avail = 0, prio = 0, has_more = 0, rc;
        mdg_out out;
        xm_state state = xm_conn_state(c->xm);

        if (state == XM_STATE_CLOSING || state == XM_STATE_FAILED ||
            state == XM_STATE_CLOSED) {
            c->offline_drain = 0;
            break;
        }
        if (!mdg_presence_session_status(&srv->presence, c->session, &avail,
                                         &prio) ||
            !avail || prio < 0) {
            c->offline_drain = 0;
            break;
        }
        memset(&out, 0, sizeof out);
        rc = mdg_message_offline_step(&srv->messages, c->session,
                                      MDG_SRV_OFFLINE_BATCH_ITEMS,
                                      MDG_SRV_OFFLINE_BATCH_BYTES, &out,
                                      &has_more);
        if (rc != 0) {
            mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                    "offline message step failed");
            mdg_out_free(&out);
            c->offline_drain = 0;
            break;
        }
        mdg_server_deliver_out(srv, &out);
        mdg_out_free(&out);
        if (!has_more) {
            c->offline_drain = 0;
            break;
        }
    }
}

static void mdg_conn_schedule(mdg_conn *c)
{
    uint64_t now;
    xm_state state;

    if (!c->xm || c->xm_closed || c->draining || c->close_submitted) {
        return;
    }
    state = xm_conn_state(c->xm);
    if (c->drain_deadline_ms == 0 &&
        (state == XM_STATE_CLOSING || state == XM_STATE_FAILED)) {
        /* A close is under way while the library object is still alive;
         * bound its remaining drain from the moment the close was observed. */
        mdg_conn_arm_drain_deadline(c);
    }
    if (!c->peer_error) {
        mdg_conn_try_recv(c);
        if (!c->peer_error) {
            mdg_conn_try_send(c);
        }
    }
    if (c->peer_error) {
        mdg_conn_force_close(c, "transport error");
        return;
    }
    mdg_conn_drain_offline(c);
    now = xp_io_now_ms(c->srv->loop);
    if (c->drain_deadline_ms == 0) {
        if (c->out_len < MDG_SRV_OUT_CAP) {
            c->write_blocked_ms = 0;
        } else if (c->write_blocked_ms == 0 && c->send_pending) {
            c->write_blocked_ms = now != 0 ? now : 1;
        }
        if (c->write_blocked_ms != 0 && now >= c->write_blocked_ms &&
            now - c->write_blocked_ms >= MDG_SRV_WRITE_STALL_MS) {
            mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                    "outbound queue stalled at %u bytes; closing connection",
                    (unsigned)MDG_SRV_OUT_CAP);
            mdg_conn_force_close(c, "outbound queue stalled");
            return;
        }
    }
    mdg_conn_arm_timer(c);
}

static void mdg_conn_drive(mdg_conn *c, unsigned ready)
{
    int guard = 0;

    c->needs_drive = 0;
    if (c->close_submitted) {
        return;
    }
    if (!c->xm) {
        if (c->draining) {
            mdg_conn_drain_step(c);
        }
        return;
    }
    while (c->xm && !c->xm_closed && guard < 256) {
        unsigned want = 0;
        unsigned r = ready | XM_IO_READ;
        xm_state state;

        c->read_again = 0;
        guard++;
        (void)xm_drive(c->xm, r, &want);
        ready = 0;
        if (c->xm_closed || !c->xm) {
            break;
        }
        /* Keep driving while the transport or the TLS layer may still hold
         * data: read_again is set only once a transport read would block. */
        state = xm_conn_state(c->xm);
        if (state != XM_STATE_CLOSING && state != XM_STATE_FAILED &&
            state != XM_STATE_CLOSED && (want & XM_IO_READ) != 0 &&
            !c->read_again) {
            continue;
        }
        break;
    }
    if (c->xm_closed) {
        mdg_conn_finalize_closed(c);
        return;
    }
    if (c->xm) {
        mdg_conn_schedule(c);
    }
}

static void mdg_conn_free(mdg_conn *c)
{
    mdg_server *srv = c->srv;
    mdg_conn **link = &srv->conns;

    if (c->timer && srv->loop) {
        xp_io_timer_cancel(srv->loop, c->timer);
        c->timer = NULL;
    }
    while (*link && *link != c) {
        link = &(*link)->next;
    }
    if (*link == c) {
        *link = c->next;
    }
    if (c->xm) {
        xm_destroy(c->xm);
        c->xm = NULL;
    }
    mdg_conn_release_session(c);
    if (c->token) {
        (void)mdg_delivery_sink_unregister(&srv->sink, c->token);
        c->token = MDG_CONN_TOKEN_NONE;
    }
    free(c->in_buf);
    mdg_conn_out_clear(c);
    free(c->xm_out);
    free(c);
}

/* ---- transport callbacks ---------------------------------------------- */

static xm_io_status mdg_conn_transport_read(void *ctx, unsigned char *buf,
                                            size_t cap, size_t *n)
{
    mdg_conn *c = (mdg_conn *)ctx;
    size_t avail = c->in_len - c->in_off;

    *n = 0;
    if (avail > 0) {
        size_t take = avail < cap ? avail : cap;

        memcpy(buf, c->in_buf + c->in_off, take);
        /* Advance only the read offset: in_len is the write offset of any
         * outstanding recv and must not move until that completion arrives
         * (in_off may equal in_len meanwhile). */
        c->in_off += take;
        *n = take;
        return XM_IO_OK;
    }
    if (c->peer_error) {
        return XM_IO_ERROR;
    }
    if (c->peer_closed) {
        return XM_IO_EOF;
    }
    c->read_again = 1;
    return XM_IO_AGAIN;
}

static xm_io_status mdg_conn_transport_write(void *ctx,
                                             const unsigned char *buf,
                                             size_t len, size_t *n)
{
    mdg_conn *c = (mdg_conn *)ctx;
    size_t room;
    size_t take;

    *n = 0;
    if (len == 0) {
        return XM_IO_OK;
    }
    if (c->peer_error) {
        return XM_IO_ERROR;
    }
    room = MDG_SRV_OUT_CAP - c->out_len;
    take = len < room ? len : room;
    if (take > 0) {
        if (mdg_conn_out_append(c, buf, take) != 0) {
            mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                    "cannot allocate output buffer");
            return XM_IO_ERROR;
        }
        *n = take;
        return XM_IO_OK;
    }
    if (c->write_blocked_ms == 0) {
        c->write_blocked_ms = xp_io_now_ms(c->srv->loop);
        if (c->write_blocked_ms == 0) {
            c->write_blocked_ms = 1;
        }
    }
    return XM_IO_AGAIN;
}

/* ---- auth and bind callbacks ------------------------------------------ */

static const char *mdg_mech_name(xm_sasl_mech mech)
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

static int mdg_conn_secret(void *ctx, const char *authcid, xm_sasl_mech mech,
                           xm_secret *out)
{
    mdg_conn *c = (mdg_conn *)ctx;
    mdg_server *srv = c->srv;
    xm_sasl_mech lookup_mech;

    if (!authcid || !out) {
        return 1;
    }
    /* Channel-bound -PLUS variants use the same SCRAM verifier as the base
     * mechanism; XmppConnection verifies the binding itself. */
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
    if (mdg_auth_secret_lookup(srv->db, srv->cfg.domain, authcid, lookup_mech,
                               &c->scram) != 0) {
        return 1;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
            "SASL mechanism %s accepted for %s", mdg_mech_name(mech), authcid);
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

static int mdg_conn_random(void *ctx, unsigned char *buf, size_t len)
{
    (void)ctx;
    return xp_random_bytes(buf, len);
}

static uint64_t mdg_server_next_session_serial(mdg_server *srv)
{
    srv->next_session_serial++;
    if (srv->next_session_serial == 0)
        srv->next_session_serial++;
    return srv->next_session_serial;
}

static xm_bind_result mdg_conn_bind(void *ctx, const char *authcid,
                                    const char *requested_resource,
                                    char *jid_out, size_t jid_cap)
{
    mdg_conn *c = (mdg_conn *)ctx;
    mdg_server *srv = c->srv;
    mdg_session *session = NULL;
    mdg_session *superseded = NULL;
    mdg_bind_status st;
    size_t need;

    if (!authcid || !jid_out || jid_cap == 0) {
        return XM_BIND_RESOURCE_CONSTRAINT;
    }
    st = mdg_registry_bind(srv->registry, authcid, srv->cfg.domain,
                           requested_resource, c->token, mdg_conn_random, srv,
                           &session, &superseded);
    if (st == MDG_BIND_NOT_ALLOWED) {
        mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
                "bind not allowed for '%s'", authcid);
        return XM_BIND_NOT_ALLOWED;
    }
    if (st != MDG_BIND_OK || !session) {
        mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
                "bind failed for '%s' (resource constraint)", authcid);
        return XM_BIND_RESOURCE_CONSTRAINT;
    }
    need = strlen(session->full) + 1;
    if (need > jid_cap) {
        mdg_log(MDG_LOG_WARN, MDG_SRV_COMPONENT,
                "bound JID does not fit the connection buffer");
        mdg_registry_release(srv->registry, session);
        mdg_session_free(session);
        return XM_BIND_RESOURCE_CONSTRAINT;
    }
    memcpy(jid_out, session->full, need);
    session->serial = mdg_server_next_session_serial(srv);
    if (c->session != NULL) {
        /* A same-connection rebind of its own resource reports the old
         * session as superseded; release_session already handles it. */
        if (superseded == c->session) {
            superseded = NULL;
        }
        mdg_conn_release_session(c);
    }
    c->session = session;
    if (superseded != NULL) {
        mdg_conn *old = mdg_server_find_conn(srv, superseded->conn);

        mdg_log(MDG_LOG_INFO, MDG_SRV_COMPONENT, "superseding session %s",
                superseded->full);
        if (old) {
            old->offline_drain = 0;
        }
        if (old && old->xm && !old->xm_closed) {
            (void)xm_close(old->xm);
            old->needs_drive = 1;
        } else if (old) {
            old->needs_drive = 1;
        }
    }
    return XM_BIND_OK;
}

/* ---- event callback ---------------------------------------------------- */

static void mdg_conn_deliver(mdg_conn *target, const sg_node *stanza)
{
    xm_status st;

    if (!target || !target->xm || target->xm_closed || target->draining ||
        target->close_submitted) {
        mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
                "dropping stanza for closed connection");
        return;
    }
    for (;;) {
        size_t pending = xm_out_pending(target->xm);

        st = xm_send_stanza(target->xm, stanza);
        if (st == XM_OK) {
            target->needs_drive = 1;
            return;
        }
        /* ENOSPC (empty buffer too small) and EBUSY with pending bytes can
         * mean the staging buffer needs to grow; SM unacked-limit EBUSY on an
         * empty buffer cannot be fixed by growing. */
        if ((st != XM_EBUSY && st != XM_ENOSPC) ||
            (st == XM_EBUSY && pending == 0) ||
            target->xm_out_cap >= MDG_SRV_XM_OUT_CAP) {
            break;
        }
        if (mdg_conn_xm_out_grow(target) != 0) {
            break;
        }
    }
    /* XM_ENOSPC/XM_EBUSY mean the stanza did not fit the library's staging
     * buffer (or the output queue is backed up); drop just this stanza. The
     * queue-cap and stall watchdogs handle real overload, so a sender cannot
     * disconnect a recipient with one large stanza. */
    mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
            "cannot send stanza (%d); dropping stanza", (int)st);
}

/* ---- delivery sink (transport side) ------------------------------------ */

/* Direct single-thread backend: resolve the opaque token to the transport
 * connection object. Only this transport-side callback casts a registered
 * sink handle back to mdg_conn *. */
static void mdg_server_sink_deliver(void *ctx, void *handle,
                                    const sg_node *stanza)
{
    (void)ctx;
    mdg_conn_deliver((mdg_conn *)handle, stanza);
}

static void mdg_server_deliver_token(mdg_server *srv, mdg_conn_token token,
                                     const sg_node *stanza)
{
    if (mdg_delivery_sink_deliver(&srv->sink, token, stanza) != 0) {
        mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
                "dropping stanza for unknown connection token");
    }
}

static void mdg_server_deliver_out(mdg_server *srv, const mdg_out *out)
{
    if (mdg_delivery_sink_deliver_out(&srv->sink, out) != 0) {
        mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
                "dropping stanza for unknown connection token");
    }
}

static mdg_conn *mdg_server_find_conn(mdg_server *srv, mdg_conn_token token)
{
    void *handle = NULL;

    if (mdg_delivery_sink_lookup(&srv->sink, token, &handle) != 0) {
        return NULL;
    }
    return (mdg_conn *)handle;
}

/* ---- worker/mailbox mode callbacks (Phase 3.3) ------------------------- */

static mdg_conn_token mdg_server_worker_token(mdg_conn_id id)
{
    return (mdg_conn_token)(uintptr_t)id;
}

static mdg_conn_id mdg_server_worker_conn_id(mdg_conn_token token)
{
    return (mdg_conn_id)(uintptr_t)token;
}

static mdg_closing_session *mdg_closing_find(mdg_server *srv,
                                             mdg_conn_id conn,
                                             uint64_t session_serial,
                                             const char *full)
{
    mdg_closing_session *e;

    if (!srv || !full)
        return NULL;
    for (e = srv->closing; e; e = e->next) {
        if (e->conn == conn && e->session_serial == session_serial &&
            strcmp(e->full, full) == 0)
            return e;
    }
    return NULL;
}

static mdg_closing_session *mdg_closing_find_session(mdg_server *srv,
                                                     const mdg_session *s)
{
    mdg_closing_session *e;

    if (!srv || !s)
        return NULL;
    for (e = srv->closing; e; e = e->next) {
        if (e->session == s)
            return e;
    }
    return NULL;
}

static void mdg_closing_unlink(mdg_server *srv, mdg_closing_session *entry)
{
    mdg_closing_session **pp = &srv->closing;

    if (!srv || !entry)
        return;
    while (*pp && *pp != entry)
        pp = &(*pp)->next;
    if (*pp == entry)
        *pp = entry->next;
    entry->next = NULL;
}

static void mdg_server_worker_delivery(void *ctx, uint32_t worker_index,
                                       mdg_conn_id conn_id,
                                       const unsigned char *xml, size_t len)
{
    (void)ctx;
    (void)xml;
    mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
            "worker %u delivered %zu bytes to connection %llu", worker_index,
            len, (unsigned long long)conn_id);
}

static void mdg_server_worker_drain_remove(mdg_server *srv,
                                           const mdg_session *session);

/* State-owner-side session end for a worker connection: MUC leave / presence
 * session-end outputs are routed back through the frozen delivery batches
 * while this connection's routing entry still exists; then registry release
 * and session free. In worker async mode destroy-needed occupied rooms are
 * chained on the writer and the final presence/release/free step is deferred
 * through the closing-session table. Returns 1 when deferred, 0 when done.
 * Runs on the state-owner thread only. */
static int mdg_server_worker_session_end(mdg_server *srv,
                                         mdg_session *session)
{
    mdg_out mout, out;
    size_t pending = 0;
    mdg_closing_session *entry;

    if (!srv || !session)
        return 0;
    if (mdg_closing_find_session(srv, session)) {
        mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
                "duplicate session end ignored for %s", session->full);
        return 1;
    }
    if (srv->async && session->conn != MDG_CONN_TOKEN_NONE)
        mdg_async_conn_dropped(srv->async,
                               mdg_server_worker_conn_id(session->conn));
    mdg_server_worker_drain_remove(srv, session);
    memset(&mout, 0, sizeof mout);
    if (srv->worker_mode && srv->async && srv->muc.enabled) {
        if (mdg_muc_async_leave_all(srv->async, &srv->muc, session, 0, 1,
                                    &mout, &pending) != 0) {
            mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                    "muc async leave handling failed");
            pending = 0;
            mdg_out_free(&mout);
            memset(&mout, 0, sizeof mout);
        }
    } else if (mdg_muc_session_leave_all(&srv->muc, session, &mout) != 0) {
        mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                "muc leave handling failed");
    }
    if (mout.count > 0)
        (void)mdg_state_owner_queue_out_routed(srv->state_owner, &mout);
    mdg_out_free(&mout);
    if (pending > 0) {
        mdg_conn_id conn_id = mdg_server_worker_conn_id(session->conn);
        uint32_t worker_index = 0;

        entry = mdg_closing_find(srv, conn_id, session->serial, session->full);
        if (!entry) {
            entry = (mdg_closing_session *)calloc(1, sizeof *entry);
            if (entry) {
                memset(entry, 0, sizeof *entry);
                entry->conn = conn_id;
                entry->session_serial = session->serial;
                snprintf(entry->bare, sizeof entry->bare, "%s",
                         session->bare);
                snprintf(entry->full, sizeof entry->full, "%s",
                         session->full);
                (void)mdg_state_owner_conn_lookup(srv->state_owner, conn_id,
                                                  &worker_index, NULL);
                entry->worker_index = worker_index;
                entry->session = session;
                entry->next = srv->closing;
                srv->closing = entry;
            } else {
                mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                        "cannot allocate closing session for %s; releasing "
                        "now while leave chain finishes",
                        session->full);
            }
        }
        if (entry) {
            mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
                    "session end deferred for %s", session->full);
            return 1;
        }
    }
    memset(&out, 0, sizeof out);
    if (mdg_presence_session_end(&srv->presence, session, &out) != 0) {
        mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                "presence handling failed");
    } else if (out.count > 0) {
        (void)mdg_state_owner_queue_out_routed(srv->state_owner, &out);
    }
    mdg_out_free(&out);
    mdg_registry_release(srv->registry, session);
    mdg_session_free(session);
    return 0;
}

static int mdg_server_worker_drain_contains(const mdg_server *srv,
                                            const mdg_session *session)
{
    size_t i;

    if (!srv || !session)
        return 0;
    for (i = 0; i < srv->worker_drain_count; i++) {
        if (srv->worker_drain_sessions[i] == session)
            return 1;
    }
    return 0;
}

static void mdg_server_worker_drain_remove(mdg_server *srv,
                                           const mdg_session *session)
{
    size_t i;

    if (!srv || !session)
        return;
    for (i = 0; i < srv->worker_drain_count; i++) {
        if (srv->worker_drain_sessions[i] == session) {
            srv->worker_drain_sessions[i] =
                srv->worker_drain_sessions[srv->worker_drain_count - 1];
            srv->worker_drain_count--;
            return;
        }
    }
}

static int mdg_server_worker_drain_add(mdg_server *srv, mdg_session *session)
{
    size_t i;

    for (i = 0; i < srv->worker_drain_count; i++) {
        if (srv->worker_drain_sessions[i] == session)
            return 0;
    }
    if (srv->worker_drain_count == srv->worker_drain_cap) {
        size_t ncap = srv->worker_drain_cap ? srv->worker_drain_cap * 2 : 8;
        mdg_session **grown;

        if (ncap < srv->worker_drain_cap ||
            ncap > SIZE_MAX / sizeof *grown)
            return -1;
        grown = (mdg_session **)realloc(srv->worker_drain_sessions,
                                        ncap * sizeof *grown);
        if (!grown)
            return -1;
        srv->worker_drain_sessions = grown;
        srv->worker_drain_cap = ncap;
    }
    srv->worker_drain_sessions[srv->worker_drain_count++] = session;
    return 0;
}

static int mdg_server_worker_session_current(mdg_server *srv,
                                             const mdg_session *session)
{
    if (!srv || !session || !session->active ||
        mdg_closing_find_session(srv, session))
        return 0;
    return mdg_registry_find_active(srv->registry, session->full) == session;
}

static int mdg_server_worker_session_available(mdg_server *srv,
                                               const mdg_session *session)
{
    int avail = 0, prio = 0;

    if (!srv || !session)
        return 0;
    if (!mdg_presence_session_status(&srv->presence, session, &avail, &prio))
        return 0;
    return avail && prio >= 0;
}

/* Submits one bounded async offline-take WRITE on the state-owner thread.
 * Completion delivers via frozen batches and updates the drain pull list.
 * Returns 1 when submitted, 0 on validation/store/submit failure. */
static int mdg_server_worker_offline_submit(mdg_server *srv,
                                            mdg_session *session)
{
    mdg_conn_id conn_id;
    uint32_t worker = 0;

    if (!srv || !session || !srv->async)
        return 0;
    if (!mdg_server_worker_session_current(srv, session) ||
        !mdg_server_worker_session_available(srv, session))
        return 0;
    conn_id = mdg_server_worker_conn_id(session->conn);
    if (mdg_state_owner_conn_lookup(srv->state_owner, conn_id, &worker,
                                    NULL) != 0 ||
        worker >= srv->worker_count || !srv->workers[worker])
        return 0;
    if (!mdg_message_async_offline_take(
            srv->async, conn_id, session, MDG_SRV_OFFLINE_BATCH_ITEMS,
            MDG_SRV_OFFLINE_BATCH_BYTES)) {
        mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                "offline message step failed");
        return 0;
    }
    return 1;
}

static void mdg_server_worker_trigger_drain(mdg_server *srv,
                                            mdg_session *session)
{
    if (!srv || !session || !session->active)
        return;
    if (!mdg_server_worker_session_available(srv, session)) {
        mdg_server_worker_drain_remove(srv, session);
        return;
    }
    if (!mdg_server_worker_offline_submit(srv, session))
        mdg_server_worker_drain_remove(srv, session);
}

/* Worker -> state drain-pull request: the worker has drained its outbound
 * queue below low water and is ready for the next bounded offline batch. */
static void mdg_server_worker_drain_request(mdg_server *srv,
                                            mdg_conn_id conn_id)
{
    uint32_t worker = 0;
    void *user = NULL;
    mdg_session *session;

    if (!srv || conn_id == MDG_WM_CONN_NONE)
        return;
    if (mdg_state_owner_conn_lookup(srv->state_owner, conn_id, &worker,
                                    &user) != 0 ||
        !user) {
        return;
    }
    session = (mdg_session *)user;
    if (!mdg_server_worker_drain_contains(srv, session))
        return;
    if (!mdg_server_worker_offline_submit(srv, session))
        mdg_server_worker_drain_remove(srv, session);
}

static void mdg_server_worker_bind(mdg_server *srv, uint32_t worker_index,
                                   const mdg_wm *msg)
{
    const char *authcid = mdg_wm_bind_req_authcid(msg);
    const char *resource = mdg_wm_bind_req_resource(msg);
    uint32_t request_id = mdg_wm_bind_req_request_id(msg);
    mdg_conn_id conn_id = msg->hdr.conn;
    mdg_conn_token token = mdg_server_worker_token(conn_id);
    mdg_session *session = NULL;
    mdg_session *superseded = NULL;
    mdg_bind_status st;
    uint32_t existing_worker = 0;
    void *existing_user = NULL;
    int had_existing = 0;
    int existing_ended = 0;

    if (worker_index >= srv->worker_count || !srv->workers[worker_index])
        return;
    if (!authcid || !authcid[0]) {
        (void)mdg_worker_post_bind_resp(
            srv->workers[worker_index], conn_id,
            MDG_WM_BIND_RESOURCE_CONSTRAINT, NULL, request_id);
        return;
    }
    st = mdg_registry_bind(srv->registry, authcid, srv->cfg.domain, resource,
                           token, mdg_conn_random, srv, &session, &superseded);
    if (st == MDG_BIND_NOT_ALLOWED) {
        mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
                "bind not allowed for '%s'", authcid);
        (void)mdg_worker_post_bind_resp(srv->workers[worker_index], conn_id,
                                        MDG_WM_BIND_NOT_ALLOWED, NULL,
                                        request_id);
        return;
    }
    if (st != MDG_BIND_OK || !session) {
        mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
                "bind failed for '%s' (resource constraint)", authcid);
        (void)mdg_worker_post_bind_resp(
            srv->workers[worker_index], conn_id,
            MDG_WM_BIND_RESOURCE_CONSTRAINT, NULL, request_id);
        return;
    }
    session->serial = mdg_server_next_session_serial(srv);
    had_existing =
        mdg_state_owner_conn_lookup(srv->state_owner, conn_id,
                                    &existing_worker, &existing_user) == 0;
    if (superseded != NULL) {
        if (had_existing && existing_user == superseded) {
            /* Same-connection rebind: end the old session in place without
             * asking this worker to close its connection. A deferred end
             * keeps the old session in the closing table while the new bind
             * replaces the conn-table entry below. */
            (void)mdg_server_worker_session_end(srv, superseded);
            existing_ended = 1;
            superseded = NULL;
        } else {
            mdg_conn_id old_conn =
                mdg_server_worker_conn_id(superseded->conn);
            uint32_t old_worker = 0;
            void *old_user = NULL;

            mdg_log(MDG_LOG_INFO, MDG_SRV_COMPONENT,
                    "superseding session %s", superseded->full);
            if (old_conn != MDG_WM_CONN_NONE &&
                mdg_state_owner_conn_lookup(srv->state_owner, old_conn,
                                            &old_worker, &old_user) == 0) {
                (void)mdg_state_owner_send_close(
                    srv->state_owner, old_worker, old_conn,
                    MDG_WM_CLOSE_SUPERSEDED);
            } else {
                /* Old connection is not tracked; clean the session now. */
                (void)mdg_server_worker_session_end(srv, superseded);
            }
            superseded = NULL;
        }
    }
    if (had_existing && !existing_ended && existing_user != NULL &&
        existing_user != session) {
        mdg_session *old = (mdg_session *)existing_user;

        (void)mdg_server_worker_session_end(srv, old);
        existing_ended = 1;
    }
    if (had_existing && existing_user != NULL && existing_user != session)
        (void)mdg_state_owner_conn_unregister(srv->state_owner, conn_id);
    if (mdg_state_owner_conn_register(srv->state_owner, worker_index, conn_id,
                                      session) != 0) {
        mdg_registry_release(srv->registry, session);
        mdg_session_free(session);
        (void)mdg_worker_post_bind_resp(
            srv->workers[worker_index], conn_id,
            MDG_WM_BIND_RESOURCE_CONSTRAINT, NULL, request_id);
        return;
    }
    (void)mdg_worker_post_bind_resp(srv->workers[worker_index], conn_id,
                                    MDG_WM_BIND_OK, session->full,
                                    request_id);
}

static void mdg_server_worker_ready(mdg_server *srv, uint32_t worker_index,
                                    const mdg_wm *msg)
{
    uint32_t stored_worker = 0;
    void *user = NULL;
    mdg_session *session;

    if (mdg_state_owner_conn_lookup(srv->state_owner, msg->hdr.conn,
                                    &stored_worker, &user) != 0 ||
        !user)
        return;
    (void)worker_index;
    session = (mdg_session *)user;
    if (!session->active) {
        mdg_session_activate(session);
        mdg_log(MDG_LOG_INFO, MDG_SRV_COMPONENT, "bound %s", session->full);
    }
    mdg_server_worker_trigger_drain(srv, session);
}

static void mdg_server_worker_closed(mdg_server *srv, uint32_t worker_index,
                                     const mdg_wm *msg)
{
    uint32_t stored_worker = 0;
    void *user = NULL;

    if (mdg_state_owner_conn_lookup(srv->state_owner, msg->hdr.conn,
                                    &stored_worker, &user) == 0) {
        int deferred = 0;

        if (user) {
            mdg_session *session = (mdg_session *)user;
            mdg_closing_session *entry;

            deferred = mdg_server_worker_session_end(srv, session);
            if (deferred) {
                entry = mdg_closing_find(
                    srv, mdg_server_worker_conn_id(session->conn),
                    session->serial, session->full);
                if (entry)
                    entry->seen_close = 1;
            }
        }
        if (!deferred)
            (void)mdg_state_owner_conn_unregister(srv->state_owner,
                                                  msg->hdr.conn);
    }
    mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
            "worker %u state close event for connection %llu (reason %u)",
            worker_index, (unsigned long long)msg->hdr.conn,
            (unsigned)mdg_wm_conn_close_reason(msg));
}

/* ---- unified stanza dispatch (direct + state-owner worker mode) -------- */

typedef struct mdg_dispatch_backend {
    void *ctx;
    mdg_conn_token sender_token; /* sender session's opaque conn token */
    mdg_conn_id sender_conn;     /* worker-mode opaque conn id (NONE direct) */
    void (*deliver_token)(void *ctx, mdg_server *srv, mdg_conn_token token,
                          const sg_node *stanza);
    void (*deliver_out)(void *ctx, mdg_server *srv, const mdg_out *out);
    void (*presence_available)(void *ctx, mdg_server *srv,
                               mdg_session *session);
    void (*presence_unavailable)(void *ctx, mdg_server *srv,
                                 mdg_session *session);
} mdg_dispatch_backend;

static void mdg_dispatch_direct_token(void *ctx, mdg_server *srv,
                                      mdg_conn_token token,
                                      const sg_node *stanza)
{
    (void)ctx;
    mdg_server_deliver_token(srv, token, stanza);
}

static void mdg_dispatch_direct_out(void *ctx, mdg_server *srv,
                                    const mdg_out *out)
{
    (void)ctx;
    mdg_server_deliver_out(srv, out);
}

static void mdg_dispatch_direct_available(void *ctx, mdg_server *srv,
                                          mdg_session *session)
{
    mdg_conn *c = (mdg_conn *)ctx;

    (void)srv;
    (void)session;
    if (c) {
        c->offline_drain = 1;
        c->needs_drive = 1;
    }
}

static void mdg_dispatch_direct_unavailable(void *ctx, mdg_server *srv,
                                            mdg_session *session)
{
    (void)ctx;
    (void)srv;
    (void)session;
}

static void mdg_dispatch_worker_token(void *ctx, mdg_server *srv,
                                      mdg_conn_token token,
                                      const sg_node *stanza)
{
    (void)ctx;
    (void)mdg_state_owner_queue_stanza_routed(srv->state_owner, token,
                                              stanza);
}

static void mdg_dispatch_worker_out(void *ctx, mdg_server *srv,
                                    const mdg_out *out)
{
    (void)ctx;
    (void)mdg_state_owner_queue_out_routed(srv->state_owner, out);
}

static void mdg_dispatch_worker_available(void *ctx, mdg_server *srv,
                                          mdg_session *session)
{
    (void)ctx;
    mdg_server_worker_trigger_drain(srv, session);
}

static void mdg_dispatch_worker_unavailable(void *ctx, mdg_server *srv,
                                            mdg_session *session)
{
    (void)ctx;
    mdg_server_worker_drain_remove(srv, session);
}

static int mdg_server_dispatch_oversize_iq(mdg_server *srv,
                                           mdg_session *session,
                                           const sp_node *root,
                                           const mdg_dispatch_backend *be)
{
    sg_node *clone = NULL;
    sg_node *err = NULL;
    const char *raw_to;
    const char *id;
    int fits;

    if (mdg_sg_from_sp(root, NULL, &clone) != MDG_SG_OK || !clone) {
        mdg_sg_free(clone);
        mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                "cannot measure inbound iq");
        return 1;
    }
    fits = mdg_sg_measure(clone, MDG_IQ_XML_MAX);
    mdg_sg_free(clone);
    if (fits > 0)
        return 0;
    if (fits < 0) {
        mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                "cannot measure inbound iq");
        return 1;
    }
    raw_to = mdg_sp_attr(root, "to");
    if (raw_to && raw_to[0] == '\0')
        raw_to = NULL;
    id = mdg_sp_attr(root, "id");
    if (id && id[0] == '\0')
        id = NULL;
    if (mdg_sg_iq_error(id, raw_to ? raw_to : session->bare, session->full,
                        "cancel", "resource-constraint", NULL, &err) !=
            MDG_SG_OK ||
        !err) {
        mdg_sg_free(err);
        mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                "cannot build oversize iq error");
        return 1;
    }
    mdg_log(MDG_LOG_INFO, MDG_SRV_COMPONENT,
            "sending error to sender: resource-constraint (iq too large)");
    be->deliver_token(be->ctx, srv, be->sender_token, err);
    mdg_sg_free(err);
    return 1;
}

#ifdef MDG_TEST_HOOKS
/* MDG_TEST_HOOKS-only synthetic write trigger: when
 * MDG_TEST_ASYNC_SYNTHETIC_WRITE is set, an IQ with a direct child namespace
 * urn:mdg:test-write submits a test write descriptor in worker mode (or
 * completes synchronously in direct mode). Returns -1 when not a trigger,
 * 0 when handled synchronously, 1 when submitted to the async service. */
static int mdg_server_test_synthetic_write(mdg_server *srv,
                                           mdg_session *session,
                                           const sp_node *root,
                                           const mdg_dispatch_backend *be)
{
    const char *env = getenv("MDG_TEST_ASYNC_SYNTHETIC_WRITE");
    const sp_node *child;

    if (!env || !env[0] || !srv || !session || !root || !be)
        return -1;
    if (!root->ns || strcmp(root->ns, "jabber:client") != 0 ||
        !root->local || strcmp(root->local, "iq") != 0)
        return -1;
    if (root->child_count != 1 || !root->children)
        return -1;
    child = &root->children[0];
    if (!child->ns || strcmp(child->ns, "urn:mdg:test-write") != 0)
        return -1;
    if (srv->worker_mode && srv->async && be->sender_conn != MDG_WM_CONN_NONE) {
        if (mdg_async_test_submit_write(srv->async, be->sender_conn,
                                        session->serial, session->bare,
                                        session->full, root)) {
            mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
                    "test synthetic write submitted for %s", session->full);
            return 1;
        }
        mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                "test synthetic write submit failed for %s", session->full);
        return 0;
    }
    {
        rq_arena *arena = rq_arena_new(1024);
        mdg_out out;
        sg_node *result;

        if (!arena)
            return 0;
        memset(&out, 0, sizeof out);
        if (mdg_out_init_arena(&out, arena) != 0) {
            rq_arena_destroy(arena);
            return 0;
        }
        result = mdg_async_test_build_write_result_a(arena, root, session->bare,
                                                     session->full);
        if (result &&
            mdg_out_add(&out, session->conn, result) == 0) {
            be->deliver_out(be->ctx, srv, &out);
            mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
                    "test synthetic write completed synchronously (direct mode)");
        }
        mdg_out_free(&out);
    }
    return 0;
}
#endif

/* Returns 1 when the stanza was handed to the async DB service (pending
 * operation created, no synchronous output to deliver), 0 otherwise. */
static int mdg_server_dispatch_stanza(mdg_server *srv, mdg_session *session,
                                      const sp_node *root,
                                      const mdg_dispatch_backend *be)
{
    mdg_route_result res;
    int async_submitted = 0;

    if (!srv || !session || !session->active || !root || !be)
        return 0;
#ifdef MDG_TEST_HOOKS
    {
        int synth = mdg_server_test_synthetic_write(srv, session, root, be);

        if (synth >= 0)
            return synth;
    }
#endif
    if (root->ns && strcmp(root->ns, "jabber:client") == 0 && root->local &&
        (strcmp(root->local, "presence") == 0 ||
         strcmp(root->local, "message") == 0 ||
         strcmp(root->local, "iq") == 0) &&
        mdg_muc_is_target(&srv->muc, root)) {
        mdg_out mout;
        int rc;
#ifdef MDG_TEST_HOOKS
        size_t sync_writes_before = mdg_async_test_sync_write_count();
#endif

        memset(&mout, 0, sizeof mout);
        if (srv->worker_mode && srv->async &&
            be->sender_conn != MDG_WM_CONN_NONE &&
            (strcmp(root->local, "iq") == 0 ||
             strcmp(root->local, "presence") == 0 ||
             strcmp(root->local, "message") == 0)) {
            int submitted = 0;
            int h;

            if (strcmp(root->local, "iq") == 0) {
                h = mdg_muc_async_handle_iq(
                    srv->async, &srv->muc, be->sender_conn, session, root,
                    &mout, &submitted);
            } else if (strcmp(root->local, "presence") == 0) {
                h = mdg_muc_async_handle_presence(
                    srv->async, &srv->muc, be->sender_conn, session, root,
                    &mout, &submitted);
            } else {
                h = mdg_muc_async_handle_message(
                    srv->async, &srv->muc, be->sender_conn, session, root,
                    &mout, &submitted);
            }
            if (h > 0) {
                if (submitted) {
                    mdg_out_free(&mout);
                    return 1;
                }
                be->deliver_out(be->ctx, srv, &mout);
                mdg_out_free(&mout);
                return 0;
            }
            if (h < 0) {
                mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                        "muc async handling failed");
                mdg_out_free(&mout);
                return 0;
            }
            mdg_out_free(&mout);
            memset(&mout, 0, sizeof mout);
        }
        if (strcmp(root->local, "presence") == 0) {
            rc = mdg_muc_handle_presence(&srv->muc, session, root, &mout);
        } else if (strcmp(root->local, "message") == 0) {
            rc = mdg_muc_handle_message(&srv->muc, session, root, &mout);
        } else {
            rc = mdg_muc_handle_iq(&srv->muc, session, root, &mout);
        }
#ifdef MDG_TEST_HOOKS
        if (srv->worker_mode &&
            mdg_async_test_sync_write_count() != sync_writes_before) {
            mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                    "worker mode reached a synchronous MUC write path");
        }
#endif
        if (rc != 0) {
            mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                    "muc handling failed");
        } else {
            be->deliver_out(be->ctx, srv, &mout);
        }
        mdg_out_free(&mout);
        return 0;
    }
    if (root->ns && strcmp(root->ns, "jabber:client") == 0 && root->local &&
        strcmp(root->local, "iq") == 0) {
        if (mdg_server_dispatch_oversize_iq(srv, session, root, be) != 0)
            return 0;
    }
    if (root->ns && strcmp(root->ns, "jabber:client") == 0 && root->local &&
        strcmp(root->local, "presence") == 0) {
        mdg_out out;
        int was_avail = 0, was_prio = 0;

        memset(&out, 0, sizeof out);
        if (srv->worker_mode && srv->async &&
            be->sender_conn != MDG_WM_CONN_NONE) {
            int p_submitted = 0;
            int h = mdg_presence_async_handle(
                srv->async, be->sender_conn, session, root, &out,
                &p_submitted);
            if (h > 0) {
                if (p_submitted) {
                    mdg_out_free(&out);
                    return 1;
                }
                be->deliver_out(be->ctx, srv, &out);
                mdg_out_free(&out);
                return 0;
            }
            if (h < 0) {
                mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                        "presence handling failed");
                mdg_out_free(&out);
                return 0;
            }
            mdg_out_free(&out);
            memset(&out, 0, sizeof out);
        }
        (void)mdg_presence_session_status(&srv->presence, session, &was_avail,
                                          &was_prio);
        (void)was_prio;
        if (mdg_presence_handle(&srv->presence, session, root, &out) != 0) {
            mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                    "presence handling failed");
        } else {
            int now_avail = 0, now_prio = 0;

            be->deliver_out(be->ctx, srv, &out);
            if (mdg_presence_session_status(&srv->presence, session,
                                            &now_avail, &now_prio)) {
                if (!was_avail && now_avail && now_prio >= 0)
                    be->presence_available(be->ctx, srv, session);
                if (was_avail && !now_avail) {
                    mdg_out mout;

                    memset(&mout, 0, sizeof mout);
                    if (srv->worker_mode && srv->async &&
                        be->sender_conn != MDG_WM_CONN_NONE &&
                        srv->muc.enabled) {
                        size_t leave_pending = 0;

                        if (mdg_muc_async_leave_all(
                                srv->async, &srv->muc, session, 0, 0, &mout,
                                &leave_pending) != 0) {
                            mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                                    "muc async leave handling failed");
                        } else if (mout.count > 0) {
                            be->deliver_out(be->ctx, srv, &mout);
                        }
                    } else if (mdg_muc_session_leave_all(
                                   &srv->muc, session, &mout) != 0) {
                        mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                                "muc leave handling failed");
                    } else {
                        be->deliver_out(be->ctx, srv, &mout);
                    }
                    mdg_out_free(&mout);
                    be->presence_unavailable(be->ctx, srv, session);
                }
            }
        }
        mdg_out_free(&out);
        return 0;
    }
    if (root->ns && strcmp(root->ns, "jabber:client") == 0 && root->local &&
        strcmp(root->local, "message") == 0) {
        mdg_out out;

        memset(&out, 0, sizeof out);
        if (srv->worker_mode && srv->async &&
            be->sender_conn != MDG_WM_CONN_NONE) {
            int m_submitted = 0;
            int h = mdg_message_async_handle(
                srv->async, be->sender_conn, session, root, &out,
                &m_submitted);
            if (h > 0) {
                if (m_submitted) {
                    mdg_out_free(&out);
                    return 1;
                }
                be->deliver_out(be->ctx, srv, &out);
                mdg_out_free(&out);
                return 0;
            }
            if (h < 0) {
                mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                        "message handling failed");
                mdg_out_free(&out);
                return 0;
            }
            mdg_out_free(&out);
            memset(&out, 0, sizeof out);
        }
        if (mdg_message_handle(&srv->messages, session, root, &out) != 0) {
            mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                    "message handling failed");
        } else {
            be->deliver_out(be->ctx, srv, &out);
        }
        mdg_out_free(&out);
        return 0;
    }
    if (mdg_router_handle(&srv->router, session, root, &res) != 0) {
        mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT, "routing failed: %s",
                res.reason ? res.reason : "allocation error");
        mdg_router_result_free(&res);
        return 0;
    }
    if (res.kind == MDG_ROUTE_FORWARD) {
        mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT, "forwarding stanza");
        be->deliver_token(be->ctx, srv, res.target_conn, res.stanza);
    } else if (res.kind == MDG_ROUTE_ERROR_TO_SENDER) {
        mdg_log(MDG_LOG_INFO, MDG_SRV_COMPONENT,
                "sending error to sender: %s",
                res.reason ? res.reason : "");
        be->deliver_token(be->ctx, srv, res.target_conn, res.stanza);
    } else if (res.kind == MDG_ROUTE_SERVER) {
        mdg_out rr;
        int rc = 0;
        mdg_disco disco;

        memset(&rr, 0, sizeof rr);
        mdg_disco_init(&disco, srv->cfg.domain, &srv->muc, srv->registry);
        if (res.reason && strcmp(res.reason, "server_domain") == 0) {
            if (mdg_disco_is_query(root)) {
                rc = mdg_disco_handle_server(&disco, session, root,
                                             MDG_DISCO_SERVER_DOMAIN, &rr);
                if (rc != 0) {
                    mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                            "disco handling failed");
                }
            } else {
                const char *raw_to = mdg_sp_attr(root, "to");
                const char *id = mdg_sp_attr(root, "id");
                sg_node *stanza = NULL;

                if (id && id[0] == '\0')
                    id = NULL;
                if (mdg_sg_iq_error(id, raw_to, session->full, "cancel",
                                    "service-unavailable", root,
                                    &stanza) != MDG_SG_OK ||
                    !stanza) {
                    mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                            "cannot build server domain error");
                } else {
                    mdg_log(MDG_LOG_INFO, MDG_SRV_COMPONENT,
                            "sending error to sender: service-unavailable "
                            "(server_domain)");
                    be->deliver_token(be->ctx, srv, be->sender_token,
                                      stanza);
                    mdg_sg_free(stanza);
                }
            }
        } else if (mdg_disco_is_query(root)) {
            rc = mdg_disco_handle_server(&disco, session, root,
                                         MDG_DISCO_OWN_ACCOUNT, &rr);
            if (rc != 0) {
                mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                        "disco handling failed");
            }
        } else if (mdg_mam_is_request(root)) {
            if (srv->worker_mode && srv->async &&
                be->sender_conn != MDG_WM_CONN_NONE &&
                mdg_mam_is_prefs_set_request(root)) {
                int submitted = 0;

                rc = mdg_mam_async_prefs_set(
                    srv->async, be->sender_conn, session, root, &rr,
                    &submitted);
                if (submitted)
                    async_submitted = 1;
                if (rc != 0) {
                    mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                            "mam handling failed");
                }
            } else {
                rc = mdg_mam_handle(&srv->mam, session, root, &rr);
                if (rc != 0) {
                    mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                            "mam handling failed");
                }
            }
        } else {
            int submitted = 0;
            int handled = 0;

            if (srv->worker_mode && srv->async &&
                be->sender_conn != MDG_WM_CONN_NONE) {
                if (mdg_roster_is_async_get(root)) {
                    submitted = mdg_async_submit_roster_get(
                        srv->async, be->sender_conn, session->serial,
                        session->bare, session->full, root);
                    if (submitted) {
                        async_submitted = 1;
                        rc = 0;
                        handled = 1;
                    }
                } else if (mdg_roster_is_async_set(root)) {
                    int set_submitted = 0;

                    rc = mdg_roster_async_set(
                        srv->async, be->sender_conn, session, root,
                        &root->children[0], &rr, &set_submitted);
                    handled = 1;
                    if (rc == 0 && set_submitted)
                        async_submitted = 1;
                    if (rc != 0) {
                        mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                                "roster handling failed");
                    }
                } else {
                    char remove_contact[MDG_JID_MAX];

                    if (mdg_roster_parse_remove_set(root, remove_contact)) {
                        int rm_submitted = 0;
                        int h = mdg_roster_async_remove(
                            srv->async, be->sender_conn, session, root,
                            remove_contact, &rr, &rm_submitted);
                        if (h > 0) {
                            handled = 1;
                            if (rm_submitted)
                                async_submitted = 1;
                            rc = 0;
                        } else if (h < 0) {
                            handled = 1;
                            rc = -1;
                            mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                                    "roster handling failed");
                        }
                    }
                }
            }
            if (!handled) {
                rc = mdg_roster_handle(&srv->roster, session, root, &rr);
                if (rc != 0) {
                    mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                            "roster handling failed");
                }
            }
        }
        if (rc == 0 && !async_submitted)
            be->deliver_out(be->ctx, srv, &rr);
        mdg_out_free(&rr);
    } else {
        mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT, "dropping stanza: %s",
                res.reason ? res.reason : "dropped");
    }
    mdg_router_result_free(&res);
    return async_submitted;
}

/* ---- async DB service callbacks (state-owner thread) ------------------- */

static int mdg_server_async_conn_current(void *ctx, mdg_conn_id conn,
                                         uint64_t session_serial,
                                         const char *full)
{
    mdg_server *srv = (mdg_server *)ctx;
    uint32_t worker = 0;
    void *user = NULL;
    mdg_session *session;

    if (!srv || !srv->state_owner || conn == MDG_WM_CONN_NONE || !full)
        return 0;
    if (mdg_state_owner_conn_lookup(srv->state_owner, conn, &worker,
                                    &user) != 0 ||
        !user)
        return 0;
    session = (mdg_session *)user;
    if (!mdg_server_worker_session_current(srv, session))
        return 0;
    if (session->serial != session_serial ||
        strcmp(session->full, full) != 0)
        return 0;
    return 1;
}

static int mdg_server_async_replay(void *ctx, mdg_conn_id conn,
                                   const sp_node *root)
{
    mdg_server *srv = (mdg_server *)ctx;
    uint32_t worker = 0;
    void *user = NULL;
    mdg_session *session;
    mdg_dispatch_backend be;

    if (!srv || !srv->state_owner || !root || conn == MDG_WM_CONN_NONE)
        return -1;
    if (mdg_state_owner_conn_lookup(srv->state_owner, conn, &worker,
                                    &user) != 0 ||
        !user)
        return 0;
    session = (mdg_session *)user;
    if (!mdg_server_worker_session_current(srv, session))
        return 0;
    memset(&be, 0, sizeof be);
    be.ctx = NULL;
    be.sender_token = session->conn;
    be.sender_conn = conn;
    be.deliver_token = mdg_dispatch_worker_token;
    be.deliver_out = mdg_dispatch_worker_out;
    be.presence_available = mdg_dispatch_worker_available;
    be.presence_unavailable = mdg_dispatch_worker_unavailable;
    return mdg_server_dispatch_stanza(srv, session, root, &be);
}

static void mdg_server_async_deliver_out(void *ctx, const mdg_out *out)
{
    mdg_server *srv = (mdg_server *)ctx;

    if (!srv || !srv->state_owner || !out)
        return;
    (void)mdg_state_owner_queue_out_routed(srv->state_owner, out);
}

static int mdg_server_async_roster_push(void *ctx, const char *owner_bare,
                                        const xmp_roster_item *item,
                                        mdg_conn_id exclude_conn,
                                        mdg_out *out)
{
    mdg_server *srv = (mdg_server *)ctx;
    mdg_conn_token exclude = MDG_CONN_TOKEN_NONE;

    if (!srv || !owner_bare || !item || !out)
        return -1;
    if (exclude_conn != MDG_WM_CONN_NONE)
        exclude = (mdg_conn_token)(uintptr_t)exclude_conn;
    return mdg_roster_push_item_filtered(&srv->roster, owner_bare, item, NULL,
                                         exclude, out);
}

static struct mdg_presence *mdg_server_async_presence(void *ctx)
{
    mdg_server *srv = (mdg_server *)ctx;

    return srv ? &srv->presence : NULL;
}

static struct mdg_roster *mdg_server_async_roster(void *ctx)
{
    mdg_server *srv = (mdg_server *)ctx;

    return srv ? &srv->roster : NULL;
}

static struct mdg_message *mdg_server_async_messages(void *ctx)
{
    mdg_server *srv = (mdg_server *)ctx;

    return srv ? &srv->messages : NULL;
}

static struct mdg_muc *mdg_server_async_muc(void *ctx)
{
    mdg_server *srv = (mdg_server *)ctx;

    return srv ? &srv->muc : NULL;
}

static mdg_session *mdg_server_async_session_current(void *ctx,
                                                     mdg_conn_id conn,
                                                     uint64_t session_serial,
                                                     const char *full)
{
    mdg_server *srv = (mdg_server *)ctx;
    uint32_t worker = 0;
    void *user = NULL;
    mdg_session *session;

    if (!srv || !srv->state_owner || conn == MDG_WM_CONN_NONE || !full)
        return NULL;
    if (mdg_state_owner_conn_lookup(srv->state_owner, conn, &worker,
                                    &user) != 0 ||
        !user)
        return NULL;
    session = (mdg_session *)user;
    if (!mdg_server_worker_session_current(srv, session))
        return NULL;
    if (session->serial != session_serial ||
        strcmp(session->full, full) != 0)
        return NULL;
    return session;
}

static void mdg_server_closing_finish(mdg_server *srv,
                                      mdg_closing_session *entry)
{
    mdg_session *session;
    mdg_out out;
    int unregister = 0;

    if (!srv || !entry)
        return;
    session = entry->session;
    mdg_closing_unlink(srv, entry);
    if (session) {
        memset(&out, 0, sizeof out);
        if (mdg_presence_session_end(&srv->presence, session, &out) != 0) {
            mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                    "presence handling failed");
        } else if (out.count > 0) {
            (void)mdg_state_owner_queue_out_routed(srv->state_owner, &out);
        }
        mdg_out_free(&out);
        if (entry->conn != MDG_WM_CONN_NONE && srv->state_owner) {
            uint32_t stored_worker = 0;
            void *user = NULL;

            if (mdg_state_owner_conn_lookup(srv->state_owner, entry->conn,
                                            &stored_worker, &user) == 0 &&
                user == (void *)session)
                unregister = 1;
        }
        if (unregister)
            (void)mdg_state_owner_conn_unregister(srv->state_owner,
                                                  entry->conn);
        mdg_registry_release(srv->registry, session);
        mdg_server_worker_drain_remove(srv, session);
        mdg_session_free(session);
        mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
                "deferred session cleanup finished for %s", entry->full);
    }
    free(entry);
}

static void mdg_server_async_session_leave_done(void *ctx, mdg_conn_id conn,
                                                uint64_t session_serial,
                                                const char *full)
{
    mdg_server *srv = (mdg_server *)ctx;
    mdg_closing_session *entry;

    entry = mdg_closing_find(srv, conn, session_serial, full);
    if (!entry) {
        mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
                "session leave done without closing entry for conn %llu",
                (unsigned long long)conn);
        return;
    }
    mdg_server_closing_finish(srv, entry);
}

static int mdg_server_async_offline_drain_update(void *ctx, mdg_conn_id conn,
                                                 uint64_t session_serial,
                                                 const char *bare,
                                                 const char *full,
                                                 int has_more)
{
    mdg_server *srv = (mdg_server *)ctx;
    uint32_t worker = 0;
    void *user = NULL;
    mdg_session *session;

    if (!srv || !srv->state_owner || conn == MDG_WM_CONN_NONE)
        return 0;
    if (mdg_state_owner_conn_lookup(srv->state_owner, conn, &worker,
                                    &user) != 0 ||
        !user) {
        return 0;
    }
    session = (mdg_session *)user;
    if (!mdg_server_worker_session_current(srv, session) ||
        session->serial != session_serial || !bare || !full ||
        strcmp(session->bare, bare) != 0 ||
        strcmp(session->full, full) != 0) {
        mdg_server_worker_drain_remove(srv, session);
        return 0;
    }
    if (!has_more || !mdg_server_worker_session_available(srv, session)) {
        mdg_server_worker_drain_remove(srv, session);
        return 0;
    }
    return mdg_server_worker_drain_add(srv, session) == 0 ? 1 : 0;
}

static void mdg_server_worker_stanza(mdg_server *srv, uint32_t worker_index,
                                     const mdg_wm *msg)
{
    uint32_t stored_worker = 0;
    void *user = NULL;
    mdg_session *session;
    const sp_node *root = mdg_wm_stanza_sp_root(msg);
    mdg_dispatch_backend be;

    if (!root) {
        mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
                "worker stanza without arena sp tree; dropped");
        return;
    }
    if (mdg_state_owner_conn_lookup(srv->state_owner, msg->hdr.conn,
                                    &stored_worker, &user) != 0 ||
        !user) {
        mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
                "stanza for unknown connection %llu; dropped",
                (unsigned long long)msg->hdr.conn);
        return;
    }
    session = (mdg_session *)user;
    if (!mdg_server_worker_session_current(srv, session)) {
        mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
                "stanza before bind/superseded; dropped");
        return;
    }
    if (srv->async && mdg_async_conn_busy(srv->async, msg->hdr.conn)) {
        if (mdg_async_defer_stanza(srv->async, msg->hdr.conn, root) != 0) {
            mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                    "async defer failed for connection %llu; closing",
                    (unsigned long long)msg->hdr.conn);
            if (worker_index < srv->worker_count && srv->workers &&
                srv->workers[worker_index])
                (void)mdg_state_owner_send_close(
                    srv->state_owner, worker_index, msg->hdr.conn,
                    MDG_WM_CLOSE_ERROR);
        }
        return;
    }
    memset(&be, 0, sizeof be);
    be.ctx = NULL;
    be.sender_token = session->conn;
    be.sender_conn = msg->hdr.conn;
    be.deliver_token = mdg_dispatch_worker_token;
    be.deliver_out = mdg_dispatch_worker_out;
    be.presence_available = mdg_dispatch_worker_available;
    be.presence_unavailable = mdg_dispatch_worker_unavailable;
    (void)mdg_server_dispatch_stanza(srv, session, root, &be);
}

static unsigned mdg_server_worker_muc_interval_ms(void)
{
#ifdef MDG_TEST_HOOKS
    const char *v = getenv("MDG_TEST_MUC_SWEEP_MS");

    if (v && v[0]) {
        char *end = NULL;
        unsigned long n = strtoul(v, &end, 10);

        if (end && *end == '\0' && n >= 1 && n <= 3600000ul)
            return (unsigned)n;
    }
#endif
    return (unsigned)MDG_MUC_SWEEP_INTERVAL_MS;
}

/* ---- write-ordering gate integration (worker mode) --------------------- */

typedef struct mdg_server_gate_event {
    rq_arena *arena;
    uint32_t worker_index;
} mdg_server_gate_event;

static void mdg_server_gate_event_free(void *vp)
{
    mdg_server_gate_event *ev = (mdg_server_gate_event *)vp;

    if (!ev)
        return;
    if (ev->arena)
        rq_arena_destroy(ev->arena);
    free(ev);
}

static int mdg_server_gate_replay_event(void *ctx, void *action,
                                        const mdg_async_pending_view *unused)
{
    mdg_server *srv = (mdg_server *)ctx;
    mdg_server_gate_event *ev = (mdg_server_gate_event *)action;
    mdg_wm *msg;

    (void)unused;
    if (!srv || !ev || !ev->arena)
        return 0;
    msg = (mdg_wm *)rq_root(ev->arena);
    if (!msg ||
        mdg_wm_validate(msg, rq_used(ev->arena)) != MDG_WM_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                "invalid deferred worker event dropped");
        return 0;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
            "write gate replay event kind %u conn %llu worker %u",
            (unsigned)msg->hdr.kind,
            (unsigned long long)msg->hdr.conn,
            (unsigned)ev->worker_index);
    mdg_server_worker_event_dispatch(srv, ev->worker_index, msg);
    return 0;
}

static void mdg_server_gate_service(mdg_server *srv)
{
    mdg_conn_id conn;

    if (!srv || !srv->write_gate || !srv->async)
        return;
    if (mdg_async_writes_pending(srv->async) == 0) {
        while (mdg_write_gate_take_close(srv->write_gate, &conn)) {
            uint32_t worker = 0;
            void *user = NULL;

            if (mdg_state_owner_conn_lookup(srv->state_owner, conn, &worker,
                                            &user) == 0) {
                mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
                        "write gate closing connection %llu after overflow",
                        (unsigned long long)conn);
                (void)mdg_state_owner_send_close(
                    srv->state_owner, worker, conn, MDG_WM_CLOSE_ERROR);
            }
        }
    }
    mdg_write_gate_replay(srv->write_gate);
}

/* State-owner timer tick: MUC locked-room sweep runs only on the state-owner
 * thread in worker mode; outputs go through frozen delivery batches. */
static void mdg_server_worker_tick(void *ctx, mdg_state_owner *owner)
{
    mdg_server *srv = (mdg_server *)ctx;
    uint64_t now;
    uint64_t remaining;
    unsigned ms;

    if (!srv || !owner)
        return;
    if (srv->async)
        mdg_async_poll(srv->async);
    if (srv->write_gate)
        mdg_server_gate_service(srv);
    now = xp_io_now_ms(NULL);
    if (srv->worker_next_muc_sweep_ms == 0)
        srv->worker_next_muc_sweep_ms =
            now + mdg_server_worker_muc_interval_ms();
    if (now >= srv->worker_next_muc_sweep_ms) {
        /*
         * Submit only when no write is pending and the gate has no queued
         * actions; GLOBAL sweep key then defers later events until completion.
         * Never fall back to a synchronous sweep on the state owner.
         */
        if (srv->async && mdg_async_writes_pending(srv->async) == 0 &&
            (!srv->write_gate || mdg_write_gate_count(srv->write_gate) == 0)) {
            int submitted = 0;

            (void)mdg_muc_async_sweep(srv->async, &srv->muc,
                                      (int64_t)xp_wall_ms(), &submitted);
        }
        srv->worker_next_muc_sweep_ms =
            now + mdg_server_worker_muc_interval_ms();
    }
    remaining = srv->worker_next_muc_sweep_ms > now
                    ? srv->worker_next_muc_sweep_ms - now
                    : 0;
    ms = remaining > 0x7fffffffu ? 0x7fffffffu : (unsigned)remaining;
    if (srv->async) {
        unsigned async_ms = mdg_async_next_timeout_ms(srv->async);

        if (async_ms > 0 && async_ms < ms)
            ms = async_ms;
    }
    if (ms == 0)
        ms = 1;
    mdg_state_owner_set_tick_ms(owner, ms);
}

static void mdg_server_worker_event_dispatch(mdg_server *srv,
                                             uint32_t worker_index,
                                             const mdg_wm *msg)
{
    switch ((mdg_wm_kind)msg->hdr.kind) {
    case MDG_WM_BIND_REQ:
        mdg_server_worker_bind(srv, worker_index, msg);
        break;
    case MDG_WM_STANZA:
        mdg_server_worker_stanza(srv, worker_index, msg);
        break;
    case MDG_WM_CONN_READY:
        mdg_server_worker_ready(srv, worker_index, msg);
        break;
    case MDG_WM_CONN_CLOSE:
        mdg_server_worker_closed(srv, worker_index, msg);
        break;
    case MDG_WM_DRAIN_START:
        mdg_server_worker_drain_request(srv, msg->hdr.conn);
        break;
    default:
        break;
    }
}

static void mdg_server_gate_detach_supersede(mdg_server *srv,
                                              const mdg_wm *msg)
{
    const char *authcid = mdg_wm_bind_req_authcid(msg);
    const char *resource = mdg_wm_bind_req_resource(msg);
    char resource_prep[MDG_RESOURCE_MAX];
    char bare[MDG_JID_MAX];
    char full[MDG_JID_MAX];
    mdg_session *old;
    mdg_conn_id old_conn;
    int bn;
    int fn;

    if (!srv || !srv->async || !srv->registry || !authcid || !authcid[0] ||
        !resource || !resource[0])
        return;
    if (mdg_resource_prepare(resource, resource_prep, sizeof resource_prep) !=
        MDG_JID_OK)
        return;
    bn = snprintf(bare, sizeof bare, "%s@%s", authcid, srv->cfg.domain);
    if (bn < 0 || (size_t)bn >= sizeof bare)
        return;
    fn = snprintf(full, sizeof full, "%s/%s", bare, resource_prep);
    if (fn < 0 || (size_t)fn >= sizeof full)
        return;
    old = mdg_registry_find_active(srv->registry, full);
    if (!old)
        return;
    old_conn = mdg_server_worker_conn_id(old->conn);
    if (old_conn == MDG_WM_CONN_NONE)
        return;
    mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
            "write gate detaching superseded connection %llu for %s",
            (unsigned long long)old_conn, full);
    mdg_async_conn_dropped(srv->async, old_conn);
}

static void mdg_server_worker_event(void *ctx, mdg_state_owner *owner,
                                    uint32_t worker_index,
                                    const mdg_wm *msg)
{
    mdg_server *srv = (mdg_server *)ctx;
    mdg_async_key keys[MDG_ASYNC_MAX_KEYS];
    size_t key_count = 0;

    if (!srv || !msg)
        return;
    if (srv->async && srv->write_gate) {
        uint32_t stored_worker = 0;
        void *user = NULL;

        memset(keys, 0, sizeof keys);
        if (msg->hdr.kind == (uint32_t)MDG_WM_BIND_REQ) {
            if (mdg_state_owner_conn_lookup(srv->state_owner,
                                            msg->hdr.conn, &stored_worker,
                                            &user) == 0 &&
                user) {
                key_count = mdg_write_keys_for_event(
                    &srv->muc, (const mdg_session *)user, NULL, keys);
            } else {
                key_count = mdg_write_keys_for_bind(
                    mdg_wm_bind_req_authcid(msg), srv->cfg.domain, keys);
            }
        } else if (mdg_state_owner_conn_lookup(srv->state_owner,
                                               msg->hdr.conn, &stored_worker,
                                               &user) == 0 &&
                   user) {
            const mdg_session *session = (const mdg_session *)user;
            const sp_node *root =
                msg->hdr.kind == (uint32_t)MDG_WM_STANZA
                    ? mdg_wm_stanza_sp_root(msg)
                    : NULL;

            key_count = mdg_write_keys_for_event(&srv->muc, session, root,
                                                 keys);
        }
        if (mdg_write_gate_blocked(srv->write_gate, keys, key_count)) {
            rq_arena *arena = owner
                                  ? mdg_state_owner_take_event_arena(owner)
                                  : NULL;
            mdg_server_gate_event *ev;
            size_t bytes;
            int rc;

            if (msg->hdr.kind == (uint32_t)MDG_WM_CONN_CLOSE) {
                mdg_async_conn_dropped(srv->async, msg->hdr.conn);
            } else if (msg->hdr.kind == (uint32_t)MDG_WM_BIND_REQ) {
                mdg_server_gate_detach_supersede(srv, msg);
            }
            mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
                    "write gate deferred event kind %u conn %llu worker %u",
                    (unsigned)msg->hdr.kind,
                    (unsigned long long)msg->hdr.conn,
                    (unsigned)worker_index);

            if (!arena) {
                mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                        "write gate could not take deferred event arena");
                return;
            }
            ev = (mdg_server_gate_event *)calloc(1, sizeof *ev);
            if (!ev) {
                rq_arena_destroy(arena);
                mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                        "write gate out of memory deferring event");
                return;
            }
            ev->arena = arena;
            ev->worker_index = worker_index;
            bytes = rq_used(arena) + sizeof *ev;
            rc = mdg_write_gate_defer_conn(
                srv->write_gate, msg->hdr.conn, keys, key_count,
                mdg_server_gate_replay_event, srv, ev,
                mdg_server_gate_event_free, bytes);
            if (rc != 0) {
                mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                        "write gate overflow/error for connection %llu event "
                        "kind %u; closing connection after write clears",
                        (unsigned long long)msg->hdr.conn,
                        (unsigned)msg->hdr.kind);
                mdg_server_gate_event_free(ev);
            }
            return;
        }
    }
    mdg_server_worker_event_dispatch(srv, worker_index, msg);
}

static void mdg_conn_event(void *user, const xm_event *ev)
{
    mdg_conn *c = (mdg_conn *)user;
    mdg_server *srv = c->srv;

    switch (ev->kind) {
    case XM_EV_READY:
        if (c->session) {
            mdg_session_activate(c->session);
            mdg_log(MDG_LOG_INFO, MDG_SRV_COMPONENT, "bound %s",
                    c->session->full);
        }
        break;
    case XM_EV_STANZA: {
        mdg_dispatch_backend be;

        if (!c->session || !c->session->active) {
            mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
                    "stanza before bind; dropped");
            break;
        }
        memset(&be, 0, sizeof be);
        be.ctx = c;
        be.sender_token = c->session->conn;
        be.deliver_token = mdg_dispatch_direct_token;
        be.deliver_out = mdg_dispatch_direct_out;
        be.presence_available = mdg_dispatch_direct_available;
        be.presence_unavailable = mdg_dispatch_direct_unavailable;
        mdg_server_dispatch_stanza(srv, c->session, ev->root, &be);
        break;
    }
    case XM_EV_OTHER_TOP:
        mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
                "ignoring other top-level element");
        break;
    case XM_EV_AUTH_FAILED:
        mdg_log(MDG_LOG_INFO, MDG_SRV_COMPONENT,
                "authentication failed (sasl %d, mech %d)", (int)ev->sasl,
                (int)ev->mech);
        break;
    case XM_EV_SM_ENABLED:
    case XM_EV_SM_ACKED:
    case XM_EV_SM_RESUMED:
    case XM_EV_SM_FAILED:
        mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT, "stream management event %d",
                (int)ev->kind);
        break;
    case XM_EV_DIALBACK_REQUEST:
    case XM_EV_DIALBACK_RESULT:
        mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT, "dialback event %d",
                (int)ev->kind);
        break;
    case XM_EV_ERROR:
        mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
                "connection error (failure %d, condition %d, sasl %d)%s%s",
                (int)ev->failure, (int)ev->condition, (int)ev->sasl,
                ev->text ? ": " : "", ev->text ? ev->text : "");
        break;
    case XM_EV_CLOSED:
        c->xm_closed = 1;
        mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT, "stream closed");
        break;
    default:
        break;
    }
}

/* ---- connection completion handlers ----------------------------------- */

static void mdg_conn_on_recv(mdg_conn *c, const xp_io_completion *cpl)
{
    c->recv_pending = 0;
    if (c->close_submitted || c->draining || !c->xm) {
        return;
    }
    switch (cpl->result) {
    case XP_IO_OK:
        if (cpl->bytes > 0) {
            c->in_len += cpl->bytes;
            mdg_conn_drive(c, XM_IO_READ);
        }
        break;
    case XP_IO_EOF:
        c->peer_closed = 1;
        mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT, "peer closed connection");
        mdg_conn_drive(c, XM_IO_READ);
        break;
    case XP_IO_ERROR:
        c->peer_error = 1;
        mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT, "receive failed: %s",
                mdg_io_error_name(cpl->error));
        mdg_conn_drive(c, XM_IO_READ);
        break;
    case XP_IO_CANCELLED:
    default:
        break;
    }
}

static void mdg_conn_on_send(mdg_conn *c, const xp_io_completion *cpl)
{
    c->send_pending = 0;
    if (cpl->result == XP_IO_OK) {
        if (cpl->bytes > 0 && c->out_head) {
            mdg_out_chunk *head = c->out_head;
            size_t avail = head->len - head->off;
            size_t take = cpl->bytes < avail ? cpl->bytes : avail;

            head->off += take;
            c->out_len -= take;
            if (head->off == head->len) {
                c->out_head = head->next;
                if (!c->out_head) {
                    c->out_tail = NULL;
                }
                free(head->data);
                free(head);
            }
        }
    } else if (cpl->result == XP_IO_ERROR) {
        mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT, "send failed: %s",
                mdg_io_error_name(cpl->error));
        c->peer_error = 1;
        mdg_conn_out_clear(c);
    } else {
        return;
    }
    if (c->close_submitted) {
        return;
    }
    if (c->out_len < MDG_SRV_OUT_CAP) {
        c->write_blocked_ms = 0;
    }
    if (c->peer_error) {
        if (c->xm && !c->xm_closed) {
            mdg_conn_drive(c, XM_IO_READ);
        } else if (c->draining) {
            mdg_conn_drain_step(c);
        }
        return;
    }
    if (c->xm && !c->xm_closed) {
        mdg_conn_drive(c, XM_IO_WRITE);
    } else if (c->draining) {
        mdg_conn_drain_step(c);
    }
}

static void mdg_conn_on_close(mdg_conn *c, const xp_io_completion *cpl)
{
    (void)cpl;
    c->stream = NULL;
    mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT, "connection closed");
    mdg_conn_free(c);
}

static mdg_conn *mdg_conn_create(mdg_server *srv, xp_stream *stream)
{
    mdg_conn *c;
    xm_server_config sc;

    c = (mdg_conn *)calloc(1, sizeof *c);
    if (!c) {
        return NULL;
    }
    c->srv = srv;
    c->stream = stream;
    c->xm_out_cap = MDG_SRV_XM_OUT_INIT;
    c->xm_out = (char *)malloc(c->xm_out_cap);
    if (!c->xm_out) {
        free(c);
        return NULL;
    }
    c->timer_node.kind = MDG_TIMER_CONN;
    c->timer_node.owner = c;

    memset(&sc, 0, sizeof sc);
    sc.domain = srv->cfg.domain;
    sc.role = XM_ROLE_C2S;
    sc.tls = srv->tls;
    sc.rng = srv->rng;
    sc.transport.ctx = c;
    sc.transport.read = mdg_conn_transport_read;
    sc.transport.write = mdg_conn_transport_write;
    sc.event = mdg_conn_event;
    sc.event_user = c;
    sc.out_buf = c->xm_out;
    sc.out_cap = c->xm_out_cap;
    sc.timeout_ms = 0;
    sc.require_tls = 1;
    sc.direct_tls = 0;
    sc.verify_client = 0;
    sc.allow_plain = 0;
    sc.max_auth_attempts = 0;
    sc.dialback_secret = NULL;
    sc.secret = mdg_conn_secret;
    sc.secret_ctx = c;
    sc.bind = mdg_conn_bind;
    sc.bind_ctx = c;
    sc.peer_auth = NULL;
    sc.peer_auth_ctx = NULL;
    sc.domain_fn = NULL;
    sc.domain_ctx = NULL;
    sc.precis = 0;
    sc.stream_management = 0;
    sc.sm_resume = 0;
    sc.require_channel_binding = 0;
    sc.s2s_require_sasl = 0;
    if (xms_create(&sc, &c->xm) != XM_OK) {
        free(c->xm_out);
        free(c);
        return NULL;
    }
    {
        uint64_t id;

        do {
            id = ++srv->next_conn_token;
        } while (id == 0);
        c->token = (mdg_conn_token)(uintptr_t)id;
    }
    if (mdg_delivery_sink_register(&srv->sink, c->token, c) != 0) {
        xm_destroy(c->xm);
        c->xm = NULL;
        free(c->xm_out);
        free(c);
        return NULL;
    }
    c->next = srv->conns;
    srv->conns = c;
    return c;
}

/* ---- server scheduling and completions -------------------------------- */

static void mdg_server_service_needs_drive(mdg_server *srv)
{
    int guard;

    for (guard = 0; guard < 1024; guard++) {
        mdg_conn *c;
        int any = 0;

        for (c = srv->conns; c; c = c->next) {
            if (!c->needs_drive) {
                continue;
            }
            c->needs_drive = 0;
            if (c->xm && !c->xm_closed && !c->close_submitted) {
                mdg_conn_drive(c, 0);
                any = 1;
                break;
            }
        }
        if (!any) {
            break;
        }
    }
}

static void mdg_server_start_shutdown(mdg_server *srv)
{
    mdg_conn *c;

    if (srv->stopping) {
        return;
    }
    srv->stopping = 1;
    mdg_log(MDG_LOG_INFO, MDG_SRV_COMPONENT, "shutting down");
    if (srv->listener) {
        xp_listener_free(srv->listener);
        srv->listener = NULL;
    }
    {
        mdg_out out;

        memset(&out, 0, sizeof out);
        mdg_muc_shutdown(&srv->muc, &out);
        mdg_server_deliver_out(srv, &out);
        mdg_out_free(&out);
    }
    for (c = srv->conns; c; c = c->next) {
        if (c->xm && !c->xm_closed) {
            xm_status st;

            c->offline_drain = 0;
            st = xm_close(c->xm);
            if (st != XM_OK && st != XM_EBUSY) {
                mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT,
                        "xm_close during shutdown returned %d", (int)st);
            }
            c->needs_drive = 1;
        }
    }
    mdg_server_service_needs_drive(srv);
    if (srv->conns != NULL) {
        uint64_t deadline = xp_io_now_ms(srv->loop) + MDG_SRV_DRAIN_MS;

        srv->drain_timer_node.kind = MDG_TIMER_DRAIN;
        srv->drain_timer_node.owner = srv;
        srv->drain_timer =
            xp_io_timer_add(srv->loop, deadline, &srv->drain_timer_node);
    }
}

static void mdg_server_force_close_all(mdg_server *srv)
{
    mdg_conn *c;

    for (c = srv->conns; c; c = c->next) {
        if (!c->close_submitted) {
            mdg_conn_force_close(c, "shutdown deadline");
        }
    }
}

static void mdg_server_on_timer(mdg_server *srv, const xp_io_completion *cpl)
{
    mdg_timer_node *tn = (mdg_timer_node *)cpl->user;

    if (!tn) {
        return;
    }
    if (tn->kind == MDG_TIMER_CONN) {
        mdg_conn *c = (mdg_conn *)tn->owner;

        c->timer = NULL;
        if (c->close_submitted) {
            return;
        }
        if (c->drain_deadline_ms != 0) {
            uint64_t now = xp_io_now_ms(srv->loop);
            if (now >= c->drain_deadline_ms) {
                mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                        "drain deadline reached; closing connection");
                mdg_conn_submit_close(c);
            } else if (c->draining) {
                mdg_conn_drain_step(c);
            } else if (c->xm && !c->xm_closed) {
                mdg_conn_drive(c, 0);
            }
        } else if (c->xm && !c->xm_closed) {
            mdg_conn_drive(c, 0);
        }
    } else if (tn->kind == MDG_TIMER_DRAIN) {
        srv->drain_timer = NULL;
        mdg_log(MDG_LOG_INFO, MDG_SRV_COMPONENT,
                "shutdown deadline reached; closing remaining connections");
        mdg_server_force_close_all(srv);
    } else if (tn->kind == MDG_TIMER_MUC) {
        srv->muc_timer = NULL;
        if (!srv->stopping) {
            mdg_out out;
            int64_t now = (int64_t)xp_wall_ms();

            memset(&out, 0, sizeof out);
            if (mdg_muc_sweep(&srv->muc, now, &out) == 0) {
                mdg_server_deliver_out(srv, &out);
            } else {
                mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT, "muc sweep failed");
            }
            mdg_out_free(&out);
            if (srv->loop && !srv->stopping) {
                srv->muc_timer_node.kind = MDG_TIMER_MUC;
                srv->muc_timer_node.owner = srv;
                srv->muc_timer = xp_io_timer_add(
                    srv->loop,
                    xp_io_now_ms(srv->loop) + MDG_MUC_SWEEP_INTERVAL_MS,
                    &srv->muc_timer_node);
            }
        }
    }
}

static void mdg_server_on_accept(mdg_server *srv,
                                 const xp_io_completion *cpl)
{
    if (srv->stopping) {
        if (cpl->result == XP_IO_OK && cpl->stream) {
            (void)xp_io_close(srv->loop, cpl->stream, NULL);
        }
        return;
    }
    if (cpl->result == XP_IO_OK && cpl->stream) {
        mdg_conn *c = mdg_conn_create(srv, cpl->stream);

        if (!c) {
            mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                    "cannot create connection for accepted stream");
            (void)xp_io_close(srv->loop, cpl->stream, NULL);
        } else {
            mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT, "accepted connection");
            mdg_conn_drive(c, 0);
        }
    } else {
        mdg_log(MDG_LOG_DEBUG, MDG_SRV_COMPONENT, "accept failed: %s",
                mdg_io_error_name(cpl->error));
    }
    if (!srv->stopping && srv->listener) {
        xp_io_error e = xp_io_accept(srv->loop, srv->listener, srv);

        if (e != XP_IO_ERR_NONE) {
            mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                    "cannot re-arm accept: %s", mdg_io_error_name(e));
        }
    }
}

static void mdg_server_on_completion(void *user,
                                     const xp_io_completion *cpl)
{
    mdg_server *srv = (mdg_server *)user;

    switch (cpl->op) {
    case XP_IO_OP_ACCEPT:
        mdg_server_on_accept(srv, cpl);
        break;
    case XP_IO_OP_RECV:
        if (cpl->user) {
            mdg_conn_on_recv((mdg_conn *)cpl->user, cpl);
        }
        break;
    case XP_IO_OP_SEND:
        if (cpl->user) {
            mdg_conn_on_send((mdg_conn *)cpl->user, cpl);
        }
        break;
    case XP_IO_OP_CLOSE:
        if (cpl->user) {
            mdg_conn_on_close((mdg_conn *)cpl->user, cpl);
        }
        break;
    case XP_IO_OP_TIMER:
        mdg_server_on_timer(srv, cpl);
        break;
    default:
        break;
    }
    mdg_server_service_needs_drive(srv);
}

static void mdg_server_log_sync_writes(void)
{
#ifdef MDG_TEST_HOOKS
    const char *v = getenv("MDG_TEST_LOG_SYNC_WRITES");

    if (v && strcmp(v, "1") == 0)
        mdg_log(MDG_LOG_INFO, MDG_SRV_COMPONENT,
                "mdg_test_hook sync_writes=%zu",
                mdg_async_test_sync_write_count());
#endif
}

static int mdg_server_run_workers(mdg_server *srv)
{
    int rc = 0;
    uint32_t i;

    if (!srv || !srv->state_owner || !srv->acceptor)
        return 1;
    for (i = 0; i < srv->worker_count; i++) {
        if (mdg_worker_start(srv->workers[i]) != 0) {
            mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                    "cannot start worker %u", i);
            rc = 1;
            goto shutdown;
        }
    }
    if (mdg_acceptor_start(srv->acceptor) != 0) {
        mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                "cannot start acceptor thread");
        rc = 1;
        goto shutdown;
    }
    if (mdg_state_owner_run(srv->state_owner) != 0)
        rc = 1;

shutdown:
    mdg_log(MDG_LOG_INFO, MDG_SRV_COMPONENT, "shutting down");
    mdg_acceptor_stop_join(srv->acceptor);
    {
        mdg_out out;
        uint64_t deadline;

        memset(&out, 0, sizeof out);
        mdg_muc_shutdown(&srv->muc, &out);
        if (out.count > 0)
            (void)mdg_state_owner_queue_out_routed(srv->state_owner, &out);
        mdg_out_free(&out);
        deadline = xp_io_now_ms(NULL) + 1000u;
        while (mdg_state_owner_has_pending(srv->state_owner) &&
               xp_io_now_ms(NULL) < deadline) {
            (void)mdg_state_owner_flush_pending(srv->state_owner);
            mdg_thread_sleep_ms(1);
        }
    }
    (void)mdg_state_owner_broadcast_stop(srv->state_owner,
                                         MDG_WM_STOP_GRACEFUL);
    for (i = 0; i < srv->worker_count; i++)
        mdg_worker_join(srv->workers[i]);
    mdg_state_owner_drain(srv->state_owner);
    if (srv->write_gate) {
        mdg_write_gate_destroy(srv->write_gate);
        srv->write_gate = NULL;
    }
    if (srv->async) {
        mdg_async_destroy(srv->async);
        srv->async = NULL;
    }
    mdg_server_log_sync_writes();
    mdg_log(MDG_LOG_INFO, MDG_SRV_COMPONENT, "stopped");
    return rc;
}

/* ---- public API -------------------------------------------------------- */

mdg_server *mdg_server_create(const mdg_config *cfg, xa_db *db,
                              xmp_persistence *store, char *err,
                              size_t err_cap)
{
    mdg_server *srv;
    unsigned char *ca = NULL;
    unsigned char *cert = NULL;
    unsigned char *key = NULL;
    unsigned char *crl = NULL;
    size_t ca_len = 0;
    size_t cert_len = 0;
    size_t key_len = 0;
    size_t crl_len = 0;
    xm_tls_config tls_cfg;
    xp_io_error xperr = XP_IO_ERR_NONE;
    size_t count;
    size_t i;
    unsigned workers = cfg ? cfg->workers : 0;
    int force_mailbox = 0;

#ifdef MDG_TEST_HOOKS
    if (cfg) {
        const char *env_w = getenv("MDG_TEST_WORKERS");

        if (env_w && env_w[0]) {
            char *end = NULL;
            long v = strtol(env_w, &end, 10);

            if (end && *end == '\0' && v >= 1 &&
                v <= (long)MDG_WORKERS_MAX) {
                workers = (unsigned)v;
                force_mailbox = 1;
            }
        }
    }
#endif

    if (err && err_cap > 0) {
        err[0] = '\0';
    }
    if (!cfg || !db || !store) {
        mdg_srv_set_err(err, err_cap, "invalid argument");
        return NULL;
    }
    srv = (mdg_server *)calloc(1, sizeof *srv);
    if (!srv) {
        mdg_srv_set_err(err, err_cap, "out of memory");
        return NULL;
    }
    if (mdg_delivery_sink_init(&srv->sink, mdg_server_sink_deliver, srv) != 0) {
        mdg_srv_set_err(err, err_cap, "out of memory");
        goto fail;
    }
    srv->cfg = *cfg;
    srv->db = db;
    srv->store = store;
    srv->registry = mdg_registry_create();
    if (!srv->registry) {
        mdg_srv_set_err(err, err_cap, "out of memory");
        goto fail;
    }
    mdg_router_init(&srv->router, srv->registry, srv->cfg.domain);
    mdg_roster_init(&srv->roster, store, srv->registry, srv->cfg.domain);
    mdg_mam_init(&srv->mam, store);
    mdg_muc_init(&srv->muc, store, &srv->mam, srv->cfg.domain,
                 srv->cfg.has_muc_domain ? srv->cfg.muc_domain : NULL);
    if (srv->cfg.has_muc_domain && mdg_muc_restore(&srv->muc) != 0) {
        mdg_srv_set_err(err, err_cap, "cannot restore MUC rooms");
        goto fail;
    }
    mdg_presence_init(&srv->presence, store, db, srv->registry, &srv->roster,
                      srv->cfg.domain);
    mdg_roster_set_presence(&srv->roster, &srv->presence);
    mdg_message_init(&srv->messages, store, db, srv->registry, &srv->presence,
                     srv->cfg.domain);

    if (mdg_read_pem_file(cfg->ca, "ca", &ca, &ca_len, err, err_cap) != 0 ||
        mdg_read_pem_file(cfg->cert, "cert", &cert, &cert_len, err,
                          err_cap) != 0 ||
        mdg_read_pem_file(cfg->key, "key", &key, &key_len, err, err_cap) !=
            0) {
        goto fail;
    }
    if (cfg->has_crl && cfg->crl[0] != '\0' &&
        mdg_read_pem_file(cfg->crl, "crl", &crl, &crl_len, err, err_cap) !=
            0) {
        goto fail;
    }
    memset(&tls_cfg, 0, sizeof tls_cfg);
    tls_cfg.ca_pem = ca;
    tls_cfg.ca_pem_len = ca_len;
    tls_cfg.cert_pem = cert;
    tls_cfg.cert_pem_len = cert_len;
    tls_cfg.key_pem = key;
    tls_cfg.key_pem_len = key_len;
    tls_cfg.crl_pem = crl;
    tls_cfg.crl_pem_len = crl_len;
    if (xm_tls_create(&tls_cfg, &srv->tls) != XM_OK) {
        mdg_srv_set_err(err, err_cap,
                        "cannot load TLS material (ca '%s', cert '%s', key "
                        "'%s')",
                        cfg->ca, cfg->cert, cfg->key);
        goto fail;
    }
    free(ca);
    free(cert);
    free(key);
    free(crl);
    ca = cert = key = crl = NULL;

    if (xm_rng_create(&srv->rng) != XM_OK) {
        mdg_srv_set_err(err, err_cap, "cannot create random generator");
        goto fail;
    }
    if (xp_io_global_init() != 0) {
        mdg_srv_set_err(err, err_cap, "cannot initialize platform I/O");
        goto fail;
    }
    srv->global_inited = 1;
    if (workers > 1 || force_mailbox) {
        if (workers > MDG_WORKERS_MAX) {
            mdg_srv_set_err(err, err_cap, "invalid workers value '%u'",
                            workers);
            goto fail;
        }
        if (rq_global_init() != 0) {
            mdg_srv_set_err(err, err_cap, "cannot initialize regionq");
            goto fail;
        }
        srv->rq_inited = 1;
        srv->worker_mode = 1;
        srv->worker_count = workers;
        srv->state_owner = mdg_state_owner_create(
            srv->worker_count, mdg_server_worker_event, srv);
        if (!srv->state_owner) {
            mdg_srv_set_err(err, err_cap, "cannot create state owner");
            goto fail;
        }
        srv->worker_next_muc_sweep_ms =
            xp_io_now_ms(NULL) + mdg_server_worker_muc_interval_ms();
        {
            mdg_async_callbacks acb;

            memset(&acb, 0, sizeof acb);
            acb.ctx = srv;
            acb.conn_current = mdg_server_async_conn_current;
            acb.replay_stanza = mdg_server_async_replay;
            acb.deliver_out = mdg_server_async_deliver_out;
            acb.roster_push = mdg_server_async_roster_push;
            acb.presence = mdg_server_async_presence;
            acb.roster = mdg_server_async_roster;
            acb.messages = mdg_server_async_messages;
            acb.muc = mdg_server_async_muc;
            acb.session_current = mdg_server_async_session_current;
            acb.session_leave_done = mdg_server_async_session_leave_done;
            acb.offline_drain_update =
                mdg_server_async_offline_drain_update;
            srv->async = mdg_async_create(
                mdg_state_owner_loop(srv->state_owner), srv->store, &acb);
            if (!srv->async) {
                mdg_srv_set_err(err, err_cap,
                                "cannot create async db service");
                goto fail;
            }
        }
        srv->write_gate = mdg_write_gate_create(srv->async);
        if (!srv->write_gate) {
            mdg_srv_set_err(err, err_cap, "cannot create write gate");
            goto fail;
        }
        mdg_state_owner_set_tick(srv->state_owner, mdg_server_worker_tick,
                                 srv);
        mdg_state_owner_set_tick_ms(srv->state_owner,
                                    mdg_server_worker_muc_interval_ms());
        srv->workers = (mdg_worker **)calloc(srv->worker_count,
                                             sizeof *srv->workers);
        if (!srv->workers) {
            mdg_srv_set_err(err, err_cap, "out of memory");
            goto fail;
        }
        for (i = 0; i < srv->worker_count; i++) {
            srv->workers[i] = mdg_worker_create(
                (uint32_t)i, mdg_state_owner_loop(srv->state_owner),
                mdg_server_worker_delivery, srv);
            if (!srv->workers[i]) {
                mdg_srv_set_err(err, err_cap, "cannot create worker %u",
                                (unsigned)i);
                goto fail;
            }
            if (mdg_worker_configure_xm(srv->workers[i], srv->db,
                                        srv->cfg.domain, srv->tls,
                                        srv->rng) != 0) {
                mdg_srv_set_err(err, err_cap,
                                "cannot configure worker %u transport",
                                (unsigned)i);
                goto fail;
            }
            if (mdg_state_owner_add_worker(srv->state_owner, (uint32_t)i,
                                           srv->workers[i]) != 0) {
                mdg_srv_set_err(err, err_cap,
                                "cannot register worker %u", (unsigned)i);
                goto fail;
            }
        }
        srv->acceptor = mdg_acceptor_create(
            cfg->listen_host, cfg->listen_port, 128, srv->workers,
            srv->worker_count, err, err_cap);
        if (!srv->acceptor) {
            if (!err || err_cap == 0 || err[0] == '\0') {
                mdg_srv_set_err(err, err_cap,
                                "cannot listen on %s:%u",
                                cfg->listen_host, cfg->listen_port);
            }
            goto fail;
        }
        if (mdg_state_owner_install_stop_handler(srv->state_owner) != 0) {
            mdg_srv_set_err(err, err_cap, "cannot install stop handler");
            goto fail;
        }
        mdg_log(MDG_LOG_INFO, MDG_SRV_COMPONENT,
                "domain %s, auth db %s, madrigal db %s (workers=%u)",
                cfg->domain, cfg->auth_db, cfg->madrigal_db,
                srv->worker_count);
        count = mdg_acceptor_address_count(srv->acceptor);
        for (i = 0; i < count; i++) {
            xp_io_address addr;

            memset(&addr, 0, sizeof addr);
            if (mdg_acceptor_address(srv->acceptor, i, &addr) != 0)
                continue;
            if (addr.family == AF_INET6) {
                mdg_log(MDG_LOG_INFO, MDG_SRV_COMPONENT,
                        "listening on [%s]:%u", addr.host, addr.port);
            } else {
                mdg_log(MDG_LOG_INFO, MDG_SRV_COMPONENT,
                        "listening on %s:%u", addr.host, addr.port);
            }
        }
        return srv;
    }
    srv->loop = xp_io_create();
    if (!srv->loop) {
        mdg_srv_set_err(err, err_cap, "cannot create I/O loop");
        goto fail;
    }
    if (xp_io_install_stop_handler(srv->loop) != 0) {
        mdg_srv_set_err(err, err_cap, "cannot install stop handler");
        goto fail;
    }
    srv->listener = xp_io_listen(srv->loop, cfg->listen_host, cfg->listen_port,
                                 128, &xperr);
    if (!srv->listener) {
        mdg_srv_set_err(err, err_cap, "cannot listen on %s:%u: %s",
                        cfg->listen_host, cfg->listen_port,
                        mdg_io_error_name(xperr));
        goto fail;
    }
    mdg_log(MDG_LOG_INFO, MDG_SRV_COMPONENT,
            "domain %s, auth db %s, madrigal db %s", cfg->domain, cfg->auth_db,
            cfg->madrigal_db);
    count = xp_listener_address_count(srv->listener);
    for (i = 0; i < count; i++) {
        xp_io_address addr;

        memset(&addr, 0, sizeof addr);
        if (xp_listener_address(srv->listener, i, &addr) != 0) {
            continue;
        }
        if (addr.family == AF_INET6) {
            mdg_log(MDG_LOG_INFO, MDG_SRV_COMPONENT, "listening on [%s]:%u",
                    addr.host, addr.port);
        } else {
            mdg_log(MDG_LOG_INFO, MDG_SRV_COMPONENT, "listening on %s:%u",
                    addr.host, addr.port);
        }
    }
    if (xp_io_accept(srv->loop, srv->listener, srv) != XP_IO_ERR_NONE) {
        mdg_srv_set_err(err, err_cap, "cannot start accepting connections");
        goto fail;
    }
    srv->muc_timer_node.kind = MDG_TIMER_MUC;
    srv->muc_timer_node.owner = srv;
    srv->muc_timer = xp_io_timer_add(
        srv->loop, xp_io_now_ms(srv->loop) + MDG_MUC_SWEEP_INTERVAL_MS,
        &srv->muc_timer_node);
    return srv;

fail:
    free(ca);
    free(cert);
    free(key);
    free(crl);
    mdg_server_destroy(srv);
    return NULL;
}

int mdg_server_run(mdg_server *srv)
{
    int rc = 0;

    if (!srv) {
        return 1;
    }
    if (srv->worker_mode)
        return mdg_server_run_workers(srv);
    if (!srv->loop) {
        return 1;
    }
    while (!xp_io_stopped(srv->loop)) {
        if (xp_io_run(srv->loop, -1, mdg_server_on_completion, srv) != 0) {
            rc = 1;
            break;
        }
    }
    if (rc == 0) {
        mdg_server_start_shutdown(srv);
        while (srv->conns != NULL) {
            if (xp_io_run(srv->loop, 100, mdg_server_on_completion, srv) !=
                0) {
                rc = 1;
                break;
            }
        }
        if (srv->drain_timer) {
            xp_io_timer_cancel(srv->loop, srv->drain_timer);
            srv->drain_timer = NULL;
        }
    }
    mdg_server_log_sync_writes();
    mdg_log(MDG_LOG_INFO, MDG_SRV_COMPONENT, "stopped");
    return rc;
}

typedef struct mdg_leftover_sessions {
    mdg_session **items;
    size_t count;
    size_t cap;
} mdg_leftover_sessions;

static int leftover_session_collect(void *ctx, mdg_conn_id conn,
                                    uint32_t worker_index, void *user)
{
    mdg_leftover_sessions *l = (mdg_leftover_sessions *)ctx;
    mdg_session *session = (mdg_session *)user;
    size_t i;

    (void)conn;
    (void)worker_index;
    if (!l || !session)
        return 0;
    for (i = 0; i < l->count; i++) {
        if (l->items[i] == session)
            return 0;
    }
    if (l->count == l->cap) {
        size_t ncap = l->cap ? l->cap * 2 : 8;
        mdg_session **grown;

        if (ncap > SIZE_MAX / sizeof *grown)
            return 1;
        grown = (mdg_session **)realloc(l->items, ncap * sizeof *grown);
        if (!grown)
            return 1;
        l->items = grown;
        l->cap = ncap;
    }
    l->items[l->count++] = session;
    return 0;
}

/* Releases sessions still present in the state-owner conn table at final
 * destroy (e.g. a close event that was deferred in the write gate when the
 * state-owner loop stopped). Runs after closing-table cleanup. */
static void mdg_server_release_leftover_sessions(mdg_server *srv)
{
    mdg_leftover_sessions l;
    size_t i;

    if (!srv || !srv->state_owner)
        return;
    memset(&l, 0, sizeof l);
    (void)mdg_state_owner_visit_conns(srv->state_owner,
                                      leftover_session_collect, &l);
    for (i = 0; i < l.count; i++) {
        mdg_session *session = l.items[i];
        mdg_out out;

        memset(&out, 0, sizeof out);
        if (mdg_presence_session_end(&srv->presence, session, &out) != 0)
            mdg_log(MDG_LOG_ERROR, MDG_SRV_COMPONENT,
                    "presence handling failed during shutdown");
        mdg_out_free(&out);
        mdg_registry_release(srv->registry, session);
        mdg_server_worker_drain_remove(srv, session);
        mdg_session_free(session);
    }
    free(l.items);
}

void mdg_server_destroy(mdg_server *srv)
{
    if (!srv) {
        return;
    }
    if (srv->worker_mode) {
        uint32_t i;

        if (srv->acceptor) {
            mdg_acceptor_destroy(srv->acceptor);
            srv->acceptor = NULL;
        }
        if (srv->state_owner && srv->workers)
            mdg_state_owner_drain(srv->state_owner);
        if (srv->workers) {
            for (i = 0; i < srv->worker_count; i++) {
                if (srv->workers[i])
                    mdg_worker_destroy(srv->workers[i]);
            }
            free(srv->workers);
            srv->workers = NULL;
        }
        while (srv->closing)
            mdg_server_closing_finish(srv, srv->closing);
        mdg_server_release_leftover_sessions(srv);
        free(srv->worker_drain_sessions);
        srv->worker_drain_sessions = NULL;
        srv->worker_drain_count = 0;
        srv->worker_drain_cap = 0;
        if (srv->write_gate) {
            mdg_write_gate_destroy(srv->write_gate);
            srv->write_gate = NULL;
        }
        if (srv->async) {
            mdg_async_destroy(srv->async);
            srv->async = NULL;
        }
        if (srv->state_owner) {
            mdg_state_owner_destroy(srv->state_owner);
            srv->state_owner = NULL;
        }
    }
    if (srv->listener) {
        xp_listener_free(srv->listener);
        srv->listener = NULL;
    }
    if (srv->loop && srv->conns != NULL) {
        uint64_t deadline;

        mdg_server_force_close_all(srv);
        deadline = xp_io_now_ms(srv->loop) + 1000u;
        while (srv->conns != NULL && xp_io_now_ms(srv->loop) < deadline) {
            if (xp_io_run(srv->loop, 10, mdg_server_on_completion, srv) != 0) {
                break;
            }
        }
    }
    if (srv->drain_timer && srv->loop) {
        xp_io_timer_cancel(srv->loop, srv->drain_timer);
        srv->drain_timer = NULL;
    }
    if (srv->muc_timer && srv->loop) {
        xp_io_timer_cancel(srv->loop, srv->muc_timer);
        srv->muc_timer = NULL;
    }
    if (srv->loop) {
        xp_io_destroy(srv->loop);
        srv->loop = NULL;
    }
    while (srv->conns != NULL) {
        mdg_conn_free(srv->conns);
    }
    mdg_delivery_sink_destroy(&srv->sink);
    mdg_muc_destroy(&srv->muc);
    mdg_presence_destroy(&srv->presence);
    if (srv->registry) {
        mdg_registry_destroy(srv->registry);
        srv->registry = NULL;
    }
    if (srv->tls) {
        xm_tls_destroy(srv->tls);
        srv->tls = NULL;
    }
    if (srv->rng) {
        xm_rng_destroy(srv->rng);
        srv->rng = NULL;
    }
    if (srv->rq_inited) {
        rq_global_cleanup();
        srv->rq_inited = 0;
    }
    if (srv->global_inited) {
        xp_io_global_cleanup();
        srv->global_inited = 0;
    }
    free(srv);
}
