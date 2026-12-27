#include "mdg_test_client.h"

#include "xmpp_client.h"
#include "xmpp_platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MDG_TC_IN_CAP 16384
#define MDG_TC_OUT_CAP (256u * 1024u)
#define MDG_TC_XM_OUT_CAP (64u * 1024u)
#define MDG_TC_MAX_FILE (1024u * 1024u)
#define MDG_TC_JID_MAX 4096

struct mdg_tc {
    xp_io *loop;
    xp_stream *stream;
    xm_conn *xm;
    xm_tls *tls;
    xm_rng *rng;

    char domain[512];
    char username[2048];
    char password[2048];
    char resource[2048];
    char mechanism[32];

    unsigned char in_buf[MDG_TC_IN_CAP];
    size_t in_off;
    size_t in_len;
    unsigned char *out_buf;
    size_t out_cap;
    size_t out_off;
    size_t out_len;
    char xm_out[MDG_TC_XM_OUT_CAP];

    int connect_pending;
    int connect_failed;
    int recv_pending;
    int send_pending;
    int peer_closed;
    int peer_error;
    int xm_closed;
    int draining;
    int close_submitted;
    int needs_drive;
    int read_again;

    int ready;
    int closed;
    int error_seen;
    int auth_failed;
    int disable_sm;
    xm_failure failure;
    xm_stream_condition condition;
    xm_sasl_condition last_sasl;
    xm_sasl_mech mech;
    xm_sasl_mech pin_mech;
    int pin_mech_valid;
    char jid[MDG_TC_JID_MAX];
    char error_text[256];

    sp_node **stanzas;
    size_t stanza_count;
    size_t stanza_cap;
};

/* ---- owned sp_node deep copies ----------------------------------------- */

typedef struct tc_alloc_node {
    void *ptr;
    struct tc_alloc_node *next;
} tc_alloc_node;

typedef struct {
    sp_node root;
    tc_alloc_node *allocs;
} tc_stanza;

static void tc_stanza_release(tc_stanza *h)
{
    tc_alloc_node *a = h->allocs;

    while (a != NULL) {
        tc_alloc_node *next = a->next;

        free(a->ptr);
        free(a);
        a = next;
    }
    free(h);
}

static void *tc_alloc(tc_stanza *h, size_t size)
{
    tc_alloc_node *track = (tc_alloc_node *)malloc(sizeof *track);
    void *p;

    if (!track) {
        return NULL;
    }
    p = calloc(1, size > 0 ? size : 1);
    if (!p) {
        free(track);
        return NULL;
    }
    track->ptr = p;
    track->next = h->allocs;
    h->allocs = track;
    return p;
}

static char *tc_dup_str(tc_stanza *h, const char *s)
{
    size_t len;
    char *copy;

    if (!s) {
        return NULL;
    }
    len = strlen(s) + 1;
    copy = (char *)tc_alloc(h, len);
    if (copy) {
        memcpy(copy, s, len);
    }
    return copy;
}

static int tc_copy_node(tc_stanza *h, const sp_node *src, sp_node *dst)
{
    size_t i;

    dst->local = tc_dup_str(h, src->local);
    dst->ns = tc_dup_str(h, src->ns);
    dst->text = tc_dup_str(h, src->text);
    if ((src->local && !dst->local) || (src->ns && !dst->ns) ||
        (src->text && !dst->text)) {
        return -1;
    }
    if (src->attr_count > 0) {
        sp_attr *attrs = (sp_attr *)tc_alloc(h, sizeof(*attrs) * src->attr_count);

        if (!attrs) {
            return -1;
        }
        for (i = 0; i < src->attr_count; i++) {
            attrs[i].name = tc_dup_str(h, src->attrs[i].name);
            attrs[i].ns = tc_dup_str(h, src->attrs[i].ns);
            attrs[i].local = tc_dup_str(h, src->attrs[i].local);
            attrs[i].value = tc_dup_str(h, src->attrs[i].value);
        }
        dst->attrs = attrs;
        dst->attr_count = src->attr_count;
    }
    if (src->child_count > 0) {
        sp_node *kids =
            (sp_node *)tc_alloc(h, sizeof(*kids) * src->child_count);

        if (!kids) {
            return -1;
        }
        for (i = 0; i < src->child_count; i++) {
            if (tc_copy_node(h, &src->children[i], &kids[i]) != 0) {
                return -1;
            }
        }
        dst->children = kids;
        dst->child_count = src->child_count;
    }
    return 0;
}

static sp_node *tc_copy_stanza(const sp_node *src)
{
    tc_stanza *h;

    if (!src) {
        return NULL;
    }
    h = (tc_stanza *)calloc(1, sizeof *h);
    if (!h) {
        return NULL;
    }
    if (tc_copy_node(h, src, &h->root) != 0) {
        tc_stanza_release(h);
        return NULL;
    }
    return &h->root;
}

void mdg_tc_stanza_free(sp_node *stanza)
{
    if (!stanza) {
        return;
    }
    tc_stanza_release((tc_stanza *)stanza);
}

static void tc_capture_stanza(mdg_tc *tc, const sp_node *root)
{
    sp_node *copy = tc_copy_stanza(root);

    if (!copy) {
        return;
    }
    if (tc->stanza_count == tc->stanza_cap) {
        size_t ncap = tc->stanza_cap ? tc->stanza_cap * 2 : 8;
        sp_node **grown =
            (sp_node **)realloc(tc->stanzas, ncap * sizeof(*grown));

        if (!grown) {
            mdg_tc_stanza_free(copy);
            return;
        }
        tc->stanzas = grown;
        tc->stanza_cap = ncap;
    }
    tc->stanzas[tc->stanza_count++] = copy;
}

/* ---- transport and driving --------------------------------------------- */

static void tc_drive(mdg_tc *tc, unsigned ready);

static void tc_submit_close(mdg_tc *tc)
{
    if (tc->close_submitted) {
        return;
    }
    tc->out_off = 0;
    tc->out_len = 0;
    tc->close_submitted = 1;
    if (tc->stream) {
        (void)xp_io_close(tc->loop, tc->stream, tc);
    }
}

static void tc_try_send(mdg_tc *tc);

static void tc_drain_step(mdg_tc *tc)
{
    if (tc->close_submitted || tc->send_pending) {
        return;
    }
    if (tc->out_len > 0 && tc->stream && !tc->peer_error) {
        tc_try_send(tc);
        if (tc->send_pending || tc->close_submitted) {
            return;
        }
    }
    tc_submit_close(tc);
}

static void tc_try_send(mdg_tc *tc)
{
    if (!tc->stream || tc->close_submitted || tc->send_pending ||
        tc->out_len == 0 || tc->peer_error) {
        return;
    }
    if (tc->out_off > 0) {
        memmove(tc->out_buf, tc->out_buf + tc->out_off, tc->out_len);
        tc->out_off = 0;
    }
    if (xp_io_send(tc->loop, tc->stream, tc->out_buf, tc->out_len, tc) ==
        XP_IO_ERR_NONE) {
        tc->send_pending = 1;
    } else {
        tc->peer_error = 1;
        tc->out_off = 0;
        tc->out_len = 0;
        if (tc->draining) {
            tc_submit_close(tc);
        }
    }
}

static void tc_try_recv(mdg_tc *tc)
{
    size_t unread;
    size_t free_space;

    if (!tc->stream || !tc->xm || tc->xm_closed || tc->draining ||
        tc->close_submitted || tc->recv_pending || tc->peer_closed ||
        tc->peer_error) {
        return;
    }
    /* Compaction is only safe while no recv is outstanding: a pending recv
     * writes at in_buf + in_len, and in_len stays fixed at that offset until
     * the completion arrives. */
    unread = tc->in_len - tc->in_off;
    if (unread >= 1024) {
        return;
    }
    if (tc->in_off > 0) {
        if (unread > 0) {
            memmove(tc->in_buf, tc->in_buf + tc->in_off, unread);
        }
        tc->in_off = 0;
        tc->in_len = unread;
    }
    free_space = MDG_TC_IN_CAP - tc->in_len;
    if (free_space < 1024) {
        return;
    }
    if (xp_io_recv(tc->loop, tc->stream, tc->in_buf + tc->in_len, free_space,
                   tc) == XP_IO_ERR_NONE) {
        tc->recv_pending = 1;
    } else {
        tc->peer_error = 1;
    }
}

static void tc_force_close(mdg_tc *tc)
{
    if (tc->close_submitted) {
        return;
    }
    if (tc->xm) {
        xm_destroy(tc->xm);
        tc->xm = NULL;
    }
    tc->xm_closed = 1;
    tc->draining = 1;
    tc_submit_close(tc);
}

static void tc_finalize_closed(mdg_tc *tc)
{
    if (tc->xm) {
        xm_destroy(tc->xm);
        tc->xm = NULL;
    }
    tc->xm_closed = 1;
    tc->draining = 1;
    tc_drain_step(tc);
}

static void tc_schedule(mdg_tc *tc)
{
    if (!tc->xm || tc->xm_closed || tc->draining || tc->close_submitted) {
        return;
    }
    if (!tc->peer_error) {
        tc_try_recv(tc);
        if (!tc->peer_error) {
            tc_try_send(tc);
        }
    }
    if (tc->peer_error && tc->xm && !tc->xm_closed) {
        tc_force_close(tc);
    }
}

static void tc_drive(mdg_tc *tc, unsigned ready)
{
    int guard = 0;

    tc->needs_drive = 0;
    if (tc->close_submitted) {
        return;
    }
    if (!tc->xm) {
        if (tc->draining) {
            tc_drain_step(tc);
        }
        return;
    }
    while (tc->xm && !tc->xm_closed && guard < 256) {
        unsigned want = 0;
        unsigned r = ready | XM_IO_READ;
        xm_state state;

        tc->read_again = 0;
        guard++;
        (void)xm_drive(tc->xm, r, &want);
        ready = 0;
        if (tc->xm_closed || !tc->xm) {
            break;
        }
        state = xm_conn_state(tc->xm);
        if (state != XM_STATE_CLOSING && state != XM_STATE_FAILED &&
            state != XM_STATE_CLOSED && (want & XM_IO_READ) != 0 &&
            !tc->read_again) {
            continue;
        }
        break;
    }
    if (tc->xm_closed) {
        tc_finalize_closed(tc);
        return;
    }
    if (tc->xm) {
        tc_schedule(tc);
    }
}

static xm_io_status tc_transport_read(void *ctx, unsigned char *buf,
                                      size_t cap, size_t *n)
{
    mdg_tc *tc = (mdg_tc *)ctx;
    size_t avail = tc->in_len - tc->in_off;

    *n = 0;
    if (avail > 0) {
        size_t take = avail < cap ? avail : cap;

        memcpy(buf, tc->in_buf + tc->in_off, take);
        /* Advance only the read offset: in_len is the write offset of any
         * outstanding recv and must not move until that completion arrives. */
        tc->in_off += take;
        *n = take;
        return XM_IO_OK;
    }
    if (tc->peer_error) {
        return XM_IO_ERROR;
    }
    if (tc->peer_closed) {
        return XM_IO_EOF;
    }
    tc->read_again = 1;
    return XM_IO_AGAIN;
}

/* XM_EV_READY does not carry the negotiated mechanism (xm_event.mech is only
 * defined for AUTH_FAILED and ERROR), so for a pinned successful login the
 * test client reports the mechanism it pinned. */
static int tc_mech_from_name(const char *name, xm_sasl_mech *out)
{
    static const struct {
        const char *name;
        xm_sasl_mech mech;
    } map[] = {
        {"SCRAM-SHA-256-PLUS", XM_SASL_SCRAM_SHA_256_PLUS},
        {"SCRAM-SHA-256", XM_SASL_SCRAM_SHA_256},
        {"SCRAM-SHA-1-PLUS", XM_SASL_SCRAM_SHA_1_PLUS},
        {"SCRAM-SHA-1", XM_SASL_SCRAM_SHA_1},
        {"EXTERNAL", XM_SASL_EXTERNAL},
        {"PLAIN", XM_SASL_PLAIN}
    };
    size_t i;

    for (i = 0; i < sizeof map / sizeof map[0]; i++) {
        if (strcmp(name, map[i].name) == 0) {
            *out = map[i].mech;
            return 0;
        }
    }
    return -1;
}

static xm_io_status tc_transport_write(void *ctx, const unsigned char *buf,
                                       size_t len, size_t *n)
{
    mdg_tc *tc = (mdg_tc *)ctx;
    size_t avail;
    size_t take;

    *n = 0;
    if (len == 0) {
        return XM_IO_OK;
    }
    if (tc->peer_error) {
        return XM_IO_ERROR;
    }
    if (!tc->send_pending && tc->out_off > 0) {
        if (tc->out_len > 0) {
            memmove(tc->out_buf, tc->out_buf + tc->out_off, tc->out_len);
        }
        tc->out_off = 0;
    }
    avail = tc->out_cap - tc->out_off - tc->out_len;
    if (avail == 0) {
        return XM_IO_AGAIN;
    }
    take = len < avail ? len : avail;
    memcpy(tc->out_buf + tc->out_off + tc->out_len, buf, take);
    tc->out_len += take;
    *n = take;
    return XM_IO_OK;
}

static void tc_event(void *user, const xm_event *ev)
{
    mdg_tc *tc = (mdg_tc *)user;

    switch (ev->kind) {
    case XM_EV_READY:
        tc->ready = 1;
        if (tc->pin_mech_valid) {
            tc->mech = tc->pin_mech;
        } else {
            tc->mech = ev->mech;
        }
        if (ev->jid) {
            snprintf(tc->jid, sizeof tc->jid, "%s", ev->jid);
        } else {
            tc->jid[0] = '\0';
        }
        break;
    case XM_EV_STANZA:
        tc_capture_stanza(tc, ev->root);
        break;
    case XM_EV_CLOSED:
        tc->closed = 1;
        tc->xm_closed = 1;
        break;
    case XM_EV_ERROR:
        tc->error_seen = 1;
        tc->failure = ev->failure;
        tc->condition = ev->condition;
        tc->last_sasl = ev->sasl;
        tc->mech = ev->mech;
        if (ev->text) {
            snprintf(tc->error_text, sizeof tc->error_text, "%s", ev->text);
        }
        break;
    case XM_EV_AUTH_FAILED:
        tc->auth_failed++;
        tc->last_sasl = ev->sasl;
        tc->mech = ev->mech;
        break;
    default:
        break;
    }
}

static void tc_on_recv(mdg_tc *tc, const xp_io_completion *cpl)
{
    tc->recv_pending = 0;
    if (tc->close_submitted || tc->draining || !tc->xm) {
        return;
    }
    switch (cpl->result) {
    case XP_IO_OK:
        if (cpl->bytes > 0) {
            tc->in_len += cpl->bytes;
            tc_drive(tc, XM_IO_READ);
        }
        break;
    case XP_IO_EOF:
        tc->peer_closed = 1;
        tc_drive(tc, XM_IO_READ);
        break;
    case XP_IO_ERROR:
        tc->peer_error = 1;
        tc_drive(tc, XM_IO_READ);
        break;
    case XP_IO_CANCELLED:
    default:
        break;
    }
}

static void tc_on_send(mdg_tc *tc, const xp_io_completion *cpl)
{
    tc->send_pending = 0;
    if (cpl->result == XP_IO_OK) {
        if (cpl->bytes > 0) {
            if (cpl->bytes >= tc->out_len) {
                tc->out_off = 0;
                tc->out_len = 0;
            } else {
                tc->out_off += cpl->bytes;
                tc->out_len -= cpl->bytes;
            }
        }
    } else if (cpl->result == XP_IO_ERROR) {
        tc->peer_error = 1;
        tc->out_off = 0;
        tc->out_len = 0;
    } else {
        return;
    }
    if (tc->close_submitted) {
        return;
    }
    if (tc->peer_error) {
        if (tc->xm && !tc->xm_closed) {
            tc_drive(tc, XM_IO_READ);
        } else if (tc->draining) {
            tc_drain_step(tc);
        }
        return;
    }
    if (tc->xm && !tc->xm_closed) {
        tc_drive(tc, XM_IO_WRITE);
    } else if (tc->draining) {
        tc_drain_step(tc);
    }
}

static void tc_on_close(mdg_tc *tc, const xp_io_completion *cpl)
{
    (void)cpl;
    tc->close_submitted = 1;
    tc->stream = NULL;
}

static void tc_on_connect(mdg_tc *tc, const xp_io_completion *cpl)
{
    xm_client_config cc;

    tc->connect_pending = 0;
    if (cpl->result != XP_IO_OK || !cpl->stream) {
        tc->connect_failed = 1;
        return;
    }
    tc->stream = cpl->stream;
    memset(&cc, 0, sizeof cc);
    cc.server = tc->domain;
    cc.role = XM_ROLE_C2S;
    cc.tls = tc->tls;
    cc.rng = tc->rng;
    cc.transport.ctx = tc;
    cc.transport.read = tc_transport_read;
    cc.transport.write = tc_transport_write;
    cc.event = tc_event;
    cc.event_user = tc;
    cc.out_buf = tc->xm_out;
    cc.out_cap = sizeof tc->xm_out;
    cc.timeout_ms = 0;
    cc.require_tls = 1;
    cc.direct_tls = 0;
    cc.verify_server = 1;
    cc.allow_plain = 0;
    cc.username = tc->username;
    cc.password = tc->password;
    cc.resource = tc->resource[0] != '\0' ? tc->resource : NULL;
    cc.sasl_mechanism = tc->mechanism[0] != '\0' ? tc->mechanism : NULL;
    cc.precis = 0;
    cc.stream_management = tc->disable_sm ? -1 : 0;
    cc.sm_resume = tc->disable_sm ? -1 : 0;
    if (xmc_create(&cc, &tc->xm) != XM_OK) {
        tc->connect_failed = 1;
        tc->close_submitted = 1;
        (void)xp_io_close(tc->loop, tc->stream, tc);
        return;
    }
    tc_drive(tc, 0);
}

static void tc_on_completion(void *user, const xp_io_completion *cpl)
{
    mdg_tc *tc = (mdg_tc *)cpl->user;

    (void)user;
    if (!tc) {
        return;
    }
    switch (cpl->op) {
    case XP_IO_OP_CONNECT:
        tc_on_connect(tc, cpl);
        break;
    case XP_IO_OP_RECV:
        tc_on_recv(tc, cpl);
        break;
    case XP_IO_OP_SEND:
        tc_on_send(tc, cpl);
        break;
    case XP_IO_OP_CLOSE:
        tc_on_close(tc, cpl);
        break;
    default:
        break;
    }
    if (tc->needs_drive && tc->xm && !tc->xm_closed) {
        tc_drive(tc, 0);
    }
}

/* ---- public API -------------------------------------------------------- */

static int tc_read_file(const char *path, unsigned char **out,
                        size_t *out_len, char *err, size_t err_cap)
{
    FILE *f;
    long size;
    unsigned char *buf;
    size_t got;

    *out = NULL;
    *out_len = 0;
    f = fopen(path, "rb");
    if (!f) {
        snprintf(err, err_cap, "cannot open CA file '%s'", path);
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        snprintf(err, err_cap, "cannot read CA file '%s'", path);
        return -1;
    }
    size = ftell(f);
    if (size < 0 || (unsigned long)size > MDG_TC_MAX_FILE ||
        fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        snprintf(err, err_cap, "cannot read CA file '%s'", path);
        return -1;
    }
    buf = (unsigned char *)malloc((size_t)size + 1);
    if (!buf) {
        fclose(f);
        snprintf(err, err_cap, "out of memory");
        return -1;
    }
    got = size > 0 ? fread(buf, 1, (size_t)size, f) : 0;
    fclose(f);
    if (got != (size_t)size) {
        free(buf);
        snprintf(err, err_cap, "cannot read CA file '%s'", path);
        return -1;
    }
    buf[got] = '\0';
    *out = buf;
    *out_len = got;
    return 0;
}

mdg_tc *mdg_tc_create(xp_io *loop, const char *ca_file, char *err,
                      size_t err_cap)
{
    mdg_tc *tc;
    unsigned char *ca = NULL;
    size_t ca_len = 0;
    xm_tls_config tcfg;

    if (err && err_cap > 0) {
        err[0] = '\0';
    }
    if (!loop || !ca_file) {
        if (err && err_cap > 0) {
            snprintf(err, err_cap, "invalid argument");
        }
        return NULL;
    }
    if (tc_read_file(ca_file, &ca, &ca_len, err, err_cap) != 0) {
        return NULL;
    }
    tc = (mdg_tc *)calloc(1, sizeof *tc);
    if (!tc) {
        free(ca);
        if (err && err_cap > 0) {
            snprintf(err, err_cap, "out of memory");
        }
        return NULL;
    }
    tc->loop = loop;
    tc->out_cap = MDG_TC_OUT_CAP;
    tc->out_buf = (unsigned char *)malloc(tc->out_cap);
    if (!tc->out_buf) {
        free(ca);
        free(tc);
        if (err && err_cap > 0) {
            snprintf(err, err_cap, "out of memory");
        }
        return NULL;
    }
    memset(&tcfg, 0, sizeof tcfg);
    tcfg.ca_pem = ca;
    tcfg.ca_pem_len = ca_len;
    if (xm_tls_create(&tcfg, &tc->tls) != XM_OK) {
        free(ca);
        free(tc->out_buf);
        free(tc);
        if (err && err_cap > 0) {
            snprintf(err, err_cap, "cannot load CA file '%s'", ca_file);
        }
        return NULL;
    }
    free(ca);
    if (xm_rng_create(&tc->rng) != XM_OK) {
        xm_tls_destroy(tc->tls);
        free(tc->out_buf);
        free(tc);
        if (err && err_cap > 0) {
            snprintf(err, err_cap, "cannot create random generator");
        }
        return NULL;
    }
    return tc;
}

int mdg_tc_connect(mdg_tc *tc, const char *host, unsigned port,
                   const char *domain, const char *username,
                   const char *password, const char *resource, char *err,
                   size_t err_cap)
{
    xp_io_error xerr;

    if (err && err_cap > 0) {
        err[0] = '\0';
    }
    if (!tc || !host || !domain || !username || !password) {
        if (err && err_cap > 0) {
            snprintf(err, err_cap, "invalid argument");
        }
        return -1;
    }
    if (strlen(domain) >= sizeof tc->domain ||
        strlen(username) >= sizeof tc->username ||
        strlen(password) >= sizeof tc->password ||
        (resource && strlen(resource) >= sizeof tc->resource)) {
        if (err && err_cap > 0) {
            snprintf(err, err_cap, "client string too long");
        }
        return -1;
    }
    snprintf(tc->domain, sizeof tc->domain, "%s", domain);
    snprintf(tc->username, sizeof tc->username, "%s", username);
    snprintf(tc->password, sizeof tc->password, "%s", password);
    tc->resource[0] = '\0';
    if (resource) {
        snprintf(tc->resource, sizeof tc->resource, "%s", resource);
    }
    xerr = xp_io_connect(tc->loop, host, port, tc);
    if (xerr != XP_IO_ERR_NONE) {
        if (err && err_cap > 0) {
            snprintf(err, err_cap, "connect to %s:%u failed (%d)", host, port,
                     (int)xerr);
        }
        return -1;
    }
    tc->connect_pending = 1;
    return 0;
}

static int tc_is_ended(const mdg_tc *tc)
{
    if (tc->connect_failed && tc->stream == NULL) {
        return 1;
    }
    return tc->closed && tc->stream == NULL;
}

static int tc_wait_impl(mdg_tc *tc, int timeout_ms, int mode)
{
    uint64_t deadline;

    if (!tc) {
        return -1;
    }
    deadline = xp_io_now_ms(tc->loop) + (uint64_t)(timeout_ms > 0 ? timeout_ms : 0);
    for (;;) {
        if (mode == 0) { /* ready */
            if (tc->ready) {
                return 1;
            }
            if (tc_is_ended(tc)) {
                return -1;
            }
        } else if (mode == 1) { /* closed */
            if (tc_is_ended(tc)) {
                return 1;
            }
        } else { /* done: ready or ended */
            if (tc->ready || tc_is_ended(tc)) {
                return 1;
            }
        }
        {
            uint64_t now = xp_io_now_ms(tc->loop);
            uint64_t rem;
            int wait;

            if (now >= deadline) {
                return 0;
            }
            rem = deadline - now;
            wait = rem > 50 ? 50 : (int)rem;
            if (xp_io_run(tc->loop, wait, tc_on_completion, NULL) != 0) {
                return -1;
            }
        }
    }
}

int mdg_tc_wait_ready(mdg_tc *tc, int timeout_ms)
{
    return tc_wait_impl(tc, timeout_ms, 0);
}

int mdg_tc_wait_closed(mdg_tc *tc, int timeout_ms)
{
    return tc_wait_impl(tc, timeout_ms, 1);
}

int mdg_tc_wait_done(mdg_tc *tc, int timeout_ms)
{
    return tc_wait_impl(tc, timeout_ms, 2);
}

int mdg_tc_pump(mdg_tc *tc, int timeout_ms)
{
    if (!tc) {
        return -1;
    }
    return xp_io_run(tc->loop, timeout_ms, tc_on_completion, NULL);
}

int mdg_tc_close(mdg_tc *tc)
{
    if (!tc || !tc->xm || tc->xm_closed) {
        return -1;
    }
    (void)xm_close(tc->xm);
    tc_drive(tc, 0);
    return 0;
}

int mdg_tc_send_stanza(mdg_tc *tc, const sg_node *root)
{
    if (!tc || !tc->xm || tc->xm_closed || !tc->ready || !root) {
        return -1;
    }
    if (xm_send_stanza(tc->xm, root) != XM_OK) {
        return -1;
    }
    tc_drive(tc, 0);
    return 0;
}

int mdg_tc_collect_stanza(mdg_tc *tc, int timeout_ms, sp_node **out)
{
    uint64_t deadline;

    if (!tc || !out) {
        return -1;
    }
    *out = NULL;
    deadline = xp_io_now_ms(tc->loop) + (uint64_t)(timeout_ms > 0 ? timeout_ms : 0);
    for (;;) {
        if (tc->stanza_count > 0) {
            sp_node *s = tc->stanzas[0];

            if (tc->stanza_count > 1) {
                memmove(&tc->stanzas[0], &tc->stanzas[1],
                        (tc->stanza_count - 1) * sizeof *tc->stanzas);
            }
            tc->stanza_count--;
            *out = s;
            return 1;
        }
        if (tc_is_ended(tc)) {
            return -1;
        }
        {
            uint64_t now = xp_io_now_ms(tc->loop);
            uint64_t rem;
            int wait;

            if (now >= deadline) {
                return 0;
            }
            rem = deadline - now;
            wait = rem > 50 ? 50 : (int)rem;
            if (xp_io_run(tc->loop, wait, tc_on_completion, NULL) != 0) {
                return -1;
            }
        }
    }
}

int mdg_tc_is_ready(const mdg_tc *tc)
{
    return tc ? tc->ready : 0;
}

void mdg_tc_disable_stream_management(mdg_tc *tc)
{
    if (tc) {
        tc->disable_sm = 1;
    }
}

void mdg_tc_set_mechanism(mdg_tc *tc, const char *mechanism)
{
    if (!tc) {
        return;
    }
    if (mechanism) {
        snprintf(tc->mechanism, sizeof tc->mechanism, "%s", mechanism);
    } else {
        tc->mechanism[0] = '\0';
    }
    tc->pin_mech_valid =
        tc->mechanism[0] != '\0' &&
        tc_mech_from_name(tc->mechanism, &tc->pin_mech) == 0;
}

int mdg_tc_is_closed(const mdg_tc *tc)
{
    return tc ? tc_is_ended(tc) : 0;
}

int mdg_tc_had_error(const mdg_tc *tc)
{
    return tc ? tc->error_seen : 0;
}

int mdg_tc_auth_failed_count(const mdg_tc *tc)
{
    return tc ? tc->auth_failed : 0;
}

xm_sasl_mech mdg_tc_mech(const mdg_tc *tc)
{
    return tc ? tc->mech : XM_SASL_SCRAM_SHA_256;
}

const char *mdg_tc_jid(const mdg_tc *tc)
{
    return tc ? tc->jid : "";
}

const char *mdg_tc_error_text(const mdg_tc *tc)
{
    return tc ? tc->error_text : "";
}

void mdg_tc_destroy(mdg_tc *tc)
{
    int guard;

    if (!tc) {
        return;
    }
    if (tc->xm && !tc->xm_closed && tc->stream) {
        (void)xm_close(tc->xm);
        tc_drive(tc, 0);
    }
    for (guard = 0; guard < 600; guard++) {
        if (!tc->connect_pending && !tc->recv_pending && !tc->send_pending &&
            tc->stream == NULL) {
            break;
        }
        if (tc->stream && !tc->close_submitted) {
            if (tc->xm) {
                xm_destroy(tc->xm);
                tc->xm = NULL;
            }
            tc->xm_closed = 1;
            tc->draining = 1;
            tc_submit_close(tc);
        }
        if (xp_io_run(tc->loop, 10, tc_on_completion, NULL) != 0) {
            break;
        }
    }
    if (tc->connect_pending || tc->recv_pending || tc->send_pending ||
        tc->stream != NULL) {
        /* Completions still reference this object; leave it allocated rather
         * than risk a dangling callback context. */
        if (tc->xm) {
            xm_destroy(tc->xm);
            tc->xm = NULL;
        }
        fprintf(stderr, "mdg_test_client: connection did not close cleanly\n");
        return;
    }
    if (tc->xm) {
        xm_destroy(tc->xm);
        tc->xm = NULL;
    }
    {
        size_t i;

        for (i = 0; i < tc->stanza_count; i++) {
            mdg_tc_stanza_free(tc->stanzas[i]);
        }
        free(tc->stanzas);
    }
    free(tc->out_buf);
    xm_tls_destroy(tc->tls);
    xm_rng_destroy(tc->rng);
    free(tc);
}
