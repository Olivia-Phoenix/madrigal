#include "mdg_mam_async.h"

#include "mdg_async.h"
#include "mdg_async_wire.h"
#include "mdg_jid.h"
#include "mdg_log.h"
#include "regionq.h"

#include <stdlib.h>
#include <string.h>

#define MDG_MAM_ASYNC_COMPONENT "mdg_mam"
#define MDG_MAM_ASYNC_ARENA_CAP (MDG_MAM_PREFS_XML_MAX * 4u + 16384u)

typedef struct {
    mdg_mam_prefs_spec spec;
} mdg_mam_prefs_op_ctx;

static void set_err(xmp_error *err, xmp_status code)
{
    if (err) {
        xmp_error_clear(err);
        err->code = code;
    }
}

static int default_valid(uint32_t v)
{
    return v <= (uint32_t)XMP_MAM_DEFAULT_ROSTER;
}

static int canonical_jid(const char *s, int allow_full)
{
    mdg_jid jid;
    const char *canon;

    if (!s || !s[0] || strlen(s) >= MDG_JID_MAX)
        return 0;
    if (mdg_jid_parse(s, &jid) != MDG_JID_OK || !jid.has_localpart)
        return 0;
    if (jid.has_resource) {
        if (!allow_full)
            return 0;
        canon = jid.full;
    } else {
        canon = jid.bare;
    }
    return strcmp(canon, s) == 0;
}

static int ptr_cmp(const void *a, const void *b)
{
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;

    return strcmp(sa, sb);
}

/* Collects sorted unique pointers from items; returns count or -1 on invalid
 * list/count/JID and -2 on invalid pointer arrays. */
static int collect_sorted(char *const *items, size_t count,
                          const char *sorted[MDG_MAM_PREFS_MAX_JIDS])
{
    size_t i;
    int n = 0;

    if (count > MDG_MAM_PREFS_MAX_JIDS)
        return -1;
    if (count > 0 && !items)
        return -2;
    for (i = 0; i < count; i++) {
        if (!canonical_jid(items[i], 1))
            return -1;
        sorted[n++] = items[i];
    }
    if (n > 1)
        qsort(sorted, (size_t)n, sizeof sorted[0], ptr_cmp);
    {
        int out_n = 0;
        int k;

        for (k = 0; k < n; k++) {
            if (out_n == 0 ||
                strcmp(sorted[out_n - 1], sorted[k]) != 0) {
                sorted[out_n++] = sorted[k];
            }
        }
        n = out_n;
    }
    return n;
}

static int lists_layout(const xmp_mam_prefs *prefs,
                        const char *always[MDG_MAM_PREFS_MAX_JIDS],
                        int *always_n,
                        const char *never[MDG_MAM_PREFS_MAX_JIDS],
                        int *never_n)
{
    int a;
    int n;

    if (!prefs || !default_valid((uint32_t)prefs->default_pref))
        return -1;
    a = collect_sorted(prefs->always.items, prefs->always.count, always);
    if (a < 0)
        return -1;
    n = collect_sorted(prefs->never.items, prefs->never.count, never);
    if (n < 0)
        return -1;
    *always_n = a;
    *never_n = n;
    return 0;
}

static int size_string(const char *s, size_t *total)
{
    size_t len = strlen(s);

    if (len > (size_t)UINT32_MAX || len > SIZE_MAX - 4u)
        return -1;
    if (*total > SIZE_MAX - (4u + len))
        return -1;
    *total += 4u + len;
    return 0;
}

size_t mdg_mam_async_prefs_request_size(const char *owner,
                                        const xmp_mam_prefs *prefs)
{
    const char *always[MDG_MAM_PREFS_MAX_JIDS];
    const char *never[MDG_MAM_PREFS_MAX_JIDS];
    int always_n;
    int never_n;
    size_t total = 16u;
    int i;

    if (!owner || !canonical_jid(owner, 0))
        return 0;
    if (lists_layout(prefs, always, &always_n, never, &never_n) != 0)
        return 0;
    if (size_string(owner, &total) != 0)
        return 0;
    for (i = 0; i < always_n; i++) {
        if (size_string(always[i], &total) != 0)
            return 0;
    }
    for (i = 0; i < never_n; i++) {
        if (size_string(never[i], &total) != 0)
            return 0;
    }
    if (total > MDG_ASYNC_MAM_PREFS_REQUEST_CAP)
        return 0;
    return total;
}

static int pack_list(mdg_aw_writer *w, const char *const *list, int n)
{
    int i;

    for (i = 0; i < n; i++) {
        if (mdg_aw_put_str(w, list[i]) != 0)
            return -1;
    }
    return 0;
}

int mdg_mam_async_prefs_request_pack(void *buf, size_t cap, const char *owner,
                                     const xmp_mam_prefs *prefs,
                                     size_t *out_len)
{
    const char *always[MDG_MAM_PREFS_MAX_JIDS];
    const char *never[MDG_MAM_PREFS_MAX_JIDS];
    int always_n;
    int never_n;
    size_t need;
    mdg_aw_writer w;

    if (out_len)
        *out_len = 0;
    if (!buf || !owner)
        return -1;
    need = mdg_mam_async_prefs_request_size(owner, prefs);
    if (need == 0 || cap < need)
        return -1;
    if (lists_layout(prefs, always, &always_n, never, &never_n) != 0)
        return -1;
    mdg_aw_writer_init(&w, buf, cap);
    if (mdg_aw_put_u32(&w, MDG_ASYNC_MAM_PREFS_REQ_KIND) != 0 ||
        mdg_aw_put_u32(&w, (uint32_t)prefs->default_pref) != 0 ||
        mdg_aw_put_u32(&w, (uint32_t)always_n) != 0 ||
        mdg_aw_put_u32(&w, (uint32_t)never_n) != 0 ||
        mdg_aw_put_str(&w, owner) != 0 ||
        pack_list(&w, always, always_n) != 0 ||
        pack_list(&w, never, never_n) != 0 ||
        mdg_aw_writer_overflow(&w)) {
        return -1;
    }
    if (mdg_aw_writer_len(&w) != need)
        return -1;
    if (out_len)
        *out_len = need;
    return 0;
}

static char *dup_cstr(const char *s)
{
    size_t n = strlen(s) + 1u;
    char *d = (char *)malloc(n);

    if (d)
        memcpy(d, s, n);
    return d;
}

static int unpack_list(mdg_aw_reader *r, char *dst[MDG_MAM_PREFS_MAX_JIDS],
                       size_t *dst_count, uint32_t count)
{
    char tmp[MDG_JID_MAX];
    char prev[MDG_JID_MAX];
    size_t i;

    if (count > MDG_MAM_PREFS_MAX_JIDS)
        return -1;
    prev[0] = '\0';
    for (i = 0; i < count; i++) {
        char *copy;

        if (mdg_aw_get_str(r, tmp, sizeof tmp) != 0)
            return -1;
        if (!canonical_jid(tmp, 1))
            return -1;
        if (i > 0 && strcmp(prev, tmp) >= 0)
            return -1;
        copy = dup_cstr(tmp);
        if (!copy)
            return -1;
        dst[i] = copy;
        *dst_count = i + 1u;
        memcpy(prev, tmp, strlen(tmp) + 1u);
    }
    return 0;
}

int mdg_mam_async_prefs_request_unpack(const void *payload, size_t len,
                                       char *owner_out, size_t owner_cap,
                                       mdg_mam_prefs_spec *out)
{
    mdg_aw_reader r;
    uint32_t kind;
    uint32_t def;
    uint32_t always_n;
    uint32_t never_n;

    if (!out)
        return -1;
    memset(out, 0, sizeof *out);
    if (!payload || len < 16u || !owner_out || owner_cap == 0)
        return -1;
    mdg_aw_reader_init(&r, payload, len);
    if (mdg_aw_get_u32(&r, &kind) != 0 ||
        mdg_aw_get_u32(&r, &def) != 0 ||
        mdg_aw_get_u32(&r, &always_n) != 0 ||
        mdg_aw_get_u32(&r, &never_n) != 0)
        return -1;
    if (kind != MDG_ASYNC_MAM_PREFS_REQ_KIND || !default_valid(def) ||
        always_n > MDG_MAM_PREFS_MAX_JIDS ||
        never_n > MDG_MAM_PREFS_MAX_JIDS)
        return -1;
    if (mdg_aw_get_str(&r, owner_out, owner_cap) != 0 ||
        !canonical_jid(owner_out, 0))
        return -1;
    out->default_pref = (xmp_mam_default)def;
    if (unpack_list(&r, out->always, &out->always_count, always_n) != 0 ||
        unpack_list(&r, out->never, &out->never_count, never_n) != 0 ||
        !mdg_aw_reader_done(&r)) {
        mdg_mam_prefs_spec_free(out);
        return -1;
    }
    return 0;
}

size_t mdg_mam_async_prefs_response_size(uint32_t outcome,
                                         const xmp_mam_prefs *prefs)
{
    const char *always[MDG_MAM_PREFS_MAX_JIDS];
    const char *never[MDG_MAM_PREFS_MAX_JIDS];
    int always_n;
    int never_n;
    size_t total = 16u;
    int i;

    if (outcome > MDG_MAM_PREFS_OUTCOME_BUDGET)
        return 0;
    if (lists_layout(prefs, always, &always_n, never, &never_n) != 0)
        return 0;
    for (i = 0; i < always_n; i++) {
        if (size_string(always[i], &total) != 0)
            return 0;
    }
    for (i = 0; i < never_n; i++) {
        if (size_string(never[i], &total) != 0)
            return 0;
    }
    if (total > MDG_ASYNC_MAM_PREFS_RESPONSE_CAP)
        return 0;
    return total;
}

int mdg_mam_async_prefs_response_pack(void *buf, size_t cap, uint32_t outcome,
                                      const xmp_mam_prefs *prefs,
                                      size_t *out_len)
{
    const char *always[MDG_MAM_PREFS_MAX_JIDS];
    const char *never[MDG_MAM_PREFS_MAX_JIDS];
    int always_n;
    int never_n;
    size_t need;
    mdg_aw_writer w;

    if (out_len)
        *out_len = 0;
    if (!buf)
        return -1;
    need = mdg_mam_async_prefs_response_size(outcome, prefs);
    if (need == 0 || cap < need)
        return -1;
    if (lists_layout(prefs, always, &always_n, never, &never_n) != 0)
        return -1;
    mdg_aw_writer_init(&w, buf, cap);
    if (mdg_aw_put_u32(&w, outcome) != 0 ||
        mdg_aw_put_u32(&w, (uint32_t)prefs->default_pref) != 0 ||
        mdg_aw_put_u32(&w, (uint32_t)always_n) != 0 ||
        mdg_aw_put_u32(&w, (uint32_t)never_n) != 0 ||
        pack_list(&w, always, always_n) != 0 ||
        pack_list(&w, never, never_n) != 0 ||
        mdg_aw_writer_overflow(&w)) {
        return -1;
    }
    if (mdg_aw_writer_len(&w) != need)
        return -1;
    if (out_len)
        *out_len = need;
    return 0;
}

int mdg_mam_async_prefs_response_unpack(const void *payload, size_t len,
                                        uint32_t *outcome,
                                        mdg_mam_prefs_spec *out)
{
    mdg_aw_reader r;
    uint32_t result;
    uint32_t def;
    uint32_t always_n;
    uint32_t never_n;

    if (!out)
        return -1;
    memset(out, 0, sizeof *out);
    if (!payload || len < 16u || !outcome)
        return -1;
    mdg_aw_reader_init(&r, payload, len);
    if (mdg_aw_get_u32(&r, &result) != 0 ||
        mdg_aw_get_u32(&r, &def) != 0 ||
        mdg_aw_get_u32(&r, &always_n) != 0 ||
        mdg_aw_get_u32(&r, &never_n) != 0)
        return -1;
    if (result > MDG_MAM_PREFS_OUTCOME_BUDGET || !default_valid(def) ||
        always_n > MDG_MAM_PREFS_MAX_JIDS ||
        never_n > MDG_MAM_PREFS_MAX_JIDS)
        return -1;
    out->default_pref = (xmp_mam_default)def;
    if (unpack_list(&r, out->always, &out->always_count, always_n) != 0 ||
        unpack_list(&r, out->never, &out->never_count, never_n) != 0 ||
        !mdg_aw_reader_done(&r)) {
        mdg_mam_prefs_spec_free(out);
        return -1;
    }
    *outcome = result;
    return 0;
}

/* ---- error/output helpers ---------------------------------------------- */

static const char *error_id_of(const sp_node *root)
{
    const char *id = root ? mdg_sp_attr(root, "id") : NULL;

    return (id && id[0] != '\0') ? id : NULL;
}

static int emit_sync_error(mdg_out *out, const mdg_session *sender,
                           const sp_node *root, const char *err_type,
                           const char *condition, const char *reason)
{
    rq_arena *arena;
    sg_node *stanza = NULL;

    arena = rq_arena_new(MDG_MAM_ASYNC_ARENA_CAP);
    if (!arena)
        return -1;
    if (mdg_out_init_arena(out, arena) != 0) {
        rq_arena_destroy(arena);
        return -1;
    }
    mdg_log(MDG_LOG_INFO, MDG_MAM_ASYNC_COMPONENT,
            "sending error to sender: %s (%s)", condition, reason);
    if (mdg_sg_iq_error_a(error_id_of(root), sender->bare, sender->full,
                          err_type, condition, root, arena,
                          &stanza) != MDG_SG_OK ||
        !stanza) {
        mdg_out_free(out);
        return -1;
    }
    if (mdg_out_add(out, sender->conn, stanza) != 0) {
        mdg_out_free(out);
        return -1;
    }
    return 0;
}

static void emit_async_error(mdg_async *a, const mdg_async_pending_view *p,
                             const char *err_type, const char *condition,
                             const char *reason)
{
    rq_arena *arena;
    mdg_out out;
    sg_node *stanza = NULL;

    arena = rq_arena_new(MDG_MAM_ASYNC_ARENA_CAP);
    if (!arena) {
        mdg_log(MDG_LOG_ERROR, MDG_MAM_ASYNC_COMPONENT,
                "mam prefs async error build failed for %s", p->bare);
        return;
    }
    memset(&out, 0, sizeof out);
    if (mdg_out_init_arena(&out, arena) != 0) {
        rq_arena_destroy(arena);
        mdg_log(MDG_LOG_ERROR, MDG_MAM_ASYNC_COMPONENT,
                "mam prefs async error build failed for %s", p->bare);
        return;
    }
    mdg_log(MDG_LOG_INFO, MDG_MAM_ASYNC_COMPONENT,
            "sending error to sender: %s (%s)", condition, reason);
    if (mdg_sg_iq_error_a(error_id_of(p->root), p->bare, p->full, err_type,
                          condition, p->root, arena,
                          &stanza) != MDG_SG_OK ||
        !stanza) {
        mdg_out_free(&out);
        mdg_log(MDG_LOG_ERROR, MDG_MAM_ASYNC_COMPONENT,
                "mam prefs async error build failed for %s", p->bare);
        return;
    }
    if (mdg_out_add(&out, (mdg_conn_token)(uintptr_t)p->conn,
                    stanza) != 0) {
        mdg_out_free(&out);
        mdg_log(MDG_LOG_ERROR, MDG_MAM_ASYNC_COMPONENT,
                "mam prefs async error build failed for %s", p->bare);
        return;
    }
    mdg_async_deliver_out(a, &out);
    mdg_out_free(&out);
}

/* ---- descriptor exec / continuation / timeout -------------------------- */

static xmp_status pack_budget_marker(xmp_async_response *resp, xmp_error *err)
{
    xmp_mam_prefs empty;
    unsigned char buf[16];
    size_t out_len = 0;
    void *dst;

    memset(&empty, 0, sizeof empty);
    empty.default_pref = XMP_MAM_DEFAULT_ALWAYS;
    if (mdg_mam_async_prefs_response_pack(
            buf, sizeof buf, MDG_MAM_PREFS_OUTCOME_BUDGET, &empty,
            &out_len) != 0 ||
        out_len != sizeof buf) {
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
    dst = xmp_async_response_alloc_payload(resp, out_len);
    if (!dst) {
        set_err(err, XMP_NO_MEMORY);
        return XMP_NO_MEMORY;
    }
    memcpy(dst, buf, out_len);
    set_err(err, XMP_UNAVAILABLE);
    return XMP_UNAVAILABLE;
}

static xmp_status mam_prefs_set_exec(void *exec_ctx,
                                     const xmp_async_request_view *req,
                                     xmp_txn *tx, xmp_async_response *resp,
                                     xmp_error *err)
{
    char owner[MDG_JID_MAX];
    mdg_mam_prefs_spec spec;
    xmp_mam_prefs xmp;
    xmp_status st;
    int measure;

    (void)exec_ctx;
    memset(&spec, 0, sizeof spec);
    if (!req || !tx || !resp || req->op != XMP_ASYNC_OP_WRITE ||
        !req->payload || req->payload_len < 16u ||
        req->payload_len > MDG_ASYNC_MAM_PREFS_REQUEST_CAP) {
        set_err(err, XMP_INVALID_ARGUMENT);
        return XMP_INVALID_ARGUMENT;
    }
    if (mdg_mam_async_prefs_request_unpack(req->payload, req->payload_len,
                                           owner, sizeof owner,
                                           &spec) != 0) {
        set_err(err, XMP_INVALID_ARGUMENT);
        return XMP_INVALID_ARGUMENT;
    }
    mdg_mam_prefs_to_xmp(&spec, &xmp);
    measure = mdg_mam_prefs_measure(&xmp);
    if (measure == 0) {
        mdg_mam_prefs_spec_free(&spec);
        return pack_budget_marker(resp, err);
    }
    if (measure < 0) {
        mdg_mam_prefs_spec_free(&spec);
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
#ifdef MDG_TEST_HOOKS
    if (mdg_async_test_gate_op("mam_prefs_set") != 0) {
        mdg_mam_prefs_spec_free(&spec);
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
#endif
    st = (xmp_status)mdg_mam_prefs_set_txn(tx, owner, &xmp, err);
    if (st != XMP_OK) {
        mdg_mam_prefs_spec_free(&spec);
        return st;
    }
    {
        size_t need = mdg_mam_async_prefs_response_size(
            MDG_MAM_PREFS_OUTCOME_OK, &xmp);
        void *dst;
        size_t out_len = 0;

        if (need == 0 || need > req->response_cap) {
            mdg_mam_prefs_spec_free(&spec);
            set_err(err, XMP_UNAVAILABLE);
            return XMP_UNAVAILABLE;
        }
        dst = xmp_async_response_alloc_payload(resp, need);
        if (!dst) {
            mdg_mam_prefs_spec_free(&spec);
            set_err(err, XMP_NO_MEMORY);
            return XMP_NO_MEMORY;
        }
        if (mdg_mam_async_prefs_response_pack(
                dst, need, MDG_MAM_PREFS_OUTCOME_OK, &xmp,
                &out_len) != 0 ||
            out_len != need) {
            mdg_mam_prefs_spec_free(&spec);
            set_err(err, XMP_UNAVAILABLE);
            return XMP_UNAVAILABLE;
        }
    }
    mdg_mam_prefs_spec_free(&spec);
    return XMP_OK;
}

static int mam_prefs_emit_result(mdg_async *a,
                                 const mdg_async_pending_view *p,
                                 const mdg_mam_prefs_spec *spec)
{
    rq_arena *arena;
    mdg_out out;
    sg_node *iq;
    xmp_mam_prefs xmp;

    arena = rq_arena_new(MDG_MAM_ASYNC_ARENA_CAP);
    if (!arena) {
        mdg_log(MDG_LOG_ERROR, MDG_MAM_ASYNC_COMPONENT,
                "cannot build async mam prefs result for %s", p->bare);
        return -1;
    }
    memset(&out, 0, sizeof out);
    if (mdg_out_init_arena(&out, arena) != 0) {
        rq_arena_destroy(arena);
        mdg_log(MDG_LOG_ERROR, MDG_MAM_ASYNC_COMPONENT,
                "cannot build async mam prefs result for %s", p->bare);
        return -1;
    }
    mdg_mam_prefs_to_xmp((mdg_mam_prefs_spec *)spec, &xmp);
    iq = mdg_mam_prefs_result_a(arena, p->root, p->bare, p->full, &xmp);
    if (!iq) {
        mdg_out_free(&out);
        mdg_log(MDG_LOG_ERROR, MDG_MAM_ASYNC_COMPONENT,
                "cannot build async mam prefs result for %s", p->bare);
        return -1;
    }
    if (mdg_out_add(&out, (mdg_conn_token)(uintptr_t)p->conn,
                    iq) != 0) {
        mdg_out_free(&out);
        mdg_log(MDG_LOG_ERROR, MDG_MAM_ASYNC_COMPONENT,
                "cannot build async mam prefs result for %s", p->bare);
        return -1;
    }
    mdg_async_deliver_out(a, &out);
    mdg_out_free(&out);
    mdg_log(MDG_LOG_DEBUG, MDG_MAM_ASYNC_COMPONENT,
            "updated mam prefs for %s", p->full);
    return 0;
}

static int mam_prefs_set_continue(mdg_async *a,
                                  const mdg_async_pending_view *p,
                                  xmp_status status, const xmp_error *err,
                                  const void *payload, size_t len,
                                  int reply_allowed)
{
    uint32_t outcome = 0;
    mdg_mam_prefs_spec spec;
    int decoded = 0;

    (void)err;
    if (!reply_allowed) {
        mdg_log(MDG_LOG_DEBUG, MDG_MAM_ASYNC_COMPONENT,
                "mam prefs set completion suppressed for %s", p->full);
        return 0;
    }
    memset(&spec, 0, sizeof spec);
    if (payload && len > 0 &&
        mdg_mam_async_prefs_response_unpack(payload, len, &outcome,
                                            &spec) == 0) {
        decoded = 1;
    }
    if (decoded && outcome == MDG_MAM_PREFS_OUTCOME_BUDGET) {
        mdg_mam_prefs_spec_free(&spec);
        mdg_log(MDG_LOG_ERROR, MDG_MAM_ASYNC_COMPONENT,
                "mam prefs response for %s exceeds budget", p->bare);
        emit_async_error(a, p, "cancel", "resource-constraint",
                         "mam prefs too large");
        return 0;
    }
    if (status != XMP_OK) {
        if (decoded)
            mdg_mam_prefs_spec_free(&spec);
        mdg_log(MDG_LOG_ERROR, MDG_MAM_ASYNC_COMPONENT,
                "async mam prefs set failed (status %d) for %s",
                (int)status, p->bare);
        emit_async_error(a, p, "wait", "internal-server-error",
                         "mam prefs set failed");
        return 0;
    }
    if (!decoded) {
        mdg_log(MDG_LOG_ERROR, MDG_MAM_ASYNC_COMPONENT,
                "async mam prefs response decode failed for %s", p->bare);
        emit_async_error(a, p, "wait", "internal-server-error",
                         "mam prefs response invalid");
        return 0;
    }
    {
        int rc = mam_prefs_emit_result(a, p, &spec);

        mdg_mam_prefs_spec_free(&spec);
        return rc;
    }
}

static void mam_prefs_set_timeout(mdg_async *a,
                                  const mdg_async_pending_view *p)
{
    if (p->detached) {
        mdg_log(MDG_LOG_DEBUG, MDG_MAM_ASYNC_COMPONENT,
                "mam prefs set timeout suppressed for detached %s",
                p->full);
        return;
    }
    mdg_log(MDG_LOG_ERROR, MDG_MAM_ASYNC_COMPONENT,
            "async mam prefs set timed out for %s", p->full);
    emit_async_error(a, p, "wait", "internal-server-error",
                     "mam prefs set timed out");
}

const mdg_async_op_desc mdg_async_desc_mam_prefs_set = {
    .kind = MDG_ASYNC_KIND_MAM_PREFS_SET,
    .service_op = XMP_ASYNC_OP_WRITE,
    .request_cap = MDG_ASYNC_MAM_PREFS_REQUEST_CAP,
    .response_cap = MDG_ASYNC_MAM_PREFS_RESPONSE_CAP,
    .timeout_enabled = 1,
    .exec = mam_prefs_set_exec,
    .continue_completion = mam_prefs_set_continue,
    .on_timeout = mam_prefs_set_timeout
};

/* ---- submission -------------------------------------------------------- */

static void free_op_ctx(void *vp)
{
    mdg_mam_prefs_op_ctx *ctx = (mdg_mam_prefs_op_ctx *)vp;

    if (!ctx)
        return;
    mdg_mam_prefs_spec_free(&ctx->spec);
    free(ctx);
}

int mdg_mam_async_prefs_set(mdg_async *a, mdg_conn_id conn,
                            const mdg_session *sender, const sp_node *root,
                            mdg_out *sync_out, int *submitted)
{
    const sp_node *prefs;
    mdg_mam_prefs_spec spec;
    xmp_mam_prefs xmp;
    mdg_async_key key;
    mdg_mam_prefs_op_ctx *ctx = NULL;
    unsigned char *payload = NULL;
    size_t payload_len = 0;
    size_t need;
    mdg_async_submit_rc rc;
    int parse_rc;
    int measure;
    int err_rc;

    if (!sync_out)
        return -1;
    memset(sync_out, 0, sizeof *sync_out);
    if (submitted)
        *submitted = 0;
    if (!submitted || !a || conn == MDG_WM_CONN_NONE || !sender || !root)
        return -1;
    if (root->child_count != 1 || !root->children)
        return -1;
    prefs = &root->children[0];
    if (!prefs->ns || strcmp(prefs->ns, MDG_MAM_NS) != 0 || !prefs->local ||
        strcmp(prefs->local, "prefs") != 0)
        return -1;

    memset(&spec, 0, sizeof spec);
    parse_rc = mdg_mam_prefs_parse_set(prefs, &spec);
    if (parse_rc != MDG_MAM_PREFS_PARSE_OK) {
        mdg_mam_prefs_spec_free(&spec);
        if (parse_rc == MDG_MAM_PREFS_PARSE_ALLOC) {
            mdg_log(MDG_LOG_ERROR, MDG_MAM_ASYNC_COMPONENT,
                    "mam prefs parse allocation failed for %s", sender->bare);
            return emit_sync_error(sync_out, sender, root, "wait",
                                   "internal-server-error",
                                   "mam prefs parse failed");
        }
        if (parse_rc == MDG_MAM_PREFS_PARSE_OVERLAP) {
            return emit_sync_error(sync_out, sender, root, "modify",
                                   "bad-request", "mam prefs jid overlap");
        }
        return emit_sync_error(sync_out, sender, root, "modify",
                               "bad-request", "mam prefs malformed");
    }
    mdg_mam_prefs_to_xmp(&spec, &xmp);
    measure = mdg_mam_prefs_measure(&xmp);
    if (measure == 0) {
        mdg_log(MDG_LOG_ERROR, MDG_MAM_ASYNC_COMPONENT,
                "mam prefs response for %s exceeds budget", sender->bare);
        mdg_mam_prefs_spec_free(&spec);
        return emit_sync_error(sync_out, sender, root, "cancel",
                               "resource-constraint", "mam prefs too large");
    }
    if (measure < 0) {
        mdg_mam_prefs_spec_free(&spec);
        return -1;
    }
    need = mdg_mam_async_prefs_request_size(sender->bare, &xmp);
    if (need == 0 || need > MDG_ASYNC_MAM_PREFS_REQUEST_CAP) {
        mdg_mam_prefs_spec_free(&spec);
        return emit_sync_error(sync_out, sender, root, "wait",
                               "internal-server-error",
                               "mam prefs write failed");
    }
    payload = (unsigned char *)malloc(need);
    if (!payload) {
        mdg_mam_prefs_spec_free(&spec);
        return -1;
    }
    if (mdg_mam_async_prefs_request_pack(payload, need, sender->bare, &xmp,
                                         &payload_len) != 0 ||
        payload_len != need) {
        free(payload);
        mdg_mam_prefs_spec_free(&spec);
        return emit_sync_error(sync_out, sender, root, "wait",
                               "internal-server-error",
                               "mam prefs write failed");
    }
    ctx = (mdg_mam_prefs_op_ctx *)calloc(1, sizeof *ctx);
    if (!ctx) {
        free(payload);
        mdg_mam_prefs_spec_free(&spec);
        return -1;
    }
    ctx->spec = spec;
    memset(&spec, 0, sizeof spec);
    memset(&key, 0, sizeof key);
    if (strlen(sender->bare) == 0 || strlen(sender->bare) >= MDG_JID_MAX) {
        free(payload);
        free_op_ctx(ctx);
        return -1;
    }
    key.kind = MDG_ASYNC_KEY_ACCOUNT;
    key.len = (uint16_t)strlen(sender->bare);
    memcpy(key.value, sender->bare, (size_t)key.len + 1u);
    rc = mdg_async_submit_write(
        a, MDG_ASYNC_KIND_MAM_PREFS_SET, conn, sender->serial, sender->bare,
        sender->full, root, &key, 1u, ctx, free_op_ctx, payload, payload_len);
    free(payload);
    if (rc == MDG_ASYNC_SUBMIT_OK) {
        *submitted = 1;
        return 0;
    }
    free_op_ctx(ctx);
    mdg_log(MDG_LOG_ERROR, MDG_MAM_ASYNC_COMPONENT,
            "mam prefs async submit failed for %s (status %d)", sender->bare,
            (int)rc);
    err_rc = emit_sync_error(sync_out, sender, root, "wait",
                             "internal-server-error", "mam prefs write failed");
    return err_rc;
}
