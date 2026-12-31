#include "mdg_async.h"

#include "mdg_log.h"
#include "mdg_roster.h"
#include "mdg_roster_async.h"
#include "mdg_stanza.h"
#include "regionq.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MDG_ROSTER_ASYNC_COMPONENT "mdg_roster"

typedef struct {
    uint32_t jid_len;
    uint32_t name_len;
    uint32_t group_count;
    uint32_t subscription;
    uint32_t ask;
    uint32_t reserved;
} mdg_async_roster_rec;

/* ---- roster-get response codec ----------------------------------------- */

static size_t round_up8(size_t n, int *ok)
{
    if (n > SIZE_MAX - 7u) {
        *ok = 0;
        return 0;
    }
    return (n + 7u) & ~(size_t)7u;
}

static int add_size(size_t *total, size_t add)
{
    if (*total > SIZE_MAX - add)
        return -1;
    *total += add;
    return 0;
}

size_t mdg_async_roster_payload_size(const xmp_roster_items *items,
                                     int *over_budget)
{
    size_t total = sizeof(mdg_async_roster_resp_hdr);
    size_t i;
    size_t j;
    int ok = 1;

    if (over_budget)
        *over_budget = 0;
    if (!items)
        return 0;
    if (items->count > (size_t)UINT32_MAX)
        return 0;
    if (items->count > 0 && !items->items)
        return 0;
    for (i = 0; i < items->count; i++) {
        const xmp_roster_item *item = &items->items[i];
        size_t len;
        size_t padded;
        int has_name;

        if (!item->jid)
            return 0;
        len = strlen(item->jid);
        if (len > (size_t)UINT32_MAX)
            return 0;
        if (add_size(&total, sizeof(mdg_async_roster_rec)) != 0)
            return 0;
        padded = round_up8(len + 1u, &ok);
        if (!ok || add_size(&total, padded) != 0)
            return 0;
        has_name = item->name && item->name[0] != '\0';
        if (has_name) {
            len = strlen(item->name);
            if (len > (size_t)UINT32_MAX)
                return 0;
            padded = round_up8(len + 1u, &ok);
            if (!ok || add_size(&total, padded) != 0)
                return 0;
        }
        if (item->group_count > (size_t)UINT32_MAX)
            return 0;
        if (item->group_count > 0 && !item->groups)
            return 0;
        for (j = 0; j < item->group_count; j++) {
            if (!item->groups[j])
                return 0;
            len = strlen(item->groups[j]);
            if (len > (size_t)UINT32_MAX)
                return 0;
            padded = round_up8(len + 1u, &ok);
            if (!ok || add_size(&total, padded) != 0)
                return 0;
        }
    }
    return total;
}

static size_t pack_string(unsigned char *buf, size_t off, const char *s,
                          size_t len)
{
    size_t bytes = len + 1u;
    size_t padded = (bytes + 7u) & ~(size_t)7u;

    memcpy(buf + off, s, bytes);
    if (padded > bytes)
        memset(buf + off + bytes, 0, padded - bytes);
    return off + padded;
}

int mdg_async_roster_pack(void *buf, size_t cap, const xmp_roster_items *items,
                          size_t *out_len)
{
    size_t need;
    size_t off;
    size_t i;
    size_t j;
    unsigned char *p = (unsigned char *)buf;
    mdg_async_roster_resp_hdr hdr;
    int over = 0;

    if (out_len)
        *out_len = 0;
    if (!buf || !out_len)
        return -1;
    need = mdg_async_roster_payload_size(items, &over);
    if (need == 0 || over || cap < need)
        return -1;
    memset(&hdr, 0, sizeof hdr);
    hdr.kind = 1;
    hdr.item_count = (uint32_t)items->count;
    hdr.flags = 0;
    memcpy(p, &hdr, sizeof hdr);
    off = sizeof hdr;
    for (i = 0; i < items->count; i++) {
        const xmp_roster_item *item = &items->items[i];
        mdg_async_roster_rec rec;
        size_t len;

        memset(&rec, 0, sizeof rec);
        len = strlen(item->jid);
        rec.jid_len = (uint32_t)len;
        rec.name_len = (item->name && item->name[0] != '\0')
                           ? (uint32_t)strlen(item->name)
                           : 0u;
        rec.group_count = (uint32_t)item->group_count;
        rec.subscription = (uint32_t)item->subscription;
        rec.ask = item->ask_subscribe ? 1u : 0u;
        rec.reserved = 0;
        memcpy(p + off, &rec, sizeof rec);
        off += sizeof rec;
        off = pack_string(p, off, item->jid, len);
        if (rec.name_len > 0)
            off = pack_string(p, off, item->name, rec.name_len);
        for (j = 0; j < item->group_count; j++) {
            len = strlen(item->groups[j]);
            off = pack_string(p, off, item->groups[j], len);
        }
    }
    *out_len = off;
    return 0;
}

static int unpack_string(const unsigned char *p, size_t len, size_t *off,
                         uint32_t slen, const char **out)
{
    size_t remaining;
    size_t bytes = (size_t)slen + 1u;
    size_t padded;
    int ok = 1;

    if (*off > len)
        return -1;
    remaining = len - *off;
    if ((size_t)slen >= remaining)
        return -1;
    padded = round_up8(bytes, &ok);
    if (!ok || padded > remaining)
        return -1;
    if (p[*off + slen] != '\0')
        return -1;
    if (out)
        *out = (const char *)(p + *off);
    *off += padded;
    return 0;
}

static int unpack_cstr(const unsigned char *p, size_t len, size_t *off,
                       const char **out)
{
    size_t remaining;
    size_t slen;
    size_t padded;
    int ok = 1;

    if (*off > len)
        return -1;
    remaining = len - *off;
    const unsigned char *nul = memchr(p + *off, '\0', remaining);

    if (!nul)
        return -1;
    slen = (size_t)(nul - (p + *off));
    padded = round_up8(slen + 1u, &ok);
    if (!ok || padded > remaining)
        return -1;
    if (out)
        *out = (const char *)(p + *off);
    *off += padded;
    return 0;
}

static int unpack_record(const unsigned char *p, size_t len, size_t *off,
                         mdg_async_roster_rec *rec)
{
    if (*off > len || len - *off < sizeof(*rec))
        return -1;
    memcpy(rec, p + *off, sizeof(*rec));
    *off += sizeof(*rec);
    return 0;
}

int mdg_async_roster_unpack(const void *payload, size_t len,
                            mdg_async_roster_decoded *out)
{
    const unsigned char *p = (const unsigned char *)payload;
    mdg_async_roster_resp_hdr hdr;
    size_t off;
    size_t i;
    size_t j;
    size_t total_groups = 0;
    xmp_roster_item *items_arr = NULL;
    char **group_pool = NULL;
    size_t pool_idx = 0;

    if (!out)
        return -1;
    memset(out, 0, sizeof *out);
    if (!payload || len < sizeof hdr)
        return -1;
    memcpy(&hdr, p, sizeof hdr);
    if (hdr.kind != 1u || hdr.reserved != 0 ||
        (hdr.flags & ~MDG_ASYNC_ROSTER_FLAG_OVER_BUDGET) != 0)
        return -1;
    if ((hdr.flags & MDG_ASYNC_ROSTER_FLAG_OVER_BUDGET) != 0) {
        if (hdr.item_count != 0)
            return -1;
        out->over_budget = 1;
        return 0;
    }
    if (hdr.item_count > (len - sizeof hdr) / sizeof(mdg_async_roster_rec))
        return -1;

    /* Pass 1: validate structure, lengths and total group count. */
    off = sizeof hdr;
    for (i = 0; i < hdr.item_count; i++) {
        mdg_async_roster_rec rec;
        const char *s = NULL;

        if (unpack_record(p, len, &off, &rec) != 0)
            return -1;
        if (rec.reserved != 0 ||
            rec.subscription > (uint32_t)XMP_ROSTER_BOTH || rec.ask > 1u)
            return -1;
        if (unpack_string(p, len, &off, rec.jid_len, &s) != 0)
            return -1;
        if (rec.name_len > 0 &&
            unpack_string(p, len, &off, rec.name_len, &s) != 0)
            return -1;
        for (j = 0; j < (size_t)rec.group_count; j++) {
            if (unpack_cstr(p, len, &off, &s) != 0)
                return -1;
            if (total_groups == SIZE_MAX)
                return -1;
            total_groups++;
        }
    }

    /* Pass 2: decode into caller-view arrays pointing into the payload. */
    if (hdr.item_count > 0) {
        items_arr = (xmp_roster_item *)calloc(hdr.item_count,
                                              sizeof *items_arr);
        if (!items_arr)
            return -1;
    }
    if (total_groups > 0) {
        group_pool = (char **)calloc(total_groups, sizeof *group_pool);
        if (!group_pool) {
            free(items_arr);
            return -1;
        }
    }
    off = sizeof hdr;
    for (i = 0; i < hdr.item_count; i++) {
        mdg_async_roster_rec rec;
        const char *s = NULL;
        size_t g;

        if (unpack_record(p, len, &off, &rec) != 0 ||
            unpack_string(p, len, &off, rec.jid_len, &s) != 0) {
            goto fail;
        }
        items_arr[i].jid = (char *)s;
        items_arr[i].name = NULL;
        if (rec.name_len > 0) {
            if (unpack_string(p, len, &off, rec.name_len, &s) != 0)
                goto fail;
            items_arr[i].name = (char *)s;
        }
        items_arr[i].group_count = (size_t)rec.group_count;
        items_arr[i].groups =
            rec.group_count > 0 ? &group_pool[pool_idx] : NULL;
        for (g = 0; g < (size_t)rec.group_count; g++) {
            if (unpack_cstr(p, len, &off, &s) != 0)
                goto fail;
            group_pool[pool_idx++] = (char *)s;
        }
        items_arr[i].subscription = (xmp_roster_subscription)rec.subscription;
        items_arr[i].ask_subscribe = rec.ask != 0;
    }
    out->items.items = items_arr;
    out->items.count = (size_t)hdr.item_count;
    out->group_pool = group_pool;
    out->over_budget = 0;
    return 0;

fail:
    free(items_arr);
    free(group_pool);
    return -1;
}

void mdg_async_roster_decoded_free(mdg_async_roster_decoded *dec)
{
    if (!dec)
        return;
    free(dec->items.items);
    free(dec->group_pool);
    memset(dec, 0, sizeof *dec);
}

/* ---- roster-get exec callback (reader thread) -------------------------- */

static void set_err(xmp_error *err, xmp_status code)
{
    if (err) {
        xmp_error_clear(err);
        err->code = code;
    }
}

static xmp_status roster_get_exec(void *exec_ctx,
                                  const xmp_async_request_view *req,
                                  xmp_txn *tx, xmp_async_response *resp,
                                  xmp_error *err)
{
    const char *owner;
    const char *nul;
    xmp_roster_items items;
    xmp_status st;
    int over = 0;
    size_t need;

    (void)exec_ctx;
    if (!req || !tx || !resp || req->op != XMP_ASYNC_OP_READ ||
        !req->payload || req->payload_len == 0 ||
        req->payload_len > MDG_ASYNC_ROSTER_REQUEST_CAP) {
        set_err(err, XMP_INVALID_ARGUMENT);
        return XMP_INVALID_ARGUMENT;
    }
    owner = (const char *)req->payload;
    nul = (const char *)memchr(owner, '\0', req->payload_len);
    if (!nul || (size_t)(nul - owner) + 1u != req->payload_len ||
        owner[0] == '\0') {
        set_err(err, XMP_INVALID_ARGUMENT);
        return XMP_INVALID_ARGUMENT;
    }
#ifdef MDG_TEST_HOOKS
    if (mdg_async_test_gate() != 0) {
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
#endif
    memset(&items, 0, sizeof items);
    st = xmp_roster_list(tx, owner, &items, err);
    if (st != XMP_OK) {
        xmp_roster_items_free(&items);
        return st;
    }
    need = mdg_async_roster_payload_size(&items, &over);
    if (over || need == 0 || need > req->response_cap) {
        mdg_async_roster_resp_hdr hdr;
        void *buf;

        xmp_roster_items_free(&items);
        memset(&hdr, 0, sizeof hdr);
        hdr.kind = 1u;
        hdr.flags = MDG_ASYNC_ROSTER_FLAG_OVER_BUDGET;
        buf = xmp_async_response_alloc_payload(resp, sizeof hdr);
        if (!buf) {
            set_err(err, XMP_NO_MEMORY);
            return XMP_NO_MEMORY;
        }
        memcpy(buf, &hdr, sizeof hdr);
        return XMP_OK;
    }
    {
        void *buf = xmp_async_response_alloc_payload(resp, need);
        size_t out_len = 0;
        int pack_rc;

        if (!buf) {
            xmp_roster_items_free(&items);
            set_err(err, XMP_NO_MEMORY);
            return XMP_NO_MEMORY;
        }
        pack_rc = mdg_async_roster_pack(buf, need, &items, &out_len);
        xmp_roster_items_free(&items);
        if (pack_rc != 0 || out_len != need) {
            set_err(err, XMP_UNAVAILABLE);
            return XMP_UNAVAILABLE;
        }
    }
    return XMP_OK;
}

/* ---- roster-get continuation / timeout (state-owner thread) ------------- */

static const char *error_id_of(const sp_node *root)
{
    const char *id = root ? mdg_sp_attr(root, "id") : NULL;

    return (id && id[0] != '\0') ? id : NULL;
}

static void emit_roster_error(mdg_async *a, const mdg_async_pending_view *p,
                              const char *reason)
{
    rq_arena *arena;
    mdg_out out;
    sg_node *stanza = NULL;
    const char *id;

    arena = rq_arena_new(MDG_ROSTER_ARENA_CAP);
    if (!arena) {
        mdg_log(MDG_LOG_ERROR, MDG_ROSTER_ASYNC_COMPONENT,
                "async roster error build failed for %s", p->bare);
        return;
    }
    memset(&out, 0, sizeof out);
    if (mdg_out_init_arena(&out, arena) != 0) {
        rq_arena_destroy(arena);
        mdg_log(MDG_LOG_ERROR, MDG_ROSTER_ASYNC_COMPONENT,
                "async roster error build failed for %s", p->bare);
        return;
    }
    id = error_id_of(p->root);
    mdg_log(MDG_LOG_INFO, MDG_ROSTER_ASYNC_COMPONENT,
            "sending error to sender: internal-server-error (%s)", reason);
    if (mdg_sg_iq_error_a(id, p->bare, p->full, "wait",
                          "internal-server-error", p->root, arena,
                          &stanza) != MDG_SG_OK ||
        !stanza) {
        mdg_out_free(&out);
        mdg_log(MDG_LOG_ERROR, MDG_ROSTER_ASYNC_COMPONENT,
                "async roster error build failed for %s", p->bare);
        return;
    }
    if (mdg_out_add(&out, (mdg_conn_token)(uintptr_t)p->conn, stanza) != 0) {
        mdg_out_free(&out);
        mdg_log(MDG_LOG_ERROR, MDG_ROSTER_ASYNC_COMPONENT,
                "async roster error build failed for %s", p->bare);
        return;
    }
    mdg_async_deliver_out(a, &out);
    mdg_out_free(&out);
}

static void emit_roster_success(mdg_async *a,
                                const mdg_async_pending_view *p,
                                const xmp_roster_items *items)
{
    rq_arena *arena;
    mdg_out out;
    sg_node *result;
    const char *id;
    int fits;

    arena = rq_arena_new(MDG_ROSTER_ARENA_CAP);
    if (!arena) {
        mdg_log(MDG_LOG_ERROR, MDG_ROSTER_ASYNC_COMPONENT,
                "cannot build async roster result for %s", p->bare);
        return;
    }
    memset(&out, 0, sizeof out);
    if (mdg_out_init_arena(&out, arena) != 0) {
        rq_arena_destroy(arena);
        mdg_log(MDG_LOG_ERROR, MDG_ROSTER_ASYNC_COMPONENT,
                "cannot build async roster result for %s", p->bare);
        return;
    }
    id = error_id_of(p->root);
    result = mdg_roster_build_result_a(arena, id, p->bare, p->full, items);
    if (!result) {
        mdg_out_free(&out);
        mdg_log(MDG_LOG_ERROR, MDG_ROSTER_ASYNC_COMPONENT,
                "cannot build async roster result for %s", p->bare);
        return;
    }
    fits = (result->child_count >= 1 && result->children)
               ? mdg_sg_measure((const sg_node *)&result->children[0],
                                MDG_ROSTER_QUERY_XML_MAX)
               : -1;
    if (fits != 1) {
        if (fits == 0) {
            mdg_log(MDG_LOG_ERROR, MDG_ROSTER_ASYNC_COMPONENT,
                    "roster query exceeds serialized budget for %s",
                    p->bare);
        } else {
            mdg_log(MDG_LOG_ERROR, MDG_ROSTER_ASYNC_COMPONENT,
                    "roster query serialization failed for %s", p->bare);
        }
        mdg_out_free(&out);
        emit_roster_error(a, p, "roster query over budget");
        return;
    }
    if (mdg_out_add(&out, (mdg_conn_token)(uintptr_t)p->conn, result) != 0) {
        mdg_out_free(&out);
        mdg_log(MDG_LOG_ERROR, MDG_ROSTER_ASYNC_COMPONENT,
                "cannot build async roster result for %s", p->bare);
        return;
    }
    mdg_async_deliver_out(a, &out);
    mdg_out_free(&out);
    mdg_log(MDG_LOG_DEBUG, MDG_ROSTER_ASYNC_COMPONENT,
            "serving roster get for %s", p->full);
}

static int roster_get_continue(mdg_async *a, const mdg_async_pending_view *p,
                               xmp_status status, const xmp_error *err,
                               const void *payload, size_t len,
                               int reply_allowed)
{
    mdg_async_roster_decoded dec;

    (void)err;
    if (!reply_allowed)
        return 0;
    if (status != XMP_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_ROSTER_ASYNC_COMPONENT,
                "roster store error during roster list (status %d)",
                (int)status);
        emit_roster_error(a, p, "roster list failed");
        return 0;
    }
    memset(&dec, 0, sizeof dec);
    if (!payload || len == 0 ||
        mdg_async_roster_unpack(payload, len, &dec) != 0) {
        mdg_log(MDG_LOG_ERROR, "mdg_async",
                "async roster response decode failed for %s", p->bare);
        emit_roster_error(a, p, "roster response invalid");
    } else if (dec.over_budget) {
        mdg_log(MDG_LOG_ERROR, MDG_ROSTER_ASYNC_COMPONENT,
                "roster query exceeds serialized budget for %s", p->bare);
        emit_roster_error(a, p, "roster query over budget");
    } else {
        emit_roster_success(a, p, &dec.items);
    }
    mdg_async_roster_decoded_free(&dec);
    return 0;
}

static void roster_get_timeout(mdg_async *a,
                               const mdg_async_pending_view *p)
{
    mdg_log(MDG_LOG_ERROR, MDG_ROSTER_ASYNC_COMPONENT,
            "async roster read timed out for %s", p->bare);
    emit_roster_error(a, p, "roster read timed out");
}

const mdg_async_op_desc mdg_async_desc_roster_get = {
    .kind = MDG_ASYNC_KIND_ROSTER_GET,
    .service_op = XMP_ASYNC_OP_READ,
    .request_cap = MDG_ASYNC_ROSTER_REQUEST_CAP,
    .response_cap = MDG_ASYNC_ROSTER_RESPONSE_CAP,
    .timeout_enabled = 1,
    .exec = roster_get_exec,
    .continue_completion = roster_get_continue,
    .on_timeout = roster_get_timeout
};
