#include "mdg_async.h"

#include "mdg_async_wire.h"
#include "mdg_jid.h"
#include "mdg_log.h"
#include "mdg_roster.h"
#include "mdg_roster_async.h"
#include "mdg_stanza.h"
#include "regionq.h"

#include <stdint.h>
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

/* ---- roster set add/update codec (Phase 4.3 Task 4) --------------------- */

static int rs_canonical_bare(const char *s)
{
    mdg_jid jid;

    if (!s || !s[0] || strlen(s) >= MDG_JID_MAX)
        return 0;
    if (mdg_jid_parse(s, &jid) != MDG_JID_OK || !jid.has_localpart ||
        jid.has_resource)
        return 0;
    return strcmp(jid.bare, s) == 0;
}

static int rs_group_valid(const char *s)
{
    size_t n;

    if (!s)
        return 0;
    n = strlen(s);
    return n > 0 && n <= MDG_ROSTER_GROUP_MAX;
}

static int rs_groups_valid(const char *const *groups, size_t count)
{
    size_t i;
    size_t j;

    if (count > MDG_ROSTER_GROUPS_MAX)
        return 0;
    if (count > 0 && !groups)
        return 0;
    for (i = 0; i < count; i++) {
        if (!rs_group_valid(groups[i]))
            return 0;
        for (j = 0; j < i; j++) {
            if (strcmp(groups[i], groups[j]) == 0)
                return 0;
        }
    }
    return 1;
}

static int rs_item_valid(const xmp_roster_item *item)
{
    if (!item)
        return 0;
    if (!rs_canonical_bare(item->jid))
        return 0;
    if (item->name && strlen(item->name) > MDG_ROSTER_NAME_MAX)
        return 0;
    if ((unsigned)item->subscription > (unsigned)XMP_ROSTER_BOTH)
        return 0;
    if (!rs_groups_valid((const char *const *)item->groups,
                         item->group_count))
        return 0;
    return 1;
}

static int rs_size_string(const char *s, size_t cap, size_t *total)
{
    size_t len;

    if (!s || !total)
        return -1;
    len = strlen(s);
    if (len > (size_t)UINT32_MAX)
        return -1;
    if (*total > SIZE_MAX - (4u + len))
        return -1;
    *total += 4u + len;
    if (*total > cap)
        return -1;
    return 0;
}

static char *rs_dup(const char *s)
{
    size_t n = strlen(s) + 1u;
    char *d = (char *)malloc(n);

    if (d)
        memcpy(d, s, n);
    return d;
}

size_t mdg_async_roster_set_request_size(const char *owner,
                                         const char *contact,
                                         const char *name,
                                         const char *const *groups,
                                         size_t group_count)
{
    size_t total = 16u;
    size_t i;

    if (!rs_canonical_bare(owner) || !rs_canonical_bare(contact))
        return 0;
    if (name && strlen(name) > MDG_ROSTER_NAME_MAX)
        return 0;
    if (!rs_groups_valid(groups, group_count))
        return 0;
    if (rs_size_string(owner, MDG_ASYNC_ROSTER_SET_REQUEST_CAP, &total) != 0 ||
        rs_size_string(contact, MDG_ASYNC_ROSTER_SET_REQUEST_CAP, &total) !=
            0 ||
        rs_size_string(name ? name : "",
                       MDG_ASYNC_ROSTER_SET_REQUEST_CAP, &total) != 0)
        return 0;
    for (i = 0; i < group_count; i++) {
        if (rs_size_string(groups[i], MDG_ASYNC_ROSTER_SET_REQUEST_CAP,
                           &total) != 0)
            return 0;
    }
    if (total > MDG_ASYNC_ROSTER_SET_REQUEST_CAP)
        return 0;
    return total;
}

int mdg_async_roster_set_request_pack(void *buf, size_t cap,
                                      const char *owner,
                                      const char *contact,
                                      const char *name,
                                      const char *const *groups,
                                      size_t group_count,
                                      size_t *out_len)
{
    mdg_aw_writer w;
    size_t need;
    size_t i;

    if (out_len)
        *out_len = 0;
    if (!buf)
        return -1;
    need = mdg_async_roster_set_request_size(owner, contact, name, groups,
                                             group_count);
    if (need == 0 || cap < need)
        return -1;
    mdg_aw_writer_init(&w, buf, cap);
    if (mdg_aw_put_u32(&w, MDG_ASYNC_ROSTER_SET_REQ_KIND) != 0 ||
        mdg_aw_put_u32(&w, (uint32_t)group_count) != 0 ||
        mdg_aw_put_u32(&w, 0) != 0 || mdg_aw_put_u32(&w, 0) != 0 ||
        mdg_aw_put_str(&w, owner) != 0 ||
        mdg_aw_put_str(&w, contact) != 0 ||
        mdg_aw_put_str(&w, name ? name : "") != 0) {
        return -1;
    }
    for (i = 0; i < group_count; i++) {
        if (mdg_aw_put_str(&w, groups[i]) != 0)
            return -1;
    }
    if (mdg_aw_writer_overflow(&w) || mdg_aw_writer_len(&w) != need)
        return -1;
    if (out_len)
        *out_len = need;
    return 0;
}

void mdg_async_roster_set_request_decoded_free(
    mdg_async_roster_set_request_decoded *dec)
{
    size_t i;

    if (!dec)
        return;
    free(dec->owner);
    free(dec->contact);
    free(dec->name);
    for (i = 0; i < dec->group_count && i < MDG_ROSTER_GROUPS_MAX; i++)
        free(dec->groups[i]);
    memset(dec, 0, sizeof *dec);
}

int mdg_async_roster_set_request_unpack(
    const void *payload, size_t len,
    mdg_async_roster_set_request_decoded *out)
{
    mdg_aw_reader r;
    uint32_t kind;
    uint32_t group_count;
    uint32_t res0;
    uint32_t res1;
    char tmp[MDG_JID_MAX];
    size_t i;
    size_t j;

    if (!out)
        return -1;
    memset(out, 0, sizeof *out);
    if (!payload || len < 16u)
        return -1;
    mdg_aw_reader_init(&r, payload, len);
    if (mdg_aw_get_u32(&r, &kind) != 0 ||
        mdg_aw_get_u32(&r, &group_count) != 0 ||
        mdg_aw_get_u32(&r, &res0) != 0 ||
        mdg_aw_get_u32(&r, &res1) != 0)
        return -1;
    if (kind != MDG_ASYNC_ROSTER_SET_REQ_KIND || res0 != 0 || res1 != 0 ||
        group_count > MDG_ROSTER_GROUPS_MAX)
        return -1;
    if (mdg_aw_get_str(&r, tmp, sizeof tmp) != 0 ||
        !rs_canonical_bare(tmp)) {
        mdg_async_roster_set_request_decoded_free(out);
        return -1;
    }
    out->owner = rs_dup(tmp);
    if (!out->owner)
        goto fail;
    if (mdg_aw_get_str(&r, tmp, sizeof tmp) != 0 ||
        !rs_canonical_bare(tmp))
        goto fail;
    out->contact = rs_dup(tmp);
    if (!out->contact)
        goto fail;
    if (mdg_aw_get_str(&r, tmp, sizeof tmp) != 0 ||
        strlen(tmp) > MDG_ROSTER_NAME_MAX)
        goto fail;
    if (tmp[0] != '\0') {
        out->name = rs_dup(tmp);
        if (!out->name)
            goto fail;
    }
    for (i = 0; i < group_count; i++) {
        if (mdg_aw_get_str(&r, tmp, sizeof tmp) != 0 ||
            !rs_group_valid(tmp))
            goto fail;
        for (j = 0; j < out->group_count; j++) {
            if (strcmp(out->groups[j], tmp) == 0)
                goto fail;
        }
        out->groups[out->group_count] = rs_dup(tmp);
        if (!out->groups[out->group_count])
            goto fail;
        out->group_count++;
    }
    if (!mdg_aw_reader_done(&r))
        goto fail;
    return 0;

fail:
    mdg_async_roster_set_request_decoded_free(out);
    return -1;
}

size_t mdg_async_roster_set_response_size(uint32_t outcome,
                                          int32_t item_fits,
                                          int32_t query_fits,
                                          const xmp_roster_item *item)
{
    size_t total = 32u;
    size_t i;

    if (outcome > (uint32_t)MDG_ROSTER_SET_OUTCOME_QUERY_ERROR ||
        item_fits < -1 || item_fits > 1 || query_fits < -1 ||
        query_fits > 1)
        return 0;
    if (item) {
        if (!rs_item_valid(item))
            return 0;
        if (rs_size_string(item->jid, MDG_ASYNC_ROSTER_SET_RESPONSE_CAP,
                           &total) != 0 ||
            rs_size_string(item->name ? item->name : "",
                           MDG_ASYNC_ROSTER_SET_RESPONSE_CAP, &total) != 0)
            return 0;
        if (total > SIZE_MAX - 8u ||
            total + 8u > MDG_ASYNC_ROSTER_SET_RESPONSE_CAP)
            return 0;
        total += 8u; /* subscription + ask */
        for (i = 0; i < item->group_count; i++) {
            if (rs_size_string(item->groups[i],
                               MDG_ASYNC_ROSTER_SET_RESPONSE_CAP,
                               &total) != 0)
                return 0;
        }
    }
    return total;
}

int mdg_async_roster_set_response_pack(void *buf, size_t cap,
                                       uint32_t outcome,
                                       int32_t item_fits,
                                       int32_t query_fits,
                                       const xmp_roster_item *item,
                                       size_t *out_len)
{
    mdg_aw_writer w;
    size_t need;
    size_t i;

    if (out_len)
        *out_len = 0;
    if (!buf)
        return -1;
    need = mdg_async_roster_set_response_size(outcome, item_fits, query_fits,
                                              item);
    if (need == 0 || cap < need)
        return -1;
    mdg_aw_writer_init(&w, buf, cap);
    if (mdg_aw_put_u32(&w, 1u) != 0 ||
        mdg_aw_put_u32(&w, outcome) != 0 ||
        mdg_aw_put_u32(&w, (uint32_t)item_fits) != 0 ||
        mdg_aw_put_u32(&w, (uint32_t)query_fits) != 0 ||
        mdg_aw_put_u32(&w, item ? MDG_ASYNC_ROSTER_SET_FLAG_HAS_ITEM : 0u) !=
            0 ||
        mdg_aw_put_u32(&w, item ? (uint32_t)item->group_count : 0u) != 0 ||
        mdg_aw_put_u32(&w, 0) != 0 || mdg_aw_put_u32(&w, 0) != 0)
        return -1;
    if (item) {
        if (mdg_aw_put_str(&w, item->jid) != 0 ||
            mdg_aw_put_str(&w, item->name ? item->name : "") != 0 ||
            mdg_aw_put_u32(&w, (uint32_t)item->subscription) != 0 ||
            mdg_aw_put_u32(&w, item->ask_subscribe ? 1u : 0u) != 0)
            return -1;
        for (i = 0; i < item->group_count; i++) {
            if (mdg_aw_put_str(&w, item->groups[i]) != 0)
                return -1;
        }
    }
    if (mdg_aw_writer_overflow(&w) || mdg_aw_writer_len(&w) != need)
        return -1;
    if (out_len)
        *out_len = need;
    return 0;
}

void mdg_async_roster_set_response_decoded_free(
    mdg_async_roster_set_response_decoded *dec)
{
    if (!dec)
        return;
    xmp_roster_item_free(&dec->item);
    memset(dec, 0, sizeof *dec);
}

int mdg_async_roster_set_response_unpack(
    const void *payload, size_t len,
    mdg_async_roster_set_response_decoded *out)
{
    mdg_aw_reader r;
    uint32_t kind;
    uint32_t outcome;
    uint32_t item_fits_u;
    uint32_t query_fits_u;
    uint32_t flags;
    uint32_t group_count;
    uint32_t res0;
    uint32_t res1;
    char tmp[MDG_JID_MAX];
    size_t i;
    size_t j;
    int32_t item_fits;
    int32_t query_fits;

    if (!out)
        return -1;
    memset(out, 0, sizeof *out);
    if (!payload || len < 32u)
        return -1;
    mdg_aw_reader_init(&r, payload, len);
    if (mdg_aw_get_u32(&r, &kind) != 0 ||
        mdg_aw_get_u32(&r, &outcome) != 0 ||
        mdg_aw_get_u32(&r, &item_fits_u) != 0 ||
        mdg_aw_get_u32(&r, &query_fits_u) != 0 ||
        mdg_aw_get_u32(&r, &flags) != 0 ||
        mdg_aw_get_u32(&r, &group_count) != 0 ||
        mdg_aw_get_u32(&r, &res0) != 0 ||
        mdg_aw_get_u32(&r, &res1) != 0)
        return -1;
    item_fits = (int32_t)item_fits_u;
    query_fits = (int32_t)query_fits_u;
    if (kind != 1u ||
        outcome > (uint32_t)MDG_ROSTER_SET_OUTCOME_QUERY_ERROR ||
        item_fits < -1 || item_fits > 1 || query_fits < -1 ||
        query_fits > 1 || res0 != 0 || res1 != 0 ||
        (flags & ~MDG_ASYNC_ROSTER_SET_FLAG_HAS_ITEM) != 0 ||
        group_count > MDG_ROSTER_GROUPS_MAX)
        return -1;
    out->outcome = outcome;
    out->item_fits = item_fits;
    out->query_fits = query_fits;
    if ((flags & MDG_ASYNC_ROSTER_SET_FLAG_HAS_ITEM) == 0) {
        if (group_count != 0)
            return -1;
        if (!mdg_aw_reader_done(&r))
            return -1;
        return 0;
    }
    if (mdg_aw_get_str(&r, tmp, sizeof tmp) != 0 ||
        !rs_canonical_bare(tmp))
        goto fail;
    out->item.jid = rs_dup(tmp);
    if (!out->item.jid)
        goto fail;
    if (mdg_aw_get_str(&r, tmp, sizeof tmp) != 0 ||
        strlen(tmp) > MDG_ROSTER_NAME_MAX)
        goto fail;
    if (tmp[0] != '\0') {
        out->item.name = rs_dup(tmp);
        if (!out->item.name)
            goto fail;
    }
    {
        uint32_t sub;
        uint32_t ask;

        if (mdg_aw_get_u32(&r, &sub) != 0 ||
            mdg_aw_get_u32(&r, &ask) != 0 ||
            sub > (uint32_t)XMP_ROSTER_BOTH || ask > 1u)
            goto fail;
        out->item.subscription = (xmp_roster_subscription)sub;
        out->item.ask_subscribe = ask != 0;
    }
    if (group_count > 0) {
        out->item.groups =
            (char **)calloc(group_count, sizeof *out->item.groups);
        if (!out->item.groups)
            goto fail;
    }
    for (i = 0; i < group_count; i++) {
        if (mdg_aw_get_str(&r, tmp, sizeof tmp) != 0 ||
            !rs_group_valid(tmp))
            goto fail;
        for (j = 0; j < out->item.group_count; j++) {
            if (strcmp(out->item.groups[j], tmp) == 0)
                goto fail;
        }
        out->item.groups[out->item.group_count] = rs_dup(tmp);
        if (!out->item.groups[out->item.group_count])
            goto fail;
        out->item.group_count++;
    }
    if (!mdg_aw_reader_done(&r))
        goto fail;
    return 0;

fail:
    mdg_async_roster_set_response_decoded_free(out);
    return -1;
}

/* ---- roster set exec / continuation / timeout --------------------------- */

static void rs_set_fits_from_outcome(uint32_t outcome, int32_t *item_fits,
                                     int32_t *query_fits)
{
    *item_fits = 1;
    *query_fits = 1;
    switch ((int)outcome) {
    case MDG_ROSTER_SET_OUTCOME_STORE_FAILED:
        *item_fits = -1;
        *query_fits = -1;
        break;
    case MDG_ROSTER_SET_OUTCOME_ITEM_BUDGET:
        *item_fits = 0;
        *query_fits = -1;
        break;
    case MDG_ROSTER_SET_OUTCOME_ITEM_ERROR:
        *item_fits = -1;
        *query_fits = -1;
        break;
    case MDG_ROSTER_SET_OUTCOME_LIST_FAILED:
        *item_fits = 1;
        *query_fits = -1;
        break;
    case MDG_ROSTER_SET_OUTCOME_QUERY_BUDGET:
        *item_fits = 1;
        *query_fits = 0;
        break;
    case MDG_ROSTER_SET_OUTCOME_QUERY_ERROR:
        *item_fits = 1;
        *query_fits = -1;
        break;
    default:
        break;
    }
}

static xmp_status roster_set_exec(void *exec_ctx,
                                  const xmp_async_request_view *req,
                                  xmp_txn *tx, xmp_async_response *resp,
                                  xmp_error *err)
{
    mdg_async_roster_set_request_decoded dec;
    xmp_roster_item stored;
    int list_fits = 1;
    int32_t item_fits = 1;
    int32_t query_fits = 1;
    int outcome;
    const xmp_roster_item *itemp;
    size_t need;
    void *dst;
    size_t out_len = 0;

    (void)exec_ctx;
    memset(&dec, 0, sizeof dec);
    memset(&stored, 0, sizeof stored);
    if (!req || !tx || !resp || req->op != XMP_ASYNC_OP_WRITE ||
        !req->payload || req->payload_len > MDG_ASYNC_ROSTER_SET_REQUEST_CAP ||
        mdg_async_roster_set_request_unpack(req->payload, req->payload_len,
                                            &dec) != 0) {
        set_err(err, XMP_INVALID_ARGUMENT);
        mdg_async_roster_set_request_decoded_free(&dec);
        return XMP_INVALID_ARGUMENT;
    }
#ifdef MDG_TEST_HOOKS
    if (mdg_async_test_gate_op("roster_set") != 0) {
        mdg_async_roster_set_request_decoded_free(&dec);
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
#endif
    outcome = mdg_roster_set_txn(
        tx, dec.owner, dec.contact, dec.name,
        (const char *const *)dec.groups, dec.group_count, &stored,
        &list_fits, err);
    (void)list_fits;
    rs_set_fits_from_outcome((uint32_t)outcome, &item_fits, &query_fits);
    itemp = stored.jid ? &stored : NULL;
    need = mdg_async_roster_set_response_size((uint32_t)outcome, item_fits,
                                              query_fits, itemp);
    if (need == 0 || need > req->response_cap) {
        itemp = NULL;
        need = mdg_async_roster_set_response_size(
            (uint32_t)outcome, item_fits, query_fits, NULL);
    }
    if (need == 0 || need > req->response_cap) {
        xmp_roster_item_free(&stored);
        mdg_async_roster_set_request_decoded_free(&dec);
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
    dst = xmp_async_response_alloc_payload(resp, need);
    if (!dst) {
        xmp_roster_item_free(&stored);
        mdg_async_roster_set_request_decoded_free(&dec);
        set_err(err, XMP_NO_MEMORY);
        return XMP_NO_MEMORY;
    }
    if (mdg_async_roster_set_response_pack(dst, need,
                                           (uint32_t)outcome, item_fits,
                                           query_fits, itemp,
                                           &out_len) != 0 ||
        out_len != need) {
        xmp_roster_item_free(&stored);
        mdg_async_roster_set_request_decoded_free(&dec);
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
    xmp_roster_item_free(&stored);
    mdg_async_roster_set_request_decoded_free(&dec);
    if (outcome != MDG_ROSTER_SET_OUTCOME_OK) {
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
    return XMP_OK;
}

static int rs_emit_async_error(mdg_async *a,
                               const mdg_async_pending_view *p,
                               const char *err_type, const char *condition,
                               const char *reason)
{
    rq_arena *arena;
    mdg_out out;
    sg_node *stanza = NULL;

    arena = rq_arena_new(MDG_ROSTER_ARENA_CAP);
    if (!arena) {
        mdg_log(MDG_LOG_ERROR, MDG_ROSTER_ASYNC_COMPONENT,
                "async roster set error build failed for %s", p->bare);
        return -1;
    }
    memset(&out, 0, sizeof out);
    if (mdg_out_init_arena(&out, arena) != 0) {
        rq_arena_destroy(arena);
        mdg_log(MDG_LOG_ERROR, MDG_ROSTER_ASYNC_COMPONENT,
                "async roster set error build failed for %s", p->bare);
        return -1;
    }
    mdg_log(MDG_LOG_INFO, MDG_ROSTER_ASYNC_COMPONENT,
            "sending error to sender: %s (%s)", condition, reason);
    if (mdg_sg_iq_error_a(error_id_of(p->root), p->bare, p->full, err_type,
                          condition, p->root, arena,
                          &stanza) != MDG_SG_OK ||
        !stanza) {
        mdg_out_free(&out);
        mdg_log(MDG_LOG_ERROR, MDG_ROSTER_ASYNC_COMPONENT,
                "async roster set error build failed for %s", p->bare);
        return -1;
    }
    if (mdg_out_add(&out, (mdg_conn_token)(uintptr_t)p->conn, stanza) != 0) {
        mdg_out_free(&out);
        mdg_log(MDG_LOG_ERROR, MDG_ROSTER_ASYNC_COMPONENT,
                "async roster set error build failed for %s", p->bare);
        return -1;
    }
    mdg_async_deliver_out(a, &out);
    mdg_out_free(&out);
    return 0;
}

static int rs_emit_sync_error(mdg_out *out, const mdg_session *sender,
                              const sp_node *root, const char *err_type,
                              const char *condition, const char *reason)
{
    rq_arena *arena;
    sg_node *stanza = NULL;

    arena = rq_arena_new(MDG_ROSTER_ARENA_CAP);
    if (!arena)
        return -1;
    if (mdg_out_init_arena(out, arena) != 0) {
        rq_arena_destroy(arena);
        return -1;
    }
    mdg_log(MDG_LOG_INFO, MDG_ROSTER_ASYNC_COMPONENT,
            "sending error to sender: %s (%s)", condition, reason);
    if (mdg_sg_iq_error_a(error_id_of(root), sender->bare, sender->full,
                          err_type, condition, root, arena,
                          &stanza) != MDG_SG_OK ||
        !stanza ||
        mdg_out_add(out, sender->conn, stanza) != 0) {
        mdg_out_free(out);
        return -1;
    }
    return 0;
}

static int roster_set_continue(mdg_async *a,
                               const mdg_async_pending_view *p,
                               xmp_status status, const xmp_error *err,
                               const void *payload, size_t len,
                               int reply_allowed)
{
    mdg_async_roster_set_response_decoded dec;
    int decoded = 0;

    (void)err;
    memset(&dec, 0, sizeof dec);
    if (payload && len > 0 &&
        mdg_async_roster_set_response_unpack(payload, len, &dec) == 0)
        decoded = 1;

    if (!reply_allowed) {
        mdg_log(MDG_LOG_DEBUG, MDG_ROSTER_ASYNC_COMPONENT,
                "roster set completion suppressed for %s", p->full);
        if (status == XMP_OK && decoded &&
            dec.outcome == MDG_ROSTER_SET_OUTCOME_OK && dec.item.jid) {
            rq_arena *arena = rq_arena_new(MDG_ROSTER_ARENA_CAP);
            mdg_out out;

            if (arena) {
                memset(&out, 0, sizeof out);
                if (mdg_out_init_arena(&out, arena) == 0) {
                    if (mdg_async_push_roster(a, p->bare, &dec.item, p->conn,
                                              &out) == 0 &&
                        out.count > 0) {
                        mdg_async_deliver_out(a, &out);
                    }
                    mdg_out_free(&out);
                } else {
                    rq_arena_destroy(arena);
                }
            }
        }
        mdg_async_roster_set_response_decoded_free(&dec);
        return 0;
    }

    if (status != XMP_OK || !decoded ||
        dec.outcome != MDG_ROSTER_SET_OUTCOME_OK) {
        const char *err_type = "wait";
        const char *condition = "internal-server-error";
        const char *reason = "roster set failed";

        if (!decoded) {
            reason = "roster response invalid";
        } else if (dec.outcome == MDG_ROSTER_SET_OUTCOME_ITEM_BUDGET) {
            condition = "resource-constraint";
            reason = "roster item exceeds item budget";
        } else if (dec.outcome == MDG_ROSTER_SET_OUTCOME_QUERY_BUDGET) {
            condition = "resource-constraint";
            reason = "roster exceeds query budget";
        } else if (dec.outcome == MDG_ROSTER_SET_OUTCOME_LIST_FAILED) {
            reason = "roster list failed";
        } else if (dec.outcome == MDG_ROSTER_SET_OUTCOME_ITEM_ERROR) {
            reason = "roster item serialization failed";
        } else if (dec.outcome == MDG_ROSTER_SET_OUTCOME_QUERY_ERROR) {
            reason = "roster query serialization failed";
        } else if (dec.outcome == MDG_ROSTER_SET_OUTCOME_STORE_FAILED) {
            reason = "roster set failed";
        }
        mdg_log(MDG_LOG_ERROR, MDG_ROSTER_ASYNC_COMPONENT,
                "async roster set failed (status %d outcome %u) for %s",
                (int)status, decoded ? (unsigned)dec.outcome : 0u, p->bare);
        rs_emit_async_error(a, p, err_type, condition, reason);
        mdg_async_roster_set_response_decoded_free(&dec);
        return 0;
    }
    if (!dec.item.jid) {
        mdg_async_roster_set_response_decoded_free(&dec);
        rs_emit_async_error(a, p, "wait", "internal-server-error",
                            "roster response invalid");
        return 0;
    }
    {
        rq_arena *arena = rq_arena_new(MDG_ROSTER_ARENA_CAP);
        mdg_out out;
        sg_node *result;

        if (!arena) {
            mdg_async_roster_set_response_decoded_free(&dec);
            return -1;
        }
        memset(&out, 0, sizeof out);
        if (mdg_out_init_arena(&out, arena) != 0) {
            rq_arena_destroy(arena);
            mdg_async_roster_set_response_decoded_free(&dec);
            return -1;
        }
        result = mdg_roster_build_result_a(arena, error_id_of(p->root),
                                            p->bare, p->full, NULL);
        if (!result ||
            mdg_out_add(&out, (mdg_conn_token)(uintptr_t)p->conn,
                        result) != 0 ||
            mdg_async_push_roster(a, p->bare, &dec.item, MDG_WM_CONN_NONE,
                                  &out) != 0) {
            mdg_out_free(&out);
            mdg_async_roster_set_response_decoded_free(&dec);
            return -1;
        }
        mdg_async_deliver_out(a, &out);
        mdg_out_free(&out);
        mdg_log(MDG_LOG_DEBUG, MDG_ROSTER_ASYNC_COMPONENT,
                "stored roster item %s for %s", dec.item.jid, p->bare);
    }
    mdg_async_roster_set_response_decoded_free(&dec);
    return 0;
}

static void roster_set_timeout(mdg_async *a,
                               const mdg_async_pending_view *p)
{
    if (p->detached) {
        mdg_log(MDG_LOG_DEBUG, MDG_ROSTER_ASYNC_COMPONENT,
                "roster set timeout suppressed for detached %s", p->full);
        return;
    }
    mdg_log(MDG_LOG_ERROR, MDG_ROSTER_ASYNC_COMPONENT,
            "async roster set timed out for %s", p->full);
    rs_emit_async_error(a, p, "wait", "internal-server-error",
                        "roster set timed out");
}

const mdg_async_op_desc mdg_async_desc_roster_set = {
    .kind = MDG_ASYNC_KIND_ROSTER_SET,
    .service_op = XMP_ASYNC_OP_WRITE,
    .request_cap = MDG_ASYNC_ROSTER_SET_REQUEST_CAP,
    .response_cap = MDG_ASYNC_ROSTER_SET_RESPONSE_CAP,
    .timeout_enabled = 1,
    .exec = roster_set_exec,
    .continue_completion = roster_set_continue,
    .on_timeout = roster_set_timeout
};

static void roster_set_op_ctx_free(void *op_ctx)
{
    free(op_ctx);
}

int mdg_roster_async_set(mdg_async *a, mdg_conn_id conn,
                         const mdg_session *sender, const sp_node *root,
                         const sp_node *query, mdg_out *sync_out,
                         int *submitted)
{
    mdg_roster_set_input in;
    int parse_rc;
    unsigned char *payload = NULL;
    size_t payload_len = 0;
    size_t need;
    mdg_async_key key;
    void *op_ctx;
    mdg_async_submit_rc rc;
    int err_rc;

    if (!sync_out)
        return -1;
    memset(sync_out, 0, sizeof *sync_out);
    if (submitted)
        *submitted = 0;
    if (!submitted || !a || conn == MDG_WM_CONN_NONE || !sender || !root ||
        !query)
        return -1;
    parse_rc = mdg_roster_parse_set(query, &in);
    if (parse_rc != MDG_ROSTER_SET_PARSE_OK) {
        return rs_emit_sync_error(sync_out, sender, root, "modify",
                                  "bad-request",
                                  mdg_roster_set_parse_reason(parse_rc));
    }
    if (in.is_remove)
        return -1;
    need = mdg_async_roster_set_request_size(
        sender->bare, in.contact, in.name, in.groups, in.group_count);
    if (need == 0 || need > MDG_ASYNC_ROSTER_SET_REQUEST_CAP)
        return rs_emit_sync_error(sync_out, sender, root, "wait",
                                  "internal-server-error",
                                  "roster write failed");
    payload = (unsigned char *)malloc(need);
    if (!payload)
        return -1;
    if (mdg_async_roster_set_request_pack(
            payload, need, sender->bare, in.contact, in.name, in.groups,
            in.group_count, &payload_len) != 0 ||
        payload_len != need) {
        free(payload);
        return rs_emit_sync_error(sync_out, sender, root, "wait",
                                  "internal-server-error",
                                  "roster write failed");
    }
    memset(&key, 0, sizeof key);
    if (strlen(sender->bare) == 0 || strlen(sender->bare) >= MDG_JID_MAX) {
        free(payload);
        return -1;
    }
    key.kind = MDG_ASYNC_KEY_ACCOUNT;
    key.len = (uint16_t)strlen(sender->bare);
    memcpy(key.value, sender->bare, (size_t)key.len + 1u);
    op_ctx = calloc(1, 1);
    if (!op_ctx) {
        free(payload);
        return -1;
    }
    rc = mdg_async_submit_write(
        a, MDG_ASYNC_KIND_ROSTER_SET, conn, sender->serial, sender->bare,
        sender->full, root, &key, 1u, op_ctx, roster_set_op_ctx_free,
        payload, payload_len);
    free(payload);
    if (rc == MDG_ASYNC_SUBMIT_OK) {
        *submitted = 1;
        return 0;
    }
    roster_set_op_ctx_free(op_ctx);
    mdg_log(MDG_LOG_ERROR, MDG_ROSTER_ASYNC_COMPONENT,
            "roster set async submit failed for %s (status %d)",
            sender->bare, (int)rc);
    err_rc = rs_emit_sync_error(sync_out, sender, root, "wait",
                                "internal-server-error",
                                "roster write failed");
    return err_rc;
}
