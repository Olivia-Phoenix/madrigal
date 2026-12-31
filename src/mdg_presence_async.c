#include "mdg_presence_async.h"

#include "mdg_async.h"
#include "mdg_async_wire.h"
#include "mdg_jid.h"
#include "mdg_log.h"
#include "mdg_stanza.h"
#include "regionq.h"
#include "xmpp_persistence.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MDG_PRESENCE_ASYNC_COMPONENT "mdg_presence"

typedef struct {
    uint32_t op;
    uint32_t kind;
    char contact_bare[MDG_JID_MAX];
} mdg_presence_async_ctx;

static int canonical_bare(const char *s)
{
    mdg_jid jid;

    if (!s || !s[0] || strlen(s) >= MDG_JID_MAX)
        return 0;
    if (mdg_jid_parse(s, &jid) != MDG_JID_OK || !jid.has_localpart ||
        jid.has_resource)
        return 0;
    return strcmp(jid.bare, s) == 0;
}

static char *dup_str(const char *s)
{
    size_t n;
    char *d;

    if (!s)
        return NULL;
    n = strlen(s) + 1u;
    d = (char *)malloc(n);
    if (d)
        memcpy(d, s, n);
    return d;
}

static int add_size(size_t *total, size_t add, size_t cap)
{
    if (*total > SIZE_MAX - add)
        return -1;
    *total += add;
    if (cap && *total > cap)
        return -1;
    return 0;
}

static int size_str(const char *s, size_t *total, size_t cap)
{
    size_t len;

    if (!s)
        return -1;
    len = strlen(s);
    if (len > (size_t)UINT32_MAX)
        return -1;
    return add_size(total, 4u + len, cap);
}

/* ---- request codec ----------------------------------------------------- */

void mdg_async_presence_request_free(mdg_async_presence_request *req)
{
    if (!req)
        return;
    free(req->sender_bare);
    free(req->contact_bare);
    free(req->root_id);
    memset(req, 0, sizeof *req);
}

static int req_fields_valid(const mdg_async_presence_request *req)
{
    if (!req)
        return 0;
    if (req->op < MDG_PRESENCE_OP_SELF_SUB ||
        req->op > MDG_PRESENCE_OP_ROSTER_REMOVE)
        return 0;
    if (req->kind > (uint32_t)MDG_SUB_UNSUBSCRIBED)
        return 0;
    if (req->contact_active > 1u)
        return 0;
    if (!canonical_bare(req->sender_bare) ||
        !canonical_bare(req->contact_bare))
        return 0;
    if (req->root_id && strlen(req->root_id) > MDG_PRESENCE_XML_MAX)
        return 0;
    return 1;
}

size_t mdg_async_presence_request_size(
    const mdg_async_presence_request *req)
{
    const char *id;
    size_t total = 24u;

    if (!req_fields_valid(req))
        return 0;
    id = req->root_id ? req->root_id : "";
    if (size_str(req->sender_bare, &total,
                 MDG_ASYNC_PRESENCE_REQUEST_CAP) != 0 ||
        size_str(req->contact_bare, &total,
                 MDG_ASYNC_PRESENCE_REQUEST_CAP) != 0 ||
        size_str(id, &total, MDG_ASYNC_PRESENCE_REQUEST_CAP) != 0)
        return 0;
    return total;
}

int mdg_async_presence_request_pack(void *buf, size_t cap,
                                     const mdg_async_presence_request *req,
                                     size_t *out_len)
{
    mdg_aw_writer w;
    size_t need;

    if (out_len)
        *out_len = 0;
    if (!buf)
        return -1;
    need = mdg_async_presence_request_size(req);
    if (need == 0 || cap < need)
        return -1;
    mdg_aw_writer_init(&w, buf, cap);
    if (mdg_aw_put_u32(&w, MDG_ASYNC_PRESENCE_REQ_VERSION) != 0 ||
        mdg_aw_put_u32(&w, req->op) != 0 ||
        mdg_aw_put_u32(&w, req->kind) != 0 ||
        mdg_aw_put_u32(&w, req->contact_active) != 0 ||
        mdg_aw_put_u32(&w, 0) != 0 || mdg_aw_put_u32(&w, 0) != 0 ||
        mdg_aw_put_str(&w, req->sender_bare) != 0 ||
        mdg_aw_put_str(&w, req->contact_bare) != 0 ||
        mdg_aw_put_str(&w, req->root_id ? req->root_id : "") != 0 ||
        mdg_aw_writer_overflow(&w) || mdg_aw_writer_len(&w) != need)
        return -1;
    if (out_len)
        *out_len = need;
    return 0;
}

int mdg_async_presence_request_unpack(const void *payload, size_t len,
                                      mdg_async_presence_request *out)
{
    mdg_aw_reader r;
    uint32_t version;
    uint32_t reserved0;
    uint32_t reserved1;
    char tmp[MDG_JID_MAX];
    char idbuf[MDG_PRESENCE_XML_MAX];

    if (!out)
        return -1;
    memset(out, 0, sizeof *out);
    if (!payload || len < 24u)
        return -1;
    mdg_aw_reader_init(&r, payload, len);
    if (mdg_aw_get_u32(&r, &version) != 0 ||
        mdg_aw_get_u32(&r, &out->op) != 0 ||
        mdg_aw_get_u32(&r, &out->kind) != 0 ||
        mdg_aw_get_u32(&r, &out->contact_active) != 0 ||
        mdg_aw_get_u32(&r, &reserved0) != 0 ||
        mdg_aw_get_u32(&r, &reserved1) != 0)
        return -1;
    if (version != MDG_ASYNC_PRESENCE_REQ_VERSION || reserved0 != 0u ||
        reserved1 != 0u)
        return -1;
    if (mdg_aw_get_str(&r, tmp, sizeof tmp) != 0 ||
        !canonical_bare(tmp))
        goto fail;
    out->sender_bare = dup_str(tmp);
    if (!out->sender_bare)
        goto fail;
    if (mdg_aw_get_str(&r, tmp, sizeof tmp) != 0 ||
        !canonical_bare(tmp))
        goto fail;
    out->contact_bare = dup_str(tmp);
    if (!out->contact_bare)
        goto fail;
    if (mdg_aw_get_str(&r, idbuf, sizeof idbuf) != 0)
        goto fail;
    if (idbuf[0] != '\0') {
        out->root_id = dup_str(idbuf);
        if (!out->root_id)
            goto fail;
    }
    if (!mdg_aw_reader_done(&r) || !req_fields_valid(out))
        goto fail;
    return 0;

fail:
    mdg_async_presence_request_free(out);
    return -1;
}

/* ---- response item/step codec ------------------------------------------ */

static int item_groups_valid(const xmp_roster_item *item)
{
    size_t i;
    size_t j;

    if (item->group_count > MDG_ROSTER_GROUPS_MAX)
        return 0;
    if (item->group_count > 0 && !item->groups)
        return 0;
    for (i = 0; i < item->group_count; i++) {
        size_t n;

        if (!item->groups[i])
            return 0;
        n = strlen(item->groups[i]);
        if (n == 0 || n > MDG_ROSTER_GROUP_MAX)
            return 0;
        for (j = 0; j < i; j++) {
            if (strcmp(item->groups[i], item->groups[j]) == 0)
                return 0;
        }
    }
    return 1;
}

static int item_valid(const xmp_roster_item *item)
{
    if (!item || !canonical_bare(item->jid))
        return 0;
    if (item->name && strlen(item->name) > MDG_ROSTER_NAME_MAX)
        return 0;
    if ((unsigned)item->subscription > (unsigned)XMP_ROSTER_BOTH)
        return 0;
    if (!item_groups_valid(item))
        return 0;
    return 1;
}

static int item_size(const xmp_roster_item *item, size_t *total, size_t cap)
{
    size_t i;

    if (!item_valid(item))
        return -1;
    if (size_str(item->jid, total, cap) != 0 ||
        size_str(item->name ? item->name : "", total, cap) != 0)
        return -1;
    if (add_size(total, 12u, cap) != 0) /* sub, ask, group_count */
        return -1;
    for (i = 0; i < item->group_count; i++) {
        if (size_str(item->groups[i], total, cap) != 0)
            return -1;
    }
    return 0;
}

static int item_pack(mdg_aw_writer *w, const xmp_roster_item *item)
{
    size_t i;

    if (mdg_aw_put_str(w, item->jid) != 0 ||
        mdg_aw_put_str(w, item->name ? item->name : "") != 0 ||
        mdg_aw_put_u32(w, (uint32_t)item->subscription) != 0 ||
        mdg_aw_put_u32(w, item->ask_subscribe ? 1u : 0u) != 0 ||
        mdg_aw_put_u32(w, (uint32_t)item->group_count) != 0)
        return -1;
    for (i = 0; i < item->group_count; i++) {
        if (mdg_aw_put_str(w, item->groups[i]) != 0)
            return -1;
    }
    return 0;
}

static int item_unpack(mdg_aw_reader *r, xmp_roster_item *item)
{
    char tmp[MDG_JID_MAX];
    uint32_t sub;
    uint32_t ask;
    uint32_t count;
    uint32_t i;

    memset(item, 0, sizeof *item);
    if (mdg_aw_get_str(r, tmp, sizeof tmp) != 0 || !canonical_bare(tmp))
        goto fail;
    item->jid = dup_str(tmp);
    if (!item->jid)
        goto fail;
    if (mdg_aw_get_str(r, tmp, sizeof tmp) != 0 ||
        strlen(tmp) > MDG_ROSTER_NAME_MAX)
        goto fail;
    if (tmp[0] != '\0') {
        item->name = dup_str(tmp);
        if (!item->name)
            goto fail;
    }
    if (mdg_aw_get_u32(r, &sub) != 0 || mdg_aw_get_u32(r, &ask) != 0 ||
        mdg_aw_get_u32(r, &count) != 0 || sub > (uint32_t)XMP_ROSTER_BOTH ||
        ask > 1u || count > MDG_ROSTER_GROUPS_MAX)
        goto fail;
    item->subscription = (xmp_roster_subscription)sub;
    item->ask_subscribe = ask != 0;
    if (count > 0) {
        item->groups = (char **)calloc(count, sizeof *item->groups);
        if (!item->groups)
            goto fail;
    }
    for (i = 0; i < count; i++) {
        size_t j;

        if (mdg_aw_get_str(r, tmp, sizeof tmp) != 0 || tmp[0] == '\0' ||
            strlen(tmp) > MDG_ROSTER_GROUP_MAX)
            goto fail;
        for (j = 0; j < item->group_count; j++) {
            if (strcmp(item->groups[j], tmp) == 0)
                goto fail;
        }
        item->groups[item->group_count] = dup_str(tmp);
        if (!item->groups[item->group_count])
            goto fail;
        item->group_count++;
    }
    return 0;

fail:
    xmp_roster_item_free(item);
    return -1;
}

static int step_size(const mdg_presence_remove_step *step, size_t *total,
                     size_t cap)
{
    if (add_size(total, 4u, cap) != 0) /* flags */
        return -1;
    if (step->vis || step->snapshot.jid) {
        if (item_size(&step->snapshot, total, cap) != 0)
            return -1;
    }
    return 0;
}

static int step_pack(mdg_aw_writer *w, const mdg_presence_remove_step *step)
{
    uint32_t flags = 0;

    if (step->ran)
        flags |= MDG_PRESENCE_ASYNC_STEP_RAN;
    if (step->delivered)
        flags |= MDG_PRESENCE_ASYNC_STEP_DELIVERED;
    if (step->vis)
        flags |= MDG_PRESENCE_ASYNC_STEP_VIS;
    if (step->pre_from)
        flags |= MDG_PRESENCE_ASYNC_STEP_PRE_FROM;
    if (step->snapshot.jid)
        flags |= MDG_PRESENCE_ASYNC_STEP_HAS_SNAPSHOT;
    if (step->snapshot.jid && !step->vis)
        return -1;
    if (mdg_aw_put_u32(w, flags) != 0)
        return -1;
    if (step->snapshot.jid &&
        item_pack(w, &step->snapshot) != 0)
        return -1;
    return 0;
}

static int step_unpack(mdg_aw_reader *r, mdg_presence_remove_step *step)
{
    uint32_t flags;

    memset(step, 0, sizeof *step);
    if (mdg_aw_get_u32(r, &flags) != 0 ||
        (flags & ~MDG_PRESENCE_ASYNC_STEP_ALL) != 0)
        return -1;
    step->ran = (flags & MDG_PRESENCE_ASYNC_STEP_RAN) ? 1 : 0;
    step->delivered =
        (flags & MDG_PRESENCE_ASYNC_STEP_DELIVERED) ? 1 : 0;
    step->vis = (flags & MDG_PRESENCE_ASYNC_STEP_VIS) ? 1 : 0;
    step->pre_from = (flags & MDG_PRESENCE_ASYNC_STEP_PRE_FROM) ? 1 : 0;
    if ((flags & MDG_PRESENCE_ASYNC_STEP_HAS_SNAPSHOT) != 0) {
        if (!step->vis || item_unpack(r, &step->snapshot) != 0)
            return -1;
    }
    return 0;
}

/* ---- response codec ---------------------------------------------------- */

void mdg_async_presence_response_free(mdg_async_presence_response *resp)
{
    size_t i;

    if (!resp)
        return;
    free(resp->contact_bare);
    xmp_roster_item_free(&resp->final_s);
    xmp_roster_item_free(&resp->final_c);
    for (i = 0; i < resp->step_count &&
                i < MDG_PRESENCE_REMOVE_STEPS; i++) {
        xmp_roster_item_free(&resp->steps[i].snapshot);
    }
    memset(resp, 0, sizeof *resp);
}

static int resp_flags_valid(uint32_t flags)
{
    return (flags & ~MDG_PRESENCE_ASYNC_FLAG_ALL) == 0;
}

static int resp_fields_valid(const mdg_async_presence_response *resp)
{
    if (!resp)
        return 0;
    if (resp->op < MDG_PRESENCE_OP_SELF_SUB ||
        resp->op > MDG_PRESENCE_OP_ROSTER_REMOVE)
        return 0;
    if (resp->outcome > (uint32_t)MDG_PRESENCE_TXN_STORE_ERROR)
        return 0;
    if (resp->kind > (uint32_t)MDG_SUB_UNSUBSCRIBED)
        return 0;
    if (!resp_flags_valid(resp->flags))
        return 0;
    if (resp->step_count > MDG_PRESENCE_REMOVE_STEPS)
        return 0;
    if (!canonical_bare(resp->contact_bare))
        return 0;
    if (resp->final_s_present && !item_valid(&resp->final_s))
        return 0;
    if (resp->final_c_present && !item_valid(&resp->final_c))
        return 0;
    if ((resp->flags & MDG_PRESENCE_ASYNC_FLAG_HAS_FINAL_S) != 0 &&
        !resp->final_s_present)
        return 0;
    if ((resp->flags & MDG_PRESENCE_ASYNC_FLAG_HAS_FINAL_C) != 0 &&
        !resp->final_c_present)
        return 0;
    if (resp->final_s_present &&
        !(resp->flags & MDG_PRESENCE_ASYNC_FLAG_HAS_FINAL_S))
        return 0;
    if (resp->final_c_present &&
        !(resp->flags & MDG_PRESENCE_ASYNC_FLAG_HAS_FINAL_C))
        return 0;
    for (size_t i = 0; i < resp->step_count; i++) {
        const mdg_presence_remove_step *s = &resp->steps[i];

        if ((s->snapshot.jid != NULL) != (s->vis != 0))
            return 0;
        if (s->snapshot.jid && !item_valid(&s->snapshot))
            return 0;
    }
    return 1;
}

size_t mdg_async_presence_response_size(
    const mdg_async_presence_response *resp)
{
    size_t total = 32u;
    size_t i;

    if (!resp_fields_valid(resp))
        return 0;
    if (size_str(resp->contact_bare, &total,
                 MDG_ASYNC_PRESENCE_RESPONSE_CAP) != 0)
        return 0;
    if (resp->final_s_present &&
        item_size(&resp->final_s, &total,
                  MDG_ASYNC_PRESENCE_RESPONSE_CAP) != 0)
        return 0;
    if (resp->final_c_present &&
        item_size(&resp->final_c, &total,
                  MDG_ASYNC_PRESENCE_RESPONSE_CAP) != 0)
        return 0;
    for (i = 0; i < resp->step_count; i++) {
        if (step_size(&resp->steps[i], &total,
                      MDG_ASYNC_PRESENCE_RESPONSE_CAP) != 0)
            return 0;
    }
    return total;
}

int mdg_async_presence_response_pack(void *buf, size_t cap,
                                     const mdg_async_presence_response *resp,
                                     size_t *out_len)
{
    mdg_aw_writer w;
    size_t need;
    size_t i;

    if (out_len)
        *out_len = 0;
    if (!buf)
        return -1;
    need = mdg_async_presence_response_size(resp);
    if (need == 0 || cap < need)
        return -1;
    mdg_aw_writer_init(&w, buf, cap);
    if (mdg_aw_put_u32(&w, MDG_ASYNC_PRESENCE_RESP_VERSION) != 0 ||
        mdg_aw_put_u32(&w, resp->op) != 0 ||
        mdg_aw_put_u32(&w, resp->outcome) != 0 ||
        mdg_aw_put_u32(&w, resp->kind) != 0 ||
        mdg_aw_put_u32(&w, resp->flags) != 0 ||
        mdg_aw_put_u32(&w, (uint32_t)resp->step_count) != 0 ||
        mdg_aw_put_u32(&w, 0) != 0 || mdg_aw_put_u32(&w, 0) != 0 ||
        mdg_aw_put_str(&w, resp->contact_bare) != 0)
        return -1;
    if (resp->final_s_present &&
        item_pack(&w, &resp->final_s) != 0)
        return -1;
    if (resp->final_c_present &&
        item_pack(&w, &resp->final_c) != 0)
        return -1;
    for (i = 0; i < resp->step_count; i++) {
        if (step_pack(&w, &resp->steps[i]) != 0)
            return -1;
    }
    if (mdg_aw_writer_overflow(&w) || mdg_aw_writer_len(&w) != need)
        return -1;
    if (out_len)
        *out_len = need;
    return 0;
}

int mdg_async_presence_response_unpack(const void *payload, size_t len,
                                       mdg_async_presence_response *out)
{
    mdg_aw_reader r;
    uint32_t version;
    uint32_t step_count;
    uint32_t reserved0;
    uint32_t reserved1;
    char tmp[MDG_JID_MAX];

    if (!out)
        return -1;
    memset(out, 0, sizeof *out);
    if (!payload || len < 32u)
        return -1;
    mdg_aw_reader_init(&r, payload, len);
    if (mdg_aw_get_u32(&r, &version) != 0 ||
        mdg_aw_get_u32(&r, &out->op) != 0 ||
        mdg_aw_get_u32(&r, &out->outcome) != 0 ||
        mdg_aw_get_u32(&r, &out->kind) != 0 ||
        mdg_aw_get_u32(&r, &out->flags) != 0 ||
        mdg_aw_get_u32(&r, &step_count) != 0 ||
        mdg_aw_get_u32(&r, &reserved0) != 0 ||
        mdg_aw_get_u32(&r, &reserved1) != 0)
        return -1;
    if (version != MDG_ASYNC_PRESENCE_RESP_VERSION || reserved0 != 0u ||
        reserved1 != 0u || step_count > MDG_PRESENCE_REMOVE_STEPS)
        return -1;
    if (mdg_aw_get_str(&r, tmp, sizeof tmp) != 0 ||
        !canonical_bare(tmp))
        goto fail;
    out->contact_bare = dup_str(tmp);
    if (!out->contact_bare)
        goto fail;
    if ((out->flags & MDG_PRESENCE_ASYNC_FLAG_HAS_FINAL_S) != 0) {
        if (item_unpack(&r, &out->final_s) != 0)
            goto fail;
        out->final_s_present = 1;
    }
    if ((out->flags & MDG_PRESENCE_ASYNC_FLAG_HAS_FINAL_C) != 0) {
        if (item_unpack(&r, &out->final_c) != 0)
            goto fail;
        out->final_c_present = 1;
    }
    for (uint32_t i = 0; i < step_count; i++) {
        if (step_unpack(&r, &out->steps[i]) != 0)
            goto fail;
        out->step_count = (size_t)i + 1u;
    }
    if (!mdg_aw_reader_done(&r) || !resp_fields_valid(out))
        goto fail;
    return 0;

fail:
    mdg_async_presence_response_free(out);
    return -1;
}

/* ---- response construction from transaction results ------------------- */

static void fill_self_response(mdg_async_presence_response *resp,
                               uint32_t op, uint32_t kind,
                               const char *contact_bare,
                               const mdg_presence_self_sub_result *res)
{
    memset(resp, 0, sizeof *resp);
    resp->op = op;
    resp->outcome = res->outcome;
    resp->kind = kind;
    resp->contact_bare = (char *)contact_bare;
    if (res->outcome == MDG_PRESENCE_TXN_OK && res->vis &&
        res->final_item.jid) {
        resp->flags |= MDG_PRESENCE_ASYNC_FLAG_VIS |
                       MDG_PRESENCE_ASYNC_FLAG_HAS_FINAL_S;
        resp->final_s_present = 1;
        resp->final_s = res->final_item; /* shallow; packed before free */
    }
}

static void fill_pair_response(mdg_async_presence_response *resp,
                               const char *contact_bare,
                               const mdg_presence_pair_sub_result *res)
{
    memset(resp, 0, sizeof *resp);
    resp->op = MDG_PRESENCE_OP_PAIR_SUB;
    resp->outcome = res->outcome;
    resp->kind = res->kind;
    resp->contact_bare = (char *)contact_bare;
    if (res->outcome != MDG_PRESENCE_TXN_OK)
        return;
    if (res->vis_s)
        resp->flags |= MDG_PRESENCE_ASYNC_FLAG_VIS_S;
    if (res->vis_c)
        resp->flags |= MDG_PRESENCE_ASYNC_FLAG_VIS_C;
    if (res->auto_approve)
        resp->flags |= MDG_PRESENCE_ASYNC_FLAG_AUTO_APPROVE;
    if (res->deliver)
        resp->flags |= MDG_PRESENCE_ASYNC_FLAG_DELIVER;
    if (res->sender_pre_from)
        resp->flags |= MDG_PRESENCE_ASYNC_FLAG_SENDER_PRE_FROM;
    if (res->contact_pre_from)
        resp->flags |= MDG_PRESENCE_ASYNC_FLAG_CONTACT_PRE_FROM;
    if (res->vis_s && res->final_s.jid) {
        resp->flags |= MDG_PRESENCE_ASYNC_FLAG_HAS_FINAL_S;
        resp->final_s_present = 1;
        resp->final_s = res->final_s;
    }
    if (res->vis_c && res->final_c.jid) {
        resp->flags |= MDG_PRESENCE_ASYNC_FLAG_HAS_FINAL_C;
        resp->final_c_present = 1;
        resp->final_c = res->final_c;
    }
}

static void fill_remove_response(mdg_async_presence_response *resp,
                                 const char *contact_bare,
                                 const mdg_presence_remove_result *res)
{
    size_t i;

    memset(resp, 0, sizeof *resp);
    resp->op = MDG_PRESENCE_OP_ROSTER_REMOVE;
    resp->outcome = res->outcome;
    resp->kind = 0;
    resp->contact_bare = (char *)contact_bare;
    if (res->outcome != MDG_PRESENCE_TXN_OK)
        return;
    if (res->contact_active)
        resp->flags |= MDG_PRESENCE_ASYNC_FLAG_CONTACT_ACTIVE;
    resp->final_s = res->final_sender;
    resp->final_c = res->final_contact;
    resp->final_s_present = res->final_sender.jid != NULL;
    resp->final_c_present = res->final_contact.jid != NULL;
    if (resp->final_s_present)
        resp->flags |= MDG_PRESENCE_ASYNC_FLAG_HAS_FINAL_S;
    if (resp->final_c_present)
        resp->flags |= MDG_PRESENCE_ASYNC_FLAG_HAS_FINAL_C;
    resp->step_count = MDG_PRESENCE_REMOVE_STEPS;
    for (i = 0; i < MDG_PRESENCE_REMOVE_STEPS; i++)
        resp->steps[i] = res->steps[i];
}

/* ---- async helpers ----------------------------------------------------- */

static void set_err(xmp_error *err, xmp_status code)
{
    if (err) {
        xmp_error_clear(err);
        err->code = code;
    }
}

static const char *raw_to_nonempty(const sp_node *root)
{
    const char *to = root ? mdg_sp_attr(root, "to") : NULL;

    return (to && to[0] != '\0') ? to : NULL;
}

static const char *error_id_of(const sp_node *root)
{
    const char *id = root ? mdg_sp_attr(root, "id") : NULL;

    return (id && id[0] != '\0') ? id : NULL;
}

static const char *error_from(const sp_node *root, const char *bare)
{
    const char *to = raw_to_nonempty(root);

    return to ? to : bare;
}

static int build_keys(const char *sender_bare, const char *contact_bare,
                      mdg_async_key keys[2])
{
    size_t n = 0;
    size_t len;

    if (!canonical_bare(sender_bare) || !canonical_bare(contact_bare))
        return -1;
    len = strlen(sender_bare);
    memset(&keys[n], 0, sizeof keys[n]);
    keys[n].kind = MDG_ASYNC_KEY_ACCOUNT;
    keys[n].len = (uint16_t)len;
    memcpy(keys[n].value, sender_bare, len + 1u);
    n++;
    if (strcmp(contact_bare, sender_bare) != 0) {
        len = strlen(contact_bare);
        memset(&keys[n], 0, sizeof keys[n]);
        keys[n].kind = MDG_ASYNC_KEY_ACCOUNT;
        keys[n].len = (uint16_t)len;
        memcpy(keys[n].value, contact_bare, len + 1u);
        n++;
    }
    return (int)n;
}

static void op_ctx_free(void *vp)
{
    free(vp);
}

static int emit_sync_presence_error(mdg_out *out, const mdg_session *sender,
                                    const sp_node *root, const char *err_type,
                                    const char *condition, const char *reason)
{
    sg_node *stanza = NULL;
    const char *from = error_from(root, sender->bare);

    mdg_log(MDG_LOG_INFO, MDG_PRESENCE_ASYNC_COMPONENT,
            "presence error %s for %s (%s)", condition, sender->full,
            reason);
    if (mdg_sg_presence_error(error_id_of(root), from, sender->full,
                              err_type, condition, &stanza) != MDG_SG_OK ||
        !stanza) {
        mdg_sg_free(stanza);
        return -1;
    }
    if (mdg_out_add(out, sender->conn, stanza) != 0) {
        mdg_sg_free(stanza);
        return -1;
    }
    return 0;
}

static int emit_sync_roster_error(mdg_out *out, const mdg_session *sender,
                                  const sp_node *root, const char *err_type,
                                  const char *condition, const char *reason)
{
    sg_node *stanza = NULL;

    mdg_log(MDG_LOG_INFO, MDG_PRESENCE_ASYNC_COMPONENT,
            "roster removal error %s for %s (%s)", condition, sender->full,
            reason);
    if (mdg_sg_iq_error(error_id_of(root), sender->bare, sender->full,
                        err_type, condition, root, &stanza) != MDG_SG_OK ||
        !stanza) {
        mdg_sg_free(stanza);
        return -1;
    }
    if (mdg_out_add(out, sender->conn, stanza) != 0) {
        mdg_sg_free(stanza);
        return -1;
    }
    return 0;
}

static int emit_async_error(mdg_async *a, const mdg_async_pending_view *p,
                            uint32_t op, const char *err_type,
                            const char *condition, const char *reason)
{
    mdg_out out;
    sg_node *stanza = NULL;
    int rc;

    memset(&out, 0, sizeof out);
    if (op == MDG_PRESENCE_OP_ROSTER_REMOVE) {
        mdg_log(MDG_LOG_INFO, MDG_PRESENCE_ASYNC_COMPONENT,
                "roster removal error %s for %s (%s)", condition, p->full,
                reason);
        if (mdg_sg_iq_error(error_id_of(p->root), p->bare, p->full,
                            err_type, condition, p->root, &stanza) !=
                MDG_SG_OK ||
            !stanza) {
            mdg_sg_free(stanza);
            return -1;
        }
    } else {
        const char *from = error_from(p->root, p->bare);

        mdg_log(MDG_LOG_INFO, MDG_PRESENCE_ASYNC_COMPONENT,
                "presence error %s for %s (%s)", condition, p->full,
                reason);
        if (mdg_sg_presence_error(error_id_of(p->root), from, p->full,
                                  err_type, condition, &stanza) !=
                MDG_SG_OK ||
            !stanza) {
            mdg_sg_free(stanza);
            return -1;
        }
    }
    rc = mdg_out_add(&out, (mdg_conn_token)(uintptr_t)p->conn, stanza);
    if (rc != 0) {
        mdg_sg_free(stanza);
        return -1;
    }
    mdg_async_deliver_out(a, &out);
    mdg_out_free(&out);
    return 0;
}

static int submit_op(mdg_async *a, mdg_conn_id conn,
                     const mdg_session *sender, const sp_node *root,
                     uint32_t op, uint32_t kind, uint32_t contact_active,
                     const char *contact_bare, mdg_out *sync_out,
                     int *submitted)
{
    mdg_async_presence_request req;
    mdg_presence_async_ctx *ctx = NULL;
    mdg_async_key keys[2];
    int key_count;
    unsigned char *payload = NULL;
    size_t need;
    size_t payload_len = 0;
    mdg_async_submit_rc rc;

    memset(&req, 0, sizeof req);
    req.op = op;
    req.kind = kind;
    req.contact_active = contact_active;
    req.sender_bare = dup_str(sender->bare);
    req.contact_bare = dup_str(contact_bare);
    req.root_id = error_id_of(root) ? dup_str(error_id_of(root)) : NULL;
    if (!req.sender_bare || !req.contact_bare ||
        (error_id_of(root) && !req.root_id))
        goto oom;
    need = mdg_async_presence_request_size(&req);
    if (need == 0 || need > MDG_ASYNC_PRESENCE_REQUEST_CAP)
        goto submit_fail;
    payload = (unsigned char *)malloc(need);
    if (!payload)
        goto oom;
    if (mdg_async_presence_request_pack(payload, need, &req,
                                        &payload_len) != 0 ||
        payload_len != need)
        goto submit_fail;
    ctx = (mdg_presence_async_ctx *)calloc(1, sizeof *ctx);
    if (!ctx)
        goto oom;
    ctx->op = op;
    ctx->kind = kind;
    memcpy(ctx->contact_bare, contact_bare, strlen(contact_bare) + 1u);
    key_count = build_keys(sender->bare, contact_bare, keys);
    if (key_count < 0)
        goto submit_fail;
    rc = mdg_async_submit_write(
        a, MDG_ASYNC_KIND_PRESENCE_SUB, conn, sender->serial, sender->bare,
        sender->full, root, keys, (size_t)key_count, ctx, op_ctx_free,
        payload, payload_len);
    free(payload);
    mdg_async_presence_request_free(&req);
    if (rc == MDG_ASYNC_SUBMIT_OK) {
        *submitted = 1;
        return 1;
    }
    op_ctx_free(ctx);
    mdg_log(MDG_LOG_ERROR, MDG_PRESENCE_ASYNC_COMPONENT,
            "presence write async submit failed for %s (status %d)",
            sender->bare, (int)rc);
    if (op == MDG_PRESENCE_OP_ROSTER_REMOVE)
        (void)emit_sync_roster_error(sync_out, sender, root, "wait",
                                     "internal-server-error",
                                     "roster removal write failed");
    else
        (void)emit_sync_presence_error(sync_out, sender, root, "wait",
                                       "internal-server-error",
                                       "presence write failed");
    return 1;

submit_fail:
    free(payload);
    op_ctx_free(ctx);
    mdg_async_presence_request_free(&req);
    if (op == MDG_PRESENCE_OP_ROSTER_REMOVE)
        (void)emit_sync_roster_error(sync_out, sender, root, "wait",
                                     "internal-server-error",
                                     "roster removal write failed");
    else
        (void)emit_sync_presence_error(sync_out, sender, root, "wait",
                                       "internal-server-error",
                                       "presence write failed");
    return 1;

oom:
    free(payload);
    op_ctx_free(ctx);
    mdg_async_presence_request_free(&req);
    return -1;
}

int mdg_presence_async_handle(mdg_async *a, mdg_conn_id conn,
                              const mdg_session *sender, const sp_node *root,
                              mdg_out *sync_out, int *submitted)
{
    mdg_presence *p;
    mdg_presence_async_prep prep;

    if (!sync_out)
        return -1;
    memset(sync_out, 0, sizeof *sync_out);
    if (submitted)
        *submitted = 0;
    if (!submitted || !a || conn == MDG_WM_CONN_NONE || !sender || !root)
        return -1;
    p = (mdg_presence *)mdg_async_presence(a);
    if (!p)
        return 0;
    if (!mdg_presence_prepare_async(p, sender, root, &prep))
        return 0;
    return submit_op(a, conn, sender, root, prep.op, prep.kind, 0,
                     prep.contact_bare, sync_out, submitted);
}

int mdg_roster_async_remove(mdg_async *a, mdg_conn_id conn,
                            const mdg_session *sender, const sp_node *root,
                            const char *contact, mdg_out *sync_out,
                            int *submitted)
{
    mdg_presence *p;
    mdg_roster *roster;
    int active = 0;

    if (!sync_out)
        return -1;
    memset(sync_out, 0, sizeof *sync_out);
    if (submitted)
        *submitted = 0;
    if (!submitted || !a || conn == MDG_WM_CONN_NONE || !sender || !root ||
        !contact)
        return -1;
    if (!canonical_bare(contact))
        return 0;
    roster = (mdg_roster *)mdg_async_roster(a);
    if (!roster)
        return 0;
    p = (mdg_presence *)mdg_async_presence(a);
    if (p) {
        if (mdg_presence_remove_contact_active(p, sender->bare, contact,
                                               &active) != 0) {
            (void)emit_sync_roster_error(sync_out, sender, root, "wait",
                                         "internal-server-error",
                                         "roster removal account check failed");
            return 1;
        }
    }
    return submit_op(a, conn, sender, root, MDG_PRESENCE_OP_ROSTER_REMOVE, 0,
                     (uint32_t)active, contact, sync_out, submitted);
}

/* ---- descriptor exec / continuation / timeout -------------------------- */

static xmp_status presence_exec(void *exec_ctx,
                                const xmp_async_request_view *req,
                                xmp_txn *tx, xmp_async_response *resp,
                                xmp_error *err)
{
    mdg_async_presence_request rq;
    mdg_async_presence_response out;
    mdg_presence_self_sub_result self;
    mdg_presence_pair_sub_result pair;
    mdg_presence_remove_result rem;
    int outcome = MDG_PRESENCE_TXN_STORE_ERROR;
    const char *gate_op;
    size_t need;
    void *dst;
    size_t out_len = 0;

    (void)exec_ctx;
    memset(&rq, 0, sizeof rq);
    memset(&out, 0, sizeof out);
    memset(&self, 0, sizeof self);
    memset(&pair, 0, sizeof pair);
    memset(&rem, 0, sizeof rem);
    if (!req || !tx || !resp || req->op != XMP_ASYNC_OP_WRITE ||
        !req->payload || req->payload_len > MDG_ASYNC_PRESENCE_REQUEST_CAP ||
        mdg_async_presence_request_unpack(req->payload, req->payload_len,
                                          &rq) != 0) {
        set_err(err, XMP_INVALID_ARGUMENT);
        mdg_async_presence_request_free(&rq);
        return XMP_INVALID_ARGUMENT;
    }
    gate_op = rq.op == MDG_PRESENCE_OP_ROSTER_REMOVE ? "roster_remove"
                                                     : "presence_sub";
#ifdef MDG_TEST_HOOKS
    if (mdg_async_test_gate_op(gate_op) != 0) {
        mdg_async_presence_request_free(&rq);
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
#endif
    switch ((int)rq.op) {
    case MDG_PRESENCE_OP_SELF_SUB:
        outcome = mdg_presence_self_sub_txn(tx, rq.sender_bare,
                                            rq.contact_bare,
                                            (mdg_sub_kind)rq.kind, &self,
                                            err);
        fill_self_response(&out, rq.op, rq.kind, rq.contact_bare, &self);
        break;
    case MDG_PRESENCE_OP_PAIR_SUB:
        outcome = mdg_presence_pair_sub_txn(tx, rq.sender_bare,
                                            rq.contact_bare,
                                            (mdg_sub_kind)rq.kind, &pair,
                                            err);
        fill_pair_response(&out, rq.contact_bare, &pair);
        break;
    case MDG_PRESENCE_OP_DENIED_PROBE:
        outcome = mdg_presence_denied_probe_txn(tx, rq.sender_bare,
                                                rq.contact_bare, &self, err);
        fill_self_response(&out, rq.op, 0, rq.contact_bare, &self);
        break;
    case MDG_PRESENCE_OP_ROSTER_REMOVE:
        outcome = mdg_presence_remove_tx_prechecked(
            tx, (int)rq.contact_active, rq.sender_bare, rq.contact_bare,
            &rem, err);
        fill_remove_response(&out, rq.contact_bare, &rem);
        break;
    default:
        set_err(err, XMP_INVALID_ARGUMENT);
        mdg_async_presence_request_free(&rq);
        return XMP_INVALID_ARGUMENT;
    }
    need = mdg_async_presence_response_size(&out);
    if ((need == 0 || need > req->response_cap) &&
        outcome != MDG_PRESENCE_TXN_OK) {
        /* Header-only outcome marker for error/rollback responses. */
        memset(&out, 0, sizeof out);
        out.op = rq.op;
        out.outcome = (uint32_t)outcome;
        out.kind = rq.kind;
        out.contact_bare = rq.contact_bare;
        need = mdg_async_presence_response_size(&out);
    }
    if (need == 0 || need > req->response_cap) {
        mdg_presence_self_sub_result_free(&self);
        mdg_presence_pair_sub_result_free(&pair);
        mdg_presence_remove_result_free(&rem);
        mdg_async_presence_request_free(&rq);
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
    dst = xmp_async_response_alloc_payload(resp, need);
    if (!dst) {
        mdg_presence_self_sub_result_free(&self);
        mdg_presence_pair_sub_result_free(&pair);
        mdg_presence_remove_result_free(&rem);
        mdg_async_presence_request_free(&rq);
        set_err(err, XMP_NO_MEMORY);
        return XMP_NO_MEMORY;
    }
    if (mdg_async_presence_response_pack(dst, need, &out, &out_len) != 0 ||
        out_len != need) {
        mdg_presence_self_sub_result_free(&self);
        mdg_presence_pair_sub_result_free(&pair);
        mdg_presence_remove_result_free(&rem);
        mdg_async_presence_request_free(&rq);
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
    mdg_presence_self_sub_result_free(&self);
    mdg_presence_pair_sub_result_free(&pair);
    mdg_presence_remove_result_free(&rem);
    mdg_async_presence_request_free(&rq);
    if (outcome != MDG_PRESENCE_TXN_OK &&
        outcome != MDG_PRESENCE_TXN_NOOP) {
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
    return XMP_OK;
}

static void filter_stale_token(mdg_out *out, mdg_conn_token stale)
{
    size_t i;
    size_t n = 0;

    if (!out || !out->items || stale == MDG_CONN_TOKEN_NONE)
        return;
    for (i = 0; i < out->count; i++) {
        if (out->items[i].conn == stale) {
            if (out->mode == MDG_OUT_HEAP)
                mdg_sg_free(out->items[i].stanza);
            continue;
        }
        if (n != i)
            out->items[n] = out->items[i];
        n++;
    }
    out->count = n;
}

static int build_success_output(mdg_async *a,
                                const mdg_async_pending_view *p,
                                const mdg_async_presence_response *resp,
                                mdg_out *out)
{
    mdg_presence *pr = (mdg_presence *)mdg_async_presence(a);
    mdg_roster *roster = (mdg_roster *)mdg_async_roster(a);
    const char *contact = resp->contact_bare;

    if (resp->op == MDG_PRESENCE_OP_SELF_SUB) {
        mdg_presence_self_sub_result sr;

        memset(&sr, 0, sizeof sr);
        sr.outcome = resp->outcome;
        sr.vis = (resp->flags & MDG_PRESENCE_ASYNC_FLAG_VIS) ? 1 : 0;
        if (resp->final_s_present)
            sr.final_item = resp->final_s;
        return mdg_presence_self_sub_output(roster, p->bare, &sr, out);
    }
    if (resp->op == MDG_PRESENCE_OP_DENIED_PROBE) {
        mdg_presence_self_sub_result sr;

        memset(&sr, 0, sizeof sr);
        sr.outcome = resp->outcome;
        sr.vis = (resp->flags & MDG_PRESENCE_ASYNC_FLAG_VIS) ? 1 : 0;
        if (resp->final_s_present)
            sr.final_item = resp->final_s;
        return mdg_presence_denied_probe_output(pr, roster, p->bare, contact,
                                                p->root, &sr, out);
    }
    if (resp->op == MDG_PRESENCE_OP_PAIR_SUB) {
        mdg_presence_pair_sub_result pair;

        memset(&pair, 0, sizeof pair);
        pair.outcome = resp->outcome;
        pair.kind = resp->kind;
        pair.auto_approve =
            (resp->flags & MDG_PRESENCE_ASYNC_FLAG_AUTO_APPROVE) ? 1 : 0;
        pair.vis_s = (resp->flags & MDG_PRESENCE_ASYNC_FLAG_VIS_S) ? 1 : 0;
        pair.vis_c = (resp->flags & MDG_PRESENCE_ASYNC_FLAG_VIS_C) ? 1 : 0;
        pair.deliver =
            (resp->flags & MDG_PRESENCE_ASYNC_FLAG_DELIVER) ? 1 : 0;
        pair.sender_pre_from =
            (resp->flags & MDG_PRESENCE_ASYNC_FLAG_SENDER_PRE_FROM) ? 1 : 0;
        pair.contact_pre_from =
            (resp->flags & MDG_PRESENCE_ASYNC_FLAG_CONTACT_PRE_FROM) ? 1 : 0;
        if (resp->final_s_present)
            pair.final_s = resp->final_s;
        if (resp->final_c_present)
            pair.final_c = resp->final_c;
        return mdg_presence_pair_sub_output(pr, roster, p->bare, contact,
                                            p->root, &pair, out);
    }
    if (resp->op == MDG_PRESENCE_OP_ROSTER_REMOVE) {
        mdg_presence_remove_result rem;

        memset(&rem, 0, sizeof rem);
        rem.outcome = resp->outcome;
        rem.contact_active =
            (resp->flags & MDG_PRESENCE_ASYNC_FLAG_CONTACT_ACTIVE) ? 1 : 0;
        if (resp->final_s_present)
            rem.final_sender = resp->final_s;
        if (resp->final_c_present)
            rem.final_contact = resp->final_c;
        for (size_t i = 0; i < MDG_PRESENCE_REMOVE_STEPS; i++)
            rem.steps[i] = resp->steps[i];
        return mdg_presence_remove_output(
            pr, roster, p->bare, p->full, contact, p->root,
            (mdg_conn_token)(uintptr_t)p->conn, &rem, out);
    }
    return -1;
}

static int presence_continue(mdg_async *a,
                             const mdg_async_pending_view *p,
                             xmp_status status, const xmp_error *err,
                             const void *payload, size_t len,
                             int reply_allowed)
{
    mdg_async_presence_response resp;
    mdg_presence_async_ctx *ctx = (mdg_presence_async_ctx *)p->op_ctx;
    int decoded = 0;
    uint32_t op = ctx ? ctx->op : 0;

    (void)err;
    memset(&resp, 0, sizeof resp);
    if (payload && len > 0 &&
        mdg_async_presence_response_unpack(payload, len, &resp) == 0) {
        decoded = 1;
        op = resp.op;
    }
    if (!reply_allowed) {
        mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_ASYNC_COMPONENT,
                "presence write completion suppressed for %s", p->full);
        if (status == XMP_OK && decoded &&
            resp.outcome == MDG_PRESENCE_TXN_OK) {
            mdg_out out;

            memset(&out, 0, sizeof out);
            if (build_success_output(a, p, &resp, &out) == 0) {
                filter_stale_token(&out, (mdg_conn_token)(uintptr_t)p->conn);
                if (out.count > 0)
                    mdg_async_deliver_out(a, &out);
            }
            mdg_out_free(&out);
        }
        if (decoded)
            mdg_async_presence_response_free(&resp);
        return 0;
    }
    if (status == XMP_OK && decoded &&
        resp.outcome == MDG_PRESENCE_TXN_NOOP) {
        mdg_async_presence_response_free(&resp);
        return 0;
    }
    if (status == XMP_OK && decoded &&
        resp.outcome == MDG_PRESENCE_TXN_OK) {
        mdg_out out;
        int rc;

        memset(&out, 0, sizeof out);
        rc = build_success_output(a, p, &resp, &out);
        if (rc != 0) {
            mdg_out_free(&out);
            mdg_log(MDG_LOG_ERROR, MDG_PRESENCE_ASYNC_COMPONENT,
                    "cannot build async presence output for %s", p->full);
            mdg_async_presence_response_free(&resp);
            return -1;
        }
        if (out.count > 0)
            mdg_async_deliver_out(a, &out);
        mdg_out_free(&out);
        mdg_async_presence_response_free(&resp);
        return 0;
    }
    {
        const char *err_type = "wait";
        const char *condition = "internal-server-error";
        const char *reason = "presence write failed";

        if (decoded && resp.outcome == MDG_PRESENCE_TXN_BUDGET) {
            if (op == MDG_PRESENCE_OP_ROSTER_REMOVE) {
                reason = "roster removal side effects exceed budget";
            } else {
                err_type = "cancel";
                condition = "resource-constraint";
                reason = "presence budget exceeded";
            }
        } else if (decoded &&
                   resp.outcome == MDG_PRESENCE_TXN_ITEM_NOT_FOUND) {
            err_type = "cancel";
            condition = "item-not-found";
            reason = "roster item absent";
        } else if (!decoded) {
            reason = "presence response invalid";
        } else if (decoded &&
                   resp.outcome == MDG_PRESENCE_TXN_STORE_ERROR) {
            reason = "presence store failed";
        }
        mdg_log(MDG_LOG_ERROR, MDG_PRESENCE_ASYNC_COMPONENT,
                "async presence write failed (status %d outcome %u) for %s",
                (int)status, decoded ? (unsigned)resp.outcome : 0u, p->full);
        (void)emit_async_error(a, p, op, err_type, condition, reason);
    }
    if (decoded)
        mdg_async_presence_response_free(&resp);
    return 0;
}

static void presence_timeout(mdg_async *a,
                             const mdg_async_pending_view *p)
{
    mdg_presence_async_ctx *ctx = (mdg_presence_async_ctx *)p->op_ctx;
    uint32_t op = ctx ? ctx->op : 0;

    if (p->detached) {
        mdg_log(MDG_LOG_DEBUG, MDG_PRESENCE_ASYNC_COMPONENT,
                "presence write timeout suppressed for detached %s", p->full);
        return;
    }
    mdg_log(MDG_LOG_ERROR, MDG_PRESENCE_ASYNC_COMPONENT,
            "async presence write timed out for %s", p->full);
    (void)emit_async_error(a, p, op, "wait", "internal-server-error",
                           "presence write timed out");
}

const mdg_async_op_desc mdg_async_desc_presence_sub = {
    .kind = MDG_ASYNC_KIND_PRESENCE_SUB,
    .service_op = XMP_ASYNC_OP_WRITE,
    .request_cap = MDG_ASYNC_PRESENCE_REQUEST_CAP,
    .response_cap = MDG_ASYNC_PRESENCE_RESPONSE_CAP,
    .timeout_enabled = 1,
    .exec = presence_exec,
    .continue_completion = presence_continue,
    .on_timeout = presence_timeout
};
