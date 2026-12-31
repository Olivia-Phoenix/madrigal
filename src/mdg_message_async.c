#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "mdg_message_async.h"

#include "mdg_async.h"
#include "mdg_async_wire.h"
#include "mdg_jid.h"
#include "mdg_log.h"
#include "mdg_stanza.h"
#include "xmpp_platform.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MDG_MESSAGE_ASYNC_COMPONENT "mdg_message_async"

static void set_err(xmp_error *err, xmp_status code)
{
    if (err) {
        xmp_error_clear(err);
        err->code = code;
    }
}

static int canonical_bare(const char *s)
{
    mdg_jid j;

    return s && mdg_jid_parse(s, &j) == MDG_JID_OK && j.has_localpart &&
           !j.has_resource && strcmp(j.bare, s) == 0;
}

static int canonical_full(const char *s)
{
    mdg_jid j;

    return s && mdg_jid_parse(s, &j) == MDG_JID_OK && j.has_resource &&
           strcmp(j.full, s) == 0;
}

static int canonical_bare_or_full(const char *s)
{
    mdg_jid j;

    if (!s || mdg_jid_parse(s, &j) != MDG_JID_OK || !j.has_localpart) {
        return 0;
    }
    if (strcmp(j.bare, s) == 0) {
        return 1;
    }
    return j.has_resource && strcmp(j.full, s) == 0;
}

static int size_add(size_t *total, size_t n)
{
    if (*total > SIZE_MAX - n) {
        return -1;
    }
    *total += n;
    return 0;
}

static int size_str(const char *s, size_t *total)
{
    size_t n;

    if (!s) {
        return -1;
    }
    n = strlen(s);
    if (n > UINT32_MAX || size_add(total, 4u + n) != 0) {
        return -1;
    }
    return 0;
}

static int size_bytes(const void *data, size_t n, size_t *total)
{
    if ((n > 0 && !data) || n > UINT32_MAX ||
        size_add(total, 4u + n) != 0) {
        return -1;
    }
    return 0;
}

static char *get_alloc_str(mdg_aw_reader *r)
{
    size_t avail;
    char *buf;

    if (!r || r->pos > r->len) {
        return NULL;
    }
    avail = r->len - r->pos;
    if (avail < 4u) {
        return NULL;
    }
    buf = (char *)malloc(avail + 1u);
    if (!buf) {
        return NULL;
    }
    if (mdg_aw_get_str(r, buf, avail + 1u) != 0) {
        free(buf);
        return NULL;
    }
    return buf;
}

/* On success sets *len_out to the decoded length (0 with NULL return for a
 * valid empty byte string); on error leaves *len_out = SIZE_MAX. */
static unsigned char *get_alloc_bytes(mdg_aw_reader *r, size_t *len_out)
{
    size_t avail;
    unsigned char *buf;
    size_t got = 0;

    *len_out = SIZE_MAX;
    if (!r || r->pos > r->len) {
        return NULL;
    }
    avail = r->len - r->pos;
    if (avail < 4u) {
        return NULL;
    }
    buf = (unsigned char *)malloc(avail);
    if (!buf) {
        return NULL;
    }
    if (mdg_aw_get_bytes(r, buf, avail, &got) != 0) {
        free(buf);
        return NULL;
    }
    *len_out = got;
    if (got == 0) {
        free(buf);
        return NULL;
    }
    return buf;
}

/* ---- archive request codec --------------------------------------------- */

static int archive_req_valid(const mdg_async_message_request *req)
{
    size_t total = 0;
    size_t body_len;

    if (!req || !canonical_bare(req->sender_bare) ||
        !canonical_full(req->sender_full) ||
        !canonical_bare_or_full(req->canonical_to) ||
        !canonical_bare(req->target_bare) || req->msg_type > 1u ||
        req->has_resource > 1u || req->offline > 1u || req->ts < 0 ||
        !req->stanza || req->stanza_len == 0 ||
        req->stanza_len > MDG_MESSAGE_XML_MAX) {
        return 0;
    }
    body_len = req->body ? strlen(req->body) : 0;
    if (body_len > MDG_MESSAGE_XML_MAX) {
        return 0;
    }
    total = 32u;
    if (size_str(req->sender_bare, &total) != 0 ||
        size_str(req->sender_full, &total) != 0 ||
        size_str(req->canonical_to, &total) != 0 ||
        size_str(req->target_bare, &total) != 0 ||
        size_str(req->body ? req->body : "", &total) != 0 ||
        size_bytes(req->stanza, req->stanza_len, &total) != 0) {
        return 0;
    }
    if (total > MDG_ASYNC_MESSAGE_REQUEST_CAP) {
        return 0;
    }
    return 1;
}

void mdg_async_message_request_free(mdg_async_message_request *req)
{
    if (!req) {
        return;
    }
    free(req->sender_bare);
    free(req->sender_full);
    free(req->canonical_to);
    free(req->target_bare);
    free(req->body);
    free(req->stanza);
    memset(req, 0, sizeof *req);
}

size_t mdg_async_message_request_size(const mdg_async_message_request *req)
{
    size_t total = 0;

    if (!archive_req_valid(req)) {
        return 0;
    }
    total = 32u;
    if (size_str(req->sender_bare, &total) != 0 ||
        size_str(req->sender_full, &total) != 0 ||
        size_str(req->canonical_to, &total) != 0 ||
        size_str(req->target_bare, &total) != 0 ||
        size_str(req->body ? req->body : "", &total) != 0 ||
        size_bytes(req->stanza, req->stanza_len, &total) != 0) {
        return 0;
    }
    return total;
}

int mdg_async_message_request_pack(void *buf, size_t cap,
                                   const mdg_async_message_request *req,
                                   size_t *out_len)
{
    mdg_aw_writer w;
    size_t need;

    if (out_len) {
        *out_len = 0;
    }
    if (!buf) {
        return -1;
    }
    need = mdg_async_message_request_size(req);
    if (need == 0 || cap < need) {
        return -1;
    }
    mdg_aw_writer_init(&w, buf, cap);
    if (mdg_aw_put_u32(&w, MDG_ASYNC_MESSAGE_ARCHIVE_REQ_VERSION) != 0 ||
        mdg_aw_put_u32(&w, req->msg_type) != 0 ||
        mdg_aw_put_u32(&w, req->has_resource) != 0 ||
        mdg_aw_put_u32(&w, req->offline) != 0 ||
        mdg_aw_put_u32(&w, 0) != 0 || mdg_aw_put_u32(&w, 0) != 0 ||
        mdg_aw_put_u64(&w, (uint64_t)req->ts) != 0 ||
        mdg_aw_put_str(&w, req->sender_bare) != 0 ||
        mdg_aw_put_str(&w, req->sender_full) != 0 ||
        mdg_aw_put_str(&w, req->canonical_to) != 0 ||
        mdg_aw_put_str(&w, req->target_bare) != 0 ||
        mdg_aw_put_str(&w, req->body ? req->body : "") != 0 ||
        mdg_aw_put_bytes(&w, req->stanza, req->stanza_len) != 0 ||
        mdg_aw_writer_overflow(&w) || mdg_aw_writer_len(&w) != need) {
        return -1;
    }
    if (out_len) {
        *out_len = need;
    }
    return 0;
}

int mdg_async_message_request_unpack(const void *payload, size_t len,
                                     mdg_async_message_request *out)
{
    mdg_aw_reader r;
    uint32_t version;
    uint32_t reserved0;
    uint32_t reserved1;
    uint64_t ts;
    size_t extracted = SIZE_MAX;

    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof *out);
    if (!payload || len < 32u) {
        return -1;
    }
    mdg_aw_reader_init(&r, payload, len);
    if (mdg_aw_get_u32(&r, &version) != 0 ||
        mdg_aw_get_u32(&r, &out->msg_type) != 0 ||
        mdg_aw_get_u32(&r, &out->has_resource) != 0 ||
        mdg_aw_get_u32(&r, &out->offline) != 0 ||
        mdg_aw_get_u32(&r, &reserved0) != 0 ||
        mdg_aw_get_u32(&r, &reserved1) != 0 ||
        mdg_aw_get_u64(&r, &ts) != 0) {
        goto fail;
    }
    if (version != MDG_ASYNC_MESSAGE_ARCHIVE_REQ_VERSION ||
        reserved0 != 0u || reserved1 != 0u || ts > (uint64_t)INT64_MAX) {
        goto fail;
    }
    out->ts = (int64_t)ts;
    out->sender_bare = get_alloc_str(&r);
    if (!out->sender_bare)
        goto fail;
    out->sender_full = get_alloc_str(&r);
    if (!out->sender_full)
        goto fail;
    out->canonical_to = get_alloc_str(&r);
    if (!out->canonical_to)
        goto fail;
    out->target_bare = get_alloc_str(&r);
    if (!out->target_bare)
        goto fail;
    {
        char *body = get_alloc_str(&r);

        if (!body)
            goto fail;
        if (body[0] == '\0') {
            free(body);
            out->body = NULL;
        } else {
            out->body = body;
        }
    }
    out->stanza = get_alloc_bytes(&r, &extracted);
    if (!out->stanza || extracted == 0 || extracted == SIZE_MAX)
        goto fail;
    out->stanza_len = extracted;
    if (!mdg_aw_reader_done(&r) || !archive_req_valid(out))
        goto fail;
    return 0;

fail:
    mdg_async_message_request_free(out);
    return -1;
}

/* ---- archive response codec -------------------------------------------- */

static int archive_resp_valid(const mdg_async_message_response *resp)
{
    size_t sl;
    size_t rl;

    if (!resp || resp->outcome > MDG_MESSAGE_ARCHIVE_STORE_ERROR ||
        (resp->flags & ~MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_ALL) != 0u) {
        return 0;
    }
    sl = strlen(resp->sender_uid);
    rl = strlen(resp->recipient_uid);
    if (sl >= XMP_UID_BUF || rl >= XMP_UID_BUF) {
        return 0;
    }
    if (resp->outcome != MDG_MESSAGE_ARCHIVE_OK) {
        return resp->flags == 0u && sl == 0 && rl == 0;
    }
    if ((resp->flags & MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_WRITE_SENDER) != 0u) {
        if (sl == 0)
            return 0;
    } else if (sl != 0) {
        return 0;
    }
    if ((resp->flags & MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_WRITE_RECIPIENT) != 0u) {
        if (rl == 0)
            return 0;
    } else if (rl != 0) {
        return 0;
    }
    if ((resp->flags & MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_RECIPIENT_VISIBLE) !=
            0u &&
        (resp->flags & MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_WRITE_RECIPIENT) == 0u) {
        return 0;
    }
    if ((resp->flags & MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_HIDDEN_OFFLINE) != 0u &&
        ((resp->flags & MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_WRITE_RECIPIENT) == 0u ||
         (resp->flags & MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_RECIPIENT_VISIBLE) !=
             0u)) {
        return 0;
    }
    return 1;
}

size_t mdg_async_message_response_size(const mdg_async_message_response *resp)
{
    size_t total = 16u;

    if (!archive_resp_valid(resp)) {
        return 0;
    }
    if (size_str(resp->sender_uid, &total) != 0 ||
        size_str(resp->recipient_uid, &total) != 0) {
        return 0;
    }
    return total;
}

int mdg_async_message_response_pack(void *buf, size_t cap,
                                    const mdg_async_message_response *resp,
                                    size_t *out_len)
{
    mdg_aw_writer w;
    size_t need;

    if (out_len) {
        *out_len = 0;
    }
    if (!buf) {
        return -1;
    }
    need = mdg_async_message_response_size(resp);
    if (need == 0 || cap < need) {
        return -1;
    }
    mdg_aw_writer_init(&w, buf, cap);
    if (mdg_aw_put_u32(&w, MDG_ASYNC_MESSAGE_ARCHIVE_RESP_VERSION) != 0 ||
        mdg_aw_put_u32(&w, resp->outcome) != 0 ||
        mdg_aw_put_u32(&w, resp->flags) != 0 ||
        mdg_aw_put_u32(&w, 0) != 0 ||
        mdg_aw_put_str(&w, resp->sender_uid) != 0 ||
        mdg_aw_put_str(&w, resp->recipient_uid) != 0 ||
        mdg_aw_writer_overflow(&w) || mdg_aw_writer_len(&w) != need) {
        return -1;
    }
    if (out_len) {
        *out_len = need;
    }
    return 0;
}

int mdg_async_message_response_unpack(const void *payload, size_t len,
                                      mdg_async_message_response *out)
{
    mdg_aw_reader r;
    uint32_t version;
    uint32_t reserved;

    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof *out);
    if (!payload || len < 16u) {
        return -1;
    }
    mdg_aw_reader_init(&r, payload, len);
    if (mdg_aw_get_u32(&r, &version) != 0 ||
        mdg_aw_get_u32(&r, &out->outcome) != 0 ||
        mdg_aw_get_u32(&r, &out->flags) != 0 ||
        mdg_aw_get_u32(&r, &reserved) != 0 ||
        mdg_aw_get_str(&r, out->sender_uid, sizeof out->sender_uid) != 0 ||
        mdg_aw_get_str(&r, out->recipient_uid, sizeof out->recipient_uid) !=
            0) {
        return -1;
    }
    if (version != MDG_ASYNC_MESSAGE_ARCHIVE_RESP_VERSION ||
        reserved != 0u || !mdg_aw_reader_done(&r) ||
        !archive_resp_valid(out)) {
        return -1;
    }
    return 0;
}

/* ---- offline request codec --------------------------------------------- */

static int offline_req_valid(const mdg_async_message_offline_request *req)
{
    size_t total = 16u;

    if (!req || !canonical_bare(req->owner_bare) || req->max_items == 0u ||
        req->max_items > (uint32_t)XMP_MAX_PAGE || req->max_bytes == 0u) {
        return 0;
    }
    if (size_str(req->owner_bare, &total) != 0 ||
        total > MDG_ASYNC_MESSAGE_OFFLINE_REQUEST_CAP) {
        return 0;
    }
    return 1;
}

void mdg_async_message_offline_request_free(
    mdg_async_message_offline_request *req)
{
    if (!req) {
        return;
    }
    free(req->owner_bare);
    memset(req, 0, sizeof *req);
}

size_t mdg_async_message_offline_request_size(
    const mdg_async_message_offline_request *req)
{
    size_t total = 16u;

    if (!offline_req_valid(req)) {
        return 0;
    }
    if (size_str(req->owner_bare, &total) != 0) {
        return 0;
    }
    return total;
}

int mdg_async_message_offline_request_pack(
    void *buf, size_t cap, const mdg_async_message_offline_request *req,
    size_t *out_len)
{
    mdg_aw_writer w;
    size_t need;

    if (out_len) {
        *out_len = 0;
    }
    if (!buf) {
        return -1;
    }
    need = mdg_async_message_offline_request_size(req);
    if (need == 0 || cap < need) {
        return -1;
    }
    mdg_aw_writer_init(&w, buf, cap);
    if (mdg_aw_put_u32(&w, MDG_ASYNC_MESSAGE_OFFLINE_REQ_VERSION) != 0 ||
        mdg_aw_put_u32(&w, req->max_items) != 0 ||
        mdg_aw_put_u32(&w, req->max_bytes) != 0 ||
        mdg_aw_put_u32(&w, 0) != 0 ||
        mdg_aw_put_str(&w, req->owner_bare) != 0 ||
        mdg_aw_writer_overflow(&w) || mdg_aw_writer_len(&w) != need) {
        return -1;
    }
    if (out_len) {
        *out_len = need;
    }
    return 0;
}

int mdg_async_message_offline_request_unpack(
    const void *payload, size_t len, mdg_async_message_offline_request *out)
{
    mdg_aw_reader r;
    uint32_t version;
    uint32_t reserved;

    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof *out);
    if (!payload || len < 16u) {
        return -1;
    }
    mdg_aw_reader_init(&r, payload, len);
    if (mdg_aw_get_u32(&r, &version) != 0 ||
        mdg_aw_get_u32(&r, &out->max_items) != 0 ||
        mdg_aw_get_u32(&r, &out->max_bytes) != 0 ||
        mdg_aw_get_u32(&r, &reserved) != 0) {
        goto fail;
    }
    if (version != MDG_ASYNC_MESSAGE_OFFLINE_REQ_VERSION ||
        reserved != 0u) {
        goto fail;
    }
    out->owner_bare = get_alloc_str(&r);
    if (!out->owner_bare)
        goto fail;
    if (!mdg_aw_reader_done(&r) || !offline_req_valid(out))
        goto fail;
    return 0;

fail:
    mdg_async_message_offline_request_free(out);
    return -1;
}

/* ---- offline response codec -------------------------------------------- */

static int offline_item_valid(const xmp_archived_message *item)
{
    size_t ul;

    if (!item) {
        return 0;
    }
    ul = strlen(item->uid);
    if (ul == 0 || ul >= XMP_UID_BUF) {
        return 0;
    }
    if (item->stanza.len > 0 && !item->stanza.data) {
        return 0;
    }
    return 1;
}

size_t mdg_async_message_offline_response_size(const xmp_archive_page *page)
{
    size_t total = 16u;
    size_t i;

    if (!page || page->count > (size_t)XMP_MAX_PAGE) {
        return 0;
    }
    for (i = 0; i < page->count; i++) {
        const xmp_archived_message *item = &page->items[i];

        if (!offline_item_valid(item) ||
            size_add(&total, 12u) != 0 ||
            size_str(item->uid, &total) != 0 ||
            size_str(item->with_jid ? item->with_jid : "", &total) != 0 ||
            size_str(item->body ? item->body : "", &total) != 0 ||
            size_bytes(item->stanza.data, item->stanza.len, &total) != 0) {
            return 0;
        }
    }
    return total;
}

int mdg_async_message_offline_response_pack(void *buf, size_t cap,
                                            const xmp_archive_page *page,
                                            size_t *out_len)
{
    mdg_aw_writer w;
    size_t need;
    uint32_t flags = 0;
    size_t i;

    if (out_len) {
        *out_len = 0;
    }
    if (!buf || !page) {
        return -1;
    }
    need = mdg_async_message_offline_response_size(page);
    if (need == 0 || cap < need) {
        return -1;
    }
    if (page->complete) {
        flags |= MDG_ASYNC_MESSAGE_OFFLINE_FLAG_COMPLETE;
    }
    if (page->count > 0) {
        flags |= MDG_ASYNC_MESSAGE_OFFLINE_FLAG_HAS_ITEMS;
    }
    mdg_aw_writer_init(&w, buf, cap);
    if (mdg_aw_put_u32(&w, MDG_ASYNC_MESSAGE_OFFLINE_RESP_VERSION) != 0 ||
        mdg_aw_put_u32(&w, (uint32_t)page->count) != 0 ||
        mdg_aw_put_u32(&w, flags) != 0 || mdg_aw_put_u32(&w, 0) != 0) {
        return -1;
    }
    for (i = 0; i < page->count; i++) {
        const xmp_archived_message *item = &page->items[i];
        uint32_t item_flags = 0;

        if (item->with_jid) {
            item_flags |= MDG_ASYNC_MESSAGE_OFFLINE_ITEM_FLAG_WITH_JID;
        }
        if (item->body) {
            item_flags |= MDG_ASYNC_MESSAGE_OFFLINE_ITEM_FLAG_BODY;
        }
        if (mdg_aw_put_u64(&w, (uint64_t)item->ts) != 0 ||
            mdg_aw_put_u32(&w, item_flags) != 0 ||
            mdg_aw_put_str(&w, item->uid) != 0 ||
            mdg_aw_put_str(&w, item->with_jid ? item->with_jid : "") != 0 ||
            mdg_aw_put_str(&w, item->body ? item->body : "") != 0 ||
            mdg_aw_put_bytes(&w, item->stanza.data, item->stanza.len) != 0) {
            return -1;
        }
    }
    if (mdg_aw_writer_overflow(&w) || mdg_aw_writer_len(&w) != need) {
        return -1;
    }
    if (out_len) {
        *out_len = need;
    }
    return 0;
}

int mdg_async_message_offline_response_unpack(const void *payload, size_t len,
                                              xmp_archive_page *out)
{
    mdg_aw_reader r;
    uint32_t version;
    uint32_t count;
    uint32_t flags;
    uint32_t reserved;
    size_t i;

    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof *out);
    if (!payload || len < 16u) {
        return -1;
    }
    mdg_aw_reader_init(&r, payload, len);
    if (mdg_aw_get_u32(&r, &version) != 0 ||
        mdg_aw_get_u32(&r, &count) != 0 ||
        mdg_aw_get_u32(&r, &flags) != 0 ||
        mdg_aw_get_u32(&r, &reserved) != 0) {
        return -1;
    }
    if (version != MDG_ASYNC_MESSAGE_OFFLINE_RESP_VERSION ||
        reserved != 0u || (flags & ~MDG_ASYNC_MESSAGE_OFFLINE_FLAG_ALL) != 0u ||
        count > (uint32_t)XMP_MAX_PAGE ||
        (((flags & MDG_ASYNC_MESSAGE_OFFLINE_FLAG_HAS_ITEMS) != 0u) !=
         (count > 0u))) {
        return -1;
    }
    out->count = count;
    if (count > 0) {
        out->items = (xmp_archived_message *)calloc(count,
                                                    sizeof *out->items);
        if (!out->items) {
            memset(out, 0, sizeof *out);
            return -1;
        }
    }
    for (i = 0; i < count; i++) {
        xmp_archived_message *item = &out->items[i];
        uint64_t ts;
        uint32_t item_flags;
        size_t slen = SIZE_MAX;
        char uidtmp[XMP_UID_BUF];
        char *wj;
        char *body;

        if (mdg_aw_get_u64(&r, &ts) != 0 ||
            mdg_aw_get_u32(&r, &item_flags) != 0 ||
            (item_flags & ~MDG_ASYNC_MESSAGE_OFFLINE_ITEM_FLAG_ALL) != 0u ||
            mdg_aw_get_str(&r, uidtmp, sizeof uidtmp) != 0 ||
            uidtmp[0] == '\0') {
            goto fail;
        }
        wj = get_alloc_str(&r);
        if (!wj)
            goto fail;
        body = get_alloc_str(&r);
        if (!body) {
            free(wj);
            goto fail;
        }
        if ((item_flags & MDG_ASYNC_MESSAGE_OFFLINE_ITEM_FLAG_WITH_JID) ==
            0u) {
            free(wj);
            wj = NULL;
        }
        if ((item_flags & MDG_ASYNC_MESSAGE_OFFLINE_ITEM_FLAG_BODY) == 0u) {
            free(body);
            body = NULL;
        }
        item->stanza.data = get_alloc_bytes(&r, &slen);
        if (slen == SIZE_MAX) {
            free(wj);
            free(body);
            goto fail;
        }
        item->stanza.len = item->stanza.data ? slen : 0;
        item->ts = (int64_t)ts;
        memcpy(item->uid, uidtmp, strlen(uidtmp) + 1u);
        item->with_jid = wj;
        item->body = body;
    }
    if (mdg_aw_reader_error(&r) || !mdg_aw_reader_done(&r)) {
        goto fail;
    }
    out->complete =
        (flags & MDG_ASYNC_MESSAGE_OFFLINE_FLAG_COMPLETE) != 0u;
    out->has_items = count > 0;
    if (count > 0) {
        memcpy(out->first_uid, out->items[0].uid, XMP_UID_BUF);
        memcpy(out->last_uid, out->items[count - 1u].uid, XMP_UID_BUF);
    }
    return 0;

fail:
    xmp_archive_page_free(out);
    return -1;
}

/* ---- shared helpers / continuation ------------------------------------- */

static const char *error_id_of(const sp_node *root)
{
    const char *id = root ? mdg_sp_attr(root, "id") : NULL;

    return (id && id[0] != '\0') ? id : NULL;
}

static const char *error_from_of(const sp_node *root, const char *sender_bare)
{
    const char *to = root ? mdg_sp_attr(root, "to") : NULL;

    return (to && to[0] != '\0') ? to : sender_bare;
}

static int emit_sync_message_error(mdg_out *out, const mdg_session *sender,
                                   const sp_node *root, const char *reason)
{
    sg_node *stanza = NULL;
    const char *from = error_from_of(root, sender->bare);

    mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_ASYNC_COMPONENT,
            "message archive async submit failed for %s (%s)", sender->full,
            reason);
    mdg_log(MDG_LOG_INFO, MDG_MESSAGE_ASYNC_COMPONENT,
            "message error internal-server-error for %s", sender->full);
    if (mdg_sg_message_error(error_id_of(root), from, sender->full, "wait",
                             "internal-server-error", &stanza) != MDG_SG_OK ||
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

static int emit_async_message_error(mdg_async *a,
                                    const mdg_async_pending_view *p,
                                    const char *reason)
{
    mdg_out out;
    sg_node *stanza = NULL;
    const char *from = error_from_of(p->root, p->bare);
    int rc;

    mdg_log(MDG_LOG_INFO, MDG_MESSAGE_ASYNC_COMPONENT,
            "message error internal-server-error for %s (%s)", p->full,
            reason);
    if (mdg_sg_message_error(error_id_of(p->root), from, p->full, "wait",
                             "internal-server-error", &stanza) != MDG_SG_OK ||
        !stanza) {
        mdg_sg_free(stanza);
        return -1;
    }
    memset(&out, 0, sizeof out);
    rc = mdg_out_add(&out, (mdg_conn_token)(uintptr_t)p->conn, stanza);
    if (rc != 0) {
        mdg_sg_free(stanza);
        return -1;
    }
    mdg_async_deliver_out(a, &out);
    mdg_out_free(&out);
    return 0;
}

static void filter_stale_token(mdg_out *out, mdg_conn_token stale)
{
    size_t i;
    size_t n = 0;

    if (!out || !out->items || stale == MDG_CONN_TOKEN_NONE) {
        return;
    }
    for (i = 0; i < out->count; i++) {
        if (out->items[i].conn == stale) {
            if (out->mode == MDG_OUT_HEAP) {
                mdg_sg_free(out->items[i].stanza);
            }
            continue;
        }
        if (n != i) {
            out->items[n] = out->items[i];
        }
        n++;
    }
    out->count = n;
}

static int build_keys(const char *sender_bare, const char *target_bare,
                      mdg_async_key keys[2])
{
    size_t sl = strlen(sender_bare);
    size_t tl = strlen(target_bare);
    int n = 0;

    if (sl == 0 || sl >= MDG_JID_MAX || tl == 0 || tl >= MDG_JID_MAX) {
        return -1;
    }
    memset(keys, 0, 2 * sizeof keys[0]);
    keys[n].kind = MDG_ASYNC_KEY_ACCOUNT;
    keys[n].len = (uint16_t)sl;
    memcpy(keys[n].value, sender_bare, sl + 1u);
    n++;
    if (strcmp(sender_bare, target_bare) != 0) {
        keys[n].kind = MDG_ASYNC_KEY_ACCOUNT;
        keys[n].len = (uint16_t)tl;
        memcpy(keys[n].value, target_bare, tl + 1u);
        n++;
    }
    return n;
}

static void ctx_free(void *vp)
{
    free(vp);
}

/* ---- archive descriptor ------------------------------------------------- */

static xmp_status archive_exec(void *exec_ctx,
                               const xmp_async_request_view *req, xmp_txn *tx,
                               xmp_async_response *resp, xmp_error *err)
{
    mdg_async *a = (mdg_async *)exec_ctx;
    xmp_persistence *store = a ? mdg_async_store(a) : NULL;
    mdg_async_message_request rq;
    mdg_message_archive_req dto;
    mdg_message_archive_resp out_resp;
    mdg_async_message_response ar;
    sp_node *parsed = NULL;
    uint32_t outcome;
    size_t need;
    size_t out_len = 0;
    void *dst;

    memset(&rq, 0, sizeof rq);
    memset(&out_resp, 0, sizeof out_resp);
    memset(&ar, 0, sizeof ar);
    if (!req || !tx || !resp || req->op != XMP_ASYNC_OP_WRITE ||
        !req->payload || req->payload_len == 0) {
        set_err(err, XMP_INVALID_ARGUMENT);
        return XMP_INVALID_ARGUMENT;
    }
    if (mdg_async_message_request_unpack(req->payload, req->payload_len,
                                         &rq) != 0) {
        set_err(err, XMP_INVALID_ARGUMENT);
        mdg_async_message_request_free(&rq);
        return XMP_INVALID_ARGUMENT;
    }
    if (!store) {
        set_err(err, XMP_UNAVAILABLE);
        mdg_async_message_request_free(&rq);
        return XMP_UNAVAILABLE;
    }
#ifdef MDG_TEST_HOOKS
    if (mdg_async_test_gate_op("message_archive") != 0) {
        set_err(err, XMP_UNAVAILABLE);
        mdg_async_message_request_free(&rq);
        return XMP_UNAVAILABLE;
    }
#endif
    if (mdg_sp_parse_stanza(rq.stanza, rq.stanza_len, &parsed) != MDG_SG_OK ||
        !parsed) {
        mdg_sp_free(parsed);
        mdg_async_message_request_free(&rq);
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
    memset(&dto, 0, sizeof dto);
    dto.sender_bare = rq.sender_bare;
    dto.sender_full = rq.sender_full;
    dto.canonical_to = rq.canonical_to;
    dto.target_bare = rq.target_bare;
    dto.offline = (int)rq.offline;
    dto.ts = rq.ts;
    dto.body = rq.body;
    dto.root = parsed;
    outcome = (uint32_t)mdg_message_archive_txn(tx, store, &dto, &out_resp,
                                                err);
    ar.outcome = outcome;
    if (outcome == MDG_MESSAGE_ARCHIVE_OK) {
        if (out_resp.write_sender) {
            ar.flags |= MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_WRITE_SENDER;
        }
        if (out_resp.write_recipient) {
            ar.flags |= MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_WRITE_RECIPIENT;
        }
        if (out_resp.recipient_visible) {
            ar.flags |= MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_RECIPIENT_VISIBLE;
        }
        if (out_resp.hidden_offline) {
            ar.flags |= MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_HIDDEN_OFFLINE;
        }
        memcpy(ar.sender_uid, out_resp.sender_uid, sizeof ar.sender_uid);
        memcpy(ar.recipient_uid, out_resp.recipient_uid,
               sizeof ar.recipient_uid);
    }
    mdg_sp_free(parsed);
    mdg_async_message_request_free(&rq);

    need = mdg_async_message_response_size(&ar);
    if (need == 0 || need > req->response_cap) {
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
    dst = xmp_async_response_alloc_payload(resp, need);
    if (!dst) {
        set_err(err, XMP_NO_MEMORY);
        return XMP_NO_MEMORY;
    }
    if (mdg_async_message_response_pack(dst, need, &ar, &out_len) != 0 ||
        out_len != need) {
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
    if (outcome != MDG_MESSAGE_ARCHIVE_OK) {
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
    return XMP_OK;
}

static int archive_continue(mdg_async *a, const mdg_async_pending_view *p,
                            xmp_status status, const xmp_error *err,
                            const void *payload, size_t len, int reply_allowed)
{
    mdg_async_message_response dec;
    mdg_message_async_ctx *ctx = (mdg_message_async_ctx *)p->op_ctx;
    mdg_message *m;
    int decoded = 0;

    (void)err;
    memset(&dec, 0, sizeof dec);
    if (payload && len > 0 &&
        mdg_async_message_response_unpack(payload, len, &dec) == 0) {
        decoded = 1;
    }
    if (status != XMP_OK || !decoded || dec.outcome != MDG_MESSAGE_ARCHIVE_OK) {
        if (!reply_allowed) {
            mdg_log(MDG_LOG_DEBUG, MDG_MESSAGE_ASYNC_COMPONENT,
                    "message archive completion suppressed for %s", p->full);
            return 0;
        }
        if (decoded) {
            mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_ASYNC_COMPONENT,
                    "async message archive failed (status %d outcome %u) for "
                    "%s",
                    (int)status, (unsigned)dec.outcome, p->full);
        } else {
            mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_ASYNC_COMPONENT,
                    "async message archive failed (status %d) for %s",
                    (int)status, p->full);
        }
        (void)emit_async_message_error(a, p, "message archive write failed");
        return 0;
    }
    m = mdg_async_messages(a);
    if (!m || !ctx) {
        mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_ASYNC_COMPONENT,
                "message archive continuation missing state for %s", p->full);
        if (reply_allowed) {
            (void)emit_async_message_error(
                a, p, "message archive continuation failed");
        }
        return 0;
    }
    {
        mdg_message_archive_resp out_resp;
        mdg_out out;
        int rc;

        memset(&out_resp, 0, sizeof out_resp);
        out_resp.outcome = MDG_MESSAGE_ARCHIVE_OK;
        if (dec.flags & MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_WRITE_SENDER) {
            out_resp.write_sender = 1;
        }
        if (dec.flags & MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_WRITE_RECIPIENT) {
            out_resp.write_recipient = 1;
        }
        if (dec.flags & MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_RECIPIENT_VISIBLE) {
            out_resp.recipient_visible = 1;
        }
        if (dec.flags & MDG_ASYNC_MESSAGE_ARCHIVE_FLAG_HIDDEN_OFFLINE) {
            out_resp.hidden_offline = 1;
        }
        memcpy(out_resp.sender_uid, dec.sender_uid,
               sizeof out_resp.sender_uid);
        memcpy(out_resp.recipient_uid, dec.recipient_uid,
               sizeof out_resp.recipient_uid);
        memset(&out, 0, sizeof out);
        rc = mdg_message_archive_output(
            m, ctx->sender_bare, ctx->sender_full, ctx->canonical_to,
            ctx->target_bare, (int)ctx->msg_type, ctx->has_resource,
            ctx->offline, p->root, &out_resp, &out);
        if (rc != 0) {
            mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_ASYNC_COMPONENT,
                    "cannot build async archive output for %s", p->full);
            mdg_out_free(&out);
        } else {
            if (p->detached) {
                filter_stale_token(&out,
                                   (mdg_conn_token)(uintptr_t)p->conn);
            }
            if (out.count > 0) {
                mdg_async_deliver_out(a, &out);
            }
            mdg_out_free(&out);
        }
    }
    if (!reply_allowed) {
        mdg_log(MDG_LOG_DEBUG, MDG_MESSAGE_ASYNC_COMPONENT,
                "message archive completion suppressed for %s", p->full);
    }
    return 0;
}

static void archive_timeout(mdg_async *a, const mdg_async_pending_view *p)
{
    if (p->detached) {
        mdg_log(MDG_LOG_DEBUG, MDG_MESSAGE_ASYNC_COMPONENT,
                "message archive timeout suppressed for detached %s",
                p->full);
        return;
    }
    mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_ASYNC_COMPONENT,
            "async message archive timed out for %s", p->full);
    (void)emit_async_message_error(a, p, "message archive write timed out");
}

int mdg_message_async_handle(mdg_async *a, mdg_conn_id conn,
                             const mdg_session *sender, const sp_node *root,
                             mdg_out *sync_out, int *submitted)
{
    mdg_message *m;
    mdg_message_plan plan;
    mdg_message_targets targets;
    mdg_message_async_ctx *ctx = NULL;
    mdg_async_message_request req;
    sg_node *node = NULL;
    char *stanza = NULL;
    size_t stanza_len = 0;
    unsigned char *payload = NULL;
    size_t need;
    size_t payload_len = 0;
    mdg_async_key keys[2];
    int key_count;
    int rc;
    mdg_async_submit_rc src;

    if (!sync_out) {
        return -1;
    }
    memset(sync_out, 0, sizeof *sync_out);
    if (submitted) {
        *submitted = 0;
    }
    if (!submitted || !a || conn == MDG_WM_CONN_NONE || !sender || !root) {
        return -1;
    }
    m = mdg_async_messages(a);
    if (!m) {
        return 0;
    }
    memset(&plan, 0, sizeof plan);
    memset(&targets, 0, sizeof targets);
    rc = mdg_message_prepare_plan(m, sender, root, &plan, &targets, NULL);
    mdg_message_targets_free(&targets);
    if (rc != 1) {
        return rc < 0 ? -1 : 0;
    }
    if (mdg_sg_copy_with(root, sender->full, plan.canonical_to, &node) !=
            MDG_SG_OK ||
        !node) {
        mdg_sg_free(node);
        return -1;
    }
    if (mdg_sg_serialize(node, &stanza, &stanza_len) != MDG_SG_OK || !stanza ||
        stanza_len == 0 || stanza_len > MDG_MESSAGE_XML_MAX) {
        mdg_sg_free(node);
        free(stanza);
        return -1;
    }
    mdg_sg_free(node);
    memset(&req, 0, sizeof req);
    req.msg_type = (uint32_t)plan.msg_type;
    req.has_resource = plan.has_resource ? 1u : 0u;
    req.offline = plan.offline ? 1u : 0u;
    req.ts = (int64_t)xp_wall_ms();
    req.sender_bare = plan.sender_bare;
    req.sender_full = plan.sender_full;
    req.canonical_to = plan.canonical_to;
    req.target_bare = plan.target_bare;
    req.body = (char *)(void *)plan.body;
    req.stanza = (unsigned char *)stanza;
    req.stanza_len = stanza_len;
    need = mdg_async_message_request_size(&req);
    if (need == 0 || need > MDG_ASYNC_MESSAGE_REQUEST_CAP) {
        free(stanza);
        (void)emit_sync_message_error(sync_out, sender, root,
                                      "message archive request invalid");
        return 1;
    }
    payload = (unsigned char *)malloc(need);
    if (!payload) {
        free(stanza);
        return -1;
    }
    if (mdg_async_message_request_pack(payload, need, &req, &payload_len) !=
            0 ||
        payload_len != need) {
        free(payload);
        free(stanza);
        (void)emit_sync_message_error(sync_out, sender, root,
                                      "message archive request invalid");
        return 1;
    }
    free(stanza);
    ctx = (mdg_message_async_ctx *)calloc(1, sizeof *ctx);
    if (!ctx) {
        free(payload);
        return -1;
    }
    memcpy(ctx->sender_bare, plan.sender_bare,
           strlen(plan.sender_bare) + 1u);
    memcpy(ctx->sender_full, plan.sender_full,
           strlen(plan.sender_full) + 1u);
    memcpy(ctx->canonical_to, plan.canonical_to,
           strlen(plan.canonical_to) + 1u);
    memcpy(ctx->target_bare, plan.target_bare, strlen(plan.target_bare) + 1u);
    ctx->msg_type = (uint32_t)plan.msg_type;
    ctx->has_resource = plan.has_resource;
    ctx->offline = plan.offline;
    key_count = build_keys(plan.sender_bare, plan.target_bare, keys);
    if (key_count < 0) {
        free(ctx);
        free(payload);
        (void)emit_sync_message_error(sync_out, sender, root,
                                      "message archive keys invalid");
        return 1;
    }
    src = mdg_async_submit_write(
        a, MDG_ASYNC_KIND_MESSAGE_ARCHIVE, conn, sender->serial,
        sender->bare, sender->full, root, keys, (size_t)key_count, ctx,
        ctx_free, payload, payload_len);
    free(payload);
    if (src == MDG_ASYNC_SUBMIT_OK) {
        *submitted = 1;
        return 1;
    }
    free(ctx);
    mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_ASYNC_COMPONENT,
            "message archive async submit failed for %s (status %d)",
            sender->bare, (int)src);
    (void)emit_sync_message_error(sync_out, sender, root,
                                  "message archive write failed");
    return 1;
}

/* ---- offline-take descriptor ------------------------------------------- */

static xmp_status offline_exec(void *exec_ctx,
                               const xmp_async_request_view *req, xmp_txn *tx,
                               xmp_async_response *resp, xmp_error *err)
{
    mdg_async_message_offline_request rq;
    xmp_archive_page page;
    xmp_status st;
    size_t need;
    size_t out_len = 0;
    void *dst;

    (void)exec_ctx;
    memset(&rq, 0, sizeof rq);
    memset(&page, 0, sizeof page);
    if (!req || !tx || !resp || req->op != XMP_ASYNC_OP_WRITE ||
        !req->payload || req->payload_len == 0) {
        set_err(err, XMP_INVALID_ARGUMENT);
        return XMP_INVALID_ARGUMENT;
    }
    if (mdg_async_message_offline_request_unpack(req->payload,
                                                 req->payload_len,
                                                 &rq) != 0) {
        set_err(err, XMP_INVALID_ARGUMENT);
        mdg_async_message_offline_request_free(&rq);
        return XMP_INVALID_ARGUMENT;
    }
#ifdef MDG_TEST_HOOKS
    if (mdg_async_test_gate_op("message_offline_take") != 0) {
        mdg_async_message_offline_request_free(&rq);
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
#endif
    st = mdg_message_offline_take_txn(tx, rq.owner_bare, rq.max_items,
                                      rq.max_bytes, &page, err);
    mdg_async_message_offline_request_free(&rq);
    if (st != XMP_OK) {
        xmp_archive_page_free(&page);
        if (st == XMP_INVALID_ARGUMENT) {
            set_err(err, XMP_INVALID_ARGUMENT);
            return XMP_INVALID_ARGUMENT;
        }
        return st;
    }
    need = mdg_async_message_offline_response_size(&page);
    if (need == 0 || need > req->response_cap) {
        xmp_archive_page_free(&page);
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
    dst = xmp_async_response_alloc_payload(resp, need);
    if (!dst) {
        xmp_archive_page_free(&page);
        set_err(err, XMP_NO_MEMORY);
        return XMP_NO_MEMORY;
    }
    if (mdg_async_message_offline_response_pack(dst, need, &page,
                                                &out_len) != 0 ||
        out_len != need) {
        xmp_archive_page_free(&page);
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
    xmp_archive_page_free(&page);
    return XMP_OK;
}

static int offline_continue(mdg_async *a, const mdg_async_pending_view *p,
                            xmp_status status, const xmp_error *err,
                            const void *payload, size_t len,
                            int reply_allowed)
{
    xmp_archive_page page;
    mdg_message *m;
    mdg_out out;
    int decoded = 0;
    int build_more = 0;
    int rc;

    (void)err;
    memset(&page, 0, sizeof page);
    if (status != XMP_OK || !payload || len == 0 ||
        mdg_async_message_offline_response_unpack(payload, len, &page) != 0) {
        mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_ASYNC_COMPONENT,
                "offline message step failed for %s", p->full);
        (void)mdg_async_offline_drain_update(a, p->conn, p->session_serial,
                                             p->bare, p->full, 0);
        xmp_archive_page_free(&page);
        return 0;
    }
    decoded = 1;
    if (!reply_allowed) {
        mdg_log(MDG_LOG_DEBUG, MDG_MESSAGE_ASYNC_COMPONENT,
                "offline take completion suppressed for %s", p->full);
        (void)mdg_async_offline_drain_update(a, p->conn, p->session_serial,
                                             p->bare, p->full, 0);
        xmp_archive_page_free(&page);
        return 0;
    }
    m = mdg_async_messages(a);
    if (!m) {
        mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_ASYNC_COMPONENT,
                "offline take continuation missing state for %s", p->full);
        (void)mdg_async_offline_drain_update(a, p->conn, p->session_serial,
                                             p->bare, p->full, 0);
        xmp_archive_page_free(&page);
        return 0;
    }
    memset(&out, 0, sizeof out);
    rc = mdg_message_offline_build_output(
        m, p->bare, (mdg_conn_token)(uintptr_t)p->conn, &page, &out,
        &build_more);
    if (rc != 0) {
        mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_ASYNC_COMPONENT,
                "offline message step failed for %s", p->full);
        mdg_out_free(&out);
        (void)mdg_async_offline_drain_update(a, p->conn, p->session_serial,
                                             p->bare, p->full, 0);
        xmp_archive_page_free(&page);
        return 0;
    }
    if (out.count > 0) {
        mdg_async_deliver_out(a, &out);
    }
    mdg_out_free(&out);
    (void)mdg_async_offline_drain_update(a, p->conn, p->session_serial,
                                         p->bare, p->full,
                                         build_more ? 1 : 0);
    (void)decoded;
    xmp_archive_page_free(&page);
    return 0;
}

int mdg_message_async_offline_take(mdg_async *a, mdg_conn_id conn,
                                   const mdg_session *session,
                                   size_t max_items, size_t max_bytes)
{
    mdg_async_message_offline_request req;
    unsigned char *payload;
    size_t need;
    size_t payload_len = 0;
    mdg_async_key key;
    mdg_async_submit_rc rc;
    size_t items;
    size_t bytes;

    if (!a || conn == MDG_WM_CONN_NONE || !session ||
        !mdg_async_messages(a) || !session->bare[0] || !session->full[0]) {
        return 0;
    }
    items = max_items > (size_t)XMP_MAX_PAGE ? (size_t)XMP_MAX_PAGE
                                             : max_items;
    bytes = max_bytes > (size_t)UINT32_MAX ? (size_t)UINT32_MAX : max_bytes;
    if (items == 0 || bytes == 0) {
        return 0;
    }
    memset(&req, 0, sizeof req);
    req.owner_bare = (char *)(void *)session->bare;
    req.max_items = (uint32_t)items;
    req.max_bytes = (uint32_t)bytes;
    need = mdg_async_message_offline_request_size(&req);
    if (need == 0 || need > MDG_ASYNC_MESSAGE_OFFLINE_REQUEST_CAP) {
        return 0;
    }
    payload = (unsigned char *)malloc(need);
    if (!payload) {
        return 0;
    }
    if (mdg_async_message_offline_request_pack(payload, need, &req,
                                               &payload_len) != 0 ||
        payload_len != need) {
        free(payload);
        return 0;
    }
    memset(&key, 0, sizeof key);
    key.kind = MDG_ASYNC_KEY_ACCOUNT;
    key.len = (uint16_t)strlen(session->bare);
    memcpy(key.value, session->bare, (size_t)key.len + 1u);
    rc = mdg_async_submit_write(
        a, MDG_ASYNC_KIND_MESSAGE_OFFLINE_TAKE, conn, session->serial,
        session->bare, session->full, NULL, &key, 1, NULL, NULL, payload,
        payload_len);
    free(payload);
    if (rc != MDG_ASYNC_SUBMIT_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_MESSAGE_ASYNC_COMPONENT,
                "offline take async submit failed for %s (status %d)",
                session->bare, (int)rc);
        return 0;
    }
    return 1;
}

const mdg_async_op_desc mdg_async_desc_message_archive = {
    .kind = MDG_ASYNC_KIND_MESSAGE_ARCHIVE,
    .service_op = XMP_ASYNC_OP_WRITE,
    .request_cap = MDG_ASYNC_MESSAGE_REQUEST_CAP,
    .response_cap = MDG_ASYNC_MESSAGE_RESPONSE_CAP,
    .timeout_enabled = 1,
    .exec = archive_exec,
    .continue_completion = archive_continue,
    .on_timeout = archive_timeout
};

const mdg_async_op_desc mdg_async_desc_message_offline_take = {
    .kind = MDG_ASYNC_KIND_MESSAGE_OFFLINE_TAKE,
    .service_op = XMP_ASYNC_OP_WRITE,
    .request_cap = MDG_ASYNC_MESSAGE_OFFLINE_REQUEST_CAP,
    .response_cap = MDG_ASYNC_MESSAGE_OFFLINE_RESPONSE_CAP,
    .timeout_enabled = 0,
    .exec = offline_exec,
    .continue_completion = offline_continue,
    .on_timeout = NULL
};
