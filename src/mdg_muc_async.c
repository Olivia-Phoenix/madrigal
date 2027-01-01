#include "mdg_muc_async.h"

#include "mdg_async.h"
#include "mdg_async_wire.h"
#include "mdg_jid.h"
#include "mdg_log.h"
#include "mdg_stanza.h"
#include "xmpp_persistence.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MDG_MUC_ASYNC_COMPONENT "mdg_muc_async"

typedef struct {
    mdg_muc_leave_bg_request *queue;
    size_t count;
    int defer_release;
    mdg_async_key keys[MDG_ASYNC_MAX_KEYS];
    size_t key_count;
} mdg_muc_leave_bg_ctx;

static void free_op_ctx(void *vp);
static int build_cfg_keys(const mdg_muc_cfg_request *req,
                          mdg_async_key keys[MDG_ASYNC_MAX_KEYS],
                          size_t *out_count);
static void free_leave_bg_ctx(void *vp);
static mdg_async_submit_rc submit_leave_bg_ctx(
    mdg_async *a, mdg_conn_id conn, uint64_t serial, const char *sender_bare,
    const char *sender_full, const sp_node *root,
    mdg_muc_leave_bg_ctx *ctx);
static void free_archive_ctx(void *vp);
static void submit_compensation_destroy(mdg_async *a,
                                        const mdg_async_pending_view *p,
                                        const mdg_muc_cfg_request *ctx,
                                        const char *archive);

static void set_err(xmp_error *err, xmp_status code)
{
    if (err) {
        xmp_error_clear(err);
        err->code = code;
    }
}

static void copy_str(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0)
        return;
    snprintf(dst, cap, "%s", src ? src : "");
}

static int canonical_bare(const char *s)
{
    mdg_jid j;

    if (!s || !s[0] || strlen(s) >= MDG_JID_MAX)
        return 0;
    if (mdg_jid_parse(s, &j) != MDG_JID_OK || !j.has_localpart ||
        j.has_resource)
        return 0;
    return strcmp(j.bare, s) == 0;
}

static int canonical_full(const char *s)
{
    mdg_jid j;

    if (!s || !s[0] || strlen(s) >= MDG_JID_MAX)
        return 0;
    if (mdg_jid_parse(s, &j) != MDG_JID_OK || !j.has_localpart ||
        !j.has_resource)
        return 0;
    return strcmp(j.full, s) == 0;
}

static int canonical_bare_or_full(const char *s)
{
    return canonical_bare(s) || canonical_full(s);
}

static int canonical_resource(const char *s)
{
    char prepared[MDG_RESOURCE_MAX];

    if (!s || !s[0] || strlen(s) >= sizeof prepared)
        return 0;
    return mdg_resource_prepare(s, prepared, sizeof prepared) == MDG_JID_OK &&
           strcmp(prepared, s) == 0;
}

static int bounded_len(const char *s, size_t cap, size_t *out)
{
    const char *nul;

    if (!s || cap == 0)
        return 0;
    nul = memchr(s, '\0', cap);
    if (!nul)
        return 0;
    *out = (size_t)(nul - s);
    return 1;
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

/* ---- config codec ------------------------------------------------------- */

static uint32_t cfg_flags_of(const mdg_muc_config *cfg)
{
    uint32_t f = 0;

    if (cfg->persistent)
        f |= 0x01u;
    if (cfg->membersonly)
        f |= 0x02u;
    if (cfg->moderated)
        f |= 0x04u;
    if (cfg->changesubject)
        f |= 0x08u;
    if (cfg->whois_anyone)
        f |= 0x10u;
    if (cfg->maxusers_none)
        f |= 0x20u;
    if (cfg->has_roomname)
        f |= 0x40u;
    if (cfg->has_roomdesc)
        f |= 0x80u;
    return f;
}

static int bool_field_ok(int v)
{
    return v == 0 || v == 1;
}

static int cfg_valid(const mdg_muc_config *cfg)
{
    size_t n = 0;

    if (!cfg)
        return 0;
    if (!bool_field_ok(cfg->persistent) ||
        !bool_field_ok(cfg->membersonly) ||
        !bool_field_ok(cfg->moderated) ||
        !bool_field_ok(cfg->changesubject) ||
        !bool_field_ok(cfg->whois_anyone) ||
        !bool_field_ok(cfg->maxusers_none) ||
        !bool_field_ok(cfg->has_roomname) ||
        !bool_field_ok(cfg->has_roomdesc))
        return 0;
    if (cfg->maxusers < 1 || cfg->maxusers > MDG_MUC_MAX_OCCUPANTS)
        return 0;
    if (!bounded_len(cfg->roomname, sizeof cfg->roomname, &n) ||
        n > MDG_MUC_TEXT_MAX)
        return 0;
    if (!bounded_len(cfg->roomdesc, sizeof cfg->roomdesc, &n) ||
        n > MDG_MUC_TEXT_MAX)
        return 0;
    if ((cfg->has_roomname != 0) != (cfg->roomname[0] != '\0'))
        return 0;
    if ((cfg->has_roomdesc != 0) != (cfg->roomdesc[0] != '\0'))
        return 0;
    return 1;
}

static int cfg_size(const mdg_muc_config *cfg, size_t *total, size_t cap)
{
    if (!cfg_valid(cfg))
        return -1;
    if (add_size(total, 8u, cap) != 0)
        return -1;
    if (size_str(cfg->roomname, total, cap) != 0 ||
        size_str(cfg->roomdesc, total, cap) != 0)
        return -1;
    return 0;
}

static int cfg_pack(mdg_aw_writer *w, const mdg_muc_config *cfg)
{
    if (!cfg_valid(cfg))
        return -1;
    if (mdg_aw_put_u32(w, cfg_flags_of(cfg)) != 0 ||
        mdg_aw_put_u32(w, (uint32_t)cfg->maxusers) != 0 ||
        mdg_aw_put_str(w, cfg->roomname) != 0 ||
        mdg_aw_put_str(w, cfg->roomdesc) != 0)
        return -1;
    return 0;
}

static int cfg_unpack(mdg_aw_reader *r, mdg_muc_config *out)
{
    uint32_t flags = 0;
    uint32_t maxusers = 0;

    memset(out, 0, sizeof *out);
    if (mdg_aw_get_u32(r, &flags) != 0 ||
        mdg_aw_get_u32(r, &maxusers) != 0)
        return -1;
    if ((flags & ~0xffu) != 0 || maxusers == 0 ||
        maxusers > MDG_MUC_MAX_OCCUPANTS)
        return -1;
    out->persistent = (flags & 0x01u) != 0;
    out->membersonly = (flags & 0x02u) != 0;
    out->moderated = (flags & 0x04u) != 0;
    out->changesubject = (flags & 0x08u) != 0;
    out->whois_anyone = (flags & 0x10u) != 0;
    out->maxusers_none = (flags & 0x20u) != 0;
    out->has_roomname = (flags & 0x40u) != 0;
    out->has_roomdesc = (flags & 0x80u) != 0;
    out->maxusers = maxusers;
    if (mdg_aw_get_str(r, out->roomname, sizeof out->roomname) != 0 ||
        mdg_aw_get_str(r, out->roomdesc, sizeof out->roomdesc) != 0)
        return -1;
    return cfg_valid(out) ? 0 : -1;
}

/* ---- request codec ------------------------------------------------------ */

static uint32_t req_flags_of(const mdg_muc_cfg_request *r)
{
    uint32_t f = 0;

    if (r->had_occupants)
        f |= MDG_MUC_CFG_REQ_FLAG_HAD_OCCUPANTS;
    if (r->send_self)
        f |= MDG_MUC_CFG_REQ_FLAG_SEND_SELF;
    if (r->destroy)
        f |= MDG_MUC_CFG_REQ_FLAG_DESTROY;
    if (r->has_destroy_alt)
        f |= MDG_MUC_CFG_REQ_FLAG_HAS_DESTROY_ALT;
    if (r->has_destroy_reason)
        f |= MDG_MUC_CFG_REQ_FLAG_HAS_DESTROY_REASON;
    return f;
}

static int admin_item_valid(const mdg_muc_admin_item *it, int kind_aff)
{
    size_t n;

    if (!it)
        return 0;
    if (!bool_field_ok(it->is_aff) || !bool_field_ok(it->has_nick) ||
        !bool_field_ok(it->has_reason))
        return 0;
    if (it->is_aff != kind_aff)
        return 0;
    if ((unsigned)it->role > (unsigned)XMP_ROLE_VISITOR ||
        (unsigned)it->aff > (unsigned)XMP_AFF_OUTCAST)
        return 0;
    if (!bounded_len(it->jid, sizeof it->jid, &n))
        return 0;
    if (it->is_aff) {
        if (!canonical_bare(it->jid))
            return 0;
    } else if (n != 0) {
        return 0;
    }
    if (!bounded_len(it->nick, sizeof it->nick, &n) ||
        n > MDG_RESOURCE_MAX - 1u)
        return 0;
    if (it->has_nick) {
        if (!canonical_resource(it->nick))
            return 0;
    } else if (n != 0) {
        return 0;
    }
    if (!bounded_len(it->reason, sizeof it->reason, &n) ||
        n > MDG_MUC_TEXT_MAX)
        return 0;
    if (it->has_reason) {
        if (n == 0)
            return 0;
    } else if (n != 0) {
        return 0;
    }
    if (!it->is_aff) {
        if (!it->has_nick || it->aff != XMP_AFF_NONE)
            return 0;
    } else if (it->has_nick && it->aff != XMP_AFF_MEMBER &&
               it->aff != XMP_AFF_ADMIN && it->aff != XMP_AFF_OWNER) {
        return 0;
    }
    return 1;
}

static int req_fields_valid(const mdg_muc_cfg_request *r)
{
    size_t n = 0;
    size_t i;
    uint32_t kind_aff = 0;

    if (!r)
        return 0;
    if (r->subop < MDG_MUC_SUB_JOIN_CREATE ||
        r->subop > MDG_MUC_SUB_COMPENSATE_DESTROY)
        return 0;
    if ((r->flags & ~MDG_MUC_CFG_REQ_FLAG_ALL) != 0)
        return 0;
    if (!bool_field_ok(r->had_occupants) || !bool_field_ok(r->send_self))
        return 0;
    if (!bounded_len(r->room, sizeof r->room, &n) ||
        !canonical_bare(r->room))
        return 0;
    if (!bounded_len(r->archive, sizeof r->archive, &n))
        return 0;
    if (n == 0 && r->subop != MDG_MUC_SUB_JOIN_CREATE)
        return 0;
    if (r->subop == MDG_MUC_SUB_JOIN_CREATE &&
        (r->lock_timeout_ms <= 0 || r->now_ms < 0))
        return 0;
    if (!bounded_len(r->actor_bare, sizeof r->actor_bare, &n) ||
        !canonical_bare(r->actor_bare))
        return 0;
    if (!bounded_len(r->actor_full, sizeof r->actor_full, &n) ||
        !canonical_full(r->actor_full))
        return 0;
    if (!bounded_len(r->actor_nick, sizeof r->actor_nick, &n) ||
        n > MDG_RESOURCE_MAX - 1u)
        return 0;
    if (n > 0 && !canonical_resource(r->actor_nick))
        return 0;
    if (r->subop == MDG_MUC_SUB_JOIN_CREATE && n == 0)
        return 0;
    if ((unsigned)r->actor_aff > (unsigned)XMP_AFF_OUTCAST ||
        (unsigned)r->actor_role > (unsigned)XMP_ROLE_VISITOR)
        return 0;
    if (!cfg_valid(&r->cfg))
        return 0;
    if (!bool_field_ok(r->destroy) || !bool_field_ok(r->has_destroy_alt) ||
        !bool_field_ok(r->has_destroy_reason))
        return 0;
    if (!bounded_len(r->destroy_alt, sizeof r->destroy_alt, &n) ||
        n >= MDG_JID_MAX)
        return 0;
    if (r->has_destroy_alt) {
        if (!canonical_bare_or_full(r->destroy_alt))
            return 0;
    } else if (n != 0) {
        return 0;
    }
    if (!bounded_len(r->destroy_reason, sizeof r->destroy_reason, &n) ||
        n > MDG_MUC_TEXT_MAX)
        return 0;
    if (r->has_destroy_reason) {
        if (n == 0)
            return 0;
    } else if (n != 0) {
        return 0;
    }
    if (r->item_count > MDG_MUC_ADMIN_ITEMS_MAX)
        return 0;
    if (r->item_count > 0 && !r->items)
        return 0;
    if (r->subop == MDG_MUC_SUB_ADMIN_AFF ||
        r->subop == MDG_MUC_SUB_ADMIN_ROLE) {
        if (r->item_count < 1 || r->item_count > MDG_MUC_ADMIN_ITEMS_MAX)
            return 0;
        kind_aff = r->subop == MDG_MUC_SUB_ADMIN_AFF ? 1u : 0u;
        for (i = 0; i < r->item_count; i++) {
            if (!admin_item_valid(&r->items[i], (int)kind_aff))
                return 0;
        }
    } else if (r->item_count != 0) {
        return 0;
    }
    return 1;
}

void mdg_muc_cfg_request_free(mdg_muc_cfg_request *r)
{
    if (!r)
        return;
    free(r->items);
    memset(r, 0, sizeof *r);
}

size_t mdg_muc_cfg_request_size(const mdg_muc_cfg_request *r)
{
    size_t total = 16u;
    size_t i;

    if (!req_fields_valid(r))
        return 0;
    if (size_str(r->room, &total, MDG_ASYNC_MUC_CONFIG_REQUEST_CAP) != 0 ||
        size_str(r->archive, &total, MDG_ASYNC_MUC_CONFIG_REQUEST_CAP) != 0)
        return 0;
    if (add_size(&total, 8u + 8u + 8u,
                 MDG_ASYNC_MUC_CONFIG_REQUEST_CAP) != 0)
        return 0;
    if (size_str(r->actor_bare, &total, MDG_ASYNC_MUC_CONFIG_REQUEST_CAP) !=
            0 ||
        size_str(r->actor_full, &total, MDG_ASYNC_MUC_CONFIG_REQUEST_CAP) !=
            0 ||
        size_str(r->actor_nick, &total, MDG_ASYNC_MUC_CONFIG_REQUEST_CAP) !=
            0)
        return 0;
    if (add_size(&total, 8u, MDG_ASYNC_MUC_CONFIG_REQUEST_CAP) != 0)
        return 0;
    if (cfg_size(&r->cfg, &total, MDG_ASYNC_MUC_CONFIG_REQUEST_CAP) != 0)
        return 0;
    if (size_str(r->destroy_alt, &total, MDG_ASYNC_MUC_CONFIG_REQUEST_CAP) !=
            0 ||
        size_str(r->destroy_reason, &total,
                 MDG_ASYNC_MUC_CONFIG_REQUEST_CAP) != 0)
        return 0;
    if (add_size(&total, 4u, MDG_ASYNC_MUC_CONFIG_REQUEST_CAP) != 0)
        return 0;
    for (i = 0; i < r->item_count; i++) {
        const mdg_muc_admin_item *it = &r->items[i];

        if (add_size(&total, 20u, MDG_ASYNC_MUC_CONFIG_REQUEST_CAP) != 0)
            return 0;
        if (size_str(it->jid, &total, MDG_ASYNC_MUC_CONFIG_REQUEST_CAP) !=
                0 ||
            size_str(it->nick, &total, MDG_ASYNC_MUC_CONFIG_REQUEST_CAP) !=
                0 ||
            size_str(it->reason, &total,
                     MDG_ASYNC_MUC_CONFIG_REQUEST_CAP) != 0)
            return 0;
    }
    return total;
}

int mdg_muc_cfg_request_pack(void *buf, size_t cap,
                             const mdg_muc_cfg_request *r, size_t *out_len)
{
    mdg_aw_writer w;
    size_t need;
    size_t i;

    if (out_len)
        *out_len = 0;
    if (!buf)
        return -1;
    need = mdg_muc_cfg_request_size(r);
    if (need == 0 || cap < need)
        return -1;
    mdg_aw_writer_init(&w, buf, cap);
    if (mdg_aw_put_u32(&w, MDG_MUC_ASYNC_REQ_VERSION) != 0 ||
        mdg_aw_put_u32(&w, r->subop) != 0 ||
        mdg_aw_put_u32(&w, req_flags_of(r)) != 0 ||
        mdg_aw_put_u32(&w, 0) != 0 ||
        mdg_aw_put_str(&w, r->room) != 0 ||
        mdg_aw_put_str(&w, r->archive) != 0 ||
        mdg_aw_put_u64(&w, r->room_gen) != 0 ||
        mdg_aw_put_u64(&w, (uint64_t)r->now_ms) != 0 ||
        mdg_aw_put_u64(&w, (uint64_t)r->lock_timeout_ms) != 0 ||
        mdg_aw_put_str(&w, r->actor_bare) != 0 ||
        mdg_aw_put_str(&w, r->actor_full) != 0 ||
        mdg_aw_put_str(&w, r->actor_nick) != 0 ||
        mdg_aw_put_u32(&w, (uint32_t)r->actor_aff) != 0 ||
        mdg_aw_put_u32(&w, (uint32_t)r->actor_role) != 0 ||
        cfg_pack(&w, &r->cfg) != 0 ||
        mdg_aw_put_str(&w, r->destroy_alt) != 0 ||
        mdg_aw_put_str(&w, r->destroy_reason) != 0 ||
        mdg_aw_put_u32(&w, r->item_count) != 0)
        return -1;
    for (i = 0; i < r->item_count; i++) {
        const mdg_muc_admin_item *it = &r->items[i];

        if (mdg_aw_put_u32(&w, (uint32_t)it->is_aff) != 0 ||
            mdg_aw_put_u32(&w, (uint32_t)it->role) != 0 ||
            mdg_aw_put_u32(&w, (uint32_t)it->aff) != 0 ||
            mdg_aw_put_u32(&w, (uint32_t)it->has_nick) != 0 ||
            mdg_aw_put_str(&w, it->jid) != 0 ||
            mdg_aw_put_str(&w, it->nick) != 0 ||
            mdg_aw_put_u32(&w, (uint32_t)it->has_reason) != 0 ||
            mdg_aw_put_str(&w, it->reason) != 0)
            return -1;
    }
    if (mdg_aw_writer_overflow(&w) || mdg_aw_writer_len(&w) != need)
        return -1;
    if (out_len)
        *out_len = need;
    return 0;
}

int mdg_muc_cfg_request_unpack(const void *payload, size_t len,
                               mdg_muc_cfg_request *out)
{
    mdg_aw_reader r;
    uint32_t version = 0;
    uint32_t subop = 0;
    uint32_t flags = 0;
    uint32_t reserved = 0;
    uint32_t aff = 0;
    uint32_t role = 0;
    uint32_t count = 0;
    uint64_t now_ms = 0;
    uint64_t lock_timeout_ms = 0;
    size_t i;

    if (!out)
        return -1;
    memset(out, 0, sizeof *out);
    if (!payload || len < 16u || len > MDG_ASYNC_MUC_CONFIG_REQUEST_CAP)
        return -1;
    mdg_aw_reader_init(&r, payload, len);
    if (mdg_aw_get_u32(&r, &version) != 0 ||
        mdg_aw_get_u32(&r, &subop) != 0 ||
        mdg_aw_get_u32(&r, &flags) != 0 ||
        mdg_aw_get_u32(&r, &reserved) != 0)
        return -1;
    if (version != MDG_MUC_ASYNC_REQ_VERSION || reserved != 0 ||
        (flags & ~MDG_MUC_CFG_REQ_FLAG_ALL) != 0 || subop > 255u ||
        subop < MDG_MUC_SUB_JOIN_CREATE ||
        subop > MDG_MUC_SUB_COMPENSATE_DESTROY)
        return -1;
    out->subop = (uint8_t)subop;
    out->flags = (uint8_t)flags;
    out->had_occupants =
        (flags & MDG_MUC_CFG_REQ_FLAG_HAD_OCCUPANTS) != 0;
    out->send_self = (flags & MDG_MUC_CFG_REQ_FLAG_SEND_SELF) != 0;
    out->destroy = (flags & MDG_MUC_CFG_REQ_FLAG_DESTROY) != 0;
    out->has_destroy_alt =
        (flags & MDG_MUC_CFG_REQ_FLAG_HAS_DESTROY_ALT) != 0;
    out->has_destroy_reason =
        (flags & MDG_MUC_CFG_REQ_FLAG_HAS_DESTROY_REASON) != 0;
    if (mdg_aw_get_str(&r, out->room, sizeof out->room) != 0 ||
        mdg_aw_get_str(&r, out->archive, sizeof out->archive) != 0 ||
        mdg_aw_get_u64(&r, &out->room_gen) != 0 ||
        mdg_aw_get_u64(&r, &now_ms) != 0 ||
        mdg_aw_get_u64(&r, &lock_timeout_ms) != 0 ||
        mdg_aw_get_str(&r, out->actor_bare, sizeof out->actor_bare) != 0 ||
        mdg_aw_get_str(&r, out->actor_full, sizeof out->actor_full) != 0 ||
        mdg_aw_get_str(&r, out->actor_nick, sizeof out->actor_nick) != 0 ||
        mdg_aw_get_u32(&r, &aff) != 0 ||
        mdg_aw_get_u32(&r, &role) != 0)
        goto fail;
    if (aff > (uint32_t)XMP_AFF_OUTCAST ||
        role > (uint32_t)XMP_ROLE_VISITOR ||
        now_ms > (uint64_t)INT64_MAX ||
        lock_timeout_ms > (uint64_t)INT64_MAX)
        goto fail;
    out->now_ms = (int64_t)now_ms;
    out->lock_timeout_ms = (int64_t)lock_timeout_ms;
    out->actor_aff = (xmp_affiliation)aff;
    out->actor_role = (xmp_role)role;
    if (cfg_unpack(&r, &out->cfg) != 0)
        goto fail;
    if (mdg_aw_get_str(&r, out->destroy_alt, sizeof out->destroy_alt) !=
            0 ||
        mdg_aw_get_str(&r, out->destroy_reason,
                       sizeof out->destroy_reason) != 0 ||
        mdg_aw_get_u32(&r, &count) != 0)
        goto fail;
    if (count > MDG_MUC_ADMIN_ITEMS_MAX)
        goto fail;
    if (count > 0) {
        out->items = calloc(count, sizeof *out->items);
        if (!out->items)
            goto fail;
        out->item_count = count;
    }
    for (i = 0; i < count; i++) {
        mdg_muc_admin_item *it = &out->items[i];
        uint32_t is_aff = 0;
        uint32_t irole = 0;
        uint32_t iaff = 0;
        uint32_t has_nick = 0;
        uint32_t has_reason = 0;

        if (mdg_aw_get_u32(&r, &is_aff) != 0 ||
            mdg_aw_get_u32(&r, &irole) != 0 ||
            mdg_aw_get_u32(&r, &iaff) != 0 ||
            mdg_aw_get_u32(&r, &has_nick) != 0 ||
            mdg_aw_get_str(&r, it->jid, sizeof it->jid) != 0 ||
            mdg_aw_get_str(&r, it->nick, sizeof it->nick) != 0 ||
            mdg_aw_get_u32(&r, &has_reason) != 0 ||
            mdg_aw_get_str(&r, it->reason, sizeof it->reason) != 0)
            goto fail;
        if (is_aff > 1u || irole > (uint32_t)XMP_ROLE_VISITOR ||
            iaff > (uint32_t)XMP_AFF_OUTCAST || has_nick > 1u ||
            has_reason > 1u)
            goto fail;
        it->is_aff = (int)is_aff;
        it->role = (xmp_role)irole;
        it->aff = (xmp_affiliation)iaff;
        it->has_nick = (int)has_nick;
        it->has_reason = (int)has_reason;
    }
    if (!mdg_aw_reader_done(&r) || !req_fields_valid(out))
        goto fail;
    return 0;

fail:
    mdg_muc_cfg_request_free(out);
    return -1;
}

/* ---- room DTO / response codec ----------------------------------------- */

static int room_dto_valid(const mdg_muc_room_dto *room)
{
    size_t n = 0;

    if (!room)
        return 0;
    if (!canonical_bare(room->jid))
        return 0;
    if (!bounded_len(room->archive, sizeof room->archive, &n) || n == 0)
        return 0;
    if ((unsigned)room->state > (unsigned)XMP_ROOM_ACTIVE)
        return 0;
    if (!bool_field_ok(room->created) || !bool_field_ok(room->has_subject_ts) ||
        !bool_field_ok(room->has_lock_deadline))
        return 0;
    if (!bounded_len(room->subject, sizeof room->subject, &n) ||
        n > MDG_MUC_TEXT_MAX)
        return 0;
    if (!cfg_valid(&room->cfg))
        return 0;
    if ((unsigned)room->owner_aff > (unsigned)XMP_AFF_OUTCAST)
        return 0;
    return 1;
}

static int room_dto_size(const mdg_muc_room_dto *room, size_t *total,
                         size_t cap)
{
    if (!room_dto_valid(room))
        return -1;
    if (size_str(room->jid, total, cap) != 0 ||
        size_str(room->archive, total, cap) != 0)
        return -1;
    if (add_size(total, 8u, cap) != 0) /* state, created */
        return -1;
    if (size_str(room->subject, total, cap) != 0 ||
        add_size(total, 4u + 8u, cap) != 0) /* has_subject_ts, ts */
        return -1;
    if (cfg_size(&room->cfg, total, cap) != 0 ||
        add_size(total, 4u + 4u + 8u, cap) != 0) /* owner, has_dl, dl */
        return -1;
    return 0;
}

static int room_dto_pack(mdg_aw_writer *w, const mdg_muc_room_dto *room)
{
    if (!room_dto_valid(room))
        return -1;
    if (mdg_aw_put_str(w, room->jid) != 0 ||
        mdg_aw_put_str(w, room->archive) != 0 ||
        mdg_aw_put_u32(w, (uint32_t)room->state) != 0 ||
        mdg_aw_put_u32(w, (uint32_t)room->created) != 0 ||
        mdg_aw_put_str(w, room->subject) != 0 ||
        mdg_aw_put_u32(w, (uint32_t)room->has_subject_ts) != 0 ||
        mdg_aw_put_u64(w, (uint64_t)room->subject_ts) != 0 ||
        cfg_pack(w, &room->cfg) != 0 ||
        mdg_aw_put_u32(w, (uint32_t)room->owner_aff) != 0 ||
        mdg_aw_put_u32(w, (uint32_t)room->has_lock_deadline) != 0 ||
        mdg_aw_put_u64(w, (uint64_t)room->lock_deadline_ms) != 0)
        return -1;
    return 0;
}

static int room_dto_unpack(mdg_aw_reader *r, mdg_muc_room_dto *room)
{
    uint32_t state = 0;
    uint32_t created = 0;
    uint32_t has_ts = 0;
    uint64_t ts = 0;
    uint32_t owner = 0;
    uint32_t has_dl = 0;
    uint64_t dl = 0;

    memset(room, 0, sizeof *room);
    if (mdg_aw_get_str(r, room->jid, sizeof room->jid) != 0 ||
        mdg_aw_get_str(r, room->archive, sizeof room->archive) != 0 ||
        mdg_aw_get_u32(r, &state) != 0 ||
        mdg_aw_get_u32(r, &created) != 0 ||
        mdg_aw_get_str(r, room->subject, sizeof room->subject) != 0 ||
        mdg_aw_get_u32(r, &has_ts) != 0 ||
        mdg_aw_get_u64(r, &ts) != 0 ||
        cfg_unpack(r, &room->cfg) != 0 ||
        mdg_aw_get_u32(r, &owner) != 0 ||
        mdg_aw_get_u32(r, &has_dl) != 0 ||
        mdg_aw_get_u64(r, &dl) != 0)
        return -1;
    if (state > (uint32_t)XMP_ROOM_ACTIVE || created > 1u ||
        has_ts > 1u || owner > (uint32_t)XMP_AFF_OUTCAST ||
        has_dl > 1u)
        return -1;
    room->state = (xmp_room_state)state;
    room->created = (int)created;
    room->has_subject_ts = (int)has_ts;
    room->subject_ts = (int64_t)ts;
    room->owner_aff = (xmp_affiliation)owner;
    room->has_lock_deadline = (int)has_dl;
    room->lock_deadline_ms = (int64_t)dl;
    return room_dto_valid(room) ? 0 : -1;
}

static int resp_flags_of(const mdg_muc_cfg_response *r)
{
    uint32_t f = 0;

    if (r->destroyed)
        f |= MDG_MUC_CFG_RESP_FLAG_DESTROYED;
    if (r->created)
        f |= MDG_MUC_CFG_RESP_FLAG_CREATED;
    if (r->changed)
        f |= MDG_MUC_CFG_RESP_FLAG_CHANGED;
    if (r->state_valid)
        f |= MDG_MUC_CFG_RESP_FLAG_STATE_VALID;
    if (r->room.jid[0] != '\0')
        f |= MDG_MUC_CFG_RESP_FLAG_ROOM_VALID;
    return (int)f;
}

static int resp_fields_valid(const mdg_muc_cfg_response *r)
{
    if (!r)
        return 0;
    if ((unsigned)r->outcome > (unsigned)MDG_MUC_OP_NICK_RESERVED)
        return 0;
    if (!bool_field_ok(r->destroyed) || !bool_field_ok(r->created) ||
        !bool_field_ok(r->changed) || !bool_field_ok(r->state_valid))
        return 0;
    if ((unsigned)r->state > (unsigned)XMP_ROOM_ACTIVE)
        return 0;
    if (!r->state_valid && r->state != XMP_ROOM_LOCKED)
        return 0;
    if (!cfg_valid(&r->cfg))
        return 0;
    if (r->room.jid[0] != '\0' && !room_dto_valid(&r->room))
        return 0;
    return 1;
}

void mdg_muc_cfg_response_free(mdg_muc_cfg_response *r)
{
    if (!r)
        return;
    memset(r, 0, sizeof *r);
}

size_t mdg_muc_cfg_response_size(const mdg_muc_cfg_response *r)
{
    size_t total = 16u;

    if (!resp_fields_valid(r))
        return 0;
    if (cfg_size(&r->cfg, &total, MDG_ASYNC_MUC_CONFIG_RESPONSE_CAP) != 0)
        return 0;
    if (r->room.jid[0] != '\0' &&
        room_dto_size(&r->room, &total,
                      MDG_ASYNC_MUC_CONFIG_RESPONSE_CAP) != 0)
        return 0;
    return total;
}

int mdg_muc_cfg_response_pack(void *buf, size_t cap,
                              const mdg_muc_cfg_response *r, size_t *out_len)
{
    mdg_aw_writer w;
    size_t need;

    if (out_len)
        *out_len = 0;
    if (!buf)
        return -1;
    need = mdg_muc_cfg_response_size(r);
    if (need == 0 || cap < need)
        return -1;
    mdg_aw_writer_init(&w, buf, cap);
    if (mdg_aw_put_u32(&w, MDG_MUC_ASYNC_RESP_VERSION) != 0 ||
        mdg_aw_put_u32(&w, (uint32_t)r->outcome) != 0 ||
        mdg_aw_put_u32(&w, (uint32_t)resp_flags_of(r)) != 0 ||
        mdg_aw_put_u32(&w, (uint32_t)r->state) != 0 ||
        cfg_pack(&w, &r->cfg) != 0)
        return -1;
    if (r->room.jid[0] != '\0' && room_dto_pack(&w, &r->room) != 0)
        return -1;
    if (mdg_aw_writer_overflow(&w) || mdg_aw_writer_len(&w) != need)
        return -1;
    if (out_len)
        *out_len = need;
    return 0;
}

int mdg_muc_cfg_response_unpack(const void *payload, size_t len,
                                mdg_muc_cfg_response *out)
{
    mdg_aw_reader r;
    uint32_t version = 0;
    uint32_t outcome = 0;
    uint32_t flags = 0;
    uint32_t state = 0;

    if (!out)
        return -1;
    memset(out, 0, sizeof *out);
    if (!payload || len < 16u || len > MDG_ASYNC_MUC_CONFIG_RESPONSE_CAP)
        return -1;
    mdg_aw_reader_init(&r, payload, len);
    if (mdg_aw_get_u32(&r, &version) != 0 ||
        mdg_aw_get_u32(&r, &outcome) != 0 ||
        mdg_aw_get_u32(&r, &flags) != 0 ||
        mdg_aw_get_u32(&r, &state) != 0)
        return -1;
    if (version != MDG_MUC_ASYNC_RESP_VERSION ||
        outcome > (uint32_t)MDG_MUC_OP_NICK_RESERVED ||
        (flags & ~MDG_MUC_CFG_RESP_FLAG_ALL) != 0 ||
        state > (uint32_t)XMP_ROOM_ACTIVE)
        return -1;
    out->outcome = (mdg_muc_outcome)outcome;
    out->destroyed =
        (flags & MDG_MUC_CFG_RESP_FLAG_DESTROYED) != 0;
    out->created = (flags & MDG_MUC_CFG_RESP_FLAG_CREATED) != 0;
    out->changed = (flags & MDG_MUC_CFG_RESP_FLAG_CHANGED) != 0;
    out->state_valid = (flags & MDG_MUC_CFG_RESP_FLAG_STATE_VALID) != 0;
    out->state = (xmp_room_state)state;
    if (cfg_unpack(&r, &out->cfg) != 0)
        goto fail;
    if ((flags & MDG_MUC_CFG_RESP_FLAG_ROOM_VALID) != 0) {
        if (room_dto_unpack(&r, &out->room) != 0)
            goto fail;
    }
    if (!mdg_aw_reader_done(&r) || !resp_fields_valid(out))
        goto fail;
    return 0;

fail:
    mdg_muc_cfg_response_free(out);
    return -1;
}

/* ---- MUC_LEAVE_BG codec ------------------------------------------------ */

static int leave_bg_req_valid(const mdg_muc_leave_bg_request *r)
{
    size_t n = 0;

    if (!r)
        return 0;
    if (r->mode < MDG_MUC_LEAVE_CLIENT_EMPTY ||
        r->mode > MDG_MUC_LEAVE_COMPENSATE)
        return 0;
    if (!bool_field_ok(r->send_self) || r->reserved != 0)
        return 0;
    if (!bounded_len(r->room, sizeof r->room, &n) || !canonical_bare(r->room))
        return 0;
    if (!bounded_len(r->archive, sizeof r->archive, &n) || n == 0)
        return 0;
    if (!bounded_len(r->leaver_bare, sizeof r->leaver_bare, &n) ||
        !canonical_bare(r->leaver_bare))
        return 0;
    if (!bounded_len(r->leaver_full, sizeof r->leaver_full, &n) ||
        !canonical_full(r->leaver_full))
        return 0;
    if (!bounded_len(r->nick, sizeof r->nick, &n) ||
        n > MDG_RESOURCE_MAX - 1u)
        return 0;
    if (n > 0 && !canonical_resource(r->nick))
        return 0;
    if ((unsigned)r->aff > (unsigned)XMP_AFF_OUTCAST ||
        (unsigned)r->role > (unsigned)XMP_ROLE_VISITOR)
        return 0;
    return 1;
}

void mdg_muc_leave_bg_request_free(mdg_muc_leave_bg_request *r)
{
    if (!r)
        return;
    memset(r, 0, sizeof *r);
}

size_t mdg_muc_leave_bg_request_size(const mdg_muc_leave_bg_request *r)
{
    size_t total = 20u;

    if (!leave_bg_req_valid(r))
        return 0;
    if (size_str(r->room, &total, MDG_ASYNC_MUC_LEAVE_BG_REQUEST_CAP) != 0 ||
        size_str(r->archive, &total, MDG_ASYNC_MUC_LEAVE_BG_REQUEST_CAP) !=
            0 ||
        add_size(&total, 8u, MDG_ASYNC_MUC_LEAVE_BG_REQUEST_CAP) != 0 ||
        size_str(r->leaver_bare, &total,
                 MDG_ASYNC_MUC_LEAVE_BG_REQUEST_CAP) != 0 ||
        size_str(r->leaver_full, &total,
                 MDG_ASYNC_MUC_LEAVE_BG_REQUEST_CAP) != 0 ||
        size_str(r->nick, &total, MDG_ASYNC_MUC_LEAVE_BG_REQUEST_CAP) != 0 ||
        add_size(&total, 8u, MDG_ASYNC_MUC_LEAVE_BG_REQUEST_CAP) != 0)
        return 0;
    return total;
}

int mdg_muc_leave_bg_request_pack(void *buf, size_t cap,
                                  const mdg_muc_leave_bg_request *r,
                                  size_t *out_len)
{
    mdg_aw_writer w;
    size_t need;

    if (out_len)
        *out_len = 0;
    if (!buf || !r)
        return -1;
    need = mdg_muc_leave_bg_request_size(r);
    if (need == 0 || cap < need)
        return -1;
    mdg_aw_writer_init(&w, buf, cap);
    if (mdg_aw_put_u32(&w, MDG_MUC_ASYNC_REQ_VERSION) != 0 ||
        mdg_aw_put_u32(&w, r->mode) != 0 ||
        mdg_aw_put_u32(&w, r->send_self) != 0 ||
        mdg_aw_put_u32(&w, r->reserved) != 0 ||
        mdg_aw_put_u32(&w, r->chain_flags) != 0 ||
        mdg_aw_put_str(&w, r->room) != 0 ||
        mdg_aw_put_str(&w, r->archive) != 0 ||
        mdg_aw_put_u64(&w, r->room_gen) != 0 ||
        mdg_aw_put_str(&w, r->leaver_bare) != 0 ||
        mdg_aw_put_str(&w, r->leaver_full) != 0 ||
        mdg_aw_put_str(&w, r->nick) != 0 ||
        mdg_aw_put_u32(&w, (uint32_t)r->aff) != 0 ||
        mdg_aw_put_u32(&w, (uint32_t)r->role) != 0 ||
        mdg_aw_writer_overflow(&w) || mdg_aw_writer_len(&w) != need)
        return -1;
    if (out_len)
        *out_len = need;
    return 0;
}

int mdg_muc_leave_bg_request_unpack(const void *payload, size_t len,
                                    mdg_muc_leave_bg_request *out)
{
    mdg_aw_reader r;
    uint32_t version = 0;
    uint32_t mode = 0;
    uint32_t send_self = 0;
    uint32_t reserved = 0;
    uint32_t chain_flags = 0;
    uint32_t aff = 0;
    uint32_t role = 0;

    if (!out)
        return -1;
    memset(out, 0, sizeof *out);
    if (!payload || len < 20u || len > MDG_ASYNC_MUC_LEAVE_BG_REQUEST_CAP)
        return -1;
    mdg_aw_reader_init(&r, payload, len);
    if (mdg_aw_get_u32(&r, &version) != 0 ||
        mdg_aw_get_u32(&r, &mode) != 0 ||
        mdg_aw_get_u32(&r, &send_self) != 0 ||
        mdg_aw_get_u32(&r, &reserved) != 0 ||
        mdg_aw_get_u32(&r, &chain_flags) != 0)
        return -1;
    if (version != MDG_MUC_ASYNC_REQ_VERSION ||
        mode < MDG_MUC_LEAVE_CLIENT_EMPTY ||
        mode > MDG_MUC_LEAVE_COMPENSATE || send_self > 1u ||
        reserved != 0 || chain_flags > 255u)
        return -1;
    out->mode = (uint8_t)mode;
    out->send_self = (uint8_t)send_self;
    out->chain_flags = (uint8_t)chain_flags;
    if (mdg_aw_get_str(&r, out->room, sizeof out->room) != 0 ||
        mdg_aw_get_str(&r, out->archive, sizeof out->archive) != 0 ||
        mdg_aw_get_u64(&r, &out->room_gen) != 0 ||
        mdg_aw_get_str(&r, out->leaver_bare, sizeof out->leaver_bare) != 0 ||
        mdg_aw_get_str(&r, out->leaver_full, sizeof out->leaver_full) != 0 ||
        mdg_aw_get_str(&r, out->nick, sizeof out->nick) != 0 ||
        mdg_aw_get_u32(&r, &aff) != 0 ||
        mdg_aw_get_u32(&r, &role) != 0)
        return -1;
    if (aff > (uint32_t)XMP_AFF_OUTCAST ||
        role > (uint32_t)XMP_ROLE_VISITOR)
        return -1;
    out->aff = (xmp_affiliation)aff;
    out->role = (xmp_role)role;
    if (!mdg_aw_reader_done(&r) || !leave_bg_req_valid(out)) {
        mdg_muc_leave_bg_request_free(out);
        return -1;
    }
    return 0;
}

void mdg_muc_leave_bg_response_free(mdg_muc_leave_bg_response *r)
{
    if (r)
        memset(r, 0, sizeof *r);
}

size_t mdg_muc_leave_bg_response_size(const mdg_muc_leave_bg_response *r)
{
    if (!r || (unsigned)r->outcome > (unsigned)MDG_MUC_OP_NICK_RESERVED ||
        (r->flags & ~MDG_MUC_LEAVE_BG_RESP_FLAG_ALL) != 0)
        return 0;
    return 16u;
}

int mdg_muc_leave_bg_response_pack(void *buf, size_t cap,
                                   const mdg_muc_leave_bg_response *r,
                                   size_t *out_len)
{
    mdg_aw_writer w;
    size_t need;

    if (out_len)
        *out_len = 0;
    if (!buf || !r)
        return -1;
    need = mdg_muc_leave_bg_response_size(r);
    if (need == 0 || cap < need)
        return -1;
    mdg_aw_writer_init(&w, buf, cap);
    if (mdg_aw_put_u32(&w, MDG_MUC_ASYNC_RESP_VERSION) != 0 ||
        mdg_aw_put_u32(&w, (uint32_t)r->outcome) != 0 ||
        mdg_aw_put_u32(&w, r->flags) != 0 ||
        mdg_aw_put_u32(&w, 0u) != 0 ||
        mdg_aw_writer_overflow(&w) || mdg_aw_writer_len(&w) != need)
        return -1;
    if (out_len)
        *out_len = need;
    return 0;
}

int mdg_muc_leave_bg_response_unpack(const void *payload, size_t len,
                                     mdg_muc_leave_bg_response *out)
{
    mdg_aw_reader r;
    uint32_t version = 0;
    uint32_t outcome = 0;
    uint32_t flags = 0;
    uint32_t reserved = 0;

    if (!out)
        return -1;
    memset(out, 0, sizeof *out);
    if (!payload || len != 16u)
        return -1;
    mdg_aw_reader_init(&r, payload, len);
    if (mdg_aw_get_u32(&r, &version) != 0 ||
        mdg_aw_get_u32(&r, &outcome) != 0 ||
        mdg_aw_get_u32(&r, &flags) != 0 ||
        mdg_aw_get_u32(&r, &reserved) != 0)
        return -1;
    if (version != MDG_MUC_ASYNC_RESP_VERSION || reserved != 0 ||
        outcome > (uint32_t)MDG_MUC_OP_NICK_RESERVED ||
        (flags & ~MDG_MUC_LEAVE_BG_RESP_FLAG_ALL) != 0 ||
        !mdg_aw_reader_done(&r))
        return -1;
    out->outcome = (mdg_muc_outcome)outcome;
    out->flags = flags;
    return 0;
}

/* ---- MUC_ARCHIVE (SUBJECT + GROUPCHAT) codec ---------------------------- */

static int archive_read_alloc(mdg_aw_reader *r, size_t max, int allow_zero,
                              int nonnull_zero, unsigned char **out,
                              size_t *out_len)
{
    size_t pos;
    size_t avail;
    uint32_t n = 0;
    unsigned char *buf;

    if (out)
        *out = NULL;
    if (out_len)
        *out_len = 0;
    if (!r || !out || !out_len || r->error || r->pos > r->len ||
        r->len - r->pos < 4u)
        return -1;
    pos = r->pos;
    n = (uint32_t)r->buf[pos] |
        ((uint32_t)r->buf[pos + 1] << 8) |
        ((uint32_t)r->buf[pos + 2] << 16) |
        ((uint32_t)r->buf[pos + 3] << 24);
    pos += 4u;
    avail = r->len - pos;
    if ((size_t)n > max || (n == 0 && !allow_zero) || (size_t)n > avail)
        return -1;
    if (n == 0) {
        r->pos = pos;
        if (nonnull_zero) {
            buf = (unsigned char *)malloc(1u);
            if (!buf)
                return -1;
            buf[0] = '\0';
            *out = buf;
        }
        return 0;
    }
    buf = (unsigned char *)malloc((size_t)n + (nonnull_zero ? 1u : 0u));
    if (!buf)
        return -1;
    memcpy(buf, r->buf + pos, n);
    if (nonnull_zero)
        buf[n] = '\0';
    r->pos = pos + (size_t)n;
    *out = buf;
    *out_len = (size_t)n;
    return 0;
}

static int archive_distinct_valid(const mdg_muc_archive_async_request *r)
{
    size_t i;
    size_t j;

    if (r->distinct_count > MDG_MUC_MAX_OCCUPANTS)
        return 0;
    if (r->distinct_count > 0 && !r->distinct_bares)
        return 0;
    for (i = 0; i < r->distinct_count; i++) {
        size_t n = 0;

        if (!bounded_len(r->distinct_bares[i],
                         sizeof r->distinct_bares[i], &n) ||
            !canonical_bare(r->distinct_bares[i]))
            return 0;
        for (j = 0; j < i; j++) {
            if (strcmp(r->distinct_bares[i], r->distinct_bares[j]) == 0)
                return 0;
        }
    }
    return 1;
}

static int archive_req_valid(const mdg_muc_archive_async_request *r)
{
    size_t n = 0;

    if (!r)
        return 0;
    if (r->subop != MDG_MUC_SUB_SUBJECT &&
        r->subop != MDG_MUC_SUB_GROUPCHAT)
        return 0;
    if ((r->flags & ~MDG_MUC_ARCHIVE_REQ_FLAG_ALL) != 0 ||
        r->reserved != 0)
        return 0;
    if (!bool_field_ok(r->whois_anyone) || r->ts < 0)
        return 0;
    if (!bounded_len(r->room, sizeof r->room, &n) || !canonical_bare(r->room))
        return 0;
    if (!bounded_len(r->archive, sizeof r->archive, &n) || n == 0)
        return 0;
    if (!bounded_len(r->sender_bare, sizeof r->sender_bare, &n) ||
        !canonical_bare(r->sender_bare))
        return 0;
    if (!r->base_blob || r->base_len == 0 ||
        r->base_len > MDG_MUC_ASYNC_BLOB_MAX)
        return 0;
    if (r->subop == MDG_MUC_SUB_SUBJECT) {
        if (r->flags != 0 || r->body != NULL || r->body_len != 0 ||
            r->distinct_count != 0 || r->distinct_bares != NULL)
            return 0;
        if (!bounded_len(r->subject, sizeof r->subject, &n) ||
            n > MDG_MUC_TEXT_MAX)
            return 0;
        return 1;
    }
    if (!bounded_len(r->subject, sizeof r->subject, &n) || n != 0)
        return 0;
    if ((r->flags & MDG_MUC_ARCHIVE_REQ_FLAG_HAS_BODY) != 0) {
        if (!r->body || r->body_len > MDG_MUC_ASYNC_BODY_MAX ||
            memchr(r->body, '\0', r->body_len) != NULL ||
            r->body[r->body_len] != '\0')
            return 0;
    } else if (r->body != NULL || r->body_len != 0) {
        return 0;
    }
    return archive_distinct_valid(r);
}

void mdg_muc_archive_async_request_free(
    mdg_muc_archive_async_request *r)
{
    if (!r)
        return;
    free(r->base_blob);
    free(r->body);
    free(r->distinct_bares);
    memset(r, 0, sizeof *r);
}

size_t mdg_muc_archive_async_request_size(
    const mdg_muc_archive_async_request *r)
{
    size_t total = 16u;
    size_t i;

    if (!archive_req_valid(r))
        return 0;
    if (size_str(r->room, &total, MDG_ASYNC_MUC_ARCHIVE_REQUEST_CAP) != 0 ||
        size_str(r->archive, &total, MDG_ASYNC_MUC_ARCHIVE_REQUEST_CAP) !=
            0 ||
        add_size(&total, 8u, MDG_ASYNC_MUC_ARCHIVE_REQUEST_CAP) != 0 ||
        size_str(r->sender_bare, &total,
                 MDG_ASYNC_MUC_ARCHIVE_REQUEST_CAP) != 0 ||
        add_size(&total, 8u, MDG_ASYNC_MUC_ARCHIVE_REQUEST_CAP) != 0)
        return 0;
    if (r->subop == MDG_MUC_SUB_SUBJECT) {
        if (add_size(&total, 4u + r->base_len,
                     MDG_ASYNC_MUC_ARCHIVE_REQUEST_CAP) != 0 ||
            size_str(r->subject, &total,
                     MDG_ASYNC_MUC_ARCHIVE_REQUEST_CAP) != 0)
            return 0;
        return total;
    }
    if (add_size(&total, 4u +
                     ((r->flags & MDG_MUC_ARCHIVE_REQ_FLAG_HAS_BODY)
                          ? r->body_len
                          : 0u),
                 MDG_ASYNC_MUC_ARCHIVE_REQUEST_CAP) != 0 ||
        add_size(&total, 4u + r->base_len,
                 MDG_ASYNC_MUC_ARCHIVE_REQUEST_CAP) != 0 ||
        add_size(&total, 4u, MDG_ASYNC_MUC_ARCHIVE_REQUEST_CAP) != 0)
        return 0;
    for (i = 0; i < r->distinct_count; i++) {
        if (size_str(r->distinct_bares[i], &total,
                     MDG_ASYNC_MUC_ARCHIVE_REQUEST_CAP) != 0)
            return 0;
    }
    return total;
}

int mdg_muc_archive_async_request_pack(
    void *buf, size_t cap, const mdg_muc_archive_async_request *r,
    size_t *out_len)
{
    mdg_aw_writer w;
    size_t need;
    size_t i;

    if (out_len)
        *out_len = 0;
    if (!buf || !r)
        return -1;
    need = mdg_muc_archive_async_request_size(r);
    if (need == 0 || cap < need)
        return -1;
    mdg_aw_writer_init(&w, buf, cap);
    if (mdg_aw_put_u32(&w, MDG_MUC_ASYNC_REQ_VERSION) != 0 ||
        mdg_aw_put_u32(&w, r->subop) != 0 ||
        mdg_aw_put_u32(&w, (uint32_t)r->whois_anyone) != 0 ||
        mdg_aw_put_u32(&w, r->flags) != 0 ||
        mdg_aw_put_str(&w, r->room) != 0 ||
        mdg_aw_put_str(&w, r->archive) != 0 ||
        mdg_aw_put_u64(&w, r->room_gen) != 0 ||
        mdg_aw_put_str(&w, r->sender_bare) != 0 ||
        mdg_aw_put_u64(&w, (uint64_t)r->ts) != 0)
        return -1;
    if (r->subop == MDG_MUC_SUB_SUBJECT) {
        if (mdg_aw_put_bytes(&w, r->base_blob, r->base_len) != 0 ||
            mdg_aw_put_str(&w, r->subject) != 0)
            return -1;
    } else {
        if ((r->flags & MDG_MUC_ARCHIVE_REQ_FLAG_HAS_BODY) != 0) {
            if (mdg_aw_put_bytes(&w, r->body, r->body_len) != 0)
                return -1;
        } else if (mdg_aw_put_bytes(&w, NULL, 0) != 0) {
            return -1;
        }
        if (mdg_aw_put_bytes(&w, r->base_blob, r->base_len) != 0 ||
            mdg_aw_put_u32(&w, r->distinct_count) != 0)
            return -1;
        for (i = 0; i < r->distinct_count; i++) {
            if (mdg_aw_put_str(&w, r->distinct_bares[i]) != 0)
                return -1;
        }
    }
    if (mdg_aw_writer_overflow(&w) || mdg_aw_writer_len(&w) != need)
        return -1;
    if (out_len)
        *out_len = need;
    return 0;
}

int mdg_muc_archive_async_request_unpack(
    const void *payload, size_t len, mdg_muc_archive_async_request *out)
{
    mdg_aw_reader r;
    uint32_t version = 0;
    uint32_t subop = 0;
    uint32_t whois = 0;
    uint32_t flags = 0;
    uint64_t ts = 0;
    uint32_t count = 0;
    size_t i;

    if (!out)
        return -1;
    memset(out, 0, sizeof *out);
    if (!payload || len < 16u || len > MDG_ASYNC_MUC_ARCHIVE_REQUEST_CAP)
        return -1;
    mdg_aw_reader_init(&r, payload, len);
    if (mdg_aw_get_u32(&r, &version) != 0 ||
        mdg_aw_get_u32(&r, &subop) != 0 ||
        mdg_aw_get_u32(&r, &whois) != 0 ||
        mdg_aw_get_u32(&r, &flags) != 0)
        return -1;
    if (version != MDG_MUC_ASYNC_REQ_VERSION ||
        (subop != MDG_MUC_SUB_SUBJECT && subop != MDG_MUC_SUB_GROUPCHAT) ||
        whois > 1u || (flags & ~MDG_MUC_ARCHIVE_REQ_FLAG_ALL) != 0)
        return -1;
    out->subop = (uint8_t)subop;
    out->flags = (uint8_t)flags;
    out->whois_anyone = (int)whois;
    if (mdg_aw_get_str(&r, out->room, sizeof out->room) != 0 ||
        mdg_aw_get_str(&r, out->archive, sizeof out->archive) != 0 ||
        mdg_aw_get_u64(&r, &out->room_gen) != 0 ||
        mdg_aw_get_str(&r, out->sender_bare, sizeof out->sender_bare) != 0 ||
        mdg_aw_get_u64(&r, &ts) != 0 || ts > (uint64_t)INT64_MAX)
        goto fail;
    if (subop == MDG_MUC_SUB_SUBJECT) {
        unsigned char *blob = NULL;
        size_t blob_len = 0;

        if (flags != 0)
            goto fail;
        if (archive_read_alloc(&r, MDG_MUC_ASYNC_BLOB_MAX, 0, 0, &blob,
                               &blob_len) != 0)
            goto fail;
        out->base_blob = blob;
        out->base_len = blob_len;
        if (mdg_aw_get_str(&r, out->subject, sizeof out->subject) != 0)
            goto fail;
    } else {
        unsigned char *raw = NULL;
        size_t raw_len = 0;

        if ((flags & MDG_MUC_ARCHIVE_REQ_FLAG_HAS_BODY) != 0) {
            if (archive_read_alloc(&r, MDG_MUC_ASYNC_BODY_MAX, 1, 1,
                                   &raw, &raw_len) != 0)
                goto fail;
            out->body = (char *)raw;
            out->body_len = raw_len;
        } else {
            if (archive_read_alloc(&r, MDG_MUC_ASYNC_BODY_MAX, 1, 0,
                                   &raw, &raw_len) != 0)
                goto fail;
            if (raw != NULL || raw_len != 0) {
                free(raw);
                goto fail;
            }
        }
        raw = NULL;
        if (archive_read_alloc(&r, MDG_MUC_ASYNC_BLOB_MAX, 0, 0, &raw,
                               &raw_len) != 0)
            goto fail;
        out->base_blob = raw;
        out->base_len = raw_len;
        if (mdg_aw_get_u32(&r, &count) != 0 ||
            count > MDG_MUC_MAX_OCCUPANTS)
            goto fail;
        if (count > 0) {
            out->distinct_bares =
                (char (*)[MDG_JID_MAX])calloc(count,
                                              sizeof *out->distinct_bares);
            if (!out->distinct_bares)
                goto fail;
            out->distinct_count = count;
        }
        for (i = 0; i < count; i++) {
            if (mdg_aw_get_str(&r, out->distinct_bares[i],
                               sizeof out->distinct_bares[i]) != 0)
                goto fail;
        }
    }
    out->ts = (int64_t)ts;
    if (!mdg_aw_reader_done(&r) || !archive_req_valid(out))
        goto fail;
    return 0;

fail:
    mdg_muc_archive_async_request_free(out);
    return -1;
}

void mdg_muc_archive_async_response_free(
    mdg_muc_archive_async_response *r)
{
    if (!r)
        return;
    free(r->leaf_bares);
    free(r->leaf_uids);
    memset(r, 0, sizeof *r);
}

static int archive_resp_subop(const mdg_muc_archive_async_response *r)
{
    return r->subop == MDG_MUC_SUB_GROUPCHAT ? MDG_MUC_SUB_GROUPCHAT
                                             : MDG_MUC_SUB_SUBJECT;
}

static int archive_resp_valid(const mdg_muc_archive_async_response *r)
{
    size_t n = 0;
    size_t i;
    size_t j;
    int subop;

    if (!r || (unsigned)r->outcome > (unsigned)MDG_MUC_OP_NICK_RESERVED ||
        r->reserved != 0)
        return 0;
    if (r->subop != 0 && r->subop != MDG_MUC_SUB_SUBJECT &&
        r->subop != MDG_MUC_SUB_GROUPCHAT)
        return 0;
    subop = archive_resp_subop(r);
    if (!bounded_len(r->room_uid, sizeof r->room_uid, &n) ||
        n >= XMP_UID_BUF)
        return 0;
    if (subop == MDG_MUC_SUB_SUBJECT) {
        if (!bool_field_ok(r->changed))
            return 0;
        if (r->leaf_count != 0 || r->leaf_bares != NULL ||
            r->leaf_uids != NULL)
            return 0;
        if (r->outcome == MDG_MUC_OP_OK && n == 0)
            return 0;
        if (r->outcome != MDG_MUC_OP_OK && n != 0)
            return 0;
        return 1;
    }
    if (r->changed != 0)
        return 0;
    if (r->outcome == MDG_MUC_OP_OK) {
        if (n == 0)
            return 0;
    } else if (n != 0) {
        return 0;
    }
    if (r->leaf_count > MDG_MUC_MAX_OCCUPANTS)
        return 0;
    if (r->outcome != MDG_MUC_OP_OK) {
        if (r->leaf_count != 0 || r->leaf_bares != NULL ||
            r->leaf_uids != NULL)
            return 0;
        return 1;
    }
    if (r->leaf_count == 0) {
        if (r->leaf_bares != NULL || r->leaf_uids != NULL)
            return 0;
        return 1;
    }
    if (!r->leaf_bares || !r->leaf_uids)
        return 0;
    for (i = 0; i < r->leaf_count; i++) {
        size_t un = 0;
        size_t jn = 0;

        if (!bounded_len(r->leaf_bares[i], sizeof r->leaf_bares[i], &jn) ||
            !canonical_bare(r->leaf_bares[i]))
            return 0;
        if (!bounded_len(r->leaf_uids[i], sizeof r->leaf_uids[i], &un) ||
            un == 0 || un >= XMP_UID_BUF)
            return 0;
        for (j = 0; j < i; j++) {
            if (strcmp(r->leaf_bares[i], r->leaf_bares[j]) == 0 ||
                strcmp(r->leaf_uids[i], r->leaf_uids[j]) == 0)
                return 0;
        }
    }
    return 1;
}

size_t mdg_muc_archive_async_response_size(
    const mdg_muc_archive_async_response *r)
{
    size_t total = 16u;
    size_t i;
    int subop;

    if (!archive_resp_valid(r))
        return 0;
    subop = archive_resp_subop(r);
    if (size_str(r->room_uid, &total,
                 MDG_ASYNC_MUC_ARCHIVE_RESPONSE_CAP) != 0)
        return 0;
    if (subop == MDG_MUC_SUB_GROUPCHAT) {
        if (add_size(&total, 4u,
                     MDG_ASYNC_MUC_ARCHIVE_RESPONSE_CAP) != 0)
            return 0;
        for (i = 0; i < r->leaf_count; i++) {
            if (size_str(r->leaf_bares[i], &total,
                         MDG_ASYNC_MUC_ARCHIVE_RESPONSE_CAP) != 0 ||
                size_str(r->leaf_uids[i], &total,
                         MDG_ASYNC_MUC_ARCHIVE_RESPONSE_CAP) != 0)
                return 0;
        }
    }
    return total;
}

int mdg_muc_archive_async_response_pack(
    void *buf, size_t cap, const mdg_muc_archive_async_response *r,
    size_t *out_len)
{
    mdg_aw_writer w;
    size_t need;
    size_t i;
    int subop;

    if (out_len)
        *out_len = 0;
    if (!buf || !r)
        return -1;
    need = mdg_muc_archive_async_response_size(r);
    if (need == 0 || cap < need)
        return -1;
    subop = archive_resp_subop(r);
    mdg_aw_writer_init(&w, buf, cap);
    if (mdg_aw_put_u32(&w, MDG_MUC_ASYNC_RESP_VERSION) != 0 ||
        mdg_aw_put_u32(&w, (uint32_t)r->outcome) != 0 ||
        mdg_aw_put_u32(&w, (uint32_t)r->changed) != 0 ||
        mdg_aw_put_u32(&w, subop == MDG_MUC_SUB_GROUPCHAT
                               ? MDG_MUC_ARCHIVE_RESP_FLAG_GROUPCHAT
                               : 0u) != 0 ||
        mdg_aw_put_str(&w, r->room_uid) != 0)
        return -1;
    if (subop == MDG_MUC_SUB_GROUPCHAT) {
        if (mdg_aw_put_u32(&w, r->leaf_count) != 0)
            return -1;
        for (i = 0; i < r->leaf_count; i++) {
            if (mdg_aw_put_str(&w, r->leaf_bares[i]) != 0 ||
                mdg_aw_put_str(&w, r->leaf_uids[i]) != 0)
                return -1;
        }
    }
    if (mdg_aw_writer_overflow(&w) || mdg_aw_writer_len(&w) != need)
        return -1;
    if (out_len)
        *out_len = need;
    return 0;
}

int mdg_muc_archive_async_response_unpack(
    const void *payload, size_t len, mdg_muc_archive_async_response *out)
{
    mdg_aw_reader r;
    uint32_t version = 0;
    uint32_t outcome = 0;
    uint32_t changed = 0;
    uint32_t flags = 0;
    uint32_t count = 0;
    size_t i;

    if (!out)
        return -1;
    memset(out, 0, sizeof *out);
    if (!payload || len < 16u || len > MDG_ASYNC_MUC_ARCHIVE_RESPONSE_CAP)
        return -1;
    mdg_aw_reader_init(&r, payload, len);
    if (mdg_aw_get_u32(&r, &version) != 0 ||
        mdg_aw_get_u32(&r, &outcome) != 0 ||
        mdg_aw_get_u32(&r, &changed) != 0 ||
        mdg_aw_get_u32(&r, &flags) != 0)
        return -1;
    if (version != MDG_MUC_ASYNC_RESP_VERSION ||
        outcome > (uint32_t)MDG_MUC_OP_NICK_RESERVED ||
        (flags & ~MDG_MUC_ARCHIVE_RESP_FLAG_ALL) != 0)
        return -1;
    out->outcome = (mdg_muc_outcome)outcome;
    out->changed = (int)changed;
    out->subop = (flags & MDG_MUC_ARCHIVE_RESP_FLAG_GROUPCHAT) != 0
                     ? MDG_MUC_SUB_GROUPCHAT
                     : MDG_MUC_SUB_SUBJECT;
    if (mdg_aw_get_str(&r, out->room_uid, sizeof out->room_uid) != 0)
        goto fail;
    if (out->subop == MDG_MUC_SUB_GROUPCHAT) {
        if (mdg_aw_get_u32(&r, &count) != 0 ||
            count > MDG_MUC_MAX_OCCUPANTS)
            goto fail;
        if (count > 0) {
            out->leaf_bares =
                (char (*)[MDG_JID_MAX])calloc(count,
                                              sizeof *out->leaf_bares);
            out->leaf_uids =
                (char (*)[XMP_UID_BUF])calloc(count,
                                              sizeof *out->leaf_uids);
            if (!out->leaf_bares || !out->leaf_uids)
                goto fail;
            out->leaf_count = count;
        }
        for (i = 0; i < count; i++) {
            if (mdg_aw_get_str(&r, out->leaf_bares[i],
                               sizeof out->leaf_bares[i]) != 0 ||
                mdg_aw_get_str(&r, out->leaf_uids[i],
                               sizeof out->leaf_uids[i]) != 0)
                goto fail;
        }
    }
    if (!mdg_aw_reader_done(&r) || !archive_resp_valid(out))
        goto fail;
    return 0;

fail:
    mdg_muc_archive_async_response_free(out);
    return -1;
}


/* ---- MUC_SWEEP codec ---------------------------------------------------- */

static int sweep_req_valid(const mdg_muc_sweep_request *r)
{
    return r && r->now_ms >= 0;
}

size_t mdg_muc_sweep_request_size(const mdg_muc_sweep_request *r)
{
    if (!sweep_req_valid(r))
        return 0;
    return 16u;
}

int mdg_muc_sweep_request_pack(void *buf, size_t cap,
                               const mdg_muc_sweep_request *r,
                               size_t *out_len)
{
    mdg_aw_writer w;
    size_t need;

    if (out_len)
        *out_len = 0;
    if (!buf || !sweep_req_valid(r))
        return -1;
    need = mdg_muc_sweep_request_size(r);
    if (need == 0 || cap < need)
        return -1;
    mdg_aw_writer_init(&w, buf, cap);
    if (mdg_aw_put_u32(&w, MDG_MUC_ASYNC_REQ_VERSION) != 0 ||
        mdg_aw_put_u32(&w, 0u) != 0 ||
        mdg_aw_put_u64(&w, (uint64_t)r->now_ms) != 0 ||
        mdg_aw_writer_overflow(&w) || mdg_aw_writer_len(&w) != need)
        return -1;
    if (out_len)
        *out_len = need;
    return 0;
}

int mdg_muc_sweep_request_unpack(const void *payload, size_t len,
                                 mdg_muc_sweep_request *out)
{
    mdg_aw_reader r;
    uint32_t version = 0;
    uint32_t reserved = 0;
    uint64_t now_ms = 0;

    if (!out)
        return -1;
    memset(out, 0, sizeof *out);
    if (!payload || len != 16u ||
        len > MDG_ASYNC_MUC_SWEEP_REQUEST_CAP)
        return -1;
    mdg_aw_reader_init(&r, payload, len);
    if (mdg_aw_get_u32(&r, &version) != 0 ||
        mdg_aw_get_u32(&r, &reserved) != 0 ||
        mdg_aw_get_u64(&r, &now_ms) != 0)
        return -1;
    if (version != MDG_MUC_ASYNC_REQ_VERSION || reserved != 0 ||
        now_ms > (uint64_t)INT64_MAX || !mdg_aw_reader_done(&r))
        return -1;
    out->now_ms = (int64_t)now_ms;
    return 0;
}

static int sweep_resp_valid(const mdg_muc_sweep_response *r)
{
    if (!r || (unsigned)r->outcome > (unsigned)MDG_MUC_OP_NICK_RESERVED)
        return 0;
    if (r->outcome != MDG_MUC_OP_OK && r->removed_count != 0)
        return 0;
    return 1;
}

size_t mdg_muc_sweep_response_size(const mdg_muc_sweep_response *r)
{
    if (!sweep_resp_valid(r))
        return 0;
    return 16u;
}

int mdg_muc_sweep_response_pack(void *buf, size_t cap,
                                const mdg_muc_sweep_response *r,
                                size_t *out_len)
{
    mdg_aw_writer w;
    size_t need;

    if (out_len)
        *out_len = 0;
    if (!buf || !sweep_resp_valid(r))
        return -1;
    need = mdg_muc_sweep_response_size(r);
    if (need == 0 || cap < need)
        return -1;
    mdg_aw_writer_init(&w, buf, cap);
    if (mdg_aw_put_u32(&w, MDG_MUC_ASYNC_RESP_VERSION) != 0 ||
        mdg_aw_put_u32(&w, (uint32_t)r->outcome) != 0 ||
        mdg_aw_put_u32(&w, r->removed_count) != 0 ||
        mdg_aw_put_u32(&w, 0u) != 0 ||
        mdg_aw_writer_overflow(&w) || mdg_aw_writer_len(&w) != need)
        return -1;
    if (out_len)
        *out_len = need;
    return 0;
}

int mdg_muc_sweep_response_unpack(const void *payload, size_t len,
                                  mdg_muc_sweep_response *out)
{
    mdg_aw_reader r;
    uint32_t version = 0;
    uint32_t outcome = 0;
    uint32_t count = 0;
    uint32_t reserved = 0;

    if (!out)
        return -1;
    memset(out, 0, sizeof *out);
    if (!payload || len != 16u ||
        len > MDG_ASYNC_MUC_SWEEP_RESPONSE_CAP)
        return -1;
    mdg_aw_reader_init(&r, payload, len);
    if (mdg_aw_get_u32(&r, &version) != 0 ||
        mdg_aw_get_u32(&r, &outcome) != 0 ||
        mdg_aw_get_u32(&r, &count) != 0 ||
        mdg_aw_get_u32(&r, &reserved) != 0 ||
        version != MDG_MUC_ASYNC_RESP_VERSION || reserved != 0 ||
        outcome > (uint32_t)MDG_MUC_OP_NICK_RESERVED ||
        !mdg_aw_reader_done(&r))
        return -1;
    out->outcome = (mdg_muc_outcome)outcome;
    out->removed_count = count;
    return sweep_resp_valid(out) ? 0 : -1;
}


/* ---- exec / continuation / timeout ------------------------------------- */

static xmp_status write_response_payload(xmp_async_response *resp,
                                         const mdg_muc_cfg_response *out,
                                         size_t cap, xmp_error *err)
{
    size_t need = mdg_muc_cfg_response_size(out);
    void *dst;
    size_t out_len = 0;

    if (need == 0 || need > cap || need > MDG_ASYNC_MUC_CONFIG_RESPONSE_CAP) {
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
    dst = xmp_async_response_alloc_payload(resp, need);
    if (!dst) {
        set_err(err, XMP_NO_MEMORY);
        return XMP_NO_MEMORY;
    }
    if (mdg_muc_cfg_response_pack(dst, need, out, &out_len) != 0 ||
        out_len != need) {
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
    return XMP_OK;
}

static const char *gate_op_for_subop(uint8_t subop)
{
    switch (subop) {
    case MDG_MUC_SUB_JOIN_CREATE:
        return "muc_join";
    case MDG_MUC_SUB_ACTIVATE:
    case MDG_MUC_SUB_RECONFIGURE:
        return "muc_config";
    case MDG_MUC_SUB_OWNER_DESTROY:
        return "muc_owner_destroy";
    case MDG_MUC_SUB_CANCEL_DESTROY:
        return "muc_cancel_destroy";
    case MDG_MUC_SUB_ADMIN_AFF:
    case MDG_MUC_SUB_ADMIN_ROLE:
        return "muc_admin";
    case MDG_MUC_SUB_CLIENT_LEAVE:
        return "muc_leave";
    default:
        return NULL;
    }
}

static xmp_status muc_cfg_exec(void *exec_ctx,
                               const xmp_async_request_view *req,
                               xmp_txn *tx, xmp_async_response *resp,
                               xmp_error *err)
{
    mdg_async *a = (mdg_async *)exec_ctx;
    xmp_persistence *store = a ? mdg_async_store(a) : NULL;
    mdg_muc_cfg_request rq;
    mdg_muc_cfg_response out;
    const char *gate_op;
    int gate_ok = 1;
    int txn_ok = 0;
    xmp_status ret;
    xmp_status pack_rc;

    memset(&rq, 0, sizeof rq);
    memset(&out, 0, sizeof out);
    if (!req || !tx || !resp || req->op != XMP_ASYNC_OP_WRITE ||
        !req->payload || req->payload_len == 0 ||
        req->payload_len > MDG_ASYNC_MUC_CONFIG_REQUEST_CAP) {
        set_err(err, XMP_INVALID_ARGUMENT);
        return XMP_INVALID_ARGUMENT;
    }
    if (mdg_muc_cfg_request_unpack(req->payload, req->payload_len, &rq) !=
        0) {
        set_err(err, XMP_INVALID_ARGUMENT);
        return XMP_INVALID_ARGUMENT;
    }
    if (!store) {
        set_err(err, XMP_UNAVAILABLE);
        mdg_muc_cfg_request_free(&rq);
        return XMP_UNAVAILABLE;
    }
    gate_op = gate_op_for_subop(rq.subop);
    if (!gate_op) {
        set_err(err, XMP_INVALID_ARGUMENT);
        mdg_muc_cfg_request_free(&rq);
        return XMP_INVALID_ARGUMENT;
    }
#ifdef MDG_TEST_HOOKS
    if (mdg_async_test_gate_op(gate_op) != 0) {
        gate_ok = 0;
        set_err(err, XMP_UNAVAILABLE);
    }
#endif
    out.outcome = MDG_MUC_OP_STORE_FAILURE;
    out.cfg = rq.cfg;
    if (gate_ok) {
        switch ((mdg_muc_subop)rq.subop) {
        case MDG_MUC_SUB_JOIN_CREATE: {
            mdg_muc_room_dto dto;
            mdg_muc_outcome oc = MDG_MUC_OP_STORE_FAILURE;

            memset(&dto, 0, sizeof dto);
            (void)mdg_muc_room_claim_txn(
                tx, store, rq.room, rq.actor_bare, rq.actor_nick, rq.now_ms,
                rq.lock_timeout_ms, &dto, &oc, err);
            if (oc == MDG_MUC_OP_OK ||
                oc == MDG_MUC_OP_RESERVED_NICK_REQUIRED ||
                oc == MDG_MUC_OP_NICK_RESERVED) {
                if (dto.jid[0] != '\0') {
                    out.room = dto;
                    out.cfg = dto.cfg;
                    out.state_valid = 1;
                    out.state = dto.state;
                    out.created = dto.created;
                }
                out.outcome = oc;
                txn_ok = 1;
            }
            break;
        }
        case MDG_MUC_SUB_CLIENT_LEAVE:
            if (mdg_muc_leave_destroy_txn(tx, rq.room, err) == 0) {
                out.outcome = MDG_MUC_OP_OK;
                out.destroyed = 1;
                out.cfg = rq.cfg;
                txn_ok = 1;
            }
            break;
        case MDG_MUC_SUB_ACTIVATE:
            if (mdg_muc_activate_txn(tx, rq.room, &rq.cfg, err) == 0) {
                out.outcome = MDG_MUC_OP_OK;
                out.state_valid = 1;
                out.state = XMP_ROOM_ACTIVE;
                txn_ok = 1;
            }
            break;
        case MDG_MUC_SUB_RECONFIGURE:
            if (mdg_muc_reconfigure_txn(tx, rq.room, &rq.cfg, rq.destroy,
                                        err) == 0) {
                out.outcome = MDG_MUC_OP_OK;
                out.state_valid = 1;
                out.state = XMP_ROOM_ACTIVE;
                out.destroyed = rq.destroy ? 1 : 0;
                txn_ok = 1;
            }
            break;
        case MDG_MUC_SUB_OWNER_DESTROY:
        case MDG_MUC_SUB_CANCEL_DESTROY: {
            int destroyed = 0;

            if (mdg_muc_destroy_txn(tx, rq.room, &destroyed, err) == 0) {
                out.outcome = MDG_MUC_OP_OK;
                out.destroyed = destroyed ? 1 : 0;
                txn_ok = 1;
            }
            break;
        }
        case MDG_MUC_SUB_ADMIN_AFF:
            if (mdg_muc_admin_aff_txn(tx, rq.room, rq.items,
                                      rq.item_count, rq.destroy, err) == 0) {
                out.outcome = MDG_MUC_OP_OK;
                out.destroyed = rq.destroy ? 1 : 0;
                txn_ok = 1;
            }
            break;
        case MDG_MUC_SUB_ADMIN_ROLE:
            if (!rq.destroy) {
                out.outcome = MDG_MUC_OP_OK;
                out.destroyed = 0;
                txn_ok = 1;
            } else {
                int destroyed = 0;

                if (mdg_muc_destroy_txn(tx, rq.room, &destroyed, err) ==
                    0) {
                    out.outcome = MDG_MUC_OP_OK;
                    out.destroyed = 1;
                    txn_ok = 1;
                }
            }
            break;
        default:
            break;
        }
    }
    mdg_muc_cfg_request_free(&rq);
    if (txn_ok) {
        ret = XMP_OK;
    } else {
        out.outcome = MDG_MUC_OP_STORE_FAILURE;
        set_err(err, XMP_UNAVAILABLE);
        ret = XMP_UNAVAILABLE;
    }
    pack_rc = write_response_payload(resp, &out, req->response_cap, err);
    if (pack_rc != XMP_OK)
        return pack_rc;
    return ret;
}

static const char *error_id_of(const sp_node *root)
{
    const char *id = root ? mdg_sp_attr(root, "id") : NULL;

    return (id && id[0] != '\0') ? id : NULL;
}

static int emit_sync_iq_error(mdg_out *out, const mdg_session *sender,
                              const sp_node *root, const char *from,
                              const char *err_type, const char *cond,
                              const char *reason)
{
    sg_node *node = NULL;

    mdg_log(MDG_LOG_INFO, MDG_MUC_ASYNC_COMPONENT,
            "sending error to sender: %s (%s)", cond, reason);
    if (mdg_sg_iq_error(error_id_of(root), from, sender->full, err_type,
                        cond, root, &node) != MDG_SG_OK ||
        !node) {
        mdg_sg_free(node);
        return -1;
    }
    if (mdg_out_add(out, sender->conn, node) != 0) {
        mdg_sg_free(node);
        return -1;
    }
    return 0;
}

static void emit_async_iq_error(mdg_async *a,
                                const mdg_async_pending_view *p,
                                const char *from, const char *err_type,
                                const char *cond, const char *reason)
{
    mdg_out out;
    sg_node *node = NULL;

    mdg_log(MDG_LOG_INFO, MDG_MUC_ASYNC_COMPONENT,
            "sending error to sender: %s (%s)", cond, reason);
    if (mdg_sg_iq_error(error_id_of(p->root), from, p->full, err_type,
                        cond, p->root, &node) != MDG_SG_OK ||
        !node) {
        mdg_sg_free(node);
        return;
    }
    memset(&out, 0, sizeof out);
    if (mdg_out_add(&out, (mdg_conn_token)(uintptr_t)p->conn, node) != 0) {
        mdg_sg_free(node);
        return;
    }
    mdg_async_deliver_out(a, &out);
    mdg_out_free(&out);
}

static int emit_sync_presence_error(mdg_out *out, const mdg_session *sender,
                                    const sp_node *root, const char *from,
                                    const char *err_type, const char *cond,
                                    const char *reason)
{
    sg_node *node = NULL;

    mdg_log(MDG_LOG_INFO, MDG_MUC_ASYNC_COMPONENT,
            "sending error to sender: %s (%s)", cond, reason);
    if (mdg_sg_presence_error(error_id_of(root), from, sender->full,
                              err_type, cond, &node) != MDG_SG_OK ||
        !node) {
        mdg_sg_free(node);
        return -1;
    }
    if (mdg_out_add(out, sender->conn, node) != 0) {
        mdg_sg_free(node);
        return -1;
    }
    return 0;
}

static int emit_sync_message_error(mdg_out *out, const mdg_session *sender,
                                   const sp_node *root, const char *from,
                                   const char *err_type, const char *cond,
                                   const char *reason)
{
    sg_node *node = NULL;

    mdg_log(MDG_LOG_INFO, MDG_MUC_ASYNC_COMPONENT,
            "sending error to sender: %s (%s)", cond, reason);
    if (mdg_sg_message_error(error_id_of(root), from, sender->full,
                             err_type, cond, &node) != MDG_SG_OK ||
        !node) {
        mdg_sg_free(node);
        return -1;
    }
    if (mdg_out_add(out, sender->conn, node) != 0) {
        mdg_sg_free(node);
        return -1;
    }
    return 0;
}

static void emit_async_presence_error(mdg_async *a,
                                      const mdg_async_pending_view *p,
                                      const char *from, const char *err_type,
                                      const char *cond, const char *reason)
{
    mdg_out out;
    sg_node *node = NULL;

    mdg_log(MDG_LOG_INFO, MDG_MUC_ASYNC_COMPONENT,
            "sending error to sender: %s (%s)", cond, reason);
    if (mdg_sg_presence_error(error_id_of(p->root), from, p->full,
                              err_type, cond, &node) != MDG_SG_OK ||
        !node) {
        mdg_sg_free(node);
        return;
    }
    memset(&out, 0, sizeof out);
    if (mdg_out_add(&out, (mdg_conn_token)(uintptr_t)p->conn, node) != 0) {
        mdg_sg_free(node);
        return;
    }
    mdg_async_deliver_out(a, &out);
    mdg_out_free(&out);
}

static void emit_async_message_error(mdg_async *a,
                                     const mdg_async_pending_view *p,
                                     const char *from, const char *err_type,
                                     const char *cond, const char *reason)
{
    mdg_out out;
    sg_node *node = NULL;

    mdg_log(MDG_LOG_INFO, MDG_MUC_ASYNC_COMPONENT,
            "sending error to sender: %s (%s)", cond, reason);
    if (mdg_sg_message_error(error_id_of(p->root), from, p->full,
                             err_type, cond, &node) != MDG_SG_OK ||
        !node) {
        mdg_sg_free(node);
        return;
    }
    memset(&out, 0, sizeof out);
    if (mdg_out_add(&out, (mdg_conn_token)(uintptr_t)p->conn, node) != 0) {
        mdg_sg_free(node);
        return;
    }
    mdg_async_deliver_out(a, &out);
    mdg_out_free(&out);
}

static void join_addr_of_req(const mdg_muc_cfg_request *req, char *out,
                             size_t cap)
{
    if (out && cap)
        snprintf(out, cap, "%s/%s", req->room, req->actor_nick);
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

static int muc_cfg_continue(mdg_async *a, const mdg_async_pending_view *p,
                            xmp_status status, const xmp_error *err,
                            const void *payload, size_t len,
                            int reply_allowed)
{
    mdg_muc_cfg_request *ctx = (mdg_muc_cfg_request *)p->op_ctx;
    mdg_muc_cfg_response resp;
    mdg_muc *m;
    mdg_session *live;
    mdg_session sender;
    mdg_out out;
    int decoded = 0;
    int initiator_ok;
    int apply_rc;

    (void)err;
    memset(&resp, 0, sizeof resp);
    if (payload && len > 0 &&
        mdg_muc_cfg_response_unpack(payload, len, &resp) == 0)
        decoded = 1;
    m = mdg_async_muc(a);
    live = mdg_async_session_current(a, p->conn, p->session_serial,
                                     p->full);
    initiator_ok = reply_allowed && live != NULL;
    memset(&sender, 0, sizeof sender);
    if (ctx) {
        sender.conn = (mdg_conn_token)(uintptr_t)p->conn;
        snprintf(sender.localpart, sizeof sender.localpart, "%s",
                 ctx->actor_bare);
        snprintf(sender.full, sizeof sender.full, "%s", ctx->actor_full);
        snprintf(sender.bare, sizeof sender.bare, "%s", ctx->actor_bare);
        sender.serial = p->session_serial;
        sender.active = 1;
    }
    if (!ctx || !m) {
        if (decoded)
            mdg_muc_cfg_response_free(&resp);
        if (initiator_ok && ctx) {
            if (ctx->subop == MDG_MUC_SUB_JOIN_CREATE ||
                ctx->subop == MDG_MUC_SUB_CLIENT_LEAVE) {
                char addr[MDG_JID_MAX + MDG_RESOURCE_MAX + 4];
                const char *from;

                join_addr_of_req(ctx, addr, sizeof addr);
                from = ctx->subop == MDG_MUC_SUB_JOIN_CREATE
                           ? addr
                           : ctx->actor_full;
                emit_async_presence_error(a, p, from, "wait",
                                          "internal-server-error",
                                          "muc state unavailable");
            } else {
                emit_async_iq_error(a, p, ctx->room, "wait",
                                    "internal-server-error",
                                    "muc config state unavailable");
            }
        }
        return 0;
    }
    if (ctx->subop == MDG_MUC_SUB_JOIN_CREATE) {
        char addr[MDG_JID_MAX + MDG_RESOURCE_MAX + 4];
        int failed;

        join_addr_of_req(ctx, addr, sizeof addr);
        failed = status != XMP_OK || !decoded || resp.room.jid[0] == '\0' ||
                 (resp.outcome != MDG_MUC_OP_OK &&
                  resp.outcome != MDG_MUC_OP_RESERVED_NICK_REQUIRED &&
                  resp.outcome != MDG_MUC_OP_NICK_RESERVED);
        if (failed) {
            if (decoded)
                mdg_muc_cfg_response_free(&resp);
            if (initiator_ok) {
                emit_async_presence_error(a, p, addr, "wait",
                                          "internal-server-error",
                                          "muc store failure");
            }
            return 0;
        }
        memset(&out, 0, sizeof out);
        apply_rc = mdg_muc_join_apply_async(m, ctx, &resp, live, &sender,
                                            p->root, &out);
        if (apply_rc == 2) {
            char archive[MDG_JID_MAX + 24];

            copy_str(archive, sizeof archive,
                     resp.room.archive[0] ? resp.room.archive
                                          : ctx->archive);
            mdg_muc_cfg_response_free(&resp);
            submit_compensation_destroy(a, p, ctx, archive);
            return 0;
        }
        mdg_muc_cfg_response_free(&resp);
        if (apply_rc == 0) {
            mdg_out_free(&out);
            if (initiator_ok) {
                emit_async_presence_error(a, p, addr, "cancel",
                                          "item-not-found", "no such room");
            }
            mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                    "stale room generation join dropped for %s", ctx->room);
            return 0;
        }
        if (apply_rc < 0) {
            mdg_out_free(&out);
            if (initiator_ok) {
                emit_async_presence_error(a, p, addr, "wait",
                                          "internal-server-error",
                                          "muc join failed");
            }
            return 0;
        }
        if (!initiator_ok) {
            filter_stale_token(&out, (mdg_conn_token)(uintptr_t)p->conn);
        }
        if (out.count > 0)
            mdg_async_deliver_out(a, &out);
        mdg_out_free(&out);
        return 0;
    }
    if (ctx->subop == MDG_MUC_SUB_CLIENT_LEAVE) {
        if (status != XMP_OK || !decoded ||
            resp.outcome != MDG_MUC_OP_OK) {
            if (decoded)
                mdg_muc_cfg_response_free(&resp);
            if (initiator_ok) {
                emit_async_presence_error(a, p, ctx->actor_full, "wait",
                                          "internal-server-error",
                                          "muc store failure");
            }
            return 0;
        }
        memset(&out, 0, sizeof out);
        apply_rc = mdg_muc_leave_locked_apply_async(
            m, ctx, &resp, &sender, initiator_ok, &out);
        mdg_muc_cfg_response_free(&resp);
        if (apply_rc == 0) {
            mdg_out_free(&out);
            if (initiator_ok) {
                emit_async_presence_error(a, p, ctx->actor_full, "cancel",
                                          "item-not-found", "no such room");
            }
            mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                    "stale room generation leave dropped for %s", ctx->room);
            return 0;
        }
        if (apply_rc < 0) {
            mdg_out_free(&out);
            if (initiator_ok) {
                emit_async_presence_error(a, p, ctx->actor_full, "wait",
                                          "internal-server-error",
                                          "muc leave failed");
            }
            return 0;
        }
        if (!initiator_ok) {
            filter_stale_token(&out, (mdg_conn_token)(uintptr_t)p->conn);
        }
        if (out.count > 0)
            mdg_async_deliver_out(a, &out);
        mdg_out_free(&out);
        return 0;
    }
    if (status != XMP_OK || !decoded ||
        resp.outcome != MDG_MUC_OP_OK) {
        if (decoded)
            mdg_muc_cfg_response_free(&resp);
        if (initiator_ok) {
            emit_async_iq_error(a, p, ctx->room, "wait",
                                "internal-server-error", "muc store failure");
        }
        return 0;
    }
    memset(&out, 0, sizeof out);
    apply_rc = mdg_muc_cfg_apply_async(m, ctx, &resp, &sender, p->root,
                                       initiator_ok, &out);
    mdg_muc_cfg_response_free(&resp);
    if (apply_rc == 0) {
        mdg_out_free(&out);
        if (initiator_ok) {
            emit_async_iq_error(a, p, ctx->room, "cancel", "item-not-found",
                                "no such room");
        }
        mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                "stale room generation completion dropped for %s",
                ctx->room);
        return 0;
    }
    if (apply_rc < 0) {
        mdg_out_free(&out);
        if (initiator_ok) {
            emit_async_iq_error(a, p, ctx->room, "wait",
                                "internal-server-error", "muc apply failed");
        }
        return 0;
    }
    if (!initiator_ok) {
        filter_stale_token(&out, (mdg_conn_token)(uintptr_t)p->conn);
    }
    if (out.count > 0)
        mdg_async_deliver_out(a, &out);
    mdg_out_free(&out);
    return 0;
}

static void muc_cfg_timeout(mdg_async *a, const mdg_async_pending_view *p)
{
    mdg_muc_cfg_request *ctx = (mdg_muc_cfg_request *)p->op_ctx;

    if (!ctx)
        return;
    if (p->detached) {
        mdg_log(MDG_LOG_DEBUG, MDG_MUC_ASYNC_COMPONENT,
                "muc config timeout suppressed for detached %s", p->full);
        return;
    }
    if (!mdg_async_session_current(a, p->conn, p->session_serial, p->full)) {
        mdg_log(MDG_LOG_DEBUG, MDG_MUC_ASYNC_COMPONENT,
                "muc config timeout suppressed for stale %s", p->full);
        return;
    }
    mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
            "async muc config timed out for %s", p->full);
    if (ctx->subop == MDG_MUC_SUB_JOIN_CREATE) {
        char addr[MDG_JID_MAX + MDG_RESOURCE_MAX + 4];

        join_addr_of_req(ctx, addr, sizeof addr);
        emit_async_presence_error(a, p, addr, "wait",
                                  "internal-server-error",
                                  "muc request timed out");
    } else if (ctx->subop == MDG_MUC_SUB_CLIENT_LEAVE) {
        emit_async_presence_error(a, p, ctx->actor_full, "wait",
                                  "internal-server-error",
                                  "muc request timed out");
    } else {
        emit_async_iq_error(a, p, ctx->room, "wait",
                            "internal-server-error", "muc request timed out");
    }
}

const mdg_async_op_desc mdg_async_desc_muc_config = {
    .kind = MDG_ASYNC_KIND_MUC_CONFIG,
    .service_op = XMP_ASYNC_OP_WRITE,
    .request_cap = MDG_ASYNC_MUC_CONFIG_REQUEST_CAP,
    .response_cap = MDG_ASYNC_MUC_CONFIG_RESPONSE_CAP,
    .timeout_enabled = 1,
    .exec = muc_cfg_exec,
    .continue_completion = muc_cfg_continue,
    .on_timeout = muc_cfg_timeout
};

static void free_leave_bg_ctx(void *vp)
{
    mdg_muc_leave_bg_ctx *ctx = (mdg_muc_leave_bg_ctx *)vp;

    if (!ctx)
        return;
    if (ctx->queue) {
        size_t i;

        for (i = 0; i < ctx->count; i++)
            mdg_muc_leave_bg_request_free(&ctx->queue[i]);
        free(ctx->queue);
    }
    free(ctx);
}

static void free_archive_ctx(void *vp)
{
    mdg_muc_archive_async_request *ctx =
        (mdg_muc_archive_async_request *)vp;

    if (!ctx)
        return;
    mdg_muc_archive_async_request_free(ctx);
    free(ctx);
}

static mdg_async_submit_rc submit_cfg_write_req(
    mdg_async *a, mdg_conn_id conn, const mdg_session *sender,
    const sp_node *root, const mdg_muc_cfg_request *req)
{
    mdg_muc_cfg_request *ctx;
    mdg_async_key keys[MDG_ASYNC_MAX_KEYS];
    size_t key_count = 0;
    unsigned char *payload;
    size_t need;
    size_t plen = 0;
    uint32_t i;
    mdg_async_submit_rc rc;

    if (!a || conn == MDG_WM_CONN_NONE || !sender || !root || !req)
        return MDG_ASYNC_SUBMIT_ERROR;
    need = mdg_muc_cfg_request_size(req);
    if (need == 0 || need > MDG_ASYNC_MUC_CONFIG_REQUEST_CAP)
        return MDG_ASYNC_SUBMIT_ERROR;
    payload = (unsigned char *)malloc(need);
    if (!payload)
        return MDG_ASYNC_SUBMIT_ERROR;
    if (mdg_muc_cfg_request_pack(payload, need, req, &plen) != 0 ||
        plen != need) {
        free(payload);
        return MDG_ASYNC_SUBMIT_ERROR;
    }
    ctx = (mdg_muc_cfg_request *)calloc(1, sizeof *ctx);
    if (!ctx) {
        free(payload);
        return MDG_ASYNC_SUBMIT_ERROR;
    }
    *ctx = *req;
    ctx->items = NULL;
    if (req->item_count > 0) {
        ctx->items = (mdg_muc_admin_item *)calloc(
            req->item_count, sizeof *ctx->items);
        if (!ctx->items) {
            free(payload);
            free(ctx);
            return MDG_ASYNC_SUBMIT_ERROR;
        }
        for (i = 0; i < req->item_count; i++)
            ctx->items[i] = req->items[i];
    }
    if (build_cfg_keys(ctx, keys, &key_count) != 0) {
        free(payload);
        free_op_ctx(ctx);
        return MDG_ASYNC_SUBMIT_ERROR;
    }
    rc = mdg_async_submit_write(
        a, MDG_ASYNC_KIND_MUC_CONFIG, conn, sender->serial, sender->bare,
        sender->full, root, keys, key_count, ctx, free_op_ctx, payload,
        plen);
    free(payload);
    if (rc != MDG_ASYNC_SUBMIT_OK)
        free_op_ctx(ctx);
    return rc;
}

static int build_leave_bg_keys(const char *leaver_bare,
                               const mdg_muc_leave_bg_request *queue,
                               size_t count,
                               mdg_async_key keys[MDG_ASYNC_MAX_KEYS],
                               size_t *out_count)
{
    size_t n = 0;
    size_t len;
    size_t i;

    if (!leaver_bare || !leaver_bare[0] || strlen(leaver_bare) >= MDG_JID_MAX ||
        !queue || count == 0 || !out_count)
        return -1;
    /* Reserve account + one room key per queued room when it fits. */
    if (1u + count > MDG_ASYNC_MAX_KEYS) {
        memset(keys, 0, sizeof *keys * MDG_ASYNC_MAX_KEYS);
        keys[0].kind = MDG_ASYNC_KEY_GLOBAL;
        keys[0].len = 0;
        *out_count = 1;
        return 0;
    }
    memset(keys, 0, sizeof *keys * MDG_ASYNC_MAX_KEYS);
    len = strlen(leaver_bare);
    keys[n].kind = MDG_ASYNC_KEY_ACCOUNT;
    keys[n].len = (uint16_t)len;
    memcpy(keys[n].value, leaver_bare, len + 1u);
    n++;
    for (i = 0; i < count; i++) {
        size_t rlen = strlen(queue[i].room);
        int dup = 0;

        if (rlen == 0 || rlen >= MDG_JID_MAX)
            return -1;
        for (size_t j = 0; j < n; j++) {
            if (keys[j].kind == MDG_ASYNC_KEY_ROOM &&
                keys[j].len == rlen &&
                memcmp(keys[j].value, queue[i].room, rlen + 1u) == 0) {
                dup = 1;
                break;
            }
        }
        if (dup)
            continue;
        keys[n].kind = MDG_ASYNC_KEY_ROOM;
        keys[n].len = (uint16_t)rlen;
        memcpy(keys[n].value, queue[i].room, rlen + 1u);
        n++;
    }
    *out_count = n;
    return 0;
}

static mdg_async_submit_rc submit_leave_bg_ctx(
    mdg_async *a, mdg_conn_id conn, uint64_t serial, const char *sender_bare,
    const char *sender_full, const sp_node *root,
    mdg_muc_leave_bg_ctx *ctx)
{
    const mdg_muc_leave_bg_request *req;
    unsigned char *payload;
    size_t need;
    size_t plen = 0;
    mdg_async_submit_rc rc;

    if (!a || conn == MDG_WM_CONN_NONE || !sender_bare || !sender_full ||
        !ctx || !ctx->queue || ctx->count == 0)
        return MDG_ASYNC_SUBMIT_ERROR;
    req = &ctx->queue[0];
    need = mdg_muc_leave_bg_request_size(req);
    if (need == 0 || need > MDG_ASYNC_MUC_LEAVE_BG_REQUEST_CAP)
        return MDG_ASYNC_SUBMIT_ERROR;
    payload = (unsigned char *)malloc(need);
    if (!payload)
        return MDG_ASYNC_SUBMIT_ERROR;
    if (mdg_muc_leave_bg_request_pack(payload, need, req, &plen) != 0 ||
        plen != need) {
        free(payload);
        return MDG_ASYNC_SUBMIT_ERROR;
    }
    rc = mdg_async_submit_write(
        a, MDG_ASYNC_KIND_MUC_LEAVE_BG, conn, serial, sender_bare,
        sender_full, root, ctx->keys, ctx->key_count, ctx, free_leave_bg_ctx,
        payload, plen);
    free(payload);
    return rc;
}

static mdg_async_submit_rc submit_leave_bg_write_req(
    mdg_async *a, mdg_conn_id conn, uint64_t serial, const char *sender_bare,
    const char *sender_full, const sp_node *root,
    const mdg_muc_leave_bg_request *req)
{
    mdg_muc_leave_bg_ctx *ctx;
    mdg_async_submit_rc rc;

    if (!a || conn == MDG_WM_CONN_NONE || !sender_bare || !sender_full ||
        !req)
        return MDG_ASYNC_SUBMIT_ERROR;
    ctx = (mdg_muc_leave_bg_ctx *)calloc(1, sizeof *ctx);
    if (!ctx)
        return MDG_ASYNC_SUBMIT_ERROR;
    ctx->queue = (mdg_muc_leave_bg_request *)calloc(1, sizeof *ctx->queue);
    if (!ctx->queue) {
        free_leave_bg_ctx(ctx);
        return MDG_ASYNC_SUBMIT_ERROR;
    }
    ctx->queue[0] = *req;
    ctx->count = 1;
    ctx->defer_release = 0;
    if (build_leave_bg_keys(req->leaver_bare, ctx->queue, 1, ctx->keys,
                            &ctx->key_count) != 0) {
        free_leave_bg_ctx(ctx);
        return MDG_ASYNC_SUBMIT_ERROR;
    }
    rc = submit_leave_bg_ctx(a, conn, serial, sender_bare, sender_full, root,
                             ctx);
    if (rc != MDG_ASYNC_SUBMIT_OK)
        free_leave_bg_ctx(ctx);
    return rc;
}

static mdg_async_submit_rc submit_archive_write_req(
    mdg_async *a, mdg_conn_id conn, const mdg_session *sender,
    const sp_node *root, mdg_muc_archive_async_request *req)
{
    mdg_muc_archive_async_request *ctx;
    mdg_async_key keys[3];
    unsigned char *payload;
    size_t need;
    size_t plen = 0;
    size_t len;
    mdg_async_submit_rc rc;

    if (!a || conn == MDG_WM_CONN_NONE || !sender || !root || !req)
        return MDG_ASYNC_SUBMIT_ERROR;
    need = mdg_muc_archive_async_request_size(req);
    if (need == 0 || need > MDG_ASYNC_MUC_ARCHIVE_REQUEST_CAP)
        return MDG_ASYNC_SUBMIT_ERROR;
    payload = (unsigned char *)malloc(need);
    if (!payload)
        return MDG_ASYNC_SUBMIT_ERROR;
    if (mdg_muc_archive_async_request_pack(payload, need, req, &plen) != 0 ||
        plen != need) {
        free(payload);
        return MDG_ASYNC_SUBMIT_ERROR;
    }
    ctx = (mdg_muc_archive_async_request *)calloc(1, sizeof *ctx);
    if (!ctx) {
        free(payload);
        return MDG_ASYNC_SUBMIT_ERROR;
    }
    *ctx = *req;
    req->base_blob = NULL;
    req->base_len = 0;
    req->body = NULL;
    req->body_len = 0;
    req->distinct_bares = NULL;
    req->distinct_count = 0;
    memset(keys, 0, sizeof keys);
    len = strlen(ctx->room);
    if (len == 0 || len >= MDG_JID_MAX ||
        strlen(ctx->sender_bare) == 0 ||
        strlen(ctx->sender_bare) >= MDG_JID_MAX) {
        free(payload);
        free_archive_ctx(ctx);
        return MDG_ASYNC_SUBMIT_ERROR;
    }
    keys[0].kind = MDG_ASYNC_KEY_ROOM;
    keys[0].len = (uint16_t)len;
    memcpy(keys[0].value, ctx->room, len + 1u);
    len = strlen(ctx->sender_bare);
    keys[1].kind = MDG_ASYNC_KEY_ACCOUNT;
    keys[1].len = (uint16_t)len;
    memcpy(keys[1].value, ctx->sender_bare, len + 1u);
    keys[2].kind = MDG_ASYNC_KEY_ARCHIVE;
    keys[2].len = 0;
    rc = mdg_async_submit_write(
        a, MDG_ASYNC_KIND_MUC_ARCHIVE, conn, sender->serial, sender->bare,
        sender->full, root, keys, 3u, ctx, free_archive_ctx, payload,
        plen);
    free(payload);
    if (rc != MDG_ASYNC_SUBMIT_OK)
        free_archive_ctx(ctx);
    return rc;
}

static void submit_compensation_destroy(mdg_async *a,
                                        const mdg_async_pending_view *p,
                                        const mdg_muc_cfg_request *ctx,
                                        const char *archive)
{
    mdg_muc_leave_bg_request rq;
    mdg_async_submit_rc rc;

    memset(&rq, 0, sizeof rq);
    rq.mode = MDG_MUC_LEAVE_COMPENSATE;
    rq.send_self = 0;
    copy_str(rq.room, sizeof rq.room, ctx->room);
    copy_str(rq.archive, sizeof rq.archive, archive);
    copy_str(rq.leaver_bare, sizeof rq.leaver_bare, ctx->actor_bare);
    copy_str(rq.leaver_full, sizeof rq.leaver_full, ctx->actor_full);
    copy_str(rq.nick, sizeof rq.nick, ctx->actor_nick);
    rq.aff = ctx->actor_aff;
    rq.role = ctx->actor_role;
    rc = submit_leave_bg_write_req(a, p->conn, p->session_serial, p->bare,
                                   p->full, p->root, &rq);
    if (rc != MDG_ASYNC_SUBMIT_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                "muc compensation destroy submit failed for %s",
                ctx->room);
    } else {
        mdg_log(MDG_LOG_DEBUG, MDG_MUC_ASYNC_COMPONENT,
                "submitted muc compensation destroy for %s", ctx->room);
    }
}

static xmp_status leave_bg_exec(void *exec_ctx,
                                const xmp_async_request_view *req,
                                xmp_txn *tx, xmp_async_response *resp,
                                xmp_error *err)
{
    mdg_muc_leave_bg_request rq;
    mdg_muc_leave_bg_response out;
    xmp_persistence *store;
    xmp_status ret;
    xmp_status pack_rc;
    int gate_ok = 1;
    int txn_ok = 0;
    size_t need;
    size_t plen = 0;
    void *dst;

    memset(&rq, 0, sizeof rq);
    memset(&out, 0, sizeof out);
    if (!req || !tx || !resp || req->op != XMP_ASYNC_OP_WRITE ||
        !req->payload || req->payload_len == 0 ||
        req->payload_len > MDG_ASYNC_MUC_LEAVE_BG_REQUEST_CAP) {
        set_err(err, XMP_INVALID_ARGUMENT);
        return XMP_INVALID_ARGUMENT;
    }
    if (mdg_muc_leave_bg_request_unpack(req->payload, req->payload_len,
                                        &rq) != 0) {
        set_err(err, XMP_INVALID_ARGUMENT);
        return XMP_INVALID_ARGUMENT;
    }
    (void)exec_ctx;
    store = mdg_async_store((mdg_async *)exec_ctx);
    if (!store) {
        set_err(err, XMP_UNAVAILABLE);
        mdg_muc_leave_bg_request_free(&rq);
        return XMP_UNAVAILABLE;
    }
#ifdef MDG_TEST_HOOKS
    if (mdg_async_test_gate_op("muc_leave_bg") != 0) {
        gate_ok = 0;
        set_err(err, XMP_UNAVAILABLE);
    }
#endif
    out.outcome = MDG_MUC_OP_STORE_FAILURE;
    if (gate_ok &&
        mdg_muc_leave_destroy_txn(tx, rq.room, err) == 0) {
        out.outcome = MDG_MUC_OP_OK;
        out.flags |= MDG_MUC_LEAVE_BG_RESP_FLAG_DESTROYED;
        txn_ok = 1;
    }
    mdg_muc_leave_bg_request_free(&rq);
    if (txn_ok) {
        ret = XMP_OK;
    } else {
        out.outcome = MDG_MUC_OP_STORE_FAILURE;
        out.flags = 0;
        set_err(err, XMP_UNAVAILABLE);
        ret = XMP_UNAVAILABLE;
    }
    need = mdg_muc_leave_bg_response_size(&out);
    if (need == 0 || need > req->response_cap ||
        need > MDG_ASYNC_MUC_LEAVE_BG_RESPONSE_CAP) {
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
    dst = xmp_async_response_alloc_payload(resp, need);
    if (!dst) {
        set_err(err, XMP_NO_MEMORY);
        return XMP_NO_MEMORY;
    }
    if (mdg_muc_leave_bg_response_pack(dst, need, &out, &plen) != 0 ||
        plen != need) {
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
    pack_rc = XMP_OK;
    (void)pack_rc;
    return ret;
}

static int leave_bg_continue(mdg_async *a,
                             const mdg_async_pending_view *p,
                             xmp_status status, const xmp_error *err,
                             const void *payload, size_t len,
                             int reply_allowed)
{
    mdg_muc_leave_bg_ctx *ctx = (mdg_muc_leave_bg_ctx *)p->op_ctx;
    const mdg_muc_leave_bg_request *cur;
    mdg_muc_leave_bg_response resp;
    mdg_muc *m;
    mdg_session *live;
    mdg_session snap;
    mdg_out out;
    int decoded = 0;
    int apply_rc;
    int success;

    (void)err;
    memset(&resp, 0, sizeof resp);
    if (payload && len > 0 &&
        mdg_muc_leave_bg_response_unpack(payload, len, &resp) == 0)
        decoded = 1;
    if (!ctx || !ctx->queue || ctx->count == 0) {
        mdg_muc_leave_bg_response_free(&resp);
        return 0;
    }
    cur = &ctx->queue[0];
    if (cur->mode == MDG_MUC_LEAVE_COMPENSATE) {
        if (status != XMP_OK || !decoded ||
            resp.outcome != MDG_MUC_OP_OK) {
            mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                    "compensation destroy failed for %s", cur->room);
        } else {
            mdg_log(MDG_LOG_DEBUG, MDG_MUC_ASYNC_COMPONENT,
                    "compensation destroy completed for %s", cur->room);
        }
        mdg_muc_leave_bg_response_free(&resp);
        return 0;
    }
    m = mdg_async_muc(a);
    live = mdg_async_session_current(a, p->conn, p->session_serial,
                                     p->full);
    memset(&snap, 0, sizeof snap);
    snap.conn = (mdg_conn_token)(uintptr_t)p->conn;
    copy_str(snap.bare, sizeof snap.bare, cur->leaver_bare);
    copy_str(snap.full, sizeof snap.full, cur->leaver_full);
    snap.serial = p->session_serial;
    snap.active = 1;
    success = status == XMP_OK && decoded &&
              resp.outcome == MDG_MUC_OP_OK;
    if (cur->mode == MDG_MUC_LEAVE_CLIENT_EMPTY) {
        if (!success) {
            mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                    "muc empty room destroy failed for %s", cur->room);
        }
        if (!m) {
            mdg_muc_leave_bg_response_free(&resp);
            return 0;
        }
        memset(&out, 0, sizeof out);
        apply_rc = mdg_muc_leave_empty_apply_async(m, cur, &resp, live,
                                                   &snap, &out);
        mdg_muc_leave_bg_response_free(&resp);
        if (apply_rc <= 0) {
            if (apply_rc == 0)
                mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                        "stale room generation empty leave dropped for %s",
                        cur->room);
            mdg_out_free(&out);
            return 0;
        }
        if (!reply_allowed) {
            filter_stale_token(&out, (mdg_conn_token)(uintptr_t)p->conn);
        }
        if (out.count > 0)
            mdg_async_deliver_out(a, &out);
        mdg_out_free(&out);
        return 0;
    }

    /* Background session-end / global-unavailable chain room. */
    memset(&out, 0, sizeof out);
    if (!success) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                "background muc leave failed for %s", cur->room);
        if (m)
            (void)mdg_muc_leave_bg_fail_safe(m, cur, live);
    } else if (m) {
        apply_rc = mdg_muc_leave_bg_apply_async(m, cur, &resp, live, &snap,
                                                &out);
        if (apply_rc < 0)
            mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                    "background muc leave apply failed for %s", cur->room);
        else if (apply_rc == 0)
            mdg_log(MDG_LOG_DEBUG, MDG_MUC_ASYNC_COMPONENT,
                    "stale room generation background leave dropped for %s",
                    cur->room);
    }
    mdg_muc_leave_bg_response_free(&resp);
    if (out.count > 0)
        mdg_async_deliver_out(a, &out);
    mdg_out_free(&out);

    if (ctx->count > 1) {
        size_t remaining = ctx->count - 1;
        mdg_muc_leave_bg_ctx *next =
            (mdg_muc_leave_bg_ctx *)calloc(1, sizeof *next);
        mdg_async_submit_rc rc;
        size_t i;

        if (next)
            next->queue = (mdg_muc_leave_bg_request *)calloc(
                remaining, sizeof *next->queue);
        if (!next || !next->queue) {
            if (next) {
                free(next->queue);
                free(next);
            }
            mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                    "background leave chain allocation failed after %s",
                    cur->room);
            if (m) {
                for (i = 1; i < ctx->count; i++)
                    (void)mdg_muc_leave_bg_fail_safe(m, &ctx->queue[i],
                                                     live);
            }
            if (ctx->defer_release)
                mdg_async_session_leave_done(a, p->conn, p->session_serial,
                                             p->full);
            return 0;
        }
        for (i = 0; i < remaining; i++)
            next->queue[i] = ctx->queue[i + 1];
        next->count = remaining;
        next->defer_release = ctx->defer_release;
        memcpy(next->keys, ctx->keys, sizeof next->keys);
        next->key_count = ctx->key_count;
        rc = submit_leave_bg_ctx(a, p->conn, p->session_serial, p->bare,
                                 p->full, NULL, next);
        if (rc == MDG_ASYNC_SUBMIT_OK)
            return 0;
        mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                "background leave chain submit failed for %s (status %d)",
                next->queue[0].room, (int)rc);
        if (m) {
            for (i = 0; i < next->count; i++)
                (void)mdg_muc_leave_bg_fail_safe(m, &next->queue[i], live);
        }
        free_leave_bg_ctx(next);
        if (ctx->defer_release)
            mdg_async_session_leave_done(a, p->conn, p->session_serial,
                                         p->full);
        return 0;
    }
    if (ctx->defer_release)
        mdg_async_session_leave_done(a, p->conn, p->session_serial, p->full);
    return 0;
}

const mdg_async_op_desc mdg_async_desc_muc_leave_bg = {
    .kind = MDG_ASYNC_KIND_MUC_LEAVE_BG,
    .service_op = XMP_ASYNC_OP_WRITE,
    .timeout_enabled = 0,
    .request_cap = MDG_ASYNC_MUC_LEAVE_BG_REQUEST_CAP,
    .response_cap = MDG_ASYNC_MUC_LEAVE_BG_RESPONSE_CAP,
    .exec = leave_bg_exec,
    .continue_completion = leave_bg_continue,
    .on_timeout = NULL
};

int mdg_muc_async_leave_all(mdg_async *a, mdg_muc *m,
                            const mdg_session *sender, int send_self,
                            int defer_release, mdg_out *sync_out,
                            size_t *pending_out)
{
    mdg_muc_leave_plan *plans = NULL;
    mdg_muc_leave_bg_request *queue = NULL;
    mdg_muc_leave_bg_ctx *ctx = NULL;
    size_t room_count;
    size_t n = 0;
    size_t i;
    mdg_conn_id conn_id;
    mdg_async_submit_rc rc;

    if (!sync_out || !pending_out)
        return -1;
    memset(sync_out, 0, sizeof *sync_out);
    *pending_out = 0;
    if (!a || !m || !sender)
        return 0;
    room_count = mdg_muc_room_count(m);
    if (room_count == 0)
        return 0;
    plans = (mdg_muc_leave_plan *)calloc(room_count, sizeof *plans);
    if (!plans)
        return -1;
    if (mdg_muc_session_leave_plan(m, sender, send_self, sync_out, plans,
                                   room_count, &n) != 0 || n > room_count) {
        free(plans);
        return -1;
    }
    if (n == 0) {
        free(plans);
        return 0;
    }
    queue = (mdg_muc_leave_bg_request *)calloc(n, sizeof *queue);
    ctx = (mdg_muc_leave_bg_ctx *)calloc(1, sizeof *ctx);
    if (!queue || !ctx) {
        free(queue);
        free(ctx);
        free(plans);
        return -1;
    }
    for (i = 0; i < n; i++) {
        queue[i].mode = MDG_MUC_LEAVE_BACKGROUND;
        queue[i].send_self = send_self ? 1u : 0u;
        copy_str(queue[i].room, sizeof queue[i].room, plans[i].room);
        copy_str(queue[i].archive, sizeof queue[i].archive,
                 plans[i].archive);
        queue[i].room_gen = plans[i].room_gen;
        copy_str(queue[i].leaver_bare, sizeof queue[i].leaver_bare,
                 sender->bare);
        copy_str(queue[i].leaver_full, sizeof queue[i].leaver_full,
                 sender->full);
        copy_str(queue[i].nick, sizeof queue[i].nick, plans[i].nick);
        queue[i].aff = plans[i].aff;
        queue[i].role = plans[i].role;
        queue[i].chain_flags = 0;
    }
    free(plans);
    ctx->queue = queue;
    ctx->count = n;
    ctx->defer_release = defer_release ? 1 : 0;
    if (build_leave_bg_keys(sender->bare, queue, n, ctx->keys,
                            &ctx->key_count) != 0) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                "muc session leave chain key build failed for %s",
                sender->bare);
        for (i = 0; i < n; i++)
            (void)mdg_muc_leave_bg_fail_safe(m, &queue[i], sender);
        free_leave_bg_ctx(ctx);
        return 0;
    }
    conn_id = (mdg_conn_id)(uintptr_t)sender->conn;
    if (conn_id == MDG_WM_CONN_NONE) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                "muc session leave chain has no connection for %s",
                sender->bare);
        for (i = 0; i < n; i++)
            (void)mdg_muc_leave_bg_fail_safe(m, &queue[i], sender);
        free_leave_bg_ctx(ctx);
        return 0;
    }
    rc = submit_leave_bg_ctx(a, conn_id, sender->serial, sender->bare,
                             sender->full, NULL, ctx);
    if (rc == MDG_ASYNC_SUBMIT_OK) {
        *pending_out = 1;
        return 0;
    }
    mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
            "muc session leave chain submit failed for %s (status %d)",
            sender->bare, (int)rc);
    for (i = 0; i < n; i++)
        (void)mdg_muc_leave_bg_fail_safe(m, &queue[i], sender);
    free_leave_bg_ctx(ctx);
    return 0;
}

static xmp_status archive_exec(void *exec_ctx,
                               const xmp_async_request_view *req,
                               xmp_txn *tx, xmp_async_response *resp,
                               xmp_error *err)
{
    mdg_muc_archive_async_request rq;
    mdg_muc_archive_async_response out;
    mdg_muc_subject_req sreq;
    mdg_muc_subject_resp sresp;
    mdg_muc_archive_req greq;
    mdg_muc_archive_resp gresp;
    xmp_persistence *store;
    const char *gate_op;
    xmp_status ret;
    xmp_status fail_status = XMP_UNAVAILABLE;
    int gate_ok = 1;
    int txn_ok = 0;
    size_t need;
    size_t plen = 0;
    void *dst;
    size_t i;

    memset(&rq, 0, sizeof rq);
    memset(&out, 0, sizeof out);
    memset(&sreq, 0, sizeof sreq);
    memset(&sresp, 0, sizeof sresp);
    memset(&greq, 0, sizeof greq);
    memset(&gresp, 0, sizeof gresp);
    if (!req || !tx || !resp || req->op != XMP_ASYNC_OP_WRITE ||
        !req->payload || req->payload_len == 0 ||
        req->payload_len > MDG_ASYNC_MUC_ARCHIVE_REQUEST_CAP) {
        set_err(err, XMP_INVALID_ARGUMENT);
        return XMP_INVALID_ARGUMENT;
    }
    if (mdg_muc_archive_async_request_unpack(req->payload,
                                             req->payload_len, &rq) != 0) {
        set_err(err, XMP_INVALID_ARGUMENT);
        return XMP_INVALID_ARGUMENT;
    }
    store = mdg_async_store((mdg_async *)exec_ctx);
    if (!store) {
        set_err(err, XMP_UNAVAILABLE);
        mdg_muc_archive_async_request_free(&rq);
        return XMP_UNAVAILABLE;
    }
    gate_op = rq.subop == MDG_MUC_SUB_GROUPCHAT ? "muc_archive"
                                                 : "muc_subject";
#ifdef MDG_TEST_HOOKS
    if (mdg_async_test_gate_op(gate_op) != 0) {
        gate_ok = 0;
        set_err(err, XMP_UNAVAILABLE);
    }
#else
    (void)gate_op;
#endif
    out.outcome = MDG_MUC_OP_STORE_FAILURE;
    out.subop = rq.subop;
    if (gate_ok) {
        if (rq.subop == MDG_MUC_SUB_SUBJECT) {
            copy_str(sreq.room, sizeof sreq.room, rq.room);
            copy_str(sreq.archive, sizeof sreq.archive, rq.archive);
            copy_str(sreq.sender_bare, sizeof sreq.sender_bare,
                     rq.sender_bare);
            sreq.whois_anyone = rq.whois_anyone;
            sreq.ts = rq.ts;
            sreq.base_blob = rq.base_blob;
            sreq.base_len = rq.base_len;
            copy_str(sreq.subject, sizeof sreq.subject, rq.subject);
            if (mdg_muc_subject_archive_txn(tx, store, &sreq, &sresp,
                                            err) == 0) {
                out.outcome = MDG_MUC_OP_OK;
                out.subop = MDG_MUC_SUB_SUBJECT;
                out.changed = sresp.changed ? 1 : 0;
                copy_str(out.room_uid, sizeof out.room_uid,
                         sresp.room_uid);
                txn_ok = 1;
            }
        } else {
            copy_str(greq.room, sizeof greq.room, rq.room);
            copy_str(greq.archive, sizeof greq.archive, rq.archive);
            copy_str(greq.sender_bare, sizeof greq.sender_bare,
                     rq.sender_bare);
            greq.whois_anyone = rq.whois_anyone;
            greq.ts = rq.ts;
            greq.base_blob = rq.base_blob;
            greq.base_len = rq.base_len;
            greq.body = (rq.flags & MDG_MUC_ARCHIVE_REQ_FLAG_HAS_BODY) != 0
                            ? rq.body
                            : NULL;
            greq.distinct_bares = rq.distinct_bares;
            greq.distinct_count = rq.distinct_count;
            if (mdg_muc_groupchat_archive_txn(tx, store, &greq, &gresp,
                                              err) == 0) {
                out.outcome = MDG_MUC_OP_OK;
                out.subop = MDG_MUC_SUB_GROUPCHAT;
                out.changed = 0;
                copy_str(out.room_uid, sizeof out.room_uid,
                         gresp.room_uid);
                out.leaf_count = (uint32_t)gresp.count;
                if (out.leaf_count > 0) {
                    out.leaf_bares = (char (*)[MDG_JID_MAX])calloc(
                        out.leaf_count, sizeof *out.leaf_bares);
                    out.leaf_uids = (char (*)[XMP_UID_BUF])calloc(
                        out.leaf_count, sizeof *out.leaf_uids);
                    if (!out.leaf_bares || !out.leaf_uids) {
                        fail_status = XMP_NO_MEMORY;
                    } else {
                        for (i = 0; i < out.leaf_count; i++) {
                            copy_str(out.leaf_bares[i],
                                     sizeof out.leaf_bares[i],
                                     rq.distinct_bares[i]);
                            copy_str(out.leaf_uids[i],
                                     sizeof out.leaf_uids[i],
                                     gresp.leaf_uids[i]);
                        }
                        txn_ok = 1;
                    }
                } else {
                    txn_ok = 1;
                }
                if (!txn_ok) {
                    out.outcome = MDG_MUC_OP_STORE_FAILURE;
                    out.room_uid[0] = '\0';
                    out.changed = 0;
                    out.leaf_count = 0;
                    free(out.leaf_bares);
                    free(out.leaf_uids);
                    out.leaf_bares = NULL;
                    out.leaf_uids = NULL;
                }
            } else {
                out.outcome = gresp.outcome != MDG_MUC_OP_OK
                                  ? gresp.outcome
                                  : MDG_MUC_OP_STORE_FAILURE;
                out.room_uid[0] = '\0';
                out.changed = 0;
                out.leaf_count = 0;
            }
            mdg_muc_archive_resp_free(&gresp);
        }
    }
    mdg_muc_archive_async_request_free(&rq);
    if (txn_ok) {
        ret = XMP_OK;
    } else {
        if (out.outcome == MDG_MUC_OP_OK)
            out.outcome = MDG_MUC_OP_STORE_FAILURE;
        set_err(err, fail_status);
        ret = fail_status;
    }
    need = mdg_muc_archive_async_response_size(&out);
    if (need == 0 || need > req->response_cap ||
        need > MDG_ASYNC_MUC_ARCHIVE_RESPONSE_CAP) {
        mdg_muc_archive_async_response_free(&out);
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
    dst = xmp_async_response_alloc_payload(resp, need);
    if (!dst) {
        mdg_muc_archive_async_response_free(&out);
        set_err(err, XMP_NO_MEMORY);
        return XMP_NO_MEMORY;
    }
    if (mdg_muc_archive_async_response_pack(dst, need, &out, &plen) != 0 ||
        plen != need) {
        mdg_muc_archive_async_response_free(&out);
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
    mdg_muc_archive_async_response_free(&out);
    return ret;
}

static int archive_continue(mdg_async *a,
                            const mdg_async_pending_view *p,
                            xmp_status status, const xmp_error *err,
                            const void *payload, size_t len,
                            int reply_allowed)
{
    mdg_muc_archive_async_request *ctx =
        (mdg_muc_archive_async_request *)p->op_ctx;
    mdg_muc_archive_async_response resp;
    mdg_muc *m;
    mdg_session *live;
    mdg_out out;
    int decoded = 0;
    int initiator_ok;
    int apply_rc;
    int is_groupchat;

    (void)err;
    memset(&resp, 0, sizeof resp);
    if (payload && len > 0 &&
        mdg_muc_archive_async_response_unpack(payload, len, &resp) == 0) {
        decoded = 1;
        if (ctx && resp.subop !=
                       (ctx->subop == MDG_MUC_SUB_GROUPCHAT
                            ? MDG_MUC_SUB_GROUPCHAT
                            : MDG_MUC_SUB_SUBJECT)) {
            mdg_muc_archive_async_response_free(&resp);
            decoded = 0;
        }
    }
    if (!ctx) {
        mdg_muc_archive_async_response_free(&resp);
        return 0;
    }
    is_groupchat = ctx->subop == MDG_MUC_SUB_GROUPCHAT;
    m = mdg_async_muc(a);
    live = mdg_async_session_current(a, p->conn, p->session_serial,
                                     p->full);
    initiator_ok = reply_allowed && live != NULL;
    if (status != XMP_OK || !decoded ||
        resp.outcome != MDG_MUC_OP_OK) {
        if (initiator_ok) {
            emit_async_message_error(a, p, ctx->room, "wait",
                                     "internal-server-error",
                                     "muc store failure");
        }
        mdg_muc_archive_async_response_free(&resp);
        return 0;
    }
    if (!m) {
        mdg_muc_archive_async_response_free(&resp);
        if (initiator_ok) {
            emit_async_message_error(a, p, ctx->room, "wait",
                                     "internal-server-error",
                                     "muc state unavailable");
        }
        return 0;
    }
    memset(&out, 0, sizeof out);
    if (is_groupchat) {
        apply_rc = mdg_muc_archive_apply_groupchat_async(m, ctx, &resp,
                                                         &out);
    } else {
        apply_rc = mdg_muc_archive_apply_subject_async(m, ctx, &resp,
                                                       &out);
    }
    mdg_muc_archive_async_response_free(&resp);
    if (apply_rc == 0) {
        mdg_out_free(&out);
        if (initiator_ok) {
            emit_async_message_error(a, p, ctx->room, "cancel",
                                     "not-acceptable", "no such room");
        }
        mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                "stale room generation %s dropped for %s",
                is_groupchat ? "groupchat" : "subject", ctx->room);
        return 0;
    }
    if (apply_rc < 0) {
        mdg_out_free(&out);
        if (initiator_ok) {
            emit_async_message_error(a, p, ctx->room, "wait",
                                     "internal-server-error",
                                     is_groupchat
                                         ? "muc archive apply failed"
                                         : "muc subject apply failed");
        }
        return 0;
    }
    if (!initiator_ok) {
        filter_stale_token(&out, (mdg_conn_token)(uintptr_t)p->conn);
    }
    if (out.count > 0)
        mdg_async_deliver_out(a, &out);
    mdg_out_free(&out);
    return 0;
}

static void archive_timeout(mdg_async *a,
                            const mdg_async_pending_view *p)
{
    mdg_muc_archive_async_request *ctx =
        (mdg_muc_archive_async_request *)p->op_ctx;
    const char *what;

    if (!ctx)
        return;
    what = ctx->subop == MDG_MUC_SUB_GROUPCHAT ? "muc archive"
                                                : "muc subject";
    if (p->detached) {
        mdg_log(MDG_LOG_DEBUG, MDG_MUC_ASYNC_COMPONENT,
                "%s timeout suppressed for detached %s", what, p->full);
        return;
    }
    if (!mdg_async_session_current(a, p->conn, p->session_serial, p->full)) {
        mdg_log(MDG_LOG_DEBUG, MDG_MUC_ASYNC_COMPONENT,
                "%s timeout suppressed for stale %s", what, p->full);
        return;
    }
    mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
            "async %s timed out for %s", what, p->full);
    emit_async_message_error(a, p, ctx->room, "wait",
                             "internal-server-error",
                             "muc request timed out");
}

const mdg_async_op_desc mdg_async_desc_muc_archive = {
    .kind = MDG_ASYNC_KIND_MUC_ARCHIVE,
    .service_op = XMP_ASYNC_OP_WRITE,
    .timeout_enabled = 1,
    .request_cap = MDG_ASYNC_MUC_ARCHIVE_REQUEST_CAP,
    .response_cap = MDG_ASYNC_MUC_ARCHIVE_RESPONSE_CAP,
    .exec = archive_exec,
    .continue_completion = archive_continue,
    .on_timeout = archive_timeout
};

/* ---- MUC_SWEEP descriptor / wrapper ------------------------------------ */

#define MDG_MUC_SWEEP_CONN ((mdg_conn_id)(~(uint64_t)0))

static void free_sweep_ctx(void *vp)
{
    mdg_muc_sweep_ctx *ctx = (mdg_muc_sweep_ctx *)vp;

    if (!ctx)
        return;
    free(ctx->candidates);
    free(ctx);
}

static xmp_status sweep_exec(void *exec_ctx,
                             const xmp_async_request_view *req,
                             xmp_txn *tx, xmp_async_response *resp,
                             xmp_error *err)
{
    mdg_muc_sweep_request rq;
    mdg_muc_sweep_response out;
    xmp_persistence *store;
    xmp_string_list removed;
    int gate_ok = 1;
    int txn_ok = 0;
    xmp_status ret;
    size_t need;
    size_t plen = 0;
    void *dst;

    memset(&rq, 0, sizeof rq);
    memset(&out, 0, sizeof out);
    memset(&removed, 0, sizeof removed);
    if (!req || !tx || !resp || req->op != XMP_ASYNC_OP_WRITE ||
        !req->payload || req->payload_len == 0 ||
        req->payload_len > MDG_ASYNC_MUC_SWEEP_REQUEST_CAP) {
        set_err(err, XMP_INVALID_ARGUMENT);
        return XMP_INVALID_ARGUMENT;
    }
    if (mdg_muc_sweep_request_unpack(req->payload, req->payload_len,
                                     &rq) != 0) {
        set_err(err, XMP_INVALID_ARGUMENT);
        return XMP_INVALID_ARGUMENT;
    }
    store = mdg_async_store((mdg_async *)exec_ctx);
    if (!store) {
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
#ifdef MDG_TEST_HOOKS
    if (mdg_async_test_gate_op("muc_sweep") != 0) {
        gate_ok = 0;
        set_err(err, XMP_UNAVAILABLE);
    }
#endif
    out.outcome = MDG_MUC_OP_STORE_FAILURE;
    if (gate_ok &&
        mdg_muc_sweep_txn(tx, rq.now_ms, &removed, err) == 0) {
        out.outcome = MDG_MUC_OP_OK;
        out.removed_count = removed.count > (size_t)UINT32_MAX
                                ? UINT32_MAX
                                : (uint32_t)removed.count;
        txn_ok = 1;
    }
    xmp_string_list_free(&removed);
    if (txn_ok) {
        ret = XMP_OK;
    } else {
        out.outcome = MDG_MUC_OP_STORE_FAILURE;
        out.removed_count = 0;
        set_err(err, XMP_UNAVAILABLE);
        ret = XMP_UNAVAILABLE;
    }
    need = mdg_muc_sweep_response_size(&out);
    if (need == 0 || need > req->response_cap ||
        need > MDG_ASYNC_MUC_SWEEP_RESPONSE_CAP) {
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
    dst = xmp_async_response_alloc_payload(resp, need);
    if (!dst) {
        set_err(err, XMP_NO_MEMORY);
        return XMP_NO_MEMORY;
    }
    if (mdg_muc_sweep_response_pack(dst, need, &out, &plen) != 0 ||
        plen != need) {
        set_err(err, XMP_UNAVAILABLE);
        return XMP_UNAVAILABLE;
    }
    return ret;
}

static int sweep_continue(mdg_async *a, const mdg_async_pending_view *p,
                          xmp_status status, const xmp_error *err,
                          const void *payload, size_t len,
                          int reply_allowed)
{
    mdg_muc_sweep_ctx *ctx = (mdg_muc_sweep_ctx *)p->op_ctx;
    mdg_muc_sweep_response resp;
    mdg_muc *m;
    mdg_out out;
    int decoded = 0;

    (void)err;
    (void)reply_allowed;
    memset(&resp, 0, sizeof resp);
    if (payload && len > 0 &&
        mdg_muc_sweep_response_unpack(payload, len, &resp) == 0)
        decoded = 1;
    if (!ctx)
        return 0;
    if (status != XMP_OK || !decoded ||
        resp.outcome != MDG_MUC_OP_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                "async muc sweep failed (status %d outcome %d)",
                (int)status, decoded ? (int)resp.outcome : -1);
        return 0;
    }
    m = mdg_async_muc(a);
    if (!m) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                "async muc sweep failed: muc state unavailable");
        return 0;
    }
    memset(&out, 0, sizeof out);
    if (mdg_muc_sweep_apply_async(m, ctx->now_ms, ctx->candidates,
                                  ctx->candidate_count, &out) != 0)
        mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                "muc sweep apply failed");
    if (out.count > 0)
        mdg_async_deliver_out(a, &out);
    mdg_out_free(&out);
    mdg_log(MDG_LOG_DEBUG, MDG_MUC_ASYNC_COMPONENT,
            "async muc sweep applied %u candidate(s), %u removed",
            (unsigned)ctx->candidate_count,
            (unsigned)resp.removed_count);
    return 0;
}

const mdg_async_op_desc mdg_async_desc_muc_sweep = {
    .kind = MDG_ASYNC_KIND_MUC_SWEEP,
    .service_op = XMP_ASYNC_OP_WRITE,
    .timeout_enabled = 0,
    .request_cap = MDG_ASYNC_MUC_SWEEP_REQUEST_CAP,
    .response_cap = MDG_ASYNC_MUC_SWEEP_RESPONSE_CAP,
    .exec = sweep_exec,
    .continue_completion = sweep_continue,
    .on_timeout = NULL
};

int mdg_muc_async_sweep(mdg_async *a, mdg_muc *m, int64_t now_ms,
                        int *submitted)
{
    mdg_muc_sweep_request req;
    mdg_muc_sweep_ctx *ctx = NULL;
    mdg_muc_sweep_candidate *candidates = NULL;
    uint32_t candidate_count = 0;
    mdg_async_key key;
    unsigned char *payload = NULL;
    size_t need;
    size_t plen = 0;
    mdg_async_submit_rc rc;

    if (submitted)
        *submitted = 0;
    if (!a || !m || !submitted)
        return 0;
    if (!m->enabled)
        return 0;
    if (now_ms < 0) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                "muc sweep failed: negative sweep time");
        return 0;
    }
    if (mdg_muc_sweep_snapshot(m, now_ms, &candidates,
                               &candidate_count) != 0) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                "muc sweep failed: candidate snapshot");
        return 0;
    }
    memset(&req, 0, sizeof req);
    req.now_ms = now_ms;
    need = mdg_muc_sweep_request_size(&req);
    if (need == 0 || need > MDG_ASYNC_MUC_SWEEP_REQUEST_CAP) {
        free(candidates);
        mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                "muc sweep failed: request size");
        return 0;
    }
    payload = (unsigned char *)malloc(need);
    if (!payload) {
        free(candidates);
        mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                "muc sweep failed: request allocation");
        return 0;
    }
    if (mdg_muc_sweep_request_pack(payload, need, &req, &plen) != 0 ||
        plen != need) {
        free(payload);
        free(candidates);
        mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                "muc sweep failed: request pack");
        return 0;
    }
    ctx = (mdg_muc_sweep_ctx *)calloc(1, sizeof *ctx);
    if (!ctx) {
        free(payload);
        free(candidates);
        mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                "muc sweep failed: context allocation");
        return 0;
    }
    ctx->now_ms = now_ms;
    ctx->candidates = candidates;
    ctx->candidate_count = candidate_count;
    memset(&key, 0, sizeof key);
    key.kind = MDG_ASYNC_KEY_GLOBAL;
    key.len = 0;
    rc = mdg_async_submit_write(
        a, MDG_ASYNC_KIND_MUC_SWEEP, MDG_MUC_SWEEP_CONN, 0,
        "muc-sweep@localhost", "muc-sweep@localhost/sweep", NULL, &key, 1u,
        ctx, free_sweep_ctx, payload, need);
    free(payload);
    if (rc != MDG_ASYNC_SUBMIT_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                "muc sweep async submit failed (status %d)", (int)rc);
        free_sweep_ctx(ctx);
        return 0;
    }
    *submitted = 1;
    return 1;
}


/* ---- worker-mode IQ wrapper -------------------------------------------- */

static void free_op_ctx(void *vp)
{
    mdg_muc_cfg_request *ctx = (mdg_muc_cfg_request *)vp;

    if (!ctx)
        return;
    mdg_muc_cfg_request_free(ctx);
    free(ctx);
}

static int build_cfg_keys(const mdg_muc_cfg_request *req,
                          mdg_async_key keys[MDG_ASYNC_MAX_KEYS],
                          size_t *out_count)
{
    size_t n = 0;
    size_t len;

    memset(keys, 0, MDG_ASYNC_MAX_KEYS * sizeof keys[0]);
    len = strlen(req->room);
    if (len == 0 || len >= MDG_JID_MAX)
        return -1;
    keys[n].kind = MDG_ASYNC_KEY_ROOM;
    keys[n].len = (uint16_t)len;
    memcpy(keys[n].value, req->room, len + 1u);
    n++;
    len = strlen(req->actor_bare);
    if (len == 0 || len >= MDG_JID_MAX)
        return -1;
    keys[n].kind = MDG_ASYNC_KEY_ACCOUNT;
    keys[n].len = (uint16_t)len;
    memcpy(keys[n].value, req->actor_bare, len + 1u);
    n++;
    *out_count = n;
    return 0;
}

int mdg_muc_async_handle_iq(mdg_async *a, mdg_muc *m, mdg_conn_id conn,
                            const mdg_session *sender, const sp_node *root,
                            mdg_out *sync_out, int *submitted)
{
    mdg_muc_cfg_request req;
    mdg_muc_cfg_request *ctx = NULL;
    mdg_async_key keys[MDG_ASYNC_MAX_KEYS];
    size_t key_count = 0;
    unsigned char *payload = NULL;
    size_t need;
    size_t payload_len = 0;
    int pr;
    mdg_async_submit_rc rc;

    if (!sync_out || !submitted)
        return -1;
    memset(sync_out, 0, sizeof *sync_out);
    *submitted = 0;
    if (!a || !m || conn == MDG_WM_CONN_NONE || !sender || !root)
        return 0;
    memset(&req, 0, sizeof req);
    pr = mdg_muc_cfg_prepare_iq(m, sender, root, &req, sync_out);
    if (pr == 0)
        return 0;
    if (pr == 2)
        return 1;
    if (pr < 0) {
        mdg_muc_cfg_request_free(&req);
        return -1;
    }
    need = mdg_muc_cfg_request_size(&req);
    if (need == 0 || need > MDG_ASYNC_MUC_CONFIG_REQUEST_CAP) {
        if (emit_sync_iq_error(sync_out, sender, root, req.room, "wait",
                               "internal-server-error",
                               "muc write failed") != 0) {
            mdg_muc_cfg_request_free(&req);
            return -1;
        }
        mdg_muc_cfg_request_free(&req);
        return 1;
    }
    payload = (unsigned char *)malloc(need);
    if (!payload) {
        mdg_muc_cfg_request_free(&req);
        return -1;
    }
    if (mdg_muc_cfg_request_pack(payload, need, &req, &payload_len) != 0 ||
        payload_len != need) {
        free(payload);
        if (emit_sync_iq_error(sync_out, sender, root, req.room, "wait",
                               "internal-server-error",
                               "muc write failed") != 0) {
            mdg_muc_cfg_request_free(&req);
            return -1;
        }
        mdg_muc_cfg_request_free(&req);
        return 1;
    }
    ctx = (mdg_muc_cfg_request *)calloc(1, sizeof *ctx);
    if (!ctx) {
        free(payload);
        mdg_muc_cfg_request_free(&req);
        return -1;
    }
    *ctx = req;
    memset(&req, 0, sizeof req);
    if (build_cfg_keys(ctx, keys, &key_count) != 0) {
        free(payload);
        free_op_ctx(ctx);
        return -1;
    }
    rc = mdg_async_submit_write(
        a, MDG_ASYNC_KIND_MUC_CONFIG, conn, sender->serial, sender->bare,
        sender->full, root, keys, key_count, ctx, free_op_ctx, payload,
        payload_len);
    free(payload);
    if (rc == MDG_ASYNC_SUBMIT_OK) {
        *submitted = 1;
        return 1;
    }
    mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
            "muc config async submit failed for %s (status %d)", sender->bare,
            (int)rc);
    {
        char room[MDG_JID_MAX];

        memcpy(room, ctx->room, sizeof room);
        free_op_ctx(ctx);
        if (emit_sync_iq_error(sync_out, sender, root, room, "wait",
                               "internal-server-error",
                               "muc write failed") != 0)
            return -1;
    }
    return 1;
}

int mdg_muc_async_handle_presence(mdg_async *a, mdg_muc *m,
                                  mdg_conn_id conn,
                                  const mdg_session *sender,
                                  const sp_node *root, mdg_out *sync_out,
                                  int *submitted)
{
    mdg_muc_presence_plan plan;
    int pr;

    if (!sync_out || !submitted)
        return -1;
    memset(sync_out, 0, sizeof *sync_out);
    *submitted = 0;
    if (!a || !m || conn == MDG_WM_CONN_NONE || !sender || !root)
        return 0;
    memset(&plan, 0, sizeof plan);
    pr = mdg_muc_prepare_presence(m, sender, root, &plan, sync_out);
    if (pr < 0)
        return -1;
    if (pr == 0 || plan.kind == MDG_MUC_PLAN_SYNC)
        return 0;
    if (plan.kind == MDG_MUC_PLAN_ERROR)
        return 1;
    if (plan.kind == MDG_MUC_PLAN_JOIN_CREATE) {
        mdg_muc_cfg_request req;
        mdg_async_submit_rc rc;

        memset(&req, 0, sizeof req);
        req.subop = MDG_MUC_SUB_JOIN_CREATE;
        copy_str(req.room, sizeof req.room, plan.room);
        copy_str(req.archive, sizeof req.archive, plan.archive);
        req.room_gen = plan.room_gen;
        req.now_ms = plan.now_ms;
        req.lock_timeout_ms = plan.lock_timeout_ms;
        copy_str(req.actor_bare, sizeof req.actor_bare, sender->bare);
        copy_str(req.actor_full, sizeof req.actor_full, sender->full);
        copy_str(req.actor_nick, sizeof req.actor_nick, plan.nick);
        req.actor_aff = plan.actor_aff;
        req.actor_role = plan.actor_role;
        req.cfg = plan.cfg;
        req.destroy = 0;
        req.send_self = 0;
        rc = submit_cfg_write_req(a, conn, sender, root, &req);
        if (rc == MDG_ASYNC_SUBMIT_OK) {
            *submitted = 1;
            return 1;
        }
        mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                "muc join async submit failed for %s (status %d)",
                sender->bare, (int)rc);
        if (emit_sync_presence_error(sync_out, sender, root, plan.to_full,
                                     "wait", "internal-server-error",
                                     "muc store failure") != 0)
            return -1;
        return 1;
    }
    if (plan.kind == MDG_MUC_PLAN_LEAVE_LOCKED) {
        mdg_muc_cfg_request req;
        mdg_async_submit_rc rc;

        memset(&req, 0, sizeof req);
        req.subop = MDG_MUC_SUB_CLIENT_LEAVE;
        copy_str(req.room, sizeof req.room, plan.room);
        copy_str(req.archive, sizeof req.archive, plan.archive);
        req.room_gen = plan.room_gen;
        copy_str(req.actor_bare, sizeof req.actor_bare, sender->bare);
        copy_str(req.actor_full, sizeof req.actor_full, sender->full);
        copy_str(req.actor_nick, sizeof req.actor_nick, plan.nick);
        req.actor_aff = plan.actor_aff;
        req.actor_role = plan.actor_role;
        req.cfg = plan.cfg;
        req.destroy = 1;
        req.send_self = 1;
        rc = submit_cfg_write_req(a, conn, sender, root, &req);
        if (rc == MDG_ASYNC_SUBMIT_OK) {
            *submitted = 1;
            return 1;
        }
        mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                "muc leave async submit failed for %s (status %d)",
                sender->bare, (int)rc);
        if (emit_sync_presence_error(sync_out, sender, root, sender->full,
                                     "wait", "internal-server-error",
                                     "muc store failure") != 0)
            return -1;
        return 1;
    }
    if (plan.kind == MDG_MUC_PLAN_LEAVE_EMPTY) {
        mdg_muc_leave_bg_request rq;
        mdg_muc_leave_bg_response fake_resp;
        mdg_async_submit_rc rc;

        memset(&rq, 0, sizeof rq);
        rq.mode = MDG_MUC_LEAVE_CLIENT_EMPTY;
        rq.send_self = 1;
        copy_str(rq.room, sizeof rq.room, plan.room);
        copy_str(rq.archive, sizeof rq.archive, plan.archive);
        rq.room_gen = plan.room_gen;
        copy_str(rq.leaver_bare, sizeof rq.leaver_bare, sender->bare);
        copy_str(rq.leaver_full, sizeof rq.leaver_full, sender->full);
        copy_str(rq.nick, sizeof rq.nick, plan.nick);
        rq.aff = plan.actor_aff;
        rq.role = plan.actor_role;
        rq.chain_flags = 0;
        rc = submit_leave_bg_write_req(a, conn, sender->serial, sender->bare,
                                       sender->full, root, &rq);
        if (rc == MDG_ASYNC_SUBMIT_OK) {
            *submitted = 1;
            return 1;
        }
        mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                "muc empty leave submit failed for %s; fail-safe sync leave",
                sender->bare);
        memset(&fake_resp, 0, sizeof fake_resp);
        fake_resp.outcome = MDG_MUC_OP_STORE_FAILURE;
        if (mdg_muc_leave_empty_apply_async(m, &rq, &fake_resp, sender,
                                            sender, sync_out) < 0)
            return -1;
        return 1;
    }
    return 0;
}

int mdg_muc_async_handle_message(mdg_async *a, mdg_muc *m,
                                 mdg_conn_id conn,
                                 const mdg_session *sender,
                                 const sp_node *root, mdg_out *sync_out,
                                 int *submitted)
{
    mdg_muc_archive_async_request req;
    int pr;
    mdg_async_submit_rc rc;

    if (!sync_out || !submitted)
        return -1;
    memset(sync_out, 0, sizeof *sync_out);
    *submitted = 0;
    if (!a || !m || conn == MDG_WM_CONN_NONE || !sender || !root)
        return 0;
    memset(&req, 0, sizeof req);
    pr = mdg_muc_prepare_subject_async(m, sender, root, &req);
    if (pr < 0) {
        mdg_muc_archive_async_request_free(&req);
        return -1;
    }
    if (pr == 0) {
        memset(&req, 0, sizeof req);
        pr = mdg_muc_prepare_groupchat_async(m, sender, root, &req);
        if (pr < 0) {
            char room[MDG_JID_MAX];

            copy_str(room, sizeof room, req.room);
            mdg_muc_archive_async_request_free(&req);
            if (room[0]) {
                if (emit_sync_message_error(
                        sync_out, sender, root, room, "wait",
                        "internal-server-error",
                        "muc archive write failed") != 0)
                    return -1;
                return 1;
            }
            return -1;
        }
        if (pr == 2) {
            char room[MDG_JID_MAX];

            copy_str(room, sizeof room, req.room);
            mdg_muc_archive_async_request_free(&req);
            if (emit_sync_message_error(
                    sync_out, sender, root, room, "cancel",
                    "resource-constraint", "stanza too large") != 0)
                return -1;
            return 1;
        }
        if (pr == 0)
            return 0;
    }
    rc = submit_archive_write_req(a, conn, sender, root, &req);
    if (rc == MDG_ASYNC_SUBMIT_OK) {
        *submitted = 1;
        return 1;
    }
    {
        char room[MDG_JID_MAX];
        int groupchat = req.subop == MDG_MUC_SUB_GROUPCHAT;

        mdg_log(MDG_LOG_ERROR, MDG_MUC_ASYNC_COMPONENT,
                "%s async submit failed for %s (status %d)",
                groupchat ? "muc archive" : "muc subject", sender->bare,
                (int)rc);
        copy_str(room, sizeof room, req.room);
        mdg_muc_archive_async_request_free(&req);
        if (emit_sync_message_error(
                sync_out, sender, root, room, "wait",
                "internal-server-error",
                groupchat ? "muc archive write failed"
                          : "muc subject write failed") != 0)
            return -1;
    }
    return 1;
}
