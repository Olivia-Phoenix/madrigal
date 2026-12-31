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
    if (!bounded_len(r->archive, sizeof r->archive, &n) || n == 0)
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
    if (add_size(&total, 8u, MDG_ASYNC_MUC_CONFIG_REQUEST_CAP) != 0)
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
        mdg_aw_get_str(&r, out->actor_bare, sizeof out->actor_bare) != 0 ||
        mdg_aw_get_str(&r, out->actor_full, sizeof out->actor_full) != 0 ||
        mdg_aw_get_str(&r, out->actor_nick, sizeof out->actor_nick) != 0 ||
        mdg_aw_get_u32(&r, &aff) != 0 ||
        mdg_aw_get_u32(&r, &role) != 0)
        goto fail;
    if (aff > (uint32_t)XMP_AFF_OUTCAST ||
        role > (uint32_t)XMP_ROLE_VISITOR)
        goto fail;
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
    if (!ctx || !m) {
        if (decoded)
            mdg_muc_cfg_response_free(&resp);
        if (initiator_ok && ctx) {
            emit_async_iq_error(a, p, ctx->room, "wait",
                                "internal-server-error",
                                "muc config state unavailable");
        }
        return 0;
    }
    if (status != XMP_OK || !decoded ||
        resp.outcome != MDG_MUC_OP_OK) {
        if (decoded)
            mdg_muc_cfg_response_free(&resp);
        if (initiator_ok) {
            emit_async_iq_error(a, p, ctx->room, "wait",
                                "internal-server-error",
                                "muc store failure");
        }
        return 0;
    }
    memset(&sender, 0, sizeof sender);
    sender.conn = (mdg_conn_token)(uintptr_t)p->conn;
    snprintf(sender.localpart, sizeof sender.localpart, "%s",
             ctx->actor_bare);
    snprintf(sender.full, sizeof sender.full, "%s", ctx->actor_full);
    snprintf(sender.bare, sizeof sender.bare, "%s", ctx->actor_bare);
    sender.serial = p->session_serial;
    sender.active = 1;
    memset(&out, 0, sizeof out);
    apply_rc = mdg_muc_cfg_apply_async(m, ctx, &resp, &sender,
                                       p->root, initiator_ok, &out);
    mdg_muc_cfg_response_free(&resp);
    if (apply_rc == 0) {
        mdg_out_free(&out);
        if (initiator_ok) {
            emit_async_iq_error(a, p, ctx->room, "cancel",
                                "item-not-found", "no such room");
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
                                "internal-server-error",
                                "muc apply failed");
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
    emit_async_iq_error(a, p, ctx->room, "wait",
                        "internal-server-error", "muc request timed out");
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
