#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "mdg_muc.h"

#include "mdg_jid.h"
#include "mdg_log.h"
#include "xmpp_platform.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MDG_MUC_COMPONENT "mdg_muc"

typedef struct {
    mdg_session *session;
    char nick[MDG_RESOURCE_MAX];
    xmp_role role;
    xmp_affiliation affiliation;
} mdg_muc_occupant;

struct mdg_muc_room {
    char bare[MDG_JID_MAX];
    char *archive;
    xmp_room_state state;
    int persistent;
    char *subject;
    int has_subject_ts;
    int64_t subject_ts;
    mdg_muc_occupant *occ;
    size_t occ_count;
    size_t occ_cap;
};

/* ---- small helpers ------------------------------------------------------ */

static void copy_str(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    snprintf(dst, cap, "%s", src);
}

static char *dup_str(const char *s)
{
    size_t n;
    char *d;

    if (!s) {
        return NULL;
    }
    n = strlen(s) + 1;
    d = malloc(n);
    if (d) {
        memcpy(d, s, n);
    }
    return d;
}

static int ascii_ieq(const char *a, const char *b)
{
    while (*a && *b) {
        char ca = *a;
        char cb = *b;

        if (ca >= 'A' && ca <= 'Z') {
            ca = (char)(ca - 'A' + 'a');
        }
        if (cb >= 'A' && cb <= 'Z') {
            cb = (char)(cb - 'A' + 'a');
        }
        if (ca != cb) {
            return 0;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static int field_is_true(const char *v)
{
    return v && (strcmp(v, "1") == 0 || ascii_ieq(v, "true"));
}

static void room_free(mdg_muc_room *r)
{
    if (!r) {
        return;
    }
    free(r->archive);
    free(r->subject);
    free(r->occ);
    free(r);
}

static void rooms_truncate(mdg_muc *m, size_t count)
{
    size_t i;

    if (!m) {
        return;
    }
    for (i = count; i < m->room_count; i++) {
        room_free(m->rooms[i]);
        m->rooms[i] = NULL;
    }
    if (count < m->room_count) {
        m->room_count = count;
    }
}

static size_t room_find_index(const mdg_muc *m, const char *bare)
{
    size_t i;

    if (!m || !bare) {
        return SIZE_MAX;
    }
    for (i = 0; i < m->room_count; i++) {
        if (m->rooms[i] && strcmp(m->rooms[i]->bare, bare) == 0) {
            return i;
        }
    }
    return SIZE_MAX;
}

static mdg_muc_room *room_add(mdg_muc *m, const xmp_room *src, int persistent)
{
    mdg_muc_room *r;
    mdg_muc_room **grown;

    r = calloc(1, sizeof *r);
    if (!r) {
        return NULL;
    }
    copy_str(r->bare, sizeof r->bare, src->jid);
    r->archive = dup_str(src->archive ? src->archive : "");
    if (!r->archive) {
        room_free(r);
        return NULL;
    }
    r->state = src->state;
    r->persistent = persistent;
    r->has_subject_ts = src->has_subject_changed_ts ? 1 : 0;
    r->subject_ts = src->subject_changed_ts;
    if (src->subject && src->subject[0] != '\0') {
        r->subject = dup_str(src->subject);
        if (!r->subject) {
            room_free(r);
            return NULL;
        }
    }
    if (m->room_count == m->room_cap) {
        size_t next = m->room_cap ? m->room_cap * 2 : 8;

        grown = realloc(m->rooms, next * sizeof *grown);
        if (!grown) {
            room_free(r);
            return NULL;
        }
        m->rooms = grown;
        m->room_cap = next;
    }
    m->rooms[m->room_count++] = r;
    return r;
}

/* ---- lifecycle ---------------------------------------------------------- */

void mdg_muc_init(mdg_muc *m, xmp_persistence *store, mdg_mam *mam,
                  const char *local_domain, const char *muc_domain)
{
    if (!m) {
        return;
    }
    memset(m, 0, sizeof *m);
    m->store = store;
    m->mam = mam;
    copy_str(m->local_domain, sizeof m->local_domain, local_domain);
    copy_str(m->muc_domain, sizeof m->muc_domain, muc_domain);
    m->enabled = muc_domain && muc_domain[0] != '\0';
}

void mdg_muc_destroy(mdg_muc *m)
{
    if (!m) {
        return;
    }
    rooms_truncate(m, 0);
    free(m->rooms);
    memset(m, 0, sizeof *m);
}

int mdg_muc_is_target(const mdg_muc *m, const sp_node *root)
{
    const char *to;
    mdg_jid jid;

    if (!m || !m->enabled || !root) {
        return 0;
    }
    to = mdg_sp_attr(root, "to");
    if (!to || to[0] == '\0') {
        return 0;
    }
    if (mdg_jid_parse(to, &jid) != MDG_JID_OK) {
        return 0;
    }
    return mdg_domain_equal(jid.domain, m->muc_domain) ? 1 : 0;
}

int mdg_muc_restore(mdg_muc *m)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_status st;
    xmp_string_list removed;
    xmp_room_list list;
    size_t before;
    size_t i;

    if (!m || !m->enabled || !m->store) {
        return 0;
    }
    before = m->room_count;
    memset(&removed, 0, sizeof removed);
    memset(&list, 0, sizeof list);
    xmp_error_clear(&err);
    st = xmp_write_begin(m->store, &tx, &err);
    if (st != XMP_OK || !tx) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc restore write begin failed (status %d)", (int)st);
        return -1;
    }
    st = xmp_room_sweep_expired(tx, (int64_t)xp_wall_ms(), &removed, &err);
    if (st != XMP_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc restore sweep failed (status %d)", (int)st);
        xmp_string_list_free(&removed);
        xmp_rollback(tx);
        return -1;
    }
    xmp_string_list_free(&removed);
    memset(&removed, 0, sizeof removed);

    xmp_error_clear(&err);
    st = xmp_room_list(tx, true, XMP_ROOM_ACTIVE, &list, &err);
    if (st != XMP_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc restore room list failed (status %d)", (int)st);
        xmp_room_list_free(&list);
        xmp_rollback(tx);
        return -1;
    }
    for (i = 0; i < list.count; i++) {
        xmp_room_fields fields;
        int persistent = 0;
        size_t j;

        memset(&fields, 0, sizeof fields);
        xmp_error_clear(&err);
        st = xmp_room_get_config(tx, list.items[i].jid, &fields, &err);
        if (st != XMP_OK) {
            mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                    "muc restore config read failed for %s (status %d)",
                    list.items[i].jid, (int)st);
            xmp_room_fields_free(&fields);
            xmp_room_list_free(&list);
            rooms_truncate(m, before);
            xmp_rollback(tx);
            return -1;
        }
        for (j = 0; j < fields.count; j++) {
            if (fields.items[j].var &&
                strcmp(fields.items[j].var,
                       "muc#roomconfig_persistentroom") == 0) {
                persistent = field_is_true(fields.items[j].value);
            }
        }
        xmp_room_fields_free(&fields);
        if (persistent) {
            if (!room_add(m, &list.items[i], 1)) {
                mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                        "muc restore out of memory loading %s",
                        list.items[i].jid);
                xmp_room_list_free(&list);
                rooms_truncate(m, before);
                xmp_rollback(tx);
                return -1;
            }
        } else {
            bool destroyed = false;

            xmp_error_clear(&err);
            st = xmp_room_destroy(tx, list.items[i].jid, &destroyed, &err);
            if (st != XMP_OK) {
                mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                        "muc restore destroy failed for %s (status %d)",
                        list.items[i].jid, (int)st);
                xmp_room_list_free(&list);
                rooms_truncate(m, before);
                xmp_rollback(tx);
                return -1;
            }
        }
    }
    xmp_room_list_free(&list);
    xmp_error_clear(&err);
    st = xmp_commit(tx, &err);
    if (st != XMP_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc restore commit failed (status %d)", (int)st);
        rooms_truncate(m, before);
        return -1;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_MUC_COMPONENT,
            "muc restore loaded %zu room(s)", m->room_count - before);
    return 0;
}

int mdg_muc_sweep(mdg_muc *m, int64_t now_ms, mdg_out *out)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_status st;
    xmp_string_list removed;
    size_t i;

    (void)out;
    if (!m || !m->enabled || !m->store) {
        return 0;
    }
    memset(&removed, 0, sizeof removed);
    xmp_error_clear(&err);
    st = xmp_write_begin(m->store, &tx, &err);
    if (st != XMP_OK || !tx) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc sweep write begin failed (status %d)", (int)st);
        return -1;
    }
    st = xmp_room_sweep_expired(tx, now_ms, &removed, &err);
    if (st != XMP_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc sweep failed (status %d)", (int)st);
        xmp_string_list_free(&removed);
        xmp_rollback(tx);
        return -1;
    }
    xmp_error_clear(&err);
    st = xmp_commit(tx, &err);
    if (st != XMP_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc sweep commit failed (status %d)", (int)st);
        xmp_string_list_free(&removed);
        return -1;
    }
    for (i = 0; i < removed.count; i++) {
        size_t idx = room_find_index(m, removed.items[i]);

        if (idx != SIZE_MAX) {
            room_free(m->rooms[idx]);
            m->rooms[idx] = m->rooms[m->room_count - 1];
            m->rooms[m->room_count - 1] = NULL;
            m->room_count--;
        }
    }
    xmp_string_list_free(&removed);
    return 0;
}

size_t mdg_muc_room_count(const mdg_muc *m)
{
    return m ? m->room_count : 0;
}

int mdg_muc_room_exists(const mdg_muc *m, const char *room_bare)
{
    return room_find_index(m, room_bare) != SIZE_MAX;
}

size_t mdg_muc_occupant_count(const mdg_muc *m, const char *room_bare)
{
    size_t idx = room_find_index(m, room_bare);

    if (idx == SIZE_MAX) {
        return 0;
    }
    return m->rooms[idx]->occ_count;
}
