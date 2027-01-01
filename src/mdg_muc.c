#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "mdg_muc.h"

#include "mdg_muc_async.h"
#include "mdg_async.h"
#include "mdg_disco.h"
#include "mdg_jid.h"
#include "mdg_log.h"
#include "xmpp_platform.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MDG_MUC_COMPONENT "mdg_muc"
#define MDG_MUC_CLIENT_NS "jabber:client"
#define MDG_MUC_DELAY_NS "urn:xmpp:delay"
#define MDG_MUC_STANZAS_NS "urn:ietf:params:xml:ns:xmpp-stanzas"

#ifdef MDG_TEST_HOOKS
static int g_muc_test_fail_archive_phase;
#endif

/* Handlers use this wrapper so the M7 test tripwire observes every
 * synchronous MUC persistence write; startup restore calls xmp_write_begin
 * directly and is intentionally not counted. */
static xmp_status muc_sync_write_begin(xmp_persistence *store, xmp_txn **tx,
                                       xmp_error *err)
{
    MDG_NOTE_SYNC_WRITE();
    return xmp_write_begin(store, tx, err);
}

static unsigned muc_lock_timeout_ms(void)
{
#ifdef MDG_TEST_HOOKS
    const char *v = getenv("MDG_TEST_MUC_LOCK_MS");

    if (v && v[0]) {
        char *end = NULL;
        unsigned long n = strtoul(v, &end, 10);

        if (end && *end == '\0' && n >= 1 &&
            n <= (unsigned long)MDG_MUC_LOCK_TIMEOUT_MS)
            return (unsigned)n;
    }
#endif
    return (unsigned)MDG_MUC_LOCK_TIMEOUT_MS;
}

typedef struct {
    mdg_session *session;
    char nick[MDG_RESOURCE_MAX];
    xmp_role role;
    xmp_affiliation affiliation;
} mdg_muc_occupant;

typedef mdg_muc_config muc_config;

struct mdg_muc_room {
    char bare[MDG_JID_MAX];
    char *archive;
    xmp_room_state state;
    mdg_muc_config cfg;
    char *subject;
    int has_subject_ts;
    int64_t subject_ts;
    mdg_muc_occupant *occ;
    size_t occ_count;
    size_t occ_cap;
    uint64_t gen;
    int has_lock_deadline;
    int64_t lock_deadline_ms;
};

static int handle_admin_iq(mdg_muc *m, const mdg_session *sender,
                           const sp_node *root, const char *room_bare,
                           const sp_node *query, mdg_out *out);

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

static void config_defaults(muc_config *c)
{
    memset(c, 0, sizeof *c);
    c->maxusers = MDG_MUC_MAXUSERS_DEFAULT;
}

static void parse_stored_bool(const char *var, const char *val, int *out)
{
    if (strcmp(val, "1") == 0 || ascii_ieq(val, "true")) {
        *out = 1;
    } else if (strcmp(val, "0") == 0 || ascii_ieq(val, "false")) {
        *out = 0;
    } else {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "invalid stored %s value '%s'; using default", var, val);
        *out = 0;
    }
}

static void config_parse_fields(const xmp_room_fields *fields, muc_config *c)
{
    size_t i;

    config_defaults(c);
    if (!fields) {
        return;
    }
    for (i = 0; i < fields->count; i++) {
        const char *var = fields->items[i].var;
        const char *val = fields->items[i].value ? fields->items[i].value : "";

        if (!var) {
            continue;
        }
        if (strcmp(var, "muc#roomconfig_persistentroom") == 0) {
            parse_stored_bool(var, val, &c->persistent);
        } else if (strcmp(var, "muc#roomconfig_membersonly") == 0) {
            parse_stored_bool(var, val, &c->membersonly);
        } else if (strcmp(var, "muc#roomconfig_moderatedroom") == 0) {
            parse_stored_bool(var, val, &c->moderated);
        } else if (strcmp(var, "muc#roomconfig_changesubject") == 0) {
            parse_stored_bool(var, val, &c->changesubject);
        } else if (strcmp(var, "muc#roomconfig_whois") == 0) {
            if (strcmp(val, "anyone") == 0) {
                c->whois_anyone = 1;
            } else if (strcmp(val, "moderators") == 0) {
                c->whois_anyone = 0;
            } else {
                mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                        "invalid stored whois value '%s'; using default",
                        val);
            }
        } else if (strcmp(var, "muc#roomconfig_maxusers") == 0) {
            if (strcmp(val, "none") == 0) {
                c->maxusers = MDG_MUC_MAX_OCCUPANTS;
                c->maxusers_none = 1;
            } else {
                size_t v = 0;
                size_t j;
                int ok = val[0] != '\0';

                for (j = 0; val[j] != '\0'; j++) {
                    if (val[j] < '0' || val[j] > '9') {
                        ok = 0;
                        break;
                    }
                    if (v <= MDG_MUC_MAX_OCCUPANTS) {
                        v = v * 10 + (size_t)(val[j] - '0');
                    }
                }
                if (ok && v >= 1 && v <= MDG_MUC_MAX_OCCUPANTS) {
                    c->maxusers = v;
                    c->maxusers_none = 0;
                } else {
                    mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                            "invalid stored maxusers value '%s'; using "
                            "default",
                            val);
                }
            }
        } else if (strcmp(var, "muc#roomconfig_roomname") == 0) {
            if (strlen(val) <= MDG_MUC_TEXT_MAX) {
                copy_str(c->roomname, sizeof c->roomname, val);
                c->has_roomname = val[0] != '\0';
            } else {
                mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                        "invalid stored %s value (too long); using default",
                        var);
            }
        } else if (strcmp(var, "muc#roomconfig_roomdesc") == 0) {
            if (strlen(val) <= MDG_MUC_TEXT_MAX) {
                copy_str(c->roomdesc, sizeof c->roomdesc, val);
                c->has_roomdesc = val[0] != '\0';
            } else {
                mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                        "invalid stored %s value (too long); using default",
                        var);
            }
        }
    }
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

static mdg_muc_room *room_add_common(mdg_muc *m, const char *jid,
                                     const char *archive,
                                     xmp_room_state state,
                                     const char *subject, int has_subject_ts,
                                     int64_t subject_ts, const muc_config *cfg,
                                     int has_lock_deadline,
                                     int64_t lock_deadline_ms)
{
    mdg_muc_room *r;
    mdg_muc_room **grown;

    r = calloc(1, sizeof *r);
    if (!r) {
        return NULL;
    }
    copy_str(r->bare, sizeof r->bare, jid);
    r->archive = dup_str(archive ? archive : "");
    if (!r->archive) {
        room_free(r);
        return NULL;
    }
    r->state = state;
    r->cfg = *cfg;
    r->has_subject_ts = has_subject_ts ? 1 : 0;
    r->subject_ts = subject_ts;
    if (subject && subject[0] != '\0') {
        r->subject = dup_str(subject);
        if (!r->subject) {
            room_free(r);
            return NULL;
        }
    }
    r->gen = m->next_room_gen++;
    if (m->next_room_gen == 0) {
        m->next_room_gen = 1;
    }
    r->has_lock_deadline = has_lock_deadline ? 1 : 0;
    r->lock_deadline_ms = lock_deadline_ms;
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

static mdg_muc_room *room_add(mdg_muc *m, const xmp_room *src,
                              const muc_config *cfg)
{
    if (!m || !src) {
        return NULL;
    }
    return room_add_common(m, src->jid, src->archive, src->state, src->subject,
                           src->has_subject_changed_ts ? 1 : 0,
                           src->subject_changed_ts, cfg,
                           src->has_config_deadline_ts ? 1 : 0,
                           src->config_deadline_ts);
}

static mdg_muc_room *room_add_dto(mdg_muc *m, const mdg_muc_room_dto *dto)
{
    if (!m || !dto) {
        return NULL;
    }
    return room_add_common(m, dto->jid, dto->archive, dto->state, dto->subject,
                           dto->has_subject_ts, dto->subject_ts, &dto->cfg,
                           dto->has_lock_deadline, dto->lock_deadline_ms);
}

static mdg_muc_room *room_find(mdg_muc *m, const char *bare)
{
    size_t idx = room_find_index(m, bare);

    return idx == SIZE_MAX ? NULL : m->rooms[idx];
}

static void room_drop_index(mdg_muc *m, size_t idx)
{
    room_free(m->rooms[idx]);
    m->rooms[idx] = m->rooms[m->room_count - 1];
    m->rooms[m->room_count - 1] = NULL;
    m->room_count--;
}

/* ---- sg_node builders --------------------------------------------------- */

static sg_node *node_new(const char *ns, const char *local)
{
    sg_node *n = calloc(1, sizeof *n);

    if (!n) {
        return NULL;
    }
    n->ns = dup_str(ns ? ns : "");
    n->local = dup_str(local);
    if (!n->ns || !n->local) {
        mdg_sg_free(n);
        return NULL;
    }
    return n;
}

static int node_add_attr_ns(sg_node *n, const char *ns, const char *local,
                            const char *value)
{
    sg_attr *grown;
    sg_attr *a;

    grown = realloc((void *)n->attrs,
                    (n->attr_count + 1) * sizeof *grown);
    if (!grown) {
        return -1;
    }
    n->attrs = grown;
    a = (sg_attr *)&n->attrs[n->attr_count];
    memset(a, 0, sizeof *a);
    a->ns = dup_str(ns ? ns : "");
    a->local = dup_str(local);
    a->value = dup_str(value ? value : "");
    if (!a->ns || !a->local || !a->value) {
        free((void *)a->ns);
        free((void *)a->local);
        free((void *)a->value);
        memset(a, 0, sizeof *a);
        return -1;
    }
    n->attr_count++;
    return 0;
}

static int node_add_attr(sg_node *n, const char *local, const char *value)
{
    return node_add_attr_ns(n, "", local, value);
}

static int node_add_child(sg_node *parent, sg_node *child)
{
    sg_node *grown;

    grown = realloc((void *)parent->children,
                    (parent->child_count + 1) * sizeof *grown);
    if (!grown) {
        return -1;
    }
    parent->children = grown;
    grown[parent->child_count] = *child;
    parent->child_count++;
    free(child);
    return 0;
}

static int node_add_text_child(sg_node *parent, const char *ns,
                               const char *local, const char *text)
{
    sg_node *c = node_new(ns, local);

    if (!c) {
        return -1;
    }
    if (text) {
        c->text = dup_str(text);
        if (!c->text) {
            mdg_sg_free(c);
            return -1;
        }
    }
    if (node_add_child(parent, c) != 0) {
        mdg_sg_free(c);
        return -1;
    }
    return 0;
}

static const char *aff_name(xmp_affiliation a)
{
    switch (a) {
    case XMP_AFF_OWNER:
        return "owner";
    case XMP_AFF_ADMIN:
        return "admin";
    case XMP_AFF_MEMBER:
        return "member";
    case XMP_AFF_OUTCAST:
        return "outcast";
    case XMP_AFF_NONE:
    default:
        return "none";
    }
}

static const char *role_name(xmp_role r)
{
    switch (r) {
    case XMP_ROLE_MODERATOR:
        return "moderator";
    case XMP_ROLE_PARTICIPANT:
        return "participant";
    case XMP_ROLE_VISITOR:
        return "visitor";
    case XMP_ROLE_NONE:
    default:
        return "none";
    }
}

static xmp_role role_for(const muc_config *cfg, xmp_affiliation aff)
{
    if (aff == XMP_AFF_OWNER || aff == XMP_AFF_ADMIN) {
        return XMP_ROLE_MODERATOR;
    }
    if (cfg->moderated) {
        return XMP_ROLE_VISITOR;
    }
    return XMP_ROLE_PARTICIPANT;
}

static int jid_visible(const muc_config *cfg, xmp_role viewer_role)
{
    return cfg->whois_anyone || viewer_role == XMP_ROLE_MODERATOR;
}

static int format_stamp(int64_t ms, char out[21])
{
    time_t t = (time_t)(ms / 1000);
    struct tm tm;
    int n;

    memset(&tm, 0, sizeof tm);
#ifdef _WIN32
    if (gmtime_s(&tm, &t) != 0) {
        return -1;
    }
#else
    if (gmtime_r(&t, &tm) == NULL) {
        return -1;
    }
#endif
    if (tm.tm_year + 1900 < 0 || tm.tm_year + 1900 > 9999) {
        return -1;
    }
    n = snprintf(out, 21, "%04d-%02d-%02dT%02d:%02d:%02dZ",
                 tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour,
                 tm.tm_min, tm.tm_sec);
    return n == 20 ? 0 : -1;
}

typedef struct {
    const char *from;
    const char *to;
    const char *id;
    int unavailable;
    xmp_affiliation aff;
    xmp_role role;
    const char *jid;
    const char *nick;
    const char *actor;
    const char *reason;
    int destroy;
    const char *destroy_jid;
    const char *destroy_reason;
    const int *codes;
    size_t code_count;
} muc_presence_spec;

static sg_node *build_presence(const muc_presence_spec *sp)
{
    sg_node *p = node_new(MDG_MUC_CLIENT_NS, "presence");
    sg_node *x = NULL;
    sg_node *item = NULL;
    sg_node *destroy = NULL;
    size_t i;

    if (!p) {
        return NULL;
    }
    if ((sp->unavailable && node_add_attr(p, "type", "unavailable") != 0) ||
        (sp->id && node_add_attr(p, "id", sp->id) != 0) ||
        node_add_attr(p, "from", sp->from) != 0 ||
        node_add_attr(p, "to", sp->to) != 0) {
        goto fail;
    }
    x = node_new(MDG_MUC_USER_NS, "x");
    item = node_new(MDG_MUC_USER_NS, "item");
    if (!x || !item) {
        goto fail;
    }
    if (node_add_attr(item, "affiliation", aff_name(sp->aff)) != 0 ||
        node_add_attr(item, "role", role_name(sp->role)) != 0 ||
        (sp->jid && node_add_attr(item, "jid", sp->jid) != 0) ||
        (sp->nick && node_add_attr(item, "nick", sp->nick) != 0)) {
        goto fail;
    }
    if (sp->actor) {
        sg_node *a = node_new(MDG_MUC_USER_NS, "actor");

        if (!a || node_add_attr(a, "nick", sp->actor) != 0) {
            mdg_sg_free(a);
            goto fail;
        }
        if (node_add_child(item, a) != 0) {
            mdg_sg_free(a);
            goto fail;
        }
    }
    if (sp->reason &&
        node_add_text_child(item, MDG_MUC_USER_NS, "reason", sp->reason) !=
            0) {
        goto fail;
    }
    if (node_add_child(x, item) != 0) {
        goto fail;
    }
    item = NULL;
    if (sp->destroy) {
        destroy = node_new(MDG_MUC_USER_NS, "destroy");
        if (!destroy ||
            (sp->destroy_jid &&
             node_add_attr(destroy, "jid", sp->destroy_jid) != 0)) {
            goto fail;
        }
        if (sp->destroy_reason &&
            node_add_text_child(destroy, MDG_MUC_USER_NS, "reason",
                                sp->destroy_reason) != 0) {
            goto fail;
        }
        if (node_add_child(x, destroy) != 0) {
            goto fail;
        }
        destroy = NULL;
    }
    for (i = 0; i < sp->code_count; i++) {
        char buf[8];

        snprintf(buf, sizeof buf, "%d", sp->codes[i]);
        if (node_add_text_child(x, MDG_MUC_USER_NS, "status", buf) != 0) {
            goto fail;
        }
    }
    if (node_add_child(p, x) != 0) {
        goto fail;
    }
    x = NULL;
    return p;
fail:
    mdg_sg_free(destroy);
    mdg_sg_free(item);
    mdg_sg_free(x);
    mdg_sg_free(p);
    return NULL;
}

static sg_node *build_subject_message(const mdg_muc_room *r,
                                      const char *to_full)
{
    sg_node *m = node_new(MDG_MUC_CLIENT_NS, "message");

    if (!m) {
        return NULL;
    }
    if (node_add_attr(m, "type", "groupchat") != 0 ||
        node_add_attr(m, "from", r->bare) != 0 ||
        node_add_attr(m, "to", to_full) != 0 ||
        node_add_text_child(m, MDG_MUC_CLIENT_NS, "subject",
                            r->subject ? r->subject : NULL) != 0) {
        mdg_sg_free(m);
        return NULL;
    }
    if (r->has_subject_ts) {
        char stamp[21];
        sg_node *d;

        if (format_stamp(r->subject_ts, stamp) != 0) {
            mdg_sg_free(m);
            return NULL;
        }
        d = node_new(MDG_MUC_DELAY_NS, "delay");
        if (!d || node_add_attr(d, "from", r->bare) != 0 ||
            node_add_attr(d, "stamp", stamp) != 0) {
            mdg_sg_free(d);
            mdg_sg_free(m);
            return NULL;
        }
        if (node_add_child(m, d) != 0) {
            mdg_sg_free(d);
            mdg_sg_free(m);
            return NULL;
        }
    }
    return m;
}

static int presence_fail(mdg_out *out, const mdg_session *sender,
                         const sp_node *root, const char *from,
                         const char *err_type, const char *cond,
                         const char *reason)
{
    sg_node *node = NULL;
    const char *id = root ? mdg_sp_attr(root, "id") : NULL;

    if (id && id[0] == '\0') {
        id = NULL;
    }
    mdg_log(MDG_LOG_INFO, MDG_MUC_COMPONENT,
            "sending error to sender: %s (%s)", cond, reason);
    if (mdg_sg_presence_error(id, from, sender->full, err_type, cond,
                              &node) != MDG_SG_OK ||
        !node) {
        return -1;
    }
    if (mdg_out_add(out, sender->conn, node) != 0) {
        mdg_sg_free(node);
        return -1;
    }
    return 0;
}

static int check_sender_from(const sp_node *root, const mdg_session *sender,
                             const char **err_type, const char **cond)
{
    const char *from = mdg_sp_attr(root, "from");
    mdg_jid jid;

    if (!from) {
        return 1;
    }
    if (mdg_jid_parse(from, &jid) != MDG_JID_OK) {
        *err_type = "modify";
        *cond = "jid-malformed";
        return 0;
    }
    if (strcmp(jid.full, sender->full) != 0) {
        *err_type = "auth";
        *cond = "not-authorized";
        return 0;
    }
    return 1;
}

static int nick_valid(const char *nick)
{
    size_t i;
    int nonspace = 0;

    if (!nick || nick[0] == '\0') {
        return 0;
    }
    for (i = 0; nick[i] != '\0'; i++) {
        if (nick[i] != ' ') {
            nonspace = 1;
        }
    }
    return nonspace;
}

static mdg_muc_occupant *occ_find_session(mdg_muc_room *r,
                                          const mdg_session *s)
{
    size_t i;

    for (i = 0; i < r->occ_count; i++) {
        if (r->occ[i].session == s) {
            return &r->occ[i];
        }
    }
    return NULL;
}

static mdg_muc_occupant *occ_find_nick(mdg_muc_room *r, const char *nick)
{
    size_t i;

    for (i = 0; i < r->occ_count; i++) {
        if (strcmp(r->occ[i].nick, nick) == 0) {
            return &r->occ[i];
        }
    }
    return NULL;
}

static int occ_add(mdg_muc_room *r, const mdg_session *s, const char *nick,
                   xmp_role role, xmp_affiliation aff)
{
    mdg_muc_occupant *occ;

    if (r->occ_count == r->occ_cap) {
        size_t next = r->occ_cap ? r->occ_cap * 2 : 8;
        mdg_muc_occupant *grown =
            realloc(r->occ, next * sizeof *grown);

        if (!grown) {
            return -1;
        }
        r->occ = grown;
        r->occ_cap = next;
    }
    occ = &r->occ[r->occ_count++];
    memset(occ, 0, sizeof *occ);
    occ->session = (mdg_session *)s;
    copy_str(occ->nick, sizeof occ->nick, nick);
    occ->role = role;
    occ->affiliation = aff;
    return 0;
}

static void occ_remove_at(mdg_muc_room *r, size_t idx)
{
    if (idx >= r->occ_count) {
        return;
    }
    if (idx + 1 < r->occ_count) {
        memmove(&r->occ[idx], &r->occ[idx + 1],
                (r->occ_count - idx - 1) * sizeof r->occ[0]);
    }
    r->occ_count--;
}

static int out_add_presence(mdg_out *out, mdg_conn_token conn,
                            const muc_presence_spec *sp)
{
    sg_node *node = build_presence(sp);

    if (!node) {
        return -1;
    }
    if (mdg_out_add(out, conn, node) != 0) {
        mdg_sg_free(node);
        return -1;
    }
    return 0;
}

static int build_from_jid(char *out, size_t cap, const char *room_bare,
                          const char *nick)
{
    int n = snprintf(out, cap, "%s/%s", room_bare, nick);

    return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

/* ---- presence flows ----------------------------------------------------- */

static int join_create(mdg_muc *m, const mdg_session *sender,
                       const sp_node *root, const mdg_jid *to,
                       const char *nick, mdg_out *out)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_status st;
    mdg_muc_room_dto dto;
    mdg_muc_outcome outcome = MDG_MUC_OP_STORE_FAILURE;
    mdg_muc_room *r;
    const int create_codes[2] = { 110, 201 };
    const char *id_attr = mdg_sp_attr(root, "id");
    int rc = -1;
    xmp_affiliation aff;
    muc_config cfg;
    mdg_muc_outcome reservation = MDG_MUC_OP_OK;

    memset(&dto, 0, sizeof dto);
    if (id_attr && id_attr[0] == '\0') {
        id_attr = NULL;
    }
    if (!m->store) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc join write begin failed (status %d)", (int)XMP_UNAVAILABLE);
        return presence_fail(out, sender, root, to->full, "wait",
                             "internal-server-error", "muc store failure");
    }
    xmp_error_clear(&err);
    st = muc_sync_write_begin(m->store, &tx, &err);
    if (st != XMP_OK || !tx) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc join write begin failed (status %d)", (int)st);
        return presence_fail(out, sender, root, to->full, "wait",
                             "internal-server-error", "muc store failure");
    }
    xmp_error_clear(&err);
    if (mdg_muc_room_claim_txn(tx, m->store, to->bare, sender->bare, nick,
                               (int64_t)xp_wall_ms(), muc_lock_timeout_ms(),
                               &dto, &outcome, &err) != 0) {
        if ((outcome == MDG_MUC_OP_RESERVED_NICK_REQUIRED ||
             outcome == MDG_MUC_OP_NICK_RESERVED) &&
            !dto.created && dto.jid[0] != '\0') {
            /* Preserve the sync precedence: outcast/membership/locked and
             * re-sync checks run before the reserved-nick rejection. */
            reservation = outcome;
        } else {
            xmp_rollback(tx);
            tx = NULL;
            if (outcome == MDG_MUC_OP_RESERVED_NICK_REQUIRED) {
                return presence_fail(out, sender, root, to->full, "cancel",
                                     "not-acceptable",
                                     "reserved nickname required");
            }
            if (outcome == MDG_MUC_OP_NICK_RESERVED) {
                return presence_fail(out, sender, root, to->full, "cancel",
                                     "conflict", "nickname reserved");
            }
            return presence_fail(out, sender, root, to->full, "wait",
                                 "internal-server-error",
                                 "muc store failure");
        }
    }
    if (dto.created) {
        xmp_error_clear(&err);
        st = xmp_commit(tx, &err);
        tx = NULL;
        if (st != XMP_OK) {
            mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                    "muc join claim commit failed (status %d)", (int)st);
            return presence_fail(out, sender, root, to->full, "wait",
                                 "internal-server-error", "muc store failure");
        }
        r = room_add_dto(m, &dto);
        if (!r) {
            return presence_fail(out, sender, root, to->full, "wait",
                                 "internal-server-error",
                                 "muc room allocation failed");
        }
        if (occ_add(r, sender, nick, XMP_ROLE_MODERATOR, XMP_AFF_OWNER) !=
            0) {
            rooms_truncate(m, m->room_count - 1);
            return presence_fail(out, sender, root, to->full, "wait",
                                 "internal-server-error",
                                 "muc occupant allocation failed");
        }
        {
            char from[MDG_JID_MAX + 4];
            muc_presence_spec sp;

            memset(&sp, 0, sizeof sp);
            if (build_from_jid(from, sizeof from, r->bare, nick) != 0) {
                return -1;
            }
            sp.from = from;
            sp.to = sender->full;
            sp.id = id_attr;
            sp.aff = XMP_AFF_OWNER;
            sp.role = XMP_ROLE_MODERATOR;
            sp.jid = sender->full;
            sp.codes = create_codes;
            sp.code_count = 2;
            if (out_add_presence(out, sender->conn, &sp) != 0) {
                mdg_out_free(out);
                return -1;
            }
        }
        mdg_log(MDG_LOG_DEBUG, MDG_MUC_COMPONENT, "created room %s",
                r->bare);
        return 0;
    }

    xmp_rollback(tx);
    tx = NULL;
    cfg = dto.cfg;
    aff = dto.owner_aff;
    r = room_find(m, to->bare);
    if (dto.state == XMP_ROOM_LOCKED) {
        mdg_muc_occupant *self = r ? occ_find_session(r, sender) : NULL;

        if (!self) {
            return presence_fail(out, sender, root, to->full, "cancel",
                                 "item-not-found", "room is locked");
        }
        {
            char from[MDG_JID_MAX + 4];
            muc_presence_spec sp;
            const int code110[1] = { 110 };

            memset(&sp, 0, sizeof sp);
            if (build_from_jid(from, sizeof from, r->bare, self->nick) !=
                0) {
                rc = -1;
                goto done;
            }
            sp.from = from;
            sp.to = sender->full;
            sp.id = id_attr;
            sp.aff = self->affiliation;
            sp.role = self->role;
            sp.jid = sender->full;
            sp.codes = code110;
            sp.code_count = 1;
            rc = out_add_presence(out, sender->conn, &sp);
            goto done;
        }
    }

    if (!r) {
        r = room_add_dto(m, &dto);
        if (!r) {
            rc = presence_fail(out, sender, root, to->full, "wait",
                               "internal-server-error",
                               "muc room allocation failed");
            goto done;
        }
    }
    {
        mdg_muc_occupant *existing = occ_find_session(r, sender);
        size_t i;
        size_t old_count;
        xmp_role new_role;
        mdg_muc_occupant *self;
        const int self_codes[2] = { 110, 100 };
        const int self_code_only[1] = { 110 };

        if (existing) {
            for (i = 0; i < r->occ_count; i++) {
                mdg_muc_occupant *o = &r->occ[i];
                char from[MDG_JID_MAX + 4];
                muc_presence_spec sp;

                if (o == existing) {
                    continue;
                }
                memset(&sp, 0, sizeof sp);
                if (build_from_jid(from, sizeof from, r->bare, o->nick) !=
                    0) {
                    rc = -1;
                    goto done;
                }
                sp.from = from;
                sp.to = sender->full;
                sp.aff = o->affiliation;
                sp.role = o->role;
                sp.jid = jid_visible(&r->cfg, existing->role)
                             ? o->session->full
                             : NULL;
                if (out_add_presence(out, sender->conn, &sp) != 0) {
                    rc = -1;
                    goto done;
                }
            }
            {
                char from[MDG_JID_MAX + 4];
                muc_presence_spec sp;

                memset(&sp, 0, sizeof sp);
                if (build_from_jid(from, sizeof from, r->bare,
                                   existing->nick) != 0) {
                    rc = -1;
                    goto done;
                }
                sp.from = from;
                sp.to = sender->full;
                sp.aff = existing->affiliation;
                sp.role = existing->role;
                sp.jid = jid_visible(&r->cfg, existing->role)
                             ? sender->full
                             : NULL;
                sp.codes = r->cfg.whois_anyone ? self_codes : self_code_only;
                sp.code_count = r->cfg.whois_anyone ? 2 : 1;
                if (out_add_presence(out, sender->conn, &sp) != 0) {
                    rc = -1;
                    goto done;
                }
            }
            {
                sg_node *subj = build_subject_message(r, sender->full);

                if (!subj || mdg_out_add(out, sender->conn, subj) != 0) {
                    mdg_sg_free(subj);
                    rc = -1;
                    goto done;
                }
            }
            rc = 0;
            goto done;
        }

        if (aff == XMP_AFF_OUTCAST) {
            rc = presence_fail(out, sender, root, to->full, "auth",
                               "forbidden", "banned from room");
            goto done;
        }
        if (cfg.membersonly && aff != XMP_AFF_MEMBER &&
            aff != XMP_AFF_ADMIN && aff != XMP_AFF_OWNER) {
            rc = presence_fail(out, sender, root, to->full, "auth",
                               "registration-required",
                               "members-only room");
            goto done;
        }
        if (reservation == MDG_MUC_OP_RESERVED_NICK_REQUIRED) {
            rc = presence_fail(out, sender, root, to->full, "cancel",
                               "not-acceptable",
                               "reserved nickname required");
            goto done;
        }
        if (reservation == MDG_MUC_OP_NICK_RESERVED) {
            rc = presence_fail(out, sender, root, to->full, "cancel",
                               "conflict", "nickname reserved");
            goto done;
        }
        if (occ_find_nick(r, nick)) {
            rc = presence_fail(out, sender, root, to->full, "cancel",
                               "conflict", "nickname in use");
            goto done;
        }
        if ((r->occ_count >= r->cfg.maxusers && aff != XMP_AFF_OWNER &&
             aff != XMP_AFF_ADMIN) ||
            r->occ_count >= MDG_MUC_MAX_OCCUPANTS) {
            rc = presence_fail(out, sender, root, to->full, "wait",
                               "service-unavailable", "room full");
            goto done;
        }
        old_count = r->occ_count;
        new_role = role_for(&r->cfg, aff);
        if (occ_add(r, sender, nick, new_role, aff) != 0) {
            rc = presence_fail(out, sender, root, to->full, "wait",
                               "internal-server-error",
                               "muc occupant allocation failed");
            goto done;
        }
        self = &r->occ[old_count];

        /* (1) existing occupants to the joiner */
        for (i = 0; i < old_count; i++) {
            mdg_muc_occupant *o = &r->occ[i];
            char from[MDG_JID_MAX + 4];
            muc_presence_spec sp;

            memset(&sp, 0, sizeof sp);
            if (build_from_jid(from, sizeof from, r->bare, o->nick) != 0) {
                rc = -1;
                goto done;
            }
            sp.from = from;
            sp.to = sender->full;
            sp.aff = o->affiliation;
            sp.role = o->role;
            sp.jid = jid_visible(&r->cfg, new_role) ? o->session->full
                                                   : NULL;
            if (out_add_presence(out, sender->conn, &sp) != 0) {
                rc = -1;
                goto done;
            }
        }
        /* (2) self presence to the joiner */
        {
            char from[MDG_JID_MAX + 4];
            muc_presence_spec sp;

            memset(&sp, 0, sizeof sp);
            if (build_from_jid(from, sizeof from, r->bare, nick) != 0) {
                rc = -1;
                goto done;
            }
            sp.from = from;
            sp.to = sender->full;
            sp.aff = self->affiliation;
            sp.role = self->role;
            sp.jid = jid_visible(&r->cfg, new_role) ? sender->full : NULL;
            sp.codes = r->cfg.whois_anyone ? self_codes : self_code_only;
            sp.code_count = r->cfg.whois_anyone ? 2 : 1;
            if (out_add_presence(out, sender->conn, &sp) != 0) {
                rc = -1;
                goto done;
            }
        }
        /* (3) joiner presence to the other occupants */
        for (i = 0; i < old_count; i++) {
            mdg_muc_occupant *o = &r->occ[i];
            char from[MDG_JID_MAX + 4];
            muc_presence_spec sp;

            memset(&sp, 0, sizeof sp);
            if (build_from_jid(from, sizeof from, r->bare, nick) != 0) {
                rc = -1;
                goto done;
            }
            sp.from = from;
            sp.to = o->session->full;
            sp.aff = self->affiliation;
            sp.role = self->role;
            sp.jid = jid_visible(&r->cfg, o->role) ? sender->full : NULL;
            if (out_add_presence(out, o->session->conn, &sp) != 0) {
                rc = -1;
                goto done;
            }
        }
        /* (4) subject message to the joiner */
        {
            sg_node *subj = build_subject_message(r, sender->full);

            if (!subj || mdg_out_add(out, sender->conn, subj) != 0) {
                mdg_sg_free(subj);
                rc = -1;
                goto done;
            }
        }
        mdg_log(MDG_LOG_DEBUG, MDG_MUC_COMPONENT, "%s joined room %s as %s",
                sender->full, r->bare, nick);
        rc = 0;
    }

done:
    if (tx) {
        xmp_rollback(tx);
    }
    if (rc != 0) {
        mdg_out_free(out);
        return -1;
    }
    return 0;
}
static int handle_nick_change(mdg_muc *m, const mdg_session *sender,
                              const sp_node *root, mdg_jid *to,
                              mdg_muc_room *r, mdg_muc_occupant *occ,
                              const char *newnick, mdg_out *out)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_affiliation_list alist;
    xmp_status st;
    char oldnick[MDG_RESOURCE_MAX];
    char old_from[MDG_JID_MAX + 4];
    char new_from[MDG_JID_MAX + 4];
    size_t i;
    int rc = -1;

    (void)root;
    (void)to;
    if (!nick_valid(newnick)) {
        return presence_fail(out, sender, root, to->full, "modify",
                             "jid-malformed", "invalid nickname");
    }
    if (strcmp(occ->nick, newnick) == 0) {
        return 0;
    }
    memset(&alist, 0, sizeof alist);
    xmp_error_clear(&err);
    st = xmp_read_begin(m->store, &tx, &err);
    if (st != XMP_OK || !tx) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc nick read begin failed (status %d)", (int)st);
        return presence_fail(out, sender, root, to->full, "wait",
                             "internal-server-error", "muc store failure");
    }
    xmp_error_clear(&err);
    st = xmp_room_list_affiliations(tx, r->bare, &alist, &err);
    xmp_rollback(tx);
    if (st != XMP_OK) {
        xmp_affiliation_list_free(&alist);
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc nick affiliation list failed (status %d)", (int)st);
        return presence_fail(out, sender, root, to->full, "wait",
                             "internal-server-error", "muc store failure");
    }
    {
        mdg_muc_occupant *other = occ_find_nick(r, newnick);

        if (other && other != occ) {
            xmp_affiliation_list_free(&alist);
            return presence_fail(out, sender, root, to->full, "cancel",
                                 "conflict", "nickname in use");
        }
        for (i = 0; i < alist.count; i++) {
            xmp_affiliation_entry *e = &alist.items[i];

            if (!e->jid || !e->reserved_nick ||
                e->reserved_nick[0] == '\0') {
                continue;
            }
            if (strcmp(e->jid, sender->bare) == 0) {
                if (strcmp(e->reserved_nick, newnick) != 0) {
                    xmp_affiliation_list_free(&alist);
                    return presence_fail(out, sender, root, to->full,
                                         "cancel", "not-acceptable",
                                         "reserved nickname required");
                }
            } else if (strcmp(e->reserved_nick, newnick) == 0) {
                xmp_affiliation_list_free(&alist);
                return presence_fail(out, sender, root, to->full, "cancel",
                                     "conflict", "nickname reserved");
            }
        }
    }
    xmp_affiliation_list_free(&alist);

    copy_str(oldnick, sizeof oldnick, occ->nick);
    if (build_from_jid(old_from, sizeof old_from, r->bare, oldnick) != 0 ||
        build_from_jid(new_from, sizeof new_from, r->bare, newnick) != 0) {
        return -1;
    }
    copy_str(occ->nick, sizeof occ->nick, newnick);
    for (i = 0; i < r->occ_count; i++) {
        mdg_muc_occupant *recip = &r->occ[i];
        int self = recip == occ;
        const int old_codes[2] = { 303, 110 };
        const int one_303[1] = { 303 };
        const int one_110[1] = { 110 };
        muc_presence_spec sp;

        memset(&sp, 0, sizeof sp);
        sp.from = old_from;
        sp.to = recip->session->full;
        sp.unavailable = 1;
        sp.aff = occ->affiliation;
        sp.role = occ->role;
        sp.nick = newnick;
        sp.jid = jid_visible(&r->cfg, recip->role) ? sender->full : NULL;
        if (self) {
            sp.codes = old_codes;
            sp.code_count = 2;
        } else {
            sp.codes = one_303;
            sp.code_count = 1;
        }
        if (out_add_presence(out, recip->session->conn, &sp) != 0) {
            mdg_out_free(out);
            return -1;
        }
        memset(&sp, 0, sizeof sp);
        sp.from = new_from;
        sp.to = recip->session->full;
        sp.aff = occ->affiliation;
        sp.role = occ->role;
        sp.jid = jid_visible(&r->cfg, recip->role) ? sender->full : NULL;
        if (self) {
            sp.codes = one_110;
            sp.code_count = 1;
        }
        if (out_add_presence(out, recip->session->conn, &sp) != 0) {
            mdg_out_free(out);
            return -1;
        }
    }
    rc = 0;
    mdg_log(MDG_LOG_DEBUG, MDG_MUC_COMPONENT, "%s nick change in %s: %s -> %s",
            sender->full, r->bare, oldnick, newnick);
    return rc;
}

static int kick_333(mdg_out *out, const mdg_session *sender,
                    const mdg_jid *to)
{
    const int codes[3] = { 110, 307, 333 };
    muc_presence_spec sp;

    memset(&sp, 0, sizeof sp);
    sp.from = to->full;
    sp.to = sender->full;
    sp.unavailable = 1;
    sp.aff = XMP_AFF_NONE;
    sp.role = XMP_ROLE_NONE;
    sp.reason = "You are not in the room.";
    sp.codes = codes;
    sp.code_count = 3;
    if (out_add_presence(out, sender->conn, &sp) != 0) {
        mdg_out_free(out);
        return -1;
    }
    return 0;
}

/* Remove one occupant from a room and emit the resulting presences.
 * send_self != 0 sends the self-unavailable (client-initiated leave);
 * otherwise the departing session receives nothing (except a locked-room
 * destroy presence, which is emitted whenever the session has a conn). */
static int leave_room(mdg_muc *m, const mdg_session *sender,
                      const sp_node *root, mdg_muc_room *r, int send_self,
                      mdg_out *out)
{
    size_t idx = SIZE_MAX;
    size_t i;
    char nick[MDG_RESOURCE_MAX];
    char from[MDG_JID_MAX + 4];
    xmp_affiliation aff;
    xmp_role role;
    int locked = r->state == XMP_ROOM_LOCKED;

    for (i = 0; i < r->occ_count; i++) {
        if (r->occ[i].session == sender) {
            idx = i;
            break;
        }
    }
    if (idx == SIZE_MAX) {
        return 0;
    }
    if (locked) {
        xmp_txn *tx = NULL;
        xmp_error err;
        xmp_status st;
        muc_presence_spec sp;

        xmp_error_clear(&err);
        st = muc_sync_write_begin(m->store, &tx, &err);
        if (st == XMP_OK && tx) {
            xmp_error_clear(&err);
            if (mdg_muc_leave_destroy_txn(tx, r->bare, &err) != 0) {
                st = XMP_UNAVAILABLE;
            }
        }
        if (st != XMP_OK || !tx) {
            if (tx) {
                xmp_rollback(tx);
            }
            mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                    "muc locked room destroy failed for %s (status %d)",
                    r->bare, (int)st);
            if (root) {
                return presence_fail(out, sender, root, sender->full,
                                     "wait", "internal-server-error",
                                     "muc store failure");
            }
            copy_str(nick, sizeof nick, r->occ[idx].nick);
            occ_remove_at(r, idx);
            room_drop_index(m, room_find_index(m, r->bare));
            return -1;
        }
        xmp_error_clear(&err);
        st = xmp_commit(tx, &err);
        if (st != XMP_OK) {
            mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                    "muc locked room destroy commit failed for %s (status "
                    "%d)",
                    r->bare, (int)st);
            if (root) {
                return presence_fail(out, sender, root, sender->full,
                                     "wait", "internal-server-error",
                                     "muc store failure");
            }
            copy_str(nick, sizeof nick, r->occ[idx].nick);
            occ_remove_at(r, idx);
            room_drop_index(m, room_find_index(m, r->bare));
            return -1;
        }
        copy_str(nick, sizeof nick, r->occ[idx].nick);
        occ_remove_at(r, idx);
        if (build_from_jid(from, sizeof from, r->bare, nick) != 0) {
            return -1;
        }
        memset(&sp, 0, sizeof sp);
        sp.from = from;
        sp.to = sender->full;
        sp.unavailable = 1;
        sp.aff = XMP_AFF_NONE;
        sp.role = XMP_ROLE_NONE;
        sp.destroy = 1;
        if (sender->conn && out_add_presence(out, sender->conn, &sp) != 0) {
            mdg_out_free(out);
            return -1;
        }
        mdg_log(MDG_LOG_DEBUG, MDG_MUC_COMPONENT,
                "destroyed locked room %s", r->bare);
        room_drop_index(m, room_find_index(m, r->bare));
        return 0;
    }

    copy_str(nick, sizeof nick, r->occ[idx].nick);
    aff = r->occ[idx].affiliation;
    role = r->occ[idx].role;
    occ_remove_at(r, idx);
    if (build_from_jid(from, sizeof from, r->bare, nick) != 0) {
        return -1;
    }
    if (send_self) {
        const int code110[1] = { 110 };
        muc_presence_spec sp;

        memset(&sp, 0, sizeof sp);
        sp.from = from;
        sp.to = sender->full;
        sp.unavailable = 1;
        sp.aff = aff;
        sp.role = XMP_ROLE_NONE;
        sp.jid = jid_visible(&r->cfg, role) ? sender->full : NULL;
        sp.codes = code110;
        sp.code_count = 1;
        if (out_add_presence(out, sender->conn, &sp) != 0) {
            mdg_out_free(out);
            return -1;
        }
    }
    for (i = 0; i < r->occ_count; i++) {
        mdg_muc_occupant *o = &r->occ[i];
        muc_presence_spec sp;

        memset(&sp, 0, sizeof sp);
        sp.from = from;
        sp.to = o->session->full;
        sp.unavailable = 1;
        sp.aff = aff;
        sp.role = XMP_ROLE_NONE;
        sp.jid = jid_visible(&r->cfg, o->role) ? sender->full : NULL;
        if (out_add_presence(out, o->session->conn, &sp) != 0) {
            mdg_out_free(out);
            return -1;
        }
    }
    mdg_log(MDG_LOG_DEBUG, MDG_MUC_COMPONENT, "%s left room %s as %s",
            sender->full, r->bare, nick);
    if (r->occ_count == 0 && !r->cfg.persistent) {
        xmp_txn *tx = NULL;
        xmp_error err;
        xmp_status st;

        xmp_error_clear(&err);
        st = muc_sync_write_begin(m->store, &tx, &err);
        if (st == XMP_OK && tx) {
            xmp_error_clear(&err);
            if (mdg_muc_leave_destroy_txn(tx, r->bare, &err) != 0) {
                st = XMP_UNAVAILABLE;
            }
        }
        if (st == XMP_OK && tx) {
            xmp_error_clear(&err);
            st = xmp_commit(tx, &err);
            tx = NULL;
        }
        if (st != XMP_OK) {
            if (tx) {
                xmp_rollback(tx);
            }
            mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                    "muc empty room destroy failed for %s (status %d)",
                    r->bare, (int)st);
        }
        room_drop_index(m, room_find_index(m, r->bare));
    }
    return 0;
}

int mdg_muc_handle_presence(mdg_muc *m, const mdg_session *sender,
                            const sp_node *root, mdg_out *out)
{
    mdg_jid to;
    const char *to_attr;
    const char *type;
    const char *err_type = NULL;
    const char *cond = NULL;
    const char *err_from;
    sg_node *clone = NULL;
    int fits;
    size_t i;
    size_t x_count = 0;
    const sp_node *x = NULL;

    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof *out);
    if (!m || !sender || !root) {
        return -1;
    }
    if (!m->enabled) {
        return 0;
    }
    to_attr = mdg_sp_attr(root, "to");
    if (!to_attr ||
        mdg_jid_parse(to_attr, &to) != MDG_JID_OK ||
        !mdg_domain_equal(to.domain, m->muc_domain)) {
        return 0;
    }
    if (!to.has_localpart) {
        err_from = to_attr;
    } else {
        err_from = to.has_resource ? to.full : to.bare;
    }
    type = mdg_sp_attr(root, "type");
    if (!check_sender_from(root, sender, &err_type, &cond)) {
        if (presence_fail(out, sender, root, err_from, err_type, cond,
                          "bad sender from") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    if (type && strcmp(type, "error") == 0) {
        return 0;
    }
    if (!to.has_localpart) {
        if (presence_fail(out, sender, root, err_from, "cancel",
                          "service-unavailable", "no room") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    if (type && strcmp(type, "unavailable") != 0 && type[0] != '\0' &&
        strcmp(type, "subscribe") != 0 && strcmp(type, "subscribed") != 0 &&
        strcmp(type, "unsubscribe") != 0 &&
        strcmp(type, "unsubscribed") != 0 && strcmp(type, "probe") != 0) {
        if (presence_fail(out, sender, root, err_from, "modify",
                          "bad-request", "unsupported presence type") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    if (type && (strcmp(type, "subscribe") == 0 ||
                 strcmp(type, "subscribed") == 0 ||
                 strcmp(type, "unsubscribe") == 0 ||
                 strcmp(type, "unsubscribed") == 0 ||
                 strcmp(type, "probe") == 0)) {
        if (presence_fail(out, sender, root, err_from, "cancel",
                          "service-unavailable",
                          "subscription to muc") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    if (mdg_sg_from_sp(root, NULL, &clone) != MDG_SG_OK || !clone) {
        mdg_sg_free(clone);
        return -1;
    }
    fits = mdg_sg_measure(clone, MDG_MUC_XML_MAX);
    mdg_sg_free(clone);
    if (fits == 0) {
        if (presence_fail(out, sender, root, err_from, "cancel",
                          "resource-constraint", "stanza too large") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    if (fits < 0) {
        return -1;
    }

    if (type && strcmp(type, "unavailable") == 0) {
        mdg_muc_room *r = room_find(m, to.bare);

        if (!r) {
            return 0;
        }
        if (leave_room(m, sender, root, r, 1, out) != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }

    /* Available presence. */
    for (i = 0; i < root->child_count; i++) {
        const sp_node *c = &root->children[i];

        if (c->ns && strcmp(c->ns, MDG_MUC_NS) == 0 && c->local &&
            strcmp(c->local, "x") == 0) {
            x_count++;
            x = c;
        }
    }
    if (x_count > 1) {
        if (presence_fail(out, sender, root, err_from, "modify",
                          "bad-request", "duplicate muc x") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    if (x_count == 1) {
        if (x->attr_count > 0) {
            if (presence_fail(out, sender, root, err_from, "modify",
                              "bad-request", "muc x attributes") != 0) {
                mdg_out_free(out);
                return -1;
            }
            return 0;
        }
        for (i = 0; i < x->child_count; i++) {
            const sp_node *c = &x->children[i];

            if (!(c->ns && strcmp(c->ns, MDG_MUC_NS) == 0 && c->local &&
                  strcmp(c->local, "history") == 0) ||
                c->child_count != 0) {
                if (presence_fail(out, sender, root, err_from, "modify",
                                  "bad-request", "muc x child") != 0) {
                    mdg_out_free(out);
                    return -1;
                }
                return 0;
            }
        }
        if (!to.has_resource || !nick_valid(to.resource)) {
            char bare_from[MDG_JID_MAX];

            copy_str(bare_from, sizeof bare_from, to.bare);
            if (presence_fail(out, sender, root,
                              to.has_resource ? to.full : bare_from,
                              "modify", "jid-malformed",
                              "bad nickname") != 0) {
                mdg_out_free(out);
                return -1;
            }
            return 0;
        }
        if (join_create(m, sender, root, &to, to.resource, out) != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }

    /* Available without <x muc>. */
    if (!to.has_resource) {
        if (presence_fail(out, sender, root, to.bare, "modify",
                          "jid-malformed", "missing nickname") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    if (!nick_valid(to.resource)) {
        if (presence_fail(out, sender, root, to.full, "modify",
                          "jid-malformed", "bad nickname") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    {
        mdg_muc_room *r = room_find(m, to.bare);
        mdg_muc_occupant *occ = r ? occ_find_session(r, sender) : NULL;

        if (occ) {
            if (strcmp(occ->nick, to.resource) == 0) {
                return 0;
            }
            if (handle_nick_change(m, sender, root, &to, r, occ, to.resource,
                                   out) != 0) {
                mdg_out_free(out);
                return -1;
            }
            return 0;
        }
        if (kick_333(out, sender, &to) != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
}

int mdg_muc_session_leave_all(mdg_muc *m, const mdg_session *session,
                              mdg_out *out)
{
    size_t i;
    int failed = 0;

    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof *out);
    if (!m || !session) {
        return -1;
    }
    if (!m->enabled || m->shutting_down) {
        return 0;
    }
    i = 0;
    while (i < m->room_count) {
        mdg_muc_room *r = m->rooms[i];
        mdg_muc_occupant *occ = occ_find_session(r, session);

        if (!occ) {
            i++;
            continue;
        }
        if (leave_room(m, session, NULL, r, 0, out) != 0) {
            failed = 1;
        }
        if (i < m->room_count && m->rooms[i] == r) {
            i++;
        }
    }
    return failed ? -1 : 0;
}

int mdg_muc_session_leave_plan(mdg_muc *m, const mdg_session *session,
                               int send_self, mdg_out *sync_out,
                               mdg_muc_leave_plan *deferred,
                               size_t deferred_cap, size_t *deferred_count)
{
    size_t i = 0;
    size_t n = 0;

    if (!m || !session || !sync_out || !deferred_count ||
        (deferred_cap > 0 && !deferred))
        return -1;
    memset(sync_out, 0, sizeof *sync_out);
    *deferred_count = 0;
    if (!m->enabled || m->shutting_down)
        return 0;
    while (i < m->room_count) {
        mdg_muc_room *r = m->rooms[i];
        mdg_muc_occupant *occ = occ_find_session(r, session);

        if (!occ) {
            i++;
            continue;
        }
        if (r->state != XMP_ROOM_LOCKED &&
            !(r->occ_count == 1 && !r->cfg.persistent)) {
            /* No persistent write: apply the RAM-only leave and its outputs
             * now, exactly like mdg_muc_session_leave_all. */
            if (leave_room(m, session, NULL, r, send_self, sync_out) != 0) {
                mdg_out_free(sync_out);
                memset(sync_out, 0, sizeof *sync_out);
                return -1;
            }
            if (i < m->room_count && m->rooms[i] == r)
                i++;
            continue;
        }
        if (n >= deferred_cap) {
            mdg_out_free(sync_out);
            memset(sync_out, 0, sizeof *sync_out);
            return -1;
        }
        memset(&deferred[n], 0, sizeof deferred[n]);
        copy_str(deferred[n].room, sizeof deferred[n].room, r->bare);
        copy_str(deferred[n].archive, sizeof deferred[n].archive,
                 r->archive ? r->archive : "");
        deferred[n].room_gen = r->gen;
        copy_str(deferred[n].nick, sizeof deferred[n].nick, occ->nick);
        deferred[n].aff = occ->affiliation;
        deferred[n].role = occ->role;
        n++;
        i++;
    }
    *deferred_count = n;
    return 0;
}

void mdg_muc_shutdown(mdg_muc *m, mdg_out *out)
{
    size_t i;
    size_t j;

    if (out) {
        memset(out, 0, sizeof *out);
    }
    if (!m) {
        return;
    }
    m->shutting_down = 1;
    if (!m->enabled || !out) {
        return;
    }
    for (i = 0; i < m->room_count; i++) {
        mdg_muc_room *r = m->rooms[i];

        for (j = 0; j < r->occ_count; j++) {
            mdg_muc_occupant *o = &r->occ[j];
            char from[MDG_JID_MAX + 4];
            const int codes[2] = { 110, 332 };
            muc_presence_spec sp;

            memset(&sp, 0, sizeof sp);
            if (build_from_jid(from, sizeof from, r->bare, o->nick) != 0) {
                continue;
            }
            sp.from = from;
            sp.to = o->session->full;
            sp.unavailable = 1;
            sp.aff = XMP_AFF_NONE;
            sp.role = XMP_ROLE_NONE;
            sp.codes = codes;
            sp.code_count = 2;
            if (out_add_presence(out, o->session->conn, &sp) != 0) {
                mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                        "muc shutdown output failed");
                return;
            }
        }
    }
}

/* ---- IQ builders and config helpers ------------------------------------- */

static sg_node *iq_new(const char *type, const char *id, const char *from,
                       const char *to)
{
    sg_node *iq = node_new(MDG_MUC_CLIENT_NS, "iq");

    if (!iq) {
        return NULL;
    }
    if (node_add_attr(iq, "type", type) != 0 ||
        (id && node_add_attr(iq, "id", id) != 0) ||
        (from && node_add_attr(iq, "from", from) != 0) ||
        (to && node_add_attr(iq, "to", to) != 0)) {
        mdg_sg_free(iq);
        return NULL;
    }
    return iq;
}

static const char *iq_attr_id(const sp_node *root)
{
    const char *id = root ? mdg_sp_attr(root, "id") : NULL;

    return (id && id[0] != '\0') ? id : NULL;
}

static int iq_reject(mdg_out *out, const mdg_session *sender,
                     const sp_node *root, const char *from,
                     const char *err_type, const char *cond,
                     const char *reason)
{
    sg_node *node = NULL;

    mdg_log(MDG_LOG_INFO, MDG_MUC_COMPONENT,
            "sending error to sender: %s (%s)", cond, reason);
    if (mdg_sg_iq_error(iq_attr_id(root), from, sender->full, err_type, cond,
                        root, &node) != MDG_SG_OK ||
        !node) {
        return -1;
    }
    if (mdg_out_add(out, sender->conn, node) != 0) {
        mdg_sg_free(node);
        return -1;
    }
    return 0;
}

static int append_iq_result(mdg_out *out, const mdg_session *sender,
                            const sp_node *root, const char *from)
{
    sg_node *iq = iq_new("result", iq_attr_id(root), from, sender->full);

    if (!iq) {
        return -1;
    }
    if (mdg_out_add(out, sender->conn, iq) != 0) {
        mdg_sg_free(iq);
        return -1;
    }
    return 0;
}

static int parse_true_false(const char *v, int *out)
{
    if (strcmp(v, "1") == 0 || ascii_ieq(v, "true")) {
        *out = 1;
        return 0;
    }
    if (strcmp(v, "0") == 0 || ascii_ieq(v, "false")) {
        *out = 0;
        return 0;
    }
    return -1;
}

static int parse_maxusers(const char *v, muc_config *c)
{
    size_t n = 0;
    size_t i;

    if (strcmp(v, "none") == 0) {
        c->maxusers = MDG_MUC_MAX_OCCUPANTS;
        c->maxusers_none = 1;
        return 0;
    }
    if (v[0] == '\0') {
        return -1;
    }
    for (i = 0; v[i] != '\0'; i++) {
        if (v[i] < '0' || v[i] > '9') {
            return -1;
        }
        if (n <= MDG_MUC_MAX_OCCUPANTS) {
            n = n * 10 + (size_t)(v[i] - '0');
        }
    }
    if (n < 1 || n > MDG_MUC_MAX_OCCUPANTS) {
        return -1;
    }
    c->maxusers = n;
    c->maxusers_none = 0;
    return 0;
}

/* Parse an owner submit form. allow_empty_instant permits an empty
 * <x type='submit'/> for a locked room. Returns 0 on success. */
static int parse_config_form(const sp_node *x, int allow_empty_instant,
                             muc_config *out)
{
    size_t i;
    unsigned seen = 0;

    config_defaults(out);
    if (x->attr_count > 0 && !x->attrs) {
        return -1;
    }
    for (i = 0; i < x->attr_count; i++) {
        const sp_attr *a = &x->attrs[i];
        const char *ans = a->ns ? a->ns : "";

        if (ans[0] != '\0' || !a->local || strcmp(a->local, "type") != 0) {
            return -1;
        }
    }
    if (x->child_count == 0) {
        return allow_empty_instant ? 0 : -1;
    }
    if (!x->children) {
        return -1;
    }
    for (i = 0; i < x->child_count; i++) {
        const sp_node *f = &x->children[i];
        const char *var = NULL;
        const sp_node *val = NULL;
        const char *text;
        unsigned bit = 0;
        size_t j;

        if (!f->ns || strcmp(f->ns, MDG_MUC_DATA_NS) != 0 || !f->local ||
            strcmp(f->local, "field") != 0) {
            return -1;
        }
        if (f->attr_count > 0 && !f->attrs) {
            return -1;
        }
        for (j = 0; j < f->attr_count; j++) {
            const sp_attr *a = &f->attrs[j];
            const char *ans = a->ns ? a->ns : "";

            if (ans[0] != '\0' || !a->local) {
                return -1;
            }
            if (strcmp(a->local, "var") == 0 && !var) {
                var = a->value;
            } else if (strcmp(a->local, "type") == 0) {
                /* echoed field type; ignored */
            } else {
                return -1;
            }
        }
        if (!var || var[0] == '\0') {
            return -1;
        }
        if (strcmp(var, "FORM_TYPE") == 0) {
            bit = 1u << 0;
        } else if (strcmp(var, "muc#roomconfig_persistentroom") == 0) {
            bit = 1u << 1;
        } else if (strcmp(var, "muc#roomconfig_membersonly") == 0) {
            bit = 1u << 2;
        } else if (strcmp(var, "muc#roomconfig_moderatedroom") == 0) {
            bit = 1u << 3;
        } else if (strcmp(var, "muc#roomconfig_changesubject") == 0) {
            bit = 1u << 4;
        } else if (strcmp(var, "muc#roomconfig_whois") == 0) {
            bit = 1u << 5;
        } else if (strcmp(var, "muc#roomconfig_maxusers") == 0) {
            bit = 1u << 6;
        } else if (strcmp(var, "muc#roomconfig_roomname") == 0) {
            bit = 1u << 7;
        } else if (strcmp(var, "muc#roomconfig_roomdesc") == 0) {
            bit = 1u << 8;
        } else {
            return -1;
        }
        if (seen & bit) {
            return -1;
        }
        seen |= bit;
        if (f->child_count != 1 || !f->children) {
            return -1;
        }
        val = &f->children[0];
        if (!val->ns || strcmp(val->ns, MDG_MUC_DATA_NS) != 0 || !val->local ||
            strcmp(val->local, "value") != 0 || val->attr_count != 0 ||
            val->child_count != 0) {
            return -1;
        }
        text = val->text ? val->text : "";
        switch (bit) {
        case 1u << 0:
            if (strcmp(text, "http://jabber.org/protocol/muc#roomconfig") !=
                0) {
                return -1;
            }
            break;
        case 1u << 1:
            if (parse_true_false(text, &out->persistent) != 0) {
                return -1;
            }
            break;
        case 1u << 2:
            if (parse_true_false(text, &out->membersonly) != 0) {
                return -1;
            }
            break;
        case 1u << 3:
            if (parse_true_false(text, &out->moderated) != 0) {
                return -1;
            }
            break;
        case 1u << 4:
            if (parse_true_false(text, &out->changesubject) != 0) {
                return -1;
            }
            break;
        case 1u << 5:
            if (strcmp(text, "moderators") == 0) {
                out->whois_anyone = 0;
            } else if (strcmp(text, "anyone") == 0) {
                out->whois_anyone = 1;
            } else {
                return -1;
            }
            break;
        case 1u << 6:
            if (parse_maxusers(text, out) != 0) {
                return -1;
            }
            break;
        case 1u << 7:
            if (strlen(text) > MDG_MUC_TEXT_MAX) {
                return -1;
            }
            copy_str(out->roomname, sizeof out->roomname, text);
            out->has_roomname = text[0] != '\0';
            break;
        case 1u << 8:
            if (strlen(text) > MDG_MUC_TEXT_MAX) {
                return -1;
            }
            copy_str(out->roomdesc, sizeof out->roomdesc, text);
            out->has_roomdesc = text[0] != '\0';
            break;
        default:
            return -1;
        }
    }
    if ((seen & 1u) == 0) {
        return -1;
    }
    return 0;
}

static void config_storage(const muc_config *cfg, xmp_room_field fields[8],
                           char vals[8][MDG_MUC_TEXT_MAX + 2], size_t *count)
{
    memset(fields, 0, 8 * sizeof *fields);
    memset(vals, 0, 8 * (MDG_MUC_TEXT_MAX + 2));
    *count = 0;
    fields[*count].var = (char *)"muc#roomconfig_persistentroom";
    copy_str(vals[*count], MDG_MUC_TEXT_MAX + 2, cfg->persistent ? "1" : "0");
    fields[*count].value = vals[*count];
    (*count)++;
    fields[*count].var = (char *)"muc#roomconfig_membersonly";
    copy_str(vals[*count], MDG_MUC_TEXT_MAX + 2, cfg->membersonly ? "1" : "0");
    fields[*count].value = vals[*count];
    (*count)++;
    fields[*count].var = (char *)"muc#roomconfig_moderatedroom";
    copy_str(vals[*count], MDG_MUC_TEXT_MAX + 2, cfg->moderated ? "1" : "0");
    fields[*count].value = vals[*count];
    (*count)++;
    fields[*count].var = (char *)"muc#roomconfig_changesubject";
    copy_str(vals[*count], MDG_MUC_TEXT_MAX + 2,
             cfg->changesubject ? "1" : "0");
    fields[*count].value = vals[*count];
    (*count)++;
    fields[*count].var = (char *)"muc#roomconfig_whois";
    copy_str(vals[*count], MDG_MUC_TEXT_MAX + 2,
             cfg->whois_anyone ? "anyone" : "moderators");
    fields[*count].value = vals[*count];
    (*count)++;
    fields[*count].var = (char *)"muc#roomconfig_maxusers";
    if (cfg->maxusers_none) {
        copy_str(vals[*count], MDG_MUC_TEXT_MAX + 2, "none");
    } else {
        snprintf(vals[*count], MDG_MUC_TEXT_MAX + 2, "%zu", cfg->maxusers);
    }
    fields[*count].value = vals[*count];
    (*count)++;
    if (cfg->has_roomname) {
        fields[*count].var = (char *)"muc#roomconfig_roomname";
        copy_str(vals[*count], MDG_MUC_TEXT_MAX + 2, cfg->roomname);
        fields[*count].value = vals[*count];
        (*count)++;
    }
    if (cfg->has_roomdesc) {
        fields[*count].var = (char *)"muc#roomconfig_roomdesc";
        copy_str(vals[*count], MDG_MUC_TEXT_MAX + 2, cfg->roomdesc);
        fields[*count].value = vals[*count];
        (*count)++;
    }
}

static int form_add_field(sg_node *x, const char *var, const char *type,
                          const char *value)
{
    sg_node *f = node_new(MDG_MUC_DATA_NS, "field");

    if (!f) {
        return -1;
    }
    if (node_add_attr(f, "var", var) != 0 ||
        node_add_attr(f, "type", type) != 0) {
        mdg_sg_free(f);
        return -1;
    }
    if (value &&
        node_add_text_child(f, MDG_MUC_DATA_NS, "value", value) != 0) {
        mdg_sg_free(f);
        return -1;
    }
    if (node_add_child(x, f) != 0) {
        mdg_sg_free(f);
        return -1;
    }
    return 0;
}

static sg_node *build_config_form_iq(const char *id, const char *room_bare,
                                     const char *to_full,
                                     const muc_config *cfg)
{
    sg_node *iq = iq_new("result", id, room_bare, to_full);
    sg_node *query = NULL;
    sg_node *x = NULL;
    char maxbuf[16];

    if (!iq) {
        return NULL;
    }
    query = node_new(MDG_MUC_OWNER_NS, "query");
    x = node_new(MDG_MUC_DATA_NS, "x");
    if (!query || !x) {
        goto fail;
    }
    if (node_add_attr(x, "type", "form") != 0) {
        goto fail;
    }
    if (form_add_field(x, "FORM_TYPE", "hidden",
                       "http://jabber.org/protocol/muc#roomconfig") != 0 ||
        form_add_field(x, "muc#roomconfig_persistentroom", "boolean",
                       cfg->persistent ? "1" : "0") != 0 ||
        form_add_field(x, "muc#roomconfig_membersonly", "boolean",
                       cfg->membersonly ? "1" : "0") != 0 ||
        form_add_field(x, "muc#roomconfig_moderatedroom", "boolean",
                       cfg->moderated ? "1" : "0") != 0 ||
        form_add_field(x, "muc#roomconfig_changesubject", "boolean",
                       cfg->changesubject ? "1" : "0") != 0 ||
        form_add_field(x, "muc#roomconfig_whois", "list-single",
                       cfg->whois_anyone ? "anyone" : "moderators") != 0) {
        goto fail;
    }
    if (cfg->maxusers_none) {
        copy_str(maxbuf, sizeof maxbuf, "none");
    } else {
        snprintf(maxbuf, sizeof maxbuf, "%zu", cfg->maxusers);
    }
    if (form_add_field(x, "muc#roomconfig_maxusers", "text-single",
                       maxbuf) != 0 ||
        form_add_field(x, "muc#roomconfig_roomname", "text-single",
                       cfg->has_roomname ? cfg->roomname : NULL) != 0 ||
        form_add_field(x, "muc#roomconfig_roomdesc", "text-single",
                       cfg->has_roomdesc ? cfg->roomdesc : NULL) != 0) {
        goto fail;
    }
    if (node_add_child(query, x) != 0) {
        goto fail;
    }
    x = NULL;
    if (node_add_child(iq, query) != 0) {
        goto fail;
    }
    return iq;
fail:
    mdg_sg_free(x);
    mdg_sg_free(query);
    mdg_sg_free(iq);
    return NULL;
}

static int get_affiliation(mdg_muc *m, const char *room_bare, const char *bare,
                           xmp_affiliation *aff)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_status st;

    *aff = XMP_AFF_NONE;
    xmp_error_clear(&err);
    st = xmp_read_begin(m->store, &tx, &err);
    if (st != XMP_OK || !tx) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc affiliation read begin failed (status %d)", (int)st);
        return -1;
    }
    xmp_error_clear(&err);
    st = xmp_room_affiliation(tx, room_bare, bare, aff, &err);
    xmp_rollback(tx);
    if (st != XMP_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc affiliation read failed (status %d)", (int)st);
        return -1;
    }
    return 0;
}

/* Returns 1 when sender is a room owner (locked rooms require the occupant
 * owner), 0 when not permitted, -1 on store failure. */
static int owner_check(mdg_muc *m, mdg_muc_room *r, const mdg_session *sender)
{
    if (r->state == XMP_ROOM_LOCKED) {
        mdg_muc_occupant *occ = occ_find_session(r, sender);

        return occ && occ->affiliation == XMP_AFF_OWNER;
    }
    {
        xmp_affiliation aff = XMP_AFF_NONE;

        if (get_affiliation(m, r->bare, sender->bare, &aff) != 0) {
            return -1;
        }
        return aff == XMP_AFF_OWNER;
    }
}

static int send_config_form(mdg_out *out, const mdg_session *sender,
                            const sp_node *root, const mdg_muc_room *r)
{
    sg_node *iq = build_config_form_iq(iq_attr_id(root), r->bare,
                                       sender->full, &r->cfg);

    if (!iq) {
        return -1;
    }
    if (mdg_out_add(out, sender->conn, iq) != 0) {
        mdg_sg_free(iq);
        return -1;
    }
    return 0;
}

static int store_activate_room(mdg_muc *m, const char *room_bare,
                               const muc_config *cfg)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_status st;

    xmp_error_clear(&err);
    st = muc_sync_write_begin(m->store, &tx, &err);
    if (st != XMP_OK || !tx) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc config write begin failed (status %d)", (int)st);
        return -1;
    }
    xmp_error_clear(&err);
    if (mdg_muc_activate_txn(tx, room_bare, cfg, &err) != 0) {
        xmp_rollback(tx);
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc set_config failed (status %d)",
                err.code ? (int)err.code : (int)XMP_UNAVAILABLE);
        return -1;
    }
    xmp_error_clear(&err);
    st = xmp_commit(tx, &err);
    if (st != XMP_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc set_config commit failed (status %d)", (int)st);
        return -1;
    }
    return 0;
}

static int store_configure_room(mdg_muc *m, const char *room_bare,
                                const muc_config *cfg, int destroy)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_status st;

    xmp_error_clear(&err);
    st = muc_sync_write_begin(m->store, &tx, &err);
    if (st != XMP_OK || !tx) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc configure write begin failed (status %d)", (int)st);
        return -1;
    }
    xmp_error_clear(&err);
    if (mdg_muc_reconfigure_txn(tx, room_bare, cfg, destroy, &err) != 0) {
        xmp_rollback(tx);
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc configure failed (status %d)",
                err.code ? (int)err.code : (int)XMP_UNAVAILABLE);
        return -1;
    }
    xmp_error_clear(&err);
    st = xmp_commit(tx, &err);
    if (st != XMP_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc configure commit failed (status %d)", (int)st);
        return -1;
    }
    return 0;
}

static int store_destroy_room(mdg_muc *m, const char *room_bare)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_status st;
    int destroyed = 0;

    xmp_error_clear(&err);
    st = muc_sync_write_begin(m->store, &tx, &err);
    if (st != XMP_OK || !tx) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc destroy write begin failed (status %d)", (int)st);
        return -1;
    }
    xmp_error_clear(&err);
    if (mdg_muc_destroy_txn(tx, room_bare, &destroyed, &err) != 0) {
        xmp_rollback(tx);
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc destroy failed (status %d)",
                err.code ? (int)err.code : (int)XMP_UNAVAILABLE);
        return -1;
    }
    xmp_error_clear(&err);
    st = xmp_commit(tx, &err);
    if (st != XMP_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc destroy commit failed (status %d)", (int)st);
        return -1;
    }
    return 0;
}

static int build_notice(mdg_out *out, const mdg_muc_room *r,
                        const mdg_session *recipient, const int *codes,
                        size_t code_count)
{
    sg_node *m = node_new(MDG_MUC_CLIENT_NS, "message");
    sg_node *x = NULL;
    size_t i;

    if (!m) {
        return -1;
    }
    if (node_add_attr(m, "type", "groupchat") != 0 ||
        node_add_attr(m, "from", r->bare) != 0 ||
        node_add_attr(m, "to", recipient->full) != 0) {
        mdg_sg_free(m);
        return -1;
    }
    x = node_new(MDG_MUC_USER_NS, "x");
    if (!x) {
        mdg_sg_free(m);
        return -1;
    }
    for (i = 0; i < code_count; i++) {
        char buf[8];

        snprintf(buf, sizeof buf, "%d", codes[i]);
        if (node_add_text_child(x, MDG_MUC_USER_NS, "status", buf) != 0) {
            mdg_sg_free(x);
            mdg_sg_free(m);
            return -1;
        }
    }
    if (node_add_child(m, x) != 0) {
        mdg_sg_free(x);
        mdg_sg_free(m);
        return -1;
    }
    if (mdg_out_add(out, recipient->conn, m) != 0) {
        mdg_sg_free(m);
        return -1;
    }
    return 0;
}

static int apply_activate_after(mdg_muc_room *r,
                                const mdg_session *sender,
                                const sp_node *root, const muc_config *cfg,
                                int reply_allowed, mdg_out *out)
{
    r->cfg = *cfg;
    r->state = XMP_ROOM_ACTIVE;
    r->has_lock_deadline = 0;
    r->lock_deadline_ms = 0;
    if (reply_allowed && append_iq_result(out, sender, root, r->bare) != 0) {
        return -1;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_MUC_COMPONENT, "activated room %s", r->bare);
    return 0;
}

static int apply_reconfigure_after(mdg_muc *m, mdg_muc_room *r,
                                   const mdg_session *sender,
                                   const sp_node *root, const muc_config *cfg,
                                   int destroyed, int reply_allowed,
                                   mdg_out *out)
{
    muc_config old = r->cfg;
    size_t i;
    bool zero_occupant = r->occ_count == 0 && !cfg->persistent;

    if (zero_occupant) {
        char rb[MDG_JID_MAX];

        copy_str(rb, sizeof rb, r->bare);
        room_drop_index(m, room_find_index(m, rb));
        if (reply_allowed && append_iq_result(out, sender, root, rb) != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    r->cfg = *cfg;
    if (reply_allowed && append_iq_result(out, sender, root, r->bare) != 0) {
        mdg_out_free(out);
        return -1;
    }

    /* Remove non-members when the room is members-only. */
    if (r->cfg.membersonly) {
        size_t victims = 0;

        typedef struct {
            mdg_session *session;
            char nick[MDG_RESOURCE_MAX];
            xmp_role role;
        } victim;
        victim *v = NULL;

        for (i = 0; i < r->occ_count; i++) {
            if (r->occ[i].affiliation == XMP_AFF_NONE) {
                victims++;
            }
        }
        if (victims > 0) {
            size_t vn = 0;

            v = calloc(victims, sizeof *v);
            if (!v) {
                mdg_out_free(out);
                return -1;
            }
            for (i = 0; i < r->occ_count; i++) {
                if (r->occ[i].affiliation == XMP_AFF_NONE) {
                    v[vn].session = r->occ[i].session;
                    v[vn].role = r->occ[i].role;
                    copy_str(v[vn].nick, sizeof v[vn].nick, r->occ[i].nick);
                    vn++;
                }
            }
            {
                size_t w = 0;

                for (i = 0; i < r->occ_count; i++) {
                    if (r->occ[i].affiliation != XMP_AFF_NONE) {
                        if (w != i) {
                            r->occ[w] = r->occ[i];
                        }
                        w++;
                    }
                }
                r->occ_count = w;
            }
            for (i = 0; i < victims; i++) {
                char from[MDG_JID_MAX + 4];
                const int self_codes[2] = { 110, 322 };
                const int rem_codes[1] = { 322 };
                muc_presence_spec sp;
                size_t j;

                if (build_from_jid(from, sizeof from, r->bare,
                                   v[i].nick) != 0) {
                    free(v);
                    mdg_out_free(out);
                    return -1;
                }
                memset(&sp, 0, sizeof sp);
                sp.from = from;
                sp.to = v[i].session->full;
                sp.unavailable = 1;
                sp.aff = XMP_AFF_NONE;
                sp.role = XMP_ROLE_NONE;
                sp.jid = jid_visible(&r->cfg, v[i].role)
                             ? v[i].session->full
                             : NULL;
                sp.codes = self_codes;
                sp.code_count = 2;
                if (out_add_presence(out, v[i].session->conn, &sp) != 0) {
                    free(v);
                    mdg_out_free(out);
                    return -1;
                }
                for (j = 0; j < r->occ_count; j++) {
                    mdg_muc_occupant *o = &r->occ[j];

                    memset(&sp, 0, sizeof sp);
                    sp.from = from;
                    sp.to = o->session->full;
                    sp.unavailable = 1;
                    sp.aff = XMP_AFF_NONE;
                    sp.role = XMP_ROLE_NONE;
                    sp.jid = jid_visible(&r->cfg, o->role)
                                 ? v[i].session->full
                                 : NULL;
                    sp.codes = rem_codes;
                    sp.code_count = 1;
                    if (out_add_presence(out, o->session->conn, &sp) != 0) {
                        free(v);
                        mdg_out_free(out);
                        return -1;
                    }
                }
            }
            free(v);
            if (r->occ_count == 0 && !r->cfg.persistent) {
                room_drop_index(m, room_find_index(m, r->bare));
                return 0;
            }
        }
    }

    /* Recompute roles for remaining occupants and broadcast changes. */
    {
        int *changed = NULL;

        if (r->occ_count > 0) {
            changed = calloc(r->occ_count, sizeof *changed);
            if (!changed) {
                mdg_out_free(out);
                return -1;
            }
            for (i = 0; i < r->occ_count; i++) {
                xmp_role nr = role_for(&r->cfg, r->occ[i].affiliation);

                if (nr != r->occ[i].role) {
                    r->occ[i].role = nr;
                    changed[i] = 1;
                }
            }
            for (i = 0; i < r->occ_count; i++) {
                mdg_muc_occupant *o = &r->occ[i];
                size_t j;

                if (!changed[i]) {
                    continue;
                }
                for (j = 0; j < r->occ_count; j++) {
                    mdg_muc_occupant *recip = &r->occ[j];
                    char from[MDG_JID_MAX + 4];
                    const int code110[1] = { 110 };
                    muc_presence_spec sp;

                    if (build_from_jid(from, sizeof from, r->bare,
                                       o->nick) != 0) {
                        free(changed);
                        mdg_out_free(out);
                        return -1;
                    }
                    memset(&sp, 0, sizeof sp);
                    sp.from = from;
                    sp.to = recip->session->full;
                    sp.aff = o->affiliation;
                    sp.role = o->role;
                    sp.jid = jid_visible(&r->cfg, recip->role)
                                 ? o->session->full
                                 : NULL;
                    if (recip == o) {
                        sp.codes = code110;
                        sp.code_count = 1;
                    }
                    if (out_add_presence(out, recip->session->conn, &sp) !=
                        0) {
                        free(changed);
                        mdg_out_free(out);
                        return -1;
                    }
                }
            }
            free(changed);
        }
    }

    /* Configuration-change notifications to every remaining occupant. */
    {
        int codes[2] = { 104, 0 };
        size_t ncode = 1;

        if (old.whois_anyone != r->cfg.whois_anyone) {
            codes[1] = r->cfg.whois_anyone ? 172 : 173;
            ncode = 2;
        }
        for (i = 0; i < r->occ_count; i++) {
            if (build_notice(out, r, r->occ[i].session, codes, ncode) != 0) {
                mdg_out_free(out);
                return -1;
            }
        }
    }
    if (destroyed && r->occ_count == 0 && !r->cfg.persistent) {
        room_drop_index(m, room_find_index(m, r->bare));
    }
    return 0;
}

static int apply_reconfigure(mdg_muc *m, mdg_muc_room *r,
                             const mdg_session *sender, const sp_node *root,
                             const muc_config *cfg, mdg_out *out)
{
    size_t i;
    int all_none = 1;
    int destroy;

    for (i = 0; i < r->occ_count; i++) {
        if (r->occ[i].affiliation != XMP_AFF_NONE) {
            all_none = 0;
            break;
        }
    }
    destroy = !cfg->persistent &&
              (r->occ_count == 0 || (cfg->membersonly && all_none));
    if (store_configure_room(m, r->bare, cfg, destroy) != 0) {
        if (iq_reject(out, sender, root, r->bare, "wait",
                      "internal-server-error", "muc store failure") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    return apply_reconfigure_after(m, r, sender, root, cfg, destroy, 1, out);
}

static int apply_cancel_destroy_after(mdg_muc *m, mdg_muc_room *r,
                                      const mdg_session *sender,
                                      const sp_node *root, const char *nick,
                                      int reply_allowed, mdg_out *out)
{
    char from[MDG_JID_MAX + 4];
    muc_presence_spec sp;

    if (reply_allowed) {
        if (append_iq_result(out, sender, root, r->bare) != 0) {
            return -1;
        }
        if (build_from_jid(from, sizeof from, r->bare, nick ? nick : "") !=
            0) {
            return -1;
        }
        memset(&sp, 0, sizeof sp);
        sp.from = from;
        sp.to = sender->full;
        sp.unavailable = 1;
        sp.aff = XMP_AFF_NONE;
        sp.role = XMP_ROLE_NONE;
        sp.destroy = 1;
        if (out_add_presence(out, sender->conn, &sp) != 0) {
            return -1;
        }
    }
    room_drop_index(m, room_find_index(m, r->bare));
    return 0;
}

static int parse_owner_destroy_node(const sp_node *destroy, char *alt_jid,
                                    size_t alt_cap, int *has_alt,
                                    char *reason, size_t reason_cap,
                                    int *has_reason)
{
    size_t i;

    *has_alt = 0;
    *has_reason = 0;
    if (alt_jid && alt_cap)
        alt_jid[0] = '\0';
    if (reason && reason_cap)
        reason[0] = '\0';
    if (destroy->attr_count > 0 && !destroy->attrs) {
        return -1;
    }
    for (i = 0; i < destroy->attr_count; i++) {
        const sp_attr *a = &destroy->attrs[i];
        const char *ans = a->ns ? a->ns : "";

        if (ans[0] != '\0' || !a->local || strcmp(a->local, "jid") != 0 ||
            *has_alt || !a->value) {
            return -1;
        }
        {
            mdg_jid parsed;

            if (mdg_jid_parse(a->value, &parsed) != MDG_JID_OK) {
                return -1;
            }
            if (alt_jid && alt_cap) {
                copy_str(alt_jid, alt_cap,
                         parsed.has_resource ? parsed.full : parsed.bare);
            }
            *has_alt = 1;
        }
    }
    if (destroy->child_count > 0 && !destroy->children) {
        return -1;
    }
    for (i = 0; i < destroy->child_count; i++) {
        const sp_node *c = &destroy->children[i];
        const char *cns = c->ns ? c->ns : "";
        const char *clocal = c->local ? c->local : "";

        if (strcmp(cns, MDG_MUC_OWNER_NS) != 0 && cns[0] != '\0') {
            return -1;
        }
        if (strcmp(clocal, "reason") == 0) {
            const char *text;

            if (*has_reason || c->attr_count != 0 || c->child_count != 0) {
                return -1;
            }
            text = c->text ? c->text : "";
            if (strlen(text) > MDG_MUC_TEXT_MAX) {
                return -1;
            }
            if (reason && reason_cap) {
                copy_str(reason, reason_cap, text);
            }
            *has_reason = text[0] != '\0';
        } else if (strcmp(clocal, "password") == 0) {
            return -1;
        } else {
            return -1;
        }
    }
    return 0;
}

static int apply_owner_destroy_after(mdg_muc *m, mdg_muc_room *r,
                                     const mdg_session *sender,
                                     const sp_node *root, const char *alt_jid,
                                     const char *reason, int reply_allowed,
                                     mdg_out *out)
{
    size_t i;

    for (i = 0; i < r->occ_count; i++) {
        mdg_muc_occupant *o = &r->occ[i];
        char from[MDG_JID_MAX + 4];
        muc_presence_spec sp;

        if (build_from_jid(from, sizeof from, r->bare, o->nick) != 0) {
            return -1;
        }
        memset(&sp, 0, sizeof sp);
        sp.from = from;
        sp.to = o->session->full;
        sp.unavailable = 1;
        sp.aff = XMP_AFF_NONE;
        sp.role = XMP_ROLE_NONE;
        sp.destroy = 1;
        sp.destroy_jid = alt_jid;
        sp.destroy_reason = reason;
        if (out_add_presence(out, o->session->conn, &sp) != 0) {
            return -1;
        }
    }
    if (reply_allowed &&
        append_iq_result(out, sender, root, r->bare) != 0) {
        return -1;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_MUC_COMPONENT, "destroyed room %s", r->bare);
    room_drop_index(m, room_find_index(m, r->bare));
    return 0;
}

static int handle_owner_destroy(mdg_muc *m, mdg_muc_room *r,
                                const mdg_session *sender,
                                const sp_node *root, const sp_node *destroy,
                                mdg_out *out)
{
    char alt_jid[MDG_JID_MAX];
    char reason[MDG_MUC_TEXT_MAX + 1];
    int has_alt = 0;
    int has_reason = 0;

    if (parse_owner_destroy_node(destroy, alt_jid, sizeof alt_jid, &has_alt,
                                 reason, sizeof reason, &has_reason) != 0) {
        goto bad;
    }
    if (store_destroy_room(m, r->bare) != 0) {
        if (iq_reject(out, sender, root, r->bare, "wait",
                      "internal-server-error", "muc store failure") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    if (apply_owner_destroy_after(m, r, sender, root,
                                  has_alt ? alt_jid : NULL,
                                  has_reason ? reason : NULL, 1, out) != 0) {
        mdg_out_free(out);
        return -1;
    }
    return 0;

bad:
    if (iq_reject(out, sender, root, r->bare, "modify", "bad-request",
                  "malformed destroy") != 0) {
        mdg_out_free(out);
        return -1;
    }
    return 0;
}

static int handle_owner_iq(mdg_muc *m, const mdg_session *sender,
                           const sp_node *root, const char *room_bare,
                           const sp_node *query, mdg_out *out)
{
    mdg_muc_room *r = room_find(m, room_bare);
    const sp_node *type = NULL;
    const char *type_s = root ? mdg_sp_attr(root, "type") : NULL;
    int owner;

    if (!r) {
        if (iq_reject(out, sender, root, room_bare, "cancel",
                      "item-not-found", "no such room") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    if (query->attr_count != 0) {
        goto bad;
    }
    owner = owner_check(m, r, sender);
    if (owner < 0) {
        if (iq_reject(out, sender, root, room_bare, "wait",
                      "internal-server-error", "muc store failure") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    if (!owner) {
        if (r->state == XMP_ROOM_LOCKED) {
            if (iq_reject(out, sender, root, room_bare, "cancel",
                          "item-not-found", "room is locked") != 0) {
                mdg_out_free(out);
                return -1;
            }
            return 0;
        }
        if (iq_reject(out, sender, root, room_bare, "auth", "forbidden",
                      "not owner") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    if (type_s && strcmp(type_s, "get") == 0) {
        if (query->child_count != 0) {
            goto bad;
        }
        if (send_config_form(out, sender, root, r) != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    /* set */
    if (query->child_count != 1) {
        goto bad;
    }
    type = &query->children[0];
    if (type->ns && strcmp(type->ns, MDG_MUC_DATA_NS) == 0 && type->local &&
        strcmp(type->local, "x") == 0) {
        const char *x_type = mdg_sp_attr(type, "type");
        size_t i;
        int only_type_attr = 1;

        for (i = 0; i < type->attr_count; i++) {
            const sp_attr *a = &type->attrs[i];
            const char *ans = a->ns ? a->ns : "";

            if (ans[0] != '\0' || !a->local ||
                strcmp(a->local, "type") != 0) {
                only_type_attr = 0;
            }
        }
        if (!x_type || !only_type_attr) {
            goto bad;
        }
        if (strcmp(x_type, "cancel") == 0) {
            if (type->child_count != 0) {
                goto bad;
            }
            if (r->state == XMP_ROOM_LOCKED) {
                mdg_muc_occupant *occ = occ_find_session(r, sender);
                const char *nick = occ ? occ->nick : "";

                if (store_destroy_room(m, room_bare) != 0) {
                    if (iq_reject(out, sender, root, room_bare, "wait",
                                  "internal-server-error",
                                  "muc store failure") != 0) {
                        mdg_out_free(out);
                        return -1;
                    }
                    return 0;
                }
                if (apply_cancel_destroy_after(m, r, sender, root, nick, 1,
                                               out) != 0) {
                    mdg_out_free(out);
                    return -1;
                }
                return 0;
            }
            if (append_iq_result(out, sender, root, room_bare) != 0) {
                mdg_out_free(out);
                return -1;
            }
            return 0;
        }
        if (strcmp(x_type, "submit") != 0) {
            goto bad;
        }
        {
            muc_config cfg;
            int was_locked = r->state == XMP_ROOM_LOCKED;

            if (parse_config_form(type, was_locked, &cfg) != 0) {
                goto bad;
            }
            if (was_locked) {
                if (store_activate_room(m, room_bare, &cfg) != 0) {
                    if (iq_reject(out, sender, root, room_bare, "wait",
                                  "internal-server-error",
                                  "muc store failure") != 0) {
                        mdg_out_free(out);
                        return -1;
                    }
                    return 0;
                }
                if (apply_activate_after(r, sender, root, &cfg, 1, out) !=
                    0) {
                    mdg_out_free(out);
                    return -1;
                }
                return 0;
            }
            return apply_reconfigure(m, r, sender, root, &cfg, out);
        }
    }
    if (type->ns && strcmp(type->ns, MDG_MUC_OWNER_NS) == 0 && type->local &&
        strcmp(type->local, "destroy") == 0) {
        return handle_owner_destroy(m, r, sender, root, type, out);
    }
bad:
    if (iq_reject(out, sender, root, room_bare, "modify", "bad-request",
                  "malformed owner query") != 0) {
        mdg_out_free(out);
        return -1;
    }
    return 0;
}

static int room_store_affiliation(mdg_muc *m, const char *room,
                                  const char *bare, xmp_affiliation *out)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_status st;

    *out = XMP_AFF_NONE;
    xmp_error_clear(&err);
    st = xmp_read_begin(m->store, &tx, &err);
    if (st != XMP_OK || !tx) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc mam access read begin failed (status %d)", (int)st);
        return -1;
    }
    xmp_error_clear(&err);
    st = xmp_room_affiliation(tx, room, bare, out, &err);
    xmp_rollback(tx);
    if (st != XMP_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc mam access affiliation failed (status %d)", (int)st);
        return -1;
    }
    return 0;
}

static int handle_mam_iq(mdg_muc *m, const mdg_session *sender,
                         const sp_node *root, const char *room_bare,
                         mdg_out *out)
{
    mdg_muc_room *r;
    xmp_affiliation aff = XMP_AFF_NONE;

    if (!m->mam) {
        if (iq_reject(out, sender, root, room_bare, "cancel",
                      "service-unavailable", "mam unavailable") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    r = room_find(m, room_bare);
    if (!r || r->state != XMP_ROOM_ACTIVE || !r->archive ||
        r->archive[0] == '\0') {
        if (iq_reject(out, sender, root, room_bare, "cancel",
                      "item-not-found", "no active room") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    if (room_store_affiliation(m, room_bare, sender->bare, &aff) != 0) {
        if (iq_reject(out, sender, root, room_bare, "wait",
                      "internal-server-error", "muc store failure") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    if (aff == XMP_AFF_OUTCAST ||
        (r->cfg.membersonly && aff != XMP_AFF_MEMBER &&
         aff != XMP_AFF_ADMIN && aff != XMP_AFF_OWNER)) {
        if (iq_reject(out, sender, root, room_bare, "auth", "forbidden",
                      "room archive forbidden") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    return mdg_mam_handle_archive(m->mam, sender, root, r->archive, r->bare,
                                  true, out);
}

int mdg_muc_handle_iq(mdg_muc *m, const mdg_session *sender,
                      const sp_node *root, mdg_out *out)
{
    mdg_jid to;
    const char *to_attr;
    const char *type;
    const char *err_type = NULL;
    const char *cond = NULL;
    const char *err_from;
    const sp_node *child;
    sg_node *clone = NULL;
    int fits;

    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof *out);
    if (!m || !sender || !root) {
        return -1;
    }
    if (!m->enabled) {
        return 0;
    }
    to_attr = mdg_sp_attr(root, "to");
    if (!to_attr || mdg_jid_parse(to_attr, &to) != MDG_JID_OK ||
        !mdg_domain_equal(to.domain, m->muc_domain)) {
        return 0;
    }
    err_from = to_attr;
    type = mdg_sp_attr(root, "type");
    if (type && (strcmp(type, "result") == 0 || strcmp(type, "error") == 0)) {
        return 0;
    }
    if (!check_sender_from(root, sender, &err_type, &cond)) {
        if (iq_reject(out, sender, root, err_from, err_type, cond,
                      "bad sender from") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    if (!iq_attr_id(root)) {
        if (iq_reject(out, sender, root, err_from, "modify", "bad-request",
                      "missing id") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    if (!type || (strcmp(type, "get") != 0 && strcmp(type, "set") != 0)) {
        if (iq_reject(out, sender, root, err_from, "modify", "bad-request",
                      "bad iq type") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    if (to.has_resource ||
        (!to.has_localpart && !mdg_disco_is_query(root))) {
        if (iq_reject(out, sender, root, err_from, "cancel",
                      "service-unavailable", "not a room bare JID") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    if (mdg_sg_from_sp(root, NULL, &clone) != MDG_SG_OK || !clone) {
        mdg_sg_free(clone);
        return -1;
    }
    fits = mdg_sg_measure(clone, MDG_MUC_XML_MAX);
    mdg_sg_free(clone);
    if (fits == 0) {
        if (iq_reject(out, sender, root, to.bare, "wait",
                      "resource-constraint", "iq too large") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    if (fits < 0) {
        return -1;
    }
    if (mdg_disco_is_query(root)) {
        mdg_disco d;

        mdg_disco_init(&d, m->local_domain, m, NULL);
        return mdg_disco_handle_muc(&d, sender, root,
                                    to.has_localpart ? to.bare : m->muc_domain,
                                    to.has_localpart ? 1 : 0, out);
    }
    if (root->child_count != 1 || !root->children) {
        if (iq_reject(out, sender, root, to.bare, "modify", "bad-request",
                      "iq child count") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    child = &root->children[0];
    if (child->ns && strcmp(child->ns, MDG_MUC_OWNER_NS) == 0 && child->local &&
        strcmp(child->local, "query") == 0) {
        return handle_owner_iq(m, sender, root, to.bare, child, out);
    }
    if (child->ns && strcmp(child->ns, MDG_MUC_ADMIN_NS) == 0 && child->local &&
        strcmp(child->local, "query") == 0) {
        return handle_admin_iq(m, sender, root, to.bare, child, out);
    }
    if (child->ns && strcmp(child->ns, MDG_MAM_NS) == 0 && child->local &&
        (strcmp(child->local, "query") == 0 ||
         strcmp(child->local, "metadata") == 0)) {
        return handle_mam_iq(m, sender, root, to.bare, out);
    }
    if (iq_reject(out, sender, root, to.bare, "cancel",
                  "service-unavailable", "unsupported room query") != 0) {
        mdg_out_free(out);
        return -1;
    }
    return 0;
}

/* ---- groupchat messages ------------------------------------------------- */

static int message_fail(mdg_out *out, const mdg_session *sender,
                        const sp_node *root, const char *from,
                        const char *err_type, const char *cond,
                        const char *reason)
{
    sg_node *node = NULL;
    const char *id = root ? mdg_sp_attr(root, "id") : NULL;

    if (id && id[0] == '\0') {
        id = NULL;
    }
    mdg_log(MDG_LOG_INFO, MDG_MUC_COMPONENT,
            "sending error to sender: %s (%s)", cond, reason);
    if (mdg_sg_message_error(id, from, sender->full, err_type, cond,
                             &node) != MDG_SG_OK ||
        !node) {
        return -1;
    }
    if (mdg_out_add(out, sender->conn, node) != 0) {
        mdg_sg_free(node);
        return -1;
    }
    return 0;
}

/* Deep copy an sp subtree into an sg_node. At the message root, skip the
 * from/to/type attributes and strip direct stanza-id and muc#user children. */
static sg_node *clone_sp_filtered(const sp_node *src, int root_level)
{
    sg_node *n;
    size_t i;

    if (!src) {
        return NULL;
    }
    n = node_new(src->ns ? src->ns : "", src->local ? src->local : "");
    if (!n) {
        return NULL;
    }
    if (src->attr_count > 0 && !src->attrs) {
        mdg_sg_free(n);
        return NULL;
    }
    for (i = 0; i < src->attr_count; i++) {
        const sp_attr *a = &src->attrs[i];
        const char *ans = a->ns ? a->ns : "";

        if (root_level && ans[0] == '\0' && a->local &&
            (strcmp(a->local, "from") == 0 ||
             strcmp(a->local, "to") == 0 ||
             strcmp(a->local, "type") == 0)) {
            continue;
        }
        if (node_add_attr_ns(n, ans, a->local ? a->local : "",
                             a->value ? a->value : "") != 0) {
            mdg_sg_free(n);
            return NULL;
        }
    }
    if (src->text) {
        n->text = dup_str(src->text);
        if (!n->text) {
            mdg_sg_free(n);
            return NULL;
        }
    }
    if (src->child_count > 0 && !src->children) {
        mdg_sg_free(n);
        return NULL;
    }
    for (i = 0; i < src->child_count; i++) {
        const sp_node *c = &src->children[i];
        const char *cns = c->ns ? c->ns : "";
        sg_node *child;

        if (root_level &&
            ((strcmp(cns, "urn:xmpp:sid:0") == 0 && c->local &&
              strcmp(c->local, "stanza-id") == 0) ||
             (strcmp(cns, MDG_MUC_USER_NS) == 0 && c->local &&
              strcmp(c->local, "x") == 0))) {
            continue;
        }
        child = clone_sp_filtered(c, 0);
        if (!child) {
            mdg_sg_free(n);
            return NULL;
        }
        if (node_add_child(n, child) != 0) {
            mdg_sg_free(child);
            mdg_sg_free(n);
            return NULL;
        }
    }
    return n;
}

static sg_node *sg_clone(const sg_node *src)
{
    sg_node *n;
    size_t i;

    if (!src) {
        return NULL;
    }
    n = node_new(src->ns ? src->ns : "", src->local ? src->local : "");
    if (!n) {
        return NULL;
    }
    for (i = 0; i < src->attr_count; i++) {
        const sg_attr *a = &src->attrs[i];

        if (node_add_attr_ns(n, a->ns ? a->ns : "",
                             a->local ? a->local : "",
                             a->value ? a->value : "") != 0) {
            mdg_sg_free(n);
            return NULL;
        }
    }
    if (src->text) {
        n->text = dup_str(src->text);
        if (!n->text) {
            mdg_sg_free(n);
            return NULL;
        }
    }
    for (i = 0; i < src->child_count; i++) {
        sg_node *c = sg_clone(&src->children[i]);

        if (!c) {
            mdg_sg_free(n);
            return NULL;
        }
        if (node_add_child(n, c) != 0) {
            mdg_sg_free(c);
            mdg_sg_free(n);
            return NULL;
        }
    }
    return n;
}

static int append_stanza_id(sg_node *msg, const char *uid, const char *by)
{
    sg_node *sid = node_new("urn:xmpp:sid:0", "stanza-id");

    if (!sid) {
        return -1;
    }
    if (node_add_attr(sid, "id", uid) != 0 ||
        node_add_attr(sid, "by", by) != 0) {
        mdg_sg_free(sid);
        return -1;
    }
    if (node_add_child(msg, sid) != 0) {
        mdg_sg_free(sid);
        return -1;
    }
    return 0;
}

static int append_anon_item(sg_node *msg, xmp_affiliation aff, xmp_role role,
                            const char *real_jid)
{
    sg_node *x = node_new(MDG_MUC_USER_NS, "x");
    sg_node *item = NULL;

    if (!x) {
        return -1;
    }
    item = node_new(MDG_MUC_USER_NS, "item");
    if (!item) {
        mdg_sg_free(x);
        return -1;
    }
    if (node_add_attr(item, "affiliation", aff_name(aff)) != 0 ||
        node_add_attr(item, "role", role_name(role)) != 0 ||
        node_add_attr(item, "jid", real_jid) != 0) {
        mdg_sg_free(item);
        mdg_sg_free(x);
        return -1;
    }
    if (node_add_child(x, item) != 0) {
        mdg_sg_free(item);
        mdg_sg_free(x);
        return -1;
    }
    if (node_add_child(msg, x) != 0) {
        mdg_sg_free(x);
        return -1;
    }
    return 0;
}

static sg_node *build_groupchat_blob(const sp_node *src, const char *from_jid,
                                     const char *to_jid)
{
    sg_node *msg = clone_sp_filtered(src, 1);

    if (!msg) {
        return NULL;
    }
    if (node_add_attr(msg, "from", from_jid) != 0 ||
        (to_jid && node_add_attr(msg, "to", to_jid) != 0) ||
        node_add_attr(msg, "type", "groupchat") != 0) {
        mdg_sg_free(msg);
        return NULL;
    }
    return msg;
}

static int serialize_sg(const sg_node *n, char **bytes, size_t *len)
{
    *bytes = NULL;
    *len = 0;
    if (mdg_sg_serialize(n, bytes, len) != MDG_SG_OK || !*bytes) {
        free(*bytes);
        *bytes = NULL;
        return -1;
    }
    return 0;
}

static int append_groupchat_row(xmp_txn *tx, const char *archive,
                                const char *uid, const char *with_jid,
                                int64_t ts, const char *stanza, size_t len,
                                const char *body, const xmp_mirror_ref *mirror,
                                xmp_error *err)
{
    xmp_new_message msg;
    xmp_append_result res;

    memset(&msg, 0, sizeof msg);
    memset(&res, 0, sizeof res);
    msg.kind = XMP_KIND_GROUPCHAT;
    msg.with_jid = with_jid;
    msg.ts = ts;
    msg.stanza.data = (const uint8_t *)stanza;
    msg.stanza.len = len;
    msg.body = body;
    msg.mirror_of = mirror;
    msg.offline = false;
    if (xmp_append(tx, archive, uid, &msg, &res, err) != XMP_OK ||
        !res.stored) {
        return -1;
    }
    return 0;
}

/* ---- shared MUC transaction / DTO helpers ------------------------------- */

static mdg_muc_outcome outcome_from_status(xmp_status st)
{
    switch (st) {
    case XMP_OK:
        return MDG_MUC_OP_OK;
    case XMP_NOT_FOUND:
        return MDG_MUC_OP_NOT_FOUND;
    case XMP_WRONG_STATE:
        return MDG_MUC_OP_WRONG_STATE;
    case XMP_NO_MEMORY:
        return MDG_MUC_OP_NO_MEMORY;
    default:
        return MDG_MUC_OP_STORE_FAILURE;
    }
}

static int build_groupchat_node_pair(const sg_node *base,
                                     const char *room_bare,
                                     const char *room_uid,
                                     const char *leaf_bare,
                                     const char *leaf_uid,
                                     sg_node **room_out, sg_node **leaf_out)
{
    sg_node *room = NULL;
    sg_node *leaf = NULL;

    if (room_out)
        *room_out = NULL;
    if (leaf_out)
        *leaf_out = NULL;
    if (!base || !room_bare || !room_uid) {
        return -1;
    }
    room = sg_clone(base);
    if (!room || append_stanza_id(room, room_uid, room_bare) != 0) {
        mdg_sg_free(room);
        return -1;
    }
    if (leaf_bare && leaf_uid) {
        leaf = sg_clone(room);
        if (!leaf || append_stanza_id(leaf, leaf_uid, leaf_bare) != 0) {
            mdg_sg_free(leaf);
            mdg_sg_free(room);
            return -1;
        }
    }
    if (room_out)
        *room_out = room;
    else
        mdg_sg_free(room);
    if (leaf_out)
        *leaf_out = leaf;
    else
        mdg_sg_free(leaf);
    return 0;
}

int mdg_muc_build_groupchat_base(const sp_node *root, const char *from_jid,
                                 int whois_anyone, xmp_affiliation aff,
                                 xmp_role role, const char *sender_full,
                                 uint8_t **bytes, size_t *len)
{
    sg_node *blob = NULL;
    char *ser = NULL;
    size_t ser_len = 0;

    if (bytes)
        *bytes = NULL;
    if (len)
        *len = 0;
    if (!root || !from_jid || !bytes || !len) {
        return -1;
    }
    blob = build_groupchat_blob(root, from_jid, NULL);
    if (!blob) {
        return -1;
    }
    if (whois_anyone &&
        append_anon_item(blob, aff, role, sender_full) != 0) {
        mdg_sg_free(blob);
        return -1;
    }
    if (serialize_sg(blob, &ser, &ser_len) != 0) {
        mdg_sg_free(blob);
        return -1;
    }
    mdg_sg_free(blob);
    *bytes = (uint8_t *)ser;
    *len = ser_len;
    return 0;
}

int mdg_muc_parse_sg_bytes(const uint8_t *bytes, size_t len,
                           sp_node **sp_out, sg_node **sg_out)
{
    sp_node *sp = NULL;
    sg_node *sg = NULL;

    if (sp_out)
        *sp_out = NULL;
    if (sg_out)
        *sg_out = NULL;
    if (!bytes || len == 0 || !sp_out || !sg_out) {
        return -1;
    }
    if (mdg_sp_parse_stanza(bytes, len, &sp) != MDG_SG_OK || !sp) {
        mdg_sp_free(sp);
        return -1;
    }
    if (mdg_sg_from_sp(sp, NULL, &sg) != MDG_SG_OK || !sg) {
        mdg_sp_free(sp);
        mdg_sg_free(sg);
        return -1;
    }
    *sp_out = sp;
    *sg_out = sg;
    return 0;
}

int mdg_muc_build_groupchat_blobs(const sg_node *base, const char *room_bare,
                                  const char *room_uid,
                                  const char *leaf_bare, const char *leaf_uid,
                                  uint8_t **room_bytes, size_t *room_len,
                                  uint8_t **leaf_bytes, size_t *leaf_len)
{
    sg_node *room_node = NULL;
    sg_node *leaf_node = NULL;
    char *rbytes = NULL;
    size_t rlen = 0;
    char *lbytes = NULL;
    size_t llen = 0;

    if (room_bytes)
        *room_bytes = NULL;
    if (room_len)
        *room_len = 0;
    if (leaf_bytes)
        *leaf_bytes = NULL;
    if (leaf_len)
        *leaf_len = 0;
    if (!base || !room_bare || !room_uid || !room_bytes || !room_len ||
        !leaf_bytes || !leaf_len) {
        return -1;
    }
    if ((leaf_bare == NULL) != (leaf_uid == NULL)) {
        return -1;
    }
    if (build_groupchat_node_pair(base, room_bare, room_uid, leaf_bare,
                                  leaf_uid, &room_node, &leaf_node) != 0) {
        return -1;
    }
    if (serialize_sg(room_node, &rbytes, &rlen) != 0) {
        mdg_sg_free(room_node);
        mdg_sg_free(leaf_node);
        return -1;
    }
    if (leaf_node && serialize_sg(leaf_node, &lbytes, &llen) != 0) {
        free(rbytes);
        mdg_sg_free(room_node);
        mdg_sg_free(leaf_node);
        return -1;
    }
    mdg_sg_free(room_node);
    mdg_sg_free(leaf_node);
    *room_bytes = (uint8_t *)rbytes;
    *room_len = rlen;
    *leaf_bytes = (uint8_t *)lbytes;
    *leaf_len = llen;
    return 0;
}

void mdg_muc_archive_resp_free(mdg_muc_archive_resp *resp)
{
    if (!resp) {
        return;
    }
    free(resp->leaf_uids);
    memset(resp, 0, sizeof *resp);
}

int mdg_muc_room_claim_txn(xmp_txn *tx, xmp_persistence *store,
                           const char *room_bare, const char *owner_bare,
                           const char *nick, int64_t now_ms,
                           int64_t lock_timeout_ms, mdg_muc_room_dto *out,
                           mdg_muc_outcome *outcome, xmp_error *err)
{
    xmp_room xr;
    bool created = false;
    xmp_status st;
    xmp_room_fields fields;
    xmp_affiliation_list alist;
    size_t i;

    if (out)
        memset(out, 0, sizeof *out);
    if (outcome)
        *outcome = MDG_MUC_OP_STORE_FAILURE;
    if (!tx || !store || !room_bare || !owner_bare || !nick || !out ||
        !outcome) {
        return -1;
    }
    memset(&xr, 0, sizeof xr);
    memset(&fields, 0, sizeof fields);
    memset(&alist, 0, sizeof alist);
    xmp_error_clear(err);
    st = xmp_room_claim(tx, room_bare, owner_bare, now_ms, lock_timeout_ms,
                        &xr, &created, err);
    if (st != XMP_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc room claim txn failed (status %d)", (int)st);
        *outcome = outcome_from_status(st);
        xmp_room_free(&xr);
        return -1;
    }
    copy_str(out->jid, sizeof out->jid,
             xr.jid ? xr.jid : room_bare);
    copy_str(out->archive, sizeof out->archive,
             xr.archive ? xr.archive : "");
    out->state = xr.state;
    out->created = created ? 1 : 0;
    copy_str(out->subject, sizeof out->subject,
             xr.subject ? xr.subject : "");
    out->has_subject_ts = xr.has_subject_changed_ts ? 1 : 0;
    out->subject_ts = xr.subject_changed_ts;
    out->has_lock_deadline = xr.has_config_deadline_ts ? 1 : 0;
    out->lock_deadline_ms = xr.config_deadline_ts;

    if (created) {
        config_defaults(&out->cfg);
        out->owner_aff = XMP_AFF_OWNER;
        *outcome = MDG_MUC_OP_OK;
        xmp_room_free(&xr);
        return 0;
    }
    xmp_error_clear(err);
    st = xmp_room_get_config(tx, room_bare, &fields, err);
    if (st == XMP_OK) {
        config_parse_fields(&fields, &out->cfg);
        xmp_error_clear(err);
        st = xmp_room_affiliation(tx, room_bare, owner_bare,
                                  &out->owner_aff, err);
    }
    if (st == XMP_OK) {
        xmp_error_clear(err);
        st = xmp_room_list_affiliations(tx, room_bare, &alist, err);
    }
    if (st != XMP_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc room claim metadata read failed (status %d)", (int)st);
        *outcome = outcome_from_status(st);
        xmp_room_fields_free(&fields);
        xmp_affiliation_list_free(&alist);
        xmp_room_free(&xr);
        return -1;
    }
    for (i = 0; i < alist.count; i++) {
        xmp_affiliation_entry *e = &alist.items[i];

        if (!e->jid || !e->reserved_nick || e->reserved_nick[0] == '\0') {
            continue;
        }
        if (strcmp(e->jid, owner_bare) == 0) {
            if (strcmp(e->reserved_nick, nick) != 0) {
                *outcome = MDG_MUC_OP_RESERVED_NICK_REQUIRED;
                xmp_room_fields_free(&fields);
                xmp_affiliation_list_free(&alist);
                xmp_room_free(&xr);
                return -1;
            }
        } else if (strcmp(e->reserved_nick, nick) == 0) {
            *outcome = MDG_MUC_OP_NICK_RESERVED;
            xmp_room_fields_free(&fields);
            xmp_affiliation_list_free(&alist);
            xmp_room_free(&xr);
            return -1;
        }
    }
    xmp_room_fields_free(&fields);
    xmp_affiliation_list_free(&alist);
    xmp_room_free(&xr);
    *outcome = MDG_MUC_OP_OK;
    return 0;
}

int mdg_muc_activate_txn(xmp_txn *tx, const char *room_bare,
                         const mdg_muc_config *cfg, xmp_error *err)
{
    xmp_room_field fields[8];
    char vals[8][MDG_MUC_TEXT_MAX + 2];
    size_t nfields = 0;
    xmp_room out_room;
    xmp_status st;

    if (!tx || !room_bare || !cfg) {
        return -1;
    }
    memset(&out_room, 0, sizeof out_room);
    config_storage((const muc_config *)cfg, fields, vals, &nfields);
    st = xmp_room_set_config(tx, room_bare, fields, nfields, &out_room, err);
    xmp_room_free(&out_room);
    if (st != XMP_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc activate txn failed (status %d)", (int)st);
        return -1;
    }
    return 0;
}

int mdg_muc_reconfigure_txn(xmp_txn *tx, const char *room_bare,
                            const mdg_muc_config *cfg, int destroy,
                            xmp_error *err)
{
    xmp_room_field fields[8];
    char vals[8][MDG_MUC_TEXT_MAX + 2];
    size_t nfields = 0;
    xmp_room out_room;
    xmp_status st;

    if (!tx || !room_bare || !cfg) {
        return -1;
    }
    memset(&out_room, 0, sizeof out_room);
    config_storage((const muc_config *)cfg, fields, vals, &nfields);
    st = xmp_room_configure(tx, room_bare, fields, nfields, &out_room, err);
    xmp_room_free(&out_room);
    if (st == XMP_OK && destroy) {
        bool destroyed = false;

        xmp_error_clear(err);
        st = xmp_room_destroy(tx, room_bare, &destroyed, err);
        if (st == XMP_OK && !destroyed) {
            xmp_error_clear(err);
            if (err)
                err->code = XMP_UNAVAILABLE;
            st = XMP_UNAVAILABLE;
        }
    }
    if (st != XMP_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc reconfigure txn failed (status %d)", (int)st);
        return -1;
    }
    return 0;
}

int mdg_muc_destroy_txn(xmp_txn *tx, const char *room_bare, int *destroyed,
                        xmp_error *err)
{
    bool d = false;
    xmp_status st;

    if (destroyed)
        *destroyed = 0;
    if (!tx || !room_bare) {
        return -1;
    }
    st = xmp_room_destroy(tx, room_bare, &d, err);
    if (st != XMP_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc destroy txn failed (status %d)", (int)st);
        return -1;
    }
    if (destroyed)
        *destroyed = d ? 1 : 0;
    return 0;
}

int mdg_muc_admin_aff_txn(xmp_txn *tx, const char *room_bare,
                          const mdg_muc_admin_item *items, size_t count,
                          int will_empty, xmp_error *err)
{
    size_t i;
    xmp_status st;

    if (!tx || !room_bare || (count > 0 && !items)) {
        return -1;
    }
    for (i = 0; i < count; i++) {
        xmp_nick_action na;
        const char *nick = NULL;

        if (items[i].aff == XMP_AFF_OUTCAST) {
            na = XMP_NICK_CLEAR;
        } else if (items[i].has_nick) {
            na = XMP_NICK_SET;
            nick = items[i].nick;
        } else {
            na = XMP_NICK_KEEP;
        }
        xmp_error_clear(err);
        st = xmp_room_set_affiliation(tx, room_bare, items[i].jid,
                                      items[i].aff, na, nick, err);
        if (st != XMP_OK) {
            mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                    "muc admin aff txn set_affiliation failed (status %d)",
                    (int)st);
            return -1;
        }
    }
    if (will_empty) {
        bool destroyed = false;

        xmp_error_clear(err);
        st = xmp_room_destroy(tx, room_bare, &destroyed, err);
        if (st != XMP_OK) {
            mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                    "muc admin aff txn destroy failed (status %d)", (int)st);
            return -1;
        }
    }
    return 0;
}

int mdg_muc_leave_destroy_txn(xmp_txn *tx, const char *room_bare,
                              xmp_error *err)
{
    bool destroyed = false;
    xmp_status st;

    if (!tx || !room_bare) {
        return -1;
    }
    st = xmp_room_destroy(tx, room_bare, &destroyed, err);
    if (st != XMP_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc leave destroy txn failed (status %d)", (int)st);
        return -1;
    }
    return 0;
}

int mdg_muc_groupchat_archive_txn(xmp_txn *tx, xmp_persistence *store,
                                  const mdg_muc_archive_req *req,
                                  mdg_muc_archive_resp *resp,
                                  xmp_error *err)
{
    sp_node *sp = NULL;
    sg_node *base_sg = NULL;
    sg_node *room_node = NULL;
    sg_node *leaf_node = NULL;
    char *room_bytes = NULL;
    size_t room_len = 0;
    char *leaf_bytes = NULL;
    size_t leaf_len = 0;
    char (*leaf_uids)[XMP_UID_BUF] = NULL;
    xmp_status st;
    size_t i;
    mdg_muc_outcome fail_outcome = MDG_MUC_OP_STORE_FAILURE;

    if (resp) {
        memset(resp, 0, sizeof *resp);
        resp->outcome = MDG_MUC_OP_STORE_FAILURE;
    }
    if (!tx || !store || !req || !resp || !req->room[0] ||
        !req->archive[0] || !req->sender_bare[0] || !req->base_blob ||
        req->base_len == 0 || (req->distinct_count > 0 &&
                               !req->distinct_bares)) {
        return -1;
    }
    if (mdg_muc_parse_sg_bytes(req->base_blob, req->base_len, &sp,
                               &base_sg) != 0) {
        fail_outcome = MDG_MUC_OP_NO_MEMORY;
        goto fail;
    }
    mdg_sp_free(sp);
    sp = NULL;
    xmp_error_clear(err);
    st = xmp_new_uid(store, resp->room_uid, err);
    if (st != XMP_OK) {
        fail_outcome = outcome_from_status(st);
        if (fail_outcome == MDG_MUC_OP_OK)
            fail_outcome = MDG_MUC_OP_STORE_FAILURE;
        goto fail;
    }
    if (req->distinct_count > 0) {
        leaf_uids = calloc(req->distinct_count, sizeof *leaf_uids);
        if (!leaf_uids) {
            fail_outcome = MDG_MUC_OP_NO_MEMORY;
            goto fail;
        }
    }
    for (i = 0; i < req->distinct_count; i++) {
        xmp_error_clear(err);
        st = xmp_new_uid(store, leaf_uids[i], err);
        if (st != XMP_OK) {
            fail_outcome = outcome_from_status(st);
            if (fail_outcome == MDG_MUC_OP_OK)
                fail_outcome = MDG_MUC_OP_STORE_FAILURE;
            goto fail;
        }
    }
    if (build_groupchat_node_pair(base_sg, req->room, resp->room_uid, NULL,
                                  NULL, &room_node, NULL) != 0 ||
        serialize_sg(room_node, &room_bytes, &room_len) != 0) {
        fail_outcome = MDG_MUC_OP_NO_MEMORY;
        goto fail;
    }
    xmp_error_clear(err);
    if (append_groupchat_row(tx, req->archive, resp->room_uid,
                             req->sender_bare, req->ts, room_bytes, room_len,
                             req->body, NULL, err) != 0) {
        fail_outcome = outcome_from_status(err ? err->code : XMP_UNAVAILABLE);
        if (fail_outcome == MDG_MUC_OP_OK)
            fail_outcome = MDG_MUC_OP_STORE_FAILURE;
        goto fail;
    }
#ifdef MDG_TEST_HOOKS
    if (g_muc_test_fail_archive_phase == 1) {
        fail_outcome = MDG_MUC_OP_STORE_FAILURE;
        goto fail;
    }
#endif
    for (i = 0; i < req->distinct_count; i++) {
        xmp_mirror_ref mirror;

        mdg_sg_free(leaf_node);
        leaf_node = NULL;
        free(leaf_bytes);
        leaf_bytes = NULL;
        if (build_groupchat_node_pair(base_sg, req->room, resp->room_uid,
                                      req->distinct_bares[i], leaf_uids[i],
                                      NULL, &leaf_node) != 0 ||
            serialize_sg(leaf_node, &leaf_bytes, &leaf_len) != 0) {
            fail_outcome = MDG_MUC_OP_NO_MEMORY;
            goto fail;
        }
        memset(&mirror, 0, sizeof mirror);
        mirror.archive = req->archive;
        copy_str(mirror.uid, sizeof mirror.uid, resp->room_uid);
        xmp_error_clear(err);
        if (append_groupchat_row(tx, req->distinct_bares[i], leaf_uids[i],
                                 req->room, req->ts, leaf_bytes, leaf_len,
                                 req->body, &mirror, err) != 0) {
            fail_outcome =
                outcome_from_status(err ? err->code : XMP_UNAVAILABLE);
            if (fail_outcome == MDG_MUC_OP_OK)
                fail_outcome = MDG_MUC_OP_STORE_FAILURE;
            goto fail;
        }
#ifdef MDG_TEST_HOOKS
        if (i == 0 && g_muc_test_fail_archive_phase == 2) {
            fail_outcome = MDG_MUC_OP_STORE_FAILURE;
            goto fail;
        }
#endif
    }
#ifdef MDG_TEST_HOOKS
    if (g_muc_test_fail_archive_phase == 3) {
        fail_outcome = MDG_MUC_OP_STORE_FAILURE;
        goto fail;
    }
#endif
    free(room_bytes);
    free(leaf_bytes);
    mdg_sg_free(room_node);
    mdg_sg_free(leaf_node);
    mdg_sg_free(base_sg);
    resp->outcome = MDG_MUC_OP_OK;
    resp->leaf_uids = leaf_uids;
    resp->count = req->distinct_count;
    return 0;

fail:
    mdg_sp_free(sp);
    mdg_sg_free(base_sg);
    mdg_sg_free(room_node);
    mdg_sg_free(leaf_node);
    free(room_bytes);
    free(leaf_bytes);
    free(leaf_uids);
    memset(resp, 0, sizeof *resp);
    resp->outcome = fail_outcome;
    return -1;
}

int mdg_muc_subject_archive_txn(xmp_txn *tx, xmp_persistence *store,
                                const mdg_muc_subject_req *req,
                                mdg_muc_subject_resp *resp,
                                xmp_error *err)
{
    sp_node *sp = NULL;
    sg_node *base_sg = NULL;
    sg_node *room_node = NULL;
    char *room_bytes = NULL;
    size_t room_len = 0;
    xmp_status st;
    bool changed = false;
    mdg_muc_outcome fail_outcome = MDG_MUC_OP_STORE_FAILURE;

    if (resp) {
        memset(resp, 0, sizeof *resp);
        resp->outcome = MDG_MUC_OP_STORE_FAILURE;
    }
    if (!tx || !store || !req || !resp || !req->room[0] ||
        !req->archive[0] || !req->sender_bare[0] || !req->base_blob ||
        req->base_len == 0 || strlen(req->subject) > MDG_MUC_TEXT_MAX) {
        return -1;
    }
    if (mdg_muc_parse_sg_bytes(req->base_blob, req->base_len, &sp,
                               &base_sg) != 0) {
        fail_outcome = MDG_MUC_OP_NO_MEMORY;
        goto fail;
    }
    mdg_sp_free(sp);
    sp = NULL;
    xmp_error_clear(err);
    st = xmp_new_uid(store, resp->room_uid, err);
    if (st != XMP_OK) {
        fail_outcome = outcome_from_status(st);
        if (fail_outcome == MDG_MUC_OP_OK)
            fail_outcome = MDG_MUC_OP_STORE_FAILURE;
        goto fail;
    }
    if (build_groupchat_node_pair(base_sg, req->room, resp->room_uid, NULL,
                                  NULL, &room_node, NULL) != 0 ||
        serialize_sg(room_node, &room_bytes, &room_len) != 0) {
        fail_outcome = MDG_MUC_OP_NO_MEMORY;
        goto fail;
    }
    xmp_error_clear(err);
    st = xmp_room_set_subject(tx, req->room, req->subject, req->ts, &changed,
                              err);
    if (st != XMP_OK) {
        fail_outcome = outcome_from_status(st);
        goto fail;
    }
    xmp_error_clear(err);
    if (append_groupchat_row(tx, req->archive, resp->room_uid,
                             req->sender_bare, req->ts, room_bytes, room_len,
                             NULL, NULL, err) != 0) {
        fail_outcome = outcome_from_status(err ? err->code : XMP_UNAVAILABLE);
        if (fail_outcome == MDG_MUC_OP_OK)
            fail_outcome = MDG_MUC_OP_STORE_FAILURE;
        goto fail;
    }
    free(room_bytes);
    mdg_sg_free(room_node);
    mdg_sg_free(base_sg);
    resp->outcome = MDG_MUC_OP_OK;
    resp->changed = changed ? 1 : 0;
    return 0;

fail:
    mdg_sp_free(sp);
    mdg_sg_free(base_sg);
    mdg_sg_free(room_node);
    free(room_bytes);
    memset(resp, 0, sizeof *resp);
    resp->outcome = fail_outcome;
    return -1;
}

int mdg_muc_sweep_txn(xmp_txn *tx, int64_t now_ms, xmp_string_list *removed,
                      xmp_error *err)
{
    xmp_status st;

    if (!tx || !removed) {
        return -1;
    }
    st = xmp_room_sweep_expired(tx, now_ms, removed, err);
    if (st != XMP_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc sweep txn failed (status %d)", (int)st);
        return -1;
    }
    return 0;
}

static int handle_groupchat_body(mdg_muc *m, const mdg_session *sender,
                                 const sp_node *root, mdg_muc_room *r,
                                 const mdg_muc_occupant *occ,
                                 const char *body_text, mdg_out *out)
{
    size_t n = r->occ_count;
    char (*distinct)[MDG_JID_MAX] = NULL;
    size_t *occ_idx = NULL;
    size_t dcount = 0;
    char from[MDG_JID_MAX + 4];
    uint8_t *base_bytes = NULL;
    size_t base_len = 0;
    mdg_muc_archive_req req;
    mdg_muc_archive_resp resp;
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_status st;
    int64_t now = (int64_t)xp_wall_ms();
    size_t i;
    int rc = -1;
    sp_node *base_sp = NULL;
    sg_node *base_sg = NULL;
    sg_node **leaf_nodes = NULL;

    memset(&req, 0, sizeof req);
    memset(&resp, 0, sizeof resp);
    if (build_from_jid(from, sizeof from, r->bare, occ->nick) != 0) {
        return -1;
    }
    if (n > 0) {
        distinct = calloc(n, sizeof *distinct);
        occ_idx = calloc(n, sizeof *occ_idx);
        if (!distinct || !occ_idx) {
            goto done;
        }
    }
    for (i = 0; i < n; i++) {
        const char *bare = r->occ[i].session->bare;
        size_t j;
        int found = 0;

        for (j = 0; j < dcount; j++) {
            if (strcmp(distinct[j], bare) == 0) {
                occ_idx[i] = j;
                found = 1;
                break;
            }
        }
        if (!found) {
            copy_str(distinct[dcount], MDG_JID_MAX, bare);
            occ_idx[i] = dcount;
            dcount++;
        }
    }
    if (mdg_muc_build_groupchat_base(root, from, r->cfg.whois_anyone,
                                     occ->affiliation, occ->role,
                                     sender->full, &base_bytes,
                                     &base_len) != 0) {
        goto done;
    }
    copy_str(req.room, sizeof req.room, r->bare);
    copy_str(req.archive, sizeof req.archive, r->archive);
    copy_str(req.sender_bare, sizeof req.sender_bare, sender->bare);
    req.whois_anyone = r->cfg.whois_anyone;
    req.ts = now;
    req.base_blob = base_bytes;
    req.base_len = base_len;
    req.body = (char *)(void *)body_text;
    req.distinct_bares = distinct;
    req.distinct_count = dcount;

    xmp_error_clear(&err);
    st = muc_sync_write_begin(m->store, &tx, &err);
    if (st != XMP_OK || !tx) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc message write begin failed (status %d)", (int)st);
        goto store_fail;
    }
    xmp_error_clear(&err);
    if (mdg_muc_groupchat_archive_txn(tx, m->store, &req, &resp, &err) != 0) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc groupchat archive failed (status %d)",
                err.code ? (int)err.code : (int)XMP_UNAVAILABLE);
        goto store_fail;
    }
    xmp_error_clear(&err);
    st = xmp_commit(tx, &err);
    tx = NULL;
    if (st != XMP_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc message commit failed (status %d)", (int)st);
        goto store_fail;
    }
    if (mdg_muc_parse_sg_bytes(base_bytes, base_len, &base_sp,
                               &base_sg) != 0) {
        goto done;
    }
    mdg_sp_free(base_sp);
    base_sp = NULL;
    if (dcount > 0) {
        leaf_nodes = calloc(dcount, sizeof *leaf_nodes);
        if (!leaf_nodes) {
            goto done;
        }
        for (i = 0; i < dcount; i++) {
            if (build_groupchat_node_pair(base_sg, r->bare, resp.room_uid,
                                          distinct[i], resp.leaf_uids[i],
                                          NULL, &leaf_nodes[i]) != 0) {
                goto done;
            }
        }
    }
    for (i = 0; i < n; i++) {
        sg_node *wire = sg_clone(leaf_nodes[occ_idx[i]]);

        if (!wire ||
            node_add_attr(wire, "to", r->occ[i].session->full) != 0) {
            mdg_sg_free(wire);
            goto done;
        }
        if (mdg_out_add(out, r->occ[i].session->conn, wire) != 0) {
            mdg_sg_free(wire);
            goto done;
        }
    }
    mdg_log(MDG_LOG_DEBUG, MDG_MUC_COMPONENT, "groupchat from %s in %s",
            sender->full, r->bare);
    rc = 0;
    goto done;

store_fail:
    if (tx) {
        xmp_rollback(tx);
        tx = NULL;
    }
    if (message_fail(out, sender, root, r->bare, "wait",
                     "internal-server-error", "muc store failure") != 0) {
        rc = -1;
    } else {
        rc = 0;
    }
done:
    if (leaf_nodes) {
        for (i = 0; i < dcount; i++) {
            mdg_sg_free(leaf_nodes[i]);
        }
    }
    free(leaf_nodes);
    mdg_sg_free(base_sg);
    mdg_sp_free(base_sp);
    free(base_bytes);
    free(occ_idx);
    free(distinct);
    mdg_muc_archive_resp_free(&resp);
    return rc;
}

static int handle_groupchat_subject(mdg_muc *m, const mdg_session *sender,
                                    const sp_node *root, mdg_muc_room *r,
                                    const mdg_muc_occupant *occ,
                                    const char *subject_text, mdg_out *out)
{
    char from[MDG_JID_MAX + 4];
    uint8_t *base_bytes = NULL;
    size_t base_len = 0;
    mdg_muc_subject_req req;
    mdg_muc_subject_resp resp;
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_status st;
    int64_t now = (int64_t)xp_wall_ms();
    size_t i;
    int rc = -1;
    sp_node *base_sp = NULL;
    sg_node *base_sg = NULL;
    sg_node *room_node = NULL;

    memset(&req, 0, sizeof req);
    memset(&resp, 0, sizeof resp);
    if (strlen(subject_text) > MDG_MUC_TEXT_MAX) {
        if (message_fail(out, sender, root, r->bare, "modify", "bad-request",
                         "subject too long") != 0) {
            return -1;
        }
        return 0;
    }
    if (build_from_jid(from, sizeof from, r->bare, occ->nick) != 0) {
        return -1;
    }
    if (mdg_muc_build_groupchat_base(root, from, r->cfg.whois_anyone,
                                     occ->affiliation, occ->role,
                                     sender->full, &base_bytes,
                                     &base_len) != 0) {
        goto done;
    }
    copy_str(req.room, sizeof req.room, r->bare);
    copy_str(req.archive, sizeof req.archive, r->archive);
    copy_str(req.sender_bare, sizeof req.sender_bare, sender->bare);
    req.whois_anyone = r->cfg.whois_anyone;
    req.ts = now;
    req.base_blob = base_bytes;
    req.base_len = base_len;
    copy_str(req.subject, sizeof req.subject, subject_text);

    xmp_error_clear(&err);
    st = muc_sync_write_begin(m->store, &tx, &err);
    if (st != XMP_OK || !tx) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc subject write begin failed (status %d)", (int)st);
        goto store_fail;
    }
    xmp_error_clear(&err);
    if (mdg_muc_subject_archive_txn(tx, m->store, &req, &resp, &err) != 0) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc subject store failed (status %d)",
                err.code ? (int)err.code : (int)XMP_UNAVAILABLE);
        goto store_fail;
    }
    xmp_error_clear(&err);
    st = xmp_commit(tx, &err);
    tx = NULL;
    if (st != XMP_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc subject commit failed (status %d)", (int)st);
        goto store_fail;
    }
    free(r->subject);
    r->subject = subject_text[0] != '\0' ? dup_str(subject_text) : NULL;
    if (subject_text[0] != '\0' && !r->subject) {
        goto done;
    }
    r->has_subject_ts = 1;
    r->subject_ts = now;
    if (mdg_muc_parse_sg_bytes(base_bytes, base_len, &base_sp,
                               &base_sg) != 0) {
        goto done;
    }
    mdg_sp_free(base_sp);
    base_sp = NULL;
    if (build_groupchat_node_pair(base_sg, r->bare, resp.room_uid, NULL, NULL,
                                  &room_node, NULL) != 0) {
        goto done;
    }
    for (i = 0; i < r->occ_count; i++) {
        sg_node *wire = sg_clone(room_node);

        if (!wire ||
            node_add_attr(wire, "to", r->occ[i].session->full) != 0) {
            mdg_sg_free(wire);
            goto done;
        }
        if (mdg_out_add(out, r->occ[i].session->conn, wire) != 0) {
            mdg_sg_free(wire);
            goto done;
        }
    }
    mdg_log(MDG_LOG_DEBUG, MDG_MUC_COMPONENT, "subject change in %s",
            r->bare);
    rc = 0;
    goto done;

store_fail:
    if (tx) {
        xmp_rollback(tx);
        tx = NULL;
    }
    if (message_fail(out, sender, root, r->bare, "wait",
                     "internal-server-error", "muc store failure") != 0) {
        rc = -1;
    } else {
        rc = 0;
    }
done:
    mdg_sg_free(room_node);
    mdg_sg_free(base_sg);
    mdg_sp_free(base_sp);
    free(base_bytes);
    return rc;
}
static int handle_groupchat_plain(mdg_muc *m, const mdg_session *sender,
                                  const sp_node *root, mdg_muc_room *r,
                                  const mdg_muc_occupant *occ, mdg_out *out)
{
    char from[MDG_JID_MAX + 4];
    sg_node *blob;
    size_t i;

    (void)m;
    (void)sender;
    if (build_from_jid(from, sizeof from, r->bare, occ->nick) != 0) {
        return -1;
    }
    blob = build_groupchat_blob(root, from, NULL);
    if (!blob) {
        return -1;
    }
    for (i = 0; i < r->occ_count; i++) {
        sg_node *wire = sg_clone(blob);

        if (!wire ||
            node_add_attr(wire, "to", r->occ[i].session->full) != 0) {
            mdg_sg_free(wire);
            mdg_sg_free(blob);
            return -1;
        }
        if (mdg_out_add(out, r->occ[i].session->conn, wire) != 0) {
            mdg_sg_free(wire);
            mdg_sg_free(blob);
            return -1;
        }
    }
    mdg_sg_free(blob);
    return 0;
}

int mdg_muc_handle_message(mdg_muc *m, const mdg_session *sender,
                           const sp_node *root, mdg_out *out)
{
    mdg_jid to;
    const char *to_attr;
    const char *type;
    const char *err_type = NULL;
    const char *cond = NULL;
    const char *err_from;
    sg_node *clone = NULL;
    int fits;
    mdg_muc_room *r;
    mdg_muc_occupant *occ;
    int has_body = 0;
    int has_subject = 0;
    const char *body_text = NULL;
    const char *subject_text = NULL;
    size_t i;
    int rc;

    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof *out);
    if (!m || !sender || !root) {
        return -1;
    }
    if (!m->enabled) {
        return 0;
    }
    to_attr = mdg_sp_attr(root, "to");
    if (!to_attr || mdg_jid_parse(to_attr, &to) != MDG_JID_OK ||
        !mdg_domain_equal(to.domain, m->muc_domain)) {
        return 0;
    }
    err_from = to.has_localpart
                   ? (to.has_resource ? to.full : to.bare)
                   : to_attr;
    if (!check_sender_from(root, sender, &err_type, &cond)) {
        if (message_fail(out, sender, root, err_from, err_type, cond,
                         "bad sender from") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    if (!to.has_localpart) {
        if (message_fail(out, sender, root, to_attr, "cancel",
                         "service-unavailable", "no room") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    if (mdg_sg_from_sp(root, NULL, &clone) != MDG_SG_OK || !clone) {
        mdg_sg_free(clone);
        return -1;
    }
    fits = mdg_sg_measure(clone, MDG_MUC_MESSAGE_XML_MAX);
    mdg_sg_free(clone);
    if (fits == 0) {
        if (message_fail(out, sender, root, err_from, "cancel",
                         "resource-constraint", "stanza too large") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    if (fits < 0) {
        return -1;
    }
    type = mdg_sp_attr(root, "type");
    if (to.has_resource) {
        if (type && strcmp(type, "groupchat") == 0) {
            if (message_fail(out, sender, root, to.full, "modify",
                             "bad-request", "groupchat to occupant JID") !=
                0) {
                mdg_out_free(out);
                return -1;
            }
            return 0;
        }
        if (message_fail(out, sender, root, to.full, "cancel",
                         "feature-not-implemented",
                         "private messages unsupported") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    if (!type || strcmp(type, "groupchat") != 0) {
        if (message_fail(out, sender, root, to.bare, "modify", "bad-request",
                         "not groupchat") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    r = room_find(m, to.bare);
    if (!r) {
        if (message_fail(out, sender, root, to.bare, "modify",
                         "not-acceptable", "no such room") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    occ = occ_find_session(r, sender);
    if (!occ) {
        if (message_fail(out, sender, root, to.bare, "modify",
                         "not-acceptable", "not an occupant") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    if (occ->role == XMP_ROLE_VISITOR) {
        if (message_fail(out, sender, root, to.bare, "auth", "forbidden",
                         "no voice") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    for (i = 0; i < root->child_count; i++) {
        const sp_node *c = &root->children[i];
        const char *cns = c->ns ? c->ns : "";

        if ((cns[0] == '\0' || strcmp(cns, MDG_MUC_CLIENT_NS) == 0) &&
            c->local) {
            if (strcmp(c->local, "body") == 0) {
                if (!has_body) {
                    body_text = c->text;
                }
                has_body = 1;
            } else if (strcmp(c->local, "subject") == 0) {
                if (!has_subject) {
                    subject_text = c->text ? c->text : "";
                }
                has_subject = 1;
            }
        }
    }
    if (has_body) {
        rc = handle_groupchat_body(m, sender, root, r, occ, body_text, out);
    } else if (has_subject) {
        if (!(occ->role == XMP_ROLE_MODERATOR ||
              (r->cfg.changesubject && occ->role == XMP_ROLE_PARTICIPANT))) {
            if (message_fail(out, sender, root, to.bare, "auth", "forbidden",
                             "cannot change subject") != 0) {
                mdg_out_free(out);
                return -1;
            }
            return 0;
        }
        rc = handle_groupchat_subject(m, sender, root, r, occ, subject_text,
                                      out);
    } else {
        rc = handle_groupchat_plain(m, sender, root, r, occ, out);
    }
    if (rc != 0) {
        mdg_out_free(out);
        return -1;
    }
    return 0;
}

/* ---- moderation / admin lists ------------------------------------------- */

typedef mdg_muc_admin_item muc_admin_item;

static int aff_rank(xmp_affiliation a)
{
    switch (a) {
    case XMP_AFF_OWNER:
        return 3;
    case XMP_AFF_ADMIN:
        return 2;
    case XMP_AFF_MEMBER:
        return 1;
    case XMP_AFF_NONE:
    default:
        return 0;
    }
}

/* ---- admin helpers (placed before use in handle_admin_iq) --------------- */

static int ns_eq(const char *a, const char *b)
{
    return strcmp(a ? a : "", b ? b : "") == 0;
}

static sg_node *sg_find_child(sg_node *n, const char *ns, const char *local)
{
    size_t i;

    if (!n) {
        return NULL;
    }
    for (i = 0; i < n->child_count; i++) {
        sg_node *c = (sg_node *)&n->children[i];

        if (ns_eq(c->ns, ns) && c->local &&
            strcmp(c->local, local) == 0) {
            return c;
        }
    }
    return NULL;
}

static int admin_error(mdg_out *out, const mdg_session *sender,
                       const sp_node *root, const char *room_bare,
                       const char *err_type, const char *cond,
                       const char *reason)
{
    if (iq_reject(out, sender, root, room_bare, err_type, cond, reason) != 0) {
        mdg_out_free(out);
        return -1;
    }
    return 0;
}

static int store_aff_list(mdg_muc *m, const char *room,
                          xmp_affiliation_list *out)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_status st;

    memset(out, 0, sizeof *out);
    xmp_error_clear(&err);
    st = xmp_read_begin(m->store, &tx, &err);
    if (st != XMP_OK || !tx) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc admin read begin failed (status %d)", (int)st);
        return -1;
    }
    xmp_error_clear(&err);
    st = xmp_room_list_affiliations(tx, room, out, &err);
    xmp_rollback(tx);
    if (st != XMP_OK) {
        xmp_affiliation_list_free(out);
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc admin affiliation list failed (status %d)", (int)st);
        return -1;
    }
    return 0;
}

static xmp_affiliation list_lookup(const xmp_affiliation_list *list,
                                   const char *bare)
{
    size_t i;

    for (i = 0; i < list->count; i++) {
        if (list->items[i].jid && strcmp(list->items[i].jid, bare) == 0) {
            return list->items[i].affiliation;
        }
    }
    return XMP_AFF_NONE;
}

static int parse_affiliation_value(const char *s, xmp_affiliation *out)
{
    if (strcmp(s, "owner") == 0) {
        *out = XMP_AFF_OWNER;
    } else if (strcmp(s, "admin") == 0) {
        *out = XMP_AFF_ADMIN;
    } else if (strcmp(s, "member") == 0) {
        *out = XMP_AFF_MEMBER;
    } else if (strcmp(s, "outcast") == 0) {
        *out = XMP_AFF_OUTCAST;
    } else if (strcmp(s, "none") == 0) {
        *out = XMP_AFF_NONE;
    } else {
        return -1;
    }
    return 0;
}

static int parse_role_value(const char *s, xmp_role *out)
{
    if (strcmp(s, "moderator") == 0) {
        *out = XMP_ROLE_MODERATOR;
    } else if (strcmp(s, "participant") == 0) {
        *out = XMP_ROLE_PARTICIPANT;
    } else if (strcmp(s, "visitor") == 0) {
        *out = XMP_ROLE_VISITOR;
    } else if (strcmp(s, "none") == 0) {
        *out = XMP_ROLE_NONE;
    } else {
        return -1;
    }
    return 0;
}

static int parse_admin_item(const sp_node *item, muc_admin_item *out)
{
    const char *role_s = NULL;
    const char *aff_s = NULL;
    const char *nick_s = NULL;
    const char *jid_s = NULL;
    size_t i;

    memset(out, 0, sizeof *out);
    if (!item || !item->ns || strcmp(item->ns, MDG_MUC_ADMIN_NS) != 0 ||
        !item->local || strcmp(item->local, "item") != 0) {
        return -1;
    }
    if (item->attr_count > 0 && !item->attrs) {
        return -1;
    }
    for (i = 0; i < item->attr_count; i++) {
        const sp_attr *a = &item->attrs[i];
        const char *ans = a->ns ? a->ns : "";

        if (ans[0] != '\0' || !a->local) {
            return -1;
        }
        if (strcmp(a->local, "role") == 0 && !role_s) {
            role_s = a->value;
        } else if (strcmp(a->local, "affiliation") == 0 && !aff_s) {
            aff_s = a->value;
        } else if (strcmp(a->local, "nick") == 0 && !nick_s) {
            nick_s = a->value;
        } else if (strcmp(a->local, "jid") == 0 && !jid_s) {
            jid_s = a->value;
        } else {
            return -1;
        }
    }
    if (item->child_count > 0 && !item->children) {
        return -1;
    }
    for (i = 0; i < item->child_count; i++) {
        const sp_node *c = &item->children[i];
        const char *cns = c->ns ? c->ns : "";
        const char *text;

        if (!(cns[0] == '\0' || strcmp(cns, MDG_MUC_ADMIN_NS) == 0) ||
            !c->local || strcmp(c->local, "reason") != 0 || out->has_reason ||
            c->attr_count != 0 || c->child_count != 0) {
            return -1;
        }
        text = c->text ? c->text : "";
        if (strlen(text) > MDG_MUC_TEXT_MAX) {
            return -1;
        }
        copy_str(out->reason, sizeof out->reason, text);
        out->has_reason = text[0] != '\0';
    }
    if ((role_s != NULL) == (aff_s != NULL)) {
        return -1;
    }
    if (role_s) {
        if (jid_s || aff_s || !nick_s || nick_s[0] == '\0') {
            return -1;
        }
        if (parse_role_value(role_s, &out->role) != 0) {
            return -1;
        }
        out->is_aff = 0;
        copy_str(out->nick, sizeof out->nick, nick_s);
        out->has_nick = 1;
    } else {
        mdg_jid j;
        xmp_affiliation parsed;

        if (role_s || !jid_s || jid_s[0] == '\0') {
            return -1;
        }
        if (mdg_jid_parse(jid_s, &j) != MDG_JID_OK || !j.has_localpart ||
            j.has_resource) {
            return -1;
        }
        if (parse_affiliation_value(aff_s, &parsed) != 0) {
            return -1;
        }
        if (nick_s) {
            char canonical[MDG_RESOURCE_MAX];

            if (nick_s[0] == '\0' ||
                (parsed != XMP_AFF_MEMBER && parsed != XMP_AFF_ADMIN &&
                 parsed != XMP_AFF_OWNER)) {
                return -1;
            }
            if (mdg_resource_prepare(nick_s, canonical, sizeof canonical) !=
                MDG_JID_OK) {
                return -1;
            }
            copy_str(out->nick, sizeof out->nick, canonical);
            out->has_nick = 1;
        }
        out->is_aff = 1;
        out->aff = parsed;
        copy_str(out->jid, sizeof out->jid, j.bare);
    }
    return 0;
}

static int cmp_aff_ptr(const void *a, const void *b)
{
    const xmp_affiliation_entry *const *pa = a;
    const xmp_affiliation_entry *const *pb = b;

    return strcmp((*pa)->jid ? (*pa)->jid : "",
                  (*pb)->jid ? (*pb)->jid : "");
}

static sg_node *build_admin_result_iq(const char *id, const char *room_bare,
                                      const char *to_full)
{
    sg_node *iq = iq_new("result", id, room_bare, to_full);
    sg_node *query;

    if (!iq) {
        return NULL;
    }
    query = node_new(MDG_MUC_ADMIN_NS, "query");
    if (!query) {
        mdg_sg_free(iq);
        return NULL;
    }
    if (node_add_child(iq, query) != 0) {
        mdg_sg_free(query);
        mdg_sg_free(iq);
        return NULL;
    }
    return iq;
}

static int admin_add_item(sg_node *iq, const char *aff, const char *role,
                          const char *jid, const char *nick)
{
    sg_node *query = sg_find_child(iq, MDG_MUC_ADMIN_NS, "query");
    sg_node *item;

    if (!query) {
        return -1;
    }
    item = node_new(MDG_MUC_ADMIN_NS, "item");
    if (!item) {
        return -1;
    }
    if ((aff && node_add_attr(item, "affiliation", aff) != 0) ||
        (role && node_add_attr(item, "role", role) != 0) ||
        (jid && node_add_attr(item, "jid", jid) != 0) ||
        (nick && node_add_attr(item, "nick", nick) != 0)) {
        mdg_sg_free(item);
        return -1;
    }
    if (node_add_child(query, item) != 0) {
        mdg_sg_free(item);
        return -1;
    }
    return 0;
}

static int handle_admin_get(mdg_muc *m, const mdg_session *sender,
                            const sp_node *root, mdg_muc_room *r,
                            const sp_node *query, mdg_out *out)
{
    const sp_node *it;
    const char *aff_s = NULL;
    const char *role_s = NULL;
    size_t i;

    if (query->attr_count != 0) {
        return admin_error(out, sender, root, r->bare, "modify",
                           "bad-request", "admin query attrs");
    }
    if (query->child_count != 1 || !query->children) {
        return admin_error(out, sender, root, r->bare, "modify",
                           "bad-request", "admin get shape");
    }
    it = &query->children[0];
    if (!it->ns || strcmp(it->ns, MDG_MUC_ADMIN_NS) != 0 || !it->local ||
        strcmp(it->local, "item") != 0 || it->child_count != 0 ||
        (it->attr_count > 0 && !it->attrs)) {
        return admin_error(out, sender, root, r->bare, "modify",
                           "bad-request", "admin get item");
    }
    for (i = 0; i < it->attr_count; i++) {
        const sp_attr *a = &it->attrs[i];
        const char *ans = a->ns ? a->ns : "";

        if (ans[0] != '\0' || !a->local) {
            return admin_error(out, sender, root, r->bare, "modify",
                               "bad-request", "admin get attr");
        }
        if (strcmp(a->local, "affiliation") == 0 && !aff_s) {
            aff_s = a->value;
        } else if (strcmp(a->local, "role") == 0 && !role_s) {
            role_s = a->value;
        } else {
            return admin_error(out, sender, root, r->bare, "modify",
                               "bad-request", "admin get attr");
        }
    }
    if ((aff_s != NULL) == (role_s != NULL)) {
        return admin_error(out, sender, root, r->bare, "modify",
                           "bad-request", "admin get selector");
    }
    if (aff_s) {
        xmp_affiliation want;
        xmp_affiliation_list alist;
        xmp_affiliation_entry **match = NULL;
        size_t mcount = 0;
        size_t cap = 0;
        xmp_affiliation requester_aff;
        sg_node *iq;

        if (parse_affiliation_value(aff_s, &want) != 0 ||
            want == XMP_AFF_NONE) {
            return admin_error(out, sender, root, r->bare, "modify",
                               "bad-request", "bad list affiliation");
        }
        if (store_aff_list(m, r->bare, &alist) != 0) {
            return admin_error(out, sender, root, r->bare, "wait",
                               "internal-server-error", "muc store failure");
        }
        requester_aff = list_lookup(&alist, sender->bare);
        if (aff_rank(requester_aff) < 2) {
            xmp_affiliation_list_free(&alist);
            return admin_error(out, sender, root, r->bare, "auth",
                               "forbidden", "not admin");
        }
        for (i = 0; i < alist.count; i++) {
            if (alist.items[i].affiliation == want) {
                if (mcount == cap) {
                    size_t next = cap ? cap * 2 : 8;
                    xmp_affiliation_entry **grown =
                        realloc(match, next * sizeof *grown);

                    if (!grown) {
                        free(match);
                        xmp_affiliation_list_free(&alist);
                        mdg_out_free(out);
                        return -1;
                    }
                    match = grown;
                    cap = next;
                }
                match[mcount++] = &alist.items[i];
            }
        }
        if (mcount > 1) {
            qsort(match, mcount, sizeof *match, cmp_aff_ptr);
        }
        iq = build_admin_result_iq(iq_attr_id(root), r->bare, sender->full);
        if (!iq) {
            free(match);
            xmp_affiliation_list_free(&alist);
            mdg_out_free(out);
            return -1;
        }
        for (i = 0; i < mcount; i++) {
            const char *nick = match[i]->reserved_nick &&
                                       match[i]->reserved_nick[0] != '\0'
                                   ? match[i]->reserved_nick
                                   : NULL;

            if (admin_add_item(iq, aff_name(match[i]->affiliation), NULL,
                               match[i]->jid, nick) != 0) {
                free(match);
                xmp_affiliation_list_free(&alist);
                mdg_sg_free(iq);
                mdg_out_free(out);
                return -1;
            }
        }
        free(match);
        xmp_affiliation_list_free(&alist);
        if (mdg_out_add(out, sender->conn, iq) != 0) {
            mdg_sg_free(iq);
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    /* Role list. */
    {
        xmp_role want;
        mdg_muc_occupant *self = occ_find_session(r, sender);
        sg_node *iq;

        if (parse_role_value(role_s, &want) != 0 ||
            want == XMP_ROLE_NONE) {
            return admin_error(out, sender, root, r->bare, "modify",
                               "bad-request", "bad list role");
        }
        if (!self || self->role != XMP_ROLE_MODERATOR) {
            return admin_error(out, sender, root, r->bare, "auth",
                               "forbidden", "not moderator");
        }
        iq = build_admin_result_iq(iq_attr_id(root), r->bare, sender->full);
        if (!iq) {
            mdg_out_free(out);
            return -1;
        }
        for (i = 0; i < r->occ_count; i++) {
            mdg_muc_occupant *o = &r->occ[i];

            if (o->role != want) {
                continue;
            }
            if (admin_add_item(iq, aff_name(o->affiliation),
                               role_name(o->role), o->session->full,
                               o->nick) != 0) {
                mdg_sg_free(iq);
                mdg_out_free(out);
                return -1;
            }
        }
        if (mdg_out_add(out, sender->conn, iq) != 0) {
            mdg_sg_free(iq);
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
}

static int admin_send_presence(mdg_out *out, mdg_conn_token conn,
                               const char *room_bare, const char *nick,
                               const char *to_full, int unavailable,
                               xmp_affiliation aff, xmp_role role,
                               const char *jid, const char *actor,
                               const char *reason, const int *codes,
                               size_t code_count)
{
    char from[MDG_JID_MAX + 4];
    muc_presence_spec sp;

    if (build_from_jid(from, sizeof from, room_bare, nick) != 0) {
        return -1;
    }
    memset(&sp, 0, sizeof sp);
    sp.from = from;
    sp.to = to_full;
    sp.unavailable = unavailable;
    sp.aff = aff;
    sp.role = role;
    sp.jid = jid;
    sp.actor = actor;
    sp.reason = reason;
    sp.codes = codes;
    sp.code_count = code_count;
    if (out_add_presence(out, conn, &sp) != 0) {
        mdg_out_free(out);
        return -1;
    }
    return 0;
}

/* Apply validated role items after commit (sync passes destroyed computed from
 * validation; async passes committed destroy result). */
static int apply_role_items_after(mdg_muc *m, mdg_muc_room *r,
                                  const mdg_session *sender,
                                  const sp_node *root,
                                  const muc_admin_item *items, size_t count,
                                  const char *actor, int destroyed,
                                  int reply_allowed, mdg_out *out)
{
    typedef struct {
        mdg_session *session;
        char nick[MDG_RESOURCE_MAX];
        xmp_affiliation aff;
        xmp_role old_role;
        xmp_role new_role;
        int has_reason;
        char reason[MDG_MUC_TEXT_MAX + 1];
    } resolved;
    resolved *res = NULL;
    size_t i;
    size_t j;
    const int self_kick_codes[2] = { 110, 307 };
    const int rem_kick_codes[1] = { 307 };
    const int one_110[1] = { 110 };

    res = calloc(count, sizeof *res);
    if (!res) {
        mdg_out_free(out);
        return -1;
    }
    for (i = 0; i < count; i++) {
        mdg_muc_occupant *o = occ_find_nick(r, items[i].nick);

        if (!o) {
            free(res);
            return admin_error(out, sender, root, r->bare, "cancel",
                               "item-not-found", "no such occupant");
        }
        res[i].session = o->session;
        copy_str(res[i].nick, sizeof res[i].nick, o->nick);
        res[i].aff = o->affiliation;
        res[i].old_role = o->role;
        res[i].new_role = items[i].role;
        res[i].has_reason = items[i].has_reason;
        if (items[i].has_reason) {
            copy_str(res[i].reason, sizeof res[i].reason, items[i].reason);
        }
    }
    /* 1. Kicked occupants' self-unavailable presences. */
    for (i = 0; i < count; i++) {
        if (res[i].new_role != XMP_ROLE_NONE ||
            res[i].old_role == XMP_ROLE_NONE) {
            continue;
        }
        if (admin_send_presence(
                out, res[i].session->conn, r->bare, res[i].nick,
                res[i].session->full, 1, res[i].aff, XMP_ROLE_NONE,
                jid_visible(&r->cfg, res[i].old_role) ? res[i].session->full
                                                      : NULL,
                actor, res[i].has_reason ? res[i].reason : NULL,
                self_kick_codes, 2) != 0) {
            free(res);
            return -1;
        }
    }
    /* 2. Result IQ. */
    if (reply_allowed &&
        append_iq_result(out, sender, root, r->bare) != 0) {
        free(res);
        mdg_out_free(out);
        return -1;
    }
    /* 3. Remove kicked occupants from RAM. */
    for (i = 0; i < count; i++) {
        size_t idx = SIZE_MAX;

        if (res[i].new_role != XMP_ROLE_NONE ||
            res[i].old_role == XMP_ROLE_NONE) {
            continue;
        }
        for (j = 0; j < r->occ_count; j++) {
            if (r->occ[j].session == res[i].session) {
                idx = j;
                break;
            }
        }
        if (idx != SIZE_MAX) {
            occ_remove_at(r, idx);
        }
    }
    /* 4. Remaining unavailables for kicks, and role-change broadcasts. */
    for (i = 0; i < count; i++) {
        if (res[i].new_role == XMP_ROLE_NONE) {
            if (res[i].old_role == XMP_ROLE_NONE) {
                continue;
            }
            for (j = 0; j < r->occ_count; j++) {
                mdg_muc_occupant *o = &r->occ[j];

                if (admin_send_presence(
                        out, o->session->conn, r->bare, res[i].nick,
                        o->session->full, 1, res[i].aff, XMP_ROLE_NONE,
                        jid_visible(&r->cfg, o->role) ? res[i].session->full
                                                      : NULL,
                        actor,
                        res[i].has_reason ? res[i].reason : NULL,
                        rem_kick_codes, 1) != 0) {
                    free(res);
                    return -1;
                }
            }
        } else if (res[i].new_role != res[i].old_role) {
            mdg_muc_occupant *target = NULL;

            for (j = 0; j < r->occ_count; j++) {
                if (r->occ[j].session == res[i].session) {
                    target = &r->occ[j];
                    break;
                }
            }
            if (!target) {
                continue;
            }
            target->role = res[i].new_role;
            for (j = 0; j < r->occ_count; j++) {
                mdg_muc_occupant *o = &r->occ[j];
                const char *jid =
                    jid_visible(&r->cfg, o->role) ? target->session->full
                                                  : NULL;
                int is_self = o == target;

                if (admin_send_presence(
                        out, o->session->conn, r->bare, target->nick,
                        o->session->full, 0, target->affiliation,
                        target->role, jid, actor,
                        res[i].has_reason ? res[i].reason : NULL,
                        is_self ? one_110 : NULL,
                        is_self ? 1 : 0) != 0) {
                    free(res);
                    return -1;
                }
            }
        }
    }
    if (destroyed) {
        room_drop_index(m, room_find_index(m, r->bare));
    }
    free(res);
    return 0;
}

/* Apply validated affiliation items after commit. */
static int apply_aff_items_after(mdg_muc *m, mdg_muc_room *r,
                                 const mdg_session *sender,
                                 const sp_node *root,
                                 const muc_admin_item *items, size_t count,
                                 const char *actor, int destroyed,
                                 int reply_allowed, mdg_out *out)
{
    size_t i;
    size_t j;

    if (reply_allowed &&
        append_iq_result(out, sender, root, r->bare) != 0) {
        mdg_out_free(out);
        return -1;
    }
    for (i = 0; i < count; i++) {
        if (items[i].aff == XMP_AFF_OUTCAST) {
            size_t matched = 0;

            for (j = 0; j < r->occ_count; j++) {
                if (strcmp(r->occ[j].session->bare, items[i].jid) == 0) {
                    matched++;
                }
            }
            if (matched > 0) {
                const int code301[1] = { 301 };
                typedef struct {
                    mdg_session *session;
                    char nick[MDG_RESOURCE_MAX];
                    xmp_role role;
                } outcast_occ;
                outcast_occ *ocs = calloc(matched, sizeof *ocs);
                size_t k = 0;

                if (!ocs) {
                    mdg_out_free(out);
                    return -1;
                }
                for (j = 0; j < r->occ_count && k < matched; j++) {
                    if (strcmp(r->occ[j].session->bare, items[i].jid) ==
                        0) {
                        ocs[k].session = r->occ[j].session;
                        ocs[k].role = r->occ[j].role;
                        copy_str(ocs[k].nick, sizeof ocs[k].nick,
                                 r->occ[j].nick);
                        k++;
                    }
                }
                for (j = 0; j < r->occ_count;) {
                    if (strcmp(r->occ[j].session->bare, items[i].jid) ==
                        0) {
                        occ_remove_at(r, j);
                    } else {
                        j++;
                    }
                }
                for (k = 0; k < matched; k++) {
                    if (admin_send_presence(
                            out, ocs[k].session->conn, r->bare, ocs[k].nick,
                            ocs[k].session->full, 1, XMP_AFF_OUTCAST,
                            XMP_ROLE_NONE,
                            jid_visible(&r->cfg, ocs[k].role)
                                ? ocs[k].session->full
                                : NULL,
                            actor,
                            items[i].has_reason ? items[i].reason : NULL,
                            code301, 1) != 0) {
                        free(ocs);
                        return -1;
                    }
                    for (j = 0; j < r->occ_count; j++) {
                        mdg_muc_occupant *o = &r->occ[j];

                        if (admin_send_presence(
                                out, o->session->conn, r->bare, ocs[k].nick,
                                o->session->full, 1, XMP_AFF_OUTCAST,
                                XMP_ROLE_NONE,
                                jid_visible(&r->cfg, o->role)
                                    ? ocs[k].session->full
                                    : NULL,
                                actor,
                                items[i].has_reason ? items[i].reason : NULL,
                                code301, 1) != 0) {
                            free(ocs);
                            return -1;
                        }
                    }
                }
                free(ocs);
            }
        } else {
            for (j = 0; j < r->occ_count; j++) {
                mdg_muc_occupant *o = &r->occ[j];
                xmp_affiliation old_aff = o->affiliation;
                xmp_role old_role = o->role;
                xmp_role new_role = role_for(&r->cfg, items[i].aff);
                size_t k;

                if (strcmp(o->session->bare, items[i].jid) != 0) {
                    continue;
                }
                o->affiliation = items[i].aff;
                o->role = new_role;
                if (old_aff == items[i].aff && old_role == new_role) {
                    continue;
                }
                for (k = 0; k < r->occ_count; k++) {
                    mdg_muc_occupant *recip = &r->occ[k];
                    const int code110[1] = { 110 };
                    int is_self = recip == o;
                    const char *jid = jid_visible(&r->cfg, recip->role)
                                          ? o->session->full
                                          : NULL;

                    if (admin_send_presence(
                            out, recip->session->conn, r->bare, o->nick,
                            recip->session->full, 0, o->affiliation,
                            o->role, jid, actor,
                            items[i].has_reason ? items[i].reason : NULL,
                            is_self ? code110 : NULL, is_self ? 1 : 0) !=
                        0) {
                        return -1;
                    }
                }
            }
        }
    }
    if (destroyed) {
        room_drop_index(m, room_find_index(m, r->bare));
    }
    return 0;
}

static int apply_aff_items(mdg_muc *m, mdg_muc_room *r,
                           const mdg_session *sender, const sp_node *root,
                           const muc_admin_item *items, size_t count,
                           const char *actor, int destroy, mdg_out *out)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_status st;

    xmp_error_clear(&err);
    st = muc_sync_write_begin(m->store, &tx, &err);
    if (st != XMP_OK || !tx) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc admin write begin failed (status %d)", (int)st);
        return admin_error(out, sender, root, r->bare, "wait",
                           "internal-server-error", "muc store failure");
    }
    xmp_error_clear(&err);
    if (mdg_muc_admin_aff_txn(tx, r->bare, items, count, destroy,
                              &err) != 0) {
        xmp_rollback(tx);
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc admin aff batch failed (status %d)",
                err.code ? (int)err.code : (int)XMP_UNAVAILABLE);
        return admin_error(out, sender, root, r->bare, "wait",
                           "internal-server-error", "muc store failure");
    }
    xmp_error_clear(&err);
    st = xmp_commit(tx, &err);
    if (st != XMP_OK) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc admin commit failed (status %d)", (int)st);
        return admin_error(out, sender, root, r->bare, "wait",
                           "internal-server-error", "muc store failure");
    }
    return apply_aff_items_after(m, r, sender, root, items, count, actor,
                                 destroy, 1, out);
}

typedef struct {
    mdg_muc_admin_item *items;
    size_t count;
    int kind_aff;
    int destroy;
    int has_actor;
    char actor[MDG_RESOURCE_MAX];
    xmp_affiliation actor_aff;
    xmp_role actor_role;
} mdg_admin_set_plan;

static int admin_plan_error(mdg_out *out, const mdg_session *sender,
                            const sp_node *root, const char *room,
                            const char *err_type, const char *cond,
                            const char *reason, mdg_muc_admin_item *items)
{
    int rc;

    free(items);
    rc = admin_error(out, sender, root, room, err_type, cond, reason);
    return rc == 0 ? 0 : -1;
}

static int admin_set_plan(mdg_muc *m, const mdg_session *sender,
                          const sp_node *root, mdg_muc_room *r,
                          const sp_node *query, mdg_admin_set_plan *plan,
                          mdg_out *out)
{
    size_t count = query->child_count;
    mdg_muc_admin_item *items = NULL;
    size_t i;
    int kind_aff;
    mdg_muc_occupant *self_occ = occ_find_session(r, sender);

    memset(plan, 0, sizeof *plan);
    if (query->attr_count != 0) {
        return admin_plan_error(out, sender, root, r->bare, "modify",
                                "bad-request", "admin query attrs", NULL);
    }
    if (count < 1 || count > MDG_MUC_ADMIN_ITEMS_MAX || !query->children) {
        return admin_plan_error(out, sender, root, r->bare, "modify",
                                "bad-request", "admin item count", NULL);
    }
    items = calloc(count, sizeof *items);
    if (!items) {
        mdg_out_free(out);
        return -1;
    }
    for (i = 0; i < count; i++) {
        if (parse_admin_item(&query->children[i], &items[i]) != 0) {
            return admin_plan_error(out, sender, root, r->bare, "modify",
                                    "bad-request", "malformed admin item",
                                    items);
        }
    }
    kind_aff = items[0].is_aff;
    for (i = 1; i < count; i++) {
        if (items[i].is_aff != kind_aff) {
            return admin_plan_error(out, sender, root, r->bare, "modify",
                                    "bad-request", "mixed admin items",
                                    items);
        }
    }
    if (self_occ) {
        copy_str(plan->actor, sizeof plan->actor, self_occ->nick);
        plan->has_actor = 1;
        plan->actor_aff = self_occ->affiliation;
        plan->actor_role = self_occ->role;
    }
    if (!kind_aff) {
        mdg_muc_occupant *req = self_occ;
        int req_rank;
        int has_kick = 0;

        if (!req || req->role != XMP_ROLE_MODERATOR) {
            return admin_plan_error(out, sender, root, r->bare, "auth",
                                    "forbidden", "not moderator", items);
        }
        req_rank = aff_rank(req->affiliation);
        for (i = 0; i < count; i++) {
            mdg_muc_occupant *t = occ_find_nick(r, items[i].nick);
            int t_rank;
            size_t k;

            if (!t) {
                return admin_plan_error(out, sender, root, r->bare,
                                        "cancel", "item-not-found",
                                        "no such occupant", items);
            }
            for (k = 0; k < i; k++) {
                if (strcmp(items[k].nick, items[i].nick) == 0) {
                    return admin_plan_error(out, sender, root, r->bare,
                                            "modify", "bad-request",
                                            "duplicate target", items);
                }
            }
            t_rank = aff_rank(t->affiliation);
            if (req_rank < t_rank) {
                return admin_plan_error(out, sender, root, r->bare, "cancel",
                                        "not-allowed", "target affiliation",
                                        items);
            }
            if ((t->role == XMP_ROLE_MODERATOR ||
                 items[i].role == XMP_ROLE_MODERATOR) &&
                req_rank < 2) {
                return admin_plan_error(out, sender, root, r->bare, "auth",
                                        "forbidden",
                                        "moderator role change", items);
            }
            if (t_rank >= 2 && items[i].role != XMP_ROLE_MODERATOR &&
                req_rank < 3) {
                return admin_plan_error(out, sender, root, r->bare, "cancel",
                                        "not-allowed", "admin/owner role",
                                        items);
            }
            if (items[i].role == XMP_ROLE_NONE && t == req) {
                return admin_plan_error(out, sender, root, r->bare,
                                        "cancel", "conflict", "self kick",
                                        items);
            }
            if (items[i].role == XMP_ROLE_NONE) {
                has_kick = 1;
            }
        }
        if (has_kick && !r->cfg.persistent) {
            size_t kicked = 0;

            for (i = 0; i < count; i++) {
                if (items[i].role == XMP_ROLE_NONE) {
                    kicked++;
                }
            }
            if (kicked >= r->occ_count) {
                plan->destroy = 1;
            }
        }
    } else {
        xmp_affiliation_list alist;
        xmp_affiliation req_aff;
        int req_rank;
        size_t owners = 0;
        size_t owners_after;

        if (store_aff_list(m, r->bare, &alist) != 0) {
            return admin_plan_error(out, sender, root, r->bare, "wait",
                                    "internal-server-error",
                                    "muc store failure", items);
        }
        for (i = 0; i < alist.count; i++) {
            if (alist.items[i].affiliation == XMP_AFF_OWNER) {
                owners++;
            }
        }
        req_aff = list_lookup(&alist, sender->bare);
        req_rank = aff_rank(req_aff);
        if (req_rank < 2) {
            xmp_affiliation_list_free(&alist);
            return admin_plan_error(out, sender, root, r->bare, "auth",
                                    "forbidden", "not admin", items);
        }
        owners_after = owners;
        for (i = 0; i < count; i++) {
            xmp_affiliation cur = list_lookup(&alist, items[i].jid);
            size_t k;

            for (k = 0; k < i; k++) {
                if (strcmp(items[k].jid, items[i].jid) == 0) {
                    xmp_affiliation_list_free(&alist);
                    return admin_plan_error(out, sender, root, r->bare,
                                            "modify", "bad-request",
                                            "duplicate target", items);
                }
            }
            if ((items[i].aff == XMP_AFF_ADMIN ||
                 items[i].aff == XMP_AFF_OWNER) &&
                req_rank < 3) {
                xmp_affiliation_list_free(&alist);
                return admin_plan_error(out, sender, root, r->bare, "auth",
                                        "forbidden", "owner only", items);
            }
            if (req_rank < 3 && aff_rank(cur) >= 2) {
                xmp_affiliation_list_free(&alist);
                return admin_plan_error(out, sender, root, r->bare, "cancel",
                                        "not-allowed", "admin/owner target",
                                        items);
            }
            if (items[i].aff == XMP_AFF_OUTCAST &&
                strcmp(items[i].jid, sender->bare) == 0) {
                xmp_affiliation_list_free(&alist);
                return admin_plan_error(out, sender, root, r->bare, "cancel",
                                        "conflict", "self ban", items);
            }
            if (cur == XMP_AFF_OWNER && items[i].aff != XMP_AFF_OWNER &&
                strcmp(items[i].jid, sender->bare) == 0 && owners <= 1) {
                xmp_affiliation_list_free(&alist);
                return admin_plan_error(out, sender, root, r->bare, "cancel",
                                        "conflict", "last owner", items);
            }
            if (cur == XMP_AFF_OWNER && items[i].aff != XMP_AFF_OWNER) {
                owners_after--;
            } else if (cur != XMP_AFF_OWNER &&
                       items[i].aff == XMP_AFF_OWNER) {
                owners_after++;
            }
        }
        if (owners_after < 1) {
            xmp_affiliation_list_free(&alist);
            return admin_plan_error(out, sender, root, r->bare, "cancel",
                                    "conflict", "last owner", items);
        }
        xmp_affiliation_list_free(&alist);
        if (!r->cfg.persistent) {
            size_t outcast_occ = 0;

            for (i = 0; i < r->occ_count; i++) {
                size_t j;

                for (j = 0; j < count; j++) {
                    if (items[j].aff == XMP_AFF_OUTCAST &&
                        strcmp(items[j].jid,
                               r->occ[i].session->bare) == 0) {
                        outcast_occ++;
                        break;
                    }
                }
            }
            if (outcast_occ >= r->occ_count) {
                plan->destroy = 1;
            }
        }
    }
    plan->items = items;
    plan->count = count;
    plan->kind_aff = kind_aff;
    return 1;
}

static int handle_admin_set(mdg_muc *m, const mdg_session *sender,
                            const sp_node *root, mdg_muc_room *r,
                            const sp_node *query, mdg_out *out)
{
    mdg_admin_set_plan plan;
    int pr;
    int rc;
    const char *actor;

    pr = admin_set_plan(m, sender, root, r, query, &plan, out);
    if (pr < 0) {
        return -1;
    }
    if (pr == 0) {
        return 0;
    }
    actor = plan.has_actor ? plan.actor : NULL;
    if (!plan.kind_aff) {
        if (plan.destroy && store_destroy_room(m, r->bare) != 0) {
            free(plan.items);
            return admin_error(out, sender, root, r->bare, "wait",
                               "internal-server-error", "muc store failure");
        }
        rc = apply_role_items_after(m, r, sender, root, plan.items,
                                    plan.count, actor, plan.destroy, 1, out);
    } else {
        rc = apply_aff_items(m, r, sender, root, plan.items, plan.count,
                             actor, plan.destroy, out);
    }
    free(plan.items);
    return rc;
}

static int handle_admin_iq(mdg_muc *m, const mdg_session *sender,
                           const sp_node *root, const char *room_bare,
                           const sp_node *query, mdg_out *out)
{
    mdg_muc_room *r = room_find(m, room_bare);
    const char *type = mdg_sp_attr(root, "type");

    if (!r || r->state != XMP_ROOM_ACTIVE) {
        if (iq_reject(out, sender, root, room_bare, "cancel",
                      "item-not-found", "no active room") != 0) {
            mdg_out_free(out);
            return -1;
        }
        return 0;
    }
    if (type && strcmp(type, "get") == 0) {
        return handle_admin_get(m, sender, root, r, query, out);
    }
    return handle_admin_set(m, sender, root, r, query, out);
}

static void fill_cfg_request_common(mdg_muc_cfg_request *req,
                                    uint8_t subop, const mdg_muc_room *r,
                                    const mdg_session *sender,
                                    const mdg_muc_occupant *occ)
{
    memset(req, 0, sizeof *req);
    req->subop = subop;
    copy_str(req->room, sizeof req->room, r->bare);
    copy_str(req->archive, sizeof req->archive,
             r->archive ? r->archive : "");
    req->room_gen = r->gen;
    copy_str(req->actor_bare, sizeof req->actor_bare, sender->bare);
    copy_str(req->actor_full, sizeof req->actor_full, sender->full);
    if (occ) {
        copy_str(req->actor_nick, sizeof req->actor_nick, occ->nick);
        req->actor_aff = occ->affiliation;
        req->actor_role = occ->role;
    } else {
        req->actor_aff = XMP_AFF_NONE;
        req->actor_role = XMP_ROLE_NONE;
    }
    req->cfg = r->cfg;
}

int mdg_muc_cfg_prepare_iq(mdg_muc *m, const mdg_session *sender,
                           const sp_node *root, mdg_muc_cfg_request *req,
                           mdg_out *sync_out)
{
    mdg_jid to;
    const char *to_attr;
    const char *type_s;
    const char *err_type = NULL;
    const char *cond = NULL;
    const sp_node *child;
    sg_node *clone = NULL;
    int fits;
    mdg_muc_room *r;
    mdg_muc_occupant *self;

    if (!m || !sender || !root || !req)
        return -1;
    memset(req, 0, sizeof *req);
    if (!m->enabled)
        return 0;
    if (!root->ns || strcmp(root->ns, "jabber:client") != 0 ||
        !root->local || strcmp(root->local, "iq") != 0)
        return 0;
    to_attr = mdg_sp_attr(root, "to");
    if (!to_attr || mdg_jid_parse(to_attr, &to) != MDG_JID_OK ||
        !mdg_domain_equal(to.domain, m->muc_domain))
        return 0;
    type_s = mdg_sp_attr(root, "type");
    if (type_s &&
        (strcmp(type_s, "result") == 0 || strcmp(type_s, "error") == 0))
        return 0;
    if (!check_sender_from(root, sender, &err_type, &cond))
        return 0;
    if (!iq_attr_id(root))
        return 0;
    if (!type_s ||
        (strcmp(type_s, "get") != 0 && strcmp(type_s, "set") != 0))
        return 0;
    if (to.has_resource ||
        (!to.has_localpart && !mdg_disco_is_query(root)))
        return 0;
    if (mdg_sg_from_sp(root, NULL, &clone) != MDG_SG_OK || !clone) {
        mdg_sg_free(clone);
        return 0;
    }
    fits = mdg_sg_measure(clone, MDG_MUC_XML_MAX);
    mdg_sg_free(clone);
    if (fits != 1)
        return 0;
    if (mdg_disco_is_query(root))
        return 0;
    if (root->child_count != 1 || !root->children)
        return 0;
    child = &root->children[0];
    if (child->ns && strcmp(child->ns, MDG_MUC_OWNER_NS) == 0 &&
        child->local && strcmp(child->local, "query") == 0) {
        const sp_node *op;

        if (!to.has_localpart)
            return 0;
        r = room_find(m, to.bare);
        if (!r)
            return 0;
        if (child->attr_count != 0)
            return 0;
        if (owner_check(m, r, sender) != 1)
            return 0;
        if (strcmp(type_s, "get") == 0)
            return 0;
        if (child->child_count != 1 || !child->children)
            return 0;
        op = &child->children[0];
        self = occ_find_session(r, sender);
        if (op->ns && strcmp(op->ns, MDG_MUC_DATA_NS) == 0 &&
            op->local && strcmp(op->local, "x") == 0) {
            const char *x_type = mdg_sp_attr(op, "type");
            size_t i;
            int only_type_attr = 1;

            if (!x_type)
                return 0;
            for (i = 0; i < op->attr_count; i++) {
                const sp_attr *a = &op->attrs[i];
                const char *ans = a->ns ? a->ns : "";

                if (ans[0] != '\0' || !a->local ||
                    strcmp(a->local, "type") != 0) {
                    only_type_attr = 0;
                }
            }
            if (!only_type_attr)
                return 0;
            if (strcmp(x_type, "cancel") == 0) {
                if (op->child_count != 0)
                    return 0;
                if (r->state != XMP_ROOM_LOCKED)
                    return 0;
                fill_cfg_request_common(req, MDG_MUC_SUB_CANCEL_DESTROY, r,
                                        sender, self);
                req->send_self = 1;
                return 1;
            }
            if (strcmp(x_type, "submit") != 0)
                return 0;
            {
                int was_locked = r->state == XMP_ROOM_LOCKED;
                muc_config cfg;

                if (parse_config_form(op, was_locked, &cfg) != 0)
                    return 0;
                if (was_locked) {
                    fill_cfg_request_common(req, MDG_MUC_SUB_ACTIVATE, r,
                                            sender, self);
                    req->cfg = cfg;
                    req->destroy = 0;
                    req->had_occupants = r->occ_count > 0 ? 1 : 0;
                    return 1;
                }
                {
                    size_t k;
                    int all_none = 1;
                    int destroy;

                    for (k = 0; k < r->occ_count; k++) {
                        if (r->occ[k].affiliation != XMP_AFF_NONE) {
                            all_none = 0;
                            break;
                        }
                    }
                    destroy = !cfg.persistent &&
                              (r->occ_count == 0 ||
                               (cfg.membersonly && all_none));
                    fill_cfg_request_common(req, MDG_MUC_SUB_RECONFIGURE,
                                            r, sender, self);
                    req->cfg = cfg;
                    req->destroy = destroy;
                    req->had_occupants = r->occ_count > 0 ? 1 : 0;
                    return 1;
                }
            }
        }
        if (op->ns && strcmp(op->ns, MDG_MUC_OWNER_NS) == 0 &&
            op->local && strcmp(op->local, "destroy") == 0) {
            char alt[MDG_JID_MAX];
            char reason[MDG_MUC_TEXT_MAX + 1];
            int has_alt = 0;
            int has_reason = 0;

            if (parse_owner_destroy_node(op, alt, sizeof alt, &has_alt,
                                         reason, sizeof reason,
                                         &has_reason) != 0)
                return 0;
            fill_cfg_request_common(req, MDG_MUC_SUB_OWNER_DESTROY, r,
                                    sender, self);
            req->destroy = 1;
            req->has_destroy_alt = has_alt;
            if (has_alt)
                copy_str(req->destroy_alt, sizeof req->destroy_alt, alt);
            req->has_destroy_reason = has_reason;
            if (has_reason) {
                copy_str(req->destroy_reason, sizeof req->destroy_reason,
                         reason);
            }
            return 1;
        }
        return 0;
    }
    if (child->ns && strcmp(child->ns, MDG_MUC_ADMIN_NS) == 0 &&
        child->local && strcmp(child->local, "query") == 0) {
        mdg_admin_set_plan plan;
        int pr;

        if (strcmp(type_s, "get") == 0)
            return 0;
        r = room_find(m, to.bare);
        if (!r || r->state != XMP_ROOM_ACTIVE) {
            if (iq_reject(sync_out, sender, root, to.bare, "cancel",
                          "item-not-found", "no active room") != 0)
                return -1;
            return 2;
        }
        memset(&plan, 0, sizeof plan);
        pr = admin_set_plan(m, sender, root, r, child, &plan, sync_out);
        if (pr < 0)
            return -1;
        if (pr == 0)
            return 2;
        self = occ_find_session(r, sender);
        fill_cfg_request_common(
            req, plan.kind_aff ? MDG_MUC_SUB_ADMIN_AFF
                               : MDG_MUC_SUB_ADMIN_ROLE,
            r, sender, self);
        if (plan.has_actor) {
            copy_str(req->actor_nick, sizeof req->actor_nick, plan.actor);
            req->actor_aff = plan.actor_aff;
            req->actor_role = plan.actor_role;
        }
        req->destroy = plan.destroy;
        req->had_occupants = r->occ_count > 0 ? 1 : 0;
        req->item_count = (uint32_t)plan.count;
        req->items = plan.items;
        return 1;
    }
    return 0;
}

int mdg_muc_cfg_apply_async(mdg_muc *m, const mdg_muc_cfg_request *req,
                            const mdg_muc_cfg_response *resp,
                            const mdg_session *initiator,
                            const sp_node *root, int reply_allowed,
                            mdg_out *out)
{
    mdg_muc_room *r;
    const char *actor;

    if (!m || !req || !resp || !initiator || !root || !out)
        return -1;
    r = room_find(m, req->room);
    if (!r || r->gen != req->room_gen)
        return 0;
    actor = req->actor_nick[0] != '\0' ? req->actor_nick : NULL;
    switch ((mdg_muc_subop)req->subop) {
    case MDG_MUC_SUB_ACTIVATE:
        if (apply_activate_after(r, initiator, root, &resp->cfg,
                                 reply_allowed, out) != 0)
            return -1;
        return 1;
    case MDG_MUC_SUB_RECONFIGURE:
        if (apply_reconfigure_after(m, r, initiator, root, &resp->cfg,
                                    resp->destroyed, reply_allowed,
                                    out) != 0)
            return -1;
        return 1;
    case MDG_MUC_SUB_OWNER_DESTROY:
        if (apply_owner_destroy_after(
                m, r, initiator, root,
                req->has_destroy_alt ? req->destroy_alt : NULL,
                req->has_destroy_reason ? req->destroy_reason : NULL,
                reply_allowed, out) != 0)
            return -1;
        return 1;
    case MDG_MUC_SUB_CANCEL_DESTROY:
        if (apply_cancel_destroy_after(m, r, initiator, root,
                                       req->actor_nick, reply_allowed,
                                       out) != 0)
            return -1;
        return 1;
    case MDG_MUC_SUB_ADMIN_AFF:
        if (apply_aff_items_after(m, r, initiator, root, req->items,
                                  req->item_count, actor, resp->destroyed,
                                  reply_allowed, out) != 0)
            return -1;
        return 1;
    case MDG_MUC_SUB_ADMIN_ROLE:
        if (apply_role_items_after(m, r, initiator, root, req->items,
                                   req->item_count, actor, resp->destroyed,
                                   reply_allowed, out) != 0)
            return -1;
        return 1;
    default:
        return -1;
    }
}

int mdg_muc_prepare_presence(mdg_muc *m, const mdg_session *sender,
                             const sp_node *root,
                             mdg_muc_presence_plan *out, mdg_out *sync_out)
{
    mdg_jid to;
    const char *to_attr;
    const char *type;
    const char *err_type = NULL;
    const char *cond = NULL;
    sg_node *clone = NULL;
    int fits;
    size_t i;
    size_t x_count = 0;
    const sp_node *x = NULL;

    if (!m || !sender || !root || !out || !sync_out)
        return -1;
    memset(out, 0, sizeof *out);
    out->kind = MDG_MUC_PLAN_SYNC;
    if (!m->enabled)
        return 0;
    if (!root->local || strcmp(root->local, "presence") != 0)
        return 0;
    to_attr = mdg_sp_attr(root, "to");
    if (!to_attr || mdg_jid_parse(to_attr, &to) != MDG_JID_OK ||
        !mdg_domain_equal(to.domain, m->muc_domain))
        return 0;
    type = mdg_sp_attr(root, "type");
    if (!check_sender_from(root, sender, &err_type, &cond))
        return 0;
    if (type && strcmp(type, "error") == 0)
        return 0;
    if (!to.has_localpart)
        return 0;
    if (type && strcmp(type, "unavailable") != 0 && type[0] != '\0' &&
        strcmp(type, "subscribe") != 0 && strcmp(type, "subscribed") != 0 &&
        strcmp(type, "unsubscribe") != 0 &&
        strcmp(type, "unsubscribed") != 0 && strcmp(type, "probe") != 0)
        return 0;
    if (type && (strcmp(type, "subscribe") == 0 ||
                 strcmp(type, "subscribed") == 0 ||
                 strcmp(type, "unsubscribe") == 0 ||
                 strcmp(type, "unsubscribed") == 0 ||
                 strcmp(type, "probe") == 0))
        return 0;
    if (mdg_sg_from_sp(root, NULL, &clone) != MDG_SG_OK || !clone) {
        mdg_sg_free(clone);
        return 0;
    }
    fits = mdg_sg_measure(clone, MDG_MUC_XML_MAX);
    mdg_sg_free(clone);
    if (fits != 1)
        return 0;
    if (type && strcmp(type, "unavailable") == 0) {
        mdg_muc_room *r = room_find(m, to.bare);
        mdg_muc_occupant *occ = NULL;

        if (!r)
            return 0;
        for (i = 0; i < r->occ_count; i++) {
            if (r->occ[i].session == sender) {
                occ = &r->occ[i];
                break;
            }
        }
        if (!occ)
            return 0;
        if (r->state == XMP_ROOM_LOCKED) {
            out->kind = MDG_MUC_PLAN_LEAVE_LOCKED;
        } else if (r->occ_count == 1 && !r->cfg.persistent) {
            out->kind = MDG_MUC_PLAN_LEAVE_EMPTY;
        } else {
            return 0;
        }
        copy_str(out->room, sizeof out->room, r->bare);
        copy_str(out->to_full, sizeof out->to_full, to.full);
        copy_str(out->to_bare, sizeof out->to_bare, to.bare);
        copy_str(out->nick, sizeof out->nick, occ->nick);
        out->has_root = iq_attr_id(root) != NULL;
        if (out->has_root)
            copy_str(out->root_id, sizeof out->root_id, iq_attr_id(root));
        copy_str(out->archive, sizeof out->archive,
                 r->archive ? r->archive : "");
        out->room_gen = r->gen;
        out->actor_aff = occ->affiliation;
        out->actor_role = occ->role;
        out->cfg = r->cfg;
        out->send_self = 1;
        return 1;
    }
    for (i = 0; i < root->child_count; i++) {
        const sp_node *c = &root->children[i];

        if (c->ns && strcmp(c->ns, MDG_MUC_NS) == 0 && c->local &&
            strcmp(c->local, "x") == 0) {
            x_count++;
            x = c;
        }
    }
    if (x_count != 1 || !x || !to.has_resource ||
        !nick_valid(to.resource))
        return 0;
    if (x->attr_count > 0)
        return 0;
    for (i = 0; i < x->child_count; i++) {
        const sp_node *c = &x->children[i];

        if (!(c->ns && strcmp(c->ns, MDG_MUC_NS) == 0 && c->local &&
              strcmp(c->local, "history") == 0) ||
            c->child_count != 0)
            return 0;
    }
    {
        mdg_muc_room *r = room_find(m, to.bare);

        out->kind = MDG_MUC_PLAN_JOIN_CREATE;
        copy_str(out->room, sizeof out->room, to.bare);
        copy_str(out->to_full, sizeof out->to_full, to.full);
        copy_str(out->to_bare, sizeof out->to_bare, to.bare);
        copy_str(out->nick, sizeof out->nick, to.resource);
        out->has_root = iq_attr_id(root) != NULL;
        if (out->has_root)
            copy_str(out->root_id, sizeof out->root_id, iq_attr_id(root));
        if (r) {
            copy_str(out->archive, sizeof out->archive,
                     r->archive ? r->archive : "");
            out->room_gen = r->gen;
            out->cfg = r->cfg;
        } else {
            config_defaults(&out->cfg);
            out->archive[0] = '\0';
            out->room_gen = 0;
        }
        out->actor_aff = XMP_AFF_NONE;
        out->actor_role = XMP_ROLE_NONE;
        out->now_ms = (int64_t)xp_wall_ms();
        out->lock_timeout_ms = (int64_t)muc_lock_timeout_ms();
        out->send_self = 0;
        return 1;
    }
}

static void join_address(const mdg_muc_cfg_request *req, char *out,
                         size_t cap)
{
    if (out && cap)
        snprintf(out, cap, "%s/%s", req->room, req->actor_nick);
}

int mdg_muc_join_apply_async(mdg_muc *m, const mdg_muc_cfg_request *req,
                             const mdg_muc_cfg_response *resp,
                             const mdg_session *live,
                             const mdg_session *snapshot,
                             const sp_node *root, mdg_out *out)
{
    char addr[MDG_JID_MAX + MDG_RESOURCE_MAX + 4];
    const char *id_attr;
    mdg_muc_room *r;
    mdg_muc_occupant *existing;
    mdg_muc_occupant *self;
    muc_config cfg;
    xmp_affiliation aff;
    const int create_codes[2] = { 110, 201 };

    if (!m || !req || !resp || !snapshot || !root || !out)
        return -1;
    join_address(req, addr, sizeof addr);
    id_attr = mdg_sp_attr(root, "id");
    if (id_attr && id_attr[0] == '\0')
        id_attr = NULL;
    if (resp->created) {
        char from[MDG_JID_MAX + 4];
        muc_presence_spec sp;

        if (resp->room.jid[0] == '\0')
            return -1;
        if (room_find(m, req->room))
            return 0;
        if (!live)
            return 2;
        r = room_add_dto(m, &resp->room);
        if (!r) {
            if (presence_fail(out, snapshot, root, addr, "wait",
                              "internal-server-error",
                              "muc room allocation failed") != 0)
                return -1;
            return 1;
        }
        if (occ_add(r, live, req->actor_nick, XMP_ROLE_MODERATOR,
                    XMP_AFF_OWNER) != 0) {
            rooms_truncate(m, m->room_count - 1);
            if (presence_fail(out, snapshot, root, addr, "wait",
                              "internal-server-error",
                              "muc occupant allocation failed") != 0)
                return -1;
            return 1;
        }
        memset(&sp, 0, sizeof sp);
        if (build_from_jid(from, sizeof from, r->bare,
                           req->actor_nick) != 0)
            return -1;
        sp.from = from;
        sp.to = snapshot->full;
        sp.id = id_attr;
        sp.aff = XMP_AFF_OWNER;
        sp.role = XMP_ROLE_MODERATOR;
        sp.jid = snapshot->full;
        sp.codes = create_codes;
        sp.code_count = 2;
        if (out_add_presence(out, snapshot->conn, &sp) != 0)
            return -1;
        mdg_log(MDG_LOG_DEBUG, MDG_MUC_COMPONENT, "created room %s", r->bare);
        return 1;
    }
    if (req->room_gen != 0) {
        r = room_find(m, req->room);
        if (!r || r->gen != req->room_gen)
            return 0;
    } else {
        r = room_find(m, req->room);
        if (r)
            return 0;
        if (resp->room.state == XMP_ROOM_LOCKED) {
            if (presence_fail(out, snapshot, root, addr, "cancel",
                              "item-not-found", "room is locked") != 0)
                return -1;
            return 1;
        }
        r = room_add_dto(m, &resp->room);
        if (!r) {
            if (presence_fail(out, snapshot, root, addr, "wait",
                              "internal-server-error",
                              "muc room allocation failed") != 0)
                return -1;
            return 1;
        }
    }
    cfg = resp->room.cfg;
    aff = resp->room.owner_aff;
    if (resp->room.state == XMP_ROOM_LOCKED ||
        r->state == XMP_ROOM_LOCKED) {
        const int code110[1] = { 110 };
        char from[MDG_JID_MAX + 4];
        muc_presence_spec sp;

        self = live ? occ_find_session(r, live) : NULL;
        if (!self) {
            if (presence_fail(out, snapshot, root, addr, "cancel",
                              "item-not-found", "room is locked") != 0)
                return -1;
            return 1;
        }
        memset(&sp, 0, sizeof sp);
        if (build_from_jid(from, sizeof from, r->bare, self->nick) != 0)
            return -1;
        sp.from = from;
        sp.to = snapshot->full;
        sp.id = id_attr;
        sp.aff = self->affiliation;
        sp.role = self->role;
        sp.jid = snapshot->full;
        sp.codes = code110;
        sp.code_count = 1;
        if (out_add_presence(out, snapshot->conn, &sp) != 0)
            return -1;
        return 1;
    }
    if (!live)
        return 1;
    existing = occ_find_session(r, live);
    if (existing) {
        size_t i;
        const int self_codes[2] = { 110, 100 };
        const int self_code_only[1] = { 110 };

        for (i = 0; i < r->occ_count; i++) {
            mdg_muc_occupant *o = &r->occ[i];
            char from[MDG_JID_MAX + 4];
            muc_presence_spec sp;

            if (o == existing)
                continue;
            memset(&sp, 0, sizeof sp);
            if (build_from_jid(from, sizeof from, r->bare, o->nick) != 0)
                return -1;
            sp.from = from;
            sp.to = snapshot->full;
            sp.aff = o->affiliation;
            sp.role = o->role;
            sp.jid = jid_visible(&r->cfg, existing->role)
                         ? o->session->full
                         : NULL;
            if (out_add_presence(out, snapshot->conn, &sp) != 0)
                return -1;
        }
        {
            char from[MDG_JID_MAX + 4];
            muc_presence_spec sp;

            memset(&sp, 0, sizeof sp);
            if (build_from_jid(from, sizeof from, r->bare,
                               existing->nick) != 0)
                return -1;
            sp.from = from;
            sp.to = snapshot->full;
            sp.aff = existing->affiliation;
            sp.role = existing->role;
            sp.jid = jid_visible(&r->cfg, existing->role)
                         ? snapshot->full
                         : NULL;
            sp.codes = r->cfg.whois_anyone ? self_codes : self_code_only;
            sp.code_count = r->cfg.whois_anyone ? 2 : 1;
            if (out_add_presence(out, snapshot->conn, &sp) != 0)
                return -1;
        }
        {
            sg_node *subj = build_subject_message(r, snapshot->full);

            if (!subj || mdg_out_add(out, snapshot->conn, subj) != 0) {
                mdg_sg_free(subj);
                return -1;
            }
        }
        return 1;
    }
    if (aff == XMP_AFF_OUTCAST) {
        if (presence_fail(out, snapshot, root, addr, "auth", "forbidden",
                          "banned from room") != 0)
            return -1;
        return 1;
    }
    if (cfg.membersonly && aff != XMP_AFF_MEMBER && aff != XMP_AFF_ADMIN &&
        aff != XMP_AFF_OWNER) {
        if (presence_fail(out, snapshot, root, addr, "auth",
                          "registration-required",
                          "members-only room") != 0)
            return -1;
        return 1;
    }
    if (resp->outcome == MDG_MUC_OP_RESERVED_NICK_REQUIRED) {
        if (presence_fail(out, snapshot, root, addr, "cancel",
                          "not-acceptable",
                          "reserved nickname required") != 0)
            return -1;
        return 1;
    }
    if (resp->outcome == MDG_MUC_OP_NICK_RESERVED) {
        if (presence_fail(out, snapshot, root, addr, "cancel", "conflict",
                          "nickname reserved") != 0)
            return -1;
        return 1;
    }
    if (resp->outcome != MDG_MUC_OP_OK) {
        if (presence_fail(out, snapshot, root, addr, "wait",
                          "internal-server-error", "muc store failure") != 0)
            return -1;
        return 1;
    }
    if (occ_find_nick(r, req->actor_nick)) {
        if (presence_fail(out, snapshot, root, addr, "cancel", "conflict",
                          "nickname in use") != 0)
            return -1;
        return 1;
    }
    if ((r->occ_count >= r->cfg.maxusers && aff != XMP_AFF_OWNER &&
         aff != XMP_AFF_ADMIN) ||
        r->occ_count >= MDG_MUC_MAX_OCCUPANTS) {
        if (presence_fail(out, snapshot, root, addr, "wait",
                          "service-unavailable", "room full") != 0)
            return -1;
        return 1;
    }
    {
        size_t i;
        size_t old_count = r->occ_count;
        xmp_role new_role = role_for(&r->cfg, aff);
        const int self_codes[2] = { 110, 100 };
        const int self_code_only[1] = { 110 };

        if (occ_add(r, live, req->actor_nick, new_role, aff) != 0) {
            if (presence_fail(out, snapshot, root, addr, "wait",
                              "internal-server-error",
                              "muc occupant allocation failed") != 0)
                return -1;
            return 1;
        }
        self = &r->occ[old_count];
        for (i = 0; i < old_count; i++) {
            mdg_muc_occupant *o = &r->occ[i];
            char from[MDG_JID_MAX + 4];
            muc_presence_spec sp;

            memset(&sp, 0, sizeof sp);
            if (build_from_jid(from, sizeof from, r->bare, o->nick) != 0)
                return -1;
            sp.from = from;
            sp.to = snapshot->full;
            sp.aff = o->affiliation;
            sp.role = o->role;
            sp.jid = jid_visible(&r->cfg, new_role) ? o->session->full
                                                    : NULL;
            if (out_add_presence(out, snapshot->conn, &sp) != 0)
                return -1;
        }
        {
            char from[MDG_JID_MAX + 4];
            muc_presence_spec sp;

            memset(&sp, 0, sizeof sp);
            if (build_from_jid(from, sizeof from, r->bare,
                               req->actor_nick) != 0)
                return -1;
            sp.from = from;
            sp.to = snapshot->full;
            sp.aff = self->affiliation;
            sp.role = self->role;
            sp.jid = jid_visible(&r->cfg, new_role) ? snapshot->full : NULL;
            sp.codes = r->cfg.whois_anyone ? self_codes : self_code_only;
            sp.code_count = r->cfg.whois_anyone ? 2 : 1;
            if (out_add_presence(out, snapshot->conn, &sp) != 0)
                return -1;
        }
        for (i = 0; i < old_count; i++) {
            mdg_muc_occupant *o = &r->occ[i];
            char from[MDG_JID_MAX + 4];
            muc_presence_spec sp;

            memset(&sp, 0, sizeof sp);
            if (build_from_jid(from, sizeof from, r->bare,
                               req->actor_nick) != 0)
                return -1;
            sp.from = from;
            sp.to = o->session->full;
            sp.aff = self->affiliation;
            sp.role = self->role;
            sp.jid = jid_visible(&r->cfg, o->role) ? snapshot->full : NULL;
            if (out_add_presence(out, o->session->conn, &sp) != 0)
                return -1;
        }
        {
            sg_node *subj = build_subject_message(r, snapshot->full);

            if (!subj || mdg_out_add(out, snapshot->conn, subj) != 0) {
                mdg_sg_free(subj);
                return -1;
            }
        }
        mdg_log(MDG_LOG_DEBUG, MDG_MUC_COMPONENT, "%s joined room %s as %s",
                snapshot->full, r->bare, req->actor_nick);
        return 1;
    }
}

int mdg_muc_leave_locked_apply_async(mdg_muc *m,
                                     const mdg_muc_cfg_request *req,
                                     const mdg_muc_cfg_response *resp,
                                     const mdg_session *snapshot,
                                     int reply_allowed, mdg_out *out)
{
    mdg_muc_room *r;

    (void)resp;
    if (!m || !req || !resp || !snapshot || !out)
        return -1;
    r = room_find(m, req->room);
    if (!r || r->gen != req->room_gen)
        return 0;
    if (reply_allowed) {
        char from[MDG_JID_MAX + 4];
        muc_presence_spec sp;

        if (build_from_jid(from, sizeof from, r->bare,
                           req->actor_nick) != 0)
            return -1;
        memset(&sp, 0, sizeof sp);
        sp.from = from;
        sp.to = snapshot->full;
        sp.unavailable = 1;
        sp.aff = XMP_AFF_NONE;
        sp.role = XMP_ROLE_NONE;
        sp.destroy = 1;
        if (snapshot->conn &&
            out_add_presence(out, snapshot->conn, &sp) != 0)
            return -1;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_MUC_COMPONENT, "destroyed locked room %s",
            r->bare);
    room_drop_index(m, room_find_index(m, r->bare));
    return 1;
}

int mdg_muc_leave_empty_apply_async(
    mdg_muc *m, const mdg_muc_leave_bg_request *req,
    const mdg_muc_leave_bg_response *resp, const mdg_session *live,
    const mdg_session *snapshot, mdg_out *out)
{
    mdg_muc_room *r;
    size_t idx = SIZE_MAX;
    size_t i;
    char nick[MDG_RESOURCE_MAX];
    char from[MDG_JID_MAX + 4];
    xmp_affiliation aff;
    xmp_role role;

    (void)resp;
    if (!m || !req || !resp || !snapshot || !out)
        return -1;
    r = room_find(m, req->room);
    if (!r || r->gen != req->room_gen)
        return 0;
    for (i = 0; i < r->occ_count; i++) {
        if (live && r->occ[i].session == live) {
            idx = i;
            break;
        }
        if (!live && r->occ[i].session &&
            strcmp(r->occ[i].session->full, req->leaver_full) == 0) {
            idx = i;
            break;
        }
    }
    if (idx == SIZE_MAX)
        return 1;
    copy_str(nick, sizeof nick, r->occ[idx].nick);
    aff = r->occ[idx].affiliation;
    role = r->occ[idx].role;
    occ_remove_at(r, idx);
    if (build_from_jid(from, sizeof from, r->bare, nick) != 0)
        return -1;
    if (req->send_self) {
        const int code110[1] = { 110 };
        muc_presence_spec sp;

        memset(&sp, 0, sizeof sp);
        sp.from = from;
        sp.to = snapshot->full;
        sp.unavailable = 1;
        sp.aff = aff;
        sp.role = XMP_ROLE_NONE;
        sp.jid = jid_visible(&r->cfg, role) ? snapshot->full : NULL;
        sp.codes = code110;
        sp.code_count = 1;
        if (snapshot->conn &&
            out_add_presence(out, snapshot->conn, &sp) != 0)
            return -1;
    }
    for (i = 0; i < r->occ_count; i++) {
        mdg_muc_occupant *o = &r->occ[i];
        muc_presence_spec sp;

        memset(&sp, 0, sizeof sp);
        sp.from = from;
        sp.to = o->session->full;
        sp.unavailable = 1;
        sp.aff = aff;
        sp.role = XMP_ROLE_NONE;
        sp.jid = jid_visible(&r->cfg, o->role) ? snapshot->full : NULL;
        if (out_add_presence(out, o->session->conn, &sp) != 0)
            return -1;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_MUC_COMPONENT, "%s left room %s as %s",
            snapshot->full, r->bare, nick);
    if (r->occ_count == 0 && !r->cfg.persistent)
        room_drop_index(m, room_find_index(m, r->bare));
    return 1;
}

int mdg_muc_leave_bg_apply_async(mdg_muc *m,
                                 const mdg_muc_leave_bg_request *req,
                                 const mdg_muc_leave_bg_response *resp,
                                 const mdg_session *live,
                                 const mdg_session *snapshot, mdg_out *out)
{
    mdg_muc_room *r;
    size_t idx = SIZE_MAX;
    size_t i;
    char nick[MDG_RESOURCE_MAX];
    char from[MDG_JID_MAX + 4];
    xmp_affiliation aff;
    xmp_role role;
    int locked;

    (void)resp;
    if (!m || !req || !resp || !snapshot || !out)
        return -1;
    r = room_find(m, req->room);
    if (!r || r->gen != req->room_gen)
        return 0;
    for (i = 0; i < r->occ_count; i++) {
        if (live && r->occ[i].session == live) {
            idx = i;
            break;
        }
        if (!live && r->occ[i].session &&
            strcmp(r->occ[i].session->full, req->leaver_full) == 0) {
            idx = i;
            break;
        }
    }
    if (idx == SIZE_MAX)
        return 1;
    locked = r->state == XMP_ROOM_LOCKED;
    copy_str(nick, sizeof nick, r->occ[idx].nick);
    aff = r->occ[idx].affiliation;
    role = r->occ[idx].role;
    occ_remove_at(r, idx);
    if (build_from_jid(from, sizeof from, r->bare, nick) != 0)
        return -1;
    if (locked) {
        if (req->send_self && snapshot->conn) {
            muc_presence_spec sp;

            memset(&sp, 0, sizeof sp);
            sp.from = from;
            sp.to = snapshot->full;
            sp.unavailable = 1;
            sp.aff = XMP_AFF_NONE;
            sp.role = XMP_ROLE_NONE;
            sp.destroy = 1;
            if (out_add_presence(out, snapshot->conn, &sp) != 0)
                return -1;
        }
        mdg_log(MDG_LOG_DEBUG, MDG_MUC_COMPONENT,
                "destroyed locked room %s", r->bare);
        room_drop_index(m, room_find_index(m, r->bare));
        return 1;
    }
    if (req->send_self) {
        const int code110[1] = { 110 };
        muc_presence_spec sp;

        memset(&sp, 0, sizeof sp);
        sp.from = from;
        sp.to = snapshot->full;
        sp.unavailable = 1;
        sp.aff = aff;
        sp.role = XMP_ROLE_NONE;
        sp.jid = jid_visible(&r->cfg, role) ? snapshot->full : NULL;
        sp.codes = code110;
        sp.code_count = 1;
        if (snapshot->conn &&
            out_add_presence(out, snapshot->conn, &sp) != 0)
            return -1;
    }
    for (i = 0; i < r->occ_count; i++) {
        mdg_muc_occupant *o = &r->occ[i];
        muc_presence_spec sp;

        memset(&sp, 0, sizeof sp);
        sp.from = from;
        sp.to = o->session->full;
        sp.unavailable = 1;
        sp.aff = aff;
        sp.role = XMP_ROLE_NONE;
        sp.jid = jid_visible(&r->cfg, o->role) ? snapshot->full : NULL;
        if (out_add_presence(out, o->session->conn, &sp) != 0)
            return -1;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_MUC_COMPONENT,
            "background leave %s left room %s as %s", snapshot->full,
            r->bare, nick);
    if (r->occ_count == 0 && !r->cfg.persistent)
        room_drop_index(m, room_find_index(m, r->bare));
    return 1;
}

int mdg_muc_leave_bg_fail_safe(mdg_muc *m,
                               const mdg_muc_leave_bg_request *req,
                               const mdg_session *live)
{
    mdg_muc_room *r;
    size_t i;

    if (!m || !req)
        return -1;
    r = room_find(m, req->room);
    if (!r || r->gen != req->room_gen)
        return 0;
    for (i = 0; i < r->occ_count; i++) {
        if (live && r->occ[i].session == live) {
            occ_remove_at(r, i);
            break;
        }
        if (!live && r->occ[i].session &&
            strcmp(r->occ[i].session->full, req->leaver_full) == 0) {
            occ_remove_at(r, i);
            break;
        }
    }
    if (r->state == XMP_ROOM_LOCKED ||
        (r->occ_count == 0 && !r->cfg.persistent)) {
        size_t idx = room_find_index(m, r->bare);

        if (idx != SIZE_MAX)
            room_drop_index(m, idx);
    }
    mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
            "background leave failed for %s; dropped local room state",
            req->room);
    return 1;
}

int mdg_muc_prepare_subject_async(mdg_muc *m, const mdg_session *sender,
                                  const sp_node *root,
                                  mdg_muc_archive_async_request *req)
{
    mdg_jid to;
    const char *to_attr;
    const char *type;
    const char *err_type = NULL;
    const char *cond = NULL;
    sg_node *clone = NULL;
    int fits;
    mdg_muc_room *r;
    mdg_muc_occupant *occ;
    int has_body = 0;
    int has_subject = 0;
    const char *subject_text = NULL;
    size_t i;
    char from[MDG_JID_MAX + 4];
    uint8_t *base = NULL;
    size_t base_len = 0;

    if (!m || !sender || !root || !req)
        return -1;
    memset(req, 0, sizeof *req);
    if (!m->enabled || !root->local ||
        strcmp(root->local, "message") != 0)
        return 0;
    to_attr = mdg_sp_attr(root, "to");
    if (!to_attr || mdg_jid_parse(to_attr, &to) != MDG_JID_OK ||
        !mdg_domain_equal(to.domain, m->muc_domain))
        return 0;
    if (!check_sender_from(root, sender, &err_type, &cond))
        return 0;
    if (!to.has_localpart || to.has_resource)
        return 0;
    if (mdg_sg_from_sp(root, NULL, &clone) != MDG_SG_OK || !clone) {
        mdg_sg_free(clone);
        return 0;
    }
    fits = mdg_sg_measure(clone, MDG_MUC_MESSAGE_XML_MAX);
    mdg_sg_free(clone);
    if (fits != 1)
        return 0;
    type = mdg_sp_attr(root, "type");
    if (!type || strcmp(type, "groupchat") != 0)
        return 0;
    r = room_find(m, to.bare);
    if (!r)
        return 0;
    occ = occ_find_session(r, sender);
    if (!occ || occ->role == XMP_ROLE_VISITOR)
        return 0;
    for (i = 0; i < root->child_count; i++) {
        const sp_node *c = &root->children[i];
        const char *cns = c->ns ? c->ns : "";

        if ((cns[0] == '\0' || strcmp(cns, MDG_MUC_CLIENT_NS) == 0) &&
            c->local) {
            if (strcmp(c->local, "body") == 0) {
                has_body = 1;
            } else if (strcmp(c->local, "subject") == 0) {
                if (!has_subject)
                    subject_text = c->text ? c->text : "";
                has_subject = 1;
            }
        }
    }
    if (has_body || !has_subject)
        return 0;
    if (!(occ->role == XMP_ROLE_MODERATOR ||
          (r->cfg.changesubject && occ->role == XMP_ROLE_PARTICIPANT)))
        return 0;
    if (strlen(subject_text) > MDG_MUC_TEXT_MAX)
        return 0;
    if (build_from_jid(from, sizeof from, r->bare, occ->nick) != 0)
        return 0;
    if (mdg_muc_build_groupchat_base(root, from, r->cfg.whois_anyone,
                                     occ->affiliation, occ->role,
                                     sender->full, &base, &base_len) != 0)
        return -1;
    if (base_len == 0 || base_len > MDG_MUC_ASYNC_BLOB_MAX) {
        free(base);
        return -1;
    }
    req->subop = MDG_MUC_SUB_SUBJECT;
    copy_str(req->room, sizeof req->room, r->bare);
    copy_str(req->archive, sizeof req->archive,
             r->archive ? r->archive : "");
    req->room_gen = r->gen;
    copy_str(req->sender_bare, sizeof req->sender_bare, sender->bare);
    req->whois_anyone = r->cfg.whois_anyone ? 1 : 0;
    req->ts = (int64_t)xp_wall_ms();
    req->base_blob = base;
    req->base_len = base_len;
    copy_str(req->subject, sizeof req->subject, subject_text);
    return 1;
}

int mdg_muc_archive_apply_subject_async(
    mdg_muc *m, const mdg_muc_archive_async_request *req,
    const mdg_muc_archive_async_response *resp, mdg_out *out)
{
    mdg_muc_room *r;
    sp_node *base_sp = NULL;
    sg_node *base_sg = NULL;
    sg_node *room_node = NULL;
    size_t i;

    if (!m || !req || !resp || !out)
        return -1;
    r = room_find(m, req->room);
    if (!r || r->gen != req->room_gen)
        return 0;
    {
        char *subject = req->subject[0] != '\0' ? dup_str(req->subject) : NULL;

        if (req->subject[0] != '\0' && !subject)
            return -1;
        free(r->subject);
        r->subject = subject;
        r->has_subject_ts = 1;
        r->subject_ts = req->ts;
    }
    if (mdg_muc_parse_sg_bytes(req->base_blob, req->base_len, &base_sp,
                               &base_sg) != 0)
        return -1;
    mdg_sp_free(base_sp);
    base_sp = NULL;
    if (build_groupchat_node_pair(base_sg, r->bare, resp->room_uid, NULL,
                                  NULL, &room_node, NULL) != 0)
        goto fail;
    for (i = 0; i < r->occ_count; i++) {
        sg_node *wire = sg_clone(room_node);

        if (!wire ||
            node_add_attr(wire, "to", r->occ[i].session->full) != 0) {
            mdg_sg_free(wire);
            goto fail;
        }
        if (mdg_out_add(out, r->occ[i].session->conn, wire) != 0) {
            mdg_sg_free(wire);
            goto fail;
        }
    }
    mdg_sg_free(room_node);
    mdg_sg_free(base_sg);
    mdg_log(MDG_LOG_DEBUG, MDG_MUC_COMPONENT, "subject change in %s",
            r->bare);
    return 1;

fail:
    mdg_sg_free(room_node);
    mdg_sg_free(base_sg);
    return -1;
}

int mdg_muc_prepare_groupchat_async(mdg_muc *m, const mdg_session *sender,
                                    const sp_node *root,
                                    mdg_muc_archive_async_request *req)
{
    mdg_jid to;
    const char *to_attr;
    const char *type;
    const char *err_type = NULL;
    const char *cond = NULL;
    sg_node *clone = NULL;
    int fits;
    mdg_muc_room *r;
    mdg_muc_occupant *occ;
    int has_body = 0;
    int has_subject = 0;
    const char *body_text = NULL;
    size_t i;
    char from[MDG_JID_MAX + 4];
    uint8_t *base = NULL;
    size_t base_len = 0;
    char (*distinct)[MDG_JID_MAX] = NULL;
    size_t dcount = 0;
    char *body = NULL;
    size_t body_len = 0;

    if (!m || !sender || !root || !req)
        return -1;
    memset(req, 0, sizeof *req);
    if (!m->enabled || !root->local ||
        strcmp(root->local, "message") != 0)
        return 0;
    to_attr = mdg_sp_attr(root, "to");
    if (!to_attr || mdg_jid_parse(to_attr, &to) != MDG_JID_OK ||
        !mdg_domain_equal(to.domain, m->muc_domain))
        return 0;
    if (!check_sender_from(root, sender, &err_type, &cond))
        return 0;
    if (!to.has_localpart || to.has_resource)
        return 0;
    if (mdg_sg_from_sp(root, NULL, &clone) != MDG_SG_OK || !clone) {
        mdg_sg_free(clone);
        return 0;
    }
    fits = mdg_sg_measure(clone, MDG_MUC_MESSAGE_XML_MAX);
    mdg_sg_free(clone);
    if (fits != 1)
        return 0;
    type = mdg_sp_attr(root, "type");
    if (!type || strcmp(type, "groupchat") != 0)
        return 0;
    r = room_find(m, to.bare);
    if (!r)
        return 0;
    occ = occ_find_session(r, sender);
    if (!occ || occ->role == XMP_ROLE_VISITOR)
        return 0;
    for (i = 0; i < root->child_count; i++) {
        const sp_node *c = &root->children[i];
        const char *cns = c->ns ? c->ns : "";

        if ((cns[0] == '\0' || strcmp(cns, MDG_MUC_CLIENT_NS) == 0) &&
            c->local) {
            if (strcmp(c->local, "body") == 0) {
                if (!has_body)
                    body_text = c->text;
                has_body = 1;
            } else if (strcmp(c->local, "subject") == 0) {
                has_subject = 1;
            }
        }
    }
    (void)has_subject;
    if (!has_body)
        return 0;
    if (body_text && strlen(body_text) > MDG_MUC_ASYNC_BODY_MAX)
        return 0;
    if (build_from_jid(from, sizeof from, r->bare, occ->nick) != 0)
        return -1;
    req->subop = MDG_MUC_SUB_GROUPCHAT;
    req->flags = body_text ? MDG_MUC_ARCHIVE_REQ_FLAG_HAS_BODY : 0;
    copy_str(req->room, sizeof req->room, r->bare);
    copy_str(req->archive, sizeof req->archive,
             r->archive ? r->archive : "");
    req->room_gen = r->gen;
    copy_str(req->sender_bare, sizeof req->sender_bare, sender->bare);
    req->whois_anyone = r->cfg.whois_anyone ? 1 : 0;
    req->ts = (int64_t)xp_wall_ms();
    if (body_text) {
        body_len = strlen(body_text);
        body = (char *)malloc(body_len + 1u);
        if (!body)
            return -1;
        memcpy(body, body_text, body_len + 1u);
    }
    if (mdg_muc_build_groupchat_base(root, from, r->cfg.whois_anyone,
                                     occ->affiliation, occ->role,
                                     sender->full, &base, &base_len) != 0) {
        free(body);
        return -1;
    }
    if (base_len == 0) {
        free(body);
        free(base);
        return -1;
    }
    if (base_len > MDG_MUC_ASYNC_BLOB_MAX) {
        free(body);
        free(base);
        return 2;
    }
    if (r->occ_count > MDG_MUC_MAX_OCCUPANTS) {
        free(body);
        free(base);
        return -1;
    }
    if (r->occ_count > 0) {
        distinct = (char (*)[MDG_JID_MAX])calloc(
            r->occ_count, sizeof *distinct);
        if (!distinct) {
            free(body);
            free(base);
            return -1;
        }
    }
    for (i = 0; i < r->occ_count; i++) {
        const char *bare = r->occ[i].session->bare;
        mdg_jid bj;
        size_t j;
        int found = 0;

        if (!bare || !bare[0] || strlen(bare) >= MDG_JID_MAX ||
            mdg_jid_parse(bare, &bj) != MDG_JID_OK ||
            !bj.has_localpart || bj.has_resource ||
            strcmp(bj.bare, bare) != 0) {
            free(body);
            free(base);
            free(distinct);
            return -1;
        }
        for (j = 0; j < dcount; j++) {
            if (strcmp(distinct[j], bare) == 0) {
                found = 1;
                break;
            }
        }
        if (!found) {
            if (dcount >= MDG_MUC_MAX_OCCUPANTS) {
                free(body);
                free(base);
                free(distinct);
                return -1;
            }
            copy_str(distinct[dcount], MDG_JID_MAX, bare);
            dcount++;
        }
    }
    req->base_blob = base;
    req->base_len = base_len;
    req->body = body;
    req->body_len = body_len;
    req->distinct_bares = distinct;
    req->distinct_count = (uint32_t)dcount;
    return 1;
}

int mdg_muc_archive_apply_groupchat_async(
    mdg_muc *m, const mdg_muc_archive_async_request *req,
    const mdg_muc_archive_async_response *resp, mdg_out *out)
{
    mdg_muc_room *r;
    sp_node *base_sp = NULL;
    sg_node *base_sg = NULL;
    sg_node **leaf_nodes = NULL;
    size_t i;

    if (!m || !req || !resp || !out)
        return -1;
    if (req->subop != MDG_MUC_SUB_GROUPCHAT || resp->outcome != MDG_MUC_OP_OK)
        return -1;
    r = room_find(m, req->room);
    if (!r || r->gen != req->room_gen)
        return 0;
    if (mdg_muc_parse_sg_bytes(req->base_blob, req->base_len, &base_sp,
                               &base_sg) != 0)
        return -1;
    mdg_sp_free(base_sp);
    base_sp = NULL;
    if (resp->leaf_count > 0) {
        if (!resp->leaf_bares || !resp->leaf_uids)
            goto fail;
        leaf_nodes = (sg_node **)calloc(resp->leaf_count,
                                        sizeof *leaf_nodes);
        if (!leaf_nodes)
            goto fail;
        for (i = 0; i < resp->leaf_count; i++) {
            if (build_groupchat_node_pair(base_sg, r->bare, resp->room_uid,
                                          resp->leaf_bares[i],
                                          resp->leaf_uids[i], NULL,
                                          &leaf_nodes[i]) != 0)
                goto fail;
        }
    }
    for (i = 0; i < r->occ_count; i++) {
        mdg_muc_occupant *occ = &r->occ[i];
        const char *bare = occ->session->bare;
        sg_node *wire;
        size_t k;
        int found = 0;

        for (k = 0; k < resp->leaf_count; k++) {
            if (strcmp(resp->leaf_bares[k], bare) == 0) {
                found = 1;
                break;
            }
        }
        if (!found) {
            mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                    "groupchat archive missing leaf map for %s in %s",
                    bare, r->bare);
            continue;
        }
        wire = sg_clone(leaf_nodes[k]);
        if (!wire || node_add_attr(wire, "to", occ->session->full) != 0) {
            mdg_sg_free(wire);
            goto fail;
        }
        if (mdg_out_add(out, occ->session->conn, wire) != 0) {
            mdg_sg_free(wire);
            goto fail;
        }
    }
    if (leaf_nodes) {
        for (i = 0; i < resp->leaf_count; i++)
            mdg_sg_free(leaf_nodes[i]);
    }
    free(leaf_nodes);
    mdg_sg_free(base_sg);
    mdg_log(MDG_LOG_DEBUG, MDG_MUC_COMPONENT,
            "groupchat archive delivered in %s", r->bare);
    return 1;

fail:
    if (leaf_nodes) {
        for (i = 0; i < resp->leaf_count; i++)
            mdg_sg_free(leaf_nodes[i]);
    }
    free(leaf_nodes);
    mdg_sg_free(base_sg);
    return -1;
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
    m->next_room_gen = 1;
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
    if (mdg_muc_sweep_txn(tx, (int64_t)xp_wall_ms(), &removed, &err) != 0) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc restore sweep failed (status %d)",
                err.code ? (int)err.code : (int)XMP_UNAVAILABLE);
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
        muc_config cfg;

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
        config_parse_fields(&fields, &cfg);
        xmp_room_fields_free(&fields);
        if (cfg.persistent) {
            if (!room_add(m, &list.items[i], &cfg)) {
                mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                        "muc restore out of memory loading %s",
                        list.items[i].jid);
                xmp_room_list_free(&list);
                rooms_truncate(m, before);
                xmp_rollback(tx);
                return -1;
            }
        } else {
            int destroyed = 0;

            xmp_error_clear(&err);
            if (mdg_muc_destroy_txn(tx, list.items[i].jid, &destroyed,
                                    &err) != 0) {
                mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                        "muc restore destroy failed for %s (status %d)",
                        list.items[i].jid,
                        err.code ? (int)err.code : (int)XMP_UNAVAILABLE);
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
    st = muc_sync_write_begin(m->store, &tx, &err);
    if (st != XMP_OK || !tx) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc sweep write begin failed (status %d)", (int)st);
        return -1;
    }
    if (mdg_muc_sweep_txn(tx, now_ms, &removed, &err) != 0) {
        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                "muc sweep failed (status %d)",
                err.code ? (int)err.code : (int)XMP_UNAVAILABLE);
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
            mdg_muc_room *r = m->rooms[idx];
            size_t j;

            if (out) {
                for (j = 0; j < r->occ_count; j++) {
                    mdg_muc_occupant *o = &r->occ[j];
                    char from[MDG_JID_MAX + 4];
                    muc_presence_spec sp;

                    if (build_from_jid(from, sizeof from, r->bare, o->nick) !=
                        0) {
                        continue;
                    }
                    memset(&sp, 0, sizeof sp);
                    sp.from = from;
                    sp.to = o->session->full;
                    sp.unavailable = 1;
                    sp.aff = XMP_AFF_NONE;
                    sp.role = XMP_ROLE_NONE;
                    sp.destroy = 1;
                    if (out_add_presence(out, o->session->conn, &sp) != 0) {
                        mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                                "muc sweep output failed");
                    }
                }
            }
            room_drop_index(m, idx);
            mdg_log(MDG_LOG_DEBUG, MDG_MUC_COMPONENT,
                    "swept expired locked room %s", removed.items[i]);
        }
    }
    xmp_string_list_free(&removed);
    return 0;
}

static int sweep_candidate_cmp(const void *a, const void *b)
{
    const mdg_muc_sweep_candidate *ca =
        (const mdg_muc_sweep_candidate *)a;
    const mdg_muc_sweep_candidate *cb =
        (const mdg_muc_sweep_candidate *)b;

    return strcmp(ca->bare, cb->bare);
}

int mdg_muc_sweep_snapshot(mdg_muc *m, int64_t now_ms,
                           mdg_muc_sweep_candidate **out,
                           uint32_t *out_count)
{
    mdg_muc_sweep_candidate *items = NULL;
    size_t n = 0;
    size_t i;

    if (!out || !out_count)
        return -1;
    *out = NULL;
    *out_count = 0;
    if (!m)
        return -1;
    if (!m->enabled || m->room_count == 0)
        return 0;
    items = (mdg_muc_sweep_candidate *)calloc(m->room_count,
                                               sizeof *items);
    if (!items)
        return -1;
    for (i = 0; i < m->room_count; i++) {
        mdg_muc_room *r = m->rooms[i];

        if (!r || r->state != XMP_ROOM_LOCKED || !r->has_lock_deadline ||
            r->lock_deadline_ms > now_ms)
            continue;
        if (n >= (size_t)UINT32_MAX) {
            free(items);
            return -1;
        }
        copy_str(items[n].bare, sizeof items[n].bare, r->bare);
        items[n].gen = r->gen;
        n++;
    }
    if (n == 0) {
        free(items);
        return 0;
    }
    qsort(items, n, sizeof *items, sweep_candidate_cmp);
    *out = items;
    *out_count = (uint32_t)n;
    return 0;
}

int mdg_muc_sweep_apply_async(mdg_muc *m, int64_t now_ms,
                              const mdg_muc_sweep_candidate *candidates,
                              uint32_t count, mdg_out *out)
{
    uint32_t i;

    if (!m || !out || (count > 0 && !candidates))
        return -1;
    for (i = 0; i < count; i++) {
        const mdg_muc_sweep_candidate *cand = &candidates[i];
        size_t idx = room_find_index(m, cand->bare);
        mdg_muc_room *r;
        size_t j;

        if (idx == SIZE_MAX)
            continue;
        r = m->rooms[idx];
        if (r->gen != cand->gen) {
            mdg_log(MDG_LOG_DEBUG, MDG_MUC_COMPONENT,
                    "muc sweep candidate %s stale generation skipped",
                    cand->bare);
            continue;
        }
        if (r->state != XMP_ROOM_LOCKED || !r->has_lock_deadline ||
            r->lock_deadline_ms > now_ms)
            continue;
        for (j = 0; j < r->occ_count; j++) {
            mdg_muc_occupant *o = &r->occ[j];
            char from[MDG_JID_MAX + 4];
            muc_presence_spec sp;

            if (build_from_jid(from, sizeof from, r->bare, o->nick) != 0)
                continue;
            memset(&sp, 0, sizeof sp);
            sp.from = from;
            sp.to = o->session->full;
            sp.unavailable = 1;
            sp.aff = XMP_AFF_NONE;
            sp.role = XMP_ROLE_NONE;
            sp.destroy = 1;
            if (out_add_presence(out, o->session->conn, &sp) != 0) {
                mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                        "muc sweep output failed");
            }
        }
        room_drop_index(m, idx);
        mdg_log(MDG_LOG_DEBUG, MDG_MUC_COMPONENT,
                "swept expired locked room %s", cand->bare);
    }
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

size_t mdg_muc_session_room_keys(const mdg_muc *m, const mdg_session *s,
                                 mdg_async_key *out, size_t cap)
{
    size_t count = 0;
    size_t i;

    if (!m || !s)
        return 0;
    if (cap > 0 && !out)
        return 0;
    for (i = 0; i < m->room_count; i++) {
        const mdg_muc_room *r = m->rooms[i];
        size_t j;
        size_t len;
        int occupies = 0;
        int duplicate = 0;

        if (!r || r->bare[0] == '\0')
            continue;
        for (j = 0; j < r->occ_count; j++) {
            if (r->occ[j].session == s) {
                occupies = 1;
                break;
            }
        }
        if (!occupies)
            continue;
        for (j = 0; j < count; j++) {
            if (out[j].kind == MDG_ASYNC_KEY_ROOM &&
                out[j].len == strlen(r->bare) &&
                strcmp(out[j].value, r->bare) == 0) {
                duplicate = 1;
                break;
            }
        }
        if (duplicate)
            continue;
        if (count >= cap || out == NULL)
            return SIZE_MAX;
        len = strlen(r->bare);
        if (len == 0 || len >= MDG_JID_MAX || len > UINT16_MAX)
            continue;
        memset(&out[count], 0, sizeof out[count]);
        out[count].kind = MDG_ASYNC_KEY_ROOM;
        out[count].len = (uint16_t)len;
        memcpy(out[count].value, r->bare, len + 1u);
        count++;
    }
    return count;
}

static void fill_room_view(const mdg_muc_room *r, mdg_muc_room_view *view)
{
    memset(view, 0, sizeof *view);
    view->bare = r->bare;
    view->roomname = (r->cfg.has_roomname && r->cfg.roomname[0] != '\0')
                         ? r->cfg.roomname
                         : NULL;
    view->roomdesc = (r->cfg.has_roomdesc && r->cfg.roomdesc[0] != '\0')
                         ? r->cfg.roomdesc
                         : NULL;
    view->subject = (r->subject && r->subject[0] != '\0') ? r->subject : NULL;
    view->persistent = r->cfg.persistent;
    view->membersonly = r->cfg.membersonly;
    view->moderated = r->cfg.moderated;
    view->whois_anyone = r->cfg.whois_anyone;
    view->state = r->state;
    view->occupant_count = r->occ_count;
}

int mdg_muc_room_view_get(const mdg_muc *m, const char *bare,
                          mdg_muc_room_view *out)
{
    size_t idx;
    mdg_muc_room *r;

    if (!m || !bare || !out) {
        return 0;
    }
    idx = room_find_index(m, bare);
    if (idx == SIZE_MAX) {
        return 0;
    }
    r = m->rooms[idx];
    if (!r || r->state != XMP_ROOM_ACTIVE) {
        return 0;
    }
    fill_room_view(r, out);
    return 1;
}

int mdg_muc_visit_active_rooms(const mdg_muc *m,
                               mdg_muc_room_visit_fn visit, void *ctx)
{
    size_t i;

    if (!m || !visit) {
        return -1;
    }
    for (i = 0; i < m->room_count; i++) {
        mdg_muc_room *r = m->rooms[i];
        mdg_muc_room_view view;
        int rc;

        if (!r || r->state != XMP_ROOM_ACTIVE) {
            continue;
        }
        fill_room_view(r, &view);
        rc = visit(ctx, &view);
        if (rc != 0) {
            return rc;
        }
    }
    return 0;
}

#ifdef MDG_TEST_HOOKS
uint64_t mdg_muc_test_room_gen(const mdg_muc *m, const char *bare)
{
    size_t idx;

    if (!m || !bare) {
        return 0;
    }
    idx = room_find_index(m, bare);
    return idx == SIZE_MAX ? 0 : m->rooms[idx]->gen;
}

int mdg_muc_test_bump_room_gen(mdg_muc *m, const char *bare)
{
    size_t idx;

    if (!m || !bare) {
        return -1;
    }
    idx = room_find_index(m, bare);
    if (idx == SIZE_MAX) {
        return -1;
    }
    m->rooms[idx]->gen = m->next_room_gen++;
    if (m->next_room_gen == 0) {
        m->next_room_gen = 1;
    }
    return 0;
}

int mdg_muc_test_room_lock_deadline(const mdg_muc *m, const char *bare,
                                    int *has_deadline, int64_t *deadline_ms)
{
    size_t idx;

    if (!m || !bare || !has_deadline || !deadline_ms) {
        return -1;
    }
    idx = room_find_index(m, bare);
    if (idx == SIZE_MAX) {
        return -1;
    }
    *has_deadline = m->rooms[idx]->has_lock_deadline;
    *deadline_ms = m->rooms[idx]->lock_deadline_ms;
    return 0;
}

int mdg_muc_test_fail_archive_phase(int phase)
{
    if (phase < 0 || phase > 3)
        return -1;
    g_muc_test_fail_archive_phase = phase;
    return 0;
}
#endif
