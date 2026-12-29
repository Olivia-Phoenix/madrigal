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
#include <time.h>

#define MDG_MUC_COMPONENT "mdg_muc"
#define MDG_MUC_CLIENT_NS "jabber:client"
#define MDG_MUC_DELAY_NS "urn:xmpp:delay"
#define MDG_MUC_STANZAS_NS "urn:ietf:params:xml:ns:xmpp-stanzas"

typedef struct {
    mdg_session *session;
    char nick[MDG_RESOURCE_MAX];
    xmp_role role;
    xmp_affiliation affiliation;
} mdg_muc_occupant;

typedef struct {
    int persistent;
    int membersonly;
    int moderated;
    int changesubject;
    int whois_anyone;
    size_t maxusers;
    int has_roomname;
    int has_roomdesc;
    char roomname[MDG_MUC_TEXT_MAX + 1];
    char roomdesc[MDG_MUC_TEXT_MAX + 1];
} muc_config;

struct mdg_muc_room {
    char bare[MDG_JID_MAX];
    char *archive;
    xmp_room_state state;
    muc_config cfg;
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

static void config_defaults(muc_config *c)
{
    memset(c, 0, sizeof *c);
    c->maxusers = MDG_MUC_MAXUSERS_DEFAULT;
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
            c->persistent = field_is_true(val);
        } else if (strcmp(var, "muc#roomconfig_membersonly") == 0) {
            c->membersonly = field_is_true(val);
        } else if (strcmp(var, "muc#roomconfig_moderatedroom") == 0) {
            c->moderated = field_is_true(val);
        } else if (strcmp(var, "muc#roomconfig_changesubject") == 0) {
            c->changesubject = field_is_true(val);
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
                if (ok && v >= 1) {
                    c->maxusers = v > MDG_MUC_MAX_OCCUPANTS
                                      ? MDG_MUC_MAX_OCCUPANTS
                                      : v;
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
            }
        } else if (strcmp(var, "muc#roomconfig_roomdesc") == 0) {
            if (strlen(val) <= MDG_MUC_TEXT_MAX) {
                copy_str(c->roomdesc, sizeof c->roomdesc, val);
                c->has_roomdesc = val[0] != '\0';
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

static mdg_muc_room *room_add(mdg_muc *m, const xmp_room *src,
                              const muc_config *cfg)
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
    r->cfg = *cfg;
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

static int node_add_attr(sg_node *n, const char *local, const char *value)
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
    a->ns = dup_str("");
    a->local = dup_str(local);
    a->value = dup_str(value);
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
        if (!destroy || node_add_child(x, destroy) != 0) {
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

static int out_add_presence(mdg_out *out, void *conn,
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
    xmp_room xr;
    xmp_room_fields fields;
    xmp_affiliation_list alist;
    xmp_affiliation aff = XMP_AFF_NONE;
    bool found = false;
    bool created = false;
    xmp_status st;
    mdg_muc_room *r;
    muc_config cfg;
    mdg_muc_occupant *self;
    const int create_codes[2] = { 110, 201 };
    const char *id_attr = mdg_sp_attr(root, "id");
    int rc = -1;

    memset(&xr, 0, sizeof xr);
    memset(&fields, 0, sizeof fields);
    memset(&alist, 0, sizeof alist);
    if (id_attr && id_attr[0] == '\0') {
        id_attr = NULL;
    }

    for (;;) {
        memset(&xr, 0, sizeof xr);
        xmp_error_clear(&err);
        st = xmp_read_begin(m->store, &tx, &err);
        if (st != XMP_OK || !tx) {
            mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                    "muc join read begin failed (status %d)", (int)st);
            return presence_fail(out, sender, root, to->full, "wait",
                                 "internal-server-error",
                                 "muc store failure");
        }
        st = xmp_room_get(tx, to->bare, &xr, &found, &err);
        if (st != XMP_OK) {
            xmp_room_free(&xr);
            xmp_rollback(tx);
            mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                    "muc join room get failed (status %d)", (int)st);
            return presence_fail(out, sender, root, to->full, "wait",
                                 "internal-server-error",
                                 "muc store failure");
        }
        if (found) {
            xmp_error_clear(&err);
            st = xmp_room_get_config(tx, to->bare, &fields, &err);
            if (st == XMP_OK) {
                xmp_error_clear(&err);
                st = xmp_room_affiliation(tx, to->bare, sender->bare, &aff,
                                          &err);
            }
            if (st == XMP_OK) {
                xmp_error_clear(&err);
                st = xmp_room_list_affiliations(tx, to->bare, &alist, &err);
            }
            xmp_rollback(tx);
            tx = NULL;
            if (st != XMP_OK) {
                xmp_room_free(&xr);
                xmp_room_fields_free(&fields);
                xmp_affiliation_list_free(&alist);
                mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                        "muc join metadata read failed (status %d)",
                        (int)st);
                return presence_fail(out, sender, root, to->full, "wait",
                                     "internal-server-error",
                                     "muc store failure");
            }
            break;
        }
        xmp_room_free(&xr);
        xmp_rollback(tx);
        tx = NULL;

        xmp_error_clear(&err);
        st = xmp_write_begin(m->store, &tx, &err);
        if (st != XMP_OK || !tx) {
            mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                    "muc join write begin failed (status %d)", (int)st);
            return presence_fail(out, sender, root, to->full, "wait",
                                 "internal-server-error",
                                 "muc store failure");
        }
        xmp_error_clear(&err);
        st = xmp_room_claim(tx, to->bare, sender->bare,
                            (int64_t)xp_wall_ms(), MDG_MUC_LOCK_TIMEOUT_MS,
                            &xr, &created, &err);
        if (st != XMP_OK) {
            xmp_rollback(tx);
            xmp_room_free(&xr);
            mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                    "muc join claim failed (status %d)", (int)st);
            return presence_fail(out, sender, root, to->full, "wait",
                                 "internal-server-error",
                                 "muc store failure");
        }
        xmp_error_clear(&err);
        st = xmp_commit(tx, &err);
        tx = NULL;
        if (st != XMP_OK) {
            xmp_room_free(&xr);
            mdg_log(MDG_LOG_ERROR, MDG_MUC_COMPONENT,
                    "muc join claim commit failed (status %d)", (int)st);
            return presence_fail(out, sender, root, to->full, "wait",
                                 "internal-server-error",
                                 "muc store failure");
        }
        if (!created) {
            xmp_room_free(&xr);
            continue;
        }

        config_defaults(&cfg);
        r = room_add(m, &xr, &cfg);
        xmp_room_free(&xr);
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
        self = &r->occ[0];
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
        (void)self;
        mdg_log(MDG_LOG_DEBUG, MDG_MUC_COMPONENT, "created room %s",
                r->bare);
        return 0;
    }

    /* Existing room path. */
    r = room_find(m, to->bare);
    if (xr.state == XMP_ROOM_LOCKED) {
        mdg_muc_occupant *self = r ? occ_find_session(r, sender) : NULL;

        if (!self) {
            xmp_room_free(&xr);
            xmp_room_fields_free(&fields);
            xmp_affiliation_list_free(&alist);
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

    config_parse_fields(&fields, &cfg);
    if (!r) {
        r = room_add(m, &xr, &cfg);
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
            /* Re-sync: other occupants, self, subject; no state change. */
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
        for (i = 0; i < alist.count; i++) {
            xmp_affiliation_entry *e = &alist.items[i];

            if (!e->jid || !e->reserved_nick ||
                e->reserved_nick[0] == '\0') {
                continue;
            }
            if (strcmp(e->jid, sender->bare) == 0) {
                if (strcmp(e->reserved_nick, nick) != 0) {
                    rc = presence_fail(out, sender, root, to->full, "cancel",
                                       "not-acceptable",
                                       "reserved nickname required");
                    goto done;
                }
            } else if (strcmp(e->reserved_nick, nick) == 0) {
                rc = presence_fail(out, sender, root, to->full, "cancel",
                                   "conflict", "nickname reserved");
                goto done;
            }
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
    xmp_room_free(&xr);
    xmp_room_fields_free(&fields);
    xmp_affiliation_list_free(&alist);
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
        bool destroyed = false;
        muc_presence_spec sp;

        xmp_error_clear(&err);
        st = xmp_write_begin(m->store, &tx, &err);
        if (st == XMP_OK && tx) {
            xmp_error_clear(&err);
            st = xmp_room_destroy(tx, r->bare, &destroyed, &err);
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
            return 0;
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
            return 0;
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
        room_drop_index(m, room_find_index(m, r->bare));
        mdg_log(MDG_LOG_DEBUG, MDG_MUC_COMPONENT,
                "destroyed locked room %s", r->bare);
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
        bool destroyed = false;

        xmp_error_clear(&err);
        st = xmp_write_begin(m->store, &tx, &err);
        if (st == XMP_OK && tx) {
            xmp_error_clear(&err);
            st = xmp_room_destroy(tx, r->bare, &destroyed, &err);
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
            mdg_out_free(out);
            return -1;
        }
        if (i < m->room_count && m->rooms[i] == r) {
            i++;
        }
    }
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
