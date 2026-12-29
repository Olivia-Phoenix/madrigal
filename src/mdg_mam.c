#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "mdg_mam.h"

#include "mdg_jid.h"
#include "mdg_log.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MDG_MAM_COMPONENT "mdg_mam"
#define MDG_MAM_CLIENT_NS "jabber:client"
#define MDG_MAM_FORWARD_NS "urn:xmpp:forward:0"
#define MDG_MAM_DELAY_NS "urn:xmpp:delay"
#define MDG_MAM_DATA_NS "jabber:x:data"
#define MDG_MAM_XDATA_VALIDATE_NS "http://jabber.org/protocol/xdata-validate"

/* ---- sg_node builders (all strings heap-owned; freed by mdg_sg_free) ---- */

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

/* Appends child to parent and frees only child's container struct; the child
 * pointer is invalid after this call (the node lives inside parent's array). */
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

static sg_node *iq_new(const char *type, const char *id, const char *from,
                       const char *to)
{
    sg_node *iq = node_new(MDG_MAM_CLIENT_NS, "iq");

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

/* ---- timestamps --------------------------------------------------------- */

static int mam_format_timestamp(int64_t ms, char out[21])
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
    if (n < 0 || n != 20) {
        return -1;
    }
    return 0;
}

/* ---- errors and logging ------------------------------------------------- */

static const char *error_id(const sp_node *root)
{
    const char *id = mdg_sp_attr(root, "id");

    return (id && id[0] != '\0') ? id : NULL;
}

static void log_store_error(const char *what, xmp_status st)
{
    mdg_log(MDG_LOG_ERROR, MDG_MAM_COMPONENT,
            "mam store error during %s (status %d)", what, (int)st);
}

static int mam_error(mdg_out *out, const mdg_session *sender,
                     const sp_node *root, const char *wire_from,
                     const char *err_type, const char *condition,
                     const char *reason)
{
    sg_node *stanza = NULL;

    mdg_log(MDG_LOG_INFO, MDG_MAM_COMPONENT,
            "sending error to sender: %s (%s)", condition, reason);
    if (mdg_sg_iq_error(error_id(root), wire_from, sender->full, err_type,
                        condition, root, &stanza) != MDG_SG_OK ||
        !stanza) {
        return -1;
    }
    if (mdg_out_add(out, sender->conn, stanza) != 0) {
        mdg_sg_free(stanza);
        return -1;
    }
    return 0;
}

static int fail_with_error(mdg_out *out, const mdg_session *sender,
                           const sp_node *root, const char *wire_from,
                           const char *err_type, const char *condition,
                           const char *reason)
{
    if (mam_error(out, sender, root, wire_from, err_type, condition,
                  reason) != 0) {
        mdg_out_free(out);
        return -1;
    }
    return 0;
}

/* ---- response builders -------------------------------------------------- */

static sg_node *build_fin_iq(const char *id, const char *from, const char *to,
                             const char *queryid, bool complete,
                             const char *first_uid, const char *last_uid)
{
    sg_node *iq = iq_new("result", id, from, to);
    sg_node *fin = NULL;
    sg_node *set = NULL;

    if (!iq) {
        return NULL;
    }
    fin = node_new(MDG_MAM_NS, "fin");
    if (!fin) {
        mdg_sg_free(iq);
        return NULL;
    }
    if ((complete && node_add_attr(fin, "complete", "true") != 0) ||
        (queryid && node_add_attr(fin, "queryid", queryid) != 0)) {
        mdg_sg_free(fin);
        mdg_sg_free(iq);
        return NULL;
    }
    set = node_new(MDG_MAM_RSM_NS, "set");
    if (!set) {
        mdg_sg_free(fin);
        mdg_sg_free(iq);
        return NULL;
    }
    if (first_uid && last_uid) {
        if (node_add_text_child(set, MDG_MAM_RSM_NS, "first", first_uid) !=
                0 ||
            node_add_text_child(set, MDG_MAM_RSM_NS, "last", last_uid) != 0) {
            mdg_sg_free(set);
            mdg_sg_free(fin);
            mdg_sg_free(iq);
            return NULL;
        }
    }
    if (node_add_child(fin, set) != 0) {
        mdg_sg_free(set);
        mdg_sg_free(fin);
        mdg_sg_free(iq);
        return NULL;
    }
    if (node_add_child(iq, fin) != 0) {
        mdg_sg_free(fin);
        mdg_sg_free(iq);
        return NULL;
    }
    return iq;
}

static int mam_build_result_message(const char *archive,
                                    const char *requester_full,
                                    const char *queryid,
                                    const xmp_archived_message *row,
                                    sg_node **out)
{
    sg_node *msg = node_new(MDG_MAM_CLIENT_NS, "message");
    sg_node *result = NULL;
    sg_node *fwd = NULL;
    sg_node *delay = NULL;
    char stamp[21];

    *out = NULL;
    if (!msg) {
        return -1;
    }
    if (node_add_attr(msg, "from", archive) != 0 ||
        node_add_attr(msg, "to", requester_full) != 0) {
        goto fail;
    }
    result = node_new(MDG_MAM_NS, "result");
    if (!result) {
        goto fail;
    }
    if (node_add_attr(result, "id", row->uid) != 0 ||
        (queryid && node_add_attr(result, "queryid", queryid) != 0)) {
        goto fail;
    }
    fwd = node_new(MDG_MAM_FORWARD_NS, "forwarded");
    if (!fwd) {
        goto fail;
    }
    if (mam_format_timestamp(row->ts, stamp) != 0) {
        goto fail;
    }
    delay = node_new(MDG_MAM_DELAY_NS, "delay");
    if (!delay || node_add_attr(delay, "stamp", stamp) != 0) {
        goto fail;
    }
    if (node_add_child(fwd, delay) != 0) {
        goto fail;
    }
    delay = NULL;
    if (row->stanza.data && row->stanza.len > 0) {
        sp_node *sp = NULL;
        sg_node *inner = NULL;

        if (mdg_sp_parse_stanza(row->stanza.data, row->stanza.len, &sp) !=
                MDG_SG_OK ||
            !sp) {
            goto fail;
        }
        if (mdg_sg_from_sp(sp, NULL, &inner) != MDG_SG_OK || !inner) {
            mdg_sp_free(sp);
            goto fail;
        }
        mdg_sp_free(sp);
        if (node_add_child(fwd, inner) != 0) {
            mdg_sg_free(inner);
            goto fail;
        }
    }
    if (node_add_child(result, fwd) != 0) {
        goto fail;
    }
    fwd = NULL;
    if (node_add_child(msg, result) != 0) {
        goto fail;
    }
    result = NULL;
    *out = msg;
    return 0;
fail:
    mdg_sg_free(delay);
    mdg_sg_free(fwd);
    mdg_sg_free(result);
    mdg_sg_free(msg);
    return -1;
}

/* ---- query parsing ------------------------------------------------------ */

typedef struct {
    char with_buf[MDG_JID_MAX];
    bool has_with;
    bool has_start;
    int64_t start_ms;
    bool has_end;
    int64_t end_ms; /* already end + 1 ms (store end is exclusive) */
    const char *filter_after_id;
    const char *filter_before_id;
    const char **filter_ids;
    size_t filter_id_count;
    const char *rsm_after;
    const char *rsm_before;
    bool rsm_last_page;
    size_t limit;
    bool flip_page;
    bool include_groupchat;
} mam_query_spec;

static void mam_spec_init(mam_query_spec *s)
{
    memset(s, 0, sizeof *s);
    s->limit = MDG_MAM_PAGE_MAX_DEFAULT;
}

static void mam_spec_free(mam_query_spec *s)
{
    if (!s) {
        return;
    }
    free((void *)s->filter_ids);
    memset(s, 0, sizeof *s);
}

static int parse_digits(const char *s, size_t n, unsigned *out)
{
    size_t i;
    unsigned v = 0;

    for (i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return -1;
        }
        v = v * 10u + (unsigned)(s[i] - '0');
    }
    *out = v;
    return 0;
}

static int is_leap_year(int y)
{
    return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
}

static int days_in_month(int y, unsigned m)
{
    static const int days[12] = {31, 28, 31, 30, 31, 30,
                                 31, 31, 30, 31, 30, 31};

    if (m == 2 && is_leap_year(y)) {
        return 29;
    }
    return days[m - 1];
}

static int64_t days_from_civil(int y, unsigned m, unsigned d)
{
    int64_t yy = y;
    int64_t era;
    unsigned yoe;
    unsigned doy;
    unsigned doe;

    yy -= m <= 2;
    era = (yy >= 0 ? yy : yy - 399) / 400;
    yoe = (unsigned)(yy - era * 400);
    doy = (153u * (m + (m > 2 ? (unsigned)-3 : 9u)) + 2u) / 5u + d - 1u;
    doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

/* XEP-0082 DateTime: YYYY-MM-DDThh:mm:ss[.fff](Z|+-hh:mm) -> UTC ms. */
static int mam_parse_datetime(const char *text, int64_t *out_ms)
{
    unsigned year, mon, day, hour, min, sec;
    unsigned fh = 0, fm = 0;
    int64_t days, ms;
    int frac_ms = 0;
    int sign = 0;
    size_t i;

    if (!text || strlen(text) < 20) {
        return -1;
    }
    if (parse_digits(text, 4, &year) != 0 || text[4] != '-' ||
        parse_digits(text + 5, 2, &mon) != 0 || text[7] != '-' ||
        parse_digits(text + 8, 2, &day) != 0 || text[10] != 'T' ||
        parse_digits(text + 11, 2, &hour) != 0 || text[13] != ':' ||
        parse_digits(text + 14, 2, &min) != 0 || text[16] != ':' ||
        parse_digits(text + 17, 2, &sec) != 0) {
        return -1;
    }
    i = 19;
    if (text[i] == '.') {
        size_t digits = 0;
        int mult = 100;

        i++;
        while (text[i] >= '0' && text[i] <= '9') {
            if (digits == 3) {
                return -1;
            }
            frac_ms += (int)(text[i] - '0') * mult;
            mult /= 10;
            digits++;
            i++;
        }
        if (digits == 0) {
            return -1;
        }
    }
    if (text[i] == 'Z') {
        i++;
    } else if (text[i] == '+' || text[i] == '-') {
        sign = text[i] == '+' ? 1 : -1;
        if (parse_digits(text + i + 1, 2, &fh) != 0 ||
            text[i + 3] != ':' ||
            parse_digits(text + i + 4, 2, &fm) != 0 || fh > 23 || fm > 59) {
            return -1;
        }
        i += 6;
    } else {
        return -1;
    }
    if (text[i] != '\0') {
        return -1;
    }
    if (mon < 1 || mon > 12 || day < 1 ||
        day > (unsigned)days_in_month((int)year, mon) || hour > 23 ||
        min > 59 || sec > 59) {
        return -1;
    }
    days = days_from_civil((int)year, mon, day);
    ms = (((days * 24 + (int64_t)hour) * 60 + (int64_t)min) * 60 +
          (int64_t)sec) * 1000 + frac_ms;
    if (sign > 0) {
        ms -= ((int64_t)fh * 60 + (int64_t)fm) * 60000;
    } else if (sign < 0) {
        ms += ((int64_t)fh * 60 + (int64_t)fm) * 60000;
    }
    *out_ms = ms;
    return 0;
}

static int rsm_child_ok(const sp_node *c)
{
    if (c->attr_count != 0 || c->child_count != 0) {
        return 0;
    }
    if (!c->ns || strcmp(c->ns, MDG_MAM_RSM_NS) != 0 || !c->local) {
        return 0;
    }
    return 1;
}

static int mam_parse_rsm(const sp_node *set, mam_query_spec *s)
{
    size_t i;
    int seen_max = 0;
    int seen_after = 0;
    int seen_before = 0;

    if (set->attr_count != 0) {
        return -1;
    }
    if (set->child_count > 0 && !set->children) {
        return -1;
    }
    for (i = 0; i < set->child_count; i++) {
        const sp_node *c = &set->children[i];
        const char *text;

        if (!rsm_child_ok(c)) {
            return -1;
        }
        text = c->text ? c->text : "";
        if (strcmp(c->local, "max") == 0) {
            size_t j;
            size_t val = 0;

            if (seen_max || text[0] == '\0') {
                return -1;
            }
            seen_max = 1;
            for (j = 0; text[j] != '\0'; j++) {
                if (text[j] < '0' || text[j] > '9') {
                    return -1;
                }
                if (val <= MDG_MAM_PAGE_LIMIT_MAX) {
                    val = val * 10u + (size_t)(text[j] - '0');
                }
            }
            if (val == 0) {
                return -1;
            }
            if (val > MDG_MAM_PAGE_LIMIT_MAX) {
                val = MDG_MAM_PAGE_LIMIT_MAX;
            }
            s->limit = val;
        } else if (strcmp(c->local, "after") == 0) {
            if (seen_after || text[0] == '\0') {
                return -1;
            }
            seen_after = 1;
            s->rsm_after = text;
        } else if (strcmp(c->local, "before") == 0) {
            if (seen_before) {
                return -1;
            }
            seen_before = 1;
            if (text[0] == '\0') {
                s->rsm_last_page = true;
            } else {
                s->rsm_before = text;
            }
        } else {
            return -1;
        }
    }
    if (s->rsm_after && (s->rsm_before || s->rsm_last_page)) {
        return -1;
    }
    return 0;
}

static void free_strv(const char **v)
{
    free((void *)v);
}

static int form_field_attr_ok(const sp_node *field, const char **var)
{
    size_t i;
    const char *v = NULL;

    *var = NULL;
    if (field->attr_count > 0 && !field->attrs) {
        return -1;
    }
    for (i = 0; i < field->attr_count; i++) {
        const sp_attr *a = &field->attrs[i];
        const char *ans = a->ns ? a->ns : "";

        if (ans[0] != '\0' || !a->local) {
            return -1;
        }
        if (strcmp(a->local, "var") == 0 && !v) {
            v = a->value;
        } else if (strcmp(a->local, "type") == 0) {
            /* echoed field type from the discovery form; ignored */
        } else {
            return -1;
        }
    }
    if (!v || v[0] == '\0') {
        return -1;
    }
    *var = v;
    return 0;
}

static int collect_values(const sp_node *field, const char ***out,
                          size_t *out_count)
{
    const char **vals = NULL;
    size_t count = 0;
    size_t i;

    if (field->child_count > 0 && !field->children) {
        return -1;
    }
    for (i = 0; i < field->child_count; i++) {
        const sp_node *c = &field->children[i];
        const char **grown;

        if (!c->ns || strcmp(c->ns, MDG_MAM_DATA_NS) != 0 || !c->local ||
            strcmp(c->local, "value") != 0 || c->attr_count != 0 ||
            c->child_count != 0) {
            free_strv(vals);
            return -1;
        }
        grown = realloc((void *)vals, (count + 1) * sizeof *grown);
        if (!grown) {
            free_strv(vals);
            return -1;
        }
        vals = grown;
        vals[count++] = c->text ? c->text : "";
    }
    if (count == 0) {
        free_strv(vals);
        return -1;
    }
    *out = vals;
    *out_count = count;
    return 0;
}

enum {
    FF_FORM_TYPE = 1 << 0,
    FF_WITH = 1 << 1,
    FF_START = 1 << 2,
    FF_END = 1 << 3,
    FF_AFTER_ID = 1 << 4,
    FF_BEFORE_ID = 1 << 5,
    FF_IDS = 1 << 6,
    FF_INCLUDE_GROUPCHAT = 1 << 7
};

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

static int form_field_bit(const char *var)
{
    if (strcmp(var, "FORM_TYPE") == 0) {
        return FF_FORM_TYPE;
    }
    if (strcmp(var, "with") == 0) {
        return FF_WITH;
    }
    if (strcmp(var, "start") == 0) {
        return FF_START;
    }
    if (strcmp(var, "end") == 0) {
        return FF_END;
    }
    if (strcmp(var, "after-id") == 0) {
        return FF_AFTER_ID;
    }
    if (strcmp(var, "before-id") == 0) {
        return FF_BEFORE_ID;
    }
    if (strcmp(var, "ids") == 0) {
        return FF_IDS;
    }
    if (strcmp(var, "include-groupchat") == 0) {
        return FF_INCLUDE_GROUPCHAT;
    }
    return 0;
}

static int mam_parse_form(const sp_node *x, mam_query_spec *s, bool room_mode)
{
    const char *type;
    size_t i;
    unsigned seen = 0;

    if (x->attr_count > 0 && !x->attrs) {
        return -1;
    }
    type = mdg_sp_attr(x, "type");
    if (!type || strcmp(type, "submit") != 0) {
        return -1;
    }
    for (i = 0; i < x->attr_count; i++) {
        const sp_attr *a = &x->attrs[i];
        const char *ans = a->ns ? a->ns : "";

        if (ans[0] != '\0' || !a->local || strcmp(a->local, "type") != 0) {
            return -1;
        }
    }
    if (x->child_count > 0 && !x->children) {
        return -1;
    }
    for (i = 0; i < x->child_count; i++) {
        const sp_node *f = &x->children[i];
        const char *var = NULL;
        const char **vals = NULL;
        size_t val_count = 0;
        int bit;

        if (!f->ns || strcmp(f->ns, MDG_MAM_DATA_NS) != 0 || !f->local ||
            strcmp(f->local, "field") != 0) {
            return -1;
        }
        if (form_field_attr_ok(f, &var) != 0) {
            return -1;
        }
        bit = form_field_bit(var);
        if (bit == 0 || (seen & (unsigned)bit) ||
            (bit == FF_INCLUDE_GROUPCHAT && room_mode)) {
            return -1;
        }
        seen |= (unsigned)bit;
        if (collect_values(f, &vals, &val_count) != 0) {
            return -1;
        }
        if (bit != FF_IDS && val_count != 1) {
            free_strv(vals);
            return -1;
        }
        switch (bit) {
        case FF_FORM_TYPE:
            if (strcmp(vals[0], MDG_MAM_NS) != 0) {
                free_strv(vals);
                return -1;
            }
            break;
        case FF_WITH: {
            mdg_jid jid;

            if (vals[0][0] == '\0' ||
                mdg_jid_parse(vals[0], &jid) != MDG_JID_OK ||
                !jid.has_localpart || jid.has_resource) {
                free_strv(vals);
                return -1;
            }
            memcpy(s->with_buf, jid.bare, sizeof s->with_buf);
            s->has_with = true;
            break;
        }
        case FF_START:
        case FF_END: {
            int64_t ms;

            if (vals[0][0] == '\0' ||
                mam_parse_datetime(vals[0], &ms) != 0) {
                free_strv(vals);
                return -1;
            }
            if (bit == FF_START) {
                s->has_start = true;
                s->start_ms = ms;
            } else {
                s->has_end = true;
                s->end_ms = ms + 1;
            }
            break;
        }
        case FF_AFTER_ID:
            if (vals[0][0] == '\0') {
                free_strv(vals);
                return -1;
            }
            s->filter_after_id = vals[0];
            break;
        case FF_BEFORE_ID:
            if (vals[0][0] == '\0') {
                free_strv(vals);
                return -1;
            }
            s->filter_before_id = vals[0];
            break;
        case FF_IDS: {
            size_t j;

            for (j = 0; j < val_count; j++) {
                if (vals[j][0] == '\0') {
                    free_strv(vals);
                    return -1;
                }
            }
            s->filter_ids = vals;
            s->filter_id_count = val_count;
            vals = NULL;
            break;
        }
        case FF_INCLUDE_GROUPCHAT:
            if (strcmp(vals[0], "1") == 0 || ascii_ieq(vals[0], "true")) {
                s->include_groupchat = true;
            } else if (strcmp(vals[0], "0") == 0 ||
                       ascii_ieq(vals[0], "false")) {
                s->include_groupchat = false;
            } else {
                free_strv(vals);
                return -1;
            }
            break;
        default:
            break;
        }
        free_strv(vals);
    }
    if ((seen & FF_FORM_TYPE) == 0) {
        return -1;
    }
    return 0;
}

static int mam_parse_query(const sp_node *query, mam_query_spec *s,
                           bool room_mode)
{
    size_t i;
    int seen_form = 0;
    int seen_set = 0;
    int seen_flip = 0;

    mam_spec_init(s);
    if (query->child_count > 0 && !query->children) {
        return -1;
    }
    for (i = 0; i < query->child_count; i++) {
        const sp_node *c = &query->children[i];
        const char *cns = c->ns ? c->ns : "";
        const char *clocal = c->local ? c->local : "";

        if (strcmp(cns, MDG_MAM_DATA_NS) == 0 && strcmp(clocal, "x") == 0) {
            if (seen_form) {
                return -1;
            }
            seen_form = 1;
            if (mam_parse_form(c, s, room_mode) != 0) {
                return -1;
            }
        } else if (strcmp(cns, MDG_MAM_RSM_NS) == 0 &&
                   strcmp(clocal, "set") == 0) {
            if (seen_set) {
                return -1;
            }
            seen_set = 1;
            if (mam_parse_rsm(c, s) != 0) {
                return -1;
            }
        } else if ((cns[0] == '\0' || strcmp(cns, MDG_MAM_NS) == 0) &&
                   strcmp(clocal, "flip-page") == 0) {
            if (seen_flip || c->attr_count != 0 || c->child_count != 0) {
                return -1;
            }
            seen_flip = 1;
            s->flip_page = true;
        } else {
            return -1;
        }
    }
    return 0;
}

/* ---- handlers ----------------------------------------------------------- */

static int handle_query_set(mdg_mam *m, const mdg_session *sender,
                            const sp_node *root, const sp_node *query,
                            const char *queryid, const char *archive,
                            const char *wire_from, bool room_mode,
                            mdg_out *out)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_archive_query q;
    xmp_archive_page page;
    xmp_status st;
    mam_query_spec spec;
    sg_node **nodes = NULL;
    size_t *lens = NULL;
    sg_node *iq = NULL;
    size_t i;
    size_t start = 0;
    size_t end = 0;
    bool backward;
    bool flip;
    bool build_failed = false;

    memset(&page, 0, sizeof page);
    memset(&spec, 0, sizeof spec);
    if (mam_parse_query(query, &spec, room_mode) != 0) {
        mam_spec_free(&spec);
        return fail_with_error(out, sender, root, wire_from, "modify",
                               "bad-request", "mam query malformed");
    }
    backward = spec.rsm_before != NULL || spec.rsm_last_page;
    flip = spec.flip_page;
    memset(&q, 0, sizeof q);
    q.with_jid = spec.has_with ? spec.with_buf : NULL;
    q.has_start = spec.has_start;
    q.start = spec.start_ms;
    q.has_end = spec.has_end;
    q.end = spec.end_ms;
    q.filter_ids = (const char *const *)spec.filter_ids;
    q.filter_id_count = spec.filter_id_count;
    q.filter_after_id = spec.filter_after_id;
    q.filter_before_id = spec.filter_before_id;
    q.rsm_after = spec.rsm_after;
    q.rsm_before = spec.rsm_before;
    q.rsm_last_page = spec.rsm_last_page;
    q.include_groupchat = room_mode
                              ? XMP_GC_NONE
                              : (spec.include_groupchat ? XMP_GC_INCLUDE
                                                        : XMP_GC_EXCLUDE);
    q.limit = spec.limit;

    xmp_error_clear(&err);
    st = xmp_read_begin(m->store, &tx, &err);
    if (st != XMP_OK || !tx) {
        log_store_error("read begin", st);
        mam_spec_free(&spec);
        return fail_with_error(out, sender, root, wire_from, "wait",
                               "internal-server-error", "mam read failed");
    }
    st = xmp_page(tx, archive, &q, &page, &err);
    xmp_rollback(tx);
    mam_spec_free(&spec);
    if (st != XMP_OK) {
        xmp_archive_page_free(&page);
        if (st == XMP_NOT_FOUND || st == XMP_INVALID_ARGUMENT) {
            return fail_with_error(out, sender, root, wire_from, "cancel",
                                   "item-not-found", "mam cursor unknown");
        }
        log_store_error("page", st);
        return fail_with_error(out, sender, root, wire_from, "wait",
                               "internal-server-error", "mam page failed");
    }

    if (page.count > 0) {
        nodes = calloc(page.count, sizeof *nodes);
        lens = calloc(page.count, sizeof *lens);
        if (!nodes || !lens) {
            build_failed = true;
        } else {
            for (i = 0; i < page.count; i++) {
                char *bytes = NULL;
                size_t blen = 0;

                if (mam_build_result_message(wire_from, sender->full,
                                             queryid, &page.items[i],
                                             &nodes[i]) != 0 ||
                    mdg_sg_serialize(nodes[i], &bytes, &blen) != MDG_SG_OK) {
                    free(bytes);
                    build_failed = true;
                    break;
                }
                free(bytes);
                lens[i] = blen;
            }
        }
    }

    if (!build_failed) {
        if (backward) {
            size_t total = 0;

            i = page.count;
            while (i > 0) {
                if (i == page.count ||
                    total + lens[i - 1] <= MDG_MAM_RESPONSE_XML_MAX) {
                    total += lens[i - 1];
                    i--;
                } else {
                    break;
                }
            }
            start = i;
            end = page.count;
        } else {
            size_t total = 0;

            i = 0;
            while (i < page.count) {
                if (i == 0 ||
                    total + lens[i] <= MDG_MAM_RESPONSE_XML_MAX) {
                    total += lens[i];
                    i++;
                } else {
                    break;
                }
            }
            start = 0;
            end = i;
        }
        iq = build_fin_iq(error_id(root), wire_from, sender->full, queryid,
                          page.complete && (end - start) == page.count,
                          end > start ? page.items[start].uid : NULL,
                          end > start ? page.items[end - 1].uid : NULL);
        if (!iq) {
            build_failed = true;
        }
    }

    if (build_failed) {
        for (i = 0; i < page.count; i++) {
            mdg_sg_free(nodes ? nodes[i] : NULL);
        }
        free(nodes);
        free(lens);
        xmp_archive_page_free(&page);
        return fail_with_error(out, sender, root, wire_from, "wait",
                               "internal-server-error",
                               "mam response build failed");
    }

    {
        size_t emitted = 0;
        size_t total = end - start;

        while (emitted < total) {
            size_t idx = flip ? end - 1 - emitted : start + emitted;
            sg_node *node = nodes[idx];

            nodes[idx] = NULL;
            if (mdg_out_add(out, sender->conn, node) != 0) {
                mdg_sg_free(node);
                build_failed = true;
                break;
            }
            emitted++;
        }
    }
    if (build_failed) {
        for (i = 0; i < page.count; i++) {
            mdg_sg_free(nodes ? nodes[i] : NULL);
        }
        free(nodes);
        free(lens);
        mdg_sg_free(iq);
        xmp_archive_page_free(&page);
        mdg_out_free(out);
        return -1;
    }
    for (i = 0; i < page.count; i++) {
        mdg_sg_free(nodes ? nodes[i] : NULL);
    }
    free(nodes);
    free(lens);
    xmp_archive_page_free(&page);
    if (mdg_out_add(out, sender->conn, iq) != 0) {
        mdg_sg_free(iq);
        mdg_out_free(out);
        return -1;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_MAM_COMPONENT, "serving mam query for %s",
            sender->full);
    return 0;
}

static int add_form_field(sg_node *x, const char *var, const char *type)
{
    sg_node *field = node_new(MDG_MAM_DATA_NS, "field");

    if (!field) {
        return -1;
    }
    if (node_add_attr(field, "var", var) != 0 ||
        node_add_attr(field, "type", type) != 0) {
        mdg_sg_free(field);
        return -1;
    }
    if (node_add_child(x, field) != 0) {
        mdg_sg_free(field);
        return -1;
    }
    return 0;
}

static sg_node *build_form_discovery_iq(const char *id, const char *from,
                                        const char *to, bool room_mode)
{
    sg_node *iq;
    sg_node *query = NULL;
    sg_node *x = NULL;
    sg_node *validate = NULL;
    sg_node *open = NULL;
    sg_node *ft;
    sg_node *idsf;

    iq = iq_new("result", id, from, to);
    if (!iq) {
        return NULL;
    }
    query = node_new(MDG_MAM_NS, "query");
    x = node_new(MDG_MAM_DATA_NS, "x");
    if (!query || !x) {
        goto fail;
    }
    if (node_add_attr(x, "type", "form") != 0 ||
        add_form_field(x, "FORM_TYPE", "hidden") != 0) {
        goto fail;
    }
    ft = (sg_node *)&x->children[x->child_count - 1];
    if (node_add_text_child(ft, MDG_MAM_DATA_NS, "value", MDG_MAM_NS) != 0) {
        goto fail;
    }
    if (add_form_field(x, "with", "jid-single") != 0 ||
        add_form_field(x, "start", "text-single") != 0 ||
        add_form_field(x, "end", "text-single") != 0 ||
        add_form_field(x, "before-id", "text-single") != 0 ||
        add_form_field(x, "after-id", "text-single") != 0 ||
        add_form_field(x, "ids", "list-multi") != 0) {
        goto fail;
    }
    idsf = (sg_node *)&x->children[x->child_count - 1];
    validate = node_new(MDG_MAM_XDATA_VALIDATE_NS, "validate");
    if (!validate ||
        node_add_attr(validate, "datatype", "xs:string") != 0) {
        goto fail;
    }
    open = node_new(MDG_MAM_XDATA_VALIDATE_NS, "open");
    if (!open) {
        goto fail;
    }
    if (node_add_child(validate, open) != 0) {
        goto fail;
    }
    open = NULL;
    if (node_add_child(idsf, validate) != 0) {
        goto fail;
    }
    validate = NULL;
    if (!room_mode &&
        add_form_field(x, "include-groupchat", "boolean") != 0) {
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
    mdg_sg_free(open);
    mdg_sg_free(validate);
    mdg_sg_free(x);
    mdg_sg_free(query);
    mdg_sg_free(iq);
    return NULL;
}

static sg_node *build_metadata_iq(const char *id, const char *from,
                                  const char *to,
                                  const xmp_archive_bounds *b,
                                  bool has_bounds)
{
    sg_node *iq;
    sg_node *md = NULL;
    sg_node *start = NULL;
    sg_node *end = NULL;
    char s_ts[21];
    char e_ts[21];

    iq = iq_new("result", id, from, to);
    if (!iq) {
        return NULL;
    }
    md = node_new(MDG_MAM_NS, "metadata");
    if (!md) {
        goto fail;
    }
    if (has_bounds) {
        if (mam_format_timestamp(b->first_ts, s_ts) != 0 ||
            mam_format_timestamp(b->last_ts, e_ts) != 0) {
            goto fail;
        }
        start = node_new(MDG_MAM_NS, "start");
        if (!start || node_add_attr(start, "id", b->first_uid) != 0 ||
            node_add_attr(start, "timestamp", s_ts) != 0) {
            goto fail;
        }
        end = node_new(MDG_MAM_NS, "end");
        if (!end || node_add_attr(end, "id", b->last_uid) != 0 ||
            node_add_attr(end, "timestamp", e_ts) != 0) {
            goto fail;
        }
        if (node_add_child(md, start) != 0) {
            goto fail;
        }
        start = NULL;
        if (node_add_child(md, end) != 0) {
            goto fail;
        }
        end = NULL;
    }
    if (node_add_child(iq, md) != 0) {
        goto fail;
    }
    md = NULL;
    return iq;
fail:
    mdg_sg_free(start);
    mdg_sg_free(end);
    mdg_sg_free(md);
    mdg_sg_free(iq);
    return NULL;
}

static int handle_query_get(const mdg_session *sender, const sp_node *root,
                            const sp_node *query, const char *wire_from,
                            bool room_mode, mdg_out *out)
{
    sg_node *iq;

    if (mdg_sp_attr(query, "queryid") != NULL || query->child_count > 0) {
        return fail_with_error(out, sender, root, wire_from, "modify",
                               "bad-request", "mam query get malformed");
    }
    iq = build_form_discovery_iq(error_id(root), wire_from, sender->full,
                                 room_mode);
    if (!iq) {
        mdg_out_free(out);
        return -1;
    }
    if (mdg_out_add(out, sender->conn, iq) != 0) {
        mdg_sg_free(iq);
        mdg_out_free(out);
        return -1;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_MAM_COMPONENT,
            "serving mam form discovery for %s", sender->full);
    return 0;
}

static int handle_metadata_get(mdg_mam *m, const mdg_session *sender,
                               const sp_node *root, const sp_node *metadata,
                               const char *archive, const char *wire_from,
                               mdg_out *out)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_status st;
    xmp_archive_bounds bounds;
    bool has_bounds = false;
    sg_node *iq;

    if (metadata->child_count > 0) {
        return fail_with_error(out, sender, root, wire_from, "modify",
                               "bad-request", "mam metadata has children");
    }
    memset(&bounds, 0, sizeof bounds);
    xmp_error_clear(&err);
    st = xmp_read_begin(m->store, &tx, &err);
    if (st != XMP_OK || !tx) {
        log_store_error("read begin", st);
        return fail_with_error(out, sender, root, wire_from, "wait",
                               "internal-server-error", "mam read failed");
    }
    st = xmp_bounds(tx, archive, &bounds, &has_bounds, &err);
    xmp_rollback(tx);
    if (st != XMP_OK) {
        log_store_error("bounds", st);
        return fail_with_error(out, sender, root, wire_from, "wait",
                               "internal-server-error", "mam bounds failed");
    }
    iq = build_metadata_iq(error_id(root), wire_from, sender->full, &bounds,
                           has_bounds);
    if (!iq) {
        return fail_with_error(out, sender, root, wire_from, "wait",
                               "internal-server-error",
                               "mam metadata build failed");
    }
    if (mdg_out_add(out, sender->conn, iq) != 0) {
        mdg_sg_free(iq);
        mdg_out_free(out);
        return -1;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_MAM_COMPONENT,
            "serving mam metadata for %s", sender->full);
    return 0;
}

void mdg_mam_init(mdg_mam *m, xmp_persistence *store)
{
    if (!m) {
        return;
    }
    m->store = store;
}

int mdg_mam_is_request(const sp_node *iq)
{
    size_t i;

    if (!iq || (iq->child_count > 0 && !iq->children)) {
        return 0;
    }
    for (i = 0; i < iq->child_count; i++) {
        const sp_node *c = &iq->children[i];

        if (c->ns && strcmp(c->ns, MDG_MAM_NS) == 0 && c->local &&
            (strcmp(c->local, "query") == 0 ||
             strcmp(c->local, "metadata") == 0)) {
            return 1;
        }
    }
    return 0;
}

int mdg_mam_handle_archive(mdg_mam *m, const mdg_session *sender,
                           const sp_node *root, const char *archive,
                           const char *wire_from, bool room_mode,
                           mdg_out *out)
{
    const char *type;
    const sp_node *child;
    const char *cns;
    const char *clocal;
    const char *queryid = NULL;
    int is_query;
    int is_meta;

    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof *out);
    if (!m || !m->store || !sender || !root || !archive || archive[0] == '\0' ||
        !wire_from || wire_from[0] == '\0') {
        return -1;
    }
    if (root->child_count > 0 && !root->children) {
        return -1;
    }
    if (root->child_count != 1) {
        return fail_with_error(out, sender, root, wire_from, "modify",
                               "bad-request", "mam iq must have exactly one child");
    }
    child = &root->children[0];
    cns = child->ns ? child->ns : "";
    clocal = child->local ? child->local : "";
    is_query = strcmp(cns, MDG_MAM_NS) == 0 && strcmp(clocal, "query") == 0;
    is_meta = strcmp(cns, MDG_MAM_NS) == 0 &&
              strcmp(clocal, "metadata") == 0;
    if (!is_query && !is_meta) {
        return fail_with_error(out, sender, root, wire_from, "modify",
                               "bad-request", "unexpected mam child");
    }

    /* Attribute scan. */
    {
        size_t i;
        int seen_queryid = 0;
        int seen_node = 0;

        if (child->attr_count > 0 && !child->attrs) {
            return -1;
        }
        for (i = 0; i < child->attr_count; i++) {
            const sp_attr *a = &child->attrs[i];
            const char *ans = a->ns ? a->ns : "";

            if (ans[0] != '\0' || !a->local) {
                return fail_with_error(out, sender, root, wire_from, "modify",
                                       "bad-request", "mam attribute ns");
            }
            if (is_query && strcmp(a->local, "queryid") == 0 &&
                !seen_queryid) {
                seen_queryid = 1;
                queryid = a->value ? a->value : "";
            } else if (is_query && strcmp(a->local, "node") == 0 &&
                       !seen_node) {
                seen_node = 1;
            } else {
                return fail_with_error(out, sender, root, wire_from, "modify",
                                       "bad-request",
                                       "mam attribute rejected");
            }
        }
        if (seen_node) {
            return fail_with_error(out, sender, root, wire_from, "cancel",
                                   "item-not-found", "mam node unsupported");
        }
    }

    type = mdg_sp_attr(root, "type");
    if (!type || (strcmp(type, "get") != 0 && strcmp(type, "set") != 0)) {
        return fail_with_error(out, sender, root, wire_from, "modify",
                               "bad-request", "unsupported iq type");
    }
    if (is_meta) {
        if (strcmp(type, "set") == 0) {
            return fail_with_error(out, sender, root, wire_from, "modify",
                                   "bad-request", "mam metadata set");
        }
        return handle_metadata_get(m, sender, root, child, archive, wire_from,
                                   out);
    }
    if (strcmp(type, "get") == 0) {
        return handle_query_get(sender, root, child, wire_from, room_mode,
                                out);
    }
    return handle_query_set(m, sender, root, child, queryid, archive,
                            wire_from, room_mode, out);
}

int mdg_mam_handle(mdg_mam *m, const mdg_session *sender,
                   const sp_node *root, mdg_out *out)
{
    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof *out);
    if (!m || !m->store || !sender || !root) {
        return -1;
    }
    return mdg_mam_handle_archive(m, sender, root, sender->bare, sender->bare,
                                  false, out);
}
