#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "mdg_mam.h"

#include "mdg_async.h"
#include "mdg_jid.h"
#include "mdg_log.h"
#include "regionq.h"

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
#define MDG_MAM_ARENA_CAP (MDG_MAM_RESPONSE_XML_MAX * 16u + 65536u)

/* ---- sg_node builders (arena-owned) ------------------------------------- */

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

static sg_node *node_new(rq_arena *a, const char *ns, const char *local)
{
    return mdg_sg_arena_node_new(a, ns ? ns : "", local);
}

static int node_add_attr(rq_arena *a, sg_node *n, const char *local,
                         const char *value)
{
    return mdg_sg_arena_node_add_attr(a, n, local, value);
}

/* Appends child to parent; the child container is copied into the parent's
 * arena array and the caller must not use child afterwards. */
static int node_add_child(rq_arena *a, sg_node *parent, sg_node *child)
{
    return mdg_sg_arena_node_add_child(a, parent, child);
}

static int node_add_text_child(rq_arena *a, sg_node *parent, const char *ns,
                               const char *local, const char *text)
{
    sg_node *c = node_new(a, ns, local);

    if (!c) {
        return -1;
    }
    if (text && mdg_sg_arena_node_set_text(a, c, text) != 0) {
        return -1;
    }
    if (node_add_child(a, parent, c) != 0) {
        return -1;
    }
    return 0;
}

static sg_node *iq_new(rq_arena *a, const char *type, const char *id,
                       const char *from, const char *to)
{
    sg_node *iq = node_new(a, MDG_MAM_CLIENT_NS, "iq");

    if (!iq) {
        return NULL;
    }
    if (node_add_attr(a, iq, "type", type) != 0 ||
        (id && node_add_attr(a, iq, "id", id) != 0) ||
        (from && node_add_attr(a, iq, "from", from) != 0) ||
        (to && node_add_attr(a, iq, "to", to) != 0)) {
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

static int mam_error(rq_arena *a, mdg_out *out, const mdg_session *sender,
                     const sp_node *root, const char *wire_from,
                     const char *err_type, const char *condition,
                     const char *reason)
{
    sg_node *stanza = NULL;

    mdg_log(MDG_LOG_INFO, MDG_MAM_COMPONENT,
            "sending error to sender: %s (%s)", condition, reason);
    if (mdg_sg_iq_error_a(error_id(root), wire_from, sender->full, err_type,
                          condition, root, a, &stanza) != MDG_SG_OK ||
        !stanza) {
        return -1;
    }
    if (mdg_out_add(out, sender->conn, stanza) != 0) {
        return -1;
    }
    return 0;
}

static int fail_with_error(rq_arena *a, mdg_out *out,
                           const mdg_session *sender, const sp_node *root,
                           const char *wire_from, const char *err_type,
                           const char *condition, const char *reason)
{
    if (mam_error(a, out, sender, root, wire_from, err_type, condition,
                  reason) != 0) {
        mdg_out_free(out);
        return -1;
    }
    return 0;
}

/* ---- response builders -------------------------------------------------- */

static sg_node *build_fin_iq(rq_arena *a, const char *id, const char *from,
                             const char *to, const char *queryid,
                             bool complete, const char *first_uid,
                             const char *last_uid)
{
    sg_node *iq = iq_new(a, "result", id, from, to);
    sg_node *fin = NULL;
    sg_node *set = NULL;

    if (!iq) {
        return NULL;
    }
    fin = node_new(a, MDG_MAM_NS, "fin");
    if (!fin) {
        return NULL;
    }
    if ((complete && node_add_attr(a, fin, "complete", "true") != 0) ||
        (queryid && node_add_attr(a, fin, "queryid", queryid) != 0)) {
        return NULL;
    }
    set = node_new(a, MDG_MAM_RSM_NS, "set");
    if (!set) {
        return NULL;
    }
    if (first_uid && last_uid) {
        if (node_add_text_child(a, set, MDG_MAM_RSM_NS, "first", first_uid) !=
                0 ||
            node_add_text_child(a, set, MDG_MAM_RSM_NS, "last", last_uid) !=
                0) {
            return NULL;
        }
    }
    if (node_add_child(a, fin, set) != 0) {
        return NULL;
    }
    if (node_add_child(a, iq, fin) != 0) {
        return NULL;
    }
    return iq;
}

static int mam_build_result_message(rq_arena *a, const char *archive,
                                    const char *requester_full,
                                    const char *queryid,
                                    const xmp_archived_message *row,
                                    sg_node **out)
{
    sg_node *msg = node_new(a, MDG_MAM_CLIENT_NS, "message");
    sg_node *result = NULL;
    sg_node *fwd = NULL;
    sg_node *delay = NULL;
    char stamp[21];

    *out = NULL;
    if (!msg) {
        return -1;
    }
    if (node_add_attr(a, msg, "from", archive) != 0 ||
        node_add_attr(a, msg, "to", requester_full) != 0) {
        goto fail;
    }
    result = node_new(a, MDG_MAM_NS, "result");
    if (!result) {
        goto fail;
    }
    if (node_add_attr(a, result, "id", row->uid) != 0 ||
        (queryid && node_add_attr(a, result, "queryid", queryid) != 0)) {
        goto fail;
    }
    fwd = node_new(a, MDG_MAM_FORWARD_NS, "forwarded");
    if (!fwd) {
        goto fail;
    }
    if (mam_format_timestamp(row->ts, stamp) != 0) {
        goto fail;
    }
    delay = node_new(a, MDG_MAM_DELAY_NS, "delay");
    if (!delay || node_add_attr(a, delay, "stamp", stamp) != 0) {
        goto fail;
    }
    if (node_add_child(a, fwd, delay) != 0) {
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
        if (mdg_sg_from_sp_a(sp, NULL, a, &inner) != MDG_SG_OK || !inner) {
            mdg_sp_free(sp);
            goto fail;
        }
        mdg_sp_free(sp);
        if (node_add_child(a, fwd, inner) != 0) {
            goto fail;
        }
    }
    if (node_add_child(a, result, fwd) != 0) {
        goto fail;
    }
    fwd = NULL;
    if (node_add_child(a, msg, result) != 0) {
        goto fail;
    }
    result = NULL;
    *out = msg;
    return 0;
fail:
    (void)delay;
    (void)fwd;
    (void)result;
    (void)msg;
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
            (bit == FF_INCLUDE_GROUPCHAT && room_mode) ||
            (bit == FF_WITH && room_mode)) {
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
                            rq_arena *a, mdg_out *out)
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
        return fail_with_error(a, out, sender, root, wire_from, "modify",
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
        return fail_with_error(a, out, sender, root, wire_from, "wait",
                               "internal-server-error", "mam read failed");
    }
    st = xmp_page(tx, archive, &q, &page, &err);
    xmp_rollback(tx);
    mam_spec_free(&spec);
    if (st != XMP_OK) {
        xmp_archive_page_free(&page);
        if (st == XMP_NOT_FOUND || st == XMP_INVALID_ARGUMENT) {
            return fail_with_error(a, out, sender, root, wire_from, "cancel",
                                   "item-not-found", "mam cursor unknown");
        }
        log_store_error("page", st);
        return fail_with_error(a, out, sender, root, wire_from, "wait",
                               "internal-server-error", "mam page failed");
    }

    if (page.count > 0) {
        nodes = calloc(page.count, sizeof *nodes);
        lens = calloc(page.count, sizeof *lens);
        if (!nodes || !lens) {
            build_failed = true;
        } else {
            /* First pass measures each result message in the arena and
             * resets between rows; any corrupt blob fails the whole page. */
            for (i = 0; i < page.count; i++) {
                sg_node *tmp = NULL;
                char *bytes = NULL;
                size_t blen = 0;

                if (mam_build_result_message(a, wire_from, sender->full,
                                             queryid, &page.items[i],
                                             &tmp) != 0 ||
                    mdg_sg_serialize(tmp, &bytes, &blen) != MDG_SG_OK) {
                    free(bytes);
                    build_failed = true;
                    break;
                }
                free(bytes);
                lens[i] = blen;
                rq_reset(a);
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
        rq_reset(a);
        iq = build_fin_iq(a, error_id(root), wire_from, sender->full,
                          queryid, page.complete && (end - start) == page.count,
                          end > start ? page.items[start].uid : NULL,
                          end > start ? page.items[end - 1].uid : NULL);
        if (!iq) {
            build_failed = true;
        } else {
            for (i = start; i < end; i++) {
                if (mam_build_result_message(a, wire_from, sender->full,
                                             queryid, &page.items[i],
                                             &nodes[i]) != 0) {
                    build_failed = true;
                    break;
                }
            }
        }
    }

    if (build_failed) {
        rq_reset(a);
        free(nodes);
        free(lens);
        xmp_archive_page_free(&page);
        return fail_with_error(a, out, sender, root, wire_from, "wait",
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
                build_failed = true;
                break;
            }
            emitted++;
        }
    }
    if (build_failed) {
        free(nodes);
        free(lens);
        xmp_archive_page_free(&page);
        mdg_out_free(out);
        return -1;
    }
    free(nodes);
    free(lens);
    xmp_archive_page_free(&page);
    if (mdg_out_add(out, sender->conn, iq) != 0) {
        mdg_out_free(out);
        return -1;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_MAM_COMPONENT, "serving mam query for %s",
            sender->full);
    return 0;
}

static int add_form_field(rq_arena *a, sg_node *x, const char *var,
                          const char *type)
{
    sg_node *field = node_new(a, MDG_MAM_DATA_NS, "field");

    if (!field) {
        return -1;
    }
    if (node_add_attr(a, field, "var", var) != 0 ||
        node_add_attr(a, field, "type", type) != 0) {
        return -1;
    }
    if (node_add_child(a, x, field) != 0) {
        return -1;
    }
    return 0;
}

static sg_node *build_form_discovery_iq(rq_arena *a, const char *id,
                                        const char *from, const char *to,
                                        bool room_mode)
{
    sg_node *iq;
    sg_node *query = NULL;
    sg_node *x = NULL;
    sg_node *validate = NULL;
    sg_node *open = NULL;
    sg_node *ft;
    sg_node *idsf;

    iq = iq_new(a, "result", id, from, to);
    if (!iq) {
        return NULL;
    }
    query = node_new(a, MDG_MAM_NS, "query");
    x = node_new(a, MDG_MAM_DATA_NS, "x");
    if (!query || !x) {
        goto fail;
    }
    if (node_add_attr(a, x, "type", "form") != 0 ||
        add_form_field(a, x, "FORM_TYPE", "hidden") != 0) {
        goto fail;
    }
    ft = (sg_node *)&x->children[x->child_count - 1];
    if (node_add_text_child(a, ft, MDG_MAM_DATA_NS, "value", MDG_MAM_NS) !=
        0) {
        goto fail;
    }
    if (add_form_field(a, x, "with", "jid-single") != 0 ||
        add_form_field(a, x, "start", "text-single") != 0 ||
        add_form_field(a, x, "end", "text-single") != 0 ||
        add_form_field(a, x, "before-id", "text-single") != 0 ||
        add_form_field(a, x, "after-id", "text-single") != 0 ||
        add_form_field(a, x, "ids", "list-multi") != 0) {
        goto fail;
    }
    idsf = (sg_node *)&x->children[x->child_count - 1];
    validate = node_new(a, MDG_MAM_XDATA_VALIDATE_NS, "validate");
    if (!validate ||
        node_add_attr(a, validate, "datatype", "xs:string") != 0) {
        goto fail;
    }
    open = node_new(a, MDG_MAM_XDATA_VALIDATE_NS, "open");
    if (!open) {
        goto fail;
    }
    if (node_add_child(a, validate, open) != 0) {
        goto fail;
    }
    open = NULL;
    if (node_add_child(a, idsf, validate) != 0) {
        goto fail;
    }
    validate = NULL;
    if (!room_mode &&
        add_form_field(a, x, "include-groupchat", "boolean") != 0) {
        goto fail;
    }
    if (node_add_child(a, query, x) != 0) {
        goto fail;
    }
    x = NULL;
    if (node_add_child(a, iq, query) != 0) {
        goto fail;
    }
    return iq;
fail:
    (void)open;
    (void)validate;
    (void)x;
    (void)query;
    (void)iq;
    return NULL;
}

static sg_node *build_metadata_iq(rq_arena *a, const char *id,
                                  const char *from, const char *to,
                                  const xmp_archive_bounds *b,
                                  bool has_bounds)
{
    sg_node *iq;
    sg_node *md = NULL;
    sg_node *start = NULL;
    sg_node *end = NULL;
    char s_ts[21];
    char e_ts[21];

    iq = iq_new(a, "result", id, from, to);
    if (!iq) {
        return NULL;
    }
    md = node_new(a, MDG_MAM_NS, "metadata");
    if (!md) {
        goto fail;
    }
    if (has_bounds) {
        if (mam_format_timestamp(b->first_ts, s_ts) != 0 ||
            mam_format_timestamp(b->last_ts, e_ts) != 0) {
            goto fail;
        }
        start = node_new(a, MDG_MAM_NS, "start");
        if (!start || node_add_attr(a, start, "id", b->first_uid) != 0 ||
            node_add_attr(a, start, "timestamp", s_ts) != 0) {
            goto fail;
        }
        end = node_new(a, MDG_MAM_NS, "end");
        if (!end || node_add_attr(a, end, "id", b->last_uid) != 0 ||
            node_add_attr(a, end, "timestamp", e_ts) != 0) {
            goto fail;
        }
        if (node_add_child(a, md, start) != 0) {
            goto fail;
        }
        start = NULL;
        if (node_add_child(a, md, end) != 0) {
            goto fail;
        }
        end = NULL;
    }
    if (node_add_child(a, iq, md) != 0) {
        goto fail;
    }
    md = NULL;
    return iq;
fail:
    (void)start;
    (void)end;
    (void)md;
    (void)iq;
    return NULL;
}

static int handle_query_get(rq_arena *a, const mdg_session *sender,
                            const sp_node *root, const sp_node *query,
                            const char *wire_from, bool room_mode,
                            mdg_out *out)
{
    sg_node *iq;

    if (mdg_sp_attr(query, "queryid") != NULL || query->child_count > 0) {
        return fail_with_error(a, out, sender, root, wire_from, "modify",
                               "bad-request", "mam query get malformed");
    }
    iq = build_form_discovery_iq(a, error_id(root), wire_from, sender->full,
                                 room_mode);
    if (!iq) {
        mdg_out_free(out);
        return -1;
    }
    if (mdg_out_add(out, sender->conn, iq) != 0) {
        mdg_out_free(out);
        return -1;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_MAM_COMPONENT,
            "serving mam form discovery for %s", sender->full);
    return 0;
}

static int handle_metadata_get(rq_arena *a, mdg_mam *m,
                               const mdg_session *sender, const sp_node *root,
                               const sp_node *metadata, const char *archive,
                               const char *wire_from, mdg_out *out)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_status st;
    xmp_archive_bounds bounds;
    bool has_bounds = false;
    sg_node *iq;

    if (metadata->child_count > 0) {
        return fail_with_error(a, out, sender, root, wire_from, "modify",
                               "bad-request", "mam metadata has children");
    }
    memset(&bounds, 0, sizeof bounds);
    xmp_error_clear(&err);
    st = xmp_read_begin(m->store, &tx, &err);
    if (st != XMP_OK || !tx) {
        log_store_error("read begin", st);
        return fail_with_error(a, out, sender, root, wire_from, "wait",
                               "internal-server-error", "mam read failed");
    }
    st = xmp_bounds(tx, archive, &bounds, &has_bounds, &err);
    xmp_rollback(tx);
    if (st != XMP_OK) {
        log_store_error("bounds", st);
        return fail_with_error(a, out, sender, root, wire_from, "wait",
                               "internal-server-error", "mam bounds failed");
    }
    iq = build_metadata_iq(a, error_id(root), wire_from, sender->full,
                           &bounds, has_bounds);
    if (!iq) {
        rq_reset(a);
        return fail_with_error(a, out, sender, root, wire_from, "wait",
                               "internal-server-error",
                               "mam metadata build failed");
    }
    if (mdg_out_add(out, sender->conn, iq) != 0) {
        mdg_out_free(out);
        return -1;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_MAM_COMPONENT,
            "serving mam metadata for %s", sender->full);
    return 0;
}

/* ---- MAM preferences (XEP-0441) ----------------------------------------- */

typedef mdg_mam_prefs_spec prefs_spec;

enum { PREFS_PARSE_OK = 0, PREFS_PARSE_BAD = 1, PREFS_PARSE_ALLOC = -1 };

void mdg_mam_prefs_spec_free(mdg_mam_prefs_spec *s)
{
    size_t i;

    if (!s) {
        return;
    }
    for (i = 0; i < s->always_count; i++) {
        free(s->always[i]);
    }
    for (i = 0; i < s->never_count; i++) {
        free(s->never[i]);
    }
    memset(s, 0, sizeof *s);
}

static int prefs_is_ws(const char *s)
{
    if (!s) {
        return 1;
    }
    for (; *s; s++) {
        if (*s != ' ' && *s != '\t' && *s != '\r' && *s != '\n') {
            return 0;
        }
    }
    return 1;
}

static int prefs_list_add(char **items, size_t *count, const char *jid)
{
    size_t i;
    char *copy;

    for (i = 0; i < *count; i++) {
        if (strcmp(items[i], jid) == 0) {
            return PREFS_PARSE_OK;
        }
    }
    if (*count >= MDG_MAM_PREFS_MAX_JIDS) {
        return PREFS_PARSE_BAD;
    }
    copy = dup_str(jid);
    if (!copy) {
        return PREFS_PARSE_ALLOC;
    }
    items[(*count)++] = copy;
    return PREFS_PARSE_OK;
}

static int prefs_parse_set(const sp_node *prefs, prefs_spec *out)
{
    const char *def = NULL;
    int seen_always = 0;
    int seen_never = 0;
    size_t i;

    if (prefs->attr_count > 0 && !prefs->attrs) {
        return PREFS_PARSE_ALLOC;
    }
    for (i = 0; i < prefs->attr_count; i++) {
        const sp_attr *a = &prefs->attrs[i];
        const char *ans = a->ns ? a->ns : "";

        if (ans[0] != '\0' || !a->local ||
            strcmp(a->local, "default") != 0 || def) {
            return PREFS_PARSE_BAD;
        }
        def = a->value;
    }
    if (!def) {
        return PREFS_PARSE_BAD;
    }
    if (strcmp(def, "always") == 0) {
        out->default_pref = XMP_MAM_DEFAULT_ALWAYS;
    } else if (strcmp(def, "never") == 0) {
        out->default_pref = XMP_MAM_DEFAULT_NEVER;
    } else if (strcmp(def, "roster") == 0) {
        out->default_pref = XMP_MAM_DEFAULT_ROSTER;
    } else {
        return PREFS_PARSE_BAD;
    }
    if (!prefs_is_ws(prefs->text)) {
        return PREFS_PARSE_BAD;
    }
    if (prefs->child_count > 0 && !prefs->children) {
        return PREFS_PARSE_ALLOC;
    }
    for (i = 0; i < prefs->child_count; i++) {
        const sp_node *c = &prefs->children[i];
        const char *cns = c->ns ? c->ns : "";
        char **items;
        size_t *count;
        size_t j;

        if (strcmp(cns, MDG_MAM_NS) != 0 || !c->local) {
            return PREFS_PARSE_BAD;
        }
        if (strcmp(c->local, "always") == 0) {
            if (seen_always) {
                return PREFS_PARSE_BAD;
            }
            seen_always = 1;
            items = out->always;
            count = &out->always_count;
        } else if (strcmp(c->local, "never") == 0) {
            if (seen_never) {
                return PREFS_PARSE_BAD;
            }
            seen_never = 1;
            items = out->never;
            count = &out->never_count;
        } else {
            return PREFS_PARSE_BAD;
        }
        if (c->attr_count != 0 || !prefs_is_ws(c->text)) {
            return PREFS_PARSE_BAD;
        }
        if (c->child_count > 0 && !c->children) {
            return PREFS_PARSE_ALLOC;
        }
        for (j = 0; j < c->child_count; j++) {
            const sp_node *jn = &c->children[j];
            const char *val;
            mdg_jid jid;
            int rc;

            if (!jn->ns || strcmp(jn->ns, MDG_MAM_NS) != 0 || !jn->local ||
                strcmp(jn->local, "jid") != 0) {
                return PREFS_PARSE_BAD;
            }
            if (jn->attr_count != 0 || jn->child_count != 0) {
                return PREFS_PARSE_BAD;
            }
            val = jn->text ? jn->text : "";
            if (val[0] == '\0' || mdg_jid_parse(val, &jid) != MDG_JID_OK ||
                !jid.has_localpart) {
                return PREFS_PARSE_BAD;
            }
            rc = prefs_list_add(items, count,
                                jid.has_resource ? jid.full : jid.bare);
            if (rc != PREFS_PARSE_OK) {
                return rc;
            }
        }
    }
    return PREFS_PARSE_OK;
}

static int prefs_jid_cmp(const void *a, const void *b)
{
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;

    return strcmp(sa, sb);
}

static void prefs_spec_sort(prefs_spec *s)
{
    if (s->always_count > 1) {
        qsort(s->always, s->always_count, sizeof s->always[0],
              prefs_jid_cmp);
    }
    if (s->never_count > 1) {
        qsort(s->never, s->never_count, sizeof s->never[0], prefs_jid_cmp);
    }
}

static int prefs_spec_overlap(const prefs_spec *s)
{
    size_t i;
    size_t j;

    for (i = 0; i < s->always_count; i++) {
        for (j = 0; j < s->never_count; j++) {
            if (strcmp(s->always[i], s->never[j]) == 0) {
                return 1;
            }
        }
    }
    return 0;
}

int mdg_mam_prefs_parse_set(const sp_node *prefs, mdg_mam_prefs_spec *out)
{
    int rc;

    if (!prefs || !out) {
        return MDG_MAM_PREFS_PARSE_BAD;
    }
    memset(out, 0, sizeof *out);
    rc = prefs_parse_set(prefs, out);
    if (rc != PREFS_PARSE_OK) {
        mdg_mam_prefs_spec_free(out);
        return rc == PREFS_PARSE_ALLOC ? MDG_MAM_PREFS_PARSE_ALLOC
                                       : MDG_MAM_PREFS_PARSE_BAD;
    }
    prefs_spec_sort(out);
    if (prefs_spec_overlap(out)) {
        mdg_mam_prefs_spec_free(out);
        return MDG_MAM_PREFS_PARSE_OVERLAP;
    }
    return MDG_MAM_PREFS_PARSE_OK;
}

void mdg_mam_prefs_to_xmp(mdg_mam_prefs_spec *s, xmp_mam_prefs *p)
{
    if (!p) {
        return;
    }
    memset(p, 0, sizeof *p);
    if (!s) {
        return;
    }
    p->default_pref = s->default_pref;
    p->always.items = s->always;
    p->always.count = s->always_count;
    p->never.items = s->never;
    p->never.count = s->never_count;
}

int mdg_mam_prefs_set_txn(xmp_txn *tx, const char *owner,
                          const xmp_mam_prefs *prefs, xmp_error *err)
{
    return (int)xmp_mam_prefs_set(tx, owner, prefs, err);
}

static const char *prefs_default_str(xmp_mam_default d)
{
    switch (d) {
    case XMP_MAM_DEFAULT_NEVER:
        return "never";
    case XMP_MAM_DEFAULT_ROSTER:
        return "roster";
    case XMP_MAM_DEFAULT_ALWAYS:
    default:
        return "always";
    }
}

static int add_prefs_jid_list(rq_arena *a, sg_node *prefs, const char *name,
                              char *const *items, size_t count)
{
    sg_node *list = node_new(a, MDG_MAM_NS, name);
    size_t i;

    if (!list) {
        return -1;
    }
    for (i = 0; i < count; i++) {
        if (node_add_text_child(a, list, MDG_MAM_NS, "jid", items[i]) != 0) {
            return -1;
        }
    }
    if (node_add_child(a, prefs, list) != 0) {
        return -1;
    }
    return 0;
}

sg_node *mdg_mam_prefs_node_a(rq_arena *a, const xmp_mam_prefs *p)
{
    sg_node *prefs = node_new(a, MDG_MAM_NS, "prefs");

    if (!prefs || !p) {
        return NULL;
    }
    if (node_add_attr(a, prefs, "default",
                      prefs_default_str(p->default_pref)) != 0 ||
        add_prefs_jid_list(a, prefs, "always", p->always.items,
                           p->always.count) != 0 ||
        add_prefs_jid_list(a, prefs, "never", p->never.items,
                           p->never.count) != 0) {
        return NULL;
    }
    return prefs;
}

static sg_node *build_prefs_result_iq(rq_arena *a, const sp_node *root,
                                      const mdg_session *sender,
                                      sg_node *prefs)
{
    sg_node *iq = iq_new(a, "result", error_id(root), sender->bare,
                         sender->full);

    if (!iq) {
        return NULL;
    }
    if (node_add_child(a, iq, prefs) != 0) {
        return NULL;
    }
    return iq;
}

sg_node *mdg_mam_prefs_result_a(rq_arena *a, const sp_node *root,
                                const char *bare, const char *full,
                                const xmp_mam_prefs *p)
{
    sg_node *prefs = mdg_mam_prefs_node_a(a, p);
    sg_node *iq;

    if (!prefs || !bare || !full) {
        return NULL;
    }
    iq = iq_new(a, "result", error_id(root), bare, full);
    if (!iq) {
        return NULL;
    }
    if (node_add_child(a, iq, prefs) != 0) {
        return NULL;
    }
    return iq;
}

int mdg_mam_prefs_measure(const xmp_mam_prefs *p)
{
    rq_arena *a;
    sg_node *node;
    int measure;

    if (!p) {
        return -1;
    }
    a = rq_arena_new(MDG_MAM_PREFS_MAX_JIDS * 2u *
                         (MDG_JID_MAX + 128u) +
                     16384u);
    if (!a) {
        return -1;
    }
    node = mdg_mam_prefs_node_a(a, p);
    if (!node) {
        rq_arena_destroy(a);
        return -1;
    }
    measure = mdg_sg_measure(node, MDG_MAM_PREFS_XML_MAX);
    rq_arena_destroy(a);
    return measure;
}

static int handle_prefs_get(rq_arena *a, mdg_mam *m,
                            const mdg_session *sender, const sp_node *root,
                            const sp_node *prefs, mdg_out *out)
{
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_mam_prefs pref;
    bool found = false;
    xmp_status st;
    sg_node *prefs_node;
    sg_node *iq;
    int measure;

    if (prefs->attr_count > 0 && !prefs->attrs) {
        return -1;
    }
    if (prefs->attr_count != 0 || prefs->child_count != 0 ||
        (prefs->text && prefs->text[0] != '\0')) {
        return fail_with_error(a, out, sender, root, sender->bare, "modify",
                               "bad-request", "mam prefs get malformed");
    }
    memset(&pref, 0, sizeof pref);
    xmp_error_clear(&err);
    st = xmp_read_begin(m->store, &tx, &err);
    if (st != XMP_OK || !tx) {
        log_store_error("prefs read begin", st);
        return fail_with_error(a, out, sender, root, sender->bare, "wait",
                               "internal-server-error", "mam prefs read failed");
    }
    st = xmp_mam_prefs_get(tx, sender->bare, &pref, &found, &err);
    xmp_rollback(tx);
    if (st != XMP_OK) {
        xmp_mam_prefs_free(&pref);
        log_store_error("prefs get", st);
        return fail_with_error(a, out, sender, root, sender->bare, "wait",
                               "internal-server-error", "mam prefs get failed");
    }
    prefs_node = mdg_mam_prefs_node_a(a, &pref);
    xmp_mam_prefs_free(&pref);
    if (!prefs_node) {
        return -1;
    }
    measure = mdg_sg_measure(prefs_node, MDG_MAM_PREFS_XML_MAX);
    if (measure == 0) {
        mdg_log(MDG_LOG_ERROR, MDG_MAM_COMPONENT,
                "stored mam prefs for %s exceed response budget",
                sender->bare);
        rq_reset(a);
        return fail_with_error(a, out, sender, root, sender->bare, "wait",
                               "internal-server-error", "mam prefs too large");
    }
    if (measure < 0) {
        return -1;
    }
    iq = build_prefs_result_iq(a, root, sender, prefs_node);
    if (!iq) {
        return -1;
    }
    if (mdg_out_add(out, sender->conn, iq) != 0) {
        mdg_out_free(out);
        return -1;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_MAM_COMPONENT, "serving mam prefs for %s",
            sender->full);
    return 0;
}

static int handle_prefs_set(rq_arena *a, mdg_mam *m,
                            const mdg_session *sender, const sp_node *root,
                            const sp_node *prefs, mdg_out *out)
{
    prefs_spec spec;
    xmp_mam_prefs store_prefs;
    xmp_txn *tx = NULL;
    xmp_error err;
    xmp_status st;
    sg_node *prefs_node;
    sg_node *iq;
    int rc;
    int measure;

    memset(&spec, 0, sizeof spec);
    rc = mdg_mam_prefs_parse_set(prefs, &spec);
    if (rc != MDG_MAM_PREFS_PARSE_OK) {
        mdg_mam_prefs_spec_free(&spec);
        if (rc == MDG_MAM_PREFS_PARSE_ALLOC) {
            mdg_log(MDG_LOG_ERROR, MDG_MAM_COMPONENT,
                    "mam prefs parse allocation failed for %s", sender->bare);
            return fail_with_error(a, out, sender, root, sender->bare, "wait",
                                   "internal-server-error",
                                   "mam prefs parse failed");
        }
        if (rc == MDG_MAM_PREFS_PARSE_OVERLAP) {
            return fail_with_error(a, out, sender, root, sender->bare,
                                   "modify", "bad-request",
                                   "mam prefs jid overlap");
        }
        return fail_with_error(a, out, sender, root, sender->bare, "modify",
                               "bad-request", "mam prefs malformed");
    }
    mdg_mam_prefs_to_xmp(&spec, &store_prefs);
    prefs_node = mdg_mam_prefs_node_a(a, &store_prefs);
    if (!prefs_node) {
        mdg_mam_prefs_spec_free(&spec);
        return -1;
    }
    measure = mdg_sg_measure(prefs_node, MDG_MAM_PREFS_XML_MAX);
    if (measure == 0) {
        mdg_log(MDG_LOG_ERROR, MDG_MAM_COMPONENT,
                "mam prefs response for %s exceeds budget", sender->bare);
        mdg_mam_prefs_spec_free(&spec);
        rq_reset(a);
        return fail_with_error(a, out, sender, root, sender->bare, "cancel",
                               "resource-constraint", "mam prefs too large");
    }
    if (measure < 0) {
        mdg_mam_prefs_spec_free(&spec);
        return -1;
    }
    iq = build_prefs_result_iq(a, root, sender, prefs_node);
    if (!iq) {
        mdg_mam_prefs_spec_free(&spec);
        return -1;
    }
    xmp_error_clear(&err);
    st = (MDG_NOTE_SYNC_WRITE(), xmp_write_begin(m->store, &tx, &err));
    if (st != XMP_OK || !tx) {
        mdg_mam_prefs_spec_free(&spec);
        log_store_error("prefs write begin", st);
        rq_reset(a);
        return fail_with_error(a, out, sender, root, sender->bare, "wait",
                               "internal-server-error",
                               "mam prefs write failed");
    }
    st = (xmp_status)mdg_mam_prefs_set_txn(tx, sender->bare, &store_prefs,
                                           &err);
    if (st != XMP_OK) {
        xmp_rollback(tx);
        mdg_mam_prefs_spec_free(&spec);
        log_store_error("prefs set", st);
        rq_reset(a);
        return fail_with_error(a, out, sender, root, sender->bare, "wait",
                               "internal-server-error", "mam prefs set failed");
    }
    xmp_error_clear(&err);
    st = xmp_commit(tx, &err);
    if (st != XMP_OK) {
        mdg_mam_prefs_spec_free(&spec);
        log_store_error("prefs commit", st);
        rq_reset(a);
        return fail_with_error(a, out, sender, root, sender->bare, "wait",
                               "internal-server-error",
                               "mam prefs commit failed");
    }
    mdg_mam_prefs_spec_free(&spec);
    if (mdg_out_add(out, sender->conn, iq) != 0) {
        mdg_out_free(out);
        return -1;
    }
    mdg_log(MDG_LOG_DEBUG, MDG_MAM_COMPONENT, "updated mam prefs for %s",
            sender->full);
    return 0;
}

static int handle_prefs(rq_arena *a, mdg_mam *m, const mdg_session *sender,
                        const sp_node *root, const sp_node *prefs,
                        mdg_out *out)
{
    const char *type = mdg_sp_attr(root, "type");

    if (!type || (strcmp(type, "get") != 0 && strcmp(type, "set") != 0)) {
        return fail_with_error(a, out, sender, root, sender->bare, "modify",
                               "bad-request", "unsupported iq type");
    }
    if (strcmp(type, "get") == 0) {
        return handle_prefs_get(a, m, sender, root, prefs, out);
    }
    return handle_prefs_set(a, m, sender, root, prefs, out);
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
             strcmp(c->local, "metadata") == 0 ||
             strcmp(c->local, "prefs") == 0)) {
            return 1;
        }
    }
    return 0;
}

int mdg_mam_is_prefs_set_request(const sp_node *root)
{
    const sp_node *child;
    const char *type;

    if (!root || root->child_count != 1 || !root->children)
        return 0;
    child = &root->children[0];
    if (!child->ns || strcmp(child->ns, MDG_MAM_NS) != 0 || !child->local ||
        strcmp(child->local, "prefs") != 0)
        return 0;
    type = mdg_sp_attr(root, "type");
    return type && strcmp(type, "set") == 0;
}

static int mam_out_begin(mdg_out *out, rq_arena **arena)
{
    rq_arena *a;

    a = rq_arena_new(MDG_MAM_ARENA_CAP);
    if (!a) {
        return -1;
    }
    if (mdg_out_init_arena(out, a) != 0) {
        rq_arena_destroy(a);
        return -1;
    }
    *arena = a;
    return 0;
}

static int mam_handle_archive_impl(mdg_mam *m, const mdg_session *sender,
                                   const sp_node *root, const char *archive,
                                   const char *wire_from, bool room_mode,
                                   rq_arena *ar, mdg_out *out)
{
    const char *type;
    const sp_node *child;
    const char *cns;
    const char *clocal;
    const char *queryid = NULL;
    int is_query;
    int is_meta;

    if (root->child_count > 0 && !root->children) {
        return -1;
    }
    if (root->child_count != 1) {
        return fail_with_error(ar, out, sender, root, wire_from, "modify",
                               "bad-request",
                               "mam iq must have exactly one child");
    }
    child = &root->children[0];
    cns = child->ns ? child->ns : "";
    clocal = child->local ? child->local : "";
    is_query = strcmp(cns, MDG_MAM_NS) == 0 && strcmp(clocal, "query") == 0;
    is_meta = strcmp(cns, MDG_MAM_NS) == 0 &&
              strcmp(clocal, "metadata") == 0;
    if (!is_query && !is_meta) {
        return fail_with_error(ar, out, sender, root, wire_from, "modify",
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
            const sp_attr *at = &child->attrs[i];
            const char *ans = at->ns ? at->ns : "";

            if (ans[0] != '\0' || !at->local) {
                return fail_with_error(ar, out, sender, root, wire_from,
                                       "modify", "bad-request",
                                       "mam attribute ns");
            }
            if (is_query && strcmp(at->local, "queryid") == 0 &&
                !seen_queryid) {
                seen_queryid = 1;
                queryid = at->value ? at->value : "";
            } else if (is_query && strcmp(at->local, "node") == 0 &&
                       !seen_node) {
                seen_node = 1;
            } else {
                return fail_with_error(ar, out, sender, root, wire_from,
                                       "modify", "bad-request",
                                       "mam attribute rejected");
            }
        }
        if (seen_node) {
            return fail_with_error(ar, out, sender, root, wire_from, "cancel",
                                   "item-not-found", "mam node unsupported");
        }
    }

    type = mdg_sp_attr(root, "type");
    if (!type || (strcmp(type, "get") != 0 && strcmp(type, "set") != 0)) {
        return fail_with_error(ar, out, sender, root, wire_from, "modify",
                               "bad-request", "unsupported iq type");
    }
    if (is_meta) {
        if (strcmp(type, "set") == 0) {
            return fail_with_error(ar, out, sender, root, wire_from, "modify",
                                   "bad-request", "mam metadata set");
        }
        return handle_metadata_get(ar, m, sender, root, child, archive,
                                   wire_from, out);
    }
    if (strcmp(type, "get") == 0) {
        return handle_query_get(ar, sender, root, child, wire_from, room_mode,
                                out);
    }
    return handle_query_set(m, sender, root, child, queryid, archive,
                            wire_from, room_mode, ar, out);
}

int mdg_mam_handle_archive(mdg_mam *m, const mdg_session *sender,
                           const sp_node *root, const char *archive,
                           const char *wire_from, bool room_mode,
                           mdg_out *out)
{
    rq_arena *a = NULL;
    int rc;

    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof *out);
    if (!m || !m->store || !sender || !root || !archive || archive[0] == '\0' ||
        !wire_from || wire_from[0] == '\0') {
        return -1;
    }
    if (mam_out_begin(out, &a) != 0) {
        return -1;
    }
    rc = mam_handle_archive_impl(m, sender, root, archive, wire_from,
                                 room_mode, a, out);
    if (rc != 0) {
        mdg_out_free(out);
    }
    return rc;
}

int mdg_mam_handle(mdg_mam *m, const mdg_session *sender,
                   const sp_node *root, mdg_out *out)
{
    rq_arena *a = NULL;
    int rc;

    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof *out);
    if (!m || !m->store || !sender || !root) {
        return -1;
    }
    if (mam_out_begin(out, &a) != 0) {
        return -1;
    }
    if (root->child_count == 1 && root->children &&
        root->children[0].ns && root->children[0].local &&
        strcmp(root->children[0].ns, MDG_MAM_NS) == 0 &&
        strcmp(root->children[0].local, "prefs") == 0) {
        rc = handle_prefs(a, m, sender, root, &root->children[0], out);
    } else {
        rc = mam_handle_archive_impl(m, sender, root, sender->bare,
                                     sender->bare, false, a, out);
    }
    if (rc != 0) {
        mdg_out_free(out);
    }
    return rc;
}
