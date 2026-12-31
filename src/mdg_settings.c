#include "mdg_settings.h"
#include "xmpp_i18n.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- settings handle with pluggable sources ---------------------------- */

typedef struct {
    const char *(*get)(const void *ctx, const char *key);
    void (*destroy)(void *ctx);
} mdg_source_ops;

typedef struct mdg_source {
    const mdg_source_ops *ops;
    void *ctx;
    struct mdg_source *next;
} mdg_source;

struct mdg_settings {
    mdg_source *sources; /* queried in order; first hit wins */
    char *base_dir;      /* config file directory including separator, or NULL */
};

static int mdg_settings_add_source(mdg_settings *s, const mdg_source_ops *ops,
                                   void *ctx)
{
    mdg_source *node = (mdg_source *)malloc(sizeof *node);
    if (!node) {
        return -1;
    }
    node->ops = ops;
    node->ctx = ctx;
    node->next = NULL;
    if (!s->sources) {
        s->sources = node;
    } else {
        mdg_source *tail = s->sources;
        while (tail->next) {
            tail = tail->next;
        }
        tail->next = node;
    }
    return 0;
}

const char *mdg_settings_get(const mdg_settings *s, const char *key)
{
    const mdg_source *src;

    if (!s || !key) {
        return NULL;
    }
    for (src = s->sources; src; src = src->next) {
        const char *v = src->ops->get(src->ctx, key);
        if (v) {
            return v;
        }
    }
    return NULL;
}

void mdg_settings_free(mdg_settings *s)
{
    mdg_source *src;

    if (!s) {
        return;
    }
    src = s->sources;
    while (src) {
        mdg_source *next = src->next;
        if (src->ops->destroy) {
            src->ops->destroy(src->ctx);
        }
        free(src);
        src = next;
    }
    free(s->base_dir);
    free(s);
}

/* ---- error helper ------------------------------------------------------ */

static void mdg_set_err(char *err, size_t err_cap, const char *fmt, ...)
{
    va_list ap;

    if (!err || err_cap == 0) {
        return;
    }
    va_start(ap, fmt);
    vsnprintf(err, err_cap, fmt, ap);
    va_end(ap);
    err[err_cap - 1] = '\0';
}

static void mdg_clear_err(char *err, size_t err_cap)
{
    if (err && err_cap > 0) {
        err[0] = '\0';
    }
}

static char *mdg_dup_span(const char *s, size_t n)
{
    char *p = (char *)malloc(n + 1);
    if (!p) {
        return NULL;
    }
    if (n > 0) {
        memcpy(p, s, n);
    }
    p[n] = '\0';
    return p;
}

/* ---- file source ------------------------------------------------------- */

typedef struct {
    char *key;
    char *value;
} mdg_kv;

typedef struct {
    mdg_kv *items;
    size_t count;
    size_t cap;
} mdg_file_source;

static const char *mdg_file_get(const void *ctx, const char *key)
{
    const mdg_file_source *fs = (const mdg_file_source *)ctx;
    size_t i;

    for (i = 0; i < fs->count; i++) {
        if (strcmp(fs->items[i].key, key) == 0) {
            return fs->items[i].value;
        }
    }
    return NULL;
}

static void mdg_file_destroy(void *ctx)
{
    mdg_file_source *fs = (mdg_file_source *)ctx;
    size_t i;

    if (!fs) {
        return;
    }
    for (i = 0; i < fs->count; i++) {
        free(fs->items[i].key);
        free(fs->items[i].value);
    }
    free(fs->items);
    free(fs);
}

static const mdg_source_ops mdg_file_ops = { mdg_file_get, mdg_file_destroy };

static int mdg_kv_add(mdg_file_source *fs, const char *key, const char *value)
{
    mdg_kv *slot;
    char *k;
    char *v;

    if (fs->count == fs->cap) {
        size_t new_cap = fs->cap ? fs->cap * 2 : 8;
        mdg_kv *grown =
            (mdg_kv *)realloc(fs->items, new_cap * sizeof *grown);
        if (!grown) {
            return -1;
        }
        fs->items = grown;
        fs->cap = new_cap;
    }
    k = mdg_dup_span(key, strlen(key));
    v = mdg_dup_span(value, strlen(value));
    if (!k || !v) {
        free(k);
        free(v);
        return -1;
    }
    slot = &fs->items[fs->count++];
    slot->key = k;
    slot->value = v;
    return 0;
}

static int mdg_is_ws(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' ||
           c == '\f';
}

static int mdg_key_identifier_ok(const char *key)
{
    size_t i;

    if (!key[0] || key[0] < 'a' || key[0] > 'z') {
        return 0;
    }
    for (i = 1; key[i]; i++) {
        char c = key[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) {
            return 0;
        }
    }
    return 1;
}

static int mdg_key_known(const char *key)
{
    static const char *const known[] = {
        "domain", "muc_domain", "listen", "cert", "key", "ca", "crl",
        "auth_db", "madrigal_db", "db_sync", "log_level", "workers"
    };
    size_t i;

    for (i = 0; i < sizeof known / sizeof known[0]; i++) {
        if (strcmp(key, known[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static int mdg_parse_line(mdg_file_source *fs, char *line, size_t line_no,
                          char *err, size_t err_cap)
{
    char *s = line;
    char *eq;
    char *k;
    char *ke;
    char *v;
    char *ve;
    size_t i;

    while (*s && mdg_is_ws(*s)) {
        s++;
    }
    if (*s == '\0') {
        return 0;
    }
    if (*s == '#' || *s == ';') {
        return 0;
    }
    eq = strchr(s, '=');
    if (!eq) {
        mdg_set_err(err, err_cap,
                    "line %llu: malformed line (expected key = value)",
                    (unsigned long long)line_no);
        return -1;
    }
    *eq = '\0';

    /* trim key */
    k = s;
    ke = eq;
    while (ke > k && mdg_is_ws(ke[-1])) {
        ke--;
    }
    *ke = '\0';

    /* trim value */
    v = eq + 1;
    while (*v && mdg_is_ws(*v)) {
        v++;
    }
    ve = v + strlen(v);
    while (ve > v && mdg_is_ws(ve[-1])) {
        ve--;
    }
    *ve = '\0';

    if (*k == '\0' || !mdg_key_identifier_ok(k)) {
        mdg_set_err(err, err_cap, "line %llu: malformed key '%s'",
                    (unsigned long long)line_no, k);
        return -1;
    }
    if (!mdg_key_known(k)) {
        mdg_set_err(err, err_cap, "line %llu: unknown key '%s'",
                    (unsigned long long)line_no, k);
        return -1;
    }
    for (i = 0; i < fs->count; i++) {
        if (strcmp(fs->items[i].key, k) == 0) {
            mdg_set_err(err, err_cap, "line %llu: duplicate key '%s'",
                        (unsigned long long)line_no, k);
            return -1;
        }
    }
    if (*v == '\0') {
        mdg_set_err(err, err_cap, "line %llu: missing value for '%s'",
                    (unsigned long long)line_no, k);
        return -1;
    }
    if (mdg_kv_add(fs, k, v) != 0) {
        mdg_set_err(err, err_cap, "out of memory");
        return -1;
    }
    return 0;
}

static char *mdg_read_file(const char *path, size_t *out_len, char *err,
                           size_t err_cap)
{
    FILE *f;
    long size;
    size_t got;
    char *data;

    f = fopen(path, "rb");
    if (!f) {
        mdg_set_err(err, err_cap, "cannot open settings file '%s': %s", path,
                    strerror(errno));
        return NULL;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        mdg_set_err(err, err_cap, "cannot seek settings file '%s': %s", path,
                    strerror(errno));
        fclose(f);
        return NULL;
    }
    size = ftell(f);
    if (size < 0 || size > 1024 * 1024) {
        mdg_set_err(err, err_cap, "settings file '%s' is too large", path);
        fclose(f);
        return NULL;
    }
    rewind(f);
    data = (char *)malloc((size_t)size + 1);
    if (!data) {
        mdg_set_err(err, err_cap, "out of memory");
        fclose(f);
        return NULL;
    }
    got = size > 0 ? fread(data, 1, (size_t)size, f) : 0;
    if (got != (size_t)size) {
        mdg_set_err(err, err_cap, "cannot read settings file '%s'", path);
        free(data);
        fclose(f);
        return NULL;
    }
    fclose(f);
    data[size] = '\0';
    *out_len = (size_t)size;
    return data;
}

/* Directory prefix of path including the final separator, or NULL when the
 * path has no separator (relative values then resolve as-is). Returns 0 on
 * success, -1 on allocation failure. */
static int mdg_base_dir(const char *path, char **out)
{
    const char *last = NULL;
    const char *p;
    size_t n;

    *out = NULL;
    for (p = path; *p; p++) {
        if (*p == '/' || *p == '\\') {
            last = p;
        }
    }
    if (!last) {
        return 0;
    }
    n = (size_t)(last - path) + 1;
    *out = mdg_dup_span(path, n);
    return *out ? 0 : -1;
}

int mdg_settings_load_file(const char *path, mdg_settings **out, char *err,
                           size_t err_cap)
{
    char *data;
    size_t len = 0;
    size_t pos = 0;
    size_t line_no = 0;
    mdg_file_source *fs;
    mdg_settings *s;

    mdg_clear_err(err, err_cap);
    if (!out) {
        mdg_set_err(err, err_cap, "invalid argument: out is NULL");
        return -1;
    }
    *out = NULL;
    if (!path || !path[0]) {
        mdg_set_err(err, err_cap, "invalid argument: empty settings path");
        return -1;
    }

    data = mdg_read_file(path, &len, err, err_cap);
    if (!data) {
        return -1;
    }

    fs = (mdg_file_source *)calloc(1, sizeof *fs);
    if (!fs) {
        mdg_set_err(err, err_cap, "out of memory");
        free(data);
        return -1;
    }

    while (pos < len) {
        size_t start = pos;
        size_t line_len;
        char *line;

        while (pos < len && data[pos] != '\n') {
            pos++;
        }
        line_len = pos - start;
        if (pos < len && data[pos] == '\n') {
            pos++;
        }
        line_no++;
        data[start + line_len] = '\0';
        line = data + start;
        if (memchr(line, '\0', line_len) != NULL) {
            mdg_set_err(err, err_cap,
                        "line %llu: malformed line (embedded NUL)",
                        (unsigned long long)line_no);
            mdg_file_destroy(fs);
            free(data);
            return -1;
        }
        if (mdg_parse_line(fs, line, line_no, err, err_cap) != 0) {
            mdg_file_destroy(fs);
            free(data);
            return -1;
        }
    }
    free(data);

    s = (mdg_settings *)calloc(1, sizeof *s);
    if (!s) {
        mdg_set_err(err, err_cap, "out of memory");
        mdg_file_destroy(fs);
        return -1;
    }
    if (mdg_base_dir(path, &s->base_dir) != 0) {
        mdg_set_err(err, err_cap, "out of memory");
        mdg_file_destroy(fs);
        mdg_settings_free(s);
        return -1;
    }
    if (mdg_settings_add_source(s, &mdg_file_ops, fs) != 0) {
        mdg_set_err(err, err_cap, "out of memory");
        mdg_file_destroy(fs);
        mdg_settings_free(s);
        return -1;
    }
    *out = s;
    return 0;
}

/* ---- config resolution ------------------------------------------------- */

static int mdg_path_is_absolute(const char *v)
{
    if (v[0] == '/') {
        return 1; /* POSIX absolute, covers // UNC-style paths */
    }
    if (v[0] == '\\' && v[1] == '\\') {
        return 1; /* UNC */
    }
    if (((v[0] >= 'A' && v[0] <= 'Z') || (v[0] >= 'a' && v[0] <= 'z')) &&
        v[1] == ':' && (v[2] == '\\' || v[2] == '/')) {
        return 1; /* Windows drive absolute */
    }
    return 0;
}

static int mdg_resolve_path(const mdg_settings *s, const char *value,
                            char *dest, size_t cap, const char *key, char *err,
                            size_t err_cap)
{
    const char *base = NULL;
    size_t blen = 0;
    size_t vlen = strlen(value);

    if (s->base_dir && !mdg_path_is_absolute(value)) {
        base = s->base_dir;
        blen = strlen(base);
    }
    if (blen + vlen >= cap) {
        mdg_set_err(err, err_cap, "path for '%s' is too long", key);
        return -1;
    }
    if (blen > 0) {
        memcpy(dest, base, blen);
    }
    memcpy(dest + blen, value, vlen + 1);
    return 0;
}

static int mdg_parse_port(const char *text, size_t len, unsigned *out)
{
    unsigned value = 0;
    size_t i;

    if (len == 0 || len > 5) {
        return -1;
    }
    for (i = 0; i < len; i++) {
        if (text[i] < '0' || text[i] > '9') {
            return -1;
        }
        value = value * 10u + (unsigned)(text[i] - '0');
    }
    if (value > 65535u) {
        return -1;
    }
    *out = value;
    return 0;
}

static int mdg_host_ok(const char *h, size_t n, int allow_colon)
{
    size_t i;

    if (n == 0 || n >= MDG_LISTEN_HOST_MAX) {
        return 0;
    }
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)h[i];
        if (c <= 0x20 || c == 0x7f || c == '[' || c == ']' || c == '/' ||
            c == '\\' || c == '*') {
            return 0;
        }
        if (c == ':' && !allow_colon) {
            return 0;
        }
    }
    return 1;
}

static int mdg_parse_workers(const char *val, unsigned *out)
{
    unsigned value = 0;
    size_t i;
    size_t len = strlen(val);

    if (len == 0 || len > 2) {
        return -1;
    }
    for (i = 0; i < len; i++) {
        if (val[i] < '0' || val[i] > '9') {
            return -1;
        }
        value = value * 10u + (unsigned)(val[i] - '0');
    }
    if (value < 1u || value > MDG_WORKERS_MAX) {
        return -1;
    }
    *out = value;
    return 0;
}

static int mdg_parse_listen(const char *val, char host_out[MDG_LISTEN_HOST_MAX],
                            unsigned *port_out)
{
    char host[MDG_LISTEN_HOST_MAX];
    unsigned port = 0;
    size_t hlen;

    if (val[0] == '[') {
        const char *close = strchr(val + 1, ']');
        const char *pstr;
        if (!close) {
            return -1;
        }
        hlen = (size_t)(close - (val + 1));
        if (!mdg_host_ok(val + 1, hlen, 1)) {
            return -1;
        }
        if (close[1] != ':') {
            return -1;
        }
        pstr = close + 2;
        if (mdg_parse_port(pstr, strlen(pstr), &port) != 0) {
            return -1;
        }
        memcpy(host, val + 1, hlen);
        host[hlen] = '\0';
    } else {
        const char *colon = strchr(val, ':');
        if (colon) {
            const char *pstr = colon + 1;
            hlen = (size_t)(colon - val);
            if (strchr(pstr, ':') != NULL) {
                return -1;
            }
            if (!(hlen == 1 && val[0] == '*') &&
                !mdg_host_ok(val, hlen, 0)) {
                return -1;
            }
            if (mdg_parse_port(pstr, strlen(pstr), &port) != 0) {
                return -1;
            }
            memcpy(host, val, hlen);
            host[hlen] = '\0';
        } else {
            if (mdg_parse_port(val, strlen(val), &port) != 0) {
                return -1;
            }
            memcpy(host, "*", 2);
        }
    }
    memcpy(host_out, host, strlen(host) + 1);
    *port_out = port;
    return 0;
}

int mdg_config_resolve(const mdg_settings *s, int for_server, mdg_config *out,
                       char *err, size_t err_cap)
{
    mdg_config cfg;
    const char *v;
    const char *domain;
    const char *auth_db;
    const char *madrigal_db;
    static const char *const server_only[] = { "cert", "key", "ca",
                                               "madrigal_db" };
    size_t i;

    mdg_clear_err(err, err_cap);
    if (!s || !out) {
        mdg_set_err(err, err_cap, "invalid argument");
        return -1;
    }
    memset(&cfg, 0, sizeof cfg);
    memcpy(cfg.listen_host, "*", 2);
    cfg.listen_port = 5222u;
    cfg.db_sync = MDG_DB_SYNC_FULL;
    cfg.log_level = MDG_LOG_INFO;
    cfg.workers = MDG_WORKERS_DEFAULT;

    domain = mdg_settings_get(s, "domain");
    auth_db = mdg_settings_get(s, "auth_db");
    madrigal_db = mdg_settings_get(s, "madrigal_db");

    if (domain) {
        if (xi_domain_prepare(domain, cfg.domain, sizeof cfg.domain) !=
            XI_OK) {
            mdg_set_err(err, err_cap, "invalid domain '%s'", domain);
            return -1;
        }
    }

    v = mdg_settings_get(s, "muc_domain");
    if (v) {
        if (xi_domain_prepare(v, cfg.muc_domain, sizeof cfg.muc_domain) !=
            XI_OK) {
            mdg_set_err(err, err_cap, "invalid muc_domain '%s'", v);
            return -1;
        }
        cfg.has_muc_domain = 1;
    }

    v = mdg_settings_get(s, "listen");
    if (v) {
        if (mdg_parse_listen(v, cfg.listen_host, &cfg.listen_port) != 0) {
            mdg_set_err(err, err_cap, "invalid listen value '%s'", v);
            return -1;
        }
    }

    v = mdg_settings_get(s, "cert");
    if (v && mdg_resolve_path(s, v, cfg.cert, sizeof cfg.cert, "cert", err,
                              err_cap) != 0) {
        return -1;
    }
    v = mdg_settings_get(s, "key");
    if (v && mdg_resolve_path(s, v, cfg.key, sizeof cfg.key, "key", err,
                              err_cap) != 0) {
        return -1;
    }
    v = mdg_settings_get(s, "ca");
    if (v &&
        mdg_resolve_path(s, v, cfg.ca, sizeof cfg.ca, "ca", err, err_cap) !=
            0) {
        return -1;
    }
    v = mdg_settings_get(s, "crl");
    if (v) {
        if (mdg_resolve_path(s, v, cfg.crl, sizeof cfg.crl, "crl", err,
                             err_cap) != 0) {
            return -1;
        }
        cfg.has_crl = 1;
    }
    if (auth_db &&
        mdg_resolve_path(s, auth_db, cfg.auth_db, sizeof cfg.auth_db,
                         "auth_db", err, err_cap) != 0) {
        return -1;
    }
    if (madrigal_db &&
        mdg_resolve_path(s, madrigal_db, cfg.madrigal_db,
                         sizeof cfg.madrigal_db, "madrigal_db", err,
                         err_cap) != 0) {
        return -1;
    }

    v = mdg_settings_get(s, "db_sync");
    if (v) {
        if (strcmp(v, "full") == 0) {
            cfg.db_sync = MDG_DB_SYNC_FULL;
        } else if (strcmp(v, "normal") == 0) {
            cfg.db_sync = MDG_DB_SYNC_NORMAL;
        } else {
            mdg_set_err(err, err_cap, "invalid db_sync '%s'", v);
            return -1;
        }
    }

    v = mdg_settings_get(s, "log_level");
    if (v) {
        if (mdg_log_level_parse(v, &cfg.log_level) != 0) {
            mdg_set_err(err, err_cap, "invalid log_level '%s'", v);
            return -1;
        }
    }

    v = mdg_settings_get(s, "workers");
    if (v) {
        if (mdg_parse_workers(v, &cfg.workers) != 0) {
            mdg_set_err(err, err_cap, "invalid workers value '%s'", v);
            return -1;
        }
    }

    if (!domain) {
        mdg_set_err(err, err_cap, "missing required key 'domain'");
        return -1;
    }
    if (cfg.has_muc_domain && strcmp(cfg.domain, cfg.muc_domain) == 0) {
        mdg_set_err(err, err_cap, "muc_domain must differ from domain");
        return -1;
    }
    if (!auth_db) {
        mdg_set_err(err, err_cap, "missing required key 'auth_db'");
        return -1;
    }
    if (for_server) {
        for (i = 0; i < sizeof server_only / sizeof server_only[0]; i++) {
            if (!mdg_settings_get(s, server_only[i])) {
                mdg_set_err(err, err_cap, "missing required key '%s'",
                            server_only[i]);
                return -1;
            }
        }
    }

    *out = cfg;
    return 0;
}
