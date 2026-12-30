#include "mdg_registry.h"

#include "mdg_jid.h"
#include "op_hashtable.h"

#include <stdlib.h>
#include <string.h>

#define MDG_GENERATED_RESOURCE_LEN 8u
#define MDG_GENERATED_ATTEMPTS 8u
#define MDG_GENERATED_CHARSET "abcdefghijklmnopqrstuvwxyz0123456789"
#define MDG_GENERATED_CHARSET_LEN 36u

struct mdg_bare_bucket {
    mdg_session *head;
    mdg_session *tail;
};

struct mdg_registry {
    void *table;      /* full JID -> mdg_session* */
    void *bare_index; /* bare JID -> mdg_bare_bucket* */
};

/* Append session to its bare-JID bucket, creating the bucket and index entry
   on first use. Returns 0 on success, -1 on allocation failure (no link
   changes on failure). */
static int bare_index_add(mdg_registry *r, mdg_session *session)
{
    size_t vallen = 0;
    void *val;
    struct mdg_bare_bucket *bucket = NULL;

    if (!r || !r->bare_index || !session) {
        return -1;
    }
    val = op_hashtable_get_key_s(r->bare_index, session->bare, &vallen);
    if (val != NULL) {
        if (vallen != sizeof bucket) {
            return -1;
        }
        memcpy(&bucket, val, sizeof bucket);
    } else {
        bucket = (struct mdg_bare_bucket *)calloc(1, sizeof *bucket);
        if (!bucket) {
            return -1;
        }
        if (op_hashtable_add_s(r->bare_index, session->bare, &bucket,
                               sizeof bucket) != 0) {
            free(bucket);
            return -1;
        }
    }
    session->bare_bucket = bucket;
    session->bare_prev = bucket->tail;
    session->bare_next = NULL;
    if (bucket->tail) {
        bucket->tail->bare_next = session;
    } else {
        bucket->head = session;
    }
    bucket->tail = session;
    return 0;
}

/* Unlink session from its bare-JID bucket; destroy the bucket and index entry
   when the last resource for that bare JID goes away. */
static void bare_index_remove(mdg_registry *r, mdg_session *session)
{
    struct mdg_bare_bucket *bucket;

    if (!r || !r->bare_index || !session) {
        return;
    }
    bucket = session->bare_bucket;
    if (!bucket) {
        return;
    }
    if (session->bare_prev) {
        session->bare_prev->bare_next = session->bare_next;
    } else {
        bucket->head = session->bare_next;
    }
    if (session->bare_next) {
        session->bare_next->bare_prev = session->bare_prev;
    } else {
        bucket->tail = session->bare_prev;
    }
    session->bare_prev = NULL;
    session->bare_next = NULL;
    session->bare_bucket = NULL;
    if (!bucket->head) {
        (void)op_hashtable_del_s(r->bare_index, session->bare);
        free(bucket);
    }
}

static int free_bucket_cb(void *passthrough, void *key, size_t keylen,
                          void *value, size_t vallen)
{
    struct mdg_bare_bucket *bucket = NULL;

    (void)passthrough;
    (void)key;
    (void)keylen;
    if (!value || vallen != sizeof bucket) {
        return 0;
    }
    memcpy(&bucket, value, sizeof bucket);
    free(bucket);
    return 0;
}

static mdg_session *find_session(const mdg_registry *r, const char *full)
{
    void *value;
    size_t value_len = 0;
    mdg_session *session = NULL;

    if (!r || !r->table || !full) {
        return NULL;
    }
    value = op_hashtable_get_key_s(r->table, full, &value_len);
    if (!value || value_len != sizeof session) {
        return NULL;
    }
    memcpy(&session, value, sizeof session);
    return session;
}

static int table_put(mdg_registry *r, const char *full, mdg_session *session)
{
    return op_hashtable_add_s(r->table, full, &session, sizeof session);
}

/* Link a prepared session into both the bare index and the full-JID table.
   When replacing `old` (same full JID), the new entry is installed before the
   old one leaves the bare bucket so a failure leaves `old` fully indexed. */
static mdg_bind_status registry_insert(mdg_registry *r, mdg_session *session,
                                       mdg_session *old,
                                       mdg_session **out_session,
                                       mdg_session **superseded)
{
    if (bare_index_add(r, session) != 0) {
        return MDG_BIND_RESOURCE_CONSTRAINT;
    }
    if (table_put(r, session->full, session) != 0) {
        bare_index_remove(r, session);
        return MDG_BIND_RESOURCE_CONSTRAINT;
    }
    if (old) {
        bare_index_remove(r, old);
    }
    *out_session = session;
    if (superseded) {
        *superseded = old;
    }
    return MDG_BIND_OK;
}

mdg_registry *mdg_registry_create(void)
{
    mdg_registry *r = calloc(1, sizeof *r);

    if (!r) {
        return NULL;
    }
    r->table = op_hashtable_create();
    if (!r->table) {
        free(r);
        return NULL;
    }
    r->bare_index = op_hashtable_create();
    if (!r->bare_index) {
        op_hashtable_destroy(r->table);
        free(r);
        return NULL;
    }
    return r;
}

void mdg_registry_destroy(mdg_registry *r)
{
    if (!r) {
        return;
    }
    if (r->bare_index) {
        (void)op_hashtable_foreachpair(r->bare_index, NULL, free_bucket_cb);
        op_hashtable_destroy(r->bare_index);
    }
    op_hashtable_destroy(r->table);
    free(r);
}

static int copy_field(char *dst, size_t cap, const char *src)
{
    size_t n = strlen(src);

    if (n + 1 > cap) {
        return 0;
    }
    memcpy(dst, src, n + 1);
    return 1;
}

static mdg_session *session_new(const char *localpart, const char *domain,
                                const char *bare, const char *resource,
                                const char *full, mdg_conn_token conn)
{
    mdg_session *s = calloc(1, sizeof *s);

    if (!s) {
        return NULL;
    }
    if (!copy_field(s->localpart, sizeof s->localpart, localpart) ||
        !copy_field(s->domain, sizeof s->domain, domain) ||
        !copy_field(s->resource, sizeof s->resource, resource) ||
        !copy_field(s->bare, sizeof s->bare, bare) ||
        !copy_field(s->full, sizeof s->full, full)) {
        free(s);
        return NULL;
    }
    s->conn = conn;
    s->active = 0;
    return s;
}

mdg_bind_status mdg_registry_bind(mdg_registry *r,
    const char *prepared_localpart, const char *canonical_domain,
    const char *requested_resource, mdg_conn_token conn,
    mdg_random_fn rnd, void *rnd_ctx,
    mdg_session **out_session, mdg_session **superseded)
{
    char bare[MDG_JID_MAX];
    char full[MDG_JID_MAX];
    char resource[MDG_RESOURCE_MAX];
    size_t lp_len;
    size_t dom_len;
    size_t bare_len;

    if (out_session) {
        *out_session = NULL;
    }
    if (superseded) {
        *superseded = NULL;
    }
    if (!r || !r->table || !out_session || !prepared_localpart ||
        !canonical_domain) {
        return MDG_BIND_NOT_ALLOWED;
    }
    lp_len = strlen(prepared_localpart);
    dom_len = strlen(canonical_domain);
    if (lp_len == 0 || dom_len == 0 || lp_len >= MDG_LOCALPART_MAX ||
        dom_len >= MDG_DOMAIN_MAX || lp_len + 1 + dom_len >= sizeof bare) {
        return MDG_BIND_NOT_ALLOWED;
    }
    memcpy(bare, prepared_localpart, lp_len);
    bare[lp_len] = '@';
    memcpy(bare + lp_len + 1, canonical_domain, dom_len + 1);
    bare_len = lp_len + 1 + dom_len;

    if (requested_resource && requested_resource[0] != '\0') {
        mdg_session *old;
        mdg_session *s;
        size_t rlen;

        if (mdg_resource_prepare(requested_resource, resource,
                                 sizeof resource) != MDG_JID_OK) {
            return MDG_BIND_NOT_ALLOWED;
        }
        rlen = strlen(resource);
        if (bare_len + 1 + rlen >= sizeof full) {
            return MDG_BIND_NOT_ALLOWED;
        }
        memcpy(full, bare, bare_len);
        full[bare_len] = '/';
        memcpy(full + bare_len + 1, resource, rlen + 1);

        old = find_session(r, full);
        if (old && !superseded) {
            return MDG_BIND_NOT_ALLOWED;
        }
        s = session_new(prepared_localpart, canonical_domain, bare, resource,
                        full, conn);
        if (!s) {
            return MDG_BIND_RESOURCE_CONSTRAINT;
        }
        {
            mdg_bind_status st = registry_insert(r, s, old, out_session,
                                                 superseded);
            if (st != MDG_BIND_OK) {
                mdg_session_free(s);
                return st;
            }
        }
        return MDG_BIND_OK;
    }

    {
        unsigned int attempt;

        if (!rnd) {
            return MDG_BIND_RESOURCE_CONSTRAINT;
        }
        for (attempt = 0; attempt < MDG_GENERATED_ATTEMPTS; attempt++) {
            unsigned char bytes[MDG_GENERATED_RESOURCE_LEN];
            size_t i;
            size_t rlen = MDG_GENERATED_RESOURCE_LEN;
            mdg_session *s;

            if (rnd(rnd_ctx, bytes, sizeof bytes) != 0) {
                return MDG_BIND_RESOURCE_CONSTRAINT;
            }
            for (i = 0; i < MDG_GENERATED_RESOURCE_LEN; i++) {
                resource[i] = MDG_GENERATED_CHARSET[bytes[i] %
                                                   MDG_GENERATED_CHARSET_LEN];
            }
            resource[rlen] = '\0';

            if (bare_len + 1 + rlen >= sizeof full) {
                return MDG_BIND_RESOURCE_CONSTRAINT;
            }
            memcpy(full, bare, bare_len);
            full[bare_len] = '/';
            memcpy(full + bare_len + 1, resource, rlen + 1);

            if (find_session(r, full) != NULL) {
                continue;
            }
            s = session_new(prepared_localpart, canonical_domain, bare,
                            resource, full, conn);
            if (!s) {
                return MDG_BIND_RESOURCE_CONSTRAINT;
            }
            if (registry_insert(r, s, NULL, out_session, NULL) !=
                MDG_BIND_OK) {
                mdg_session_free(s);
                return MDG_BIND_RESOURCE_CONSTRAINT;
            }
            return MDG_BIND_OK;
        }
    }
    return MDG_BIND_RESOURCE_CONSTRAINT;
}

void mdg_session_activate(mdg_session *s)
{
    if (s) {
        s->active = 1;
    }
}

mdg_session *mdg_registry_find_active(const mdg_registry *r,
                                      const char *canonical_full_jid)
{
    mdg_session *s = find_session(r, canonical_full_jid);

    if (!s || !s->active) {
        return NULL;
    }
    return s;
}

int mdg_registry_visit_bare(const mdg_registry *r, const char *canonical_bare,
                            mdg_session_visit_fn visit, void *ctx)
{
    size_t vallen = 0;
    void *val;
    struct mdg_bare_bucket *bucket = NULL;
    mdg_session *s;

    if (!r || !r->bare_index || !canonical_bare || !visit) {
        return 0;
    }
    val = op_hashtable_get_key_s((void *)r->bare_index, canonical_bare,
                                 &vallen);
    if (!val || vallen != sizeof bucket) {
        return 0;
    }
    memcpy(&bucket, val, sizeof bucket);
    if (!bucket) {
        return 0;
    }
    s = bucket->head;
    while (s) {
        mdg_session *next = s->bare_next;
        if (s->active) {
            int rv = visit(ctx, s);
            if (rv) {
                return rv;
            }
        }
        s = next;
    }
    return 0;
}

size_t mdg_registry_count(const mdg_registry *r)
{
    if (!r || !r->table) {
        return 0;
    }
    return op_hashtable_entry_count(r->table);
}

void mdg_registry_release(mdg_registry *r, mdg_session *session)
{
    if (!r || !r->table || !session) {
        return;
    }
    if (find_session(r, session->full) == session) {
        (void)op_hashtable_del_s(r->table, session->full);
        bare_index_remove(r, session);
    }
}

void mdg_session_free(mdg_session *session)
{
    free(session);
}
