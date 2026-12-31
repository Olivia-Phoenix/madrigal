#ifndef MDG_REGISTRY_H
#define MDG_REGISTRY_H

#include "mdg_conn.h"
#include "mdg_settings.h"

#include <stddef.h>

struct mdg_bare_bucket;

typedef struct mdg_session {
    /* Opaque connection token owned by the transport sink mapping; state
     * code may copy/compare it but must never dereference it. */
    mdg_conn_token conn;
    char localpart[MDG_LOCALPART_MAX];
    char domain[MDG_DOMAIN_MAX];
    char resource[MDG_RESOURCE_MAX];
    char bare[MDG_JID_MAX];
    char full[MDG_JID_MAX];
    int active; /* 0 reserved, 1 active */
    /* Opaque per-bind identity assigned by the server; used to validate
     * state-owner async continuations without retaining session pointers. */
    uint64_t serial;
    /* Internal bare-JID index links owned by mdg_registry. */
    struct mdg_session *bare_prev;
    struct mdg_session *bare_next;
    struct mdg_bare_bucket *bare_bucket;
} mdg_session;

typedef struct mdg_registry mdg_registry;

/* Fills len random bytes into buf and returns 0 on success, nonzero on
 * failure. */
typedef int (*mdg_random_fn)(void *ctx, unsigned char *buf, size_t len);

typedef enum {
    MDG_BIND_OK = 0,
    MDG_BIND_NOT_ALLOWED,
    MDG_BIND_RESOURCE_CONSTRAINT
} mdg_bind_status;

mdg_registry *mdg_registry_create(void);
/* Frees the table only; sessions stay caller-owned. Safe with NULL. */
void mdg_registry_destroy(mdg_registry *r);

/* Reserves a full JID and returns a newly allocated session in *out_session
 * (inactive until mdg_session_activate). prepared_localpart and
 * canonical_domain must already be canonical; the registry checks only that
 * they are non-empty and fit the session buffers. requested_resource NULL or
 * "" generates 8 lowercase alphanumeric characters from rnd, retried up to 8
 * total attempts if the resulting full JID is in use; a generated resource
 * never supersedes. A non-empty requested resource is prepared with
 * mdg_resource_prepare; an invalid/oversize resource yields
 * MDG_BIND_NOT_ALLOWED. A requested full JID already in the table is
 * superseded: the old session is removed, the new one reserved, and the old
 * pointer returned in *superseded (never freed here); superseded must be
 * non-NULL in that case. On failure the output pointers are NULL and the
 * table is unchanged; resource exhaustion maps to
 * MDG_BIND_RESOURCE_CONSTRAINT. */
mdg_bind_status mdg_registry_bind(mdg_registry *r,
    const char *prepared_localpart, const char *canonical_domain,
    const char *requested_resource, mdg_conn_token conn,
    mdg_random_fn rnd, void *rnd_ctx,
    mdg_session **out_session, mdg_session **superseded);

void mdg_session_activate(mdg_session *s);

/* Returns the active session registered under canonical_full_jid, or NULL. */
mdg_session *mdg_registry_find_active(const mdg_registry *r,
                                      const char *canonical_full_jid);

typedef int (*mdg_session_visit_fn)(void *ctx, mdg_session *session);
/* Visits each active session whose bare equals canonical_bare. Stops and
 * returns the callback's nonzero result if it returns nonzero; returns 0 when
 * the visit completes or arguments are NULL/invalid. */
int mdg_registry_visit_bare(const mdg_registry *r, const char *canonical_bare,
                            mdg_session_visit_fn visit, void *ctx);

/* Number of registered sessions (reserved + active). */
size_t mdg_registry_count(const mdg_registry *r);

/* Removes session from the table without freeing it. No-op when session is
 * not the currently registered entry for its full JID. */
void mdg_registry_release(mdg_registry *r, mdg_session *session);

/* Frees a session allocated by mdg_registry_bind. Release it from its
   registry first with mdg_registry_release (or supersede it) before freeing;
   a session freed while still registered leaves stale entries behind. Safe
   with NULL. */
void mdg_session_free(mdg_session *session);

#endif
