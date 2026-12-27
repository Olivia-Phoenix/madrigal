#ifndef MDG_JID_H
#define MDG_JID_H

#include "mdg_settings.h"

#include <stddef.h>

typedef enum { MDG_JID_OK = 0, MDG_JID_MALFORMED, MDG_JID_TOO_LONG } mdg_jid_status;

/* Canonical split/parsed JID. A string with '/' is treated as a full JID:
 * the bare part must be localpart@domain (prepared with xi_jid_prepare) and
 * the resource (after the first '/') must be a non-empty OpaqueString of at
 * most 1023 bytes. Without '/', a string containing '@' is a bare JID and a
 * string without '@' is a domain-only JID (prepared with xi_domain_prepare).
 * All strings are NUL-terminated canonical forms. */
typedef struct {
    int has_localpart; /* 0 = domain-only */
    int has_resource;  /* implies has_localpart */
    char localpart[MDG_LOCALPART_MAX];
    char domain[MDG_DOMAIN_MAX];
    char resource[MDG_RESOURCE_MAX];
    char bare[MDG_JID_MAX]; /* canonical local@domain or domain-only */
    char full[MDG_JID_MAX]; /* bare, plus "/" resource when has_resource */
} mdg_jid;

/* Parses and canonicalizes text. Returns MDG_JID_TOO_LONG when a prepared
 * part does not fit its buffer (XI_ENOSPC), a resource exceeds 1023 bytes or
 * its buffer, or the assembled full JID does not fit; MDG_JID_MALFORMED for
 * all other failures, including inputs rejected by the preparation profiles
 * (e.g. a 1024-byte localpart) and NULL arguments. On failure *out is
 * zeroed. */
mdg_jid_status mdg_jid_parse(const char *text, mdg_jid *out);

/* Canonicalizes a domain to its U-label form via xi_domain_prepare. Returns
 * MDG_JID_TOO_LONG for XI_ENOSPC (including a too-small cap) and
 * MDG_JID_MALFORMED for all other failures. */
mdg_jid_status mdg_domain_canonical(const char *domain, char *out, size_t cap);

/* Returns 1 when a and b are equal after canonical comparison via
 * xi_domain_equal; 0 when different, invalid or NULL. */
int mdg_domain_equal(const char *a, const char *b);

/* Prepares a resource with the OpaqueString profile (xi_opaque_prepare),
 * requiring a non-empty result of at most 1023 bytes that fits in cap.
 * Returns MDG_JID_TOO_LONG when the canonical result is over 1023 bytes or
 * does not fit in cap, MDG_JID_MALFORMED for invalid input (empty, invalid
 * UTF-8, disallowed characters, NULL arguments). */
mdg_jid_status mdg_resource_prepare(const char *resource, char *out, size_t cap);

#endif
