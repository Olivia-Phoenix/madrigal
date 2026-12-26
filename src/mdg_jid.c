#include "mdg_jid.h"
#include "xmpp_i18n.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static mdg_jid_status map_xi_status(xi_status st)
{
    return st == XI_ENOSPC ? MDG_JID_TOO_LONG : MDG_JID_MALFORMED;
}

mdg_jid_status mdg_domain_canonical(const char *domain, char *out, size_t cap)
{
    xi_status st;

    if (!domain || !out) {
        return MDG_JID_MALFORMED;
    }
    if (cap > 0) {
        out[0] = '\0';
    }
    st = xi_domain_prepare(domain, out, cap);
    if (st == XI_OK) {
        return MDG_JID_OK;
    }
    if (cap > 0) {
        out[0] = '\0';
    }
    return map_xi_status(st);
}

int mdg_domain_equal(const char *a, const char *b)
{
    int equal = 0;

    if (!a || !b) {
        return 0;
    }
    if (xi_domain_equal(a, b, &equal) != XI_OK) {
        return 0;
    }
    return equal ? 1 : 0;
}

mdg_jid_status mdg_resource_prepare(const char *resource, char *out, size_t cap)
{
    char tmp[MDG_RESOURCE_MAX];
    size_t n;
    xi_status st;

    if (!resource || !out) {
        return MDG_JID_MALFORMED;
    }
    if (cap > 0) {
        out[0] = '\0';
    }
    st = xi_opaque_prepare(resource, tmp, sizeof tmp);
    if (st != XI_OK) {
        return map_xi_status(st);
    }
    n = strlen(tmp);
    if (n == 0) {
        return MDG_JID_MALFORMED;
    }
    if (n + 1 > cap) {
        return MDG_JID_TOO_LONG;
    }
    memcpy(out, tmp, n + 1);
    return MDG_JID_OK;
}

mdg_jid_status mdg_jid_parse(const char *text, mdg_jid *out)
{
    const char *slash;
    size_t bare_len;
    xi_status st;

    if (!out) {
        return MDG_JID_MALFORMED;
    }
    memset(out, 0, sizeof *out);
    if (!text) {
        return MDG_JID_MALFORMED;
    }

    slash = strchr(text, '/');
    bare_len = slash ? (size_t)(slash - text) : strlen(text);

    if (slash) {
        char stack_buf[MDG_JID_MAX];
        char *bare = stack_buf;
        mdg_jid_status rst;
        size_t bare_out_len;
        size_t resource_len;

        if (bare_len >= sizeof stack_buf) {
            bare = malloc(bare_len + 1);
            if (!bare) {
                return MDG_JID_MALFORMED;
            }
        }
        memcpy(bare, text, bare_len);
        bare[bare_len] = '\0';
        st = xi_jid_prepare(bare, out->bare, sizeof out->bare, out->localpart,
                            sizeof out->localpart, out->domain,
                            sizeof out->domain);
        if (bare != stack_buf) {
            free(bare);
        }
        if (st != XI_OK) {
            memset(out, 0, sizeof *out);
            return map_xi_status(st);
        }
        out->has_localpart = 1;

        rst = mdg_resource_prepare(slash + 1, out->resource,
                                   sizeof out->resource);
        if (rst != MDG_JID_OK) {
            memset(out, 0, sizeof *out);
            return rst;
        }
        out->has_resource = 1;

        bare_out_len = strlen(out->bare);
        resource_len = strlen(out->resource);
        if (bare_out_len + 1 + resource_len >= sizeof out->full) {
            memset(out, 0, sizeof *out);
            return MDG_JID_TOO_LONG;
        }
        memcpy(out->full, out->bare, bare_out_len);
        out->full[bare_out_len] = '/';
        memcpy(out->full + bare_out_len + 1, out->resource, resource_len + 1);
        return MDG_JID_OK;
    }

    if (strchr(text, '@') != NULL) {
        size_t bare_out_len;

        st = xi_jid_prepare(text, out->bare, sizeof out->bare, out->localpart,
                            sizeof out->localpart, out->domain,
                            sizeof out->domain);
        if (st != XI_OK) {
            memset(out, 0, sizeof *out);
            return map_xi_status(st);
        }
        out->has_localpart = 1;
        out->has_resource = 0;
        bare_out_len = strlen(out->bare);
        if (bare_out_len >= sizeof out->full) {
            memset(out, 0, sizeof *out);
            return MDG_JID_TOO_LONG;
        }
        memcpy(out->full, out->bare, bare_out_len + 1);
        return MDG_JID_OK;
    }

    st = xi_domain_prepare(text, out->domain, sizeof out->domain);
    if (st != XI_OK) {
        memset(out, 0, sizeof *out);
        return map_xi_status(st);
    }
    out->has_localpart = 0;
    out->has_resource = 0;
    memcpy(out->bare, out->domain, strlen(out->domain) + 1);
    memcpy(out->full, out->bare, strlen(out->bare) + 1);
    return MDG_JID_OK;
}
