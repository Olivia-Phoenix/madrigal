#include "mdg_presence.h"

#include "mdg_stanza.h"
#include "op_hashtable.h"

#include <stdlib.h>
#include <string.h>

typedef struct mdg_presence_entry {
    int available;
    int priority;
    sp_node *last_presence;
    char **directed;
    size_t directed_count;
} mdg_presence_entry;

static void entry_free(mdg_presence_entry *e)
{
    size_t i;

    if (!e) {
        return;
    }
    mdg_sp_free(e->last_presence);
    if (e->directed) {
        for (i = 0; i < e->directed_count; i++) {
            free(e->directed[i]);
        }
        free(e->directed);
    }
    free(e);
}

static int free_entry_cb(void *passthrough, void *key, size_t keylen,
                         void *value, size_t vallen)
{
    mdg_presence_entry *e = NULL;

    (void)passthrough;
    (void)key;
    (void)keylen;
    if (value && vallen == sizeof e) {
        memcpy(&e, value, sizeof e);
        entry_free(e);
    }
    return 0;
}

void mdg_presence_init(mdg_presence *p, xmp_persistence *store, xa_db *auth_db,
                       mdg_registry *registry, mdg_roster *roster,
                       const char *canonical_local_domain)
{
    if (!p) {
        return;
    }
    memset(p, 0, sizeof *p);
    p->store = store;
    p->auth_db = auth_db;
    p->registry = registry;
    p->roster = roster;
    p->local_domain = canonical_local_domain;
    p->states = op_hashtable_create();
    p->gen_id = 1;
}

void mdg_presence_destroy(mdg_presence *p)
{
    if (!p) {
        return;
    }
    if (p->states) {
        (void)op_hashtable_foreachpair(p->states, NULL, free_entry_cb);
        op_hashtable_destroy(p->states);
    }
    memset(p, 0, sizeof *p);
}

int mdg_presence_parse_priority(const sp_node *root)
{
    const sp_node *prio = NULL;
    const char *text;
    size_t i;
    int negative = 0;
    int value = 0;
    int limit;

    if (!root || root->child_count == 0 || !root->children) {
        return 0;
    }
    for (i = 0; i < root->child_count; i++) {
        const sp_node *c = &root->children[i];
        const char *local = c->local ? c->local : "";
        const char *ns = c->ns ? c->ns : "";

        if (strcmp(local, "priority") == 0 &&
            (ns[0] == '\0' || strcmp(ns, "jabber:client") == 0)) {
            prio = c;
            break;
        }
    }
    if (!prio) {
        return 0;
    }
    if (prio->child_count > 0) {
        return 0;
    }
    text = prio->text ? prio->text : "";
    if (*text == '+') {
        text++;
    } else if (*text == '-') {
        negative = 1;
        text++;
    }
    if (*text == '\0') {
        return 0;
    }
    limit = negative ? 128 : 127;
    for (; *text != '\0'; text++) {
        int digit;

        if (*text < '0' || *text > '9') {
            return 0;
        }
        digit = *text - '0';
        if (value > (limit - digit) / 10) {
            value = limit;
        } else {
            value = value * 10 + digit;
        }
    }
    return negative ? -value : value;
}

mdg_sub_out_result mdg_sub_outbound(mdg_sub_kind kind, mdg_sub_bits in)
{
    mdg_sub_out_result r;

    r.route = 0;
    r.state = in;
    switch (kind) {
    case MDG_SUB_SUBSCRIBE:
        r.route = 1;
        if (!in.to) {
            r.state.ask = 1;
        }
        break;
    case MDG_SUB_SUBSCRIBED:
        if (in.pending_in && !in.from) {
            r.route = 1;
            r.state.from = 1;
            r.state.pending_in = 0;
        }
        break;
    case MDG_SUB_UNSUBSCRIBE:
        r.route = 1;
        r.state.ask = 0;
        r.state.to = 0;
        break;
    case MDG_SUB_UNSUBSCRIBED:
        if (in.pending_in || in.from) {
            r.route = 1;
            r.state.from = 0;
            r.state.pending_in = 0;
        }
        break;
    }
    return r;
}

mdg_sub_in_result mdg_sub_inbound(mdg_sub_kind kind, mdg_sub_bits in)
{
    mdg_sub_in_result r;

    r.deliver = 0;
    r.auto_subscribed = 0;
    r.state = in;
    switch (kind) {
    case MDG_SUB_SUBSCRIBE:
        r.auto_subscribed = in.from ? 1 : 0;
        if (!in.from && !in.pending_in) {
            r.deliver = 1;
            r.state.pending_in = 1;
        }
        break;
    case MDG_SUB_SUBSCRIBED:
        if (in.ask && !in.to) {
            r.deliver = 1;
            r.state.to = 1;
            r.state.ask = 0;
        }
        break;
    case MDG_SUB_UNSUBSCRIBE:
        if (in.from || in.pending_in) {
            r.deliver = 1;
            r.state.from = 0;
            r.state.pending_in = 0;
        }
        break;
    case MDG_SUB_UNSUBSCRIBED:
        if (in.ask || in.to) {
            r.deliver = 1;
            r.state.to = 0;
            r.state.ask = 0;
        }
        break;
    }
    return r;
}
