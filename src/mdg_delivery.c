#include "mdg_delivery.h"

#include "op_hashtable.h"

#include <string.h>

static int sink_ready(const mdg_delivery_sink *sink)
{
    return sink && sink->table && sink->deliver;
}

static int lookup_handle(const mdg_delivery_sink *sink, mdg_conn_token token,
                         void **handle_out)
{
    void *value;
    size_t vallen = 0;
    void *handle = NULL;

    if (handle_out)
        *handle_out = NULL;
    if (!sink_ready(sink) || !token)
        return -1;
    value = op_hashtable_get_key_b(sink->table, &token, sizeof token, &vallen);
    if (!value || vallen != sizeof handle)
        return -1;
    memcpy(&handle, value, sizeof handle);
    if (handle_out)
        *handle_out = handle;
    return 0;
}

int mdg_delivery_sink_init(mdg_delivery_sink *sink, mdg_delivery_fn deliver,
                           void *ctx)
{
    if (!sink)
        return -1;
    memset(sink, 0, sizeof *sink);
    if (!deliver)
        return -1;
    sink->table = op_hashtable_create();
    if (!sink->table)
        return -1;
    sink->deliver = deliver;
    sink->ctx = ctx;
    return 0;
}

void mdg_delivery_sink_destroy(mdg_delivery_sink *sink)
{
    if (!sink)
        return;
    if (sink->table)
        op_hashtable_destroy(sink->table);
    memset(sink, 0, sizeof *sink);
}

int mdg_delivery_sink_register(mdg_delivery_sink *sink, mdg_conn_token token,
                               void *handle)
{
    if (!sink_ready(sink) || !token || !handle)
        return -1;
    if (lookup_handle(sink, token, NULL) == 0)
        return -1;
    return op_hashtable_add_b(sink->table, &token, sizeof token, &handle,
                              sizeof handle) == 0
               ? 0
               : -1;
}

int mdg_delivery_sink_unregister(mdg_delivery_sink *sink,
                                 mdg_conn_token token)
{
    if (!sink_ready(sink) || !token)
        return -1;
    return op_hashtable_del_b(sink->table, &token, sizeof token) == 0 ? 0 : -1;
}

int mdg_delivery_sink_lookup(const mdg_delivery_sink *sink,
                             mdg_conn_token token, void **handle_out)
{
    return lookup_handle(sink, token, handle_out);
}

int mdg_delivery_sink_deliver(mdg_delivery_sink *sink, mdg_conn_token token,
                              const sg_node *stanza)
{
    void *handle = NULL;

    if (!sink_ready(sink) || !stanza)
        return -1;
    if (lookup_handle(sink, token, &handle) != 0)
        return -1;
    sink->deliver(sink->ctx, handle, stanza);
    return 0;
}

int mdg_delivery_sink_deliver_out(mdg_delivery_sink *sink,
                                  const mdg_out *out)
{
    int rc = 0;
    size_t i;

    if (!sink_ready(sink) || !out)
        return -1;
    for (i = 0; i < out->count; i++) {
        if (mdg_delivery_sink_deliver(sink, out->items[i].conn,
                                      out->items[i].stanza) != 0)
            rc = -1;
    }
    return rc;
}

size_t mdg_delivery_sink_count(const mdg_delivery_sink *sink)
{
    if (!sink_ready(sink))
        return 0;
    return op_hashtable_entry_count(sink->table);
}
