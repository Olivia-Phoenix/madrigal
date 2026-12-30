#ifndef MDG_CONN_H
#define MDG_CONN_H

/*
 * Opaque connection token shared between the state/session layer and the
 * transport/delivery layer.
 *
 * State-owner code (registry, sessions, presence, MUC, roster, MAM, message,
 * router, handlers and mdg_out) may store, compare and copy this value, but
 * must NEVER dereference it. The active transport backend owns the mapping
 * from token to transport object (direct mode: mdg_delivery_sink in
 * mdg_delivery.[ch]; worker mode later: mdg_worker mailbox).
 *
 * Keeping the token a `void *` preserves compatibility with existing unit
 * tests and fakes that use marker pointers as tokens while still treating the
 * value as opaque.
 */
typedef void *mdg_conn_token;

#define MDG_CONN_TOKEN_NONE ((mdg_conn_token)0)

#endif
