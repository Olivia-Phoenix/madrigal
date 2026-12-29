#ifndef MDG_MUC_H
#define MDG_MUC_H

#include "mdg_mam.h"
#include "mdg_out.h"
#include "mdg_registry.h"
#include "mdg_settings.h"
#include "mdg_stanza.h"
#include "xmpp_persistence.h"

#include <stddef.h>

#define MDG_MUC_NS "http://jabber.org/protocol/muc"
#define MDG_MUC_USER_NS "http://jabber.org/protocol/muc#user"
#define MDG_MUC_OWNER_NS "http://jabber.org/protocol/muc#owner"
#define MDG_MUC_ADMIN_NS "http://jabber.org/protocol/muc#admin"
#define MDG_MUC_DATA_NS "jabber:x:data"
#define MDG_MUC_LOCK_TIMEOUT_MS 300000
#define MDG_MUC_SWEEP_INTERVAL_MS 60000
#define MDG_MUC_MAXUSERS_DEFAULT 100u
#define MDG_MUC_MAX_OCCUPANTS 1000u
#define MDG_MUC_MESSAGE_XML_MAX 32768u
#define MDG_MUC_XML_MAX 32768u
#define MDG_MUC_ADMIN_ITEMS_MAX 64u
#define MDG_MUC_TEXT_MAX 1024u

typedef struct mdg_muc_room mdg_muc_room;

typedef struct mdg_muc_room_view {
    const char *bare;
    const char *roomname; /* NULL when absent/empty */
    const char *roomdesc; /* NULL when absent/empty */
    const char *subject;  /* NULL when unset/empty */
    int persistent;
    int membersonly;
    int moderated;
    int whois_anyone;
    xmp_room_state state;
    size_t occupant_count;
} mdg_muc_room_view;

typedef int (*mdg_muc_room_visit_fn)(void *ctx,
                                     const mdg_muc_room_view *view);

typedef struct mdg_muc {
    xmp_persistence *store;
    mdg_mam *mam;
    char local_domain[MDG_DOMAIN_MAX];
    char muc_domain[MDG_DOMAIN_MAX];
    int enabled; /* muc_domain non-NULL/non-empty */
    int shutting_down;
    mdg_muc_room **rooms;
    size_t room_count;
    size_t room_cap;
} mdg_muc;

void mdg_muc_init(mdg_muc *m, xmp_persistence *store, mdg_mam *mam,
                  const char *local_domain, const char *muc_domain);
void mdg_muc_destroy(mdg_muc *m);

/* 1 when root has a parseable `to` in muc_domain (any localpart/resource),
 * else 0 (including disabled, missing/malformed to). */
int mdg_muc_is_target(const mdg_muc *m, const sp_node *root);

/* Startup: sweep expired locked rooms, destroy non-persistent active
 * rooms, load persistent active rooms (zero occupants). Returns 0 or -1
 * (store/allocation failure; nothing partially applied to RAM). */
int mdg_muc_restore(mdg_muc *m);

/* Expire locked rooms with deadline <= now_ms; drops their RAM rooms and
 * notifies an attached owner (Tasks 2+). Returns 0 or -1. */
int mdg_muc_sweep(mdg_muc *m, int64_t now_ms, mdg_out *out);

size_t mdg_muc_room_count(const mdg_muc *m);
int mdg_muc_room_exists(const mdg_muc *m, const char *room_bare);
size_t mdg_muc_occupant_count(const mdg_muc *m, const char *room_bare);

/* 1 and fills view when bare is an existing active room; 0 otherwise. */
int mdg_muc_room_view_get(const mdg_muc *m, const char *bare,
                          mdg_muc_room_view *out);
/* Visits active rooms; returns 0 when complete, nonzero callback result on
 * early stop, -1 on invalid args. */
int mdg_muc_visit_active_rooms(const mdg_muc *m,
                               mdg_muc_room_visit_fn visit, void *ctx);

int mdg_muc_handle_presence(mdg_muc *m, const mdg_session *sender,
                            const sp_node *root, mdg_out *out);
int mdg_muc_handle_iq(mdg_muc *m, const mdg_session *sender,
                      const sp_node *root, mdg_out *out);
int mdg_muc_handle_message(mdg_muc *m, const mdg_session *sender,
                           const sp_node *root, mdg_out *out);
int mdg_muc_session_leave_all(mdg_muc *m, const mdg_session *session,
                              mdg_out *out);
void mdg_muc_shutdown(mdg_muc *m, mdg_out *out);

#endif
