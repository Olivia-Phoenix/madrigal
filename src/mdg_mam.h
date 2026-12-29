#ifndef MDG_MAM_H
#define MDG_MAM_H

#include "mdg_out.h"
#include "mdg_registry.h"
#include "mdg_stanza.h"
#include "xmpp_persistence.h"

#include <stdbool.h>
#include <stddef.h>

#define MDG_MAM_NS "urn:xmpp:mam:2"
#define MDG_MAM_RSM_NS "http://jabber.org/protocol/rsm"
#define MDG_MAM_PAGE_MAX_DEFAULT 50u
#define MDG_MAM_PAGE_LIMIT_MAX 1000u
#define MDG_MAM_RESPONSE_XML_MAX 49152u
#define MDG_MAM_PREFS_MAX_JIDS 64u
#define MDG_MAM_PREFS_XML_MAX 32768u

typedef struct mdg_mam {
    xmp_persistence *store;
} mdg_mam;

void mdg_mam_init(mdg_mam *m, xmp_persistence *store);

/* 1 when iq has a direct child query, metadata or prefs in MDG_MAM_NS; else
 * 0 (including NULL / missing children). */
int mdg_mam_is_request(const sp_node *iq);

/* Appends result/error stanzas for sender to out (zeroed on entry).
 * Returns 0 when handled (out holds >= 1 stanza, or error stanza) and -1
 * only on invalid arguments/allocation failure (caller frees out). */
int mdg_mam_handle(mdg_mam *m, const mdg_session *sender,
                   const sp_node *root, mdg_out *out);

/* Room-archive entry for the same MAM IQ children. archive is the live
 * room archive id (e.g. "room@conference.example.test#3"), wire_from is the
 * room bare JID used as from on results/fin/errors and to = sender full.
 * room_mode=1: pass include_groupchat XMP_GC_NONE, reject the
 * include-groupchat form field, discovery form omits it. */
int mdg_mam_handle_archive(mdg_mam *m, const mdg_session *sender,
                           const sp_node *root, const char *archive,
                           const char *wire_from, bool room_mode,
                           mdg_out *out);

#endif
