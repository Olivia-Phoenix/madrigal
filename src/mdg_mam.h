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

/* Canonical parsed XEP-0441 preferences (heap-owned JID strings). Shared by
 * the synchronous handler precheck and the async codec/exec path. */
typedef struct mdg_mam_prefs_spec {
    xmp_mam_default default_pref;
    char *always[MDG_MAM_PREFS_MAX_JIDS];
    size_t always_count;
    char *never[MDG_MAM_PREFS_MAX_JIDS];
    size_t never_count;
} mdg_mam_prefs_spec;

enum {
    MDG_MAM_PREFS_PARSE_OK = 0,
    MDG_MAM_PREFS_PARSE_BAD = 1,
    MDG_MAM_PREFS_PARSE_OVERLAP = 2,
    MDG_MAM_PREFS_PARSE_ALLOC = -1
};

void mdg_mam_prefs_spec_free(mdg_mam_prefs_spec *s);
/* Parses, canonicalizes (dedupes/sorts) and checks overlaps in one step. */
int mdg_mam_prefs_parse_set(const sp_node *prefs, mdg_mam_prefs_spec *out);
void mdg_mam_prefs_to_xmp(mdg_mam_prefs_spec *s, xmp_mam_prefs *p);
/* Shared persistence transaction step: returns the xmp_status as int. */
int mdg_mam_prefs_set_txn(xmp_txn *tx, const char *owner,
                          const xmp_mam_prefs *prefs, xmp_error *err);
/* Canonical <prefs> serialization budget: 1 fits, 0 over, -1 error. */
int mdg_mam_prefs_measure(const xmp_mam_prefs *p);
/* Arena-backed canonical builders shared by sync and async responses. */
sg_node *mdg_mam_prefs_node_a(struct rq_arena *a, const xmp_mam_prefs *p);
sg_node *mdg_mam_prefs_result_a(struct rq_arena *a, const sp_node *root,
                                const char *bare, const char *full,
                                const xmp_mam_prefs *p);
/* True only for an IQ with exactly one <prefs/> child in MDG_MAM_NS and
 * type='set'. */
int mdg_mam_is_prefs_set_request(const sp_node *root);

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
