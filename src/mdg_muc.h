#ifndef MDG_MUC_H
#define MDG_MUC_H

#include "mdg_async_ops.h"
#include "mdg_mam.h"
#include "mdg_out.h"
#include "mdg_registry.h"
#include "mdg_settings.h"
#include "mdg_stanza.h"
#include "xmpp_persistence.h"

#include <stddef.h>
#include <stdint.h>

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

typedef struct {
    int persistent, membersonly, moderated, changesubject, whois_anyone;
    size_t maxusers;
    int maxusers_none;
    int has_roomname, has_roomdesc;
    char roomname[MDG_MUC_TEXT_MAX + 1];
    char roomdesc[MDG_MUC_TEXT_MAX + 1];
} mdg_muc_config;

typedef struct {
    int is_aff;
    xmp_role role;
    xmp_affiliation aff;
    char jid[MDG_JID_MAX];
    int has_nick;
    char nick[MDG_RESOURCE_MAX];
    int has_reason;
    char reason[MDG_MUC_TEXT_MAX + 1];
} mdg_muc_admin_item;

typedef enum {
    MDG_MUC_OP_OK = 0,
    MDG_MUC_OP_STORE_FAILURE,
    MDG_MUC_OP_NOT_FOUND,
    MDG_MUC_OP_WRONG_STATE,
    MDG_MUC_OP_NO_MEMORY,
    MDG_MUC_OP_OVER_CAP,
    MDG_MUC_OP_RESERVED_NICK_REQUIRED,
    MDG_MUC_OP_NICK_RESERVED
} mdg_muc_outcome;

typedef struct {
    char jid[MDG_JID_MAX];
    char archive[MDG_JID_MAX + 24];
    xmp_room_state state;
    int created;
    char subject[MDG_MUC_TEXT_MAX + 1];
    int has_subject_ts;
    int64_t subject_ts;
    mdg_muc_config cfg;
    xmp_affiliation owner_aff;
    int has_lock_deadline;
    int64_t lock_deadline_ms;
} mdg_muc_room_dto;

typedef struct {
    char room[MDG_JID_MAX];
    char archive[MDG_JID_MAX + 24];
    char sender_bare[MDG_JID_MAX];
    int whois_anyone;
    int64_t ts;
    uint8_t *base_blob;
    size_t base_len;
    char *body;
    char (*distinct_bares)[MDG_JID_MAX];
    size_t distinct_count;
} mdg_muc_archive_req;

typedef struct {
    mdg_muc_outcome outcome;
    char room_uid[XMP_UID_BUF];
    char (*leaf_uids)[XMP_UID_BUF];
    size_t count;
} mdg_muc_archive_resp;

typedef struct {
    char room[MDG_JID_MAX];
    char archive[MDG_JID_MAX + 24];
    char sender_bare[MDG_JID_MAX];
    int whois_anyone;
    int64_t ts;
    uint8_t *base_blob;
    size_t base_len;
    char subject[MDG_MUC_TEXT_MAX + 1];
} mdg_muc_subject_req;

typedef struct {
    mdg_muc_outcome outcome;
    char room_uid[XMP_UID_BUF];
    int changed;
} mdg_muc_subject_resp;

/* Shared pure MUC transaction helpers (open caller transaction; never touch
 * registry/presence/RAM or commit/rollback). Helpers with an outcome return 0
 * for MDG_MUC_OP_OK and -1 for a non-OK outcome (recorded in *outcome);
 * helpers without an outcome return 0 on success and -1 on failure. */
int mdg_muc_room_claim_txn(xmp_txn *tx, xmp_persistence *store,
                           const char *room_bare, const char *owner_bare,
                           const char *nick, int64_t now_ms,
                           int64_t lock_timeout_ms, mdg_muc_room_dto *out,
                           mdg_muc_outcome *outcome, xmp_error *err);
int mdg_muc_activate_txn(xmp_txn *tx, const char *room_bare,
                         const mdg_muc_config *cfg, xmp_error *err);
int mdg_muc_reconfigure_txn(xmp_txn *tx, const char *room_bare,
                            const mdg_muc_config *cfg, int destroy,
                            xmp_error *err);
int mdg_muc_destroy_txn(xmp_txn *tx, const char *room_bare, int *destroyed,
                        xmp_error *err);
int mdg_muc_admin_aff_txn(xmp_txn *tx, const char *room_bare,
                          const mdg_muc_admin_item *items, size_t count,
                          int will_empty, xmp_error *err);
int mdg_muc_leave_destroy_txn(xmp_txn *tx, const char *room_bare,
                              xmp_error *err);
int mdg_muc_groupchat_archive_txn(xmp_txn *tx, xmp_persistence *store,
                                  const mdg_muc_archive_req *req,
                                  mdg_muc_archive_resp *resp,
                                  xmp_error *err);
int mdg_muc_subject_archive_txn(xmp_txn *tx, xmp_persistence *store,
                                const mdg_muc_subject_req *req,
                                mdg_muc_subject_resp *resp,
                                xmp_error *err);
int mdg_muc_sweep_txn(xmp_txn *tx, int64_t now_ms, xmp_string_list *removed,
                      xmp_error *err);
void mdg_muc_archive_resp_free(mdg_muc_archive_resp *resp);

/* Shared groupchat blob helpers used by sync and async archive paths. */
int mdg_muc_build_groupchat_base(const sp_node *root, const char *from_jid,
                                 int whois_anyone, xmp_affiliation aff,
                                 xmp_role role, const char *sender_full,
                                 uint8_t **bytes, size_t *len);
int mdg_muc_parse_sg_bytes(const uint8_t *bytes, size_t len,
                           sp_node **sp_out, sg_node **sg_out);
int mdg_muc_build_groupchat_blobs(const sg_node *base, const char *room_bare,
                                  const char *room_uid,
                                  const char *leaf_bare, const char *leaf_uid,
                                  uint8_t **room_bytes, size_t *room_len,
                                  uint8_t **leaf_bytes, size_t *leaf_len);

/* Occupied-room keys for session-wide close/global-unavailable events.
 * Implemented in M1. */
typedef struct mdg_muc mdg_muc;
size_t mdg_muc_session_room_keys(const mdg_muc *m, const mdg_session *s,
                                 mdg_async_key *out, size_t cap);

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

struct mdg_muc {
    xmp_persistence *store;
    mdg_mam *mam;
    char local_domain[MDG_DOMAIN_MAX];
    char muc_domain[MDG_DOMAIN_MAX];
    int enabled; /* muc_domain non-NULL/non-empty */
    int shutting_down;
    mdg_muc_room **rooms;
    size_t room_count;
    size_t room_cap;
    uint64_t next_room_gen;
};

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

typedef struct {
    char bare[MDG_JID_MAX];
    uint64_t gen;
} mdg_muc_sweep_candidate;

int mdg_muc_sweep_snapshot(mdg_muc *m, int64_t now_ms,
                           mdg_muc_sweep_candidate **out,
                           uint32_t *out_count);
int mdg_muc_sweep_apply_async(mdg_muc *m, int64_t now_ms,
                              const mdg_muc_sweep_candidate *candidates,
                              uint32_t count, mdg_out *out);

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

/* M6 leave-all planning: performs RAM-only leaves synchronously into
 * sync_out (active room with remaining occupants or persistent empty room)
 * and snapshots destroy-needed occupied rooms (locked or active nonpersistent
 * empty) in room order into deferred[] without mutating them. Returns 0 on
 * success (deferred_count set), -1 on invalid arguments/capacity. */
typedef struct {
    char room[MDG_JID_MAX];
    char archive[MDG_JID_MAX + 24];
    uint64_t room_gen;
    char nick[MDG_RESOURCE_MAX];
    xmp_affiliation aff;
    xmp_role role;
} mdg_muc_leave_plan;

int mdg_muc_session_leave_plan(mdg_muc *m, const mdg_session *session,
                               int send_self, mdg_out *sync_out,
                               mdg_muc_leave_plan *deferred,
                               size_t deferred_cap, size_t *deferred_count);

void mdg_muc_shutdown(mdg_muc *m, mdg_out *out);

/* Presence state-owner preparation plan shared by the async wrapper. SYNC
 * means the caller should run the synchronous handler (validation error,
 * read-only, nick change, or RAM-only active leave). */
typedef enum {
    MDG_MUC_PLAN_SYNC = 0,
    MDG_MUC_PLAN_JOIN_CREATE,
    MDG_MUC_PLAN_LEAVE_LOCKED,
    MDG_MUC_PLAN_LEAVE_EMPTY,
    MDG_MUC_PLAN_ERROR
} mdg_muc_presence_plan_kind;

typedef struct {
    mdg_muc_presence_plan_kind kind;
    char room[MDG_JID_MAX];
    char to_full[MDG_JID_MAX];
    char to_bare[MDG_JID_MAX];
    char nick[MDG_RESOURCE_MAX];
    char root_id[MDG_JID_MAX];
    int has_root;
    char archive[MDG_JID_MAX + 24];
    uint64_t room_gen;
    xmp_affiliation actor_aff;
    xmp_role actor_role;
    mdg_muc_config cfg;
    int64_t now_ms;
    int64_t lock_timeout_ms;
    int send_self;
} mdg_muc_presence_plan;

int mdg_muc_prepare_presence(mdg_muc *m, const mdg_session *sender,
                             const sp_node *root,
                             mdg_muc_presence_plan *out, mdg_out *sync_out);

/* Test-only hooks (defined only when madrigal_core is built with
 * MDG_TEST_HOOKS). */
uint64_t mdg_muc_test_room_gen(const mdg_muc *m, const char *bare);
int mdg_muc_test_bump_room_gen(mdg_muc *m, const char *bare);
int mdg_muc_test_room_lock_deadline(const mdg_muc *m, const char *bare,
                                    int *has_deadline,
                                    int64_t *deadline_ms);
int mdg_muc_test_fail_archive_phase(int phase);

#endif
