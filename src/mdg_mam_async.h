#ifndef MDG_MAM_ASYNC_H
#define MDG_MAM_ASYNC_H

#include "mdg_async_ops.h"
#include "mdg_mam.h"
#include "mdg_out.h"
#include "mdg_stanza.h"

#include <stddef.h>
#include <stdint.h>

/*
 * MAM preferences set async descriptor and bounded request/response codec
 * (Phase 4.3 Task 3).
 *
 * Request payload: fixed 16-byte header (kind, default enum, always count,
 * never count) followed by length-prefixed owner JID and bounded sorted
 * always/never JID strings (<= MDG_MAM_PREFS_MAX_JIDS each, each JID
 * < MDG_JID_MAX). Response payload: fixed 16-byte header (outcome enum,
 * default enum, always count, never count) followed by the canonical sorted
 * always/never JID strings. All integers/string lengths use mdg_aw_*.
 */

#define MDG_ASYNC_MAM_PREFS_RESPONSE_CAP (128u * 1024u)
#define MDG_ASYNC_MAM_PREFS_REQUEST_CAP (512u * 1024u)
#define MDG_ASYNC_MAM_PREFS_REQ_KIND 1u

enum {
    MDG_MAM_PREFS_OUTCOME_OK = 0,
    MDG_MAM_PREFS_OUTCOME_BUDGET = 1
};

extern const mdg_async_op_desc mdg_async_desc_mam_prefs_set;

size_t mdg_mam_async_prefs_request_size(const char *owner,
                                        const xmp_mam_prefs *prefs);
int mdg_mam_async_prefs_request_pack(void *buf, size_t cap, const char *owner,
                                     const xmp_mam_prefs *prefs,
                                     size_t *out_len);
int mdg_mam_async_prefs_request_unpack(const void *payload, size_t len,
                                       char *owner_out, size_t owner_cap,
                                       mdg_mam_prefs_spec *out);

size_t mdg_mam_async_prefs_response_size(uint32_t outcome,
                                         const xmp_mam_prefs *prefs);
int mdg_mam_async_prefs_response_pack(void *buf, size_t cap, uint32_t outcome,
                                      const xmp_mam_prefs *prefs,
                                      size_t *out_len);
int mdg_mam_async_prefs_response_unpack(const void *payload, size_t len,
                                        uint32_t *outcome,
                                        mdg_mam_prefs_spec *out);

/* Validates/parses and budget-checks the prefs set synchronously without DB,
 * then submits an async WRITE. Validation/budget/submit errors go to sync_out
 * as today's error IQ; *submitted is 1 only when an async op was submitted
 * (sync_out then stays empty). Returns 0 on handled/error output, -1 only on
 * invalid arguments or allocation failure building the error output. */
int mdg_mam_async_prefs_set(mdg_async *a, mdg_conn_id conn,
                            const mdg_session *sender, const sp_node *root,
                            mdg_out *sync_out, int *submitted);

#endif
