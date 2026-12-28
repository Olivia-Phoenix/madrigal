#ifndef MDG_TEST_CLIENT_H
#define MDG_TEST_CLIENT_H

#include "stanza_generator.h"
#include "stanza_parser.h"
#include "xmpp_conn.h"
#include "xmpp_io.h"

#include <stddef.h>

/* Small c2s test client built on one xp_io proactor and XmppConnection's
 * xmc_create(). The caller owns the proactor and drives it while waiting on
 * one or more clients (all clients on the same loop share one completion
 * dispatcher; each operation carries its own client as the user context). */

typedef struct mdg_tc mdg_tc;

/* Creates a client bound to loop. ca_file is the PEM CA used to verify the
 * server certificate. Returns NULL on failure and writes a message into err
 * when err && err_cap > 0. */
mdg_tc *mdg_tc_create(xp_io *loop, const char *ca_file, char *err,
                      size_t err_cap);

/* Frees the client. Closes any remaining stream first and drives the loop
 * until its close completion has been delivered. */
void mdg_tc_destroy(mdg_tc *tc);

/* Starts a TCP connection to host:port and an XMPP c2s login as username on
 * domain with password and optional resource (NULL requests a generated
 * resource). Returns 0 when the connect was submitted, -1 on error. The login
 * proceeds while the loop is pumped with the wait functions. */
int mdg_tc_connect(mdg_tc *tc, const char *host, unsigned port,
                   const char *domain, const char *username,
                   const char *password, const char *resource, char *err,
                   size_t err_cap);

/* Waits up to timeout_ms for the client to reach READY. Returns 1 when ready,
 * 0 on timeout, -1 when the connection ended or failed before becoming
 * ready. */
int mdg_tc_wait_ready(mdg_tc *tc, int timeout_ms);

/* Waits up to timeout_ms for the connection to end (CLOSED and the stream
 * close completion delivered, or a failed connect). Returns 1 when ended, 0 on
 * timeout, -1 on error. */
int mdg_tc_wait_closed(mdg_tc *tc, int timeout_ms);

/* Waits until the client is either READY or fully closed. Returns 1 when one
 * of those states was reached, 0 on timeout, -1 on error. */
int mdg_tc_wait_done(mdg_tc *tc, int timeout_ms);

/* Drives the loop for at most timeout_ms. Returns 0 on success, -1 on loop
 * error. */
int mdg_tc_pump(mdg_tc *tc, int timeout_ms);

/* Requests a graceful stream close when ready. Returns 0 on success, -1 when
 * not connected. */
int mdg_tc_close(mdg_tc *tc);

/* Sends a stanza on a READY connection and flushes it toward the socket.
 * Returns 0 on success, -1 on error. */
int mdg_tc_send_stanza(mdg_tc *tc, const sg_node *root);

/* Pauses or resumes reading inbound stream data. While paused, an already
 * submitted receive may still complete once, but no new receive is submitted;
 * the connection can still queue and send outbound stanzas. Used to make the
 * server's outbound buffers fill so its offline drain reaches the low-water
 * mark. */
void mdg_tc_set_read_paused(mdg_tc *tc, int paused);

/* Disables XEP-0198 stream management for this client (call before
 * mdg_tc_connect). Useful when a test intentionally stops reading a peer:
 * with SM enabled its unacknowledged-byte limit would otherwise reject new
 * output before the server's outbound queue cap is reached. */
void mdg_tc_disable_stream_management(mdg_tc *tc);

/* Pins the SASL mechanism for the next connect (e.g. "SCRAM-SHA-1");
 * call before mdg_tc_connect. NULL or "" restores the default order. */
void mdg_tc_set_mechanism(mdg_tc *tc, const char *mechanism);

/* Waits up to timeout_ms for the next inbound top-level stanza and removes it
 * from the queue. Returns 1 and stores an owned deep copy in *out (free with
 * mdg_tc_stanza_free), 0 on timeout, -1 when the connection ended before
 * another stanza arrived. */
int mdg_tc_collect_stanza(mdg_tc *tc, int timeout_ms, sp_node **out);

/* Frees a stanza returned by mdg_tc_collect_stanza. Safe with NULL. */
void mdg_tc_stanza_free(sp_node *stanza);

/* State accessors. */
int mdg_tc_is_ready(const mdg_tc *tc);
int mdg_tc_is_closed(const mdg_tc *tc); /* CLOSED event and stream closed */
int mdg_tc_had_error(const mdg_tc *tc);
int mdg_tc_auth_failed_count(const mdg_tc *tc);
xm_sasl_mech mdg_tc_mech(const mdg_tc *tc);
const char *mdg_tc_jid(const mdg_tc *tc);
const char *mdg_tc_error_text(const mdg_tc *tc);

#endif
