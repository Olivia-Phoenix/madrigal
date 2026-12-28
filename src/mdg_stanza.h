#ifndef MDG_STANZA_H
#define MDG_STANZA_H

#include "stanza_generator.h"
#include "stanza_parser.h"

#include <stddef.h>

typedef enum { MDG_SG_OK = 0, MDG_SG_ERR_INVALID, MDG_SG_ERR_NOMEM } mdg_sg_status;

/* Attribute value for local name in the empty namespace, or NULL when the
 * node is NULL or has no such attribute. */
const char *mdg_sp_attr(const sp_node *node, const char *local);

/* First child of node with the given namespace and local name. ns NULL or ""
 * matches an unqualified child. Returns NULL when not found or on NULL
 * node/local. */
const sp_node *mdg_sp_child(const sp_node *node, const char *ns, const char *local);

/* Deep copy a parsed sp_node tree into heap memory (local names, namespaces,
 * text, attributes and children). The copy outlives the parser event and is
 * caller-owned; free it with mdg_sp_free. On failure *out is NULL. */
mdg_sg_status mdg_sp_clone(const sp_node *src, sp_node **out);

/* Recursively frees a tree returned by mdg_sp_clone. Safe with NULL. */
void mdg_sp_free(sp_node *node);

/* Deep copy an sp_node tree to an sg_node tree; when override_from != NULL,
 * replace an existing from attribute or append one with that value.
 * Namespaces, attributes (including xml:lang and namespaced extension
 * attributes), text and child order are preserved. The returned tree is
 * self-contained heap memory; caller frees with mdg_sg_free. On failure *out
 * is NULL. */
mdg_sg_status mdg_sg_from_sp(const sp_node *src, const char *override_from, sg_node **out);

/* Deep copy an sp_node tree to an sg_node tree. from: when non-NULL, replace
 * or append the from attribute; NULL leaves the source from as-is. to: when
 * non-NULL, replace or append the to attribute; NULL removes any to attribute.
 * Everything else (attributes, children, order, text, namespaces, id, type)
 * is preserved. Caller frees with mdg_sg_free. On failure *out is NULL. */
mdg_sg_status mdg_sg_copy_with(const sp_node *src, const char *from, const char *to,
                               sg_node **out);

/* Build <presence xmlns='jabber:client' [type] [id] [from] [to]/> with no
 * children. A NULL argument omits that attribute (type == NULL is available
 * presence). Caller frees with mdg_sg_free. On failure *out is NULL. */
mdg_sg_status mdg_sg_presence_new(const char *type, const char *id, const char *from,
                                  const char *to, sg_node **out);

/* Build <presence xmlns='jabber:client' type='error' [id] [from] [to]>
 * <error type='err_type'><condition xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>
 * </error></presence>, with no payload echo. id/from/to are omitted when NULL;
 * err_type and condition are required and must be non-empty. Caller frees
 * with mdg_sg_free. On failure *out is NULL. */
mdg_sg_status mdg_sg_presence_error(const char *id, const char *from, const char *to,
                                    const char *err_type, const char *condition,
                                    sg_node **out);

/* Build <message xmlns='jabber:client' type='error' [id] [from] [to]>
 * <error type='err_type'><condition xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>
 * </error></message>, with no payload echo. id/from/to are omitted when NULL;
 * err_type and condition are required and must be non-empty. Caller frees with
 * mdg_sg_free. On failure *out is NULL. */
mdg_sg_status mdg_sg_message_error(const char *id, const char *from, const char *to,
                                   const char *err_type, const char *condition,
                                   sg_node **out);

/* Serialize node as one top-level XML element without an XML declaration.
 * *bytes receives malloc'd NUL-terminated UTF-8 bytes and *len the byte count
 * excluding the terminator; free *bytes with free(). On entry and on error
 * *bytes is NULL and *len is 0. */
mdg_sg_status mdg_sg_serialize(const sg_node *node, char **bytes, size_t *len);

/* Parse one complete stanza element from bytes[0..len). Feeds a jabber:client
 * stream header followed by the bytes and deep-copies the first SP_EV_STANZA
 * root. Fails with MDG_SG_ERR_INVALID on parser error or when no stanza was
 * produced; *out is NULL on entry and error. Caller frees with mdg_sp_free. */
mdg_sg_status mdg_sp_parse_stanza(const void *bytes, size_t len, sp_node **out);

/* Remove direct children whose namespace (NULL treated as "") and local name
 * match ns/local exactly. Returns the number removed, or -1 for NULL
 * node/ns/local. */
int mdg_sg_remove_children(sg_node *node, const char *ns, const char *local);

/* Append a child element as the last child of msg; both attributes are
 * required. Returns 0 on success or -1 on NULL arguments or allocation
 * failure. */
int mdg_sg_append_stanza_id(sg_node *msg, const char *id, const char *by);
int mdg_sg_append_delay(sg_node *msg, const char *from, const char *stamp);

/* Returns 1 when node serializes within limit bytes, 0 when it exceeds limit,
 * and -1 on a NULL node, allocation or generator failure. */
int mdg_sg_measure(const sg_node *node, size_t limit);

/* Recursively frees a tree returned by mdg_sg_from_sp, mdg_sg_copy_with,
 * mdg_sg_presence_new, mdg_sg_presence_error, mdg_sg_message_error or
 * mdg_sg_iq_error. Safe with NULL. */
void mdg_sg_free(sg_node *node);

/* Build <iq xmlns='jabber:client' type='error' id=... from=... to=...> with
 * copies of original_child's children (skipping any existing error child in
 * the jabber:client or empty namespace), followed by
 * <error type=err_type><CONDITION xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>
 * where CONDITION is the local name given by condition (for example
 * "service-unavailable"). original_child is normally the original inbound
 * <iq> sp_node and may be NULL. id, from and to attributes are omitted when
 * their argument is NULL; err_type and condition are required. The returned tree is self-contained
 * heap memory; caller frees with mdg_sg_free. On failure *out is NULL. */
mdg_sg_status mdg_sg_iq_error(const char *id, const char *from, const char *to,
                              const char *err_type, const char *condition,
                              const sp_node *original_child, sg_node **out);

#endif
