#ifndef MDG_DISCO_H
#define MDG_DISCO_H

#include "mdg_muc.h"
#include "mdg_out.h"
#include "mdg_registry.h"
#include "stanza_parser.h"

#define MDG_DISCO_INFO_NS "http://jabber.org/protocol/disco#info"
#define MDG_DISCO_ITEMS_NS "http://jabber.org/protocol/disco#items"
#define MDG_DISCO_XML_MAX 32768u

typedef enum {
    MDG_DISCO_SERVER_DOMAIN = 0,
    MDG_DISCO_OWN_ACCOUNT
} mdg_disco_target;

typedef struct mdg_disco {
    const char *local_domain;
    const mdg_muc *muc;
    const mdg_registry *registry;
} mdg_disco;

void mdg_disco_init(mdg_disco *d, const char *local_domain,
                    const mdg_muc *muc, const mdg_registry *registry);
int mdg_disco_is_query(const sp_node *root);
int mdg_disco_handle_server(mdg_disco *d, const mdg_session *sender,
                            const sp_node *root, mdg_disco_target target,
                            mdg_out *out);
int mdg_disco_handle_muc(mdg_disco *d, const mdg_session *sender,
                         const sp_node *root, const char *entity,
                         int is_room, mdg_out *out);

#endif
