#ifndef MDG_SETTINGS_H
#define MDG_SETTINGS_H

#include "mdg_log.h"

#include <stddef.h>

#define MDG_DOMAIN_MAX 1024
#define MDG_PATH_MAX 1024
#define MDG_LISTEN_HOST_MAX 256
#define MDG_LOCALPART_MAX 1024
#define MDG_RESOURCE_MAX 1024
#define MDG_JID_MAX 3073
#define MDG_WORKERS_DEFAULT 1u
#define MDG_WORKERS_MAX 64u

/* Opaque key/value settings handle. The file loader is one source; future
 * sources (e.g. a database) can populate the same handle without changing
 * mdg_config_resolve or consumers. */
typedef struct mdg_settings mdg_settings;

/* Loads a key = value settings file. Returns 0 on success and stores the
 * handle in *out; returns -1 on error and writes a NUL-terminated message
 * into err (when err && err_cap > 0). */
int mdg_settings_load_file(const char *path, mdg_settings **out, char *err,
                           size_t err_cap);
void mdg_settings_free(mdg_settings *s);

/* Raw value for key, or NULL when absent. Valid until mdg_settings_free. */
const char *mdg_settings_get(const mdg_settings *s, const char *key);

typedef enum {
    MDG_DB_SYNC_FULL = 0,
    MDG_DB_SYNC_NORMAL = 1
} mdg_db_sync;

typedef struct {
    char domain[MDG_DOMAIN_MAX];           /* canonical U-label via xi_domain_prepare */
    int has_muc_domain;                    /* 1 when muc_domain is configured */
    char muc_domain[MDG_DOMAIN_MAX];       /* canonical U-label; "" when absent */
    char listen_host[MDG_LISTEN_HOST_MAX]; /* "*" default */
    unsigned listen_port;                  /* 5222 default */
    char cert[MDG_PATH_MAX];
    char key[MDG_PATH_MAX];
    char ca[MDG_PATH_MAX];
    char crl[MDG_PATH_MAX];                /* "" when absent */
    int has_crl;
    char auth_db[MDG_PATH_MAX];
    char madrigal_db[MDG_PATH_MAX];       /* "" when absent */
    mdg_db_sync db_sync;
    mdg_log_level log_level;
    unsigned workers; /* 1 (default) = direct loop; >1 = worker/mailbox mode */
} mdg_config;

/* Validates and resolves the settings into a typed, immutable config.
 * for_server != 0 requires domain, cert, key, ca, auth_db and madrigal_db;
 * for_server == 0 (CLI) requires domain and auth_db only, but present keys
 * are still validated. Relative paths resolve against the settings file's
 * directory. Returns 0 on success, -1 on error with a NUL-terminated message
 * in err. */
int mdg_config_resolve(const mdg_settings *s, int for_server, mdg_config *out,
                       char *err, size_t err_cap);

#endif
