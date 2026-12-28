#include "mdg_test_template.h"

#include "mdg_auth.h"
#include "mdg_test_support.h"
#include "xmpp_persistence.h"
#include "xmpp_persistence_sqlite.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MDG_TEST_TEMPLATE_MAX 8
#define MDG_TEST_TEMPLATE_KEY_MAX 64
#define MDG_TEST_TEMPLATE_COPY_BUF 4096

enum {
    MDG_TPL_KIND_AUTH = 1,
    MDG_TPL_KIND_PERSISTENCE = 2,
};

typedef struct {
    int used;
    int kind;
    char key[MDG_TEST_TEMPLATE_KEY_MAX];
    char dir[MDG_TEST_PATH_MAX];
    char path[MDG_TEST_PATH_MAX];
} mdg_test_template_entry;

static mdg_test_template_entry g_templates[MDG_TEST_TEMPLATE_MAX];
static int g_cleanup_registered = 0;

static void cleanup_templates(void)
{
    int i;

    for (i = 0; i < MDG_TEST_TEMPLATE_MAX; i++) {
        if (g_templates[i].used) {
            mdg_test_remove_dir(g_templates[i].dir);
            memset(&g_templates[i], 0, sizeof g_templates[i]);
        }
    }
}

static int ensure_cleanup_registered(void)
{
    if (!g_cleanup_registered) {
        if (atexit(cleanup_templates) != 0) {
            return -1;
        }
        g_cleanup_registered = 1;
    }
    return 0;
}

static int copy_file(const char *src, const char *dst)
{
    FILE *in;
    FILE *out;
    unsigned char buf[MDG_TEST_TEMPLATE_COPY_BUF];
    int rc = 0;
    size_t n;

    in = fopen(src, "rb");
    if (!in) {
        return -1;
    }
    out = fopen(dst, "wb");
    if (!out) {
        (void)fclose(in);
        return -1;
    }
    while ((n = fread(buf, 1, sizeof buf, in)) > 0) {
        if (fwrite(buf, 1, n, out) != n) {
            rc = -1;
            break;
        }
    }
    if (rc == 0 && ferror(in)) {
        rc = -1;
    }
    if (fclose(in) != 0) {
        rc = -1;
    }
    if (fclose(out) != 0) {
        rc = -1;
    }
    if (rc != 0) {
        (void)remove(dst);
    }
    return rc;
}

static mdg_test_template_entry *find_template(int kind, const char *key)
{
    int i;

    for (i = 0; i < MDG_TEST_TEMPLATE_MAX; i++) {
        if (g_templates[i].used && g_templates[i].kind == kind &&
            strcmp(g_templates[i].key, key) == 0) {
            return &g_templates[i];
        }
    }
    return NULL;
}

static mdg_test_template_entry *find_free_slot(void)
{
    int i;

    for (i = 0; i < MDG_TEST_TEMPLATE_MAX; i++) {
        if (!g_templates[i].used) {
            return &g_templates[i];
        }
    }
    return NULL;
}

static void register_template(mdg_test_template_entry *slot, int kind,
                              const char *key, const char *dir,
                              const char *path)
{
    memset(slot, 0, sizeof *slot);
    slot->used = 1;
    slot->kind = kind;
    memcpy(slot->key, key, strlen(key) + 1);
    memcpy(slot->dir, dir, strlen(dir) + 1);
    memcpy(slot->path, path, strlen(path) + 1);
}

int mdg_test_template_auth_copy(const char *key, const char *dest_path,
                                mdg_test_seed_fn seed, void *ctx)
{
    mdg_test_template_entry *entry;
    mdg_test_template_entry *slot;
    char dir[MDG_TEST_PATH_MAX];
    char tpl[MDG_TEST_PATH_MAX];
    char err[512];
    xa_db *db = NULL;
    int rc;

    if (!key || key[0] == '\0' || !dest_path || dest_path[0] == '\0' ||
        !seed || strlen(key) >= MDG_TEST_TEMPLATE_KEY_MAX) {
        return -1;
    }
    entry = find_template(MDG_TPL_KIND_AUTH, key);
    if (entry) {
        return copy_file(entry->path, dest_path);
    }
    if (ensure_cleanup_registered() != 0) {
        return -1;
    }
    slot = find_free_slot();
    if (!slot) {
        return -1;
    }
    if (mdg_test_make_temp_dir(dir, sizeof dir) != 0) {
        return -1;
    }
    if (mdg_test_path_join(tpl, sizeof tpl, dir, "auth.sqlite") != 0) {
        mdg_test_remove_dir(dir);
        return -1;
    }
    err[0] = '\0';
    if (mdg_auth_open(tpl, &db, err, sizeof err) != 0 || !db) {
        if (db) {
            mdg_auth_close(db);
        }
        mdg_test_remove_dir(dir);
        return -1;
    }
    rc = seed(db, ctx);
    mdg_auth_close(db);
    if (rc != 0) {
        mdg_test_remove_dir(dir);
        return -1;
    }
    if (copy_file(tpl, dest_path) != 0) {
        mdg_test_remove_dir(dir);
        return -1;
    }
    register_template(slot, MDG_TPL_KIND_AUTH, key, dir, tpl);
    return 0;
}

int mdg_test_template_persistence_copy(const char *key, const char *dest_path)
{
    mdg_test_template_entry *entry;
    mdg_test_template_entry *slot;
    char dir[MDG_TEST_PATH_MAX];
    char tpl[MDG_TEST_PATH_MAX];
    xmp_error xerr;
    xmp_persistence *store = NULL;

    if (!key || key[0] == '\0' || !dest_path || dest_path[0] == '\0' ||
        strlen(key) >= MDG_TEST_TEMPLATE_KEY_MAX) {
        return -1;
    }
    entry = find_template(MDG_TPL_KIND_PERSISTENCE, key);
    if (entry) {
        return copy_file(entry->path, dest_path);
    }
    if (ensure_cleanup_registered() != 0) {
        return -1;
    }
    slot = find_free_slot();
    if (!slot) {
        return -1;
    }
    if (mdg_test_make_temp_dir(dir, sizeof dir) != 0) {
        return -1;
    }
    if (mdg_test_path_join(tpl, sizeof tpl, dir, "persistence.sqlite") != 0) {
        mdg_test_remove_dir(dir);
        return -1;
    }
    xmp_error_clear(&xerr);
    if (xmp_sqlite_open(tpl, &store, &xerr) != XMP_OK || !store) {
        if (store) {
            xmp_close(store);
        }
        mdg_test_remove_dir(dir);
        return -1;
    }
    xmp_close(store);
    if (copy_file(tpl, dest_path) != 0) {
        mdg_test_remove_dir(dir);
        return -1;
    }
    register_template(slot, MDG_TPL_KIND_PERSISTENCE, key, dir, tpl);
    return 0;
}
