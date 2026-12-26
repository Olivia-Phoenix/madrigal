#ifndef MDG_TEST_SUPPORT_H
#define MDG_TEST_SUPPORT_H

#include <stddef.h>

#define MDG_TEST_PATH_MAX 1024

typedef struct {
    int exit_code;
    char *out;
    size_t out_len;
    char *err;
    size_t err_len;
} mdg_test_process_result;

/* Creates a fresh unique temporary directory. Returns 0 on success and stores
 * its absolute or working-directory-relative path in out; returns -1 on
 * failure. */
int mdg_test_make_temp_dir(char *out, size_t cap);

/* Recursively removes a directory created by mdg_test_make_temp_dir. Safe when
 * the path does not exist. */
void mdg_test_remove_dir(const char *path);

/* Joins dir and name with the platform path separator into out. Returns 0 on
 * success, -1 when out is too small. */
int mdg_test_path_join(char *out, size_t cap, const char *dir,
                       const char *name);

/* Writes the NUL-terminated text to path (without the NUL byte). Returns 0 on
 * success, -1 on failure. */
int mdg_test_write_file(const char *path, const char *text);

/* Runs argv[0] with the NULL-terminated argument vector argv, without a
 * shell. When stdin_text is non-NULL it is written to the child's stdin
 * followed by EOF; when NULL the child's stdin is empty (immediate EOF).
 * Captures stdout and stderr into NUL-terminated heap buffers owned by the
 * result. Returns 0 when the child ran to completion (result->exit_code holds
 * its exit status, or 128 + signal when it was killed by a signal), -1 when
 * the child could not be started or waited for. */
int mdg_test_run(const char *const *argv, const char *stdin_text,
                 mdg_test_process_result *result);

/* Frees the captured buffers and clears the result. Safe with NULL. */
void mdg_test_process_result_free(mdg_test_process_result *result);

#endif
