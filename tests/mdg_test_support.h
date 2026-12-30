#ifndef MDG_TEST_SUPPORT_H
#define MDG_TEST_SUPPORT_H

#include <stddef.h>
#include <stdint.h>

#define MDG_TEST_PATH_MAX 1024

typedef struct {
    int exit_code;
    char *out;
    size_t out_len;
    char *err;
    size_t err_len;
    int timed_out;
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

/* Like mdg_test_run, but kills the child if it has not exited within
 * timeout_ms milliseconds. On timeout result->timed_out is 1 and the
 * function returns -1. timeout_ms <= 0 uses a 30000 ms default. */
int mdg_test_run_timeout(const char *const *argv, const char *stdin_text,
                         int timeout_ms, mdg_test_process_result *result);

/* Frees the captured buffers and clears the result. Safe with NULL. */
void mdg_test_process_result_free(mdg_test_process_result *result);

/* ---- background child processes --------------------------------------- */

typedef struct {
    intptr_t pid; /* OS process id */
    void *handle; /* platform process handle (Windows HANDLE), NULL on POSIX */
    int running;  /* nonzero until the child has exited and been reaped */
} mdg_test_child;

/* Starts argv[0] with the NULL-terminated argument vector argv in the
 * background. The child's stdin is empty and stdout and stderr are redirected
 * (truncated first) to log_path. On Windows the child is placed in its own
 * process group (and the test process attaches to a console if it has none)
 * so mdg_test_child_stop can deliver CTRL_BREAK_EVENT to it alone. Returns 0
 * on success, -1 on failure. */
int mdg_test_spawn_bg(const char *const *argv, const char *log_path,
                      mdg_test_child *child);

/* Polls log_path until it contains needle. The file may not exist yet (the
 * child creates it when it starts). Returns 1 when found, 0 on timeout, -1 on
 * invalid arguments. */
int mdg_test_wait_log(const char *log_path, const char *needle, int timeout_ms);

/* Polls log_path until needle has occurred at least count times (count must be
 * at least 1; the file may not exist yet). Returns 1 when found, 0 on timeout,
 * -1 on invalid arguments. */
int mdg_test_wait_log_count(const char *log_path, const char *needle,
                            size_t count, int timeout_ms);

/* Reads the whole log file into a NUL-terminated heap buffer. Returns 0 on
 * success and stores the buffer in *out (caller frees); -1 on failure. */
int mdg_test_read_log(const char *log_path, char **out);

/* Sends the platform stop signal to the child (SIGTERM on POSIX;
 * CTRL_BREAK_EVENT to the child's process group on Windows). Returns 0 on
 * success, -1 on failure. */
int mdg_test_child_stop(mdg_test_child *child);

/* Waits up to timeout_ms for the child to exit. Returns 1 when it exited
 * (*exit_code receives the exit status, or 128 + signal when killed by a
 * signal), 0 on timeout, -1 on error. The child is reaped on success and
 * child->running becomes 0. */
int mdg_test_wait_exit(mdg_test_child *child, int timeout_ms, int *exit_code);

/* Force-kills the child when it is still running, reaps it and releases its
 * handle. Safe to call multiple times and after mdg_test_wait_exit. */
void mdg_test_child_cleanup(mdg_test_child *child);

/* Test-only allocation-failure injection for the presence recipient list.
 * Fails after `count` further recipient insertions (0 fails the next one);
 * a negative count disables injection. Defined by madrigal_core only when
 * built with MDG_TEST_HOOKS (MDG_BUILD_TESTS=ON). */
void mdg_test_fail_presence_alloc_after(int count);

#endif
