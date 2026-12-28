#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "mdg_test_support.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <direct.h>
#include <fcntl.h>
#include <io.h>
#include <windows.h>
#define MDG_TEST_SEP "\\"
#else
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define MDG_TEST_SEP "/"
#endif

/* ---- temporary directories and files ----------------------------------- */

static int mdg_test_make_unique_dir(const char *base, char *out, size_t cap,
                                    unsigned *counter)
{
    size_t blen = strlen(base);
    int attempt;

    while (blen > 1 && (base[blen - 1] == '/' || base[blen - 1] == '\\')) {
        blen--;
    }
    for (attempt = 0; attempt < 1000; attempt++) {
        int n;
#ifdef _WIN32
        unsigned long pid = (unsigned long)GetCurrentProcessId();
#else
        unsigned long pid = (unsigned long)getpid();
#endif
        n = snprintf(out, cap, "%.*s%s" "mdg_test_%lu_%u", (int)blen, base,
                     MDG_TEST_SEP, pid, (*counter)++);
        if (n < 0 || (size_t)n >= cap) {
            return -1;
        }
#ifdef _WIN32
        if (CreateDirectoryA(out, NULL)) {
            return 0;
        }
        if (GetLastError() != ERROR_ALREADY_EXISTS) {
            return -1;
        }
#else
        if (mkdir(out, 0700) == 0) {
            return 0;
        }
        if (errno != EEXIST) {
            return -1;
        }
#endif
    }
    return -1;
}

int mdg_test_make_temp_dir(char *out, size_t cap)
{
    char base[MDG_TEST_PATH_MAX];
    static unsigned counter = 0;

    if (!out || cap == 0) {
        return -1;
    }
#ifdef _WIN32
    {
        DWORD n = GetTempPathA((DWORD)sizeof base, base);
        if (n == 0 || (size_t)n >= sizeof base) {
            snprintf(base, sizeof base, ".");
        }
    }
#else
    {
        const char *env = getenv("TMPDIR");
        if (env && env[0] != '\0' && strlen(env) < sizeof base) {
            snprintf(base, sizeof base, "%s", env);
        } else {
            snprintf(base, sizeof base, "/tmp");
        }
    }
#endif
    if (mdg_test_make_unique_dir(base, out, cap, &counter) == 0) {
        return 0;
    }
    return mdg_test_make_unique_dir(".", out, cap, &counter);
}

int mdg_test_path_join(char *out, size_t cap, const char *dir,
                       const char *name)
{
    size_t dlen = strlen(dir);
    int need_sep = dlen > 0 && dir[dlen - 1] != '/' && dir[dlen - 1] != '\\';
    int n = snprintf(out, cap, "%s%s%s", dir, need_sep ? MDG_TEST_SEP : "",
                     name);

    if (n < 0 || (size_t)n >= cap) {
        return -1;
    }
    return 0;
}

static void mdg_test_remove_tree(const char *path)
{
#ifdef _WIN32
    DWORD attrs = GetFileAttributesA(path);

    if (attrs == INVALID_FILE_ATTRIBUTES) {
        return;
    }
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        char pattern[MDG_TEST_PATH_MAX];
        WIN32_FIND_DATAA fd;
        HANDLE h;

        if (snprintf(pattern, sizeof pattern, "%s\\*", path) <
            (int)sizeof pattern) {
            h = FindFirstFileA(pattern, &fd);
            if (h != INVALID_HANDLE_VALUE) {
                do {
                    char child[MDG_TEST_PATH_MAX];
                    if (strcmp(fd.cFileName, ".") == 0 ||
                        strcmp(fd.cFileName, "..") == 0) {
                        continue;
                    }
                    if (snprintf(child, sizeof child, "%s\\%s", path,
                                 fd.cFileName) < (int)sizeof child) {
                        mdg_test_remove_tree(child);
                    }
                } while (FindNextFileA(h, &fd));
                FindClose(h);
            }
        }
        RemoveDirectoryA(path);
    } else {
        SetFileAttributesA(path, FILE_ATTRIBUTE_NORMAL);
        DeleteFileA(path);
    }
#else
    struct stat st;

    if (lstat(path, &st) != 0) {
        return;
    }
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *ent;
            while ((ent = readdir(d)) != NULL) {
                char child[MDG_TEST_PATH_MAX];
                if (strcmp(ent->d_name, ".") == 0 ||
                    strcmp(ent->d_name, "..") == 0) {
                    continue;
                }
                if (snprintf(child, sizeof child, "%s/%s", path,
                             ent->d_name) < (int)sizeof child) {
                    mdg_test_remove_tree(child);
                }
            }
            closedir(d);
        }
        rmdir(path);
    } else {
        unlink(path);
    }
#endif
}

void mdg_test_remove_dir(const char *path)
{
    if (!path || !path[0]) {
        return;
    }
    mdg_test_remove_tree(path);
}

int mdg_test_write_file(const char *path, const char *text)
{
    FILE *f;
    size_t len = strlen(text);
    int rc = 0;

    f = fopen(path, "wb");
    if (!f) {
        return -1;
    }
    if (len > 0 && fwrite(text, 1, len, f) != len) {
        rc = -1;
    }
    if (fclose(f) != 0) {
        rc = -1;
    }
    return rc;
}

/* ---- child process execution ------------------------------------------- */

#define MDG_TEST_RUN_TIMEOUT_MS 30000

static uint64_t mdg_test_now_ms(void);
static void mdg_test_sleep_ms(int ms);

static char *mdg_read_stream(FILE *f, size_t *len_out)
{
    long size;
    char *buf;
    size_t got = 0;

    *len_out = 0;
    if (fseek(f, 0, SEEK_END) != 0) {
        return NULL;
    }
    size = ftell(f);
    if (size < 0) {
        return NULL;
    }
    if (fseek(f, 0, SEEK_SET) != 0) {
        return NULL;
    }
    buf = (char *)malloc((size_t)size + 1);
    if (!buf) {
        return NULL;
    }
    if (size > 0) {
        got = fread(buf, 1, (size_t)size, f);
    }
    buf[got] = '\0';
    *len_out = got;
    return buf;
}

#ifndef _WIN32
static int mdg_test_run_child(const char *const *argv, const char *stdin_text,
                              int timeout_ms,
                              mdg_test_process_result *result)
{
    FILE *in = NULL;
    FILE *out = NULL;
    FILE *err = NULL;
    int in_fd = -1;
    int out_fd = -1;
    int err_fd = -1;
    pid_t pid;
    int status = 0;
    char *out_buf = NULL;
    char *err_buf = NULL;
    size_t out_len = 0;
    size_t err_len = 0;
    int rc = -1;

    in = tmpfile();
    out = tmpfile();
    err = tmpfile();
    if (!in || !out || !err) {
        goto done;
    }
    if (stdin_text) {
        size_t n = strlen(stdin_text);
        if (n > 0 && fwrite(stdin_text, 1, n, in) != n) {
            goto done;
        }
        if (fflush(in) != 0) {
            goto done;
        }
    }
    if (fseek(in, 0, SEEK_SET) != 0) {
        goto done;
    }
    in_fd = fileno(in);
    out_fd = fileno(out);
    err_fd = fileno(err);
    if (in_fd < 0 || out_fd < 0 || err_fd < 0) {
        goto done;
    }

    pid = fork();
    if (pid < 0) {
        goto done;
    }
    if (pid == 0) {
        if (dup2(in_fd, STDIN_FILENO) < 0) {
            _exit(127);
        }
        if (dup2(out_fd, STDOUT_FILENO) < 0) {
            _exit(127);
        }
        if (dup2(err_fd, STDERR_FILENO) < 0) {
            _exit(127);
        }
        if (in_fd > STDERR_FILENO) {
            close(in_fd);
        }
        if (out_fd > STDERR_FILENO) {
            close(out_fd);
        }
        if (err_fd > STDERR_FILENO) {
            close(err_fd);
        }
        execv(argv[0], (char *const *)argv);
        _exit(127);
    }
    {
        uint64_t deadline = mdg_test_now_ms() + (uint64_t)timeout_ms;

        for (;;) {
            pid_t w = waitpid(pid, &status, WNOHANG);

            if (w == pid) {
                break;
            }
            if (w < 0 && errno == EINTR) {
                continue;
            }
            if (w < 0) {
                goto done;
            }
            if (mdg_test_now_ms() >= deadline) {
                pid_t r;

                (void)kill(pid, SIGKILL);
                do {
                    r = waitpid(pid, &status, 0);
                } while (r < 0 && errno == EINTR);
                result->timed_out = 1;
                goto done;
            }
            mdg_test_sleep_ms(10);
        }
    }
    out_buf = mdg_read_stream(out, &out_len);
    err_buf = mdg_read_stream(err, &err_len);
    if (!out_buf || !err_buf) {
        goto done;
    }
    if (WIFEXITED(status)) {
        result->exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        result->exit_code = 128 + WTERMSIG(status);
    } else {
        result->exit_code = -1;
    }
    result->out = out_buf;
    result->out_len = out_len;
    result->err = err_buf;
    result->err_len = err_len;
    out_buf = NULL;
    err_buf = NULL;
    rc = 0;

done:
    free(out_buf);
    free(err_buf);
    if (in) {
        fclose(in);
    }
    if (out) {
        fclose(out);
    }
    if (err) {
        fclose(err);
    }
    return rc;
}
#else
static int mdg_cmdline_push(char **buf, size_t *len, size_t *cap, char c)
{
    if (*len + 2 > *cap) {
        size_t ncap = *cap ? *cap * 2 : 128;
        char *grown;

        while (*len + 2 > ncap) {
            ncap *= 2;
        }
        grown = (char *)realloc(*buf, ncap);
        if (!grown) {
            return -1;
        }
        *buf = grown;
        *cap = ncap;
    }
    (*buf)[(*len)++] = c;
    (*buf)[*len] = '\0';
    return 0;
}

static int mdg_cmdline_append_quoted(char **buf, size_t *len, size_t *cap,
                                     const char *arg)
{
    const char *p = arg;

    if (mdg_cmdline_push(buf, len, cap, '"') != 0) {
        return -1;
    }
    while (*p != '\0') {
        size_t backslashes = 0;
        size_t i;

        while (*p == '\\') {
            backslashes++;
            p++;
        }
        if (*p == '\0') {
            for (i = 0; i < backslashes * 2; i++) {
                if (mdg_cmdline_push(buf, len, cap, '\\') != 0) {
                    return -1;
                }
            }
        } else if (*p == '"') {
            for (i = 0; i < backslashes * 2; i++) {
                if (mdg_cmdline_push(buf, len, cap, '\\') != 0) {
                    return -1;
                }
            }
            if (mdg_cmdline_push(buf, len, cap, '\\') != 0) {
                return -1;
            }
            if (mdg_cmdline_push(buf, len, cap, '"') != 0) {
                return -1;
            }
            p++;
        } else {
            for (i = 0; i < backslashes; i++) {
                if (mdg_cmdline_push(buf, len, cap, '\\') != 0) {
                    return -1;
                }
            }
            if (mdg_cmdline_push(buf, len, cap, *p) != 0) {
                return -1;
            }
            p++;
        }
    }
    return mdg_cmdline_push(buf, len, cap, '"');
}

static int mdg_build_cmdline(const char *const *argv, char **out)
{
    char *buf = NULL;
    size_t len = 0;
    size_t cap = 0;
    size_t i;

    if (!argv || !argv[0]) {
        return -1;
    }
    for (i = 0; argv[i] != NULL; i++) {
        if (i > 0 && mdg_cmdline_push(&buf, &len, &cap, ' ') != 0) {
            free(buf);
            return -1;
        }
        if (mdg_cmdline_append_quoted(&buf, &len, &cap, argv[i]) != 0) {
            free(buf);
            return -1;
        }
    }
    *out = buf;
    return 0;
}

static int mdg_test_run_child(const char *const *argv, const char *stdin_text,
                              int timeout_ms,
                              mdg_test_process_result *result)
{
    FILE *in = NULL;
    FILE *out = NULL;
    FILE *err = NULL;
    HANDLE hin;
    HANDLE hout;
    HANDLE herr;
    intptr_t raw;
    char *cmdline = NULL;
    char *out_buf = NULL;
    char *err_buf = NULL;
    size_t out_len = 0;
    size_t err_len = 0;
    STARTUPINFOA si;
    PROCESS_INFORMATION pi = { 0 };
    DWORD code = 0;
    int have_pi = 0;
    int rc = -1;

    in = tmpfile();
    out = tmpfile();
    err = tmpfile();
    if (!in || !out || !err) {
        goto done;
    }
    if (stdin_text) {
        size_t n = strlen(stdin_text);
        if (n > 0 && fwrite(stdin_text, 1, n, in) != n) {
            goto done;
        }
        if (fflush(in) != 0) {
            goto done;
        }
    }
    if (fseek(in, 0, SEEK_SET) != 0) {
        goto done;
    }
    raw = _get_osfhandle(_fileno(in));
    if (raw == -1) {
        goto done;
    }
    hin = (HANDLE)raw;
    raw = _get_osfhandle(_fileno(out));
    if (raw == -1) {
        goto done;
    }
    hout = (HANDLE)raw;
    raw = _get_osfhandle(_fileno(err));
    if (raw == -1) {
        goto done;
    }
    herr = (HANDLE)raw;
    if (!SetHandleInformation(hin, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) ||
        !SetHandleInformation(hout, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) ||
        !SetHandleInformation(herr, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT)) {
        goto done;
    }
    if (mdg_build_cmdline(argv, &cmdline) != 0) {
        goto done;
    }
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdInput = hin;
    si.hStdOutput = hout;
    si.hStdError = herr;
    if (!CreateProcessA(argv[0], cmdline, NULL, NULL, TRUE, 0, NULL, NULL, &si,
                        &pi)) {
        goto done;
    }
    have_pi = 1;
    {
        DWORD wr = WaitForSingleObject(pi.hProcess, (DWORD)timeout_ms);

        if (wr == WAIT_TIMEOUT) {
            (void)TerminateProcess(pi.hProcess, 1);
            (void)WaitForSingleObject(pi.hProcess, INFINITE);
            result->timed_out = 1;
            goto done;
        }
        if (wr != WAIT_OBJECT_0) {
            goto done;
        }
    }
    if (!GetExitCodeProcess(pi.hProcess, &code)) {
        goto done;
    }
    out_buf = mdg_read_stream(out, &out_len);
    err_buf = mdg_read_stream(err, &err_len);
    if (!out_buf || !err_buf) {
        goto done;
    }
    result->exit_code = (int)code;
    result->out = out_buf;
    result->out_len = out_len;
    result->err = err_buf;
    result->err_len = err_len;
    out_buf = NULL;
    err_buf = NULL;
    rc = 0;

done:
    if (have_pi) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    free(cmdline);
    free(out_buf);
    free(err_buf);
    if (in) {
        fclose(in);
    }
    if (out) {
        fclose(out);
    }
    if (err) {
        fclose(err);
    }
    return rc;
}
#endif

int mdg_test_run_timeout(const char *const *argv, const char *stdin_text,
                         int timeout_ms, mdg_test_process_result *result)
{
    if (!argv || !argv[0] || !result) {
        return -1;
    }
    memset(result, 0, sizeof *result);
    result->exit_code = -1;
    return mdg_test_run_child(argv, stdin_text,
                              timeout_ms > 0 ? timeout_ms
                                             : MDG_TEST_RUN_TIMEOUT_MS,
                              result);
}

int mdg_test_run(const char *const *argv, const char *stdin_text,
                 mdg_test_process_result *result)
{
    return mdg_test_run_timeout(argv, stdin_text, 0, result);
}

void mdg_test_process_result_free(mdg_test_process_result *result)
{
    if (!result) {
        return;
    }
    free(result->out);
    free(result->err);
    memset(result, 0, sizeof *result);
}

/* ---- background child processes --------------------------------------- */

static uint64_t mdg_test_now_ms(void)
{
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
#endif
}

static void mdg_test_sleep_ms(int ms)
{
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec ts;

    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    (void)nanosleep(&ts, NULL);
#endif
}

static int mdg_test_read_text(const char *path, char **out)
{
    *out = NULL;
#ifdef _WIN32
    {
        HANDLE h;
        LARGE_INTEGER size;
        DWORD got = 0;
        char *buf;

        h = CreateFileA(path, GENERIC_READ,
                        FILE_SHARE_READ | FILE_SHARE_WRITE |
                            FILE_SHARE_DELETE,
                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) {
            return -1;
        }
        if (!GetFileSizeEx(h, &size) || size.QuadPart < 0 ||
            size.QuadPart > 64 * 1024 * 1024) {
            CloseHandle(h);
            return -1;
        }
        buf = (char *)malloc((size_t)size.QuadPart + 1);
        if (!buf) {
            CloseHandle(h);
            return -1;
        }
        if (size.QuadPart > 0 &&
            (!ReadFile(h, buf, (DWORD)size.QuadPart, &got, NULL) ||
             got != (DWORD)size.QuadPart)) {
            free(buf);
            CloseHandle(h);
            return -1;
        }
        buf[got] = '\0';
        CloseHandle(h);
        if (got > 0 && buf[got - 1] != '\n') {
            char *nl = strrchr(buf, '\n');

            if (nl != NULL) {
                nl[1] = '\0';
            } else {
                buf[0] = '\0';
            }
        }
        *out = buf;
        return 0;
    }
#else
    {
        FILE *f = fopen(path, "rb");
        long size;
        char *buf;
        size_t got;

        if (!f) {
            return -1;
        }
        if (fseek(f, 0, SEEK_END) != 0) {
            fclose(f);
            return -1;
        }
        size = ftell(f);
        if (size < 0 || size > 64 * 1024 * 1024 ||
            fseek(f, 0, SEEK_SET) != 0) {
            fclose(f);
            return -1;
        }
        buf = (char *)malloc((size_t)size + 1);
        if (!buf) {
            fclose(f);
            return -1;
        }
        got = size > 0 ? fread(buf, 1, (size_t)size, f) : 0;
        fclose(f);
        if (got != (size_t)size) {
            free(buf);
            return -1;
        }
        buf[got] = '\0';
        if (got > 0 && buf[got - 1] != '\n') {
            char *nl = strrchr(buf, '\n');

            if (nl != NULL) {
                nl[1] = '\0';
            } else {
                buf[0] = '\0';
            }
        }
        *out = buf;
        return 0;
    }
#endif
}

int mdg_test_read_log(const char *log_path, char **out)
{
    if (!log_path || !out) {
        return -1;
    }
    return mdg_test_read_text(log_path, out);
}

static size_t mdg_test_count_occurrences(const char *text, const char *needle)
{
    size_t nlen = strlen(needle);
    size_t count = 0;
    const char *p = text;

    if (nlen == 0) {
        return 0;
    }
    while ((p = strstr(p, needle)) != NULL) {
        count++;
        p += nlen;
    }
    return count;
}

static int mdg_test_wait_log_impl(const char *log_path, const char *needle,
                                  size_t want, int timeout_ms)
{
    uint64_t deadline;

    if (!log_path || !needle || needle[0] == '\0' || want == 0 ||
        timeout_ms < 0) {
        return -1;
    }
    deadline = mdg_test_now_ms() + (uint64_t)timeout_ms;
    for (;;) {
        char *text = NULL;

        if (mdg_test_read_text(log_path, &text) == 0) {
            size_t n = mdg_test_count_occurrences(text, needle);

            free(text);
            if (n >= want) {
                return 1;
            }
        }
        if (mdg_test_now_ms() >= deadline) {
            return 0;
        }
        mdg_test_sleep_ms(10);
    }
}

int mdg_test_wait_log(const char *log_path, const char *needle, int timeout_ms)
{
    return mdg_test_wait_log_impl(log_path, needle, 1, timeout_ms);
}

int mdg_test_wait_log_count(const char *log_path, const char *needle,
                            size_t count, int timeout_ms)
{
    return mdg_test_wait_log_impl(log_path, needle, count, timeout_ms);
}

#ifdef _WIN32
static int mdg_test_ensure_console(void)
{
    if (GetConsoleWindow() == NULL) {
        /* A process may already be attached to a windowless console (for
         * example when launched with CREATE_NO_WINDOW); AllocConsole then
         * fails with ERROR_ACCESS_DENIED, and the existing console is shared
         * with the child as usual. */
        if (!AllocConsole() && GetLastError() != ERROR_ACCESS_DENIED) {
            return -1;
        }
    }
    return 0;
}

int mdg_test_spawn_bg(const char *const *argv, const char *log_path,
                      mdg_test_child *child)
{
    char *cmdline = NULL;
    SECURITY_ATTRIBUTES sa;
    HANDLE hin;
    HANDLE hout;
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    DWORD flags;

    if (!argv || !argv[0] || !log_path || !child) {
        return -1;
    }
    memset(child, 0, sizeof *child);
    if (mdg_test_ensure_console() != 0) {
        fprintf(stderr, "spawn_bg: AllocConsole failed (%lu)\n",
                (unsigned long)GetLastError());
        return -1;
    }
    if (mdg_build_cmdline(argv, &cmdline) != 0) {
        return -1;
    }
    memset(&sa, 0, sizeof sa);
    sa.nLength = (DWORD)sizeof sa;
    sa.bInheritHandle = TRUE;
    hin = CreateFileA("NUL", GENERIC_READ,
                      FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING,
                      FILE_ATTRIBUTE_NORMAL, NULL);
    if (hin == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "spawn_bg: open NUL failed (%lu)\n",
                (unsigned long)GetLastError());
        free(cmdline);
        return -1;
    }
    hout = CreateFileA(log_path, GENERIC_WRITE,
                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                       &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hout == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "spawn_bg: open log failed (%lu)\n",
                (unsigned long)GetLastError());
        CloseHandle(hin);
        free(cmdline);
        return -1;
    }
    memset(&si, 0, sizeof si);
    si.cb = (DWORD)sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = hin;
    si.hStdOutput = hout;
    si.hStdError = hout;
    memset(&pi, 0, sizeof pi);
    flags = CREATE_NEW_PROCESS_GROUP;
    if (!CreateProcessA(argv[0], cmdline, NULL, NULL, TRUE, flags, NULL, NULL,
                        &si, &pi)) {
        fprintf(stderr, "spawn_bg: CreateProcess('%s') failed (%lu)\n",
                cmdline, (unsigned long)GetLastError());
        CloseHandle(hin);
        CloseHandle(hout);
        free(cmdline);
        return -1;
    }
    CloseHandle(hin);
    CloseHandle(hout);
    free(cmdline);
    CloseHandle(pi.hThread);
    child->pid = (intptr_t)pi.dwProcessId;
    child->handle = (void *)pi.hProcess;
    child->running = 1;
    return 0;
}

int mdg_test_child_stop(mdg_test_child *child)
{
    if (!child || !child->running) {
        return -1;
    }
    if (mdg_test_ensure_console() != 0) {
        return -1;
    }
    if (!GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, (DWORD)child->pid)) {
        return -1;
    }
    return 0;
}

int mdg_test_wait_exit(mdg_test_child *child, int timeout_ms, int *exit_code)
{
    uint64_t deadline;

    if (!child || !child->running || !child->handle) {
        return -1;
    }
    deadline = mdg_test_now_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : 0);
    for (;;) {
        DWORD wait = 0;
        DWORD wr;
        uint64_t now = mdg_test_now_ms();

        if (now < deadline) {
            uint64_t rem = deadline - now;
            wait = rem > 100 ? 100 : (DWORD)rem;
        }
        wr = WaitForSingleObject((HANDLE)child->handle, wait);
        if (wr == WAIT_OBJECT_0) {
            DWORD code = 0;

            if (!GetExitCodeProcess((HANDLE)child->handle, &code)) {
                return -1;
            }
            if (exit_code) {
                *exit_code = (int)code;
            }
            child->running = 0;
            return 1;
        }
        if (wr != WAIT_TIMEOUT) {
            return -1;
        }
        if (mdg_test_now_ms() >= deadline) {
            return 0;
        }
    }
}

void mdg_test_child_cleanup(mdg_test_child *child)
{
    if (!child) {
        return;
    }
    if (child->handle) {
        if (child->running) {
            if (WaitForSingleObject((HANDLE)child->handle, 0) ==
                WAIT_TIMEOUT) {
                (void)TerminateProcess((HANDLE)child->handle, 1);
                (void)WaitForSingleObject((HANDLE)child->handle, 2000);
            }
            child->running = 0;
        }
        CloseHandle((HANDLE)child->handle);
        child->handle = NULL;
    }
    child->pid = 0;
}
#else
int mdg_test_spawn_bg(const char *const *argv, const char *log_path,
                      mdg_test_child *child)
{
    pid_t pid;

    if (!argv || !argv[0] || !log_path || !child) {
        return -1;
    }
    memset(child, 0, sizeof *child);
    pid = fork();
    if (pid < 0) {
        return -1;
    }
    if (pid == 0) {
        int fd = open("/dev/null", O_RDONLY);

        if (fd < 0) {
            _exit(127);
        }
        if (dup2(fd, STDIN_FILENO) < 0) {
            _exit(127);
        }
        if (fd > STDERR_FILENO) {
            close(fd);
        }
        fd = open(log_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd < 0) {
            _exit(127);
        }
        if (dup2(fd, STDOUT_FILENO) < 0 || dup2(fd, STDERR_FILENO) < 0) {
            _exit(127);
        }
        if (fd > STDERR_FILENO) {
            close(fd);
        }
        execv(argv[0], (char *const *)argv);
        _exit(127);
    }
    child->pid = (intptr_t)pid;
    child->handle = NULL;
    child->running = 1;
    return 0;
}

int mdg_test_child_stop(mdg_test_child *child)
{
    if (!child || !child->running || child->pid <= 0) {
        return -1;
    }
    if (kill((pid_t)child->pid, SIGTERM) != 0) {
        return -1;
    }
    return 0;
}

int mdg_test_wait_exit(mdg_test_child *child, int timeout_ms, int *exit_code)
{
    uint64_t deadline;

    if (!child || !child->running || child->pid <= 0) {
        return -1;
    }
    deadline = mdg_test_now_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : 0);
    for (;;) {
        int status = 0;
        pid_t w = waitpid((pid_t)child->pid, &status, WNOHANG);

        if (w == (pid_t)child->pid) {
            if (exit_code) {
                if (WIFEXITED(status)) {
                    *exit_code = WEXITSTATUS(status);
                } else if (WIFSIGNALED(status)) {
                    *exit_code = 128 + WTERMSIG(status);
                } else {
                    *exit_code = -1;
                }
            }
            child->running = 0;
            return 1;
        }
        if (w < 0 && errno != EINTR) {
            return -1;
        }
        if (mdg_test_now_ms() >= deadline) {
            return 0;
        }
        mdg_test_sleep_ms(10);
    }
}

void mdg_test_child_cleanup(mdg_test_child *child)
{
    if (!child) {
        return;
    }
    if (child->running && child->pid > 0) {
        (void)kill((pid_t)child->pid, SIGKILL);
        for (;;) {
            int status = 0;
            pid_t w = waitpid((pid_t)child->pid, &status, 0);

            if (w == (pid_t)child->pid) {
                break;
            }
            if (w < 0 && errno == EINTR) {
                continue;
            }
            break;
        }
        child->running = 0;
    }
    child->pid = 0;
}
#endif
