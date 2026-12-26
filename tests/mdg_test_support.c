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
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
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
    for (;;) {
        pid_t w = waitpid(pid, &status, 0);
        if (w == pid) {
            break;
        }
        if (w < 0 && errno == EINTR) {
            continue;
        }
        goto done;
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
    if (WaitForSingleObject(pi.hProcess, INFINITE) != WAIT_OBJECT_0) {
        goto done;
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

int mdg_test_run(const char *const *argv, const char *stdin_text,
                 mdg_test_process_result *result)
{
    if (!argv || !argv[0] || !result) {
        return -1;
    }
    memset(result, 0, sizeof *result);
    result->exit_code = -1;
    return mdg_test_run_child(argv, stdin_text, result);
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
