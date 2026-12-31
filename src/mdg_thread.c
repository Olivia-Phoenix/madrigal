#ifdef _WIN32
#include <windows.h>
#else
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <errno.h>
#include <time.h>
#endif

#include "mdg_thread.h"

#include <stdlib.h>

typedef struct {
    mdg_thread_fn fn;
    void *arg;
} mdg_thread_start_arg;

#ifdef _WIN32
static DWORD WINAPI mdg_thread_win_proc(LPVOID p)
{
    mdg_thread_start_arg *a = (mdg_thread_start_arg *)p;
    mdg_thread_fn fn = a->fn;
    void *arg = a->arg;

    free(a);
    fn(arg);
    return 0;
}
#else
static void *mdg_thread_posix_proc(void *p)
{
    mdg_thread_start_arg *a = (mdg_thread_start_arg *)p;
    mdg_thread_fn fn = a->fn;
    void *arg = a->arg;

    free(a);
    fn(arg);
    return NULL;
}
#endif

int mdg_thread_start(mdg_thread_handle *out, mdg_thread_fn fn, void *arg)
{
    mdg_thread_start_arg *a;

    if (!out || !fn) {
        return -1;
    }
    a = (mdg_thread_start_arg *)malloc(sizeof *a);
    if (!a) {
        return -1;
    }
    a->fn = fn;
    a->arg = arg;
#ifdef _WIN32
    {
        HANDLE h = CreateThread(NULL, 0, mdg_thread_win_proc, a, 0, NULL);

        if (!h) {
            free(a);
            return -1;
        }
        *out = (void *)h;
    }
#else
    {
        pthread_t t;

        if (pthread_create(&t, NULL, mdg_thread_posix_proc, a) != 0) {
            free(a);
            return -1;
        }
        *out = t;
    }
#endif
    return 0;
}

void mdg_thread_join(mdg_thread_handle handle)
{
#ifdef _WIN32
    if (handle) {
        (void)WaitForSingleObject((HANDLE)handle, INFINITE);
        (void)CloseHandle((HANDLE)handle);
    }
#else
    (void)pthread_join(handle, NULL);
#endif
}

void mdg_thread_sleep_ms(unsigned ms)
{
    if (ms == 0) {
        return;
    }
#ifdef _WIN32
    Sleep(ms);
#else
    {
        struct timespec ts;

        ts.tv_sec = (time_t)(ms / 1000u);
        ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
        while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
        }
    }
#endif
}
