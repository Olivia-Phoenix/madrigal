#ifndef MDG_THREAD_H
#define MDG_THREAD_H

/*
 * Minimal internal thread/sleep wrapper for the Phase 3 worker pool.
 * xp_io_global_init()/rq_global_init() must be called by the owner before
 * starting any thread; no global init happens here.
 */
#ifdef _WIN32
typedef void *mdg_thread_handle;
#else
#include <pthread.h>
typedef pthread_t mdg_thread_handle;
#endif

typedef void (*mdg_thread_fn)(void *arg);

/* Starts a joinable thread. Returns 0 on success, -1 on failure. */
int mdg_thread_start(mdg_thread_handle *out, mdg_thread_fn fn, void *arg);

/* Joins a thread previously started successfully. */
void mdg_thread_join(mdg_thread_handle handle);

/* Portable short sleep used by startup/ready polling in tests and modules. */
void mdg_thread_sleep_ms(unsigned ms);

#endif
