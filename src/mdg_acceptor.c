#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0602
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "mdg_acceptor.h"

#include "mdg_delivery.h"
#include "mdg_log.h"
#include "mdg_thread.h"
#include "xmpp_platform.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MDG_ACCEPTOR_COMPONENT "mdg_acceptor"

#ifdef _WIN32
typedef SOCKET acc_sock_t;
typedef int acc_socklen_t;
#define ACC_INVALID INVALID_SOCKET
#define ACC_ERRNO WSAGetLastError()
#define ACC_WOULD_BLOCK(e) ((e) == WSAEWOULDBLOCK)
#else
typedef int acc_sock_t;
typedef socklen_t acc_socklen_t;
#define ACC_INVALID (-1)
#define ACC_ERRNO errno
#define ACC_WOULD_BLOCK(e) ((e) == EAGAIN || (e) == EWOULDBLOCK || (e) == EINTR)
#endif

struct mdg_acceptor {
    acc_sock_t socks[MDG_ACCEPTOR_MAX_SOCKS];
    size_t sock_count;
    xp_io_address addrs[MDG_ACCEPTOR_MAX_SOCKS];
    size_t addr_count;
    mdg_worker **workers;
    uint32_t worker_count;
    uint32_t next_worker;
    uint64_t next_conn_id;
    mdg_thread_handle thread;
    int started;
    xp_mutex mu;
    int stop;
};

static void acc_set_err(char *err, size_t err_cap, const char *fmt, ...)
{
    va_list ap;

    if (!err || err_cap == 0)
        return;
    va_start(ap, fmt);
    vsnprintf(err, err_cap, fmt, ap);
    va_end(ap);
    err[err_cap - 1] = '\0';
}

static void acc_close_sock(acc_sock_t s)
{
#ifdef _WIN32
    if (s != INVALID_SOCKET)
        (void)closesocket(s);
#else
    if (s >= 0)
        (void)close(s);
#endif
}

static int acc_set_nonblocking(acc_sock_t s)
{
#ifdef _WIN32
    u_long mode = 1;
    return ioctlsocket(s, FIONBIO, &mode) == 0 ? 0 : -1;
#else
    int flags = fcntl(s, F_GETFL, 0);
    if (flags < 0)
        return -1;
    return fcntl(s, F_SETFL, flags | O_NONBLOCK) < 0 ? -1 : 0;
#endif
}

static int acceptor_should_stop(mdg_acceptor *a)
{
    int stop;

    xp_mutex_lock(&a->mu);
    stop = a->stop;
    xp_mutex_unlock(&a->mu);
    return stop;
}

static void acceptor_close_listeners(mdg_acceptor *a)
{
    size_t i;

    for (i = 0; i < a->sock_count; i++) {
        acc_close_sock(a->socks[i]);
        a->socks[i] = ACC_INVALID;
    }
    a->sock_count = 0;
}

static int accept_one(mdg_acceptor *a, acc_sock_t ls)
{
    for (;;) {
        acc_sock_t cs;
        uint32_t worker_idx;
        mdg_conn_id id;

#ifdef _WIN32
        cs = accept(ls, NULL, NULL);
#else
        cs = accept(ls, NULL, NULL);
#endif
        if (cs == ACC_INVALID) {
            int e = ACC_ERRNO;
            if (ACC_WOULD_BLOCK(e))
                break;
            break;
        }
        if (acc_set_nonblocking(cs) != 0) {
            acc_close_sock(cs);
            continue;
        }
        do {
            id = ++a->next_conn_id;
        } while (id == MDG_WM_CONN_NONE);
        worker_idx = a->next_worker % a->worker_count;
        a->next_worker = (a->next_worker + 1u) % a->worker_count;
        if (mdg_worker_post_open(a->workers[worker_idx], id,
                                 (intptr_t)cs) != 0) {
            mdg_log(MDG_LOG_WARN, MDG_ACCEPTOR_COMPONENT,
                    "worker %u mailbox full; dropping accepted socket",
                    worker_idx);
            acc_close_sock(cs);
        } else {
            mdg_log(MDG_LOG_DEBUG, MDG_ACCEPTOR_COMPONENT,
                    "accepted connection %llu for worker %u",
                    (unsigned long long)id, worker_idx);
        }
    }
    return 0;
}

static void acceptor_thread_main(void *arg)
{
    mdg_acceptor *a = (mdg_acceptor *)arg;

    while (!acceptor_should_stop(a)) {
        size_t i;
        int ready = 0;
#ifdef _WIN32
        WSAPOLLFD pfds[MDG_ACCEPTOR_MAX_SOCKS];

        for (i = 0; i < a->sock_count; i++) {
            pfds[i].fd = a->socks[i];
            pfds[i].events = POLLRDNORM;
            pfds[i].revents = 0;
        }
        ready = WSAPoll(pfds, (ULONG)a->sock_count, 50);
        if (ready > 0) {
            for (i = 0; i < a->sock_count; i++) {
                if (pfds[i].revents & (POLLRDNORM | POLLERR | POLLHUP))
                    accept_one(a, a->socks[i]);
            }
        }
#else
        struct pollfd pfds[MDG_ACCEPTOR_MAX_SOCKS];

        for (i = 0; i < a->sock_count; i++) {
            pfds[i].fd = a->socks[i];
            pfds[i].events = POLLIN;
            pfds[i].revents = 0;
        }
        ready = poll(pfds, (nfds_t)a->sock_count, 50);
        if (ready > 0) {
            for (i = 0; i < a->sock_count; i++) {
                if (pfds[i].revents & (POLLIN | POLLERR | POLLHUP))
                    accept_one(a, a->socks[i]);
            }
        }
#endif
        if (ready < 0) {
            if (acceptor_should_stop(a))
                break;
            mdg_thread_sleep_ms(10);
        }
    }
}

mdg_acceptor *mdg_acceptor_create(const char *host, unsigned port, int backlog,
                                  mdg_worker **workers, uint32_t worker_count,
                                  char *err, size_t err_cap)
{
    mdg_acceptor *a;
    struct addrinfo hints, *res = NULL, *ai;
    char portstr[16];
    unsigned bound_port = port;
    int rc;

    if (err && err_cap > 0)
        err[0] = '\0';
    if (!workers || worker_count == 0 ||
        worker_count > MDG_DELIVERY_MAX_WORKERS) {
        acc_set_err(err, err_cap, "invalid worker list");
        return NULL;
    }
    a = (mdg_acceptor *)calloc(1, sizeof *a);
    if (!a) {
        acc_set_err(err, err_cap, "out of memory");
        return NULL;
    }
    a->workers = workers;
    a->worker_count = worker_count;
    xp_mutex_init(&a->mu);
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    {
        const char *node = host;

        if (!node || !node[0] || strcmp(node, "*") == 0)
            node = NULL;
        snprintf(portstr, sizeof portstr, "%u", port);
        rc = getaddrinfo(node, portstr, &hints, &res);
        if (rc != 0) {
            acc_set_err(err, err_cap, "cannot resolve listen address: %s",
                        gai_strerror(rc));
            goto fail;
        }
    }
    for (ai = res; ai && a->sock_count < MDG_ACCEPTOR_MAX_SOCKS;
         ai = ai->ai_next) {
        acc_sock_t s;
        struct sockaddr_storage ss;
        acc_socklen_t slen;
        int one = 1;

        if (ai->ai_family != AF_INET && ai->ai_family != AF_INET6)
            continue;
        s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s == ACC_INVALID)
            continue;
        if (setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one,
                       (acc_socklen_t)sizeof one) != 0) {
            acc_close_sock(s);
            continue;
        }
#ifdef IPV6_V6ONLY
        if (ai->ai_family == AF_INET6) {
            (void)setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY,
                             (const char *)&one, (acc_socklen_t)sizeof one);
        }
#endif
        if (ai->ai_addrlen > sizeof ss) {
            acc_close_sock(s);
            continue;
        }
        memcpy(&ss, ai->ai_addr, ai->ai_addrlen);
        if (port == 0 && a->sock_count > 0) {
            if (ss.ss_family == AF_INET)
                ((struct sockaddr_in *)&ss)->sin_port = htons((uint16_t)bound_port);
            else if (ss.ss_family == AF_INET6)
                ((struct sockaddr_in6 *)&ss)->sin6_port =
                    htons((uint16_t)bound_port);
        }
        if (bind(s, (const struct sockaddr *)&ss,
                 (acc_socklen_t)ai->ai_addrlen) != 0) {
            acc_close_sock(s);
            continue;
        }
        if (acc_set_nonblocking(s) != 0) {
            acc_close_sock(s);
            continue;
        }
        if (listen(s, backlog > 0 ? backlog : 128) != 0) {
            acc_close_sock(s);
            continue;
        }
        slen = (acc_socklen_t)sizeof ss;
        if (getsockname(s, (struct sockaddr *)&ss, &slen) != 0) {
            acc_close_sock(s);
            continue;
        }
        if (a->sock_count == 0 && port == 0) {
            if (ss.ss_family == AF_INET)
                bound_port = ntohs(((struct sockaddr_in *)&ss)->sin_port);
            else if (ss.ss_family == AF_INET6)
                bound_port = ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
        }
        a->socks[a->sock_count] = s;
        {
            char hbuf[64] = "";
            unsigned p = 0;
            int fam = ss.ss_family;

            if (getnameinfo((const struct sockaddr *)&ss, slen, hbuf,
                            (acc_socklen_t)sizeof hbuf, NULL, 0,
                            NI_NUMERICHOST) != 0)
                snprintf(hbuf, sizeof hbuf, "%s",
                         fam == AF_INET6 ? "::" : "0.0.0.0");
            if (ss.ss_family == AF_INET)
                p = ntohs(((struct sockaddr_in *)&ss)->sin_port);
            else if (ss.ss_family == AF_INET6)
                p = ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
            memset(&a->addrs[a->addr_count], 0,
                   sizeof a->addrs[a->addr_count]);
            snprintf(a->addrs[a->addr_count].host,
                     sizeof a->addrs[a->addr_count].host, "%s", hbuf);
            a->addrs[a->addr_count].port = p;
            a->addrs[a->addr_count].family = fam;
            a->addr_count++;
        }
        a->sock_count++;
    }
    freeaddrinfo(res);
    if (a->sock_count == 0) {
        acc_set_err(err, err_cap, "cannot bind listen socket");
        goto fail;
    }
    return a;

fail:
    if (res)
        freeaddrinfo(res);
    acceptor_close_listeners(a);
    xp_mutex_destroy(&a->mu);
    free(a);
    return NULL;
}

int mdg_acceptor_start(mdg_acceptor *a)
{
    if (!a || a->started)
        return -1;
    if (mdg_thread_start(&a->thread, acceptor_thread_main, a) != 0)
        return -1;
    a->started = 1;
    return 0;
}

void mdg_acceptor_stop_join(mdg_acceptor *a)
{
    if (!a)
        return;
    xp_mutex_lock(&a->mu);
    a->stop = 1;
    xp_mutex_unlock(&a->mu);
    if (a->started) {
        mdg_thread_join(a->thread);
        a->started = 0;
    }
    acceptor_close_listeners(a);
}

void mdg_acceptor_destroy(mdg_acceptor *a)
{
    if (!a)
        return;
    mdg_acceptor_stop_join(a);
    xp_mutex_destroy(&a->mu);
    free(a);
}

size_t mdg_acceptor_address_count(const mdg_acceptor *a)
{
    return a ? a->addr_count : 0;
}

int mdg_acceptor_address(const mdg_acceptor *a, size_t index,
                         xp_io_address *out)
{
    if (!a || !out || index >= a->addr_count)
        return -1;
    *out = a->addrs[index];
    return 0;
}
