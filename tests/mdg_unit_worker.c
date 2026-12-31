#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "mdg_delivery.h"
#include "mdg_settings.h"
#include "mdg_stanza.h"
#include "mdg_state_owner.h"
#include "mdg_test_support.h"
#include "mdg_thread.h"
#include "mdg_worker.h"
#include "mdg_worker_msg.h"
#include "regionq.h"
#include "xmpp_io.h"
#include "xmpp_platform.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__SANITIZE_ADDRESS__)
#include <sanitizer/asan_interface.h>
#define MDG_TEST_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#include <sanitizer/asan_interface.h>
#define MDG_TEST_ASAN 1
#endif
#endif

static int g_failures = 0;

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            g_failures++;                                                     \
        }                                                                     \
    } while (0)

#ifdef _WIN32
typedef SOCKET test_sock_t;
typedef int test_socklen_t;
#define TEST_SOCK_INVALID INVALID_SOCKET
#define TEST_SOCK_CLOSE closesocket
#else
typedef int test_sock_t;
typedef socklen_t test_socklen_t;
#define TEST_SOCK_INVALID (-1)
#define TEST_SOCK_CLOSE close
#endif

static void write_cfg_file(const char *path, const char *workers_line)
{
    char text[1024];
    int n = snprintf(text, sizeof text,
                     "domain = example.test\n"
                     "auth_db = auth.sqlite\n"
                     "%s",
                     workers_line ? workers_line : "");
    CHECK(n > 0 && (size_t)n < sizeof text);
    CHECK(mdg_test_write_file(path, text) == 0);
}

static void test_workers_config(void)
{
    char dir[MDG_TEST_PATH_MAX];
    char cfg_path[MDG_TEST_PATH_MAX];
    mdg_settings *s = NULL;
    mdg_config cfg;
    char err[256];

    CHECK(mdg_test_make_temp_dir(dir, sizeof dir) == 0);
    CHECK(mdg_test_path_join(cfg_path, sizeof cfg_path, dir, "w.conf") == 0);

    write_cfg_file(cfg_path, NULL);
    err[0] = '\0';
    CHECK(mdg_settings_load_file(cfg_path, &s, err, sizeof err) == 0);
    if (s) {
        CHECK(mdg_config_resolve(s, 0, &cfg, err, sizeof err) == 0);
        CHECK(cfg.workers == MDG_WORKERS_DEFAULT);
        CHECK(cfg.workers == 1u);
        mdg_settings_free(s);
        s = NULL;
    }

    {
        static const unsigned vals[] = { 2u, MDG_WORKERS_MAX };
        size_t i;

        for (i = 0; i < sizeof vals / sizeof vals[0]; i++) {
            char line[32];
            snprintf(line, sizeof line, "workers = %u\n", vals[i]);
            write_cfg_file(cfg_path, line);
            s = NULL;
            CHECK(mdg_settings_load_file(cfg_path, &s, err, sizeof err) == 0);
            if (s) {
                CHECK(mdg_config_resolve(s, 0, &cfg, err, sizeof err) == 0);
                CHECK(cfg.workers == vals[i]);
                mdg_settings_free(s);
            }
        }
    }

    {
        static const char *const bad[] = { "workers = 0\n", "workers = 65\n",
                                           "workers = abc\n",
                                           "workers = -1\n",
                                           "workers = 000\n" };
        size_t i;

        for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            write_cfg_file(cfg_path, bad[i]);
            s = NULL;
            CHECK(mdg_settings_load_file(cfg_path, &s, err, sizeof err) == 0);
            if (!s)
                continue;
            err[0] = '\0';
            CHECK(mdg_config_resolve(s, 0, &cfg, err, sizeof err) == -1);
            CHECK(err[0] != '\0');
            mdg_settings_free(s);
        }
    }
    mdg_test_remove_dir(dir);
}

typedef struct {
    mdg_conn_token token;
    mdg_conn_id id;
    uint32_t worker;
    int mode; /* 1 = found, 0 = stale, -1 = error */
} route_entry;

static int test_route(void *ctx, mdg_conn_token token, mdg_conn_id *conn_out,
                      uint32_t *worker_out)
{
    const route_entry *entries = (const route_entry *)ctx;
    size_t i;

    for (i = 0; i < 8 && entries[i].token != NULL; i++) {
        if (entries[i].token == token) {
            if (entries[i].mode < 0)
                return -1;
            if (entries[i].mode == 0)
                return 0;
            *conn_out = entries[i].id;
            *worker_out = entries[i].worker;
            return 1;
        }
    }
    return 0;
}

static int generate_tree(const sg_node *tree, char *buf, size_t cap)
{
    sg_buffer b;

    b.data = buf;
    b.len = 0;
    b.cap = cap;
    if (sg_other_top(&b, tree) != SG_OK || b.len + 1 > cap)
        return -1;
    buf[b.len] = '\0';
    return 0;
}

static void test_delivery_batch(void)
{
    mdg_out out;
    mdg_delivery_batch batch;
    sg_node *s[5] = { NULL, NULL, NULL, NULL, NULL };
    mdg_conn_token t0 = (mdg_conn_token)(uintptr_t)0x101;
    mdg_conn_token t1 = (mdg_conn_token)(uintptr_t)0x102;
    mdg_conn_token t2 = (mdg_conn_token)(uintptr_t)0x103;
    mdg_conn_token t3 = (mdg_conn_token)(uintptr_t)0x104;
    mdg_conn_token ts = (mdg_conn_token)(uintptr_t)0x199;
    mdg_conn_token terr = (mdg_conn_token)(uintptr_t)0x1aa;
    route_entry routes[8];
    const mdg_wm_delivery_item *items = NULL;
    const sg_node *copy_node = NULL;
    char buf[512];
    size_t i;

    for (i = 0; i < 5; i++) {
        char id[16];
        snprintf(id, sizeof id, "p%u", (unsigned)i);
        CHECK(mdg_sg_presence_new(NULL, id, "a@example.test/r",
                                  "a@example.test", &s[i]) == MDG_SG_OK);
    }
    memset(routes, 0, sizeof routes);
    routes[0].token = t0;
    routes[0].id = 101;
    routes[0].worker = 0;
    routes[0].mode = 1;
    routes[1].token = t1;
    routes[1].id = 201;
    routes[1].worker = 1;
    routes[1].mode = 1;
    routes[2].token = t2;
    routes[2].id = 102;
    routes[2].worker = 0;
    routes[2].mode = 1;
    routes[3].token = ts;
    routes[3].mode = 0;
    routes[4].token = terr;
    routes[4].mode = -1;
    routes[5].token = t3;
    routes[5].id = 202;
    routes[5].worker = 1;
    routes[5].mode = 1;

    memset(&out, 0, sizeof out);
    CHECK(mdg_out_add(&out, t0, s[0]) == 0);
    CHECK(mdg_out_add(&out, t1, s[1]) == 0);
    CHECK(mdg_out_add(&out, ts, s[2]) == 0);
    CHECK(mdg_out_add(&out, t2, s[3]) == 0);
    CHECK(mdg_out_add(&out, t3, s[4]) == 0);

    memset(&batch, 0, sizeof batch);
    CHECK(mdg_delivery_batch_build(NULL, 2, test_route, routes, &batch) == -1);
    CHECK(mdg_delivery_batch_build(&out, 0, test_route, routes, &batch) == -1);
    CHECK(mdg_delivery_batch_build(&out, MDG_DELIVERY_MAX_WORKERS + 1u,
                                   test_route, routes, &batch) == -1);
    CHECK(batch.shared == NULL);

    CHECK(mdg_delivery_batch_build(&out, 2, test_route, routes, &batch) == 0);
    CHECK(batch.shared != NULL);
    CHECK(batch.worker_count == 2);
    CHECK(batch.total_items == 4);
    CHECK(batch.slices[0].items_count == 2);
    CHECK(batch.slices[1].items_count == 2);
    CHECK(batch.slices[0].items_off == 0);
    CHECK(batch.slices[1].items_off == 2 * sizeof(mdg_wm_delivery_item));
    CHECK(rq_shared_refs(batch.shared) == 1);
    items = (const mdg_wm_delivery_item *)rq_shared_root(batch.shared);
    CHECK(items != NULL);
    if (items) {
        CHECK(items[0].conn == 101 && items[1].conn == 102);
        CHECK(items[2].conn == 201 && items[3].conn == 202);
        CHECK(items[0].stanza != s[0] && items[0].stanza != NULL);
        CHECK(generate_tree(items[0].stanza, buf, sizeof buf) == 0);
        CHECK(strstr(buf, "id=\"p0\"") != NULL);
        CHECK(generate_tree(items[3].stanza, buf, sizeof buf) == 0);
        CHECK(strstr(buf, "id=\"p4\"") != NULL);
        copy_node = items[0].stanza;
    }
    mdg_out_free(&out);
    if (items) {
        CHECK(generate_tree(items[1].stanza, buf, sizeof buf) == 0);
        CHECK(strstr(buf, "id=\"p3\"") != NULL);
    }

    /* Error route, out-of-range worker and stale-only builds. */
    {
        mdg_out bad;
        mdg_delivery_batch bad_batch;
        sg_node *sb = NULL;
        route_entry bad_routes[8];

        CHECK(mdg_sg_presence_new(NULL, "bad", "a@example.test/r",
                                  "a@example.test", &sb) == MDG_SG_OK);
        memset(&bad_routes, 0, sizeof bad_routes);
        bad_routes[0].token = terr;
        bad_routes[0].mode = -1;
        bad_routes[1].token = ts;
        bad_routes[1].mode = 0;
        bad_routes[2].token = t0;
        bad_routes[2].id = 1;
        bad_routes[2].worker = 5;
        bad_routes[2].mode = 1;
        memset(&bad, 0, sizeof bad);
        CHECK(mdg_out_add(&bad, terr, sb) == 0);
        CHECK(mdg_delivery_batch_build(&bad, 2, test_route, bad_routes,
                                       &bad_batch) == -1);
        mdg_out_free(&bad);
        CHECK(mdg_sg_presence_new(NULL, "stale", "a@example.test/r",
                                  "a@example.test", &sb) == MDG_SG_OK);
        memset(&bad, 0, sizeof bad);
        CHECK(mdg_out_add(&bad, ts, sb) == 0);
        CHECK(mdg_delivery_batch_build(&bad, 2, test_route, bad_routes,
                                       &bad_batch) == 0);
        CHECK(bad_batch.shared == NULL && bad_batch.total_items == 0);
        mdg_delivery_batch_release(&bad_batch);
        mdg_out_free(&bad);
        CHECK(mdg_sg_presence_new(NULL, "range", "a@example.test/r",
                                  "a@example.test", &sb) == MDG_SG_OK);
        memset(&bad, 0, sizeof bad);
        CHECK(mdg_out_add(&bad, t0, sb) == 0);
        CHECK(mdg_delivery_batch_build(&bad, 2, test_route, bad_routes,
                                       &bad_batch) == -1);
        mdg_out_free(&bad);
    }

    /* Frozen batch ref ownership through MDG_WM_DELIVERY messages. */
    {
        rq_arena *msg_arena = rq_arena_new(512);
        mdg_wm *msg0 = NULL;
        mdg_wm *msg1 = NULL;

        CHECK(msg_arena != NULL);
        if (msg_arena) {
            CHECK(mdg_wm_delivery_create(msg_arena, 0, batch.shared,
                                         batch.slices[0].items_off,
                                         batch.slices[0].items_count,
                                         &msg0) == MDG_WM_OK);
            CHECK(mdg_wm_delivery_create(msg_arena, 1, batch.shared,
                                         batch.slices[1].items_off,
                                         batch.slices[1].items_count,
                                         &msg1) == MDG_WM_OK);
            CHECK(msg0 != NULL && msg1 != NULL);
            CHECK(rq_shared_refs(batch.shared) == 3);
            CHECK(mdg_wm_validate(msg0, rq_used(msg_arena)) == MDG_WM_OK);
            CHECK(mdg_wm_validate(msg1, rq_used(msg_arena)) == MDG_WM_OK);
            if (msg0) {
                uint32_t count = 0;
                const mdg_wm_delivery_item *slice =
                    mdg_wm_delivery_items(msg0, &count);

                CHECK(count == 2);
                CHECK(slice == items);
            }
            mdg_delivery_batch_release(&batch);
            CHECK(batch.shared == NULL);
            CHECK(msg0 && msg0->u.delivery.shared &&
                  rq_shared_refs(msg0->u.delivery.shared) == 2);
            mdg_wm_release(msg0);
            CHECK(msg1 && msg1->u.delivery.shared &&
                  rq_shared_refs(msg1->u.delivery.shared) == 1);
            mdg_wm_release(msg1);
            rq_arena_destroy(msg_arena);
        }
    }
#ifdef MDG_TEST_ASAN
    if (items) {
        CHECK(__asan_address_is_poisoned(items) != 0);
        if (copy_node)
            CHECK(__asan_address_is_poisoned(copy_node) != 0);
    }
#endif
    (void)copy_node;
}

/* ---- worker thread / state owner mailbox test -------------------------- */

typedef struct {
    xp_mutex mu;
    int close_events;
    mdg_conn_id last_conn;
    mdg_wm_close_reason last_reason;
} event_cap;

static void test_state_event(void *ctx, mdg_state_owner *owner,
                             uint32_t worker_index, const mdg_wm *msg)
{
    event_cap *cap = (event_cap *)ctx;

    (void)owner;
    (void)worker_index;
    if (!cap || !msg)
        return;
    if (msg->hdr.kind == MDG_WM_CONN_CLOSE) {
        xp_mutex_lock(&cap->mu);
        cap->close_events++;
        cap->last_conn = msg->hdr.conn;
        cap->last_reason = mdg_wm_conn_close_reason(msg);
        xp_mutex_unlock(&cap->mu);
    }
}

typedef struct {
    xp_mutex mu;
    int count;
    mdg_conn_id conn;
    char xml[512];
    size_t len;
} delivery_cap;

static void test_worker_delivery(void *ctx, uint32_t worker_index,
                                 mdg_conn_id conn_id,
                                 const unsigned char *xml, size_t len)
{
    delivery_cap *cap = (delivery_cap *)ctx;

    (void)worker_index;
    if (!cap)
        return;
    xp_mutex_lock(&cap->mu);
    cap->count++;
    cap->conn = conn_id;
    cap->len = len < sizeof cap->xml - 1 ? len : sizeof cap->xml - 1;
    if (xml && cap->len > 0)
        memcpy(cap->xml, xml, cap->len);
    cap->xml[cap->len] = '\0';
    xp_mutex_unlock(&cap->mu);
}

typedef struct {
    mdg_state_owner *owner;
    int rc;
} owner_runner;

static void owner_thread_main(void *arg)
{
    owner_runner *r = (owner_runner *)arg;

    r->rc = mdg_state_owner_run(r->owner);
}

static int make_tcp_pair(intptr_t *server_sock, intptr_t *client_sock)
{
    test_sock_t l;
    test_sock_t c;
    test_sock_t s;
    struct sockaddr_in addr;
    test_socklen_t alen;
    int one = 1;

    *server_sock = MDG_WM_SOCK_NONE;
    *client_sock = MDG_WM_SOCK_NONE;
    l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (l == TEST_SOCK_INVALID)
        return -1;
    (void)setsockopt(l, SOL_SOCKET, SO_REUSEADDR, (const char *)&one,
                     (test_socklen_t)sizeof one);
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(l, (struct sockaddr *)&addr, (test_socklen_t)sizeof addr) != 0)
        goto fail_l;
    alen = (test_socklen_t)sizeof addr;
    if (getsockname(l, (struct sockaddr *)&addr, &alen) != 0)
        goto fail_l;
    if (listen(l, 1) != 0)
        goto fail_l;
    c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (c == TEST_SOCK_INVALID)
        goto fail_l;
    if (connect(c, (struct sockaddr *)&addr, (test_socklen_t)sizeof addr) !=
        0) {
        TEST_SOCK_CLOSE(c);
        goto fail_l;
    }
    s = accept(l, NULL, NULL);
    if (s == TEST_SOCK_INVALID) {
        TEST_SOCK_CLOSE(c);
        goto fail_l;
    }
    TEST_SOCK_CLOSE(l);
    *server_sock = (intptr_t)s;
    *client_sock = (intptr_t)c;
    return 0;

fail_l:
    TEST_SOCK_CLOSE(l);
    return -1;
}

static void test_worker_mailbox_lifecycle(void)
{
    event_cap events;
    delivery_cap deliveries;
    mdg_state_owner *owner;
    mdg_worker *worker;
    owner_runner runner;
    mdg_thread_handle owner_th;
    int owner_started = 0;
    mdg_worker_stats stats;
    intptr_t server_sock, client_sock;
    mdg_conn_token ta = (mdg_conn_token)(uintptr_t)0x201;
    mdg_conn_token ts = (mdg_conn_token)(uintptr_t)0x202;
    route_entry routes[3];
    mdg_out out;
    mdg_delivery_batch batch;
    sg_node *s_active = NULL;
    sg_node *s_stale = NULL;
    int tries;

    memset(&events, 0, sizeof events);
    memset(&deliveries, 0, sizeof deliveries);
    xp_mutex_init(&events.mu);
    xp_mutex_init(&deliveries.mu);

    owner = mdg_state_owner_create(1, test_state_event, &events);
    CHECK(owner != NULL);
    worker = owner ? mdg_worker_create(0, mdg_state_owner_loop(owner),
                                       test_worker_delivery, &deliveries)
                   : NULL;
    CHECK(worker != NULL);
    if (!owner || !worker) {
        if (worker)
            mdg_worker_destroy(worker);
        mdg_state_owner_destroy(owner);
        return;
    }
    CHECK(mdg_state_owner_add_worker(owner, 0, worker) == 0);
    CHECK(mdg_worker_start(worker) == 0);
    memset(&runner, 0, sizeof runner);
    runner.owner = owner;
    runner.rc = -1;
    CHECK(mdg_thread_start(&owner_th, owner_thread_main, &runner) == 0);
    owner_started = 1;

    CHECK(make_tcp_pair(&server_sock, &client_sock) == 0);
    if (server_sock == MDG_WM_SOCK_NONE) {
        mdg_state_owner_request_stop(owner);
        mdg_thread_join(owner_th);
        mdg_worker_post_stop(worker, MDG_WM_STOP_GRACEFUL);
        mdg_worker_join(worker);
        mdg_worker_destroy(worker);
        mdg_state_owner_destroy(owner);
        return;
    }
    CHECK(mdg_worker_post_open(worker, 42, server_sock) == 0);
    /* Ownership transferred on success only. */
    for (tries = 0; tries < 400; tries++) {
        mdg_worker_get_stats(worker, &stats);
        if (stats.adopted >= 1)
            break;
        mdg_thread_sleep_ms(5);
    }
    mdg_worker_get_stats(worker, &stats);
    CHECK(stats.adopted == 1);
    CHECK(stats.opens_processed == 1);

    /* One active item (conn 42) and one stale item (conn 99). */
    CHECK(mdg_sg_presence_new(NULL, "deliver", "a@example.test/r",
                              "a@example.test", &s_active) == MDG_SG_OK);
    CHECK(mdg_sg_presence_new(NULL, "stale", "a@example.test/r",
                              "a@example.test", &s_stale) == MDG_SG_OK);
    memset(routes, 0, sizeof routes);
    routes[0].token = ta;
    routes[0].id = 42;
    routes[0].worker = 0;
    routes[0].mode = 1;
    routes[1].token = ts;
    routes[1].id = 99;
    routes[1].worker = 0;
    routes[1].mode = 1;
    memset(&out, 0, sizeof out);
    CHECK(mdg_out_add(&out, ta, s_active) == 0);
    CHECK(mdg_out_add(&out, ts, s_stale) == 0);
    CHECK(mdg_delivery_batch_build(&out, 1, test_route, routes, &batch) == 0);
    CHECK(batch.shared != NULL && batch.slices[0].items_count == 2);
    CHECK(mdg_worker_post_delivery(worker, batch.shared,
                                   batch.slices[0].items_off,
                                   batch.slices[0].items_count) == 0);
    mdg_delivery_batch_release(&batch);
    mdg_out_free(&out);
    for (tries = 0; tries < 400; tries++) {
        int got;
        mdg_worker_get_stats(worker, &stats);
        xp_mutex_lock(&deliveries.mu);
        got = deliveries.count;
        xp_mutex_unlock(&deliveries.mu);
        if (got >= 1 && stats.delivered >= 1 && stats.stale_dropped >= 1)
            break;
        mdg_thread_sleep_ms(5);
    }
    mdg_worker_get_stats(worker, &stats);
    CHECK(stats.delivered == 1);
    CHECK(stats.stale_dropped == 1);
    xp_mutex_lock(&deliveries.mu);
    CHECK(deliveries.count == 1);
    CHECK(deliveries.conn == 42);
    CHECK(strstr(deliveries.xml, "id=\"deliver\"") != NULL);
    CHECK(strstr(deliveries.xml, "stale") == NULL);
    xp_mutex_unlock(&deliveries.mu);

    /* Client close -> worker EOF -> close completion -> state ring event. */
    TEST_SOCK_CLOSE((test_sock_t)client_sock);
    for (tries = 0; tries < 400; tries++) {
        int ev;
        mdg_worker_get_stats(worker, &stats);
        xp_mutex_lock(&events.mu);
        ev = events.close_events;
        xp_mutex_unlock(&events.mu);
        if (stats.closed >= 1 && ev >= 1)
            break;
        mdg_thread_sleep_ms(5);
    }
    mdg_worker_get_stats(worker, &stats);
    CHECK(stats.closed == 1);
    xp_mutex_lock(&events.mu);
    CHECK(events.close_events == 1);
    CHECK(events.last_conn == 42);
    CHECK(events.last_reason == MDG_WM_CLOSE_NORMAL);
    xp_mutex_unlock(&events.mu);

    CHECK(mdg_worker_post_stop(worker, MDG_WM_STOP_GRACEFUL) == 0);
    mdg_worker_join(worker);
    mdg_state_owner_request_stop(owner);
    if (owner_started) {
        mdg_thread_join(owner_th);
        CHECK(runner.rc == 0);
    }
    mdg_state_owner_drain(owner);
    mdg_worker_destroy(worker);
    mdg_state_owner_destroy(owner);
    xp_mutex_destroy(&events.mu);
    xp_mutex_destroy(&deliveries.mu);
}

static void test_mailbox_backpressure(void)
{
    mdg_state_owner *owner;
    mdg_worker *worker;
    rq_arena *arena;
    rq_shared *shared;
    uint32_t i;

    CHECK(mdg_state_owner_create(0, NULL, NULL) == NULL);
    CHECK(mdg_state_owner_create(MDG_DELIVERY_MAX_WORKERS + 1u, NULL, NULL) ==
          NULL);
    CHECK(mdg_worker_create(0, NULL, NULL, NULL) == NULL);
    owner = mdg_state_owner_create(1, NULL, NULL);
    CHECK(owner != NULL);
    if (!owner)
        return;
    /* Invalid worker index registration. */
    CHECK(mdg_state_owner_add_worker(owner, 0, NULL) == -1);
    worker = mdg_worker_create(0, mdg_state_owner_loop(owner), NULL, NULL);
    CHECK(worker != NULL);
    if (!worker) {
        mdg_state_owner_destroy(owner);
        return;
    }
    CHECK(mdg_state_owner_add_worker(owner, 0, worker) == 0);
    CHECK(mdg_state_owner_add_worker(owner, 0, worker) == -1);

    /* Fill the state->worker control ring without a consumer (worker not
     * started); the 65th message fails cleanly. */
    for (i = 0; i < MDG_WORKER_MAILBOX_CAP; i++)
        CHECK(mdg_worker_post_stop(worker, MDG_WM_STOP_GRACEFUL) == 0);
    CHECK(mdg_worker_post_stop(worker, MDG_WM_STOP_GRACEFUL) == -1);
    CHECK(mdg_worker_post_close(worker, MDG_WM_CONN_NONE,
                                MDG_WM_CLOSE_NORMAL) == -1);
    CHECK(mdg_worker_post_open(worker, MDG_WM_CONN_NONE, 1) == -1);

    /* Failed delivery post must not leak a retained shared reference. */
    arena = rq_arena_new(256);
    CHECK(arena != NULL);
    shared = NULL;
    if (arena) {
        rq_set_root(arena, arena);
        shared = rq_shared_new(arena);
    }
    CHECK(shared != NULL);
    if (shared) {
        CHECK(rq_shared_refs(shared) == 1);
        CHECK(mdg_worker_post_delivery(worker, shared, 0, 0) == -1);
        CHECK(rq_shared_refs(shared) == 1);
        rq_shared_release(shared);
    }
    mdg_worker_destroy(worker);
    mdg_state_owner_destroy(owner);
}

typedef struct {
    mdg_worker *worker;
    mdg_conn_id conn_id;
    uint32_t request_id;
    int mode; /* 0 = consume only (timeout), 1 = stale then correct */
    int saw_request;
} bind_helper;

static void bind_helper_main(void *arg)
{
    bind_helper *h = (bind_helper *)arg;
    rq_arena *arena = NULL;
    int tries;

    for (tries = 0; tries < 2000; tries++) {
        arena = mdg_worker_take_state_arena(h->worker);
        if (arena)
            break;
        mdg_thread_sleep_ms(1);
    }
    if (!arena)
        return;
    {
        mdg_wm *msg = (mdg_wm *)rq_root(arena);

        if (msg && mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK &&
            msg->hdr.kind == MDG_WM_BIND_REQ) {
            h->saw_request = 1;
            h->conn_id = msg->hdr.conn;
            h->request_id = mdg_wm_bind_req_request_id(msg);
            if (h->mode == 1) {
                /* Stale request id, then wrong connection id, then match. */
                CHECK(mdg_worker_post_bind_resp(
                          h->worker, h->conn_id, MDG_WM_BIND_OK,
                          "stale@example.test/x", h->request_id + 1) == 0);
                CHECK(mdg_worker_post_bind_resp(
                          h->worker, h->conn_id + 1, MDG_WM_BIND_OK,
                          "wrong@example.test/x", h->request_id) == 0);
                CHECK(mdg_worker_post_bind_resp(
                          h->worker, h->conn_id, MDG_WM_BIND_OK,
                          "alice@example.test/phone", h->request_id) == 0);
            }
        }
    }
    rq_arena_destroy(arena);
}

static void test_bind_wait_timeout_and_stale(void)
{
    xp_io *state_loop = xp_io_create();
    mdg_worker *worker;
    bind_helper helper;
    mdg_thread_handle th;
    mdg_worker_stats stats;
    char jid[128];

    CHECK(state_loop != NULL);
    if (!state_loop)
        return;
    worker = mdg_worker_create(0, state_loop, NULL, NULL);
    CHECK(worker != NULL);
    if (!worker) {
        xp_io_destroy(state_loop);
        return;
    }
    mdg_worker_set_bind_timeout_ms(worker, 100);

    /* Timeout: helper consumes the request but never replies. */
    memset(&helper, 0, sizeof helper);
    helper.worker = worker;
    helper.mode = 0;
    CHECK(mdg_thread_start(&th, bind_helper_main, &helper) == 0);
    jid[0] = '\0';
    CHECK(mdg_worker_bind_request(worker, 77, "alice", "phone", jid,
                                  sizeof jid) ==
          MDG_WM_BIND_RESOURCE_CONSTRAINT);
    mdg_thread_join(th);
    CHECK(helper.saw_request == 1);
    CHECK(helper.conn_id == 77);
    CHECK(jid[0] == '\0');
    mdg_worker_get_stats(worker, &stats);
    CHECK(stats.bind_requests == 1);
    CHECK(stats.bind_timeouts == 1);
    CHECK(stats.bind_stale_replies == 0);

    /* Out-of-order/stale responses are skipped until the matching id. */
    memset(&helper, 0, sizeof helper);
    helper.worker = worker;
    helper.mode = 1;
    CHECK(mdg_thread_start(&th, bind_helper_main, &helper) == 0);
    jid[0] = '\0';
    CHECK(mdg_worker_bind_request(worker, 78, "alice", "phone", jid,
                                  sizeof jid) == MDG_WM_BIND_OK);
    mdg_thread_join(th);
    CHECK(helper.saw_request == 1);
    CHECK(helper.conn_id == 78);
    CHECK(helper.request_id != 0);
    CHECK(strcmp(jid, "alice@example.test/phone") == 0);
    mdg_worker_get_stats(worker, &stats);
    CHECK(stats.bind_requests == 2);
    CHECK(stats.bind_timeouts == 1);
    CHECK(stats.bind_stale_replies == 2);

    /* Small jid buffer reports resource constraint without leaking. */
    mdg_worker_set_bind_timeout_ms(worker, 100);
    memset(&helper, 0, sizeof helper);
    helper.worker = worker;
    helper.mode = 1;
    CHECK(mdg_thread_start(&th, bind_helper_main, &helper) == 0);
    CHECK(mdg_worker_bind_request(worker, 79, "alice", "phone", jid, 4) ==
          MDG_WM_BIND_RESOURCE_CONSTRAINT);
    mdg_thread_join(th);

    mdg_worker_destroy(worker);
    xp_io_destroy(state_loop);
}

typedef struct {
    xp_mutex mu;
    int count;
    char xml[128][128];
} bp_cap;

static void bp_delivery(void *ctx, uint32_t worker_index,
                        mdg_conn_id conn_id, const unsigned char *xml,
                        size_t len)
{
    bp_cap *cap = (bp_cap *)ctx;

    (void)worker_index;
    (void)conn_id;
    if (!cap)
        return;
    xp_mutex_lock(&cap->mu);
    if (cap->count < 128 && xml) {
        size_t n = len < sizeof cap->xml[0] - 1 ? len : sizeof cap->xml[0] - 1;

        memcpy(cap->xml[cap->count], xml, n);
        cap->xml[cap->count][n] = '\0';
        cap->count++;
    }
    xp_mutex_unlock(&cap->mu);
}

static void test_delivery_backpressure(void)
{
    mdg_worker *worker;
    mdg_state_owner *owner;
    owner_runner runner;
    mdg_thread_handle owner_th;
    mdg_worker_stats stats;
    bp_cap cap;
    intptr_t server_sock, client_sock;
    mdg_conn_token tok = (mdg_conn_token)(uintptr_t)0x301;
    route_entry routes[2];
    mdg_out out;
    sg_node *st = NULL;
    int idx, tries;

    memset(&cap, 0, sizeof cap);
    xp_mutex_init(&cap.mu);
    owner = mdg_state_owner_create(1, NULL, NULL);
    CHECK(owner != NULL);
    worker = owner ? mdg_worker_create(0, mdg_state_owner_loop(owner),
                                       bp_delivery, &cap)
                   : NULL;
    CHECK(worker != NULL);
    if (!owner || !worker) {
        if (worker)
            mdg_worker_destroy(worker);
        mdg_state_owner_destroy(owner);
        return;
    }
    CHECK(mdg_state_owner_add_worker(owner, 0, worker) == 0);
    CHECK(mdg_worker_start(worker) == 0);
    CHECK(make_tcp_pair(&server_sock, &client_sock) == 0);
    if (server_sock == MDG_WM_SOCK_NONE) {
        mdg_worker_post_stop(worker, MDG_WM_STOP_GRACEFUL);
        mdg_worker_join(worker);
        mdg_worker_destroy(worker);
        mdg_state_owner_destroy(owner);
        return;
    }
    CHECK(mdg_worker_post_open(worker, 42, server_sock) == 0);
    for (tries = 0; tries < 400; tries++) {
        mdg_worker_get_stats(worker, &stats);
        if (stats.adopted >= 1)
            break;
        mdg_thread_sleep_ms(5);
    }
    mdg_worker_get_stats(worker, &stats);
    CHECK(stats.adopted == 1);

    memset(routes, 0, sizeof routes);
    routes[0].token = tok;
    routes[0].id = 42;
    routes[0].worker = 0;
    routes[0].mode = 1;

    /* Pause the worker consumer, then keep producing 100 single-item batches:
     * the first 64 fill the control ring, the rest must stay in the state
     * owner's pending queue (no drops, refs retained). */
    mdg_worker_test_set_paused(worker, 1);
    mdg_thread_sleep_ms(30);
    for (idx = 0; idx < 100; idx++) {
        char id[24];

        snprintf(id, sizeof id, "bp%u", (unsigned)idx);
        st = NULL;
        CHECK(mdg_sg_presence_new(NULL, id, "a@example.test/r",
                                  "a@example.test", &st) == MDG_SG_OK);
        memset(&out, 0, sizeof out);
        CHECK(mdg_out_add(&out, tok, st) == 0);
        CHECK(mdg_state_owner_queue_out(owner, &out, test_route,
                                        routes) == 0);
        mdg_out_free(&out);
    }
    CHECK(mdg_state_owner_pending_items(owner, 0) == 100 -
                                                        MDG_WORKER_MAILBOX_CAP);
    CHECK(mdg_state_owner_has_pending(owner) != 0);
    xp_mutex_lock(&cap.mu);
    CHECK(cap.count == 0);
    xp_mutex_unlock(&cap.mu);

    /* Resume worker and run the state loop: pending slices are flushed in
     * order with a bounded retry timeout until all 100 arrive. */
    mdg_worker_test_set_paused(worker, 0);
    memset(&runner, 0, sizeof runner);
    runner.owner = owner;
    runner.rc = -1;
    CHECK(mdg_thread_start(&owner_th, owner_thread_main, &runner) == 0);
    for (tries = 0; tries < 1000; tries++) {
        int got;

        xp_mutex_lock(&cap.mu);
        got = cap.count;
        xp_mutex_unlock(&cap.mu);
        if (got >= 100)
            break;
        mdg_thread_sleep_ms(5);
    }
    xp_mutex_lock(&cap.mu);
    CHECK(cap.count == 100);
    for (idx = 0; idx < cap.count; idx++) {
        char want[32];
        char got[128];

        snprintf(want, sizeof want, "id=\"bp%u\"", (unsigned)idx);
        snprintf(got, sizeof got, "%s", cap.xml[idx]);
        if (!strstr(got, want)) {
            fprintf(stderr, "FAIL order idx %d: %s missing %s\n", idx, got,
                    want);
            g_failures++;
            break;
        }
    }
    xp_mutex_unlock(&cap.mu);

    TEST_SOCK_CLOSE((test_sock_t)client_sock);
    for (tries = 0; tries < 400; tries++) {
        mdg_worker_get_stats(worker, &stats);
        if (stats.closed >= 1)
            break;
        mdg_thread_sleep_ms(5);
    }
    mdg_state_owner_request_stop(owner);
    mdg_thread_join(owner_th);
    CHECK(runner.rc == 0);
    CHECK(!mdg_state_owner_has_pending(owner));
    CHECK(mdg_state_owner_pending_items(owner, 0) == 0);
    CHECK(mdg_worker_post_stop(worker, MDG_WM_STOP_GRACEFUL) == 0);
    mdg_worker_join(worker);
    mdg_state_owner_drain(owner);
    mdg_worker_destroy(worker);
    mdg_state_owner_destroy(owner);
    xp_mutex_destroy(&cap.mu);
}

static void test_sp_stanza_protocol(void)
{
    static const char xmlns[] = "jabber:client";
    static const char local[] = "message";
    static const char text[] = "hi";
    static const char attr_local[] = "id";
    static const char attr_value[] = "m1";
    static const char child_local[] = "body";
    static const char child_text[] = "hello";
    sp_attr attr;
    sp_node child;
    sp_node root;
    rq_arena *arena;
    mdg_wm *msg = NULL;
    size_t need = 0;
    const sp_node *got;

    memset(&attr, 0, sizeof attr);
    attr.name = attr_local;
    attr.ns = "";
    attr.local = attr_local;
    attr.value = attr_value;
    memset(&child, 0, sizeof child);
    child.local = child_local;
    child.ns = "";
    child.text = child_text;
    memset(&root, 0, sizeof root);
    root.local = local;
    root.ns = xmlns;
    root.text = text;
    root.attrs = &attr;
    root.attr_count = 1;
    root.children = &child;
    root.child_count = 1;

    CHECK(mdg_wm_stanza_arena_bytes(&root, &need) == MDG_WM_OK);
    CHECK(need > sizeof(mdg_wm));
    arena = rq_arena_new(need);
    CHECK(arena != NULL);
    if (arena) {
        CHECK(mdg_wm_stanza_create_sp(arena, 2, 77, &root, &msg) ==
              MDG_WM_OK);
        CHECK(msg != NULL);
        CHECK(msg && mdg_wm_validate(msg, rq_used(arena)) == MDG_WM_OK);
        got = msg ? mdg_wm_stanza_sp_root(msg) : NULL;
        CHECK(got != NULL);
        if (got) {
            CHECK(strcmp(got->local, "message") == 0);
            CHECK(strcmp(got->ns, "jabber:client") == 0);
            CHECK(strcmp(got->text, "hi") == 0);
            CHECK(got->attr_count == 1);
            CHECK(got->attrs && strcmp(got->attrs[0].local, "id") == 0);
            CHECK(got->attrs && strcmp(got->attrs[0].value, "m1") == 0);
            CHECK(got->child_count == 1);
            CHECK(got->children &&
                  strcmp(got->children[0].local, "body") == 0);
            CHECK(got->children &&
                  strcmp(got->children[0].text, "hello") == 0);
        }
        rq_arena_destroy(arena);
    }
    /* Too-small arena fails cleanly with NOMEM, no truncation. */
    {
        rq_arena *tiny = rq_arena_new(64);
        CHECK(tiny != NULL);
        if (tiny) {
            msg = (mdg_wm *)&g_failures;
            CHECK(mdg_wm_stanza_create_sp(tiny, 2, 77, &root, &msg) ==
                  MDG_WM_ERR_NOMEM);
            CHECK(msg == NULL);
            rq_arena_destroy(tiny);
        }
    }
}

int main(void)
{
    if (xp_io_global_init() != 0 || rq_global_init() != 0) {
        fprintf(stderr, "global init failed\n");
        return 1;
    }
    test_workers_config();
    test_delivery_batch();
    test_worker_mailbox_lifecycle();
    test_mailbox_backpressure();
    test_bind_wait_timeout_and_stale();
    test_delivery_backpressure();
    test_sp_stanza_protocol();
    rq_global_cleanup();
    xp_io_global_cleanup();
    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_unit_worker: all checks passed\n");
    return 0;
}
