#include "mdg_registry.h"
#include "mdg_settings.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            g_failures++;                                                     \
        }                                                                     \
    } while (0)

#define CHECK_STR(actual, expected)                                           \
    do {                                                                      \
        if (strcmp((actual), (expected)) != 0) {                              \
            fprintf(stderr,                                                   \
                    "FAIL %s:%d: %s == \"%s\", expected \"%s\"\n", __FILE__,  \
                    __LINE__, #actual, (actual), (expected));                 \
            g_failures++;                                                     \
        }                                                                     \
    } while (0)

typedef struct {
    const char *const *seq;
    size_t count;
    size_t calls;
    size_t fail_at; /* SIZE_MAX = never fail */
    unsigned int bias; /* added to each byte to exercise modulo 36 */
} fake_rnd;

static unsigned char charset_index(char c)
{
    if (c >= 'a' && c <= 'z') {
        return (unsigned char)(c - 'a');
    }
    if (c >= '0' && c <= '9') {
        return (unsigned char)(26 + (c - '0'));
    }
    return 255;
}

static int fake_rnd_fn(void *ctx, unsigned char *buf, size_t len)
{
    fake_rnd *f = ctx;
    size_t idx = f->calls++;
    size_t i;

    if (idx == f->fail_at) {
        return -1;
    }
    if (len != 8 || f->count == 0) {
        return -1;
    }
    if (idx >= f->count) {
        idx = f->count - 1;
    }
    for (i = 0; i < 8; i++) {
        unsigned char v = charset_index(f->seq[idx][i]);
        if (v == 255) {
            return -1;
        }
        buf[i] = (unsigned char)(v + f->bias);
    }
    return 0;
}

static void fake_init(fake_rnd *f, const char *const *seq, size_t count)
{
    f->seq = seq;
    f->count = count;
    f->calls = 0;
    f->fail_at = SIZE_MAX;
    f->bias = 0;
}

static void test_reserve_activate(void)
{
    mdg_registry *r = mdg_registry_create();
    mdg_session *s = NULL;
    mdg_session *old = (mdg_session *)0x1;
    int conn_marker;

    CHECK(r != NULL);
    if (!r) {
        return;
    }
    CHECK(mdg_registry_count(r) == 0);
    CHECK(mdg_registry_find_active(r, "alice@example.test/Res") == NULL);

    CHECK(mdg_registry_bind(r, "alice", "example.test", "Res", &conn_marker,
                            NULL, NULL, &s, &old) == MDG_BIND_OK);
    CHECK(s != NULL);
    CHECK(old == NULL);
    CHECK(mdg_registry_count(r) == 1);
    if (s) {
        CHECK(s->active == 0);
        CHECK(s->conn == &conn_marker);
        CHECK_STR(s->localpart, "alice");
        CHECK_STR(s->domain, "example.test");
        CHECK_STR(s->resource, "Res");
        CHECK_STR(s->bare, "alice@example.test");
        CHECK_STR(s->full, "alice@example.test/Res");

        /* Reserved sessions are not routable until activated. */
        CHECK(mdg_registry_find_active(r, "alice@example.test/Res") == NULL);
        mdg_session_activate(s);
        CHECK(s->active == 1);
        CHECK(mdg_registry_find_active(r, "alice@example.test/Res") == s);
        CHECK(mdg_registry_find_active(r, "alice@example.test/Other") == NULL);
        CHECK(mdg_registry_find_active(r, "alice@example.test") == NULL);
    }
    mdg_session_activate(NULL);
    mdg_registry_destroy(r);
    mdg_session_free(s);
}

static void test_requested_resource_prepared(void)
{
    mdg_registry *r = mdg_registry_create();
    mdg_session *s = NULL;
    mdg_session *old = NULL;

    CHECK(r != NULL);
    if (!r) {
        return;
    }
    CHECK(mdg_registry_bind(r, "alice", "example.test", "My Res", NULL, NULL,
                            NULL, &s, &old) == MDG_BIND_OK);
    CHECK(old == NULL);
    if (s) {
        CHECK_STR(s->resource, "My Res");
        CHECK_STR(s->full, "alice@example.test/My Res");
    }
    mdg_registry_release(r, s);
    mdg_session_free(s);

    s = NULL;
    old = NULL;
    CHECK(mdg_registry_bind(r, "alice", "example.test", "e\xcc\x81", NULL,
                            NULL, NULL, &s, &old) == MDG_BIND_OK);
    CHECK(old == NULL);
    if (s) {
        CHECK_STR(s->resource, "\xc3\xa9");
        CHECK_STR(s->full, "alice@example.test/\xc3\xa9");
    }
    CHECK(mdg_registry_count(r) == 1);
    mdg_registry_release(r, s);
    mdg_session_free(s);
    mdg_registry_destroy(r);
}

static void test_multiple_resources(void)
{
    mdg_registry *r = mdg_registry_create();
    mdg_session *a1 = NULL;
    mdg_session *a2 = NULL;
    mdg_session *b1 = NULL;
    mdg_session *old = NULL;
    int conn_a1, conn_a2, conn_b1;

    CHECK(r != NULL);
    if (!r) {
        return;
    }
    CHECK(mdg_registry_bind(r, "alice", "example.test", "r1", &conn_a1, NULL,
                            NULL, &a1, &old) == MDG_BIND_OK);
    CHECK(a1 != NULL && old == NULL);
    CHECK(mdg_registry_bind(r, "alice", "example.test", "r2", &conn_a2, NULL,
                            NULL, &a2, &old) == MDG_BIND_OK);
    CHECK(a2 != NULL && old == NULL);
    CHECK(mdg_registry_bind(r, "bob", "example.test", "r1", &conn_b1, NULL,
                            NULL, &b1, &old) == MDG_BIND_OK);
    CHECK(b1 != NULL && old == NULL);
    CHECK(mdg_registry_count(r) == 3);

    if (a1 && a2 && b1) {
        CHECK(a1 != a2);
        CHECK(a1->conn == &conn_a1);
        CHECK(a2->conn == &conn_a2);
        CHECK(b1->conn == &conn_b1);
        mdg_session_activate(a1);
        mdg_session_activate(b1);
        CHECK(mdg_registry_find_active(r, "alice@example.test/r1") == a1);
        CHECK(mdg_registry_find_active(r, "alice@example.test/r2") == NULL);
        CHECK(mdg_registry_find_active(r, "bob@example.test/r1") == b1);
    }

    mdg_registry_destroy(r);
    mdg_session_free(a1);
    mdg_session_free(a2);
    mdg_session_free(b1);
}

static void test_supersede(void)
{
    mdg_registry *r = mdg_registry_create();
    mdg_session *s1 = NULL;
    mdg_session *s2 = NULL;
    mdg_session *other = NULL;
    mdg_session *neu = NULL;
    mdg_session *old = NULL;
    int conn1, conn2, conn_other, conn_neu;

    CHECK(r != NULL);
    if (!r) {
        return;
    }
    CHECK(mdg_registry_bind(r, "alice", "example.test", "Res", &conn1, NULL,
                            NULL, &s1, &old) == MDG_BIND_OK);
    CHECK(s1 != NULL && old == NULL);
    CHECK(mdg_registry_bind(r, "alice", "example.test", "other", &conn_other,
                            NULL, NULL, &other, &old) == MDG_BIND_OK);
    CHECK(other != NULL && old == NULL);
    if (s1) {
        mdg_session_activate(s1);
    }
    if (other) {
        mdg_session_activate(other);
    }
    CHECK(mdg_registry_count(r) == 2);

    /* Requested duplicate supersedes the existing session (even active). */
    CHECK(mdg_registry_bind(r, "alice", "example.test", "Res", &conn_neu, NULL,
                            NULL, &neu, &old) == MDG_BIND_OK);
    CHECK(neu != NULL);
    CHECK(old == s1);
    CHECK(neu != s1);
    CHECK(mdg_registry_count(r) == 2);
    if (neu) {
        CHECK(neu->active == 0);
        CHECK(neu->conn == &conn_neu);
        CHECK_STR(neu->full, "alice@example.test/Res");
        CHECK(mdg_registry_find_active(r, "alice@example.test/Res") == NULL);
        mdg_session_activate(neu);
        CHECK(mdg_registry_find_active(r, "alice@example.test/Res") == neu);
    }
    CHECK(mdg_registry_find_active(r, "alice@example.test/other") == other);

    /* Releasing the superseded old session must not remove the new entry. */
    if (s1) {
        mdg_registry_release(r, s1);
    }
    CHECK(mdg_registry_count(r) == 2);
    CHECK(mdg_registry_find_active(r, "alice@example.test/Res") == neu);
    mdg_session_free(old);
    old = NULL;

    /* Superseding a reserved (inactive) session works too. */
    s1 = NULL;
    if (neu) {
        mdg_registry_release(r, neu);
        mdg_session_free(neu);
        neu = NULL;
    }
    CHECK(mdg_registry_bind(r, "alice", "example.test", "reserved", &conn1,
                            NULL, NULL, &s1, &old) == MDG_BIND_OK);
    CHECK(s1 != NULL && s1->active == 0 && old == NULL);
    CHECK(mdg_registry_bind(r, "alice", "example.test", "reserved", &conn2,
                            NULL, NULL, &neu, &old) == MDG_BIND_OK);
    CHECK(old == s1);
    CHECK(neu != NULL && neu != s1);
    if (neu) {
        mdg_session_activate(neu);
        CHECK(mdg_registry_find_active(r, "alice@example.test/reserved") ==
              neu);
    }
    mdg_session_free(old);

    /* A missing superseded out-pointer rejects a duplicate without changes. */
    s2 = NULL;
    CHECK(mdg_registry_bind(r, "alice", "example.test", "reserved", &conn1,
                            NULL, NULL, &s2, NULL) == MDG_BIND_NOT_ALLOWED);
    CHECK(s2 == NULL);

    CHECK(mdg_registry_find_active(r, "alice@example.test/other") == other);
    mdg_registry_destroy(r);
    mdg_session_free(neu);
    mdg_session_free(other);
}

static void test_generated_resource(void)
{
    static const char *const seq_one[] = { "abcd1234" };
    mdg_registry *r = mdg_registry_create();
    mdg_session *s = NULL;
    mdg_session *old = NULL;
    fake_rnd f;
    int conn_marker;

    CHECK(r != NULL);
    if (!r) {
        return;
    }
    fake_init(&f, seq_one, 1);
    f.bias = 36; /* bytes % 36 must still select the same characters */
    CHECK(mdg_registry_bind(r, "alice", "example.test", NULL, &conn_marker,
                            fake_rnd_fn, &f, &s, &old) == MDG_BIND_OK);
    CHECK(s != NULL);
    CHECK(old == NULL);
    CHECK(f.calls == 1);
    CHECK(mdg_registry_count(r) == 1);
    if (s) {
        CHECK_STR(s->resource, "abcd1234");
        CHECK_STR(s->bare, "alice@example.test");
        CHECK_STR(s->full, "alice@example.test/abcd1234");
        CHECK(s->active == 0);
        CHECK(s->conn == &conn_marker);
        mdg_session_activate(s);
        CHECK(mdg_registry_find_active(r, "alice@example.test/abcd1234") == s);
    }
    mdg_registry_destroy(r);
    mdg_session_free(s);

    /* Empty requested_resource is treated like NULL (generate). */
    r = mdg_registry_create();
    CHECK(r != NULL);
    if (!r) {
        return;
    }
    fake_init(&f, seq_one, 1);
    s = NULL;
    old = NULL;
    CHECK(mdg_registry_bind(r, "alice", "example.test", "", &conn_marker,
                            fake_rnd_fn, &f, &s, &old) == MDG_BIND_OK);
    CHECK(s != NULL && old == NULL && f.calls == 1);
    if (s) {
        CHECK_STR(s->resource, "abcd1234");
    }
    mdg_registry_destroy(r);
    mdg_session_free(s);
}

static void test_generated_collisions(void)
{
    static const char *const seq[] = { "aaaaaaaa", "bbbbbbbb",
                                       "cccccccc", "abcd1234" };
    mdg_registry *r = mdg_registry_create();
    mdg_session *c1 = NULL;
    mdg_session *c2 = NULL;
    mdg_session *c3 = NULL;
    mdg_session *gen = NULL;
    mdg_session *old = NULL;
    fake_rnd f;
    int mark1, mark2, mark3, mark_gen;

    CHECK(r != NULL);
    if (!r) {
        return;
    }
    CHECK(mdg_registry_bind(r, "alice", "example.test", "aaaaaaaa", &mark1,
                            NULL, NULL, &c1, &old) == MDG_BIND_OK);
    CHECK(mdg_registry_bind(r, "alice", "example.test", "bbbbbbbb", &mark2,
                            NULL, NULL, &c2, &old) == MDG_BIND_OK);
    CHECK(mdg_registry_bind(r, "alice", "example.test", "cccccccc", &mark3,
                            NULL, NULL, &c3, &old) == MDG_BIND_OK);
    CHECK(c1 && c2 && c3 && !old);
    mdg_session_activate(c1);
    mdg_session_activate(c2);
    mdg_session_activate(c3);

    fake_init(&f, seq, sizeof seq / sizeof seq[0]);
    old = (mdg_session *)0x1;
    CHECK(mdg_registry_bind(r, "alice", "example.test", NULL, &mark_gen,
                            fake_rnd_fn, &f, &gen, &old) == MDG_BIND_OK);
    CHECK(gen != NULL);
    CHECK(old == NULL);
    CHECK(f.calls == 4);
    CHECK(mdg_registry_count(r) == 4);
    if (gen) {
        CHECK_STR(gen->resource, "abcd1234");
        CHECK_STR(gen->full, "alice@example.test/abcd1234");
        mdg_session_activate(gen);
        CHECK(mdg_registry_find_active(r, "alice@example.test/abcd1234") ==
              gen);
    }
    /* Colliding sessions were never superseded. */
    CHECK(mdg_registry_find_active(r, "alice@example.test/aaaaaaaa") == c1);
    CHECK(mdg_registry_find_active(r, "alice@example.test/bbbbbbbb") == c2);
    CHECK(mdg_registry_find_active(r, "alice@example.test/cccccccc") == c3);

    mdg_registry_destroy(r);
    mdg_session_free(gen);
    mdg_session_free(c3);
    mdg_session_free(c2);
    mdg_session_free(c1);
}

static void test_generated_exhaustion(void)
{
    static const char *const seq[] = { "aaaaaaaa" };
    mdg_registry *r = mdg_registry_create();
    mdg_session *existing = NULL;
    mdg_session *gen = (mdg_session *)0x1;
    mdg_session *old = (mdg_session *)0x1;
    fake_rnd f;
    int mark;

    CHECK(r != NULL);
    if (!r) {
        return;
    }
    CHECK(mdg_registry_bind(r, "alice", "example.test", "aaaaaaaa", &mark,
                            NULL, NULL, &existing, &old) == MDG_BIND_OK);
    CHECK(existing != NULL && old == NULL);
    mdg_session_activate(existing);

    /* Every generated candidate collides: 8 attempts, then constraint. */
    fake_init(&f, seq, 1);
    CHECK(mdg_registry_bind(r, "alice", "example.test", NULL, &mark,
                            fake_rnd_fn, &f, &gen, &old) ==
          MDG_BIND_RESOURCE_CONSTRAINT);
    CHECK(f.calls == 8);
    CHECK(gen == NULL);
    CHECK(old == NULL);
    CHECK(mdg_registry_count(r) == 1);
    CHECK(mdg_registry_find_active(r, "alice@example.test/aaaaaaaa") ==
          existing);
    CHECK(existing->conn == &mark);

    /* A collision followed by an rnd failure also leaves state untouched. */
    {
        static const char *const seq2[] = { "aaaaaaaa", "bbbbbbbb" };
        fake_rnd f2;

        fake_init(&f2, seq2, 2);
        f2.fail_at = 1;
        gen = (mdg_session *)0x1;
        CHECK(mdg_registry_bind(r, "alice", "example.test", NULL, &mark,
                                fake_rnd_fn, &f2, &gen, &old) ==
              MDG_BIND_RESOURCE_CONSTRAINT);
        CHECK(f2.calls == 2);
        CHECK(gen == NULL);
        CHECK(mdg_registry_count(r) == 1);
        CHECK(mdg_registry_find_active(r, "alice@example.test/aaaaaaaa") ==
              existing);
    }

    /* Immediate rnd failure. */
    fake_init(&f, seq, 1);
    f.fail_at = 0;
    gen = (mdg_session *)0x1;
    CHECK(mdg_registry_bind(r, "alice", "example.test", NULL, &mark,
                            fake_rnd_fn, &f, &gen, &old) ==
          MDG_BIND_RESOURCE_CONSTRAINT);
    CHECK(f.calls == 1);
    CHECK(gen == NULL);
    CHECK(mdg_registry_count(r) == 1);

    /* NULL rnd with generated resource. */
    gen = (mdg_session *)0x1;
    CHECK(mdg_registry_bind(r, "alice", "example.test", NULL, &mark, NULL,
                            NULL, &gen, &old) == MDG_BIND_RESOURCE_CONSTRAINT);
    CHECK(gen == NULL);
    CHECK(mdg_registry_count(r) == 1);

    mdg_registry_destroy(r);
    mdg_session_free(existing);
}

static void test_invalid_requests(void)
{
    char big[1100];
    mdg_registry *r = mdg_registry_create();
    mdg_session *s = NULL;
    mdg_session *old = NULL;
    size_t i;

    CHECK(r != NULL);
    if (!r) {
        return;
    }

    for (i = 0; i < 1024; i++) {
        big[i] = 'r';
    }
    big[1024] = '\0';
    CHECK(mdg_registry_bind(r, "alice", "example.test", big, NULL, NULL,
                            NULL, &s, &old) == MDG_BIND_NOT_ALLOWED);
    CHECK(s == NULL);
    CHECK(mdg_registry_bind(r, "alice", "example.test", "\xff", NULL, NULL,
                            NULL, &s, &old) == MDG_BIND_NOT_ALLOWED);
    CHECK(s == NULL);
    CHECK(mdg_registry_bind(r, "alice", "example.test", "\x07", NULL, NULL,
                            NULL, &s, &old) == MDG_BIND_NOT_ALLOWED);
    CHECK(s == NULL);

    CHECK(mdg_registry_bind(r, "", "example.test", "Res", NULL, NULL, NULL,
                            &s, &old) == MDG_BIND_NOT_ALLOWED);
    CHECK(s == NULL);
    CHECK(mdg_registry_bind(r, "alice", "", "Res", NULL, NULL, NULL, &s,
                            &old) == MDG_BIND_NOT_ALLOWED);
    CHECK(s == NULL);
    CHECK(mdg_registry_bind(NULL, "alice", "example.test", "Res", NULL, NULL,
                            NULL, &s, &old) == MDG_BIND_NOT_ALLOWED);
    CHECK(mdg_registry_bind(r, "alice", "example.test", "Res", NULL, NULL,
                            NULL, NULL, &old) == MDG_BIND_NOT_ALLOWED);
    CHECK(mdg_registry_bind(r, NULL, "example.test", "Res", NULL, NULL, NULL,
                            &s, &old) == MDG_BIND_NOT_ALLOWED);
    CHECK(mdg_registry_bind(r, "alice", NULL, "Res", NULL, NULL, NULL, &s,
                            &old) == MDG_BIND_NOT_ALLOWED);

    for (i = 0; i < 1024; i++) {
        big[i] = 'a';
    }
    big[1024] = '\0';
    CHECK(mdg_registry_bind(r, big, "example.test", "Res", NULL, NULL, NULL,
                            &s, &old) == MDG_BIND_NOT_ALLOWED);
    CHECK(mdg_registry_bind(r, "alice", big, "Res", NULL, NULL, NULL, &s,
                            &old) == MDG_BIND_NOT_ALLOWED);
    CHECK(mdg_registry_count(r) == 0);

    mdg_registry_destroy(r);
}

static void test_release_and_destroy(void)
{
    mdg_registry *r = mdg_registry_create();
    mdg_session *s1 = NULL;
    mdg_session *s2 = NULL;
    mdg_session *old = NULL;
    int mark;

    CHECK(r != NULL);
    if (!r) {
        return;
    }
    CHECK(mdg_registry_bind(r, "alice", "example.test", "one", &mark, NULL,
                            NULL, &s1, &old) == MDG_BIND_OK);
    CHECK(mdg_registry_bind(r, "bob", "example.test", "two", &mark, NULL,
                            NULL, &s2, &old) == MDG_BIND_OK);
    mdg_session_activate(s1);
    mdg_session_activate(s2);
    CHECK(mdg_registry_count(r) == 2);
    CHECK(mdg_registry_find_active(r, "alice@example.test/one") == s1);

    mdg_registry_release(r, s1);
    CHECK(mdg_registry_count(r) == 1);
    CHECK(mdg_registry_find_active(r, "alice@example.test/one") == NULL);
    CHECK(mdg_registry_find_active(r, "bob@example.test/two") == s2);

    /* Second release is a no-op. */
    mdg_registry_release(r, s1);
    CHECK(mdg_registry_count(r) == 1);
    mdg_registry_release(r, NULL);
    mdg_registry_release(NULL, s1);
    CHECK(mdg_registry_count(r) == 1);

    /* Destroy frees the table only; sessions remain readable and freeable. */
    mdg_registry_destroy(r);
    CHECK_STR(s1->full, "alice@example.test/one");
    CHECK_STR(s2->full, "bob@example.test/two");
    mdg_session_free(s1);
    mdg_session_free(s2);

    mdg_registry_destroy(NULL);
    mdg_session_free(NULL);
    CHECK(mdg_registry_count(NULL) == 0);
    CHECK(mdg_registry_find_active(NULL, "alice@example.test/one") == NULL);
}

typedef struct {
    const char *seen[8];
    int calls;
    int stop_after;
} visit_collect;

static int visit_collect_cb(void *ctx, mdg_session *session)
{
    visit_collect *c = ctx;

    if (c->calls < 8) {
        c->seen[c->calls] = session->full;
    }
    c->calls++;
    if (c->stop_after > 0 && c->calls >= c->stop_after) {
        return 1;
    }
    return 0;
}

static int seen_contains(const visit_collect *c, const char *full)
{
    int i;

    for (i = 0; i < c->calls && i < 8; i++) {
        if (strcmp(c->seen[i], full) == 0) {
            return 1;
        }
    }
    return 0;
}

static void test_visit_bare(void)
{
    mdg_registry *r = mdg_registry_create();
    mdg_session *a1 = NULL;
    mdg_session *a2 = NULL;
    mdg_session *a3 = NULL;
    mdg_session *b1 = NULL;
    mdg_session *old = NULL;
    int c_a1, c_a2, c_a3, c_b1;
    visit_collect c;

    CHECK(r != NULL);
    if (!r) {
        return;
    }
    CHECK(mdg_registry_bind(r, "alice", "example.test", "r1", &c_a1, NULL,
                            NULL, &a1, &old) == MDG_BIND_OK);
    CHECK(mdg_registry_bind(r, "alice", "example.test", "r2", &c_a2, NULL,
                            NULL, &a2, &old) == MDG_BIND_OK);
    CHECK(mdg_registry_bind(r, "alice", "example.test", "r3", &c_a3, NULL,
                            NULL, &a3, &old) == MDG_BIND_OK);
    CHECK(mdg_registry_bind(r, "bob", "example.test", "r1", &c_b1, NULL,
                            NULL, &b1, &old) == MDG_BIND_OK);
    CHECK(a1 != NULL && a2 != NULL && a3 != NULL && b1 != NULL);
    CHECK(old == NULL);
    mdg_session_activate(a1);
    mdg_session_activate(a2);
    mdg_session_activate(b1);
    /* a3 stays reserved. */

    memset(&c, 0, sizeof c);
    CHECK(mdg_registry_visit_bare(r, "alice@example.test", visit_collect_cb,
                                  &c) == 0);
    CHECK(c.calls == 2);
    CHECK(seen_contains(&c, "alice@example.test/r1"));
    CHECK(seen_contains(&c, "alice@example.test/r2"));
    CHECK(!seen_contains(&c, "alice@example.test/r3"));
    CHECK(!seen_contains(&c, "bob@example.test/r1"));

    /* A nonzero callback result stops the visit and is returned. */
    memset(&c, 0, sizeof c);
    c.stop_after = 1;
    CHECK(mdg_registry_visit_bare(r, "alice@example.test", visit_collect_cb,
                                  &c) == 1);
    CHECK(c.calls == 1);
    CHECK(strcmp(c.seen[0], "alice@example.test/r1") == 0 ||
          strcmp(c.seen[0], "alice@example.test/r2") == 0);

    /* Unknown owner: no calls, success. */
    memset(&c, 0, sizeof c);
    CHECK(mdg_registry_visit_bare(r, "nobody@example.test", visit_collect_cb,
                                  &c) == 0);
    CHECK(c.calls == 0);

    /* NULL arguments return 0 without calling the callback. */
    memset(&c, 0, sizeof c);
    CHECK(mdg_registry_visit_bare(NULL, "alice@example.test",
                                  visit_collect_cb, &c) == 0);
    CHECK(c.calls == 0);
    CHECK(mdg_registry_visit_bare(r, NULL, visit_collect_cb, &c) == 0);
    CHECK(c.calls == 0);
    CHECK(mdg_registry_visit_bare(r, "alice@example.test", NULL, &c) == 0);
    CHECK(c.calls == 0);

    mdg_registry_destroy(r);
    mdg_session_free(a1);
    mdg_session_free(a2);
    mdg_session_free(a3);
    mdg_session_free(b1);
}

static void test_visit_bare_supersede_release(void)
{
    mdg_registry *r = mdg_registry_create();
    mdg_session *a1 = NULL;
    mdg_session *a2 = NULL;
    mdg_session *neu = NULL;
    mdg_session *old = NULL;
    visit_collect c;
    int m1, m2, m3;

    CHECK(r != NULL);
    if (!r) {
        return;
    }
    CHECK(mdg_registry_bind(r, "alice", "example.test", "r1", &m1, NULL,
                            NULL, &a1, &old) == MDG_BIND_OK);
    CHECK(mdg_registry_bind(r, "alice", "example.test", "r2", &m2, NULL,
                            NULL, &a2, &old) == MDG_BIND_OK);
    mdg_session_activate(a1);
    mdg_session_activate(a2);

    /* Supersede r1: the old session must disappear from bare visits. */
    CHECK(mdg_registry_bind(r, "alice", "example.test", "r1", &m3, NULL,
                            NULL, &neu, &old) == MDG_BIND_OK);
    CHECK(old == a1 && neu != NULL);
    mdg_session_activate(neu);
    memset(&c, 0, sizeof c);
    CHECK(mdg_registry_visit_bare(r, "alice@example.test", visit_collect_cb,
                                  &c) == 0);
    CHECK(c.calls == 2);
    CHECK(seen_contains(&c, "alice@example.test/r1"));
    CHECK(seen_contains(&c, "alice@example.test/r2"));

    /* Releasing one resource leaves the other; releasing the last empties. */
    mdg_registry_release(r, neu);
    memset(&c, 0, sizeof c);
    CHECK(mdg_registry_visit_bare(r, "alice@example.test", visit_collect_cb,
                                  &c) == 0);
    CHECK(c.calls == 1 && seen_contains(&c, "alice@example.test/r2"));
    mdg_registry_release(r, a2);
    memset(&c, 0, sizeof c);
    CHECK(mdg_registry_visit_bare(r, "alice@example.test", visit_collect_cb,
                                  &c) == 0);
    CHECK(c.calls == 0);

    /* Releasing the superseded session is a no-op for the index too. */
    mdg_registry_release(r, a1);
    memset(&c, 0, sizeof c);
    CHECK(mdg_registry_visit_bare(r, "alice@example.test", visit_collect_cb,
                                  &c) == 0);
    CHECK(c.calls == 0);

    mdg_session_free(a1);
    mdg_session_free(a2);
    mdg_session_free(neu);
    mdg_registry_destroy(r);
}

static void test_free_sessions_before_destroy(void)
{
    mdg_registry *r = mdg_registry_create();
    mdg_session *s = NULL;
    mdg_session *old = NULL;
    int mark;

    CHECK(r != NULL);
    if (!r) {
        return;
    }
    CHECK(mdg_registry_bind(r, "alice", "example.test", "r1", &mark, NULL,
                            NULL, &s, &old) == MDG_BIND_OK);
    CHECK(s != NULL);
    mdg_session_activate(s);
    /* Destroy must not dereference sessions the caller freed first. */
    mdg_session_free(s);
    mdg_registry_destroy(r);

    /* The reverse order (destroy, then free) stays valid too. */
    r = mdg_registry_create();
    s = NULL;
    CHECK(r != NULL);
    if (!r) {
        return;
    }
    CHECK(mdg_registry_bind(r, "bob", "example.test", "r1", &mark, NULL,
                            NULL, &s, &old) == MDG_BIND_OK);
    mdg_registry_destroy(r);
    CHECK(s != NULL);
    mdg_session_free(s);
}

int main(void)
{
    test_reserve_activate();
    test_requested_resource_prepared();
    test_multiple_resources();
    test_supersede();
    test_generated_resource();
    test_generated_collisions();
    test_generated_exhaustion();
    test_invalid_requests();
    test_release_and_destroy();
    test_visit_bare();
    test_visit_bare_supersede_release();
    test_free_sessions_before_destroy();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_unit_registry: all checks passed\n");
    return 0;
}
