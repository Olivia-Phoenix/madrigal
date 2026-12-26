#include "mdg_jid.h"
#include "mdg_settings.h"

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

static void test_full_jid(void)
{
    mdg_jid j;

    CHECK(mdg_jid_parse("User@Example.TEST/Res", &j) == MDG_JID_OK);
    CHECK(j.has_localpart == 1);
    CHECK(j.has_resource == 1);
    CHECK_STR(j.localpart, "user");
    CHECK_STR(j.domain, "example.test");
    CHECK_STR(j.resource, "Res");
    CHECK_STR(j.bare, "user@example.test");
    CHECK_STR(j.full, "user@example.test/Res");

    /* Unicode domain canonicalizes to U-label form. */
    CHECK(mdg_jid_parse("Alice@xn--bcher-kva.example/Phone", &j) ==
          MDG_JID_OK);
    CHECK_STR(j.localpart, "alice");
    CHECK_STR(j.domain, "b\xc3\xbc" "cher.example");
    CHECK_STR(j.resource, "Phone");
    CHECK_STR(j.bare, "alice@b\xc3\xbc" "cher.example");
    CHECK_STR(j.full, "alice@b\xc3\xbc" "cher.example/Phone");
}

static void test_bare_and_domain_only(void)
{
    mdg_jid j;

    CHECK(mdg_jid_parse("Alice@Example.TEST", &j) == MDG_JID_OK);
    CHECK(j.has_localpart == 1);
    CHECK(j.has_resource == 0);
    CHECK_STR(j.localpart, "alice");
    CHECK_STR(j.domain, "example.test");
    CHECK_STR(j.resource, "");
    CHECK_STR(j.bare, "alice@example.test");
    CHECK_STR(j.full, "alice@example.test");

    CHECK(mdg_jid_parse("Example.TEST", &j) == MDG_JID_OK);
    CHECK(j.has_localpart == 0);
    CHECK(j.has_resource == 0);
    CHECK_STR(j.localpart, "");
    CHECK_STR(j.domain, "example.test");
    CHECK_STR(j.resource, "");
    CHECK_STR(j.bare, "example.test");
    CHECK_STR(j.full, "example.test");

    CHECK(mdg_jid_parse("Example.TEST.", &j) == MDG_JID_OK);
    CHECK_STR(j.domain, "example.test");
    CHECK_STR(j.bare, "example.test");

    /* A resource requires a localpart; domain-only cannot carry one. */
    CHECK(mdg_jid_parse("Example.TEST/Res", &j) == MDG_JID_MALFORMED);
    CHECK(j.has_resource == 0);
    CHECK_STR(j.bare, "");
}

static void test_resources(void)
{
    mdg_jid j;

    CHECK(mdg_jid_parse("user@example.test/My Resource", &j) == MDG_JID_OK);
    CHECK_STR(j.resource, "My Resource");
    CHECK_STR(j.full, "user@example.test/My Resource");

    /* Split at the first '/': later slashes belong to the resource. */
    CHECK(mdg_jid_parse("user@example.test/a/b", &j) == MDG_JID_OK);
    CHECK_STR(j.localpart, "user");
    CHECK_STR(j.domain, "example.test");
    CHECK_STR(j.resource, "a/b");
    CHECK_STR(j.bare, "user@example.test");
    CHECK_STR(j.full, "user@example.test/a/b");

    CHECK(mdg_jid_parse("user@example.test/", &j) == MDG_JID_MALFORMED);
    CHECK(mdg_jid_parse("user@example.test//", &j) == MDG_JID_OK);
    CHECK_STR(j.resource, "/");
    CHECK_STR(j.full, "user@example.test//");

    /* '@' after the first '/' is part of the resource, not a second bare @. */
    CHECK(mdg_jid_parse("user@example.test/a@b", &j) == MDG_JID_OK);
    CHECK_STR(j.bare, "user@example.test");
    CHECK_STR(j.resource, "a@b");

    /* OpaqueString NFC normalization applies to the resource. */
    CHECK(mdg_jid_parse("user@example.test/e\xcc\x81", &j) == MDG_JID_OK);
    CHECK_STR(j.resource, "\xc3\xa9");
    CHECK_STR(j.full, "user@example.test/\xc3\xa9");

    CHECK(mdg_jid_parse("/resource", &j) == MDG_JID_MALFORMED);
    CHECK(mdg_jid_parse("a/b@example.test", &j) == MDG_JID_MALFORMED);
}

static void test_malformed(void)
{
    static const char *const bad[] = {
        "a@b@c", "@d", "a@", "a@d/", "", "example.test/", "example.test/res",
        "user@bad..domain", "user@example.test/\xff", "us:er@example.test",
        "user\t@example.test", "user@-bad.test", "a@d/x\x07"
    };
    size_t i;
    mdg_jid j;

    for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        memset(&j, 0x5a, sizeof j);
        if (mdg_jid_parse(bad[i], &j) != MDG_JID_MALFORMED) {
            fprintf(stderr, "FAIL: expected malformed for \"%s\"\n", bad[i]);
            g_failures++;
        }
        CHECK(j.has_localpart == 0);
        CHECK(j.has_resource == 0);
        CHECK_STR(j.bare, "");
        CHECK_STR(j.full, "");
    }

    memset(&j, 0x5a, sizeof j);
    CHECK(mdg_jid_parse(NULL, &j) == MDG_JID_MALFORMED);
    CHECK_STR(j.bare, "");
    CHECK(mdg_jid_parse("user@example.test", NULL) == MDG_JID_MALFORMED);
}

static void test_oversize(void)
{
    char buf[4096];
    char out[32];
    mdg_jid j;
    size_t i;

    /* 1024-byte localpart is rejected by xi_jid_prepare (EINVAL). */
    for (i = 0; i < 1024; i++) {
        buf[i] = 'a';
    }
    memcpy(buf + 1024, "@example.test", sizeof "@example.test");
    CHECK(mdg_jid_parse(buf, &j) == MDG_JID_MALFORMED);
    CHECK_STR(j.bare, "");
    CHECK_STR(j.full, "");

    /* 1023-byte localpart is accepted. */
    buf[1023] = '\0';
    strcat(buf, "@example.test");
    CHECK(mdg_jid_parse(buf, &j) == MDG_JID_OK);
    CHECK(strlen(j.localpart) == 1023);
    CHECK_STR(j.domain, "example.test");

    /* Resource length boundaries: 1023 ok, 1024 too long. */
    strcpy(buf, "user@example.test/");
    for (i = 0; i < 1024; i++) {
        buf[strlen("user@example.test/") + i] = 'r';
    }
    buf[strlen("user@example.test/") + 1024] = '\0';
    CHECK(mdg_jid_parse(buf, &j) == MDG_JID_TOO_LONG);
    CHECK_STR(j.full, "");

    buf[strlen("user@example.test/") + 1023] = '\0';
    CHECK(mdg_jid_parse(buf, &j) == MDG_JID_OK);
    CHECK(strlen(j.resource) == 1023);
    CHECK(strlen(j.full) == strlen("user@example.test/") + 1023);

    /* Domain canonicalization maps buffer overflow to TOO_LONG. */
    CHECK(mdg_domain_canonical("example.test", out, 5) == MDG_JID_TOO_LONG);
    CHECK(out[0] == '\0');
    CHECK(mdg_domain_canonical("b\xc3\xbc" "cher.de", out, 8) ==
          MDG_JID_TOO_LONG);
    CHECK(mdg_domain_canonical("example.test", out, sizeof out) ==
          MDG_JID_OK);
    CHECK_STR(out, "example.test");
    CHECK(mdg_domain_canonical("B\xc3\x9c" "CHER.Example", out, sizeof out) ==
          MDG_JID_OK);
    CHECK_STR(out, "b\xc3\xbc" "cher.example");
    CHECK(mdg_domain_canonical("xn--bcher-kva.example", out, sizeof out) ==
          MDG_JID_OK);
    CHECK_STR(out, "b\xc3\xbc" "cher.example");
    CHECK(mdg_domain_canonical("Example.TEST.", out, sizeof out) ==
          MDG_JID_OK);
    CHECK_STR(out, "example.test");
    CHECK(mdg_domain_canonical("bad..domain", out, sizeof out) ==
          MDG_JID_MALFORMED);
    CHECK(out[0] == '\0');
    CHECK(mdg_domain_canonical("", out, sizeof out) == MDG_JID_MALFORMED);
    CHECK(mdg_domain_canonical(NULL, out, sizeof out) == MDG_JID_MALFORMED);
    CHECK(mdg_domain_canonical("example.test", NULL, sizeof out) ==
          MDG_JID_MALFORMED);

    /* Domain syntax errors are malformed, not too long. */
    for (i = 0; i < 64; i++) {
        buf[i] = 'a';
    }
    strcpy(buf + 64, ".example");
    CHECK(mdg_jid_parse(buf, &j) == MDG_JID_MALFORMED);
}

static void test_domain_equal(void)
{
    CHECK(mdg_domain_equal("Example.TEST", "example.test") == 1);
    CHECK(mdg_domain_equal("Example.TEST.", "example.test") == 1);
    CHECK(mdg_domain_equal("B\xc3\x9c" "CHER.Example",
                           "xn--bcher-kva.example") == 1);
    CHECK(mdg_domain_equal("b\xc3\xbc" "cher.example",
                           "b\xc3\xbc" "cher.example") == 1);
    CHECK(mdg_domain_equal("fa\xc3\x9f.de", "fass.de") == 0);
    CHECK(mdg_domain_equal("example.test", "other.test") == 0);
    CHECK(mdg_domain_equal("a_b.example", "example.test") == 0);
    CHECK(mdg_domain_equal("", "example.test") == 0);
    CHECK(mdg_domain_equal("example.test", "") == 0);
    CHECK(mdg_domain_equal(NULL, "example.test") == 0);
    CHECK(mdg_domain_equal("example.test", NULL) == 0);
    CHECK(mdg_domain_equal(NULL, NULL) == 0);
}

static void test_resource_prepare(void)
{
    char out[MDG_RESOURCE_MAX];
    char big[1100];
    size_t i;

    CHECK(mdg_resource_prepare("Res", out, sizeof out) == MDG_JID_OK);
    CHECK_STR(out, "Res");
    CHECK(mdg_resource_prepare("My Resource", out, sizeof out) == MDG_JID_OK);
    CHECK_STR(out, "My Resource");
    CHECK(mdg_resource_prepare("a/b", out, sizeof out) == MDG_JID_OK);
    CHECK_STR(out, "a/b");
    CHECK(mdg_resource_prepare("e\xcc\x81", out, sizeof out) == MDG_JID_OK);
    CHECK_STR(out, "\xc3\xa9");

    CHECK(mdg_resource_prepare("Res", out, 4) == MDG_JID_OK);
    CHECK_STR(out, "Res");
    CHECK(mdg_resource_prepare("Res", out, 3) == MDG_JID_TOO_LONG);
    CHECK(out[0] == '\0');
    CHECK(mdg_resource_prepare("Res", out, 0) == MDG_JID_TOO_LONG);

    CHECK(mdg_resource_prepare("", out, sizeof out) == MDG_JID_MALFORMED);
    CHECK(out[0] == '\0');
    CHECK(mdg_resource_prepare("\xff", out, sizeof out) == MDG_JID_MALFORMED);
    CHECK(mdg_resource_prepare("\x07", out, sizeof out) == MDG_JID_MALFORMED);
    CHECK(mdg_resource_prepare(NULL, out, sizeof out) == MDG_JID_MALFORMED);
    CHECK(mdg_resource_prepare("Res", NULL, sizeof out) == MDG_JID_MALFORMED);

    for (i = 0; i < 1023; i++) {
        big[i] = 'r';
    }
    big[1023] = '\0';
    CHECK(mdg_resource_prepare(big, out, sizeof out) == MDG_JID_OK);
    CHECK(strlen(out) == 1023);

    big[1023] = 'r';
    big[1024] = '\0';
    CHECK(mdg_resource_prepare(big, out, sizeof out) == MDG_JID_TOO_LONG);
    CHECK(out[0] == '\0');
}

int main(void)
{
    test_full_jid();
    test_bare_and_domain_only();
    test_resources();
    test_malformed();
    test_oversize();
    test_domain_equal();
    test_resource_prepare();

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("mdg_unit_jid: all checks passed\n");
    return 0;
}
