#include "mdg_log.h"
#include "xmpp_platform.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static mdg_log_level g_mdg_log_level = MDG_LOG_INFO;

static const char *mdg_level_name(mdg_log_level level)
{
    switch (level) {
    case MDG_LOG_ERROR:
        return "error";
    case MDG_LOG_WARN:
        return "warn";
    case MDG_LOG_INFO:
        return "info";
    case MDG_LOG_DEBUG:
        return "debug";
    }
    return "unknown";
}

void mdg_log_set_level(mdg_log_level level)
{
    g_mdg_log_level = level;
}

mdg_log_level mdg_log_get_level(void)
{
    return g_mdg_log_level;
}

int mdg_log_level_parse(const char *text, mdg_log_level *out)
{
    if (!text || !out) {
        return -1;
    }
    if (strcmp(text, "error") == 0) {
        *out = MDG_LOG_ERROR;
        return 0;
    }
    if (strcmp(text, "warn") == 0) {
        *out = MDG_LOG_WARN;
        return 0;
    }
    if (strcmp(text, "info") == 0) {
        *out = MDG_LOG_INFO;
        return 0;
    }
    if (strcmp(text, "debug") == 0) {
        *out = MDG_LOG_DEBUG;
        return 0;
    }
    return -1;
}

size_t mdg_log_format_timestamp(uint64_t epoch_ms, char *out, size_t cap)
{
    uint64_t secs;
    int64_t days;
    int64_t z;
    int64_t era;
    uint64_t doe;
    uint64_t yoe;
    int64_t year;
    uint64_t doy;
    uint64_t mp;
    uint64_t day;
    uint64_t month;
    uint64_t sod;
    unsigned hour;
    unsigned minute;
    unsigned second;
    unsigned millis;
    char buf[32];
    int n;

    if (!out || cap < 25) {
        return 0;
    }

    secs = epoch_ms / 1000u;
    millis = (unsigned)(epoch_ms % 1000u);
    sod = secs % 86400u;
    days = (int64_t)(secs / 86400u);
    hour = (unsigned)(sod / 3600u);
    minute = (unsigned)((sod % 3600u) / 60u);
    second = (unsigned)(sod % 60u);

    /* Days since 1970-01-01 to proleptic Gregorian civil date. */
    z = days + 719468;
    era = (z >= 0 ? z : z - 146096) / 146097;
    doe = (uint64_t)(z - era * 146097);
    yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
    year = (int64_t)yoe + era * 400;
    doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
    mp = (5u * doy + 2u) / 153u;
    day = doy - (153u * mp + 2u) / 5u + 1u;
    month = mp < 10u ? mp + 3u : mp - 9u;
    if (month <= 2u) {
        year += 1;
    }

    if (year < 0 || year > 9999) {
        return 0;
    }

    n = snprintf(buf, sizeof buf, "%04lld-%02llu-%02lluT%02u:%02u:%02u.%03uZ",
                 (long long)year, (unsigned long long)month,
                 (unsigned long long)day, hour, minute, second, millis);
    if (n != 24) {
        return 0;
    }
    memcpy(out, buf, 25);
    return 24;
}

#if defined(__GNUC__) || defined(__clang__)
static void mdg_log_v(mdg_log_level level, const char *component,
                      const char *fmt, va_list ap)
    __attribute__((format(printf, 3, 0)));
#endif

static void mdg_log_v(mdg_log_level level, const char *component,
                      const char *fmt, va_list ap)
{
    char ts[32];
    char stack_msg[1024];
    char *heap_msg = NULL;
    const char *msg = stack_msg;
    va_list ap2;
    int n;

    if (mdg_log_format_timestamp(xp_wall_ms(), ts, sizeof ts) == 0) {
        memcpy(ts, "1970-01-01T00:00:00.000Z", 25);
    }
    if (!component) {
        component = "";
    }
    if (!fmt) {
        fmt = "";
    }

    va_copy(ap2, ap);
    n = vsnprintf(stack_msg, sizeof stack_msg, fmt, ap);
    if (n >= (int)sizeof stack_msg) {
        heap_msg = (char *)malloc((size_t)n + 1);
        if (heap_msg) {
            vsnprintf(heap_msg, (size_t)n + 1, fmt, ap2);
            msg = heap_msg;
        }
    }
    va_end(ap2);
    if (n < 0) {
        stack_msg[0] = '\0';
        msg = stack_msg;
    }

    fprintf(stdout, "%s %s %s: %s\n", ts, mdg_level_name(level), component, msg);
    fflush(stdout);
    free(heap_msg);
}

void mdg_log(mdg_log_level level, const char *component, const char *fmt, ...)
{
    va_list ap;

    if (level < MDG_LOG_ERROR || level > MDG_LOG_DEBUG) {
        return;
    }
    if (level > mdg_log_get_level()) {
        return;
    }
    va_start(ap, fmt);
    mdg_log_v(level, component, fmt, ap);
    va_end(ap);
}
