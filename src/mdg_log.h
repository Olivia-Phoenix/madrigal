#ifndef MDG_LOG_H
#define MDG_LOG_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    MDG_LOG_ERROR = 0,
    MDG_LOG_WARN,
    MDG_LOG_INFO,
    MDG_LOG_DEBUG
} mdg_log_level;

void mdg_log_set_level(mdg_log_level level);
mdg_log_level mdg_log_get_level(void);

/* 0 on success, -1 when text is NULL or not one of the lowercase level
 * names ("error", "warn", "info", "debug"). */
int mdg_log_level_parse(const char *text, mdg_log_level *out);

/* Writes one line to stdout and flushes it:
 * "YYYY-MM-DDTHH:MM:SS.mmmZ <level> <component>: <message>\n"
 * Lines above the configured level are discarded. */
void mdg_log(mdg_log_level level, const char *component, const char *fmt, ...);

/* Formats epoch milliseconds as "YYYY-MM-DDTHH:MM:SS.mmmZ" (24 characters
 * plus NUL). Returns the number of characters written (24), or 0 when out is
 * NULL, cap is too small (needs at least 25 bytes), or the year is outside
 * 0..9999. */
size_t mdg_log_format_timestamp(uint64_t epoch_ms, char *out, size_t cap);

#endif
