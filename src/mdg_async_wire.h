#ifndef MDG_ASYNC_WIRE_H
#define MDG_ASYNC_WIRE_H

#include <stddef.h>
#include <stdint.h>

/*
 * Bounded wire pack/unpack primitives for async request/response payloads.
 * Fixed little-endian integers plus length-prefixed strings/bytes (u32 length
 * prefix). Every put/get returns 0 on success and nonzero on overflow or
 * truncation; a failed put leaves the writer length unchanged and marks the
 * writer overflowed, and readers never read past their length.
 */

typedef struct mdg_aw_writer {
    unsigned char *buf;
    size_t cap;
    size_t len;
    int overflow;
} mdg_aw_writer;

typedef struct mdg_aw_reader {
    const unsigned char *buf;
    size_t len;
    size_t pos;
    int error;
} mdg_aw_reader;

void mdg_aw_writer_init(mdg_aw_writer *w, void *buf, size_t cap);
int mdg_aw_put_u32(mdg_aw_writer *w, uint32_t v);
int mdg_aw_put_u64(mdg_aw_writer *w, uint64_t v);
int mdg_aw_put_str(mdg_aw_writer *w, const char *s);
int mdg_aw_put_bytes(mdg_aw_writer *w, const void *data, size_t len);
size_t mdg_aw_writer_len(const mdg_aw_writer *w);
int mdg_aw_writer_overflow(const mdg_aw_writer *w);

void mdg_aw_reader_init(mdg_aw_reader *r, const void *buf, size_t len);
int mdg_aw_get_u32(mdg_aw_reader *r, uint32_t *out);
int mdg_aw_get_u64(mdg_aw_reader *r, uint64_t *out);
/* Reads a length-prefixed string; out_cap must hold len+1 including NUL.
 * Embedded NUL bytes in the encoded string are rejected. */
int mdg_aw_get_str(mdg_aw_reader *r, char *out, size_t out_cap);
/* Reads a length-prefixed byte string; fails if len > out_cap or out == NULL
 * for nonzero len. *out_len receives the decoded byte count when out_len is
 * non-NULL (set to 0 on entry/error). */
int mdg_aw_get_bytes(mdg_aw_reader *r, void *out, size_t out_cap,
                     size_t *out_len);
int mdg_aw_reader_done(const mdg_aw_reader *r);
int mdg_aw_reader_error(const mdg_aw_reader *r);

#endif
