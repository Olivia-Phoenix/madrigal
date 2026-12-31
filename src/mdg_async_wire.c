#include "mdg_async_wire.h"

#include <string.h>

static int aw_reserve(mdg_aw_writer *w, size_t n)
{
    if (!w) {
        return 0;
    }
    if (w->overflow || !w->buf) {
        w->overflow = 1;
        return 0;
    }
    if (w->len > w->cap || n > w->cap - w->len) {
        w->overflow = 1;
        return 0;
    }
    return 1;
}

void mdg_aw_writer_init(mdg_aw_writer *w, void *buf, size_t cap)
{
    if (!w) {
        return;
    }
    w->buf = (unsigned char *)buf;
    w->cap = cap;
    w->len = 0;
    w->overflow = (buf == NULL && cap > 0) ? 1 : 0;
}

int mdg_aw_put_u32(mdg_aw_writer *w, uint32_t v)
{
    if (!aw_reserve(w, 4u)) {
        return -1;
    }
    w->buf[w->len + 0] = (unsigned char)(v & 0xffu);
    w->buf[w->len + 1] = (unsigned char)((v >> 8) & 0xffu);
    w->buf[w->len + 2] = (unsigned char)((v >> 16) & 0xffu);
    w->buf[w->len + 3] = (unsigned char)((v >> 24) & 0xffu);
    w->len += 4u;
    return 0;
}

int mdg_aw_put_u64(mdg_aw_writer *w, uint64_t v)
{
    if (!aw_reserve(w, 8u)) {
        return -1;
    }
    for (size_t i = 0; i < 8u; i++) {
        w->buf[w->len + i] = (unsigned char)((v >> (8u * i)) & 0xffu);
    }
    w->len += 8u;
    return 0;
}

int mdg_aw_put_bytes(mdg_aw_writer *w, const void *data, size_t len)
{
    if (!w) {
        return -1;
    }
    if (w->overflow) {
        return -1;
    }
    if (len > (size_t)UINT32_MAX || (len > 0 && !data) ||
        len > SIZE_MAX - 4u) {
        w->overflow = 1;
        return -1;
    }
    if (!aw_reserve(w, 4u + len)) {
        return -1;
    }
    if (mdg_aw_put_u32(w, (uint32_t)len) != 0) {
        return -1;
    }
    if (len > 0) {
        memcpy(w->buf + w->len, data, len);
        w->len += len;
    }
    return 0;
}

int mdg_aw_put_str(mdg_aw_writer *w, const char *s)
{
    if (!w || !s) {
        if (w) {
            w->overflow = 1;
        }
        return -1;
    }
    return mdg_aw_put_bytes(w, s, strlen(s));
}

size_t mdg_aw_writer_len(const mdg_aw_writer *w)
{
    return w ? w->len : 0;
}

int mdg_aw_writer_overflow(const mdg_aw_writer *w)
{
    return w ? w->overflow : 1;
}

void mdg_aw_reader_init(mdg_aw_reader *r, const void *buf, size_t len)
{
    if (!r) {
        return;
    }
    r->buf = (const unsigned char *)buf;
    r->len = len;
    r->pos = 0;
    r->error = (buf == NULL && len > 0) ? 1 : 0;
}

static int aw_have(const mdg_aw_reader *r, size_t pos, size_t n)
{
    return r && !r->error && pos <= r->len && n <= r->len - pos;
}

int mdg_aw_get_u32(mdg_aw_reader *r, uint32_t *out)
{
    uint32_t v;

    if (!r || !out || r->error || !aw_have(r, r->pos, 4u)) {
        if (r) {
            r->error = 1;
        }
        if (out) {
            *out = 0;
        }
        return -1;
    }
    v = (uint32_t)r->buf[r->pos + 0] |
        ((uint32_t)r->buf[r->pos + 1] << 8) |
        ((uint32_t)r->buf[r->pos + 2] << 16) |
        ((uint32_t)r->buf[r->pos + 3] << 24);
    r->pos += 4u;
    *out = v;
    return 0;
}

int mdg_aw_get_u64(mdg_aw_reader *r, uint64_t *out)
{
    uint64_t v = 0;

    if (!r || !out || r->error || !aw_have(r, r->pos, 8u)) {
        if (r) {
            r->error = 1;
        }
        if (out) {
            *out = 0;
        }
        return -1;
    }
    for (size_t i = 0; i < 8u; i++) {
        v |= (uint64_t)r->buf[r->pos + i] << (8u * i);
    }
    r->pos += 8u;
    *out = v;
    return 0;
}

int mdg_aw_get_str(mdg_aw_reader *r, char *out, size_t out_cap)
{
    uint32_t len;
    size_t pos;

    if (!r || !out || out_cap == 0 || r->error) {
        if (r) {
            r->error = 1;
        }
        return -1;
    }
    pos = r->pos;
    if (!aw_have(r, pos, 4u)) {
        r->error = 1;
        return -1;
    }
    len = (uint32_t)r->buf[pos + 0] |
          ((uint32_t)r->buf[pos + 1] << 8) |
          ((uint32_t)r->buf[pos + 2] << 16) |
          ((uint32_t)r->buf[pos + 3] << 24);
    pos += 4u;
    if ((size_t)len >= out_cap || !aw_have(r, pos, (size_t)len)) {
        r->error = 1;
        return -1;
    }
    if ((size_t)len > 0) {
        if (memchr(r->buf + pos, '\0', (size_t)len) != NULL) {
            r->error = 1;
            return -1;
        }
        memcpy(out, r->buf + pos, (size_t)len);
    }
    out[len] = '\0';
    r->pos = pos + (size_t)len;
    return 0;
}

int mdg_aw_get_bytes(mdg_aw_reader *r, void *out, size_t out_cap,
                     size_t *out_len)
{
    uint32_t len;
    size_t pos;

    if (out_len)
        *out_len = 0;
    if (!r || r->error) {
        if (r)
            r->error = 1;
        return -1;
    }
    pos = r->pos;
    if (!aw_have(r, pos, 4u)) {
        r->error = 1;
        return -1;
    }
    len = (uint32_t)r->buf[pos + 0] |
          ((uint32_t)r->buf[pos + 1] << 8) |
          ((uint32_t)r->buf[pos + 2] << 16) |
          ((uint32_t)r->buf[pos + 3] << 24);
    pos += 4u;
    if ((size_t)len > out_cap || ((size_t)len > 0 && !out) ||
        !aw_have(r, pos, (size_t)len)) {
        r->error = 1;
        return -1;
    }
    if (len > 0)
        memcpy(out, r->buf + pos, (size_t)len);
    r->pos = pos + (size_t)len;
    if (out_len)
        *out_len = (size_t)len;
    return 0;
}

int mdg_aw_reader_done(const mdg_aw_reader *r)
{
    return r && !r->error && r->pos == r->len;
}

int mdg_aw_reader_error(const mdg_aw_reader *r)
{
    return r ? r->error : 1;
}
