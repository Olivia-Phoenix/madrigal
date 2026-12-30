#ifndef MDG_OUT_H
#define MDG_OUT_H

#include "mdg_conn.h"
#include "stanza_generator.h"

#include <stddef.h>
#include <stdint.h>

struct rq_arena;
struct rq_shared;

/* One server handler output: the opaque target connection token (never
 * dereferenced by the state/handler layer; the transport delivery sink owns
 * the token -> connection mapping) and a stanza tree owned by the list (heap
 * mode) or by the arena/shared backing the list (arena/shared modes). */
typedef struct {
    mdg_conn_token conn;
    sg_node *stanza;
} mdg_out_item;

typedef enum {
    MDG_OUT_HEAP = 0,
    MDG_OUT_ARENA,
    MDG_OUT_SHARED
} mdg_out_mode;

typedef struct {
    mdg_out_item *items;
    size_t count;
    size_t cap;
    struct rq_arena *arena;   /* arena mode */
    struct rq_shared *shared; /* shared frozen mode */
    mdg_out_mode mode;
    uintptr_t own_lo;         /* arena/shared stanza ownership range */
    uintptr_t own_hi;
} mdg_out;

/* Initializes an empty heap-mode list for arena ownership. The arena must be
 * fresh (rq_used == 0) so its base and capacity can be captured; returned
 * stanzas must be built from that arena. Returns 0, or -1 (list unchanged) on
 * NULL/invalid arguments or a non-empty/non-heap list. */
int mdg_out_init_arena(mdg_out *out, struct rq_arena *arena);

/* Initializes an empty heap-mode list for shared frozen ownership, retaining
 * shared until mdg_out_free. rq_shared_root(shared) must point to the base
 * allocation of the frozen arena (the first node built in it). Returns 0, or
 * -1 (list unchanged) on NULL/invalid arguments or a non-empty/non-heap
 * list. */
int mdg_out_init_shared(mdg_out *out, struct rq_shared *shared);

/* Appends stanza for conn to out. Returns 0 on success. On failure (-1, NULL
 * out, ownership-mode mismatch, stanza outside the list's arena/shared range,
 * or allocation failure) the list is unchanged and stanza stays caller-owned
 * (in arena/shared mode the arena/shared reference stays with the caller until
 * the list is freed). In heap mode stanzas are freed by mdg_out_free; in
 * arena/shared mode mdg_out_free destroys/releases the backing store instead.
 */
int mdg_out_add(mdg_out *out, mdg_conn_token conn, sg_node *stanza);

/* Frees a heap-mode list and every stanza (with mdg_sg_free); in arena mode
 * destroys the arena; in shared mode releases the shared reference. Resets
 * out to zeroed heap mode. Safe with NULL. */
void mdg_out_free(mdg_out *out);

#endif
