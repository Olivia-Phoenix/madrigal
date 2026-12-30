#include "regionq.h"

int main(void)
{
    rq_arena *a;
    rq_shared *s;
    void *p;

    if (rq_global_init() != 0) {
        return 1;
    }
    a = rq_arena_new(256);
    if (a == NULL) {
        rq_global_cleanup();
        return 2;
    }
    p = rq_alloc(a, 32, 8);
    if (p == NULL) {
        rq_arena_destroy(a);
        rq_global_cleanup();
        return 3;
    }
    s = rq_shared_new(a);
    if (s == NULL) {
        rq_arena_destroy(a);
        rq_global_cleanup();
        return 4;
    }
    rq_shared_retain(s);
    rq_shared_release(s);
    rq_shared_release(s);
    rq_global_cleanup();
    return 0;
}
