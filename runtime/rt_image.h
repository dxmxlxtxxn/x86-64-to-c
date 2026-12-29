#pragma once
#include <stdint.h>
#include "../x86rt.h"

typedef struct {
    uint64_t span, init, init_array, init_count, fini, eh_frame_hdr;
    uint64_t tls_size, tls_align, tls_init_vaddr, tls_init_size;
} RtImage;

/* Address for import `idx` (named `name`): a callable slot for functions, storage for data
   symbols (stdin/stdout/stderr); 0 leaves the pointer NULL. */
typedef uint64_t (*rt_resolve_fn)(void *ud, unsigned idx, const char *name);

int rt_image_load(const void *pack, uint64_t len, void *mem, uint64_t memsz,
                  rt_resolve_fn resolve, void *ud, RtImage *im);
void rt_image_run_init(X86 *c, const RtImage *im);
