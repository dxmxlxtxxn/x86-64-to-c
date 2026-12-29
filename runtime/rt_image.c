/* Loader for the packed data side of the x86 image (see imgpack.py for the format).
 *
 * rt_image_load() copies the segments to `mem` (IMG = mem), applies relocations and resolves
 * imports through a callback; rt_image_run_init() runs DT_INIT and the init_array
 * constructors as guest code. Plain C over memory: no libnx, testable in an emulator. */
#include <stdint.h>
#include <string.h>
#include "../x86rt.h"
#include "rt_image.h"

extern uint64_t rt_eh_frame_hdr;

static uint64_t rd64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }
static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }

int rt_image_load(const void *packp, uint64_t len, void *mem, uint64_t memsz,
                  rt_resolve_fn resolve, void *ud, RtImage *im) {
    const uint8_t *pk = packp, *p;
    if (len < 8 + 8 * 14 || memcmp(pk, "NXIMG001", 8)) return -1;
    uint64_t h[14];
    for (int i = 0; i < 14; i++) h[i] = rd64(pk + 8 + 8 * i);
    memset(im, 0, sizeof *im);
    im->span = h[0];
    uint64_t nseg = h[1], nrel = h[2], nimp = h[3], nnames = h[4];
    im->init = h[5]; im->init_array = h[6]; im->init_count = h[7]; im->fini = h[8];
    im->eh_frame_hdr = h[9]; im->tls_size = h[10]; im->tls_align = h[11];
    im->tls_init_vaddr = h[12]; im->tls_init_size = h[13];
    if (im->span > memsz) return -2;
    p = pk + 8 + 8 * 14;
    const uint8_t *seg = p;
    p += 24 * nseg;
    const uint8_t *rel = p;
    p += 4 * nrel; p += (-(4 * nrel)) & 7;
    const uint8_t *imp = p;
    p += 16 * nimp;
    const char *names = (const char *)p;
    if ((uint64_t)(p + nnames - pk) > len) return -3;

    uint8_t *m = mem;
    memset(m, 0, im->span);
    for (uint64_t i = 0; i < nseg; i++) {
        uint64_t va = rd64(seg + 24 * i), n = rd64(seg + 24 * i + 8), off = rd64(seg + 24 * i + 16);
        if (va + n > im->span || off + n > len) return -4;
        memcpy(m + va, pk + off, n);
    }
    IMG = (uint64_t)(uintptr_t)m;
    for (uint64_t i = 0; i < nrel; i++) {
        uint32_t off = rd32(rel + 4 * i);
        if (off + 8 > im->span) return -5;
        M64(IMG + off) += IMG;
    }
    /* import names in index order */
    const char *nm[1024]; uint64_t k = 0;
    for (const char *s = names; s < names + nnames && *s && k < 1024; s += strlen(s) + 1) nm[k++] = s;
    for (uint64_t i = 0; i < nimp; i++) {
        uint32_t off = rd32(imp + 16 * i), idx = rd32(imp + 16 * i + 4);
        int64_t add = (int64_t)rd64(imp + 16 * i + 8);
        if (idx >= k || off + 8 > im->span) return -6;
        uint64_t a = resolve(ud, idx, nm[idx]);
        M64(IMG + off) = a ? a + (uint64_t)add : 0;
    }
    rt_eh_frame_hdr = IMG + im->eh_frame_hdr;
    return 0;
}

/* DT_INIT, then init_array in order (as ld.so does). The caller sets up c: guest stack in
   c->r[4], fs, mxcsr. */
void rt_image_run_init(X86 *c, const RtImage *im) {
    if (im->init) guest_call(c, IMG + im->init);
    for (uint64_t i = 0; i < im->init_count; i++) {
        uint64_t fn = M64(IMG + im->init_array + 8 * i);
        if (fn && fn != ~0ull) guest_call(c, fn);
    }
}
