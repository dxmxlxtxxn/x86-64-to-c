/* cpuid for translated code: report a baseline x86-64 CPU (SSE/SSE2 only, no SSE3+/AVX), so
   code that dispatches on CPU features (Unity, codecs) takes the SSE2 paths the lifter supports. */
#include "../x86rt.h"

void rt_cpuid(X86 *c) {
    uint32_t leaf = (uint32_t)c->r[0], a = 0, b = 0, cx = 0, d = 0;
    if (leaf == 0) {                    /* max leaf 1, "GenuineIntel" */
        a = 1; b = 0x756e6547; d = 0x49656e69; cx = 0x6c65746e;
    } else if (leaf == 1) {             /* family 6; FPU TSC CX8 CMOV MMX FXSR SSE SSE2 */
        a = 0x000306a9;
        d = (1u << 0) | (1u << 4) | (1u << 8) | (1u << 15) | (1u << 23) | (1u << 24) | (1u << 25) | (1u << 26);
    } else if (leaf == 0x80000000u) {   /* extended: max 0x80000001 */
        a = 0x80000001u;
    } else if (leaf == 0x80000001u) {   /* LAHF/SAHF in long mode */
        cx = 1;
    }
    c->r[0] = a; c->r[3] = b; c->r[1] = cx; c->r[2] = d;   /* rax rbx rcx rdx */
}
