/* Runtime support for lifted x86-64 code. Guest addresses are host addresses. */
#pragma once
#include <stdint.h>

typedef union {
    uint64_t q[2];
    uint32_t d[4];
    float    f[4];
    double   g[2];
    uint8_t  b[16];
} xmm_t;

typedef struct X86 {
    uint64_t r[16];          /* rax rcx rdx rbx rsp rbp rsi rdi r8..r15 */
    xmm_t    x[16];
    uint64_t fs;             /* FS base (thread control block: stack canary at fs:0x28) */
    /* C++ exception unwinding in progress: every lifted call site returns at once
       until the frame whose rsp == unw_sp, which reloads c->r and jumps to unw_ip. */
    uint64_t unw, unw_sp, unw_ip;
    uint32_t mxcsr;          /* 0x1f80 at thread start */
} X86;

/* Unaligned, alias-anything guest memory access. Packed structs (not aligned(1)
   typedefs) so the value has a plain integer type: GCC 16 ICEs in
   aarch64_function_arg_alignment when an under-aligned typedef reaches a call. */
typedef struct __attribute__((packed, may_alias)) { uint8_t  v; } p8_t;
typedef struct __attribute__((packed, may_alias)) { uint16_t v; } p16_t;
typedef struct __attribute__((packed, may_alias)) { uint32_t v; } p32_t;
typedef struct __attribute__((packed, may_alias)) { uint64_t v; } p64_t;
#define M8(a)  (((p8_t  *)(uintptr_t)(a))->v)
#define M16(a) (((p16_t *)(uintptr_t)(a))->v)
#define M32(a) (((p32_t *)(uintptr_t)(a))->v)
#define M64(a) (((p64_t *)(uintptr_t)(a))->v)

#define TRAP() __builtin_trap()

/* lock cmpxchg16b: inline LL/SC (the A57 has no LSE CASP; GCC would call libatomic). */
static inline int cas128(uint64_t a, uint64_t *lo, uint64_t *hi, uint64_t nlo, uint64_t nhi) {
    uint64_t olo, ohi; uint32_t fail;
    __asm__ __volatile__(
        "1: ldaxp %0, %1, [%3]\n"
        "   cmp %0, %4\n"
        "   ccmp %1, %5, #0, eq\n"
        "   b.ne 2f\n"
        "   stlxp %w2, %6, %7, [%3]\n"
        "   cbnz %w2, 1b\n"
        "   b 3f\n"
        "2: stlxp %w2, %0, %1, [%3]\n"   /* write back what we read: x86 always writes */
        "   cbnz %w2, 1b\n"
        "   mov %w2, #1\n"
        "3:\n"
        : "=&r"(olo), "=&r"(ohi), "=&r"(fail)
        : "r"((uintptr_t)a), "r"(*lo), "r"(*hi), "r"(nlo), "r"(nhi)
        : "cc", "memory");
    int ok = olo == *lo && ohi == *hi;
    *lo = olo; *hi = ohi;
    return ok;
}

/* Provided by the runtime / generated image */
extern uint64_t IMG;                          /* guest address = IMG + original vaddr */
void dispatch(X86 *c, uint64_t target);       /* indirect call/jump to a guest address */
void rt_cpuid(X86 *c);                        /* cpuid: eax/ecx in, eax/ebx/ecx/edx out (baseline SSE2 CPU) */

/* Call a guest function from host code (callbacks such as pthread_once init routines).
   Mirrors the x86 stub `sub rsp,8; call fn; add rsp,8` so the guest stack sees the same bytes. */
#ifndef GUEST_CB_RET
#define GUEST_CB_RET 0
#endif
static inline void guest_call(X86 *c, uint64_t fn) {
    c->r[4] -= 16;
    M64(c->r[4]) = GUEST_CB_RET;
    dispatch(c, fn);          /* the callee's ret pops the return address */
    c->r[4] += 8;
}
