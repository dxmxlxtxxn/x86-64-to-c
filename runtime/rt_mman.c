/* Anonymous memory mappings for translated code (mmap / munmap / mprotect / madvise / mincore).
 *
 * Linux semantics that Unity's allocators rely on: mmap(PROT_NONE) reserves address space,
 * mprotect(RW) commits it (zero-filled), MAP_FIXED over an owned range and
 * madvise(MADV_DONTNEED) give fresh zero pages, munmap releases. File mappings are not
 * supported (ENODEV); callers fall back to read().
 *
 * Platform hooks (Horizon: reserve in the alias region, commit with svcMapPhysicalMemory;
 * tests: a bump window):
 *   uint64_t rt_vm_reserve(uint64_t len)                  0 on failure, 4 KB aligned
 *   int      rt_vm_protect(uint64_t a, uint64_t len, int prot)   0 ok
 *   void     rt_vm_release(uint64_t a, uint64_t len) */
#include <stdint.h>

uint64_t rt_vm_reserve(uint64_t len);
int rt_vm_protect(uint64_t a, uint64_t len, int prot);
void rt_vm_release(uint64_t a, uint64_t len);
int *rt_errno_location(void);

#define MAP_FAILED_ (~0ull)
#define PG 4096ull

static void zero(uint64_t a, uint64_t n) {
    volatile uint64_t *p = (volatile uint64_t *)(uintptr_t)a;
    for (uint64_t i = 0; i < n / 8; i++) p[i] = 0;
}
static uint64_t pgup(uint64_t n) { return (n + PG - 1) & ~(PG - 1); }

uint64_t rt_mmap(uint64_t addr, uint64_t len, int prot, int flags, int fd, long off) {
    (void)off;
    if (!len || (addr & (PG - 1))) { *rt_errno_location() = 22; return MAP_FAILED_; }     /* EINVAL */
    if (!(flags & 0x20) || fd != -1) { *rt_errno_location() = 19; return MAP_FAILED_; }  /* ENODEV: no files */
    len = pgup(len);
    if (flags & 0x10) {                       /* MAP_FIXED: replace part of a range we handed out */
        if (rt_vm_protect(addr, len, prot)) { *rt_errno_location() = 12; return MAP_FAILED_; }
        if (prot) zero(addr, len);
        return addr;
    }
    uint64_t a = rt_vm_reserve(len);
    if (!a) { *rt_errno_location() = 12; return MAP_FAILED_; }                           /* ENOMEM */
    if (prot && rt_vm_protect(a, len, prot)) { rt_vm_release(a, len); *rt_errno_location() = 12; return MAP_FAILED_; }
    return a;
}
int rt_munmap(uint64_t a, uint64_t len) {
    if (a & (PG - 1)) { *rt_errno_location() = 22; return -1; }
    rt_vm_release(a, pgup(len));
    return 0;
}
int rt_mprotect(uint64_t a, uint64_t len, int prot) {
    if (a & (PG - 1)) { *rt_errno_location() = 22; return -1; }
    if (rt_vm_protect(a, pgup(len), prot)) { *rt_errno_location() = 12; return -1; }
    return 0;
}
int rt_madvise(uint64_t a, uint64_t len, int advice) {
    if (a & (PG - 1)) { *rt_errno_location() = 22; return -1; }
    if (advice == 4) zero(a, pgup(len));      /* MADV_DONTNEED on private anonymous: zero pages */
    return 0;                                 /* other advice: hints only */
}
int rt_mincore(uint64_t a, uint64_t len, uint8_t *vec) {
    if (a & (PG - 1)) { *rt_errno_location() = 22; return -1; }
    for (uint64_t i = 0; i < pgup(len) / PG; i++) vec[i] = 1;    /* committed memory is resident */
    return 0;
}
