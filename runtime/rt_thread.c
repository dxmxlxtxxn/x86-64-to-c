/* POSIX threads for translated code, built on one futex-style primitive (wait while a word holds
 * a value / wake waiters), as glibc's nptl is. Every guest-visible object keeps glibc's size and
 * its all-zero static initializer:
 *   pthread_mutex_t (40): u32 lock (0 free, 1 locked, 2 locked + waiters), u32 count, u32 owner tid,
 *                         u32 pad, u32 kind (0 normal, 1 recursive, 2 errorcheck, 3 adaptive)
 *   pthread_cond_t  (48): u32 seq
 *   sem_t           (32): u32 value
 *   pthread_attr_t  (56): u64 stacksize (0 = default), u32 detached
 *   pthread_once_t   (4): 0 not run, 1 running, 2 done
 *   pthread_t           : address of the thread descriptor (guest heap, main: platform area)
 * Descriptor (0x480): +0 self, +8 u32 tid, +0xc u32 state (futex: 0 running, 1 exited),
 *   +0x10 retval, +0x18 fn, +0x20 arg, +0x28 fs (TCB), +0x30 tls block, +0x38 u32 detached,
 *   +0x40 stack, +0x48 stack size, +0x50 errno, +0x80 keys[128].
 *
 * Platform hooks (Switch: libnx threads + svcWaitForAddress/svcSignalToAddress; tests: a
 * deterministic green-thread scheduler):
 *   int  rt_plat_thread_start(void (*entry)(uint64_t), uint64_t arg)   0 ok
 *   int  rt_plat_futex_wait(volatile uint32_t *a, uint32_t v, int timed) 0 woken, 11 value changed, 110 timeout
 *   int  rt_plat_futex_wake(volatile uint32_t *a, int n)                woken count (n < 0: all)
 *   void rt_plat_yield(void)
 *   uint64_t *rt_plat_slot(void)       per-thread word: the current descriptor
 *   uint8_t *rt_main_desc_area(void)   0x480 bytes, guest-visible */
#include "../x86rt.h"

int rt_plat_thread_start(void (*entry)(uint64_t), uint64_t arg);
int rt_plat_futex_wait(volatile uint32_t *a, uint32_t v, int timed);
int rt_plat_futex_wake(volatile uint32_t *a, int n);
void rt_plat_yield(void);
uint64_t *rt_plat_slot(void);
uint8_t *rt_main_desc_area(void);
void *rt_malloc(long n);
uint64_t rt_mmap(uint64_t addr, uint64_t len, int prot, int flags, int fd, long off);
void dispatch(X86 *c, uint64_t t);

#ifndef RT_THREAD_RET
#define RT_THREAD_RET 0ull            /* return address pushed under a thread's start routine */
#endif
#define D64(d, o) (*(volatile uint64_t *)(uintptr_t)((d) + (o)))
#define D32(d, o) (*(volatile uint32_t *)(uintptr_t)((d) + (o)))
#define W(p) (*(volatile uint32_t *)(p))

static uint64_t main_fs, main_tls, tls_size = 64;
static uint32_t next_tid = 2;

/* called once at startup with the main thread's TCB, TLS block and the image's TLS size */
static uint64_t cur(void);
void rt_thread_init(uint64_t fs, uint64_t tls, uint64_t tsize) { main_fs = fs; main_tls = tls; if (tsize) tls_size = tsize; cur(); }

static uint64_t cur(void) {
    uint64_t *s = rt_plat_slot();
    if (!*s) {
        uint64_t d = (uint64_t)(uintptr_t)rt_main_desc_area();
        {
            for (int i = 0; i < 0x480; i += 8) D64(d, i) = 0;
            D64(d, 0) = d; D32(d, 8) = 1; D64(d, 0x28) = main_fs; D64(d, 0x30) = main_tls;
        }
        *s = d;
    }
    return *s;
}
int *rt_errno_location(void) { return (int *)(uintptr_t)(cur() + 0x50); }
static uint32_t tid(void) { return D32(cur(), 8); }

/* ---- threads ---- */
static X86 thr_ctx[64];
static void thread_entry(uint64_t d) {
    X86 *c = &thr_ctx[D32(d, 8) - 2];
    *rt_plat_slot() = d;
    for (int i = 0; i < 16; i++) c->r[i] = 0;
    for (int i = 0; i < 16; i++) { c->x[i].q[0] = 0; c->x[i].q[1] = 0; }
    c->fs = D64(d, 0x28); c->unw = c->unw_sp = c->unw_ip = 0; c->mxcsr = 0x1f80;
    c->r[7] = D64(d, 0x20);
    c->r[4] = D64(d, 0x40) + D64(d, 0x48) - 16;
    M64(c->r[4]) = RT_THREAD_RET;
    dispatch(c, D64(d, 0x18));
    D64(d, 0x10) = c->r[0];
    D32(d, 0xc) = 1;
    rt_plat_futex_wake((volatile uint32_t *)(uintptr_t)(d + 0xc), -1);
}
int rt_pthread_create(uint64_t *thr, const uint8_t *attr, uint64_t fn, uint64_t arg) {
    if (next_tid - 2 >= 64) return 11;                         /* EAGAIN */
    uint64_t ss = attr && *(const uint64_t *)attr ? *(const uint64_t *)attr : 8ull << 20;
    ss = (ss + 4095) & ~4095ull;
    uint64_t stk = rt_mmap(0, ss, 3, 0x22, -1, 0);
    if (stk == ~0ull) return 11;
    uint64_t d = (uint64_t)(uintptr_t)rt_malloc(0x480);
    uint64_t fs = (uint64_t)(uintptr_t)rt_malloc(0x100);
    uint64_t tls = (uint64_t)(uintptr_t)rt_malloc((long)tls_size);
    for (int i = 0; i < 0x480; i += 8) D64(d, i) = 0;
    for (int i = 0; i < 0x100; i += 8) D64(fs, i) = 0;
    for (uint64_t i = 0; i < tls_size; i++) *(volatile uint8_t *)(uintptr_t)(tls + i) = 0;
    D64(fs, 0) = fs; D64(fs, 0x10) = d; D64(fs, 0x28) = D64(D64(cur(), 0x28), 0x28);   /* same canary */
    D64(d, 0) = d; D32(d, 8) = next_tid++; D64(d, 0x18) = fn; D64(d, 0x20) = arg;
    D64(d, 0x28) = fs; D64(d, 0x30) = tls; D32(d, 0x38) = attr ? *(const uint32_t *)(attr + 8) : 0;
    D64(d, 0x40) = stk; D64(d, 0x48) = ss;
    *thr = d;
    return rt_plat_thread_start(thread_entry, d) ? 11 : 0;
}
int rt_pthread_join(uint64_t d, uint64_t *ret) {
    while (D32(d, 0xc) == 0) rt_plat_futex_wait((volatile uint32_t *)(uintptr_t)(d + 0xc), 0, 0);
    if (ret) *ret = D64(d, 0x10);
    return 0;
}
int rt_pthread_detach(uint64_t d) { D32(d, 0x38) = 1; return 0; }
uint64_t rt_pthread_self(void) { return cur(); }
void *rt_tls_get_addr(const uint64_t *ti) { return (void *)(uintptr_t)(D64(cur(), 0x30) + (ti[1] & 0xffff)); }

/* ---- attributes / misc ---- */
int rt_pthread_attr_init(uint8_t *a) { for (int i = 0; i < 56; i++) a[i] = 0; return 0; }
int rt_pthread_attr_destroy(uint8_t *a) { (void)a; return 0; }
int rt_pthread_attr_setstacksize(uint8_t *a, uint64_t s) { if (s < 16384) return 22; *(uint64_t *)a = s; return 0; }
int rt_pthread_attr_setdetachstate(uint8_t *a, int s) { if ((unsigned)s > 1) return 22; *(uint32_t *)(a + 8) = (uint32_t)s; return 0; }
int rt_pthread_attr_ignore(uint8_t *a, uint64_t v) { (void)a; (void)v; return 0; }  /* sched policy/param */
int rt_pthread_setname_np(uint64_t t, const char *n) { (void)t; (void)n; return 0; }
int rt_pthread_sigmask(int how, const void *set, uint8_t *old) { (void)how; (void)set; if (old) for (int i = 0; i < 128; i++) old[i] = 0; return 0; }
int rt_pthread_setcanceltype(int t, int *old) { (void)t; if (old) *old = 0; return 0; }
int rt_sched_yield(void) { rt_plat_yield(); return 0; }
int rt_nanosleep(const void *req, void *rem) { (void)req; if (rem) for (int i = 0; i < 16; i++) ((uint8_t *)rem)[i] = 0; rt_plat_yield(); return 0; }
int rt_usleep(unsigned us) { (void)us; rt_plat_yield(); return 0; }

/* ---- keys (per-thread values in the descriptor) ---- */
static uint32_t nkeys;
int rt_pthread_key_create(uint32_t *k, uint64_t dtor) { (void)dtor; if (nkeys >= 128) return 11; *k = nkeys++; return 0; }
int rt_pthread_key_delete(uint32_t k) { (void)k; return 0; }
uint64_t rt_pthread_getspecific(uint32_t k) { return k < 128 ? D64(cur(), 0x80 + 8 * k) : 0; }
int rt_pthread_setspecific(uint32_t k, uint64_t v) { if (k >= 128) return 22; D64(cur(), 0x80 + 8 * k) = v; return 0; }

/* ---- mutex ---- */
int rt_pthread_mutexattr_init(uint32_t *a) { *a = 0; return 0; }
int rt_pthread_mutexattr_destroy(uint32_t *a) { (void)a; return 0; }
int rt_pthread_mutexattr_settype(uint32_t *a, int t) { if ((unsigned)t > 3) return 22; *a = (uint32_t)t; return 0; }
int rt_pthread_mutexattr_setprotocol(uint32_t *a, int p) { (void)a; (void)p; return 0; }
int rt_pthread_mutex_init(uint8_t *m, const uint32_t *a) {
    for (int i = 0; i < 40; i++) m[i] = 0;
    W(m + 16) = a ? *a : 0;
    return 0;
}
int rt_pthread_mutex_destroy(uint8_t *m) { (void)m; return 0; }
int rt_pthread_mutex_lock(uint8_t *m) {
    uint32_t me = tid(), kind = W(m + 16);
    if (W(m + 8) == me && W(m)) {
        if (kind == 1) { W(m + 4)++; return 0; }
        if (kind == 2) return 35;                              /* EDEADLK */
    }
    if (W(m) == 0) W(m) = 1;
    else for (;;) {
        uint32_t old = W(m); W(m) = 2;
        if (old == 0) break;
        rt_plat_futex_wait((volatile uint32_t *)m, 2, 0);
    }
    W(m + 8) = me; W(m + 4) = 1;
    return 0;
}
int rt_pthread_mutex_trylock(uint8_t *m) {
    uint32_t me = tid();
    if (W(m) && W(m + 8) == me && W(m + 16) == 1) { W(m + 4)++; return 0; }
    if (W(m)) return 16;                                       /* EBUSY */
    W(m) = 1; W(m + 8) = me; W(m + 4) = 1;
    return 0;
}
int rt_pthread_mutex_unlock(uint8_t *m) {
    uint32_t me = tid(), kind = W(m + 16);
    if (kind == 2 && (W(m + 8) != me || !W(m))) return 1;      /* EPERM */
    if (kind == 1 && W(m + 8) == me && W(m + 4) > 1) { W(m + 4)--; return 0; }
    W(m + 8) = 0; W(m + 4) = 0;
    uint32_t old = W(m); W(m) = 0;
    if (old == 2) rt_plat_futex_wake((volatile uint32_t *)m, 1);
    return 0;
}

/* ---- condition variables ---- */
int rt_pthread_cond_init(uint8_t *c, const void *a) { (void)a; for (int i = 0; i < 48; i++) c[i] = 0; return 0; }
int rt_pthread_cond_destroy(uint8_t *c) { (void)c; return 0; }
int rt_pthread_cond_signal(uint8_t *c) { W(c)++; rt_plat_futex_wake((volatile uint32_t *)c, 1); return 0; }
int rt_pthread_cond_broadcast(uint8_t *c) { W(c)++; rt_plat_futex_wake((volatile uint32_t *)c, -1); return 0; }
int rt_pthread_cond_wait(uint8_t *c, uint8_t *m) {
    uint32_t s = W(c);
    rt_pthread_mutex_unlock(m);
    rt_plat_futex_wait((volatile uint32_t *)c, s, 0);
    rt_pthread_mutex_lock(m);
    return 0;
}
int rt_pthread_cond_timedwait(uint8_t *c, uint8_t *m, const void *abst) {
    (void)abst;
    uint32_t s = W(c);
    rt_pthread_mutex_unlock(m);
    int r = rt_plat_futex_wait((volatile uint32_t *)c, s, 1);
    rt_pthread_mutex_lock(m);
    return r == 110 ? 110 : 0;
}

/* ---- semaphores ---- */
int rt_sem_init(uint8_t *s, int pshared, unsigned v) { (void)pshared; for (int i = 0; i < 32; i++) s[i] = 0; W(s) = v; return 0; }
int rt_sem_destroy(uint8_t *s) { (void)s; return 0; }
int rt_sem_post(uint8_t *s) { W(s)++; rt_plat_futex_wake((volatile uint32_t *)s, 1); return 0; }
int rt_sem_wait(uint8_t *s) {
    while (W(s) == 0) rt_plat_futex_wait((volatile uint32_t *)s, 0, 0);
    W(s)--;
    return 0;
}
int rt_sem_trywait(uint8_t *s) {
    if (W(s) == 0) { *rt_errno_location() = 11; return -1; }
    W(s)--;
    return 0;
}
int rt_sem_timedwait(uint8_t *s, const void *abst) {
    (void)abst;
    while (W(s) == 0)
        if (rt_plat_futex_wait((volatile uint32_t *)s, 0, 1) == 110) { *rt_errno_location() = 110; return -1; }
    W(s)--;
    return 0;
}

/* ---- pthread_once (used by the hand-written bridge) ---- */
int rt_once_begin(volatile int *ctl) {
    for (;;) {
        if (*ctl == 2) return 0;
        if (*ctl == 0) { *ctl = 1; return 1; }
        rt_plat_futex_wait((volatile uint32_t *)ctl, 1, 0);
    }
}
void rt_once_end(volatile int *ctl) { *ctl = 2; rt_plat_futex_wake((volatile uint32_t *)ctl, -1); }

/* ---- raw syscall(): what Unity's Baselib calls directly ----
 * futex (202): WAIT/WAIT_BITSET (0, 9; timed if a timeout is given), WAKE/WAKE_BITSET (1, 10);
 * gettid (186): 1000 for the main thread, 1000 + n for the others; getpid (39): 1000. */
long rt_syscall(long n, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5) {
    (void)a4; (void)a5;
    if (n == 186) return 999 + (long)tid();
    if (n == 39) return 1000;
    if (n == 202) {
        int op = (int)(a2 & 0x7f);
        if (op == 0 || op == 9) {
            int r = rt_plat_futex_wait((volatile uint32_t *)(uintptr_t)a1, (uint32_t)a3, a4 != 0);
            if (r) { *rt_errno_location() = r; return -1; }
            return 0;
        }
        if (op == 1 || op == 10) return rt_plat_futex_wake((volatile uint32_t *)(uintptr_t)a1, (int)(uint32_t)a3 > 0x7fffffff ? -1 : (int)(uint32_t)a3);
    }
    *rt_errno_location() = 38;            /* ENOSYS */
    return -1;
}
