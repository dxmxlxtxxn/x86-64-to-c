/* Process/system constants for translated code, as on a 4-core Linux box reduced to what Horizon
   gives an application: 4 KB pages, 3 cores, one process, one user. */
#include <stdint.h>

int *rt_errno_location(void);

long rt_getpagesize(void) { return 4096; }
long rt_getpid(void) { return 1000; }
long rt_getuid(void) { return 1000; }
long rt_getdtablesize(void) { return 1024; }
long rt_sysconf(int name) {
    switch (name) {
    case 2: return 100;                 /* _SC_CLK_TCK */
    case 4: return 1024;                /* _SC_OPEN_MAX */
    case 30: return 4096;               /* _SC_PAGESIZE */
    case 83: case 84: return 3;         /* _SC_NPROCESSORS_CONF / _ONLN */
    case 85: return 0xC0000;            /* _SC_PHYS_PAGES: 3 GB */
    case 86: return 0x40000;            /* _SC_AVPHYS_PAGES: 1 GB */
    }
    *rt_errno_location() = 22;          /* EINVAL */
    return -1;
}

/* Environment and user database. Strings live in a guest-visible area written on first use:
 *   +0x00 "HOME=/home/nx" +0x10 "USER=nx" +0x18 "LANG=en_US.UTF-8" +0x30 "/bin/sh"
 *   +0x40 struct passwd {name, passwd, uid, gid, gecos, dir, shell} (48 bytes)  +0x70 "x" */
uint8_t *rt_env_area(void);           /* platform: 256 bytes */
static uint8_t *env(void) {
    uint8_t *A = rt_env_area();
    if (A[0]) return A;
    static const struct { int o; const char *s; } t[] = {
        {0x00, "HOME=/home/nx"}, {0x10, "USER=nx"}, {0x18, "LANG=en_US.UTF-8"}, {0x30, "/bin/sh"}, {0x70, "x"}};
    for (unsigned i = 0; i < sizeof t / sizeof t[0]; i++) {
        int k = 0;
        do A[t[i].o + k] = (uint8_t)t[i].s[k]; while (t[i].s[k++]);
    }
    uint64_t b = (uint64_t)(uintptr_t)A;
    volatile uint64_t *pw = (volatile uint64_t *)(A + 0x40);
    pw[0] = b + 0x15; pw[1] = b + 0x70; pw[2] = 1000ull | (1000ull << 32); pw[3] = b + 0x15;
    pw[4] = b + 0x05; pw[5] = b + 0x30;
    return A;
}
char *rt_getenv(const char *name) {
    uint8_t *A = env();
    static const int offs[3] = {0x00, 0x10, 0x18};
    for (int i = 0; i < 3; i++) {
        const char *e = (const char *)A + offs[i], *n = name;
        while (*n && *n == *e) n++, e++;
        if (!*n && *e == '=') return (char *)e + 1;
    }
    return 0;
}
void *rt_getpwuid(unsigned uid) {
    uint8_t *A = env();
    if (uid != 1000) { *rt_errno_location() = 0; return 0; }
    return A + 0x40;
}

/* No networking in the first version: socket() fails like a kernel without the family. */
int rt_socket(int dom, int type, int proto) { (void)dom; (void)type; (void)proto; *rt_errno_location() = 97; return -1; }
/* Process priorities: everything runs at nice 0; changes are accepted and ignored. */
int rt_getpriority(int which, unsigned who) { (void)which; (void)who; *rt_errno_location() = 0; return 0; }
int rt_setpriority(int which, unsigned who, int prio) { (void)which; (void)who; (void)prio; return 0; }

/* Signals: handlers are recorded and reported back (struct sigaction, x86-64 glibc: 152 bytes:
 * handler, sigset_t mask[128], int flags, restorer); nothing is delivered yet. sigset_t = 128 bytes. */
static uint8_t sigtab[65][152];
int rt_sigaction(int sig, const uint8_t *act, uint8_t *old) {
    if (sig < 1 || sig > 64 || ((sig == 9 || sig == 19) && act)) { *rt_errno_location() = 22; return -1; }
    if (old) for (int i = 0; i < 152; i++) old[i] = sigtab[sig][i];
    if (act) for (int i = 0; i < 152; i++) sigtab[sig][i] = act[i];
    return 0;
}
uint64_t rt_signal(int sig, uint64_t h) {
    if (sig < 1 || sig > 64 || sig == 9 || sig == 19) { *rt_errno_location() = 22; return ~0ull; }
    uint64_t old = *(uint64_t *)sigtab[sig];
    *(uint64_t *)sigtab[sig] = h;
    return old;
}
int rt_sigemptyset(uint8_t *s) { for (int i = 0; i < 128; i++) s[i] = 0; return 0; }
int rt_sigfillset(uint8_t *s) { for (int i = 0; i < 128; i++) s[i] = 0; *(uint64_t *)s = ~0ull; return 0; }
int rt_sigaddset(uint8_t *s, int sig) {
    if (sig < 1 || sig > 64) { *rt_errno_location() = 22; return -1; }
    *(uint64_t *)s |= 1ull << (sig - 1);
    return 0;
}
int rt_sigprocmask(int how, const uint8_t *set, uint8_t *old) {
    (void)how; (void)set;
    if (old) for (int i = 0; i < 128; i++) old[i] = 0;
    return 0;
}
