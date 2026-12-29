/* Guest filesystem view for translated code: a Linux tree with the game at /nunholy
 * (exe /nunholy/Nunholy.x86_64, cwd /nunholy). Paths are normalized here; the platform maps
 * normalized guest paths to real storage (Switch: sdmc:/switch/nunholy; tests: the depot).
 *
 * Platform hooks:
 *   int rt_host_stat(const char *gpath, uint64_t out[3])   type(1 file, 2 dir), size, mtime; 0 or -errno */
#include <stdint.h>
#include <stddef.h>

int rt_host_stat(const char *gpath, uint64_t *out);
void *rt_malloc(long n);
int *rt_errno_location(void);

#define GPATH_MAX 4096
static char rt_cwd[GPATH_MAX] = "/nunholy";
static const char EXE[] = "/nunholy/Nunholy.x86_64";

static size_t slen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static int seq(const char *a, const char *b) { while (*a && *a == *b) a++, b++; return *a == *b; }

/* Absolute, without "", ".", ".." components or repeated '/'. Returns length or -errno. */
long rt_path_norm(const char *in, char *out) {
    size_t n = 0;
    const char *srcs[2] = {in[0] == '/' ? "" : rt_cwd, in};
    out[n++] = '/';
    for (int s = 0; s < 2; s++) {
        const char *p = srcs[s];
        while (*p) {
            while (*p == '/') p++;
            const char *q = p;
            while (*q && *q != '/') q++;
            size_t k = (size_t)(q - p);
            if (k == 0) break;
            if (k == 1 && p[0] == '.') {
            } else if (k == 2 && p[0] == '.' && p[1] == '.') {
                while (n > 1 && out[n - 1] != '/') n--;
                if (n > 1) n--;
            } else {
                if (n + k + 2 >= GPATH_MAX) return -36;               /* ENAMETOOLONG */
                if (n > 1) out[n++] = '/';
                for (size_t i = 0; i < k; i++) out[n++] = p[i];
            }
            p = q;
        }
    }
    out[n] = 0;
    if (seq(out, "/proc/self/exe")) { for (n = 0; EXE[n]; n++) out[n] = EXE[n]; out[n] = 0; }
    return (long)n;
}

char *rt_realpath(const char *path, char *resolved) {
    char buf[GPATH_MAX];
    uint64_t st[3];
    if (!path) { *rt_errno_location() = 22; return 0; }
    if (!path[0]) { *rt_errno_location() = 2; return 0; }
    long n = rt_path_norm(path, buf);
    if (n < 0) { *rt_errno_location() = (int)-n; return 0; }
    int r = rt_host_stat(buf, st);
    if (r < 0) { *rt_errno_location() = -r; return 0; }
    if (!resolved) resolved = rt_malloc(n + 1);
    for (long i = 0; i <= n; i++) resolved[i] = buf[i];
    return resolved;
}

/* struct stat (x86-64 glibc, 144 bytes). ino = FNV-1a of the normalized path. */
static uint64_t fnv(const char *s) { uint64_t h = 0xcbf29ce484222325ull; while (*s) h = (h ^ (uint8_t)*s++) * 0x100000001b3ull; return h; }
#define S64(o, v) (*(volatile uint64_t *)(st + (o)) = (uint64_t)(v))
#define S32(o, v) (*(volatile uint32_t *)(st + (o)) = (uint32_t)(v))
static void fill_stat(uint8_t *st, const char *g, const uint64_t *h) {
    for (int i = 0; i < 144; i += 8) S64(i, 0);
    S64(0, 1); S64(8, fnv(g)); S64(16, 1);
    S32(24, h[0] == 2 ? 040755 : 0100644); S32(28, 1000); S32(32, 1000);
    S64(48, h[1]); S64(56, 4096); S64(64, (h[1] + 511) / 512);
    S64(72, h[2]); S64(88, h[2]); S64(104, h[2]);
}
int rt_stat(const char *path, uint8_t *st) {
    char buf[GPATH_MAX];
    uint64_t h[3];
    if (!path[0]) { *rt_errno_location() = 2; return -1; }
    long n = rt_path_norm(path, buf);
    if (n < 0) { *rt_errno_location() = (int)-n; return -1; }
    int r = rt_host_stat(buf, h);
    if (r < 0) { *rt_errno_location() = -r; return -1; }
    fill_stat(st, buf, h);
    return 0;
}
int rt_xstat(int ver, const char *path, uint8_t *st) { (void)ver; return rt_stat(path, st); }
int rt_access(const char *path, int mode) {
    uint8_t st[144];
    (void)mode;                            /* everything visible is readable; writes checked at open */
    return rt_stat(path, st);
}

/* ---- file descriptors ------------------------------------------------------------------
 * Platform hooks (h = host handle; h -1/-2 = console stdout/stderr for writes):
 *   int  rt_host_open(const char *gpath, int flags)               h >= 0 or -errno (Linux O_*)
 *   long rt_host_read(int h, void *buf, uint64_t n, uint64_t off) bytes or -errno
 *   long rt_host_write(int h, const void *buf, uint64_t n, uint64_t off)
 *   int  rt_host_fstat(int h, uint64_t out[3])
 *   int  rt_host_close(int h)
 *   int  rt_host_mkdir(const char *gpath) */
int rt_host_open(const char *g, int flags);
long rt_host_read(int h, void *buf, uint64_t n, uint64_t off);
long rt_host_write(int h, const void *buf, uint64_t n, uint64_t off);
int rt_host_fstat(int h, uint64_t *out);
int rt_host_close(int h);
int rt_host_mkdir(const char *g);
void rt_free(void *p);

#define NFD 256
/* fd -> open file description (shared by dup'ed fds: handle, flags, offset) */
static struct { int used, o; } fds[NFD] = {{1, 0}, {1, 1}, {1, 2}};
static struct { int refs, h, flags; uint64_t pos, ino; } ofd[NFD] = {
    {1, -3, 0, 0, 0}, {1, -1, 1, 0, 0}, {1, -2, 1, 0, 0}};
static int new_ofd(void) { int o = 0; while (o < NFD && ofd[o].refs) o++; return o; }

static int seterr(int e) { *rt_errno_location() = e; return -1; }
static int okfd(int fd) { return fd >= 0 && fd < NFD && fds[fd].used; }

int rt_open(const char *path, int flags, int mode) {
    char buf[GPATH_MAX];
    (void)mode;
    if (!path[0]) return seterr(2);
    long n = rt_path_norm(path, buf);
    if (n < 0) return seterr((int)-n);
    if (flags & 0x10000) {                                  /* O_DIRECTORY */
        uint64_t st[3];
        int r = rt_host_stat(buf, st);
        if (r < 0) return seterr(-r);
        if (st[0] != 2) return seterr(20);
    }
    int fd = 3;
    while (fd < NFD && fds[fd].used) fd++;
    if (fd == NFD) return seterr(24);                       /* EMFILE */
    int o = new_ofd();
    if (o == NFD) return seterr(23);                        /* ENFILE */
    int h = rt_host_open(buf, flags);
    if (h < 0) return seterr(-h);
    fds[fd].used = 1; fds[fd].o = o;
    ofd[o].refs = 1; ofd[o].h = h; ofd[o].flags = flags; ofd[o].pos = 0; ofd[o].ino = fnv(buf);
    return fd;
}
int rt_close(int fd) {
    if (!okfd(fd)) return seterr(9);
    int o = fds[fd].o;
    if (--ofd[o].refs == 0 && ofd[o].h >= 0) rt_host_close(ofd[o].h);
    fds[fd].used = 0;
    return 0;
}
int rt_dup2(int fd, int nfd) {
    if (!okfd(fd) || nfd < 0 || nfd >= NFD) return seterr(9);
    if (fd == nfd) return nfd;
    if (fds[nfd].used) rt_close(nfd);
    fds[nfd].used = 1; fds[nfd].o = fds[fd].o; ofd[fds[fd].o].refs++;
    return nfd;
}
int rt_dup(int fd) {
    if (!okfd(fd)) return seterr(9);
    int n = 0;
    while (n < NFD && fds[n].used) n++;
    if (n == NFD) return seterr(24);
    return rt_dup2(fd, n);
}
long rt_read(int fd, void *b, uint64_t n) {
    if (!okfd(fd) || (ofd[fds[fd].o].flags & 3) == 1) return seterr(9);
    if (ofd[fds[fd].o].h < 0) return 0;                            /* stdin: EOF */
    long r = rt_host_read(ofd[fds[fd].o].h, b, n, ofd[fds[fd].o].pos);
    if (r < 0) return seterr((int)-r);
    ofd[fds[fd].o].pos += (uint64_t)r;
    return r;
}
long rt_pread(int fd, void *b, uint64_t n, int64_t off) {
    if (!okfd(fd) || (ofd[fds[fd].o].flags & 3) == 1) return seterr(9);
    if (off < 0) return seterr(22);
    if (ofd[fds[fd].o].h < 0) return 0;
    long r = rt_host_read(ofd[fds[fd].o].h, b, n, (uint64_t)off);
    return r < 0 ? seterr((int)-r) : r;
}
long rt_write(int fd, const void *b, uint64_t n) {
    if (!okfd(fd) || (ofd[fds[fd].o].flags & 3) == 0) return seterr(9);
    if (ofd[fds[fd].o].h < 0) return rt_host_write(ofd[fds[fd].o].h, b, n, 0);
    if (ofd[fds[fd].o].flags & 0x400) {                            /* O_APPEND */
        uint64_t st[3];
        if (rt_host_fstat(ofd[fds[fd].o].h, st) == 0) ofd[fds[fd].o].pos = st[1];
    }
    long r = rt_host_write(ofd[fds[fd].o].h, b, n, ofd[fds[fd].o].pos);
    if (r < 0) return seterr((int)-r);
    ofd[fds[fd].o].pos += (uint64_t)r;
    return r;
}
int64_t rt_lseek(int fd, int64_t off, int whence) {
    if (!okfd(fd)) return seterr(9);
    if (ofd[fds[fd].o].h < 0) return seterr(29);                   /* ESPIPE */
    int64_t base = 0;
    if (whence == 1) base = (int64_t)ofd[fds[fd].o].pos;
    else if (whence == 2) { uint64_t st[3]; rt_host_fstat(ofd[fds[fd].o].h, st); base = (int64_t)st[1]; }
    else if (whence != 0) return seterr(22);
    if (base + off < 0) return seterr(22);
    ofd[fds[fd].o].pos = (uint64_t)(base + off);
    return (int64_t)ofd[fds[fd].o].pos;
}
int rt_fxstat(int ver, int fd, uint8_t *st) {
    uint64_t h[3] = {1, 0, 0};
    (void)ver;
    if (!okfd(fd)) return seterr(9);
    if (ofd[fds[fd].o].h >= 0) { int r = rt_host_fstat(ofd[fds[fd].o].h, h); if (r < 0) return seterr(-r); }
    for (int i = 0; i < 144; i += 8) S64(i, 0);
    S64(0, 1); S64(8, ofd[fds[fd].o].ino); S64(16, 1);
    S32(24, ofd[fds[fd].o].h < 0 ? 020620 : h[0] == 2 ? 040755 : 0100644); S32(28, 1000); S32(32, 1000);
    S64(48, h[1]); S64(56, 4096); S64(64, (h[1] + 511) / 512);
    S64(72, h[2]); S64(88, h[2]); S64(104, h[2]);
    return 0;
}
int rt_mkdir(const char *path, int mode) {
    char buf[GPATH_MAX];
    (void)mode;
    long n = rt_path_norm(path, buf);
    if (n < 0) return seterr((int)-n);
    int r = rt_host_mkdir(buf);
    return r < 0 ? seterr(-r) : 0;
}

/* ---- stdio: unbuffered FILE over the fd layer -------------------------------------------
 * FILE (32 bytes, guest-visible): u32 magic 'FILE', i32 fd, i32 eof, i32 err, i32 unget (-1), pad. */
#define FMAGIC 0x454c4946u
typedef struct { uint32_t magic; int32_t fd, eof, err, unget, pad; uint64_t z; } RtFile;

static int mode_flags(const char *m) {
    int f = m[0] == 'r' ? 0 : m[0] == 'w' ? (1 | 0x40 | 0x200) : m[0] == 'a' ? (1 | 0x40 | 0x400) : -1;
    if (f < 0) return -1;
    for (const char *p = m + 1; *p; p++) if (*p == '+') f = (f & ~3) | 2;
    return f;
}
static RtFile *mkfile(int fd) {
    RtFile *f = rt_malloc(sizeof(RtFile));
    f->magic = FMAGIC; f->fd = fd; f->eof = 0; f->err = 0; f->unget = -1; f->pad = 0; f->z = 0;
    return f;
}
void *rt_fopen(const char *path, const char *mode) {
    int fl = mode_flags(mode);
    if (fl < 0) { seterr(22); return 0; }
    int fd = rt_open(path, fl, 0666);
    return fd < 0 ? 0 : mkfile(fd);
}
void *rt_fdopen(int fd, const char *mode) {
    if (!okfd(fd)) { seterr(9); return 0; }
    if (mode_flags(mode) < 0) { seterr(22); return 0; }
    return mkfile(fd);
}
int rt_fclose(RtFile *f) {
    int r = rt_close(f->fd);
    f->magic = 0;
    rt_free(f);
    return r ? -1 : 0;
}
uint64_t rt_fread(void *b, uint64_t sz, uint64_t n, RtFile *f) {
    uint64_t want = sz * n, got = 0;
    if (!want) return 0;
    uint8_t *p = b;
    if (f->unget >= 0) { p[got++] = (uint8_t)f->unget; f->unget = -1; }
    while (got < want) {
        long r = rt_read(f->fd, p + got, want - got);
        if (r < 0) { f->err = 1; break; }
        if (r == 0) { f->eof = 1; break; }
        got += (uint64_t)r;
    }
    return got / sz;
}
uint64_t rt_fwrite(const void *b, uint64_t sz, uint64_t n, RtFile *f) {
    uint64_t want = sz * n;
    if (!want) return 0;
    long r = rt_write(f->fd, b, want);
    if (r < 0) { f->err = 1; return 0; }
    return (uint64_t)r / sz;
}
int rt_fgetc(RtFile *f) {
    uint8_t c;
    return rt_fread(&c, 1, 1, f) == 1 ? c : -1;
}
int rt_ungetc(int c, RtFile *f) {
    if (c == -1) return -1;
    f->unget = c & 0xff; f->eof = 0;
    return c & 0xff;
}
char *rt_fgets(char *s, int n, RtFile *f) {
    int k = 0;
    if (n <= 0) return 0;
    while (k < n - 1) {
        int c = rt_fgetc(f);
        if (c < 0) break;
        s[k++] = (char)c;
        if (c == '\n') break;
    }
    if (k == 0) return 0;
    s[k] = 0;
    return s;
}
int rt_fputc(int c, RtFile *f) { uint8_t b = (uint8_t)c; return rt_fwrite(&b, 1, 1, f) == 1 ? b : -1; }
int rt_fputs(const char *s, RtFile *f) { uint64_t n = slen(s); return !n || rt_fwrite(s, 1, n, f) == n ? 1 : -1; }
int rt_puts(const char *s) {
    extern RtFile *rt_stdout_file(void);
    RtFile *o = rt_stdout_file();
    return rt_fputs(s, o) < 0 || rt_fputc('\n', o) < 0 ? -1 : 1;
}
int rt_fflush(RtFile *f) { (void)f; return 0; }
int rt_fseek(RtFile *f, int64_t off, int whence) {
    if (whence == 1 && f->unget >= 0) off -= 1;
    f->unget = -1;
    if (rt_lseek(f->fd, off, whence) < 0) return -1;
    f->eof = 0;
    return 0;
}
int64_t rt_ftell(RtFile *f) {
    int64_t p = rt_lseek(f->fd, 0, 1);
    return p < 0 ? -1 : p - (f->unget >= 0);
}
void rt_rewind(RtFile *f) { rt_fseek(f, 0, 0); f->err = 0; }
int rt_feof(RtFile *f) { return f->eof; }
int rt_ferror(RtFile *f) { return f->err; }
void rt_clearerr(RtFile *f) { f->eof = 0; f->err = 0; }
int rt_fileno(RtFile *f) { return f->fd; }

/* ---- directories: DIR (guest heap) = header + one struct dirent64 ----------------------
 * Platform hook: int rt_host_readdir(int h, uint64_t idx, char name[256])  1 file, 2 dir, 0 end, -errno
 * DIR: u32 magic 'DIR ', i32 fd, u64 idx, 16 pad, then dirent64 {u64 ino, i64 off, u16 reclen,
 * u8 type, char name[256]} (280 bytes). Names are "." and ".." then the entries. */
int rt_host_readdir(int h, uint64_t idx, char *name);
#define DMAGIC 0x20524944u
typedef struct { uint32_t magic; int32_t fd; uint64_t idx, pad[2]; uint8_t ent[280]; } RtDir;

void *rt_opendir(const char *path) {
    int fd = rt_open(path, 0x10000, 0);
    if (fd < 0) return 0;
    RtDir *d = rt_malloc(sizeof(RtDir));
    d->magic = DMAGIC; d->fd = fd; d->idx = 0; d->pad[0] = d->pad[1] = 0;
    for (int i = 0; i < 280; i++) d->ent[i] = 0;
    return d;
}
void *rt_readdir(RtDir *d) {
    char name[256], full[GPATH_MAX];
    int t = rt_host_readdir(ofd[fds[d->fd].o].h, d->idx, name);
    if (t <= 0) { if (t < 0) seterr(-t); return 0; }
    uint8_t *st = d->ent;
    /* ino: FNV of "<dir path>/<name>": rebuild the path from the fd's open path hash is not
       possible, so hash name with the directory's ino as seed (same in the model) */
    uint64_t h = ofd[fds[d->fd].o].ino;
    for (const char *p = name; *p; p++) h = (h ^ (uint8_t)*p) * 0x100000001b3ull;
    (void)full;
    S64(0, h); S64(8, d->idx + 1);
    *(volatile uint16_t *)(st + 16) = 280; st[18] = t == 2 ? 4 : 8;
    int k = 0;
    do st[19 + k] = (uint8_t)name[k]; while (name[k++] && k < 256);
    d->idx++;
    return st;
}
int rt_closedir(RtDir *d) {
    int r = rt_close(d->fd);
    d->magic = 0;
    rt_free(d);
    return r;
}
int rt_dirfd(RtDir *d) { return d->fd; }

/* ioctl: no terminals or network interfaces. */
int rt_ioctl(int fd, unsigned long req, uint64_t arg) {
    (void)req; (void)arg;
    return seterr(okfd(fd) ? 25 : 9);        /* ENOTTY / EBADF */
}
