import os
"""Reference (Python) implementations of imports for the x86 side of difftest2,
plus the matching ARM-side runtime stubs (testlib.c). Layout of the RT region is
shared so heap/TLS/keys/errno state is compared too.
"""
import math, struct
from unicorn import x86_const as UX

RT = 0x50000000
RTSZ = 0x100000
HEAP, HEAPTOP = RT, RT + 0xC0000        # bump heap (16-byte header holds size)
BRK = RT + 0xFF000                       # u64: next free heap address
ERRNO = RT + 0xFE000                     # int errno
KEYS = RT + 0xFD000                      # 128 u64 pthread keys
NKEY = RT + 0xFC000                      # u64 next key
TLSB = RT + 0xD0000                      # TLS block for __tls_get_addr
FSB = RT + 0xE0000                       # FS base (TCB); canary at FSB+0x28
IMPX = 0x60000000                        # pseudo addresses of imports (16 bytes each)
STUBX = 0x60100000                       # x86 callback stub: sub rsp,8; call [S]; add rsp,8; syscall; ret
STUB_S = STUBX + 0x100                   # u64 slot holding the callback target
STUB_RET = STUBX + 10                    # return address pushed by the stub's call (= GUEST_CB_RET)
STUB_CODE = bytes.fromhex("4883ec08") + b"\xff\x15" + struct.pack("<i", 0x100 - 10) + bytes.fromhex("4883c408") + b"\x0f\x05\xc3"

TESTED = """memcpy memmove memset memcmp bcmp memchr strlen strcmp strncmp strchr strrchr strcpy strncpy
    malloc free calloc realloc sqrtf sqrt floorf ceilf floor ceil truncf trunc
    __tls_get_addr pthread_getspecific pthread_setspecific __errno_location
    pthread_once syscall pthread_mutex_lock pthread_mutex_unlock pthread_mutex_trylock pthread_mutex_init
    pthread_mutex_destroy pthread_self pthread_key_create snprintf sprintf vsnprintf vsprintf
    gettext dgettext __stack_chk_fail abort pthread_mutexattr_init pthread_mutexattr_settype pthread_mutexattr_destroy
    __cxa_atexit isspace isalpha isalnum tolower strcasecmp strncasecmp
    logf powf acosf asinf atanf atan2f sinf cosf tanf expf fmodf fmod exp log pow sin cos atan2
    clock_gettime gettimeofday nanosleep usleep getenv wcslen wmemcpy wmemset __udivti3
    pthread_cond_signal pthread_cond_broadcast pthread_cond_init pthread_cond_destroy
    memalign posix_memalign sched_yield __memcpy_chk __vsnprintf_chk strstr strnlen strspn strcspn strdup
    strtol strtoul atoi fwrite fputs fputc fflush puts
    __newlocale __duplocale __freelocale __uselocale __ctype_b_loc __ctype_tolower_loc __ctype_get_mb_cur_max
    realpath __xstat64 __lxstat64 access
    mmap64 munmap mprotect madvise mincore
    getpagesize getpid getuid geteuid getdtablesize sysconf
    __pthread_key_create strerror setlocale __nl_langinfo_l btowc wctob mbrtowc wcrtomb __wctype_l __iswctype_l __towlower_l __towupper_l""".split()
ERRMSG = ['Success', 'Operation not permitted', 'No such file or directory', 'No such process', 'Interrupted system call', 'Input/output error', 'No such device or address', 'Argument list too long', 'Exec format error', 'Bad file descriptor', 'No child processes', 'Resource temporarily unavailable', 'Cannot allocate memory', 'Permission denied', 'Bad address', 'Block device required', 'Device or resource busy', 'File exists', 'Invalid cross-device link', 'No such device', 'Not a directory', 'Is a directory', 'Invalid argument', 'Too many open files in system', 'Too many open files', 'Inappropriate ioctl for device', 'Text file busy', 'File too large', 'No space left on device', 'Illegal seek', 'Read-only file system', 'Too many links', 'Broken pipe', 'Numerical argument out of domain', 'Numerical result out of range', 'Resource deadlock avoided', 'File name too long', 'No locks available', 'Function not implemented', 'Directory not empty', 'Too many levels of symbolic links']
ERRMSG_X = {110: "Connection timed out", 111: "Connection refused", 104: "Connection reset by peer"}
STRERR_BUF = RT + 0xF2F00                   # 64 bytes, rt_strerror_buf()
STRERR_STATIC = STUBX + 0xD00               # x86-only home for the constant messages (not compared)
_WCT = {b"upper": 0x100, b"lower": 0x200, b"alpha": 0x400, b"digit": 0x800, b"xdigit": 0x1000, b"space": 0x2000,
        b"print": 0x4000, b"graph": 0x8000, b"blank": 0x1, b"cntrl": 0x2, b"punct": 0x4, b"alnum": 0x8}
VMB, VMSZ = 0x300000000, 0x1000000000       # test VM window (rt_vm_reserve bump); next pointer at RT+0xF2F80
VMNEXT = RT + 0xF2F80
VMFREE = []
VMCHUNK = 0x200000                          # the VM window is mapped lazily in 2 MB chunks


def vm_touch(uc, a, n):
    """Map the lazily-mapped VM window chunks covering [a, a+n) (no-op outside the window)."""
    if n <= 0 or a + n <= VMB or a >= VMB + VMSZ:
        return
    lo, hi = max(a, VMB) & ~(VMCHUNK - 1), min(a + n, VMB + VMSZ)
    have = {(r[0], r[1]) for r in uc.mem_regions()}
    for c in range(lo, hi, VMCHUNK):
        if not any(r0 <= c and c + VMCHUNK - 1 <= r1 for r0, r1 in have):
            uc.mem_map(c, VMCHUNK)
LOCB = RT + 0xF0000                         # glibc-layout "C" locale area (runtime/rt_locale.c)
STDIO = RT + 0xF3000                        # data imports stdin/stdout/stderr: u64 cells, fake FILEs at +0x100*(k+1)
STDIO_NAMES = ("stdin", "stdout", "stderr")


def stdio_init(uc):
    for k in range(3):
        uc.mem_write(STDIO + 8 * k, struct.pack("<Q", STDIO + 0x100 * (k + 1)))
        uc.mem_write(STDIO + 0x100 * (k + 1), struct.pack("<IiiiiiQ", 0x454c4946, k, 0, 0, -1, 0, 0))


def _ctype_bits(c):
    if not 0 <= c <= 127:
        return 0
    up, lo, dg = 65 <= c <= 90, 97 <= c <= 122, 48 <= c <= 57
    al = up or lo; an = al or dg
    xd = dg or 65 <= c <= 70 or 97 <= c <= 102
    sp, bl = c == 32 or 9 <= c <= 13, c in (32, 9)
    cn, pr, gr = c < 32 or c == 127, 32 <= c <= 126, 33 <= c <= 126
    pu = gr and not an
    bits = [(up, 0x100), (lo, 0x200), (al, 0x400), (dg, 0x800), (xd, 0x1000), (sp, 0x2000), (pr, 0x4000),
            (gr, 0x8000), (bl, 0x1), (cn, 0x2), (pu, 0x4), (an, 0x8)]
    return sum(v for f, v in bits if f)


THR = None                                  # thrmodel.Model when the harness enables threads
THR_NAMES = set()
THREXIT = STUBX + 0x900                     # return address under a thread's start routine (x86: syscall)
MAINDESC = RT + 0xF5000                     # main thread descriptor (rt_main_desc_area)


def enable_threads(uc, tls_size):
    global THR, THR_NAMES
    import thrmodel, sys as _s
    THR = thrmodel.Model(_s.modules[__name__], MAINDESC, FSB, TLSB, tls_size, THREXIT)
    THR_NAMES = set(thrmodel.NAMES)
    THR.init(uc)


FSM = None                                  # fsmodel.Model when the harness enables the file layer
FSM_NAMES = set()
SCRATCH = STUBX + 0xC00                     # x86-only scratch byte for the models


def enable_fs():
    global FSM, FSM_NAMES, _VFS
    import fsmodel, sys as _s
    FSM = fsmodel.Model(_s.modules[__name__]); FSM_NAMES = set(fsmodel.NAMES); _VFS = FSM.fs


_VFS = None


def _vfs():
    global _VFS
    if _VFS is None:
        import vfs
        _VFS = vfs.VFS()
    return _VFS


def gnorm(p, cwd="/nunholy"):
    """glibc-style lexical normalization (no symlinks other than /proc/self/exe)."""
    import vfs
    parts = []
    for c in ((cwd + "/") if not p.startswith("/") else "").split("/") + p.split("/"):
        if c in ("", "."):
            continue
        if c == "..":
            parts and parts.pop()
        else:
            parts.append(c)
    g = "/" + "/".join(parts)
    return vfs.EXE if g == "/proc/self/exe" else g


def fsmodel(uc, name, a):
    import vfs
    def err(e):
        uc.mem_write(ERRNO, struct.pack("<I", e)); return "i", 0
    if name == "realpath":
        if not a[0]:
            return err(22)
        p = cstr(uc, a[0]).decode("latin-1")
        if not p:
            return err(2)
        g = gnorm(p)
        st = _vfs().stat(g)
        if isinstance(st, int):
            return err(-st)
        out = a[1] or alloc(uc, len(g) + 1)
        uc.mem_write(out, g.encode("latin-1") + b"\0")
        return "i", out
    if name in ("__xstat64", "__lxstat64", "access"):
        pa = a[1] if name != "access" else a[0]
        p = cstr(uc, pa).decode("latin-1")
        if not p:
            uc.mem_write(ERRNO, struct.pack("<I", 2)); return "w", 0xffffffff
        g = gnorm(p)
        st = _vfs().stat(g)
        if isinstance(st, int):
            uc.mem_write(ERRNO, struct.pack("<I", -st)); return "w", 0xffffffff
        if name != "access":
            h = 0xcbf29ce484222325
            for ch in g.encode("latin-1"):
                h = ((h ^ ch) * 0x100000001b3) & (2**64 - 1)
            t, size, mt = st
            b = struct.pack("<QQQIII4xQqqq", 1, h, 1, 0o40755 if t == 2 else 0o100644, 1000, 1000, 0, size, 4096,
                            (size + 511) // 512) + struct.pack("<QQQQQQ", mt, 0, mt, 0, mt, 0) + b"\0" * 24
            assert len(b) == 144
            uc.mem_write(a[2], b)
        return "w", 0
    raise Fault()


SIGTAB = {}
DLAREA = RT + 0xF3600                       # rt_dl_area(): dlerror text, dladdr file name at +0xe0
DL = {"err": False, "img": 0, "span": 0}


def dlmodel(uc, name, a):
    def seterr(t):
        uc.mem_write(DLAREA, t[:254] + b"\0"); DL["err"] = True
    if name == "dlopen":
        if not a[0]:
            return "i", 1
        seterr(cstr(uc, a[0])[:200] + b": cannot open shared object file: No such file or directory")
        return "i", 0
    if name == "dlsym":
        seterr(b"undefined symbol: " + cstr(uc, a[1]))
        return "i", 0
    if name == "dlclose":
        return "w", 0
    if name == "dlerror":
        if not DL["err"]:
            return "i", 0
        DL["err"] = False
        return "i", DLAREA
    if name == "dladdr":
        if not DL["img"] <= a[0] < DL["img"] + DL["span"]:
            return "w", 0
        uc.mem_write(DLAREA + 0xe0, b"/nunholy/UnityPlayer.so\0")
        uc.mem_write(a[1], struct.pack("<QQQQ", DLAREA + 0xe0, DL["img"], 0, 0))
        return "w", 1


def mman(uc, name, a):
    """Model of runtime/rt_mman.c over the test bump window."""
    def err(e, v=2**64 - 1):
        uc.mem_write(ERRNO, struct.pack("<I", e)); return ("i", v) if name == "mmap64" else ("w", 0xffffffff)
    pg = lambda n: (n + 4095) & ~4095
    s32 = lambda v: (v & 0xffffffff) - (1 << 32) if v & 0x80000000 else v & 0xffffffff
    if name == "mmap64":
        addr, ln, prot, flags, fd = a[0], a[1], s32(a[2]), s32(a[3]), s32(a[4])
        if not ln or addr & 4095:
            return err(22)
        if not flags & 0x20 or fd != -1:
            return err(19)
        ln = pg(ln)
        if flags & 0x10:
            if prot:
                vm_touch(uc, addr, ln); uc.mem_write(addr, b"\0" * ln)
            return "i", addr
        for i, (fa, fn) in enumerate(VMFREE):
            if fn >= ln:
                VMFREE[i] = (fa + ln, fn - ln)
                if fn == ln:
                    del VMFREE[i]
                return "i", fa
        nx = u64(uc, VMNEXT) or VMB
        if nx + ln > VMB + VMSZ:
            return err(12)
        uc.mem_write(VMNEXT, struct.pack("<Q", nx + ln))
        return "i", nx
    if a[0] & 4095:
        return err(22)
    if name == "munmap":
        VMFREE.append((a[0], pg(a[1]))); VMFREE.sort()
        k = 0
        while k + 1 < len(VMFREE):
            if VMFREE[k][0] + VMFREE[k][1] == VMFREE[k + 1][0]:
                VMFREE[k] = (VMFREE[k][0], VMFREE[k][1] + VMFREE[k + 1][1]); del VMFREE[k + 1]
            else:
                k += 1
    if name == "madvise" and s32(a[2]) == 4:
        vm_touch(uc, a[0], pg(a[1])); uc.mem_write(a[0], b"\0" * pg(a[1]))
    if name == "mincore":
        uc.mem_write(a[2], b"\1" * (pg(a[1]) // 4096))
    return "w", 0


def locale_area(uc):
    """Write the locale area the way rt_locale.c does on first use (once)."""
    if struct.unpack("<Q", uc.mem_read(LOCB + 0x1ff8, 8))[0]:
        return
    A = bytearray(0x2000)
    q = lambda o, v: struct.pack_into("<Q", A, o, v & (2**64 - 1))
    q(104, LOCB + 0x400 + 256); q(112, LOCB + 0x800 + 512); q(120, LOCB + 0x1000 + 512)
    for i in range(13):
        q(128 + 8 * i, LOCB + 0x300)
    A[0x300:0x300 + 19] = b"C\0.\0ANSI_X3.4-1968\0"
    q(0x380, LOCB + 0x400 + 256); q(0x388, LOCB + 0x800 + 512); q(0x390, LOCB + 0x1000 + 512)
    q(0x3a0, -1)
    for c in range(-128, 256):
        struct.pack_into("<H", A, 0x400 + 2 * (c + 128), _ctype_bits(c))
        struct.pack_into("<i", A, 0x800 + 4 * (c + 128), c + 32 if 65 <= c <= 90 else c)
        struct.pack_into("<i", A, 0x1000 + 4 * (c + 128), c - 32 if 97 <= c <= 122 else c)
    q(0x1ff8, 1)
    uc.mem_write(LOCB, bytes(A))


def _is_c(uc, p):
    if not p:
        return True
    return cstr(uc, p) in (b"", b"C", b"POSIX")

# glibc C-locale ctype results (bit values of its table, little-endian)
_CT = {"isspace": (lambda ch: ch == 32 or 9 <= ch <= 13, 0x2000),
       "isalpha": (lambda ch: 65 <= ch <= 90 or 97 <= ch <= 122, 0x400),
       "isalnum": (lambda ch: 65 <= ch <= 90 or 97 <= ch <= 122 or 48 <= ch <= 57, 0x8)}
APPROX = {"logf", "powf", "acosf", "asinf", "atanf", "atan2f", "sinf", "cosf", "tanf", "expf",
          "exp", "log", "pow", "sin", "cos", "atan2"}   # libm: not correctly rounded, may differ by an ulp


def tof32(r):
    if r == r and abs(r) >= 3.4028235677973366e38:
        return math.copysign(math.inf, r)
    return r


def _libm(fn, *args, uc=None, f32=False):
    """C99 / glibc errno: EDOM for a NaN result from non-NaN args, ERANGE for overflow, poles and
    underflow to zero/subnormal from a nonzero exact-arithmetic result."""
    try:
        r = fn(*args)
    except ValueError:
        r = math.nan
        if args[0] == 0 and fn in _POLE:
            r = -math.inf
    except OverflowError:
        r = math.inf
    if f32:
        r = tof32(r)
    err = 0
    if r != r and all(x == x for x in args):
        err = 33
    elif r in (math.inf, -math.inf) and all(x not in (math.inf, -math.inf) and x == x for x in args):
        err = 34
    elif r != 0 and abs(r) < (1.1754943508222875e-38 if f32 else 2.2250738585072014e-308) and r == r:
        err = 34
    elif r == 0 and fn is math.exp and args[0] != -math.inf:
        err = 34
    if err and uc is not None:
        uc.mem_write(ERRNO, struct.pack("<I", err))
    return r


_POLE = {math.log}

ARGS = [UX.UC_X86_REG_RDI, UX.UC_X86_REG_RSI, UX.UC_X86_REG_RDX, UX.UC_X86_REG_RCX,
        UX.UC_X86_REG_R8, UX.UC_X86_REG_R9]


def u32(uc, a):
    return struct.unpack("<I", uc.mem_read(a, 4))[0]


SYSCALLS = {186: 1000, 39: 100, 202: 0}    # gettid, getpid, futex


class Fault(Exception):
    pass


def u64(uc, a):
    return struct.unpack("<Q", uc.mem_read(a, 8))[0]


def cstr(uc, a, limit=1 << 16):
    out = bytearray()
    try:
        while len(out) < limit:
            chunk = bytes(uc.mem_read(a + len(out), 1))
            if chunk == b"\0":
                return bytes(out)
            out += chunk
    except Exception:
        raise Fault()
    raise Fault()


def alloc(uc, n):
    brk = u64(uc, BRK) or HEAP
    n = (n + 15) & ~15
    p = brk + 16
    if p + n > HEAPTOP:
        return 0
    uc.mem_write(brk, struct.pack("<Q", n) + b"\0" * 8)
    uc.mem_write(BRK, struct.pack("<Q", p + n))
    return p


def alloc_al(uc, n, al):
    """Like alloc() but the block is aligned to `al` (rounded up to a power of two, >= 16)."""
    al = max(16, 1 << (al - 1).bit_length()) if al > 1 else 16
    brk = u64(uc, BRK) or HEAP
    p = (brk + 16 + al - 1) & ~(al - 1)
    n = (n + 15) & ~15
    if p + n > HEAPTOP or n >= 1 << 32:
        return 0
    uc.mem_write(p - 16, struct.pack("<Q", n) + b"\0" * 8)
    uc.mem_write(BRK, struct.pack("<Q", p + n))
    return p


def _digit(ch):
    if 48 <= ch <= 57: return ch - 48
    if 97 <= ch <= 122: return ch - 87
    if 65 <= ch <= 90: return ch - 55
    return 99


def strto(uc, s, endp, base, unsigned):
    """glibc strtol/strtoul in the C locale."""
    b = cstr(uc, s)
    base = base & 0xffffffff
    base = base - (1 << 32) if base >> 31 else base
    def setend(k):
        if endp:
            uc.mem_write(endp, struct.pack("<Q", s + k))
    if base != 0 and not 2 <= base <= 36:
        uc.mem_write(ERRNO, struct.pack("<I", 22)); setend(0)
        return 0
    i = 0
    while i < len(b) and (b[i] == 32 or 9 <= b[i] <= 13):
        i += 1
    neg = False
    if i < len(b) and b[i] in (43, 45):
        neg = b[i] == 45; i += 1
    if base in (0, 16) and b[i:i + 1] == b"0" and b[i + 1:i + 2] in (b"x", b"X") and i + 2 < len(b) and _digit(b[i + 2]) < 16:
        i += 2; base = 16
    elif base == 0:
        base = 8 if b[i:i + 1] == b"0" else 10
    st, v = i, 0
    while i < len(b) and _digit(b[i]) < base:
        v = v * base + _digit(b[i]); i += 1
    if i == st:
        setend(0)
        return 0
    setend(i)
    if unsigned:
        if v > 2**64 - 1:
            uc.mem_write(ERRNO, struct.pack("<I", 34)); return 2**64 - 1
        return (-v) & (2**64 - 1) if neg else v
    lim = 2**63 if neg else 2**63 - 1
    if v > lim:
        uc.mem_write(ERRNO, struct.pack("<I", 34)); v = lim
    return (-v) & (2**64 - 1) if neg else v


def call(uc, name):
    """Run import `name` on the x86 emulator state. Returns ('i', v) / ('f', v) / ('d', v) / None."""
    a = [uc.reg_read(r) for r in ARGS]
    x0 = uc.reg_read(UX.UC_X86_REG_XMM0)
    f0 = struct.unpack("<f", struct.pack("<I", x0 & 0xffffffff))[0]
    d0 = struct.unpack("<d", struct.pack("<Q", x0 & (2**64 - 1)))[0]
    m = uc.mem_read
    if os.environ.get("DT_IMPDBG"):
        print(f"call {name} {[hex(v) for v in a[:3]]} f0={f0!r} d0={d0!r}")
    try:
        if THR is not None and name in THR_NAMES:
            return THR.call(uc, name, a)
        if FSM is not None and name in FSM_NAMES:
            return FSM.call(uc, name, a)
        if name == "memcpy" or name == "memmove":
            uc.mem_write(a[0], bytes(m(a[1], a[2]))) if a[2] else None
            return "i", a[0]
        if name == "memset":
            uc.mem_write(a[0], bytes([a[1] & 0xff]) * a[2]) if a[2] else None
            return "i", a[0]
        if name in ("memcmp", "bcmp"):
            x, y = bytes(m(a[0], a[2])), bytes(m(a[1], a[2]))
            for p_, q_ in zip(x, y):
                if p_ != q_:
                    return "w", p_ - q_
            return "w", 0
        if name == "memchr":
            buf = bytes(m(a[0], a[2]))
            k = buf.find(bytes([a[1] & 0xff]))
            return "i", 0 if k < 0 else a[0] + k
        if name == "strlen":
            return "i", len(cstr(uc, a[0]))
        if name in ("strcmp", "strncmp"):
            x, y = cstr(uc, a[0]), cstr(uc, a[1])
            if name == "strncmp":
                x, y = x[:a[2]], y[:a[2]]
            for p_, q_ in zip(x + b"\0", y + b"\0"):
                if p_ != q_:
                    return "w", p_ - q_
            return "w", 0
        if name in ("strchr", "strrchr"):
            s = cstr(uc, a[0]) + b"\0"
            ch = bytes([a[1] & 0xff])
            k = s.find(ch) if name == "strchr" else s.rfind(ch)
            return "i", 0 if k < 0 else a[0] + k
        if name == "strcpy":
            uc.mem_write(a[0], cstr(uc, a[1]) + b"\0")
            return "i", a[0]
        if name == "strncpy":
            s = cstr(uc, a[1])[:a[2]]
            uc.mem_write(a[0], s + b"\0" * (a[2] - len(s))) if a[2] else None
            return "i", a[0]
        if name == "malloc":
            return "i", alloc(uc, a[0])
        if name == "free":
            return None
        if name == "calloc":
            n = a[0] * a[1]
            p = alloc(uc, n) if n < 2**32 else 0
            if p:
                uc.mem_write(p, b"\0" * n)
            return "i", p
        if name == "realloc":
            p = alloc(uc, a[1])
            if p and a[0]:
                old = u64(uc, a[0] - 16)
                uc.mem_write(p, bytes(m(a[0], min(old, a[1]))))
            return "i", p
        if name in ("sqrtf", "floorf", "ceilf", "truncf"):
            if f0 != f0 or f0 in (math.inf, -math.inf):
                r = f0 if name != "sqrtf" or f0 == math.inf else float("nan")
            elif name == "sqrtf":
                r = math.sqrt(f0) if f0 >= 0 else float("nan")
            else:
                r = float({"floorf": math.floor, "ceilf": math.ceil, "truncf": math.trunc}[name](f0))
                r = math.copysign(r, f0) if r == 0 else r
            return "f", r
        if name in ("sqrt", "floor", "ceil", "trunc"):
            if d0 != d0 or d0 in (math.inf, -math.inf):
                r = d0 if name != "sqrt" or d0 == math.inf else float("nan")
            elif name == "sqrt":
                r = math.sqrt(d0) if d0 >= 0 else float("nan")
            else:
                r = float({"floor": math.floor, "ceil": math.ceil, "trunc": math.trunc}[name](d0))
                r = math.copysign(r, d0) if r == 0 else r
            return "d", r
        if name == "__tls_get_addr":
            return "i", TLSB + (u64(uc, a[0] + 8) & 0xffff)
        if name == "pthread_getspecific":
            k = a[0] & 0xffffffff
            return "i", u64(uc, KEYS + 8 * k) if k < 128 else 0
        if name == "pthread_setspecific":
            k = a[0] & 0xffffffff
            if k >= 128:
                return "w", 22
            uc.mem_write(KEYS + 8 * k, struct.pack("<Q", a[1]))
            return "w", 0
        if name == "__errno_location":
            return "i", ERRNO
        if name in ("snprintf", "sprintf", "vsnprintf", "vsprintf", "fprintf", "__fprintf_chk", "printf",
                    "__printf_chk", "vfprintf"):
            return printf_family(uc, name, a)
        if name == "pthread_once":
            if u32(uc, a[0]) == 0:
                uc.mem_write(a[0], struct.pack("<I", 1))
                return "once", (a[0], a[1])
            return "w", 0
        if name == "syscall":
            n = a[0]
            if n in SYSCALLS:
                return "i", SYSCALLS[n]
            uc.mem_write(ERRNO, struct.pack("<i", 38))
            return "i", 2**64 - 1
        if name in ("pthread_mutex_lock", "pthread_mutex_unlock"):
            v = u32(uc, a[0]) + (1 if name.endswith("lock") and not name.endswith("unlock") else -1)
            uc.mem_write(a[0], struct.pack("<I", v & 0xffffffff))
            return "w", 0
        if name == "pthread_mutex_trylock":
            if u32(uc, a[0]):
                return "w", 16
            uc.mem_write(a[0], struct.pack("<I", 1))
            return "w", 0
        if name == "pthread_mutex_init":
            uc.mem_write(a[0], b"\0" * 40)
            return "w", 0
        if name == "pthread_mutex_destroy":
            return "w", 0
        if name == "pthread_self":
            return "i", 0x1234
        if name in ("__newlocale", "__duplocale", "__freelocale", "__uselocale", "__ctype_b_loc",
                    "__ctype_tolower_loc", "setlocale", "__nl_langinfo_l"):
            locale_area(uc)
        if name == "__newlocale":
            if not _is_c(uc, a[1]):
                uc.mem_write(ERRNO, struct.pack("<I", 2))
                return "i", 0
            return "i", LOCB
        if name == "__duplocale":
            return "i", LOCB
        if name == "__freelocale":
            return None
        if name == "__uselocale":
            old = u64(uc, LOCB + 0x3a0)
            if a[0]:
                uc.mem_write(LOCB + 0x3a0, struct.pack("<Q", a[0]))
            return "i", old
        if name == "__ctype_b_loc":
            return "i", LOCB + 0x380
        if name == "__ctype_tolower_loc":
            return "i", LOCB + 0x388
        if name == "__ctype_get_mb_cur_max":
            return "i", 1
        if name == "setlocale":
            return "i", LOCB + 0x300 if _is_c(uc, a[1]) else 0
        if name == "__nl_langinfo_l":
            it = a[0] & 0xffffffff
            return "i", LOCB + (0x302 if it == 0x10000 else 0x304 if it == 14 else 0x301)
        if name in ("realpath", "__xstat64", "__lxstat64", "access"):
            return fsmodel(uc, name, a)
        if name in ("mmap64", "munmap", "mprotect", "madvise", "mincore"):
            return mman(uc, name, a)
        if name in ("getpagesize", "getpid", "getuid", "geteuid", "getdtablesize"):
            return "w", {"getpagesize": 4096, "getdtablesize": 1024}.get(name, 1000)
        if name == "sysconf":
            v = {2: 100, 4: 1024, 30: 4096, 83: 3, 84: 3, 85: 0xC0000, 86: 0x40000}.get(a[0] & 0xffffffff)
            if v is None:
                uc.mem_write(ERRNO, struct.pack("<I", 22)); return "i", 2**64 - 1
            return "i", v
        if name == "strerror":
            e = a[0] & 0xffffffff
            e = e - (1 << 32) if e >> 31 else e
            if 0 <= e < len(ERRMSG) or e in ERRMSG_X:
                # the ARM side returns a pointer into its .rodata; compare by content only
                msg = ERRMSG[e] if 0 <= e < len(ERRMSG) else ERRMSG_X[e]
                uc.mem_write(STRERR_BUF, msg.encode() + b"\0")
                return "i", STRERR_BUF
            uc.mem_write(STRERR_BUF, f"Unknown error {e}".encode() + b"\0")
            return "i", STRERR_BUF
        if name == "btowc":
            c = a[0] & 0xffffffff
            c = c - (1 << 32) if c >> 31 else c
            return "w", c if 0 <= c < 128 else 0xffffffff
        if name == "wctob":
            w = a[0] & 0xffffffff
            return "w", w if w < 128 else 0xffffffff
        if name == "mbrtowc":
            if not a[1]:
                return "i", 0
            if a[2] == 0:
                return "i", 2**64 - 2
            b = m(a[1], 1)[0]
            if b >= 128:
                uc.mem_write(ERRNO, struct.pack("<I", 84)); return "i", 2**64 - 1
            if a[0]:
                uc.mem_write(a[0], struct.pack("<I", b))
            return "i", 1 if b else 0
        if name == "wcrtomb":
            if not a[0]:
                return "i", 1
            w = a[1] & 0xffffffff
            if w >= 128:
                uc.mem_write(ERRNO, struct.pack("<I", 84)); return "i", 2**64 - 1
            uc.mem_write(a[0], bytes([w]))
            return "i", 1
        if name == "__wctype_l":
            return "i", _WCT.get(cstr(uc, a[0]), 0)
        if name == "__iswctype_l":
            w = a[0] & 0xffffffff
            return "w", (_ctype_bits(w) & a[1]) if w < 128 else 0
        if name in ("__towlower_l", "__towupper_l"):
            w = a[0] & 0xffffffff
            if name == "__towlower_l":
                return "w", w + 32 if 65 <= w <= 90 else w
            return "w", w - 32 if 97 <= w <= 122 else w
        if name == "memalign":
            return "i", alloc_al(uc, a[1], a[0])
        if name == "posix_memalign":
            al = a[1]
            if al % 8 or al & (al - 1) or al == 0:
                return "w", 22
            p_ = alloc_al(uc, a[2], al)
            if not p_:
                return "w", 12
            uc.mem_write(a[0], struct.pack("<Q", p_))
            return "w", 0
        if name == "sched_yield" or name == "fflush":
            return "w", 0
        if name == "__memcpy_chk":
            if a[3] < a[2]:
                raise Fault()
            uc.mem_write(a[0], bytes(m(a[1], a[2]))) if a[2] else None
            return "i", a[0]
        if name == "__vsnprintf_chk":
            if a[3] < a[1]:
                raise Fault()
            return printf_family(uc, "vsnprintf", [a[0], a[1], a[4], a[5], 0, 0])
        if name == "strstr":
            h, n_ = cstr(uc, a[0]), cstr(uc, a[1])
            k = h.find(n_)
            return "i", 0 if k < 0 else a[0] + k
        if name == "strnlen":
            return "i", len(cstr(uc, a[0], limit=min(a[1], 1 << 16)))
        if name in ("strspn", "strcspn"):
            h, acc = cstr(uc, a[0]), set(cstr(uc, a[1]))
            k = 0
            while k < len(h) and ((h[k] in acc) == (name == "strspn")):
                k += 1
            return "i", k
        if name == "strdup":
            t = cstr(uc, a[0])
            p_ = alloc(uc, len(t) + 1)
            if p_:
                uc.mem_write(p_, t + b"\0")
            return "i", p_
        if name in ("strtol", "strtoul"):
            return "i", strto(uc, a[0], a[1], a[2], name == "strtoul")
        if name == "atoi":
            return "w", strto(uc, a[0], 0, 10, False)
        if name == "fwrite":
            return "i", a[2] if a[1] and a[2] else 0
        if name == "fputs":
            return "w", 1
        if name == "fputc":
            return "w", a[0] & 0xff
        if name == "puts":
            return "w", min(len(cstr(uc, a[0])) + 1, 2**31 - 1)
        if name in ("gettext",):
            return "i", a[0]
        if name == "dgettext":
            return "i", a[1]
        if name in ("__stack_chk_fail", "abort"):
            raise Fault()
        if name in ("pthread_mutexattr_init", "pthread_mutexattr_destroy"):
            if name.endswith("init"):
                uc.mem_write(a[0], b"\0\0\0\0")
            return "w", 0
        if name == "pthread_mutexattr_settype":
            uc.mem_write(a[0], struct.pack("<I", a[1] & 0xffffffff))
            return "w", 0
        if name in ("__cxa_atexit", "pthread_cond_signal", "pthread_cond_broadcast", "pthread_cond_destroy",
                    "nanosleep", "usleep"):
            return "w", 0
        if name == "pthread_cond_init":
            uc.mem_write(a[0], b"\0" * 48)
            return "w", 0
        if name in _CT:
            ch = a[0] & 0xffffffff
            ch = ch - (1 << 32) if ch >> 31 else ch
            f_, bit = _CT[name]
            return "w", bit if 0 <= ch <= 127 and f_(ch) else 0
        if name == "tolower":
            ch = a[0] & 0xffffffff
            return "w", ch + 32 if 65 <= ch <= 90 else ch
        if name in ("strcasecmp", "strncasecmp"):
            xs, ys = cstr(uc, a[0]) + b"\0", cstr(uc, a[1]) + b"\0"
            n = a[2] if name == "strncasecmp" else 1 << 62
            lw = lambda ch: ch + 32 if 65 <= ch <= 90 else ch
            for k in range(min(n, len(xs))):
                p_, q_ = lw(xs[k]), lw(ys[k]) if k < len(ys) else 0
                if p_ != q_ or not xs[k]:
                    return "w", p_ - q_
            return "w", 0
        if name in ("logf", "acosf", "asinf", "atanf", "sinf", "cosf", "tanf", "expf"):
            fn = {"logf": math.log, "acosf": math.acos, "asinf": math.asin,
                  "atanf": math.atan, "sinf": math.sin, "cosf": math.cos, "tanf": math.tan, "expf": math.exp}[name]
            return "f", _libm(fn, f0, uc=uc, f32=True)
        if name in ("powf", "atan2f", "fmodf"):
            x1 = uc.reg_read(UX.UC_X86_REG_XMM1)
            f1 = struct.unpack("<f", struct.pack("<I", x1 & 0xffffffff))[0]
            fn = {"powf": math.pow, "atan2f": math.atan2, "fmodf": math.fmod}[name]
            return "f", _libm(fn, f0, f1, uc=uc, f32=True)
        if name in ("exp", "log", "sin", "cos"):
            fn = {"exp": math.exp, "log": math.log, "sin": math.sin, "cos": math.cos}[name]
            return "d", _libm(fn, d0, uc=uc)
        if name in ("pow", "atan2", "fmod"):
            x1 = uc.reg_read(UX.UC_X86_REG_XMM1)
            d1 = struct.unpack("<d", struct.pack("<Q", x1 & (2**64 - 1)))[0]
            return "d", _libm({"pow": math.pow, "atan2": math.atan2, "fmod": math.fmod}[name], d0, d1, uc=uc)
        if name == "clock_gettime":
            uc.mem_write(a[1], struct.pack("<qq", 1000, 500))
            return "w", 0
        if name == "gettimeofday":
            if a[0]:
                uc.mem_write(a[0], struct.pack("<qq", 1000, 0))
            return "w", 0
        if name == "getenv" and FSM is None:
            return "i", 0
        if name in ("getpriority", "setpriority"):
            if name == "getpriority":
                uc.mem_write(ERRNO, struct.pack("<I", 0))
            return "w", 0
        if name in ("sigaction", "signal", "sigemptyset", "sigfillset", "sigaddset", "sigprocmask"):
            sig = a[0] & 0xffffffff
            sig = sig - (1 << 32) if sig >> 31 else sig
            def bad(kind="w"):
                uc.mem_write(ERRNO, struct.pack("<I", 22))
                return (kind, 0xffffffff) if kind == "w" else ("i", 2**64 - 1)
            if name == "sigaction":
                if not 1 <= sig <= 64 or (sig in (9, 19) and a[1]):
                    return bad()
                old = SIGTAB.get(sig, b"\0" * 152)
                if a[2]:
                    uc.mem_write(a[2], old)
                if a[1]:
                    SIGTAB[sig] = bytes(uc.mem_read(a[1], 152))
                return "w", 0
            if name == "signal":
                if not 1 <= sig <= 64 or sig in (9, 19):
                    return bad("i")
                old = SIGTAB.get(sig, b"\0" * 152)
                SIGTAB[sig] = struct.pack("<Q", a[1]) + old[8:]
                return "i", struct.unpack("<Q", old[:8])[0]
            if name in ("sigemptyset", "sigfillset"):
                uc.mem_write(a[0], (b"\xff" * 8 if name == "sigfillset" else b"\0" * 8) + b"\0" * 120)
                return "w", 0
            if name == "sigaddset":
                n = a[1] & 0xffffffff
                if not 1 <= n <= 64:
                    return bad()
                v = struct.unpack("<Q", uc.mem_read(a[0], 8))[0] | (1 << (n - 1))
                uc.mem_write(a[0], struct.pack("<Q", v))
                return "w", 0
            if a[2]:
                uc.mem_write(a[2], b"\0" * 128)
            return "w", 0
        if name in ("dlopen", "dlsym", "dlclose", "dlerror", "dladdr"):
            return dlmodel(uc, name, a)
        if name == "socket":
            uc.mem_write(ERRNO, struct.pack("<I", 97)); return "w", 0xffffffff
        if name in ("getenv", "getpwuid"):
            E = STDIO + 0x400                       # = RT + 0xF3400, rt_env_area()
            if not uc.mem_read(E, 1)[0]:
                for o, t in ((0, b"HOME=/home/nx"), (0x10, b"USER=nx"), (0x18, b"LANG=en_US.UTF-8"), (0x30, b"/bin/sh"), (0x70, b"x")):
                    uc.mem_write(E + o, t + b"\0")
                uc.mem_write(E + 0x40, struct.pack("<QQIIQQQ", E + 0x15, E + 0x70, 1000, 1000, E + 0x15, E + 5, E + 0x30))
            if name == "getpwuid":
                if a[0] & 0xffffffff != 1000:
                    uc.mem_write(ERRNO, struct.pack("<I", 0)); return "i", 0
                return "i", E + 0x40
            n = cstr(uc, a[0])
            for o in (0, 0x10, 0x18):
                k, _, v = cstr(uc, E + o).partition(b"=")
                if k == n:
                    return "i", E + o + len(k) + 1
            return "i", 0
        if name == "wcslen":
            n = 0
            while u32(uc, a[0] + 4 * n):
                n += 1
            return "i", n
        if name == "wmemcpy":
            if a[2]:
                uc.mem_write(a[0], bytes(m(a[1], 4 * a[2])))
            return "i", a[0]
        if name == "wmemset":
            if a[2]:
                uc.mem_write(a[0], struct.pack("<I", a[1] & 0xffffffff) * a[2])
            return "i", a[0]
        if name == "__udivti3":
            A, B = a[0] | a[1] << 64, a[2] | a[3] << 64
            if not B:
                raise Fault()
            q = A // B
            return "i2", (q & (2**64 - 1), q >> 64)
        if name in ("pthread_key_create", "__pthread_key_create"):
            k = u64(uc, NKEY)
            uc.mem_write(NKEY, struct.pack("<Q", k + 1))
            uc.mem_write(a[0], struct.pack("<I", k & 0xffffffff))
            return "w", 0
    except Fault:
        raise
    except Exception as e:
        if os.environ.get("DT_IMPDBG"):
            print(f"model {name}: {e!r}")
        raise Fault()
    raise KeyError(name)


class XVa:
    """x86-64 va_list reader over emulator memory (in place when `addr` is given)."""
    def __init__(self, uc, gp, fp, overflow, save, addr=None):
        self.uc, self.gp, self.fp, self.ov, self.save, self.addr = uc, gp, fp, overflow, save, addr

    def int_(self):
        if self.gp < 48:
            v = self.save[self.gp // 8] if isinstance(self.save, list) else u64(self.uc, self.save + self.gp)
            self.gp += 8
        else:
            v = u64(self.uc, self.ov); self.ov += 8
        return v

    def dbl(self):
        if self.fp < 176:
            k = (self.fp - 48) // 16
            bits = self.save[6 + k] if isinstance(self.save, list) else u64(self.uc, self.save + self.fp)
            self.fp += 16
        else:
            bits = u64(self.uc, self.ov); self.ov += 8
        return struct.unpack("<d", struct.pack("<Q", bits))[0]

    def sync(self):
        if self.addr is not None:
            self.uc.mem_write(self.addr, struct.pack("<IIQ", self.gp, self.fp, self.ov))


def vformat(uc, fmt, va):
    out = bytearray()
    i = 0
    while i < len(fmt):
        ch = fmt[i:i + 1]
        if ch != b"%":
            j = fmt.find(b"%", i)
            j = len(fmt) if j < 0 else j
            out += fmt[i:j]; i = j; continue
        start = i; i += 1
        if fmt[i:i + 1] == b"%":
            out += b"%"; i += 1; continue
        flags = b""
        while i < len(fmt) and fmt[i:i + 1] in (b"-", b"+", b" ", b"#", b"0", b"'"):
            if fmt[i:i + 1] != b"'":
                flags += fmt[i:i + 1]
            i += 1
        width = prec = None
        if fmt[i:i + 1] == b"*":
            width = struct.unpack("<i", struct.pack("<I", va.int_() & 0xffffffff))[0]; i += 1
            if width < 0:
                flags += b"-"; width = -width
        else:
            j = i
            while i < len(fmt) and fmt[i:i + 1].isdigit():
                i += 1
            width = int(fmt[j:i]) if i > j else None
        if fmt[i:i + 1] == b".":
            i += 1
            if fmt[i:i + 1] == b"*":
                prec = struct.unpack("<i", struct.pack("<I", va.int_() & 0xffffffff))[0]; i += 1
                prec = None if prec < 0 else prec
            else:
                j = i
                while i < len(fmt) and fmt[i:i + 1].isdigit():
                    i += 1
                prec = int(fmt[j:i] or b"0")
        ln = 0
        while fmt[i:i + 1] in (b"h", b"l", b"z", b"j", b"t", b"q", b"L"):
            c_ = fmt[i:i + 1]
            if c_ == b"h":
                ln = 1 if fmt[i + 1:i + 2] == b"h" else 2; i += 2 if ln == 1 else 1
            elif c_ == b"l":
                ln = 3; i += 2 if fmt[i + 1:i + 2] == b"l" else 1
            elif c_ == b"L":
                raise Fault()     # long double: not modelled here
            else:
                ln = 3; i += 1
        conv = fmt[i:i + 1]; i += 1
        spec = b"%" + flags + (str(width).encode() if width is not None else b"") + (b"." + str(prec).encode() if prec is not None else b"")
        bits = {0: 32, 1: 8, 2: 16, 3: 64}[ln]
        if conv in (b"d", b"i"):
            x = va.int_() & ((1 << bits) - 1)
            x = x - (1 << bits) if x >> (bits - 1) else x
            out += (spec + b"d") % x
        elif conv in (b"u", b"x", b"X", b"o"):
            x = va.int_() & ((1 << bits) - 1)
            out += (spec + (b"d" if conv == b"u" else conv)) % x
        elif conv == b"c":
            out += (spec + b"c") % (va.int_() & 0xff)
        elif conv == b"s":
            p = va.int_()
            s_ = (b"(null)" if prec is None or prec >= 6 else b"") if p == 0 else cstr(uc, p)
            out += (spec + b"s") % s_
        elif conv == b"p":
            x = va.int_()
            out += (spec + b"s") % b"(nil)" if x == 0 else (b"%#" + spec[1:] + b"x") % x
        elif conv in (b"f", b"F", b"e", b"E", b"g", b"G"):
            out += (spec + conv) % va.dbl()
        elif conv == b"n":
            p = va.int_()
            uc.mem_write(p, struct.pack({3: "<Q", 2: "<H", 1: "<B", 0: "<I"}[ln], len(out) & ((1 << bits) - 1)))
        else:
            raise Fault()      # %a and friends: not modelled
    return bytes(out)


def printf_family(uc, name, a):
    regs = [a[0], a[1], a[2], a[3], a[4], a[5]]
    xm = [uc.reg_read(getattr(UX, f"UC_X86_REG_XMM{k}")) & (2**64 - 1) for k in range(8)]
    rsp = uc.reg_read(UX.UC_X86_REG_RSP)
    if name in ("fprintf", "__fprintf_chk", "printf", "__printf_chk", "vfprintf"):
        nfix, fi, fo = {"fprintf": (2, 0, 1), "__fprintf_chk": (3, 0, 2), "printf": (1, None, 0),
                        "__printf_chk": (2, None, 1), "vfprintf": (None, 0, 1)}[name]
        f = a[fi] if fi is not None else STDIO + 0x200
        if nfix is None:
            gp, fp, ov, save = struct.unpack("<IIQQ", uc.mem_read(a[2], 24))
            va = XVa(uc, gp, fp, ov, save, addr=a[2])
        else:
            va = XVa(uc, 8 * nfix, 48, rsp + 8, regs + xm)
        s_ = vformat(uc, cstr(uc, a[fo]), va)
        va.sync()
        s_ = s_[:65535]
        ok = not s_ or FSM.fwrite(uc, s_, f) == len(s_)
        return "w", len(s_) if ok else 0xffffffff
    if name == "snprintf":
        buf, cap, fmt, va = a[0], a[1], a[2], XVa(uc, 24, 48, rsp + 8, regs + xm)
    elif name == "sprintf":
        buf, cap, fmt, va = a[0], 1 << 62, a[1], XVa(uc, 16, 48, rsp + 8, regs + xm)
    else:
        vl = a[3] if name == "vsnprintf" else a[2]
        gp, fp, ov, save = struct.unpack("<IIQQ", uc.mem_read(vl, 24))
        buf, cap, fmt = a[0], (a[1] if name == "vsnprintf" else 1 << 62), (a[2] if name == "vsnprintf" else a[1])
        va = XVa(uc, gp, fp, ov, save, addr=vl)
    s_ = vformat(uc, cstr(uc, fmt), va)
    va.sync()
    if cap:
        k = min(len(s_), cap - 1)
        uc.mem_write(buf, s_[:k] + b"\0")
    return "w", len(s_)


def apply(uc, res):
    if res is None:
        return
    kind, v = res
    if kind == "i":
        uc.reg_write(UX.UC_X86_REG_RAX, v & (2**64 - 1))
    elif kind == "i2":
        uc.reg_write(UX.UC_X86_REG_RAX, v[0]); uc.reg_write(UX.UC_X86_REG_RDX, v[1])
    elif kind == "w":
        uc.reg_write(UX.UC_X86_REG_RAX, v & 0xffffffff)
    elif kind == "f":
        uc.reg_write(UX.UC_X86_REG_XMM0, struct.unpack("<I", struct.pack("<f", v))[0])
    else:
        uc.reg_write(UX.UC_X86_REG_XMM0, struct.unpack("<Q", struct.pack("<d", v))[0])


TESTLIB_C = r"""
#include <stdint.h>
#include <stddef.h>
#define RT %(RT)#x
#define HEAP %(HEAP)#x
#define HEAPTOP %(HEAPTOP)#x
#define BRK (*(volatile uint64_t *)%(BRK)#x)
#define KEYS ((volatile uint64_t *)%(KEYS)#x)
#define TLSB %(TLSB)#x
static uint64_t alloc_(uint64_t n) {
    uint64_t brk = BRK ? BRK : HEAP;
    n = (n + 15) & ~15ull;
    uint64_t p = brk + 16;
    if (p + n > HEAPTOP) return 0;
    ((volatile uint64_t *)brk)[0] = n; ((volatile uint64_t *)brk)[1] = 0;
    BRK = p + n;
    return p;
}
void *rt_malloc(long n) { return (void *)alloc_(n); }
void rt_free(void *p) { (void)p; }
void *rt_calloc(long a, long b) {
    unsigned long n = (unsigned long)a * (unsigned long)b;
    if (n >= (1ull << 32)) return 0;
    volatile uint8_t *p = (volatile uint8_t *)alloc_(n);
    if (p) for (unsigned long i = 0; i < n; i++) p[i] = 0;
    return (void *)p;
}
void *rt_realloc(void *o, long n) {
    volatile uint8_t *p = (volatile uint8_t *)alloc_(n);
    if (p && o) { uint64_t old = ((uint64_t *)o)[-2]; uint64_t k = old < (uint64_t)n ? old : (uint64_t)n;
        for (uint64_t i = 0; i < k; i++) p[i] = ((uint8_t *)o)[i]; }
    return (void *)p;
}
#ifndef RT_FS_REAL
void *rt_tls_get_addr(void *ti) { return (void *)(TLSB + (((uint64_t *)ti)[1] & 0xffff)); }
#endif
#ifndef RT_FS_REAL
void *rt_pthread_getspecific(int k) { return (unsigned)k < 128 ? (void *)KEYS[(unsigned)k] : 0; }
#endif
#ifndef RT_FS_REAL
int rt_pthread_setspecific(int k, void *v) { if ((unsigned)k >= 128) return 22; KEYS[(unsigned)k] = (uint64_t)v; return 0; }
#endif
#ifndef RT_FS_REAL
void *rt_errno_location(void) { return (void *)%(ERRNO)#x; }
#endif
/* newlib needs these symbols for errno / reent when linking libm */
int *__errno(void) { return (int *)%(ERRNO)#x; }
/* devkitPro newlib hooks (libsysbase normally provides these) */
struct _reent; static char reent_[1024] __attribute__((aligned(16)));
struct _reent *__getreent(void) { return (struct _reent *)reent_; }
void __libc_lock_acquire_recursive(void *l) { (void)l; }
void __libc_lock_release_recursive(void *l) { (void)l; }
long _close_r(void *r, int f) { (void)r; (void)f; return -1; }
long _fstat_r(void *r, int f, void *st) { (void)r; (void)f; (void)st; return -1; }
long _isatty_r(void *r, int f) { (void)r; (void)f; return 0; }
long _lseek_r(void *r, int f, long o, int w) { (void)r; (void)f; (void)o; (void)w; return -1; }
long _read_r(void *r, int f, void *b, long n) { (void)r; (void)f; (void)b; (void)n; return -1; }
void _exit(int s) { (void)s; __builtin_trap(); }
int _getpid_r(void *r) { (void)r; return 1; }
int _kill_r(void *r, int p, int s) { (void)r; (void)p; (void)s; return -1; }
long _write_r(void *r, int f, const void *b, long n) { (void)r; (void)f; (void)b; return n; }
void *_sbrk_r(void *r, long inc) { (void)r; static uint64_t top = 0x58000000; uint64_t p = top; top += (inc + 15) & ~15; return (void *)p; }
#ifndef RT_FS_REAL
int rt_once_begin(volatile int *ctl) { if (*ctl) return 0; *ctl = 1; return 1; }
#endif
#ifndef RT_FS_REAL
void rt_once_end(volatile int *ctl) { *ctl = 2; }
#endif
#ifndef RT_FS_REAL
long rt_syscall(long n, long a, long b, long c, long d, long e) {
    (void)a; (void)b; (void)c; (void)d; (void)e;
    if (n == 186) return 1000; if (n == 39) return 100; if (n == 202) return 0;
    *(volatile int *)%(ERRNO)#x = 38; return -1;
}
#endif
#ifndef RT_FS_REAL
int rt_pthread_mutex_lock(void *m) { (*(volatile uint32_t *)m)++; return 0; }
#endif
#ifndef RT_FS_REAL
int rt_pthread_mutex_unlock(void *m) { (*(volatile uint32_t *)m)--; return 0; }
#endif
#ifndef RT_FS_REAL
int rt_pthread_mutex_trylock(void *m) { if (*(volatile uint32_t *)m) return 16; *(volatile uint32_t *)m = 1; return 0; }
#endif
#ifndef RT_FS_REAL
int rt_pthread_mutex_init(void *m, void *a) { (void)a; for (int i = 0; i < 40; i++) ((volatile uint8_t *)m)[i] = 0; return 0; }
#endif
#ifndef RT_FS_REAL
int rt_pthread_mutex_destroy(void *m) { (void)m; return 0; }
#endif
#ifndef RT_FS_REAL
long rt_pthread_self(void) { return 0x1234; }
#endif
static uint64_t alloc_al(uint64_t n, uint64_t al) {
    uint64_t a = 16; while (a < al) a <<= 1;
    uint64_t brk = BRK ? BRK : HEAP, p = (brk + 16 + a - 1) & ~(a - 1);
    n = (n + 15) & ~15ull;
    if (p + n > HEAPTOP || n >= (1ull << 32)) return 0;
    ((volatile uint64_t *)p)[-2] = n; ((volatile uint64_t *)p)[-1] = 0;
    BRK = p + n;
    return p;
}
void *rt_memalign(long al, long n) { return (void *)alloc_al(n, al); }
int rt_posix_memalign(void *out, long al, long n) {
    if (al == 0 || (al & 7) || (al & (al - 1))) return 22;
    uint64_t p = alloc_al(n, al);
    if (!p) return 12;
    *(volatile uint64_t *)out = p; return 0;
}
#ifndef RT_FS_REAL
int rt_sched_yield(void) { return 0; }
#endif
void *rt_memcpy_chk(void *d, void *s, long n, long dl) {
    if ((unsigned long)dl < (unsigned long)n) __builtin_trap();
    for (long i = 0; i < n; i++) ((volatile uint8_t *)d)[i] = ((volatile uint8_t *)s)[i];
    return d;
}
static long slen_(const volatile uint8_t *s, long max) { long n = 0; while (n < max && s[n]) n++; return n; }
void *rt_strstr(void *h, void *n) {
    const volatile uint8_t *x = h, *y = n; long ln = slen_(y, 1l << 62), lh = slen_(x, 1l << 62);
    for (long i = 0; i + ln <= lh; i++) { long k = 0; while (k < ln && x[i + k] == y[k]) k++; if (k == ln) return (void *)(x + i); }
    return 0;
}
long rt_strnlen(void *s, long n) { return slen_(s, n); }
static long span_(const volatile uint8_t *h, const volatile uint8_t *a, int in) {
    long k = 0;
    for (;; k++) { uint8_t c = h[k]; if (!c) return k; int f = 0; for (long j = 0; a[j]; j++) if (a[j] == c) { f = 1; break; } if (f != in) return k; }
}
long rt_strspn(void *h, void *a) { return span_(h, a, 1); }
long rt_strcspn(void *h, void *a) { return span_(h, a, 0); }
void *rt_strdup(void *s) {
    long n = slen_(s, 1l << 62);
    volatile uint8_t *p = (volatile uint8_t *)alloc_(n + 1);
    if (p) for (long i = 0; i <= n; i++) p[i] = ((volatile uint8_t *)s)[i];
    return (void *)p;
}
static int digit_(int c) { return c >= 48 && c <= 57 ? c - 48 : c >= 97 && c <= 122 ? c - 87 : c >= 65 && c <= 90 ? c - 55 : 99; }
static uint64_t strto_(void *sp, void *endp, int base, int uns) {
    const volatile uint8_t *s = sp; long i = 0;
    volatile int *err = (volatile int *)%(ERRNO)#x;
    if (base != 0 && (base < 2 || base > 36)) { *err = 22; if (endp) *(volatile uint64_t *)endp = (uint64_t)sp; return 0; }
    while (s[i] == 32 || (s[i] >= 9 && s[i] <= 13)) i++;
    int neg = 0;
    if (s[i] == 43 || s[i] == 45) { neg = s[i] == 45; i++; }
    if ((base == 0 || base == 16) && s[i] == 48 && (s[i + 1] == 120 || s[i + 1] == 88) && digit_(s[i + 2]) < 16) { i += 2; base = 16; }
    else if (base == 0) base = s[i] == 48 ? 8 : 10;
    long st = i; unsigned __int128 v = 0; int big = 0;
    while (digit_(s[i]) < base) { v = v * base + digit_(s[i]); if (v >> 64) big = 1, v = (unsigned __int128)1 << 64; i++; }
    if (endp) *(volatile uint64_t *)endp = (uint64_t)sp + (i == st ? 0 : i);
    if (i == st) return 0;
    if (uns) {
        if (big) { *err = 34; return ~0ull; }
        return neg ? -(uint64_t)v : (uint64_t)v;
    }
    unsigned __int128 lim = neg ? (unsigned __int128)1 << 63 : ((unsigned __int128)1 << 63) - 1;
    if (big || v > lim) { *err = 34; v = lim; }
    return neg ? -(uint64_t)v : (uint64_t)v;
}
long rt_strtol(void *s, void *e, int b) { return (long)strto_(s, e, b, 0); }
long rt_strtoul(void *s, void *e, int b) { return (long)strto_(s, e, b, 1); }
int rt_atoi(void *s) { return (int)strto_(s, 0, 10, 0); }
#ifndef RT_FS_REAL
long rt_fwrite(void *p, long sz, long n, void *f) { (void)p; (void)f; return sz && n ? n : 0; }
int rt_fputs(void *s, void *f) { (void)s; (void)f; return 1; }
int rt_fputc(int ch, void *f) { (void)f; return ch & 0xff; }
int rt_fflush(void *f) { (void)f; return 0; }
int rt_puts(void *s) { long n = slen_(s, 1l << 62) + 1; return n > 0x7fffffff ? 0x7fffffff : (int)n; }
#endif
/* platform hooks served by the test harness: svc #0x77, x8 = call number */
static long host_call(long n, long a, long b, long c, long d) {
    register long x8 __asm__("x8") = n, x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c, x3 __asm__("x3") = d;
    __asm__ volatile("svc #0x77" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
    return x0;
}
int rt_host_stat(const char *g, uint64_t *out) { return (int)host_call(1, (long)g, (long)out, 0, 0); }
#ifdef RT_FS_REAL
int rt_host_open(const char *g, int fl) { return (int)host_call(2, (long)g, fl, 0, 0); }
long rt_host_read(int h, void *b, uint64_t n, uint64_t off) { return host_call(3, h, (long)b, (long)n, (long)off); }
long rt_host_write(int h, const void *b, uint64_t n, uint64_t off) { return host_call(4, h, (long)b, (long)n, (long)off); }
int rt_host_fstat(int h, uint64_t *out) { return (int)host_call(5, h, (long)out, 0, 0); }
int rt_host_close(int h) { return (int)host_call(6, h, 0, 0, 0); }
int rt_host_mkdir(const char *g) { return (int)host_call(7, (long)g, 0, 0, 0); }
int rt_host_readdir(int h, uint64_t idx, char *name) { return (int)host_call(8, h, (long)idx, (long)name, 0); }
#endif
void *rt_stdout_file(void) { return (void *)(%(RT)#x + 0xF3200); }
#ifdef RT_FS_REAL
/* ---- deterministic green threads (test platform for runtime/rt_thread.c) ----------------
 * Threads run only when the running one blocks (futex wait), yields or exits; the run queue and
 * wake order are FIFO (wake order = order of waiting). Mirrored by recomp/thrmodel.py. */
void sw_ctx(uint64_t *save, uint64_t *load);
__asm__(".global sw_ctx\nsw_ctx:\n"
    "stp x19, x20, [x0, #0]\nstp x21, x22, [x0, #16]\nstp x23, x24, [x0, #32]\nstp x25, x26, [x0, #48]\n"
    "stp x27, x28, [x0, #64]\nstp x29, x30, [x0, #80]\nmov x9, sp\nstr x9, [x0, #96]\n"
    "stp d8, d9, [x0, #104]\nstp d10, d11, [x0, #120]\nstp d12, d13, [x0, #136]\nstp d14, d15, [x0, #152]\n"
    "ldp x19, x20, [x1, #0]\nldp x21, x22, [x1, #16]\nldp x23, x24, [x1, #32]\nldp x25, x26, [x1, #48]\n"
    "ldp x27, x28, [x1, #64]\nldp x29, x30, [x1, #80]\nldr x9, [x1, #96]\nmov sp, x9\n"
    "ldp d8, d9, [x1, #104]\nldp d10, d11, [x1, #120]\nldp d12, d13, [x1, #136]\nldp d14, d15, [x1, #152]\nret\n"
    ".global g_tramp\ng_tramp:\nmov x0, x20\nblr x19\nbl g_exit\n");
void g_tramp(void);
#define NG 65
#define TRAP() __builtin_trap()
static struct { uint64_t ctx[21]; int state; volatile uint32_t *wa; int timed, woken; uint64_t seq, slot; } g[NG];
static int gcur, ng = 1, rq[1024], rqh, rqt;
static uint64_t wseq;
static void rq_push(int i) { rq[rqt++ & 1023] = i; }
static int rq_pop(void) { return rqh == rqt ? -1 : rq[rqh++ & 1023]; }
static void go(int n) { int p = gcur; gcur = n; if (n != p) sw_ctx(g[p].ctx, g[n].ctx); }
uint64_t *rt_plat_slot(void) { return &g[gcur].slot; }
uint8_t *rt_main_desc_area(void) { return (uint8_t *)%(RT)#x + 0xF5000; }
int rt_plat_thread_start(void (*entry)(uint64_t), uint64_t arg) {
    if (ng >= NG) return -1;
    int i = ng++;
    for (int k = 0; k < 21; k++) g[i].ctx[k] = 0;
    g[i].ctx[0] = (uint64_t)entry; g[i].ctx[1] = arg; g[i].ctx[11] = (uint64_t)g_tramp;
    g[i].ctx[12] = 0x70000000ull + (uint64_t)i * 0x100000ull;      /* 1 MB host stack, grows down */
    g[i].state = 1; g[i].slot = 0;
    rq_push(i);
    return 0;
}
void g_exit(void) {
    g[gcur].state = 3;
    int n = rq_pop();
    if (n < 0) TRAP();                                  /* deadlock: nobody left to run */
    go(n);
    TRAP();
}
int rt_plat_futex_wait(volatile uint32_t *a, uint32_t v, int timed) {
    if (*a != v) return 11;
    int me = gcur;
    g[me].wa = a; g[me].woken = 0; g[me].timed = timed; g[me].state = 2; g[me].seq = wseq++;
    if (timed) rq_push(me);
    int n = rq_pop();
    if (n < 0) TRAP();                                  /* deadlock */
    if (n != me) go(n);
    g[me].state = 1; g[me].wa = 0;
    return g[me].woken ? 0 : 110;
}
int rt_plat_futex_wake(volatile uint32_t *a, int n) {
    int k = 0;
    while (n < 0 || k < n) {
        int best = -1;
        for (int i = 0; i < ng; i++)
            if (g[i].state == 2 && g[i].wa == a && !g[i].woken && (best < 0 || g[i].seq < g[best].seq)) best = i;
        if (best < 0) break;
        g[best].woken = 1;
        if (!g[best].timed) rq_push(best);
        k++;
    }
    return k;
}
void rt_plat_yield(void) {
    if (rqh == rqt) return;
    rq_push(gcur);
    go(rq_pop());
}
#endif

/* test VM window: first-fit over released ranges (sorted, merged), else bump */
static uint64_t vf_a[256], vf_n[256]; static int vf_k;
uint64_t rt_vm_reserve(uint64_t len) {
    for (int i = 0; i < vf_k; i++)
        if (vf_n[i] >= len) {
            uint64_t a = vf_a[i]; vf_a[i] += len; vf_n[i] -= len;
            if (!vf_n[i]) { for (int j = i; j + 1 < vf_k; j++) { vf_a[j] = vf_a[j + 1]; vf_n[j] = vf_n[j + 1]; } vf_k--; }
            return a;
        }
    volatile uint64_t *nx = (volatile uint64_t *)(%(RT)#x + 0xF2F80);
    uint64_t a = *nx ? *nx : 0x300000000ull;
    if (a + len > 0x300000000ull + 0x1000000000ull) return 0;
    *nx = a + len; return a;
}
int rt_vm_protect(uint64_t a, uint64_t len, int prot) { (void)a; (void)len; (void)prot; return 0; }
void rt_vm_release(uint64_t a, uint64_t len) {
    int i = 0;
    while (i < vf_k && vf_a[i] < a) i++;
    for (int j = vf_k; j > i; j--) { vf_a[j] = vf_a[j - 1]; vf_n[j] = vf_n[j - 1]; }
    vf_a[i] = a; vf_n[i] = len; vf_k++;
    for (int j = 0; j + 1 < vf_k;)
        if (vf_a[j] + vf_n[j] == vf_a[j + 1]) { vf_n[j] += vf_n[j + 1]; for (int m = j + 1; m + 1 < vf_k; m++) { vf_a[m] = vf_a[m + 1]; vf_n[m] = vf_n[m + 1]; } vf_k--; }
        else j++;
}
uint8_t *rt_strerror_buf(void) { return (uint8_t *)%(RT)#x + 0xF2F00; }
uint8_t *rt_locale_area(void) { return (uint8_t *)%(RT)#x + 0xF0000; }
void *rt_gettext(void *m) { return m; }
void *rt_dgettext(void *d, void *m) { (void)d; return m; }
void rt_stack_chk_fail(void) { __builtin_trap(); }
void rt_abort(void) { __builtin_trap(); }
#ifndef RT_FS_REAL
int rt_pthread_mutexattr_init(void *a) { *(volatile uint32_t *)a = 0; return 0; }
#endif
#ifndef RT_FS_REAL
int rt_pthread_mutexattr_destroy(void *a) { (void)a; return 0; }
#endif
#ifndef RT_FS_REAL
int rt_pthread_mutexattr_settype(void *a, int t) { *(volatile uint32_t *)a = (uint32_t)t; return 0; }
#endif
int rt_cxa_atexit(void *f, void *a, void *d) { (void)f; (void)a; (void)d; return 0; }
int rt_isspace(int ch) { return ch == 32 || (ch >= 9 && ch <= 13) ? 0x2000 : 0; }
int rt_isalpha(int ch) { return (ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122) ? 0x400 : 0; }
int rt_isalnum(int ch) { return (ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122) || (ch >= 48 && ch <= 57) ? 0x8 : 0; }
int rt_tolower(int ch) { return ch >= 65 && ch <= 90 ? ch + 32 : ch; }
int rt_strncasecmp(const void *a, const void *b, long n) {
    const volatile uint8_t *x = a, *y = b;
    for (long i = 0; i < n; i++) {
        int p = rt_tolower(x[i]), q = rt_tolower(y[i]);
        if (p != q || !x[i]) return p - q;
    }
    return 0;
}
int rt_strcasecmp(const void *a, const void *b) { return rt_strncasecmp(a, b, -1ul >> 1); }
int rt_clock_gettime(int k, void *ts) { (void)k; ((volatile int64_t *)ts)[0] = 1000; ((volatile int64_t *)ts)[1] = 500; return 0; }
int rt_gettimeofday(void *tv, void *tz) { (void)tz; if (tv) { ((volatile int64_t *)tv)[0] = 1000; ((volatile int64_t *)tv)[1] = 0; } return 0; }
#ifndef RT_FS_REAL
int rt_nanosleep(void *a, void *b) { (void)a; (void)b; return 0; }
#endif
#ifndef RT_FS_REAL
int rt_usleep(int u) { (void)u; return 0; }
#endif
#ifndef RT_FS_REAL
void *rt_getenv(void *n) { (void)n; return 0; }
#endif
uint8_t *rt_dl_area(void) { return (uint8_t *)%(RT)#x + 0xF3600; }
void *rt_plat_dlopen(const char *n) { (void)n; return 0; }
uint64_t rt_plat_dlsym(void *h, const char *s) { (void)h; (void)s; return 0; }
uint8_t *rt_env_area(void) { return (uint8_t *)%(RT)#x + 0xF3400; }
long rt_wcslen(void *s) { const volatile uint32_t *p = s; long n = 0; while (p[n]) n++; return n; }
void *rt_wmemcpy(void *d, void *s, long n) { volatile uint32_t *x = d; const volatile uint32_t *y = s; for (long i = 0; i < n; i++) x[i] = y[i]; return d; }
void *rt_wmemset(void *d, int v, long n) { volatile uint32_t *x = d; for (long i = 0; i < n; i++) x[i] = (uint32_t)v; return d; }
#ifndef RT_FS_REAL
int rt_pthread_cond_signal(void *c) { (void)c; return 0; }
#endif
#ifndef RT_FS_REAL
int rt_pthread_cond_broadcast(void *c) { (void)c; return 0; }
#endif
#ifndef RT_FS_REAL
int rt_pthread_cond_init(void *c, void *a) { (void)a; for (int i = 0; i < 48; i++) ((volatile uint8_t *)c)[i] = 0; return 0; }
#endif
#ifndef RT_FS_REAL
int rt_pthread_cond_destroy(void *c) { (void)c; return 0; }
#endif
#ifndef RT_FS_REAL
int rt_pthread_key_create(void *k, void *d) { (void)d; volatile uint64_t *n = (volatile uint64_t *)%(NKEY)#x;
    *(volatile uint32_t *)k = (uint32_t)*n; *n += 1; return 0; }
#endif
""" % dict(RT=RT, HEAP=HEAP, HEAPTOP=HEAPTOP, BRK=BRK, KEYS=KEYS, TLSB=TLSB, ERRNO=ERRNO, NKEY=NKEY)
