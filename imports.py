"""Import bridges: SysV x86-64 calling convention (guest regs in X86*) -> host C call.

Signature letters: v void, i 64-bit int/size, p pointer, w 32-bit int, f float, d double.
A signature is "ret(args)"; "..." is not supported here (variadics get hand-written shims).

Every bridge emulates the final `ret`: callers always push a return address
(direct call, indirect call through dispatch) or jump with one already on the
stack (tail call), so the bridge pops it.
"""

# name -> (signature, host symbol). Host symbols prefixed rt_ live in the runtime
# (they need glibc-vs-newlib translation); the others are plain newlib/libm calls.
SIGS = {
    # memory / strings
    "memcpy": ("p(p,p,i)", "memcpy"), "memmove": ("p(p,p,i)", "memmove"), "memset": ("p(p,w,i)", "memset"),
    "memcmp": ("w(p,p,i)", "memcmp"), "bcmp": ("w(p,p,i)", "memcmp"), "memchr": ("p(p,w,i)", "memchr"),
    "strlen": ("i(p)", "strlen"), "strcmp": ("w(p,p)", "strcmp"), "strncmp": ("w(p,p,i)", "strncmp"),
    "strchr": ("p(p,w)", "strchr"), "strrchr": ("p(p,w)", "strrchr"), "strcpy": ("p(p,p)", "strcpy"),
    "strncpy": ("p(p,p,i)", "strncpy"), "strstr": ("p(p,p)", "strstr"), "strcat": ("p(p,p)", "strcat"),
    "strncat": ("p(p,p,i)", "strncat"), "strdup": ("p(p)", "rt_strdup"), "strtol": ("i(p,p,w)", "strtol"),
    "strtoul": ("i(p,p,w)", "strtoul"), "strtod": ("d(p,p)", "strtod"), "strtof": ("f(p,p)", "strtof"),
    "atoi": ("w(p)", "atoi"), "atof": ("d(p)", "atof"), "tolower": ("w(w)", "tolower"), "toupper": ("w(w)", "toupper"),
    # heap
    "malloc": ("p(i)", "rt_malloc"), "free": ("v(p)", "rt_free"), "calloc": ("p(i,i)", "rt_calloc"),
    "realloc": ("p(p,i)", "rt_realloc"), "posix_memalign": ("w(p,i,i)", "rt_posix_memalign"),
    "memalign": ("p(i,i)", "rt_memalign"),
    # float math
    "sqrtf": ("f(f)", "sqrtf"), "sinf": ("f(f)", "sinf"), "cosf": ("f(f)", "cosf"), "tanf": ("f(f)", "tanf"),
    "asinf": ("f(f)", "asinf"), "acosf": ("f(f)", "acosf"), "atanf": ("f(f)", "atanf"), "atan2f": ("f(f,f)", "atan2f"),
    "powf": ("f(f,f)", "powf"), "expf": ("f(f)", "expf"), "exp2f": ("f(f)", "exp2f"), "logf": ("f(f)", "logf"),
    "log2f": ("f(f)", "log2f"), "log10f": ("f(f)", "log10f"), "floorf": ("f(f)", "floorf"), "ceilf": ("f(f)", "ceilf"),
    "roundf": ("f(f)", "roundf"), "truncf": ("f(f)", "truncf"), "fmodf": ("f(f,f)", "fmodf"), "cbrtf": ("f(f)", "cbrtf"),
    "sqrt": ("d(d)", "sqrt"), "sin": ("d(d)", "sin"), "cos": ("d(d)", "cos"), "tan": ("d(d)", "tan"),
    "asin": ("d(d)", "asin"), "acos": ("d(d)", "acos"), "atan": ("d(d)", "atan"), "atan2": ("d(d,d)", "atan2"),
    "pow": ("d(d,d)", "pow"), "exp": ("d(d)", "exp"), "exp2": ("d(d)", "exp2"), "log": ("d(d)", "log"),
    "log2": ("d(d)", "log2"), "log10": ("d(d)", "log10"), "floor": ("d(d)", "floor"), "ceil": ("d(d)", "ceil"),
    "round": ("d(d)", "round"), "trunc": ("d(d)", "trunc"), "fmod": ("d(d,d)", "fmod"), "ldexp": ("d(d,w)", "ldexp"),
    "frexp": ("d(d,p)", "frexp"), "modf": ("d(d,p)", "modf"), "modff": ("f(f,p)", "modff"),
    # threads / TLS (glibc layouts differ from libnx: runtime shims)
    "__tls_get_addr": ("p(p)", "rt_tls_get_addr"), "pthread_getspecific": ("p(w)", "rt_pthread_getspecific"),
    "pthread_setspecific": ("w(w,p)", "rt_pthread_setspecific"), "pthread_key_create": ("w(p,p)", "rt_pthread_key_create"),
    "__pthread_key_create": ("w(p,p)", "rt_pthread_key_create"),
    "pthread_mutex_lock": ("w(p)", "rt_pthread_mutex_lock"), "pthread_mutex_unlock": ("w(p)", "rt_pthread_mutex_unlock"),
    "pthread_mutex_trylock": ("w(p)", "rt_pthread_mutex_trylock"), "pthread_mutex_init": ("w(p,p)", "rt_pthread_mutex_init"),
    "pthread_mutex_destroy": ("w(p)", "rt_pthread_mutex_destroy"), "pthread_self": ("i()", "rt_pthread_self"),
    "__errno_location": ("p()", "rt_errno_location"),
    "syscall": ("i(i,i,i,i,i,i)", "rt_syscall"),
    "memalign": ("p(i,i)", "rt_memalign"), "posix_memalign": ("w(p,i,i)", "rt_posix_memalign"),
    "sched_yield": ("w()", "rt_sched_yield"), "__memcpy_chk": ("p(p,p,i,i)", "rt_memcpy_chk"),
    "strstr": ("p(p,p)", "rt_strstr"), "strnlen": ("i(p,i)", "rt_strnlen"), "strspn": ("i(p,p)", "rt_strspn"),
    "strcspn": ("i(p,p)", "rt_strcspn"), "strdup": ("p(p)", "rt_strdup"),
    "strtol": ("i(p,p,w)", "rt_strtol"), "strtoul": ("i(p,p,w)", "rt_strtoul"), "atoi": ("w(p)", "rt_atoi"),
    "fwrite": ("i(p,i,i,p)", "rt_fwrite"), "fputs": ("w(p,p)", "rt_fputs"), "fputc": ("w(w,p)", "rt_fputc"),
    "fflush": ("w(p)", "rt_fflush"), "puts": ("w(p)", "rt_puts"),
    "__newlocale": ("p(w,p,p)", "rt_newlocale"), "__duplocale": ("p(p)", "rt_duplocale"),
    "__freelocale": ("v(p)", "rt_freelocale"), "__uselocale": ("p(p)", "rt_uselocale"),
    "__ctype_b_loc": ("p()", "rt_ctype_b_loc"), "__ctype_tolower_loc": ("p()", "rt_ctype_tolower_loc"),
    "__ctype_get_mb_cur_max": ("i()", "rt_ctype_get_mb_cur_max"), "setlocale": ("p(w,p)", "rt_setlocale"),
    "__nl_langinfo_l": ("p(w,p)", "rt_nl_langinfo_l"),
    "btowc": ("w(w)", "rt_btowc"), "wctob": ("w(w)", "rt_wctob"), "mbrtowc": ("i(p,p,i,p)", "rt_mbrtowc"),
    "wcrtomb": ("i(p,w,p)", "rt_wcrtomb"), "__wctype_l": ("i(p,p)", "rt_wctype_l"),
    "__iswctype_l": ("w(w,i,p)", "rt_iswctype_l"), "__towlower_l": ("w(w,p)", "rt_towlower_l"),
    "__towupper_l": ("w(w,p)", "rt_towupper_l"),
    "strerror": ("p(w)", "rt_strerror"),
    "pthread_create": ("w(p,p,i,i)", "rt_pthread_create"), "pthread_join": ("w(i,p)", "rt_pthread_join"),
    "pthread_detach": ("w(i)", "rt_pthread_detach"), "pthread_attr_init": ("w(p)", "rt_pthread_attr_init"),
    "pthread_attr_destroy": ("w(p)", "rt_pthread_attr_destroy"),
    "pthread_attr_setstacksize": ("w(p,i)", "rt_pthread_attr_setstacksize"),
    "pthread_attr_setdetachstate": ("w(p,w)", "rt_pthread_attr_setdetachstate"),
    "pthread_attr_setschedparam": ("w(p,i)", "rt_pthread_attr_ignore"),
    "pthread_attr_setschedpolicy": ("w(p,i)", "rt_pthread_attr_ignore"),
    "pthread_setname_np": ("w(i,p)", "rt_pthread_setname_np"), "pthread_sigmask": ("w(w,p,p)", "rt_pthread_sigmask"),
    "pthread_setcanceltype": ("w(w,p)", "rt_pthread_setcanceltype"),
    "pthread_mutexattr_setprotocol": ("w(p,w)", "rt_pthread_mutexattr_setprotocol"),
    "pthread_cond_wait": ("w(p,p)", "rt_pthread_cond_wait"), "pthread_cond_timedwait": ("w(p,p,p)", "rt_pthread_cond_timedwait"),
    "sem_init": ("w(p,w,w)", "rt_sem_init"), "sem_destroy": ("w(p)", "rt_sem_destroy"), "sem_post": ("w(p)", "rt_sem_post"),
    "sem_wait": ("w(p)", "rt_sem_wait"), "sem_trywait": ("w(p)", "rt_sem_trywait"),
    "sem_timedwait": ("w(p,p)", "rt_sem_timedwait"),
    "dlopen": ("p(p,w)", "rt_dlopen"), "dlsym": ("i(p,p)", "rt_dlsym"), "dlclose": ("w(p)", "rt_dlclose"),
    "dlerror": ("p()", "rt_dlerror"), "dladdr": ("w(i,p)", "rt_dladdr"),
    "realpath": ("p(p,p)", "rt_realpath"),
    "opendir": ("p(p)", "rt_opendir"), "readdir64": ("p(p)", "rt_readdir"), "closedir": ("w(p)", "rt_closedir"),
    "dirfd": ("w(p)", "rt_dirfd"), "ioctl": ("w(w,i,i)", "rt_ioctl"),
    "dup": ("w(w)", "rt_dup"), "dup2": ("w(w,w)", "rt_dup2"),
    "open64": ("w(p,w,w)", "rt_open"),
    "close": ("w(w)", "rt_close"),
    "read": ("i(w,p,i)", "rt_read"),
    "write": ("i(w,p,i)", "rt_write"),
    "pread64": ("i(w,p,i,i)", "rt_pread"),
    "lseek64": ("i(w,i,w)", "rt_lseek"),
    "__fxstat64": ("w(w,w,p)", "rt_fxstat"),
    "mkdir": ("w(p,w)", "rt_mkdir"),
    "fopen": ("p(p,p)", "rt_fopen"),
    "fopen64": ("p(p,p)", "rt_fopen"),
    "fdopen": ("p(w,p)", "rt_fdopen"),
    "fclose": ("w(p)", "rt_fclose"),
    "fread": ("i(p,i,i,p)", "rt_fread"),
    "getc": ("w(p)", "rt_fgetc"),
    "fgetc": ("w(p)", "rt_fgetc"),
    "ungetc": ("w(w,p)", "rt_ungetc"),
    "fgets": ("p(p,w,p)", "rt_fgets"),
    "fseek": ("w(p,i,w)", "rt_fseek"),
    "fseeko64": ("w(p,i,w)", "rt_fseek"),
    "ftell": ("i(p)", "rt_ftell"),
    "ftello64": ("i(p)", "rt_ftell"),
    "rewind": ("v(p)", "rt_rewind"),
    "feof": ("w(p)", "rt_feof"),
    "ferror": ("w(p)", "rt_ferror"),
    "clearerr": ("v(p)", "rt_clearerr"),
    "fileno": ("w(p)", "rt_fileno"),
    "__xstat64": ("w(w,p,p)", "rt_xstat"), "__lxstat64": ("w(w,p,p)", "rt_xstat"),
    "access": ("w(p,w)", "rt_access"),
    "mmap64": ("i(i,i,w,w,w,i)", "rt_mmap"), "munmap": ("w(i,i)", "rt_munmap"),
    "mprotect": ("w(i,i,w)", "rt_mprotect"), "madvise": ("w(i,i,w)", "rt_madvise"),
    "mincore": ("w(i,i,p)", "rt_mincore"),
    "getpwuid": ("p(w)", "rt_getpwuid"), "socket": ("w(w,w,w)", "rt_socket"),
    "sigaction": ("w(w,p,p)", "rt_sigaction"), "signal": ("i(w,i)", "rt_signal"),
    "sigemptyset": ("w(p)", "rt_sigemptyset"), "sigfillset": ("w(p)", "rt_sigfillset"),
    "sigaddset": ("w(p,w)", "rt_sigaddset"), "sigprocmask": ("w(w,p,p)", "rt_sigprocmask"),
    "getpriority": ("w(w,w)", "rt_getpriority"), "setpriority": ("w(w,w,w)", "rt_setpriority"),
    "getpagesize": ("w()", "rt_getpagesize"), "getpid": ("w()", "rt_getpid"), "getuid": ("w()", "rt_getuid"),
    "geteuid": ("w()", "rt_getuid"), "getdtablesize": ("w()", "rt_getdtablesize"), "sysconf": ("i(w)", "rt_sysconf"),
    "gettext": ("p(p)", "rt_gettext"), "dgettext": ("p(p,p)", "rt_dgettext"),
    "__stack_chk_fail": ("v()", "rt_stack_chk_fail"), "abort": ("v()", "rt_abort"),
    "pthread_mutexattr_init": ("w(p)", "rt_pthread_mutexattr_init"),
    "pthread_mutexattr_settype": ("w(p,w)", "rt_pthread_mutexattr_settype"),
    "pthread_mutexattr_destroy": ("w(p)", "rt_pthread_mutexattr_destroy"),
    "__cxa_atexit": ("w(p,p,p)", "rt_cxa_atexit"),
    "isspace": ("w(w)", "rt_isspace"), "isalpha": ("w(w)", "rt_isalpha"), "isalnum": ("w(w)", "rt_isalnum"),
    "tolower": ("w(w)", "rt_tolower"), "strcasecmp": ("w(p,p)", "rt_strcasecmp"),
    "strncasecmp": ("w(p,p,i)", "rt_strncasecmp"),
    "logf": ("f(f)", "logf"), "powf": ("f(f,f)", "powf"), "acosf": ("f(f)", "acosf"), "asinf": ("f(f)", "asinf"),
    "atanf": ("f(f)", "atanf"), "atan2f": ("f(f,f)", "atan2f"), "sinf": ("f(f)", "sinf"), "cosf": ("f(f)", "cosf"),
    "tanf": ("f(f)", "tanf"), "expf": ("f(f)", "expf"), "fmodf": ("f(f,f)", "fmodf"), "fmod": ("d(d,d)", "fmod"),
    "exp": ("d(d)", "exp"), "log": ("d(d)", "log"), "pow": ("d(d,d)", "pow"), "sin": ("d(d)", "sin"),
    "cos": ("d(d)", "cos"), "atan2": ("d(d,d)", "atan2"),
    "clock_gettime": ("w(w,p)", "rt_clock_gettime"), "gettimeofday": ("w(p,p)", "rt_gettimeofday"),
    "nanosleep": ("w(p,p)", "rt_nanosleep"), "usleep": ("w(w)", "rt_usleep"),
    "getenv": ("p(p)", "rt_getenv"), "wcslen": ("i(p)", "rt_wcslen"), "wmemcpy": ("p(p,p,i)", "rt_wmemcpy"),
    "wmemset": ("p(p,w,i)", "rt_wmemset"),
    "pthread_cond_signal": ("w(p)", "rt_pthread_cond_signal"), "pthread_cond_broadcast": ("w(p)", "rt_pthread_cond_broadcast"),
    "pthread_cond_init": ("w(p,p)", "rt_pthread_cond_init"), "pthread_cond_destroy": ("w(p)", "rt_pthread_cond_destroy"), "pthread_key_delete": ("w(w)", "rt_pthread_key_delete"),
}

# Bridges that cannot be expressed as a plain signature.
HAND = {
    # unsigned __int128 division: a in rdi:rsi, b in rdx:rcx, result in rdx:rax
    "__udivti3": """void imp___udivti3(X86 *c) {
    unsigned __int128 a = ((unsigned __int128)c->r[6] << 64) | c->r[7], b = ((unsigned __int128)c->r[1] << 64) | c->r[2];
    if (!b) TRAP();
    unsigned __int128 q = a / b;
    c->r[0] = (uint64_t)q; c->r[2] = (uint64_t)(q >> 64); c->r[4] += 8;
}""",
    # glibc: once_control is an int, 0 = not run. Callback runs guest code.
    "pthread_once": """void imp_pthread_once(X86 *c) {
    volatile int *ctl = (volatile int *)(uintptr_t)c->r[7];
    uint64_t fn = c->r[6];
    if (rt_once_begin(ctl)) { guest_call(c, fn); rt_once_end(ctl); }
    c->r[0] = 0; c->r[4] += 8;
}""",
}
# Implemented directly in runtime/*.c (no generated bridge).
RUNTIME = {"snprintf", "sprintf", "vsnprintf", "vsprintf", "__vsnprintf_chk",
           "fprintf", "__fprintf_chk", "printf", "__printf_chk", "vfprintf",
           "_Unwind_RaiseException", "_Unwind_Resume", "_Unwind_Resume_or_Rethrow", "_Unwind_DeleteException",
           "_Unwind_GetLanguageSpecificData", "_Unwind_GetRegionStart", "_Unwind_GetIPInfo", "_Unwind_SetGR",
           "_Unwind_SetIP", "_Unwind_GetDataRelBase", "_Unwind_GetTextRelBase"}

HAND_PROTOS = ["int rt_once_begin(volatile int *ctl);", "void rt_once_end(volatile int *ctl);"]

INT_REGS = [7, 6, 2, 1, 8, 9]   # rdi rsi rdx rcx r8 r9 (indices into c->r)
CTYPE = {"i": "long", "p": "void *", "w": "int", "f": "float", "d": "double"}


def parse(sig):
    ret, rest = sig.split("(", 1)
    args = [a for a in rest.rstrip(")").split(",") if a]
    return ret, args


def bridge(name, sig, host):
    ret, args = parse(sig)
    vi = vf = stk = 0
    exprs = []
    for a in args:
        if a in "ipw":
            if vi < 6:
                src = f"c->r[{INT_REGS[vi]}]"
                vi += 1
            else:
                src = f"M64(c->r[4] + {8 + 8 * stk})"
                stk += 1
            exprs.append({"i": f"(long){src}", "p": f"(void *)(uintptr_t){src}", "w": f"(int){src}"}[a])
        else:
            if vf < 8:
                exprs.append(f"c->x[{vf}].{'f' if a == 'f' else 'g'}[0]")
                vf += 1
            else:
                src = f"(c->r[4] + {8 + 8 * stk})"
                stk += 1
                exprs.append(f"(*({CTYPE[a]} *)(uintptr_t){src})")
    call = f"{host}({', '.join(exprs)})"
    body = {
        "v": f"{call};",
        "i": f"c->r[0] = (uint64_t){call};",
        "p": f"c->r[0] = (uint64_t)(uintptr_t){call};",
        "w": f"c->r[0] = (uint32_t){call};",
        "f": f"{{ float r_ = {call}; c->x[0].q[0] = 0; c->x[0].q[1] = 0; c->x[0].f[0] = r_; }}",
        "d": f"{{ double r_ = {call}; c->x[0].q[1] = 0; c->x[0].g[0] = r_; }}",
    }[ret]
    return f"void imp_{name}(X86 *c) {{ {body} c->r[4] += 8; }}"


def proto(sig, host):
    ret, args = parse(sig)
    rt = {"v": "void", "i": "long", "p": "void *", "w": "int", "f": "float", "d": "double"}[ret]
    return f"{rt} {host}({', '.join(CTYPE[a] for a in args) or 'void'});"


def generate(names):
    """C source with bridges for `names` (imports without a signature get a trapping stub)."""
    out = ['#include "x86rt.h"', ""]
    hosts = {}
    for n in names:
        if n in SIGS:
            sig, host = SIGS[n]
            if host.startswith("rt_"):
                hosts[host] = proto(sig, host)
    out += sorted(hosts.values())
    # libc/libm prototypes come from the real headers
    out = out[:1] + ["#include <string.h>", "#include <stdlib.h>", "#include <ctype.h>", "#include <math.h>"] + out[1:]
    out.append("void imp_missing(X86 *c, const char *name);")
    out += HAND_PROTOS
    for n in names:
        if n in RUNTIME:
            continue
        if n in HAND:
            out.append(HAND[n])
        elif n in SIGS:
            out.append(bridge(n, *SIGS[n]))
        else:
            out.append(f'void imp_{n}(X86 *c) {{ imp_missing(c, "{n}"); }}')
    return "\n".join(out) + "\n"

# Weak undefined symbols that glibc defines: they must resolve to their bridge, not to 0, because
# code tests their address (libstdc++'s __gthread_active_p checks __pthread_key_create; with 0 it
# thinks the program is single-threaded and std::call_once fails with -1).
WEAK_PRESENT = {"__pthread_key_create"}
