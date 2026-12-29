/* glibc-compatible "C" locale for translated code.
 *
 * libstdc++ (statically linked in the image, GNU locale model) reads glibc's struct
 * __locale_struct directly: __ctype_b / __ctype_tolower / __ctype_toupper tables at offsets
 * 104/112/120 and the ctype bit layout of glibc's little-endian table. So the locale object
 * and tables live in guest-visible memory with exactly that layout. Only "C"/"POSIX" exist.
 *
 * Area layout (rt_locale_area(), 8 KB):
 *   +0x000 struct __locale_struct: __locales[13] (NULL), __ctype_b, __ctype_tolower,
 *          __ctype_toupper, __names[13] (-> "C")
 *   +0x300 "C"  +0x302 "."  +0x304 "ANSI_X3.4-1968"
 *   +0x380 u64 cell = __ctype_b   +0x388 = __ctype_tolower   +0x390 = __ctype_toupper
 *   +0x3a0 current uselocale() locale (-1 = LC_GLOBAL_LOCALE)
 *   +0x400 u16 ctype_b[384]   +0x800 i32 tolower[384]   +0x1000 i32 toupper[384]  (index c+128)
 *   +0x1ff8 initialised flag */
#include <stdint.h>

uint8_t *rt_locale_area(void);      /* platform: 8 KB, 8-byte aligned, guest-visible */
int *rt_errno_location(void);

#define W16(o, v) (*(volatile uint16_t *)(A + (o)) = (uint16_t)(v))
#define W32(o, v) (*(volatile int32_t *)(A + (o)) = (int32_t)(v))
#define W64(o, v) (*(volatile uint64_t *)(A + (o)) = (uint64_t)(v))

static uint16_t ctype_bits(int c) {
    if (c < 0 || c > 127) return 0;
    int upper = c >= 65 && c <= 90, lower = c >= 97 && c <= 122, digit = c >= 48 && c <= 57;
    int alpha = upper || lower, alnum = alpha || digit;
    int xdigit = digit || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);
    int space = c == 32 || (c >= 9 && c <= 13), blank = c == 32 || c == 9;
    int cntrl = c < 32 || c == 127, print = c >= 32 && c <= 126, graph = c >= 33 && c <= 126;
    int punct = graph && !alnum;
    return (uint16_t)((upper ? 0x100 : 0) | (lower ? 0x200 : 0) | (alpha ? 0x400 : 0) | (digit ? 0x800 : 0) |
                      (xdigit ? 0x1000 : 0) | (space ? 0x2000 : 0) | (print ? 0x4000 : 0) | (graph ? 0x8000 : 0) |
                      (blank ? 0x1 : 0) | (cntrl ? 0x2 : 0) | (punct ? 0x4 : 0) | (alnum ? 0x8 : 0));
}

static uint8_t *area(void) {
    uint8_t *A = rt_locale_area();
    if (*(volatile uint64_t *)(A + 0x1ff8)) return A;
    uint64_t base = (uint64_t)(uintptr_t)A;
    for (int i = 0; i < 0x2000; i += 8) W64(i, 0);
    W64(104, base + 0x400 + 256); W64(112, base + 0x800 + 512); W64(120, base + 0x1000 + 512);
    for (int i = 0; i < 13; i++) W64(128 + 8 * i, base + 0x300);
    const char *s = "C\0.\0ANSI_X3.4-1968";
    for (int i = 0; i < 19; i++) A[0x300 + i] = (uint8_t)s[i];
    W64(0x380, base + 0x400 + 256); W64(0x388, base + 0x800 + 512); W64(0x390, base + 0x1000 + 512);
    W64(0x3a0, ~0ull);
    for (int c = -128; c < 256; c++) {
        W16(0x400 + 2 * (c + 128), ctype_bits(c));
        W32(0x800 + 4 * (c + 128), c >= 65 && c <= 90 ? c + 32 : c);
        W32(0x1000 + 4 * (c + 128), c >= 97 && c <= 122 ? c - 32 : c);
    }
    W64(0x1ff8, 1);
    return A;
}

static int is_c(const char *n) {
    return !n || !n[0] || (n[0] == 'C' && !n[1]) ||
           (n[0] == 'P' && n[1] == 'O' && n[2] == 'S' && n[3] == 'I' && n[4] == 'X' && !n[5]);
}

void *rt_newlocale(int mask, const char *name, void *base) {
    (void)mask; (void)base;
    uint8_t *A = area();
    if (!is_c(name)) { *rt_errno_location() = 2; return 0; }     /* ENOENT */
    return A;
}
void *rt_duplocale(void *l) { (void)l; return area(); }
void rt_freelocale(void *l) { (void)l; }
void *rt_uselocale(void *l) {
    uint8_t *A = area();
    uint64_t old = *(volatile uint64_t *)(A + 0x3a0);
    if (l) W64(0x3a0, (uint64_t)(uintptr_t)l);
    return (void *)(uintptr_t)old;
}
void *rt_ctype_b_loc(void) { return area() + 0x380; }
void *rt_ctype_tolower_loc(void) { return area() + 0x388; }
long rt_ctype_get_mb_cur_max(void) { return 1; }
void *rt_setlocale(int cat, const char *name) { (void)cat; uint8_t *A = area(); return is_c(name) ? A + 0x300 : 0; }
void *rt_nl_langinfo_l(int item, void *l) {
    (void)l; uint8_t *A = area();
    if (item == 0x10000) return A + 0x302;     /* RADIXCHAR */
    if (item == 14) return A + 0x304;          /* CODESET */
    return A + 0x301;                          /* "" */
}

/* Wide characters, "C" locale = ASCII: bytes >= 0x80 are not characters (EILSEQ / WEOF / EOF). */
unsigned rt_btowc(int c) { return c >= 0 && c < 128 ? (unsigned)c : 0xffffffffu; }
int rt_wctob(unsigned wc) { return wc < 128 ? (int)wc : -1; }
long rt_mbrtowc(void *pwc, const void *s, long n, void *ps) {
    (void)ps;
    if (!s) return 0;
    if (n == 0) return -2;
    uint8_t b = *(const volatile uint8_t *)s;
    if (b >= 128) { *rt_errno_location() = 84; return -1; }      /* EILSEQ */
    if (pwc) *(volatile uint32_t *)pwc = b;
    return b ? 1 : 0;
}
long rt_wcrtomb(void *s, unsigned wc, void *ps) {
    (void)ps;
    if (!s) return 1;
    if (wc >= 128) { *rt_errno_location() = 84; return -1; }
    *(volatile uint8_t *)s = (uint8_t)wc;
    return 1;
}
/* wctype_t is the ctype bit mask (libstdc++ only hands it back to iswctype) */
unsigned long rt_wctype_l(const char *n, void *l) {
    (void)l;
    static const char *const names[12] = {"upper", "lower", "alpha", "digit", "xdigit", "space", "print", "graph",
                                          "blank", "cntrl", "punct", "alnum"};
    static const uint16_t bits[12] = {0x100, 0x200, 0x400, 0x800, 0x1000, 0x2000, 0x4000, 0x8000, 0x1, 0x2, 0x4, 0x8};
    for (int i = 0; i < 12; i++) {
        const char *a = names[i], *b = n;
        while (*a && *a == *b) a++, b++;
        if (!*a && !*b) return bits[i];
    }
    return 0;
}
int rt_iswctype_l(unsigned wc, unsigned long desc, void *l) {
    (void)l;
    return wc < 128 ? (int)(ctype_bits((int)wc) & desc) : 0;
}
unsigned rt_towlower_l(unsigned wc, void *l) { (void)l; return wc >= 65 && wc <= 90 ? wc + 32 : wc; }
unsigned rt_towupper_l(unsigned wc, void *l) { (void)l; return wc >= 97 && wc <= 122 ? wc - 32 : wc; }
