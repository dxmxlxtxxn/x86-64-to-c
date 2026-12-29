/* printf-family formatting for lifted code.
 * Arguments come from an x86-64 SysV va_list (guest memory); each conversion is
 * rendered by the host snprintf with a normalised spec. Output follows glibc where
 * glibc and newlib differ (%p, "(nil)", "(null)").
 */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include "x86rt.h"
#include "rt_format.h"

static uint64_t va_int(xva_t *v) {
    uint64_t r;
    if (v->gp_offset < 48) { r = M64(v->reg_save_area + v->gp_offset); v->gp_offset += 8; }
    else { r = M64(v->overflow_arg_area); v->overflow_arg_area += 8; }
    return r;
}

static double va_dbl(xva_t *v) {
    uint64_t bits;
    if (v->fp_offset < 176) { bits = M64(v->reg_save_area + v->fp_offset); v->fp_offset += 16; }
    else { bits = M64(v->overflow_arg_area); v->overflow_arg_area += 8; }
    double d; memcpy(&d, &bits, 8); return d;
}

/* x87 80-bit long double (always in the overflow area, 16-byte aligned) -> double */
static double va_ldbl(xva_t *v) {
    uint64_t a = (v->overflow_arg_area + 15) & ~15ull;
    uint64_t mant = M64(a); uint16_t se = M16(a + 8);
    v->overflow_arg_area = a + 16;
    int sign = se >> 15, exp = se & 0x7fff;
    double d;
    if (exp == 0 && mant == 0) d = 0;
    else if (exp == 0x7fff) d = (mant << 1) ? __builtin_nan("") : __builtin_inf();
    else d = __builtin_ldexp((double)mant, exp - 16383 - 63);
    return sign ? -d : d;
}

typedef struct { char *buf; size_t cap, len; } out_t;

static void put(out_t *o, const char *s, size_t n) {
    for (size_t i = 0; i < n; i++, o->len++)
        if (o->len + 1 < o->cap) o->buf[o->len] = s[i];
}

int rt_vformat(char *buf, size_t cap, const char *fmt, xva_t *v) {
    out_t o = { buf, cap, 0 };
    char tmp[512], spec[32];
    for (const char *p = fmt; *p; ) {
        if (*p != '%') { const char *q = p; while (*q && *q != '%') q++; put(&o, p, q - p); p = q; continue; }
        const char *start = p++;
        if (*p == '%') { put(&o, "%", 1); p++; continue; }
        char flags[8]; int nf = 0;
        while (*p && strchr("-+ #0'", *p)) { if (nf < 7 && *p != '\'') flags[nf++] = *p; p++; }
        flags[nf] = 0;
        int width = -1, prec = -1;
        if (*p == '*') { width = (int)va_int(v); p++; } else if (*p >= '0' && *p <= '9') { width = 0; while (*p >= '0' && *p <= '9') width = width * 10 + (*p++ - '0'); }
        if (*p == '.') { p++; prec = 0; if (*p == '*') { prec = (int)va_int(v); p++; } else while (*p >= '0' && *p <= '9') prec = prec * 10 + (*p++ - '0'); }
        int len = 0;   /* 0 int, 1 char, 2 short, 3 long/long long/size_t/intmax/ptrdiff, 4 long double */
        for (;;) {
            if (*p == 'h') { len = (p[1] == 'h') ? (p += 2, 1) : (p++, 2); }
            else if (*p == 'l') { len = 3; p += (p[1] == 'l') ? 2 : 1; }
            else if (*p == 'z' || *p == 'j' || *p == 't' || *p == 'q') { len = 3; p++; }
            else if (*p == 'L') { len = 4; p++; }
            else break;
        }
        char conv = *p ? *p++ : 0;
        if (width < 0 && width != -1) { /* '*' gave a negative width: left-justify */ if (nf < 7) { flags[nf++] = '-'; flags[nf] = 0; } width = -width; }
        if (prec < -1) prec = -1;
        /* spec = % flags [width] [.prec] */
        int k = snprintf(spec, sizeof spec, "%%%s", flags);
        if (width >= 0) k += snprintf(spec + k, sizeof spec - k, "%d", width);
        if (prec >= 0) k += snprintf(spec + k, sizeof spec - k, ".%d", prec);
        int n = 0;
        switch (conv) {
        case 'd': case 'i': {
            uint64_t x = va_int(v); long long s =
                len == 1 ? (signed char)x : len == 2 ? (short)x : len == 3 ? (long long)x : (int)x;
            snprintf(spec + k, sizeof spec - k, "lld"); n = snprintf(tmp, sizeof tmp, spec, s); break; }
        case 'u': case 'x': case 'X': case 'o': {
            uint64_t x = va_int(v); unsigned long long u =
                len == 1 ? (unsigned char)x : len == 2 ? (unsigned short)x : len == 3 ? x : (unsigned)x;
            snprintf(spec + k, sizeof spec - k, "ll%c", conv); n = snprintf(tmp, sizeof tmp, spec, u); break; }
        case 'c': {
            int ch = (int)va_int(v);
            snprintf(spec + k, sizeof spec - k, "c"); n = snprintf(tmp, sizeof tmp, spec, ch); break; }
        case 's': {
            const char *s = (const char *)(uintptr_t)va_int(v);
            if (!s) s = (prec < 0 || prec >= 6) ? "(null)" : "";
            snprintf(spec + k, sizeof spec - k, "s");
            int need = snprintf(NULL, 0, spec, s);
            if ((size_t)need < sizeof tmp) n = snprintf(tmp, sizeof tmp, spec, s);
            else { /* long string: emit padding + string directly */
                size_t sl = strlen(s); if (prec >= 0 && (size_t)prec < sl) sl = prec;
                int pad = width > (int)sl ? width - (int)sl : 0, left = strchr(flags, '-') != 0;
                if (!left) for (int i = 0; i < pad; i++) put(&o, " ", 1);
                put(&o, s, sl);
                if (left) for (int i = 0; i < pad; i++) put(&o, " ", 1);
                continue;
            }
            break; }
        case 'p': {
            uint64_t x = va_int(v);
            if (!x) { snprintf(spec + k, sizeof spec - k, "s"); n = snprintf(tmp, sizeof tmp, spec, "(nil)"); }
            else { k = snprintf(spec, sizeof spec, "%%#%s", flags);
                   if (width >= 0) k += snprintf(spec + k, sizeof spec - k, "%d", width);
                   if (prec >= 0) k += snprintf(spec + k, sizeof spec - k, ".%d", prec);
                   snprintf(spec + k, sizeof spec - k, "llx"); n = snprintf(tmp, sizeof tmp, spec, (unsigned long long)x); }
            break; }
        case 'f': case 'F': case 'e': case 'E': case 'g': case 'G': case 'a': case 'A': {
            double d = len == 4 ? va_ldbl(v) : va_dbl(v);
            snprintf(spec + k, sizeof spec - k, "%c", conv); n = snprintf(tmp, sizeof tmp, spec, d); break; }
        case 'n': {
            uint64_t ptr = va_int(v);
            if (len == 3) M64(ptr) = o.len; else if (len == 2) M16(ptr) = (uint16_t)o.len;
            else if (len == 1) M8(ptr) = (uint8_t)o.len; else M32(ptr) = (uint32_t)o.len;
            continue; }
        default:   /* unknown conversion: print it verbatim, like glibc */
            put(&o, start, p - start); continue;
        }
        if (n < 0) n = 0;
        if ((size_t)n >= sizeof tmp) n = sizeof tmp - 1;
        put(&o, tmp, n);
    }
    if (cap) buf[o.len < cap ? o.len : cap - 1] = 0;
    return (int)o.len;
}

/* Build a va_list for a variadic guest call whose fixed integer args are `nfixed`. */
static void va_from_regs(X86 *c, int nfixed, xva_t *v, uint8_t save[176]) {
    static const int ireg[6] = { 7, 6, 2, 1, 8, 9 };
    for (int i = 0; i < 6; i++) memcpy(save + 8 * i, &c->r[ireg[i]], 8);
    for (int i = 0; i < 8; i++) memcpy(save + 48 + 16 * i, &c->x[i], 16);
    v->gp_offset = 8 * nfixed; v->fp_offset = 48;
    v->overflow_arg_area = c->r[4] + 8;            /* above the return address */
    v->reg_save_area = (uint64_t)(uintptr_t)save;
}

void imp_snprintf(X86 *c) {
    uint8_t save[176]; xva_t v; va_from_regs(c, 3, &v, save);
    c->r[0] = (uint32_t)rt_vformat((char *)(uintptr_t)c->r[7], c->r[6], (const char *)(uintptr_t)c->r[2], &v);
    c->r[4] += 8;
}
void imp_sprintf(X86 *c) {
    uint8_t save[176]; xva_t v; va_from_regs(c, 2, &v, save);
    c->r[0] = (uint32_t)rt_vformat((char *)(uintptr_t)c->r[7], (size_t)-1 >> 1, (const char *)(uintptr_t)c->r[6], &v);
    c->r[4] += 8;
}
void imp_vsnprintf(X86 *c) {
    /* glibc advances the caller's va_list in place */
    c->r[0] = (uint32_t)rt_vformat((char *)(uintptr_t)c->r[7], c->r[6], (const char *)(uintptr_t)c->r[2], (xva_t *)(uintptr_t)c->r[1]);
    c->r[4] += 8;
}
/* __vsnprintf_chk(s, maxlen, flag, slen, fmt, va): fortified vsnprintf */
void imp___vsnprintf_chk(X86 *c) {
    if (c->r[1] < c->r[6]) TRAP();                    /* glibc __chk_fail: buffer smaller than maxlen */
    c->r[0] = (uint32_t)rt_vformat((char *)(uintptr_t)c->r[7], c->r[6], (const char *)(uintptr_t)c->r[8], (xva_t *)(uintptr_t)c->r[9]);
    c->r[4] += 8;
}
void imp_vsprintf(X86 *c) {
    c->r[0] = (uint32_t)rt_vformat((char *)(uintptr_t)c->r[7], (size_t)-1 >> 1, (const char *)(uintptr_t)c->r[6], (xva_t *)(uintptr_t)c->r[2]);
    c->r[4] += 8;
}

/* printf to a FILE (runtime/rt_fs.c): format into a buffer, then one fwrite. */
uint64_t rt_fwrite(const void *b, uint64_t sz, uint64_t n, void *f);
void *rt_stdout_file(void);
static char fbuf[65536];
static void to_file(X86 *c, void *f, const char *fmt, xva_t *v) {
    int n = rt_vformat(fbuf, sizeof fbuf, fmt, v);
    size_t k = (size_t)n < sizeof fbuf ? (size_t)n : sizeof fbuf - 1;
    c->r[0] = (k == 0 || rt_fwrite(fbuf, 1, k, f) == k) ? (uint32_t)n : 0xffffffffu;
    c->r[4] += 8;
}
void imp_fprintf(X86 *c) {
    uint8_t save[176]; xva_t v; va_from_regs(c, 2, &v, save);
    to_file(c, (void *)(uintptr_t)c->r[7], (const char *)(uintptr_t)c->r[6], &v);
}
void imp___fprintf_chk(X86 *c) {
    uint8_t save[176]; xva_t v; va_from_regs(c, 3, &v, save);
    to_file(c, (void *)(uintptr_t)c->r[7], (const char *)(uintptr_t)c->r[2], &v);
}
void imp_printf(X86 *c) {
    uint8_t save[176]; xva_t v; va_from_regs(c, 1, &v, save);
    to_file(c, rt_stdout_file(), (const char *)(uintptr_t)c->r[7], &v);
}
void imp___printf_chk(X86 *c) {
    uint8_t save[176]; xva_t v; va_from_regs(c, 2, &v, save);
    to_file(c, rt_stdout_file(), (const char *)(uintptr_t)c->r[6], &v);
}
void imp_vfprintf(X86 *c) {
    to_file(c, (void *)(uintptr_t)c->r[7], (const char *)(uintptr_t)c->r[6], (xva_t *)(uintptr_t)c->r[2]);
}
