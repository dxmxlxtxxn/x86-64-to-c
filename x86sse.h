/* SSE semantics for lifted code, written with GCC vector extensions (-> NEON). */
#pragma once
#include "x86rt.h"

typedef float    v4f  __attribute__((vector_size(16)));
typedef double   v2d  __attribute__((vector_size(16)));
typedef uint32_t v4u  __attribute__((vector_size(16)));
typedef int32_t  v4i  __attribute__((vector_size(16)));
typedef uint64_t v2u  __attribute__((vector_size(16)));
typedef int64_t  v2i  __attribute__((vector_size(16)));
typedef uint16_t v8u  __attribute__((vector_size(16)));
typedef int16_t  v8i  __attribute__((vector_size(16)));
typedef uint8_t  v16u __attribute__((vector_size(16)));
typedef int8_t   v16i __attribute__((vector_size(16)));

#define VF(x)  ((v4f)(x))
#define VD(x)  ((v2d)(x))
#define VU(x)  ((v4u)(x))
#define VI(x)  ((v4i)(x))
#define VQ(x)  ((v2u)(x))
#define VQI(x) ((v2i)(x))
#define VW(x)  ((v8u)(x))
#define VWI(x) ((v8i)(x))
#define VB(x)  ((v16u)(x))
#define VBI(x) ((v16i)(x))
typedef v4u X;   /* canonical xmm value type in lifted code */

typedef struct __attribute__((packed, may_alias)) { v4u v; } p128_t;
static inline X  ld128(uint64_t a) { return ((p128_t *)(uintptr_t)a)->v; }
static inline void st128(uint64_t a, X v) { ((p128_t *)(uintptr_t)a)->v = v; }
static inline X  ld32x(uint64_t a) { return (X){ M32(a), 0, 0, 0 }; }
static inline X  ld64x(uint64_t a) { uint64_t q = M64(a); return (X){ (uint32_t)q, (uint32_t)(q >> 32), 0, 0 }; }
static inline X  xq(uint64_t lo, uint64_t hi) { return (X){ (uint32_t)lo, (uint32_t)(lo >> 32), (uint32_t)hi, (uint32_t)(hi >> 32) }; }
static inline uint64_t q0(X a) { return VQ(a)[0]; }
static inline uint64_t q1(X a) { return VQ(a)[1]; }
static inline float  f0(X a) { return VF(a)[0]; }
static inline double d0(X a) { return VD(a)[0]; }
static inline X setf0(X a, float f)  { v4f r = VF(a); r[0] = f; return (X)r; }
static inline X setd0(X a, double d) { v2d r = VD(a); r[0] = d; return (X)r; }

/* bit select: m ? a : b, per bit */
static inline X sel(X m, X a, X b) { return (m & a) | (~m & b); }

/* ---- packed float ---- */
static inline X addps(X a, X b) { return (X)(VF(a) + VF(b)); }
static inline X subps(X a, X b) { return (X)(VF(a) - VF(b)); }
static inline X mulps(X a, X b) { return (X)(VF(a) * VF(b)); }
static inline X divps(X a, X b) { return (X)(VF(a) / VF(b)); }
static inline X minps(X a, X b) { return sel((X)(VF(a) < VF(b)), a, b); }
static inline X maxps(X a, X b) { return sel((X)(VF(a) > VF(b)), a, b); }
static inline X addpd(X a, X b) { return (X)(VD(a) + VD(b)); }
static inline X subpd(X a, X b) { return (X)(VD(a) - VD(b)); }
static inline X mulpd(X a, X b) { return (X)(VD(a) * VD(b)); }
static inline X divpd(X a, X b) { return (X)(VD(a) / VD(b)); }
static inline X minpd(X a, X b) { return sel((X)(VD(a) < VD(b)), a, b); }
static inline X maxpd(X a, X b) { return sel((X)(VD(a) > VD(b)), a, b); }
static inline X sqrtps(X a) { v4f f = VF(a); for (int i = 0; i < 4; i++) f[i] = __builtin_sqrtf(f[i]); return (X)f; }
static inline X sqrtpd(X a) { v2d f = VD(a); for (int i = 0; i < 2; i++) f[i] = __builtin_sqrt(f[i]); return (X)f; }
static inline X rcpps(X a)   { return (X)((v4f){1, 1, 1, 1} / VF(a)); }
static inline X rsqrtps(X a) { return rcpps(sqrtps(a)); }

/* ---- scalar float (upper lanes of dst kept) ---- */
static inline X addss(X a, X b) { return setf0(a, f0(a) + f0(b)); }
static inline X subss(X a, X b) { return setf0(a, f0(a) - f0(b)); }
static inline X mulss(X a, X b) { return setf0(a, f0(a) * f0(b)); }
static inline X divss(X a, X b) { return setf0(a, f0(a) / f0(b)); }
static inline X minss(X a, X b) { return f0(a) < f0(b) ? a : setf0(a, f0(b)); }
static inline X maxss(X a, X b) { return f0(a) > f0(b) ? a : setf0(a, f0(b)); }
static inline X sqrtss(X a, X b) { return setf0(a, __builtin_sqrtf(f0(b))); }
static inline X rcpss(X a, X b)  { return setf0(a, 1.0f / f0(b)); }
static inline X rsqrtss(X a, X b){ return setf0(a, 1.0f / __builtin_sqrtf(f0(b))); }
static inline X addsd(X a, X b) { return setd0(a, d0(a) + d0(b)); }
static inline X subsd(X a, X b) { return setd0(a, d0(a) - d0(b)); }
static inline X mulsd(X a, X b) { return setd0(a, d0(a) * d0(b)); }
static inline X divsd(X a, X b) { return setd0(a, d0(a) / d0(b)); }
static inline X minsd(X a, X b) { return d0(a) < d0(b) ? a : setd0(a, d0(b)); }
static inline X maxsd(X a, X b) { return d0(a) > d0(b) ? a : setd0(a, d0(b)); }
static inline X sqrtsd(X a, X b) { return setd0(a, __builtin_sqrt(d0(b))); }

/* ---- compares: predicate imm 0..7 = eq lt le unord neq nlt nle ord ---- */
static inline int fcmp(int p, double a, double b) {
    int un = a != a || b != b;
    switch (p & 7) {
    case 0: return !un && a == b;  case 1: return !un && a < b;
    case 2: return !un && a <= b;  case 3: return un;
    case 4: return un || a != b;   case 5: return un || !(a < b);
    case 6: return un || !(a <= b); default: return !un;
    }
}
static inline X cmpps(X a, X b, int p) { v4u r; for (int i = 0; i < 4; i++) r[i] = fcmp(p, VF(a)[i], VF(b)[i]) ? ~0u : 0; return r; }
static inline X cmpss(X a, X b, int p) { X r = a; r[0] = fcmp(p, f0(a), f0(b)) ? ~0u : 0; return r; }
static inline X cmppd(X a, X b, int p) { v2u r; for (int i = 0; i < 2; i++) r[i] = fcmp(p, VD(a)[i], VD(b)[i]) ? ~0ull : 0; return (X)r; }
static inline X cmpsd(X a, X b, int p) { v2u r = VQ(a); r[0] = fcmp(p, d0(a), d0(b)) ? ~0ull : 0; return (X)r; }

/* ---- conversions (x86: out of range / NaN -> "integer indefinite") ---- */
static inline uint32_t cvtt32(double v) { return (v != v || v >= 2147483648.0 || v < -2147483648.0) ? 0x80000000u : (uint32_t)(int32_t)v; }
static inline uint64_t cvtt64(double v) { return (v != v || v >= 9223372036854775808.0 || v < -9223372036854775808.0) ? 0x8000000000000000ull : (uint64_t)(int64_t)v; }
static inline uint32_t cvtn32(double v) { return cvtt32(__builtin_rint(v)); }
static inline uint64_t cvtn64(double v) { return cvtt64(__builtin_rint(v)); }
static inline X cvtdq2ps(X a)  { v4f r; for (int i = 0; i < 4; i++) r[i] = (float)VI(a)[i]; return (X)r; }
static inline X cvttps2dq(X a) { v4u r; for (int i = 0; i < 4; i++) r[i] = cvtt32(VF(a)[i]); return r; }
static inline X cvtps2dq(X a)  { v4u r; for (int i = 0; i < 4; i++) r[i] = cvtn32(__builtin_rintf(VF(a)[i])); return r; }
static inline X cvtps2pd(X a)  { return (X)(v2d){ VF(a)[0], VF(a)[1] }; }
static inline X cvtpd2ps(X a)  { return (X)(v4f){ (float)VD(a)[0], (float)VD(a)[1], 0, 0 }; }
static inline X cvtdq2pd(X a)  { return (X)(v2d){ VI(a)[0], VI(a)[1] }; }
static inline X cvttpd2dq(X a) { return (X){ cvtt32(VD(a)[0]), cvtt32(VD(a)[1]), 0, 0 }; }
static inline X cvtss2sd(X a, X b) { return setd0(a, f0(b)); }
static inline X cvtsd2ss(X a, X b) { return setf0(a, (float)d0(b)); }

/* ---- logic ---- */
static inline X pxor(X a, X b)  { return a ^ b; }
static inline X pand(X a, X b)  { return a & b; }
static inline X por(X a, X b)   { return a | b; }
static inline X pandn(X a, X b) { return ~a & b; }

/* ---- shuffles / unpacks ---- */
static inline X unpcklps(X a, X b) { return __builtin_shuffle(a, b, (v4u){0, 4, 1, 5}); }
static inline X unpckhps(X a, X b) { return __builtin_shuffle(a, b, (v4u){2, 6, 3, 7}); }
static inline X unpcklpd(X a, X b) { return (X)__builtin_shuffle(VQ(a), VQ(b), (v2u){0, 2}); }
static inline X unpckhpd(X a, X b) { return (X)__builtin_shuffle(VQ(a), VQ(b), (v2u){1, 3}); }
static inline X movlhps(X a, X b)  { return (X)__builtin_shuffle(VQ(a), VQ(b), (v2u){0, 2}); }
static inline X movhlps(X a, X b)  { return (X)__builtin_shuffle(VQ(a), VQ(b), (v2u){3, 1}); }
static inline X punpcklbw(X a, X b) { return (X)__builtin_shuffle(VB(a), VB(b), (v16u){0,16,1,17,2,18,3,19,4,20,5,21,6,22,7,23}); }
static inline X punpckhbw(X a, X b) { return (X)__builtin_shuffle(VB(a), VB(b), (v16u){8,24,9,25,10,26,11,27,12,28,13,29,14,30,15,31}); }
static inline X punpcklwd(X a, X b) { return (X)__builtin_shuffle(VW(a), VW(b), (v8u){0,8,1,9,2,10,3,11}); }
static inline X punpckhwd(X a, X b) { return (X)__builtin_shuffle(VW(a), VW(b), (v8u){4,12,5,13,6,14,7,15}); }
static inline X punpckldq(X a, X b) { return unpcklps(a, b); }
static inline X punpckhdq(X a, X b) { return unpckhps(a, b); }
static inline X punpcklqdq(X a, X b) { return unpcklpd(a, b); }
static inline X punpckhqdq(X a, X b) { return unpckhpd(a, b); }
static inline X shufps(X a, X b, int i) { return (X){ a[i & 3], a[(i >> 2) & 3], b[(i >> 4) & 3], b[(i >> 6) & 3] }; }
static inline X shufpd(X a, X b, int i) { return (X)(v2u){ VQ(a)[i & 1], VQ(b)[(i >> 1) & 1] }; }
static inline X pshufd(X a, int i)  { return (X){ a[i & 3], a[(i >> 2) & 3], a[(i >> 4) & 3], a[(i >> 6) & 3] }; }
static inline X pshuflw(X a, int i) { v8u w = VW(a), r = w; for (int k = 0; k < 4; k++) r[k] = w[(i >> (2 * k)) & 3]; return (X)r; }
static inline X pshufhw(X a, int i) { v8u w = VW(a), r = w; for (int k = 0; k < 4; k++) r[4 + k] = w[4 + ((i >> (2 * k)) & 3)]; return (X)r; }

/* ---- packed integer ---- */
static inline X paddb(X a, X b) { return (X)(VB(a) + VB(b)); }
static inline X paddw(X a, X b) { return (X)(VW(a) + VW(b)); }
static inline X paddd(X a, X b) { return a + b; }
static inline X paddq(X a, X b) { return (X)(VQ(a) + VQ(b)); }
static inline X psubb(X a, X b) { return (X)(VB(a) - VB(b)); }
static inline X psubw(X a, X b) { return (X)(VW(a) - VW(b)); }
static inline X psubd(X a, X b) { return a - b; }
static inline X psubq(X a, X b) { return (X)(VQ(a) - VQ(b)); }
static inline X pmullw(X a, X b) { return (X)(VW(a) * VW(b)); }
static inline X pmuludq(X a, X b) { return (X)(v2u){ (uint64_t)a[0] * b[0], (uint64_t)a[2] * b[2] }; }
static inline X pcmpeqb(X a, X b) { return (X)(VB(a) == VB(b)); }
static inline X pcmpeqw(X a, X b) { return (X)(VW(a) == VW(b)); }
static inline X pcmpeqd(X a, X b) { return (X)(a == b); }
static inline X pcmpgtb(X a, X b) { return (X)(VBI(a) > VBI(b)); }
static inline X pcmpgtw(X a, X b) { return (X)(VWI(a) > VWI(b)); }
static inline X pcmpgtd(X a, X b) { return (X)(VI(a) > VI(b)); }
static inline X pminub(X a, X b) { v16u x = VB(a), y = VB(b); return sel((X)(x < y), (X)x, (X)y); }
static inline X pmaxub(X a, X b) { v16u x = VB(a), y = VB(b); return sel((X)(x > y), (X)x, (X)y); }
static inline X pminsw(X a, X b) { v8i x = VWI(a), y = VWI(b); return sel((X)(x < y), (X)x, (X)y); }
static inline X pmaxsw(X a, X b) { v8i x = VWI(a), y = VWI(b); return sel((X)(x > y), (X)x, (X)y); }
static inline X pavgb(X a, X b) { v16u x = VB(a), y = VB(b), r; for (int i = 0; i < 16; i++) r[i] = (x[i] + y[i] + 1) >> 1; return (X)r; }
static inline X paddusb(X a, X b) { v16u x = VB(a), y = VB(b), r; for (int i = 0; i < 16; i++) { unsigned s = x[i] + y[i]; r[i] = s > 255 ? 255 : s; } return (X)r; }
static inline X psubusb(X a, X b) { v16u x = VB(a), y = VB(b), r; for (int i = 0; i < 16; i++) r[i] = x[i] > y[i] ? x[i] - y[i] : 0; return (X)r; }
static inline X pmulhw(X a, X b) { v8i x = VWI(a), y = VWI(b), r; for (int i = 0; i < 8; i++) r[i] = (int16_t)(((int32_t)x[i] * y[i]) >> 16); return (X)r; }
static inline X pmaddwd(X a, X b) { v8i x = VWI(a), y = VWI(b); v4i r; for (int i = 0; i < 4; i++) r[i] = (int32_t)((uint32_t)(x[2*i] * y[2*i]) + (uint32_t)(x[2*i+1] * y[2*i+1])); return (X)r; }
static inline X psadbw(X a, X b) { v16u x = VB(a), y = VB(b); uint64_t s0 = 0, s1 = 0; for (int i = 0; i < 8; i++) { s0 += x[i] > y[i] ? x[i] - y[i] : y[i] - x[i]; s1 += x[i+8] > y[i+8] ? x[i+8] - y[i+8] : y[i+8] - x[i+8]; } return xq(s0, s1); }
static inline uint8_t sat8u(int v)  { return v < 0 ? 0 : v > 255 ? 255 : v; }
static inline int8_t  sat8s(int v)  { return v < -128 ? -128 : v > 127 ? 127 : v; }
static inline int16_t sat16s(int v) { return v < -32768 ? -32768 : v > 32767 ? 32767 : v; }
static inline X packuswb(X a, X b) { v8i x = VWI(a), y = VWI(b); v16u r; for (int i = 0; i < 8; i++) { r[i] = sat8u(x[i]); r[i+8] = sat8u(y[i]); } return (X)r; }
static inline X packsswb(X a, X b) { v8i x = VWI(a), y = VWI(b); v16i r; for (int i = 0; i < 8; i++) { r[i] = sat8s(x[i]); r[i+8] = sat8s(y[i]); } return (X)r; }
static inline X packssdw(X a, X b) { v4i x = VI(a), y = VI(b); v8i r; for (int i = 0; i < 4; i++) { r[i] = sat16s(x[i]); r[i+4] = sat16s(y[i]); } return (X)r; }

/* shifts: count is a 64-bit value (imm or low qword of xmm) */
static inline X psllw(X a, uint64_t n) { return n > 15 ? (X){0} : (X)(VW(a) << (uint16_t)n); }
static inline X psrlw(X a, uint64_t n) { return n > 15 ? (X){0} : (X)(VW(a) >> (uint16_t)n); }
static inline X psraw(X a, uint64_t n) { return (X)(VWI(a) >> (int16_t)(n > 15 ? 15 : n)); }
static inline X pslld(X a, uint64_t n) { return n > 31 ? (X){0} : a << (uint32_t)n; }
static inline X psrld(X a, uint64_t n) { return n > 31 ? (X){0} : a >> (uint32_t)n; }
static inline X psrad(X a, uint64_t n) { return (X)(VI(a) >> (int32_t)(n > 31 ? 31 : n)); }
static inline X psllq(X a, uint64_t n) { return n > 63 ? (X){0} : (X)(VQ(a) << n); }
static inline X psrlq(X a, uint64_t n) { return n > 63 ? (X){0} : (X)(VQ(a) >> n); }
static inline X pslldq(X a, uint64_t n) { v16u s = VB(a), r = {0}; if (n > 15) n = 16; for (int i = (int)n; i < 16; i++) r[i] = s[i - n]; return (X)r; }
static inline X psrldq(X a, uint64_t n) { v16u s = VB(a), r = {0}; if (n > 15) n = 16; for (int i = 0; i + (int)n < 16; i++) r[i] = s[i + n]; return (X)r; }
static inline X palignr(X a, X b, int n) { uint8_t t[32]; v16u x = VB(a), y = VB(b); v16u r; for (int i = 0; i < 16; i++) { t[i] = y[i]; t[i+16] = x[i]; } for (int i = 0; i < 16; i++) r[i] = (i + n < 32) ? t[i + n] : 0; return (X)r; }

static inline uint32_t movmskps(X a) { return (a[0] >> 31) | ((a[1] >> 31) << 1) | ((a[2] >> 31) << 2) | ((a[3] >> 31) << 3); }
static inline uint32_t movmskpd(X a) { return (uint32_t)((VQ(a)[0] >> 63) | ((VQ(a)[1] >> 63) << 1)); }
static inline uint32_t pmovmskb(X a) { v16u b = VB(a); uint32_t r = 0; for (int i = 0; i < 16; i++) r |= (uint32_t)(b[i] >> 7) << i; return r; }
