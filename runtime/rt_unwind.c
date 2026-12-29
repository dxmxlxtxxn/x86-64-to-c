/* x86-64 Itanium C++ ABI unwinder (the libgcc_s _Unwind_* API) over the lifted guest stack.
 *
 * The lifted code keeps the x86 stack byte-for-byte (return addresses and callee-saved
 * pushes are real memory writes), so frames are walked with the original .eh_frame CFI.
 * The personality routine (__gxx_personality_v0, statically linked into the image) is
 * guest code and is called with guest_call(). A found landing pad is "installed" by
 * writing the target register state into c->r and setting c->unw: every lifted call
 * site then returns at once, until the frame whose rsp equals c->unw_sp, which reloads
 * the registers and jumps to its landing pad (see lifter.py unwchk()).
 */
#include <stdint.h>
#include <string.h>
#include "../x86rt.h"

#ifndef RT_EH_FRAME_HDR_INIT
#define RT_EH_FRAME_HDR_INIT 0
#endif
uint64_t rt_eh_frame_hdr = RT_EH_FRAME_HDR_INIT;   /* guest address of .eh_frame_hdr (set at startup) */

enum { URC_NO_REASON = 0, URC_FATAL_PHASE2 = 2, URC_FATAL_PHASE1 = 3, URC_END_OF_STACK = 5,
       URC_HANDLER_FOUND = 6, URC_INSTALL_CONTEXT = 7, URC_CONTINUE_UNWIND = 8 };
enum { UA_SEARCH = 1, UA_CLEANUP = 2, UA_HANDLER_FRAME = 4 };

#define NREG 17   /* DWARF x86-64: rax rdx rcx rbx rsi rdi rbp rsp r8..r15, 16 = return address */
static const int dw2x86[16] = {0, 2, 1, 3, 6, 7, 5, 4, 8, 9, 10, 11, 12, 13, 14, 15};

typedef struct {               /* what the personality routine sees as _Unwind_Context* */
    uint64_t reg[NREG];        /* register values in this frame; reg[7] = rsp */
    uint64_t cfa, ip, lsda, func, pers;
} Ctx;

enum { R_UNDEF, R_SAME, R_OFF, R_VALOFF, R_REG };
typedef struct { uint8_t how; int64_t v; } Rule;
typedef struct { Rule r[NREG]; int cfa_reg; int64_t cfa_off; } Row;

/* ---- encoded pointers ---- */
static uint64_t uleb(uint64_t *p) {
    uint64_t r = 0; int s = 0; uint8_t b;
    do { b = M8(*p); (*p)++; r |= (uint64_t)(b & 0x7f) << s; s += 7; } while (b & 0x80);
    return r;
}
static int64_t sleb(uint64_t *p) {
    int64_t r = 0; int s = 0; uint8_t b;
    do { b = M8(*p); (*p)++; r |= (int64_t)(b & 0x7f) << s; s += 7; } while (b & 0x80);
    if (s < 64 && (b & 0x40)) r |= -((int64_t)1 << s);
    return r;
}
static uint64_t enc_ptr(uint64_t *p, uint8_t enc, uint64_t datarel) {
    uint64_t at = *p, v;
    if (enc == 0xff) return 0;
    switch (enc & 0x0f) {
    case 0x00: case 0x04: v = M64(at); *p += 8; break;
    case 0x0c: v = M64(at); *p += 8; break;
    case 0x01: v = uleb(p); break;
    case 0x09: v = (uint64_t)sleb(p); break;
    case 0x02: v = M16(at); *p += 2; break;
    case 0x0a: v = (uint64_t)(int64_t)(int16_t)M16(at); *p += 2; break;
    case 0x03: v = M32(at); *p += 4; break;
    case 0x0b: v = (uint64_t)(int64_t)(int32_t)M32(at); *p += 4; break;
    default: TRAP();
    }
    if (v == 0 && !(enc & 0x70)) return 0;
    switch (enc & 0x70) {
    case 0x00: break;   /* absolute: .eh_frame has no relocations in this image */
    case 0x10: v += at; break;
    case 0x30: v += datarel; break;
    default: TRAP();
    }
    if (enc & 0x80) v = M64(v);
    return v;
}

/* ---- FDE lookup through .eh_frame_hdr's sorted table ---- */
static uint64_t find_fde(uint64_t pc) {
    uint64_t h = rt_eh_frame_hdr, p = h + 4;
    if (!h || M8(h) != 1) return 0;
    uint8_t ptr_enc = M8(h + 1), cnt_enc = M8(h + 2), tab_enc = M8(h + 3);
    enc_ptr(&p, ptr_enc, h);
    uint64_t n = enc_ptr(&p, cnt_enc, h);
    if (tab_enc != 0x3b) TRAP();               /* datarel sdata4 pairs */
    uint64_t lo = 0, hi = n;
    while (lo < hi) {                          /* last entry with initial_loc <= pc */
        uint64_t mid = (lo + hi) / 2;
        uint64_t loc = h + (int64_t)(int32_t)M32(p + mid * 8);
        if (loc <= pc) lo = mid + 1; else hi = mid;
    }
    if (lo == 0) return 0;
    return h + (int64_t)(int32_t)M32(p + (lo - 1) * 8 + 4);
}

typedef struct {
    uint64_t start, end, lsda, pers, insns, insns_end, cie_insns, cie_end;
    uint64_t code_align; int64_t data_align; int ra; int signal;
} Fde;

static int parse_fde(uint64_t fde, uint64_t pc, Fde *f) {
    memset(f, 0, sizeof *f);
    uint64_t len = M32(fde), p = fde + 4;
    if (len == 0 || len == 0xffffffff) return 0;
    uint64_t fde_end = p + len;
    uint64_t cie = p - M32(p); p += 4;
    /* CIE */
    uint64_t c = cie + 4, cie_end = c + M32(cie);
    c += 4;                                     /* CIE id */
    uint8_t ver = M8(c); c++;
    const char *aug = (const char *)(uintptr_t)c;
    c += strlen(aug) + 1;
    f->code_align = uleb(&c);
    f->data_align = sleb(&c);
    f->ra = ver == 1 ? M8(c++) : (int)uleb(&c);
    uint8_t fde_enc = 0, lsda_enc = 0xff;
    if (aug[0] == 'z') {
        uint64_t alen = uleb(&c), aend = c + alen;
        for (const char *a = aug + 1; *a; a++) {
            if (*a == 'R') fde_enc = M8(c++);
            else if (*a == 'L') lsda_enc = M8(c++);
            else if (*a == 'P') { uint8_t e = M8(c++); f->pers = enc_ptr(&c, e, 0); }
            else if (*a == 'S') f->signal = 1;
            else break;
        }
        c = aend;
    }
    f->cie_insns = c; f->cie_end = cie_end;
    /* FDE */
    f->start = enc_ptr(&p, fde_enc, 0);
    f->end = f->start + enc_ptr(&p, fde_enc & 0x0f, 0);
    if (aug[0] == 'z') {
        uint64_t alen = uleb(&p), aend = p + alen;
        if (lsda_enc != 0xff) f->lsda = enc_ptr(&p, lsda_enc, 0);
        p = aend;
    }
    f->insns = p; f->insns_end = fde_end;
    return f->start <= pc && pc < f->end;
}

/* ---- CFA program ---- */
static void run_cfa(const Fde *f, uint64_t p, uint64_t end, uint64_t pc_limit, Row *row,
                    const Row *init, uint64_t *loc) {
    Row stack[8]; int sp = 0;
    while (p < end && *loc < pc_limit) {
        uint8_t op = M8(p++), lo = op & 0x3f;
        uint64_t reg, off;
        switch (op >> 6) {
        case 1: *loc += lo * f->code_align; continue;
        case 2: off = uleb(&p); if (lo < NREG) row->r[lo] = (Rule){R_OFF, (int64_t)off * f->data_align}; continue;
        case 3: if (lo < NREG) row->r[lo] = init->r[lo]; continue;
        }
        switch (op) {
        case 0x00: break;
        case 0x01: *loc = enc_ptr(&p, 0, 0); break;
        case 0x02: *loc += M8(p) * f->code_align; p += 1; break;
        case 0x03: *loc += M16(p) * f->code_align; p += 2; break;
        case 0x04: *loc += M32(p) * f->code_align; p += 4; break;
        case 0x05: reg = uleb(&p); off = uleb(&p);
            if (reg < NREG) row->r[reg] = (Rule){R_OFF, (int64_t)off * f->data_align}; break;
        case 0x06: reg = uleb(&p); if (reg < NREG) row->r[reg] = init->r[reg]; break;
        case 0x07: reg = uleb(&p); if (reg < NREG) row->r[reg] = (Rule){R_UNDEF, 0}; break;
        case 0x08: reg = uleb(&p); if (reg < NREG) row->r[reg] = (Rule){R_SAME, 0}; break;
        case 0x09: reg = uleb(&p); off = uleb(&p);
            if (reg < NREG) row->r[reg] = (Rule){R_REG, (int64_t)off}; break;
        case 0x0a: if (sp == 8) TRAP(); stack[sp++] = *row; break;
        case 0x0b: if (sp == 0) TRAP(); *row = stack[--sp]; break;
        case 0x0c: row->cfa_reg = (int)uleb(&p); row->cfa_off = (int64_t)uleb(&p); break;
        case 0x0d: row->cfa_reg = (int)uleb(&p); break;
        case 0x0e: row->cfa_off = (int64_t)uleb(&p); break;
        case 0x11: reg = uleb(&p); { int64_t o = sleb(&p) * f->data_align;
                if (reg < NREG) row->r[reg] = (Rule){R_OFF, o}; } break;
        case 0x12: row->cfa_reg = (int)uleb(&p); row->cfa_off = sleb(&p) * f->data_align; break;
        case 0x13: row->cfa_off = sleb(&p) * f->data_align; break;
        case 0x14: reg = uleb(&p); off = uleb(&p);
            if (reg < NREG) row->r[reg] = (Rule){R_VALOFF, (int64_t)off * f->data_align}; break;
        case 0x15: reg = uleb(&p); { int64_t o = sleb(&p) * f->data_align;
                if (reg < NREG) row->r[reg] = (Rule){R_VALOFF, o}; } break;
        case 0x2e: uleb(&p); break;            /* GNU_args_size: only matters for SetIP adjustments */
        case 0x2f: reg = uleb(&p); off = uleb(&p);
            if (reg < NREG) row->r[reg] = (Rule){R_OFF, -(int64_t)off * f->data_align}; break;
        default: TRAP();                       /* DW_CFA_*expression: not used by this image */
        }
    }
}

/* Row in effect at pc (caller frames pass ra, searched as ra-1 like libgcc). */
int rt_cfi_row(uint64_t pc, Row *row, Fde *f) {
    uint64_t fde = find_fde(pc);
    if (!fde || !parse_fde(fde, pc, f)) return 0;
    Row init; memset(&init, 0, sizeof init);
    for (int i = 0; i < NREG; i++) init.r[i].how = R_SAME;
    uint64_t loc = f->start;
    run_cfa(f, f->cie_insns, f->cie_end, ~0ull, &init, &init, &loc);
    *row = init;
    loc = f->start;
    run_cfa(f, f->insns, f->insns_end, pc + 1, row, &init, &loc);
    return 1;
}

/* Fill ctx for the frame whose registers are in ctx->reg and whose ip is ctx->ip.
   Returns 0 when there is no FDE (end of the guest stack). */
static int frame_info(Ctx *x, Row *row) {
    Fde f;
    if (!rt_cfi_row(x->ip - 1, row, &f)) return 0;
    x->cfa = x->reg[row->cfa_reg] + row->cfa_off;
    x->lsda = f.lsda; x->func = f.start; x->pers = f.pers;
    return 1;
}

/* Step to the caller: restore registers per the row, return address -> ip, rsp = CFA. */
static void step(Ctx *x, const Row *row) {
    uint64_t old[NREG];
    memcpy(old, x->reg, sizeof old);
    for (int i = 0; i < NREG; i++) {
        const Rule *r = &row->r[i];
        if (r->how == R_OFF) x->reg[i] = M64(x->cfa + r->v);
        else if (r->how == R_VALOFF) x->reg[i] = x->cfa + r->v;
        else if (r->how == R_REG) x->reg[i] = old[r->v];
        else if (r->how == R_UNDEF) x->reg[i] = 0;
    }
    x->ip = x->reg[16];
    x->reg[7] = x->cfa;
}

/* Context of the frame that called the import: ip = return address at [rsp]. */
static void init_ctx(X86 *c, Ctx *x) {
    memset(x, 0, sizeof *x);
    for (int i = 0; i < 16; i++) x->reg[i] = c->r[dw2x86[i]];
    x->ip = M64(c->r[4]);
    x->reg[7] = c->r[4] + 8;
    x->reg[16] = x->ip;
}

/* The personality routine always gets this one context (copied in and out), so the pointer
   it stores on the guest stack is the same value in every run (the test harness relies on it).
   TODO(threads): per-thread. */
Ctx rt_uw_ctx;

static uint64_t call_pers(X86 *c, Ctx *x, int actions, uint64_t exc) {
    uint64_t save[16]; xmm_t xs[16];
    Ctx *orig = x;
    rt_uw_ctx = *orig;
    x = &rt_uw_ctx;
    memcpy(save, c->r, sizeof save); memcpy(xs, c->x, sizeof xs);
    c->r[7] = 1;                    /* rdi version */
    c->r[6] = (uint64_t)actions;    /* rsi */
    c->r[2] = M64(exc);             /* rdx exception class */
    c->r[1] = exc;                  /* rcx */
    c->r[8] = (uint64_t)(uintptr_t)x;
    guest_call(c, x->pers);
    uint64_t rc = (uint32_t)c->r[0];
    memcpy(c->r, save, sizeof save); memcpy(c->x, xs, sizeof xs);
    *orig = rt_uw_ctx;                 /* keep _Unwind_SetGR/SetIP changes */
    return rc;
}

static void install(X86 *c, Ctx *x) {
    for (int i = 0; i < 16; i++) c->r[dw2x86[i]] = x->reg[i];
    c->unw = 1;
    c->unw_sp = x->reg[7];
    c->unw_ip = x->ip;
}

/* Phase 2 from the frame in x; returns only on error. */
static uint64_t phase2(X86 *c, Ctx *x, uint64_t exc) {
    uint64_t handler_cfa = M64(exc + 24);
    for (;;) {
        Row row;
        if (!frame_info(x, &row)) return URC_FATAL_PHASE2;
        if (x->pers) {
            int act = UA_CLEANUP | (x->cfa == handler_cfa ? UA_HANDLER_FRAME : 0);
            uint64_t rc = call_pers(c, x, act, exc);
            if (rc == URC_INSTALL_CONTEXT) { install(c, x); return URC_INSTALL_CONTEXT; }
            if (rc != URC_CONTINUE_UNWIND) return URC_FATAL_PHASE2;
        }
        if (x->cfa == handler_cfa) return URC_FATAL_PHASE2;
        step(x, &row);
    }
}

static uint64_t raise_(X86 *c, uint64_t exc) {
    Ctx x;
    init_ctx(c, &x);
    Ctx start = x;
    for (;;) {                       /* phase 1: search */
        Row row;
        if (!frame_info(&x, &row)) return URC_END_OF_STACK;
        if (x.pers) {
            uint64_t rc = call_pers(c, &x, UA_SEARCH, exc);
            if (rc == URC_HANDLER_FOUND) break;
            if (rc != URC_CONTINUE_UNWIND) return URC_FATAL_PHASE1;
        }
        step(&x, &row);
    }
    M64(exc + 16) = 0;               /* private_1: not a forced unwind */
    M64(exc + 24) = x.cfa;           /* private_2: handler frame */
    x = start;
    return phase2(c, &x, exc);
}

/* Import entry points (X86 ABI emulated: args in c->r, ret pops the return address). */
#define RET(v) do { c->r[0] = (v); c->r[4] += 8; } while (0)

void imp__Unwind_RaiseException(X86 *c) {
    uint64_t rc = raise_(c, c->r[7]);
    if (rc == URC_INSTALL_CONTEXT) return;          /* c->r now holds the landing-pad state */
    RET(rc);
}
void imp__Unwind_Resume_or_Rethrow(X86 *c) {
    uint64_t exc = c->r[7];
    if (M64(exc + 16) != 0) TRAP();                  /* forced unwinding is not supported */
    imp__Unwind_RaiseException(c);
}
void imp__Unwind_Resume(X86 *c) {
    Ctx x;
    init_ctx(c, &x);
    if (phase2(c, &x, c->r[7]) != URC_INSTALL_CONTEXT) TRAP();   /* libgcc aborts */
}
void imp__Unwind_DeleteException(X86 *c) {
    uint64_t exc = c->r[7], fn = M64(exc + 8);
    if (fn) {
        uint64_t save[16]; xmm_t xs[16];
        memcpy(save, c->r, sizeof save); memcpy(xs, c->x, sizeof xs);
        c->r[7] = 1; c->r[6] = exc;                  /* _URC_FOREIGN_EXCEPTION_CAUGHT */
        guest_call(c, fn);
        memcpy(c->r, save, sizeof save); memcpy(c->x, xs, sizeof xs);
    }
    RET(0);
}
static Ctx *ctx_arg(X86 *c) { return (Ctx *)(uintptr_t)c->r[7]; }
void imp__Unwind_GetLanguageSpecificData(X86 *c) { RET(ctx_arg(c)->lsda); }
void imp__Unwind_GetRegionStart(X86 *c) { RET(ctx_arg(c)->func); }
void imp__Unwind_GetIPInfo(X86 *c) {
    if (c->r[6]) M32(c->r[6]) = 0;                   /* not a signal frame */
    RET(ctx_arg(c)->ip);
}
void imp__Unwind_SetGR(X86 *c) {
    uint64_t i = c->r[6];
    if (i >= NREG) TRAP();
    ctx_arg(c)->reg[i] = c->r[2];
    RET(0);
}
void imp__Unwind_SetIP(X86 *c) { ctx_arg(c)->ip = c->r[6]; RET(0); }
void imp__Unwind_GetDataRelBase(X86 *c) { RET(0); }
void imp__Unwind_GetTextRelBase(X86 *c) { RET(0); }

/* Test hook: CFI row at pc as {cfa_reg, cfa_off, how0, v0, ..., how16, v16, func_start}. */
int rt_cfi_test(uint64_t pc, int64_t *out) {
    Row row; Fde f;
    if (!rt_cfi_row(pc, &row, &f)) return 0;
    out[0] = row.cfa_reg; out[1] = row.cfa_off;
    for (int i = 0; i < NREG; i++) { out[2 + 2 * i] = row.r[i].how; out[3 + 2 * i] = row.r[i].v; }
    out[2 + 2 * NREG] = (int64_t)f.start;
    return 1;
}
