"""Whole-image differential test: run the image's constructors (DT_INIT + init_array) on
  x86: the original UnityPlayer.so in Unicorn, loaded at M, imports modelled in Python;
  ARM: the full translated build (build_image.py objects) + runtime/rt_image.c loading the
       pack at the same M, imports through the test twins.
After each constructor the writable image, the runtime region and the registers are compared;
the first divergence stops the run.
usage: ctortest.py UnityPlayer.so pack.img builddir [max_ctors]"""
import os, sys, struct, subprocess, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import unicorn as U
import unicorn.x86_const as UX
import unicorn.arm64_const as UA
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from difftest import DKA, XREG, XMM, REGS
from difftest2 import load_image
import testimports as TI
import imports as IMP

M = 0x100000000                     # image base, same on both sides
GSTK, GSTKSZ = 0x20000000, 0x100000
S = GSTK + GSTKSZ - 0x1000          # c->r[4] before guest_call
CTX, HSTK, HSTKSZ, PK = 0x30000000, 0x2E000000, 0x1000000, 0x80000000
SENT = 0xDEAD0000
CT_RET = TI.STUBX + 0x800           # constructor return sentinel (distinct from the callback stub's STUB_RET)
CF = ["-DRT_FS_REAL", f"-DRT_THREAD_RET={TI.THREXIT:#x}ull", f"-DSTDIO_CELLS={TI.STDIO:#x}ull", "-O2", "-ffreestanding", "-fno-pic", "-fno-builtin", "-mno-outline-atomics", "-ffp-contract=off",
      "-fno-math-errno", f"-DGUEST_CB_RET={TI.STUB_RET:#x}ull"]

GLUE = r'''
#include "rt_image.h"
uint64_t IMG;
extern const struct { uint64_t a; void (*f)(X86 *); } rt_dispatch_table[];
extern const unsigned rt_dispatch_count;
extern void (*const rt_import_table[])(X86 *);
extern const unsigned rt_import_count;
extern const char *const t_import_names[];
volatile uint64_t rt_last_miss; volatile const char *rt_last_missing_import;
void dispatch(X86 *c, uint64_t t) {
    if (t >= 0x60000000ull && t < 0x60000000ull + 16ull * rt_import_count) { rt_import_table[(t - 0x60000000ull) / 16](c); return; }
    uint64_t k = t - IMG; unsigned lo = 0, hi = rt_dispatch_count;
    while (lo < hi) { unsigned m = (lo + hi) / 2; if (rt_dispatch_table[m].a < k) lo = m + 1; else hi = m; }
    if (lo < rt_dispatch_count && rt_dispatch_table[lo].a == k) { rt_dispatch_table[lo].f(c); return; }
    rt_last_miss = t; TRAP();
}
void imp_missing(X86 *c, const char *n) { (void)c; rt_last_missing_import = n; TRAP(); }
void rt_untranslated(X86 *c, uint64_t a, const char *w) { (void)c; (void)w; rt_last_miss = a; TRAP(); }
static int scmp(const char *a, const char *b) { while (*a && *a == *b) a++, b++; return (unsigned char)*a - (unsigned char)*b; }
static uint64_t resolve(void *ud, unsigned idx, const char *name) {
    (void)ud; (void)idx;
    static const char *const sio[3] = {"stdin", "stdout", "stderr"};
    for (int k = 0; k < 3; k++) if (!scmp(sio[k], name)) return STDIO_CELLS + 8ull * k;
    unsigned lo = 0, hi = rt_import_count;
    while (lo < hi) { unsigned m = (lo + hi) / 2; int r = scmp(t_import_names[m], name); if (r == 0) return 0x60000000ull + 16ull * m; if (r < 0) lo = m + 1; else hi = m; }
    TRAP();
}
RtImage t_im;
void rt_dl_set_image(uint64_t span);
long t_load(const void *pack, uint64_t len, void *mem, uint64_t memsz) { rt_dl_set_image(memsz); return rt_image_load(pack, len, mem, memsz, resolve, 0, &t_im); }
void t_call(X86 *c, uint64_t fn) { guest_call(c, fn); }
void rt_thread_init(uint64_t fs, uint64_t tls, uint64_t tsize);
void t_thread_init(uint64_t fs, uint64_t tls, uint64_t tsize) { rt_thread_init(fs, tls, tsize); }
'''


def x86_image(path, names):
    """Original image at M with relocations applied (imports -> IMPX slots, sorted-name order)."""
    elf = ELFFile(open(path, "rb"))
    loads = [p for p in elf.iter_segments() if p["p_type"] == "PT_LOAD"]
    span = (max(p["p_vaddr"] + p["p_memsz"] for p in loads) + 0xfff) & ~0xfff
    img = bytearray(span)
    for p in loads:
        img[p["p_vaddr"]:p["p_vaddr"] + p["p_filesz"]] = p.data()
    ds = elf.get_section_by_name(".dynsym")
    for sec in elf.iter_sections():
        if isinstance(sec, RelocationSection):
            for r in sec.iter_relocations():
                t, o, a = r["r_info_type"], r["r_offset"], r["r_addend"]
                if t == 8:
                    v = M + a
                elif t == 16:
                    v = 1
                else:
                    s = ds.get_symbol(r["r_info_sym"])
                    a = a if t == 1 else 0
                    if s["st_shndx"] != "SHN_UNDEF":
                        v = M + s["st_value"] + a
                    elif s["st_info"]["bind"] == "STB_WEAK" and s.name not in IMP.WEAK_PRESENT:
                        v = 0
                    elif s.name in TI.STDIO_NAMES:
                        v = TI.STDIO + 8 * TI.STDIO_NAMES.index(s.name) + a
                    else:
                        v = TI.IMPX + 16 * names.index(s.name) + a
                struct.pack_into("<Q", img, o, v & (2**64 - 1))
    writable = [(p["p_vaddr"], (p["p_vaddr"] + p["p_memsz"] + 0xfff) & ~0xfff) for p in loads if p["p_flags"] & 2]
    dyn = {t.entry.d_tag: t.entry.d_val for t in elf.get_section_by_name(".dynamic").iter_tags()}
    return elf, img, span, writable, dyn


def link_arm(build, names, work):
    here = os.path.dirname(os.path.abspath(__file__))
    inc = ["-I", here, "-I", os.path.join(here, "runtime")]
    os.makedirs(work, exist_ok=True)
    srcs = {"glue.c": GLUE, "testlib.c": TI.TESTLIB_C,
            "names.c": "const char *const t_import_names[] = {" + ", ".join(f'"{n}"' for n in names) + "};\n"}
    import imports as IMP
    srcs["imports_gen.c"] = IMP.generate([n for n in names if not n.startswith("_Unwind_")])
    objs = []
    for fn, src in srcs.items():
        open(os.path.join(work, fn), "w").write(src)
    for src in [os.path.join(work, f) for f in srcs] + [os.path.join(here, "runtime", f) for f in ("rt_format.c", "rt_unwind.c", "rt_image.c", "rt_cpu.c", "rt_locale.c", "rt_errstr.c", "rt_sys.c", "rt_mman.c", "rt_fs.c", "rt_thread.c", "rt_dl.c")]:
        o = os.path.join(work, os.path.basename(src)[:-2] + ".o")
        cf = [f"-DGUEST_CB_RET={CT_RET:#x}ull" if (f.startswith("-DGUEST_CB_RET") and src.endswith("glue.c")) else f for f in CF]
        r = subprocess.run([DKA + "gcc", *cf, *inc, "-c", "-o", o, src], capture_output=True, text=True)
        if r.returncode:
            print(r.stderr[-3000:]); sys.exit(1)
        objs.append(o)
    gen = [os.path.join(build, "obj", f) for f in sorted(os.listdir(os.path.join(build, "obj")))
           if f != "imports_gen.o"]
    lst = os.path.join(work, "objs.txt")
    open(lst, "w").write("\n".join(o.replace("\\", "/") for o in objs + gen))
    elfo = os.path.join(work, "full.elf")
    r = subprocess.run([DKA + "gcc", "-nostdlib", "-Wl,-Ttext=0x40000000", "-Wl,-e,0", "-o", elfo, f"@{lst}",
                        "-lm", "-lc", "-lgcc"], capture_output=True, text=True)
    if r.returncode:
        print(r.stderr[-3000:]); sys.exit(1)
    return elfo


def main():
    so, packp, build = sys.argv[1:4]
    maxc = int(sys.argv[4]) if len(sys.argv) > 4 else 10**9
    _, _, _, _, _, _, names = load_image(so)
    elf, img, span, writable, dyn = x86_image(so, names)
    work = os.path.join(build, "ctortest")
    elfo = link_arm(build, names, work)
    ae = ELFFile(open(elfo, "rb"))
    syms = {s.name: s["st_value"] for s in ae.get_section_by_name(".symtab").iter_symbols()}
    pack = open(packp, "rb").read()

    # ---- ARM emulator: full build, pack loaded by rt_image_load ----
    ua = U.Uc(U.UC_ARCH_ARM64, U.UC_MODE_ARM)
    for p in ae.iter_segments():
        if p["p_type"] == "PT_LOAD":
            lo, hi = p["p_vaddr"] & ~0xfff, (p["p_vaddr"] + p["p_memsz"] + 0xfff) & ~0xfff
            ua.mem_map(lo, hi - lo); ua.mem_write(p["p_vaddr"], p.data())
    for a, n in ((M, span), (GSTK, GSTKSZ), (TI.RT, TI.RTSZ), (CTX, 0x1000), (HSTK, HSTKSZ), (SENT, 0x1000),
                 (PK, (len(pack) + 0xfff) & ~0xfff), (0x58000000, 0x400000),
                 (0x70000000, 0x4000000)):             # green-thread host stacks (1 MB each)
        ua.mem_map(a, n)
    ua.mem_write(PK, pack)
    import vfs
    TI.enable_fs()
    avfs = vfs.VFS()                   # the ARM side's own filesystem state

    def hhost(uc, intno, ud):          # ARM platform hooks (svc #0x77), backed by vfs.py
        n = uc.reg_read(UA.UC_ARM64_REG_X8)
        x = [uc.reg_read(UA.UC_ARM64_REG_X0 + i) for i in range(4)]
        cs = lambda p: bytes(uc.mem_read(p, 4096)).split(b"\0")[0].decode("latin-1")
        s32 = lambda v: (v & 0xffffffff) - (1 << 32) if v & 0x80000000 else v & 0xffffffff
        if n in (1, 5):
            st = avfs.stat(cs(x[0])) if n == 1 else avfs.fstat(s32(x[0]))
            if isinstance(st, int):
                r = st
            else:
                uc.mem_write(x[1], struct.pack("<3Q", *st)); r = 0
        elif n == 2:
            r = avfs.open(cs(x[0]), s32(x[1]))
        elif n == 3:
            b = avfs.read(s32(x[0]), x[2], x[3])
            if isinstance(b, int):
                r = b
            else:
                b and uc.mem_write(x[1], b); r = len(b)
        elif n == 4:
            r = avfs.write(s32(x[0]), bytes(uc.mem_read(x[1], x[2])), x[3])
        elif n == 6:
            r = avfs.close(s32(x[0]))
        elif n == 7:
            r = avfs.mkdir(cs(x[0]))
        elif n == 8:
            e = avfs.readdir(s32(x[0]), x[1])
            if e is None or isinstance(e, int):
                r = e or 0
            else:
                uc.mem_write(x[2], e[1].encode("latin-1")[:255] + b"\0"); r = e[0]
        else:
            raise RuntimeError(f"unknown host call {n}")
        uc.reg_write(UA.UC_ARM64_REG_X0, r & (2**64 - 1))
    ua.hook_add(U.UC_HOOK_INTR, hhost)

    def hvm(uc, acc, addr, size, val, ud):     # lazily mapped VM window (ARM side)
        if TI.VMB <= addr < TI.VMB + TI.VMSZ:
            TI.vm_touch(uc, addr, size)
            return True
        return False
    ua.hook_add(U.UC_HOOK_MEM_UNMAPPED, hvm)

    def arm_call(entry, *args):
        for k, v in enumerate(args):
            ua.reg_write(UA.UC_ARM64_REG_X0 + k, v)
        ua.reg_write(UA.UC_ARM64_REG_SP, HSTK + HSTKSZ - 0x100); ua.reg_write(UA.UC_ARM64_REG_LR, SENT)
        ua.emu_start(entry, SENT, count=200_000_000)
        return ua.reg_read(UA.UC_ARM64_REG_X0)
    if os.environ.get("CT_MUT") == "pagesize":       # mutation check: ARM getpagesize returns 8192
        ua.mem_write(syms["rt_getpagesize"], struct.pack("<II", 0xD2840000, 0xD65F03C0))
    if os.environ.get("CT_MUT") == "madvise":        # mutation check: MADV_DONTNEED does not zero
        ua.mem_write(syms["rt_madvise"], struct.pack("<II", 0x52800000, 0xD65F03C0))
    rc = arm_call(syms["t_load"], PK, len(pack), M, span)
    assert rc == 0, rc
    arm_call(syms["t_thread_init"], TI.FSB, TI.TLSB, 48)
    for lo, hi in writable:          # loader output equals the x86 relocated image (sanity)
        assert bytes(ua.mem_read(M + lo, hi - lo)) == bytes(img[lo:hi]), f"loader mismatch in {lo:#x}"

    # ---- x86 emulator: original image ----
    ux = U.Uc(U.UC_ARCH_X86, U.UC_MODE_64)
    for a, n in ((M, span), (GSTK, GSTKSZ), (TI.RT, TI.RTSZ), (TI.IMPX, (16 * len(names) + 0xfff) & ~0xfff), (TI.STUBX, 0x1000)):
        ux.mem_map(a, n)
    ux.mem_write(M, bytes(img))
    ux.mem_write(TI.IMPX, (b"\x0f\x05\xc3" + b"\xcc" * 13) * len(names))
    ux.mem_write(TI.STUBX, TI.STUB_CODE)
    TI.stdio_init(ux); TI.stdio_init(ua)
    TI.enable_threads(ux, 48)
    TI.DL.update(img=M, span=span)
    ux.mem_write(TI.THREXIT, b"\x0f\x05\xf4")
    calls, faults, once = collections.Counter(), [], []
    recent = collections.deque(maxlen=int(os.environ.get("CT_RECENT", "0")) or 1)

    def himp(uc, ud):
        rip = uc.reg_read(UX.UC_X86_REG_RIP)
        if TI.STUBX <= rip < TI.STUBX + 0x100:
            uc.mem_write(once.pop(), struct.pack("<I", 2)); uc.reg_write(UX.UC_X86_REG_RAX, 0)
            return
        if rip == TI.THREXIT:                       # a thread returned from its start routine
            TI.THR.exit_current(uc)
            TI.THR.switch_away(uc, TI.apply)
            return
        nm = names[(rip - TI.IMPX) // 16]
        calls[nm] += 1
        recent.append((TI.THR.cur, nm, [hex(uc.reg_read(r_)) for r_ in (UX.UC_X86_REG_RDI, UX.UC_X86_REG_RSI, UX.UC_X86_REG_RDX)]))
        if nm == os.environ.get("CT_BT") and calls[nm] == 1:
            sp = uc.reg_read(UX.UC_X86_REG_RSP)
            st = struct.unpack("<512Q", uc.mem_read(sp, 4096))
            print("bt", nm, [hex(v - M) for v in st if M + 0x718000 <= v < M + 0x1eb2000][:24])
        try:
            res = TI.call(uc, nm)
            if res and res[0] == "gen":
                r = TI.THR.run_gen(uc, res[1], None)
                if r[0] == "done":
                    TI.apply(uc, r[1])
                    return
                TI.THR.save(uc)
                TI.THR.th[TI.THR.cur].regs[UX.UC_X86_REG_RIP] = rip + 2   # resume after the syscall
                TI.THR.switch_away(uc, TI.apply)
                return
            if res and res[0] == "once":
                once.append(res[1][0]); uc.mem_write(TI.STUB_S, struct.pack("<Q", res[1][1]))
                uc.reg_write(UX.UC_X86_REG_RIP, TI.STUBX - 2)
                return
            TI.apply(uc, res)
        except Exception as e:
            faults.append(f"{nm}: {e!r}")
            uc.reg_write(UX.UC_X86_REG_RIP, 0x10)
    ux.hook_add(U.UC_HOOK_INSN, himp, None, 1, 0, UX.UC_X86_INS_SYSCALL)
    def hbad(uc, acc, addr, size, val, ud):
        if TI.VMB <= addr < TI.VMB + TI.VMSZ:
            TI.vm_touch(uc, addr, size)
            return True
        print(f"x86 bad access {acc} addr={addr:#x} size={size} rip={uc.reg_read(UX.UC_X86_REG_RIP):#x}")
        return False
    ux.hook_add(U.UC_HOOK_MEM_UNMAPPED, hbad)

    def hcpuid(uc, ud):           # same answers as runtime/rt_cpu.c
        leaf = uc.reg_read(UX.UC_X86_REG_EAX) & 0xffffffff
        a = b = c = d = 0
        if leaf == 0:
            a, b, d, c = 1, 0x756e6547, 0x49656e69, 0x6c65746e
        elif leaf == 1:
            a, d = 0x000306a9, sum(1 << k for k in (0, 4, 8, 15, 23, 24, 25, 26))
        elif leaf == 0x80000000:
            a = 0x80000001
        elif leaf == 0x80000001:
            c = 1
        for r_, v in ((UX.UC_X86_REG_RAX, a), (UX.UC_X86_REG_RBX, b), (UX.UC_X86_REG_RCX, c), (UX.UC_X86_REG_RDX, d)):
            uc.reg_write(r_, v)
        return True               # skip the real cpuid
    ux.hook_add(U.UC_HOOK_INSN, hcpuid, None, 1, 0, UX.UC_X86_INS_CPUID)

    ctors = ([dyn["DT_INIT"]] if dyn.get("DT_INIT") else []) + \
        [struct.unpack_from("<Q", img, dyn["DT_INIT_ARRAY"] + 8 * i)[0] - M for i in range(dyn["DT_INIT_ARRAYSZ"] // 8)]
    ents = [(fn, 0, 0) for fn in ctors[:maxc]]
    if os.environ.get("CT_MAIN"):
        # PlayerMain(argc, argv) after all constructors: argv = {"Nunholy", NULL} at the stack bottom
        pm = next(y["st_value"] for y in elf.get_section_by_name(".dynsym").iter_symbols() if y.name == "_Z10PlayerMainiPPc")
        av = GSTK + 0x100
        blob = struct.pack("<QQ", av + 16, 0) + b"Nunholy\0"
        ux.mem_write(av, blob); ua.mem_write(av, blob)
        ents.append((pm, 1, av))
    def vm_chunks():
        out = set()
        for u in (ux, ua):
            for r0, r1, _ in u.mem_regions():
                if TI.VMB <= r0 < TI.VMB + TI.VMSZ:
                    out.update(range(r0, r1 + 1, TI.VMCHUNK))
        return sorted(out)

    def rd(u, lo, n):                  # unmapped VM chunks read as zero
        try:
            return bytes(u.mem_read(lo, n))
        except U.UcError:
            return b"\0" * n
    ok, total = 0, collections.Counter()
    for k, (fn, a0, a1) in enumerate(ents):
        calls.clear(); faults.clear()
        # identical entry state: zero registers, rsp = S, guest_call pushes STUB_RET
        for r_ in XREG:
            ux.reg_write(r_, 0)
        for r_ in XMM:
            ux.reg_write(r_, 0)
        ux.reg_write(UX.UC_X86_REG_RDI, a0); ux.reg_write(UX.UC_X86_REG_RSI, a1)
        ux.reg_write(UX.UC_X86_REG_RSP, S - 16); ux.mem_write(S - 16, struct.pack("<Q", CT_RET))
        ux.reg_write(UX.UC_X86_REG_FS_BASE, TI.FSB)
        try:
            ux.emu_start(M + fn, CT_RET, count=200_000_000)
            xerr = None
        except U.UcError as e:
            xerr = f"{e} rip={ux.reg_read(UX.UC_X86_REG_RIP):#x}"
        if xerr or faults or ux.reg_read(UX.UC_X86_REG_RIP) != CT_RET:
            print(f"ctor #{k} {fn:#x}: x86 did not finish: {xerr} {faults[:2]}")
            print("   imports:", dict(calls.most_common(12)), "| threads:", len(TI.THR.th), "cur:", TI.THR.cur)
            if os.environ.get("CT_RECENT"):
                print("   recent:", *recent, sep="\n     ")
            break
        ua.mem_write(CTX, struct.pack("<16Q", *([0] * 4 + [S, 0, a1, a0] + [0] * 8)) + b"\0" * 256 + struct.pack("<QQQQI", TI.FSB, 0, 0, 0, 0x1f80))
        try:
            arm_call(syms["t_call"], CTX, M + fn)
            aerr = None
        except U.UcError as e:
            miss = struct.unpack("<Q", ua.mem_read(syms["rt_last_miss"], 8))[0]
            mi = struct.unpack("<Q", ua.mem_read(syms["rt_last_missing_import"], 8))[0]
            mname = bytes(ua.mem_read(mi, 64)).split(b"\0")[0].decode() if mi else None
            aerr = f"{e} pc={ua.reg_read(UA.UC_ARM64_REG_PC):#x} lr={ua.reg_read(UA.UC_ARM64_REG_LR):#x} miss={miss:#x} missing_import={mname}"
        if aerr:
            print(f"ctor #{k} {fn:#x}: ARM fault: {aerr}; x86 imports={dict(calls)}")
            break
        xr = [ux.reg_read(r_) for r_ in XREG]
        xr[4] += 8                     # ARM guest_call pops its pushed slot too
        ar = list(struct.unpack("<16Q", ua.mem_read(CTX, 128)))
        bad = [f"{REGS[i]} x86={xr[i]:#x} arm={ar[i]:#x}" for i in range(16) if xr[i] != ar[i]]
        for name, lo, n in [("image", M + lo, hi - lo) for lo, hi in writable] + [("rt", TI.RT, TI.RTSZ), ("stack", GSTK, GSTKSZ)] \
                + [("vm", c, TI.VMCHUNK) for c in vm_chunks()]:
            xa, aa = rd(ux, lo, n), rd(ua, lo, n)
            if xa != aa:
                d = [i for i in range(0, n, 8) if xa[i:i + 8] != aa[i:i + 8]]
                bad.append(f"{name}: {len(d)} qwords, first {lo + d[0]:#x} x86 {xa[d[0]:d[0] + 8].hex()} arm {aa[d[0]:d[0] + 8].hex()}")
        if bad:
            print(f"ctor #{k} {fn:#x}: MISMATCH", *bad, "imports", dict(calls), sep="\n  ")
            break
        ok += 1
        total.update(calls)
    print("imports used:", dict(total.most_common()))
    if os.environ.get("CT_LOG"):
        print("---- guest console (x86 side) ----\n" + b"".join(TI.FSM.fs.log).decode("latin-1", "replace"))
        for pth, data in TI.FSM.fs.files.items():
            print(f"---- {pth} ({len(data)} bytes) ----\n" + bytes(data).decode("latin-1", "replace")[-4000:])
    print(f"{ok}/{len(ents)} entries identical (constructors{' + PlayerMain' if len(ents) > len(ctors[:maxc]) else ''})")


if __name__ == "__main__":
    main()
