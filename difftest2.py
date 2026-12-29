"""Differential test with calls: root functions + their call closure, whole image mapped.

Usage: python -I difftest2.py <UnityPlayer.so> <workdir> [roots] [trials] [maxclosure]
"""
import sys, os, json, random, struct, subprocess, collections
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
import unicorn as U
from unicorn import x86_const as UX, arm64_const as UA
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lifter import Lifter, Unsupported, Env, make_md, REGS
import imports as IMP
import testimports as TI
from difftest import (DKA, BUF, BUFSZ, GSTK, GSTKSZ, HSTK, HSTKSZ, CTX, SENT, XREG, XMM,
                      rand_xmm, nan_only, mem_nan_only, page)


def load_image(path):
    elf = ELFFile(open(path, "rb"))
    segs = [(p["p_vaddr"], p["p_memsz"], p["p_flags"], p.data()) for p in elf.iter_segments() if p["p_type"] == "PT_LOAD"]
    end = page(max(v + m for v, m, _, _ in segs) + 0xfff)
    img = bytearray(end)
    for v, m, _, d in segs:
        img[v:v + len(d)] = d
    dynsym = elf.get_section_by_name(".dynsym")
    plt = elf.get_section_by_name(".plt")
    pltmap, gotmap = {}, {}
    for sec in elf.iter_sections():
        if isinstance(sec, RelocationSection):
            for i, r in enumerate(sec.iter_relocations()):
                t, off = r["r_info_type"], r["r_offset"]
                if t == 8:  # R_X86_64_RELATIVE (image based at 0)
                    img[off:off + 8] = struct.pack("<q", r["r_addend"])
                elif r["r_info_sym"]:
                    name = dynsym.get_symbol(r["r_info_sym"]).name
                    gotmap[off] = name
                    if sec.name == ".rela.plt":
                        pltmap[plt["sh_addr"] + 16 * (i + 1)] = name
    names = sorted(set(gotmap.values()))
    for off, name in gotmap.items():
        img[off:off + 8] = struct.pack("<Q", TI.IMPX + 16 * names.index(name))
    writable = [(page(v), page(v + m + 0xfff)) for v, m, f, _ in segs if f & 2]
    fdes = sorted((x.header["initial_location"], x.header["address_range"])
                  for x in elf.get_dwarf_info().EH_CFI_entries() if type(x).__name__ == "FDE")
    return elf, img, writable, fdes, pltmap, gotmap, names


def _scen_refcount(q, regs):
    """0x1e82036: if (--obj->refs == 0) try { obj->vtbl[1](obj); } catch (...) {}
    vtbl[1] = 0x1e9a5d1, which throws std::bad_alloc."""
    obj, vt = BUF + 0x100, BUF + 0x200
    q[(obj - BUF) // 8] = vt
    q[(obj - BUF) // 8 + 1] = 1          # refcount (dword) = 1, upper dword 0
    q[(vt - BUF) // 8 + 1] = 0x1e9a5d1
    regs[7] = obj


SCENARIOS = {
    "eh_refcount": {"root": 0x1e82036, "extra": [0x1e9a5d1, 0x1e801fc, 0x1e8084d, 0x1e7fe18], "setup": _scen_refcount},
}


def main():
    so, work = sys.argv[1:3]
    nroots = int(sys.argv[3]) if len(sys.argv) > 3 else 200
    trials = int(sys.argv[4]) if len(sys.argv) > 4 else 10
    maxcl = int(sys.argv[5]) if len(sys.argv) > 5 else 60
    os.makedirs(work, exist_ok=True)
    elf, img, writable, fdes, pltmap, gotmap, names = load_image(so)
    size = dict(fdes)

    def read32(a):
        return struct.unpack_from("<i", img, a)[0] if 0 <= a <= len(img) - 4 else None

    import ehinfo, uwmodel
    lsda = {} if os.environ.get("DT_NOLSDA") else ehinfo.lsda_table(elf, lambda a, n: bytes(img[a:a + n]))
    env = Env(funcs=size.keys(), plt=pltmap, got=gotmap, read32=read32, bridged=set(TI.TESTED) | uwmodel.NAMES | ({"abort"} if os.environ.get("DT_SCEN") else set()), lsda=lsda)
    lf = Lifter(make_md(), env)
    cache = {}
    feats = {}

    def lift(a):
        if a not in cache:
            try:
                src_ = lf.function(bytes(img[a:a + size[a]]), a)
                cache[a] = (src_, set(lf.callees))
                feats[a] = set(lf.imports) | ({"fs:"} if "c->fs" in src_ else set())
            except Unsupported as e:
                cache[a] = (None, str(e))
        return cache[a]

    rnd = random.Random(99)
    cand = [a for a, n in fdes if 16 < n < 1500]
    rnd.shuffle(cand)
    roots, closure, why = [], set(), collections.Counter()
    rootfeat = {}
    scen = SCENARIOS.get(os.environ.get("DT_SCEN", ""))
    if scen:
        cand = [scen["root"]]
        maxcl = 400
    for a in cand:
        if len(roots) >= nroots:
            break
        src, cal = lift(a)
        if src is None:
            why[cal.split(":")[0]] += 1
            continue
        if not cal:
            continue  # leaves were covered by difftest.py
        seen, todo, ok = {a}, list(cal), True
        while todo and ok:
            t = todo.pop()
            if t in seen:
                continue
            seen.add(t)
            s2, c2 = lift(t)
            if s2 is None or len(seen) > maxcl:
                ok = False
                why["closure: " + (c2.split(":")[0] if s2 is None else "too big")] += 1
                break
            todo += list(c2)
        if scen and ok:
            for e in scen["extra"]:     # reached only through function pointers we plant
                todo2 = [e]
                while todo2 and ok:
                    t = todo2.pop()
                    if t in seen:
                        continue
                    seen.add(t)
                    s2, c2 = lift(t)
                    if s2 is None:
                        ok = False; why["extra: " + c2] += 1
                        break
                    todo2 += list(c2)
        if ok:
            roots.append(a)
            closure |= seen
            rootfeat[a] = set().union(*(feats.get(x, set()) for x in seen))
    print(f"roots {len(roots)}, closure {len(closure)} fns; rejected: {why.most_common(int(os.environ.get("DT_WHY", "10")))}")
    trace_root = int(os.environ["DT_ROOT"], 16) if os.environ.get("DT_ROOT") else None
    if trace_root is not None and trace_root != 1:
        assert trace_root in roots, "DT_ROOT must be one of the selected roots"
        roots = [trace_root]

    funcs = sorted(closure)
    csrc = os.path.join(work, "gen.c")
    with open(csrc, "w") as f:
        f.write('#include "x86sse.h"\n\nuint64_t IMG = 0;\nvolatile uint64_t dispatch_miss;\n')
        f.write("".join(f"void f_{a:x}(X86 *c);\n" for a in funcs))
        f.write("".join(f"void imp_{n}(X86 *c);\n" for n in names))
        f.write("\n" + "\n\n".join(cache[a][0] for a in funcs) + "\n\n")
    dsrc = os.path.join(work, "dispatch_gen.c")
    with open(dsrc, "w") as g:
        g.write('#include "x86rt.h"\nextern volatile uint64_t dispatch_miss;\n')
        g.write("".join(f"void f_{a:x}(X86 *c);\n" for a in funcs))
        g.write("".join(f"void imp_{n}(X86 *c);\n" for n in names))
        g.write("static const struct { uint64_t a; void (*f)(X86 *); } DT[] = {\n")
        g.write("".join(f"  {{0x{a:x}ull, f_{a:x}}},\n" for a in funcs))
        g.write("};\n")
        g.write("".join(f"void imp_{n}(X86 *c);\n" for n in names))
        g.write("static void (*const IMPT[])(X86 *) = {" + ", ".join(f"imp_{n}" for n in names) + "};\n")
        g.write("""void dispatch(X86 *c, uint64_t t) {
    if (t >= %#x && t < %#x) { IMPT[(t - %#x) / 16](c); return; }""" % (TI.IMPX, TI.IMPX + 16 * len(names), TI.IMPX) + """
    uint64_t k = t - IMG; unsigned lo = 0, hi = sizeof DT / sizeof DT[0];
    while (lo < hi) { unsigned m = (lo + hi) / 2; if (DT[m].a < k) lo = m + 1; else hi = m; }
    if (lo < sizeof DT / sizeof DT[0] && DT[lo].a == k) { DT[lo].f(c); return; }
    dispatch_miss = t; TRAP();
}
""")
    isrc = os.path.join(work, "imports_gen.c")
    tested = [n for n in names if n in TI.TESTED]
    with open(isrc, "w") as f:
        src = IMP.generate(tested)
        f.write(src)
        f.write("".join(f'void imp_{n}(X86 *c) {{ imp_missing(c, "{n}"); }}\n' for n in names
                        if (n not in TI.TESTED or (n in IMP.RUNTIME and n not in TI.TESTED))
                        and not n.startswith("_Unwind_")))   # those always come from runtime/rt_unwind.c
    tsrc = os.path.join(work, "testlib.c")
    with open(tsrc, "w") as f:
        f.write(TI.TESTLIB_C)
        f.write('#include "x86rt.h"\nextern volatile uint64_t dispatch_miss;\n'
                'void imp_missing(X86 *c, const char *n) { (void)c; dispatch_miss = (uint64_t)(uintptr_t)n; __builtin_trap(); }\n')
    elfo = os.path.join(work, "gen.elf")
    here = os.path.dirname(os.path.abspath(__file__))
    r = subprocess.run([DKA + "gcc", "-O2", "-ffreestanding", "-nostdlib", "-fno-pic", "-fno-stack-protector",
                        "-fno-builtin", "-mno-outline-atomics", "-ffp-contract=off", "-fno-math-errno",
                        f"-DGUEST_CB_RET={TI.STUB_RET:#x}ull", f"-DRT_EH_FRAME_HDR_INIT={elf.get_section_by_name('.eh_frame_hdr')['sh_addr']:#x}ull", "-I", here,
                        "-Wl,-Ttext=0x40000000", "-Wl,-e,0", "-I", os.path.join(here, "runtime"), "-o", elfo, csrc, dsrc, isrc, tsrc, os.path.join(here, "runtime", "rt_format.c"), os.path.join(here, "runtime", "rt_unwind.c"), "-lm", "-lc", "-lgcc"]
                       + (["-fno-inline"] if os.environ.get("DT_ROOT") else []), capture_output=True, text=True)
    if r.returncode:
        print(r.stderr[-4000:]); sys.exit(1)
    ae = ELFFile(open(elfo, "rb"))
    syms = {s.name: s["st_value"] for s in ae.get_section_by_name(".symtab").iter_symbols()}
    asegs = [(p["p_vaddr"], p.data(), p["p_memsz"]) for p in ae.iter_segments() if p["p_type"] == "PT_LOAD"]
    uwm = uwmodel.Model(elf, img, syms["rt_uw_ctx"])

    # emulators, created once
    ua = U.Uc(U.UC_ARCH_ARM64, U.UC_MODE_ARM)
    ua.mem_map(0x1000, len(img) - 0x1000)  # page 0 unmapped: small ints used as pointers must fault
    ua.mem_map(BUF, BUFSZ); ua.mem_map(GSTK, GSTKSZ); ua.mem_map(TI.RT, TI.RTSZ)
    impsz = page(16 * len(names) + 0xfff)
    imp_fault = []
    hook_oob = []
    hook_err = []

    once_stack = []
    trial_calls = []
    executed = collections.Counter()

    def himp(uc, ud):
        rip = uc.reg_read(UX.UC_X86_REG_RIP)
        if TI.STUBX <= rip < TI.STUBX + 0x100:      # callback finished
            top = once_stack.pop()
            if top[0] == "gen":
                try:
                    drive(uc, top[1], top[2], uc.reg_read(UX.UC_X86_REG_RAX))
                except Exception as e:
                    hook_err.append(f"unwind model: {e!r}")
                    uc.reg_write(UX.UC_X86_REG_RIP, 0x10)
                return
            uc.mem_write(top[1], struct.pack("<I", 2))
            uc.reg_write(UX.UC_X86_REG_RAX, 0)
            return
        addr = rip & ~15
        if not (TI.IMPX <= addr < TI.IMPX + 16 * len(names)):
            hook_oob.append(addr)
            return
        try:
            nm = names[(addr - TI.IMPX) // 16]
            trial_calls.append(nm)
            if nm in TI.APPROX and nm in syms:
                arm_libm(uc, nm)
                return
            if nm in uwmodel.NAMES:
                ent = [uc.reg_read(r_) for r_ in XREG], [uc.reg_read(r_) for r_ in XMM]
                r0 = uwm.call(uc, nm, ent[0])
                if r0[0] == "gen":
                    drive(uc, r0[1], ent, None)
                else:
                    uc.reg_write(UX.UC_X86_REG_RAX, r0[1])
                return
            res = TI.call(uc, nm)
            if res and res[0] == "once":
                ctl, fn = res[1]
                once_stack.append(("once", ctl))
                uc.mem_write(TI.STUB_S, struct.pack("<Q", fn))
                uc.reg_write(UX.UC_X86_REG_RIP, TI.STUBX - 2)  # unicorn adds len(syscall) afterwards
                return
            TI.apply(uc, res)
        except TI.Fault:
            imp_fault.append(addr)
            uc.reg_write(UX.UC_X86_REG_RIP, 0x10)   # unmapped: ends emulation (emu_stop() sticks in unicorn 2)
        except Exception as e:
            hook_err.append(f"{names[(addr - TI.IMPX) // 16]}: {e!r}")
            uc.reg_write(UX.UC_X86_REG_RIP, 0x10)
    def arm_libm(uc, nm):
        """Approximate libm functions: the x86 side gets newlib's own result (computed on the ARM
        emulator), so the test checks the bridge and ABI, not the last ulp of two different libms."""
        f32 = nm.endswith("f")
        x0 = uc.reg_read(UX.UC_X86_REG_XMM0); x1 = uc.reg_read(UX.UC_X86_REG_XMM1)
        saved = bytes(ua.mem_read(TI.ERRNO, 4))
        ua.mem_write(TI.ERRNO, bytes(uc.mem_read(TI.ERRNO, 4)))
        ua.reg_write(UA.UC_ARM64_REG_Q0, x0 & (2**128 - 1)); ua.reg_write(UA.UC_ARM64_REG_Q1, x1 & (2**128 - 1))
        ua.reg_write(UA.UC_ARM64_REG_SP, HSTK + HSTKSZ - 0x100); ua.reg_write(UA.UC_ARM64_REG_LR, SENT)
        ua.emu_start(syms[nm], SENT, count=200000)
        r = ua.reg_read(UA.UC_ARM64_REG_Q0) & (0xffffffff if f32 else 2**64 - 1)
        uc.reg_write(UX.UC_X86_REG_XMM0, r)
        uc.mem_write(TI.ERRNO, bytes(ua.mem_read(TI.ERRNO, 4)))
        ua.mem_write(TI.ERRNO, saved)

    def drive(uc, g, ent, v):
        """Run the unwind model's generator until it needs guest code or finishes."""
        req = g.send(v)
        for i_, r_ in enumerate(XREG):           # every request starts from the import-entry state
            uc.reg_write(r_, ent[0][i_])
        for i_, r_ in enumerate(XMM):
            uc.reg_write(r_, ent[1][i_])
        if req[0] == "call":
            for i_, v_ in req[2].items():
                uc.reg_write(XREG[i_], v_)
            uc.mem_write(TI.STUB_S, struct.pack("<Q", req[1]))
            once_stack.append(("gen", g, ent))
            uc.reg_write(UX.UC_X86_REG_RIP, TI.STUBX - 2)   # unicorn adds len(syscall) afterwards
        elif req[0] == "ret":
            uc.reg_write(UX.UC_X86_REG_RAX, req[1])
        else:                                     # install the landing-pad context
            for i_, v_ in enumerate(req[1]):
                uc.reg_write(XREG[i_], v_)
            uc.reg_write(UX.UC_X86_REG_RIP, req[2] - 2)
    xhooks = [(U.UC_HOOK_INSN, himp, None, 1, 0, UX.UC_X86_INS_SYSCALL)]

    def make_ux():
        """x86 emulator; recreated after abnormal stops (unicorn 2 can get stuck stopping after 1 insn)."""
        u = U.Uc(U.UC_ARCH_X86, U.UC_MODE_64)
        u.mem_map(0x1000, len(img) - 0x1000)
        u.mem_map(BUF, BUFSZ); u.mem_map(GSTK, GSTKSZ); u.mem_map(TI.RT, TI.RTSZ)
        u.mem_map(TI.IMPX, impsz)
        u.mem_map(TI.STUBX, 0x1000); u.mem_write(TI.STUBX, TI.STUB_CODE)
        u.mem_write(TI.IMPX, (b"\x0f\x05\xc3" + b"\xcc" * 13) * (impsz // 16))
        for h in xhooks:
            u.hook_add(*h)
        return u
    for va, data, msz in asegs:
        lo, hi = page(va), page(va + msz + 0xfff)
        ua.mem_map(lo, hi - lo); ua.mem_write(va, data)
    ua.mem_map(HSTK, HSTKSZ); ua.mem_map(CTX, 0x1000); ua.mem_map(SENT, 0x1000)
    ua.mem_map(0x58000000, 0x400000)   # host-only heap for newlib internals (_sbrk), not compared
    imgb = bytes(img[0x1000:])
    asnap = [(va, data) for va, data, _ in asegs]

    stats, fails = collections.Counter(), []
    noret = collections.Counter()
    noret_rip = {}
    order = []
    covered = collections.Counter()
    xtrace, atrace = [], []
    if trace_root is not None:
        fset = set(funcs)
        sym2g = {syms[f"f_{a:x}"]: a for a in funcs}

        def hx(uc, addr, size, ud):
            if addr in fset:
                xtrace.append((addr, [uc.reg_read(r_) for r_ in XREG]))

        def ha(uc, addr, size, ud):
            g = sym2g.get(addr)
            if g is not None:
                c0 = uc.reg_read(UA.UC_ARM64_REG_X0)
                atrace.append((g, list(struct.unpack("<16Q", uc.mem_read(c0, 128)))))
        xhooks.append((U.UC_HOOK_CODE, hx))
        ua.hook_add(U.UC_HOOK_CODE, ha, begin=0x40000000, end=0x48000000)
    ux = make_ux()
    for s in roots:
        ok_trials, failed = 0, False
        for t in range(trials):
            rnd = random.Random(s * 1000 + t)
            xtrace.clear(); atrace.clear()
            q = [rnd.getrandbits(64) for _ in range(BUFSZ // 8)]
            for k in range(len(q)):
                x = rnd.random()
                if x < 0.5:
                    q[k] = BUF + rnd.randrange(0x4000, 0xC000) & ~15
                elif x < 0.65:
                    q[k] = rnd.randrange(0, 16)
            if scen:
                scen["setup"](q, regs_pre := {})
            buf = struct.pack(f"<{len(q)}Q", *q)
            regs = [rnd.getrandbits(64) for _ in range(16)]
            for i in (0, 1, 2, 6, 7, 8, 9, 3):
                x = rnd.random()
                if x < 0.6:
                    regs[i] = BUF + rnd.randrange(0x4000, 0xC000) & ~15
                elif x < 0.8:
                    regs[i] = rnd.randrange(0, 64)
            regs[4] = GSTK + 0x8000
            if scen:
                for i_, v_ in regs_pre.items():
                    regs[i_] = v_
            xm = [rand_xmm(rnd) for _ in range(16)]
            canary = rnd.getrandbits(64)
            for uc in (ux, ua):
                uc.mem_write(0x1000, imgb)
                uc.mem_write(BUF, buf)
                uc.mem_write(GSTK, b"\0" * GSTKSZ)
                uc.mem_write(TI.RT, b"\0" * TI.RTSZ)
                uc.mem_write(TI.FSB + 0x28, struct.pack("<Q", canary))
                uc.mem_write(regs[4], struct.pack("<Q", SENT))
            for va, data in asnap:
                ua.mem_write(va, data)
            for i, v in enumerate(regs):
                ux.reg_write(XREG[i], v)
            ux.reg_write(UX.UC_X86_REG_FS_BASE, TI.FSB)
            for i, (lo, hi) in enumerate(xm):
                ux.reg_write(XMM[i], lo | (hi << 64))
            imp_fault.clear(); once_stack.clear(); trial_calls.clear()
            try:
                ux.emu_start(s, SENT, timeout=3000000)
            except U.UcError as e_:
                stats["x86_import_fault" if imp_fault else "x86_fault"] += 1
                if trace_root is not None:
                    print(f"trial {t}: x86 {e_} rip={ux.reg_read(UX.UC_X86_REG_RIP):#x} calls={trial_calls[-5:]} hookerr={hook_err[-2:]}")
                ux = make_ux()
                continue
            if imp_fault:
                stats["x86_import_fault"] += 1
                continue
            if ux.reg_read(UX.UC_X86_REG_RIP) != SENT:
                stats["x86_noreturn"] += 1
                noret[s] += 1
                noret_rip[s] = ux.reg_read(UX.UC_X86_REG_RIP)
                ux = make_ux()
                continue
            xr = [ux.reg_read(r_) for r_ in XREG]
            xx = [ux.reg_read(r_) for r_ in XMM]
            ua.mem_write(CTX, struct.pack("<16Q", *regs) + b"".join(struct.pack("<QQ", lo, hi) for lo, hi in xm) + struct.pack("<QQQQI", TI.FSB, 0, 0, 0, 0x1f80))
            ua.reg_write(UA.UC_ARM64_REG_X0, CTX)
            ua.reg_write(UA.UC_ARM64_REG_SP, HSTK + HSTKSZ - 0x100)
            ua.reg_write(UA.UC_ARM64_REG_LR, SENT)
            try:
                ua.emu_start(syms[f"f_{s:x}"], SENT, count=5000000)
            except U.UcError as e:
                miss = struct.unpack("<Q", ua.mem_read(syms["dispatch_miss"], 8))[0]
                if trace_root is not None:
                    pc = ua.reg_read(UA.UC_ARM64_REG_PC)
                    near = max((v, k) for k, v in syms.items() if k.startswith("f_") and v <= pc)
                    print(f"arm fault pc={pc:#x} in {near[1]}+{pc - near[0]:#x}")
                    print("arm x0..x7:", [hex(ua.reg_read(getattr(UA, f"UC_ARM64_REG_X{i}"))) for i in range(8)], "rdi in:", hex(regs[7]), "rsi in:", hex(regs[6]))
                    print("x86 entries:", [hex(e[0]) for e in xtrace][:12])
                    print("arm entries:", [hex(e[0]) for e in atrace][:12])
                    for k, (xe, ae_) in enumerate(zip(xtrace, atrace)):
                        if xe != ae_:
                            print(f"first diff #{k}", [(REGS[i], hex(xe[1][i]), hex(ae_[1][i])) for i in range(16) if xe[1][i] != ae_[1][i]])
                            break
                if miss in size and miss not in closure:
                    stats["indirect_out_of_closure"] += 1
                    if scen:
                        print(f"out of closure: {miss:#x}")
                    ua.mem_write(syms["dispatch_miss"], b"\0" * 8)
                    continue
                if 0x40000000 <= miss < 0x48000000:
                    nm = bytes(ua.mem_read(miss, 64)).split(b"\0")[0].decode()
                    fails.append((s, t, f"arm fault: missing import {nm}"))
                else:
                    fails.append((s, t, f"arm fault {e}" + (f" dispatch_miss={miss:#x}" if miss else "")))
                ua.mem_write(syms["dispatch_miss"], b"\0" * 8)
                failed = True
                break
            ar = list(struct.unpack("<16Q", ua.mem_read(CTX, 128)))
            aq = struct.unpack("<32Q", ua.mem_read(CTX + 128, 256))
            ax = [aq[2 * i] | (aq[2 * i + 1] << 64) for i in range(16)]
            def isnan64(v):
                return (v >> 52) & 0x7ff == 0x7ff and v & ((1 << 52) - 1)
            bad = []
            for i in range(16):
                if ar[i] != xr[i]:
                    if isnan64(ar[i]) and isnan64(xr[i]):
                        stats["nan_gpr_diff"] += 1
                    else:
                        bad.append(REGS[i] + (f"(x86={xr[i]:#x},arm={ar[i]:#x})" if trace_root else ""))
            for i in range(16):
                if ax[i] != xx[i]:
                    if nan_only(ax[i], xx[i]):
                        stats["nan_lane_diff"] += 1
                    else:
                        bad.append(f"xmm{i}")
            regions = [("buf", BUF, BUFSZ), ("stack", GSTK, GSTKSZ), ("rt", TI.RT, TI.RTSZ)] + [(f"data@{lo:x}", lo, hi - lo) for lo, hi in writable]
            for name, a0, n0 in regions:
                xa, aa = bytes(ux.mem_read(a0, n0)), bytes(ua.mem_read(a0, n0))
                if xa != aa:
                    if mem_nan_only(aa, xa):
                        stats["nan_mem_diff"] += 1
                    else:
                        bad.append(name)
                        if trace_root is not None:
                            d_ = [i for i in range(n0) if xa[i] != aa[i]]
                            print(f"{name}: {len(d_)} bytes differ, first at {a0 + d_[0]:#x}: x86 {xa[d_[0]:d_[0] + 16].hex()} arm {aa[d_[0]:d_[0] + 16].hex()}")
            if bad and trace_root is not None:
                for k, (xe, ae_) in enumerate(zip(xtrace, atrace)):
                    if xe != ae_:
                        print(f"first divergence at entry #{k}: x86 {xe[0]:#x} arm {ae_[0]:#x}")
                        print("previous entry:", hex(xtrace[k - 1][0]) if k else None)
                        print("diff regs:", [(REGS[i], hex(xe[1][i]), hex(ae_[1][i])) for i in range(16) if xe[1][i] != ae_[1][i]])
                        break
                else:
                    if len(xtrace) != len(atrace):
                        k = min(len(xtrace), len(atrace))
                        print("extra entries:", "x86" if len(xtrace) > k else "arm",
                              [hex(e[0]) for e in (xtrace if len(xtrace) > k else atrace)[k:k + 3]], "after", hex(xtrace[k - 1][0]) if k else None)
                    print(f"entries equal ({len(xtrace)} vs {len(atrace)}); divergence after last entry", hex(xtrace[-1][0]) if xtrace else None)
            xtrace.clear(); atrace.clear()
            if bad:
                fails.append((s, t, "mismatch " + ",".join(bad)))
                failed = True
                break
            ok_trials += 1
            executed.update(set(trial_calls))
        stats["fn_fail" if failed else ("fn_pass" if ok_trials else "fn_untested")] += 1
        if ok_trials and not failed:
            covered.update(rootfeat.get(s, ()))
        order.append("N" if noret[s] == trials else ("F" if failed else ("P" if ok_trials else "u")))
    print(dict(stats))
    print("imports actually executed in passing trials:", dict(executed.most_common()))
    if noret:
        print("hook out of range:", len(hook_oob), [hex(a) for a in hook_oob[:3]], "hook errors:", collections.Counter(hook_err).most_common(5))
        print("order:", "".join(order))
        print("noreturn roots:", [(hex(a), n, hex(noret_rip[a])) for a, n in noret.most_common(5)])
    for f_ in fails[:20]:
        print(hex(f_[0]), f_[1], f_[2])
    json.dump([[hex(a), b, c] for a, b, c in fails], open(os.path.join(work, "fails.json"), "w"))


if __name__ == "__main__":
    main()
