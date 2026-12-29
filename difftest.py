"""Differential test: original x86-64 (unicorn) vs lifted C compiled for ARM64 (unicorn).

Usage: python -I difftest.py <UnityPlayer.so> <leaf.json> <workdir> [count] [trials]
"""
import sys, os, json, random, struct, subprocess, collections
from elftools.elf.elffile import ELFFile
import unicorn as U
from unicorn import x86_const as UX, arm64_const as UA
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lifter import Lifter, Unsupported, make_md, REGS

DKA = "C:/devkitPro/devkitA64/bin/aarch64-none-elf-"
BUF, BUFSZ = 0x10000000, 0x10000
GSTK, GSTKSZ = 0x20000000, 0x10000
HSTK, HSTKSZ = 0x2F000000, 0x10000
CTX = 0x30000000
SENT = 0xDEAD0000
XMM = [getattr(UX, f"UC_X86_REG_XMM{i}") for i in range(16)]


def rand_xmm(rnd):
    k = rnd.random()
    if k < 0.45:
        return struct.unpack("<QQ", struct.pack("<4f", *[rnd.uniform(-100, 100) for _ in range(4)]))
    if k < 0.65:
        return struct.unpack("<QQ", struct.pack("<2d", *[rnd.uniform(-1e4, 1e4) for _ in range(2)]))
    if k < 0.8:
        return struct.unpack("<QQ", struct.pack("<4i", *[rnd.randrange(-1000, 1000) for _ in range(4)]))
    return rnd.getrandbits(64), rnd.getrandbits(64)


def nan_only(a, b):
    """True if two 128-bit values differ only in lanes that are NaN (as float32) on both sides."""
    fa = struct.unpack("<4f", struct.pack("<QQ", a & (2**64 - 1), a >> 64))
    fb = struct.unpack("<4f", struct.pack("<QQ", b & (2**64 - 1), b >> 64))
    ia = struct.unpack("<4I", struct.pack("<QQ", a & (2**64 - 1), a >> 64))
    ib = struct.unpack("<4I", struct.pack("<QQ", b & (2**64 - 1), b >> 64))
    return all(x == y or (fx != fx and fy != fy) for x, y, fx, fy in zip(ia, ib, fa, fb))


def mem_nan_only(a, b):
    for k in range(0, len(a), 4):
        if a[k:k + 4] != b[k:k + 4]:
            if k % 4:
                return False
            fa, = struct.unpack("<f", a[k:k + 4]); fb, = struct.unpack("<f", b[k:k + 4])
            if not (fa != fa and fb != fb):
                return False
    return True


XREG = [UX.UC_X86_REG_RAX, UX.UC_X86_REG_RCX, UX.UC_X86_REG_RDX, UX.UC_X86_REG_RBX, UX.UC_X86_REG_RSP,
        UX.UC_X86_REG_RBP, UX.UC_X86_REG_RSI, UX.UC_X86_REG_RDI] + \
       [getattr(UX, f"UC_X86_REG_R{i}") for i in range(8, 16)]


def page(a):
    return a & ~0xfff


def main():
    so, leafp, work = sys.argv[1:4]
    count = int(sys.argv[4]) if len(sys.argv) > 4 else 300
    trials = int(sys.argv[5]) if len(sys.argv) > 5 else 20
    os.makedirs(work, exist_ok=True)
    elf = ELFFile(open(so, "rb"))
    text = elf.get_section_by_name(".text")
    tb, td = text["sh_addr"], text.data()
    leaves = json.load(open(leafp))
    rnd = random.Random(1234)
    rnd.shuffle(leaves)

    md = make_md()
    lf = Lifter(md)
    lifted, why = [], collections.Counter()
    srcs = []
    for s, n, _ in leaves:
        if len(lifted) >= count:
            break
        try:
            srcs.append(lf.function(td[s - tb:s - tb + n], s))
            lifted.append((s, n))
        except Unsupported as e:
            why[str(e)] += 1
    print(f"lifted {len(lifted)}; unsupported reasons: {why.most_common(12)}")

    csrc = os.path.join(work, "gen.c")
    with open(csrc, "w") as f:
        f.write('#include "x86sse.h"\n\n' + "\n\n".join(srcs) + "\n")
    elfo = os.path.join(work, "gen.elf")
    here = os.path.dirname(os.path.abspath(__file__))
    cmd = [DKA + "gcc", "-O2", "-ffreestanding", "-nostdlib", "-fno-pic", "-fno-stack-protector",
           "-fno-builtin", "-mno-outline-atomics", "-ffp-contract=off", "-fno-math-errno", "-I", here, "-Wl,-Ttext=0x40000000", "-Wl,-e,0", "-o", elfo, csrc, "-lgcc"]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode:
        print(r.stderr[-4000:])
        sys.exit(1)

    ae = ELFFile(open(elfo, "rb"))
    syms = {s.name: s["st_value"] for s in ae.get_section_by_name(".symtab").iter_symbols()}
    segs = [(p["p_vaddr"], p.data(), p["p_memsz"]) for p in ae.iter_segments() if p["p_type"] == "PT_LOAD"]

    stats = collections.Counter()
    fails = []
    for s, n in lifted:
        code = td[s - tb:s - tb + n]
        ok_trials = 0
        for t in range(trials):
            if t == 0 or rnd.random() < 0.2:
                q = [rnd.getrandbits(64) for _ in range(BUFSZ // 8)]
                for k in range(len(q)):
                    if rnd.random() < 0.5:
                        q[k] = BUF + rnd.randrange(0x4000, 0xC000) & ~15
                    elif rnd.random() < 0.3:
                        q[k] = rnd.randrange(0, 16)
                buf = struct.pack(f"<{len(q)}Q", *q)
            regs = [rnd.getrandbits(64) for _ in range(16)]
            for i in (0, 1, 2, 6, 7, 8, 9, 3):  # args + a few others: often pointers
                r_ = rnd.random()
                if r_ < 0.6:
                    regs[i] = BUF + rnd.randrange(0x4000, 0xC000) & ~15
                elif r_ < 0.8:
                    regs[i] = rnd.randrange(0, 64)
            regs[4] = GSTK + 0x8000
            xm = [rand_xmm(rnd) for _ in range(16)]
            # --- x86 original
            ux = U.Uc(U.UC_ARCH_X86, U.UC_MODE_64)
            ux.mem_map(page(s), page(s + n + 0xfff) - page(s))
            ux.mem_write(s, code)
            ux.mem_map(BUF, BUFSZ); ux.mem_write(BUF, buf)
            ux.mem_map(GSTK, GSTKSZ)
            ux.mem_write(regs[4], struct.pack("<Q", SENT))
            for i, v in enumerate(regs):
                ux.reg_write(XREG[i], v)
            for i, (lo, hi) in enumerate(xm):
                ux.reg_write(XMM[i], lo | (hi << 64))
            try:
                ux.emu_start(s, SENT, count=200000)
            except U.UcError:
                stats["x86_fault"] += 1
                continue
            if ux.reg_read(UX.UC_X86_REG_RIP) != SENT:
                stats["x86_noreturn"] += 1
                continue
            xr = [ux.reg_read(r) for r in XREG]
            xx = [ux.reg_read(r) for r in XMM]
            xb = bytes(ux.mem_read(BUF, BUFSZ)); xs = bytes(ux.mem_read(GSTK, GSTKSZ))
            # --- arm64 lifted
            ua = U.Uc(U.UC_ARCH_ARM64, U.UC_MODE_ARM)
            for va, data, msz in segs:
                lo, hi = page(va), page(va + msz + 0xfff)
                ua.mem_map(lo, hi - lo)
                ua.mem_write(va, data)
            ua.mem_map(BUF, BUFSZ); ua.mem_write(BUF, buf)
            ua.mem_map(GSTK, GSTKSZ)
            ua.mem_write(regs[4], struct.pack("<Q", SENT))
            ua.mem_map(HSTK, HSTKSZ); ua.mem_map(CTX, 0x1000); ua.mem_map(SENT, 0x1000)
            ua.mem_write(CTX, struct.pack("<16Q", *regs) + b"".join(struct.pack("<QQ", lo, hi) for lo, hi in xm) + struct.pack("<QQQQI", 0, 0, 0, 0, 0x1f80))
            ua.reg_write(UA.UC_ARM64_REG_X0, CTX)
            ua.reg_write(UA.UC_ARM64_REG_SP, HSTK + HSTKSZ - 0x100)
            ua.reg_write(UA.UC_ARM64_REG_LR, SENT)
            try:
                ua.emu_start(syms[f"f_{s:x}"], SENT, count=2000000)
            except U.UcError as e:
                fails.append((s, t, f"arm fault {e}"))
                break
            ar = list(struct.unpack("<16Q", ua.mem_read(CTX, 128)))
            aq = struct.unpack("<32Q", ua.mem_read(CTX + 128, 256))
            ax = [aq[2 * i] | (aq[2 * i + 1] << 64) for i in range(16)]
            ab = bytes(ua.mem_read(BUF, BUFSZ)); as_ = bytes(ua.mem_read(GSTK, GSTKSZ))
            bad = [REGS[i] for i in range(16) if ar[i] != xr[i]]
            for i in range(16):
                if ax[i] != xx[i]:
                    if nan_only(ax[i], xx[i]):
                        stats["nan_lane_diff"] += 1
                    else:
                        bad.append(f"xmm{i}")
            if ab != xb:
                if mem_nan_only(ab, xb):
                    stats["nan_mem_diff"] += 1
                else:
                    bad.append("buf")
            if as_ != xs:
                bad.append("stack")
            if bad:
                fails.append((s, t, "mismatch " + ",".join(bad)))
                break
            ok_trials += 1
        stats["fn_pass" if ok_trials and not (fails and fails[-1][0] == s) else
              ("fn_fail" if fails and fails[-1][0] == s else "fn_untested")] += 1
    print(dict(stats))
    for f_ in fails[:20]:
        print(hex(f_[0]), f_[1], f_[2])
    json.dump([[hex(a), b, c] for a, b, c in fails], open(os.path.join(work, "fails.json"), "w"))


if __name__ == "__main__":
    main()
