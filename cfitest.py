"""Check the runtime's CFI interpreter (runtime/rt_unwind.c, compiled for ARM64) against
pyelftools' decoded CFA tables at random pcs of random FDEs of the x86 image.
usage: cfitest.py UnityPlayer.so workdir [n]"""
import os, sys, random, struct, subprocess
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import unicorn as U
import unicorn.arm64_const as UA
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE, RegisterRule
from difftest2 import load_image, DKA

R_UNDEF, R_SAME, R_OFF, R_VALOFF, R_REG = range(5)
KIND = {RegisterRule.OFFSET: R_OFF, RegisterRule.VAL_OFFSET: R_VALOFF, RegisterRule.REGISTER: R_REG,
        RegisterRule.SAME_VALUE: R_SAME, RegisterRule.UNDEFINED: R_UNDEF}
STUB = r'''
#include "x86rt.h"
uint64_t IMG = 0;
void dispatch(X86 *c, uint64_t t) { (void)c; (void)t; __builtin_trap(); }
'''


def page(x):
    return x & ~0xfff


def main():
    so, work = sys.argv[1:3]
    n = int(sys.argv[3]) if len(sys.argv) > 3 else 3000
    os.makedirs(work, exist_ok=True)
    elf, img, *_ = load_image(so)
    hdr = elf.get_section_by_name(".eh_frame_hdr")["sh_addr"]
    here = os.path.dirname(os.path.abspath(__file__))
    stub = os.path.join(work, "stub.c")
    open(stub, "w").write(STUB)
    out = os.path.join(work, "cfi.elf")
    r = subprocess.run([DKA + "gcc", "-O2", "-ffreestanding", "-nostdlib", "-fno-pic", "-fno-builtin",
                        "-mno-outline-atomics", "-I", here, "-Wl,-Ttext=0x40000000", "-Wl,-e,0", "-o", out,
                        stub, os.path.join(here, "runtime", "rt_unwind.c"), "-lc", "-lgcc"],
                       capture_output=True, text=True)
    if r.returncode:
        print(r.stderr[-3000:]); sys.exit(1)
    ae = ELFFile(open(out, "rb"))
    syms = {s.name: s["st_value"] for s in ae.get_section_by_name(".symtab").iter_symbols()}
    ua = U.Uc(U.UC_ARCH_ARM64, U.UC_MODE_ARM)
    ua.mem_map(0x1000, len(img) - 0x1000)
    ua.mem_write(0x1000, bytes(img[0x1000:]))
    for p in ae.iter_segments():
        if p["p_type"] == "PT_LOAD":
            lo, hi = page(p["p_vaddr"]), page(p["p_vaddr"] + p["p_memsz"] + 0xfff)
            ua.mem_map(lo, hi - lo); ua.mem_write(p["p_vaddr"], p.data())
    STK, OUT, SENT = 0x70000000, 0x71000000, 0x72000000
    for a in (STK, OUT, SENT):
        ua.mem_map(a, 0x10000)
    ua.mem_write(syms["rt_eh_frame_hdr"], struct.pack("<Q", hdr))

    fdes = [e for e in elf.get_dwarf_info().EH_CFI_entries() if isinstance(e, FDE)]
    rng = random.Random(1)
    bad = ok = skipped = 0
    for e in rng.sample(fdes, min(n, len(fdes))):
        start, size = e.header["initial_location"], e.header["address_range"]
        try:
            table = e.get_decoded().table
        except Exception:      # pyelftools does not know DW_CFA_GNU_args_size
            skipped += 1
            continue
        pc = start + rng.randrange(size)
        row = [t for t in table if t["pc"] <= pc][-1]
        ua.reg_write(UA.UC_ARM64_REG_X0, pc); ua.reg_write(UA.UC_ARM64_REG_X1, OUT)
        ua.reg_write(UA.UC_ARM64_REG_SP, STK + 0x8000); ua.reg_write(UA.UC_ARM64_REG_LR, SENT)
        ua.emu_start(syms["rt_cfi_test"], SENT, count=1000000)
        got = struct.unpack("<37q", ua.mem_read(OUT, 37 * 8))
        exp = [row["cfa"].reg, row["cfa"].offset]
        for i in range(17):
            rr = row.get(i)
            if rr is None:
                exp += [None, None]
            else:
                exp += [KIND[rr.type], rr.arg if rr.type in (RegisterRule.OFFSET, RegisterRule.VAL_OFFSET, RegisterRule.REGISTER) else 0]
        diff = []
        if ua.reg_read(UA.UC_ARM64_REG_X0) != 1 or got[36] != start:
            diff.append(f"fde {got[36]:#x}")
        for i in range(2 + 34):
            if exp[i] is None:
                if i % 2 == 0 and got[i] not in (R_SAME, R_UNDEF):
                    diff.append(f"r{(i - 2) // 2} {got[i]}/{got[i + 1]} expected default")
            elif got[i] != exp[i]:
                diff.append(f"[{i}] {got[i]} != {exp[i]}")
        if diff:
            bad += 1
            if bad <= 10:
                print(f"{pc:#x} (fde {start:#x}):", "; ".join(diff))
        else:
            ok += 1
    print(f"{ok} ok, {bad} mismatch, {skipped} skipped (pyelftools cannot decode)")


if __name__ == "__main__":
    main()
