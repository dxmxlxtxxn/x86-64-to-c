"""Test runtime/rt_image.c (ARM64, in Unicorn) on a real pack against a reference image built
directly from the ELF relocations. Imports resolve to an FNV-1a hash of their name, so the
check does not depend on the pack's import numbering.
usage: imgtest.py UnityPlayer.so pack.img workdir"""
import os, sys, struct, subprocess
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import unicorn as U
import unicorn.arm64_const as UA
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from difftest import DKA

STUB = r'''
#include "rt_image.h"
uint64_t IMG;
uint64_t rt_eh_frame_hdr;
void dispatch(X86 *c, uint64_t t) { (void)c; (void)t; __builtin_trap(); }
static uint64_t fnv(const char *s) { uint64_t h = 1469598103934665603ull; while (*s) { h ^= (uint8_t)*s++; h *= 1099511628211ull; } return h; }
static uint64_t resolve(void *ud, unsigned idx, const char *name) { (void)ud; (void)idx; return 0x6000000000ull | ((fnv(name) & 0xffffff) << 4); }
RtImage im;
long test_load(const void *pack, uint64_t len, void *mem, uint64_t memsz) { return rt_image_load(pack, len, mem, memsz, resolve, 0, &im); }
'''


def fnv(s):
    h = 1469598103934665603
    for b in s.encode():
        h = ((h ^ b) * 1099511628211) & (2**64 - 1)
    return 0x6000000000 | ((h & 0xffffff) << 4)


def reference(path, M):
    elf = ELFFile(open(path, "rb"))
    loads = [p for p in elf.iter_segments() if p["p_type"] == "PT_LOAD"]
    span = (max(p["p_vaddr"] + p["p_memsz"] for p in loads) + 0xfff) & ~0xfff
    ref = bytearray(span)
    for p in loads:
        if not p["p_flags"] & 1:
            ref[p["p_vaddr"]:p["p_vaddr"] + p["p_filesz"]] = p.data()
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
                    elif s["st_info"]["bind"] == "STB_WEAK":
                        v = 0
                    else:
                        v = fnv(s.name) + a
                struct.pack_into("<Q", ref, o, v & (2**64 - 1))
    hdr = elf.get_section_by_name(".eh_frame_hdr")["sh_addr"]
    return ref, span, hdr


def main():
    so, packp, work = sys.argv[1:4]
    os.makedirs(work, exist_ok=True)
    here = os.path.dirname(os.path.abspath(__file__))
    open(os.path.join(work, "stub.c"), "w").write(STUB)
    elfo = os.path.join(work, "imgtest.elf")
    r = subprocess.run([DKA + "gcc", "-O2", "-ffreestanding", "-nostdlib", "-fno-pic", "-mno-outline-atomics",
                        "-I", here, "-I", os.path.join(here, "runtime"), "-Wl,-Ttext=0x40000000", "-Wl,-e,0",
                        "-o", elfo, os.path.join(work, "stub.c"), os.path.join(here, "runtime", "rt_image.c"),
                        "-lc", "-lgcc"], capture_output=True, text=True)
    if r.returncode:
        print(r.stderr[-3000:]); sys.exit(1)
    ae = ELFFile(open(elfo, "rb"))
    syms = {s.name: s["st_value"] for s in ae.get_section_by_name(".symtab").iter_symbols()}
    pack = open(packp, "rb").read()
    PK, M, STK, SENT = 0x80000000, 0x100000000, 0x7f000000, 0x7e000000
    ref, span, hdr = reference(so, M)
    uc = U.Uc(U.UC_ARCH_ARM64, U.UC_MODE_ARM)
    for p in ae.iter_segments():
        if p["p_type"] == "PT_LOAD":
            lo = p["p_vaddr"] & ~0xfff
            hi = (p["p_vaddr"] + p["p_memsz"] + 0xfff) & ~0xfff
            uc.mem_map(lo, hi - lo); uc.mem_write(p["p_vaddr"], p.data())
    uc.mem_map(PK, (len(pack) + 0xfff) & ~0xfff); uc.mem_write(PK, pack)
    uc.mem_map(M, span)
    uc.mem_write(M, b"\xa5" * span)          # loader must clear what it does not write
    uc.mem_map(STK, 0x100000); uc.mem_map(SENT, 0x1000)
    for reg, v in ((UA.UC_ARM64_REG_X0, PK), (UA.UC_ARM64_REG_X1, len(pack)), (UA.UC_ARM64_REG_X2, M),
                   (UA.UC_ARM64_REG_X3, span), (UA.UC_ARM64_REG_SP, STK + 0xff000), (UA.UC_ARM64_REG_LR, SENT)):
        uc.reg_write(reg, v)
    uc.emu_start(syms["test_load"], SENT)
    rc = uc.reg_read(UA.UC_ARM64_REG_X0)
    got = bytes(uc.mem_read(M, span))
    img_ok = struct.unpack("<Q", uc.mem_read(syms["IMG"], 8))[0] == M
    hdr_ok = struct.unpack("<Q", uc.mem_read(syms["rt_eh_frame_hdr"], 8))[0] == M + hdr
    diffs = [i for i in range(0, span, 8) if got[i:i + 8] != ref[i:i + 8]]
    print(f"rc={rc} IMG ok={img_ok} eh_frame_hdr ok={hdr_ok} span={span / 2**20:.1f} MB qword diffs={len(diffs)}")
    for i in diffs[:8]:
        print(f"  +{i:#x}: got {got[i:i + 8].hex()} ref {ref[i:i + 8].hex()}")


if __name__ == "__main__":
    main()
