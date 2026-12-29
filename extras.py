"""Code entry points that have no FDE (no .eh_frame entry): .init/.fini, pointers into code found
in RELATIVE relocations (hand-written asm such as the SSE video codec), and direct call/jmp
targets outside every FDE, followed transitively. Each gets an extent from its start to the
next known entry (or the end of the gap between FDEs)."""
import bisect
from elftools.elf.relocation import RelocationSection
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
import capstone.x86 as X


def find_extras(elf, img, fdes):
    starts = [a for a, _ in fdes]
    size = dict(fdes)

    def inside(a):
        i = bisect.bisect_right(starts, a) - 1
        return i >= 0 and a < starts[i] + fdes[i][1]
    code = [(s["sh_addr"], s["sh_addr"] + s["sh_size"]) for s in elf.iter_sections()
            if s["sh_flags"] & 4 and s.name != ".plt"]

    def in_code(a):
        return any(lo <= a < hi for lo, hi in code)
    seeds = set()
    for s in elf.iter_sections():
        if s.name in (".init", ".fini"):
            seeds.add(s["sh_addr"])
        if isinstance(s, RelocationSection):
            for r in s.iter_relocations():
                a = r["r_addend"]
                if r["r_info_type"] == 8 and in_code(a) and a not in size and not inside(a):
                    seeds.add(a)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True

    def branch_targets(a, n):
        out = set()
        for i in md.disasm(bytes(img[a:a + n]), a):
            if (i.mnemonic == "call" or i.mnemonic.startswith("j")) and i.operands and i.operands[0].type == X.X86_OP_IMM:
                out.add(i.operands[0].imm)
        return out
    for a, n in fdes:                                   # direct branches from FDE code into gaps
        for t in branch_targets(a, n):
            if in_code(t) and t not in size and not inside(t):
                seeds.add(t)
    extras, todo = {}, sorted(seeds)
    while todo:
        allk = sorted(set(starts) | set(extras) | set(todo))
        new = []
        for a in todo:
            if a in extras:
                continue
            j = bisect.bisect_right(allk, a)
            nxt = allk[j] if j < len(allk) else None
            gap_end = next((st for st in starts if st > a), None)
            sec_end = next(hi for lo, hi in code if lo <= a < hi)
            end = min(x for x in (nxt, gap_end, sec_end) if x is not None)
            extras[a] = end - a
            for t in branch_targets(a, end - a):
                if in_code(t) and t not in size and not inside(t) and t not in extras and not (a <= t < end):
                    new.append(t)
        todo = sorted(set(new))
    # extents were computed against the entries known at the time: shrink to the final next entry
    allk = sorted(set(starts) | set(extras))
    for a in list(extras):
        j = bisect.bisect_right(allk, a)
        if j < len(allk):
            extras[a] = min(extras[a], allk[j] - a)
    return extras
