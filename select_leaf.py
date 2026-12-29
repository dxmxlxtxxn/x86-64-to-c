"""Pick small leaf functions (no calls, no indirect jumps, no rip-relative) as lifter tests."""
import sys, json, collections, capstone
from elftools.elf.elffile import ELFFile
e = ELFFile(open(sys.argv[1], 'rb'))
t = e.get_section_by_name('.text'); b = t['sh_addr']; d = t.data()
fdes = sorted((x.header['initial_location'], x.header['address_range'])
              for x in e.get_dwarf_info().EH_CFI_entries() if type(x).__name__ == 'FDE')
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
hist = collections.Counter(); picks = []
for s, n in fdes:
    if n > 400 or not (b <= s < b + len(d)): continue
    ins = list(md.disasm_lite(d[s-b:s-b+n], s))
    if sum(i[1] for i in ins) != n: continue
    ok = True
    for a, sz, mn, ops in ins:
        if mn == 'call' or 'rip' in ops or 'fs:' in ops or (mn == 'jmp' and not ops.startswith('0x')) \
           or (mn.startswith('j') and ops.startswith('0x') and not (s <= int(ops, 16) < s + n)):
            ok = False; break
    if not ok: continue
    mns = collections.Counter(i[2] for i in ins)
    hist.update(mns.keys())
    picks.append((s, n, len(ins)))
print('leaf candidates', len(picks))
print(hist.most_common(60))
json.dump(picks, open(sys.argv[2], 'w'))
