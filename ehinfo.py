"""C++ exception tables of the x86 image: for each function with an LSDA, its call-site
table [(start, end, landing_pad)] in absolute vaddrs (landing_pad 0 = none)."""
from elftools.dwarf.callframe import FDE


def _uleb(b, p):
    r = s = 0
    while True:
        x = b[p]; p += 1
        r |= (x & 0x7f) << s; s += 7
        if x < 0x80:
            return r, p


def _enc(b, p, enc, base_pc):
    """Read one DW_EH_PE-encoded value at vaddr-relative offset p (pcrel relative to base_pc + p)."""
    if enc == 0xff:
        return None, p
    fmt = enc & 0x0f
    if fmt == 0x01:
        v, p2 = _uleb(b, p)
    elif fmt in (0x00, 0x04, 0x0c):
        v, p2 = int.from_bytes(b[p:p + 8], "little", signed=fmt == 0x0c), p + 8
    elif fmt in (0x03, 0x0b):
        v, p2 = int.from_bytes(b[p:p + 4], "little", signed=fmt == 0x0b), p + 4
    elif fmt in (0x02, 0x0a):
        v, p2 = int.from_bytes(b[p:p + 2], "little", signed=fmt == 0x0a), p + 2
    else:
        raise ValueError(f"enc {enc:#x}")
    if enc & 0x70 == 0x10:
        v += base_pc + p
    elif enc & 0x70:
        raise ValueError(f"enc {enc:#x}")
    if enc & 0x80:
        raise ValueError("indirect in LSDA")
    return v & 0xffffffffffffffff, p2


def parse_lsda(read, lsda, func_start):
    """read(vaddr, n) -> bytes. Returns the call-site list for one LSDA."""
    b = read(lsda, 4096)
    p = 0
    lpenc = b[p]; p += 1
    lpstart, p = _enc(b, p, lpenc, lsda)
    if lpstart is None:
        lpstart = func_start
    ttenc = b[p]; p += 1
    if ttenc != 0xff:
        _, p = _uleb(b, p)
    csenc = b[p]; p += 1
    cslen, p = _uleb(b, p)
    end = p + cslen
    out = []
    while p < end:
        s, p = _enc(b, p, csenc, lsda)
        n, p = _enc(b, p, csenc, lsda)
        l, p = _enc(b, p, csenc, lsda)
        _, p = _uleb(b, p)
        out.append((func_start + s, func_start + s + n, lpstart + l if l else 0))
    return out


def lsda_table(elf, read):
    out = {}
    for ent in elf.get_dwarf_info().EH_CFI_entries():
        if isinstance(ent, FDE) and ent.lsda_pointer:
            start = ent.header["initial_location"]
            out[start] = parse_lsda(read, ent.lsda_pointer, start)
    return out


if __name__ == "__main__":
    import sys, collections
    from elftools.elf.elffile import ELFFile
    f = open(sys.argv[1], "rb")
    e = ELFFile(f)
    segs = [s for s in e.iter_segments() if s["p_type"] == "PT_LOAD"]

    def read(va, n):
        for s in segs:
            if s["p_vaddr"] <= va < s["p_vaddr"] + s["p_filesz"]:
                f.seek(s["p_offset"] + va - s["p_vaddr"])
                return f.read(n)
        raise KeyError(hex(va))
    t = lsda_table(e, read)
    ncs = sum(len(v) for v in t.values())
    nlp = sum(1 for v in t.values() for c in v if c[2])
    print(len(t), "funcs", ncs, "call sites", nlp, "with landing pad")
    for k in list(t)[:3]:
        print(hex(k), [(hex(a), hex(b), hex(l)) for a, b, l in t[k][:4]])
