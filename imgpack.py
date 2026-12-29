"""Pack the data side of the x86 image for the runtime loader (runtime/rt_image.c).

The translated code addresses guest memory as IMG + vaddr, so the loader needs the image's
non-code segments in memory at their vaddrs, relocated against IMG. Code bytes are not
needed (the code is translated) and are left out; their address range stays reserved.

Format (little endian), all header fields u64:
  magic "NXIMG001", span, nseg, nrel, nimp, nimpname_bytes,
  init, init_array, init_count, fini, eh_frame_hdr, tls_size, tls_align, tls_init_vaddr, tls_init_size
  seg[nseg]:  vaddr, filesz, pack_offset
  rel[nrel]:  u32 offset        -> *(u64 *)(IMG + off) += IMG   (addend pre-written in the data)
  imp[nimp]:  u32 offset, u32 import_index, i64 addend  -> *(u64 *)(IMG + off) = import_addr(idx) + addend
  import names: NUL-separated, index order
  segment data
Weak undefined symbols resolve to 0 (pre-written); DTPMOD64 is module 1.
usage: imgpack.py UnityPlayer.so out.img [--include-code]"""
import os, sys, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import imports as IMP
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

R_64, R_GLOB_DAT, R_JUMP_SLOT, R_RELATIVE, R_DTPMOD64 = 1, 6, 7, 8, 16
HDR = ["span", "nseg", "nrel", "nimp", "nimpname_bytes", "init", "init_array", "init_count", "fini",
       "eh_frame_hdr", "tls_size", "tls_align", "tls_init_vaddr", "tls_init_size"]


def pack(path, include_code=False):
    elf = ELFFile(open(path, "rb"))
    loads = [p for p in elf.iter_segments() if p["p_type"] == "PT_LOAD"]
    span = max(p["p_vaddr"] + p["p_memsz"] for p in loads)
    span = (span + 0xfff) & ~0xfff
    img = bytearray(span)
    segs = []
    for p in loads:
        if p["p_flags"] & 1 and not include_code:
            continue                                  # executable: translated, bytes not needed
        img[p["p_vaddr"]:p["p_vaddr"] + p["p_filesz"]] = p.data()
        segs.append((p["p_vaddr"], p["p_filesz"]))
    dynsym = elf.get_section_by_name(".dynsym")
    rel, imp, names = [], [], []
    idx = {}

    def put(off, v):
        struct.pack_into("<q", img, off, v)
    for sec in elf.iter_sections():
        if not isinstance(sec, RelocationSection):
            continue
        for r in sec.iter_relocations():
            t, off, add = r["r_info_type"], r["r_offset"], r["r_addend"]
            if t == R_RELATIVE:
                put(off, add); rel.append(off)
                continue
            if t == R_DTPMOD64:
                put(off, 1)
                continue
            if t not in (R_64, R_GLOB_DAT, R_JUMP_SLOT):
                raise ValueError(f"relocation type {t} at {off:#x}")
            s = dynsym.get_symbol(r["r_info_sym"])
            if s["st_shndx"] != "SHN_UNDEF":           # defined here: IMG-relative
                put(off, s["st_value"] + (add if t == R_64 else 0)); rel.append(off)
            elif s["st_info"]["bind"] == "STB_WEAK" and s.name not in IMP.WEAK_PRESENT:
                put(off, 0)                            # weak undefined: absent
            else:
                if s.name not in idx:
                    idx[s.name] = len(names); names.append(s.name)
                put(off, 0)
                imp.append((off, idx[s.name], add if t == R_64 else 0))
    dyn = {t.entry.d_tag: t.entry.d_val for t in elf.get_section_by_name(".dynamic").iter_tags()}
    tls = next((p for p in elf.iter_segments() if p["p_type"] == "PT_TLS"), None)
    h = dict(span=span, nseg=len(segs), nrel=len(rel), nimp=len(imp),
             init=dyn.get("DT_INIT", 0), init_array=dyn.get("DT_INIT_ARRAY", 0),
             init_count=dyn.get("DT_INIT_ARRAYSZ", 0) // 8, fini=dyn.get("DT_FINI", 0),
             eh_frame_hdr=elf.get_section_by_name(".eh_frame_hdr")["sh_addr"],
             tls_size=tls["p_memsz"] if tls else 0, tls_align=tls["p_align"] if tls else 0,
             tls_init_vaddr=tls["p_vaddr"] if tls else 0, tls_init_size=tls["p_filesz"] if tls else 0)
    namesb = b"".join(n.encode() + b"\0" for n in names)
    namesb += b"\0" * (-len(namesb) % 8)
    h["nimpname_bytes"] = len(namesb)
    body = b"".join(struct.pack("<I", o) for o in rel) + b"\0" * (-4 * len(rel) % 8)
    body += b"".join(struct.pack("<IIq", o, i, a) for o, i, a in imp) + namesb
    hdr_len = 8 + 8 * len(HDR) + 24 * len(segs)
    data_off = hdr_len + len(body)
    out, seginfo = [], []
    for v, n in segs:
        seginfo.append(struct.pack("<QQQ", v, n, data_off))
        out.append(bytes(img[v:v + n]))
        data_off += n + (-n % 8)
        out.append(b"\0" * (-n % 8))
    blob = b"NXIMG001" + b"".join(struct.pack("<Q", h[k]) for k in HDR) + b"".join(seginfo) + body + b"".join(out)
    return blob, h, names


if __name__ == "__main__":
    blob, h, names = pack(sys.argv[1], "--include-code" in sys.argv)
    open(sys.argv[2], "wb").write(blob)
    print(f"{len(blob) / 2**20:.1f} MB; span {h['span'] / 2**20:.1f} MB; {h['nrel']} relative, {h['nimp']} import relocs, "
          f"{len(names)} imports; {h['init_count']} constructors; TLS {h['tls_size']} bytes")
