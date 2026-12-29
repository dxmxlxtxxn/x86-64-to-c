"""x86 reference model of the libgcc unwinder for the Unicorn side of the differential tests.

Written independently of runtime/rt_unwind.c: frame rules come from pyelftools' decoded CFA
tables (not from our .eh_frame_hdr/CFI interpreter). Calls into guest code (the personality
routine, exception_cleanup) are requests yielded by a generator that the harness runs
through its callback stub:
    ("call", fn, {xreg_index: value})  -> resumed with the callee's rax
    ("ret", value)                     -> import returns value
    ("install", [16 regs], ip)         -> transfer to the landing pad
"""
import bisect, struct
from elftools.dwarf.callframe import FDE, RegisterRule
import testimports as TI

URC_FATAL_PHASE2, URC_FATAL_PHASE1, URC_END_OF_STACK = 2, 3, 5
URC_HANDLER_FOUND, URC_INSTALL_CONTEXT, URC_CONTINUE_UNWIND = 6, 7, 8
UA_SEARCH, UA_CLEANUP, UA_HANDLER_FRAME = 1, 2, 4
DW2X = [0, 2, 1, 3, 6, 7, 5, 4, 8, 9, 10, 11, 12, 13, 14, 15]   # DWARF reg -> c->r / XREG index
NAMES = {"_Unwind_RaiseException", "_Unwind_Resume", "_Unwind_Resume_or_Rethrow", "_Unwind_DeleteException",
         "_Unwind_GetLanguageSpecificData", "_Unwind_GetRegionStart", "_Unwind_GetIPInfo", "_Unwind_SetGR",
         "_Unwind_SetIP", "_Unwind_GetDataRelBase", "_Unwind_GetTextRelBase"}


def _uleb(b, p):
    r = s = 0
    while True:
        x = b[p]; p += 1
        r |= (x & 0x7f) << s; s += 7
        if x < 0x80:
            return r, p


class Model:
    def __init__(self, elf, img, ctx_handle):
        self.img = img
        self.handle = ctx_handle          # same address the ARM runtime uses (rt_uw_ctx)
        self.ctx = None
        self.fdes = sorted(((e.header["initial_location"], e) for e in elf.get_dwarf_info().EH_CFI_entries()
                            if isinstance(e, FDE)), key=lambda t: t[0])
        self.starts = [a for a, _ in self.fdes]
        self.pers_cache = {}
        self.ehf = elf.get_section_by_name(".eh_frame")["sh_addr"]

    # ---- frame rules ----
    def fde(self, pc):
        i = bisect.bisect_right(self.starts, pc) - 1
        if i < 0:
            return None
        a, e = self.fdes[i]
        return e if a <= pc < a + e.header["address_range"] else None

    def personality(self, e):
        """CIE augmentation 'P' (parsed from the raw bytes: pyelftools leaves it undecoded)."""
        off = e.cie.offset
        if off in self.pers_cache:
            return self.pers_cache[off]
        b, base = self.img, self.ehf + off
        p = base + 9                       # length, CIE id, version
        aug = bytes(b[p:b.index(0, p)]).decode(); p += len(aug) + 1
        _, p = _uleb(b, p); _, p = _uleb(b, p); p += 1   # code align, data align (sleb ok: 1 byte), ra
        pers = 0
        if aug.startswith("z"):
            _, p = _uleb(b, p)
            for ch in aug[1:]:
                if ch == "P":
                    enc = b[p]; p += 1
                    assert enc == 0x9b, hex(enc)   # indirect | pcrel | sdata4
                    slot = p + struct.unpack_from("<i", b, p)[0]; p += 4
                    pers = struct.unpack_from("<Q", b, slot)[0]
                elif ch in "LR":
                    p += 1
        self.pers_cache[off] = pers
        return pers

    def frame(self, x):
        """Fill cfa/lsda/func/pers of the frame (ip, regs); None when there is no FDE."""
        e = self.fde(x["ip"] - 1)
        if e is None:
            return None
        row = [r for r in e.get_decoded().table if r["pc"] <= x["ip"] - 1][-1]
        x["cfa"] = x["reg"][row["cfa"].reg] + row["cfa"].offset & 0xffffffffffffffff
        x["lsda"] = e.lsda_pointer or 0
        x["func"] = e.header["initial_location"]
        x["pers"] = self.personality(e)
        return row

    def step(self, uc, x, row):
        old = list(x["reg"])
        for i in range(17):
            r = row.get(i)
            if r is None or r.type == RegisterRule.SAME_VALUE:
                continue
            if r.type == RegisterRule.OFFSET:
                x["reg"][i] = struct.unpack("<Q", uc.mem_read(x["cfa"] + r.arg & 0xffffffffffffffff, 8))[0]
            elif r.type == RegisterRule.VAL_OFFSET:
                x["reg"][i] = x["cfa"] + r.arg & 0xffffffffffffffff
            elif r.type == RegisterRule.REGISTER:
                x["reg"][i] = old[r.arg]
            elif r.type == RegisterRule.UNDEFINED:
                x["reg"][i] = 0
            else:
                raise ValueError(f"rule {r.type}")
        x["ip"] = x["reg"][16]
        x["reg"][7] = x["cfa"]

    # ---- driver ----
    def init_ctx(self, regs, uc):
        rsp = regs[4]
        reg = [regs[DW2X[i]] for i in range(16)] + [0]
        ip = struct.unpack("<Q", uc.mem_read(rsp, 8))[0]
        reg[7] = rsp + 8
        reg[16] = ip
        return {"reg": reg, "ip": ip, "cfa": 0, "lsda": 0, "func": 0, "pers": 0}

    def call_pers(self, uc, x, actions, exc):
        cls = struct.unpack("<Q", uc.mem_read(exc, 8))[0]
        self.ctx = x
        rax = yield ("call", x["pers"], {7: 1, 6: actions, 2: cls, 1: exc, 8: self.handle})
        return rax & 0xffffffff

    def phase2(self, uc, x, exc):
        handler_cfa = struct.unpack("<Q", uc.mem_read(exc + 24, 8))[0]
        while True:
            row = self.frame(x)
            if row is None:
                return URC_FATAL_PHASE2
            if x["pers"]:
                act = UA_CLEANUP | (UA_HANDLER_FRAME if x["cfa"] == handler_cfa else 0)
                rc = yield from self.call_pers(uc, x, act, exc)
                if rc == URC_INSTALL_CONTEXT:
                    regs = [0] * 16
                    for i in range(16):
                        regs[DW2X[i]] = x["reg"][i]
                    yield ("install", regs, x["ip"])
                    return None
                if rc != URC_CONTINUE_UNWIND:
                    return URC_FATAL_PHASE2
            if x["cfa"] == handler_cfa:
                return URC_FATAL_PHASE2
            self.step(uc, x, row)

    def raise_(self, uc, regs, exc):
        x = self.init_ctx(regs, uc)
        start = {"reg": list(x["reg"]), "ip": x["ip"], "cfa": 0, "lsda": 0, "func": 0, "pers": 0}
        while True:
            row = self.frame(x)
            if row is None:
                yield ("ret", URC_END_OF_STACK); return
            if x["pers"]:
                rc = yield from self.call_pers(uc, x, UA_SEARCH, exc)
                if rc == URC_HANDLER_FOUND:
                    break
                if rc != URC_CONTINUE_UNWIND:
                    yield ("ret", URC_FATAL_PHASE1); return
            self.step(uc, x, row)
        uc.mem_write(exc + 16, struct.pack("<QQ", 0, x["cfa"]))
        rc = yield from self.phase2(uc, start, exc)
        if rc is not None:
            yield ("ret", rc)

    def resume(self, uc, regs, exc):
        x = self.init_ctx(regs, uc)
        rc = yield from self.phase2(uc, x, exc)
        if rc is not None:
            raise RuntimeError("_Unwind_Resume: phase 2 failed")   # libgcc aborts

    def delete(self, uc, exc):
        fn = struct.unpack("<Q", uc.mem_read(exc + 8, 8))[0]
        if fn:
            yield ("call", fn, {7: 1, 6: exc})
        yield ("ret", 0)

    def call(self, uc, name, regs):
        """Returns ("gen", generator) or ("ret", value)."""
        a0, a1, a2 = regs[7], regs[6], regs[2]
        if name == "_Unwind_RaiseException":
            return ("gen", self.raise_(uc, regs, a0))
        if name == "_Unwind_Resume_or_Rethrow":
            if struct.unpack("<Q", uc.mem_read(a0 + 16, 8))[0]:
                raise RuntimeError("forced unwind")
            return ("gen", self.raise_(uc, regs, a0))
        if name == "_Unwind_Resume":
            return ("gen", self.resume(uc, regs, a0))
        if name == "_Unwind_DeleteException":
            return ("gen", self.delete(uc, a0))
        if name in ("_Unwind_GetDataRelBase", "_Unwind_GetTextRelBase"):
            return ("ret", 0)
        if a0 != self.handle or self.ctx is None:
            raise TI.Fault()   # not a context we handed out (random test input)
        x = self.ctx
        if name == "_Unwind_GetLanguageSpecificData":
            return ("ret", x["lsda"])
        if name == "_Unwind_GetRegionStart":
            return ("ret", x["func"])
        if name == "_Unwind_GetIPInfo":
            if a1:
                uc.mem_write(a1, b"\0\0\0\0")
            return ("ret", x["ip"])
        if name == "_Unwind_SetGR":
            x["reg"][a1] = a2
            return ("ret", 0)
        if name == "_Unwind_SetIP":
            x["ip"] = a1
            return ("ret", 0)
        raise RuntimeError(name)
