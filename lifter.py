import os
"""x86-64 -> C lifter (prototype, integer subset).

Each guest function becomes `void f_<addr>(X86 *c)`. Registers live in C locals
(loaded at entry, stored at exit); flags are locals computed per instruction so
the C compiler drops the dead ones.
"""
import capstone
from capstone import x86 as X

REGS = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"] + [f"r{i}" for i in range(8, 16)]


def _reg_table():
    t = {}
    for i, r in enumerate(REGS):
        t[r] = (i, 8, 0)
    legacy = {"rax": ("eax", "ax", "al", "ah"), "rcx": ("ecx", "cx", "cl", "ch"),
              "rdx": ("edx", "dx", "dl", "dh"), "rbx": ("ebx", "bx", "bl", "bh"),
              "rsp": ("esp", "sp", "spl", None), "rbp": ("ebp", "bp", "bpl", None),
              "rsi": ("esi", "si", "sil", None), "rdi": ("edi", "di", "dil", None)}
    for big, (d, w, b, h) in legacy.items():
        i = REGS.index(big)
        t[d] = (i, 4, 0); t[w] = (i, 2, 0); t[b] = (i, 1, 0)
        if h:
            t[h] = (i, 1, 8)
    for i in range(8, 16):
        t[f"r{i}d"] = (i, 4, 0); t[f"r{i}w"] = (i, 2, 0); t[f"r{i}b"] = (i, 1, 0)
    return t


REG = _reg_table()
MASK = {1: "0xffull", 2: "0xffffull", 4: "0xffffffffull", 8: "~0ull"}
SBIT = {1: 7, 2: 15, 4: 31, 8: 63}
# a 64-bit register and its sub-registers (writes to any of them clobber it)
WIDE = {f"r{n}": {f"r{n}", f"r{n}d", f"r{n}w", f"r{n}b"} for n in range(8, 16)}
WIDE.update({f"r{x}": {f"r{x}", f"e{x}", x, x[0] + "l"} for x in ("ax", "bx", "cx", "dx")})
WIDE.update({f"r{x}": {f"r{x}", f"e{x}", x, x + "l"} for x in ("si", "di", "bp", "sp")})
CTYPE = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}
STYPE = {1: "int8_t", 2: "int16_t", 4: "int32_t", 8: "int64_t"}

COND = {
    "o": "OF", "no": "!OF", "b": "CF", "ae": "!CF", "e": "ZF", "ne": "!ZF",
    "be": "(CF|ZF)", "a": "!(CF|ZF)", "s": "SF", "ns": "!SF",
    "p": "PF", "np": "!PF",
    "l": "(SF!=OF)", "ge": "(SF==OF)", "le": "(ZF|(SF!=OF))", "g": "(!ZF&&SF==OF)",
}


class Unsupported(Exception):
    pass


class Env:
    """What the lifter knows about the whole image."""
    def __init__(self, funcs=(), plt=None, got=None, read32=None, bridged=(), lsda=None):
        self.lsda = lsda or {}   # func start -> [(cs_start, cs_end, landing_pad)] absolute vaddrs
        self.funcs = set(funcs)      # guest addresses that have a lifted f_<addr>
        self.plt = plt or {}         # plt slot address -> import name
        self.got = got or {}         # got slot address -> import name
        self.read32 = read32         # read signed 32-bit from image (for jump tables)
        self.bridged = set(bridged)  # import names that have an imp_<name> bridge


class Lifter:
    def __init__(self, md, env=None):
        self.md = md
        self.env = env or Env()
        self.cur_next = 0
        self.jt = {}
        self.callees = set()
        self.imports = set()

    SPILL = (" ".join(f"c->r[{n}] = {r};" for n, r in enumerate(REGS)) + " "
             + " ".join(f"st128((uint64_t)(uintptr_t)&c->x[{n}], x{n});" for n in range(16)))
    RELOAD = (" ".join(f"{r} = c->r[{n}];" for n, r in enumerate(REGS)) + " "
              + " ".join(f"x{n} = ld128((uint64_t)(uintptr_t)&c->x[{n}]);" for n in range(16)))

    def imp(self, name):
        if name not in self.env.bridged:
            raise Unsupported("import " + name)
        self.imports.add(name)
        return f"imp_{name}(c);"

    def got_import(self, op):
        if op.type == X.X86_OP_MEM and op.mem.base == X.X86_REG_RIP and not op.mem.index:
            return self.env.got.get(self.cur_next + op.mem.disp)
        return None

    def direct(self, t, kind):
        if t in self.env.plt:
            return self.imp(self.env.plt[t])
        if t not in self.env.funcs:
            raise Unsupported(kind + "-nonfunc")
        self.callees.add(t)
        return f"f_{t:x}(c);"

    def indirect_target(self, op):
        return self.get(op, 8)

    # ---- operands -------------------------------------------------------
    def addr(self, op):
        m = op.mem
        seg = ""
        if m.segment == X.X86_REG_FS:
            seg = "c->fs + "
        elif m.segment != 0:
            raise Unsupported("segment")
        if m.base == X.X86_REG_RIP:
            if m.index:
                raise Unsupported("rip+index")
            if seg:   # fs:[rip+d]: the segment base plus the absolute displacement value
                return f"({seg}0x{(self.cur_next + m.disp) & 0xffffffffffffffff:x}ull)"
            return f"(IMG + 0x{(self.cur_next + m.disp) & 0xffffffffffffffff:x}ull)"
        parts = []
        if m.base:
            parts.append(self.rd(self.md.reg_name(m.base)))
        if m.index:
            idx = self.rd(self.md.reg_name(m.index))
            parts.append(f"{idx}*{m.scale}" if m.scale != 1 else idx)
        if m.disp or not parts:
            parts.append(f"(uint64_t){m.disp}ll")
        return "(" + seg + " + ".join(parts) + ")"

    def rname(self, op):
        return op.name if isinstance(op, X86Reg) else self.md.reg_name(op.reg)

    def rd(self, name):
        i, w, sh = REG[name]
        v = REGS[i]
        if w == 8:
            return v
        if sh:
            return f"(({v} >> {sh}) & 0xff)"
        return f"({v} & {MASK[w]})"

    def get(self, op, w=None):
        w = w or op.size
        if op.type == X.X86_OP_REG:
            return self.rd(self.rname(op))
        if op.type == X.X86_OP_IMM:
            return f"0x{op.imm & ((1 << (8 * w)) - 1):x}ull"
        if op.type == X.X86_OP_MEM:
            return f"(uint64_t)M{w*8}({self.addr(op)})"
        raise Unsupported("operand")

    def put(self, op, val):
        if op.type == X.X86_OP_REG:
            i, w, sh = REG[self.rname(op)]
            v = REGS[i]
            if w == 8:
                return f"{v} = {val};"
            if w == 4:
                return f"{v} = ({val}) & 0xffffffffull;"
            m = (0xff << sh) if w == 1 else 0xffff
            return f"{v} = ({v} & ~0x{m:x}ull) | ((({val}) & {MASK[w]}) << {sh});"
        if op.type == X.X86_OP_MEM:
            w = op.size
            return f"M{w*8}({self.addr(op)}) = ({CTYPE[w]})({val});"
        raise Unsupported("dest")

    # ---- flags ----------------------------------------------------------
    @staticmethod
    def szf(w, res="t_r"):
        return (f"ZF = ({res} & {MASK[w]}) == 0; SF = ({res} >> {SBIT[w]}) & 1;"
                f" PF = !__builtin_parity((unsigned)({res} & 0xff));")

    # ---- instructions ---------------------------------------------------
    def insn(self, ins, fstart, fend):
        mn = ins.mnemonic
        ops = ins.operands
        nxt = ins.address + ins.size
        o = []
        if mn in ("nop", "endbr64") or mn.startswith("nop"):
            return []
        if mn in ("ret", "repz ret"):
            return ["rsp += 8; goto L_exit;"]
        if mn == "ud2" or mn == "int3":
            return ["TRAP();"]
        if mn in ("mov", "movabs"):
            return [self.put(ops[0], self.get(ops[1], ops[0].size))]
        if mn == "movzx":
            return [self.put(ops[0], self.get(ops[1]))]
        if mn in ("movsx", "movsxd"):
            sw, dw = ops[1].size, ops[0].size
            return [self.put(ops[0], f"(uint64_t)(int64_t)({STYPE[sw]})({self.get(ops[1])})")]
        if mn == "lea":
            return [self.put(ops[0], self.addr(ops[1]))]
        if mn in ("cdqe", "cwde", "cbw"):
            return {"cdqe": ["rax = (uint64_t)(int64_t)(int32_t)rax;"],
                    "cwde": ["rax = (uint32_t)(int32_t)(int16_t)rax;"],
                    "cbw": ["rax = (rax & ~0xffffull) | (uint16_t)(int16_t)(int8_t)rax;"]}[mn]
        if mn in ("cdq", "cqo"):
            return {"cdq": ["rdx = (uint32_t)((int32_t)rax >> 31);"],
                    "cqo": ["rdx = (uint64_t)((int64_t)rax >> 63);"]}[mn]
        if mn == "push":
            return [f"t_a = {self.get(ops[0], 8)};", "rsp -= 8;", "M64(rsp) = t_a;"]
        if mn == "pop":
            return ["t_a = M64(rsp);", "rsp += 8;", self.put(ops[0], "t_a")]
        if mn in ("add", "sub", "cmp", "and", "or", "xor", "test", "adc", "sbb"):
            w = ops[0].size
            a, b = self.get(ops[0]), self.get(ops[1], w)
            o.append(f"t_a = {a}; t_b = {b};")
            m = MASK[w]
            if mn == "add":
                o.append(f"t_r = (t_a + t_b) & {m}; CF = t_r < t_a; OF = (((t_a ^ t_r) & (t_b ^ t_r)) >> {SBIT[w]}) & 1;")
            elif mn == "adc":
                o.append(f"t_r = (t_a + t_b + CF) & {m}; CF = CF ? t_r <= t_a : t_r < t_a; OF = (((t_a ^ t_r) & (t_b ^ t_r)) >> {SBIT[w]}) & 1;")
            elif mn in ("sub", "cmp"):
                o.append(f"t_r = (t_a - t_b) & {m}; CF = t_a < t_b; OF = (((t_a ^ t_b) & (t_a ^ t_r)) >> {SBIT[w]}) & 1;")
            elif mn == "sbb":
                o.append(f"t_r = (t_a - t_b - CF) & {m}; CF = CF ? t_a <= t_b : t_a < t_b; OF = (((t_a ^ t_b) & (t_a ^ t_r)) >> {SBIT[w]}) & 1;")
            else:
                opc = {"and": "&", "test": "&", "or": "|", "xor": "^"}[mn]
                o.append(f"t_r = t_a {opc} t_b; CF = 0; OF = 0;")
            o.append(self.szf(w))
            if mn not in ("cmp", "test"):
                o.append(self.put(ops[0], "t_r"))
            return o
        if mn in ("inc", "dec", "neg", "not"):
            w = ops[0].size
            m = MASK[w]
            o.append(f"t_a = {self.get(ops[0])};")
            if mn == "not":
                return o + [self.put(ops[0], f"~t_a & {m}")]
            if mn == "inc":
                o.append(f"t_r = (t_a + 1) & {m}; OF = t_r == (1ull << {SBIT[w]});")
            elif mn == "dec":
                o.append(f"t_r = (t_a - 1) & {m}; OF = t_a == (1ull << {SBIT[w]});")
            else:
                o.append(f"t_r = (0 - t_a) & {m}; CF = t_a != 0; OF = t_a == (1ull << {SBIT[w]});")
            o.append(self.szf(w))
            return o + [self.put(ops[0], "t_r")]
        if mn in ("shl", "sal", "shr", "sar", "rol", "ror"):
            w = ops[0].size
            m = MASK[w]
            bits = w * 8
            cnt = "1" if len(ops) == 1 else self.get(ops[1], 1)
            cm = 63 if w == 8 else 31
            o.append(f"t_c = ({cnt}) & {cm}; t_a = {self.get(ops[0])};")
            o.append("if (t_c) {")
            if mn in ("shl", "sal"):
                o.append(f"  t_r = (t_c < {bits} ? (t_a << t_c) : 0) & {m}; CF = t_c <= {bits} ? (t_a >> ({bits} - t_c)) & 1 : 0;"
                         f" OF = ((t_r >> {SBIT[w]}) & 1) ^ CF;")
            elif mn == "shr":
                o.append(f"  t_r = t_c < {bits} ? (t_a >> t_c) : 0; CF = (t_a >> (t_c - 1)) & 1; OF = (t_a >> {SBIT[w]}) & 1;")
            elif mn == "sar":
                o.append(f"  t_r = (uint64_t)((int64_t)({STYPE[w]})t_a >> (t_c < {bits} ? t_c : {bits - 1})) & {m};"
                         f" CF = ((int64_t)({STYPE[w]})t_a >> (t_c - 1 < {bits} ? t_c - 1 : {bits - 1})) & 1; OF = 0;")
            elif mn == "rol":
                o.append(f"  t_c %= {bits}; t_r = t_c ? ((t_a << t_c) | (t_a >> ({bits} - t_c))) & {m} : t_a; CF = t_r & 1; OF = ((t_r >> {SBIT[w]}) & 1) ^ CF;")
            else:
                o.append(f"  t_c %= {bits}; t_r = t_c ? ((t_a >> t_c) | (t_a << ({bits} - t_c))) & {m} : t_a; CF = (t_r >> {SBIT[w]}) & 1; OF = CF ^ ((t_r >> {SBIT[w] - 1}) & 1);")
            if mn not in ("rol", "ror"):
                o.append("  " + self.szf(w))
            o.append("  " + self.put(ops[0], "t_r"))
            o.append("}")
            return o
        if mn == "imul":
            if len(ops) == 1:
                return self.extra_int(ins, mn, ops)
            w = ops[0].size
            a = self.get(ops[1]) if len(ops) == 3 else self.get(ops[0])
            b = self.get(ops[2], w) if len(ops) == 3 else self.get(ops[1])
            st = STYPE[w]
            if w == 8:
                o.append(f"{{ __int128 p = (__int128)(int64_t)({a}) * (int64_t)({b}); t_r = (uint64_t)p; CF = OF = p != (int64_t)p; }}")
            else:
                o.append(f"{{ int64_t p = (int64_t)({st})({a}) * (int64_t)({st})({b}); t_r = (uint64_t)p & {MASK[w]}; CF = OF = p != ({st})p; }}")
            o.append(self.szf(w))
            return o + [self.put(ops[0], "t_r")]
        if mn.startswith("cmov"):
            cc = mn[4:]
            w = ops[0].size
            # 32-bit cmov zero-extends the destination even when the condition is false
            return [f"if ({self.cond(cc)}) {{ {self.put(ops[0], self.get(ops[1]))} }}"
                    + (f" else {{ {self.put(ops[0], self.get(ops[0]))} }}" if w == 4 else "")]
        if mn.startswith("set"):
            return [self.put(ops[0], f"({self.cond(mn[3:])}) ? 1 : 0")]
        if mn == "call":
            push = f"rsp -= 8; M64(rsp) = IMG + 0x{nxt:x}ull;"
            chk = self.unwchk(ins.address)
            if ops[0].type == X.X86_OP_IMM:
                return [push, self.SPILL, self.direct(ops[0].imm, "call"), chk, self.RELOAD]
            gi = self.got_import(ops[0])
            if gi:
                return [push, self.SPILL, self.imp(gi), chk, self.RELOAD]
            return [f"t_a = {self.indirect_target(ops[0])};", push, self.SPILL, "dispatch(c, t_a);", chk, self.RELOAD]
        if mn == "jmp":
            if ops[0].type == X.X86_OP_IMM:
                t = ops[0].imm
                if fstart <= t < fend:
                    return [f"goto L_{t:x};"]
                return [self.SPILL, self.direct(t, "tail"), "return;"]
            if ins.address in self.jt:
                v = self.get(ops[0], 8)
                cases = " ".join(f"case 0x{t:x}: goto L_{t:x};" for t in sorted(self.jt[ins.address]))
                return [f"switch ({v} - IMG) {{ {cases} default: TRAP(); }}"]
            gi = self.got_import(ops[0])
            if gi:
                return [self.SPILL, self.imp(gi), "return;"]
            return [f"t_a = {self.indirect_target(ops[0])};", self.SPILL, "dispatch(c, t_a);", "return;"]
        if mn.startswith("j"):
            t = ops[0].imm
            if not (fstart <= t < fend):
                return [f"if ({self.cond(mn[1:])}) {{ {self.SPILL} {self.direct(t, 'tailcc')} return; }}"]
            return [f"if ({self.cond(mn[1:])}) goto L_{t:x};"]
        r = self.sse(ins, mn, ops)
        if r is not None:
            return r
        r = self.extra_int(ins, mn, ops)
        if r is not None:
            return r
        raise Unsupported(mn)

    def cond(self, cc):
        cc = {"z": "e", "nz": "ne", "c": "b", "nc": "ae", "nae": "b", "nb": "ae", "na": "be", "nbe": "a",
              "nge": "l", "nl": "ge", "ng": "le", "nle": "g", "pe": "p", "po": "np"}.get(cc, cc)
        if cc not in COND:
            raise Unsupported("cond " + cc)
        return COND[cc]

    # ---- function -------------------------------------------------------
    def unwchk(self, addr):
        """After a call: while an exception unwinds, return at once, except in the frame that
        catches it (its rsp at this call == unw_sp), which reloads the registers the unwinder
        installed and jumps to the landing pad of this call site."""
        if os.environ.get("LIFT_NOUNW"):
            return ""
        lp = next((l for a, b, l in self.cs if a <= addr < b and l), None)
        if lp is None:
            return "if (__builtin_expect(c->unw != 0, 0)) return;"
        return (f"if (__builtin_expect(c->unw != 0, 0)) {{ if (c->unw_sp != rsp + 8) return; "
                f"if (c->unw_ip != IMG + 0x{lp:x}ull) TRAP(); c->unw = 0; {self.RELOAD} goto L_{lp:x}; }}")

    def function(self, code, start):
        end = start + len(code)
        insns = list(self.md.disasm(code, start))
        if sum(i.size for i in insns) != len(code):
            raise Unsupported("disasm gap")
        targets = set()
        self.jt = {}
        self.callees = set()
        self.imports = set()
        starts_ = {i.address for i in insns}
        self.cs = self.env.lsda.get(start, [])
        for a, b, l in self.cs:
            if l:
                if l not in starts_:
                    raise Unsupported("landing pad not at instruction start")
                targets.add(l)
        for k, i in enumerate(insns):
            if i.mnemonic.startswith("j") and i.operands and i.operands[0].type == X.X86_OP_IMM:
                targets.add(i.operands[0].imm)
            if i.mnemonic == "jmp" and i.operands and i.operands[0].type == X.X86_OP_REG and self.env.read32:
                tbl = self.find_table(insns[max(0, k - 6):k])
                if tbl is None:
                    tbl = self.find_table_far(insns, k)
                if tbl is not None:
                    ents = set()
                    for n in range(4096):
                        v = self.env.read32(tbl + 4 * n)
                        if v is None or (tbl + v) not in starts_:
                            break
                        ents.add(tbl + v)
                    if ents:
                        self.jt[i.address] = ents
                        targets |= ents
        body = []
        for i in insns:
            self.cur_next = i.address + i.size
            if i.address in targets:
                body.append(f"L_{i.address:x}:;")
            body.append(f"    /* {i.address:x}: {i.mnemonic} {i.op_str} */")
            try:
                lines = self.insn(i, start, end)
            except (KeyError, IndexError, AttributeError) as e:
                raise Unsupported(f"internal {i.mnemonic}: {e!r}")
            for line in lines:
                body.append("    " + line)
        out = [f"void f_{start:x}(X86 *c) {{"]
        out.append("    uint64_t " + ", ".join(f"{r} = c->r[{n}]" for n, r in enumerate(REGS)) + ";")
        out.append("    uint64_t t_a = 0, t_b = 0, t_r = 0, t_c = 0;")
        out.append("    unsigned CF = 0, ZF = 0, SF = 0, OF = 0, PF = 0;")
        out.append("    (void)t_a; (void)t_b; (void)t_r; (void)t_c; (void)CF; (void)ZF; (void)SF; (void)OF; (void)PF;")
        out.append("    X " + ", ".join(f"x{n} = ld128((uint64_t)(uintptr_t)&c->x[{n}])" for n in range(16)) + ";")
        out += body
        out.append("    TRAP(); /* fell off the end */")
        out.append("L_exit:")
        out.append("    " + " ".join(f"c->r[{n}] = {r};" for n, r in enumerate(REGS)))
        out.append("    " + " ".join(f"st128((uint64_t)(uintptr_t)&c->x[{n}], x{n});" for n in range(16)))
        out.append("}")
        return "\n".join(out)

    @staticmethod
    def find_table(window):
        """GCC PIC switch: lea rT,[rip+T]; movsxd rY,[rT+rI*4]; add rY,rT; jmp rY."""
        tbl = None
        for w in reversed(window):
            if w.mnemonic == "lea" and w.operands[1].type == X.X86_OP_MEM and w.operands[1].mem.base == X.X86_REG_RIP:
                tbl = w.address + w.size + w.operands[1].mem.disp
                break
        if tbl is None:
            return None
        if not any(w.mnemonic == "movsxd" and w.operands[1].type == X.X86_OP_MEM and w.operands[1].mem.scale == 4
                   for w in window):
            return None
        return tbl

    def _far_shape(self, insns, k):
        """`movsxd rY,[rB+rI*4]; add rY,rB; jmp rY` ending at k -> rB name, else None."""
        if k < 2:
            return None
        j, add, mov = insns[k], insns[k - 1], insns[k - 2]
        if not (j.mnemonic == "jmp" and j.operands and j.operands[0].type == X.X86_OP_REG
                and add.mnemonic == "add" and mov.mnemonic == "movsxd" and len(add.operands) == 2
                and add.operands[1].type == X.X86_OP_REG and add.operands[0].type == X.X86_OP_REG
                and add.operands[0].reg == j.operands[0].reg and mov.operands[1].type == X.X86_OP_MEM
                and mov.operands[1].mem.scale == 4 and mov.operands[1].mem.base == add.operands[1].reg):
            return None
        return self.md.reg_name(add.operands[1].reg)

    def _cases(self, insns, t):
        lo, hi = insns[0].address, insns[-1].address + insns[-1].size
        out = set()
        for i in range(1024):
            d = self.env.read32(t + 4 * i)
            if d is None or not lo <= t + d < hi:
                break
            out.add(t + d)
        return out

    def find_table_far(self, insns, k):
        """Same switch with the table base hoisted out of a loop: `movsxd rY,[rB+rI*4]; add rY,rB;
        jmp rY`, where every definition of rB reaching the jmp is the same `lea rB,[rip+T]`.
        Case blocks of hoisted tables in the function (candidate: the only rip-lea writing rB)
        get CFG edges from their jmp, so loops through other switches are followed too."""
        rbn = self._far_shape(insns, k)
        if rbn is None:
            return None
        idx = {x.address: n for n, x in enumerate(insns)}
        preds = {n: [] for n in range(len(insns))}
        for n, x in enumerate(insns):
            mn = x.mnemonic
            if mn.startswith("j") and x.operands and x.operands[0].type == X.X86_OP_IMM and x.operands[0].imm in idx:
                preds[idx[x.operands[0].imm]].append(n)
            if mn not in ("jmp", "ret") and n + 1 < len(insns):
                preds[n + 1].append(n)
        cand = {}
        for n in range(len(insns)):
            b = self._far_shape(insns, n)
            if b is None:
                continue
            ws = WIDE.get(b, {b})
            leas = [x for x in insns if any(self.md.reg_name(w) in ws for w in x.regs_access()[1])]
            if len(leas) == 1 and leas[0].mnemonic == "lea" and leas[0].operands[1].mem.base == X.X86_REG_RIP:
                t = leas[0].address + leas[0].size + leas[0].operands[1].mem.disp
                cand[n] = t
                for a in self._cases(insns, t):
                    if a in idx:
                        preds[idx[a]].append(n)
        regs = WIDE.get(rbn, {rbn})
        tbls, seen, todo = set(), set(), list(preds[k - 2])
        while todo:
            n = todo.pop()
            if n in seen:
                continue
            seen.add(n)
            x = insns[n]
            if any(self.md.reg_name(w) in regs for w in x.regs_access()[1]):
                if x.mnemonic == "lea" and x.operands[1].mem.base == X.X86_REG_RIP:
                    tbls.add(x.address + x.size + x.operands[1].mem.disp)
                    continue
                return None
            if n == 0:
                return None          # reaches the entry: rB is an argument
            if not preds[n] and x.mnemonic != "nop":
                return None          # entered via an unknown indirect jump: be conservative
            todo += preds[n]
        return tbls.pop() if len(tbls) == 1 else None

    # ---- SSE --------------------------------------------------------------
    BIN = set("""addps subps mulps divps minps maxps addpd subpd mulpd divpd minpd maxpd
        addss subss mulss divss minss maxss sqrtss rcpss rsqrtss addsd subsd mulsd divsd minsd maxsd sqrtsd
        cvtss2sd cvtsd2ss pxor pand por pandn unpcklps unpckhps unpcklpd unpckhpd movlhps movhlps
        punpcklbw punpckhbw punpcklwd punpckhwd punpckldq punpckhdq punpcklqdq punpckhqdq
        paddb paddw paddd paddq psubb psubw psubd psubq pmullw pmuludq pcmpeqb pcmpeqw pcmpeqd
        pcmpgtb pcmpgtw pcmpgtd pminub pmaxub pminsw pmaxsw pavgb paddusb psubusb pmulhw pmaddwd psadbw
        packuswb packsswb packssdw""".split())
    ALIAS = {"xorps": "pxor", "xorpd": "pxor", "andps": "pand", "andpd": "pand", "orps": "por", "orpd": "por",
             "andnps": "pandn", "andnpd": "pandn"}
    UN = set("sqrtps sqrtpd rcpps rsqrtps cvtdq2ps cvttps2dq cvtps2dq cvtps2pd cvtpd2ps cvtdq2pd cvttpd2dq".split())
    MOV128 = set("movaps movups movapd movupd movdqa movdqu lddqu movntps movntdq movntpd".split())
    SHIFT = set("psllw psrlw psraw pslld psrld psrad psllq psrlq pslldq psrldq".split())
    CMPP = {"eq": 0, "lt": 1, "le": 2, "unord": 3, "neq": 4, "nlt": 5, "nle": 6, "ord": 7}

    def isx(self, op):
        return op.type == X.X86_OP_REG and self.md.reg_name(op.reg).startswith("xmm")

    def xn(self, op):
        return "x" + self.md.reg_name(op.reg)[3:]

    def xget(self, op):
        if self.isx(op):
            return self.xn(op)
        if op.type == X.X86_OP_MEM:
            a = self.addr(op)
            return {16: f"ld128({a})", 8: f"ld64x({a})", 4: f"ld32x({a})"}[op.size]
        raise Unsupported("xmm operand")

    def xput(self, op, val):
        if self.isx(op):
            return f"{self.xn(op)} = {val};"
        a = self.addr(op)
        return {16: f"st128({a}, {val});", 8: f"M64({a}) = q0({val});", 4: f"M32({a}) = ({val})[0];"}[op.size]

    def sse(self, ins, mn, ops):
        if not any(o.type == X.X86_OP_REG and self.md.reg_name(o.reg).startswith("xmm") for o in ops) \
                and mn not in ("cvttss2si", "cvttsd2si", "cvtss2si", "cvtsd2si"):
            return None
        mn = self.ALIAS.get(mn, mn)
        d = ops[0]
        if mn in self.MOV128:
            return [self.xput(d, self.xget(ops[1]))]
        if mn in ("movss", "movsd"):
            w = 4 if mn == "movss" else 8
            if self.isx(d) and self.isx(ops[1]):
                return [f"{self.xn(d)} = (X)__builtin_shuffle({self.xn(d)}, {self.xn(ops[1])}, (v4u){{4,1,2,3}});"
                        if w == 4 else f"{self.xn(d)} = (X)(v2u){{ q0({self.xn(ops[1])}), q1({self.xn(d)}) }};"]
            return [self.xput(d, self.xget(ops[1]))]  # mem<->xmm: loads zero-extend, stores are narrow
        if mn in ("movd", "movq"):
            if self.isx(d) and self.isx(ops[1]):
                return [f"{self.xn(d)} = xq(q0({self.xn(ops[1])}), 0);"]
            if self.isx(d):
                if ops[1].type == X.X86_OP_MEM:
                    return [self.xput(d, self.xget(ops[1]))]
                return [f"{self.xn(d)} = xq({self.get(ops[1])}, 0);"]
            v = f"q0({self.xn(ops[1])})" if mn == "movq" else f"{self.xn(ops[1])}[0]"
            return [self.put(d, v)]
        if mn in ("movlps", "movlpd", "movhps", "movhpd"):
            hi = mn.startswith("movh")
            if self.isx(d):
                a = self.addr(ops[1])
                return [f"{self.xn(d)} = xq({'q0(' + self.xn(d) + ')' if hi else f'M64({a})'}, "
                        f"{f'M64({a})' if hi else 'q1(' + self.xn(d) + ')'});"]
            return [f"M64({self.addr(d)}) = {'q1' if hi else 'q0'}({self.xn(ops[1])});"]
        if mn in self.BIN:
            return [self.xput(d, f"{mn}({self.xget(d)}, {self.xget(ops[1])})")]
        if mn in self.UN:
            return [self.xput(d, f"{mn}({self.xget(ops[1])})")]
        if mn.startswith("cmp") and mn[-2:] in ("ps", "ss", "pd", "sd"):
            pred, kind = mn[3:-2], mn[-2:]
            p = ops[2].imm if pred == "" else self.CMPP.get(pred)
            if p is None:
                raise Unsupported(mn)
            return [self.xput(d, f"cmp{kind}({self.xget(d)}, {self.xget(ops[1])}, {p})")]
        if mn in ("shufps", "shufpd", "palignr"):
            return [self.xput(d, f"{mn}({self.xget(d)}, {self.xget(ops[1])}, {ops[2].imm})")]
        if mn in ("pshufd", "pshuflw", "pshufhw"):
            return [self.xput(d, f"{mn}({self.xget(ops[1])}, {ops[2].imm})")]
        if mn in self.SHIFT:
            n = f"{ops[1].imm & 0xff}ull" if ops[1].type == X.X86_OP_IMM else f"q0({self.xget(ops[1])})"
            return [self.xput(d, f"{mn}({self.xn(d)}, {n})")]
        if mn in ("movmskps", "movmskpd", "pmovmskb"):
            return [self.put(d, f"{mn}({self.xn(ops[1])})")]
        if mn in ("cvttss2si", "cvttsd2si", "cvtss2si", "cvtsd2si"):
            src = self.xget(ops[1])
            v = f"f0({src})" if "ss2" in mn else f"d0({src})"
            fn = ("cvtt" if mn.startswith("cvtt") else "cvtn") + ("64" if d.size == 8 else "32")
            return [self.put(d, f"{fn}({v})")]
        if mn in ("cvtsi2ss", "cvtsi2sd"):
            st = "int64_t" if ops[1].size == 8 else "int32_t"
            v = f"({st}){self.get(ops[1])}"
            return [self.xput(d, f"setf0({self.xn(d)}, (float){v})" if mn.endswith("ss") else f"setd0({self.xn(d)}, (double){v})")]
        if mn in ("ucomiss", "comiss", "ucomisd", "comisd"):
            g = "f0" if mn.endswith("ss") else "d0"
            return [f"{{ double fa = {g}({self.xget(d)}), fb = {g}({self.xget(ops[1])});",
                    "  if (fa != fa || fb != fb) { ZF = PF = CF = 1; } else { ZF = fa == fb; CF = fa < fb; PF = 0; }",
                    "  OF = SF = 0; }"]
        if mn == "pextrw":
            return [self.put(d, f"VW({self.xn(ops[1])})[{ops[2].imm & 7}]")]
        if mn == "pinsrw":
            return [f"{{ v8u w = VW({self.xn(d)}); w[{ops[2].imm & 7}] = (uint16_t){self.get(ops[1], 2)}; {self.xn(d)} = (X)w; }}"]
        raise Unsupported(mn)

    # ---- mul/div/bt/atomics ------------------------------------------------
    ATOM = {"add": "add", "sub": "sub", "and": "and", "or": "or", "xor": "xor", "inc": "add", "dec": "sub"}

    def ptr(self, op):
        return f"(({CTYPE[op.size]} *)(uintptr_t){self.addr(op)})"

    def extra_int(self, ins, mn, ops):
        sw = {"b": 1, "w": 2, "d": 4, "q": 8}
        if mn == "xgetbv":
            return ["/* xgetbv: XCR0 = x87|SSE (no AVX state), consistent with rt_cpuid */",
                    "if ((uint32_t)rcx != 0) TRAP(); rax = 3; rdx = 0;"]
        if mn == "leave":
            return ["rsp = rbp; rbp = M64(rsp); rsp += 8;"]
        if mn == "cld":
            return ["/* cld: DF is always 0 (SysV ABI), string ops assume it */"]
        if mn == "cpuid":
            return [self.SPILL, "rt_cpuid(c);", self.RELOAD]
        if mn in ("mfence", "lfence", "sfence"):
            return ["__atomic_thread_fence(__ATOMIC_SEQ_CST);"]
        if mn == "pause":
            return ['__asm__ __volatile__("" ::: "memory");']
        if mn in ("prefetcht0", "prefetcht1", "prefetcht2", "prefetchnta", "prefetchw"):
            return [f"__builtin_prefetch((const void *)(uintptr_t){self.addr(ops[0])});"]
        if mn == "stmxcsr":
            return [f"M32({self.addr(ops[0])}) = c->mxcsr;  /* TODO: FTZ/DAZ not modelled */"]
        if mn == "ldmxcsr":
            return [f"c->mxcsr = M32({self.addr(ops[0])});"]
        if mn in ("cmpxchg16b", "lock cmpxchg16b"):
            a = self.addr(ops[0])
            return [f"{{ uint64_t lo = rax, hi = rdx; ZF = cas128({a}, &lo, &hi, rbx, rcx); if (!ZF) {{ rax = lo; rdx = hi; }} }}"]
        if mn in ("shld", "shrd") and ops[0].size in (4, 8):
            w = ops[0].size; m = MASK[w]; bits = w * 8; cm = 63 if w == 8 else 31
            cnt = self.get(ops[2], 1)
            o = [f"t_c = ({cnt}) & {cm}; t_a = {self.get(ops[0])}; t_b = {self.get(ops[1])};", "if (t_c) {"]
            if mn == "shld":
                o.append(f"  t_r = ((t_a << t_c) | (t_b >> ({bits} - t_c))) & {m}; CF = (t_a >> ({bits} - t_c)) & 1;")
            else:
                o.append(f"  t_r = ((t_a >> t_c) | (t_b << ({bits} - t_c))) & {m}; CF = (t_a >> (t_c - 1)) & 1;")
            o.append(f"  OF = ((t_r ^ t_a) >> {SBIT[w]}) & 1; " + self.szf(w))
            o.append("  " + self.put(ops[0], "t_r"))
            o.append("}")
            return o
        if mn == "repne scasb" and ins.addr_size == 8:
            return ["while (rcx) { rcx--; t_a = rax & 0xff; t_b = M8(rdi); rdi++; t_r = (t_a - t_b) & 0xff;",
                    "  CF = t_a < t_b; OF = (((t_a ^ t_b) & (t_a ^ t_r)) >> 7) & 1; " + self.szf(1) + " if (ZF) break; }  /* DF=0 */"]
        if mn in ("rep stosb", "rep stosw", "rep stosd", "rep stosq") and ins.addr_size == 8:
            w = sw[mn[-1]]
            return [f"while (rcx) {{ M{8 * w}(rdi) = (uint{8 * w}_t)rax; rdi += {w}; rcx--; }}  /* DF=0 (ABI) */"]
        if mn in ("rep movsb", "rep movsw", "rep movsd", "rep movsq") and ins.addr_size == 8:
            w = sw[mn[-1]]
            return [f"while (rcx) {{ M{8 * w}(rdi) = M{8 * w}(rsi); rdi += {w}; rsi += {w}; rcx--; }}  /* DF=0 (ABI) */"]
        if mn in ("mul", "imul", "div", "idiv") and len(ops) == 1:
            w = ops[0].size
            src = self.get(ops[0])
            if w == 1:
                if mn == "mul":
                    return [f"{{ uint64_t p = (rax & 0xff) * (uint64_t)({src}); rax = (rax & ~0xffffull) | p; CF = OF = (p >> 8) != 0; }}"]
                if mn == "imul":
                    return [f"{{ int64_t p = (int64_t)(int8_t)rax * (int64_t)(int8_t)({src}); rax = (rax & ~0xffffull) | ((uint64_t)p & 0xffff);"
                            " CF = OF = p != (int8_t)p; }"]
                if mn == "div":
                    return [f"{{ uint64_t dv = {src}; if (!dv) TRAP(); uint64_t n = rax & 0xffff, q = n / dv; if (q >> 8) TRAP();"
                            " rax = (rax & ~0xffffull) | ((n % dv) << 8) | q; }"]
                return [f"{{ int64_t dv = (int8_t)({src}); if (!dv) TRAP(); int64_t n = (int16_t)rax, q = n / dv; if (q != (int8_t)q) TRAP();"
                        " rax = (rax & ~0xffffull) | (((uint64_t)(n % dv) & 0xff) << 8) | ((uint64_t)q & 0xff); }"]
            m = MASK[w]
            lo, hi = "rax", "rdx"
            if mn in ("mul", "imul"):
                if w == 8:
                    p = "(unsigned __int128)rax * (unsigned __int128)" + src if mn == "mul" else \
                        "(unsigned __int128)((__int128)(int64_t)rax * (__int128)(int64_t)" + src + ")"
                    return [f"{{ unsigned __int128 p = {p}; rax = (uint64_t)p; rdx = (uint64_t)(p >> 64);",
                            ("  CF = OF = rdx != 0; }" if mn == "mul" else "  CF = OF = (__int128)p != (int64_t)rax; }")]
                st, bits = STYPE[w], w * 8
                p = f"(uint64_t)({lo} & {m}) * (uint64_t)({src})" if mn == "mul" else \
                    f"(uint64_t)((int64_t)({st}){lo} * (int64_t)({st})({src}))"
                o = [f"{{ uint64_t p = {p};"]
                if w == 4:
                    o.append("  rax = p & 0xffffffffull; rdx = (p >> 32) & 0xffffffffull;")
                else:
                    o.append("  rax = (rax & ~0xffffull) | (p & 0xffff); rdx = (rdx & ~0xffffull) | ((p >> 16) & 0xffff);")
                o.append("  CF = OF = " + ("(p >> %d) != 0; }" % bits if mn == "mul" else f"(int64_t)p != ({st})p; }}"))
                return o
            # div / idiv
            if w == 8:
                if mn == "div":
                    return [f"{{ uint64_t dv = {src}; if (!dv) TRAP(); unsigned __int128 n = ((unsigned __int128)rdx << 64) | rax;",
                            "  unsigned __int128 q = n / dv; if (q >> 64) TRAP(); rdx = (uint64_t)(n % dv); rax = (uint64_t)q; }"]
                return [f"{{ int64_t dv = (int64_t){src}; if (!dv) TRAP(); __int128 n = (__int128)(((unsigned __int128)rdx << 64) | rax);",
                        "  __int128 q = n / dv; if (q != (int64_t)q) TRAP(); rdx = (uint64_t)(int64_t)(n % dv); rax = (uint64_t)(int64_t)q; }"]
            bits = w * 8
            if mn == "div":
                return [f"{{ uint64_t dv = {src}; if (!dv) TRAP(); uint64_t n = ((rdx & {m}) << {bits}) | (rax & {m});",
                        f"  uint64_t q = n / dv; if (q >> {bits}) TRAP();",
                        self.put(X86Reg("rax", w), "q"), self.put(X86Reg("rdx", w), "n % dv") + " }"]
            st = STYPE[w]
            return [f"{{ int64_t dv = ({st}){src}; if (!dv) TRAP(); int64_t n = (int64_t)((((rdx & {m}) << {bits}) | (rax & {m})) << {64 - 2 * bits}) >> {64 - 2 * bits};",
                    f"  int64_t q = n / dv; if (q != ({st})q) TRAP();",
                    self.put(X86Reg("rax", w), "(uint64_t)q"), self.put(X86Reg("rdx", w), "(uint64_t)(n % dv)") + " }"]
        if mn == "bswap":
            w = ops[0].size
            fn = "__builtin_bswap64" if w == 8 else "__builtin_bswap32"
            return [self.put(ops[0], f"{fn}({self.get(ops[0])})")]
        if mn in ("bsr", "bsf", "tzcnt", "lzcnt", "popcnt"):
            w = ops[0].size
            bits = w * 8
            src = self.get(ops[1])
            if mn == "popcnt":
                return [f"t_a = {src}; t_r = __builtin_popcountll(t_a); ZF = t_a == 0; CF = OF = SF = PF = 0;", self.put(ops[0], "t_r")]
            if mn in ("bsr", "bsf"):
                e = f"(63 - __builtin_clzll(t_a))" if mn == "bsr" else "__builtin_ctzll(t_a)"
                # source 0: ZF=1, destination unchanged (what Intel and AMD actually do)
                return [f"t_a = {src}; ZF = t_a == 0; if (!ZF) {{ {self.put(ops[0], e)} }}"]
            e = f"(t_a ? __builtin_ctzll(t_a) : {bits})" if mn == "tzcnt" else f"(t_a ? __builtin_clzll(t_a) - {64 - bits} : {bits})"
            return [f"t_a = {src}; t_r = {e}; CF = t_a == 0; ZF = t_r == 0;", self.put(ops[0], "t_r")]
        if mn in ("bt", "bts", "btr", "btc"):
            if ops[0].type == X.X86_OP_MEM and ops[1].type == X.X86_OP_REG:
                raise Unsupported("bt mem,reg")
            w = ops[0].size
            o = [f"t_a = {self.get(ops[0])}; t_c = {self.get(ops[1], w)} & {w * 8 - 1}; CF = (t_a >> t_c) & 1;"]
            if mn != "bt":
                e = {"bts": "t_a | (1ull << t_c)", "btr": "t_a & ~(1ull << t_c)", "btc": "t_a ^ (1ull << t_c)"}[mn]
                o.append(self.put(ops[0], e))
            return o
        if mn == "xchg":
            a, b = ops
            if a.type == X.X86_OP_MEM or b.type == X.X86_OP_MEM:
                m_, r_ = (a, b) if a.type == X.X86_OP_MEM else (b, a)
                return [f"t_a = __atomic_exchange_n({self.ptr(m_)}, ({CTYPE[m_.size]}){self.get(r_)}, __ATOMIC_SEQ_CST);",
                        self.put(r_, "t_a")]
            return [f"t_a = {self.get(a)}; t_b = {self.get(b)};", self.put(a, "t_b"), self.put(b, "t_a")]
        if mn.startswith("lock ") and mn != "lock cmpxchg16b":
            base = mn[5:]
            d = ops[0]
            if d.type != X.X86_OP_MEM:
                raise Unsupported(mn)
            w = d.size
            m = MASK[w]
            if base in self.ATOM:
                b = "1" if base in ("inc", "dec") else self.get(ops[1], w)
                op = self.ATOM[base]
                o = [f"t_b = {b}; t_a = __atomic_fetch_{op}({self.ptr(d)}, ({CTYPE[w]})t_b, __ATOMIC_SEQ_CST);"]
                if base in ("add", "inc"):
                    o.append(f"t_r = (t_a + t_b) & {m}; OF = (((t_a ^ t_r) & (t_b ^ t_r)) >> {SBIT[w]}) & 1;"
                             + ("" if base == "inc" else " CF = t_r < t_a;"))
                elif base in ("sub", "dec"):
                    o.append(f"t_r = (t_a - t_b) & {m}; OF = (((t_a ^ t_b) & (t_a ^ t_r)) >> {SBIT[w]}) & 1;"
                             + ("" if base == "dec" else " CF = t_a < t_b;"))
                else:
                    c = {"and": "&", "or": "|", "xor": "^"}[base]
                    o.append(f"t_r = t_a {c} t_b; CF = 0; OF = 0;")
                return o + [self.szf(w)]
            if base == "xadd":
                o = [f"t_b = {self.get(ops[1])}; t_a = __atomic_fetch_add({self.ptr(d)}, ({CTYPE[w]})t_b, __ATOMIC_SEQ_CST);",
                     f"t_r = (t_a + t_b) & {m}; CF = t_r < t_a; OF = (((t_a ^ t_r) & (t_b ^ t_r)) >> {SBIT[w]}) & 1;",
                     self.szf(w), self.put(ops[1], "t_a")]
                return o
            if base == "cmpxchg":
                acc = X86Reg("rax", w)
                return [f"{{ {CTYPE[w]} exp = ({CTYPE[w]}){self.get(acc)}; t_a = exp;",
                        f"  int ok = __atomic_compare_exchange_n({self.ptr(d)}, &exp, ({CTYPE[w]}){self.get(ops[1])}, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);",
                        f"  t_b = exp; t_r = (t_a - t_b) & {m}; CF = t_a < t_b; OF = (((t_a ^ t_b) & (t_a ^ t_r)) >> {SBIT[w]}) & 1;",
                        "  " + self.szf(w),
                        f"  if (!ok) {{ {self.put(acc, 't_b')} }} }}"]
            raise Unsupported(mn)
        if mn in ("xadd", "cmpxchg"):
            raise Unsupported(mn + " nolock")
        return None


class X86Reg:
    """Fake register operand (for implicit rax/rdx of a given width)."""
    def __init__(self, big, w):
        self.type = X.X86_OP_REG
        self.size = w
        self.name = {8: big, 4: 'e' + big[1:], 2: big[1:], 1: big[1] + 'l'}[w]


def make_md():
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    return md
