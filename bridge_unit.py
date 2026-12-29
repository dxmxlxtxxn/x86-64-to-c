"""Targeted bridge tests: small hand-written x86-64 functions that call imports with
controlled arguments, run on unicorn x86 (Python import models) and as lifted C on
unicorn ARM64 (real bridges + runtime + newlib). Compares rax, data, RT region, stack.

Usage: python -I bridge_unit.py <workdir>
"""
import sys, os, struct, subprocess
import keystone, unicorn as U
from unicorn import x86_const as UX, arm64_const as UA
from elftools.elf.elffile import ELFFile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lifter import Lifter, Env, make_md
import imports as IMP
import testimports as TI
from difftest import DKA, GSTK, GSTKSZ, HSTK, HSTKSZ, CTX, SENT, XREG, page

CODE, DATA, PLT = 0x700000, 0x710000, 0x60000000
NAMES = ["snprintf", "vsnprintf", "sprintf", "pthread_once", "strlen", "memcpy"]
PLTA = {n: PLT + 16 * i for i, n in enumerate(NAMES)}

STR = {  # data strings: name -> (offset, bytes)
    "fmt1": (0x000, b"%d|%5.2f|%s|%x|%-6s|%c|%p|%lld|%08.3e|%g\0"),
    "s1": (0x080, b"hola\0"), "s2": (0x090, b"ab\0"),
    "fmt2": (0x0a0, b"[%*d][%.*s][%hhd][%hu][%u][%p][%s][%%][%n]\0"),
    "fmt3": (0x100, b"%d %d %d %d %d %d %f %f %f %f %f %f %f %f %f %f\0"),
    "fmt4": (0x180, b"v:%s/%d/%.3f\0"),
    "long": (0x1c0, b"una cadena bastante larga para truncar\0"),
}
BUF = DATA + 0x1000
CTL = DATA + 0x2000      # pthread_once control
CNT = DATA + 0x2008      # callback counter
VA = DATA + 0x2100       # hand-built va_list + save area


def a(name):
    return DATA + STR[name][0]


TESTS = {
    "snprintf_mix": f"""
        sub rsp, 40
        mov qword ptr [rsp], {a('s2')}
        mov qword ptr [rsp+8], 0x41
        mov qword ptr [rsp+16], {BUF}
        mov rax, -1234567890123
        mov qword ptr [rsp+24], rax
        mov rdi, {BUF}
        mov esi, 256
        mov rdx, {a('fmt1')}
        mov ecx, -42
        mov r8, {a('s1')}
        mov r9d, 0xbeef
        mov rax, 0x400921fb54442d18
        movq xmm0, rax
        mov rax, 0xc0fe240c9fbe76c9
        movq xmm1, rax
        mov rax, 0x3f1a36e2eb1c432d
        movq xmm2, rax
        mov eax, 3
        call {PLTA['snprintf']}
        add rsp, 40
        ret""",
    "snprintf_trunc_star": f"""
        sub rsp, 56
        mov rax, {a('long')}
        mov qword ptr [rsp], rax
        mov qword ptr [rsp+8], 300
        mov qword ptr [rsp+16], -1
        mov qword ptr [rsp+24], 3
        mov qword ptr [rsp+32], 0
        mov qword ptr [rsp+40], 0
        mov rax, {BUF + 0x200}
        mov qword ptr [rsp+48], rax
        mov rdi, {BUF}
        mov esi, 200
        mov rdx, {a('fmt2')}
        mov ecx, 6
        mov r8d, 42
        mov r9d, 4
        xor eax, eax
        call {PLTA['snprintf']}
        add rsp, 56
        ret""",
    "snprintf_small_buffer": f"""
        sub rsp, 8
        mov rdi, {BUF}
        mov esi, 5
        mov rdx, {a('fmt4')}
        mov rcx, {a('long')}
        mov r8d, 99
        mov rax, 0x3ff8000000000000
        movq xmm0, rax
        mov eax, 1
        call {PLTA['snprintf']}
        add rsp, 8
        ret""",
    "sprintf_fp_overflow": f"""
        sub rsp, 24
        mov rax, 0x4024000000000000
        mov qword ptr [rsp], rax
        mov rax, 0x4026000000000000
        mov qword ptr [rsp+8], rax
        mov rdi, {BUF}
        mov rsi, {a('fmt3')}
        mov edx, 1
        mov ecx, 2
        mov r8d, 3
        mov r9d, 4
        push 6
        push 5
        mov rax, 0x3ff0000000000000
        movq xmm0, rax
        mov rax, 0x4000000000000000
        movq xmm1, rax
        mov rax, 0x4008000000000000
        movq xmm2, rax
        mov rax, 0x4010000000000000
        movq xmm3, rax
        mov rax, 0x4014000000000000
        movq xmm4, rax
        mov rax, 0x4018000000000000
        movq xmm5, rax
        mov rax, 0x401c000000000000
        movq xmm6, rax
        mov rax, 0x4020000000000000
        movq xmm7, rax
        mov eax, 8
        call {PLTA['sprintf']}
        add rsp, 40
        ret""",
    "vsnprintf_inplace": f"""
        sub rsp, 8
        mov rdi, {BUF}
        mov esi, 64
        mov rdx, {a('fmt4')}
        mov rcx, {VA}
        call {PLTA['vsnprintf']}
        add rsp, 8
        ret""",
    "pthread_once_twice": f"""
        push rbx
        mov rdi, {CTL}
        lea rsi, [rip + cb]
        call {PLTA['pthread_once']}
        mov rdi, {CTL}
        lea rsi, [rip + cb]
        call {PLTA['pthread_once']}
        mov rax, qword ptr [{CNT}]
        pop rbx
        ret
    cb:
        add qword ptr [{CNT}], 1
        mov rdi, {a('long')}
        sub rsp, 8
        call {PLTA['strlen']}
        add rsp, 8
        add qword ptr [{CNT}], rax
        ret""",
    "fs_canary": f"""
        sub rsp, 24
        mov rax, qword ptr fs:[0x28]
        mov qword ptr [rsp+8], rax
        mov rdi, {BUF}
        mov rsi, {a('s1')}
        mov edx, 5
        call {PLTA['memcpy']}
        mov rax, qword ptr [rsp+8]
        xor rax, qword ptr fs:[0x28]
        add rsp, 24
        ret""",
}


def build_data():
    d = bytearray(0x4000)
    for off, b in STR.values():
        d[off:off + len(b)] = b
    # va_list for vsnprintf_inplace: gp_offset=8 (one int consumed), fp_offset=48, overflow, save
    save = VA + 0x40
    struct.pack_into("<IIQQ", d, VA - DATA, 8, 48, VA + 0x200, save)
    regs = [0, a("s1"), 1234, 0, 0, 0]
    struct.pack_into("<6Q", d, save - DATA, *regs)
    struct.pack_into("<d", d, save - DATA + 48, 2.718281828)
    return bytes(d)


def main():
    work = sys.argv[1]
    os.makedirs(work, exist_ok=True)
    ks = keystone.Ks(keystone.KS_ARCH_X86, keystone.KS_MODE_64)
    code = {}
    addr = CODE
    for name, src in TESTS.items():
        enc, _ = ks.asm(src, addr)
        code[name] = (addr, bytes(enc))
        addr = (addr + len(enc) + 0xff) & ~0xff
    # functions: test entry points plus callbacks (label `cb`)
    funcs = {}
    for name, (base, enc) in code.items():
        funcs[base] = enc
        if "cb:" in TESTS[name]:
            pre = TESTS[name].split("cb:")[0]
            n_pre = len(bytes(ks.asm(pre.replace("rip + cb", "rip + 0x1000"), base)[0]))  # disp32 either way
            funcs[base] = enc[:n_pre]
            funcs[base + n_pre] = enc[n_pre:]
    env = Env(funcs=funcs.keys(), plt={v: k for k, v in PLTA.items()}, bridged=NAMES)
    lf = Lifter(make_md(), env)
    srcs = [lf.function(b, a_) for a_, b in sorted(funcs.items())]

    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(work, "gen.c"), "w") as f:
        f.write('#include "x86sse.h"\nuint64_t IMG = 0;\nvolatile uint64_t dispatch_miss;\n')
        f.write("".join(f"void f_{a_:x}(X86 *c);\n" for a_ in funcs))
        f.write("".join(f"void imp_{n}(X86 *c);\n" for n in NAMES))
        f.write("\n\n".join(srcs) + "\n")
        f.write("static void (*const IMPT[])(X86 *) = {" + ", ".join(f"imp_{n}" for n in NAMES) + "};\n")
        f.write("void dispatch(X86 *c, uint64_t t) {\n")
        f.write(f"  if (t >= {PLT:#x} && t < {PLT + 16 * len(NAMES):#x}) {{ IMPT[(t - {PLT:#x}) / 16](c); return; }}\n")
        f.write("".join(f"  if (t == {a_:#x}) {{ f_{a_:x}(c); return; }}\n" for a_ in funcs))
        f.write("  dispatch_miss = t; TRAP();\n}\n")
    with open(os.path.join(work, "imports_gen.c"), "w") as f:
        f.write(IMP.generate(NAMES))
    with open(os.path.join(work, "testlib.c"), "w") as f:
        f.write(TI.TESTLIB_C + '#include "x86rt.h"\nextern volatile uint64_t dispatch_miss;\n'
                'void imp_missing(X86 *c, const char *n) { (void)c; dispatch_miss = (uint64_t)(uintptr_t)n; __builtin_trap(); }\n')
    elfo = os.path.join(work, "gen.elf")
    cmd = [DKA + "gcc", "-O2", "-ffreestanding", "-nostdlib", "-fno-pic", "-fno-stack-protector", "-fno-builtin",
           "-mno-outline-atomics", "-ffp-contract=off", "-fno-math-errno", f"-DGUEST_CB_RET={TI.STUB_RET:#x}ull",
           "-I", here, "-I", os.path.join(here, "runtime"), "-Wl,-Ttext=0x40000000", "-Wl,-e,0", "-o", elfo,
           os.path.join(work, "gen.c"), os.path.join(work, "imports_gen.c"), os.path.join(work, "testlib.c"),
           os.path.join(here, "runtime", "rt_format.c"), "-lm", "-lc", "-lgcc"]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode:
        print(r.stderr[-3000:]); sys.exit(1)
    ae = ELFFile(open(elfo, "rb"))
    syms = {s.name: s["st_value"] for s in ae.get_section_by_name(".symtab").iter_symbols()}
    asegs = [(p["p_vaddr"], p.data(), p["p_memsz"]) for p in ae.iter_segments() if p["p_type"] == "PT_LOAD"]
    data = build_data()
    canary = 0x1122334455667788
    allcode = bytearray(0x10000)
    for a_, b in code.values():
        allcode[a_ - CODE:a_ - CODE + len(b)] = b

    ok = True
    for name, (entry, _) in code.items():
        res = {}
        for side in ("x86", "arm"):
            if side == "x86":
                uc = U.Uc(U.UC_ARCH_X86, U.UC_MODE_64)
                uc.mem_map(CODE, 0x10000); uc.mem_write(CODE, bytes(allcode))
                uc.mem_map(PLT, 0x1000); uc.mem_write(PLT, (b"\x0f\x05\xc3" + b"\xcc" * 13) * 256)
                uc.mem_map(TI.STUBX, 0x1000); uc.mem_write(TI.STUBX, TI.STUB_CODE)
            else:
                uc = U.Uc(U.UC_ARCH_ARM64, U.UC_MODE_ARM)
                for va, d_, msz in asegs:
                    lo, hi = page(va), page(va + msz + 0xfff)
                    uc.mem_map(lo, hi - lo); uc.mem_write(va, d_)
                uc.mem_map(HSTK, HSTKSZ); uc.mem_map(CTX, 0x1000); uc.mem_map(SENT, 0x1000)
                uc.mem_map(0x58000000, 0x400000)
            uc.mem_map(DATA, 0x4000); uc.mem_write(DATA, data)
            uc.mem_map(GSTK, GSTKSZ); uc.mem_map(TI.RT, TI.RTSZ)
            uc.mem_write(TI.FSB + 0x28, struct.pack("<Q", canary))
            rsp = GSTK + 0x8000
            uc.mem_write(rsp, struct.pack("<Q", SENT))
            if side == "x86":
                once = []

                def hook(u, ud):
                    rip = u.reg_read(UX.UC_X86_REG_RIP)
                    if TI.STUBX <= rip < TI.STUBX + 0x100:
                        u.mem_write(once.pop(), struct.pack("<I", 2)); u.reg_write(UX.UC_X86_REG_RAX, 0); return
                    r_ = TI.call(u, NAMES[((rip & ~15) - PLT) // 16])
                    if r_ and r_[0] == "once":
                        once.append(r_[1][0]); u.mem_write(TI.STUB_S, struct.pack("<Q", r_[1][1]))
                        u.reg_write(UX.UC_X86_REG_RIP, TI.STUBX - 2); return  # unicorn adds len(syscall) afterwards
                    TI.apply(u, r_)
                uc.hook_add(U.UC_HOOK_INSN, hook, None, 1, 0, UX.UC_X86_INS_SYSCALL)
                if os.environ.get("BU_TRACE") == name:
                    uc.hook_add(U.UC_HOOK_CODE, lambda u, ad, sz, d: print(f"  {ad:#x} rsp={u.reg_read(UX.UC_X86_REG_RSP):#x}"))
                uc.reg_write(UX.UC_X86_REG_RSP, rsp)
                uc.reg_write(UX.UC_X86_REG_FS_BASE, TI.FSB)
                try:
                    uc.emu_start(entry, SENT, count=2000000)
                except U.UcError as e:
                    print(f"x86 {name}: {e} rip={uc.reg_read(UX.UC_X86_REG_RIP):#x} rsp={uc.reg_read(UX.UC_X86_REG_RSP):#x}")
                    raise
                rax = uc.reg_read(UX.UC_X86_REG_RAX)
            else:
                regs = [0] * 16; regs[4] = rsp
                uc.mem_write(CTX, struct.pack("<16Q", *regs) + b"\0" * 256 + struct.pack("<Q", TI.FSB))
                uc.reg_write(UA.UC_ARM64_REG_X0, CTX)
                uc.reg_write(UA.UC_ARM64_REG_SP, HSTK + HSTKSZ - 0x100)
                uc.reg_write(UA.UC_ARM64_REG_LR, SENT)
                try:
                    uc.emu_start(syms[f"f_{entry:x}"], SENT, count=5000000)
                except U.UcError as e:
                    pc = uc.reg_read(UA.UC_ARM64_REG_PC)
                    near = max((v, k) for k, v in syms.items() if v <= pc and k)
                    print(f"arm {name}: {e} pc={pc:#x} {near[1]}+{pc - near[0]:#x}")
                    raise
                rax = struct.unpack("<Q", uc.mem_read(CTX, 8))[0]
            res[side] = (rax, bytes(uc.mem_read(DATA, 0x4000)), bytes(uc.mem_read(TI.RT, TI.RTSZ)),
                         bytes(uc.mem_read(GSTK, GSTKSZ)))
        x, y = res["x86"], res["arm"]
        diffs = [k for k, i in (("rax", 0), ("data", 1), ("rt", 2), ("stack", 3)) if x[i] != y[i]]
        out = x[1][BUF - DATA:BUF - DATA + 200].split(b"\0")[0]
        print(f"{'OK  ' if not diffs else 'FAIL'} {name:24s} rax={x[0]:#x} buf={out!r}")
        if diffs:
            ok = False
            print("     diff:", diffs, f"arm rax={y[0]:#x} arm buf={y[1][BUF - DATA:BUF - DATA + 200].split(bytes(1))[0]!r}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
