"""Translate the whole x86-64 image to C and compile it for ARM64 (devkitA64), in parallel.
usage: build_image.py UnityPlayer.so outdir [jobs] [chunk_kb]

Writes outdir/src/gen_NNNN.c (lifted functions, ~chunk_kb of C each), dispatch_gen.c (sorted
guest-address -> host-function table), imports_gen.c (bridges / trapping stubs) and
stubs_gen.c (TRAP bodies for functions the lifter could not translate), then compiles each
file to outdir/obj/*.o at -O2, retrying at -O1 when GCC fails, and reports times and sizes."""
import os, sys, json, struct, time, subprocess, collections
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from difftest2 import load_image, DKA
from lifter import Lifter, Env, Unsupported, make_md
import ehinfo
import imports as IMP
from extras import find_extras

HERE = os.path.dirname(os.path.abspath(__file__))
CFLAGS = ["-ffreestanding", "-fno-pic", "-fno-stack-protector", "-fno-builtin", "-mno-outline-atomics",
          "-ffp-contract=off", "-fno-math-errno", "-I", HERE, "-I", os.path.join(HERE, "runtime"), "-c"]


def generate(so, out, chunk_kb):
    elf, img, writable, fdes, pltmap, gotmap, names = load_image(so)
    extras = find_extras(elf, img, fdes)
    fdes = sorted(list(fdes) + list(extras.items()))   # entry points without FDE (init/fini, asm)
    size = dict(fdes)

    def read32(a):
        return struct.unpack_from("<i", img, a)[0] if 0 <= a <= len(img) - 4 else None
    lsda = ehinfo.lsda_table(elf, lambda a, n: bytes(img[a:a + n]))
    env = Env(funcs=size.keys(), plt=pltmap, got=gotmap, read32=read32, bridged=set(names), lsda=lsda)
    lf = Lifter(make_md(), env)
    src = os.path.join(out, "src")
    os.makedirs(src, exist_ok=True)
    files, cur, cur_len, protos = [], [], 0, set()
    failed = {}

    def flush():
        nonlocal cur, cur_len, protos
        if not cur:
            return
        p = os.path.join(src, f"gen_{len(files):04d}.c")
        write_if_changed(p, '#include "x86sse.h"\n' + "".join(f"void {x}(X86 *c);\n" for x in sorted(protos))
                         + "\n" + "\n\n".join(cur) + "\n")
        files.append(p)
        cur, cur_len, protos = [], 0, set()
    for a, n in fdes:
        try:
            body = lf.function(bytes(img[a:a + n]), a)
        except Unsupported as e:
            failed[a] = str(e)
            continue
        cur.append(body)
        cur_len += len(body)
        protos |= {f"f_{t:x}" for t in lf.callees} | {f"imp_{t}" for t in lf.imports}
        if cur_len > chunk_kb * 1024:
            flush()
    flush()
    funcs = [a for a, _ in fdes]
    write_if_changed(os.path.join(src, "stubs_gen.c"),
                     '#include "x86rt.h"\nvoid rt_untranslated(X86 *c, uint64_t addr, const char *why);\n'
                     + "".join(f'void f_{a:x}(X86 *c) {{ rt_untranslated(c, 0x{a:x}ull, "{why.replace(chr(34), chr(39))}"); }}\n'
                               for a, why in sorted(failed.items())))
    g = ['#include "x86rt.h"\n']
    g.append("".join(f"void f_{a:x}(X86 *c);\n" for a in funcs))
    g.append("".join(f"void imp_{n}(X86 *c);\n" for n in names))
    g.append("const struct { uint64_t a; void (*f)(X86 *); } rt_dispatch_table[] = {\n")
    g.append("".join(f"  {{0x{a:x}ull, f_{a:x}}},\n" for a in funcs))
    g.append("};\nconst unsigned rt_dispatch_count = %d;\n" % len(funcs))
    g.append("void (*const rt_import_table[])(X86 *) = {" + ", ".join(f"imp_{n}" for n in names) + "};\n")
    g.append("const unsigned rt_import_count = %d;\n" % len(names))
    write_if_changed(os.path.join(src, "dispatch_gen.c"), "".join(g))
    write_if_changed(os.path.join(src, "imports_gen.c"), IMP.generate([n for n in names if not n.startswith("_Unwind_")]))
    meta = {"funcs": len(funcs), "translated": len(funcs) - len(failed), "failed": {hex(k): v for k, v in failed.items()},
            "files": len(files), "c_bytes": sum(os.path.getsize(p) for p in files), "imports": names}
    json.dump(meta, open(os.path.join(out, "meta.json"), "w"), indent=1)
    return files + [os.path.join(src, x) for x in ("stubs_gen.c", "dispatch_gen.c", "imports_gen.c")], meta


def write_if_changed(path, text):
    """Keep the file (and its mtime) when the content is unchanged, so the compile step can skip it."""
    if os.path.exists(path):
        with open(path) as f:
            if f.read() == text:
                return
    with open(path, "w") as f:
        f.write(text)


def compile_one(path, obj):
    t0 = time.time()
    if os.path.exists(obj) and os.path.getmtime(obj) >= os.path.getmtime(path):
        return path, "cached", 0.0, None
    for opt in ("-O2", "-O1"):
        r = subprocess.run([DKA + "gcc", opt, *CFLAGS, "-o", obj, path], capture_output=True, text=True)
        if r.returncode == 0:
            return path, opt, time.time() - t0, None
        err = r.stderr[-1500:]
    return path, None, time.time() - t0, err


def main():
    so, out = sys.argv[1:3]
    jobs = int(sys.argv[3]) if len(sys.argv) > 3 else 16
    chunk_kb = int(sys.argv[4]) if len(sys.argv) > 4 else 2048
    t0 = time.time()
    files, meta = generate(so, out, chunk_kb)
    tgen = time.time() - t0
    print(f"generated {meta['translated']}/{meta['funcs']} funcs into {meta['files']} files, "
          f"{meta['c_bytes'] / 2**20:.0f} MB of C, in {tgen:.0f}s", flush=True)
    od = os.path.join(out, "obj")
    os.makedirs(od, exist_ok=True)
    t1 = time.time()
    res = []
    with ThreadPoolExecutor(jobs) as ex:
        futs = [ex.submit(compile_one, p, os.path.join(od, os.path.basename(p)[:-2] + ".o")) for p in files]
        for k, fu in enumerate(futs):
            res.append(fu.result())
            if (k + 1) % 20 == 0:
                print(f"  {k + 1}/{len(files)} compiled, {time.time() - t1:.0f}s", flush=True)
    tc = time.time() - t1
    o1 = [os.path.basename(p) for p, o, _, _ in res if o == "-O1"]
    print(f"recompiled {sum(1 for r in res if r[1] != 'cached')} of {len(res)} files")
    bad = [(os.path.basename(p), e) for p, o, _, e in res if o is None]
    slow = sorted(res, key=lambda r: -r[2])[:5]
    objb = sum(os.path.getsize(os.path.join(od, f)) for f in os.listdir(od))
    print(f"compiled in {tc:.0f}s wall ({sum(r[2] for r in res):.0f}s cpu-ish); -O1 fallback: {len(o1)}; failed: {len(bad)}")
    print("slowest:", [(os.path.basename(p), round(t)) for p, _, t, _ in slow])
    print(f"objects: {objb / 2**20:.0f} MB")
    for b, e in bad[:3]:
        print("FAILED", b, e)
    json.dump({"gen_s": tgen, "compile_s": tc, "o1": o1, "failed": [b for b, _ in bad],
               "times": {os.path.basename(p): round(t, 1) for p, _, t, _ in res}},
              open(os.path.join(out, "build.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
