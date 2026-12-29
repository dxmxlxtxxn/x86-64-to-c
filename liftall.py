"""Lift every FDE function of the image and report what is still unsupported.
usage: liftall.py UnityPlayer.so out.json"""
import os, sys, json, struct, time, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from difftest2 import load_image
from lifter import Lifter, Env, Unsupported, make_md
import ehinfo
import imports as IMP


def main():
    so, out = sys.argv[1:3]
    elf, img, writable, fdes, pltmap, gotmap, names = load_image(so)
    size = dict(fdes)

    def read32(a):
        return struct.unpack_from("<i", img, a)[0] if 0 <= a <= len(img) - 4 else None
    lsda = ehinfo.lsda_table(elf, lambda a, n: bytes(img[a:a + n]))
    bridged = set(names)          # every import gets a bridge or a trapping stub in the real build
    env = Env(funcs=size.keys(), plt=pltmap, got=gotmap, read32=read32, bridged=bridged, lsda=lsda)
    lf = Lifter(make_md(), env)
    why, ex, ok_bytes, bad_bytes = collections.Counter(), {}, 0, 0
    used = collections.Counter()
    t0 = time.time()
    for a, n in fdes:
        try:
            lf.function(bytes(img[a:a + n]), a)
            ok_bytes += n
            used.update(lf.imports)
        except Unsupported as e:
            k = str(e).split(":")[0]
            why[k] += 1
            ex.setdefault(k, hex(a))
            bad_bytes += n
    unsig = sorted(n for n in used if n not in IMP.SIGS and n not in IMP.HAND and n not in IMP.RUNTIME
                   and not n.startswith("_Unwind_"))
    res = {"funcs": len(fdes), "ok": len(fdes) - sum(why.values()), "ok_bytes": ok_bytes, "bad_bytes": bad_bytes,
           "secs": round(time.time() - t0), "why": why.most_common(), "example": ex,
           "imports_without_bridge": {n: used[n] for n in unsig}}
    json.dump(res, open(out, "w"), indent=1)
    print(f"{res['ok']}/{res['funcs']} funcs lifted ({100 * ok_bytes / (ok_bytes + bad_bytes):.2f}% of bytes) in {res['secs']}s")
    print("unsupported:", why.most_common(25))
    print("imports used without a bridge:", len(unsig), sorted(unsig, key=lambda n: -used[n])[:40])


if __name__ == "__main__":
    main()
