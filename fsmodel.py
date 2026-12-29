"""x86-side reference model of the glibc file API over a VFS (independent of runtime/rt_fs.c,
which must behave the same). Heap objects (FILE) come from the shared test allocator."""
import struct
import vfs

NAMES = """open64 close read write pread64 lseek64 __fxstat64 mkdir fopen fopen64 fdopen fclose fread fwrite
    getc fgetc ungetc fgets fputc fputs puts fflush fseek fseeko64 ftell ftello64 rewind feof ferror clearerr
    fileno opendir readdir64 closedir dirfd ioctl dup dup2""".split()
FMAGIC = 0x454c4946


def fnv(s):
    h = 0xcbf29ce484222325
    for ch in s.encode("latin-1"):
        h = ((h ^ ch) * 0x100000001b3) & (2**64 - 1)
    return h


class Model:
    def __init__(self, TI):
        self.TI, self.fs = TI, vfs.VFS()
        self.fds = {0: [-3, 0, 0, 0], 1: [-1, 1, 0, 0], 2: [-2, 1, 0, 0]}   # fd -> [h, flags, pos, ino]

    # -- helpers
    def err(self, uc, e, kind="w"):
        uc.mem_write(self.TI.ERRNO, struct.pack("<I", e))
        return (kind, 0xffffffff) if kind == "w" else ("i", 2**64 - 1)

    def s32(self, v):
        v &= 0xffffffff
        return v - (1 << 32) if v >> 31 else v

    def s64(self, v):
        return v - (1 << 64) if v >> 63 else v

    def F(self, uc, f):
        return list(struct.unpack("<IiiiiiQ", uc.mem_read(f, 32)))

    def setF(self, uc, f, v):
        uc.mem_write(f, struct.pack("<IiiiiiQ", *v))

    # -- fd layer (same semantics as rt_fs.c)
    def open(self, uc, p, flags):
        if not p:
            return -2
        g = self.TI.gnorm(p)
        if flags & 0x10000:
            st = self.fs.stat(g)
            if isinstance(st, int):
                return st
            if st[0] != 2:
                return -20
        fd = 3
        while fd in self.fds:
            fd += 1
        if fd >= 256:
            return -24
        h = self.fs.open(g, flags)
        if h < 0:
            return h
        self.fds[fd] = [h, flags, 0, fnv(g)]
        return fd

    def read(self, fd, n, pos=None):
        if fd not in self.fds or self.fds[fd][1] & 3 == 1:
            return -9
        e = self.fds[fd]
        if e[0] < 0:
            return b""
        r = self.fs.read(e[0], n, e[2] if pos is None else pos)
        if isinstance(r, int):
            return r
        if pos is None:
            e[2] += len(r)
        return r

    def write(self, fd, b):
        if fd not in self.fds or self.fds[fd][1] & 3 == 0:
            return -9
        e = self.fds[fd]
        if e[0] < 0:
            return self.fs.write(e[0], b, 0)
        if e[1] & 0x400:
            st = self.fs.fstat(e[0])
            if not isinstance(st, int):
                e[2] = st[1]
        r = self.fs.write(e[0], b, e[2])
        if r >= 0:
            e[2] += r
        return r

    def lseek(self, fd, off, wh):
        if fd not in self.fds:
            return -9
        e = self.fds[fd]
        if e[0] < 0:
            return -29
        if wh == 0:
            base = 0
        elif wh == 1:
            base = e[2]
        elif wh == 2:
            base = self.fs.fstat(e[0])[1]
        else:
            return -22
        if base + off < 0:
            return -22
        e[2] = base + off
        return e[2]

    def mkfile(self, uc, fd):
        f = self.TI.alloc(uc, 32)
        self.setF(uc, f, [FMAGIC, fd, 0, 0, -1, 0, 0])
        return f

    def fread(self, uc, buf, want, f):
        F = self.F(uc, f)
        got = b""
        if F[4] >= 0:
            got, F[4] = bytes([F[4]]), -1
        while len(got) < want:
            r = self.read(F[1], want - len(got))
            if isinstance(r, int):
                F[3] = 1; break
            if not r:
                F[2] = 1; break
            got += r
        self.setF(uc, f, F)
        if got:
            uc.mem_write(buf, got)
        return got

    def fwrite(self, uc, b, f):
        F = self.F(uc, f)
        r = self.write(F[1], b)
        if r < 0:
            F[3] = 1; self.setF(uc, f, F); return 0
        return r

    def call(self, uc, name, a):
        TI = self.TI
        cs = lambda p: TI.cstr(uc, p).decode("latin-1")
        if name == "open64":
            r = self.open(uc, cs(a[0]), self.s32(a[1]))
            return self.err(uc, -r) if r < 0 else ("w", r)
        if name == "close":
            fd = self.s32(a[0])
            if fd not in self.fds:
                return self.err(uc, 9)
            e = self.fds.pop(fd)
            if e[0] >= 0 and not any(x is e for x in self.fds.values()):
                self.fs.close(e[0])
            return "w", 0
        if name in ("dup", "dup2"):
            fd = self.s32(a[0])
            nfd = self.s32(a[1]) if name == "dup2" else None
            if fd not in self.fds or (nfd is not None and not 0 <= nfd < 256):
                return self.err(uc, 9)
            if nfd is None:
                nfd = 0
                while nfd in self.fds:
                    nfd += 1
                if nfd >= 256:
                    return self.err(uc, 24)
            elif nfd == fd:
                return "w", nfd
            if nfd in self.fds:
                self.call(uc, "close", [nfd])
            self.fds[nfd] = self.fds[fd]
            return "w", nfd
        if name in ("read", "pread64"):
            fd = self.s32(a[0])
            if name == "pread64" and self.s64(a[3]) < 0:
                return self.err(uc, 22, "i")
            r = self.read(fd, a[2], a[3] if name == "pread64" else None)
            if isinstance(r, int):
                return self.err(uc, -r, "i")
            if r:
                uc.mem_write(a[1], r)
            return "i", len(r)
        if name == "write":
            r = self.write(self.s32(a[0]), bytes(uc.mem_read(a[1], a[2])))
            return self.err(uc, -r, "i") if r < 0 else ("i", r)
        if name == "lseek64":
            r = self.lseek(self.s32(a[0]), self.s64(a[1]), self.s32(a[2]))
            return self.err(uc, -r, "i") if r < 0 else ("i", r)
        if name == "__fxstat64":
            fd = self.s32(a[1])
            if fd not in self.fds:
                return self.err(uc, 9)
            h, _, _, ino = self.fds[fd]
            t, size, mt = (1, 0, 0) if h < 0 else self.fs.fstat(h)
            mode = 0o20620 if h < 0 else 0o40755 if t == 2 else 0o100644
            b = struct.pack("<QQQIII4xQqqq", 1, ino, 1, mode, 1000, 1000, 0, size, 4096, (size + 511) // 512) \
                + struct.pack("<QQQQQQ", mt, 0, mt, 0, mt, 0) + b"\0" * 24
            uc.mem_write(a[2], b)
            return "w", 0
        if name == "mkdir":
            r = self.fs.mkdir(TI.gnorm(cs(a[0])))
            return self.err(uc, -r) if r < 0 else ("w", 0)
        if name in ("fopen", "fopen64", "fdopen"):
            m = cs(a[1])
            fl = {"r": 0, "w": 1 | 0x40 | 0x200, "a": 1 | 0x40 | 0x400}.get(m[:1])
            if fl is None:
                return self.err(uc, 22, "i")
            if "+" in m[1:]:
                fl = (fl & ~3) | 2
            if name == "fdopen":
                fd = self.s32(a[0])
                if fd not in self.fds:
                    return self.err(uc, 9, "i")
                return "i", self.mkfile(uc, fd)
            fd = self.open(uc, cs(a[0]), fl)
            if fd < 0:
                uc.mem_write(TI.ERRNO, struct.pack("<I", -fd)); return "i", 0
            return "i", self.mkfile(uc, fd)
        if name == "fclose":
            F = self.F(uc, a[0])
            r = self.call(uc, "close", [F[1] & 0xffffffff])
            F[0] = 0
            self.setF(uc, a[0], F)
            return "w", 0 if r[1] == 0 else 0xffffffff
        if name == "fread":
            want = a[1] * a[2]
            if not want:
                return "i", 0
            return "i", len(self.fread(uc, a[0], want, a[3])) // a[1]
        if name == "fwrite":
            want = a[1] * a[2]
            if not want:
                return "i", 0
            return "i", self.fwrite(uc, bytes(uc.mem_read(a[0], want)), a[3]) // a[1]
        if name in ("getc", "fgetc"):
            g = self.fread(uc, TI.SCRATCH, 1, a[0])
            return "w", g[0] if g else 0xffffffff
        if name == "ungetc":
            c = self.s32(a[0])
            if c == -1:
                return "w", 0xffffffff
            F = self.F(uc, a[1]); F[4] = c & 0xff; F[2] = 0; self.setF(uc, a[1], F)
            return "w", c & 0xff
        if name == "fgets":
            n, out = self.s32(a[1]), b""
            if n <= 0:
                return "i", 0
            while len(out) < n - 1:
                g = self.fread(uc, TI.SCRATCH, 1, a[2])
                if not g:
                    break
                out += g
                if g == b"\n":
                    break
            if not out:
                return "i", 0
            uc.mem_write(a[0], out + b"\0")
            return "i", a[0]
        if name == "fputc":
            return "w", (a[0] & 0xff) if self.fwrite(uc, bytes([a[0] & 0xff]), a[1]) == 1 else 0xffffffff
        if name == "fputs":
            s = TI.cstr(uc, a[0])
            return "w", 1 if not s or self.fwrite(uc, s, a[1]) == len(s) else 0xffffffff
        if name == "puts":
            s = TI.cstr(uc, a[0]) + b"\n"
            return "w", 1 if self.fwrite(uc, s, TI.STDIO + 0x200) == len(s) else 0xffffffff
        if name == "fflush":
            return "w", 0
        if name in ("fseek", "fseeko64"):
            F = self.F(uc, a[0]); off, wh = self.s64(a[1]), self.s32(a[2])
            if wh == 1 and F[4] >= 0:
                off -= 1
            F[4] = -1
            self.setF(uc, a[0], F)
            r = self.lseek(F[1], off, wh)
            if r < 0:
                return self.err(uc, -r)
            F[2] = 0; self.setF(uc, a[0], F)
            return "w", 0
        if name in ("ftell", "ftello64"):
            F = self.F(uc, a[0])
            r = self.lseek(F[1], 0, 1)
            return self.err(uc, -r, "i") if r < 0 else ("i", r - (F[4] >= 0))
        if name == "rewind":
            self.call(uc, "fseek", [a[0], 0, 0])
            F = self.F(uc, a[0]); F[3] = 0; self.setF(uc, a[0], F)
            return None
        if name in ("feof", "ferror", "fileno"):
            F = self.F(uc, a[0])
            return "w", {"feof": F[2], "ferror": F[3], "fileno": F[1]}[name] & 0xffffffff
        if name == "clearerr":
            F = self.F(uc, a[0]); F[2] = F[3] = 0; self.setF(uc, a[0], F)
            return None
        if name == "opendir":
            fd = self.open(uc, cs(a[0]), 0x10000)
            if fd < 0:
                uc.mem_write(TI.ERRNO, struct.pack("<I", -fd)); return "i", 0
            d = TI.alloc(uc, 312)
            uc.mem_write(d, struct.pack("<IiQQQ", 0x20524944, fd, 0, 0, 0) + b"\0" * 280)
            return "i", d
        if name == "readdir64":
            _, fd, idx = struct.unpack("<IiQ", uc.mem_read(a[0], 16))
            r = self.fs.readdir(self.fds[fd][0], idx)
            if r is None or isinstance(r, int):
                if isinstance(r, int):
                    uc.mem_write(TI.ERRNO, struct.pack("<I", -r))
                return "i", 0
            t, n = r
            h = self.fds[fd][3]
            for ch in n.encode("latin-1"):
                h = ((h ^ ch) * 0x100000001b3) & (2**64 - 1)
            ent = struct.pack("<QqHB", h, idx + 1, 280, 4 if t == 2 else 8) + n.encode("latin-1")[:255] + b"\0"
            uc.mem_write(a[0] + 32, ent)
            uc.mem_write(a[0] + 8, struct.pack("<Q", idx + 1))
            return "i", a[0] + 32
        if name == "closedir":
            fd = struct.unpack("<i", uc.mem_read(a[0] + 4, 4))[0]
            r = self.call(uc, "close", [fd & 0xffffffff])
            uc.mem_write(a[0], b"\0" * 4)
            return "w", 0 if r[1] == 0 else 0xffffffff
        if name == "ioctl":
            return self.err(uc, 25 if self.s32(a[0]) in self.fds else 9)
        if name == "dirfd":
            return "w", struct.unpack("<I", uc.mem_read(a[0] + 4, 4))[0]
        raise TI.Fault()
