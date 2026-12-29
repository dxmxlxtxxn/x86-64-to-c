"""Host side of the guest filesystem for tests: the guest sees a Linux tree with the game at
/nunholy (exe /nunholy/Nunholy.x86_64, read-only, mapped to the Steam depot) and a writable home
/home/nx kept in memory. One VFS instance per emulator, so writes on one side are not seen by
the other. Mirrors the platform hooks of runtime/rt_fs.c (rt_host_*)."""
import os, stat as ST

GROOT = "/nunholy"
EXE = GROOT + "/Nunholy.x86_64"
HOME = "/home/nx"
HROOT = os.environ.get("NX_GAME_DIR", r"C:/Program Files (x86)/Steam/steamapps/content/app_2854740/depot_2854743")
ENOENT, EEXIST, ENOTDIR, EISDIR, EACCES, EBADF = 2, 17, 20, 21, 13, 9
O_ACC, O_CREAT, O_EXCL, O_TRUNC, O_APPEND = 3, 0x40, 0x80, 0x200, 0x400
MTIME = 1700000000                      # fixed mtime for files created in /home


def to_host(g):
    if g == GROOT or g.startswith(GROOT + "/"):
        return HROOT + g[len(GROOT):]
    return None


def parent(g):
    return g.rsplit("/", 1)[0] or "/"


class VFS:
    def __init__(self):
        self.dirs = {"/", "/proc", "/proc/self", "/home", HOME}
        self.files = {}                  # writable files: path -> bytearray
        self.h = {}                      # handle -> [path, data or None, host path]
        self.log = []

    def stat(self, g):
        """(type, size, mtime), type 1 = file, 2 = dir; or -errno."""
        if g in self.dirs:
            return (2, 0, 0 if not g.startswith(HOME) else MTIME)
        if g in self.files:
            return (1, len(self.files[g]), MTIME)
        h = to_host(g)
        if h is None or not os.path.exists(h):
            return -ENOENT
        st = os.stat(h)
        isdir = ST.S_ISDIR(st.st_mode)
        return (2 if isdir else 1, 0 if isdir else st.st_size, int(st.st_mtime))

    def open(self, g, flags):
        st = self.stat(g)
        acc = flags & O_ACC
        if not isinstance(st, int):
            if flags & O_CREAT and flags & O_EXCL:
                return -EEXIST
            if st[0] == 2:
                if acc:
                    return -EISDIR
                return self._new([g, None, None])
            if g in self.files:
                if flags & O_TRUNC and acc:
                    self.files[g][:] = b""
                return self._new([g, self.files[g], None])
            if acc:
                return -EACCES               # game files are read-only
            return self._new([g, None, to_host(g)])
        if not flags & O_CREAT:
            return st
        if parent(g) not in self.dirs:
            return -ENOENT
        if not (g == HOME or g.startswith(HOME + "/")):
            return -EACCES
        self.files[g] = bytearray()
        return self._new([g, self.files[g], None])

    def _new(self, ent):
        k = 0
        while k in self.h:
            k += 1
        self.h[k] = ent
        return k

    def read(self, k, n, off):
        if k not in self.h:
            return -EBADF
        g, data, host = self.h[k]
        if data is not None:
            return bytes(data[off:off + n])
        if host is None:
            return -EISDIR
        with open(host, "rb") as f:
            f.seek(off)
            return f.read(n)

    def write(self, k, b, off):
        if k < 0:
            self.log.append(b)
            return len(b)
        if k not in self.h or self.h[k][1] is None:
            return -EBADF
        d = self.h[k][1]
        if len(d) < off:
            d.extend(b"\0" * (off - len(d)))
        d[off:off + len(b)] = b
        return len(b)

    def fstat(self, k):
        if k not in self.h:
            return -EBADF
        return self.stat(self.h[k][0])

    def close(self, k):
        return 0 if self.h.pop(k, None) is not None else -EBADF

    def mkdir(self, g):
        if not isinstance(self.stat(g), int):
            return -EEXIST
        if parent(g) not in self.dirs:
            return -ENOENT
        if not g.startswith(HOME + "/"):
            return -EACCES
        self.dirs.add(g)
        return 0

    def path(self, k):
        return self.h[k][0] if k in self.h else None


def _listing(self, g):
    names = set()
    h = to_host(g)
    if h and os.path.isdir(h):
        names.update(os.listdir(h))
    if g == "/":
        names.update(["home", "proc", "nunholy"])
    pre = g.rstrip("/") + "/"
    for p in list(self.dirs) + list(self.files):
        if p.startswith(pre) and p != g and "/" not in p[len(pre):]:
            names.add(p[len(pre):])
    return [".", ".."] + sorted(names)


def readdir(self, k, idx):
    """(type, name) of entry idx of an open directory handle (type 1 file, 2 dir), None at end."""
    if k not in self.h:
        return -EBADF
    g = self.h[k][0]
    ls = _listing(self, g)
    if idx >= len(ls):
        return None
    n = ls[idx]
    if n in (".", ".."):
        return (2, n)
    st = self.stat(g.rstrip("/") + "/" + n)
    return (st[0] if not isinstance(st, int) else 1, n)


VFS.readdir = readdir
