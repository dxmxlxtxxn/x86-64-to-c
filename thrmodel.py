"""x86-side reference model of the pthread API with a deterministic scheduler, mirroring the test
platform of runtime/rt_thread.c (green threads in testimports.TESTLIB_C): threads run only when
the running one blocks, yields or exits; FIFO run queue; wake order = order of waiting.

Blocking functions are generators: they yield ("wait", addr, val, timed) / ("yield",) and get
0 (woken) / 11 (value changed) / 110 (timed out) back; their return value is the import result.
The harness (ctortest) drives them and switches Unicorn register contexts between threads."""
import struct
import unicorn.x86_const as UX

NAMES = """pthread_create pthread_join pthread_detach pthread_self __tls_get_addr __errno_location
    pthread_attr_init pthread_attr_destroy pthread_attr_setstacksize pthread_attr_setdetachstate
    pthread_attr_setschedparam pthread_attr_setschedpolicy pthread_setname_np pthread_sigmask
    pthread_setcanceltype sched_yield nanosleep usleep pthread_key_create __pthread_key_create
    pthread_key_delete pthread_getspecific pthread_setspecific pthread_mutexattr_init
    pthread_mutexattr_destroy pthread_mutexattr_settype pthread_mutexattr_setprotocol pthread_mutex_init
    pthread_mutex_destroy pthread_mutex_lock pthread_mutex_trylock pthread_mutex_unlock pthread_cond_init
    pthread_cond_destroy pthread_cond_signal pthread_cond_broadcast pthread_cond_wait pthread_cond_timedwait
    sem_init sem_destroy sem_post sem_wait sem_trywait sem_timedwait syscall""".split()
REGS = [getattr(UX, f"UC_X86_REG_{r}") for r in
        "RAX RCX RDX RBX RSP RBP RSI RDI R8 R9 R10 R11 R12 R13 R14 R15 RIP EFLAGS FS_BASE MXCSR".split()] + \
       [getattr(UX, f"UC_X86_REG_XMM{k}") for k in range(16)]


class Thread:
    def __init__(self, desc):
        self.desc, self.regs, self.gen = desc, None, None
        self.state, self.wa, self.timed, self.woken, self.seq = 1, None, 0, 0, 0


class Model:
    def __init__(self, TI, main_desc, fs, tls, tsize, threxit):
        self.TI, self.main, self.tsize, self.threxit = TI, main_desc, tsize, threxit
        self.th = [Thread(main_desc)]
        self.cur, self.rq, self.wseq, self.nkeys, self.next_tid = 0, [], 0, 0, 2
        self.fs0, self.tls0 = fs, tls
        self.inited = False

    # ---- memory helpers
    def u32(self, uc, a):
        return struct.unpack("<I", uc.mem_read(a, 4))[0]

    def w32(self, uc, a, v):
        uc.mem_write(a, struct.pack("<I", v & 0xffffffff))

    def u64(self, uc, a):
        return struct.unpack("<Q", uc.mem_read(a, 8))[0]

    def w64(self, uc, a, v):
        uc.mem_write(a, struct.pack("<Q", v & (2**64 - 1)))

    def init(self, uc):
        """Eager main-descriptor setup (rt_thread_init calls cur() too)."""
        d = self.main
        uc.mem_write(d, b"\0" * 0x480)
        self.w64(uc, d, d); self.w32(uc, d + 8, 1); self.w64(uc, d + 0x28, self.fs0); self.w64(uc, d + 0x30, self.tls0)
        self.TI.ERRNO = d + 0x50

    def desc(self):
        return self.th[self.cur].desc

    def tid(self, uc):
        return self.u32(uc, self.desc() + 8)

    # ---- primitives as generators
    def wake(self, uc, a, n):
        k = 0
        while n < 0 or k < n:
            ws = [t for t in self.th if t.state == 2 and t.wa == a and not t.woken]
            if not ws:
                break
            t = min(ws, key=lambda t: t.seq)
            t.woken = 1
            if not t.timed:
                self.rq.append(self.th.index(t))
            k += 1
        return k

    def lock(self, uc, m):
        me, kind = self.tid(uc), self.u32(uc, m + 16)
        if self.u32(uc, m + 8) == me and self.u32(uc, m):
            if kind == 1:
                self.w32(uc, m + 4, self.u32(uc, m + 4) + 1); return 0
            if kind == 2:
                return 35
        if self.u32(uc, m) == 0:
            self.w32(uc, m, 1)
        else:
            while True:
                old = self.u32(uc, m); self.w32(uc, m, 2)
                if old == 0:
                    break
                yield ("wait", m, 2, 0)
        self.w32(uc, m + 8, me); self.w32(uc, m + 4, 1)
        return 0

    def unlock(self, uc, m):
        me, kind = self.tid(uc), self.u32(uc, m + 16)
        if kind == 2 and (self.u32(uc, m + 8) != me or not self.u32(uc, m)):
            return 1
        if kind == 1 and self.u32(uc, m + 8) == me and self.u32(uc, m + 4) > 1:
            self.w32(uc, m + 4, self.u32(uc, m + 4) - 1); return 0
        self.w32(uc, m + 8, 0); self.w32(uc, m + 4, 0)
        old = self.u32(uc, m); self.w32(uc, m, 0)
        if old == 2:
            self.wake(uc, m, 1)
        return 0

    def g_wrap(self, v):
        return v
        yield

    def call(self, uc, name, a):
        """('w'|'i', v) / None, or ('gen', generator yielding events and returning such a tuple)."""
        TI = self.TI
        s32 = lambda v: (v & 0xffffffff) - (1 << 32) if v & 0x80000000 else v & 0xffffffff
        d = self.desc()
        if name == "__errno_location":
            return "i", d + 0x50
        if name == "pthread_self":
            return "i", d
        if name == "__tls_get_addr":
            return "i", self.u64(uc, d + 0x30) + (self.u64(uc, a[0] + 8) & 0xffff)
        if name == "pthread_create":
            attr = a[1]
            ss = self.u64(uc, attr) if attr and self.u64(uc, attr) else 8 << 20
            ss = (ss + 4095) & ~4095
            if self.next_tid - 2 >= 64:
                return "w", 11
            r = TI.mman(uc, "mmap64", [0, ss, 3, 0x22, 0xffffffff, 0])
            stk = r[1]
            if stk == 2**64 - 1:
                return "w", 11
            nd, fs, tls = TI.alloc(uc, 0x480), TI.alloc(uc, 0x100), TI.alloc(uc, self.tsize)
            uc.mem_write(nd, b"\0" * 0x480); uc.mem_write(fs, b"\0" * 0x100); uc.mem_write(tls, b"\0" * self.tsize)
            self.w64(uc, fs, fs); self.w64(uc, fs + 0x10, nd)
            self.w64(uc, fs + 0x28, self.u64(uc, self.u64(uc, d + 0x28) + 0x28))
            tid = self.next_tid; self.next_tid += 1
            self.w64(uc, nd, nd); self.w32(uc, nd + 8, tid); self.w64(uc, nd + 0x18, a[2]); self.w64(uc, nd + 0x20, a[3])
            self.w64(uc, nd + 0x28, fs); self.w64(uc, nd + 0x30, tls)
            self.w32(uc, nd + 0x38, self.u32(uc, attr + 8) if attr else 0)
            self.w64(uc, nd + 0x40, stk); self.w64(uc, nd + 0x48, ss)
            self.w64(uc, a[0], nd)
            t = Thread(nd)
            top = stk + ss - 16
            TI.vm_touch(uc, top, 16)
            self.w64(uc, top, self.threxit)
            regs = {r: 0 for r in REGS}
            regs.update({UX.UC_X86_REG_RDI: a[3], UX.UC_X86_REG_RSP: top, UX.UC_X86_REG_RIP: a[2],
                         UX.UC_X86_REG_FS_BASE: fs, UX.UC_X86_REG_MXCSR: 0x1f80, UX.UC_X86_REG_EFLAGS: 0x202})
            t.regs = regs
            self.th.append(t); self.rq.append(len(self.th) - 1)
            return "w", 0
        if name == "pthread_join":
            def g():
                while self.u32(uc, a[0] + 0xc) == 0:
                    yield ("wait", a[0] + 0xc, 0, 0)
                if a[1]:
                    self.w64(uc, a[1], self.u64(uc, a[0] + 0x10))
                return "w", 0
            return "gen", g()
        if name == "pthread_detach":
            self.w32(uc, a[0] + 0x38, 1); return "w", 0
        if name == "pthread_attr_init":
            uc.mem_write(a[0], b"\0" * 56); return "w", 0
        if name == "pthread_attr_setstacksize":
            if a[1] < 16384:
                return "w", 22
            self.w64(uc, a[0], a[1]); return "w", 0
        if name == "pthread_attr_setdetachstate":
            if a[1] & 0xffffffff > 1:
                return "w", 22
            self.w32(uc, a[0] + 8, a[1]); return "w", 0
        if name in ("pthread_attr_destroy", "pthread_attr_setschedparam", "pthread_attr_setschedpolicy",
                    "pthread_setname_np", "pthread_key_delete", "pthread_mutexattr_destroy",
                    "pthread_mutexattr_setprotocol", "pthread_mutex_destroy", "pthread_cond_destroy", "sem_destroy"):
            return "w", 0
        if name == "pthread_sigmask":
            if a[2]:
                uc.mem_write(a[2], b"\0" * 128)
            return "w", 0
        if name == "pthread_setcanceltype":
            if a[1]:
                self.w32(uc, a[1], 0)
            return "w", 0
        if name in ("sched_yield", "nanosleep", "usleep"):
            if name == "nanosleep" and a[1]:
                uc.mem_write(a[1], b"\0" * 16)
            def g():
                yield ("yield",)
                return "w", 0
            return "gen", g()
        if name in ("pthread_key_create", "__pthread_key_create"):
            if self.nkeys >= 128:
                return "w", 11
            self.w32(uc, a[0], self.nkeys); self.nkeys += 1
            return "w", 0
        if name == "pthread_getspecific":
            k = a[0] & 0xffffffff
            return "i", self.u64(uc, d + 0x80 + 8 * k) if k < 128 else 0
        if name == "pthread_setspecific":
            k = a[0] & 0xffffffff
            if k >= 128:
                return "w", 22
            self.w64(uc, d + 0x80 + 8 * k, a[1]); return "w", 0
        if name == "pthread_mutexattr_init":
            self.w32(uc, a[0], 0); return "w", 0
        if name == "pthread_mutexattr_settype":
            if a[1] & 0xffffffff > 3:
                return "w", 22
            self.w32(uc, a[0], a[1]); return "w", 0
        if name == "pthread_mutex_init":
            uc.mem_write(a[0], b"\0" * 40)
            self.w32(uc, a[0] + 16, self.u32(uc, a[1]) if a[1] else 0)
            return "w", 0
        if name == "pthread_mutex_lock":
            def g():
                r = yield from self.lock(uc, a[0])
                return "w", r
            return "gen", g()
        if name == "pthread_mutex_trylock":
            m, me = a[0], self.tid(uc)
            if self.u32(uc, m) and self.u32(uc, m + 8) == me and self.u32(uc, m + 16) == 1:
                self.w32(uc, m + 4, self.u32(uc, m + 4) + 1); return "w", 0
            if self.u32(uc, m):
                return "w", 16
            self.w32(uc, m, 1); self.w32(uc, m + 8, me); self.w32(uc, m + 4, 1)
            return "w", 0
        if name == "pthread_mutex_unlock":
            return "w", self.unlock(uc, a[0])
        if name == "pthread_cond_init":
            uc.mem_write(a[0], b"\0" * 48); return "w", 0
        if name in ("pthread_cond_signal", "pthread_cond_broadcast"):
            self.w32(uc, a[0], self.u32(uc, a[0]) + 1)
            self.wake(uc, a[0], 1 if name == "pthread_cond_signal" else -1)
            return "w", 0
        if name in ("pthread_cond_wait", "pthread_cond_timedwait"):
            timed = name == "pthread_cond_timedwait"
            def g():
                sq = self.u32(uc, a[0])
                self.unlock(uc, a[1])
                r = yield ("wait", a[0], sq, int(timed))
                yield from self.lock(uc, a[1])
                return "w", 110 if timed and r == 110 else 0
            return "gen", g()
        if name == "syscall":
            n = a[0]
            if n == 186:
                return "i", 999 + self.tid(uc)
            if n == 39:
                return "i", 1000
            if n == 202:
                op = a[2] & 0x7f
                if op in (0, 9):
                    def g():
                        r = yield ("wait", a[1], a[3] & 0xffffffff, int(a[4] != 0))
                        if r:
                            self.w32(uc, self.desc() + 0x50, r)
                            return "i", 2**64 - 1
                        return "i", 0
                    return "gen", g()
                if op in (1, 10):
                    c = a[3] & 0xffffffff
                    return "i", self.wake(uc, a[1], -1 if c > 0x7fffffff else c)
            self.w32(uc, d + 0x50, 38)
            return "i", 2**64 - 1
        if name == "sem_init":
            uc.mem_write(a[0], b"\0" * 32); self.w32(uc, a[0], a[2]); return "w", 0
        if name == "sem_post":
            self.w32(uc, a[0], self.u32(uc, a[0]) + 1); self.wake(uc, a[0], 1); return "w", 0
        if name in ("sem_wait", "sem_timedwait"):
            timed = name == "sem_timedwait"
            def g():
                while self.u32(uc, a[0]) == 0:
                    r = yield ("wait", a[0], 0, int(timed))
                    if timed and r == 110:
                        self.w32(uc, self.desc() + 0x50, 110)
                        return "w", 0xffffffff
                self.w32(uc, a[0], self.u32(uc, a[0]) - 1)
                return "w", 0
            return "gen", g()
        if name == "sem_trywait":
            if self.u32(uc, a[0]) == 0:
                self.w32(uc, d + 0x50, 11); return "w", 0xffffffff
            self.w32(uc, a[0], self.u32(uc, a[0]) - 1); return "w", 0
        raise TI.Fault()

    # ---- scheduler, driven from the import hook
    def save(self, uc):
        self.th[self.cur].regs = {r: uc.reg_read(r) for r in REGS}

    def load(self, uc, i):
        """Make thread i current and put its registers in the CPU (called inside the syscall hook:
        Unicorn adds 2 to RIP afterwards)."""
        self.cur = i
        self.TI.ERRNO = self.th[i].desc + 0x50
        regs = self.th[i].regs
        for r in REGS:
            if r != UX.UC_X86_REG_RIP:
                uc.reg_write(r, regs[r])
        uc.reg_write(UX.UC_X86_REG_RIP, regs[UX.UC_X86_REG_RIP] - 2)

    def run_gen(self, uc, gen, send):
        """Advance the current thread's generator; returns ('done', result) or ('blocked',)."""
        while True:
            try:
                ev = gen.send(send)
            except StopIteration as e:
                return ("done", e.value)
            t = self.th[self.cur]
            if ev[0] == "yield":
                if not self.rq:
                    send = None; continue
                self.rq.append(self.cur)
                t.gen = gen
                return ("blocked",)
            _, addr, val, timed = ev
            if self.u32(uc, addr) != val:
                send = 11; continue
            t.wa, t.woken, t.timed, t.state, t.seq = addr, 0, timed, 2, self.wseq
            self.wseq += 1
            if timed:
                self.rq.append(self.cur)
            if not self.rq:
                raise RuntimeError("deadlock: every thread is waiting")
            if self.rq[0] == self.cur:           # only ourselves (timed): time out at once
                self.rq.pop(0)
                t.state, t.wa = 1, None
                send = 110; continue
            t.gen = gen
            return ("blocked",)

    def switch_away(self, uc, apply):
        """Current thread is blocked (or exited); run others until one can continue in the CPU."""
        while True:
            if not self.rq:
                raise RuntimeError("deadlock: every thread is waiting")
            n = self.rq.pop(0)
            t = self.th[n]
            self.cur = n
            self.TI.ERRNO = t.desc + 0x50
            if t.gen is None:                    # fresh thread or resumed after yield-less block
                self.load(uc, n)
                return
            g, t.gen = t.gen, None
            send = None if t.state == 1 else (0 if t.woken else 110)
            t.state, t.wa = 1, None
            r = self.run_gen(uc, g, send)
            if r[0] == "blocked":
                continue
            # finished: the import returns in thread n
            self.load(uc, n)
            apply(uc, r[1])
            return

    def exit_current(self, uc):
        t = self.th[self.cur]
        d = t.desc
        self.w64(uc, d + 0x10, uc.reg_read(UX.UC_X86_REG_RAX))
        self.w32(uc, d + 0xc, 1)
        self.wake(uc, d + 0xc, -1)
        t.state = 3
