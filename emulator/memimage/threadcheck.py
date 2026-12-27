"""Validation of memimage/threads.py, offline and deterministic (no real image, no admin, no network).

  python -I threadcheck.py      self-test: prints one JSON line (ok, checks, groups, failed); exit 0 if
                                every check passes. Temporary files live in a TemporaryDirectory.

Fixture: the synthetic process of modmemcheck.py (process 0x2F0, its CR3, PEB, modules with a fake ntdll,
VAD tree, TEB at TB) + an EPROCESS.ThreadListHead -> 4 ETHREAD (19041 offsets) in kernel memory, each with
a KTHREAD.TrapFrame / InitialStack pointing to a KTRAP_FRAME of KNOWN values (public x64 layout, the one of
wineye's tests): a kernel-mode thread (SegCs 0x10), a user thread stopped in a system call (Rbx/Rdi/Rsi
saved), a user thread interrupted (Rbx/Rdi/Rsi stale, KTHREAD.TrapFrame on a nested kernel frame, the user
frame at the top of its kernel stack), a thread whose trap frame page is absent from the image. TEBs under
the process CR3 (TEB+0x60 -> PEB).
Groups:
  thread.*    enumerate_threads: tid / TEB / pid exact, CONTEXT 0x4D0 with CS 0x33 / SS 0x2B / RIP / RSP and
              every saved register as posed, absent non-volatiles = 0, top of kernel stack preferred, TEB
              read under the process CR3 (not the kernel DTB), writer dict, errors.
  kmode.*     kernel-mode thread -> is_user False, zero context, note; pick_emulatable_thread skips it;
              WoW64 thread (SegCs 0x23) refused with a note.
  guard.*     trap frame page absent -> zero context + note, no exception; cyclic list, cap, ETHREAD page
              absent, invalid Flink.
  integ.*     modules + memory map (5a) + EXTRACTED threads (5b) -> minidump_writer.write_minidump ->
              Dumpulator starts from the extracted thread (its registers, TEB -> PEB) and runs code of the
              synthetic ntdll (=42). No synthetic thread of the test in the dump.
  mutation.*  wrong Cid / ThreadListEntry offset, wrong KTRAP_FRAME Rip / Rsp mapping -> result differs.
"""
import json
import os
import struct
import sys
import tempfile
from dataclasses import replace

EMU_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if EMU_DIR not in sys.path:
    sys.path.insert(0, EMU_DIR)

from memimage.threads import (enumerate_threads, pick_emulatable_thread, ThreadInfo, ThreadList,  # noqa: E402
                              ThreadError, CONTEXT_SIZE)
from memimage.offsets import get_offsets, OffsetError  # noqa: E402
from memimage.modules import enumerate_modules  # noqa: E402
from memimage.memmap import build_memory_map  # noqa: E402
from memimage.minidump_writer import write_minidump  # noqa: E402
from memimage.phys_source import open_image  # noqa: E402
from memimage.processes import find_process  # noqa: E402
from memimage.translate import read_virtual  # noqa: E402
from memimage.physcheck import pte, PD_LAYOUT, PAGE  # noqa: E402
from memimage.proccheck import EP_PFN0, KDTB, HOLE_PFN, USER_PEB, UNMAPPED, ep_va  # noqa: E402
from memimage.modmemcheck import Fixture, P_PID, P_INDEX, TB, LG, M, N  # noqa: E402

KBASE = 0xFFFFF80000000000             # kernel PT of physcheck: VA = KBASE + index * 0x1000
ETH_IDX, TF_IDX = 0xA0, 0xB0           # PT indexes: ETHREAD i page, trap frame i page
TF_OFF = 0xE70                         # trap frame at the end of its page: InitialStack = page end
NESTED_OFF = 0x100                     # nested kernel frame (thread 2) on the same page
# public x64 _KTRAP_FRAME, written literally (wineye tests/test_debugger.py KTF), NOT taken from threads.py
KTF = {"Rax": 0x30, "Rcx": 0x38, "Rdx": 0x40, "R8": 0x48, "R9": 0x50, "R10": 0x58, "R11": 0x60,
       "ExceptionActive": 0x2B, "Rbx": 0x140, "Rdi": 0x148, "Rsi": 0x150, "Rbp": 0x158, "Rip": 0x168,
       "SegCs": 0x170, "EFlags": 0x178, "Rsp": 0x180, "SegSs": 0x188}
KTF_SIZE = 0x190
CTX = {"rax": 0x78, "rcx": 0x80, "rdx": 0x88, "rbx": 0x90, "rsp": 0x98, "rbp": 0xA0, "rsi": 0xA8, "rdi": 0xB0,
       "r8": 0xB8, "r9": 0xC0, "r10": 0xC8, "r11": 0xD0, "r12": 0xD8, "r13": 0xE0, "r14": 0xE8, "r15": 0xF0,
       "rip": 0xF8}
JUNK = 0xDEADBEEFCAFE0000

TEB_INT, TEB_KERN = LG + 0x10000, LG + 0x40000
T_KERN, T_MAIN, T_INT, T_HOLE = 0x7A0, 0x7B4, 0x7C8, 0x7D4
MAIN_REGS = dict(rax=0xA0A0A0A0, rcx=0xC1C1C1C1, rdx=0xD2D2D2D2, r8=0x8888, r9=0x9999, r10=0x1010, r11=0x246,
                 rbx=0xB0B0B0B0, rdi=0xD1D1D1D1, rsi=0x51515151, rbp=TB + 0x3F80, rip=N + 0x1000, rsp=TB + 0x3E40)
INT_REGS = dict(rax=0x77, rcx=0x7C, rdx=0x7D, r8=0x78, r9=0x79, r10=0x7A, r11=0x7B,
                rbx=JUNK + 1, rdi=JUNK + 2, rsi=JUNK + 3, rbp=LG + 0x2FF00, rip=M + 0x1000, rsp=LG + 0x2FE00)
KERN_REGS = dict(rax=1, rcx=2, rdx=3, r8=4, r9=5, r10=6, r11=7, rbx=8, rdi=9, rsi=10, rbp=KBASE + 0xC0F80,
                 rip=0xFFFFF80000123456, rsp=KBASE + 0xC0F00)
# list order: kernel thread first (pick must skip it)
THREADS = [
    dict(tid=T_KERN, kind="kernel", teb=TEB_KERN, regs=KERN_REGS, cs=0x10, ss=0x18, efl=0x202, active=0),
    dict(tid=T_MAIN, kind="syscall", teb=TB, regs=MAIN_REGS, cs=0x33, ss=0x2B, efl=0x246, active=2),
    dict(tid=T_INT, kind="interrupt", teb=TEB_INT, regs=INT_REGS, cs=0x33, ss=0x2B, efl=0x202, active=0),
    dict(tid=T_HOLE, kind="hole", teb=0, regs=None, cs=0x33, ss=0x2B, efl=0, active=0),
]
EXPECTED = [(T_KERN, TEB_KERN, False), (T_MAIN, TB, True), (T_INT, TEB_INT, True), (T_HOLE, 0, False)]


def eth_va(i):
    return KBASE + (ETH_IDX + i) * PAGE + 0x80


def tf_va(i):
    return KBASE + (TF_IDX + i) * PAGE + TF_OFF


def trap_frame(regs, cs, ss, efl, active):
    b = bytearray(b"\xCC" * KTF_SIZE)                  # junk everywhere: a wrong mapping reads garbage
    for r, v in regs.items():
        struct.pack_into("<Q", b, KTF[r.capitalize() if len(r) > 2 else r.upper()], v)
    struct.pack_into("<H", b, KTF["SegCs"], cs)
    struct.pack_into("<H", b, KTF["SegSs"], ss)
    struct.pack_into("<I", b, KTF["EFlags"], efl)
    b[KTF["ExceptionActive"]] = active
    return bytes(b)


class ThreadFixture(Fixture):
    """modmemcheck process + its thread list."""

    def __init__(self, off, cyclic=False, eth_missing=None, null_flink=None, int_cs=0x33):
        super().__init__(off)
        self.kpt = PD_LAYOUT["pt"] * PAGE
        self.kpages = {}
        self._threads(off, cyclic, eth_missing, null_flink, int_cs)

    def kmap(self, idx, pfn=None):
        pfn = self.alloc() if pfn is None else pfn
        self.q(self.kpt + idx * 8, pte(pfn) | (1 << 63))
        self.kpages[KBASE + idx * PAGE] = pfn
        return pfn

    def kw(self, va, data):
        o = self.kpages[va & ~0xFFF] * PAGE + (va & 0xFFF)
        self.phys[o:o + len(data)] = data

    def kq(self, va, v):
        self.kw(va, struct.pack("<Q", v))

    def _threads(self, off, cyclic, eth_missing, null_flink, int_cs):
        n = len(THREADS)
        links = [eth_va(i) + off.ethread_thread_list_entry for i in range(n)]
        ep = (EP_PFN0 + P_INDEX) * PAGE + 0x80
        head = ep_va(P_INDEX) + off.eprocess_thread_list_head
        self.head_va = head
        self.q(ep + off.eprocess_thread_list_head, links[0])
        self.q(ep + off.eprocess_thread_list_head + 8, links[-1])
        kt = off.ethread_tcb
        for i, t in enumerate(THREADS):
            self.kmap(ETH_IDX + i, HOLE_PFN if i == eth_missing else None)
            self.kmap(TF_IDX + i, HOLE_PFN if t["kind"] == "hole" else None)
            if i == eth_missing:
                continue
            e = eth_va(i)
            flink = links[i + 1] if i + 1 < n else (links[1] if cyclic else head)
            self.kq(e + off.ethread_thread_list_entry, 0 if i == null_flink else flink)
            self.kq(e + off.ethread_thread_list_entry + 8, links[i - 1] if i else head)
            self.kw(e + off.ethread_cid, struct.pack("<QQ", P_PID, t["tid"]))
            self.kq(e + kt + off.kthread_teb, t["teb"])
            tf = tf_va(i)
            self.kq(e + kt + off.kthread_initial_stack, tf + KTF_SIZE)
            if t["kind"] == "interrupt":
                nested = tf - TF_OFF + NESTED_OFF          # KTHREAD.TrapFrame on a nested kernel frame
                self.kq(e + kt + off.kthread_trap_frame, nested)
                self.kw(nested, trap_frame(KERN_REGS, 0x10, 0x18, 0x202, 0))
                self.kw(tf, trap_frame(t["regs"], int_cs, t["ss"], t["efl"], t["active"]))
            else:
                self.kq(e + kt + off.kthread_trap_frame, tf)
                if t["regs"] is not None:
                    self.kw(tf, trap_frame(t["regs"], t["cs"], t["ss"], t["efl"], t["active"]))
        # TEBs (user, process CR3): NT_TIB StackBase / StackLimit / Self, PEB, DeallocationStack
        for teb, base in ((TEB_INT, LG + 0x30000), (TEB_KERN, LG + 0x50000)):
            self.wq(teb + 0x8, base)
            self.wq(teb + 0x10, base - 0x10000)
            self.wq(teb + 0x30, teb)
            self.wq(teb + 0x60, USER_PEB)
            self.wq(teb + 0x1478, base - 0x10000)


def ctx_regs(ctx):
    r = {k: struct.unpack_from("<Q", ctx, o)[0] for k, o in CTX.items()}
    r["flags"], r["mxcsr"] = struct.unpack_from("<II", ctx, 0x30)
    r["cs"], r["ds"], r["es"], r["fs"], r["gs"], r["ss"] = struct.unpack_from("<6H", ctx, 0x38)
    r["efl"] = struct.unpack_from("<I", ctx, 0x44)[0]
    return r


def tuples(lst):
    return [(t.tid, t.teb_va, t.is_user) for t in lst]


def full(lst):
    return [(t.tid, t.teb_va, t.is_user, t.rip, t.rsp) for t in lst]


EXPECTED_FULL = [(T_KERN, TEB_KERN, False, 0, 0), (T_MAIN, TB, True, MAIN_REGS["rip"], MAIN_REGS["rsp"]),
                 (T_INT, TEB_INT, True, INT_REGS["rip"], INT_REGS["rsp"]), (T_HOLE, 0, False, 0, 0)]


def open_fixture(tmp, name, off, **kw):
    fx = ThreadFixture(off, **kw)
    src = open_image(fx.write(os.path.join(tmp, name)))
    proc = find_process(src, off, pid=P_PID)
    return fx, src, proc


def _err(fn, *a, **kw):
    try:
        fn(*a, **kw)
    except (ThreadError, OffsetError) as e:
        return str(e)
    except Exception as e:                          # noqa: BLE001 - reported as a wrong exception type
        return f"!{type(e).__name__}: {e}"
    return None


# ----------------------------- threads -----------------------------
def check_threads(c, tmp, off):
    fx, src, proc = open_fixture(tmp, "threads.dmp", off)
    with src:
        ths = enumerate_threads(src, proc, off)
        c["thread.exact"] = tuples(ths) == EXPECTED and full(ths) == EXPECTED_FULL
        c["thread.result_shape"] = (isinstance(ths, ThreadList) and all(isinstance(t, ThreadInfo) for t in ths) and
                                    ths.stop == "head" and ths.skipped == [] and not ths.truncated and
                                    ths.head_va == fx.head_va and ths.kernel_dtb == KDTB)
        c["thread.ethread_pid"] = ([t.ethread_va for t in ths] == [eth_va(i) for i in range(4)] and
                                   all(t.pid == P_PID for t in ths) and ths.warnings == [])
        c["thread.context_size"] = all(isinstance(t.context, bytes) and len(t.context) == CONTEXT_SIZE for t in ths)
        main, intr = ths.find(T_MAIN), ths.find(T_INT)
        rm, ri = ctx_regs(main.context), ctx_regs(intr.context)
        c["thread.user_selectors"] = all(r["cs"] == 0x33 and r["ss"] == 0x2B and r["flags"] & 1 and r["flags"] == 0x100003
                                         and r["ds"] == r["es"] == r["gs"] == 0x2B and r["fs"] == 0x53 and r["mxcsr"] == 0x1F80
                                         for r in (rm, ri))
        c["thread.rip_rsp"] = (rm["rip"] == MAIN_REGS["rip"] and rm["rsp"] == MAIN_REGS["rsp"] and
                               ri["rip"] == INT_REGS["rip"] and ri["rsp"] == INT_REGS["rsp"])
        c["thread.saved_regs_syscall"] = all(rm[k] == v for k, v in MAIN_REGS.items()) and rm["efl"] == 0x246
        c["thread.saved_regs_interrupt"] = (all(ri[k] == v for k, v in INT_REGS.items() if k not in ("rbx", "rdi", "rsi"))
                                            and ri["efl"] == 0x202)
        c["thread.nonvolatile_zero"] = (all(rm[k] == 0 for k in ("r12", "r13", "r14", "r15")) and
                                        all(ri[k] == 0 for k in ("rbx", "rdi", "rsi", "r12", "r13", "r14", "r15")))
        c["thread.known_regs_notes"] = ("rbx" in main.known_regs and "rbx" not in intr.known_regs and
                                        "R12-R15" in main.note and "RBX" not in main.note and
                                        "RBX" in intr.note and "contexte partiel" in intr.note)
        c["thread.top_of_kernel_stack_preferred"] = (intr.trap_frame_va == tf_va(2) and "haut de la pile noyau" in intr.context_source
                                                     and main.trap_frame_va == tf_va(1) and intr.initial_stack == tf_va(2) + KTF_SIZE)
        c["thread.teb_state"] = (main.teb_ok and intr.teb_ok and ths.find(T_KERN).teb_ok and not ths.find(T_HOLE).teb_ok and
                                 main.teb_peb == USER_PEB and main.stack_base == TB + 0x4000 and intr.stack_base == LG + 0x30000)
        c["thread.writer_dict"] = (main.as_writer_dict() == {"tid": T_MAIN, "context": main.context, "teb": TB,
                                                             "stack_base": TB + 0x4000} and
                                   ths.find(T_HOLE).as_writer_dict() == {"tid": T_HOLE, "context": bytes(CONTEXT_SIZE), "teb": 0})
        c["thread.kernel_dtb_explicit"] = (full(enumerate_threads(src, proc, off, kernel_dtb=proc.dtb)) == EXPECTED_FULL and
                                           full(enumerate_threads(src, proc, off, kernel_dtb=KDTB)) == EXPECTED_FULL)
        # TEB is user memory: under the kernel DTB it does not translate
        kd = enumerate_threads(src, replace(proc, dtb=KDTB), off)
        c["thread.teb_under_process_cr3"] = (read_virtual(src, KDTB, TB, 8) == b"" and [t.tid for t in kd] == [t.tid for t in ths]
                                             and not any(t.teb_ok for t in kd) and pick_emulatable_thread(kd) is None)
        m1 = _err(enumerate_threads, src, proc, replace(off, ethread_cid=None))
        c["thread.missing_offset"] = m1 is not None and "offset manquant" in m1 and "Cid" in m1
        m2 = _err(enumerate_threads, src, replace(proc, eprocess_va=UNMAPPED), off)
        c["thread.unreadable_head"] = m2 is not None and "ThreadListHead" in m2 and "illisible" in m2
        c["thread.as_dict"] = main.as_dict()["context"] == CONTEXT_SIZE and main.as_dict()["tid"] == T_MAIN


# ----------------------------- kernel-mode threads -----------------------------
def check_kmode(c, tmp, off):
    fx, src, proc = open_fixture(tmp, "kmode.dmp", off)
    with src:
        ths = enumerate_threads(src, proc, off)
        k = ths.find(T_KERN)
        c["kmode.flagged"] = (k is not None and k.is_user is False and k.context == bytes(CONTEXT_SIZE) and
                              "mode noyau" in (k.note or "") and k.trap_frame_va == tf_va(0))
        p = pick_emulatable_thread(ths)
        c["kmode.pick_skips_kernel"] = p is not None and p.tid == T_MAIN and ths.index(p) == 1
        c["kmode.pick_others"] = (pick_emulatable_thread([k, ths.find(T_INT)]).tid == T_INT and
                                  pick_emulatable_thread([k, ths.find(T_HOLE)]) is None and pick_emulatable_thread([]) is None)
        bad_teb = replace(ths.find(T_MAIN), teb_ok=False)
        c["kmode.pick_needs_teb"] = pick_emulatable_thread([bad_teb, ths.find(T_INT)]).tid == T_INT
    fx, src, proc = open_fixture(tmp, "wow.dmp", off, int_cs=0x23)
    with src:
        w = enumerate_threads(src, proc, off).find(T_INT)
        c["kmode.wow64_refused"] = (w is not None and not w.is_user and w.context == bytes(CONTEXT_SIZE) and
                                    "WoW64" in (w.note or ""))


# ----------------------------- guards -----------------------------
def check_guards(c, tmp, off):
    fx, src, proc = open_fixture(tmp, "guard.dmp", off)
    with src:
        ths = enumerate_threads(src, proc, off)
        h = ths.find(T_HOLE)
        c["guard.trap_frame_absent"] = (h is not None and not src.page_present(HOLE_PFN) and h.context == bytes(CONTEXT_SIZE)
                                        and not h.is_user and "page du trap frame absente" in (h.note or "")
                                        and "pas de TEB" in h.note and h.trap_frame_va == tf_va(3))
        cap = enumerate_threads(src, proc, off, max_threads=2)
        c["guard.cap"] = tuples(cap) == EXPECTED[:2] and cap.stop == "cap" and cap.truncated
    fx, src, proc = open_fixture(tmp, "cyc.dmp", off, cyclic=True)
    with src:
        cyc = enumerate_threads(src, proc, off)
        c["guard.cycle_stops"] = full(cyc) == EXPECTED_FULL and cyc.stop == "cycle" and not cyc.truncated
        cap = enumerate_threads(src, proc, off, max_threads=3)
        c["guard.cycle_cap"] = tuples(cap) == EXPECTED[:3] and cap.stop == "cap" and cap.truncated
    fx, src, proc = open_fixture(tmp, "ethmiss.dmp", off, eth_missing=2)
    with src:
        ms = enumerate_threads(src, proc, off)
        c["guard.ethread_absent"] = (tuples(ms) == EXPECTED[:2] and ms.stop == "broken" and len(ms.skipped) == 1 and
                                     ms.skipped[0]["ethread_va"] == eth_va(2) and "page absente" in ms.skipped[0]["reason"])
    fx, src, proc = open_fixture(tmp, "null.dmp", off, null_flink=1)
    with src:
        nl = enumerate_threads(src, proc, off)
        c["guard.invalid_flink"] = (tuples(nl) == EXPECTED[:2] and nl.stop == "broken" and
                                    "Flink invalide" in nl.skipped[0]["reason"])


# ----------------------------- integration -----------------------------
def check_integration(c, tmp, off):
    fx, src, proc = open_fixture(tmp, "integ.dmp", off)
    out = os.path.join(tmp, "integ-user.dmp")
    with src:
        mods = enumerate_modules(src, proc, off)
        regions, pit = build_memory_map(src, proc, off, modules=mods)
        ths = enumerate_threads(src, proc, off)
        first = pick_emulatable_thread(ths)
        writer_threads = [first] + [t for t in ths if t is not first and t.teb_ok]
        data = {}
        for va, b in pit:
            data.setdefault(next(r.base for r in regions if r.base <= va < r.base + r.size), []).append(b)
        image = {"arch": "x64", "process_id": proc.pid, "modules": [m.as_writer_dict() for m in mods],
                 "threads": [t.as_writer_dict() for t in writer_threads],
                 "regions": [r.as_writer_dict(b"".join(data.get(r.base, []))) for r in regions]}
        s1 = write_minidump(out, image)
        s2 = write_minidump(out + ".det", image)
        os.remove(out + ".det")
        c["integ.written_deterministic"] = (s1["sha256"] == s2["sha256"] and s1["threads"] == 3 and
                                            [t.tid for t in writer_threads] == [T_MAIN, T_KERN, T_INT])
    res, dp = {}, None
    try:
        from dumpulator import Dumpulator
        dp = Dumpulator(out, quiet=True)
        c["integ.dumpulator_load"] = True
        c["integ.extracted_thread"] = (dp.thread_id == T_MAIN and dp.regs.rip == MAIN_REGS["rip"] and
                                       dp.regs.rsp == MAIN_REGS["rsp"] and dp.regs.rax == MAIN_REGS["rax"] and
                                       dp.regs.rbx == MAIN_REGS["rbx"] and dp.regs.r12 == 0 and dp.regs.cs == 0x33 and
                                       dp.regs.ss == 0x2B)
        c["integ.teb_peb"] = dp.teb == TB and dp.peb == USER_PEB and dp.read_ptr(dp.teb + 0x60) == USER_PEB
        ret = dp.call(N + 0x1000, [])
        c["integ.runs_ntdll_code"] = ret == 42
        res["integ_ret"] = ret
    except Exception as e:                          # reported, not raised
        c["integ.dumpulator_load"] = False
        res["integ_error"] = f"{type(e).__name__}: {e}"[:300]
    finally:
        fh = getattr(getattr(dp, "_minidump", None), "file_handle", None)
        if fh is not None:
            fh.close()                              # Windows: the dump stays open in Dumpulator otherwise
        try:
            os.remove(out)
        except OSError:
            pass
    return res


# ----------------------------- mutations -----------------------------
def check_mutations(c, tmp, off):
    fx, src, proc = open_fixture(tmp, "mut.dmp", off)
    with src:
        base = enumerate_threads(src, proc, off)
        good = full(base) == EXPECTED_FULL and pick_emulatable_thread(base).tid == T_MAIN
        c["mutation.baseline_ok"] = good
        cid = enumerate_threads(src, proc, replace(off, ethread_cid=off.ethread_cid + 8))
        c["mutation.cid_offset"] = good and [t.tid for t in cid] != [t[0] for t in EXPECTED]
        lnk = enumerate_threads(src, proc, replace(off, ethread_thread_list_entry=off.ethread_thread_list_entry + 8))
        c["mutation.thread_list_entry_offset"] = (good and full(lnk) != EXPECTED_FULL and
                                                  [t.tid for t in lnk] != [t[0] for t in EXPECTED])
        rip = enumerate_threads(src, proc, off, trap_layout={"rip": 0x160})        # ErrorCode instead of Rip
        p = pick_emulatable_thread(rip)
        c["mutation.trap_rip_mapping"] = good and full(rip) != EXPECTED_FULL and (p is None or p.rip != MAIN_REGS["rip"])
        rsp = enumerate_threads(src, proc, off, trap_layout={"rsp": 0x188})        # SegSs instead of Rsp
        c["mutation.trap_rsp_mapping"] = good and full(rsp) != EXPECTED_FULL


def selftest():
    c, res = {}, {}
    off = get_offsets(19041)
    with tempfile.TemporaryDirectory(prefix="memimage-threads-") as tmp:
        for fn in (check_threads, check_kmode, check_guards, check_integration, check_mutations):
            try:
                extra = fn(c, tmp, off)
                if extra:
                    res.update(extra)
            except Exception as e:                  # reported, not raised
                c[f"exception.{fn.__name__}"] = False
                res[f"error.{fn.__name__}"] = f"{type(e).__name__}: {e}"[:300]
    groups = {}
    for k, v in c.items():
        g = k.split(".", 1)[0]
        ok, n = groups.get(g, (0, 0))
        groups[g] = (ok + bool(v), n + 1)
    return {"ok": all(c.values()), "checks": c, "groups": {g: f"{a}/{b}" for g, (a, b) in groups.items()},
            "failed": [k for k, v in c.items() if not v],
            "unverified": ["thread walk on a real image",
                           "KTRAP_FRAME x64 layout beyond the builds wineye checked (public layout, trap_layout= overrides)",
                           "InitialStack - sizeof(KTRAP_FRAME) = user trap frame (wineye heuristic) on a real 19041 kernel",
                           "non-volatile registers RBX/RSI/RDI (outside a system call) and R12-R15 left at 0",
                           "threads waiting in the kernel: no user context unless the trap frame holds one"],
            **res}


if __name__ == "__main__":
    r = selftest()
    print(json.dumps(r, ensure_ascii=False))
    sys.exit(0 if r["ok"] else 1)
