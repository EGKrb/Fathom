"""Windows x64 threads of ONE process and their user register context: EPROCESS.ThreadListHead ->
ETHREAD.ThreadListEntry nodes, then for each thread a CONTEXT AMD64 (0x4D0 bytes) rebuilt from its
KTRAP_FRAME. ETHREAD / KTHREAD / KTRAP_FRAME are read under the KERNEL DTB; the TEB under the CR3 of the
process (ProcessInfo.dtb, user address space). No module, no VAD, no memory map here.

KTRAP_FRAME -> CONTEXT: field correspondence ported from wineye.KernelDebugger (trap_frame_context,
_user_trap_frame, build_context; not imported). wineye takes the KTRAP_FRAME offsets from the PDB; here
they are the public x64 _KTRAP_FRAME layout (KTRAP_FRAME_X64, the one wineye's tests use, size 0x190),
HYPOTHESIS on a real image of another build -> trap_layout= overrides it.
  saved, copied     Rax Rcx Rdx R8 R9 R10 R11 Rbp Rip Rsp EFlags SegCs SegSs
  syscall only      Rbx Rdi Rsi: copied when ExceptionActive == 2 (system call); after an interrupt (0)
                    or an exception (1) these fields are stale -> left at 0
  never saved       R12-R15 (and XMM6-15): left at 0, never invented
  CONTEXT           ContextFlags = CONTEXT_AMD64 | CONTROL | INTEGER (0x100003): CS / SS declared (0x33 /
                    0x2B, what Dumpulator asserts), SEGMENTS not declared (DS/ES/GS 0x2B, FS 0x53 written,
                    the constant Windows x64 user selectors, as wineye.build_context); MxCsr 0x1F80.
Trap frame chosen as in wineye._user_trap_frame: the one at the top of the kernel stack (InitialStack -
sizeof(KTRAP_FRAME), built on every entry from user mode), else KTHREAD.TrapFrame; accepted only when
it holds a user-mode context (CS & 3 == 3, RIP in [0x10000, user max[, RSP user).

ThreadInfo                    tid (Cid.UniqueThread), ethread_va, teb_va (KTHREAD.Teb), context (0x4D0
                              bytes, all zero when no user context), is_user (user trap frame with
                              SegCs 0x33 / SegSs 0x2B), note (why the context is partial / unavailable),
                              pid (Cid.UniqueProcess), trap_frame_va (frame used, else KTHREAD.TrapFrame),
                              initial_stack, context_source, known_regs, teb_peb (TEB+0x60), teb_ok (TEB
                              readable where Dumpulator reads it: +0x0..+0x10, +0x60, +0x1478, and TEB+0x60
                              == PEB of the process), stack_base (TEB+0x8). .rip / .rsp / .cs from the
                              context. as_writer_dict() -> the thread entry of minidump_writer.
enumerate_threads(src, proc, offsets, kernel_dtb=None, max_threads=4096, trap_layout=None)
                              kernel_dtb: explicit, else src.meta["dtb"], else proc.dtb (the CR3 of a
                              process also maps the kernel half). Walk: Flink from EPROCESS.ThreadListHead,
                              ETHREAD = node - ThreadListEntry, until back at the head. Guards: visited set
                              + max_threads cap, a non-kernel or unaligned Flink stops the walk, an ETHREAD
                              whose page is absent stops it (recorded in .skipped); a thread whose trap frame
                              page is absent keeps a zero context + note (never raises). Kernel-mode thread
                              (SegCs 0x10): is_user False, zero context, note. mode: "x64" (user context),
                              "wow64-64" (WoW64 process, frame in 64-bit code, SegCs 0x33 - typically a system
                              call through wow64: emulable in the x64 view), "wow64-32" (frame taken in 32-bit
                              code, SegCs 0x23: the KTRAP_FRAME keeps NO 64-bit state - R12-R15, where wow64cpu
                              holds its 64-bit stack, are not saved - so is_user False, zero context, note, and
                              the 32-bit registers in .x86_regs; never a made-up 64-bit context), None (no user
                              frame). Returns a ThreadList (a list of ThreadInfo) with .skipped,
                              .warnings, .stop ("head" / "cycle" / "cap" / "broken"), .truncated, .head_va,
                              .kernel_dtb.
pick_emulatable_thread(threads)
                              first thread Dumpulator can start from: is_user, CONTEXT with CONTROL and CS
                              0x33 / SS 0x2B, RIP / RSP user, teb_ok (a "wow64-32" thread never qualifies).
                              None when there is none.
"""
import struct
from dataclasses import dataclass, asdict, field

from .translate import read_virtual

KERNEL_MIN = 0xFFFF800000000000
USER_MAX = 0x0000800000000000
USER_MIN_RIP = 0x10000
MAX_THREADS = 4096

CONTEXT_SIZE = 0x4D0
CONTEXT_AMD64, CONTEXT_CONTROL, CONTEXT_INTEGER = 0x100000, 0x1, 0x2
CONTEXT_FLAGS = CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER
USER_CS, USER_SS, WOW64_CS, KERNEL_CS = 0x33, 0x2B, 0x23, 0x10
# CONTEXT (x64) field offsets: fixed by the ABI (wineye._CTX_OFF)
CTX_OFF = {"rax": 0x78, "rcx": 0x80, "rdx": 0x88, "rbx": 0x90, "rsp": 0x98, "rbp": 0xA0,
           "rsi": 0xA8, "rdi": 0xB0, "r8": 0xB8, "r9": 0xC0, "r10": 0xC8, "r11": 0xD0,
           "r12": 0xD8, "r13": 0xE0, "r14": 0xE8, "r15": 0xF0, "rip": 0xF8}
CTX_FLAGS_OFF, CTX_MXCSR_OFF, CTX_SEG_OFF, CTX_EFLAGS_OFF, CTX_FLTSAVE_MXCSR_OFF = 0x30, 0x34, 0x38, 0x44, 0x100

# public x64 _KTRAP_FRAME (Rax..R11 @0x30, Rbx/Rdi/Rsi/Rbp @0x140, Rip @0x168, SegCs @0x170, EFlags
# @0x178, Rsp @0x180, SegSs @0x188, ExceptionActive @0x2B; size 0x190): HYPOTHESIS beyond the builds checked
KTRAP_FRAME_X64 = {"rax": 0x30, "rcx": 0x38, "rdx": 0x40, "r8": 0x48, "r9": 0x50, "r10": 0x58, "r11": 0x60,
                   "rbx": 0x140, "rdi": 0x148, "rsi": 0x150, "rbp": 0x158, "rip": 0x168, "rsp": 0x180,
                   "seg_cs": 0x170, "eflags": 0x178, "seg_ss": 0x188, "exception_active": 0x2B, "size": 0x190}
TRAP_REGS = ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "rbp", "rip", "rsp", "rbx", "rdi", "rsi")
SYSCALL_ONLY = ("rbx", "rdi", "rsi")
TEB_STACK_BASE, TEB_PEB, TEB_DEALLOCATION_STACK = 0x8, 0x60, 0x1478


class ThreadError(Exception):
    pass


@dataclass(frozen=True)
class ThreadInfo:
    tid: int
    ethread_va: int
    teb_va: int
    context: bytes
    is_user: bool
    note: str = None
    pid: int = None
    trap_frame_va: int = None
    initial_stack: int = None
    context_source: str = None
    known_regs: tuple = ()
    teb_peb: int = None
    teb_ok: bool = False
    stack_base: int = None
    mode: str = None                  # "x64", "wow64-64" (WoW64, 64-bit side), "wow64-32" (SegCs 0x23), None
    x86_regs: dict = field(default=None, compare=False, hash=False)   # wow64-32: 32-bit registers of the frame

    def _ctx(self, fmt, off):
        return struct.unpack_from(fmt, self.context, off)[0] if len(self.context) == CONTEXT_SIZE else 0

    @property
    def rip(self):
        return self._ctx("<Q", CTX_OFF["rip"])

    @property
    def rsp(self):
        return self._ctx("<Q", CTX_OFF["rsp"])

    @property
    def cs(self):
        return self._ctx("<H", CTX_SEG_OFF)

    @property
    def ss(self):
        return self._ctx("<H", CTX_SEG_OFF + 10)

    @property
    def context_flags(self):
        return self._ctx("<I", CTX_FLAGS_OFF)

    def as_dict(self):
        d = asdict(self)
        d["context"] = len(self.context)
        d["known_regs"] = list(self.known_regs)
        return d

    def as_writer_dict(self):
        """Thread entry of minidump_writer.write_minidump."""
        d = {"tid": self.tid, "context": bytes(self.context), "teb": self.teb_va}
        if self.stack_base:
            d["stack_base"] = self.stack_base
        return d


class ThreadList(list):
    """list of ThreadInfo + what the walk saw."""

    def __init__(self, *a):
        super().__init__(*a)
        self.skipped = []
        self.warnings = []
        self.stop = None
        self.truncated = False
        self.head_va = None
        self.kernel_dtb = None

    def find(self, tid):
        return next((t for t in self if t.tid == tid), None)


def _read(src, dtb, va, n):
    b = read_virtual(src, dtb, va, n)
    return b if len(b) == n else None


def _q(src, dtb, va):
    b = _read(src, dtb, va, 8)
    return struct.unpack("<Q", b)[0] if b is not None else None


def _bad_kernel_ptr(v):
    if v is None or v < KERNEL_MIN:
        return f"pointeur hors noyau 0x{(v or 0):X}"
    if v & 7:
        return f"pointeur non aligné 0x{v:X}"
    return None


def _layout(offsets):
    offsets.require("eprocess_thread_list_head", "ethread_tcb", "ethread_cid", "ethread_thread_list_entry",
                    "kthread_trap_frame", "kthread_teb")
    return {"head": offsets.eprocess_thread_list_head, "tcb": offsets.ethread_tcb, "cid": offsets.ethread_cid,
            "links": offsets.ethread_thread_list_entry, "trap": offsets.kthread_trap_frame,
            "teb": offsets.kthread_teb, "istack": offsets.kthread_initial_stack}


def trap_frame_regs(raw, layout=KTRAP_FRAME_X64):
    """KTRAP_FRAME bytes -> (regs, known): wineye.trap_frame_context. rbx / rdi / rsi are kept only on a
    system call (ExceptionActive 2), else set to 0 (stale)."""
    regs = {r: struct.unpack_from("<Q", raw, layout[r])[0] for r in TRAP_REGS}
    regs["efl"] = struct.unpack_from("<I", raw, layout["eflags"])[0]
    regs["cs"] = struct.unpack_from("<H", raw, layout["seg_cs"])[0]
    regs["ss"] = struct.unpack_from("<H", raw, layout["seg_ss"])[0]
    regs["exception_active"] = raw[layout["exception_active"]]
    known = set(TRAP_REGS)
    if regs["exception_active"] != 2:
        known -= set(SYSCALL_ONLY)
        for r in SYSCALL_ONLY:
            regs[r] = 0
    return regs, known


def is_user_frame(regs):
    """wineye._user_trap_frame acceptance: user-mode CS, RIP and RSP in the user half."""
    return regs.get("cs", 0) & 3 == 3 and USER_MIN_RIP <= regs["rip"] < USER_MAX and 0 < regs["rsp"] < USER_MAX


X86_FROM = (("eax", "rax"), ("ecx", "rcx"), ("edx", "rdx"), ("ebx", "rbx"), ("esp", "rsp"), ("ebp", "rbp"),
            ("esi", "rsi"), ("edi", "rdi"), ("eip", "rip"))


def x86_regs(regs, known):
    """32-bit registers of a trap frame taken in 32-bit code (SegCs 0x23): low halves of the saved ones;
    ebx / esi / edi only when known (system call), else absent. Informative: an AMD64 minidump has no
    place for a WOW64_CONTEXT."""
    out = {e: regs[r] & 0xFFFFFFFF for e, r in X86_FROM if r in known}
    out["eflags"] = regs.get("efl", 0) & 0xFFFFFFFF
    out["cs"], out["ss"] = regs["cs"], regs["ss"]
    return out


def build_context(regs):
    """Register dict -> CONTEXT AMD64 (0x4D0 bytes); missing registers stay 0 (wineye.build_context,
    ContextFlags CONTROL | INTEGER only: the segment registers are not in the trap frame)."""
    buf = bytearray(CONTEXT_SIZE)
    struct.pack_into("<II", buf, CTX_FLAGS_OFF, CONTEXT_FLAGS, 0x1F80)
    struct.pack_into("<6H", buf, CTX_SEG_OFF, regs.get("cs", USER_CS), 0x2B, 0x2B, 0x53, 0x2B, regs.get("ss", USER_SS))
    struct.pack_into("<I", buf, CTX_EFLAGS_OFF, regs.get("efl", 0x246) & 0xFFFFFFFF)
    for r, o in CTX_OFF.items():
        struct.pack_into("<Q", buf, o, regs.get(r, 0) & 0xFFFFFFFFFFFFFFFF)
    struct.pack_into("<I", buf, CTX_FLTSAVE_MXCSR_OFF, 0x1F80)
    return bytes(buf)


def _user_context(src, kdtb, trap_va, istack, tl):
    """(regs, known, source, frame va, note) of the user trap frame, or (None, None, None, frame va, note)."""
    size = tl["size"]
    cands = []
    if istack and not _bad_kernel_ptr(istack):
        cands.append((istack - size, "trap frame en haut de la pile noyau"))
    if trap_va and not _bad_kernel_ptr(trap_va) and all(trap_va != c[0] for c in cands):
        cands.append((trap_va, "KTHREAD.TrapFrame"))
    if not cands:
        return None, None, None, trap_va or None, "pas de trap frame (KTHREAD.TrapFrame nul ou hors noyau)"
    seen_cs, absent = [], 0
    for tf, where in cands:
        raw = _read(src, kdtb, tf, size)
        if raw is None:
            absent += 1
            continue
        regs, known = trap_frame_regs(raw, tl)
        seen_cs.append(regs["cs"])
        if is_user_frame(regs):
            return regs, known, f"{where} (0x{tf:X})", tf, None
    if KERNEL_CS in seen_cs:
        return None, None, None, trap_va, (f"thread en mode noyau (SegCs 0x{KERNEL_CS:X}) : pas de contexte user "
                                           "fiable, contexte à zéro")
    if absent:
        return None, None, None, trap_va or None, "page du trap frame absente ou non mappée : contexte à zéro"
    return None, None, None, trap_va, f"trap frame sans contexte user valide (SegCs 0x{seen_cs[-1]:X}) : contexte à zéro"


def _teb_state(src, dtb, teb, peb):
    """(teb_ok, TEB+0x60, TEB+0x8, note)."""
    if not teb:
        return False, None, None, "pas de TEB (KTHREAD.Teb nul)"
    if teb >= USER_MAX:
        return False, None, None, f"TEB hors espace user 0x{teb:X}"
    tib = _read(src, dtb, teb, 0x18)
    tp = _q(src, dtb, teb + TEB_PEB)
    dealloc = _read(src, dtb, teb + TEB_DEALLOCATION_STACK, 8)
    if tib is None or tp is None or dealloc is None:
        return False, tp, None, f"TEB 0x{teb:X} illisible sous le CR3 du processus (page absente ou non mappée)"
    stack_base = struct.unpack_from("<Q", tib, TEB_STACK_BASE)[0]
    if peb and tp != peb:
        return False, tp, stack_base, f"TEB+0x60 = 0x{tp:X}, PEB du processus 0x{peb:X} : TEB incohérent"
    if not tp:
        return False, tp, stack_base, "TEB+0x60 nul (pas de PEB)"
    return True, tp, stack_base, None


def _read_thread(src, kdtb, proc, eth, lay, tl):
    cid = _read(src, kdtb, eth + lay["cid"], 16)
    kt = eth + lay["tcb"]
    trap_va = _q(src, kdtb, kt + lay["trap"])
    teb = _q(src, kdtb, kt + lay["teb"])
    if cid is None or trap_va is None or teb is None:
        return "ETHREAD illisible (Cid / TrapFrame / Teb)"
    pid, tid = struct.unpack("<QQ", cid)
    istack = _q(src, kdtb, kt + lay["istack"]) if lay["istack"] is not None else None
    regs, known, source, tf, note = _user_context(src, kdtb, trap_va, istack, tl)
    teb_ok, teb_peb, stack_base, teb_note = _teb_state(src, proc.dtb, teb, proc.peb_va)
    is_user = False
    ctx = bytes(CONTEXT_SIZE)
    mode = x86 = None
    if regs is not None:
        if regs["cs"] == WOW64_CS:
            mode, x86 = "wow64-32", x86_regs(regs, known)
            note = (f"thread WoW64 arrêté en code 32 bits (SegCs 0x23, EIP 0x{x86['eip']:X}) : le KTRAP_FRAME ne "
                    "garde aucun état 64 bits (R12-R15, où wow64cpu tient sa pile 64 bits, ne sont pas sauvés) ; "
                    "non émulable dans la vue x64, contexte à zéro, registres x86 relevés à part")
        elif regs["cs"] != USER_CS or regs["ss"] != USER_SS:
            note = f"sélecteurs user inattendus (SegCs 0x{regs['cs']:X}, SegSs 0x{regs['ss']:X}) : contexte à zéro"
        else:
            is_user = True
            mode = "wow64-64" if getattr(proc, "is_wow64", None) else "x64"
            ctx = build_context(regs)
            absent = [r.upper() for r in ("rbx", "rsi", "rdi") if r not in known] + ["R12-R15"]
            note = f"contexte partiel : {', '.join(absent)} absents du KTRAP_FRAME (laissés à 0)"
            if mode == "wow64-64":
                note += (" ; thread WoW64 côté 64 bits (SegCs 0x33 : ntdll / wow64 64 bits) : émulable en vue x64, "
                         "le retour vers le code 32 bits ne l'est pas")
    if teb_note:
        note = f"{note} ; {teb_note}" if note else teb_note
    return ThreadInfo(tid=tid, ethread_va=eth, teb_va=teb, context=ctx, is_user=is_user, note=note, pid=pid,
                      trap_frame_va=tf, initial_stack=istack, context_source=source,
                      known_regs=tuple(r for r in TRAP_REGS if known and r in known), teb_peb=teb_peb,
                      teb_ok=teb_ok, stack_base=stack_base, mode=mode, x86_regs=x86)


def enumerate_threads(src, proc, offsets, kernel_dtb=None, max_threads=MAX_THREADS, trap_layout=None):
    """ThreadList of the process proc (a ProcessInfo: eprocess_va, dtb, peb_va), see the module docstring."""
    lay = _layout(offsets)
    tl = dict(KTRAP_FRAME_X64, **(trap_layout or {}))
    meta = getattr(src, "meta", {}) or {}
    kdtb = kernel_dtb or meta.get("dtb") or proc.dtb
    if not kdtb:
        raise ThreadError("DTB noyau inconnu : passe kernel_dtb=... (ex. discover_dtb(src)['dtb'])")
    out = ThreadList()
    head = proc.eprocess_va + lay["head"]
    out.head_va, out.kernel_dtb = head, kdtb
    node = _q(src, kdtb, head)
    if node is None:
        raise ThreadError(f"EPROCESS.ThreadListHead 0x{head:X} illisible sous le DTB 0x{kdtb:X} (page absente "
                          "ou non mappée) ; vérifie kernel_dtb / l'offset ThreadListHead")
    visited = set()
    while True:
        if node == head:
            out.stop = "head"
            break
        bad = _bad_kernel_ptr(node)
        if bad:
            out.skipped.append({"ethread_va": None, "node_va": node, "reason": f"Flink invalide : {bad}"})
            out.stop = "broken"
            break
        if node in visited:
            out.stop = "cycle"
            break
        if len(visited) >= max_threads:
            out.stop, out.truncated = "cap", True
            break
        visited.add(node)
        eth = node - lay["links"]
        flink = _q(src, kdtb, node)
        if flink is None:
            out.skipped.append({"ethread_va": eth, "node_va": node, "reason": "page absente ou non mappée"})
            out.stop = "broken"
            break
        t = _read_thread(src, kdtb, proc, eth, lay, tl)
        if isinstance(t, str):
            out.skipped.append({"ethread_va": eth, "node_va": node, "reason": t})
        else:
            if proc.pid is not None and t.pid != proc.pid:
                out.warnings.append(f"thread {t.tid} : Cid.UniqueProcess {t.pid} ≠ pid {proc.pid}")
            out.append(t)
        node = flink
    return out


def pick_emulatable_thread(threads):
    """First thread Dumpulator can start from (user CONTEXT, CS 0x33 / SS 0x2B, RIP / RSP user, TEB ok)."""
    for t in threads:
        if (t.is_user and t.teb_ok and t.mode != "wow64-32" and len(t.context) == CONTEXT_SIZE and
                t.context_flags & CONTEXT_CONTROL and
                t.cs == USER_CS and t.ss == USER_SS and USER_MIN_RIP <= t.rip < USER_MAX and 0 < t.rsp < USER_MAX):
            return t
    return None
