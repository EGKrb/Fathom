"""Validation of memimage/carve.py (native engine, end to end) + the streaming minidump writer, offline and
deterministic (no real image, no admin, no driver, no network).

  python -I carvecheck.py                   self-test: prints one JSON line (ok, checks, groups, failed);
                                            exit 0 if every check passes (temporary files removed).
  python -I carvecheck.py --make <dir>      writes the synthetic images (for the CLI test of the bench):
                                            carve.dmp (PAGEDU64), carve.raw, carve-kernel.dmp (type 8),
                                            carve-dup.dmp (two processes of the same name), carve-wow64.dmp,
                                            carve-nokusd.dmp (no KUSER_SHARED_DATA page); prints JSON.
  python -I carvecheck.py --verify-dump <dmp>
                                            Dumpulator loads the dump, starts from the extracted thread and
                                            runs the code of the synthetic ntdll (=42); prints JSON.

Fixture: the synthetic process of threadcheck.py (itself modmemcheck.py + proccheck.py + physcheck.py):
EPROCESS list (5 processes, 19041 offsets), process 0x2F0 with its own CR3, PEB / Ldr (sleeper.exe, a
fake ntdll = PE header + a code page `mov eax, 42; ret`, kernel32 whose header page is absent,
fathomtest.dll), VAD tree + present pages (4 KB, 2 MB, transition), ThreadList (kernel thread, user thread
in a system call = the emulatable one, interrupted user thread, thread whose trap frame is absent). Here,
the process is renamed "carvetarget.exe" (unique name) and KUSER_SHARED_DATA can be mapped in the kernel
half (build detection on raw). Written as PAGEDU64 type 1 (hole between two runs) and padded raw.
Groups:
  carve.*    carve_process_minidump(image, name=...) on PAGEDU64 and raw: dump written, reloaded by
             Dumpulator, extracted thread first, dp.call into the ntdll code page = 42, sha256 identical over
             two runs, paged-out pages kept MEM_RESERVE, by pid, build from the header / KUSER_SHARED_DATA,
             offsets_json route (uncovered build + user JSON, page tables only map), pdb route (offsets_from_pdb
             SIMULATED: no real kernel PDB here) -> pdb wins, VAD layout from the PDB, identity warning;
             KUSER_SHARED_DATA absent from the image (user + kernel views -> missing frame): warning, build from
             the PAGEDU64 header, dump written, the reload synthesizes the page (with the page: nothing changes).
  error.*    no user pages (type 8) -> code 2, process not found -> 2, two processes same name -> 3 + list,
             uncovered build without offsets_json -> clear message naming --pdb / --offsets-json and the
             expected PDB (RSDS GUID read in the image), PDB absent -> clear message, ntdll absent -> clear message, no
             emulatable thread -> clear message, raw without head_va -> clear message, missing image -> 2;
             CLI (carve.py main) exit codes and JSON line.
  wow64.*    the same process turned WoW64 (EPROCESS.WoW64Process -> _EWOW64PROCESS -> PEB32 -> Ldr32 with a
             32-bit ntdll exporting Wow64Transition + kernel32, 32-bit layout written literally; 64-bit Ldr
             unchanged; one thread on the 64-bit side, one in 32-bit code): detection + PEB32, modules 32 + 64,
             merge order (64-bit ntdll last) + dedupe, every base starts a reservation, threads marked
             wow64-64 / wow64-32 (x86 registers), emulable thread picked, carve -> Dumpulator binds the 64-bit
             ntdll in x64 mode and runs its code (=42); Windows order refused at reload; all threads 32-bit ->
             clear error; _EWOW64PROCESS absent / JSON without WoW64 fields -> 64-bit view with a warning;
             mutations (WoW64Process / _EWOW64PROCESS.Peb offset, 32-bit list read with 64-bit widths).
  stream.*   streaming writer: same bytes as the in-memory path, two passes (no .ranges -> counting pass),
             tracemalloc peak far below the bytes written (fixture + 32 MB lazy generator), inconsistent
             second pass refused, bytes outside a region refused.
"""
import hashlib
import json
import os
import struct
import sys
import tempfile
import tracemalloc

EMU_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if EMU_DIR not in sys.path:
    sys.path.insert(0, EMU_DIR)

import memimage.carve as carve_mod  # noqa: E402
from memimage.carve import carve_process_minidump, CarveError, main as carve_main, file_sha256  # noqa: E402
from memimage.minidump_writer import (write_minidump, minidump_bytes, MinidumpWriterError, MEM_COMMIT,  # noqa: E402
                                      MEM_RESERVE, MEM_IMAGE, MEM_PRIVATE)
from memimage.offsets import get_offsets, FIELD_MAP, load_offsets_json  # noqa: E402
from memimage.phys_source import open_image  # noqa: E402
from memimage.processes import find_process, read_wow64_peb  # noqa: E402
from memimage.modules import (enumerate_modules, enumerate_modules32, merge_wow64_modules, ModuleInfo,  # noqa: E402
                              ModuleError)
from memimage.memmap import build_memory_map  # noqa: E402
from memimage.threads import enumerate_threads, pick_emulatable_thread, CONTEXT_SIZE  # noqa: E402
from memimage.physcheck import pagedump_bytes, pte, PD_LAYOUT, PS_APH, PAGE  # noqa: E402
from memimage.proccheck import EP_PFN0, HOLE_PFN, KDTB, USER_PEB  # noqa: E402
from memimage.modmemcheck import P_PID, P_INDEX, NP, N, H, TB, M, F, pe_image  # noqa: E402
from memimage.threadcheck import (ThreadFixture, T_MAIN, T_KERN, T_INT, T_HOLE, MAIN_REGS, KBASE, JUNK,  # noqa: E402
                                  tf_va, trap_frame)

TARGET = "carvetarget.exe"                 # 15 characters: fills ImageFileName exactly
KUSD_KVA = 0xFFFFF78000000000
USER_KUSD = 0x7FFE0000
RET = 42


class CarveFixture(ThreadFixture):
    """threadcheck process (renamed) + optional KUSER_SHARED_DATA; ntdll can be renamed away."""

    def __init__(self, off, rename=True, kusd_build=None, no_ntdll=False, no_user_kusd=False, rsds=None, **kw):
        super().__init__(off, **kw)
        if rsds is not None:               # a CodeView RSDS record somewhere in physical memory (scan route)
            pg = self.alloc()
            self.phys[pg * PAGE + 0x80:pg * PAGE + 0x80 + len(rsds)] = rsds
        if no_user_kusd:                   # user KUSER_SHARED_DATA PTE -> frame absent from the image
            pt = self.table_for(USER_KUSD, (39, 30, 21))
            self.q(pt * PAGE + ((USER_KUSD >> 12) & 0x1FF) * 8, pte(HOLE_PFN) | 4)
        if rename:
            o = (EP_PFN0 + P_INDEX) * PAGE + 0x80 + off.eprocess_image_file_name
            self.phys[o:o + 15] = TARGET.encode()
        if kusd_build is not None:
            self._kusd(kusd_build)
        elif no_user_kusd:                 # same frame as the user view on Windows: kernel view mapped, frame absent
            self._kusd(None)
        if no_ntdll:                       # LDR entry 1 (ntdll): both names changed, same length
            self.w(H + 0x800 + 0x100, "C:\\Windows\\System32\\ntxll.dll".encode("utf-16-le"))
            self.w(H + 0x800 + 0x100 + 0x80, "ntxll.dll".encode("utf-16-le"))

    def _kusd(self, build):
        pml4 = PD_LAYOUT["pml4"]
        pdpt, pd, pt, page = (self.alloc() for _ in range(4))
        self.q(pml4 * PAGE + ((KUSD_KVA >> 39) & 0x1FF) * 8, pte(pdpt))
        self.q(pdpt * PAGE + ((KUSD_KVA >> 30) & 0x1FF) * 8, pte(pd))
        self.q(pd * PAGE + ((KUSD_KVA >> 21) & 0x1FF) * 8, pte(pt))
        if build is None:                  # PTE present, frame absent from the image (PAGEDU64 hole)
            self.q(pt * PAGE + ((KUSD_KVA >> 12) & 0x1FF) * 8, pte(HOLE_PFN) | (1 << 63))
            return
        self.q(pt * PAGE + ((KUSD_KVA >> 12) & 0x1FF) * 8, pte(page) | (1 << 63))
        struct.pack_into("<I", self.phys, page * PAGE + 0x260, 0xF0000000 | build)
        struct.pack_into("<II", self.phys, page * PAGE + 0x26C, 10, 0)

    def runs(self):
        return [(0, HOLE_PFN), (HOLE_PFN + 1, NP - HOLE_PFN - 1)]

    def write_type(self, path, dump_type):
        with open(path, "wb") as f:
            f.write(pagedump_bytes(dump_type, self.phys, self.runs()))
        return path

    def write_raw(self, path):
        with open(path, "wb") as f:
            f.write(self.phys)
        return path


# ----------------------------- WoW64 fixture -----------------------------
EW_IDX = 0xC0                              # kernel PT index of the _EWOW64PROCESS page
EW_VA = KBASE + EW_IDX * PAGE + 0x40
P32 = 0x00300000                           # PEB32 (+ PEB_LDR_DATA32, LDR_DATA_TABLE_ENTRY32, strings): < 4 GB
LDR32_VA = P32 + 0x100
N32, K32 = 0x77000000, 0x76000000
MODS32 = [(N32, 0x3000, "ntdll.dll", "C:\\Windows\\SysWOW64\\ntdll.dll"),
          (K32, 0x2000, "kernel32.dll", "C:\\Windows\\SysWOW64\\kernel32.dll")]
# 32-bit LAYOUT written LITERALLY (x86 PEB32 / LDR_DATA_TABLE_ENTRY32), NOT taken from offsets.py
L32 = {"peb_ldr": 0xC, "list": 0xC, "links": 0x0, "base": 0x18, "size": 0x20, "full": 0x24, "name": 0x2C}
# thread interrupted in 32-bit code (SegCs 0x23): EIP in kernel32 (32-bit), ESP / EBP on a 32-bit stack
WOW_INT_REGS = dict(rax=0x11111111, rcx=0x22222222, rdx=0x33333333, r8=0x8, r9=0x9, r10=0xA, r11=0x202,
                    rbx=JUNK + 1, rdi=JUNK + 2, rsi=JUNK + 3, rbp=0x0019FF80, rip=K32 + 0x1000, rsp=0x0019FF00)


def pe32_image(size, base, exports=(), data_exports=None):
    """Minimal mapped PE32 (i386): headers, .text (mov eax, 42; ret), .rdata with an export directory.
    data_exports {name: (rva, ULONG)}: data variable exports (e.g. Wow64Transition -> a code pointer)."""
    img = bytearray(size)
    img[0:2] = b"MZ"
    struct.pack_into("<I", img, 0x3C, 0x80)
    img[0x80:0x84] = b"PE\0\0"
    secs = [(b".text", 0x1000, 0x60000020), (b".rdata", 0x2000, 0x40000040)][:min(2, size // PAGE - 1)]
    struct.pack_into("<HHIIIHH", img, 0x84, 0x14C, len(secs), 0x5F3E2A10, 0, 0, 0xE0, 0x2102)
    opt = 0x98
    struct.pack_into("<HBBIIIIII", img, opt, 0x10B, 14, 0, 0x1000, 0x1000, 0, 0x1000, 0x1000, 0x2000)
    struct.pack_into("<IIIHHHHHHIIIIHHIIIIII", img, opt + 28, base, 0x1000, 0x1000, 10, 0, 0, 0, 10, 0, 0, size,
                     0x1000, 0x0001A2B3, 3, 0x140, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    for i, (name, rva, ch) in enumerate(secs):
        struct.pack_into("<8sIIIIIIHHI", img, opt + 0xE0 + 40 * i, name, 0x1000, rva, 0x1000, rva, 0, 0, 0, 0, ch)
    img[0x1000:0x1006] = b"\xB8\x2A\x00\x00\x00\xC3"
    if exports and len(secs) > 1:
        n, e = len(exports), 0x2000
        funcs, names, ords = e + 40, e + 40 + 4 * n, e + 40 + 8 * n
        dll = cur = ords + 2 * n
        img[cur:cur + 10] = b"ntdll.dll\0"
        cur += 10
        struct.pack_into("<IIHHIIIIIII", img, e, 0, 0, 0, 0, dll, 1, n, n, funcs, names, ords)
        for k, nm in enumerate(sorted(exports)):
            rva, val = (data_exports or {}).get(nm, (0x1000, None))
            if val is not None:
                struct.pack_into("<I", img, rva, val)
            struct.pack_into("<I", img, funcs + 4 * k, rva)
            struct.pack_into("<I", img, names + 4 * k, cur)
            struct.pack_into("<H", img, ords + 2 * k, k)
            img[cur:cur + len(nm) + 1] = nm.encode() + b"\0"
            cur += len(nm) + 1
        struct.pack_into("<II", img, opt + 0x60, e, cur - e)           # DataDirectory[0] = export (PE32)
    return img


class WoW64Fixture(CarveFixture):
    """carve process turned WoW64: EPROCESS.WoW64Process -> _EWOW64PROCESS (Peb @0) -> PEB32 -> Ldr32 with 2
    32-bit modules (SysWOW64 ntdll exporting Wow64Transition, kernel32); the 64-bit Ldr (sleeper.exe, 64-bit
    ntdll, fathomtest.dll) unchanged; thread T_MAIN in a system call on the 64-bit side (SegCs 0x33, the
    emulable one), T_INT interrupted in 32-bit code (SegCs 0x23). all32: T_MAIN also in 32-bit code (no
    emulable thread). ew_hole: the _EWOW64PROCESS page is absent from the image."""

    def __init__(self, off, all32=False, ew_hole=False, **kw):
        super().__init__(off, **kw)
        self.kmap(EW_IDX, HOLE_PFN if ew_hole else None)
        if not ew_hole:
            self.kq(EW_VA, P32)                                    # _EWOW64PROCESS.Peb
            self.kq(EW_VA + 8, 0x14C)                              # Machine (i386), not read
        self.q((EP_PFN0 + P_INDEX) * PAGE + 0x80 + off.eprocess_wow64_process, EW_VA)
        for va in (P32, P32 + PAGE):
            self.map4k(va)
        self.images32 = {N32: pe32_image(0x3000, N32, exports=("KiUserExceptionDispatcher", "LdrLoadDll",
                                                                 "Wow64Transition", "ZwClose"),
                                                     # as on Windows: a variable holding a code pointer
                                                     data_exports={"Wow64Transition": (0x2800, N32 + 0x1100)}),
                         K32: pe32_image(0x2000, K32)}
        for base, img in self.images32.items():
            for o in range(0, len(img), PAGE):
                self.map4k(base + o)
                self.w(base + o, bytes(img[o:o + PAGE]))
        # PEB32 -> PEB_LDR_DATA32 -> LDR_DATA_TABLE_ENTRY32 (ULONG pointers, UNICODE_STRING32)
        self.w(P32 + L32["peb_ldr"], struct.pack("<I", LDR32_VA))
        nodes = [P32 + 0x200 + 0x100 * i + L32["links"] for i in range(len(MODS32))]
        head = LDR32_VA + L32["list"]
        self.w(head, struct.pack("<II", nodes[0], nodes[-1]))
        for i, (base, size, name, full) in enumerate(MODS32):
            e = P32 + 0x200 + 0x100 * i
            self.w(e + L32["links"], struct.pack("<II", nodes[i + 1] if i + 1 < len(nodes) else head,
                                                 nodes[i - 1] if i else head))
            self.w(e + L32["base"], struct.pack("<I", base))
            self.w(e + L32["size"], struct.pack("<I", size))
            for k, (fld, text) in enumerate(((L32["full"], full), (L32["name"], name))):
                raw = text.encode("utf-16-le")
                buf = P32 + PAGE + 0x100 * i + 0x80 * k
                self.w(buf, raw + b"\0\0")
                self.w(e + fld, struct.pack("<HHI", len(raw), len(raw) + 2, buf))
        # threads: T_INT in 32-bit code; all32 -> T_MAIN too (its frame at the top of its kernel stack)
        self.kw(tf_va(2), trap_frame(WOW_INT_REGS, 0x23, 0x2B, 0x202, 0))
        if all32:
            self.kw(tf_va(1), trap_frame(dict(MAIN_REGS, rip=N32 + 0x1000, rsp=0x0018FF00), 0x23, 0x2B, 0x246, 0))


def make_images(d, off):
    os.makedirs(d, exist_ok=True)
    imgs = {"pagedu64": CarveFixture(off).write(os.path.join(d, "carve.dmp")),
            "raw": CarveFixture(off, kusd_build=19041).write_raw(os.path.join(d, "carve.raw")),
            "kernel": CarveFixture(off).write_type(os.path.join(d, "carve-kernel.dmp"), 8),
            "dup": CarveFixture(off, rename=False).write(os.path.join(d, "carve-dup.dmp")),
            "wow64": WoW64Fixture(off).write(os.path.join(d, "carve-wow64.dmp")),
            "nokusd": CarveFixture(off, no_user_kusd=True).write(os.path.join(d, "carve-nokusd.dmp"))}
    return {"ok": True, "images": imgs, "name": TARGET, "pid": P_PID, "dup_name": "svchost.exe",
            "head_va": f"0x{PS_APH:X}", "thread": T_MAIN, "ret": RET}


def xdyn_json(path, build, off):
    """Synthetic XDynStructs file for `build`, with the values of `off` (test of the offsets_json route)."""
    structs = {}
    for attr, (st, mb) in FIELD_MAP.items():
        v = getattr(off, attr)
        if v is not None:
            structs.setdefault(st, []).append({"name": mb, "offset": v, "size": 8, "type": "?"})
    doc = {"name": f"10.0.{build}", "structs": [{"name": f"struct {k}", "positions": v} for k, v in structs.items()]}
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f)
    return path


def load_and_run(path):
    """Dumpulator: thread, registers, TEB -> PEB, dp.call into the ntdll code page; memory info states."""
    from dumpulator import Dumpulator
    from minidump.minidumpfile import MinidumpFile
    dp = None
    try:
        dp = Dumpulator(path, quiet=True)
        res = {"thread": dp.thread_id, "rip": dp.regs.rip, "rsp": dp.regs.rsp, "rax": dp.regs.rax,
               "teb": dp.teb, "peb": dp.peb, "teb_peb": dp.read_ptr(dp.teb + 0x60),
               "modules": sorted(m.name.lower().rsplit("\\", 1)[-1] for m in dp.modules)}
        res["kusd_synthesized"] = bool(getattr(dp, "_fathom_kuser_synthesized", False))
        res["kusd_major"] = dp.read_ulong(USER_KUSD + 0x26C)
        res["ret"] = dp.call(N + 0x1000, [])
    finally:
        fh = getattr(getattr(dp, "_minidump", None), "file_handle", None)
        if fh is not None:
            fh.close()
    md = MinidumpFile.parse(path)
    res["states"] = {i.BaseAddress: (i.State.value if i.State else 0) for i in md.memory_info.infos}
    res["tids"] = [t.ThreadId for t in md.threads.threads]
    try:
        md.file_handle.close()
    except Exception:
        pass
    return res


def _carve_err(**kw):
    try:
        r = carve_process_minidump(**kw)
    except CarveError as e:
        return e.code, str(e)
    except Exception as e:                          # noqa: BLE001 - a wrong exception type is a failure
        return -1, f"!{type(e).__name__}: {e}"
    return (r.get("code"), r) if not r.get("ok") else (0, r)


# ----------------------------- end to end -----------------------------
def check_carve(c, tmp, off):
    res = {}
    img = CarveFixture(off).write(os.path.join(tmp, "carve.dmp"))
    out1, out2 = os.path.join(tmp, "out1.dmp"), os.path.join(tmp, "out2.dmp")
    r1 = carve_process_minidump(img, name=TARGET, out=out1)
    r2 = carve_process_minidump(img, name=TARGET, out=out2, verify=False)
    c["carve.pagedu64_written"] = (r1["ok"] and os.path.getsize(out1) == r1["size"] and r1["pid"] == P_PID and
                                   r1["name"] == TARGET and r1["streamed"] is True and r1["format"] == "pagedu64")
    c["carve.counts"] = (r1["modules"] == 3 and r1["threads"] == 3 and r1["threads_total"] == 4 and
                         r1["thread"] == T_MAIN and r1["rip"] == MAIN_REGS["rip"] and r1["regions"] >= 10)
    c["carve.deterministic"] = (r1["sha256"] == r2["sha256"] == file_sha256(out1) == file_sha256(out2) and
                                len(r1["sha256"]) == 64)
    c["carve.self_verified"] = (r1.get("verify", {}).get("thread") == T_MAIN and r1["verify"]["ntdll_mz"] and
                                "verify" not in r2)
    c["carve.build_from_header"] = (r1["build"] == 19041 and r1["build_source"] == "en-tête PAGEDU64" and
                                    r1["dtb"] == KDTB and r1["dtb_source"] == "header" and r1["offsets_source"] == "curated")
    lr = load_and_run(out1)
    res["carve_ret"] = lr["ret"]
    c["carve.dumpulator_thread"] = (lr["thread"] == T_MAIN and lr["rip"] == MAIN_REGS["rip"] and lr["rsp"] == MAIN_REGS["rsp"]
                                    and lr["rax"] == MAIN_REGS["rax"] and lr["tids"] == [T_MAIN, T_KERN, T_INT])
    c["carve.teb_peb"] = lr["teb"] == TB and lr["peb"] == USER_PEB and lr["teb_peb"] == USER_PEB
    c["carve.modules"] = lr["modules"] == ["fathomtest.dll", "ntdll.dll", "sleeper.exe"]
    c["carve.runs_ntdll_code"] = lr["ret"] == RET
    c["carve.paged_out_reserve"] = (lr["states"].get(H + 0x2000) == MEM_RESERVE and r1["reserved_regions"] >= 2 and
                                    any("MEM_RESERVE" in w for w in r1["warnings"]))
    rp = carve_process_minidump(img, pid=P_PID, out=out2, verify=False)
    c["carve.by_pid"] = rp["ok"] and rp["sha256"] == r1["sha256"]
    # KUSER_SHARED_DATA absent from the image (user AND kernel views -> frame missing): warning, build from the
    # PAGEDU64 header, dump written, the reload synthesizes the page; with the page: no warning, nothing synthesized
    kw = "KUSER_SHARED_DATA (0x7FFE0000) absente"
    nk = CarveFixture(off, no_user_kusd=True).write(os.path.join(tmp, "nokusd.dmp"))
    rk = carve_process_minidump(nk, name=TARGET, out=out2)
    lk = load_and_run(out2)
    c["carve.no_user_kusd_warns"] = rk["ok"] and rk["code"] == 0 and any(kw in w and "synthétise" in w for w in rk["warnings"])
    c["carve.no_user_kusd_build_header"] = (rk["build"] == 19041 and rk["build_source"] == "en-tête PAGEDU64" and
                                            any("KUSER_SHARED_DATA illisible" in w and "absente" in w for w in rk["warnings"]))
    c["carve.no_user_kusd_reload"] = (rk["verify"]["kuser_synthesized"] is True and rk["verify"]["thread"] == T_MAIN and
                                      lk["kusd_synthesized"] and lk["kusd_major"] == 10 and lk["ret"] == RET and
                                      lk["thread"] == T_MAIN and rk["modules"] == r1["modules"] and rk["threads"] == r1["threads"])
    c["carve.with_user_kusd_unchanged"] = (not any(kw in w for w in r1["warnings"]) and r1["verify"]["kuser_synthesized"] is False
                                           and lr["kusd_synthesized"] is False)
    res["nokusd_ret"] = lk["ret"]
    # raw: DTB discovered (PML4 self-reference), build from KUSER_SHARED_DATA, head_va explicit
    raw = CarveFixture(off, kusd_build=19041).write_raw(os.path.join(tmp, "carve.raw"))
    rr = carve_process_minidump(raw, name=TARGET, out=out2, head_va=PS_APH)
    lr2 = load_and_run(out2)
    c["carve.raw"] = (rr["ok"] and rr["format"] == "raw" and rr["build_source"] == "KUSER_SHARED_DATA" and rr["build"] == 19041
                      and rr["dtb"] == KDTB and rr["dtb_source"] == "pml4-selfref" and rr["verify"]["thread"] == T_MAIN)
    c["carve.raw_runs_ntdll_code"] = lr2["ret"] == RET and lr2["thread"] == T_MAIN
    res["raw_ret"] = lr2["ret"]
    # uncovered build (KUSER_SHARED_DATA says 26100) + user JSON -> works, map from the page tables only
    raw26 = CarveFixture(off, kusd_build=26100).write_raw(os.path.join(tmp, "carve26.raw"))
    js = xdyn_json(os.path.join(tmp, "26100.json"), 26100, off)
    rj = carve_process_minidump(raw26, name=TARGET, out=out2, head_va=PS_APH, offsets_json=js)
    lr3 = load_and_run(out2)
    c["carve.offsets_json_route"] = (rj["ok"] and rj["build"] == 26100 and rj["offsets_source"].startswith("xdynstructs:")
                                     and rj["vad_layout"] is None and lr3["ret"] == RET)
    # pdb route: offsets_from_pdb SIMULATED (19041 values + VAD layout + GUID), on the uncovered 26100 raw
    import memimage.pdb_offsets as po
    from memimage.memmap import VAD_19041
    real_ofp = po.offsets_from_pdb
    seen = []

    def fake_ofp(path, build=None, log=None, dbghelp=None):
        seen.append((path, build))
        vals = {k: getattr(off, k) for k in FIELD_MAP}
        return type(off)(build=build, source=f"pdb:{path}", vad_layout=dict(VAD_19041), notes=("PDB fake.pdb GUID {X} age 1",),
                         pdb_info={"name": "ntkrnlmp.pdb", "guid": "{FA4E0000-0000-0000-0000-000000000000}", "age": 1}, **vals)
    po.offsets_from_pdb = fake_ofp
    try:
        rpd = carve_process_minidump(raw26, name=TARGET, out=out2, head_va=PS_APH, pdb="fake.pdb", offsets_json=js)
        lr4 = load_and_run(out2)
        rpw = carve_process_minidump(img, name=TARGET, out=out1, pdb="fake.pdb", verify=False)
    finally:
        po.offsets_from_pdb = real_ofp
    c["carve.pdb_route"] = (rpd["ok"] and rpd["build"] == 26100 and rpd["offsets_source"] == "pdb:fake.pdb" and
                            rpd["vad_layout"] == "pdb" and rpd["pdb"]["guid"].startswith("{FA4E") and lr4["ret"] == RET and
                            any("identité du PDB non vérifiée" in w for w in rpd["warnings"]) and
                            any("lue dans le PDB" in w for w in rpd["warnings"]) and
                            not any("19041 SUPPOSÉE" in w for w in rpd["warnings"]) and seen[0] == ("fake.pdb", 26100))
    c["carve.pdb_wins_over_curated"] = rpw["ok"] and rpw["build"] == 19041 and rpw["offsets_source"] == "pdb:fake.pdb"
    for p in (out1, out2):
        os.remove(p)
    return res


# ----------------------------- errors -----------------------------
def check_errors(c, tmp, off):
    out = os.path.join(tmp, "err.dmp")
    k8 = CarveFixture(off).write_type(os.path.join(tmp, "kernel.dmp"), 8)
    code, msg = _carve_err(image=k8, name=TARGET, out=out)
    c["error.no_user_pages_2"] = code == 2 and "dump noyau seul" in msg and "refais un dump complet" in msg
    img = CarveFixture(off).write(os.path.join(tmp, "e.dmp"))
    code, msg = _carve_err(image=img, name="absent.exe", out=out)
    c["error.not_found_2"] = code == 2 and "introuvable" in msg and "absent.exe" in msg
    code, msg = _carve_err(image=img, pid=0x9999, out=out)
    c["error.pid_not_found_2"] = code == 2 and "PID 39321" in msg
    dup = CarveFixture(off, rename=False).write(os.path.join(tmp, "dup.dmp"))
    code, r = _carve_err(image=dup, name="svchost.exe", out=out)
    c["error.same_name_3"] = (code == 3 and isinstance(r, dict) and sorted(m["pid"] for m in r["matches"]) == [0x2F0, 0x31C]
                              and "précise le PID" in r["message"])
    code, msg = _carve_err(image=img, name=TARGET, out=out, build=26100)
    c["error.uncovered_build"] = (code == 1 and "offsets indisponibles hors ligne pour le build 26100" in msg and
                                  "offsets_json" in msg and "--offsets-json" in msg)
    c["error.uncovered_build_names_pdb"] = ("--pdb <ntkrnlmp.pdb>" in msg and "paramètre pdb" in msg and
                                            "GUID RSDS du noyau introuvable" in msg)
    from memimage.offsetcheck import rsds_record, RSDS_GUID, RSDS_KEY
    rs = CarveFixture(off, rsds=rsds_record()).write(os.path.join(tmp, "rsds.dmp"))
    code, msg = _carve_err(image=rs, name=TARGET, out=out, build=26100)
    c["error.uncovered_build_guid"] = (code == 1 and f"PDB attendu : ntkrnlmp.pdb GUID {RSDS_GUID} age 3" in msg and
                                       f"ntkrnlmp.pdb/{RSDS_KEY}/ntkrnlmp.pdb" in msg and "--pdb" in msg)
    code, msg = _carve_err(image=img, name=TARGET, out=out, pdb=os.path.join(tmp, "absent.pdb"))
    c["error.pdb_absent"] = code == 1 and msg.startswith("PDB introuvable") and "--pdb <ntkrnlmp.pdb>" in msg
    nn = CarveFixture(off, no_ntdll=True).write(os.path.join(tmp, "nontdll.dmp"))
    code, msg = _carve_err(image=nn, name=TARGET, out=out)
    c["error.ntdll_absent"] = code == 1 and "ntdll.dll absent" in msg and "Dumpulator" in msg
    nt = CarveFixture(off, eth_missing=1).write(os.path.join(tmp, "nothread.dmp"))
    code, msg = _carve_err(image=nt, name=TARGET, out=out)
    c["error.no_emulatable_thread"] = code == 1 and "aucun thread émulable" in msg
    raw = CarveFixture(off, kusd_build=19041).write_raw(os.path.join(tmp, "e.raw"))
    code, msg = _carve_err(image=raw, name=TARGET, out=out)
    c["error.raw_needs_head_va"] = code == 1 and "PsActiveProcessHead inconnu" in msg and "--head-va" in msg
    code, msg = _carve_err(image=os.path.join(tmp, "absent.raw"), name=TARGET, out=out)
    c["error.missing_image_2"] = code == 2 and "introuvable" in msg
    c["error.nothing_written"] = not os.path.exists(out)
    # CLI of carve.py (what hre calls): one JSON line, exit code = code
    import contextlib
    import io

    def cli(argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = carve_main(argv)
        return rc, json.loads(buf.getvalue().strip().splitlines()[-1])
    rc1, j1 = cli([img, TARGET, "-o", out])
    rc2, j2 = cli([dup, "svchost.exe", "-o", out + "2"])
    rc3, j3 = cli([k8, TARGET, "-o", out + "3"])
    rc4, j4 = cli([raw, str(P_PID), "-o", out + "4", "--head-va", f"0x{PS_APH:X}", "--no-verify"])
    c["error.cli_codes"] = (rc1 == 0 and j1["ok"] and j1["thread"] == T_MAIN and rc2 == 3 and len(j2["matches"]) == 2 and
                            rc3 == 2 and not j3["ok"] and rc4 == 0 and j4["pid"] == P_PID and "verify" not in j4)
    rc5, j5 = cli([img, TARGET, "-o", out + "5", "--pdb", os.path.join(tmp, "absent.pdb")])
    c["error.cli_pdb"] = rc5 == 1 and not j5["ok"] and "PDB introuvable" in j5["message"]
    for p in (out, out + "4", out + "5"):
        if os.path.exists(p):
            os.remove(p)


# ----------------------------- WoW64 -----------------------------
def _mods(lst):
    return [(m.base, m.size, m.name, m.full_name) for m in lst]


def check_wow64(c, tmp, off):
    res = {}
    img = WoW64Fixture(off).write(os.path.join(tmp, "wow64.dmp"))
    exp32 = [tuple(m) for m in MODS32]
    with open_image(img) as src:
        proc = find_process(src, off, name=TARGET)
        peb32, why = read_wow64_peb(src, proc, off)
        c["wow64.detected"] = proc.is_wow64 is True and peb32 == P32 and why is None and proc.peb_va == USER_PEB
        m64 = enumerate_modules(src, proc, off)
        m32 = enumerate_modules32(src, proc, off, peb32)
        c["wow64.modules64_unchanged"] = ([m.name for m in m64] == ["sleeper.exe", "ntdll.dll", "fathomtest.dll"] and
                                          m64.ntdll.base == N and m64.bits == 64 and all(m.bits == 64 for m in m64))
        c["wow64.modules32_exact"] = (_mods(m32) == exp32 and m32.bits == 32 and all(m.bits == 32 for m in m32) and
                                      m32.stop == "head" and not m32.skipped and m32.ntdll.base == N32 and
                                      all(m.header_bytes[:2] == b"MZ" for m in m32) and m32.ldr_va == LDR32_VA)
        merged = merge_wow64_modules(m64, m32)
        names = [(m.base, m.bits) for m in merged]
        c["wow64.merge_order"] = (names == [(M, 64), (N32, 32), (K32, 32), (N, 64), (F, 64)] and
                                  max(i for i, m in enumerate(merged) if m.name == "ntdll.dll") ==
                                  next(i for i, m in enumerate(merged) if m.base == N))
        # main image in both lists (same base): kept once, 64-bit entry; 32-bit duplicates dropped
        a = ModuleInfo(base=0x400000, size=0x1000, name="app.exe")
        b = ModuleInfo(base=0x400000, size=0x1000, name="app.exe", bits=32)
        d32 = ModuleInfo(base=N32, size=0x3000, name="ntdll.dll", bits=32)
        n64 = ModuleInfo(base=N, size=0x3000, name="ntdll.dll")
        mm = merge_wow64_modules([a, n64], [b, d32, d32])
        c["wow64.merge_dedupe"] = [(m.base, m.bits) for m in mm] == [(0x400000, 64), (N32, 32), (N, 64)]
        regions, _ = build_memory_map(src, proc, off, modules=merged)
        starts = {r.base: r for r in regions if r.base == r.allocation_base}
        c["wow64.map_reservations"] = all(m.base in starts and starts[m.base].state == MEM_COMMIT for m in merged) and all(
            starts[b].type == MEM_IMAGE for b in (N32, K32))
        ths = enumerate_threads(src, proc, off)
        mn, it = ths.find(T_MAIN), ths.find(T_INT)
        x = it.x86_regs or {}
        c["wow64.thread_64_side"] = mn.mode == "wow64-64" and mn.is_user and mn.cs == 0x33 and "WoW64" in (mn.note or "")
        c["wow64.thread_32_marked"] = (it.mode == "wow64-32" and not it.is_user and it.context == bytes(CONTEXT_SIZE) and
                                       "SegCs 0x23" in (it.note or "") and x.get("eip") == K32 + 0x1000 and
                                       x.get("esp") == 0x0019FF00 and x.get("eax") == 0x11111111 and x.get("cs") == 0x23
                                       and "ebx" not in x and it.teb_ok)
        p = pick_emulatable_thread(ths)
        c["wow64.pick_emulatable"] = (p is not None and p.tid == T_MAIN and p.cs == 0x33 and p.teb_ok and
                                      pick_emulatable_thread([it, ths.find(T_KERN), ths.find(T_HOLE)]) is None)
        # mutations: wrong WoW64Process / _EWOW64PROCESS.Peb offset, 32-bit list read with 64-bit widths / offsets
        from dataclasses import replace
        pw = find_process(src, replace(off, eprocess_wow64_process=off.eprocess_wow64_process + 8), name=TARGET)
        pw_peb, _ = read_wow64_peb(src, pw, replace(off, eprocess_wow64_process=off.eprocess_wow64_process + 8))
        c["wow64.mutation_wow64_process_offset"] = pw.is_wow64 is False and pw_peb is None
        ep_peb, ep_why = read_wow64_peb(src, proc, replace(off, ewow64process_peb=8))
        c["wow64.mutation_ewow64_peb_offset"] = ep_peb != P32 and ep_why is not None
        try:
            wide = _mods(enumerate_modules(src, replace(proc, peb_va=P32), off))   # PEB32 walked as a 64-bit PEB
        except ModuleError as e:
            wide = str(e)
        try:
            badbase = _mods(enumerate_modules32(src, proc, replace(off, ldr32_dll_base=off.ldr_dll_base), P32))
        except ModuleError as e:
            badbase = str(e)
        c["wow64.mutation_ldr32_width"] = wide != exp32 and badbase != exp32
        res["wow64_mutation_wide"] = wide if isinstance(wide, str) else len(wide)
    # end to end: carve -> x64 minidump -> Dumpulator (64-bit ntdll bound, x64 mode, runs 64-bit code)
    out = os.path.join(tmp, "wow64-out.dmp")
    r = carve_process_minidump(img, name=TARGET, out=out)
    c["wow64.carve_ok"] = (r["ok"] and r["wow64"] is True and r["view"] == "x64" and r["peb32"] == P32 and
                           r["modules"] == 5 and r["modules64"] == 3 and r["modules32"] == 2 and
                           r["modules32_names"] == ["ntdll.dll", "kernel32.dll"] and r["thread"] == T_MAIN and
                           r["thread_mode"] == "wow64-64" and r["threads_wow64_32"] == 1 and
                           any("vue 64 bits" in w and "EXÉCUTION" in w for w in r["warnings"]))
    v = r.get("verify", {})
    c["wow64.verify_ntdll64_bound"] = v.get("ntdll_bound") is True and v.get("wow64") is False and v.get("x64") is True
    dp = None
    try:
        from dumpulator import Dumpulator
        dp = Dumpulator(out, quiet=True)
        paths = sorted(m.path for m in dp.modules)
        c["wow64.dumpulator_loads"] = (dp.thread_id == T_MAIN and dp._x64 and not dp.wow64 and
                                       dp.modules["ntdll.dll"].base == N and dp.peb == USER_PEB and
                                       "C:\\Windows\\SysWOW64\\ntdll.dll" in paths and
                                       "C:\\Windows\\System32\\ntdll.dll" in paths and
                                       bytes(dp.read(N32, 2)) == b"MZ" and bytes(dp.read(K32, 2)) == b"MZ")
        res["wow64_ret"] = dp.call(N + 0x1000, [])
        c["wow64.runs_ntdll64_code"] = res["wow64_ret"] == RET
    except Exception as e:                          # noqa: BLE001
        c["wow64.dumpulator_loads"] = False
        res["wow64_error"] = f"{type(e).__name__}: {e}"[:300]
    finally:
        fh = getattr(getattr(dp, "_minidump", None), "file_handle", None)
        if fh is not None:
            fh.close()
    # Windows order (64-bit list then 32-bit) -> Dumpulator binds the 32-bit ntdll: the reload check refuses it
    orig = carve_mod.merge_wow64_modules
    carve_mod.merge_wow64_modules = lambda a, b: list(a) + list(b)
    try:
        code, msg = _carve_err(image=img, name=TARGET, out=out + "2")
    finally:
        carve_mod.merge_wow64_modules = orig
    c["wow64.natural_order_refused"] = code == 1 and "ntdll 64 bits" in str(msg) and "mode WoW64 : True" in str(msg)
    # no emulable thread (every thread in 32-bit code) -> clear error, nothing written, no crash
    a32 = WoW64Fixture(off, all32=True).write(os.path.join(tmp, "wow64-all32.dmp"))
    code, msg = _carve_err(image=a32, name=TARGET, out=out + "3")
    c["wow64.no_emulatable_clear"] = (code == 1 and "aucun thread émulable" in str(msg) and "WoW64" in str(msg) and
                                      "2 thread(s) arrêté(s) en code 32 bits" in str(msg) and not os.path.exists(out + "3"))
    # _EWOW64PROCESS page absent -> 64-bit view still carved, 32-bit modules not listed (warning)
    eh = WoW64Fixture(off, ew_hole=True).write(os.path.join(tmp, "wow64-ewhole.dmp"))
    re_ = carve_process_minidump(eh, name=TARGET, out=out + "4", verify=False)
    c["wow64.ewow64_absent_degrades"] = (re_["ok"] and re_["modules32"] == 0 and re_["modules"] == 3 and
                                         any("modules 32 bits non listés" in w and "_EWOW64PROCESS" in w
                                             for w in re_["warnings"]))
    # offsets: curated WoW64 fields; a JSON without them stays complete (missing == ()), noted, 64-bit view carved
    o = get_offsets(19041)
    js = xdyn_json(os.path.join(tmp, "26100w.json"), 26100, off)
    oj = load_offsets_json(js)
    raw = WoW64Fixture(off, kusd_build=26100).write_raw(os.path.join(tmp, "wow64-26100.raw"))
    rj = carve_process_minidump(raw, name=TARGET, out=out + "5", head_va=PS_APH, offsets_json=js, verify=False)
    c["wow64.offsets"] = ((o.ewow64process_peb, o.peb32_ldr, o.peb32_ldr_data_in_load_order_module_list,
                           o.ldr32_in_load_order_links, o.ldr32_dll_base, o.ldr32_size_of_image, o.ldr32_full_dll_name,
                           o.ldr32_base_dll_name) == (0, 0xC, 0xC, 0, 0x18, 0x20, 0x24, 0x2C) and o.missing_wow64 == ()
                          and oj.missing == () and "ldr32_dll_base" in oj.missing_wow64 and
                          any("WoW64 (optionnel)" in n for n in oj.notes) and rj["ok"] and rj["modules32"] == 0 and
                          any("_EWOW64PROCESS.Peb inconnu" in w for w in rj["warnings"]))
    for p in (out, out + "2", out + "3", out + "4", out + "5"):
        if os.path.exists(p):
            os.remove(p)
    return res


# ----------------------------- streaming writer -----------------------------
class NoRanges:
    """Re-iterable page source WITHOUT .ranges: the writer must do a counting pass."""

    def __init__(self, inner):
        self.inner = inner

    def __iter__(self):
        return iter(self.inner)


class Generated:
    """Lazy pages generated on the fly (nothing stored): `size` bytes at `base` in `chunk` blocks."""

    def __init__(self, base, size, chunk=0x10000, ranges=True, shift=0):
        self.base, self.size, self.chunk, self.shift = base, size, chunk, shift
        if ranges:
            self.ranges = [(base, size)]

    def __iter__(self):
        for off in range(0, self.size, self.chunk):
            va = self.base + off + (self.shift if off else 0)
            yield va, bytes([(off >> 16) & 0xFF]) * self.chunk


class Chain:
    def __init__(self, *parts):
        self.parts = parts
        rs = [getattr(p, "ranges", None) for p in parts]
        if all(r is not None for r in rs):
            self.ranges = [x for r in rs for x in r]

    def __iter__(self):
        for p in self.parts:
            yield from p


def big_description(big_base, big_size):
    """ntdll (header + code page), a TEB page, one big private region: all bytes streamed."""
    nt = 0x7FFB50000000
    ctx = bytearray(0x4D0)
    struct.pack_into("<II", ctx, 0x30, 0x100001, 0x1F80)
    struct.pack_into("<H", ctx, 0x38, 0x33)
    struct.pack_into("<HI", ctx, 0x42, 0x2B, 0x202)
    struct.pack_into("<Q", ctx, 0x98, big_base + 0x8000)
    struct.pack_into("<Q", ctx, 0xF8, nt + 0x1000)
    teb, peb = 0x300000000, 0x300002000
    img = bytes(pe_image(0x3000, nt, exports=("KiUserExceptionDispatcher", "LdrLoadDll", "ZwClose")))
    desc = {"arch": "x64", "process_id": 0x1234,
            "modules": [{"name": "C:\\Windows\\System32\\ntdll.dll", "base": nt, "size": 0x3000, "header": img[:PAGE]}],
            "threads": [{"tid": 0x10, "context": bytes(ctx), "teb": teb}],
            "regions": [{"base": big_base, "size": big_size, "state": MEM_COMMIT, "type": MEM_PRIVATE},
                        {"base": USER_KUSD, "size": PAGE, "state": MEM_COMMIT, "type": MEM_PRIVATE},
                        {"base": teb, "size": 0x2000, "state": MEM_COMMIT, "type": MEM_PRIVATE},
                        {"base": peb, "size": PAGE, "state": MEM_COMMIT, "type": MEM_PRIVATE},
                        {"base": nt, "size": 0x3000, "state": MEM_COMMIT, "type": MEM_IMAGE, "protect": 0x80}]}
    teb_pages = bytearray(0x2000)                    # NT_TIB, Self, PEB, DeallocationStack
    struct.pack_into("<QQQ", teb_pages, 0x0, 0, big_base + big_size, big_base)
    struct.pack_into("<Q", teb_pages, 0x30, teb)
    struct.pack_into("<Q", teb_pages, 0x60, peb)
    struct.pack_into("<Q", teb_pages, 0x1478, big_base)
    peb_page = bytearray(PAGE)                       # ImageBaseAddress, ProcessParameters (zeros)
    struct.pack_into("<Q", peb_page, 0x10, nt)
    struct.pack_into("<Q", peb_page, 0x20, peb + 0x800)
    pages = [(USER_KUSD, bytes(PAGE)), (teb, bytes(teb_pages)), (peb, bytes(peb_page)), (nt, img)]
    return desc, pages


class Fixed:
    def __init__(self, items):
        self.items = items
        self.ranges = [(va, len(b)) for va, b in items]

    def __iter__(self):
        return iter(self.items)


def _peak(fn):
    tracemalloc.start()
    try:
        r = fn()
        return r, tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def check_stream(c, tmp, off):
    res = {}
    img = CarveFixture(off).write(os.path.join(tmp, "s.dmp"))
    a, b = os.path.join(tmp, "s-mem.dmp"), os.path.join(tmp, "s-stream.dmp")
    with open_image(img) as src:
        proc = find_process(src, off, name=TARGET)
        mods = enumerate_modules(src, proc, off)
        regions, pit = build_memory_map(src, proc, off, modules=mods, chunk=0x10000)
        ths = enumerate_threads(src, proc, off)
        first = pick_emulatable_thread(ths)
        threads = [t.as_writer_dict() for t in [first] + [t for t in ths if t is not first and t.teb_ok]]
        desc = {"arch": "x64", "process_id": proc.pid, "modules": [m.as_writer_dict() for m in mods], "threads": threads,
                "regions": [r.as_writer_dict() for r in regions]}
        def in_memory():                            # the pre-streaming way: every page loaded, then written
            data = {}
            for va, blk in pit:
                data.setdefault(next(r.base for r in regions if r.base <= va < r.base + r.size), []).append(blk)
            mem_desc = dict(desc, regions=[r.as_writer_dict(b"".join(data.get(r.base, []))) for r in regions])
            return write_minidump(a, mem_desc)
        sm, peak_mem = _peak(in_memory)
        ss, peak_stream = _peak(lambda: write_minidump(b, desc, page_iter=pit))
        sn = write_minidump(b + "2", desc, page_iter=NoRanges(pit))
        total = pit.total_bytes
        c["stream.same_bytes_as_memory_path"] = (sm["sha256"] == ss["sha256"] == sn["sha256"] == file_sha256(b) and
                                                 ss["streamed"] and not sm["streamed"] and ss["data_bytes"] == total)
        c["stream.counting_pass_without_ranges"] = sn["ranges"] == ss["ranges"] and sn["size"] == ss["size"]
        c["stream.peak_small_fixture"] = total >= 0x200000 and peak_stream < total // 4 and peak_stream < peak_mem // 4
        res.update(stream_total=total, stream_peak=peak_stream, memory_peak=peak_mem)
    # 32 MB generated lazily: never more than a few chunks in memory, with and without .ranges
    big_base, big_size = 0x10000000, 32 << 20
    bdesc, pages = big_description(big_base, big_size)
    gen = Chain(Generated(big_base, big_size), Fixed(pages))
    bb = os.path.join(tmp, "big.dmp")
    sb, peak_big = _peak(lambda: write_minidump(bb, bdesc, page_iter=gen))
    sb2, peak_big2 = _peak(lambda: write_minidump(bb + "2", bdesc, page_iter=Chain(Generated(big_base, big_size, ranges=False),
                                                                                    NoRanges(Fixed(pages)))))
    c["stream.peak_small_32mb"] = (sb["data_bytes"] == big_size + 7 * PAGE and os.path.getsize(bb) == sb["size"] and
                                   peak_big < 2 << 20 and peak_big2 < 2 << 20 and sb2["sha256"] == sb["sha256"])
    res.update(big_total=sb["data_bytes"], big_peak=peak_big, big_peak_counting=peak_big2)
    dp = None
    try:
        from dumpulator import Dumpulator
        dp = Dumpulator(bb, quiet=True)
        ok_big = bytes(dp.read(big_base + (5 << 16), 4)) == b"\x05" * 4 and dp.call(0x7FFB50001000, []) == RET
    except Exception as e:                          # noqa: BLE001
        ok_big, res["big_error"] = False, f"{type(e).__name__}: {e}"[:200]
    finally:
        fh = getattr(getattr(dp, "_minidump", None), "file_handle", None)
        if fh is not None:
            fh.close()
    c["stream.big_dump_loads"] = ok_big
    # a second pass that differs / bytes outside a region -> refused, never a silently wrong dump
    shifted = Chain(Generated(big_base, big_size, shift=PAGE), Fixed(pages))
    refused_shift = refused_out = False
    try:
        write_minidump(bb + "3", bdesc, page_iter=shifted)
    except MinidumpWriterError:
        refused_shift = True
    try:
        write_minidump(bb + "4", bdesc, page_iter=Fixed(pages + [(0x50000000, b"\0" * PAGE)]))
    except MinidumpWriterError:
        refused_out = True
    try:                                            # "data" + page_iter on the same description: ambiguous
        write_minidump(bb + "5", dict(bdesc, regions=[dict(bdesc["regions"][0], data=b"x")] + bdesc["regions"][1:]),
                       page_iter=gen)
        refused_both = False
    except MinidumpWriterError:
        refused_both = True
    c["stream.inconsistent_refused"] = refused_shift and refused_out and refused_both
    for p in (a, b, b + "2", bb, bb + "2", bb + "3", bb + "4", bb + "5"):
        if os.path.exists(p):
            os.remove(p)
    return res


def selftest():
    c, res = {}, {}
    off = get_offsets(19041)
    with tempfile.TemporaryDirectory(prefix="memimage-carve-", ignore_cleanup_errors=True) as tmp:
        for fn in (check_carve, check_errors, check_wow64, check_stream):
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
            "unverified": ["carving of a real image (every brick converges here)",
                           "KTRAP_FRAME / _MMVAD 19041 layouts, QEMU note: documented, not validated on a real image",
                           "WoW64: _EWOW64PROCESS.Peb @0 on a real 19041 kernel; 64-bit view only (32-bit code not "
                           "executed in the x64 dump); threads in 32-bit code have no 64-bit state",
                           "paged-out pages: MEM_RESERVE, fault in the emulator"],
            **res}


def main(argv):
    if argv[:1] == ["--make"] and len(argv) == 2:
        r = make_images(argv[1], get_offsets(19041))
    elif argv[:1] == ["--verify-dump"] and len(argv) == 2:
        try:
            lr = load_and_run(argv[1])
            r = {"ok": lr["ret"] == RET and lr["thread"] == T_MAIN, "thread": lr["thread"], "ret": lr["ret"],
                 "modules": lr["modules"], "kusd_synthesized": lr["kusd_synthesized"]}
        except Exception as e:                      # noqa: BLE001
            r = {"ok": False, "error": f"{type(e).__name__}: {e}"[:300]}
    elif not argv:
        r = selftest()
    else:
        sys.exit(__doc__)
    print(json.dumps(r, ensure_ascii=False))
    return 0 if r["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
