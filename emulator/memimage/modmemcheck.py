"""Validation of memimage/modules.py + memmap.py, offline and deterministic (no real image, no admin, no
network).

  python -I modmemcheck.py      self-test: prints one JSON line (ok, checks, groups, failed); exit 0 if
                                every check passes. Temporary files live in a TemporaryDirectory.

Fixture: the process list of proccheck.py (19041 offsets); process 0x2F0 gets, under its own CR3 (user
page tables built here): a PEB + PEB_LDR_DATA + 4 LDR_DATA_TABLE_ENTRY (sleeper.exe, ntdll.dll with a
minimal PE header + export directory, kernel32.dll whose header page is absent from the image,
fathomtest.dll whose BaseDllName.Buffer is unmapped and whose base is inside its VAD), a VAD tree of 8
_MMVAD_SHORT nodes in kernel memory (VpnHigh used above 16 TB), present pages (4 KB, one 2 MB large page,
one transition PTE) and KUSER_SHARED_DATA mapped without a VAD.
Groups:
  mod.*       enumerate_modules: base / size / name / full name, ntdll found by name, header 'MZ',
              SizeOfHeaders > 1 page, skipped module, name fallback, errors (no PEB, Ldr null).
  map.*       build_memory_map: exact regions (state / type / protect / allocation base), every module
              base starts a reservation, page_iter bytes, VAD protection decode, defaults when disabled.
  lazy.*      page_iter is lazy and re-iterable (tracemalloc peak far below the bytes it yields).
  guard.*     Ldr cycle / cap, VAD cycle / cap, VAD node page absent -> skipped and recorded.
  integ.*     modules + regions + page_iter -> minidump_writer.write_minidump -> Dumpulator loads it and
              runs ntdll code (synthetic thread / TEB built by the test only: no thread extraction here).
  mutation.*  wrong DllBase / VadRoot offset, UNICODE_STRING read with MaximumLength, VpnHigh ignored ->
              result differs from the expectation.
"""
import hashlib
import json
import os
import struct
import sys
import tempfile
import tracemalloc
from dataclasses import replace

EMU_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if EMU_DIR not in sys.path:
    sys.path.insert(0, EMU_DIR)

import memimage.modules as modules_mod  # noqa: E402
from memimage.modules import (enumerate_modules, ModuleInfo, ModuleList, ModuleError,  # noqa: E402
                              read_unicode_string, read_header)
from memimage.memmap import (build_memory_map, user_page_ranges, walk_vads, vad_protection, Region,  # noqa: E402
                             RegionList, PageIter, VAD_19041, MEM_COMMIT, MEM_RESERVE, MEM_IMAGE, MEM_PRIVATE)
from memimage.minidump_writer import write_minidump, minidump_bytes, MinidumpWriterError  # noqa: E402
from memimage.processes import find_process, ProcessInfo  # noqa: E402
from memimage.offsets import get_offsets  # noqa: E402
from memimage.phys_source import open_image  # noqa: E402
from memimage.translate import read_virtual  # noqa: E402
from memimage.physcheck import pagedump_bytes, pte, PD_LAYOUT, PAGE  # noqa: E402
from memimage.proccheck import (proc_phys, NPAGES as PROC_NPAGES, UPML4, UPAGE, USER_PEB, HOLE_PFN,  # noqa: E402
                                EP_PFN0, KDTB)

NP = 1024
LP_PFN = 512                                  # 2 MB large page: pfn 512..1023
P_PID, P_INDEX = 0x2F0, 1                     # PROCS[1] of proccheck: its own user PML4
H, LG, TB = 0x123400000, 0x200000000, 0x300000000
M, K, N, FV = 0x7FF612340000, 0x7FFB40000000, 0x7FFB50000000, 0x7FFB60000000
F = FV + 0x1000                               # module base inside its VAD
KUSD = 0x7FFE0000
VAD_VA = 0xFFFFF80000080000                   # kernel PT index 0x80
VAD_HOLE_VA = 0xFFFFF80000081000              # kernel PT index 0x81 -> pfn absent from the image
BAD_BUF = 0x00000BAD00000000
LDR_VA = USER_PEB + 0x400
PARAMS_VA = USER_PEB + 0x800
RX, RW = 0x80, 0x04                           # PAGE_EXECUTE_WRITECOPY, PAGE_READWRITE


def vflags(prot, vtype=0, private=False):
    return (vtype << 4) | (prot << 7) | (int(private) << 20)


VADS = [(H, 0x10000, vflags(4, private=True)), (LG, 0x200000, vflags(4, private=True)),
        (TB, 0x4000, vflags(4, private=True)), (USER_PEB, 0x1000, vflags(4, private=True)),
        (M, 0x4000, vflags(7, 2)), (K, 0x2000, vflags(7, 2)), (N, 0x3000, vflags(7, 2)), (FV, 0x4000, vflags(7, 2))]
K_INDEX = 5                                   # a leaf of the balanced tree below
MODS = [  # (base, size, base name, full name, header page present)
    (M, 0x4000, "sleeper.exe", "C:\\bench\\sleeper.exe"),
    (N, 0x3000, "ntdll.dll", "C:\\Windows\\System32\\ntdll.dll"),
    (K, 0x2000, "kernel32.dll", "C:\\Windows\\System32\\KERNEL32.DLL"),
    (F, 0x2000, "fathomtest.dll", "C:\\bench\\fathomtest.dll"),
]
EXPECTED_MODS = [(M, 0x4000, "sleeper.exe", "C:\\bench\\sleeper.exe"),
                 (N, 0x3000, "ntdll.dll", "C:\\Windows\\System32\\ntdll.dll"),
                 (F, 0x2000, "fathomtest.dll", "C:\\bench\\fathomtest.dll")]
# (base, size, state, type, protect, allocation_base)
C, R, I, P = MEM_COMMIT, MEM_RESERVE, MEM_IMAGE, MEM_PRIVATE
EXPECTED_REGIONS = [
    (KUSD, 0x1000, C, P, RW, KUSD),
    (H, 0x2000, C, P, RW, H), (H + 0x2000, 0xE000, R, P, 0, H),
    (LG, 0x200000, C, P, RW, LG),
    (TB, 0x4000, C, P, RW, TB),
    (USER_PEB, 0x1000, C, P, RW, USER_PEB),
    (M, 0x2000, C, I, RX, M), (M + 0x2000, 0x2000, R, I, 0, M),
    (K, 0x2000, R, I, 0, K),
    (N, 0x3000, C, I, RX, N),
    (FV, 0x1000, C, I, RX, FV), (F, 0x2000, C, I, RX, F), (F + 0x2000, 0x1000, R, I, 0, F + 0x2000),
]


# ----------------------------- fixture -----------------------------
def pe_image(size, base, exports=(), soh=0x1000, nsec=None, ts=0x5F3E2A10, checksum=0x0001D2C3):
    """Minimal mapped PE32+ (file layout == memory layout): headers, .text (mov eax, 42; ret),
    .rdata with an export directory."""
    img = bytearray(size)
    img[0:2] = b"MZ"
    struct.pack_into("<I", img, 0x3C, 0x80)
    img[0x80:0x84] = b"PE\0\0"
    secs = [(b".text", 0x1000, 0x60000020), (b".rdata", 0x2000, 0x40000040)]
    secs = secs[:(min(2, size // PAGE - 1) if nsec is None else nsec)]
    struct.pack_into("<HHIIIHH", img, 0x84, 0x8664, len(secs), ts, 0, 0, 0xF0, 0x2022)
    opt = 0x98
    struct.pack_into("<HBBIIIII", img, opt, 0x20B, 14, 0, 0x1000, 0x1000, 0, 0x1000 if secs else 0, 0x1000)
    struct.pack_into("<QIIHHHHHHIIIIHHQQQQII", img, opt + 24, base, 0x1000, 0x200 if soh % 0x1000 else 0x1000,
                     10, 0, 0, 0, 10, 0, 0, size, soh, checksum, 3, 0x160, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    for i, (name, rva, ch) in enumerate(secs):
        struct.pack_into("<8sIIIIIIHHI", img, opt + 0xF0 + 40 * i, name, 0x1000, rva, 0x1000, rva, 0, 0, 0, 0, ch)
    if secs:
        img[0x1000:0x1006] = b"\xB8\x2A\x00\x00\x00\xC3"
    if exports and len(secs) > 1:
        n, e = len(exports), 0x2000
        funcs, names, ords = e + 40, e + 40 + 4 * n, e + 40 + 8 * n
        strs = ords + 2 * n
        dll = strs
        img[dll:dll + 10] = b"ntdll.dll\0"
        cur = dll + 10
        struct.pack_into("<IIHHIIIIIII", img, e, 0, ts, 0, 0, dll, 1, n, n, funcs, names, ords)
        for k, nm in enumerate(sorted(exports)):
            struct.pack_into("<I", img, funcs + 4 * k, 0x1000)
            struct.pack_into("<I", img, names + 4 * k, cur)
            struct.pack_into("<H", img, ords + 2 * k, k)
            img[cur:cur + len(nm) + 1] = nm.encode() + b"\0"
            cur += len(nm) + 1
        struct.pack_into("<II", img, opt + 0x70, e, cur - e)          # DataDirectory[0] = export
    return img


def ustr(text):
    raw = text.encode("utf-16-le")
    return raw + b"\0\0", len(raw), len(raw) + 2


class Fixture:
    def __init__(self, off, vad_cycle=False, vad_missing=False, ldr_cycle=False):
        self.off = off
        phys = proc_phys(off)
        phys.extend(bytearray((NP - PROC_NPAGES) * PAGE))
        self.phys = phys
        self.next = PROC_NPAGES
        self.pages = {USER_PEB: UPAGE}            # user page va -> pfn (expected bytes)
        self.cr3 = UPML4
        self._build(vad_cycle, vad_missing, ldr_cycle)

    def q(self, pa, v):
        struct.pack_into("<Q", self.phys, pa, v)

    def gq(self, pa):
        return struct.unpack_from("<Q", self.phys, pa)[0]

    def alloc(self):
        p = self.next
        self.next += 1
        assert p < LP_PFN
        return p

    def table_for(self, va, levels):
        t = self.cr3
        for shift in levels:
            idx = (va >> shift) & 0x1FF
            e = self.gq(t * PAGE + idx * 8)
            if not e & 1:
                n = self.alloc()
                e = pte(n) | 4
                self.q(t * PAGE + idx * 8, e)
            t = (e & 0x000FFFFFFFFFF000) >> 12
        return t

    def map4k(self, va, pfn=None, entry=None):
        pfn = self.alloc() if pfn is None and entry is None else pfn
        pt = self.table_for(va, (39, 30, 21))
        self.q(pt * PAGE + ((va >> 12) & 0x1FF) * 8, entry if entry is not None else pte(pfn) | 4)
        if pfn is not None and pfn != HOLE_PFN:
            self.pages[va] = pfn
        return pfn

    def w(self, va, data):
        pfn = self.pages[va & ~0xFFF]
        o = pfn * PAGE + (va & 0xFFF)
        self.phys[o:o + len(data)] = data

    def wq(self, va, v):
        self.w(va, struct.pack("<Q", v))

    def fill(self, va):
        """distinct, deterministic content for a data page"""
        self.w(va, hashlib.sha256(struct.pack("<Q", va)).digest() * (PAGE // 32))

    def _build(self, vad_cycle, vad_missing, ldr_cycle):
        # ---- user pages ----
        self.map4k(KUSD)
        self.fill(KUSD)
        self.map4k(H)
        tpfn = self.alloc()
        self.map4k(H + 0x1000, entry=(tpfn << 12) | 0x800 | 4)   # transition PTE: in RAM, not present
        self.pages[H + 0x1000] = tpfn
        self.fill(H + 0x1000)
        pd = self.table_for(LG, (39, 30))
        self.q(pd * PAGE + ((LG >> 21) & 0x1FF) * 8, pte(LP_PFN, large=True) | 4)
        for i in range(512):
            self.pages[LG + i * PAGE] = LP_PFN + i
            self.fill(LG + i * PAGE)
        for i in range(4):
            self.map4k(TB + i * PAGE)
        self.map4k(M)
        self.map4k(M + 0x1000)
        self.map4k(K, entry=pte(HOLE_PFN) | 4)                   # present PTE, frame absent from the image
        for i in range(3):
            self.map4k(N + i * PAGE)
        for i in range(3):
            self.map4k(FV + i * PAGE)
        self.fill(FV)
        self.fill(FV + 0x2000)
        # ---- PE images (only the present pages are written) ----
        self.images = {M: pe_image(0x4000, M),
                       N: pe_image(0x3000, N, exports=("KiUserExceptionDispatcher", "LdrLoadDll", "ZwClose")),
                       F: pe_image(0x2000, F, soh=0x1400, nsec=0)}
        for base, img in self.images.items():
            for o in range(0, len(img), PAGE):
                if base + o in self.pages:
                    self.w(base + o, bytes(img[o:o + PAGE]))
        # ---- PEB, PEB_LDR_DATA, LDR entries (heap page H) ----
        self.wq(USER_PEB + 0x10, M)                               # ImageBaseAddress
        self.wq(USER_PEB + self.off.peb_ldr, LDR_VA)
        self.wq(USER_PEB + 0x20, PARAMS_VA)                        # ProcessParameters (zeros)
        lo = self.off.ldr_in_load_order_links
        nodes = [H + 0x100 * i + lo for i in range(len(MODS))]
        head = LDR_VA + self.off.peb_ldr_data_in_load_order_module_list
        self.wq(head, nodes[0])
        self.wq(head + 8, nodes[-1])
        for i, (base, size, name, full) in enumerate(MODS):
            e = H + 0x100 * i
            flink = nodes[i + 1] if i + 1 < len(nodes) else (nodes[1] if ldr_cycle else head)
            self.wq(e + lo, flink)
            self.wq(e + lo + 8, nodes[i - 1] if i else head)
            self.wq(e + self.off.ldr_dll_base, base)
            self.w(e + self.off.ldr_size_of_image, struct.pack("<I", size))
            for k, (fld, text) in enumerate(((self.off.ldr_full_dll_name, full), (self.off.ldr_base_dll_name, name))):
                raw, ln, mx = ustr(text)
                buf = H + 0x800 + 0x100 * i + 0x80 * k
                self.w(buf, raw)
                if name == "fathomtest.dll" and k == 1:
                    buf = BAD_BUF                                    # unmapped Buffer
                self.w(e + fld, struct.pack("<HHIQ", ln, mx, 0, buf))
        # ---- TEB (test only, for the integration thread) ----
        self.wq(TB + 0x8, TB + 0x4000)
        self.wq(TB + 0x10, TB + 0x2000)
        self.wq(TB + 0x30, TB)
        self.wq(TB + 0x60, USER_PEB)
        self.wq(TB + 0x1478, TB + 0x2000)
        # ---- VAD tree (kernel memory, read through the process CR3) ----
        kpt = PD_LAYOUT["pt"] * PAGE
        vpfn = self.alloc()
        self.q(kpt + ((VAD_VA >> 12) & 0x1FF) * 8, pte(vpfn) | (1 << 63))
        self.q(kpt + ((VAD_HOLE_VA >> 12) & 0x1FF) * 8, pte(HOLE_PFN) | (1 << 63))

        def nva(i):
            return VAD_HOLE_VA + 0x80 if (vad_missing and i == K_INDEX) else VAD_VA + 0x80 * i

        def tree(lo_, hi_):
            if lo_ >= hi_:
                return None
            mid = (lo_ + hi_) // 2
            return (mid, tree(lo_, mid), tree(mid + 1, hi_))
        root = tree(0, len(VADS))
        self.root_va = nva(root[0])
        L = VAD_19041

        def emit(t):
            if t is None:
                return 0
            i, left, right = t
            lv, rv = emit(left), emit(right)
            if vad_cycle and right is None and left is None and i == len(VADS) - 1:
                rv = self.root_va                                   # last leaf points back to the root
            if vad_missing and i == K_INDEX:
                return nva(i)                                       # node in an absent page: not written
            start, size, flags = VADS[i]
            o = vpfn * PAGE + 0x80 * i
            self.q(o + L["left"], lv)
            self.q(o + L["right"], rv)
            s, e = start >> 12, ((start + size) >> 12) - 1
            struct.pack_into("<II", self.phys, o + L["start"], s & 0xFFFFFFFF, e & 0xFFFFFFFF)
            self.phys[o + L["start_high"]] = s >> 32
            self.phys[o + L["end_high"]] = e >> 32
            struct.pack_into("<I", self.phys, o + L["flags"], flags)
            return nva(i)
        emit(root)
        self.q((EP_PFN0 + P_INDEX) * PAGE + 0x80 + self.off.eprocess_vad_root, self.root_va)

    def expected_bytes(self, va, size):
        out = bytearray()
        for p in range(va, va + size, PAGE):
            pfn = self.pages[p]
            out += self.phys[pfn * PAGE:(pfn + 1) * PAGE]
        return bytes(out)

    def write(self, path):
        with open(path, "wb") as f:
            f.write(pagedump_bytes(1, self.phys, [(0, HOLE_PFN), (HOLE_PFN + 1, NP - HOLE_PFN - 1)]))
        return path


def mod_tuples(lst):
    return [(m.base, m.size, m.name, m.full_name) for m in lst]


def reg_tuples(lst):
    return [(r.base, r.size, r.state, r.type, r.protect, r.allocation_base) for r in lst]


def reservation_starts(regions):
    """bases that start a reservation, as Dumpulator groups MemoryInfoList entries"""
    out, prev = [], None
    for r in regions:
        if prev is None or r.allocation_base != prev:
            out.append(r.base)
        prev = r.allocation_base
    return out


def _err(fn, *a, **kw):
    try:
        fn(*a, **kw)
    except ModuleError as e:
        return str(e)
    except Exception as e:                          # noqa: BLE001 - reported as a wrong exception type
        return f"!{type(e).__name__}: {e}"
    return None


def open_fixture(tmp, name, off, **kw):
    fx = Fixture(off, **kw)
    src = open_image(fx.write(os.path.join(tmp, name)))
    proc = find_process(src, off, pid=P_PID)
    return fx, src, proc


# ----------------------------- modules -----------------------------
def check_modules(c, tmp, off):
    fx, src, proc = open_fixture(tmp, "mods.dmp", off)
    with src:
        c["mod.process_found"] = isinstance(proc, ProcessInfo) and proc.peb_va == USER_PEB and proc.dtb & ~0xFFF == UPML4 << 12
        mods = enumerate_modules(src, proc, off)
        c["mod.exact"] = mod_tuples(mods) == EXPECTED_MODS
        c["mod.result_shape"] = (isinstance(mods, ModuleList) and all(isinstance(m, ModuleInfo) for m in mods) and
                                 mods.stop == "head" and not mods.truncated and mods.ldr_va == LDR_VA)
        nt = mods.ntdll
        c["mod.ntdll_by_name"] = (nt is not None and nt.base == N and mods.find("NTDLL.DLL") is nt and
                                  mods.find("C:\\x\\ntdll.dll") is nt and mods.index(nt) == 1 and mods.find("absent.dll") is None)
        c["mod.header_mz"] = all(m.header_bytes[:2] == b"MZ" for m in mods) and nt.header_bytes == bytes(fx.images[N][:PAGE])
        fm = mods.find("fathomtest.dll")
        c["mod.header_size_of_headers"] = fm is not None and len(fm.header_bytes) == 0x2000 and len(nt.header_bytes) == PAGE
        sk = mods.skipped
        c["mod.absent_header_skipped"] = (len(sk) == 1 and sk[0]["base"] == K and sk[0]["name"] == "kernel32.dll" and
                                          "en-tête absente" in sk[0]["reason"] and mods.find("kernel32.dll") is None)
        c["mod.unmapped_buffer_fallback"] = (fm is not None and fm.base == F and
                                             any("BaseDllName illisible" in w and "fathomtest.dll" in w for w in mods.warnings))
        c["mod.unicode_string"] = (read_unicode_string(src, proc.dtb, H + off.ldr_base_dll_name) == "sleeper.exe" and
                                   read_unicode_string(src, proc.dtb, H + 0x300 + off.ldr_base_dll_name) is None and
                                   read_unicode_string(src, proc.dtb, 0x7FF000000000) is None)
        c["mod.writer_dict"] = nt.as_writer_dict() == {"name": "C:\\Windows\\System32\\ntdll.dll", "base": N, "size": 0x3000,
                                                       "header": nt.header_bytes}
        c["mod.read_header_absent"] = read_header(src, proc.dtb, K, 0x2000) is None and read_header(src, proc.dtb, M + 0x2000, 0x1000) is None
        m1 = _err(enumerate_modules, src, find_process(src, off, pid=4), off)
        c["mod.no_peb_message"] = m1 is not None and "sans PEB" in m1
        m2 = _err(enumerate_modules, src, replace(proc, peb_va=USER_PEB + 0x900), off)      # Ldr field reads 0
        c["mod.ldr_null_message"] = m2 is not None and "Ldr nul" in m2
        m3 = _err(enumerate_modules, src, replace(proc, peb_va=0x7FF000000000), off)
        c["mod.peb_unreadable_message"] = m3 is not None and "illisible" in m3 and "0x7FF000000000" in m3
        m4 = _err(enumerate_modules, src, proc, replace(off, ldr_dll_base=None))
        c["mod.missing_offset"] = m4 is not None and "offset manquant" in m4 and "DllBase" in m4


# ----------------------------- memory map -----------------------------
def check_memmap(c, tmp, off):
    fx, src, proc = open_fixture(tmp, "map.dmp", off)
    with src:
        mods = enumerate_modules(src, proc, off)
        regions, pit = build_memory_map(src, proc, off, modules=mods)
        c["map.exact_regions"] = reg_tuples(regions) == EXPECTED_REGIONS
        c["map.result_shape"] = (isinstance(regions, RegionList) and all(isinstance(r, Region) for r in regions) and
                                 isinstance(pit, PageIter) and regions.vad_stop == "done" and len(regions.vads) == len(VADS)
                                 and regions.vad_skipped == [] and not regions.vad_truncated)
        starts = set(reservation_starts(regions))
        c["map.module_bases_start_reservations"] = all(m.base in starts for m in mods) and F in starts and FV in starts
        c["map.vpn_high"] = [v["start"] for v in regions.vads] == sorted(v[0] for v in VADS) and regions.vads[-1]["end"] == FV + 0x4000
        c["map.present_pages"] = (regions.present == [(KUSD, 0x1000), (H, 0x2000), (LG, 0x200000), (TB, 0x4000),
                                                      (USER_PEB, 0x1000), (M, 0x2000), (N, 0x3000), (FV, 0x3000)] and
                                  regions.stats.get("transition_pages") == 1 and regions.stats.get("absent_frames") == 1)
        c["map.pte_only_region"] = (regions[0].source == "pte" and regions[0].base == KUSD and
                                    any("hors de tout VAD" in w for w in regions.warnings))
        got = {}
        for va, b in pit:
            got[va] = b
        joined = {}
        for r in regions:
            if r.state == MEM_COMMIT:
                joined[r.base] = b"".join(b for va, b in got.items() if r.base <= va < r.base + r.size)
        c["map.page_iter_bytes"] = (pit.ranges == [(r.base, r.size) for r in regions if r.state == MEM_COMMIT] and
                                    all(joined[b] == fx.expected_bytes(b, s) for b, s in pit.ranges) and
                                    pit.total_bytes == sum(s for _, s in pit.ranges) and pit.short_reads == 0)
        c["map.page_iter_reiterable"] = sum(len(b) for _, b in pit) == pit.total_bytes == sum(len(b) for _, b in pit)
        c["map.protect_from_vad"] = (regions.protect_source == "vad" and any("SUPPOSÉE" in w for w in regions.warnings) and
                                     vad_protection(4) == 0x04 and vad_protection(7) == 0x80 and vad_protection(1) == 0x02 and
                                     vad_protection(0x14) == 0x104 and vad_protection(0x0C) == 0x204 and vad_protection(0) == 0x01)
        dflt, _ = build_memory_map(src, proc, off, modules=mods, vad_protect=False)
        # without the flags, the type comes from the modules: the kernel32 VAD (module skipped) becomes private
        kd = next(r for r in dflt if r.base == K)
        c["map.protect_default_said"] = ([t for t in reg_tuples(dflt) if t[0] != K] == [t for t in EXPECTED_REGIONS if t[0] != K]
                                         and kd.type == MEM_PRIVATE and kd.state == MEM_RESERVE and
                                         dflt.protect_source == "défaut" and any("protection par défaut" in w for w in dflt.warnings))
        nolay, pit2 = build_memory_map(src, proc, off, modules=mods, vad_layout=None)
        starts2 = set(reservation_starts(nolay))
        c["map.no_vad_layout_pte_only"] = (nolay.vad_stop == "no-layout" and all(r.state == MEM_COMMIT for r in nolay) and
                                           all(m.base in starts2 for m in mods) and pit2.total_bytes == pit.total_bytes and
                                           next(r for r in nolay if r.base == N).type == MEM_IMAGE)
        nomods, _ = build_memory_map(src, proc, off)
        c["map.without_modules_vad_kept"] = F not in set(reservation_starts(nomods)) and FV in set(reservation_starts(nomods))
        c["map.user_page_ranges"] = user_page_ranges(src, proc.dtb) == regions.present and user_page_ranges(src, KDTB) == []
        # what minidump_writer refuses is not produced: the map + modules pass its checks (threads aside)
        image = writer_image(proc, mods, regions, pit)
        try:
            minidump_bytes(image)
            c["map.writer_accepts"] = True
        except MinidumpWriterError as e:
            c["map.writer_accepts"] = False
            c["map.writer_error:" + str(e)[:80]] = False
        bad = [dict(r) for r in image["regions"]]
        for r in bad:
            if r["base"] == F:
                r["allocation_base"] = FV           # the module base back inside the VAD reservation
        c["map.writer_refuses_uncut"] = _writer_refuses(dict(image, regions=bad))


def _writer_refuses(image):
    try:
        minidump_bytes(image)
    except MinidumpWriterError:
        return True
    return False


def test_thread():
    """synthetic thread (test only): CONTROL context, CS/SS user selectors, RIP in ntdll .text."""
    ctx = bytearray(0x4D0)
    struct.pack_into("<II", ctx, 0x30, 0x100001, 0x1F80)       # ContextFlags (AMD64 | CONTROL), MxCsr
    struct.pack_into("<H", ctx, 0x38, 0x33)
    struct.pack_into("<HI", ctx, 0x42, 0x2B, 0x202)              # SegSs, EFlags
    struct.pack_into("<Q", ctx, 0x98, TB + 0x3F00)               # Rsp
    struct.pack_into("<Q", ctx, 0xF8, N + 0x1000)                # Rip
    return {"tid": 0x1A4, "context": bytes(ctx), "teb": TB, "stack_base": TB + 0x4000}


def writer_image(proc, mods, regions, pit):
    data = {}
    for va, b in pit:
        data.setdefault(next(r.base for r in regions if r.base <= va < r.base + r.size), []).append(b)
    return {"arch": "x64", "process_id": proc.pid, "modules": [m.as_writer_dict() for m in mods],
            "threads": [test_thread()],
            "regions": [r.as_writer_dict(b"".join(data.get(r.base, []))) for r in regions]}


# ----------------------------- laziness -----------------------------
def check_lazy(c, tmp, off):
    fx, src, proc = open_fixture(tmp, "lazy.dmp", off)
    with src:
        mods = enumerate_modules(src, proc, off)
        want = hashlib.sha256()
        for b, s in [(r[0], r[1]) for r in EXPECTED_REGIONS if r[2] == MEM_COMMIT]:
            want.update(fx.expected_bytes(b, s))
        tracemalloc.start()
        try:
            regions, pit = build_memory_map(src, proc, off, modules=mods, chunk=0x10000)
            h, biggest = hashlib.sha256(), 0
            for _va, b in pit:
                h.update(b)
                biggest = max(biggest, len(b))
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        total = pit.total_bytes
        c["lazy.bytes_match"] = h.hexdigest() == want.hexdigest() and total >= 0x200000
        c["lazy.chunked"] = biggest == 0x10000
        c["lazy.peak_small"] = peak < total // 4
        # bytes read from the image: the map reads page tables / VAD nodes only, the data comes on iteration
        cs = CountingSource(src)
        _, pit2 = build_memory_map(cs, proc, off, modules=mods)
        before = cs.read
        it = iter(pit2)
        untouched = cs.read == before
        first = next(it)
        c["lazy.no_data_read_before_iteration"] = (untouched and before < total // 8 and
                                                   first[0] == KUSD and PAGE <= cs.read - before <= PAGE + 4 * 8)
        return {"lazy_peak": peak, "lazy_total": total, "lazy_map_read": before}


class CountingSource:
    """PhysicalSource wrapper counting the bytes read."""

    def __init__(self, src):
        self.src, self.read, self.meta = src, 0, getattr(src, "meta", {})

    def read_phys(self, pa, n):
        b = self.src.read_phys(pa, n)
        self.read += len(b)
        return b

    def page_present(self, pfn):
        return self.src.page_present(pfn)


# ----------------------------- guards -----------------------------
def check_guards(c, tmp, off):
    fx, src, proc = open_fixture(tmp, "ldrcyc.dmp", off, ldr_cycle=True)
    with src:
        mods = enumerate_modules(src, proc, off)
        c["guard.ldr_cycle_stops"] = mod_tuples(mods) == EXPECTED_MODS and mods.stop == "cycle"
        cap = enumerate_modules(src, proc, off, max_modules=2)
        c["guard.ldr_cap"] = mod_tuples(cap) == EXPECTED_MODS[:2] and cap.stop == "cap" and cap.truncated
    fx, src, proc = open_fixture(tmp, "vadcyc.dmp", off, vad_cycle=True)
    with src:
        mods = enumerate_modules(src, proc, off)
        regions, _ = build_memory_map(src, proc, off, modules=mods)
        c["guard.vad_cycle_stops"] = reg_tuples(regions) == EXPECTED_REGIONS and regions.vad_stop == "cycle"
        cap, _ = build_memory_map(src, proc, off, modules=mods, max_vads=3)
        c["guard.vad_cap"] = cap.vad_stop == "cap" and cap.vad_truncated and len(cap.vads) == 3
        cap1 = walk_vads(src, proc, off, max_vads=1)
        c["guard.vad_cap_one"] = len(cap1) == 1 and cap1[0]["start"] == M
    fx, src, proc = open_fixture(tmp, "vadmiss.dmp", off, vad_missing=True)
    with src:
        mods = enumerate_modules(src, proc, off)
        regions, _ = build_memory_map(src, proc, off, modules=mods)
        sk = regions.vad_skipped
        c["guard.vad_node_absent_skipped"] = (len(sk) == 1 and sk[0]["node"] == VAD_HOLE_VA + 0x80 and
                                              "absente" in sk[0]["reason"] and len(regions.vads) == len(VADS) - 1 and
                                              reg_tuples(regions) == [r for r in EXPECTED_REGIONS if r[0] != K])
        c["guard.unreadable_vadroot"] = (walk_vads(src, replace(proc, eprocess_va=0xFFFFF80000300000), off) == [])


# ----------------------------- integration -----------------------------
def check_integration(c, tmp, off):
    fx, src, proc = open_fixture(tmp, "integ.dmp", off)
    out = os.path.join(tmp, "integ-user.dmp")
    with src:
        mods = enumerate_modules(src, proc, off)
        regions, pit = build_memory_map(src, proc, off, modules=mods)
        image = writer_image(proc, mods, regions, pit)
        s1 = write_minidump(out, image)
        s2 = write_minidump(out + ".det", image)
        os.remove(out + ".det")
        c["integ.written_deterministic"] = s1["sha256"] == s2["sha256"] and s1["modules"] == 3 and s1["regions"] == len(EXPECTED_REGIONS)
    res, dp = {}, None
    try:
        from dumpulator import Dumpulator
        dp = Dumpulator(out, quiet=True)
        c["integ.dumpulator_load"] = True
        names = sorted(m.name.lower().rsplit("\\", 1)[-1] for m in dp.modules)
        c["integ.modules"] = names == ["fathomtest.dll", "ntdll.dll", "sleeper.exe"] and dp.modules["ntdll.dll"].base == N
        c["integ.memory"] = (bytes(dp.read(N, 2)) == b"MZ" and bytes(dp.read(LG + 0x123000, 64)) == fx.expected_bytes(LG + 0x123000, PAGE)[:64]
                             and bytes(dp.read(KUSD, 32)) == fx.expected_bytes(KUSD, PAGE)[:32] and dp.teb == TB and dp.peb == USER_PEB)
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
        mods = enumerate_modules(src, proc, off)
        regions, _ = build_memory_map(src, proc, off, modules=mods)
        good = mod_tuples(mods) == EXPECTED_MODS and reg_tuples(regions) == EXPECTED_REGIONS
        c["mutation.baseline_ok"] = good
        bad_base = enumerate_modules(src, proc, replace(off, ldr_dll_base=off.ldr_dll_base + 8))
        c["mutation.dll_base_offset"] = good and mod_tuples(bad_base) != EXPECTED_MODS and bad_base.ntdll is None
        bad_root, _ = build_memory_map(src, proc, replace(off, eprocess_vad_root=off.eprocess_vad_root + 8), modules=mods)
        c["mutation.vad_root_offset"] = good and reg_tuples(bad_root) != EXPECTED_REGIONS and not bad_root.vads
        orig = modules_mod.read_unicode_string

        def max_length_reader(s, dtb, va):          # wrong: reads MaximumLength bytes (includes the NUL)
            raw = read_virtual(s, dtb, va, 16)
            if len(raw) < 16:
                return None
            mx, buf = struct.unpack_from("<H", raw, 2)[0], struct.unpack_from("<Q", raw, 8)[0]
            data = read_virtual(s, dtb, buf, mx)
            return data.decode("utf-16-le", "replace") if len(data) == mx else None
        modules_mod.read_unicode_string = max_length_reader
        try:
            bad_ustr = enumerate_modules(src, proc, off)
        finally:
            modules_mod.read_unicode_string = orig
        c["mutation.unicode_string_length"] = good and mod_tuples(bad_ustr) != EXPECTED_MODS and bad_ustr.ntdll is None
        nohigh = dict(VAD_19041, start_high=None, end_high=None)
        bad_high, _ = build_memory_map(src, proc, off, modules=mods, vad_layout=nohigh)
        c["mutation.vpn_high_ignored"] = good and reg_tuples(bad_high) != EXPECTED_REGIONS


def selftest():
    c, res = {}, {}
    off = get_offsets(19041)
    with tempfile.TemporaryDirectory(prefix="memimage-modmem-") as tmp:
        for fn in (check_modules, check_memmap, check_lazy, check_guards, check_integration, check_mutations):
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
            "unverified": ["module / VAD walk on a real image",
                           "_MMVAD_SHORT layout and _MMVAD_FLAGS bits (VadType / Protection / PrivateMemory) of 19041: "
                           "public descriptions only",
                           "VAD protection = allocation protection (later VirtualProtect not reflected)",
                           "Ldr order on a real process (ntdll is found by name)"],
            **res}


if __name__ == "__main__":
    r = selftest()
    print(json.dumps(r, ensure_ascii=False))
    sys.exit(0 if r["ok"] else 1)
