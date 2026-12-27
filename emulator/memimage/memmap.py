"""User memory map of ONE Windows x64 process: regions (for MemoryInfoList) from the VAD tree, present
pages (for Memory64List) from the page tables of the process. Reads through the CR3 of the process
(ProcessInfo.dtb: the kernel half is mapped there too, the VAD nodes are read with it). No thread here.

Region                        base, size, state, type, protect, allocation_base, allocation_protect,
                              source ("vad" / "pte") - the MEM_* / PAGE_* values of minidump_writer.
                              as_writer_dict(data=b"") -> a region entry of minidump_writer.
user_page_ranges(src, dtb)    [(va, size)] coalesced: user half (PML4 0..255), 4 KB / 2 MB / 1 GB pages,
                              PTE present or in transition (bit 11, not prototype), whose physical page
                              is IN the image (page_present); tables read one page at a time.
walk_vads(src, proc, offsets, vad_layout=VAD_19041, max_vads=65536)
                              VAD tree from EPROCESS.VadRoot (_RTL_AVL_TREE: root pointer), nodes
                              _MMVAD_SHORT (_RTL_BALANCED_NODE Left @0 / Right @8, StartingVpn /
                              EndingVpn ULONG + StartingVpnHigh / EndingVpnHigh UCHAR when the layout has
                              them). Guards: visited set + max_vads cap, non-kernel / unaligned child
                              ignored, a node whose page is absent is skipped and recorded.
build_memory_map(src, proc, offsets, modules=None, vad_layout=VAD_19041, vad_protect=True,
                 max_vads=65536, chunk=0x40000) -> (regions, page_iter)
                              each VAD -> MEM_COMMIT pieces where pages are present (they carry bytes) and
                              MEM_RESERVE pieces elsewhere (not present: paged out, never touched, or
                              absent from the image - unknown, NOT read as zeros), allocation base = VAD
                              start; present pages outside every VAD (e.g. KUSER_SHARED_DATA 0x7FFE0000)
                              -> MEM_COMMIT regions of their own (source "pte"). Every module.base starts a
                              reservation (the region is cut at the base, and at the module end when the
                              base was inside a reservation), as minidump_writer / Dumpulator require.
                              regions: a RegionList (list of Region) with .vads, .vad_stop, .vad_skipped,
                              .vad_truncated, .present (page ranges), .warnings, .protect_source.
                              page_iter: a PageIter, LAZY and re-iterable: iter() yields (va, bytes) chunks
                              (<= chunk bytes, contiguous inside a committed region) read on demand through
                              translate(); nothing is loaded up front. .ranges, .total_bytes, .short_reads.

PROTECTION: Protect / AllocationProtect come from _MMVAD_FLAGS.Protection (bits 7-11, MmProtectToValue)
with the 19041 layout below, which is a HYPOTHESIS (public descriptions, not checked on a real image;
wineye left it at 0). vad_protect=False, a layout without flags, or an unreadable flags field -> default
PAGE_EXECUTE_WRITECOPY for image regions, PAGE_READWRITE otherwise (.protect_source says which). The VAD
protection is the one given at allocation time: a later VirtualProtect only shows in the PTEs (not used).
"""
import struct
from dataclasses import dataclass, asdict

from .minidump_writer import (MEM_COMMIT, MEM_RESERVE, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE, PAGE_NOACCESS,
                              PAGE_READWRITE, PAGE_EXECUTE_WRITECOPY)
from .translate import read_virtual, PFN_MASK

PAGE = 0x1000
USER_MAX = 0x0000800000000000
KERNEL_MIN = 0xFFFF800000000000
MAX_VADS = 65536
CHUNK = 0x40000

# _MMVAD_SHORT, Windows 10 19041-19043 x64 (offsets inside the node; flags = u.VadFlags, a ULONG):
# HYPOTHESIS cross-checked with public layouts only, NOT validated on a real image.
VAD_19041 = {"left": 0x0, "right": 0x8, "start": 0x18, "end": 0x1C, "start_high": 0x20, "end_high": 0x21,
             "flags": 0x30, "type_shift": 4, "type_bits": 3, "protect_shift": 7, "protect_bits": 5,
             "private_bit": 20}
VAD_IMAGE_MAP = 2                     # _MI_VAD_TYPE.VadImageMap
_PROTECT_BASE = (PAGE_NOACCESS, 0x02, 0x10, 0x20, PAGE_READWRITE, 0x08, 0x40, PAGE_EXECUTE_WRITECOPY)
_PROTECT_MOD = (0, 0x200, 0x100, 0x400)          # NOCACHE, GUARD, WRITECOMBINE (index bits 3-4)
VAD_PROTECT_NOTE = ("protection VAD : disposition _MMVAD_FLAGS 19041 SUPPOSÉE (VadType bits 4-6, Protection "
                    "bits 7-11, PrivateMemory bit 20), non validée sur vraie image")
DEFAULT_PROTECT_NOTE = ("protection par défaut (PAGE_EXECUTE_WRITECOPY pour une image, PAGE_READWRITE sinon) : "
                        "pas de protection VAD fiable")


def vad_protection(index):
    """PAGE_* value of a 5-bit MM protection index (MmProtectToValue)."""
    base = _PROTECT_BASE[index & 7]
    return base if base == PAGE_NOACCESS else base | _PROTECT_MOD[(index >> 3) & 3]


def default_protect(mtype):
    return PAGE_EXECUTE_WRITECOPY if mtype == MEM_IMAGE else PAGE_READWRITE


@dataclass
class Region:
    base: int
    size: int
    state: int
    type: int
    protect: int
    allocation_base: int = None
    allocation_protect: int = None
    source: str = "vad"

    def as_dict(self):
        return asdict(self)

    def as_writer_dict(self, data=b""):
        d = {"base": self.base, "size": self.size, "state": self.state, "type": self.type, "protect": self.protect,
             "allocation_base": self.allocation_base if self.allocation_base is not None else self.base,
             "allocation_protect": self.allocation_protect}
        if data:
            d["data"] = bytes(data)
        return d


class RegionList(list):
    def __init__(self, *a):
        super().__init__(*a)
        self.vads = []
        self.vad_stop = None
        self.vad_skipped = []
        self.vad_truncated = False
        self.present = []
        self.stats = {}
        self.warnings = []
        self.protect_source = None


class PageIter:
    """Lazy, re-iterable (va, bytes) source of the committed regions: one read per chunk, on demand."""

    def __init__(self, src, dtb, ranges, chunk=CHUNK):
        self.src, self.dtb, self.chunk = src, dtb, max(PAGE, chunk & ~(PAGE - 1))
        self.ranges = list(ranges)
        self.total_bytes = sum(s for _, s in self.ranges)
        self.short_reads = 0

    def __iter__(self):
        for base, size in self.ranges:
            va, end = base, base + size
            while va < end:
                n = min(self.chunk, end - va)
                b = read_virtual(self.src, self.dtb, va, n)
                if len(b) < n:                     # page vanished between the walk and the read: zeros
                    self.short_reads += 1
                    b = b + b"\0" * (n - len(b))
                yield va, b
                va += n

    def __len__(self):
        return len(self.ranges)


# ------------------------------------------------------------------ page tables
def _table(src, entry):
    raw = src.read_phys(entry & PFN_MASK, PAGE)
    return struct.unpack("<512Q", raw) if len(raw) == PAGE else None


def user_page_ranges(src, dtb, stats=None):
    """Present (or in transition) user pages of the address space dtb: [(va, size)] coalesced."""
    ranges = []
    st = stats if stats is not None else {}
    st.setdefault("absent_tables", 0)
    st.setdefault("transition_pages", 0)
    st.setdefault("absent_frames", 0)

    def add(va, size):
        if ranges and ranges[-1][0] + ranges[-1][1] == va:
            ranges[-1][1] += size
        else:
            ranges.append([va, size])

    def add_large(va, pa, size):
        for off in range(0, size, PAGE):
            if src.page_present((pa + off) >> 12):
                add(va + off, PAGE)
            else:
                st["absent_frames"] += 1

    pml4 = _table(src, dtb)
    if pml4 is None:
        return []
    for i4 in range(256):
        e4 = pml4[i4]
        if not e4 & 1:
            continue
        pdpt = _table(src, e4)
        if pdpt is None:
            st["absent_tables"] += 1
            continue
        for i3, e3 in enumerate(pdpt):
            if not e3 & 1:
                continue
            va3 = (i4 << 39) | (i3 << 30)
            if e3 & 0x80:
                add_large(va3, e3 & 0x000FFFFFC0000000, 1 << 30)
                continue
            pd = _table(src, e3)
            if pd is None:
                st["absent_tables"] += 1
                continue
            for i2, e2 in enumerate(pd):
                if not e2 & 1:
                    continue
                va2 = va3 | (i2 << 21)
                if e2 & 0x80:
                    add_large(va2, e2 & 0x000FFFFFFFE00000, 1 << 21)
                    continue
                pt = _table(src, e2)
                if pt is None:
                    st["absent_tables"] += 1
                    continue
                for i1, e1 in enumerate(pt):
                    if e1 & 1 or (e1 & 0x800 and not e1 & 0x400):
                        if src.page_present((e1 & PFN_MASK) >> 12):
                            add(va2 | (i1 << 12), PAGE)
                            if not e1 & 1:
                                st["transition_pages"] += 1
                        else:
                            st["absent_frames"] += 1
    return [(a, s) for a, s in ranges]


# ------------------------------------------------------------------ VAD tree
def _qk(src, dtb, va, n):
    b = read_virtual(src, dtb, va, n)
    return b if len(b) == n else None


def walk_vads(src, proc, offsets, vad_layout=VAD_19041, max_vads=MAX_VADS, out=None):
    """[{start, end (exclusive), node, flags}] sorted by start; walk state in out (a RegionList) if given."""
    offsets.require("eprocess_vad_root")
    L = vad_layout
    res = out if out is not None else RegionList()
    dtb = proc.dtb
    root_raw = _qk(src, dtb, proc.eprocess_va + offsets.eprocess_vad_root, 8)
    if root_raw is None:
        res.vad_stop = "broken"
        res.vad_skipped.append({"node": None, "reason": f"EPROCESS.VadRoot illisible (0x{proc.eprocess_va + offsets.eprocess_vad_root:X})"})
        return []
    root = struct.unpack("<Q", root_raw)[0]
    vads, stack, seen = [], [root] if root else [], set()
    res.vad_stop = "done"
    span = max(L["start"], L["end"], L.get("start_high") or 0, L.get("end_high") or 0,
               (L["flags"] + 3) if L.get("flags") is not None else 0, L["left"] + 7, L["right"] + 7) + 1
    while stack:
        node = stack.pop()
        if node in seen:
            res.vad_stop = "cycle"
            continue
        if node < KERNEL_MIN or node & 7:
            res.vad_skipped.append({"node": node, "reason": f"pointeur de nœud invalide 0x{node:X}"})
            continue
        if len(seen) >= max_vads:
            res.vad_stop, res.vad_truncated = "cap", True
            break
        seen.add(node)
        raw = _qk(src, dtb, node, span)
        if raw is None:
            res.vad_skipped.append({"node": node, "reason": "page du nœud absente ou non mappée"})
            continue
        left, right = struct.unpack_from("<Q", raw, L["left"])[0], struct.unpack_from("<Q", raw, L["right"])[0]
        s = struct.unpack_from("<I", raw, L["start"])[0]
        e = struct.unpack_from("<I", raw, L["end"])[0]
        if L.get("start_high") is not None:
            s |= raw[L["start_high"]] << 32
        if L.get("end_high") is not None:
            e |= raw[L["end_high"]] << 32
        flags = struct.unpack_from("<I", raw, L["flags"])[0] if L.get("flags") is not None else None
        start, end = s << 12, (e + 1) << 12
        if end <= start or end > USER_MAX:
            res.vad_skipped.append({"node": node, "reason": f"VPN incohérents 0x{s:X}-0x{e:X}"})
        else:
            vads.append({"start": start, "end": end, "node": node, "flags": flags})
        for child in (right, left):
            if child:
                stack.append(child)
    vads.sort(key=lambda v: v["start"])
    kept = []
    for v in vads:                                   # a corrupted tree may give overlapping nodes
        if kept and v["start"] < kept[-1]["end"]:
            res.vad_skipped.append({"node": v["node"], "reason": f"VAD 0x{v['start']:X} chevauche le précédent"})
            continue
        kept.append(v)
    return kept


def _vad_kind(v, L, use_flags, modules):
    """(type, protect, from_flags) of a VAD."""
    if use_flags and v["flags"] is not None:
        f = v["flags"]
        vtype = (f >> L["type_shift"]) & ((1 << L["type_bits"]) - 1)
        prot = (f >> L["protect_shift"]) & ((1 << L["protect_bits"]) - 1)
        mtype = MEM_PRIVATE if f >> L["private_bit"] & 1 else (MEM_IMAGE if vtype == VAD_IMAGE_MAP else MEM_MAPPED)
        return mtype, vad_protection(prot), True
    mtype = MEM_IMAGE if any(v["start"] <= m.base < v["end"] for m in modules) else MEM_PRIVATE
    return mtype, default_protect(mtype), False


# ------------------------------------------------------------------ map
def _pieces(start, end, present, k0=0):
    """[(base, size, is_present)] of [start, end) against the sorted present ranges; and the next index."""
    out, cur, k = [], start, k0
    while k < len(present) and present[k][0] + present[k][1] <= start:
        k += 1
    j = k
    while j < len(present) and present[j][0] < end:
        a, s = present[j]
        a0, a1 = max(a, start), min(a + s, end)
        if a0 > cur:
            out.append((cur, a0 - cur, False))
        out.append((a0, a1 - a0, True))
        cur = a1
        j += 1
    if cur < end:
        out.append((cur, end - cur, False))
    return out, k


def build_memory_map(src, proc, offsets, modules=None, vad_layout=VAD_19041, vad_protect=True,
                     max_vads=MAX_VADS, chunk=CHUNK):
    """(RegionList, PageIter) of the process proc, see the module docstring."""
    modules = list(modules or [])
    out = RegionList()
    stats = {}
    present = user_page_ranges(src, proc.dtb, stats)
    out.present = present
    out.stats = stats
    vads = []
    if vad_layout is None:
        out.vad_stop = "no-layout"
        out.warnings.append("disposition _MMVAD inconnue pour ce build : carte tirée des seules tables de pages")
    else:
        vads = walk_vads(src, proc, offsets, vad_layout, max_vads, out)
    out.vads = vads
    use_flags = bool(vad_protect and vad_layout and vad_layout.get("flags") is not None)
    from_flags = []
    regions = []
    k = 0
    for v in vads:
        mtype, prot, ff = _vad_kind(v, vad_layout, use_flags, modules)
        from_flags.append(ff)
        pcs, k = _pieces(v["start"], v["end"], present, k)
        for base, size, is_p in pcs:
            regions.append(Region(base, size, MEM_COMMIT if is_p else MEM_RESERVE, mtype, prot if is_p else 0,
                                  v["start"], prot, "vad"))
    # present pages outside every VAD: committed regions of their own
    covered = [(v["start"], v["end"]) for v in vads]
    ci = 0
    for a, s in present:
        cur, end = a, a + s
        while cur < end:
            while ci < len(covered) and covered[ci][1] <= cur:
                ci += 1
            if ci < len(covered) and covered[ci][0] <= cur:
                cur = min(end, covered[ci][1])
                continue
            stop = min(end, covered[ci][0]) if ci < len(covered) else end
            in_mod = any(m.base <= cur < m.base + m.size for m in modules)
            mtype = MEM_IMAGE if in_mod else MEM_PRIVATE
            regions.append(Region(cur, stop - cur, MEM_COMMIT, mtype, default_protect(mtype), cur,
                                  default_protect(mtype), "pte"))
            cur = stop
    regions.sort(key=lambda r: r.base)
    regions = _cut_at_modules(regions, modules, out.warnings)
    out.extend(regions)
    if any(from_flags):
        out.protect_source = "vad" if all(from_flags) else "vad+défaut"
        out.warnings.append(VAD_PROTECT_NOTE)
    else:
        out.protect_source = "défaut"
    if not all(from_flags) or not from_flags:
        out.warnings.append(DEFAULT_PROTECT_NOTE)
    if any(r.source == "pte" for r in out) and vads:
        out.warnings.append("pages présentes hors de tout VAD (ex. KUSER_SHARED_DATA) : régions MEM_COMMIT à part, "
                            "protection par défaut")
    committed = [(r.base, r.size) for r in out if r.state == MEM_COMMIT]
    return out, PageIter(src, proc.dtb, committed, chunk)


def _cut_at_modules(regions, modules, warnings):
    """Cut the regions so that every module base (and, when the base was inside a reservation, the module
    end) starts a reservation; recompute the allocation bases."""
    if not modules:
        return regions
    starts = {}
    cuts = set()
    for m in modules:
        r = next((r for r in regions if r.base <= m.base < r.base + r.size), None)
        if r is None:
            warnings.append(f"module {m.name} : base 0x{m.base:X} hors de la carte (ni VAD ni page présente)")
            continue
        if r.state != MEM_COMMIT:
            warnings.append(f"module {m.name} : base 0x{m.base:X} sans page présente (en-tête absent)")
        if r.allocation_base == m.base and r.base == m.base:
            continue
        cuts.add(m.base)
        end = (m.base + m.size + PAGE - 1) & ~(PAGE - 1)
        cuts.add(end)
        starts[m.base] = m
    if not cuts:
        return regions
    out = []
    for r in regions:
        pts = sorted(c for c in cuts if r.base < c < r.base + r.size)
        cur = r.base
        for c in pts + [r.base + r.size]:
            out.append(Region(cur, c - cur, r.state, r.type, r.protect, r.allocation_base, r.allocation_protect,
                              r.source))
            cur = c
    # reservations: a new one starts at an original reservation start or at a cut point
    res_base, prev_orig, prev_end = None, None, None
    for r in out:
        orig = r.allocation_base
        if res_base is None or orig != prev_orig or r.base in cuts or r.base != prev_end:
            res_base = r.base
        prev_orig, prev_end = orig, r.base + r.size
        r.allocation_base = res_base
    return out
