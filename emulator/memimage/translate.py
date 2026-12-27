"""x64 virtual -> physical translation and DTB discovery over a PhysicalSource (anything with
read_phys(pa, n) / page_present(pfn) / meta). Pure page-table walk: no symbol, no build offset.

translate(src, dtb, va)        4-level walk -> pa or None. 1 GB / 2 MB pages; a PT entry in transition
                               (bit 11 set, prototype bit 10 clear, still in RAM) is followed; the DTB is
                               masked with 0x000FFFFFFFFFF000 (drops the PCID bits 0-11 and bit 63).
                               Ported from wineye.CrashDump.translate (not imported).
read_virtual(src, dtb, va, n)  bytes, short at the first unmapped / absent page.
discover_dtb(src)              candidates, in order: header (PAGEDU64), x64 low stub (0x1000-0xFFFFF),
                               QEMU note CR3 (ELF), PML4 self-reference scan; the first one whose PML4
                               validates is chosen. The low-stub and self-reference patterns are the ones
                               used by Volatility / MemProcFS (hypotheses, checked here on synthetic images
                               only).
"""
import struct

PAGE = 0x1000
PFN_MASK = 0x000FFFFFFFFFF000
KERNEL_HALF = 256                     # PML4 entries 256..511 map the kernel half

# low stub (PROCESSOR_START_BLOCK): first qword is a jmp with fixed fields, +0x70 a kernel address,
# +0xA0 the CR3 of the System process (page aligned, below 1 TB)
LOWSTUB_MASK, LOWSTUB_SIG = 0xFFFFFFFFFFFF00FF, 0x00000001000600E9
LOWSTUB_KADDR_MASK, LOWSTUB_KADDR = 0xFFFFF80000000003, 0xFFFFF80000000000
LOWSTUB_CR3_OFF, LOWSTUB_CR3_BAD = 0xA0, 0xFFFFFF0000000FFF
LOWSTUB_RANGE = (0x1000, 0x100000)


def _q(src, pa):
    b = src.read_phys(pa, 8)
    return struct.unpack("<Q", b)[0] if len(b) == 8 else None


def translate(src, dtb, va):
    """x64 4-level walk -> physical address, or None (not present / not in the image)."""
    va &= 0xFFFFFFFFFFFFFFFF
    e = _q(src, (dtb & PFN_MASK) + ((va >> 39) & 0x1FF) * 8)
    if e is None or not e & 1:
        return None
    e = _q(src, (e & PFN_MASK) + ((va >> 30) & 0x1FF) * 8)
    if e is None or not e & 1:
        return None
    if e & 0x80:
        return (e & 0x000FFFFFC0000000) + (va & 0x3FFFFFFF)
    e = _q(src, (e & PFN_MASK) + ((va >> 21) & 0x1FF) * 8)
    if e is None or not e & 1:
        return None
    if e & 0x80:
        return (e & 0x000FFFFFFFE00000) + (va & 0x1FFFFF)
    e = _q(src, (e & PFN_MASK) + ((va >> 12) & 0x1FF) * 8)
    if e is None:
        return None
    # present, or a transition page (still in memory: bit 11 set, prototype bit 10 clear)
    if e & 1 or (e & 0x800 and not e & 0x400):
        return (e & PFN_MASK) + (va & 0xFFF)
    return None


def read_virtual(src, dtb, va, n):
    out = bytearray()
    while n > 0:
        pa = translate(src, dtb, va)
        take = min(n, PAGE - (va & 0xFFF))
        if pa is None:
            break
        chunk = src.read_phys(pa, take)
        out += chunk
        if len(chunk) < take:
            break
        va += take
        n -= take
    return bytes(out)


def _entries(src, pfn, first=0, count=512):
    b = src.read_phys(pfn * PAGE + first * 8, count * 8)
    if len(b) != count * 8:
        return None
    return struct.unpack(f"<{count}Q", b)


def validate_dtb(src, dtb):
    """A plausible PML4: its page is in the image and at least one kernel-half entry is present
    and points to a page of the image."""
    pfn = (dtb & PFN_MASK) >> 12
    if not src.page_present(pfn):
        return False
    ents = _entries(src, pfn, KERNEL_HALF, 512 - KERNEL_HALF)
    if ents is None:
        return False
    return any(e & 1 and src.page_present((e & PFN_MASK) >> 12) for e in ents)


def scan_lowstub(src, start=LOWSTUB_RANGE[0], end=LOWSTUB_RANGE[1]):
    """CR3 values found in x64 low-stub pages between start and end (page steps)."""
    out = []
    for pa in range(start, end, PAGE):
        b = src.read_phys(pa, LOWSTUB_CR3_OFF + 8)
        if len(b) < LOWSTUB_CR3_OFF + 8:
            continue
        q0, kaddr, cr3 = (struct.unpack_from("<Q", b, o)[0] for o in (0, 0x70, LOWSTUB_CR3_OFF))
        if q0 & LOWSTUB_MASK != LOWSTUB_SIG:
            continue
        if kaddr & LOWSTUB_KADDR_MASK != LOWSTUB_KADDR:
            continue
        if cr3 & LOWSTUB_CR3_BAD or not cr3:
            continue
        out.append({"pa": pa, "dtb": cr3})
    return out


def is_pml4_selfref(src, pfn):
    """Index of a kernel-half PML4 entry pointing to its own page (present, RW, supervisor, not
    large), or None."""
    ents = _entries(src, pfn, KERNEL_HALF, 512 - KERNEL_HALF)
    if ents is None:
        return None
    me = pfn << 12
    for i, e in enumerate(ents):
        if e & 0x87 == 0x03 and e & PFN_MASK == me:
            return KERNEL_HALF + i
    return None


def scan_pml4_selfref(src, limit=1 << 32, first_only=True):
    """Pages (below limit) holding a PML4 with a self-reference entry, ascending."""
    out = []
    pfn_end = limit >> 12
    pfn = 0
    while pfn < pfn_end:
        if not src.page_present(pfn):
            pfn += 1
            continue
        idx = is_pml4_selfref(src, pfn)
        if idx is not None and validate_dtb(src, pfn << 12):
            out.append({"dtb": pfn << 12, "index": idx})
            if first_only:
                break
        pfn += 1
    return out


def discover_dtb(src, scan_limit=1 << 32):
    """{"dtb": chosen or None, "method": ..., "candidates": [{"dtb", "method", "valid"}...]}."""
    cands = []
    meta = getattr(src, "meta", {}) or {}
    if meta.get("dtb") and meta.get("dtb_source") == "header":
        cands.append(("header", meta["dtb"]))
    for hit in scan_lowstub(src):
        cands.append(("lowstub", hit["dtb"]))
    if meta.get("dtb") and meta.get("dtb_source") == "qemu-note":
        cands.append(("qemu-note", meta["dtb"]))
    chosen = None
    out = []
    for method, dtb in cands:
        ok = validate_dtb(src, dtb)
        out.append({"dtb": dtb, "method": method, "valid": ok})
        if ok and chosen is None:
            chosen = (dtb & PFN_MASK, method)
    if chosen is None:
        for hit in scan_pml4_selfref(src, scan_limit):
            out.append({"dtb": hit["dtb"], "method": "pml4-selfref", "valid": True, "index": hit["index"]})
            chosen = (hit["dtb"], "pml4-selfref")
    return {"dtb": chosen[0] if chosen else None, "method": chosen[1] if chosen else None, "candidates": out}
