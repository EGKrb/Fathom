"""Validation of memimage/phys_source.py + translate.py on SYNTHETIC images (no real image, no admin).

  python -I physcheck.py                       self-test: builds the fixtures in a temporary
                                               directory, removes them, prints one JSON line
                                               (ok, checks, groups); exit 0 if every check passes.
  python -I physcheck.py --image <file> [--format pagedu64|raw|elf] [--va 0x...]
                                               reads a real image: format, meta, has_user_pages,
                                               DTB candidates, and the translation of --va (to check
                                               on a real dump what the fixtures cannot: QEMU note
                                               layout, low-stub / self-reference patterns).

Fixtures: hand-built x64 page tables (PML4 -> PDPT -> PD -> PT, a 4 KB page, a 2 MB page, a 1 GB
page, a transition PTE, a prototype PTE, a PML4 self-reference), as in hvkdfusion/tests/test_debugger.py,
written as PAGEDU64 types 1 / 2 / 5 / 8 / 9 (with a hole between two runs), padded raw (low stub, or
self-reference only) and ELF64 core (two PT_LOAD + a QEMU note in the documented layout).
"""
import json
import os
import struct
import sys
import tempfile
import tracemalloc

EMU_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if EMU_DIR not in sys.path:
    sys.path.insert(0, EMU_DIR)

from memimage.phys_source import (open_image, ImageError, PageDumpSource, RawSource, ElfCoreSource,  # noqa: E402
                                  NO_USER_PAGES_MSG)
from memimage.translate import (translate, read_virtual, discover_dtb, scan_lowstub,  # noqa: E402
                                scan_pml4_selfref, LOWSTUB_SIG)

PAGE = 0x1000
VA = 0xFFFFF80000123000              # PML4 0x1F0, PDPT 0, PD 0, PT 0x123
VA2M = 0xFFFFF80000400000            # PD 2: 2 MB page -> pfn 0 (reads page 6 at +0x6000)
VA1G = 0xFFFFF80040000000            # PDPT 1: 1 GB page -> pfn 0 (reads page 8 at +0x8000)
SELFREF = 0x1ED
M4K, M2M, M1G, MTR, MRUN2 = b"memimage-4k-page", b"LARGEPG!", b"GIGAPAGE", b"TRANSITN", b"RUN2PAGE"
CTX_RIP = 0xFFFFF80000123456
PS_LML, PS_APH, KDBG = 0xFFFFF80000001000, 0xFFFFF80000002000, 0xFFFFF80000003000
BUILD = 19041


def pte(pfn, large=False):
    return (pfn << 12) | 0x63 | (0x80 if large else 0)


def build_phys(npages, L):
    """Physical memory (bytearray) with the page tables of layout L (dict of pfns)."""
    phys = bytearray(npages * PAGE)

    def setq(pfn, idx, val):
        struct.pack_into("<Q", phys, pfn * PAGE + idx * 8, val)

    pt = (VA >> 12) & 0x1FF
    setq(L["pml4"], (VA >> 39) & 0x1FF, pte(L["pdpt"]))
    setq(L["pml4"], SELFREF, (L["pml4"] << 12) | 0x63)            # present, RW, supervisor, A, D
    setq(L["pdpt"], (VA >> 30) & 0x1FF, pte(L["pd"]))
    setq(L["pdpt"], (VA1G >> 30) & 0x1FF, pte(0, large=True))
    setq(L["pd"], (VA >> 21) & 0x1FF, pte(L["pt"]))
    setq(L["pd"], (VA2M >> 21) & 0x1FF, pte(0, large=True))
    setq(L["pt"], pt, pte(L["data"]) | (1 << 63))                  # NX bit must be masked
    setq(L["pt"], pt + 2, (L["trans"] << 12) | 0x800)              # transition: in RAM, not present
    setq(L["pt"], pt + 3, (L["trans"] << 12) | 0xC00)              # prototype PTE: not followed
    setq(L["pt"], pt + 4, pte(L["data2"]))
    setq(L["pt"], pt + 5, pte(L["hole"]))                          # pfn absent from the image
    phys[L["data"] * PAGE + 0x10:L["data"] * PAGE + 0x20] = M4K
    phys[6 * PAGE:6 * PAGE + 8] = M2M
    phys[8 * PAGE:8 * PAGE + 8] = M1G
    phys[L["trans"] * PAGE + 8:L["trans"] * PAGE + 16] = MTR
    if L["data2"] < npages:
        phys[L["data2"] * PAGE:L["data2"] * PAGE + 8] = MRUN2
    return phys


def translation_checks(c, pre, src, dtb, L, hole_readable=False):
    """The same translation checks on any source."""
    d = L["data"] * PAGE
    c[f"{pre}.translate_4k"] = translate(src, dtb, VA + 0x10) == d + 0x10
    c[f"{pre}.read_virtual_4k"] = read_virtual(src, dtb, VA + 0x10, 16) == M4K
    c[f"{pre}.page_2m"] = translate(src, dtb, VA2M + 0x6000) == 0x6000 and read_virtual(src, dtb, VA2M + 0x6000, 8) == M2M
    c[f"{pre}.page_1g"] = translate(src, dtb, VA1G + 0x8000) == 0x8000 and read_virtual(src, dtb, VA1G + 0x8000, 8) == M1G
    c[f"{pre}.transition_pte"] = (translate(src, dtb, VA + 0x2008) == L["trans"] * PAGE + 8 and
                                  read_virtual(src, dtb, VA + 0x2008, 8) == MTR)
    c[f"{pre}.prototype_pte_none"] = translate(src, dtb, VA + 0x3000) is None
    c[f"{pre}.unmapped_none"] = translate(src, dtb, VA + 0x1000) is None and translate(src, dtb, 0x7FF600000000) is None
    c[f"{pre}.pcid_masked"] = translate(src, dtb | 0x123 | (1 << 63), VA + 0x10) == d + 0x10
    c[f"{pre}.second_block"] = read_virtual(src, dtb, VA + 0x4000, 8) == MRUN2
    if not hole_readable:
        c[f"{pre}.hole_short_read"] = (translate(src, dtb, VA + 0x5000) == L["hole"] * PAGE and
                                       read_virtual(src, dtb, VA + 0x5000, 8) == b"" and
                                       read_virtual(src, dtb, VA + 0x4FF8, 16) == b"\0" * 8)


# ----------------------------- PAGEDU64 -----------------------------
PD_LAYOUT = {"pml4": 1, "pdpt": 2, "pd": 3, "pt": 4, "data": 5, "trans": 7, "data2": 33, "hole": 20}
PD_NPAGES = 40


def pagedump_bytes(dump_type, phys, runs):
    """PAGEDU64 file: header + the pages of runs [(first pfn, count)] in the layout of dump_type."""
    hdr = bytearray(0x2000)
    hdr[0:8] = b"PAGEDU64"
    struct.pack_into("<IIQQQQIII", hdr, 0x8, 15, BUILD, PD_LAYOUT["pml4"] << 12, 0xFFFFFA8000000000,
                     PS_LML, PS_APH, 0x8664, 2, 0xE2)
    struct.pack_into("<Q", hdr, 0x80, KDBG)
    struct.pack_into("<Q", hdr, 0x348 + 0xF8, CTX_RIP)           # CONTEXT.Rip
    struct.pack_into("<I", hdr, 0xF98, dump_type)
    data = b"".join(bytes(phys[p * PAGE:(p + n) * PAGE]) for p, n in runs)
    npages = sum(n for _, n in runs)
    if dump_type == 1:
        struct.pack_into("<IIQ", hdr, 0x88, len(runs), 0, npages)
        for i, (p, n) in enumerate(runs):
            struct.pack_into("<QQ", hdr, 0x98 + 16 * i, p, n)
        return bytes(hdr) + data
    if dump_type in (2, 5, 6):
        bits = max(p + n for p, n in runs)
        bitmap = bytearray((bits + 7) // 8)
        for p, n in runs:
            for i in range(p, p + n):
                bitmap[i // 8] |= 1 << (i % 8)
        first = (0x2038 + len(bitmap) + PAGE - 1) & ~(PAGE - 1)
        sub = bytearray(first - 0x2000)
        sub[0:8] = (b"FDMP" if dump_type == 5 else b"SDMP") + b"DUMP"
        struct.pack_into("<QQQ", sub, 0x20, first, npages, bits)
        sub[0x38:0x38 + len(bitmap)] = bitmap
        return bytes(hdr) + bytes(sub) + data
    if dump_type in (8, 9, 10):
        table = b"".join(struct.pack("<QQ", p, n) for p, n in runs)
        first = (0x2030 + len(table) + PAGE - 1) & ~(PAGE - 1)
        sub = bytearray(first - 0x2000)
        struct.pack_into("<I4s", sub, 0, 0x40, b"RDMP")
        struct.pack_into("<QQ", sub, 0x10, len(table), first)
        struct.pack_into("<Q", sub, 0x28, npages)
        sub[0x30:0x30 + len(table)] = table
        return bytes(hdr) + bytes(sub) + data
    raise ValueError(dump_type)


def check_pagedumps(c, tmp):
    phys = build_phys(PD_NPAGES, PD_LAYOUT)
    L = PD_LAYOUT
    # RDMP stops at a run whose pfn is 0 (as wineye): its runs start at pfn 1
    cases = {1: [(0, 16), (32, 4)], 2: [(0, 16), (32, 4)], 5: [(0, 16), (32, 4)], 8: [(1, 15), (32, 4)],
             9: [(1, 15), (32, 4)]}
    expect_user = {1: True, 2: False, 5: True, 8: False, 9: True}
    for t, runs in cases.items():
        pre = f"pagedu64.t{t}"
        path = os.path.join(tmp, f"t{t}.dmp")
        with open(path, "wb") as f:
            f.write(pagedump_bytes(t, phys, runs))
        with open_image(path) as src:
            m = src.meta
            c[f"{pre}.detected"] = isinstance(src, PageDumpSource) and m["format"] == "pagedu64" and m["dump_type"] == t
            c[f"{pre}.header"] = (m["dtb"] == L["pml4"] << 12 and m["ps_loaded_module_list"] == PS_LML and
                                  m["ps_active_process_head"] == PS_APH and m["kd_debugger_data_block"] == KDBG and
                                  m["build"] == BUILD and struct.unpack_from("<Q", m["context"], 0xF8)[0] == CTX_RIP and
                                  len(m["context"]) == 0x4D0)
            c[f"{pre}.has_user_pages"] = (src.has_user_pages is expect_user[t] and m["has_user_pages"] is expect_user[t] and
                                          (m.get("user_pages_reason") == NO_USER_PAGES_MSG) == (not expect_user[t]))
            c[f"{pre}.read_phys"] = src.read_phys(L["data"] * PAGE + 0x10, 16) == M4K
            c[f"{pre}.page_present"] = (src.page_present(5) and src.page_present(33) and not src.page_present(20) and
                                        not src.page_present(36) and src.page_present(0) == (runs[0][0] == 0))
            c[f"{pre}.short_read_hole"] = (src.read_phys(20 * PAGE, 8) == b"" and len(src.read_phys(16 * PAGE - 4, 8)) == 4 and
                                           src.read_phys(36 * PAGE, 8) == b"")
            dd = discover_dtb(src)
            c[f"{pre}.dtb_header"] = dd["method"] == "header" and dd["dtb"] == L["pml4"] << 12
            translation_checks(c, pre, src, m["dtb"], L)


# ----------------------------- raw -----------------------------
RAW_LAYOUT = {"pml4": 0x20, "pdpt": 0x21, "pd": 0x22, "pt": 0x23, "data": 0x24, "trans": 0x25, "data2": 0x26,
              "hole": 0x80}                                    # 0x80: past the end of the 0x40-page file
RAW_NPAGES = 0x40


def put_lowstub(phys, pa, cr3, kaddr=0xFFFFF80000123000, sig=LOWSTUB_SIG | 0x5000):
    struct.pack_into("<Q", phys, pa, sig)
    struct.pack_into("<Q", phys, pa + 0x70, kaddr)
    struct.pack_into("<Q", phys, pa + 0xA0, cr3)


def put_decoys(phys):
    """Pages that look like a PML4 / low stub but must be rejected."""
    # pfn 0x10: self-reference with the User bit, plus a present kernel entry
    struct.pack_into("<Q", phys, 0x10 * PAGE + SELFREF * 8, (0x10 << 12) | 0x67)
    struct.pack_into("<Q", phys, 0x10 * PAGE + 0x1F0 * 8, pte(0x21))
    # pfn 0x11: self-reference marked large
    struct.pack_into("<Q", phys, 0x11 * PAGE + SELFREF * 8, (0x11 << 12) | 0xE3)
    struct.pack_into("<Q", phys, 0x11 * PAGE + 0x1F0 * 8, pte(0x21))


def check_raw(c, tmp):
    L = RAW_LAYOUT
    # (a) low stub at 0x1000 (+ a decoy stub at 0x2000 whose CR3 has low bits set, one at 0x3000 with a bad kaddr)
    phys = build_phys(RAW_NPAGES, L)
    put_decoys(phys)
    put_lowstub(phys, 0x1000, L["pml4"] << 12)
    put_lowstub(phys, 0x2000, (L["pml4"] << 12) | 0x5)
    put_lowstub(phys, 0x3000, L["pml4"] << 12, kaddr=0x00007FF600000000)
    path = os.path.join(tmp, "lowstub.raw")
    with open(path, "wb") as f:
        f.write(phys)
    with open_image(path) as src:
        c["raw.detected"] = isinstance(src, RawSource) and src.meta["dtb"] is None and src.has_user_pages is True
        c["raw.read_phys"] = src.read_phys(L["data"] * PAGE + 0x10, 16) == M4K
        c["raw.zero_hole_reads_zero"] = src.read_phys(0x30000, 16) == b"\0" * 16
        c["raw.past_end_short"] = (src.read_phys(RAW_NPAGES * PAGE, 8) == b"" and len(src.read_phys(RAW_NPAGES * PAGE - 4, 8)) == 4 and
                                   src.page_present(RAW_NPAGES - 1) and not src.page_present(RAW_NPAGES))
        hits = scan_lowstub(src)
        c["raw.lowstub_scan"] = [(h["pa"], h["dtb"]) for h in hits] == [(0x1000, L["pml4"] << 12)]
        dd = discover_dtb(src)
        c["raw.dtb_lowstub"] = dd["method"] == "lowstub" and dd["dtb"] == L["pml4"] << 12
        translation_checks(c, "raw.lowstub", src, dd["dtb"] or 0, L)
    # (b) no low stub: PML4 self-reference scan, decoys before the real PML4
    phys = build_phys(RAW_NPAGES, L)
    put_decoys(phys)
    path = os.path.join(tmp, "selfref.raw")
    with open(path, "wb") as f:
        f.write(phys)
    with open_image(path) as src:
        c["raw.selfref.no_lowstub"] = scan_lowstub(src) == []
        hits = scan_pml4_selfref(src, first_only=False)
        c["raw.selfref.scan"] = [(h["dtb"], h["index"]) for h in hits] == [(L["pml4"] << 12, SELFREF)]
        dd = discover_dtb(src)
        c["raw.selfref.discover"] = dd["method"] == "pml4-selfref" and dd["dtb"] == L["pml4"] << 12
        translation_checks(c, "raw.selfref", src, dd["dtb"] or 0, L)
    # (c) nothing to find
    path = os.path.join(tmp, "empty.raw")
    with open(path, "wb") as f:
        f.write(bytes(RAW_NPAGES * PAGE))
    with open_image(path) as src:
        dd = discover_dtb(src)
        c["raw.empty_no_dtb"] = dd["dtb"] is None and dd["method"] is None
    # (d) lazy: a 16 MB raw is mmap-ed, not copied (Python allocations stay small while reading)
    path = os.path.join(tmp, "big.raw")
    with open(path, "wb") as f:
        f.truncate(16 << 20)
    tracemalloc.start()
    with open_image(path) as src:
        _ = [src.read_phys(pa, 64) for pa in range(0, 16 << 20, 1 << 20)]
        _ = src.page_present((16 << 20) // PAGE - 1)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    c["raw.lazy_mmap"] = peak < (1 << 20)
    return peak


# ----------------------------- ELF core -----------------------------
ELF_LAYOUT = dict(RAW_LAYOUT, data2=0x100, hole=0x40)       # data2 in the 2nd PT_LOAD, 0x30000.. is a hole
ELF_NPAGES = 0x102
IDT_BASE, KGS_BASE = 0xFFFFF80000456000, 0xFFFFF80000789000


def qemu_note_desc(cr3, version=1, size=0x1B8):
    """QEMUCPUState v1 with literal offsets (written independently of the parser's table; still the
    documented layout as understood here, not checked against a real QEMU dump)."""
    d = bytearray(0x1B8)
    struct.pack_into("<II", d, 0, version, size)
    struct.pack_into("<Q", d, 0x88, CTX_RIP)        # rip (after version, size, 16 GPRs)
    struct.pack_into("<Q", d, 0x180, IDT_BASE)      # idt.base (10th QEMUCPUSegment of 24 bytes, +16)
    struct.pack_into("<Q", d, 0x1A0, cr3)           # cr[3]
    struct.pack_into("<Q", d, 0x1B0, KGS_BASE)      # kernel_gs_base
    return bytes(d)


def note(name, ntype, desc):
    nm = name + b"\0"
    pad = lambda b: b + b"\0" * (-len(b) % 4)  # noqa: E731
    return struct.pack("<III", len(nm), len(desc), ntype) + pad(nm) + pad(desc)


def elf_core_bytes(phys, loads, notes, e_type=4, machine=62):
    """ELF64 core: PT_NOTE + one PT_LOAD per (paddr, size)."""
    nph = 1 + len(loads)
    off = 0x40 + nph * 0x38
    notes_blob = b"".join(notes)
    note_off = off
    off = (off + len(notes_blob) + PAGE - 1) & ~(PAGE - 1)
    phdrs = [struct.pack("<IIQQQQQQ", 4, 0, note_off, 0, 0, len(notes_blob), len(notes_blob), 4)]
    body = []
    for pa, size in loads:
        phdrs.append(struct.pack("<IIQQQQQQ", 1, 7, off, 0, pa, size, size, PAGE))
        body.append((off, bytes(phys[pa:pa + size])))
        off += size
    ehdr = bytearray(0x40)
    ehdr[0:16] = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    struct.pack_into("<HHIQQQIHHHHHH", ehdr, 0x10, e_type, machine, 1, 0, 0x40, 0, 0, 0x40, 0x38, nph, 0, 0, 0)
    out = bytearray(off)
    out[0:0x40] = ehdr
    out[0x40:0x40 + nph * 0x38] = b"".join(phdrs)
    out[note_off:note_off + len(notes_blob)] = notes_blob
    for o, b in body:
        out[o:o + len(b)] = b
    return bytes(out)


def check_elf(c, tmp):
    L = ELF_LAYOUT
    phys = build_phys(ELF_NPAGES, L)
    put_decoys(phys)
    loads = [(0, 0x30000), (0x100000, 0x2000)]
    prstatus = note(b"CORE", 1, bytes(336))
    cr3 = (L["pml4"] << 12) | 0x2                      # PCID bits in CR3: masked by the walk
    path = os.path.join(tmp, "qemu.elf")
    with open(path, "wb") as f:
        f.write(elf_core_bytes(phys, loads, [prstatus, note(b"QEMU", 0, qemu_note_desc(cr3))]))
    with open_image(path) as src:
        m = src.meta
        c["elf.detected"] = isinstance(src, ElfCoreSource) and m["format"] == "elf" and m["segments"] == 2
        c["elf.pt_load_paddr"] = (src.read_phys(L["data"] * PAGE + 0x10, 16) == M4K and
                                  src.read_phys(0x100000, 8) == MRUN2)
        c["elf.hole_short_read"] = (src.read_phys(0x30000, 8) == b"" and len(src.read_phys(0x30000 - 4, 8)) == 4 and
                                    src.read_phys(0x102000, 8) == b"" and src.page_present(0x101) and
                                    not src.page_present(0x30) and not src.page_present(0x102))
        # self-consistency only: the note is written with the layout the parser assumes
        c["elf.qemu_note_layout_assumed"] = (m["dtb"] == cr3 and m["dtb_source"] == "qemu-note" and m["idt_base"] == IDT_BASE and
                                             m["kernel_gs_base"] == KGS_BASE and m["qemu_note_verified"] is False and
                                             len(m["qemu_cpus"]) == 1)
        dd = discover_dtb(src)
        c["elf.dtb_from_note"] = dd["method"] == "qemu-note" and dd["dtb"] == L["pml4"] << 12
        translation_checks(c, "elf", src, m["dtb"], L)
    # unknown note version: no CR3 taken from it, the self-reference scan takes over
    path = os.path.join(tmp, "qemu-v2.elf")
    with open(path, "wb") as f:
        f.write(elf_core_bytes(phys, loads, [note(b"QEMU", 0, qemu_note_desc(cr3, version=2))]))
    with open_image(path) as src:
        dd = discover_dtb(src)
        c["elf.bad_note_fallback"] = (src.meta["dtb"] is None and src.meta["qemu_cpus"] == [] and
                                      dd["method"] == "pml4-selfref" and dd["dtb"] == L["pml4"] << 12)
    # not a core / not x86-64: refused with a message
    refused = 0
    for kw in ({"e_type": 2}, {"machine": 183}):
        path = os.path.join(tmp, "bad.elf")
        with open(path, "wb") as f:
            f.write(elf_core_bytes(phys, loads[:1], [], **kw))
        try:
            open_image(path).close()
        except ImageError:
            refused += 1
    c["elf.refuses_non_core"] = refused == 2


def check_detection(c, tmp):
    refused = []
    for name, head in (("mdmp", b"MDMP\x93\xa7\0\0"), ("x86", b"PAGEDUMP"), ("lime", b"EMiL\x01\0\0\0")):
        path = os.path.join(tmp, name + ".bin")
        with open(path, "wb") as f:
            f.write(head + bytes(PAGE))
        try:
            open_image(path).close()
        except ImageError:
            refused.append(name)
    path = os.path.join(tmp, "zero.bin")
    open(path, "wb").close()
    try:
        open_image(path).close()
    except ImageError:
        refused.append("empty")
    c["detect.refuses_other_formats"] = refused == ["mdmp", "x86", "lime", "empty"]


def selftest():
    c = {}
    res = {}
    with tempfile.TemporaryDirectory(prefix="memimage-") as tmp:
        try:
            check_pagedumps(c, tmp)
            res["raw_lazy_peak_bytes"] = check_raw(c, tmp)
            check_elf(c, tmp)
            check_detection(c, tmp)
        except Exception as e:                      # reported, not raised: the JSON line says what failed
            c["exception"] = False
            res["error"] = f"{type(e).__name__}: {e}"[:300]
    groups = {}
    for k, v in c.items():
        g = k.split(".", 1)[0]
        ok, n = groups.get(g, (0, 0))
        groups[g] = (ok + bool(v), n + 1)
    return {"ok": all(c.values()), "checks": c, "groups": {g: f"{a}/{b}" for g, (a, b) in groups.items()},
            "failed": [k for k, v in c.items() if not v],
            "unverified": ["QEMU note layout (QEMUCPUState v1 offsets)", "low-stub pattern", "PML4 self-reference pattern",
                           "SDMP bitmap for type 2"], **res}


def _jsonable(v):
    if isinstance(v, (bytes, bytearray)):
        return f"<{len(v)} octets>"
    if isinstance(v, int) and not isinstance(v, bool) and v > 0xFFFF:
        return f"0x{v:X}"
    if isinstance(v, (list, tuple)):
        return [_jsonable(x) for x in v]
    if isinstance(v, dict):
        return {k: _jsonable(x) for k, x in v.items()}
    return v


def info(path, fmt=None, va=None):
    with open_image(path, fmt) as src:
        out = {"format": src.format, "has_user_pages": src.has_user_pages, "meta": _jsonable(src.meta)}
        dd = discover_dtb(src)
        out["dtb"] = _jsonable(dd)
        if va is not None and dd["dtb"] is not None:
            pa = translate(src, dd["dtb"], va)
            out["va"] = f"0x{va:X}"
            out["pa"] = None if pa is None else f"0x{pa:X}"
            out["bytes"] = read_virtual(src, dd["dtb"], va, 16).hex()
    return out


def main(argv):
    if "--image" in argv:
        i = argv.index("--image")
        if i + 1 >= len(argv):
            sys.exit(__doc__)
        fmt = argv[argv.index("--format") + 1] if "--format" in argv else None
        va = int(argv[argv.index("--va") + 1], 0) if "--va" in argv else None
        try:
            print(json.dumps(info(argv[i + 1], fmt, va)))
        except (ImageError, OSError) as e:
            print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False))
            return 1
        return 0
    result = selftest()
    print(json.dumps(result))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
