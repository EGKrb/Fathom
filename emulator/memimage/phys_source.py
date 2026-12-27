"""Physical memory sources: one read interface over the image formats of the native engine.

PhysicalSource          read_phys(pa, n) -> bytes (SHORT read at a hole or past the end, never an
                        exception), page_present(pfn) -> bool, meta (dict: format, dtb, list heads,
                        CONTEXT, build... when the format knows them), has_user_pages (True / False /
                        None = not guaranteed), translate(dtb, va) / read_virtual(dtb, va, n).
PageDumpSource          PAGEDU64 (MEMORY.DMP, QEMU dump-guest-memory -w): types 1 (runs), 2/5/6
                        (SDMP/FDMP bitmap), 8/9/10 (RDMP). Ported from wineye.CrashDump (not imported).
RawSource               padded raw image: file offset = physical address; MMIO holes are the zeros
                        of the file; past the end of the file = short read.
ElfCoreSource           ELF64 core (QEMU dump-guest-memory without -w): PT_LOAD.p_paddr = physical
                        address; the "QEMU" notes (QEMUCPUState) give cr3 / IDT base / kernel_gs_base.
                        The note layout is taken from QEMU's target/i386/arch_dump.c as documented,
                        NOT checked against a real dump here: meta["qemu_note_verified"] is False.
open_image(path)        picks the reader from the signature (PAGEDU64, ELF, else raw).

Everything is lazy: the file is mmap-ed, pages are read on demand; only the run table (a few
entries per contiguous block) is built at open time. No wineye, no vmm.dll.
"""
import bisect
import mmap
import os
import struct

PAGE = 0x1000

DUMP_TYPES = {1: "full", 2: "kernel (summary)", 4: "mini", 5: "bitmap (full)", 6: "live kernel (bitmap)",
              8: "kernel memory", 9: "kernel + user memory", 10: "complete memory"}
# PAGEDU64 types that carry user-mode pages. 2 (summary) and 8 (kernel memory, the Windows
# "automatic" default) do not; 6 (kernel bitmap) may if requested at capture: not guaranteed.
USER_PAGES = {1: True, 5: True, 9: True, 10: True, 2: False, 8: False, 6: None}
NO_USER_PAGES_MSG = "dump noyau seul, pas de mémoire user — refais un dump complet (type « complet » / « active »)"


class ImageError(Exception):
    pass


class PhysicalSource:
    """Base class: subclasses fill self.meta and implement _locate(pa) -> (file offset, bytes available)."""

    format = "?"
    has_user_pages = None

    def __init__(self, path):
        self.path = path
        self.meta = {"format": self.format, "dtb": None}
        self._f = open(path, "rb")
        try:
            size = os.fstat(self._f.fileno()).st_size
            if size == 0:
                raise ImageError("image vide")
            self.m = mmap.mmap(self._f.fileno(), 0, access=mmap.ACCESS_READ)
        except Exception:
            self._f.close()
            raise

    # -- to implement -- #
    def _locate(self, pa):
        """(file offset of pa, contiguous bytes available from there) or None when pa is a hole."""
        raise NotImplementedError

    # -- interface -- #
    def read_phys(self, pa, n):
        out = bytearray()
        while n > 0:
            loc = self._locate(pa)
            if loc is None:
                break
            off, avail = loc
            take = min(n, avail)
            if take <= 0:
                break
            out += self.m[off:off + take]
            pa += take
            n -= take
        return bytes(out)

    def page_present(self, pfn):
        loc = self._locate(pfn * PAGE)
        return loc is not None and loc[1] >= PAGE

    def read_q(self, pa):
        b = self.read_phys(pa, 8)
        return struct.unpack("<Q", b)[0] if len(b) == 8 else None

    def translate(self, dtb, va):
        from .translate import translate
        return translate(self, dtb, va)

    def read_virtual(self, dtb, va, n):
        from .translate import read_virtual
        return read_virtual(self, dtb, va, n)

    def close(self):
        try:
            self.m.close()
        except Exception:
            pass
        try:
            self._f.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class _RunsMixin:
    """Sorted runs [(first pfn, page count, file offset)], merged when contiguous."""

    def _init_runs(self):
        self._ranges = []
        self._starts = []

    def _add(self, pfn, count, off):
        if count <= 0:
            return
        if self._ranges:
            lp, lc, lo = self._ranges[-1]
            if lp + lc == pfn and lo + lc * PAGE == off:
                self._ranges[-1] = (lp, lc + count, lo)
                return
        self._ranges.append((pfn, count, off))

    def _locate(self, pa):
        pfn = pa >> 12
        i = bisect.bisect_right(self._starts, pfn) - 1
        if i >= 0:
            start, count, off = self._ranges[i]
            if pfn < start + count:
                o = off + (pfn - start) * PAGE + (pa & 0xFFF)
                avail = min((start + count) * PAGE - pa, len(self.m) - o)
                if avail > 0:
                    return o, avail
        return None


class PageDumpSource(_RunsMixin, PhysicalSource):
    """PAGEDU64 kernel crash dump (header fields + physical runs)."""

    format = "pagedu64"

    def __init__(self, path):
        super().__init__(path)
        try:
            self._parse()
        except Exception:
            self.close()
            raise

    def _parse(self):
        h = self.m
        if h[:8] != b"PAGEDU64":
            raise ImageError("pas un dump noyau x64 (signature PAGEDU64 attendue)")
        if len(h) < 0x2000:
            raise ImageError("dump tronqué (en-tête PAGEDU64 incomplet)")
        (self.major, self.minor, self.dtb, self.pfn_db, self.ps_loaded_module_list,
         self.ps_active_process_head, self.machine, self.processors, self.bugcheck_code) = \
            struct.unpack_from("<IIQQQQIII", h, 0x8)
        self.bugcheck_params = struct.unpack_from("<4Q", h, 0x40)
        self.kd_debugger_data_block = struct.unpack_from("<Q", h, 0x80)[0]
        self.context = bytes(h[0x348:0x348 + 0x4D0])
        self.exception = bytes(h[0xF00:0xF00 + 0x98])
        self.dump_type = struct.unpack_from("<I", h, 0xF98)[0]
        self.comment = bytes(h[0xFB0:0x1030]).split(b"\0")[0].decode("ascii", "replace")
        self.has_user_pages = USER_PAGES.get(self.dump_type)
        self._init_runs()
        self._build_ranges()
        self._starts = [r[0] for r in self._ranges]
        self.meta.update({
            "dtb": self.dtb, "dtb_source": "header", "ps_loaded_module_list": self.ps_loaded_module_list,
            "ps_active_process_head": self.ps_active_process_head, "kd_debugger_data_block": self.kd_debugger_data_block,
            "pfn_database": self.pfn_db, "context": self.context, "build": self.minor, "major": self.major,
            "machine": self.machine, "processors": self.processors, "bugcheck": self.bugcheck_code,
            "bugcheck_params": self.bugcheck_params, "dump_type": self.dump_type, "type_name": self.type_name,
            "has_user_pages": self.has_user_pages, "comment": self.comment,
            "pages": sum(c for _, c, _ in self._ranges), "runs": len(self._ranges)})
        if self.has_user_pages is False:
            self.meta["user_pages_reason"] = NO_USER_PAGES_MSG
        elif self.has_user_pages is None:
            self.meta["user_pages_reason"] = "dump noyau (bitmap) : pages user non garanties"

    @property
    def type_name(self):
        return DUMP_TYPES.get(self.dump_type, f"type {self.dump_type}")

    def _build_ranges(self):
        h = self.m
        t = self.dump_type
        if t == 1:
            nruns = struct.unpack_from("<I", h, 0x88)[0]
            off = 0x2000
            for i in range(nruns):
                base, count = struct.unpack_from("<QQ", h, 0x98 + 16 * i)
                self._add(base, count, off)
                off += count * PAGE
        elif t in (2, 5, 6):
            if h[0x2000:0x2004] not in (b"SDMP", b"FDMP"):
                raise ImageError("en-tête bitmap inattendu")
            first, _present, pages = struct.unpack_from("<QQQ", h, 0x2020)
            bitmap = h[0x2038:0x2038 + (pages + 7) // 8]
            off = first
            n = len(bitmap)
            # walk runs of set bits, byte by byte (fast path for full / empty bytes)
            run_start = None
            for byte_i in range(n):
                byte = bitmap[byte_i]
                if byte == 0xFF and run_start is not None:
                    continue
                if byte == 0 and run_start is None:
                    continue
                for bit in range(8):
                    p = byte_i * 8 + bit
                    if byte >> bit & 1:
                        if run_start is None:
                            run_start = p
                    elif run_start is not None:
                        cnt = p - run_start
                        self._add(run_start, cnt, off)
                        off += cnt * PAGE
                        run_start = None
            if run_start is not None:
                cnt = n * 8 - run_start
                self._add(run_start, cnt, off)
        elif t in (8, 9, 10):
            _marker, sig = struct.unpack_from("<I4s", h, 0x2000)
            if sig != b"RDMP":
                raise ImageError("en-tête RDMP inattendu")
            meta, first = struct.unpack_from("<QQ", h, 0x2010)
            total = struct.unpack_from("<Q", h, 0x2028)[0] if t == 10 else None
            off = first
            seen = 0
            for o in range(0, meta, 16):
                if 0x2030 + o + 16 > len(h):
                    break
                pfn, count = struct.unpack_from("<QQ", h, 0x2030 + o)
                if total is not None and seen >= total:
                    break
                if not pfn:
                    break
                self._add(pfn, count, off)
                off += count * PAGE
                seen += count
        else:
            raise ImageError(f"type de dump non pris en charge : {self.type_name}")


class RawSource(PhysicalSource):
    """Padded raw image: file offset == physical address."""

    format = "raw"
    has_user_pages = True

    def __init__(self, path):
        super().__init__(path)
        self.meta.update({"has_user_pages": True, "size": len(self.m)})

    def _locate(self, pa):
        if 0 <= pa < len(self.m):
            return pa, len(self.m) - pa
        return None


# ELF64 constants
_PT_LOAD, _PT_NOTE = 1, 4
_ET_CORE, _EM_X86_64 = 4, 62
# QEMUCPUState (QEMU target/i386/arch_dump.c, "QEMU" note, type 0), as documented; NOT verified on a
# real dump here. version u32, size u32, 18 GPR/rip/rflags u64 (0x08..0x98), 10 segments of 24 bytes
# (cs ds es fs gs ss ldt tr gdt idt; base at +16), cr[5] (0x188..0x1B0), kernel_gs_base (0x1B0, optional,
# present when size >= 0x1B8).
QEMU_NOTE = {"version": 0x0, "size": 0x4, "rip": 0x88, "idt_base": 0x98 + 9 * 24 + 16, "cr0": 0x188,
             "cr3": 0x188 + 3 * 8, "cr4": 0x188 + 4 * 8, "kernel_gs_base": 0x1B0}
QEMU_NOTE_MIN = 0x1B0           # up to the end of cr[5]


def parse_qemu_cpu_state(desc):
    """Fields of one QEMUCPUState note descriptor, or None when it does not look like one (version 1)."""
    if len(desc) < QEMU_NOTE_MIN:
        return None
    version, size = struct.unpack_from("<II", desc, 0)
    if version != 1 or size < QEMU_NOTE_MIN or size > len(desc):
        return None
    q = lambda off: struct.unpack_from("<Q", desc, off)[0]  # noqa: E731
    out = {k: q(QEMU_NOTE[k]) for k in ("rip", "idt_base", "cr0", "cr3", "cr4")}
    out["kernel_gs_base"] = q(QEMU_NOTE["kernel_gs_base"]) if size >= QEMU_NOTE["kernel_gs_base"] + 8 else None
    return out


class ElfCoreSource(PhysicalSource):
    """ELF64 little-endian core: PT_LOAD segments by p_paddr, QEMU notes for CR3."""

    format = "elf"
    has_user_pages = True

    def __init__(self, path):
        super().__init__(path)
        try:
            self._parse()
        except ImageError:
            self.close()
            raise
        except Exception as e:
            self.close()
            raise ImageError(f"ELF illisible : {type(e).__name__}: {e}") from e

    def _parse(self):
        m = self.m
        if m[:4] != b"\x7fELF":
            raise ImageError("pas un fichier ELF")
        if m[4] != 2 or m[5] != 1:
            raise ImageError("ELF non pris en charge (ELF64 little-endian attendu)")
        e_type, e_machine = struct.unpack_from("<HH", m, 0x10)
        e_phoff = struct.unpack_from("<Q", m, 0x20)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", m, 0x36)
        if e_type != _ET_CORE:
            raise ImageError(f"ELF de type {e_type} : un core (ET_CORE) est attendu")
        if e_machine != _EM_X86_64:
            raise ImageError(f"ELF machine {e_machine} : x86-64 attendu")
        if e_phentsize < 0x38 or e_phoff + e_phnum * e_phentsize > len(m):
            raise ImageError("table des program headers tronquée")
        segs, notes = [], []
        for i in range(e_phnum):
            p_type, _flags, p_offset, _vaddr, p_paddr, p_filesz, _memsz = \
                struct.unpack_from("<IIQQQQQ", m, e_phoff + i * e_phentsize)
            if p_type == _PT_LOAD and p_filesz:
                # bytes past the end of the file are not readable: clamp (short read there)
                size = max(0, min(p_filesz, len(m) - p_offset))
                if size:
                    segs.append((p_paddr, size, p_offset))
            elif p_type == _PT_NOTE:
                notes.append((p_offset, p_filesz))
        segs.sort()
        self._segs = segs
        self._seg_starts = [s[0] for s in segs]
        cpus = []
        for off, size in notes:
            for name, ntype, desc in self._iter_notes(off, size):
                if name == b"QEMU" and ntype == 0:
                    st = parse_qemu_cpu_state(desc)
                    if st:
                        cpus.append(st)
        self.meta.update({"segments": len(segs), "has_user_pages": True, "qemu_cpus": cpus,
                          "qemu_note_verified": False})
        if cpus:
            self.meta.update({"dtb": cpus[0]["cr3"], "dtb_source": "qemu-note", "idt_base": cpus[0]["idt_base"],
                              "kernel_gs_base": cpus[0]["kernel_gs_base"]})

    def _iter_notes(self, off, size):
        m, end = self.m, min(off + size, len(self.m))
        al = lambda x: (x + 3) & ~3  # noqa: E731
        while off + 12 <= end:
            namesz, descsz, ntype = struct.unpack_from("<III", m, off)
            name_off = off + 12
            desc_off = name_off + al(namesz)
            nxt = desc_off + al(descsz)
            if nxt > end:
                break
            yield bytes(m[name_off:name_off + namesz]).rstrip(b"\0"), ntype, bytes(m[desc_off:desc_off + descsz])
            off = nxt

    def _locate(self, pa):
        i = bisect.bisect_right(self._seg_starts, pa) - 1
        if i >= 0:
            start, size, off = self._segs[i]
            if pa < start + size:
                return off + (pa - start), start + size - pa
        return None


def open_image(path, fmt=None):
    """Open a physical memory image: fmt in (None = auto, 'pagedu64', 'raw', 'elf')."""
    readers = {"pagedu64": PageDumpSource, "raw": RawSource, "elf": ElfCoreSource}
    if fmt:
        if fmt not in readers:
            raise ImageError(f"format inconnu : {fmt} (pagedu64, raw, elf)")
        return readers[fmt](path)
    with open(path, "rb") as f:
        head = f.read(8)
    if head == b"PAGEDU64":
        return PageDumpSource(path)
    if head[:4] == b"\x7fELF":
        return ElfCoreSource(path)
    if head == b"PAGEDUMP":
        raise ImageError("dump noyau 32 bits (PAGEDUMP) : seul x64 est pris en charge")
    if head[:4] == b"MDMP":
        raise ImageError("minidump user-mode, pas une image de mémoire physique")
    if head[:4] == b"EMiL":
        raise ImageError("image LiME : format non pris en charge")
    if head[:4].lower() in (b"hibr", b"wake", b"rstr"):
        raise ImageError("fichier d'hibernation : format non pris en charge (décompresse-le d'abord)")
    return RawSource(path)
