"""Windows x64 user module list of ONE process, from its PEB: PEB.Ldr -> PEB_LDR_DATA.InLoadOrderModuleList
-> LDR_DATA_TABLE_ENTRY nodes. Every read goes through translate() under the CR3 of the process
(ProcessInfo.dtb, user address space), never the kernel DTB. No thread, no VAD here (memmap.py).

ModuleInfo                    base (DllBase), size (SizeOfImage), name (BaseDllName, UNICODE_STRING
                              decoded UTF-16LE), full_name (FullDllName or None), header_bytes (PE header
                              read at base: the first page, up to SizeOfHeaders when it is larger, capped at
                              64 KB and at size), entry_va (LDR_DATA_TABLE_ENTRY address).
                              as_writer_dict() -> the module entry of minidump_writer.
enumerate_modules(src, proc, offsets, max_modules=4096)
                              Walk: Flink from the list head (Ldr + InLoadOrderModuleList), entry = node -
                              InLoadOrderLinks, until back at the head. Order kept (the first one is
                              normally the main image; ntdll is identified by NAME, never by position).
                              Guards: visited set + max_modules cap, a non-user or unaligned Flink stops the
                              walk, an unreadable entry stops it (recorded), a module whose header page is
                              absent / not mapped is recorded in .skipped and passed over. UNICODE_STRING:
                              Length bytes from Buffer (MaximumLength ignored); an unmapped Buffer -> None
                              (name then falls back on the last component of FullDllName, noted in .warnings).
                              Returns a ModuleList (a list of ModuleInfo) with .skipped ([{entry_va, base,
                              name, reason}]), .warnings, .stop ("head" / "cycle" / "cap" / "broken"),
                              .truncated, .ldr_va, .head_va; .find(name) / .ntdll by base name, case ignored.
                              PEB null / unreadable, Ldr null / unreadable -> ModuleError (clear message).
                              WoW64 process: this is the 64-bit PEB (64-bit modules only: ntdll, wow64*.dll,
                              main image); the 32-bit list is enumerate_modules32.
enumerate_modules32(src, proc, offsets, peb32_va, max_modules=4096)
                              32-bit side of a WoW64 process: PEB32 (processes.read_wow64_peb) -> Ldr ->
                              LDR_DATA_TABLE_ENTRY32, pointers / DllBase / UNICODE_STRING32.Buffer on 4 bytes;
                              same walk, guards and errors; ModuleInfo.bits = 32, ModuleList.bits = 32.
merge_wow64_modules(mods64, mods32)
                              one list for the x64 minidump: main image, 32-bit modules (base already in the
                              64-bit list kept once), other 64-bit modules LAST (Dumpulator binds a base name
                              to the last module that has it: the 64-bit ntdll must win over the 32-bit one).
"""
import struct
from dataclasses import dataclass, asdict

from .translate import read_virtual

PAGE = 0x1000
USER_MAX = 0x0000800000000000
MAX_MODULES = 4096
MAX_HEADER = 0x10000
MAX_USTR = 0x1000                     # bytes of a UNICODE_STRING read at most (Length is a USHORT anyway)


class ModuleError(Exception):
    pass


@dataclass(frozen=True)
class ModuleInfo:
    base: int
    size: int
    name: str
    full_name: str = None
    header_bytes: bytes = b""
    entry_va: int = None
    bits: int = 64                    # list the module comes from: 64 (PEB.Ldr) or 32 (PEB32.Ldr, WoW64)

    def as_dict(self):
        d = asdict(self)
        d["header_bytes"] = len(self.header_bytes)
        return d

    def as_writer_dict(self):
        """Module entry of minidump_writer.write_minidump (name = full path when known)."""
        return {"name": self.full_name or self.name, "base": self.base, "size": self.size,
                "header": bytes(self.header_bytes)}


def _basename(name):
    return (name or "").replace("/", "\\").rsplit("\\", 1)[-1]


class ModuleList(list):
    """list of ModuleInfo + what the walk saw."""

    def __init__(self, *a):
        super().__init__(*a)
        self.skipped = []
        self.warnings = []
        self.stop = None
        self.truncated = False
        self.ldr_va = None
        self.head_va = None
        self.bits = 64

    def find(self, name):
        """ModuleInfo whose base name (or last component of the full name) is name, case ignored."""
        want = _basename(name).casefold()
        for m in self:
            if (m.name or "").casefold() == want or _basename(m.full_name).casefold() == want:
                return m
        return None

    @property
    def ntdll(self):
        return self.find("ntdll.dll")


def _read(src, dtb, va, n):
    b = read_virtual(src, dtb, va, n)
    return b if len(b) == n else None


def _q(src, dtb, va):
    b = _read(src, dtb, va, 8)
    return struct.unpack("<Q", b)[0] if b is not None else None


def _p(src, dtb, va, ptr):
    """pointer of ptr bytes (8: x64, 4: the 32-bit side of a WoW64 process)."""
    b = _read(src, dtb, va, ptr)
    return struct.unpack("<Q" if ptr == 8 else "<I", b)[0] if b is not None else None


def _bad_user_ptr(v, ptr=8):
    if v is None or not v or v >= USER_MAX:
        return f"pointeur hors espace user 0x{(v or 0):X}"
    if v & (ptr - 1):
        return f"pointeur non aligné 0x{v:X}"
    return None


def read_unicode_string(src, dtb, va, ptr=8):
    """UNICODE_STRING at va (Length USHORT @0, Buffer @8; ptr=4: UNICODE_STRING32, Buffer ULONG @4): the
    decoded text, "" for an empty string, None when the structure or its Buffer is unreadable."""
    raw = _read(src, dtb, va, 2 * ptr)
    if raw is None:
        return None
    length, _maximum = struct.unpack_from("<HH", raw, 0)
    buf = struct.unpack_from("<Q" if ptr == 8 else "<I", raw, ptr)[0]
    length &= ~1
    if not length:
        return ""
    if not buf or buf >= USER_MAX:
        return None
    data = _read(src, dtb, buf, min(length, MAX_USTR))
    if data is None:
        return None
    return data.decode("utf-16-le", "replace")


def _size_of_headers(header):
    if len(header) < 0x40 or header[:2] != b"MZ":
        return None
    pe = struct.unpack_from("<I", header, 0x3C)[0]
    if pe + 24 + 64 > len(header) or header[pe:pe + 4] != b"PE\0\0":
        return None
    return struct.unpack_from("<I", header, pe + 24 + 60)[0]     # same offset in PE32 and PE32+


def read_header(src, dtb, base, size):
    """PE header bytes at base (first page, then up to SizeOfHeaders), or None if the first page is
    absent / not mapped."""
    first = _read(src, dtb, base, PAGE)
    if first is None:
        return None
    soh = _size_of_headers(first)
    if soh and soh > PAGE:
        want = min((soh + PAGE - 1) & ~(PAGE - 1), MAX_HEADER, max(size, PAGE))
        more = read_virtual(src, dtb, base + PAGE, want - PAGE)
        return first + more[:len(more) & ~(PAGE - 1)]
    return first


def _layout(offsets):
    offsets.require("peb_ldr", "peb_ldr_data_in_load_order_module_list", "ldr_in_load_order_links",
                    "ldr_dll_base", "ldr_size_of_image", "ldr_base_dll_name")
    return {"ldr": offsets.peb_ldr, "list": offsets.peb_ldr_data_in_load_order_module_list,
            "links": offsets.ldr_in_load_order_links, "base": offsets.ldr_dll_base,
            "size": offsets.ldr_size_of_image, "name": offsets.ldr_base_dll_name,
            "full": offsets.ldr_full_dll_name}


def _layout32(offsets):
    offsets.require("peb32_ldr", "peb32_ldr_data_in_load_order_module_list", "ldr32_in_load_order_links",
                    "ldr32_dll_base", "ldr32_size_of_image", "ldr32_base_dll_name")
    return {"ldr": offsets.peb32_ldr, "list": offsets.peb32_ldr_data_in_load_order_module_list,
            "links": offsets.ldr32_in_load_order_links, "base": offsets.ldr32_dll_base,
            "size": offsets.ldr32_size_of_image, "name": offsets.ldr32_base_dll_name,
            "full": offsets.ldr32_full_dll_name}


def enumerate_modules(src, proc, offsets, max_modules=MAX_MODULES):
    """ModuleList of the process proc (a ProcessInfo: dtb + peb_va), see the module docstring."""
    lay = _layout(offsets)
    dtb, peb = proc.dtb, proc.peb_va
    if not peb:
        raise ModuleError(f"processus {getattr(proc, 'pid', '?')} ({getattr(proc, 'name', '?')}) sans PEB "
                          "(processus système, ou offset Peb inconnu) : pas de liste de modules user")
    return _walk(src, dtb, peb, lay, 8, max_modules, ("PEB", "PEB.Ldr", "PEB_LDR_DATA", "LDR_DATA_TABLE_ENTRY"))


def enumerate_modules32(src, proc, offsets, peb32_va, max_modules=MAX_MODULES):
    """ModuleList (bits 32) of the 32-bit side of a WoW64 process: PEB32.Ldr -> PEB_LDR_DATA32
    .InLoadOrderModuleList -> LDR_DATA_TABLE_ENTRY32, 32-bit widths (Flink / DllBase ULONG, UNICODE_STRING32),
    under the process CR3. peb32_va: processes.read_wow64_peb. Same guards and errors as enumerate_modules."""
    lay = _layout32(offsets)
    if not peb32_va:
        raise ModuleError(f"processus {getattr(proc, 'pid', '?')} ({getattr(proc, 'name', '?')}) sans PEB 32 bits : "
                          "pas de liste de modules 32 bits")
    return _walk(src, proc.dtb, peb32_va, lay, 4, max_modules,
                 ("PEB32", "PEB32.Ldr", "PEB_LDR_DATA32", "LDR_DATA_TABLE_ENTRY32"))


def _ustr(src, dtb, va, ptr):
    # x64: the 3-argument call (the name looked up at call time, so a replaced reader is honoured)
    return read_unicode_string(src, dtb, va) if ptr == 8 else read_unicode_string(src, dtb, va, ptr)


def _walk(src, dtb, peb, lay, ptr, max_modules, labels):
    """InLoadOrderModuleList walk from a PEB with pointers of ptr bytes (8 or 4)."""
    l_peb, l_ldr, l_data, l_entry = labels
    ldr = _p(src, dtb, peb + lay["ldr"], ptr)
    if ldr is None:
        raise ModuleError(f"{l_peb} 0x{peb:X} illisible sous le CR3 0x{dtb:X} (page absente ou non mappée)")
    if not ldr:
        raise ModuleError(f"{l_ldr} nul ({l_peb} 0x{peb:X}) : processus en cours d'initialisation, pas de modules")
    out = ModuleList()
    out.bits = 8 * ptr
    head = ldr + lay["list"]
    out.ldr_va, out.head_va = ldr, head
    node = _p(src, dtb, head, ptr)
    if node is None:
        raise ModuleError(f"{l_data} 0x{ldr:X} illisible sous le CR3 0x{dtb:X} (page absente ou non mappée)")
    visited = set()
    while True:
        if node == head:
            out.stop = "head"
            break
        bad = _bad_user_ptr(node, ptr)
        if bad:
            out.skipped.append({"entry_va": None, "base": None, "name": None, "reason": f"Flink invalide : {bad}"})
            out.stop = "broken"
            break
        if node in visited:
            out.stop = "cycle"
            break
        if len(visited) >= max_modules:
            out.stop, out.truncated = "cap", True
            break
        visited.add(node)
        entry = node - lay["links"]
        flink = _p(src, dtb, node, ptr)
        base = _p(src, dtb, entry + lay["base"], ptr)
        sz = _read(src, dtb, entry + lay["size"], 4)
        if flink is None or base is None or sz is None:
            out.skipped.append({"entry_va": entry, "base": base, "name": None,
                                "reason": f"{l_entry} illisible (page absente ou non mappée)"})
            out.stop = "broken"
            break
        size = struct.unpack("<I", sz)[0]
        name = _ustr(src, dtb, entry + lay["name"], ptr)
        full = _ustr(src, dtb, entry + lay["full"], ptr) if lay["full"] is not None else None
        if name is None or name == "":
            fallback = _basename(full)
            out.warnings.append(f"module 0x{base:X} : BaseDllName illisible"
                                + (f", nom tiré de FullDllName ({fallback})" if fallback else ""))
            name = fallback or ""
        hdr = read_header(src, dtb, base, size) if base else None
        if hdr is None:
            out.skipped.append({"entry_va": entry, "base": base, "name": name,
                                "reason": "page d'en-tête absente ou non mappée"})
        else:
            if hdr[:2] != b"MZ":
                out.warnings.append(f"module {name or '?'} 0x{base:X} : en-tête sans 'MZ'")
            out.append(ModuleInfo(base=base, size=size, name=name, full_name=full or None,
                                  header_bytes=hdr, entry_va=entry, bits=8 * ptr))
        node = flink
    return out


def merge_wow64_modules(mods64, mods32):
    """Module list of a WoW64 process for the x64 minidump: the main image (first 64-bit entry), then the
    32-bit modules (a base already in the 64-bit list - the main image is in both - is kept once, 64-bit
    entry), then the other 64-bit modules. Dumpulator binds a base name to the LAST module that has it:
    the 64-bit ntdll.dll (and any 64-bit module sharing a name with a 32-bit one) must come last, or it
    would pick the 32-bit ntdll (syscall table, Wow64Transition patch in an x64 view)."""
    mods64, mods32 = list(mods64), list(mods32)
    bases64 = {m.base for m in mods64}
    seen = set()
    m32 = []
    for m in mods32:
        if m.base in bases64 or m.base in seen:
            continue
        seen.add(m.base)
        m32.append(m)
    return mods64[:1] + m32 + mods64[1:]
