"""Kernel structure offsets from the kernel PDB (ntkrnlmp.pdb) supplied by the operator, for ANY Windows x64
build (Win11 26100 / 26300 included), plus the RSDS identity of the kernel mapped in a physical image (to
know WHICH PDB to fetch). 100 % offline: nothing is downloaded, no symbol server is ever configured.

offsets_from_pdb(pdb_path, build=None, log=None, dbghelp=None) -> OffsetSet
                              dbghelp.dll through ctypes: SymSetOptions, SymInitializeW (search path = the
                              PDB directory only, never _NT_SYMBOL_PATH / srv*), SymLoadModuleExW on the .pdb
                              (synthetic module), SymGetTypeFromNameW (_EPROCESS, _KPROCESS, _ETHREAD,
                              _KTHREAD, _PEB, _PEB_LDR_DATA, _LDR_DATA_TABLE_ENTRY, _MMVAD_SHORT, _MMVAD,
                              _EWOW64PROCESS...), SymGetTypeInfo (TI_FINDCHILDREN / TI_GET_OFFSET /
                              TI_GET_BITPOSITION / TI_GET_LENGTH). Every field of FIELD_MAP / WOW64_FIELD_MAP;
                              a type / member absent -> None + a line in the journal (OffsetSet.notes, and
                              `log` when a list is given). Never raises for an absent symbol. .vad_layout:
                              the _MMVAD_SHORT layout of memmap (VadNode.Left / Right, StartingVpn[High],
                              EndingVpn[High], u.VadFlags + _MMVAD_FLAGS bitfields VadType / Protection /
                              PrivateMemory), None when the node fields are absent. .pdb_info: GUID / age of
                              the PDB (SymGetModuleInfoW64), types present. SymCleanup on every path.
pdb_identity(pdb_path)        {"guid", "age", "key", "name", "type_info"} of a PDB (same dbghelp session).
parse_rsds(buf)               CodeView RSDS record -> {"name", "guid", "age", "key", "symstore"} or None.
pe_codeview(read, base)       RSDS of the PE image at `base` (read(addr, n) -> bytes): Debug Directory,
                              IMAGE_DEBUG_TYPE_CODEVIEW; + size_of_image / timestamp; (info, None) or (None, why).
kernel_pdb_info(src, dtb=None, anchors=(), scan=True)
                              RSDS of the ntoskrnl mapped in a physical image: (1) "pe": from each kernel
                              anchor (PsLoadedModuleList / PsActiveProcessHead / KdDebuggerDataBlock of the
                              PAGEDU64 header, head_va), scan back page by page for the PE header whose
                              SizeOfImage covers the anchor, then its Debug Directory; (2) "scan": RSDS record
                              followed by a kernel PDB name (ntkrnlmp / ntoskrnl / ntkrla57) in the image bytes.
                              Only DISPLAYS what to fetch (name, GUID, age, symstore key): nothing is fetched.
python -I pdb_offsets.py <ntkrnlmp.pdb> [--build N]   prints the OffsetSet as one JSON line.
python -I pdb_offsets.py --image <image> [--head-va 0x..] [--dtb 0x..]   prints the expected kernel PDB.
"""
import ctypes
import importlib
import itertools
import json
import os
import re
import struct
import sys

if not __package__:                                   # run as a script: python -I pdb_offsets.py ...
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_PKG = __package__ or "memimage"
_off = importlib.import_module(f"{_PKG}.offsets")
OffsetSet, OffsetError, FIELD_MAP, WOW64_FIELD_MAP, ALIASES, CURATED = (
    _off.OffsetSet, _off.OffsetError, _off.FIELD_MAP, _off.WOW64_FIELD_MAP, _off.ALIASES, _off.CURATED)

PAGE = 0x1000
SYMOPT_UNDNAME = 0x2
SYMOPT_DEFERRED_LOADS = 0x4
SYMOPT_FAIL_CRITICAL_ERRORS = 0x200
SYMOPT_NO_PROMPTS = 0x80000
SYMOPT_DISABLE_SYMSRV_AUTODETECT = 0x02000000
SYM_OPTIONS = SYMOPT_UNDNAME | SYMOPT_FAIL_CRITICAL_ERRORS | SYMOPT_NO_PROMPTS | SYMOPT_DISABLE_SYMSRV_AUTODETECT
TI_GET_SYMTAG, TI_GET_SYMNAME, TI_GET_LENGTH, TI_GET_TYPEID = 0, 1, 2, 4
TI_FINDCHILDREN, TI_GET_OFFSET, TI_GET_CHILDRENCOUNT, TI_GET_BITPOSITION = 7, 10, 13, 14
SYMTAG_DATA, SYMTAG_UDT, SYMTAG_TYPEDEF = 7, 11, 17
MOD_BASE = 0x10000000                          # synthetic base of the PDB-only module
MSF_MAGICS = (b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0", b"Microsoft C/C++ program database 2.00\r\n\x1aJG\0\0")
KERNEL_PDB_NAMES = ("ntkrnlmp.pdb", "ntoskrnl.pdb", "ntkrla57.pdb")
PDB_TYPES = ("_EPROCESS", "_KPROCESS", "_ETHREAD", "_KTHREAD", "_PEB", "_PEB_LDR_DATA", "_LDR_DATA_TABLE_ENTRY",
             "_MMVAD_SHORT", "_MMVAD", "_EWOW64PROCESS")
# x86 PEB32 / PEB_LDR_DATA32 / LDR_DATA_TABLE_ENTRY32: rarely in ntkrnlmp.pdb; the x86 layout is the same on
# every NT 6+ build (offsets.py), used when the PDB lacks those types (noted)
WOW64_X86_FALLBACK = {k: CURATED[("x64", 19041)][k] for k in WOW64_FIELD_MAP if k != "ewow64process_peb"}
# memmap layout key -> member path inside _MMVAD_SHORT (None = optional)
VAD_PATHS = {"left": ("VadNode.Left", "VadNode.Children"), "right": ("VadNode.Right",),
             "start": ("StartingVpn",), "end": ("EndingVpn",), "start_high": ("StartingVpnHigh",),
             "end_high": ("EndingVpnHigh",), "flags": ("u.VadFlags", "u.LongFlags", "u")}
VAD_BITS = {"type": "VadType", "protect": "Protection", "private": "PrivateMemory"}
DBGHELP_CANDIDATES = (os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "dbghelp.dll"),)
_handles = itertools.count(0x48524500)


class PdbError(OffsetError):
    pass


# ------------------------------------------------------------------ dbghelp (ctypes)
def load_dbghelp(path=None):
    """ctypes handle of dbghelp.dll (full path: System32 by default, never a DLL of the current directory)."""
    if os.name != "nt":
        raise PdbError("backend PDB : Windows seulement (dbghelp.dll via ctypes)")
    from ctypes import wintypes as W
    errs = []
    for p in ([path] if path else list(DBGHELP_CANDIDATES)):
        if not os.path.isfile(p):
            errs.append(f"{p} absent")
            continue
        try:
            dh = ctypes.WinDLL(p, use_last_error=True)
        except OSError as e:
            errs.append(f"{p} : {e}")
            continue
        dh.SymSetOptions.argtypes, dh.SymSetOptions.restype = [W.DWORD], W.DWORD
        dh.SymInitializeW.argtypes, dh.SymInitializeW.restype = [W.HANDLE, W.LPCWSTR, W.BOOL], W.BOOL
        dh.SymCleanup.argtypes, dh.SymCleanup.restype = [W.HANDLE], W.BOOL
        dh.SymLoadModuleExW.argtypes = [W.HANDLE, W.HANDLE, W.LPCWSTR, W.LPCWSTR, ctypes.c_uint64, W.DWORD,
                                        ctypes.c_void_p, W.DWORD]
        dh.SymLoadModuleExW.restype = ctypes.c_uint64
        dh.SymUnloadModule64.argtypes, dh.SymUnloadModule64.restype = [W.HANDLE, ctypes.c_uint64], W.BOOL
        dh.SymGetTypeFromNameW.argtypes = [W.HANDLE, ctypes.c_uint64, W.LPCWSTR, ctypes.c_void_p]
        dh.SymGetTypeFromNameW.restype = W.BOOL
        dh.SymGetTypeInfo.argtypes = [W.HANDLE, ctypes.c_uint64, W.ULONG, ctypes.c_int, ctypes.c_void_p]
        dh.SymGetTypeInfo.restype = W.BOOL
        dh.SymGetModuleInfoW64.argtypes = [W.HANDLE, ctypes.c_uint64, ctypes.c_void_p]
        dh.SymGetModuleInfoW64.restype = W.BOOL
        dh.SymEnumTypesW.argtypes = [W.HANDLE, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_void_p]
        dh.SymEnumTypesW.restype = W.BOOL
        dh._path = p
        return dh
    raise PdbError(f"dbghelp.dll indisponible ({'; '.join(errs)})")


def _symbol_info_type():
    from ctypes import wintypes as W

    class SYMBOL_INFOW(ctypes.Structure):
        _fields_ = [("SizeOfStruct", W.ULONG), ("TypeIndex", W.ULONG), ("Reserved", ctypes.c_uint64 * 2),
                    ("Index", W.ULONG), ("Size", W.ULONG), ("ModBase", ctypes.c_uint64), ("Flags", W.ULONG),
                    ("Value", ctypes.c_uint64), ("Address", ctypes.c_uint64), ("Register", W.ULONG),
                    ("Scope", W.ULONG), ("Tag", W.ULONG), ("NameLen", W.ULONG), ("MaxNameLen", W.ULONG),
                    ("Name", ctypes.c_wchar * 1)]
    return SYMBOL_INFOW


def _module_info_type():
    from ctypes import wintypes as W

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", W.DWORD), ("Data2", W.WORD), ("Data3", W.WORD), ("Data4", ctypes.c_ubyte * 8)]

    class IMAGEHLP_MODULEW64(ctypes.Structure):
        _fields_ = [("SizeOfStruct", W.DWORD), ("BaseOfImage", ctypes.c_uint64), ("ImageSize", W.DWORD),
                    ("TimeDateStamp", W.DWORD), ("CheckSum", W.DWORD), ("NumSyms", W.DWORD), ("SymType", W.DWORD),
                    ("ModuleName", ctypes.c_wchar * 32), ("ImageName", ctypes.c_wchar * 256),
                    ("LoadedImageName", ctypes.c_wchar * 256), ("LoadedPdbName", ctypes.c_wchar * 256),
                    ("CVSig", W.DWORD), ("CVData", ctypes.c_wchar * (260 * 3)), ("PdbSig", W.DWORD),
                    ("PdbSig70", GUID), ("PdbAge", W.DWORD), ("PdbUnmatched", W.BOOL), ("DbgUnmatched", W.BOOL),
                    ("LineNumbers", W.BOOL), ("GlobalSymbols", W.BOOL), ("TypeInfo", W.BOOL),
                    ("SourceIndexed", W.BOOL), ("Publics", W.BOOL), ("MachineType", W.DWORD), ("Reserved", W.DWORD)]
    return IMAGEHLP_MODULEW64


def _guid_key(d1, d2, d3, d4, age):
    guid = f"{d1:08X}-{d2:04X}-{d3:04X}-{bytes(d4[:2]).hex().upper()}-{bytes(d4[2:]).hex().upper()}"
    return "{" + guid + "}", f"{d1:08X}{d2:04X}{d3:04X}{bytes(d4).hex().upper()}{age:X}"


def check_pdb_file(pdb_path):
    """PdbError when the path is absent or not an MSF (program database) file."""
    if not pdb_path or not os.path.isfile(pdb_path):
        raise PdbError(f"PDB introuvable : {pdb_path} (fournis le ntkrnlmp.pdb du build de l'image ; rien n'est "
                       "téléchargé)")
    try:
        with open(pdb_path, "rb") as f:
            head = f.read(64)
    except OSError as e:
        raise PdbError(f"PDB illisible : {pdb_path} ({e.strerror or e})") from None
    if not any(head.startswith(m) for m in MSF_MAGICS):
        raise PdbError(f"fichier non PDB (signature MSF absente) : {pdb_path}")


class PdbSession:
    """One dbghelp session on ONE .pdb (context manager; SymCleanup in __exit__, also after a failure)."""

    def __init__(self, pdb_path, dbghelp=None):
        self.path = os.path.abspath(pdb_path)
        self.dh = dbghelp
        self.h = None
        self.base = 0
        self._inited = False
        self._names = {}

    def __enter__(self):
        from ctypes import wintypes as W
        check_pdb_file(self.path)
        try:
            self.dh = self.dh or load_dbghelp()
            self.h = W.HANDLE(next(_handles))        # not a process handle (fInvadeProcess FALSE): any unique value
            self.dh.SymSetOptions(SYM_OPTIONS)
            if not self.dh.SymInitializeW(self.h, os.path.dirname(self.path), False):
                raise PdbError(f"SymInitialize a échoué (erreur {ctypes.get_last_error()})")
            self._inited = True
            self.base = self.dh.SymLoadModuleExW(self.h, None, self.path, None, MOD_BASE,
                                                 max(os.path.getsize(self.path), PAGE), None, 0)
            if not self.base:
                raise PdbError(f"PDB non chargé par dbghelp : {self.path} (erreur {ctypes.get_last_error()})")
        except BaseException:
            self.close()
            raise
        return self

    def close(self):
        if self.dh is not None and self._inited:
            try:
                if self.base:
                    self.dh.SymUnloadModule64(self.h, self.base)
            finally:
                self.dh.SymCleanup(self.h)
                self._inited = False
                self.base = 0

    def __exit__(self, *exc):
        self.close()

    # -- queries -- #
    def _ti(self, tid, what, ctype):
        v = ctype()
        ok = self.dh.SymGetTypeInfo(self.h, self.base, tid, what, ctypes.byref(v))
        return v.value if ok else None

    def type_id(self, name):
        SI = _symbol_info_type()
        buf = ctypes.create_string_buffer(ctypes.sizeof(SI) + 2 * 512)
        si = ctypes.cast(buf, ctypes.POINTER(SI)).contents
        si.SizeOfStruct = ctypes.sizeof(SI)
        si.MaxNameLen = 512
        if not self.dh.SymGetTypeFromNameW(self.h, self.base, name, buf):
            return None
        return si.TypeIndex

    def name(self, tid):
        p = ctypes.c_void_p()
        if not self.dh.SymGetTypeInfo(self.h, self.base, tid, TI_GET_SYMNAME, ctypes.byref(p)) or not p.value:
            return None
        try:
            return ctypes.wstring_at(p.value)
        finally:
            ctypes.windll.kernel32.LocalFree(ctypes.c_void_p(p.value))

    def symtag(self, tid):
        return self._ti(tid, TI_GET_SYMTAG, ctypes.c_ulong)

    def length(self, tid):
        return self._ti(tid, TI_GET_LENGTH, ctypes.c_uint64)

    def offset(self, tid):
        return self._ti(tid, TI_GET_OFFSET, ctypes.c_ulong)

    def bitpos(self, tid):
        return self._ti(tid, TI_GET_BITPOSITION, ctypes.c_ulong)

    def typeid(self, tid):
        return self._ti(tid, TI_GET_TYPEID, ctypes.c_ulong)

    def children(self, tid):
        n = self._ti(tid, TI_GET_CHILDRENCOUNT, ctypes.c_ulong)
        if not n:
            return []
        arr = (ctypes.c_ulong * (2 + n))()
        arr[0], arr[1] = n, 0
        if not self.dh.SymGetTypeInfo(self.h, self.base, tid, TI_FINDCHILDREN, ctypes.byref(arr)):
            return []
        return list(arr[2:2 + n])

    def udt(self, tid):
        """Follows typedefs to the UDT type index (or None)."""
        for _ in range(8):
            if tid is None:
                return None
            tag = self.symtag(tid)
            if tag == SYMTAG_UDT:
                return tid
            if tag != SYMTAG_TYPEDEF:
                return None
            tid = self.typeid(tid)
        return None

    def members(self, tid):
        """{name: {"offset", "type", "bitpos", "bits", "length"}} of the data members of a UDT (anonymous
        unions / structs are flattened by the PDB: their members appear here with their own offset)."""
        key = ("m", tid)
        if key in self._names:
            return self._names[key]
        out = {}
        for c in self.children(tid):
            if self.symtag(c) != SYMTAG_DATA:
                continue
            n = self.name(c)
            off = self.offset(c)
            if n is None or off is None:
                continue
            bp = self.bitpos(c)
            ln = self.length(c)
            out.setdefault(n, {"offset": off, "type": self.typeid(c), "bitpos": bp,
                               "bits": ln if bp is not None else None, "length": ln})
        self._names[key] = out
        return out

    def resolve(self, struct_name, path):
        """(offset of the member path "a.b.c" from the start of struct_name, member dict) or (None, why)."""
        tid = self.udt(self.type_id(struct_name))
        if tid is None:
            return None, f"type {struct_name} absent du PDB"
        total, m, where = 0, None, struct_name
        for part in path.split("."):
            if tid is None:
                return None, f"{where} n'est pas une structure"
            mems = self.members(tid)
            m = mems.get(part)
            if m is None:
                return None, f"{struct_name}.{path} absent du PDB"
            total += m["offset"]
            where = f"{where}.{part}"
            tid = self.udt(m["type"])
        return total, m

    def module_info(self):
        MI = _module_info_type()
        mi = MI()
        mi.SizeOfStruct = ctypes.sizeof(MI)
        if not self.dh.SymGetModuleInfoW64(self.h, self.base, ctypes.byref(mi)):
            return None
        g = mi.PdbSig70
        guid, key = _guid_key(g.Data1, g.Data2, g.Data3, list(g.Data4), mi.PdbAge)
        name = os.path.basename(self.path)
        return {"guid": guid, "age": mi.PdbAge, "key": key, "name": name, "symstore": f"{name}/{key}/{name}",
                "type_info": bool(mi.TypeInfo), "sym_type": mi.SymType}

    def enum_types(self, limit=64):
        """[(name, type index)] of the first `limit` types of the PDB (SymEnumTypesW)."""
        from ctypes import wintypes as W
        SI = _symbol_info_type()
        out = []
        CB = ctypes.WINFUNCTYPE(W.BOOL, ctypes.POINTER(SI), W.ULONG, ctypes.c_void_p)

        def cb(psi, _size, _ctx):
            s = psi.contents
            out.append((ctypes.wstring_at(ctypes.addressof(s) + SI.Name.offset, s.NameLen).rstrip("\0"), s.TypeIndex))
            return len(out) < limit
        fn = CB(cb)
        self.dh.SymEnumTypesW(self.h, self.base, ctypes.cast(fn, ctypes.c_void_p), None)
        return out


# ------------------------------------------------------------------ OffsetSet from a PDB
def _vad_layout(s, notes):
    """memmap layout of _MMVAD_SHORT from the PDB, or None (noted)."""
    L = {}
    for key, paths in VAD_PATHS.items():
        L[key] = None
        for p in paths:
            off, m = s.resolve("_MMVAD_SHORT", p)
            if off is not None:
                L[key] = off
                break
    if L["right"] is None and L["left"] is not None:
        L["right"] = L["left"] + 8                   # _RTL_BALANCED_NODE.Children[2]
    if None in (L["left"], L["right"], L["start"], L["end"]):
        notes.append("disposition _MMVAD_SHORT incomplète dans le PDB (VadNode / StartingVpn / EndingVpn) : "
                     "carte tirée des seules tables de pages")
        return None
    fl = s.udt(s.type_id("_MMVAD_FLAGS"))
    bits = s.members(fl) if fl is not None else {}
    for key, member in VAD_BITS.items():
        b = bits.get(member)
        L[f"{key}_shift"] = b["bitpos"] if b and b["bitpos"] is not None else None
        L[f"{key}_bits"] = b["bits"] if b and b["bitpos"] is not None else None
    L["private_bit"] = L.pop("private_shift")
    L.pop("private_bits", None)
    if L["flags"] is None or None in (L["type_shift"], L["type_bits"], L["protect_shift"], L["protect_bits"],
                                      L["private_bit"]):
        notes.append("_MMVAD_FLAGS (VadType / Protection / PrivateMemory) incomplet dans le PDB : arbre VAD "
                     "parcouru, protection par défaut")
        L["flags"] = None
    mv = s.udt(s.type_id("_MMVAD"))
    if mv is not None:
        core = s.members(mv).get("Core")
        if core is not None and core["offset"] != 0:
            notes.append(f"_MMVAD.Core @0x{core['offset']:X} (≠ 0) : disposition VAD inattendue, carte tirée des "
                         "seules tables de pages")
            return None
    return L


def offsets_from_pdb(pdb_path, build=None, log=None, dbghelp=None):
    """OffsetSet of the kernel described by pdb_path (see the module docstring). PdbError (an OffsetError)
    only when the PDB itself is unusable (absent, not MSF, dbghelp unavailable / load failure)."""
    if build is not None:
        try:
            build = int(build)
        except (TypeError, ValueError):
            raise PdbError(f"build invalide : {build!r}") from None
    notes, absent = [], []
    vals = {}
    with PdbSession(pdb_path, dbghelp) as s:
        info = s.module_info() or {}
        present = [t for t in PDB_TYPES if s.udt(s.type_id(t)) is not None]
        for attr, (st, mb) in FIELD_MAP.items():
            off = None
            for alias in (mb,) + ALIASES.get((st, mb), ()):
                off, _m = s.resolve(st, alias)
                if off is not None:
                    break
            vals[attr] = off
            if off is None:
                absent.append(f"{st}.{mb}")
        wow_absent, wow_fallback = [], []
        ew_peb, _m = s.resolve(*WOW64_FIELD_MAP["ewow64process_peb"])
        for attr, (st, mb) in WOW64_FIELD_MAP.items():
            off, _m = s.resolve(st, mb)
            if off is None and attr in WOW64_X86_FALLBACK and ew_peb is not None:
                off = WOW64_X86_FALLBACK[attr]
                wow_fallback.append(f"{st}.{mb}")
            vals[attr] = off
            if off is None:
                wow_absent.append(f"{st}.{mb}")
        vad = _vad_layout(s, notes)
    info["types_present"] = present
    if not present:
        notes.insert(0, "aucun des types noyau attendus dans ce PDB (PDB public sans types, ou pas le PDB du noyau) : "
                        + ", ".join(PDB_TYPES))
    if absent:
        notes.insert(0, f"absent du PDB : {', '.join(absent)}")
    if wow_absent:
        notes.append(f"WoW64 (optionnel) absent du PDB : {', '.join(wow_absent)} ; modules 32 bits non listés")
    if wow_fallback:
        notes.append(f"WoW64 32 bits : disposition x86 stable (NT 6+) faute de type dans le PDB : {', '.join(wow_fallback)}")
    if info.get("guid"):
        notes.append(f"PDB {info['name']} GUID {info['guid']} age {info['age']}")
    if log is not None:
        log.extend(notes)
    return OffsetSet(build=build, arch="x64", source=f"pdb:{os.path.abspath(pdb_path)}", notes=tuple(notes),
                     vad_layout=vad, pdb_info=info, **vals)


def pdb_identity(pdb_path, dbghelp=None):
    """{"guid", "age", "key", "name", "symstore", "type_info"} of a PDB (PdbError when unusable)."""
    with PdbSession(pdb_path, dbghelp) as s:
        info = s.module_info()
    if not info:
        raise PdbError(f"identité du PDB illisible (SymGetModuleInfoW64) : {pdb_path}")
    return info


# ------------------------------------------------------------------ RSDS of the mapped kernel
def parse_rsds(buf):
    """{"name", "guid", "age", "key", "symstore"} of a CodeView RSDS record, or None."""
    if len(buf) < 25 or buf[:4] != b"RSDS":
        return None
    d1, d2, d3 = struct.unpack_from("<IHH", buf, 4)
    d4 = buf[12:20]
    age = struct.unpack_from("<I", buf, 20)[0]
    raw = buf[24:24 + 260].split(b"\0", 1)[0]
    if not raw:
        return None
    name = os.path.basename(raw.decode("utf-8", "replace").replace("\\", "/"))
    guid, key = _guid_key(d1, d2, d3, list(d4), age)
    return {"name": name, "guid": guid, "age": age, "key": key, "symstore": f"{name}/{key}/{name}"}


def pe_codeview(read, base):
    """(info, None) or (None, why): RSDS of the PE image at base, read(addr, n) -> bytes."""
    dos = read(base, 0x40)
    if len(dos) < 0x40 or dos[:2] != b"MZ":
        return None, "en-tête MZ absent"
    lfanew = struct.unpack_from("<I", dos, 0x3C)[0]
    if not 0x40 <= lfanew <= 0x1000 - 0x108:
        return None, f"e_lfanew invraisemblable 0x{lfanew:X}"
    nt = read(base + lfanew, 0x108)
    if len(nt) < 0x108 or nt[:4] != b"PE\0\0":
        return None, "signature PE absente"
    machine, _nsec, tds = struct.unpack_from("<HHI", nt, 4)
    opt = 24
    magic = struct.unpack_from("<H", nt, opt)[0]
    if magic != 0x20B:
        return None, f"OptionalHeader non PE32+ (magic 0x{magic:X})"
    size_of_image = struct.unpack_from("<I", nt, opt + 56)[0]
    nrva = struct.unpack_from("<I", nt, opt + 108)[0]
    res = {"machine": machine, "timestamp": tds, "size_of_image": size_of_image}
    if nrva <= 6:
        return None, "pas de Debug Directory"
    rva, size = struct.unpack_from("<II", nt, opt + 112 + 6 * 8)
    if not rva or not size or rva >= size_of_image:
        return None, "Debug Directory vide"
    dd = read(base + rva, min(size, 28 * 16))
    for i in range(len(dd) // 28):
        typ, sz, addr = struct.unpack_from("<III", dd, i * 28 + 12)
        if typ != 2 or not addr or addr >= size_of_image:            # IMAGE_DEBUG_TYPE_CODEVIEW
            continue
        cv = parse_rsds(read(base + addr, min(max(sz, 25), 24 + 260)))
        if cv:
            return {**cv, **res}, None
    return None, "aucune entrée CodeView RSDS"


def _find_kernel_pe(src, dtb, anchor, max_back=0x4000000):
    read_virtual = importlib.import_module(f"{_PKG}.translate").read_virtual
    va = anchor & ~(PAGE - 1)
    rd = lambda a, n: read_virtual(src, dtb, a, n)                    # noqa: E731
    for k in range(max_back // PAGE):
        base = va - k * PAGE
        if base < 0xFFFF800000000000:
            break
        if rd(base, 2) != b"MZ":
            continue
        info, _why = pe_codeview(rd, base)
        if info and base <= anchor < base + info["size_of_image"]:
            return {**info, "kernel_base": base}
    return None


RSDS_RE = re.compile(rb"RSDS[\s\S]{20}(?:" + b"|".join(re.escape(n.encode()) for n in KERNEL_PDB_NAMES) + rb")\x00",
                     re.IGNORECASE)


def kernel_pdb_info(src, dtb=None, anchors=(), scan=True, max_hits=32):
    """{"ok", "method", "name", "guid", "age", "key", "symstore", "kernel_base", "candidates", "message"}:
    the PDB the kernel of the image expects (see the module docstring). Nothing is downloaded."""
    meta = getattr(src, "meta", {}) or {}
    anc = [a for a in list(anchors) + [meta.get("ps_loaded_module_list"), meta.get("ps_active_process_head"),
                                       meta.get("kd_debugger_data_block")] if isinstance(a, int) and a >= 0xFFFF800000000000]
    dtb = dtb or meta.get("dtb")
    tried = []
    if dtb and anc:
        for a in dict.fromkeys(anc):
            r = _find_kernel_pe(src, dtb, a)
            if r:
                kern = r["name"].lower() in KERNEL_PDB_NAMES
                return {"ok": True, "method": "pe", "kernel": kern, **r, "candidates": [],
                        "message": _rsds_msg(r, "en-tête PE du noyau")}
            tried.append(f"aucun en-tête PE couvrant 0x{a:X}")
    elif not anc:
        tried.append("aucune VA noyau de référence (en-tête PAGEDU64 / --head-va)")
    else:
        tried.append("DTB inconnu")
    if scan and getattr(src, "m", None) is not None:
        seen = {}
        for mt in RSDS_RE.finditer(src.m):
            r = parse_rsds(mt.group(0))
            if r:
                seen.setdefault(r["key"] + r["name"].lower(), dict(r, count=0))["count"] += 1
            if sum(v["count"] for v in seen.values()) >= max_hits:
                break
        if seen:
            cands = sorted(seen.values(), key=lambda v: -v["count"])
            best = cands[0]
            msg = _rsds_msg(best, "balayage RSDS de l'image")
            if len(cands) > 1:
                msg += f" ; {len(cands) - 1} autre(s) candidat(s) : " + ", ".join(f"{c['name']} {c['guid']} age {c['age']}"
                                                                              for c in cands[1:4])
            return {"ok": True, "method": "scan", "kernel": True, "kernel_base": None, **best, "candidates": cands,
                    "message": msg}
        tried.append("aucun enregistrement RSDS de noyau dans l'image")
    return {"ok": False, "method": None, "candidates": [],
            "message": "GUID RSDS du noyau introuvable dans l'image (" + " ; ".join(tried) + ")"}


def _rsds_msg(r, how):
    return (f"PDB attendu : {r['name']} GUID {r['guid']} age {r['age']} (clé symstore {r['symstore']} ; "
            f"lu via {how})")


# ------------------------------------------------------------------ CLI
def main(argv):
    try:
        if argv[:1] == ["--image"] and len(argv) >= 2:
            open_image = importlib.import_module(f"{_PKG}.phys_source").open_image
            discover_dtb = importlib.import_module(f"{_PKG}.translate").discover_dtb
            opts = dict(zip(argv[2::2], argv[3::2]))
            with open_image(argv[1]) as src:
                dtb = int(opts["--dtb"], 0) if "--dtb" in opts else (src.meta.get("dtb") or discover_dtb(src)["dtb"])
                anchors = [int(opts["--head-va"], 0)] if "--head-va" in opts else []
                r = kernel_pdb_info(src, dtb, anchors)
        elif argv and not argv[0].startswith("--"):
            opts = dict(zip(argv[1::2], argv[2::2]))
            o = offsets_from_pdb(argv[0], build=int(opts["--build"]) if "--build" in opts else None)
            r = {"ok": not o.missing, **o.as_dict()}
        else:
            sys.exit(__doc__)
    except (OffsetError, OSError, ValueError) as e:
        r = {"ok": False, "message": f"{type(e).__name__}: {e}" if not isinstance(e, OffsetError) else str(e)}
    print(json.dumps(r, ensure_ascii=False))
    return 0 if r.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
