"""Offline Windows x64 kernel structure offsets for the native engine (EPROCESS / ETHREAD / KTHREAD /
PEB / LDR), plus the build number read from the kernel KUSER_SHARED_DATA. No walk here: the process,
module, VAD and thread enumerations use these offsets later.

OffsetSet                     frozen dataclass; a field is None when unknown for that build. Offsets
                              are relative to the structure named by the prefix (kprocess_* inside
                              _KPROCESS = EPROCESS.Pcb, kthread_* inside _KTHREAD = ETHREAD.Tcb).
                              .require(*fields) raises OffsetError "offset manquant ..." on a None.
                              WoW64 fields (WOW64_FIELD_MAP: _EWOW64PROCESS.Peb, PEB32 / PEB_LDR_DATA32 /
                              LDR_DATA_TABLE_ENTRY32 in 32-bit widths) are OPTIONAL: not in .missing
                              (.missing_wow64 lists them), only a note when a JSON lacks them.
get_offsets(build, arch='x64', offsets_json=None, pdb=None)
                              curated table (CURATED, hard-coded below) for the builds known for
                              sure; any other build is REFUSED with a clear message (never the
                              offsets of the nearest build: 22000 and 22621 differ), unless
                              offsets_json points to a user-provided XDynStructs file, or pdb to the
                              kernel PDB (ntkrnlmp.pdb) of that build: pdb WINS over the table and the
                              JSON, any build (pdb_offsets.offsets_from_pdb, dbghelp, offline); the
                              PDB set also carries .vad_layout (_MMVAD_SHORT / _MMVAD_FLAGS) and .pdb_info.
kernel_pdb_info(src, ...)     (pdb_offsets) name / GUID / age of the PDB the kernel of a physical image
                              expects (RSDS of the mapped ntoskrnl): what to fetch, nothing is fetched.
load_offsets_json(path, build=None)
                              reads ONE file in the XDynStructs format (structs/AMD64/<build>.json:
                              {"name": "10.0.<build>", "structs": [{"name": "struct _EPROCESS",
                              "positions": [{"name", "offset", "size", "type"}...]}...]}) supplied
                              at run time. Nothing of that database is shipped here.
detect_build(src, dtb=None, build=None) / detect_build_info(...)
                              NtBuildNumber (@0x260, HYPOTHESIS on recent versions), NtMajorVersion
                              (@0x26C), NtMinorVersion (@0x270) of KUSER_SHARED_DATA at its kernel
                              address 0xFFFFF78000000000, read through translate(). build= skips the
                              detection (explicit build).

CURATED[19041/19042/19043]: the 4 EPROCESS offsets checked in the design (0x440/0x448/0x5E0/0x7D8),
the other fields cross-checked between two public descriptions of these builds (the Vergilius-style
layout of ntkrnlmp and a local XDynStructs copy, values identical); see SOURCES. WoW64 fields:
_EWOW64PROCESS.Peb @0x0 (public layout, HYPOTHESIS), x86 PEB32 / LDR32 layout (stable since NT 6).
"""
import json
import re
import struct
from dataclasses import dataclass, field, fields as dc_fields

from .translate import read_virtual, discover_dtb

KUSER_SHARED_DATA_KVA = 0xFFFFF78000000000
KUSD_NT_BUILD_NUMBER = 0x260          # HYPOTHESIS on recent versions (stable 10240..22000 per XDynStructs)
KUSD_NT_MAJOR = 0x26C
KUSD_NT_MINOR = 0x270

MISSING_BUILD_MSG = ("offsets indisponibles hors ligne pour le build {build} ; fournis le PDB du noyau de ce build "
                     "(paramètre pdb, ntkrnlmp.pdb : couvre tout build) ou un JSON XDynStructs via le paramètre "
                     "offsets_json, ou utilise un invité Win10 build 19041")


class OffsetError(Exception):
    pass


# attribute -> (structure, member) in the XDynStructs / PDB naming
FIELD_MAP = {
    "eprocess_pcb": ("_EPROCESS", "Pcb"),
    "eprocess_unique_process_id": ("_EPROCESS", "UniqueProcessId"),
    "eprocess_active_process_links": ("_EPROCESS", "ActiveProcessLinks"),
    "eprocess_thread_list_head": ("_EPROCESS", "ThreadListHead"),
    "eprocess_vad_root": ("_EPROCESS", "VadRoot"),
    "eprocess_image_file_name": ("_EPROCESS", "ImageFileName"),
    "eprocess_peb": ("_EPROCESS", "Peb"),
    "eprocess_wow64_process": ("_EPROCESS", "WoW64Process"),
    "kprocess_directory_table_base": ("_KPROCESS", "DirectoryTableBase"),
    "ethread_tcb": ("_ETHREAD", "Tcb"),
    "ethread_cid": ("_ETHREAD", "Cid"),
    "ethread_thread_list_entry": ("_ETHREAD", "ThreadListEntry"),
    "kthread_trap_frame": ("_KTHREAD", "TrapFrame"),
    "kthread_initial_stack": ("_KTHREAD", "InitialStack"),
    "kthread_teb": ("_KTHREAD", "Teb"),
    "peb_ldr": ("_PEB", "Ldr"),
    "peb_ldr_data_in_load_order_module_list": ("_PEB_LDR_DATA", "InLoadOrderModuleList"),
    "ldr_in_load_order_links": ("_LDR_DATA_TABLE_ENTRY", "InLoadOrderLinks"),
    "ldr_dll_base": ("_LDR_DATA_TABLE_ENTRY", "DllBase"),
    "ldr_size_of_image": ("_LDR_DATA_TABLE_ENTRY", "SizeOfImage"),
    "ldr_full_dll_name": ("_LDR_DATA_TABLE_ENTRY", "FullDllName"),
    "ldr_base_dll_name": ("_LDR_DATA_TABLE_ENTRY", "BaseDllName"),
}
# WoW64 (32-bit side of a WoW64 process): OPTIONAL, not counted in OffsetSet.missing (a JSON without them
# stays complete for the x64 walk; the 32-bit module list is then not walked, with a warning)
WOW64_FIELD_MAP = {
    "ewow64process_peb": ("_EWOW64PROCESS", "Peb"),
    "peb32_ldr": ("_PEB32", "Ldr"),
    "peb32_ldr_data_in_load_order_module_list": ("_PEB_LDR_DATA32", "InLoadOrderModuleList"),
    "ldr32_in_load_order_links": ("_LDR_DATA_TABLE_ENTRY32", "InLoadOrderLinks"),
    "ldr32_dll_base": ("_LDR_DATA_TABLE_ENTRY32", "DllBase"),
    "ldr32_size_of_image": ("_LDR_DATA_TABLE_ENTRY32", "SizeOfImage"),
    "ldr32_full_dll_name": ("_LDR_DATA_TABLE_ENTRY32", "FullDllName"),
    "ldr32_base_dll_name": ("_LDR_DATA_TABLE_ENTRY32", "BaseDllName"),
}
# without these a JSON is useless for the process walk: refused
CORE_FIELDS =("eprocess_unique_process_id", "eprocess_active_process_links", "eprocess_image_file_name",
               "kprocess_directory_table_base")
# Win7-era files spell some members differently
ALIASES = {("_EPROCESS", "WoW64Process"): ("Wow64Process",)}


@dataclass(frozen=True)
class OffsetSet:
    build: int
    arch: str = "x64"
    source: str = "?"
    eprocess_pcb: int = None
    eprocess_unique_process_id: int = None
    eprocess_active_process_links: int = None
    eprocess_thread_list_head: int = None
    eprocess_vad_root: int = None
    eprocess_image_file_name: int = None
    eprocess_peb: int = None
    eprocess_wow64_process: int = None
    kprocess_directory_table_base: int = None
    ethread_tcb: int = None
    ethread_cid: int = None
    ethread_thread_list_entry: int = None
    kthread_trap_frame: int = None
    kthread_initial_stack: int = None
    kthread_teb: int = None
    peb_ldr: int = None
    peb_ldr_data_in_load_order_module_list: int = None
    ldr_in_load_order_links: int = None
    ldr_dll_base: int = None
    ldr_size_of_image: int = None
    ldr_full_dll_name: int = None
    ldr_base_dll_name: int = None
    ewow64process_peb: int = None
    peb32_ldr: int = None
    peb32_ldr_data_in_load_order_module_list: int = None
    ldr32_in_load_order_links: int = None
    ldr32_dll_base: int = None
    ldr32_size_of_image: int = None
    ldr32_full_dll_name: int = None
    ldr32_base_dll_name: int = None
    notes: tuple = field(default_factory=tuple)
    # PDB source only (pdb_offsets): memmap _MMVAD_SHORT layout and PDB identity; None otherwise
    vad_layout: dict = field(default=None, compare=False, hash=False)
    pdb_info: dict = field(default=None, compare=False, hash=False)

    @property
    def missing(self):
        return tuple(k for k in FIELD_MAP if getattr(self, k) is None)

    @property
    def missing_wow64(self):
        """WoW64 fields (optional) unknown for this build."""
        return tuple(k for k in WOW64_FIELD_MAP if getattr(self, k) is None)

    @property
    def eprocess_directory_table_base(self):
        """DirectoryTableBase from the start of EPROCESS (Pcb + KPROCESS offset), or None."""
        if self.eprocess_pcb is None or self.kprocess_directory_table_base is None:
            return None
        return self.eprocess_pcb + self.kprocess_directory_table_base

    def require(self, *names):
        """Raise OffsetError when one of the fields is unknown for this build."""
        for n in names:
            if n not in FIELD_MAP and n not in WOW64_FIELD_MAP:
                raise OffsetError(f"champ inconnu : {n}")
            if getattr(self, n) is None:
                st, mb = FIELD_MAP.get(n) or WOW64_FIELD_MAP[n]
                raise OffsetError(f"offset manquant pour {st}.{mb} ({n}) au build {self.build} "
                                  f"(source : {self.source})")
        return self

    def as_dict(self):
        out = {f.name: getattr(self, f.name) for f in dc_fields(self)}
        out["notes"] = list(self.notes)
        out["missing"] = list(self.missing)
        out["missing_wow64"] = list(self.missing_wow64)
        return out


# ------------------------------------------------------------------ curated table (x64)
# Windows 10 2004 / 20H2 / 21H1 (19041 / 19042 / 19043): one ntkrnlmp layout for these fields.
_W10_2004 = dict(
    eprocess_pcb=0x0,
    eprocess_unique_process_id=0x440,          # checked in the design
    eprocess_active_process_links=0x448,       # checked in the design
    eprocess_thread_list_head=0x5E0,           # checked in the design
    eprocess_vad_root=0x7D8,                   # checked in the design
    eprocess_image_file_name=0x5A8,            # UCHAR[15], truncated name
    eprocess_peb=0x550,
    eprocess_wow64_process=0x580,
    kprocess_directory_table_base=0x28,
    ethread_tcb=0x0,
    ethread_cid=0x478,
    ethread_thread_list_entry=0x4E8,
    kthread_trap_frame=0x90,
    kthread_initial_stack=0x28,
    kthread_teb=0xF0,
    peb_ldr=0x18,
    peb_ldr_data_in_load_order_module_list=0x10,
    ldr_in_load_order_links=0x0,
    ldr_dll_base=0x30,
    ldr_size_of_image=0x40,
    ldr_full_dll_name=0x48,
    ldr_base_dll_name=0x58,
    # WoW64: EPROCESS.WoW64Process -> _EWOW64PROCESS, Peb (PEB32 pointer) first member (public layout,
    # HYPOTHESIS, not validated on a real image). PEB32 / PEB_LDR_DATA32 / LDR_DATA_TABLE_ENTRY32: 32-bit
    # widths (pointers and UNICODE_STRING32 Buffer on 4 bytes), the same x86 layout on every NT 6+ build.
    ewow64process_peb=0x0,
    peb32_ldr=0xC,
    peb32_ldr_data_in_load_order_module_list=0xC,
    ldr32_in_load_order_links=0x0,
    ldr32_dll_base=0x18,
    ldr32_size_of_image=0x20,
    ldr32_full_dll_name=0x24,
    ldr32_base_dll_name=0x2C,
)
CURATED = {("x64", 19041): _W10_2004, ("x64", 19042): _W10_2004, ("x64", 19043): _W10_2004}
SOURCES = {
    "19041-19043": "UniqueProcessId/ActiveProcessLinks/ThreadListHead/VadRoot vérifiés à la conception ; "
                   "autres champs recoupés entre deux descriptions publiques de ntkrnlmp (valeurs identiques)",
}


def get_offsets(build, arch="x64", offsets_json=None, pdb=None):
    """OffsetSet of a build: the kernel PDB pdb (wins, any build), the curated table, or the XDynStructs file
    offsets_json; else OffsetError."""
    if arch not in ("x64", "amd64", "AMD64"):
        raise OffsetError(f"architecture non prise en charge : {arch} (x64 seulement)")
    if pdb:
        from .pdb_offsets import offsets_from_pdb
        o = offsets_from_pdb(pdb, build)
        core_absent = [f"{FIELD_MAP[a][0]}.{FIELD_MAP[a][1]}" for a in CORE_FIELDS if getattr(o, a) is None]
        if core_absent:
            raise OffsetError(f"PDB inexploitable pour le parcours des processus : champ(s) requis absent(s) : "
                              f"{', '.join(core_absent)} ({pdb} ; est-ce bien le ntkrnlmp.pdb du noyau ?)")
        return o
    if offsets_json:
        return load_offsets_json(offsets_json, build)
    try:
        build = int(build)
    except (TypeError, ValueError):
        raise OffsetError(f"build invalide : {build!r}") from None
    table = CURATED.get(("x64", build))
    if table is None:
        raise OffsetError(MISSING_BUILD_MSG.format(build=build))
    return OffsetSet(build=build, arch="x64", source="curated", **table)


# ------------------------------------------------------------------ XDynStructs loader
def _struct_index(doc):
    idx = {}
    for s in doc.get("structs") or []:
        if not isinstance(s, dict) or not isinstance(s.get("name"), str):
            continue                                   # the real files hold an empty {} entry
        name = re.sub(r"^(struct|union)\s+", "", s["name"].strip())
        idx.setdefault(name, s)
    return idx


def _member_offset(struct, member):
    """Offset of a member: exact name, or name[...] for an array; bitfields (name:N) are not members."""
    for p in struct.get("positions") or []:
        if not isinstance(p, dict):
            continue
        n = p.get("name")
        if not isinstance(n, str) or "bitsize" in p:
            continue
        if n == member or n.startswith(member + "["):
            off = p.get("offset")
            if isinstance(off, int) and not isinstance(off, bool) and off >= 0:
                return off
            return None
    return None


def load_offsets_json(path, build=None):
    """OffsetSet from a user-provided XDynStructs JSON (one build). build (optional) must match the
    file's "name" ("10.0.<build>")."""
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as e:
        raise OffsetError(f"JSON d'offsets illisible : {path} ({e.strerror or e})") from None
    try:
        doc = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError) as e:
        raise OffsetError(f"JSON d'offsets malformé : {path} ({type(e).__name__}: {str(e)[:120]})") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("structs"), list):
        raise OffsetError(f"JSON d'offsets inattendu : {path} (format XDynStructs attendu : "
                          "{\"name\": \"10.0.<build>\", \"structs\": [...]})")
    name = doc.get("name")
    m = re.search(r"(\d+)\s*$", name) if isinstance(name, str) else None
    file_build = int(m.group(1)) if m and "." in name else None
    if build is not None:
        try:
            build = int(build)
        except (TypeError, ValueError):
            raise OffsetError(f"build invalide : {build!r}") from None
        if file_build is not None and file_build != build:
            raise OffsetError(f"le JSON d'offsets décrit le build {file_build}, pas {build} : {path}")
    elif file_build is None:
        raise OffsetError(f"build introuvable dans le JSON d'offsets ({path}) : passe le build explicitement")
    build = build if build is not None else file_build
    idx = _struct_index(doc)
    vals, absent = {}, []
    for attr, (st, mb) in FIELD_MAP.items():
        s = idx.get(st)
        off = None
        if s is not None:
            for alias in (mb,) + ALIASES.get((st, mb), ()):
                off = _member_offset(s, alias)
                if off is not None:
                    break
        vals[attr] = off
        if off is None:
            absent.append(f"{st}.{mb}")
    core_absent = [f"{FIELD_MAP[a][0]}.{FIELD_MAP[a][1]}" for a in CORE_FIELDS if vals[a] is None]
    if core_absent:
        raise OffsetError(f"JSON d'offsets incomplet pour le build {build} : champ(s) requis absent(s) : "
                          f"{', '.join(core_absent)} ({path})")
    wow_absent = []
    for attr, (st, mb) in WOW64_FIELD_MAP.items():        # optional: never a refusal, only a note
        s = idx.get(st)
        vals[attr] = _member_offset(s, mb) if s is not None else None
        if vals[attr] is None:
            wow_absent.append(f"{st}.{mb}")
    notes = (f"absent du JSON : {', '.join(absent)}",) if absent else ()
    if wow_absent:
        notes += (f"WoW64 (optionnel) absent du JSON : {', '.join(wow_absent)} ; modules 32 bits non listés",)
    return OffsetSet(build=build, arch="x64", source=f"xdynstructs:{path}", notes=notes, **vals)


# ------------------------------------------------------------------ build detection
def detect_build_info(src, dtb=None, build=None):
    """{"build", "major", "minor", "raw_build", "method", "dtb", "assumption"}; OffsetError when the
    page is unreadable or the values are implausible. build= bypasses the detection."""
    if build is not None:
        try:
            return {"build": int(build), "method": "explicit", "major": None, "minor": None, "raw_build": None,
                    "dtb": dtb, "assumption": None}
        except (TypeError, ValueError):
            raise OffsetError(f"build invalide : {build!r}") from None
    if dtb is None:
        dtb = discover_dtb(src)["dtb"]
        if dtb is None:
            raise OffsetError("build non détecté : aucun DTB trouvé dans l'image ; passe le build explicitement")
    b = read_virtual(src, dtb, KUSER_SHARED_DATA_KVA, KUSD_NT_MINOR + 4)
    if len(b) < KUSD_NT_MINOR + 4:
        raise OffsetError("build non détecté : KUSER_SHARED_DATA (0xFFFFF78000000000) non mappée ou absente "
                          "de l'image ; passe le build explicitement")
    raw_build = struct.unpack_from("<I", b, KUSD_NT_BUILD_NUMBER)[0]
    major = struct.unpack_from("<I", b, KUSD_NT_MAJOR)[0]
    minor = struct.unpack_from("<I", b, KUSD_NT_MINOR)[0]
    nb = raw_build & 0xFFFF                  # high bits: free / checked flag on the kernel global
    if major not in (6, 10) or minor > 3 or not 2600 <= nb:
        raise OffsetError(f"build non détecté : valeurs invraisemblables dans KUSER_SHARED_DATA (major {major}, "
                          f"minor {minor}, NtBuildNumber 0x{raw_build:X} @0x{KUSD_NT_BUILD_NUMBER:X}, offset "
                          "supposé) ; passe le build explicitement")
    return {"build": nb, "major": major, "minor": minor, "raw_build": raw_build, "method": "kuser_shared_data",
            "dtb": dtb, "assumption": f"NtBuildNumber @0x{KUSD_NT_BUILD_NUMBER:X} (hypothèse sur les versions récentes)"}


def detect_build(src, dtb=None, build=None):
    """Build number (int) from KUSER_SHARED_DATA, or the explicit build; OffsetError otherwise."""
    return detect_build_info(src, dtb, build)["build"]
