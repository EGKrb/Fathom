"""Windows x64 process enumeration over a physical image: walk of the kernel ActiveProcessLinks list
(PsActiveProcessHead) through translate(), with the offsets of an OffsetSet. Process + per-process CR3
only: no VAD, no module (Ldr), no thread here.

ProcessInfo                   pid, name (ImageFileName, 15 bytes, ASCII up to the first NUL), eprocess_va,
                              dtb (KPROCESS.DirectoryTableBase, raw value: the CR3 of the process, it
                              maps the user half and the kernel half; translate() masks the PCID bits),
                              peb_va, is_wow64 (WoW64Process != 0). peb_va / is_wow64 are None when the
                              OffsetSet does not know Peb / WoW64Process.
enumerate_processes(src, offsets, kernel_dtb=None, head_va=None, max_nodes=4096)
                              kernel_dtb: explicit, else src.meta["dtb"] (PAGEDU64 header, QEMU note);
                              head_va (PsActiveProcessHead): explicit, else
                              src.meta["ps_active_process_head"] (PAGEDU64 header @0x28). Neither ->
                              ProcessError with what to pass (no automatic discovery for raw / ELF here:
                              KdDebuggerDataBlock / nt!PsActiveProcessHead is a later step).
                              Walk: Flink from head_va, EPROCESS = node - ActiveProcessLinks, until back at
                              head_va. Guards: visited set + max_nodes cap (a corrupted / cyclic list never
                              loops), a non-kernel or unaligned pointer stops the forward walk, a node whose
                              page is absent is skipped and recorded; when the forward walk does not close
                              on head_va, the rest is recovered backwards (Blink from head_va).
                              Returns a ProcessList (a list of ProcessInfo) with .skipped ([{eprocess_va,
                              node_va, reason}]), .stop ("head" / "cycle" / "cap" / "broken"),
                              .truncated (cap reached), .recovered_backward, .head_va, .kernel_dtb.
find_process(src, offsets, pid=None, name=None, **kw)
                              pid: exact; name: case ignored, compared on 15 characters (a stored name of
                              14+ characters, truncated by the kernel, also matches a longer full name).
                              0 match -> None, 1 -> ProcessInfo, several (same name) -> list.
read_wow64_peb(src, proc, offsets, kernel_dtb=None)
                              WoW64 process: EPROCESS.WoW64Process -> _EWOW64PROCESS.Peb (kernel DTB) ->
                              (PEB32 VA, None), else (None, reason); never raises.
"""
import struct
from dataclasses import dataclass, asdict

from .translate import read_virtual

KERNEL_MIN = 0xFFFF800000000000
MAX_NODES = 4096
NAME_LEN = 15

NO_DTB_MSG = ("DTB noyau inconnu : la source n'en fournit pas (meta['dtb']) ; passe kernel_dtb=... "
              "(ex. discover_dtb(src)['dtb'])")
NO_HEAD_MSG = ("PsActiveProcessHead inconnu pour cette image (format {fmt}) : passe head_va=<VA noyau de "
               "nt!PsActiveProcessHead> ; la découverte automatique (KdDebuggerDataBlock) pour raw / ELF "
               "n'est pas encore implémentée")


class ProcessError(Exception):
    pass


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    name: str
    eprocess_va: int
    dtb: int
    peb_va: int = None
    is_wow64: bool = None

    def as_dict(self):
        return asdict(self)


class ProcessList(list):
    """list of ProcessInfo + what the walk saw (skipped nodes, why it stopped)."""

    def __init__(self, *a):
        super().__init__(*a)
        self.skipped = []
        self.stop = None
        self.truncated = False
        self.recovered_backward = 0
        self.head_va = None
        self.kernel_dtb = None


def _read(src, dtb, va, n):
    b = read_virtual(src, dtb, va, n)
    return b if len(b) == n else None


def _q(src, dtb, va):
    b = _read(src, dtb, va, 8)
    return struct.unpack("<Q", b)[0] if b is not None else None


def _list_entry(src, dtb, va):
    b = _read(src, dtb, va, 16)
    return struct.unpack("<QQ", b) if b is not None else None


def _bad_ptr(v):
    """Why v cannot be a kernel LIST_ENTRY address, or None."""
    if v is None or v < KERNEL_MIN:
        return f"pointeur hors noyau 0x{(v or 0):X}"
    if v & 7:
        return f"pointeur non aligné 0x{v:X}"
    return None


def decode_name(raw):
    return raw.split(b"\0", 1)[0].decode("ascii", "replace")


def _layout(offsets):
    offsets.require("eprocess_unique_process_id", "eprocess_active_process_links", "eprocess_image_file_name",
                    "eprocess_pcb", "kprocess_directory_table_base")
    return {"pid": offsets.eprocess_unique_process_id, "links": offsets.eprocess_active_process_links,
            "name": offsets.eprocess_image_file_name, "dtb": offsets.eprocess_directory_table_base,
            "peb": offsets.eprocess_peb, "wow64": offsets.eprocess_wow64_process}


def _read_process(src, kdtb, ep, lay):
    """ProcessInfo of the EPROCESS at ep, or the reason (str) why a field is unreadable."""
    pid = _q(src, kdtb, ep + lay["pid"])
    if pid is None:
        return f"UniqueProcessId illisible (0x{ep + lay['pid']:X})"
    raw = _read(src, kdtb, ep + lay["name"], NAME_LEN)
    if raw is None:
        return f"ImageFileName illisible (0x{ep + lay['name']:X})"
    dtb = _q(src, kdtb, ep + lay["dtb"])
    if dtb is None:
        return f"DirectoryTableBase illisible (0x{ep + lay['dtb']:X})"
    peb = wow = None
    if lay["peb"] is not None:
        peb = _q(src, kdtb, ep + lay["peb"])
        if peb is None:
            return f"Peb illisible (0x{ep + lay['peb']:X})"
    if lay["wow64"] is not None:
        w = _q(src, kdtb, ep + lay["wow64"])
        if w is None:
            return f"WoW64Process illisible (0x{ep + lay['wow64']:X})"
        wow = w != 0
    return ProcessInfo(pid=pid, name=decode_name(raw), eprocess_va=ep, dtb=dtb, peb_va=peb, is_wow64=wow)


def _resolve(src, kernel_dtb, head_va):
    meta = getattr(src, "meta", {}) or {}
    kdtb = kernel_dtb if kernel_dtb is not None else meta.get("dtb")
    if not kdtb:
        raise ProcessError(NO_DTB_MSG)
    head = head_va if head_va is not None else meta.get("ps_active_process_head")
    if not head:
        raise ProcessError(NO_HEAD_MSG.format(fmt=meta.get("format", "?")))
    return kdtb, head


def enumerate_processes(src, offsets, kernel_dtb=None, head_va=None, max_nodes=MAX_NODES):
    """ProcessList of the processes linked from PsActiveProcessHead (see the module docstring)."""
    lay = _layout(offsets)
    kdtb, head = _resolve(src, kernel_dtb, head_va)
    out = ProcessList()
    out.head_va, out.kernel_dtb = head, kdtb
    h = _list_entry(src, kdtb, head)
    if h is None:
        raise ProcessError(f"PsActiveProcessHead 0x{head:X} illisible sous le DTB 0x{kdtb:X} (page absente ou "
                           "non mappée) ; vérifie head_va / kernel_dtb")
    visited = set()
    steps = [0]                       # nodes read, both directions: the cap does not rely on visited

    def visit(node):
        """(next Flink, Blink) of node or None; appends the process or records the skip."""
        visited.add(node)
        steps[0] += 1
        ep = node - lay["links"]
        le = _list_entry(src, kdtb, node)
        if le is None:
            out.skipped.append({"eprocess_va": ep, "node_va": node, "reason": "page absente ou non mappée"})
            return None
        p = _read_process(src, kdtb, ep, lay)
        if isinstance(p, str):
            out.skipped.append({"eprocess_va": ep, "node_va": node, "reason": p})
        else:
            out.append(p)
        return le

    node = h[0]
    while True:
        if node == head:
            out.stop = "head"
            break
        bad = _bad_ptr(node)
        if bad:
            out.skipped.append({"eprocess_va": None, "node_va": node, "reason": f"Flink invalide : {bad}"})
            out.stop = "broken"
            break
        if node in visited:
            out.stop = "cycle"
            break
        if steps[0] >= max_nodes:
            out.stop, out.truncated = "cap", True
            break
        le = visit(node)
        if le is None:
            out.stop = "broken"
            break
        node = le[0]
    if out.stop in ("broken", "cycle"):
        # the forward walk did not close on the head: take the remaining nodes from the other end
        back_start = len(out)
        node = h[1]
        while node != head and node not in visited:
            bad = _bad_ptr(node)
            if bad:
                out.skipped.append({"eprocess_va": None, "node_va": node, "reason": f"Blink invalide : {bad}"})
                break
            if steps[0] >= max_nodes:
                out.truncated = True
                break
            le = visit(node)
            if le is None:
                break
            node = le[1]
        back = out[back_start:]
        del out[back_start:]
        out.extend(reversed(back))
        out.recovered_backward = len(back)
    return out


WOW64_USER_MAX = 0x100000000          # a PEB32 is a 32-bit pointer


def read_wow64_peb(src, proc, offsets, kernel_dtb=None):
    """(PEB32 VA, None) of a WoW64 process: EPROCESS.WoW64Process -> _EWOW64PROCESS.Peb, read under the
    kernel DTB (kernel_dtb, else src.meta["dtb"], else proc.dtb); (None, reason) otherwise. Never raises
    for an unreadable / implausible value (the 64-bit view stays usable)."""
    if offsets.eprocess_wow64_process is None or offsets.ewow64process_peb is None:
        miss = "EPROCESS.WoW64Process" if offsets.eprocess_wow64_process is None else "_EWOW64PROCESS.Peb"
        return None, f"offset {miss} inconnu pour le build {offsets.build} : PEB 32 bits non lu"
    meta = getattr(src, "meta", {}) or {}
    kdtb = kernel_dtb or meta.get("dtb") or proc.dtb
    at = proc.eprocess_va + offsets.eprocess_wow64_process
    ew = _q(src, kdtb, at)
    if ew is None:
        return None, f"EPROCESS.WoW64Process illisible (0x{at:X})"
    if not ew:
        return None, "WoW64Process nul : processus non WoW64"
    bad = _bad_ptr(ew)
    if bad:
        return None, f"WoW64Process invalide ({bad}) : PEB 32 bits non lu"
    peb32 = _q(src, kdtb, ew + offsets.ewow64process_peb)
    if peb32 is None:
        return None, f"_EWOW64PROCESS 0x{ew:X} illisible (page absente ou non mappée)"
    if not peb32 or peb32 >= WOW64_USER_MAX or peb32 & 0xFFF:
        return None, (f"_EWOW64PROCESS.Peb invraisemblable 0x{peb32:X} (attendu : pointeur 32 bits non nul, aligné "
                      "sur une page comme tout PEB)")
    return peb32, None


def _name_matches(stored, wanted):
    s, w = stored.casefold()[:NAME_LEN], wanted.casefold()[:NAME_LEN]
    return s == w or (len(s) >= NAME_LEN - 1 and w.startswith(s))


def find_process(src, offsets, pid=None, name=None, **kw):
    """Process(es) by pid (exact) and / or name (case ignored): None, one ProcessInfo, or a list."""
    if pid is None and not name:
        raise ProcessError("critère manquant : passe pid=... ou name=...")
    hits = [p for p in enumerate_processes(src, offsets, **kw)
            if (pid is None or p.pid == pid) and (not name or _name_matches(p.name, name))]
    if not hits:
        return None
    return hits[0] if len(hits) == 1 else hits
