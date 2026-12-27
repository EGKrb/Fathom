"""Validation of memimage/processes.py, offline and deterministic (no real image, no admin, no network).

  python -I proccheck.py        self-test: prints one JSON line (ok, checks, groups, failed); exit 0 if
                                every check passes. Temporary files live in a TemporaryDirectory.

Fixture: the page tables of physcheck.py + a small ActiveProcessLinks list in kernel memory (5 EPROCESS
at 19041 offsets: System, two svchost.exe, a WoW64 process with a name truncated to 14 characters, a
15-character name without NUL),
head at PsActiveProcessHead of the PAGEDU64 header; one process has a real user PML4 (its own CR3).
Groups:
  enum.*      PAGEDU64 (DTB + head from the header) and raw (explicit kernel_dtb / head_va, clear errors
              when missing) -> exactly the expected (pid, name, dtb, peb, wow64); per-process CR3
              translates its user VA; another offset layout (synthetic) works the same.
  find.*      find_process by pid, by name (case ignored, truncated name), same name -> list, none -> None.
  guard.*     cyclic list (Flink pointing back) stops, max_nodes cap, node whose page is absent skipped and
              recorded, null Flink -> rest recovered backwards, unreadable head -> clear error.
  mutation.*  wrong ActiveProcessLinks / UniqueProcessId offset -> result differs from the expectation.
"""
import json
import os
import struct
import sys
import tempfile
from dataclasses import replace

EMU_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if EMU_DIR not in sys.path:
    sys.path.insert(0, EMU_DIR)

from memimage.processes import (enumerate_processes, find_process, ProcessInfo, ProcessError,  # noqa: E402
                                ProcessList)
from memimage.offsets import get_offsets, OffsetSet, OffsetError  # noqa: E402
from memimage.phys_source import open_image  # noqa: E402
from memimage.translate import translate, read_virtual, discover_dtb  # noqa: E402
from memimage.physcheck import build_phys, pagedump_bytes, pte, PD_LAYOUT, PS_APH, PAGE  # noqa: E402

NPAGES = 56
KDTB = PD_LAYOUT["pml4"] << 12
HEAD_PFN = 50                          # PsActiveProcessHead page (PT index 2 of the physcheck PT)
EP_BASE = 0xFFFFF80000010000           # EPROCESS i at EP_BASE + i * 0x1000 + 0x80 (PT index 0x10 + i)
EP_PFN0 = 40
HOLE_PFN = PD_LAYOUT["hole"]           # pfn 20: absent from the PAGEDU64 runs
UPML4, UPDPT, UPD, UPT, UPAGE = 45, 46, 47, 48, 49
USER_PEB = 0x000000E5A2C3F000
USER_MARK = b"USER-PEB"
UNMAPPED = 0xFFFFF80000300000

PROCS = [
    dict(pid=4, raw=b"System", name="System", dtb=KDTB, peb=0, wow=0),
    dict(pid=0x2F0, raw=b"svchost.exe", name="svchost.exe", dtb=(UPML4 << 12) | 0x2, peb=USER_PEB, wow=0),
    dict(pid=0x31C, raw=b"svchost.exe", name="svchost.exe", dtb=0x123456000, peb=0x7FF7A0001000, wow=0),
    dict(pid=0x2A8, raw=b"SearchProtocol", name="SearchProtocol", dtb=0x77777000, peb=0x301000,
         wow=0xFFFF9A0000001230),
    dict(pid=0x400, raw=b"FifteenCharName", name="FifteenCharName", dtb=0x88888000, peb=0x7FF6B0002000, wow=0),
]
# another layout (literal, synthetic, NOT a uniform shift of 19041): the walk follows the OffsetSet
ALT = OffsetSet(build=30000, source="test", eprocess_pcb=0, eprocess_unique_process_id=0x2E0,
                eprocess_active_process_links=0x2E8, eprocess_image_file_name=0x450, eprocess_peb=0x3F0,
                eprocess_wow64_process=0x420, kprocess_directory_table_base=0x30)


def ep_va(i):
    return EP_BASE + i * PAGE + 0x80


def expected(procs=PROCS, idx=None):
    return [(p["pid"], p["name"], ep_va(i), p["dtb"], p["peb"], p["wow"] != 0)
            for i, p in enumerate(procs) if idx is None or i in idx]


def as_tuples(lst):
    return [(p.pid, p.name, p.eprocess_va, p.dtb, p.peb_va, p.is_wow64) for p in lst]


def proc_phys(off, procs=PROCS, cyclic=False, missing=None, null_flink=None):
    """Physical memory: physcheck page tables + the process list (EPROCESS laid out with off)."""
    phys = build_phys(NPAGES, PD_LAYOUT)
    q = lambda pa, v: struct.pack_into("<Q", phys, pa, v)  # noqa: E731
    pt = PD_LAYOUT["pt"] * PAGE
    q(pt + ((PS_APH >> 12) & 0x1FF) * 8, pte(HEAD_PFN))
    links = [ep_va(i) + off.eprocess_active_process_links for i in range(len(procs))]
    n = len(procs)
    for i, p in enumerate(procs):
        pfn = HOLE_PFN if i == missing else EP_PFN0 + i
        q(pt + ((ep_va(i) >> 12) & 0x1FF) * 8, pte(pfn) | (1 << 63))
        if i == missing:
            continue
        base = pfn * PAGE + (ep_va(i) & 0xFFF)
        flink = links[i + 1] if i + 1 < n else (links[1] if cyclic else PS_APH)
        if i == null_flink:
            flink = 0
        blink = links[i - 1] if i else PS_APH
        q(base + off.eprocess_active_process_links, flink)
        q(base + off.eprocess_active_process_links + 8, blink)
        q(base + off.eprocess_unique_process_id, p["pid"])
        phys[base + off.eprocess_image_file_name:base + off.eprocess_image_file_name + 15] = p["raw"][:15].ljust(15, b"\0")
        phys[base + off.eprocess_image_file_name + 15] = 0x02             # next member: not part of the name
        q(base + off.eprocess_directory_table_base, p["dtb"])
        q(base + off.eprocess_peb, p["peb"])
        q(base + off.eprocess_wow64_process, p["wow"])
    q(HEAD_PFN * PAGE, links[0])
    q(HEAD_PFN * PAGE + 8, links[-1])
    # user address space of PROCS[1]: its own PML4 maps USER_PEB and shares the kernel half
    va = USER_PEB
    q(UPML4 * PAGE + ((va >> 39) & 0x1FF) * 8, pte(UPDPT) | 4)
    q(UPDPT * PAGE + ((va >> 30) & 0x1FF) * 8, pte(UPD) | 4)
    q(UPD * PAGE + ((va >> 21) & 0x1FF) * 8, pte(UPT) | 4)
    q(UPT * PAGE + ((va >> 12) & 0x1FF) * 8, pte(UPAGE) | 4)
    phys[UPAGE * PAGE:UPAGE * PAGE + 8] = USER_MARK
    q(UPML4 * PAGE + 0x1F0 * 8, struct.unpack_from("<Q", phys, KDTB + 0x1F0 * 8)[0])
    return phys


def write_dump(path, phys):
    with open(path, "wb") as f:
        f.write(pagedump_bytes(1, phys, [(0, HOLE_PFN), (HOLE_PFN + 1, NPAGES - HOLE_PFN - 1)]))
    return path


def write_raw(path, phys):
    with open(path, "wb") as f:
        f.write(phys)
    return path


def _err(fn, *a, **kw):
    try:
        fn(*a, **kw)
    except (ProcessError, OffsetError) as e:
        return str(e)
    except Exception as e:                          # noqa: BLE001 - reported as a wrong exception type
        return f"!{type(e).__name__}: {e}"
    return None


# ----------------------------- enumeration -----------------------------
def check_enum(c, tmp, off):
    with open_image(write_dump(os.path.join(tmp, "procs.dmp"), proc_phys(off))) as src:
        lst = enumerate_processes(src, off)
        c["enum.pagedu64_exact"] = as_tuples(lst) == expected()
        c["enum.result_shape"] = (isinstance(lst, ProcessList) and isinstance(lst, list) and
                                  all(isinstance(p, ProcessInfo) for p in lst) and lst.stop == "head" and
                                  lst.skipped == [] and not lst.truncated and lst.head_va == PS_APH and
                                  lst.kernel_dtb == KDTB)
        c["enum.defaults_from_header"] = src.meta["ps_active_process_head"] == PS_APH and src.meta["dtb"] == KDTB
        c["enum.name_15_bytes"] = (lst[3].name == "SearchProtocol" and lst[0].name == "System" and
                                   lst[4].name == "FifteenCharName" and
                                   lst[3].is_wow64 is True and lst[1].is_wow64 is False)
        c["enum.explicit_overrides_meta"] = as_tuples(enumerate_processes(src, off, kernel_dtb=KDTB, head_va=PS_APH)) == expected()
        # per-process CR3: PROCS[1].dtb translates its user VA (not mapped under the kernel DTB) + the kernel half
        p = lst[1]
        c["enum.per_process_cr3"] = (read_virtual(src, p.dtb, USER_PEB, 8) == USER_MARK and
                                     translate(src, KDTB, USER_PEB) is None and
                                     read_virtual(src, p.dtb, ep_va(0) + off.eprocess_unique_process_id, 8) == struct.pack("<Q", 4))
        c["enum.as_dict"] = lst[0].as_dict() == {"pid": 4, "name": "System", "eprocess_va": ep_va(0), "dtb": KDTB,
                                                 "peb_va": 0, "is_wow64": False}
        nopeb = enumerate_processes(src, replace(off, eprocess_peb=None, eprocess_wow64_process=None))
        c["enum.optional_offsets_none"] = (len(nopeb) == len(PROCS) and all(x.peb_va is None and x.is_wow64 is None for x in nopeb) and
                                           [x.pid for x in nopeb] == [p["pid"] for p in PROCS])
        m = _err(enumerate_processes, src, replace(off, eprocess_active_process_links=None))
        c["enum.missing_core_offset"] = m is not None and "offset manquant pour _EPROCESS.ActiveProcessLinks" in m
    # raw: no DTB / head in the source -> explicit parameters, clear errors otherwise
    with open_image(write_raw(os.path.join(tmp, "procs.raw"), proc_phys(off))) as src:
        m1 = _err(enumerate_processes, src, off)
        m2 = _err(enumerate_processes, src, off, kernel_dtb=KDTB)
        c["enum.raw_no_dtb_message"] = m1 is not None and "DTB noyau inconnu" in m1 and "kernel_dtb" in m1
        c["enum.raw_no_head_message"] = (m2 is not None and "PsActiveProcessHead inconnu" in m2 and "head_va" in m2 and
                                         "raw" in m2 and "pas encore implémentée" in m2)
        dtb = discover_dtb(src)["dtb"]
        c["enum.raw_explicit"] = (dtb == KDTB and
                                  as_tuples(enumerate_processes(src, off, kernel_dtb=dtb, head_va=PS_APH)) == expected())
    # another (synthetic) layout: the walk follows the OffsetSet, not 19041 constants
    with open_image(write_dump(os.path.join(tmp, "alt.dmp"), proc_phys(ALT))) as src:
        c["enum.other_layout"] = (as_tuples(enumerate_processes(src, ALT)) == expected() and
                                  as_tuples(enumerate_processes(src, off)) != expected())


# ----------------------------- find_process -----------------------------
def check_find(c, tmp, off):
    with open_image(write_dump(os.path.join(tmp, "find.dmp"), proc_phys(off))) as src:
        p = find_process(src, off, pid=0x2A8)
        c["find.by_pid"] = isinstance(p, ProcessInfo) and p.name == "SearchProtocol" and p.dtb == 0x77777000
        s = find_process(src, off, name="SYSTEM")
        c["find.by_name_case"] = isinstance(s, ProcessInfo) and s.pid == 4
        c["find.truncated_name"] = all(getattr(find_process(src, off, name=n), "pid", None) == 0x2A8
                                       for n in ("SearchProtocolHost.exe", "searchprotocol"))
        dup = find_process(src, off, name="svchost.exe")
        c["find.same_name_list"] = isinstance(dup, list) and sorted(x.pid for x in dup) == [0x2F0, 0x31C]
        c["find.pid_and_name"] = getattr(find_process(src, off, pid=0x31C, name="svchost.exe"), "pid", None) == 0x31C
        c["find.none"] = (find_process(src, off, pid=0x9999) is None and find_process(src, off, name="lsass.exe") is None
                          and find_process(src, off, name="svc") is None and find_process(src, off, pid=4, name="svchost.exe") is None)
        m = _err(find_process, src, off)
        c["find.no_criterion"] = m is not None and "critère manquant" in m
    with open_image(write_raw(os.path.join(tmp, "find.raw"), proc_phys(off))) as src:
        c["find.kw_forwarded"] = getattr(find_process(src, off, pid=4, kernel_dtb=KDTB, head_va=PS_APH), "name", None) == "System"


# ----------------------------- guards -----------------------------
def check_guards(c, tmp, off):
    with open_image(write_dump(os.path.join(tmp, "cyc.dmp"), proc_phys(off, cyclic=True))) as src:
        lst = enumerate_processes(src, off)
        c["guard.cycle_stops"] = as_tuples(lst) == expected() and lst.stop == "cycle" and len({p.eprocess_va for p in lst}) == len(PROCS)
        cap = enumerate_processes(src, off, max_nodes=3)
        c["guard.cycle_cap"] = as_tuples(cap) == expected(idx={0, 1, 2}) and cap.stop == "cap" and cap.truncated
    with open_image(write_dump(os.path.join(tmp, "cap.dmp"), proc_phys(off))) as src:
        cap = enumerate_processes(src, off, max_nodes=2)
        c["guard.cap"] = as_tuples(cap) == expected(idx={0, 1}) and cap.stop == "cap" and cap.truncated
    with open_image(write_dump(os.path.join(tmp, "miss.dmp"), proc_phys(off, missing=1))) as src:
        c["guard.missing_page_absent"] = not src.page_present(HOLE_PFN) and translate(src, KDTB, ep_va(1)) == HOLE_PFN * PAGE + 0x80
        lst = enumerate_processes(src, off)
        sk = lst.skipped
        c["guard.missing_page_skipped"] = (as_tuples(lst) == expected(idx=set(range(len(PROCS))) - {1}) and lst.stop == "broken" and
                                           lst.recovered_backward == len(PROCS) - 2 and len(sk) == 1 and sk[0]["eprocess_va"] == ep_va(1) and
                                           "page absente" in sk[0]["reason"])
    with open_image(write_dump(os.path.join(tmp, "null.dmp"), proc_phys(off, null_flink=1))) as src:
        lst = enumerate_processes(src, off)
        c["guard.null_flink_recovered"] = (as_tuples(lst) == expected() and lst.stop == "broken" and
                                           lst.recovered_backward == len(PROCS) - 2 and len(lst.skipped) == 1 and
                                           "Flink invalide" in lst.skipped[0]["reason"])
        m = _err(enumerate_processes, src, off, head_va=UNMAPPED)
        c["guard.unreadable_head"] = m is not None and "illisible" in m and f"0x{UNMAPPED:X}" in m


# ----------------------------- mutations -----------------------------
def check_mutations(c, tmp, off):
    with open_image(write_dump(os.path.join(tmp, "mut.dmp"), proc_phys(off))) as src:
        good = as_tuples(enumerate_processes(src, off)) == expected()
        links = enumerate_processes(src, replace(off, eprocess_active_process_links=off.eprocess_active_process_links + 8))
        pid = enumerate_processes(src, replace(off, eprocess_unique_process_id=off.eprocess_unique_process_id - 8))
        name = enumerate_processes(src, replace(off, eprocess_image_file_name=off.eprocess_image_file_name + 1))
        c["mutation.baseline_ok"] = good
        c["mutation.links_offset"] = good and as_tuples(links) != expected() and [p.pid for p in links] != [p["pid"] for p in PROCS]
        c["mutation.pid_offset"] = good and as_tuples(pid) != expected() and all(p.pid != q["pid"] for p, q in zip(pid, PROCS))
        c["mutation.name_offset"] = good and [p.name for p in name] != [p["name"] for p in PROCS]


def selftest():
    c, res = {}, {}
    off = get_offsets(19041)
    with tempfile.TemporaryDirectory(prefix="memimage-proc-") as tmp:
        for fn in (check_enum, check_find, check_guards, check_mutations):
            try:
                fn(c, tmp, off)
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
            "unverified": ["process walk on a real image (19041 offsets, real ActiveProcessLinks)",
                           "automatic PsActiveProcessHead discovery for raw / ELF (KdDebuggerDataBlock): not implemented"],
            **res}


if __name__ == "__main__":
    r = selftest()
    print(json.dumps(r, ensure_ascii=False))
    sys.exit(0 if r["ok"] else 1)
