"""Validation of memimage/offsets.py, offline and deterministic (no real image, no admin, no network).

  python -I offsetcheck.py      self-test: prints one JSON line (ok, checks, groups, failed); exit 0 if
                                every check passes. Temporary files live in a TemporaryDirectory.

Groups:
  offsets.*  curated table (19041 = 0x440 / 0x448 / 0x5E0 / 0x7D8 ...), refusal of an uncovered build
             (26100, 22621, 22631, 22000, 19045) with the clear message, require() on a missing field.
  json.*     synthetic XDynStructs file (literal offsets, NOT the real database) -> OffsetSet; malformed,
             incomplete, wrong build, missing file -> clear messages.
  detect.*   synthetic raw physical image (page tables of physcheck.py + a KUSER_SHARED_DATA mapped at
             0xFFFFF78000000000) -> detect_build; mutation: a different value at +0x260 gives a different
             build, the value moved off +0x260 is not found, KUSER unmapped -> clear message.
  pdb.*      backend PDB (pdb_offsets, dbghelp / ctypes, offline): dbghelp loads, PDB absent / not MSF ->
             clear message, refusal names --pdb, no download path; SMOKE TEST on a .pdb already on the machine
             (HRE_TEST_PDB, else the Fathom / x64dbg PDBs): types listed, an offset read (_GUID 0/4/6/8),
             bitfield position / width (_TP_CALLBACK_ENVIRON_V3.u.s), kernel types absent -> None + journal,
             SymCleanup after an exception; skipped (not failed) when no local PDB is found.
             CROSS-CHECK 19041 (operator): HRE_TEST_PDB_19041=<ntkrnlmp.pdb of 19041> -> offsets_from_pdb
             must give EPROCESS 0x440 / 0x448 / 0x5E0 / 0x7D8 and every curated field (skipped otherwise).
  rsds.*     synthetic raw image with a fake ntoskrnl (PE32+, Debug Directory -> RSDS GUID / age / name
             known) mapped in the kernel half: kernel_pdb_info from an anchor VA ("pe"), RSDS scan of the image
             ("scan", non-kernel decoy ignored), anchor outside the image / no kernel -> clear message; carve's
             PDB identity check (same GUID, other GUID -> error, other age -> warning); CLI --image.
"""
import json
import os
import struct
import sys
import tempfile

EMU_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if EMU_DIR not in sys.path:
    sys.path.insert(0, EMU_DIR)

from memimage.offsets import (get_offsets, load_offsets_json, detect_build, detect_build_info,  # noqa: E402
                              OffsetSet, OffsetError, FIELD_MAP, KUSER_SHARED_DATA_KVA, MISSING_BUILD_MSG)
from memimage.phys_source import open_image  # noqa: E402
from memimage.physcheck import build_phys, put_lowstub, pte, RAW_LAYOUT, RAW_NPAGES, PAGE  # noqa: E402
from memimage import pdb_offsets as po  # noqa: E402

UNCOVERED = (26100, 22621, 22631, 22000, 19045)


def _err(fn, *a, **kw):
    """Message of the OffsetError raised by fn, or None (no error / another exception type)."""
    try:
        fn(*a, **kw)
    except OffsetError as e:
        return str(e)
    except Exception as e:                          # noqa: BLE001 - reported as a wrong exception type
        return f"!{type(e).__name__}"
    return None


# ----------------------------- curated table -----------------------------
def check_curated(c):
    o = get_offsets(19041)
    c["offsets.19041_verified_4"] = (isinstance(o, OffsetSet) and o.eprocess_unique_process_id == 0x440 and
                                     o.eprocess_active_process_links == 0x448 and
                                     o.eprocess_thread_list_head == 0x5E0 and o.eprocess_vad_root == 0x7D8)
    c["offsets.19041_other_fields"] = (o.eprocess_image_file_name == 0x5A8 and o.eprocess_peb == 0x550 and
                                       o.eprocess_wow64_process == 0x580 and o.kprocess_directory_table_base == 0x28 and
                                       o.eprocess_directory_table_base == 0x28 and o.ethread_cid == 0x478 and
                                       o.ethread_thread_list_entry == 0x4E8 and o.kthread_trap_frame == 0x90 and
                                       o.kthread_initial_stack == 0x28 and o.kthread_teb == 0xF0 and
                                       o.peb_ldr == 0x18 and o.peb_ldr_data_in_load_order_module_list == 0x10 and
                                       (o.ldr_in_load_order_links, o.ldr_dll_base, o.ldr_size_of_image,
                                        o.ldr_full_dll_name, o.ldr_base_dll_name) == (0, 0x30, 0x40, 0x48, 0x58))
    c["offsets.19041_complete"] = o.missing == () and o.source == "curated" and o.build == 19041 and o.arch == "x64"
    c["offsets.19042_19043_same"] = all(get_offsets(b).as_dict() | {"build": 19041} == o.as_dict() for b in (19042, 19043))
    msgs = {b: _err(get_offsets, b) for b in UNCOVERED}
    c["offsets.uncovered_refused"] = all(m == MISSING_BUILD_MSG.format(build=b) for b, m in msgs.items())
    m = msgs[26100] or ""
    c["offsets.refusal_message"] = ("offsets indisponibles hors ligne pour le build 26100" in m and "offsets_json" in m and
                                    "19041" in m)
    c["offsets.bad_arch_or_build"] = (_err(get_offsets, 19041, arch="arm64") is not None and
                                      _err(get_offsets, "abc") is not None and _err(get_offsets, None) is not None)
    partial = OffsetSet(build=30000, source="test", eprocess_unique_process_id=0x10)
    e = _err(partial.require, "eprocess_unique_process_id", "eprocess_vad_root")
    c["offsets.require_missing_field"] = (e is not None and "offset manquant pour _EPROCESS.VadRoot" in e and "30000" in e
                                          and o.require(*FIELD_MAP) is o and "eprocess_vad_root" in partial.missing)
    here = os.path.dirname(os.path.abspath(__file__))
    c["offsets.no_embedded_db"] = not [f for f in os.listdir(here) if f.lower().endswith((".json", ".zip"))]


# ----------------------------- XDynStructs loader -----------------------------
def xds_doc(build=30000, drop=(), wow_alias=False):
    """Synthetic XDynStructs document with literal offsets chosen to differ from 19041."""
    def s(name, size, members):
        return {"infofile": f"{name}.txt", "name": name, "size": size,
                "positions": [dict(name=n, offset=o, size=z, type=t, **extra) for n, o, z, t, extra in members]}
    ep = [("Pcb", 0, 0x500, "struct _KPROCESS", {}),
          ("Flags2", 0x460, 4, "unsigned long", {}),
          ("UniqueProcessId:1", 0x464, 4, "unsigned long", {"bitoffset": 0, "bitsize": 1}),   # bitfield decoy
          ("UniqueProcessId", 0x540, 8, "void *", {}),
          ("ActiveProcessLinks", 0x548, 16, "struct _LIST_ENTRY", {}),
          ("ThreadListHead", 0x6E0, 16, "struct _LIST_ENTRY", {}),
          ("VadRoot", 0x8D8, 8, "struct _RTL_AVL_TREE", {}),
          ("ImageFileName[15]", 0x6A8, 15, "unsigned char", {}),
          ("Peb", 0x650, 8, "struct _PEB *", {}),
          ("Wow64Process" if wow_alias else "WoW64Process", 0x680, 8, "struct _EWOW64PROCESS *", {})]
    structs = [{},                                                    # the real files have one empty entry
               s("struct _EPROCESS", 0xC00, [m for m in ep if m[0] not in drop]),
               s("struct _KPROCESS", 0x500, [("Header", 0, 0x18, "struct _DISPATCHER_HEADER", {}),
                                            ("DirectoryTableBase", 0x28, 8, "unsigned long long", {})]),
               s("struct _ETHREAD", 0x900, [("Tcb", 0, 0x480, "struct _KTHREAD", {}),
                                           ("Cid", 0x4C8, 16, "struct _CLIENT_ID", {}),
                                           ("ThreadListEntry", 0x538, 16, "struct _LIST_ENTRY", {})]),
               s("struct _KTHREAD", 0x480, [("InitialStack", 0x28, 8, "void *", {}),
                                           ("TrapFrame", 0x90, 8, "struct _KTRAP_FRAME *", {}),
                                           ("Teb", 0xF0, 8, "void *", {})]),
               s("struct _PEB", 0x7D0, [("Ldr", 0x18, 8, "struct _PEB_LDR_DATA *", {})]),
               s("struct _PEB_LDR_DATA", 0x58, [("InLoadOrderModuleList", 0x10, 16, "struct _LIST_ENTRY", {})]),
               s("struct _LDR_DATA_TABLE_ENTRY", 0x138, [("InLoadOrderLinks", 0, 16, "struct _LIST_ENTRY", {}),
                                                        ("DllBase", 0x30, 8, "void *", {}),
                                                        ("SizeOfImage", 0x40, 4, "unsigned long", {}),
                                                        ("FullDllName", 0x48, 16, "struct _UNICODE_STRING", {}),
                                                        ("BaseDllName", 0x58, 16, "struct _UNICODE_STRING", {})])]
    structs = [x for x in structs if not (x and x["name"].split()[-1] in drop)]
    return {"name": f"10.0.{build}", "structs": structs}


def check_json(c, tmp):
    def put(name, obj=None, text=None):
        p = os.path.join(tmp, name)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text if text is not None else json.dumps(obj, indent=1))
        return p

    good = put("30000.json", xds_doc())
    o = load_offsets_json(good, 30000)
    c["json.offsets"] = (o.eprocess_unique_process_id == 0x540 and o.eprocess_active_process_links == 0x548 and
                         o.eprocess_thread_list_head == 0x6E0 and o.eprocess_vad_root == 0x8D8 and
                         o.eprocess_image_file_name == 0x6A8 and o.eprocess_peb == 0x650 and
                         o.eprocess_wow64_process == 0x680 and o.kprocess_directory_table_base == 0x28 and
                         o.ethread_cid == 0x4C8 and o.ethread_thread_list_entry == 0x538 and o.kthread_teb == 0xF0 and
                         o.ldr_base_dll_name == 0x58 and o.missing == () and o.build == 30000 and
                         o.source.startswith("xdynstructs:"))
    c["json.bitfield_and_empty_entry_skipped"] = o.eprocess_unique_process_id == 0x540      # not the :1 decoy at 0x464
    c["json.build_from_name"] = load_offsets_json(good).build == 30000
    c["json.via_get_offsets"] = get_offsets(30000, offsets_json=good) == o and get_offsets(26100, offsets_json=put(
        "26100.json", xds_doc(26100))).eprocess_vad_root == 0x8D8
    c["json.win7_alias"] = load_offsets_json(put("alias.json", xds_doc(wow_alias=True))).eprocess_wow64_process == 0x680
    part = load_offsets_json(put("part.json", xds_doc(drop=("VadRoot", "_LDR_DATA_TABLE_ENTRY"))))
    e = _err(part.require, "eprocess_vad_root")
    c["json.optional_missing_reported"] = (part.eprocess_vad_root is None and part.ldr_dll_base is None and
                                           any("_EPROCESS.VadRoot" in n for n in part.notes) and
                                           e is not None and "offset manquant pour _EPROCESS.VadRoot" in e)
    txt = json.dumps(xds_doc())
    m_bad = _err(load_offsets_json, put("trunc.json", text=txt[:len(txt) // 2]), 30000)
    c["json.malformed_message"] = m_bad is not None and m_bad.startswith("JSON d'offsets malformé")
    m_inc = _err(load_offsets_json, put("nokp.json", xds_doc(drop=("_KPROCESS",))), 30000)
    c["json.incomplete_message"] = (m_inc is not None and "incomplet" in m_inc and "_KPROCESS.DirectoryTableBase" in m_inc)
    m_core = _err(load_offsets_json, put("noname.json", xds_doc(drop=("ImageFileName[15]",))), 30000)
    c["json.core_field_required"] = m_core is not None and "_EPROCESS.ImageFileName" in m_core
    m_shape = [_err(load_offsets_json, put(f"shape{i}.json", obj), 30000)
               for i, obj in enumerate(([1, 2], {"name": "10.0.30000"}, {"name": "x", "structs": "no"}))]
    c["json.wrong_shape_message"] = all(m and m.startswith("JSON d'offsets inattendu") for m in m_shape)
    m_b = _err(load_offsets_json, good, 19041)
    c["json.wrong_build_message"] = m_b is not None and "décrit le build 30000, pas 19041" in m_b
    m_nb = _err(load_offsets_json, put("general.json", dict(xds_doc(), name="general")))
    c["json.no_build_message"] = m_nb is not None and "build introuvable" in m_nb
    m_nf = _err(load_offsets_json, os.path.join(tmp, "absent.json"), 30000)
    c["json.missing_file_message"] = m_nf is not None and m_nf.startswith("JSON d'offsets illisible")


# ----------------------------- detect_build -----------------------------
KU = {"pdpt": 0x30, "pd": 0x31, "pt": 0x32, "page": 0x33}


def kuser_image(path, build=19041, major=10, minor=0, build_off=0x260, mapped=True):
    """Raw image: physcheck page tables + low stub (DTB) + KUSER_SHARED_DATA mapped at its kernel VA."""
    L = RAW_LAYOUT
    phys = build_phys(RAW_NPAGES, L)
    put_lowstub(phys, 0x1000, L["pml4"] << 12)
    va = KUSER_SHARED_DATA_KVA
    q = lambda pfn, idx, v: struct.pack_into("<Q", phys, pfn * PAGE + idx * 8, v)  # noqa: E731
    if mapped:
        q(L["pml4"], (va >> 39) & 0x1FF, pte(KU["pdpt"]))
    q(KU["pdpt"], (va >> 30) & 0x1FF, pte(KU["pd"]))
    q(KU["pd"], (va >> 21) & 0x1FF, pte(KU["pt"]))
    q(KU["pt"], (va >> 12) & 0x1FF, pte(KU["page"]) | (1 << 63))
    base = KU["page"] * PAGE
    struct.pack_into("<I", phys, base + build_off, build)
    struct.pack_into("<II", phys, base + 0x26C, major, minor)
    with open(path, "wb") as f:
        f.write(phys)
    return path


def check_detect(c, tmp):
    with open_image(kuser_image(os.path.join(tmp, "k19041.raw"))) as src:
        info = detect_build_info(src)
        c["detect.kuser_19041"] = (detect_build(src) == 19041 and info["major"] == 10 and info["minor"] == 0 and
                                   info["method"] == "kuser_shared_data" and info["dtb"] == RAW_LAYOUT["pml4"] << 12 and
                                   "hypothèse" in (info["assumption"] or ""))
        c["detect.explicit_dtb"] = detect_build(src, dtb=RAW_LAYOUT["pml4"] << 12) == 19041
        c["detect.chain_get_offsets"] = get_offsets(detect_build(src)).eprocess_active_process_links == 0x448
        c["detect.explicit_build_bypass"] = (detect_build(src, build=22621) == 22621 and
                                             detect_build_info(src, build="19041")["method"] == "explicit")
    # free-build flag in the high bits is masked
    with open_image(kuser_image(os.path.join(tmp, "kflag.raw"), build=0xF0004A61)) as src:
        info = detect_build_info(src)
        c["detect.high_bits_masked"] = info["build"] == 19041 and info["raw_build"] == 0xF0004A61
    # mutation 1: another value at +0x260 -> another build (it really reads there)
    with open_image(kuser_image(os.path.join(tmp, "kmut.raw"), build=26100)) as src:
        b = detect_build(src)
        c["detect.mutation_value_changes_result"] = b == 26100 and b != 19041
        c["detect.uncovered_after_detect"] = _err(get_offsets, b) == MISSING_BUILD_MSG.format(build=26100)
    # mutation 2: 19041 written at +0x264 instead of +0x260 -> not found
    with open_image(kuser_image(os.path.join(tmp, "kmove.raw"), build_off=0x264)) as src:
        m = _err(detect_build, src)
        c["detect.mutation_offset_moved"] = m is not None and "invraisemblables" in m and "0x260" in m
    with open_image(kuser_image(os.path.join(tmp, "kunmap.raw"), mapped=False)) as src:
        m = _err(detect_build, src)
        c["detect.unmapped_message"] = m is not None and "non mappée" in m
    with open_image(kuser_image(os.path.join(tmp, "kmajor.raw"), major=5)) as src:
        c["detect.implausible_major"] = (_err(detect_build, src) or "").startswith("build non détecté")
    path = os.path.join(tmp, "empty.raw")
    with open(path, "wb") as f:
        f.write(bytes(RAW_NPAGES * PAGE))
    with open_image(path) as src:
        m = _err(detect_build, src)
        c["detect.no_dtb_message"] = m is not None and "aucun DTB" in m and detect_build(src, build=19041) == 19041


# ----------------------------- PDB backend (dbghelp) -----------------------------
PDB_DIRS = (os.path.join("C:\\", "Tools", "Fathom", "pdb", "x64"), os.path.join(os.path.expanduser("~"), "Fathom", "bin", "x64"),
            os.path.join("C:\\", "Tools", "Fathom", "pdb"), os.path.join("C:\\", "Tools", "Fathom", "pdb", "x32"),
            os.path.join(os.path.expanduser("~"), "Fathom", "bin", "x32"))
VAD_KEYS = ("left", "right", "start", "end", "start_high", "end_high", "flags", "type_shift", "type_bits",
            "protect_shift", "protect_bits", "private_bit")


def local_pdbs():
    """MSF .pdb files already on the machine (HRE_TEST_PDB first); nothing is downloaded."""
    out = [os.environ["HRE_TEST_PDB"]] if os.environ.get("HRE_TEST_PDB") else []
    for d in PDB_DIRS:
        try:
            out += sorted(os.path.join(d, f) for f in os.listdir(d) if f.lower().endswith(".pdb"))
        except OSError:
            continue
    good = []
    for p in out:
        try:
            po.check_pdb_file(p)
            good.append(p)
        except OffsetError:
            continue
    return good


def check_pdb(c, tmp, res):
    if os.name != "nt":
        res["pdb_smoke"] = "skip : pas Windows (dbghelp)"
        return
    dh = po.load_dbghelp()
    c["pdb.dbghelp_loads"] = (hasattr(dh, "SymGetTypeInfo") and dh._path.lower().endswith("system32\\dbghelp.dll") and
                              bool(po.SYM_OPTIONS & po.SYMOPT_NO_PROMPTS) and bool(po.SYM_OPTIONS & po.SYMOPT_DISABLE_SYMSRV_AUTODETECT))
    absent = os.path.join(tmp, "absent", "ntkrnlmp.pdb")
    m = _err(po.offsets_from_pdb, absent)
    c["pdb.absent_message"] = m is not None and m.startswith("PDB introuvable") and "rien n'est téléchargé" in m
    junk = os.path.join(tmp, "junk.pdb")
    with open(junk, "wb") as f:
        f.write(b"BSJB" + bytes(200))                  # a portable (.NET) PDB is not MSF either
    m2 = _err(po.offsets_from_pdb, junk)
    c["pdb.not_msf_message"] = m2 is not None and "signature MSF absente" in m2
    m3 = _err(get_offsets, 26100, pdb=absent)
    c["pdb.get_offsets_absent"] = m3 is not None and m3.startswith("PDB introuvable")
    c["pdb.refusal_names_pdb"] = "ntkrnlmp.pdb" in MISSING_BUILD_MSG and "paramètre pdb" in MISSING_BUILD_MSG
    o = get_offsets(19041)
    c["pdb.offsetset_compat"] = (o.vad_layout is None and o.pdb_info is None and o == get_offsets(19041) and
                                 hash(o) == hash(get_offsets(19041)) and "vad_layout" in o.as_dict())
    with open(po.__file__, encoding="utf-8") as f:
        text = f.read()
    c["pdb.no_download_path"] = "http" not in text and "SymSetSearchPath" not in text and "urllib" not in text
    # smoke test on a PDB already present (not a kernel PDB: kernel types absent, by design)
    cands = local_pdbs()
    pdb, types = None, []
    for p in cands[:8]:
        try:
            with po.PdbSession(p) as s:
                types = s.enum_types(16)
                if types:
                    pdb = p
                    break
        except OffsetError:
            continue
    if pdb is None:
        res["pdb_smoke"] = f"skip : aucun PDB local avec des types ({len(cands)} candidat(s))"
    else:
        res["pdb_smoke"] = pdb
        with po.PdbSession(pdb) as s:
            info = s.module_info() or {}
            c["pdb.smoke_load"] = len(types) >= 1 and info.get("type_info") is True and info.get("guid", "").startswith("{")
            g = s.udt(s.type_id("_GUID"))
            if g is not None:
                mm = s.members(g)
                c["pdb.smoke_offset"] = [mm.get(k, {}).get("offset") for k in ("Data1", "Data2", "Data3", "Data4")] == [0, 4, 6, 8]
            else:                                       # any UDT with members: offsets are ints, sorted >= 0
                udts = [t for t in (s.udt(tid) for _n, tid in s.enum_types(256)) if t is not None]
                mm = s.members(udts[0]) if udts else {}
                c["pdb.smoke_offset"] = bool(mm) and all(isinstance(v["offset"], int) and v["offset"] >= 0 for v in mm.values())
            if s.udt(s.type_id("_TP_CALLBACK_ENVIRON_V3")) is not None:
                lf, m_lf = s.resolve("_TP_CALLBACK_ENVIRON_V3", "u.s.LongFunction")
                pv, m_pv = s.resolve("_TP_CALLBACK_ENVIRON_V3", "u.s.Private")
                c["pdb.smoke_bitfield"] = (lf == pv and lf is not None and (m_lf["bitpos"], m_lf["bits"]) == (0, 1) and
                                           (m_pv["bitpos"], m_pv["bits"]) == (2, 30))
                res["pdb_bitfield"] = "_TP_CALLBACK_ENVIRON_V3.u.s"
            nf, why = s.resolve("_EPROCESS", "UniqueProcessId")
            c["pdb.smoke_type_absent"] = nf is None and "absent du PDB" in why
        log = []
        op = po.offsets_from_pdb(pdb, 26100, log=log)
        c["pdb.smoke_missing_journal"] = (op.eprocess_unique_process_id is None and "eprocess_active_process_links" in op.missing
                                          and any(n.startswith("absent du PDB : _EPROCESS.Pcb") for n in op.notes) and
                                          log == list(op.notes) and op.source.startswith("pdb:") and op.build == 26100 and
                                          op.vad_layout is None and op.pdb_info.get("guid") == info.get("guid"))
        m4 = _err(get_offsets, 26100, pdb=pdb)
        c["pdb.smoke_core_refused"] = m4 is not None and "PDB inexploitable" in m4 and "_EPROCESS.UniqueProcessId" in m4
        sess = po.PdbSession(pdb)
        try:
            with sess:
                raise RuntimeError("x")
        except RuntimeError:
            pass
        c["pdb.smoke_cleanup_on_error"] = sess._inited is False and sess.base == 0
    # cross-check with a REAL 19041 kernel PDB (operator / copilot): skipped without HRE_TEST_PDB_19041
    real = os.environ.get("HRE_TEST_PDB_19041")
    if not real:
        res["cross_19041"] = "skip : HRE_TEST_PDB_19041 non défini (ntkrnlmp.pdb 19041 à fournir)"
    else:
        r = po.offsets_from_pdb(real, 19041)
        cur = get_offsets(19041)
        diffs = {k: (getattr(r, k), getattr(cur, k)) for k in FIELD_MAP if getattr(r, k) != getattr(cur, k)}
        from memimage.memmap import VAD_19041
        vdiff = {k: ((r.vad_layout or {}).get(k), VAD_19041[k]) for k in VAD_KEYS if (r.vad_layout or {}).get(k) != VAD_19041[k]}
        c["pdb.cross_19041_eprocess_4"] = (r.eprocess_unique_process_id, r.eprocess_active_process_links,
                                           r.eprocess_thread_list_head, r.eprocess_vad_root) == (0x440, 0x448, 0x5E0, 0x7D8)
        c["pdb.cross_19041_all_fields"] = not diffs
        res["cross_19041"] = {"pdb": real, "diffs": {k: [hex(a) if a is not None else None, hex(b)] for k, (a, b) in diffs.items()},
                              "vad_diffs": vdiff, "guid": (r.pdb_info or {}).get("guid")}


# ----------------------------- RSDS of a synthetic ntoskrnl -----------------------------
KERN = 0xFFFFF80000600000                     # PML4 0x1F0, PDPT 0, PD 3, PT 0
K_PFN0, K_PT, K_DECOY, K_NPAGES = 0x40, 0x46, 0x47, 0x48
K_SIZE = 0x6000
K_ANCHOR = KERN + 0x4800                      # "PsActiveProcessHead" inside the image
RSDS_GUID = "{11223344-5566-7788-99AA-BBCCDDEEFF00}"
RSDS_KEY = "112233445566778899AABBCCDDEEFF003"


def rsds_record(name=b"ntkrnlmp.pdb", age=3):
    return (b"RSDS" + struct.pack("<IHH", 0x11223344, 0x5566, 0x7788) + bytes.fromhex("99AABBCCDDEEFF00") +
            struct.pack("<I", age) + name + b"\0")


def kernel_image(path, with_kernel=True):
    """Raw image: physcheck page tables + low stub + a fake ntoskrnl PE32+ at KERN (6 pages) whose Debug
    Directory points at a CodeView RSDS record; + a decoy RSDS (sleeper.pdb) in an unmapped page."""
    L = RAW_LAYOUT
    phys = build_phys(K_NPAGES, L)
    put_lowstub(phys, 0x1000, L["pml4"] << 12)
    q = lambda pfn, idx, v: struct.pack_into("<Q", phys, pfn * PAGE + idx * 8, v)  # noqa: E731
    if with_kernel:
        q(L["pd"], (KERN >> 21) & 0x1FF, pte(K_PT))
        for i in range(K_SIZE // PAGE):
            q(K_PT, i, pte(K_PFN0 + i) | (1 << 63))
        h = K_PFN0 * PAGE
        phys[h:h + 2] = b"MZ"
        struct.pack_into("<I", phys, h + 0x3C, 0x80)
        nt = h + 0x80
        phys[nt:nt + 4] = b"PE\0\0"
        struct.pack_into("<HHI", phys, nt + 4, 0x8664, 0, 0x5F000000)
        opt = nt + 24
        struct.pack_into("<H", phys, opt, 0x20B)
        struct.pack_into("<I", phys, opt + 56, K_SIZE)
        struct.pack_into("<I", phys, opt + 108, 16)
        struct.pack_into("<II", phys, opt + 112 + 6 * 8, 0x1000, 28)
        rec = rsds_record()
        struct.pack_into("<IIHHIIII", phys, (K_PFN0 + 1) * PAGE, 0, 0x5F000000, 0, 0, 2, len(rec), 0x1100, 0)
        phys[(K_PFN0 + 1) * PAGE + 0x100:(K_PFN0 + 1) * PAGE + 0x100 + len(rec)] = rec
    dec = rsds_record(b"sleeper.pdb", 1)
    phys[K_DECOY * PAGE + 0x40:K_DECOY * PAGE + 0x40 + len(dec)] = dec
    with open(path, "wb") as f:
        f.write(phys)
    return path


def check_rsds(c, tmp, res):
    import contextlib
    import io
    from types import SimpleNamespace
    from memimage.carve import _check_pdb_identity, CarveError
    r0 = po.parse_rsds(rsds_record())
    c["rsds.parse_key"] = (r0["guid"] == RSDS_GUID and r0["age"] == 3 and r0["key"] == RSDS_KEY and r0["name"] == "ntkrnlmp.pdb"
                           and r0["symstore"] == f"ntkrnlmp.pdb/{RSDS_KEY}/ntkrnlmp.pdb" and po.parse_rsds(b"NB10" + bytes(30)) is None)
    img = kernel_image(os.path.join(tmp, "kern.raw"))
    dtb = RAW_LAYOUT["pml4"] << 12
    with open_image(img) as src:
        k = po.kernel_pdb_info(src, dtb, [K_ANCHOR])
        c["rsds.pe_method"] = (k["ok"] and k["method"] == "pe" and k["guid"] == RSDS_GUID and k["age"] == 3 and
                               k["name"] == "ntkrnlmp.pdb" and k["kernel_base"] == KERN and k["size_of_image"] == K_SIZE and
                               RSDS_GUID in k["message"] and RSDS_KEY in k["message"])
        res["rsds_message"] = k["message"]
        k2 = po.kernel_pdb_info(src, dtb, [])
        c["rsds.scan_fallback"] = (k2["ok"] and k2["method"] == "scan" and k2["guid"] == RSDS_GUID and k2["age"] == 3 and
                                   len(k2["candidates"]) == 1 and "sleeper" not in k2["message"])
        k3 = po.kernel_pdb_info(src, dtb, [KERN + 0x9000], scan=False)
        c["rsds.anchor_outside"] = (not k3["ok"] and "introuvable" in k3["message"] and
                                    f"aucun en-tête PE couvrant 0x{KERN + 0x9000:X}" in k3["message"])
        same = SimpleNamespace(pdb_info={"name": "ntkrnlmp.pdb", "guid": RSDS_GUID, "age": 3})
        other = SimpleNamespace(pdb_info={"name": "ntkrnlmp.pdb", "guid": "{00000000-0000-0000-0000-000000000001}", "age": 3})
        older = SimpleNamespace(pdb_info={"name": "ntkrnlmp.pdb", "guid": RSDS_GUID, "age": 2})
        w1, w2, w3 = [], [], []
        ok_same = _check_pdb_identity(src, dtb, K_ANCHOR, same, w1)["guid"] == RSDS_GUID and not w1
        try:
            _check_pdb_identity(src, dtb, K_ANCHOR, other, w2)
            msg = ""
        except CarveError as e:
            msg = str(e)
        _check_pdb_identity(src, dtb, K_ANCHOR, older, w3)
        c["rsds.identity_checked"] = (ok_same and "ne correspond pas" in msg and RSDS_GUID in msg and "--pdb" in msg and
                                      len(w3) == 1 and "age différent" in w3[0])
    with open_image(kernel_image(os.path.join(tmp, "nokern.raw"), with_kernel=False)) as src:
        k4 = po.kernel_pdb_info(src, dtb, [K_ANCHOR])
        c["rsds.no_kernel"] = (not k4["ok"] and "GUID RSDS du noyau introuvable" in k4["message"] and
                               "aucun enregistrement RSDS de noyau" in k4["message"])
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = po.main(["--image", img, "--head-va", f"0x{K_ANCHOR:X}"])
    j = json.loads(buf.getvalue().strip().splitlines()[-1])
    c["rsds.cli_image"] = rc == 0 and j["guid"] == RSDS_GUID and j["method"] == "pe" and j["key"] == RSDS_KEY


def selftest():
    c, res = {}, {}
    with tempfile.TemporaryDirectory(prefix="memimage-off-") as tmp:
        for fn in (check_curated, lambda c: check_json(c, tmp), lambda c: check_detect(c, tmp),
                   lambda c: check_pdb(c, tmp, res), lambda c: check_rsds(c, tmp, res)):
            try:
                fn(c)
            except Exception as e:                  # reported, not raised
                c[f"exception.{len(res)}"] = False
                res[f"error{len(res)}"] = f"{type(e).__name__}: {e}"[:300]
    groups = {}
    for k, v in c.items():
        g = k.split(".", 1)[0]
        ok, n = groups.get(g, (0, 0))
        groups[g] = (ok + bool(v), n + 1)
    return {"ok": all(c.values()), "checks": c, "groups": {g: f"{a}/{b}" for g, (a, b) in groups.items()},
            "failed": [k for k, v in c.items() if not v],
            "unverified": ["KUSER_SHARED_DATA.NtBuildNumber @0x260 on builds > 22000",
                           "curated offsets on a real 19041 image",
                           "offsets_from_pdb on a REAL ntkrnlmp.pdb (HRE_TEST_PDB_19041: must give 0x440/0x448/0x5E0/0x7D8)",
                           "RSDS of a real mapped ntoskrnl (synthetic PE only)"], **res}


if __name__ == "__main__":
    r = selftest()
    print(json.dumps(r, ensure_ascii=False))
    sys.exit(0 if r["ok"] else 1)
