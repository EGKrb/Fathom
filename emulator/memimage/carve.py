"""Native engine of `hre memextract --engine native`: a physical memory image (PAGEDU64 / raw / ELF-QEMU)
-> the user-mode x64 minidump of ONE process, loadable by Dumpulator. Pure user mode: no driver, no
MemProcFS, no vmm.dll, no wineye, 100 % offline. It only ASSEMBLES the bricks of this package:

  phys_source.open_image  -> PhysicalSource (format auto-detected); no user pages (PAGEDU64 type 2 / 8)
                             -> clear error (code 2)
  translate.discover_dtb  -> kernel DTB (param, else meta: PAGEDU64 header / QEMU note, else discovery)
  offsets                 -> build (param, else KUSER_SHARED_DATA, else the PAGEDU64 header MinorVersion),
                             OffsetSet (pdb = kernel ntkrnlmp.pdb, any build, wins; else curated table
                             19041-19043, else offsets_json, else clear refusal that names the PDB the kernel
                             of the image expects: RSDS GUID / age, pdb_offsets.kernel_pdb_info, nothing
                             fetched). pdb: its GUID is checked against the RSDS of the mapped ntoskrnl
                             (different GUID -> clear error), _MMVAD_SHORT / _MMVAD_FLAGS layout from the PDB
  processes               -> target by pid (exact) and / or name (15 characters, case ignored);
                             0 -> code 2, several -> {"ok": False, "code": 3, "matches": [...]}
  modules                 -> PEB.Ldr; ntdll.dll required (Dumpulator needs it). WoW64 process: + PEB32
                             (EPROCESS.WoW64Process -> _EWOW64PROCESS.Peb) -> 32-bit Ldr; merged with the
                             64-bit ntdll LAST (Dumpulator binds "ntdll.dll" to the last one); a failure on the
                             32-bit side is a warning, the 64-bit view goes on
  WoW64                   -> x64 minidump, 64-BIT VIEW: Dumpulator loads it in x64 mode and runs 64-bit code
                             (ntdll / wow64*.dll); the 32-bit modules are in memory but their execution is NOT
                             supported in this dump (Dumpulator's own WoW64 mode needs a 32-bit WOW64_CONTEXT
                             minidump, not produced here). Threads stopped in 32-bit code (SegCs 0x23) carry no
                             64-bit state: kept with a zero context, never the starting thread; none emulable ->
                             clear error. Reload check: Dumpulator's ntdll is the 64-bit one, wow64 mode off.
  memmap                  -> regions (VAD + present pages, every module base starts a reservation) +
                             LAZY page_iter; VAD layout from the PDB (pdb), else 19041 for 19041-19043,
                             page tables only otherwise
  threads                 -> only teb_ok threads, pick_emulatable_thread FIRST (none -> clear error);
                             KUSER_SHARED_DATA 0x7FFE0000 absent from the image -> warning, the emulator
                             synthesizes the page at load time (checked at reload)
  minidump_writer         -> written IN STREAMING mode (page_iter, two passes, one chunk in memory)
  dumpulator              -> the dump is RELOADED to check it (thread, modules, ntdll 'MZ'); failure -> error

Paged-out / never-touched / absent pages stay MEM_RESERVE (decided at step 5a): no zeros are made up,
an access there faults in the emulator (visible) instead of reading invented bytes.

  carve_process_minidump(image, pid=None, name=None, out=None, build=None, offsets_json=None,
                         head_va=None, dtb=None, verify=True, chunk=CHUNK, pdb=None) -> dict
  python -I carve.py <image> [<pid|nom>] -o <out.dmp> [--pid N] [--name X] [--build N]
                     [--offsets-json F] [--pdb ntkrnlmp.pdb] [--head-va 0x..] [--dtb 0x..] [--no-verify]
      prints ONE JSON line {"ok", "code", "message" | summary}; exit code = code
      (0 ok, 1 failure, 2 image / process not found or no user pages, 3 several processes).
"""
import hashlib
import json
import os
import sys

EMU_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if EMU_DIR not in sys.path:
    sys.path.insert(0, EMU_DIR)

from memimage.phys_source import open_image, ImageError, NO_USER_PAGES_MSG  # noqa: E402
from memimage.translate import discover_dtb  # noqa: E402
from memimage.offsets import get_offsets, detect_build_info, OffsetError  # noqa: E402
from memimage.processes import enumerate_processes, ProcessError, _name_matches, read_wow64_peb  # noqa: E402
from memimage.modules import enumerate_modules, enumerate_modules32, merge_wow64_modules, ModuleError  # noqa: E402
from memimage.memmap import build_memory_map, VAD_19041, VAD_PROTECT_NOTE, CHUNK  # noqa: E402
from memimage.pdb_offsets import kernel_pdb_info  # noqa: E402
from memimage.threads import enumerate_threads, pick_emulatable_thread, ThreadError  # noqa: E402
from memimage.minidump_writer import write_minidump, MinidumpWriterError, MEM_COMMIT, MEM_RESERVE  # noqa: E402

VAD_BUILDS = (19041, 19042, 19043)       # builds where the _MMVAD_SHORT layout VAD_19041 is assumed
USER_KUSD = 0x7FFE0000                   # user view of KUSER_SHARED_DATA: synthesized by the emulator if absent
OK, FAIL, NOT_FOUND, AMBIGUOUS = 0, 1, 2, 3
RESERVE_NOTE = ("pages paginées / jamais touchées / absentes de l'image laissées en MEM_RESERVE (aucun zéro "
                "fabriqué) : un accès y fait une faute dans l'émulateur")
WOW64_NOTE = ("processus WoW64 : minidump x64 en vue 64 bits (ntdll / wow64*.dll 64 bits émulables, ex. dp.call) ; "
              "modules 32 bits présents en mémoire (lecture, analyse) mais leur EXÉCUTION n'est pas prise en charge "
              "dans ce dump (Dumpulator x64 : désassembleur 64 bits, pas de TEB 32 bits en FS ; son mode WoW64 exige un "
              "minidump 32 bits WOW64_CONTEXT, que le writer ne produit pas)")


class CarveError(Exception):
    """Carving failed; .code = exit code of the CLI (1 failure, 2 not found / no user pages)."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _build(src, kdtb, build, warnings):
    """(build, source) : explicit, else KUSER_SHARED_DATA, else the PAGEDU64 header (MinorVersion)."""
    if build is not None:
        try:
            return int(build), "explicite"
        except (TypeError, ValueError):
            raise CarveError(FAIL, f"build invalide : {build!r}") from None
    try:
        info = detect_build_info(src, kdtb)
        return info["build"], "KUSER_SHARED_DATA"
    except OffsetError as e:
        meta = src.meta
        hb = meta.get("build") if meta.get("format") == "pagedu64" else None
        if isinstance(hb, int) and 2600 <= hb < 0x10000:
            warnings.append(f"build lu dans l'en-tête PAGEDU64 (MinorVersion), KUSER_SHARED_DATA illisible : {e}")
            return hb, "en-tête PAGEDU64"
        raise CarveError(FAIL, f"{e} (CLI : --build <n>)") from None


def _close_dumpulator(dp):
    fh = getattr(getattr(dp, "_minidump", None), "file_handle", None)
    if fh is not None:
        try:
            fh.close()                       # Windows: the dump stays open in Dumpulator otherwise
        except Exception:
            pass


def verify_minidump(path, tid, ntdll_base):
    """Reloads the dump with Dumpulator: {"thread", "modules", "rip", "ntdll_mz", "ntdll_bound", "wow64"};
    CarveError on failure. ntdll_bound: Dumpulator's "ntdll.dll" is the module at ntdll_base (WoW64: the
    64-bit one, not the 32-bit one) and it stays in x64 mode without its WoW64 patch."""
    dp = None
    try:
        from dumpulator import Dumpulator
        dp = Dumpulator(path, quiet=True)
        bound = dp.modules.find("ntdll.dll")
        res = {"thread": dp.thread_id, "modules": len(list(dp.modules)), "rip": dp.regs.rip,
               "ntdll_mz": bytes(dp.read(ntdll_base, 2)) == b"MZ", "teb": dp.teb, "peb": dp.peb,
               "ntdll_bound": bound is not None and bound.base == ntdll_base, "wow64": bool(dp.wow64),
               "x64": bool(dp._x64), "kuser_synthesized": bool(getattr(dp, "_fathom_kuser_synthesized", False))}
    except Exception as e:
        raise CarveError(FAIL, f"minidump écrit ({path}) mais Dumpulator ne le recharge pas : "
                               f"{type(e).__name__}: {str(e)[:300]} — ne l'utilise pas tel quel") from None
    finally:
        if dp is not None:
            _close_dumpulator(dp)
    if res["thread"] != tid or not res["ntdll_mz"]:
        raise CarveError(FAIL, f"minidump rechargé mais incohérent (thread {res['thread']} au lieu de {tid}, "
                               f"ntdll 'MZ' {res['ntdll_mz']}) : {path}")
    if not res["ntdll_bound"] or res["wow64"] or not res["x64"]:
        raise CarveError(FAIL, f"minidump rechargé mais Dumpulator n'a pas lié le ntdll 64 bits (ntdll 0x{ntdll_base:X} "
                               f"lié : {res['ntdll_bound']}, mode WoW64 : {res['wow64']}, x64 : {res['x64']}) : vue 64 "
                               f"incohérente, ne l'utilise pas tel quel : {path}")
    return res


def _pdb_vad_note(L):
    return (f"protection VAD : disposition _MMVAD_FLAGS lue dans le PDB (VadType bits {L['type_shift']}-"
            f"{L['type_shift'] + L['type_bits'] - 1}, Protection bits {L['protect_shift']}-"
            f"{L['protect_shift'] + L['protect_bits'] - 1}, PrivateMemory bit {L['private_bit']}), non validée sur vraie image")


def _check_pdb_identity(src, kdtb, head_va, offsets, warnings):
    """RSDS of the mapped kernel vs the GUID of the PDB: CarveError when they differ (PE header found),
    a warning when the kernel identity cannot be read. Returns the kernel_pdb_info dict."""
    kp = kernel_pdb_info(src, kdtb, [head_va] if head_va else [], scan=False)
    mine = offsets.pdb_info or {}
    if not kp["ok"] or not mine.get("guid"):
        warnings.append(f"identité du PDB non vérifiée contre le noyau de l'image ({kp['message']})")
    elif kp["guid"] != mine["guid"]:
        raise CarveError(FAIL, f"le PDB fourni ({mine.get('name')} GUID {mine['guid']} age {mine.get('age')}) ne correspond "
                               f"pas au noyau de l'image : {kp['message']} — récupère ce PDB-là (CLI : --pdb <ntkrnlmp.pdb>)")
    elif kp["age"] != mine.get("age"):
        warnings.append(f"PDB : même GUID que le noyau, age différent ({mine.get('age')} au lieu de {kp['age']})")
    return kp


def carve_process_minidump(image, pid=None, name=None, out=None, build=None, offsets_json=None, head_va=None,
                           dtb=None, verify=True, chunk=CHUNK, pdb=None):
    """Minidump of ONE process of a physical image (see the module docstring). Returns a summary dict
    {"ok": True, path, pid, name, modules, threads, regions, sha256, ...}, or {"ok": False, "code": 3,
    "matches": [...]} when several processes match; raises CarveError (with .code) otherwise."""
    if pid is None and not name:
        raise CarveError(FAIL, "processus manquant : passe pid=... ou name=...")
    if not out:
        raise CarveError(FAIL, "fichier de sortie manquant (out=...)")
    if not os.path.isfile(image):
        raise CarveError(NOT_FOUND, f"image mémoire introuvable : {image}")
    warnings = []
    try:
        src = open_image(image)
    except ImageError as e:
        raise CarveError(FAIL, f"image illisible : {e}") from None
    except OSError as e:
        raise CarveError(NOT_FOUND, f"image mémoire illisible : {image} ({e.strerror or e})") from None
    with src:
        meta = src.meta
        # a. user pages
        if src.has_user_pages is False:
            raise CarveError(NOT_FOUND, f"{NO_USER_PAGES_MSG} (type {meta.get('type_name', '?')})")
        if src.has_user_pages is None:
            warnings.append(meta.get("user_pages_reason") or "pages user non garanties dans cette image")
        if meta.get("format") == "elf" and not meta.get("qemu_note_verified"):
            warnings.append("note QEMU (CR3) : disposition documentée, non validée sur un vrai dump")
        # b. kernel DTB, build, offsets
        kdtb, dtb_source = dtb, "explicite"
        if kdtb is None and meta.get("dtb"):
            kdtb, dtb_source = meta["dtb"], meta.get("dtb_source") or "meta"
        if kdtb is None:
            found = discover_dtb(src)
            kdtb, dtb_source = found["dtb"], found["method"]
        if not kdtb:
            raise CarveError(FAIL, "DTB noyau introuvable (ni en-tête, ni low stub, ni note QEMU, ni auto-référence "
                                   "PML4) : passe dtb=... (CLI : --dtb 0x...)")
        bnum, build_source = _build(src, kdtb, build, warnings)
        try:
            offsets = get_offsets(bnum, offsets_json=offsets_json, pdb=pdb)
        except OffsetError as e:
            if pdb or offsets_json:
                raise CarveError(FAIL, f"{e} (CLI : {'--pdb <ntkrnlmp.pdb>' if pdb else '--offsets-json <fichier>'})") from None
            kp = kernel_pdb_info(src, kdtb, [head_va] if head_va else [])
            raise CarveError(FAIL, f"{e} ; {kp['message']} (CLI : --pdb <ntkrnlmp.pdb> ou --offsets-json <fichier>)") from None
        kernel_pdb = None
        if pdb:
            kernel_pdb = _check_pdb_identity(src, kdtb, head_va, offsets, warnings)
            warnings += [n for n in offsets.notes if not n.startswith("PDB ")]
        # c. target process
        try:
            procs = enumerate_processes(src, offsets, kernel_dtb=kdtb, head_va=head_va)
        except ProcessError as e:
            msg = str(e)
            if "head_va" in msg:
                msg += " (CLI : --head-va 0x...)"
            raise CarveError(FAIL, msg) from None
        hits = [p for p in procs if (pid is None or p.pid == pid) and (not name or _name_matches(p.name, name))]
        want = " / ".join(x for x in (f"PID {pid}" if pid is not None else "", f"« {name} »" if name else "") if x)
        if not hits:
            raise CarveError(NOT_FOUND, f"processus introuvable dans l'image : {want} ({len(procs)} processus listés"
                                        f"{', ' + str(len(procs.skipped)) + ' nœud(s) sauté(s)' if procs.skipped else ''})")
        if len(hits) > 1:
            return {"ok": False, "code": AMBIGUOUS, "message": f"plusieurs processus {want} dans l'image : précise le PID",
                    "matches": [{"pid": p.pid, "name": p.name} for p in hits]}
        proc = hits[0]
        # d. modules (WoW64: 64-bit PEB.Ldr + 32-bit PEB32.Ldr), memory map, threads
        try:
            mods = enumerate_modules(src, proc, offsets)
        except ModuleError as e:
            raise CarveError(FAIL, str(e)) from None
        if mods.ntdll is None:
            raise CarveError(FAIL, f"ntdll.dll absent des modules du processus {proc.pid} ({proc.name}) : Dumpulator "
                                   f"l'exige (en-tête paginé ou liste Ldr incomplète ; {len(mods)} module(s) lus, "
                                   f"{len(mods.skipped)} sauté(s))")
        mods32, peb32, wow_warn = [], None, []
        if proc.is_wow64:
            peb32, why = read_wow64_peb(src, proc, offsets, kernel_dtb=kdtb)
            if peb32 is None:
                wow_warn.append(f"processus WoW64 : modules 32 bits non listés ({why})")
            else:
                try:
                    mods32 = enumerate_modules32(src, proc, offsets, peb32)
                    wow_warn += [f"modules 32 bits : {w}" for w in mods32.warnings]
                except (ModuleError, OffsetError) as e:
                    wow_warn.append(f"processus WoW64 : modules 32 bits non listés ({e})")
            wow_warn.append(WOW64_NOTE)
        all_mods = merge_wow64_modules(mods, mods32) if proc.is_wow64 else list(mods)
        vad_layout = offsets.vad_layout if pdb else (VAD_19041 if bnum in VAD_BUILDS else None)
        regions, pit = build_memory_map(src, proc, offsets, modules=all_mods, vad_layout=vad_layout, chunk=chunk)
        if pdb and vad_layout and VAD_PROTECT_NOTE in regions.warnings:
            regions.warnings[regions.warnings.index(VAD_PROTECT_NOTE)] = _pdb_vad_note(vad_layout)
        try:
            ths = enumerate_threads(src, proc, offsets, kernel_dtb=kdtb)
        except ThreadError as e:
            raise CarveError(FAIL, str(e)) from None
        first = pick_emulatable_thread(ths)
        n32 = sum(1 for t in ths if t.mode == "wow64-32")
        if first is None:
            notes = "; ".join(f"{t.tid}: {t.note}" for t in ths[:4] if t.note)
            wow = (f" ; processus WoW64 : {n32} thread(s) arrêté(s) en code 32 bits (SegCs 0x23), sans état 64 bits "
                   "dans le KTRAP_FRAME, donc non émulables en vue x64 — refais l'image quand un thread attend dans un "
                   "appel système (côté 64 bits, SegCs 0x33)") if n32 else ""
            raise CarveError(FAIL, f"aucun thread émulable dans le processus {proc.pid} ({len(ths)} thread(s) ; il faut "
                                   f"un contexte user CS 0x33 / SS 0x2B et un TEB lisible){wow}"
                                   f"{' — ' + notes if notes else ''}")
        kept = [first] + [t for t in ths if t is not first and t.teb_ok]
        kusd_absent = not any(r.state == MEM_COMMIT and r.base <= USER_KUSD < r.base + r.size for r in regions)
        if kusd_absent:
            warnings.append(f"KUSER_SHARED_DATA (0x{USER_KUSD:X}) absente du processus {proc.pid} dans l'image (page non "
                            "présente) : l'émulateur la synthétise au chargement (version / build du SystemInfo, horloge "
                            "virtuelle ; pas les octets réels de la machine)")
        # e. write (streaming) + reload
        system = {"build": bnum}
        if isinstance(meta.get("processors"), int) and 1 <= meta["processors"] <= 255:
            system["processors"] = meta["processors"]
        desc = {"arch": "x64", "process_id": proc.pid, "system": system,
                "modules": [m.as_writer_dict() for m in all_mods],
                "threads": [t.as_writer_dict() for t in kept],
                "regions": [r.as_writer_dict() for r in regions]}
        out = os.path.abspath(out)
        try:
            summary = write_minidump(out, desc, page_iter=pit)
        except (MinidumpWriterError, OSError) as e:
            try:
                os.remove(out)
            except OSError:
                pass
            raise CarveError(FAIL, f"écriture du minidump impossible : {e}") from None
        reserve = [r for r in regions if r.state == MEM_RESERVE]
        res = {"ok": True, "code": OK, "path": out, "pid": proc.pid, "name": proc.name, "eprocess": proc.eprocess_va,
               "modules": len(all_mods), "threads": len(kept), "threads_total": len(ths), "regions": len(regions),
               "committed_regions": sum(1 for r in regions if r.state == MEM_COMMIT), "ranges": summary["ranges"],
               "data_bytes": summary["data_bytes"], "size": summary["size"], "sha256": summary["sha256"],
               "streamed": summary["streamed"], "reserved_regions": len(reserve),
               "reserved_bytes": sum(r.size for r in reserve), "short_reads": pit.short_reads,
               "thread": first.tid, "rip": first.rip, "thread_note": first.note, "format": meta.get("format"),
               "dtb": kdtb, "dtb_source": dtb_source, "build": bnum, "build_source": build_source,
               "offsets_source": offsets.source,
               "vad_layout": ("pdb" if pdb else "19041") if vad_layout else None,
               "protect_source": regions.protect_source, "wow64": proc.is_wow64,
               "skipped": {"processes": len(procs.skipped), "modules": len(mods.skipped),
                           "vads": len(regions.vad_skipped), "threads": len(ths.skipped)},
               "warnings": warnings + wow_warn + list(mods.warnings) + list(regions.warnings) + list(ths.warnings) +
                           ([RESERVE_NOTE] if reserve else [])}
        if pdb:
            res["pdb"] = {k: (offsets.pdb_info or {}).get(k) for k in ("name", "guid", "age")}
            res["kernel_pdb"] = {k: kernel_pdb.get(k) for k in ("method", "name", "guid", "age", "kernel_base")} \
                if kernel_pdb and kernel_pdb.get("ok") else None
        if proc.is_wow64:
            res.update({"view": "x64", "peb32": peb32, "modules64": len(mods), "modules32": len(mods32),
                        "modules32_names": [m.name for m in mods32], "thread_mode": first.mode,
                        "threads_wow64_32": n32})
            res["skipped"]["modules32"] = len(getattr(mods32, "skipped", []))
        if pit.short_reads:
            res["warnings"].append(f"{pit.short_reads} lecture(s) courte(s) pendant l'écriture : complétées par des zéros")
    if verify:
        res["verify"] = verify_minidump(out, first.tid, mods.ntdll.base)
        if kusd_absent and not res["verify"]["kuser_synthesized"]:
            raise CarveError(FAIL, f"minidump rechargé mais l'émulateur n'a pas synthétisé KUSER_SHARED_DATA (0x{USER_KUSD:X}, "
                                   f"absente de l'image) : ne l'utilise pas tel quel : {out}")
    return res


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(1 << 20), b""):
            h.update(blk)
    return h.hexdigest()


# ----------------------------------------------------------------------------- CLI
def _int(v, what):
    try:
        return int(v, 0)
    except (TypeError, ValueError):
        raise CarveError(FAIL, f"{what} invalide : {v!r}") from None


def main(argv):
    opts, pos = {}, []
    takes = ("-o", "--out", "--pid", "--name", "--build", "--offsets-json", "--pdb", "--head-va", "--dtb")
    i = 0
    try:
        while i < len(argv):
            a = argv[i]
            if a in takes:
                if i + 1 >= len(argv):
                    raise CarveError(FAIL, f"valeur manquante après {a}")
                opts["--out" if a == "-o" else a] = argv[i + 1]
                i += 2
                continue
            if a == "--no-verify":
                opts[a] = True
            elif a.startswith("--"):
                raise CarveError(FAIL, f"option inconnue : {a}")
            else:
                pos.append(a)
            i += 1
        if not pos:
            raise CarveError(FAIL, "image manquante : carve.py <image> <pid|nom> -o <sortie.dmp>")
        image, target = pos[0], (pos[1] if len(pos) > 1 else None)
        pid = _int(opts["--pid"], "PID") if "--pid" in opts else None
        name = opts.get("--name")
        if target is not None:
            if target.isdigit() and pid is None:
                pid = int(target)
            elif name is None:
                name = target
        r = carve_process_minidump(image, pid=pid, name=name, out=opts.get("--out"),
                                   build=_int(opts["--build"], "build") if "--build" in opts else None,
                                   offsets_json=opts.get("--offsets-json"), pdb=opts.get("--pdb"),
                                   head_va=_int(opts["--head-va"], "--head-va") if "--head-va" in opts else None,
                                   dtb=_int(opts["--dtb"], "--dtb") if "--dtb" in opts else None,
                                   verify="--no-verify" not in opts)
    except CarveError as e:
        r = {"ok": False, "code": e.code, "message": str(e)}
    except Exception as e:                           # noqa: BLE001 - reported as a failure, never a traceback
        r = {"ok": False, "code": FAIL, "message": f"erreur inattendue : {type(e).__name__}: {str(e)[:300]}"}
    print(json.dumps(r, ensure_ascii=False))
    return r.get("code", FAIL if not r.get("ok") else OK)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
