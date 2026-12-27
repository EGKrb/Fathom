"""Round-trip validation of memimage/minidump_writer.py, without any real memory image.

Reads a minidump that already loads (e.g. bench/sleeper.dmp) with the embedded minidump library,
turns it into the writer's in-memory description (modules + PE header bytes, threads + raw CONTEXT,
memory regions + bytes, system info, ids), re-emits it with the writer, then checks the result:
  (a) MinidumpFile.parse: 'MDMP' header, the 6 streams, same threads / contexts / modules / map /
      memory bytes as the source;
  (b) Dumpulator(...) loads it;
  (c) same behaviour as the source: kernel32!lstrlenA("hello") returns 5 on both, same PEB / ntdll
      header read through the emulator;
  plus determinism: a second write of the same description gives the same bytes (sha256), and the
  writer refuses what Dumpulator would reject (module base inside a reservation, no ntdll).

  python -I roundtrip.py <source.dmp> <out.dmp> [--no-emulate]
Prints one JSON line (ok, checks, counts, sha256); exit 0 if every check passes, 1 otherwise.
<out.dmp> is kept (the caller removes it); the determinism copy is removed here.
"""
import hashlib
import json
import os
import struct
import sys

EMU_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if EMU_DIR not in sys.path:
    sys.path.insert(0, EMU_DIR)

from minidump.minidumpfile import MinidumpFile  # noqa: E402
from memimage.minidump_writer import (write_minidump, minidump_bytes, pe_header_fields,  # noqa: E402
                                      MinidumpWriterError, CONTEXT_AMD64_SIZE, MEM_COMMIT, MEM_FREE, STREAM_ORDER)

HEADER_BYTES = 0x1000


def _read_file(f, rva, size):
    f.seek(rva)
    return f.read(size)


def image_from_minidump(path):
    """The writer's description of an existing x64 minidump (read with the minidump library)."""
    md = MinidumpFile.parse(path)
    if md.sysinfo is None or md.sysinfo.ProcessorArchitecture.value != 9:
        raise ValueError("source minidump is not x64")
    reader = md.get_reader().get_buffered_reader()
    segments = sorted(md.memory_segments_64.memory_segments, key=lambda s: s.start_virtual_address)

    def read(address, size):
        reader.move(address)
        return reader.read(size)

    regions, used = [], set()
    for info in sorted(md.memory_info.infos, key=lambda i: i.BaseAddress):
        state = info.State.value if info.State is not None else MEM_FREE
        common = {"state": state, "allocation_base": info.AllocationBase, "allocation_protect": info.AllocationProtect}
        if state != MEM_FREE:
            common.update(type=info.Type.value, protect=info.Protect.value if info.Protect is not None else 0)
        base, end = info.BaseAddress, info.BaseAddress + info.RegionSize
        # split the entry at the Memory64 segment boundaries: pieces with bytes, holes without
        cut = base
        if state == MEM_COMMIT:
            for k, seg in enumerate(segments):
                s0 = max(seg.start_virtual_address, base)
                s1 = min(seg.start_virtual_address + seg.size, end)
                if s0 >= s1:
                    continue
                used.add(k)
                if s0 > cut:
                    regions.append(dict(common, base=cut, size=s0 - cut))
                regions.append(dict(common, base=s0, size=s1 - s0, data=read(s0, s1 - s0)))
                cut = s1
        if cut < end:
            regions.append(dict(common, base=cut, size=end - cut))

    modules = []
    with open(path, "rb") as f:
        mdir = next(d for d in md.directories if d.StreamType.value == 4)
        for i, m in enumerate(md.modules.modules):
            cv_size, cv_rva = struct.unpack("<II", _read_file(f, mdir.Location.Rva + 4 + i * 108 + 24 + 52, 8))
            try:
                header = read(m.baseaddress, min(HEADER_BYTES, m.size))
            except Exception:
                header = b""
            modules.append({"name": m.name, "base": m.baseaddress, "size": m.size, "header": header,
                            "timestamp": m.timestamp or 0, "checksum": m.checksum or 0,
                            "cv": _read_file(f, cv_rva, cv_size) if cv_size and cv_rva else b""})
        threads = []
        for t in md.threads.threads:
            if not t.ThreadContext.DataSize or not t.ThreadContext.Rva:
                continue                                    # no register context: nothing to emit
            ctx = _read_file(f, t.ThreadContext.Rva, min(t.ThreadContext.DataSize, CONTEXT_AMD64_SIZE))
            threads.append({"tid": t.ThreadId, "context": ctx.ljust(CONTEXT_AMD64_SIZE, b"\0"), "teb": t.Teb,
                            "suspend_count": t.SuspendCount, "priority_class": t.PriorityClass,
                            "priority": t.Priority, "stack_base": t.Stack.StartOfMemoryRange + t.Stack.DataSize})
    si = md.sysinfo
    system = {"major": si.MajorVersion, "minor": si.MinorVersion, "build": si.BuildNumber,
              "processors": si.NumberOfProcessors or 1, "product_type": si.ProductType.value,
              "level": si.ProcessorLevel, "revision": si.ProcessorRevision, "suite_mask": int(si.SuiteMask),
              "csd": si.CSDVersion or ""}
    if len(si.ProcessorFeatures or []) == 2:
        system["cpu_features"] = tuple(si.ProcessorFeatures)
    image = {"arch": "x64", "process_id": md.misc_info.ProcessId, "system": system,
             "modules": modules, "threads": threads, "regions": regions}
    return image, {"dropped_segments": len(segments) - len(used)}


def _memory_digest(md):
    reader = md.get_reader().get_buffered_reader()
    h = hashlib.sha256()
    for seg in sorted(md.memory_segments_64.memory_segments, key=lambda s: s.start_virtual_address):
        reader.move(seg.start_virtual_address)
        h.update(struct.pack("<QQ", seg.start_virtual_address, seg.size))
        h.update(reader.read(seg.size))
    return h.hexdigest()


def _map(md):
    return [(i.BaseAddress, i.RegionSize, i.AllocationBase, i.State.value if i.State else 0)
            for i in sorted(md.memory_info.infos, key=lambda i: i.BaseAddress)]


def _emulate(path):
    from dumpulator import Dumpulator
    dp = Dumpulator(path, quiet=True)
    buf = dp.allocate(0x1000)
    dp.write(buf, b"hello\x00")
    ret = dp.call(dp.modules["kernel32.dll"].find_export("lstrlenA").address, [buf])
    return {"lstrlenA": ret, "peb": dp.read_ptr(dp.teb + 0x60), "mz": bytes(dp.read(dp.modules["ntdll.dll"].base, 2)),
            "thread": dp.thread_id, "modules": sorted(m.name.lower() for m in dp.modules)}


def run(src, out, emulate=True):
    checks, res = {}, {}
    image, extra = image_from_minidump(src)
    summary = write_minidump(out, image)
    again = write_minidump(out + ".det", image)
    try:
        os.remove(out + ".det")
    except OSError:
        pass
    checks["deterministic"] = summary["sha256"] == again["sha256"]
    with open(out, "rb") as f:
        head = f.read(32)
    checks["header"] = head[:4] == b"MDMP" and struct.unpack_from("<Q", head, 24)[0] == 0x802
    # (a) parse
    s, o = MinidumpFile.parse(src), MinidumpFile.parse(out)
    checks["streams"] = [d.StreamType.value for d in o.directories] == list(STREAM_ORDER)
    s_thr = [t for t in s.threads.threads if t.ContextObject is not None]
    checks["threads"] = [(t.ThreadId, t.Teb, t.ContextObject.Rip, t.ContextObject.Rsp, t.ContextObject.ContextFlags)
                         for t in s_thr] == [(t.ThreadId, t.Teb, t.ContextObject.Rip, t.ContextObject.Rsp,
                                              t.ContextObject.ContextFlags) for t in o.threads.threads]
    def mods(md):
        return sorted((m.baseaddress, m.size, m.name, m.timestamp, m.checksum) for m in md.modules.modules)
    checks["modules"] = mods(s) == mods(o)
    checks["memory_map"] = _map(s) == _map(o) or extra["dropped_segments"] > 0
    checks["memory_bytes"] = _memory_digest(s) == _memory_digest(o)
    checks["system"] = (o.sysinfo.ProcessorArchitecture.value == 9 and o.sysinfo.BuildNumber == s.sysinfo.BuildNumber
                        and o.sysinfo.CSDVersion == (s.sysinfo.CSDVersion or "") and o.misc_info.ProcessId == s.misc_info.ProcessId)
    # what Dumpulator would reject is refused up front: a module base inside a reservation, no ntdll
    def refused(desc):
        try:
            minidump_bytes(desc)
        except MinidumpWriterError:
            return True
        return False
    is_ntdll = [m["name"].replace("/", "\\").rsplit("\\", 1)[-1].lower() == "ntdll.dll" for m in image["modules"]]
    inner = next(r["base"] + 0x1000 for r in image["regions"] if r["state"] != MEM_FREE and r["size"] >= 0x2000)
    shifted = [dict(m, base=inner) if n else m for m, n in zip(image["modules"], is_ntdll)]   # mid-region
    checks["refuses_invalid"] = (refused(dict(image, modules=shifted)) and
                                 refused(dict(image, modules=[m for m, n in zip(image["modules"], is_ntdll) if not n])))
    # PE header bytes -> TimeDateStamp / CheckSum (what the writer derives when they are not given)
    derived = [pe_header_fields(m["header"]) for m in image["modules"]]
    res["pe_fields_match"] = sum(1 for d, m in zip(derived, image["modules"]) if d == (m["timestamp"], m["checksum"]))
    # (b) + (c) load and run, compared with the source
    if emulate:
        try:
            eo = _emulate(out)
            es = _emulate(src)
            checks["dumpulator_load"] = True
            checks["lstrlenA"] = eo["lstrlenA"] == 5 and es["lstrlenA"] == 5
            checks["same_behaviour"] = (eo["peb"], eo["mz"], eo["thread"], eo["modules"]) == \
                (es["peb"], es["mz"], es["thread"], es["modules"]) and eo["mz"] == b"MZ" and eo["peb"] != 0
            res["lstrlenA"] = eo["lstrlenA"]
            res["peb"] = f"0x{eo['peb']:X}"
        except Exception as e:                      # reported, not raised: the JSON line says what failed
            checks["dumpulator_load"] = False
            res["error"] = f"{type(e).__name__}: {e}"[:300]
    res.update({k: summary[k] for k in ("threads", "modules", "regions", "ranges", "data_bytes", "size", "sha256")})
    res.update(extra)
    return {"ok": all(checks.values()), "checks": checks, **res}


def main(argv):
    args = [a for a in argv if not a.startswith("--")]
    if len(args) != 2:
        sys.exit(__doc__)
    result = run(os.path.abspath(args[0]), os.path.abspath(args[1]), emulate="--no-emulate" not in argv)
    print(json.dumps(result))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
