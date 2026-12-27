"""User-mode x64 minidump writer that the Fathom emulator (Dumpulator) loads.

Neutral: no dependency on wineye / vmm.dll, nor on minidump/writer.py (broken: 'PMDM' signature,
Flags offset). Serialised with struct.pack. DETERMINISTIC: the same description gives the same
bytes (TimeDateStamp fixed, 0 by default; fixed stream order, layout and alignment; no clock, no
randomness, regions sorted by address).

Streams written, in this order (the set Dumpulator() needs to load a dump):
   3 ThreadList      >= 1 thread, CONTEXT AMD64 of 0x4D0 bytes each; ContextFlags coherent with the
                     selectors Dumpulator asserts (CONTROL 0x1: CS 0x33 / SS 0x2B; SEGMENTS 0x4:
                     DS/ES/GS 0x2B, FS 0x53); stack descriptor derived from RSP
   4 ModuleList      ntdll.dll required; name (MINIDUMP_STRING), CheckSum / TimeDateStamp (given, or
                     read from the PE header bytes), optional CodeView record
   9 Memory64List    the bytes of the committed regions that carry data (MemoryList 5 is ignored by
                     Dumpulator: not written)
  16 MemoryInfoList  one MINIDUMP_MEMORY_INFO per region (header 16, entry 48), coherent with
                     Memory64List; the base of EVERY module starts a reservation (modules.py asserts it)
   7 SystemInfo      PROCESSOR_ARCHITECTURE_AMD64 (9), valid ProductType / PlatformId, CSDVersionRva
                     pointing to a valid MINIDUMP_STRING
  15 MiscInfo        MINIDUMP_MISC_INFO (24 bytes), Flags1 = MINIDUMP_MISC1_PROCESS_ID

Description (plain dicts / sequences; optional keys in brackets):
  image = {
    "arch": "x64", "process_id": int, ["timestamp": int (0)],
    ["system": {"major": 10, "minor": 0, "build": 19041, "processors": 1, "product_type": 1,
                "level": 6, "revision": 0, "suite_mask": 0, "csd": "", "cpu_features": (0, 0)}],
    "modules": [{"name": str, "base": int, "size": int, ["header": bytes (PE header)],
                 ["timestamp": int], ["checksum": int], ["cv": bytes (CodeView record)]}],
    "threads": [{"tid": int, "context": bytes (0x4D0), "teb": int, ["suspend_count": 0],
                 ["priority_class": 0x20], ["priority": 0], ["stack_base": int]}],
    "regions": [{"base": int, ["size": int (len(data) rounded to a page)], ["data": bytes],
                 ["state": MEM_COMMIT], ["type": MEM_PRIVATE], ["protect": int],
                 ["allocation_base": int], ["allocation_protect": int]}],
  }
  A region without "allocation_base" belongs to the module that contains it (allocation base =
  module base), or else starts its own reservation. Bytes ("data") only on MEM_COMMIT regions,
  starting at the region base, at most "size" bytes (the rest of the region reads as zeros).

STREAMING (write_minidump(path, image, page_iter=...)): the regions carry NO "data"; their bytes come
from page_iter, a lazy RE-ITERABLE source of (va, bytes) chunks in ascending address order (e.g.
memmap.PageIter). Pass 1 gets the sizes without keeping any byte (page_iter.ranges when it has them,
else one iteration that only counts lengths); the layout (Memory64List descriptors, data offsets) is
fixed from them; pass 2 iterates again and writes each chunk straight to the file. Only one chunk is
held in memory at a time. In every region, the streamed bytes must be a prefix starting at its base
(as "data"), on MEM_COMMIT regions only; a second pass that does not give the same addresses / sizes
raises MinidumpWriterError. Same description + same bytes -> same file as the in-memory path.
"""
import bisect
import hashlib
import struct

MINIDUMP_SIGNATURE = 0x504D444D          # b"MDMP" on disk (little endian)
MINIDUMP_VERSION = 0xA793
MINIDUMP_FLAGS = 0x2 | 0x800             # MiniDumpWithFullMemory | MiniDumpWithFullMemoryInfo
DEFAULT_TIMESTAMP = 0

THREAD_LIST, MODULE_LIST, SYSTEM_INFO, MEMORY64_LIST, MISC_INFO, MEMORY_INFO_LIST = 3, 4, 7, 9, 15, 16
STREAM_ORDER = (THREAD_LIST, MODULE_LIST, MEMORY64_LIST, MEMORY_INFO_LIST, SYSTEM_INFO, MISC_INFO)

MEM_COMMIT, MEM_RESERVE, MEM_FREE = 0x1000, 0x2000, 0x10000
MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE = 0x1000000, 0x40000, 0x20000
PAGE_NOACCESS, PAGE_READWRITE, PAGE_EXECUTE_WRITECOPY = 0x01, 0x04, 0x80
PAGE = 0x1000

CONTEXT_AMD64_SIZE = 0x4D0
CONTEXT_CONTROL, CONTEXT_SEGMENTS = 0x1, 0x4
USER_SELECTORS = {"cs": 0x33, "ss": 0x2B, "ds": 0x2B, "es": 0x2B, "fs": 0x53, "gs": 0x2B}   # details.py
_CTX_SEG_OFF = {"cs": 0x38, "ds": 0x3A, "es": 0x3C, "fs": 0x3E, "gs": 0x40, "ss": 0x42}
_CTX_FLAGS_OFF, _CTX_RSP_OFF = 0x30, 0x98

SYSTEM_DEFAULTS = {"major": 10, "minor": 0, "build": 19041, "processors": 1, "product_type": 1,
                   "level": 6, "revision": 0, "suite_mask": 0, "csd": "", "cpu_features": (0, 0)}

HEADER_SIZE, DIRECTORY_ENTRY, SYSTEM_INFO_SIZE, MISC_INFO_SIZE = 32, 12, 56, 24
MODULE_SIZE, THREAD_SIZE, MEMORY_INFO_HEADER, MEMORY_INFO_ENTRY = 108, 48, 16, 48


class MinidumpWriterError(ValueError):
    """The description cannot give a minidump that Dumpulator loads (message says why)."""


def _align(value, alignment):
    return (value + alignment - 1) & ~(alignment - 1)


def _md_string(text):
    raw = text.encode("utf-16-le")
    return struct.pack("<I", len(raw)) + raw + b"\0\0"


def _basename(name):
    return name.replace("/", "\\").rsplit("\\", 1)[-1].lower()


def pe_header_fields(header):
    """(TimeDateStamp, CheckSum) read from the PE header bytes of a module, None if not a PE."""
    header = bytes(header or b"")
    if len(header) < 0x40 or header[:2] != b"MZ":
        return None
    pe = struct.unpack_from("<I", header, 0x3C)[0]
    if pe + 24 + 68 > len(header) or header[pe:pe + 4] != b"PE\0\0":
        return None
    timestamp = struct.unpack_from("<I", header, pe + 8)[0]
    checksum = struct.unpack_from("<I", header, pe + 24 + 64)[0]   # same offset in PE32 and PE32+
    return timestamp, checksum


def _u(value, bits, what):
    if not isinstance(value, int) or value < 0 or value >> bits:
        raise MinidumpWriterError(f"{what}: {value!r} is not an unsigned {bits}-bit integer")
    return value


# --------------------------------------------------------------------------- #
#  description -> normalised, validated records
# --------------------------------------------------------------------------- #
def _normalise_modules(image):
    modules = []
    for m in image.get("modules") or []:
        name = m.get("name")
        if not isinstance(name, str) or not name:
            raise MinidumpWriterError(f"module without a name: {m!r}")
        base, size = _u(m.get("base"), 64, f"module {name} base"), _u(m.get("size"), 32, f"module {name} size")
        if not size:
            raise MinidumpWriterError(f"module {name}: size 0")
        fields = pe_header_fields(m.get("header"))
        timestamp = m.get("timestamp", fields[0] if fields else 0)
        checksum = m.get("checksum", fields[1] if fields else 0)
        modules.append({"name": name, "base": base, "size": size, "timestamp": _u(timestamp, 32, f"module {name} timestamp"),
                        "checksum": _u(checksum, 32, f"module {name} checksum"), "cv": bytes(m.get("cv") or b"")})
    if not any(_basename(m["name"]) == "ntdll.dll" for m in modules):
        raise MinidumpWriterError("ntdll.dll missing from the modules (Dumpulator needs it)")
    if len({m["base"] for m in modules}) != len(modules):
        raise MinidumpWriterError("two modules share the same base")
    return modules                                   # input order kept (main image first, like Windows)


def _normalise_regions(image, modules, data_lens=None):
    regions = []
    for r in image.get("regions") or []:
        base = _u(r.get("base"), 64, "region base")
        if data_lens is None:
            data = bytes(r.get("data") or b"")
            dlen = len(data)
        else:                                        # streaming: lengths from page_iter, no bytes here
            if r.get("data"):
                raise MinidumpWriterError(f"region {base:#x}: \"data\" given together with page_iter")
            data, dlen = b"", data_lens.get(base, 0)
        size = r.get("size", _align(dlen, PAGE))
        state = r.get("state", MEM_COMMIT)
        if state not in (MEM_COMMIT, MEM_RESERVE, MEM_FREE):
            raise MinidumpWriterError(f"region {base:#x}: invalid state {state!r}")
        if base & (PAGE - 1) or not size or _u(size, 64, f"region {base:#x} size") & (PAGE - 1):
            raise MinidumpWriterError(f"region {base:#x}[{size:#x}]: base and size must be page aligned, size > 0")
        if dlen and state != MEM_COMMIT:
            raise MinidumpWriterError(f"region {base:#x}: bytes on a region that is not MEM_COMMIT")
        if dlen > size:
            raise MinidumpWriterError(f"region {base:#x}: {dlen:#x} bytes for a size of {size:#x}")
        if state == MEM_FREE:
            mtype, protect, alloc_base, alloc_protect = 0, PAGE_NOACCESS, 0, 0
        else:
            mtype = r.get("type", MEM_PRIVATE)
            if mtype not in (MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE):
                raise MinidumpWriterError(f"region {base:#x}: invalid type {mtype!r}")
            protect = _u(r.get("protect", PAGE_READWRITE if state == MEM_COMMIT else 0), 32, f"region {base:#x} protect")
            owner = next((m for m in modules if m["base"] <= base < m["base"] + m["size"]), None)
            alloc_base = r.get("allocation_base", owner["base"] if owner else base)
            alloc_protect = r.get("allocation_protect")
        regions.append({"base": base, "size": size, "data": data, "dlen": dlen, "state": state, "type": mtype,
                        "protect": protect,
                        "allocation_base": _u(alloc_base, 64, f"region {base:#x} allocation base"),
                        "allocation_protect": alloc_protect})
    if not regions:
        raise MinidumpWriterError("no memory region")
    regions.sort(key=lambda r: r["base"])
    for prev, cur in zip(regions, regions[1:]):
        if cur["base"] < prev["base"] + prev["size"]:
            raise MinidumpWriterError(f"regions {prev['base']:#x} and {cur['base']:#x} overlap")
    # reservations as Dumpulator rebuilds them (_setup_memory): consecutive entries sharing an
    # AllocationBase, a FREE entry always alone; reserve(first.BaseAddress, sum of the sizes)
    groups, seen = [], set()
    for r in regions:
        g = groups[-1] if groups else None
        if r["state"] != MEM_FREE and g and g[0]["state"] != MEM_FREE and g[0]["allocation_base"] == r["allocation_base"]:
            last = g[-1]
            if r["base"] != last["base"] + last["size"]:
                raise MinidumpWriterError(f"reservation {r['allocation_base']:#x}: region {r['base']:#x} not contiguous")
            g.append(r)
            continue
        if r["state"] != MEM_FREE:
            if r["allocation_base"] != r["base"]:
                raise MinidumpWriterError(f"region {r['base']:#x}: starts a reservation but its allocation base is "
                                          f"{r['allocation_base']:#x}")
            if r["allocation_base"] in seen:
                raise MinidumpWriterError(f"reservation {r['allocation_base']:#x} split by another region")
            seen.add(r["allocation_base"])
        groups.append([r])
    for g in groups:
        first = g[0]
        if first["state"] == MEM_FREE:
            continue
        ap = first["allocation_protect"]
        if ap is None:
            ap = PAGE_EXECUTE_WRITECOPY if first["type"] == MEM_IMAGE else (first["protect"] or PAGE_READWRITE)
        for r in g:
            r["allocation_protect"] = _u(r["allocation_protect"] if r["allocation_protect"] is not None else ap, 32,
                                         f"region {r['base']:#x} allocation protect")
    starts = {g[0]["base"]: g for g in groups if g[0]["state"] != MEM_FREE}
    for m in modules:
        g = starts.get(m["base"])
        if g is None:
            raise MinidumpWriterError(f"module {m['name']}: its base {m['base']:#x} does not start a reservation "
                                      "(Dumpulator asserts region.start == module.base)")
        if g[0]["state"] != MEM_COMMIT or not g[0]["dlen"]:
            raise MinidumpWriterError(f"module {m['name']}: no bytes at its base (PE header)")
    return regions


def _committed_at(regions, address):
    for r in regions:
        if r["base"] <= address < r["base"] + r["size"]:
            return r if r["state"] == MEM_COMMIT else None
    return None


def _normalise_threads(image, regions):
    threads = []
    for t in image.get("threads") or []:
        tid = _u(t.get("tid"), 32, "thread id")
        ctx = bytes(t.get("context") or b"")
        if len(ctx) != CONTEXT_AMD64_SIZE:
            raise MinidumpWriterError(f"thread {tid}: CONTEXT of {len(ctx):#x} bytes, {CONTEXT_AMD64_SIZE:#x} expected (AMD64)")
        flags = struct.unpack_from("<I", ctx, _CTX_FLAGS_OFF)[0]
        checked = (["cs", "ss"] if flags & CONTEXT_CONTROL else []) + (["ds", "es", "fs", "gs"] if flags & CONTEXT_SEGMENTS else [])
        for seg in checked:
            value = struct.unpack_from("<H", ctx, _CTX_SEG_OFF[seg])[0]
            if value != USER_SELECTORS[seg]:
                raise MinidumpWriterError(f"thread {tid}: ContextFlags {flags:#x} declares {seg.upper()} = {value:#x}, "
                                          f"Dumpulator expects {USER_SELECTORS[seg]:#x}")
        teb = _u(t.get("teb"), 64, f"thread {tid} TEB")
        if _committed_at(regions, teb) is None:
            raise MinidumpWriterError(f"thread {tid}: TEB {teb:#x} outside the committed regions (Dumpulator reads it)")
        threads.append({"tid": tid, "context": ctx, "teb": teb, "rsp": struct.unpack_from("<Q", ctx, _CTX_RSP_OFF)[0],
                        "suspend_count": _u(t.get("suspend_count", 0), 32, "suspend count"),
                        "priority_class": _u(t.get("priority_class", 0x20), 32, "priority class"),
                        "priority": _u(t.get("priority", 0), 32, "priority"), "stack_base": t.get("stack_base")})
    if not threads:
        raise MinidumpWriterError("no thread: Dumpulator needs at least one register context")
    if len({t["tid"] for t in threads}) != len(threads):
        raise MinidumpWriterError("two threads share the same id")
    return threads


def _normalise_system(image):
    s = dict(SYSTEM_DEFAULTS)
    s.update(image.get("system") or {})
    if s["product_type"] not in (0, 1, 2, 3):
        raise MinidumpWriterError(f"system: invalid product_type {s['product_type']!r}")
    if not 1 <= s["processors"] <= 255:
        raise MinidumpWriterError(f"system: invalid processors {s['processors']!r}")
    for k in ("major", "minor", "build", "suite_mask", "level", "revision"):
        _u(s[k], 16 if k in ("suite_mask", "level", "revision") else 32, f"system {k}")
    features = tuple(s["cpu_features"])
    if len(features) != 2:
        raise MinidumpWriterError("system: cpu_features takes 2 integers (OtherCpuInfo.ProcessorFeatures)")
    s["cpu_features"] = tuple(_u(f, 64, "system cpu_features") for f in features)
    return s


# --------------------------------------------------------------------------- #
#  layout
# --------------------------------------------------------------------------- #
def _layout(image, data_lens=None):
    """(bytes before the memory data, [(address, length, data)] of Memory64List, summary). data_lens
    ({region base: streamed length}) = streaming mode: data is b"" there, the bytes come later."""
    arch = str(image.get("arch", "x64")).lower()
    if arch not in ("x64", "amd64"):
        raise MinidumpWriterError(f"arch {arch!r}: only x64 is supported")
    process_id = _u(image.get("process_id"), 32, "process_id")
    timestamp = _u(image.get("timestamp", DEFAULT_TIMESTAMP), 32, "timestamp")
    modules = _normalise_modules(image)
    regions = _normalise_regions(image, modules, data_lens)
    threads = _normalise_threads(image, regions)
    system = _normalise_system(image)
    ranges = [(r["base"], r["dlen"], r["data"]) for r in regions if r["dlen"]]

    start = HEADER_SIZE + DIRECTORY_ENTRY * len(STREAM_ORDER)
    blob = bytearray()

    def place(data, alignment=4):
        blob.extend(b"\0" * (_align(start + len(blob), alignment) - start - len(blob)))
        rva = start + len(blob)
        blob.extend(data)
        return rva

    def patch(rva, fmt, *values):
        struct.pack_into(fmt, blob, rva - start, *values)

    # SystemInfo (MINIDUMP_SYSTEM_INFO, x64: CPU_INFORMATION.OtherCpuInfo)
    sys_rva = place(b"\0" * SYSTEM_INFO_SIZE)
    csd_rva = place(_md_string(system["csd"]))
    patch(sys_rva, "<HHHBBIIIIIHHQQ", 9, system["level"], system["revision"], system["processors"],
          system["product_type"], system["major"], system["minor"], system["build"], 2, csd_rva,
          system["suite_mask"], 0, *system["cpu_features"])
    # MiscInfo (MINIDUMP_MISC_INFO, Flags1 = MINIDUMP_MISC1_PROCESS_ID)
    misc_rva = place(struct.pack("<IIIIII", MISC_INFO_SIZE, 0x1, process_id, 0, 0, 0))
    # ModuleList
    ml_size = 4 + MODULE_SIZE * len(modules)
    ml_rva = place(b"\0" * ml_size)
    patch(ml_rva, "<I", len(modules))
    for i, m in enumerate(modules):
        name_rva = place(_md_string(m["name"]))
        cv_rva = place(m["cv"]) if m["cv"] else 0
        at = ml_rva + 4 + i * MODULE_SIZE
        patch(at, "<QIIII", m["base"], m["size"], m["checksum"], m["timestamp"], name_rva)
        patch(at + 24 + 52, "<II", len(m["cv"]), cv_rva)        # after VS_FIXEDFILEINFO (zero)
    # ThreadList (stack descriptors filled once the data offsets are known) + contexts
    tl_size = 4 + THREAD_SIZE * len(threads)
    tl_rva = place(b"\0" * tl_size)
    ctx_rvas = [place(t["context"], 16) for t in threads]
    # MemoryInfoList
    mi_size = MEMORY_INFO_HEADER + MEMORY_INFO_ENTRY * len(regions)
    mi = bytearray(struct.pack("<IIQ", MEMORY_INFO_HEADER, MEMORY_INFO_ENTRY, len(regions)))
    for r in regions:
        mi += struct.pack("<QQIIQIIII", r["base"], r["allocation_base"], r["allocation_protect"], 0, r["size"],
                          r["state"], r["protect"], r["type"], 0)
    mi_rva = place(bytes(mi), 8)
    # Memory64List
    m64_size = 16 + 16 * len(ranges)
    m64_rva = place(b"\0" * m64_size, 8)
    data_rva = _align(start + len(blob), 16)
    blob.extend(b"\0" * (data_rva - start - len(blob)))
    patch(m64_rva, "<QQ", len(ranges), data_rva)
    range_rva, cur = {}, data_rva
    for k, (address, length, _data) in enumerate(ranges):
        patch(m64_rva + 16 + 16 * k, "<QQ", address, length)
        range_rva[address] = cur
        cur += length
    patch(tl_rva, "<I", len(threads))
    for j, (t, crva) in enumerate(zip(threads, ctx_rvas)):
        s_start, s_size, s_rva = t["rsp"], 0, 0
        r = _committed_at(regions, t["rsp"])
        if r is not None and t["rsp"] < r["base"] + r["dlen"]:
            end = r["base"] + r["dlen"]
            if t["stack_base"] and t["rsp"] < t["stack_base"] <= end:
                end = t["stack_base"]
            s_size, s_rva = end - t["rsp"], range_rva[r["base"]] + (t["rsp"] - r["base"])
        patch(tl_rva + 4 + j * THREAD_SIZE, "<IIIIQQIIII", t["tid"], t["suspend_count"], t["priority_class"],
              t["priority"], t["teb"], s_start, s_size, s_rva, CONTEXT_AMD64_SIZE, crva)
    locations = {THREAD_LIST: (tl_size, tl_rva), MODULE_LIST: (ml_size, ml_rva), MEMORY64_LIST: (m64_size, m64_rva),
                 MEMORY_INFO_LIST: (mi_size, mi_rva), SYSTEM_INFO: (SYSTEM_INFO_SIZE, sys_rva),
                 MISC_INFO: (MISC_INFO_SIZE, misc_rva)}
    header = struct.pack("<IIIIIIQ", MINIDUMP_SIGNATURE, MINIDUMP_VERSION, len(STREAM_ORDER), HEADER_SIZE, 0,
                         timestamp, MINIDUMP_FLAGS)
    directory = b"".join(struct.pack("<III", st, *locations[st]) for st in STREAM_ORDER)
    head = header + directory + bytes(blob)
    assert len(head) == data_rva
    summary = {"streams": list(STREAM_ORDER), "threads": len(threads), "modules": len(modules),
               "regions": len(regions), "ranges": len(ranges), "data_bytes": cur - data_rva, "size": cur}
    return head, ranges, summary


def minidump_bytes(image):
    """The complete minidump, in memory."""
    head, ranges, _ = _layout(image)
    return head + b"".join(data for _, _, data in ranges)


# --------------------------------------------------------------------------- #
#  streaming (page_iter)
# --------------------------------------------------------------------------- #
def stream_ranges(page_iter):
    """Pass 1: [(va, size)] coalesced of a page_iter, WITHOUT keeping its bytes: page_iter.ranges when
    it has them (nothing read), else one iteration that only counts the lengths."""
    known = getattr(page_iter, "ranges", None)
    if known is not None:
        return [(int(a), int(s)) for a, s in known if s]
    out = []
    for va, b in page_iter:
        n = len(b)
        if not n:
            continue
        if out and out[-1][0] + out[-1][1] == va:
            out[-1][1] += n
        elif out and va < out[-1][0] + out[-1][1]:
            raise MinidumpWriterError(f"page_iter: chunk {va:#x} out of order or overlapping")
        else:
            out.append([va, n])
    return [(a, s) for a, s in out]


def _stream_lengths(image, ranges):
    """{region base: streamed length}: each range is cut at the region boundaries; in every region the
    streamed bytes must be a prefix starting at its base, on a MEM_COMMIT region."""
    regs = sorted((_u(r.get("base"), 64, "region base"), r) for r in image.get("regions") or [])
    bases = [b for b, _ in regs]
    lens = {}
    for va, size in ranges:
        while size > 0:
            i = bisect.bisect_right(bases, va) - 1
            r = regs[i][1] if i >= 0 else None
            rsize = r.get("size") if r is not None else None
            if r is None or not isinstance(rsize, int) or not bases[i] <= va < bases[i] + rsize:
                raise MinidumpWriterError(f"page_iter: bytes at {va:#x} outside every region")
            if r.get("state", MEM_COMMIT) != MEM_COMMIT:
                raise MinidumpWriterError(f"page_iter: bytes at {va:#x} in a region that is not MEM_COMMIT")
            base = bases[i]
            if va != base + lens.get(base, 0):
                raise MinidumpWriterError(f"page_iter: bytes at {va:#x} do not continue region {base:#x} "
                                          "from its base")
            take = min(size, base + rsize - va)
            lens[base] = lens.get(base, 0) + take
            va += take
            size -= take
    return lens


def write_minidump(path, image, page_iter=None):
    """Writes the minidump of `image` (see the module docstring) to `path`. Returns a summary:
    streams, threads, modules, regions, ranges, data_bytes, size, sha256 (of the file), streamed.
    page_iter (lazy, re-iterable (va, bytes) source): streaming mode, two passes, one chunk in memory."""
    if page_iter is None:
        head, ranges, summary = _layout(image)
        digest = hashlib.sha256(head)
        with open(path, "wb") as f:
            f.write(head)
            for _, _, data in ranges:
                f.write(data)
                digest.update(data)
        summary["sha256"] = digest.hexdigest()
        summary["streamed"] = False
        return summary
    head, ranges, summary = _layout(image, _stream_lengths(image, stream_ranges(page_iter)))
    digest = hashlib.sha256(head)
    plan = [(a, n) for a, n, _ in ranges]            # Memory64List order = file order = ascending va
    k, done = 0, 0                                   # current descriptor, bytes of it already written
    with open(path, "wb") as f:
        f.write(head)
        for va, b in page_iter:
            mv = memoryview(b)
            while len(mv):
                if k >= len(plan):
                    raise MinidumpWriterError(f"page_iter: second pass gives more bytes than the first ({va:#x})")
                a, n = plan[k]
                if va != a + done:
                    raise MinidumpWriterError(f"page_iter: second pass differs from the first (chunk {va:#x}, "
                                              f"{a + done:#x} expected)")
                take = min(len(mv), n - done)
                f.write(mv[:take])
                digest.update(mv[:take])
                mv, va, done = mv[take:], va + take, done + take
                if done == n:
                    k, done = k + 1, 0
            del mv
        if k != len(plan):
            raise MinidumpWriterError("page_iter: second pass gives fewer bytes than the first")
    summary["sha256"] = digest.hexdigest()
    summary["streamed"] = True
    return summary
