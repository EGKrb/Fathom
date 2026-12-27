# Fathom addition to dumpulator: the diagnostics the analysis of a self-protecting program needs --
# syscall and exception visibility, vectored exception handlers (VEH), deterministic timers, write
# watchpoints, snapshots and a few documented wrappers over unicorn's hooks. Boost Software License
# 1.0, like the rest of dumpulator (LICENSE.dumpulator).
#
# Everything here hangs off the Dumpulator instance; the methods are attached to the class at the
# bottom of the file (as apihooks.py does). install(dp) sets up the state in __init__.

import struct
import traceback
from typing import Callable, Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------------- statuses
STATUS_NOT_IMPLEMENTED = 0xC0000002          # a system call Windows itself could lack
STATUS_INVALID_SYSTEM_SERVICE = 0xC000001C   # an unknown table or an index past the table
EXCEPTION_CONTINUE_EXECUTION = 0xFFFFFFFFFFFFFFFF  # -1
EXCEPTION_CONTINUE_SEARCH = 0
EXCEPTION_EXECUTE_HANDLER = 1

# the values of EXCEPTION_RECORD.ExceptionInformation[0] for an access violation
AV_READ, AV_WRITE, AV_EXECUTE = 0, 1, 8

# the MSVC C++ exception code: the value RaiseException gets for a `throw`. try_call/fuzz with
# catch_exceptions=True catch exactly this -- a cleanly-rejected input -- while a wild read/write still
# faults (captured earlier by _hook_mem). guest_exceptions=[...] overrides the set.
CXX_EXCEPTION = 0xE06D7363
STATUS_ILLEGAL_INSTRUCTION = 0xC000001D


def _resolve_catch(catch_exceptions, guest_exceptions) -> Optional[set]:
    """The set of exception codes to catch (or None = off). guest_exceptions wins: an iterable of ints
    and/or hex strings, or 'all' for every raised code. catch_exceptions=True means just the C++ code."""
    if guest_exceptions:
        out = set()
        for code in guest_exceptions:
            if isinstance(code, str):
                token = code.strip()
                if token.lower() == "all":
                    out.add("all")
                elif token:
                    out.add(int(token, 0) & 0xFFFFFFFF)
            else:
                out.add(int(code) & 0xFFFFFFFF)
        return out or None
    if catch_exceptions:
        return {CXX_EXCEPTION}
    return None


def install(dp):
    """Set up the diagnostics state on a fresh Dumpulator (called at the end of __init__)."""
    dp._fathom_on_syscall: List[Callable] = []
    dp._fathom_on_exception: List[Callable] = []
    dp._fathom_on_veh: List[Callable] = []
    dp._fathom_syscall_handlers: Dict[int, Callable] = {}   # service number -> handler(dp, args)
    # STATUS for an unknown table (!= 0, 1) or an index past the table; the choice the user asked for
    dp.unknown_syscall_status = STATUS_INVALID_SYSTEM_SERVICE
    dp._fathom_syscall_sites: Dict[Tuple[int, int], int] = {}   # (rip, number) -> count
    # inventory of the missing system calls / APIs (note_missing, missing_report); may already hold
    # what was missing while the modules loaded, before install
    dp._fathom_missing = getattr(dp, "_fathom_missing", None) or {}
    # deterministic timers (rdtsc/rdtscp/rdrand/rdseed on the virtual clock); patches the code to ud2
    import os
    dp.deterministic = os.environ.get("FATHOM_DETERMINISTIC", "1") != "0"
    dp._fathom_tsc_seq = 0
    import random as _random
    dp._fathom_rng = _random.Random(0xF47103)   # its own stream, so reads do not disturb the scheduler
    # cpuid presentation (family F): "hyperv" (default) makes leaf 1 ECX[31]=1 coherent with a
    # "Microsoft Hv" signature at leaf 0x40000000 (Win11 + VBS); "physical" clears the bit and masks
    # the hypervisor range (bare-metal). Only leaf 1 and 0x40000000 are post-processed; the hook is
    # added in _setup_emulator. See _hook_cpuid.
    dp.cpuid_profile = os.environ.get("FATHOM_CPUID_PROFILE", "hyperv")
    dp._fathom_cpuid_native = {}   # cache of unicorn's own cpuid, keyed by (leaf, subleaf)
    # nested-exception guard
    dp.max_exception_depth = 32          # consecutive faults at the same address before stopping
    dp._fathom_exc_addr = None
    dp._fathom_exc_repeat = 0
    dp._fathom_exc_total = 0
    dp.max_exceptions = 0                # 0 = no overall cap
    # protection trace + watchpoints
    dp._fathom_protect_trace: List[dict] = []
    dp._fathom_watchpoints: Dict[int, int] = {}   # watch id -> unicorn hook handle
    dp._fathom_watch_next = 1
    # VEH
    dp._fathom_cookie = None                       # the process pointer cookie (RtlDecodePointer(0))
    dp._fathom_veh: Optional[List[int]] = None     # discovered handler addresses (lazily)
    dp._fathom_veh_installed: set = set()
    dp._fathom_veh_frames: Dict[int, list] = {}
    # snapshots
    dp._fathom_snaps: Dict[int, dict] = {}
    dp._fathom_snap_next = 1
    dp._fathom_cow: Optional[dict] = None          # armed copy-on-write page capture
    # try_call fault capture: when armed, the first guest memory fault inside a call is recorded
    # here and emulation stops, instead of being dispatched to the guest (a pre-handler, VEH,
    # KiUserExceptionDispatcher). None when no fault is pending. See dp.try_call / _hook_mem.
    dp.capture_faults = False
    dp._fathom_fault: Optional[dict] = None
    # guest-exception capture (P0): when armed (try_call(catch_exceptions=...)/fuzz), a *software*
    # exception the guest RAISES -- a C++ throw (0xE06D7363), optionally an illegal instruction -- whose
    # code is in the armed set is NOT dispatched to the guest's KiUserExceptionDispatcher/VEH; it is
    # recorded here and the call unwinds cleanly, so a cleanly-rejected input is told apart from memory
    # corruption (which _hook_mem captures earlier as _fathom_fault). See _dispatch_from_registers.
    dp._fathom_catch_exc: Optional[set] = None
    dp._fathom_guest_exc: Optional[dict] = None
    dp._fathom_on_guest_exc: List[Callable] = []
    # P2 comfort: demote the "interrupt 3 (#BP)" line to debug level (a program that uses int3 as a
    # VEH anti-debug trick would otherwise flood the log, one line per breakpoint).
    dp.quiet_breakpoints = False
    # coverage: a set of basic-block start addresses while a coverage hook is armed (coverage_begin)
    dp._fathom_cov: Optional[set] = None
    dp._fathom_cov_hook = None
    dp._fathom_cov_edges: Optional[set] = None
    dp._fathom_cov_prev = 0
    # instructions executed in the last start() (best-effort, populated when counting is active)
    dp._fathom_total_insns = 0
    # state auto-repair: after each exception dispatch, restore ds/es to match ss (unicorn zeroes
    # them and some pre-handlers test ss == ds); and, in dp.call, flush the translation cache and
    # retry once when it saturates (UC_ERR_RESOURCE, ~1000 probes of the same code)
    dp.fix_segments = False
    dp.auto_flush_tb = True
    # compact block traces opened by trace_blocks(), closed by close_block_traces()
    dp._fathom_block_traces: List[tuple] = []
    # cache of parsed MSVC RTTI (class name -> [vtable addresses]) for find_vtable/rtti_classes
    dp._fathom_rtti = None


# ================================================================= syscalls (P0 #1, #2)
def _raw_syscall_args(dp, count: int = 8) -> List[int]:
    args = []
    for i in range(count):
        index = i + (1 if dp.wow64 else 0)
        if index == 0 and dp._x64:
            args.append(dp.regs.r10)
        else:
            try:
                args.append(dp.args[index])
            except Exception:
                args.append(0)
    return args


def _apply_status(dp, status: int):
    dp.regs.cax = status & dp.addr_mask
    if dp.x64:
        dp.regs.rcx = dp.regs.cip + 2
        dp.regs.r11 = dp.regs.eflags
    else:
        dp.regs.eip += 2


def dispatch_raw_syscall(dp, service_number: int, table_number: int, function_index: int) -> bool:
    """Before the emulator resolves a system call: the on_syscall callbacks and the per-number
    handlers. Returns True when one of them handled it (status already applied)."""
    rip = dp.regs.cip
    args = _raw_syscall_args(dp)
    for cb in list(dp._fathom_on_syscall):
        try:
            result = cb(service_number, args, rip)
        except Exception as e:
            traceback.print_exc()
            dp.error(f"on_syscall callback: {type(e).__name__}: {e}")
            result = None
        if isinstance(result, int):
            dp.info(f"on_syscall handled {hex(service_number)} -> {hex(result)}")
            _apply_status(dp, result)
            dp.sequence_id += 1
            return True
    handler = dp._fathom_syscall_handlers.get(service_number)
    if handler is not None:
        try:
            status = handler(dp, args)
        except Exception as e:
            traceback.print_exc()
            dp.error(f"syscall handler {hex(service_number)}: {type(e).__name__}: {e}")
            status = dp.unknown_syscall_status
        _apply_status(dp, int(status))
        dp.sequence_id += 1
        return True
    return False


def note_syscall_site(dp, service_number: int, table_number: int, function_index: int):
    """Log an out-of-table system call once per call site, with a counter. The format the user
    asked for: syscall 0x801c rip=... module+off thread N args=..."""
    rip = dp.regs.cip
    key = (rip, service_number)
    count = dp._fathom_syscall_sites.get(key, 0) + 1
    dp._fathom_syscall_sites[key] = count
    if count == 1:
        module = dp.modules.find(rip)
        where = ""
        if module is not None:
            where = f" {module.name}+{hex(rip - module.base)}"
        args = _raw_syscall_args(dp, 4)
        table = {0: "ntoskrnl", 1: "win32k"}.get(table_number, f"table {table_number}")
        dp.error(f"syscall {hex(service_number)} ({table}, index {hex(function_index)}) "
                 f"rip={hex(rip)}{where} thread {dp.thread_id} "
                 f"args=[{', '.join(hex(a) for a in args)}] -> {hex(dp.unknown_syscall_status)}")


def unknown_syscall(dp, service_number: int, table_number: int, function_index: int):
    """An unknown table or an index past the table: the configured status (default
    STATUS_INVALID_SYSTEM_SERVICE), logged once per site."""
    table = {0: "ntoskrnl", 1: "win32k"}.get(table_number, f"table {table_number}")
    note_missing(dp, f"syscall {hex(service_number)} ({table}, index {hex(function_index)})",
                 "unknown_index", syscall=True, number=service_number)
    note_syscall_site(dp, service_number, table_number, function_index)
    _apply_status(dp, dp.unknown_syscall_status)


# ================================================================= inventory of what is missing
# Each system call / API the emulator lacks becomes a structured entry in dp._fathom_missing (name ->
# entry): category, hits, first/last sequence_id, call sites (return address at the top of the stack,
# resolved to module!offset when the report is built), and the first 4 arguments of the first hit. The
# map of a protected program's probes of the system, to write the stubs one by one. Purely additive:
# the statuses, dp.strict and the logs do not change; dp._fathom_unimplemented ({name: count}) stays.
MISSING_SITES_MAX = 8   # distinct call sites kept per entry (the counts of the others are summed)

# out-of-process COM / RPC goes through these (ALPC / LPC): their absence is the out-of-process probe
COM_RPC_SYSCALLS = {"AlpcConnectPort", "AlpcSendWaitReceivePort", "AlpcCreatePort", "ConnectPort",
                    "SecureConnectPort", "RequestWaitReplyPort", "CreatePort", "RequestPort"}
_GRAPHICS_PREFIXES = ("Direct3D", "DXGI", "IDXGI", "ID3D", "IDirect3D", "OpenGL", "Gdip", "GDI+", "gl", "wgl")


def missing_category(name: str) -> str:
    """'nt_syscall' | 'win32k' | 'graphics' | 'api' | 'com_rpc' | 'unknown_index' (+ 'instruction' for
    an instruction the emulator lacks, named in dp._fathom_unimplemented by fathom_nt.py)."""
    if name.startswith("win32k "):
        return "win32k"
    if name.startswith("syscall 0x"):
        return "unknown_index"
    if name.startswith("instruction "):
        return "instruction"
    base = name.split(":", 1)[0]
    if base[:2] in ("Zw", "Nt") and base[2:3].isupper():
        return "com_rpc" if base[2:] in COM_RPC_SYSCALLS else "nt_syscall"
    if name.startswith(_GRAPHICS_PREFIXES):
        return "graphics"
    return "api"


def _missing_args(dp, syscall: bool) -> List[int]:
    """The first 4 arguments: x64 rcx/rdx/r8/r9 (r10 for rcx at a syscall); x86 the first 4 stack
    words of the arguments (past the return address, and the extra one of the WOW64 transition)."""
    try:
        if syscall:
            return _raw_syscall_args(dp, 4)
        return [dp.args[i] for i in range(4)]
    except Exception:
        return []


def _missing_site(dp, syscall: bool) -> Optional[int]:
    """The return address at the top of the stack: of the ntdll stub (or of the function holding a
    direct syscall) at a system call, of the hooked function at an API. WOW64: past the call to the
    transition."""
    try:
        sp = dp.regs.csp
        if not dp._x64 and syscall and dp.wow64:
            sp += 4
        return dp.read_ptr(sp)
    except Exception:
        return None


def note_missing(dp, name: str, category: Optional[str] = None, *, syscall: bool = False,
                 number: Optional[int] = None, exc=None, seq: Optional[int] = None):
    """Record one hit of something missing in dp._fathom_missing (see missing_report). Never raises."""
    try:
        table = getattr(dp, "_fathom_missing", None)
        if table is None:
            table = dp._fathom_missing = {}
        seq = getattr(dp, "sequence_id", 0) if seq is None else seq
        site = _missing_site(dp, syscall)
        entry = table.get(name)
        if entry is None:
            entry = table[name] = {
                "name": name, "category": category or missing_category(name), "count": 0,
                "first_seq": seq, "last_seq": seq, "site_addr": site, "rip_addr": dp.regs.cip,
                "sites": {}, "args": _missing_args(dp, syscall), "thread": getattr(dp, "thread_id", None)}
            if number is not None:
                entry["number"] = number
            if exc is not None:
                entry["detail"] = f"{type(exc).__name__}{': ' + str(exc) if str(exc) else ''}"
        entry["count"] += 1
        entry["last_seq"] = seq
        sites = entry["sites"]
        if site in sites or len(sites) < MISSING_SITES_MAX:
            sites[site] = sites.get(site, 0) + 1
        else:
            entry["other_sites"] = entry.get("other_sites", 0) + 1
    except Exception:
        pass


def _where(dp, address: Optional[int]) -> Optional[str]:
    """module!0xoffset when address is in a loaded image, else 0x... (None stays None)."""
    if address is None:
        return None
    try:
        module = dp.modules.find(address)
    except Exception:
        module = None
    if module is not None:
        return f"{module.name}!{hex(address - module.base)}"
    return hex(address)


def _syscall_number(dp, name: str) -> Optional[int]:
    """The service number of a named system call, from the tables of the dump's ntdll / win32u."""
    tables = [(1, getattr(dp, "win32k_syscalls", []), name[len("win32k "):])] if name.startswith("win32k ") \
        else [(0, getattr(dp, "syscalls", []), name)]
    for table_number, table, wanted in tables:
        for index, row in enumerate(table or []):
            if row and row[0] == wanted:
                return (table_number << 12) | index
    return None


def missing_report(dp, category: Optional[str] = None, path: Optional[str] = None) -> List[dict]:
    """The inventory of what the emulator lacks and the program asked for, sorted by hits (most first):
    a JSON-serializable list of {name, category, count, first_seq, last_seq, site, site_addr, rip,
    sites, args, thread, number?, detail?}. site = the return address of the first hit (module!0xoffset
    or 0x...), rip = the syscall instruction / hooked function. Entries only counted in
    dp._fathom_unimplemented (GDI+, OpenGL, instructions...) come with their count and no site.
    category filters; path also writes the list as JSON."""
    entries = []
    recorded = getattr(dp, "_fathom_missing", None) or {}
    for name, e in recorded.items():
        out = {"name": name, "category": e["category"], "count": e["count"],
               "first_seq": e["first_seq"], "last_seq": e["last_seq"],
               "site": _where(dp, e["site_addr"]),
               "site_addr": hex(e["site_addr"]) if e["site_addr"] is not None else None,
               "rip": _where(dp, e["rip_addr"]),
               "sites": [{"site": _where(dp, a), "count": n}
                         for a, n in sorted(e["sites"].items(), key=lambda kv: -kv[1])],
               "args": [hex(a) for a in e["args"]], "thread": e["thread"]}
        if e.get("other_sites"):
            out["other_sites_hits"] = e["other_sites"]
        number = e.get("number")
        if number is None and e["category"] in ("nt_syscall", "win32k", "com_rpc"):
            number = _syscall_number(dp, name)
        if number is not None:
            out["number"] = hex(number)
        if e.get("detail"):
            out["detail"] = e["detail"]
        entries.append(out)
    for name, count in (getattr(dp, "_fathom_unimplemented", None) or {}).items():
        if name not in recorded:
            entries.append({"name": name, "category": missing_category(name), "count": count,
                            "first_seq": None, "last_seq": None, "site": None, "site_addr": None,
                            "rip": None, "sites": [], "args": [], "thread": None})
    if category:
        entries = [e for e in entries if e["category"] == category]
    entries.sort(key=lambda e: (-e["count"], e["name"]))
    if path:
        import json
        with open(path, "w", encoding="utf-8") as f:
            json.dump(entries, f, indent=1)
    return entries


# the public registration methods
def on_syscall(dp, callback: Callable):
    """callback(number, args, rip) is called before each system call is resolved. Returning an int
    uses it as the NTSTATUS and skips the normal handling; returning None lets it continue."""
    dp._fathom_on_syscall.append(callback)
    return callback


def set_syscall_handler(dp, service_number: int, handler: Optional[Callable]):
    """A handler(dp, args) -> NTSTATUS for one raw service number, even one with no table entry.
    Pass None to remove it."""
    if handler is None:
        dp._fathom_syscall_handlers.pop(service_number, None)
    else:
        dp._fathom_syscall_handlers[service_number] = handler


# ================================================================= exceptions (P0 #3, P1 #6)
def note_exception(dp, code: int, address: int, rip: int, rsp: int,
                   information: Optional[List[int]] = None) -> bool:
    """Called from the exception dispatch. Runs the on_exception callbacks and the nested-exception
    guard. Returns True when the emulation should stop (a loop was detected). `information` is the
    EXCEPTION_RECORD.ExceptionInformation already parsed by the caller, so a callback does not have
    to re-read the record: for an access violation it is [kind, fault_address] with kind 0/1/8 =
    read/write/execute."""
    dp._fathom_exc_total += 1
    info = {"code": code & 0xFFFFFFFF, "address": address, "rip": rip, "rsp": rsp,
            "information": list(information) if information else []}
    if (code & 0xFFFFFFFF) == 0xC0000005 and information and len(information) >= 2:
        info["access"] = {AV_READ: "read", AV_WRITE: "write",
                          AV_EXECUTE: "execute"}.get(information[0], information[0])
        info["fault_address"] = information[1]
    for cb in list(dp._fathom_on_exception):
        try:
            cb(info)
        except Exception as e:
            traceback.print_exc()
            dp.error(f"on_exception callback: {type(e).__name__}: {e}")
    if address == dp._fathom_exc_addr:
        dp._fathom_exc_repeat += 1
    else:
        dp._fathom_exc_addr = address
        dp._fathom_exc_repeat = 0
    if dp.max_exception_depth and dp._fathom_exc_repeat >= dp.max_exception_depth:
        dp.error(f"exception loop at {hex(address)} (code {hex(code & 0xFFFFFFFF)}): "
                 f"faulted {dp._fathom_exc_repeat + 1} times in a row, stopping "
                 f"(raise dp.max_exception_depth to go further)")
        return True
    if dp.max_exceptions and dp._fathom_exc_total > dp.max_exceptions:
        dp.error(f"{dp._fathom_exc_total} exceptions dispatched, over dp.max_exceptions, stopping")
        return True
    return False


def on_exception(dp, callback: Callable):
    """callback(info) with info = {code, address, rip, rsp, information} on each dispatched exception.
    For an access violation (code 0xC0000005) info also carries 'access' ('read'/'write'/'execute')
    and 'fault_address'."""
    dp._fathom_on_exception.append(callback)
    return callback


def on_guest_exception(dp, callback: Callable):
    """callback(info) each time a guest software exception is CAUGHT by try_call(catch_exceptions=...)
    or fuzz instead of being dispatched to the guest. info = {code, code_hex, address, information,
    regs, rip}. Lets a script decide per case (count it, keep the input, log it)."""
    dp._fathom_on_guest_exc.append(callback)
    return callback


def exception_pointers(dp) -> Optional[dict]:
    """Read the EXCEPTION_RECORD and CONTEXT at the entry of KiUserExceptionDispatcher. x64: the
    record is at [rsp+0x4F0], the context at [rsp]. x86: [esp] is EXCEPTION_RECORD*, [esp+4] is
    CONTEXT*. Returns their pointers and the parsed structures, or None off the dispatcher."""
    from .native import CONTEXT, WOW64_CONTEXT, EXCEPTION_RECORD64, EXCEPTION_RECORD32
    import ctypes
    sp = dp.regs.csp
    try:
        if dp._x64:
            context_ptr = sp
            record_ptr = sp + 0x4F0
            context = CONTEXT.from_buffer(bytearray(dp.read(context_ptr, ctypes.sizeof(CONTEXT))))
            record = EXCEPTION_RECORD64.from_buffer(bytearray(dp.read(record_ptr, ctypes.sizeof(EXCEPTION_RECORD64))))
        else:
            record_ptr = dp.read_ptr(sp)
            context_ptr = dp.read_ptr(sp + 4)
            context = WOW64_CONTEXT.from_buffer(bytearray(dp.read(context_ptr, ctypes.sizeof(WOW64_CONTEXT))))
            record = EXCEPTION_RECORD32.from_buffer(bytearray(dp.read(record_ptr, ctypes.sizeof(EXCEPTION_RECORD32))))
    except Exception as e:
        dp.error(f"exception_pointers: {type(e).__name__}: {e}")
        return None
    return {"record_ptr": record_ptr, "context_ptr": context_ptr, "record": record, "context": context}


# ================================================================= call a handler by hand (P0 #4)
def _build_context(dp, buffer_ptr: int) -> int:
    from .native import CONTEXT, WOW64_CONTEXT
    import ctypes
    context_type = CONTEXT if dp._x64 else WOW64_CONTEXT
    context = context_type()
    context.ContextFlags = 0x10005F if dp._x64 else 0x1007F
    context.from_regs(dp.regs)
    dp.write(buffer_ptr, bytes(context))
    return ctypes.sizeof(context_type)


def make_exception_pointers(dp, code: int = 0xC0000005, address: Optional[int] = None,
                            information: Optional[List[int]] = None) -> int:
    """Build an EXCEPTION_RECORD + CONTEXT + EXCEPTION_POINTERS in emulated memory and return the
    pointer to the EXCEPTION_POINTERS. The default is an execution access violation at the current
    instruction (ExceptionInformation = [8, address])."""
    from .native import EXCEPTION_RECORD64, EXCEPTION_RECORD32
    import ctypes
    if address is None:
        address = dp.regs.cip
    if information is None and code == 0xC0000005:
        information = [AV_EXECUTE, address]
    information = information or []
    record_type = EXCEPTION_RECORD64 if dp._x64 else EXCEPTION_RECORD32
    record = record_type()
    record.ExceptionCode = code
    record.ExceptionFlags = 0
    record.ExceptionRecord = 0
    record.ExceptionAddress = address
    record.NumberParameters = len(information)
    for i, value in enumerate(information[:15]):
        record.ExceptionInformation[i] = value & dp.addr_mask

    ptr = dp.ptr_size()
    record_size = ctypes.sizeof(record_type)
    # EXCEPTION_POINTERS { PEXCEPTION_RECORD; PCONTEXT }
    total = 2 * ptr + record_size + (0x4D0 if dp._x64 else 0x2CC) + 0x20
    base = dp.allocate(total, page_align=True)
    pointers = base
    record_ptr = base + 2 * ptr
    context_ptr = record_ptr + record_size
    dp.write(record_ptr, bytes(record))
    _build_context(dp, context_ptr)
    dp.write_ptr(pointers, record_ptr)
    dp.write_ptr(pointers + ptr, context_ptr)
    return pointers


def call_handler(dp, handler: int, code: int = 0xC0000005, address: Optional[int] = None,
                 information: Optional[List[int]] = None, count: int = 0) -> int:
    """Call a vectored/structured handler directly with a fresh EXCEPTION_POINTERS, without going
    through ntdll's dispatcher. Returns the handler's value: EXCEPTION_CONTINUE_EXECUTION (-1),
    EXCEPTION_CONTINUE_SEARCH (0) or EXCEPTION_EXECUTE_HANDLER (1)."""
    pointers = make_exception_pointers(dp, code, address, information)
    result = dp.call(handler, [pointers], count=count)
    return _signed(result, 64 if dp._x64 else 32)


def _signed(value: int, bits: int) -> int:
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


# ================================================================= vectored handlers (P0 #3)
def _pointer_cookie(dp) -> Optional[int]:
    """The process pointer cookie, straight from the dump's own RtlDecodePointer: decode(0) == the
    cookie. None when ntdll has no RtlDecodePointer."""
    if getattr(dp, "_fathom_cookie", None) is not None:
        return dp._fathom_cookie
    ntdll = dp.modules.find("ntdll.dll")
    decode = ntdll.find_export("RtlDecodePointer") if ntdll is not None else None
    if decode is None:
        return None
    dp._fathom_cookie = dp.call(decode.address, [0]) & dp.addr_mask
    return dp._fathom_cookie


def _decode_pointer(dp, value: int) -> int:
    """RtlDecodePointer in Python (fast, for the scan): rol(value, cookie & bits-1) ^ cookie."""
    cookie = dp._fathom_cookie
    if dp._x64:
        bits, rot = 64, cookie & 0x3F
    else:
        bits, rot = 32, cookie & 0x1F
    mask = (1 << bits) - 1
    value &= mask
    rotated = ((value << rot) | (value >> (bits - rot))) & mask if rot else value
    return rotated ^ (cookie & mask)


def _is_executable(dp, address: int) -> bool:
    from .memory import MemoryState
    try:
        info = dp.memory.query(address)
    except Exception:
        return False
    return (info.state == MemoryState.MEM_COMMIT and info.protect is not None
            and bool(info.protect.value & 0xF0))   # the PAGE_EXECUTE* protections


def _walk_list(dp, head: int, limit: int = 512) -> Optional[List[int]]:
    """Walk a circular LIST_ENTRY at head (head itself is not a node). Returns the node addresses, or
    None when it is not a well-formed circular list closing back on head with head.Blink == last."""
    ptr = dp.ptr_size()
    try:
        node = dp.read_ptr(head)
        blink = dp.read_ptr(head + ptr)
    except Exception:
        return None
    nodes: List[int] = []
    seen = set()
    while node != head:
        if node == 0 or node & (ptr - 1) or node in seen or len(nodes) >= limit:
            return None
        seen.add(node)
        nodes.append(node)
        try:
            node = dp.read_ptr(node)
        except Exception:
            return None
    if not nodes or blink != nodes[-1]:
        return None
    return nodes


def _decode_list(dp, nodes: List[int]) -> Optional[List[int]]:
    """For a list of LIST_ENTRY nodes, find the handler offset whose encoded pointer decodes, for
    every node, to executable memory, and return the decoded handlers. None when none fits."""
    offsets = (0x20, 0x18, 0x10, 0x28) if dp._x64 else (0x10, 0x0C, 0x08, 0x14)
    for offset in offsets:
        handlers = []
        ok = True
        for node in nodes:
            try:
                handler = _decode_pointer(dp, dp.read_ptr(node + offset)) & dp.addr_mask
            except Exception:
                ok = False
                break
            if not _is_executable(dp, handler):
                ok = False
                break
            handlers.append(handler)
        if ok and handlers:
            return handlers
    return None


def vectored_handlers(dp, kind: str = "exception") -> List[int]:
    """The vectored exception handlers registered in the dump, decoded. LdrpVectorHandlerList is not
    exported and its layout changes between ntdll versions, so it is found by signature: a circular
    list in ntdll's image whose nodes all hold an encoded pointer (RtlDecodePointer) to executable
    memory. Returns [] when there are none (or none could be validated); use dp.add_veh(address) to
    register handlers by hand on an unusual build. `kind` is accepted for symmetry; both the
    exception and the continue list are reported (they have the same shape)."""
    if _pointer_cookie(dp) is None:
        return []
    ntdll = dp.modules.find("ntdll.dll")
    if ntdll is None:
        return []
    ptr = dp.ptr_size()
    try:
        image = bytes(dp.read(ntdll.base, ntdll.size))
    except Exception:
        return []
    found: List[int] = []
    seen_nodes = set()
    unpack = "<Q" if dp._x64 else "<I"
    for offset in range(0, len(image) - 2 * ptr, ptr):
        flink = struct.unpack_from(unpack, image, offset)[0]
        # the head is in ntdll; a non-empty list's Flink points at a node outside ntdll (the heap)
        if flink == 0 or ntdll.base <= flink < ntdll.base + ntdll.size or flink & (ptr - 1):
            continue
        head = ntdll.base + offset
        nodes = _walk_list(dp, head)
        if not nodes or nodes[0] in seen_nodes:
            continue
        handlers = _decode_list(dp, nodes)
        if handlers:
            seen_nodes.update(nodes)
            for handler in handlers:
                if handler not in found:
                    found.append(handler)
    return found


def add_veh(dp, address: int):
    """Register a vectored-handler address by hand (when auto-discovery fails) so on_veh reports it."""
    if dp._fathom_veh is None:
        dp._fathom_veh = []
    if address not in dp._fathom_veh:
        dp._fathom_veh.append(address)
    _install_veh_hook(dp, address)


def on_veh(dp, callback: Callable):
    """callback(info) each time a vectored exception handler runs, with info = {handler, return,
    disposition, rip_before, rip_after, rip_changed, pointers}. 'disposition' is 'continue_execution'
    (-1), 'continue_search' (0) or an other value. The handlers are discovered the first time."""
    dp._fathom_on_veh.append(callback)
    if dp._fathom_veh is None:
        dp._fathom_veh = vectored_handlers(dp)
        dp.info(f"vectored exception handlers: {[hex(a) for a in dp._fathom_veh]}")
    for address in dp._fathom_veh:
        _install_veh_hook(dp, address)
    _install_veh_runtime_capture(dp)
    return callback


def _install_veh_runtime_capture(dp):
    """Hook RtlAddVectoredExceptionHandler so a handler registered while the emulation runs is picked
    up by on_veh too (the dump only carries the ones registered before it)."""
    if getattr(dp, "_fathom_veh_capture", False):
        return
    dp._fathom_veh_capture = True
    from .apihooks import CALL_ORIGINAL

    def captured(dp, first, handler):
        try:
            dp.add_veh(handler & dp.addr_mask)
        except Exception:
            pass
        return CALL_ORIGINAL

    try:
        dp.apihooks.register("ntdll.dll", "RtlAddVectoredExceptionHandler", 2, captured)
    except Exception as e:
        dp.error(f"on_veh: could not hook RtlAddVectoredExceptionHandler: {e}")


def _install_veh_hook(dp, address: int):
    from unicorn import UC_HOOK_CODE
    if address in dp._fathom_veh_installed:
        return
    dp._fathom_veh_installed.add(address)
    dp._uc.hook_add(UC_HOOK_CODE, _veh_entry, dp, address, address)


def _veh_entry(uc, address, size, dp):
    if dp.regs.cip != address:
        return
    ptr = dp.ptr_size()
    # the argument: PEXCEPTION_POINTERS (rcx on x64, [esp+4] on x86)
    pointers = dp.regs.rcx if dp._x64 else dp.read_ptr(dp.regs.esp + 4)
    return_address = dp.read_ptr(dp.regs.csp)
    entry_sp = dp.regs.csp
    rip_before = None
    try:
        context_ptr = dp.read_ptr(pointers + ptr)
        rip_before = dp.read_ptr(context_ptr + (0xF8 if dp._x64 else 0xB8))  # CONTEXT.Rip / Eip
    except Exception:
        context_ptr = 0
    frame = {"handler": address, "pointers": pointers, "context_ptr": context_ptr,
             "rip_before": rip_before, "return_address": return_address, "entry_sp": entry_sp}
    dp._fathom_veh_frames.setdefault(dp.thread_id, []).append(frame)
    _install_veh_return(dp, return_address)


def _install_veh_return(dp, return_address: int):
    from unicorn import UC_HOOK_CODE
    key = ("veh_ret", return_address)
    if key in dp._fathom_veh_installed:
        return
    dp._fathom_veh_installed.add(key)
    dp._uc.hook_add(UC_HOOK_CODE, _veh_return, dp, return_address, return_address)


def _veh_return(uc, address, size, dp):
    frames = dp._fathom_veh_frames.get(dp.thread_id)
    if not frames:
        return
    frame = frames[-1]
    if dp.regs.cip != frame["return_address"] or dp.regs.csp != frame["entry_sp"] + dp.ptr_size():
        return
    frames.pop()
    value = _signed(dp.regs.cax, 64 if dp._x64 else 32)
    rip_after = None
    try:
        if frame["context_ptr"]:
            rip_after = dp.read_ptr(frame["context_ptr"] + (0xF8 if dp._x64 else 0xB8))
    except Exception:
        pass
    disposition = {EXCEPTION_CONTINUE_SEARCH: "continue_search",
                   -1: "continue_execution"}.get(value, str(value))
    info = {"handler": frame["handler"], "return": value, "disposition": disposition,
            "rip_before": frame["rip_before"], "rip_after": rip_after,
            "rip_changed": rip_before_changed(frame["rip_before"], rip_after),
            "pointers": frame["pointers"]}
    for cb in list(dp._fathom_on_veh):
        try:
            cb(info)
        except Exception as e:
            traceback.print_exc()
            dp.error(f"on_veh callback: {type(e).__name__}: {e}")


def rip_before_changed(before, after) -> Optional[bool]:
    if before is None or after is None:
        return None
    return before != after


# ================================================================= watchpoints + protect trace (P1 #8)
def watch_write(dp, address: int, size: int, callback: Callable) -> int:
    """Call callback(address, size, value, rip) on every write to [address, address+size). Returns a
    watch id for unwatch()."""
    from unicorn import UC_HOOK_MEM_WRITE
    begin = address
    end = address + max(size, 1) - 1

    def hook(uc, access, addr, sz, value, _user):
        try:
            callback(addr, sz, value, dp.regs.cip)
        except Exception as e:
            traceback.print_exc()
            dp.error(f"watch_write callback: {type(e).__name__}: {e}")

    handle = dp._uc.hook_add(UC_HOOK_MEM_WRITE, hook, None, begin, end)
    watch_id = dp._fathom_watch_next
    dp._fathom_watch_next += 1
    dp._fathom_watchpoints[watch_id] = handle
    return watch_id


def unwatch(dp, watch_id: int):
    handle = dp._fathom_watchpoints.pop(watch_id, None)
    if handle is not None:
        dp._uc.hook_del(handle)


def protect_trace(dp) -> List[dict]:
    """The record of NtProtectVirtualMemory calls: {address, size, old, new, rip} (rip is the call
    site, so a trace points straight at the code that flipped the page)."""
    return list(dp._fathom_protect_trace)


def note_protect(dp, address: int, size: int, old, new):
    rip = None
    try:
        rip = dp.regs.cip
    except Exception:
        pass
    dp._fathom_protect_trace.append({"address": address, "size": size,
                                     "old": str(old), "new": str(new), "rip": rip})


# ================================================================= documented hook wrappers (P2 #11)
def on_code(dp, callback: Callable, begin: int = 1, end: int = 0) -> int:
    """A code hook: callback(dp, address, size) before each instruction in [begin, end] (begin > end
    means the whole address space). Returns a hook handle for remove_hook()."""
    from unicorn import UC_HOOK_CODE
    return dp._uc.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: callback(dp, a, s), None, begin, end)


def on_block(dp, callback: Callable, begin: int = 1, end: int = 0) -> int:
    """A basic-block hook: callback(dp, address, size) at the start of each translation block in
    [begin, end] (begin > end means the whole address space). Returns a hook handle for
    remove_hook()."""
    from unicorn import UC_HOOK_BLOCK
    return dp._uc.hook_add(UC_HOOK_BLOCK, lambda uc, a, s, u: callback(dp, a, s), None, begin, end)


# every UC_HOOK_MEM_* bit: unmapped (0x10|0x20|0x40), prot (0x80|0x100|0x200), valid read/write/fetch
# (0x400|0x800|0x1000) and read-after (0x2000). A UC_MEM_* access *event* (UC_MEM_WRITE == 17, ...)
# is a different enum; passed here as a mask it gives a bare UC_ERR_ARG, so reject it with a message.
_MEM_HOOK_MASK = 0x10 | 0x20 | 0x40 | 0x80 | 0x100 | 0x200 | 0x400 | 0x800 | 0x1000 | 0x2000


def on_mem(dp, callback: Callable, access=None, begin: int = 1, end: int = 0) -> int:
    """A memory hook: callback(dp, access, address, size, value). 'access' is a UC_HOOK_MEM_* mask
    (read and write by default) -- not a UC_MEM_* access event. Returns a hook handle for
    remove_hook()."""
    from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
    if access is None:
        access = UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE
    if access == 0 or (access & ~_MEM_HOOK_MASK):
        raise ValueError(
            f"on_mem: access={access:#x} is not a UC_HOOK_MEM_* mask. Pass e.g. UC_HOOK_MEM_WRITE "
            f"(0x800), not the UC_MEM_WRITE (17) access event -- the event enum gives UC_ERR_ARG.")
    return dp._uc.hook_add(access, lambda uc, ac, a, s, v, u: callback(dp, ac, a, s, v), None, begin, end)


def remove_hook(dp, handle: int):
    dp._uc.hook_del(handle)


# ================================================================= pages without data (P1 #7)
def has_dump_data(dp, address: int, size: int) -> bool:
    return dp.memory.has_dump_data(address, size)


def load_from_image(dp, pe_path: str, base: Optional[int] = None, force: bool = False,
                    protect=None) -> int:
    """Write a module's pages from its file on disk into the emulated image. Returns the number of
    pages written. When base is None the module is matched by file name.

    Default (force=False): only committed pages the dump did NOT carry are hydrated, so a decryptor
    reads the on-disk ciphertext where a page was missing but keeps the dump's bytes everywhere else.

    force=True: write EVERY committed page from the file, even one the dump already carried. This is
    what you want after decrypting the image yourself (e.g. target.decrypted.exe): the dump's
    live bytes may be the still-encrypted/zeroed version, and has_dump_data() cannot tell a dump page
    that was legitimately cleared from one that is stale -- so force writes the plaintext over them.

    protect: after writing, apply a protection to the module's sections. None (default) leaves the
    protection as the dump mapped it; pass a MemoryProtect to override every section; pass the string
    "pe" to apply each section's own characteristics (an executable section -> PAGE_EXECUTE_READ,
    a writable one -> PAGE_READWRITE, else PAGE_READONLY) -- the usual choice for testing recovered
    .text, which the dump often left as PAGE_EXECUTE_READWRITE."""
    import os
    from pefile import PE
    from .memory import MemoryState, MemoryProtect, PAGE_SIZE
    name = os.path.basename(pe_path).lower()
    module = None
    for mod in dp.modules:
        if base is not None and mod.base == base:
            module = mod
            break
        if base is None and os.path.basename(mod.name).lower() == name:
            module = mod
            break
    if module is None:
        dp.error(f"load_from_image: no module {name if base is None else hex(base)} is loaded")
        return 0
    with open(pe_path, "rb") as f:
        pe = PE(data=f.read(), fast_load=True)
    image_base = module.base
    written = 0
    # the headers and every section, page by page
    def hydrate(rva: int, data: bytes):
        nonlocal written
        for offset in range(0, len(data), PAGE_SIZE):
            page = image_base + rva + offset
            chunk = data[offset:offset + PAGE_SIZE]
            try:
                info = dp.memory.query(page)
            except Exception:
                info = None
            committed = info is not None and info.state == MemoryState.MEM_COMMIT
            if not committed:
                if not force:
                    continue
                # force: commit a page the dump did not map, so recovered code is fully present
                try:
                    dp.memory.commit(dp.memory.containing_page(page), PAGE_SIZE,
                                     MemoryProtect.PAGE_EXECUTE_READWRITE)
                except Exception:
                    continue
            elif not force and dp.memory.has_dump_data(page, len(chunk)):
                continue
            try:
                dp.write(page, chunk)
                dp.memory.note_dump_data(page, len(chunk))
                written += 1
            except Exception:
                pass

    hydrate(0, pe.header)
    for section in pe.sections:
        data = bytes(section.get_data())
        hydrate(section.VirtualAddress, data)
        if protect is not None:
            _apply_section_protect(dp, pe, section, image_base, protect)
    dp.memory._finalize_data_intervals()
    dp.info(f"load_from_image: wrote {written} pages of {module.name} from {pe_path}"
            f"{' (force)' if force else ''}")
    return written


def _apply_section_protect(dp, pe, section, image_base, protect):
    from .memory import MemoryProtect, PAGE_SIZE
    # the section's virtual span, page-aligned
    va = image_base + section.VirtualAddress
    size = max(section.Misc_VirtualSize, section.SizeOfRawData, PAGE_SIZE)
    size = (size + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)
    if protect == "pe":
        ch = section.Characteristics
        exec_ = bool(ch & 0x20000000)   # IMAGE_SCN_MEM_EXECUTE
        write = bool(ch & 0x80000000)   # IMAGE_SCN_MEM_WRITE
        if exec_:
            prot = MemoryProtect.PAGE_EXECUTE_READWRITE if write else MemoryProtect.PAGE_EXECUTE_READ
        elif write:
            prot = MemoryProtect.PAGE_READWRITE
        else:
            prot = MemoryProtect.PAGE_READONLY
    else:
        prot = protect
    try:
        dp.memory.protect(va, size, prot)
    except Exception as e:
        dp.error(f"load_from_image protect {hex(va)}: {type(e).__name__}: {e}")


# ================================================================= page aliasing / double mapping
def alias_pages(dp, a: int, b: int, size: int) -> Tuple[int, int]:
    """Two views of the same pages: every write anywhere in [a, a+size) is mirrored into [b, b+size)
    and the reverse, at page granularity. Use it for a self-decrypting routine that writes the
    plaintext into a scratch mirror and runs from the live image (or the reverse) -- without the
    alias the handler keeps reading the still-encrypted live page. E.g.:

        alias_pages(dp, 0x20900200000, dp.modules.main.base, 0x93cc000)

    Call it after load_from_image(...) and before dp.call(...). The copy is deferred to the next
    instruction: a write hook sees `value` truncated to 8 bytes while the decrypt loop stores 16
    (movdqa), so the whole dirty page is copied once the write has landed. The copy goes through
    dp.write, which materializes lazy pages -- uc.mem_write faults on a page the dump did not carry.
    Returns the two unicorn hook handles (dp.remove_hook each to stop mirroring)."""
    from unicorn import UC_HOOK_MEM_WRITE, UC_HOOK_CODE
    from .memory import PAGE_SIZE
    page_mask = ~(PAGE_SIZE - 1)
    lo_a, hi_a = a, a + size
    lo_b, hi_b = b, b + size
    st = {"dirty": None, "flush_hook": None}

    def mirror_of(page: int) -> int:
        return page - a + b if lo_a <= page < hi_a else page - b + a

    def flush(uc, address, sz, _user):
        pages, st["dirty"] = st["dirty"], None
        handle, st["flush_hook"] = st["flush_hook"], None
        if handle is not None:
            try:
                uc.hook_del(handle)
            except Exception:
                pass
        if not pages:
            return
        for page in pages:
            try:
                dp.write(mirror_of(page), bytes(dp.read(page, PAGE_SIZE)))
            except Exception as e:
                dp.error(f"alias_pages flush {hex(page)}: {type(e).__name__}: {e}")

    def on_write(uc, access, address, sz, value, _user):
        if st["dirty"] is None:
            st["dirty"] = set()
            st["flush_hook"] = uc.hook_add(UC_HOOK_CODE, flush)   # one-shot: fires once, then deletes
        st["dirty"].add(address & page_mask)

    return (dp._uc.hook_add(UC_HOOK_MEM_WRITE, on_write, None, lo_a, hi_a - 1),
            dp._uc.hook_add(UC_HOOK_MEM_WRITE, on_write, None, lo_b, hi_b - 1))


# ================================================================= clock control (pin / freeze)
def pin_clock(dp, interrupt_time: Optional[int] = None, system_time: Optional[int] = None,
              tsc_seq: Optional[int] = None, frozen: bool = True):
    """Fix the virtual clock so the time-dependent branches of a handler are reproducible run to run:
    set the KUSER_SHARED_DATA interrupt/system time (and optionally the rdtsc sequence), and, when
    frozen (the default), stop the clock advancing at all. unpin_clock() lets it run again. With no
    arguments it just freezes the clock where it is."""
    scheduler = getattr(dp, "scheduler", None)
    if scheduler is None:
        dp.error("pin_clock: no scheduler")
        return
    if interrupt_time is not None:
        scheduler.interrupt_time = int(interrupt_time)
    if system_time is not None:
        scheduler.system_time = int(system_time)
    if tsc_seq is not None:
        dp._fathom_tsc_seq = int(tsc_seq)
    try:
        scheduler._write_ksystem_time(0x8, scheduler.interrupt_time)
        scheduler._write_ksystem_time(0x14, scheduler.system_time)
    except Exception:
        pass
    scheduler._fathom_frozen = bool(frozen)


def unpin_clock(dp):
    """Let the virtual clock advance again after pin_clock(..., frozen=True)."""
    scheduler = getattr(dp, "scheduler", None)
    if scheduler is not None:
        scheduler._fathom_frozen = False


# ================================================================= deterministic timers (P1 #5)
# What still reads the host after this: GetSystemTime / time-based APIs go through the virtual clock
# (threads.py); CPUID leaves unicorn's own values; any instruction not listed here that unicorn runs
# natively keeps its native result.
TSC_READ_CYCLES = 24   # what one rdtsc costs (cycles): two reads back to back differ by this much


def tsc(dp) -> int:
    """A deterministic, strictly increasing time-stamp counter from the virtual clock: ~3 GHz nominal
    (300 cycles per 100 ns tick, 3 per emulated instruction), the instructions of the current slice not
    yet added to the clock included, plus TSC_READ_CYCLES per read. A delta across a loop is then
    proportional to the work done (never 0, never negative), as a naive rdtsc-delta check expects. Only
    snapshotted state is used (interrupt time, clock rest, sequence): the same after restore()."""
    scheduler = getattr(dp, "scheduler", None)
    dp._fathom_tsc_seq += 1
    if scheduler is None:
        return dp._fathom_tsc_seq * TSC_READ_CYCLES
    ns = scheduler.interrupt_time * 100
    if not getattr(scheduler, "_fathom_frozen", False):
        # the part of a tick already run (advance_instructions: rest + count, per processor busy)
        pending = getattr(dp, "_fathom_executed", 0) * scheduler.NS_PER_INSTRUCTION
        ns += (scheduler._clock_rest + pending) // max(1, len(scheduler.on_cpu))
    return ns * 3 + dp._fathom_tsc_seq * TSC_READ_CYCLES


def deterministic_random(dp, bits: int) -> int:
    return dp._fathom_rng.getrandbits(bits)


def emulate_deterministic(dp, instr, op_read, op_write, cip_next) -> bool:
    """rdtsc / rdtscp / rdrand / rdseed on the virtual clock and a seeded PRNG. Returns True when it
    handled the instruction. Only used when dp.deterministic (the code is patched to ud2 to trap)."""
    from capstone.x86 import X86_INS_RDTSC, X86_INS_RDTSCP, X86_INS_RDRAND, X86_INS_RDSEED
    if instr.id in (X86_INS_RDTSC, X86_INS_RDTSCP):
        value = tsc(dp)
        if dp._x64:
            dp.regs.rax = value & 0xFFFFFFFF
            dp.regs.rdx = (value >> 32) & 0xFFFFFFFF
        else:
            dp.regs.eax = value & 0xFFFFFFFF
            dp.regs.edx = (value >> 32) & 0xFFFFFFFF
        if instr.id == X86_INS_RDTSCP:
            if dp._x64:
                dp.regs.rcx = 0           # TSC_AUX (processor id)
            else:
                dp.regs.ecx = 0
        cip_next()
        return True
    if instr.id in (X86_INS_RDRAND, X86_INS_RDSEED):
        bits = instr.operands[0].size * 8
        op_write(0, deterministic_random(dp, bits))
        # the instruction sets CF on success and clears OF, SF, ZF, AF, PF
        flags = dp.regs.eflags & ~0x8D5
        dp.regs.eflags = flags | 0x1
        cip_next()
        return True
    return False


def is_deterministic_instruction(instr) -> bool:
    from capstone.x86 import X86_INS_RDTSC, X86_INS_RDTSCP, X86_INS_RDRAND, X86_INS_RDSEED
    return instr.id in (X86_INS_RDTSC, X86_INS_RDTSCP, X86_INS_RDRAND, X86_INS_RDSEED)


# ================================================================= cpuid presentation (family F)
# Unicorn runs cpuid natively and, with its default cpu model, reports the hypervisor-present bit
# (leaf 1 ECX[31]) = 1 but an EMPTY hypervisor leaf 0x40000000 -- an incoherence a protector can
# spot. This hook (UC_HOOK_INSN / UC_X86_INS_CPUID, supported by unicorn 2.x) fires before the
# instruction; returning 1 skips unicorn's native cpuid and keeps the registers we wrote, 0 lets it
# run natively. Only leaf 1 and leaf 0x40000000 are touched; every other leaf runs natively.
# "Microsoft Hv": EBX="Micr", ECX="osof", EDX="t Hv" (the signature a real Win11+VBS reports).
_HV_SIGNATURE = (0x40000006, 0x7263694D, 0x666F736F, 0x76482074)   # (max hv leaf, "Micr", "osof", "t Hv")


def _native_cpuid(leaf: int, subleaf: int = 0):
    """Unicorn's own cpuid for a leaf, run in a throwaway engine so the emulated state is untouched.
    These are the same values the main engine would produce (same default cpu model)."""
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
    from unicorn.x86_const import (UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX)
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(0x1000, 0x1000)
    uc.mem_write(0x1000, b"\x0f\xa2")   # cpuid
    uc.reg_write(UC_X86_REG_RAX, leaf & 0xFFFFFFFF)
    uc.reg_write(UC_X86_REG_RCX, subleaf & 0xFFFFFFFF)
    uc.emu_start(0x1000, 0x1002, count=1)
    return tuple(uc.reg_read(r) & 0xFFFFFFFF for r in (UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX))


def _native_leaf(dp, leaf: int, subleaf: int = 0):
    cache = dp._fathom_cpuid_native
    key = (leaf, subleaf)
    if key not in cache:
        cache[key] = _native_cpuid(leaf, subleaf)
    return cache[key]


def _hook_cpuid(uc, dp):
    """cpuid interception: make the hypervisor leaves coherent per dp.cpuid_profile. Returns 1 when it
    handled the instruction (registers set, native cpuid skipped), 0 to run natively."""
    from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX
    try:
        leaf = uc.reg_read(UC_X86_REG_RAX) & 0xFFFFFFFF
        physical = getattr(dp, "cpuid_profile", "hyperv") == "physical"
        if leaf == 1:
            eax, ebx, ecx, edx = _native_leaf(dp, 1)
            ecx = (ecx & ~0x80000000) if physical else (ecx | 0x80000000)   # hypervisor-present bit
        elif leaf == 0x40000000:
            if physical:
                # bare-metal: no hypervisor range; an out-of-range leaf returns the top standard leaf
                eax, ebx, ecx, edx = _native_leaf(dp, _native_leaf(dp, 0)[0] & 0xFFFFFFFF)
            else:
                eax, ebx, ecx, edx = _HV_SIGNATURE
        else:
            return 0   # unicorn's own value
        uc.reg_write(UC_X86_REG_RAX, eax & 0xFFFFFFFF)
        uc.reg_write(UC_X86_REG_RBX, ebx & 0xFFFFFFFF)
        uc.reg_write(UC_X86_REG_RCX, ecx & 0xFFFFFFFF)
        uc.reg_write(UC_X86_REG_RDX, edx & 0xFFFFFFFF)
        return 1
    except Exception:
        return 0   # never let the hook break emulation; fall back to unicorn's cpuid


def install_cpuid_hook(dp):
    """Add the cpuid instruction hook if this unicorn build supports hooking it (UC_X86_INS_CPUID).
    Returns True when installed; False (and dp.cpuid_profile left informational) when the build runs
    cpuid natively without a possible hook."""
    from unicorn import UC_HOOK_INSN
    from unicorn.x86_const import UC_X86_INS_CPUID
    try:
        dp._uc.hook_add(UC_HOOK_INSN, _hook_cpuid, dp, 1, 0, UC_X86_INS_CPUID)
        dp._fathom_cpuid_hooked = True
    except Exception as exc:
        dp._fathom_cpuid_hooked = False
        dp.debug(f"cpuid hook not available on this unicorn build: {exc}")
    return dp._fathom_cpuid_hooked


# ================================================================= snapshot / restore (P2 #9, P0 #2)
_KUSER_SHARED_DATA = 0x7FFE0000


def _safe_read(dp, addr, size):
    try:
        return bytes(dp.read(addr, size))
    except Exception:
        return None


def snapshot(dp, regions=None) -> int:
    """Save the emulated state (registers, the virtual clock and the pages written from here on) so
    restore() can go back to it without reloading the dump. Copy-on-write: only the pages changed
    after the snapshot are kept, so it is cheap. Returns a snapshot id.

    regions: a list of (base, size) the write-capture is bound to. Default None watches the whole
    address space (one Python callback per write anywhere). A fuzz loop that only dirties the stack,
    .data and the allocation zone should pass just those regions: unicorn then calls back only for a
    write inside them, which is far cheaper over thousands of iterations. YOU promise the callee does
    not durably change memory outside the regions -- a write outside is not reverted by restore().

    P0 #2: restore() also reverts the pages the copy-on-write hook cannot see and the scalars it is not
    told about -- the KUSER_SHARED_DATA page (0x7FFE0000) and the TEB are written by the virtual clock
    and the guard-page handler through dp.write (uc.mem_write), which bypasses the unicorn write hook;
    and the clock-frozen flag and the exception counters live off the pages entirely. Those are saved
    here. It also releases the fresh private allocations (VirtualAlloc) a run leaves behind."""
    from .memory import PAGE_SIZE
    # accept the same selectors as fuzz/solve ("auto" / "whole" / "none" / a list), so a script can
    # call dp.snapshot("auto") without resolving the regions itself
    if isinstance(regions, str):
        regions = _resolve_regions(dp, regions)
    scheduler = getattr(dp, "scheduler", None)
    teb = getattr(dp, "teb", 0)
    teb_pages = {}
    if teb:
        base = teb & ~(PAGE_SIZE - 1)
        for off in (0, PAGE_SIZE):   # the TEB spans ~2 pages; the guard-page handler writes both
            data = _safe_read(dp, base + off, PAGE_SIZE)
            if data is not None:
                teb_pages[base + off] = data
    try:
        reserved = frozenset(r.start for r in dp.memory._regions)
    except Exception:
        reserved = None
    snap = {
        "context": dp._uc.context_save(),
        "sequence_id": dp.sequence_id,
        "thread_id": dp.thread_id,
        "clock": None if scheduler is None else (scheduler.interrupt_time, scheduler.system_time,
                                                 scheduler._clock_rest, dp._fathom_tsc_seq),
        "allocate_ptr": getattr(dp, "_allocate_ptr", None),
        "pages": {},   # page address -> original bytes, filled lazily by the write hook
        "regions": list(regions) if regions else None,
        "cow_hooks": [],
        # P0 #2 extra state the COW hook cannot capture
        "kuser": _safe_read(dp, _KUSER_SHARED_DATA, PAGE_SIZE),
        "teb": teb_pages or None,
        "frozen": bool(getattr(scheduler, "_fathom_frozen", False)) if scheduler is not None else None,
        "exc": (getattr(dp, "_fathom_exc_addr", None), getattr(dp, "_fathom_exc_repeat", 0),
                getattr(dp, "_fathom_exc_total", 0)),
        "reserved": reserved,
    }
    snap_id = dp._fathom_snap_next
    dp._fathom_snap_next += 1
    dp._fathom_snaps[snap_id] = snap
    if snap["regions"] is None:
        _arm_cow(dp)
    else:
        _arm_cow_regions(dp, snap)
    return snap_id


def _record_page(dp, snap, address, size):
    from .memory import PAGE_SIZE
    page = address & ~(PAGE_SIZE - 1)
    last = (address + size - 1) & ~(PAGE_SIZE - 1)
    pages = snap["pages"]
    for p in range(page, last + PAGE_SIZE, PAGE_SIZE):
        if p not in pages:
            try:
                pages[p] = bytes(dp.read(p, PAGE_SIZE))
            except Exception:
                pages[p] = None


def _arm_cow(dp):
    # the shared whole-space hook: serves every snapshot taken without `regions`
    from unicorn import UC_HOOK_MEM_WRITE
    if dp._fathom_cow is not None:
        return

    def capture(uc, access, address, size, value, _user):
        for snap in dp._fathom_snaps.values():
            if snap["regions"] is None:
                _record_page(dp, snap, address, size)

    handle = dp._uc.hook_add(UC_HOOK_MEM_WRITE, capture, None, 1, 0)
    dp._fathom_cow = {"handle": handle}


def _arm_cow_regions(dp, snap):
    # one range-bound hook per region, recording only into this snapshot: unicorn skips the callback
    # entirely for a write outside the ranges, the point of passing regions
    from unicorn import UC_HOOK_MEM_WRITE

    def capture(uc, access, address, size, value, _user):
        _record_page(dp, snap, address, size)

    for base, size in snap["regions"]:
        if size <= 0:
            continue
        handle = dp._uc.hook_add(UC_HOOK_MEM_WRITE, capture, None, base, base + size - 1)
        snap["cow_hooks"].append(handle)


def restore(dp, snap_id: int):
    """Go back to a snapshot: the registers, the virtual clock, the allocation bump pointer and every
    page changed since. The snapshot stays armed, so restore() can be called over and over (the fuzz
    loop); discard_snapshot() frees it.

    P0 #2: it also reverts the KUSER_SHARED_DATA page and the TEB (written by the clock / guard-page
    handler past the COW hook), restores the clock-frozen flag and the exception counters, and releases
    the fresh private allocations made after the snapshot -- so a run leaves no state behind and a
    time-dependent branch of a handler is reproducible iteration to iteration."""
    snap = dp._fathom_snaps.get(snap_id)
    if snap is None:
        dp.error(f"restore: no snapshot {snap_id}")
        return
    for page, data in snap["pages"].items():
        if data is not None:
            try:
                dp.write(page, data)
            except Exception:
                pass
    snap["pages"].clear()
    dp._uc.context_restore(snap["context"])
    dp.sequence_id = snap["sequence_id"]
    if snap.get("allocate_ptr") is not None:
        dp._allocate_ptr = snap["allocate_ptr"]
    scheduler = getattr(dp, "scheduler", None)
    if scheduler is not None and snap["clock"] is not None:
        scheduler.interrupt_time, scheduler.system_time, scheduler._clock_rest, dp._fathom_tsc_seq = snap["clock"]
    # P0 #2: pages the COW hook cannot see (written via dp.write, not by an emulated instruction)
    if snap.get("kuser") is not None:
        try:
            dp.write(_KUSER_SHARED_DATA, snap["kuser"])
        except Exception:
            pass
    if scheduler is not None and snap.get("clock") is not None:
        # re-sync KUSER interrupt/system time with the restored scheduler time (belt and braces)
        try:
            scheduler._write_ksystem_time(0x8, scheduler.interrupt_time)
            scheduler._write_ksystem_time(0x14, scheduler.system_time)
        except Exception:
            pass
    if snap.get("teb"):
        for page, data in snap["teb"].items():
            try:
                dp.write(page, data)
            except Exception:
                pass
    if scheduler is not None and snap.get("frozen") is not None:
        scheduler._fathom_frozen = snap["frozen"]
    if snap.get("exc") is not None:
        dp._fathom_exc_addr, dp._fathom_exc_repeat, dp._fathom_exc_total = snap["exc"]
    # release the fresh private allocations (VirtualAlloc) made after the snapshot: whole MEM_PRIVATE
    # regions reserved since. Lazy dump pages committed during the run belong to pre-existing regions
    # and stay (re-committing them is idempotent -- the same dump bytes). Guarded: a failure here never
    # corrupts the loop, it only leaves a region mapped, as before.
    reserved = snap.get("reserved")
    if reserved is not None:
        try:
            from .memory import MemoryType
            fresh = [r for r in list(dp.memory._regions)
                     if r.start not in reserved and getattr(r, "type", None) == MemoryType.MEM_PRIVATE]
            for r in fresh:
                try:
                    dp.memory.release(r.start)
                except Exception:
                    pass
        except Exception:
            pass
    dp.stopped = False
    dp._fathom_fault = None
    dp._fathom_guest_exc = None
    from .dumpulator import UnicornExceptionInfo
    dp._exception = UnicornExceptionInfo()


def discard_snapshot(dp, snap_id: int):
    snap = dp._fathom_snaps.pop(snap_id, None)
    if snap is not None:
        for handle in snap.get("cow_hooks", []):
            try:
                dp._uc.hook_del(handle)
            except Exception:
                pass
    # the shared whole-space hook is freed once no region-less snapshot remains
    if dp._fathom_cow is not None and not any(s["regions"] is None for s in dp._fathom_snaps.values()):
        try:
            dp._uc.hook_del(dp._fathom_cow["handle"])
        except Exception:
            pass
        dp._fathom_cow = None


# ================================================================= allocation helpers (P0 #3)
def alloc(dp, data=b"", size: int = 0, align: bool = False) -> int:
    """Allocate a buffer in the emulator's scratch region and (optionally) fill it. Returns its
    address. `size` defaults to len(data); pass it to reserve more than the seed fills. The region is
    PAGE_EXECUTE_READWRITE. reset_alloc() rewinds the bump pointer for the next fuzz iteration."""
    data = bytes(data)
    need = max(size, len(data), 1)
    ptr = dp.allocate(need, page_align=align)
    if data:
        dp.write(ptr, data)
    return ptr


def alloc_str(dp, s, encoding: str = "mbcs") -> int:
    """Allocate a NUL-terminated byte string (ANSI/UTF-8) and return its address."""
    if isinstance(s, str):
        enc = "mbcs" if (encoding == "mbcs" and __import__("os").name == "nt") else (
            "latin-1" if encoding == "mbcs" else encoding)
        data = s.encode(enc, "replace")
    else:
        data = bytes(s)
    return alloc(dp, data + b"\x00")


def alloc_wstr(dp, s) -> int:
    """Allocate a NUL-terminated UTF-16LE (wide) string and return its address."""
    data = (s.encode("utf-16-le") if isinstance(s, str) else bytes(s)) + b"\x00\x00"
    return alloc(dp, data)


def alloc_guarded(dp, data=b"", guard: str = "after", size: int = 0) -> int:
    """Allocate `data` flush against a guard page so an out-of-bounds access faults at once (ASan
    style), and return the address of the data. guard="after" (default): the data ends exactly at a
    page boundary with the next page PAGE_NOACCESS, so a one-byte overread/overwrite past the end
    faults. guard="before": the data starts at a page boundary with the previous page PAGE_NOACCESS,
    catching an underflow. Pass `size` to guard a buffer larger than the seed. Pair with try_call:
    the fault comes straight back as a crash candidate."""
    from .memory import PAGE_SIZE, MemoryProtect
    data = bytes(data)
    length = max(size, len(data), 1)
    # reserve length rounded up to a page, plus one guard page, page-aligned
    span = ((length + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1))
    base = dp.allocate(span + PAGE_SIZE, page_align=True)
    if guard == "before":
        guard_page = base
        data_addr = base + PAGE_SIZE + (span - length)
        try:
            dp.memory.protect(guard_page, PAGE_SIZE, MemoryProtect.PAGE_NOACCESS)
        except Exception as e:
            dp.error(f"alloc_guarded guard: {type(e).__name__}: {e}")
    else:  # "after"
        data_addr = base + (span - length)   # data ends exactly at base+span
        guard_page = base + span
        try:
            dp.memory.protect(guard_page, PAGE_SIZE, MemoryProtect.PAGE_NOACCESS)
        except Exception as e:
            dp.error(f"alloc_guarded guard: {type(e).__name__}: {e}")
    if data:
        dp.write(data_addr, data)
    return data_addr


def reset_alloc(dp, to: Optional[int] = None):
    """Rewind the allocation bump pointer so the next alloc()/alloc_guarded() reuses the same
    addresses -- call it (or restore() a snapshot taken before the first alloc) at the top of a fuzz
    iteration so the scratch region does not grow without bound. With no argument it rewinds to the
    region base. Note: it does not unmap or re-protect pages; a guard page set by alloc_guarded stays
    PAGE_NOACCESS until you protect() it back, which alloc_guarded does for the pages it reuses."""
    base = getattr(dp, "_allocate_base", None)
    if base is None:
        return
    dp._allocate_ptr = base if to is None else int(to)


def protect(dp, address: int, size: int, prot):
    """Set the protection of [address, address+size). `prot` is a MemoryProtect, or one of the
    strings 'noaccess', 'r', 'rw', 'rx', 'rwx'. Exposed so a test can drop a page to PAGE_NOACCESS
    (a manual guard) or restore a region. Returns the previous protection where the backend reports
    it."""
    from .memory import MemoryProtect
    names = {
        "noaccess": MemoryProtect.PAGE_NOACCESS, "r": MemoryProtect.PAGE_READONLY,
        "rw": MemoryProtect.PAGE_READWRITE, "rx": MemoryProtect.PAGE_EXECUTE_READ,
        "rwx": MemoryProtect.PAGE_EXECUTE_READWRITE,
    }
    if isinstance(prot, str):
        prot = names[prot.lower()]
    return dp.memory.protect(address, size, prot)


# ================================================================= emulated ASan (allocator-aware)
# Detour the guest's own allocator (you point it at the alloc/free functions) so EVERY allocation is
# flanked by PAGE_NOACCESS red-zones (a 1-byte heap overflow/underflow faults at once) and a freed
# block is POISONED, not reused (a use-after-free faults). Far more than the single guarded input
# buffer: it finds the OOB and UAF bugs *inside* a C++ parser. On a game client with a custom
# allocator, pointing it at the real alloc/free is the whole trick -- hooking NtAllocateVirtualMemory
# would miss the per-object heap. Pair with try_call/fuzz: the red-zone fault comes straight back.
def _asan_state(dp):
    st = getattr(dp, "_fathom_asan", None)
    if st is None:
        st = {"shadow": {}, "quarantine": [], "hooks": [], "cfg": None, "events": [], "stats": {}}
        dp._fathom_asan = st
    return st


def _asan_alloc(dp, size, guard):
    """Allocate `size` bytes flanked by red-zone page(s); return (data_addr, data_pages, guard_pages)."""
    from .memory import PAGE_SIZE
    size = max(int(size), 1)
    span = (size + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)
    front = PAGE_SIZE if guard in ("before", "both") else 0
    back = PAGE_SIZE if guard in ("after", "both") else 0
    base = dp.allocate(front + span + back, page_align=True)
    if guard == "before":
        data_addr = base + PAGE_SIZE              # data starts at the page after the front guard
    else:
        data_addr = base + front + (span - size)  # data ends flush against the back guard (overflow)
    data_lo = (data_addr) & ~(PAGE_SIZE - 1)
    data_hi = (data_addr + size - 1) & ~(PAGE_SIZE - 1)
    data_pages = list(range(data_lo, data_hi + PAGE_SIZE, PAGE_SIZE))
    guard_pages = []
    if front:
        guard_pages.append(base)
    if back:
        guard_pages.append(base + front + span)
    for p in data_pages:
        try: dp.protect(p, PAGE_SIZE, "rw")
        except Exception: pass
    for p in guard_pages:
        try: dp.protect(p, PAGE_SIZE, "noaccess")
        except Exception: pass
    return data_addr, data_pages, guard_pages


def _asan_ret(dp, value):
    """Return from the hooked allocator to its caller with `value` (mirrors apihooks._return)."""
    ptr = dp.ptr_size()
    return_address = dp.read_ptr(dp.regs.csp)
    dp.regs.csp = dp.regs.csp + ptr          # x64 / x86-cdecl: the caller cleans the arguments
    dp.regs.cax = int(value) & dp.addr_mask
    dp.regs.cip = return_address
    vex = getattr(dp, "_fathom_vex", None)
    if vex is not None:
        vex.scan(return_address)


def _asan_on_alloc(uc, address, size, dp):
    st = getattr(dp, "_fathom_asan", None)
    if st is None or dp.regs.cip != address:
        return
    cfg = st["cfg"]
    try:
        req = dp.args[cfg["size_arg"]] & dp.addr_mask
        rip_caller = dp.read_ptr(dp.regs.csp)
        data_addr, data_pages, guard_pages = _asan_alloc(dp, req or 1, cfg["guard"])
        st["shadow"][data_addr] = {"size": req, "data_pages": data_pages, "guard_pages": guard_pages,
                                   "alloc_rip": rip_caller, "freed": False}
        st["stats"]["allocs"] = st["stats"].get("allocs", 0) + 1
        _asan_ret(dp, data_addr)
    except Exception as e:
        dp.error(f"asan alloc hook: {type(e).__name__}: {e}")  # fall through: the real allocator runs


def _asan_on_free(uc, address, size, dp):
    st = getattr(dp, "_fathom_asan", None)
    if st is None or dp.regs.cip != address:
        return
    cfg = st["cfg"]
    try:
        p = dp.args[cfg["ptr_arg"]] & dp.addr_mask
        rec = st["shadow"].get(p)
        if p == 0:
            _asan_ret(dp, 0); return
        if rec is None:
            # not one of ours (allocated before ASan armed): let the real free run
            return
        if rec["freed"]:
            st["events"].append({"kind": "double-free", "address": p, "alloc_rip": rec["alloc_rip"],
                                 "free_rip": dp.read_ptr(dp.regs.csp)})
            _asan_ret(dp, 0); return
        for pg in rec["data_pages"]:           # POISON: any later access faults (use-after-free)
            try: dp.protect(pg, 0x1000, "noaccess")
            except Exception: pass
        rec["freed"] = True
        rec["free_rip"] = dp.read_ptr(dp.regs.csp)
        st["quarantine"].append(p)
        st["stats"]["frees"] = st["stats"].get("frees", 0) + 1
        _asan_ret(dp, 0)
    except Exception as e:
        dp.error(f"asan free hook: {type(e).__name__}: {e}")


def asan_install(dp, alloc_fn, free_fn=0, *, size_arg=0, ptr_arg=0, guard="after"):
    """Arm the emulated ASan: detour `alloc_fn` (size in argument `size_arg`) to a red-zoned buffer,
    and `free_fn` (pointer in argument `ptr_arg`) to poison+quarantine. guard: 'after' (overflow,
    default), 'before' (underflow), 'both'. Returns a handle; asan_uninstall() removes it. Call
    asan_reset() between runs (fuzz does)."""
    from unicorn import UC_HOOK_CODE
    asan_uninstall(dp)
    st = _asan_state(dp)
    st["cfg"] = {"alloc_fn": int(alloc_fn), "free_fn": int(free_fn), "size_arg": size_arg,
                 "ptr_arg": ptr_arg, "guard": guard}
    st["hooks"].append(dp._uc.hook_add(UC_HOOK_CODE, _asan_on_alloc, dp, int(alloc_fn), int(alloc_fn)))
    if free_fn:
        st["hooks"].append(dp._uc.hook_add(UC_HOOK_CODE, _asan_on_free, dp, int(free_fn), int(free_fn)))
    return st


def asan_reset(dp):
    """Un-poison every tracked allocation (so the next run reuses the addresses cleanly) and clear the
    shadow/quarantine/events. The bump allocator is rewound by restore(); this undoes the protection
    changes restore() does not see."""
    st = getattr(dp, "_fathom_asan", None)
    if st is None:
        return
    for rec in st["shadow"].values():
        for pg in rec["data_pages"]:
            try: dp.protect(pg, 0x1000, "rw")
            except Exception: pass
        for pg in rec["guard_pages"]:
            try: dp.protect(pg, 0x1000, "rw")
            except Exception: pass
    st["shadow"].clear()
    st["quarantine"].clear()
    st["events"].clear()


def asan_uninstall(dp):
    st = getattr(dp, "_fathom_asan", None)
    if st is None:
        return
    for h in st["hooks"]:
        try: dp._uc.hook_del(h)
        except Exception: pass
    st["hooks"].clear()
    st["cfg"] = None
    asan_reset(dp)


def asan_lookup(dp, addr):
    """Classify a faulting address against the ASan shadow: the allocation it overflows/underflows or
    the freed block it is a use-after-free of. Returns a dict or None (for crash triage)."""
    st = getattr(dp, "_fathom_asan", None)
    if st is None or not st["shadow"]:
        return None
    from .memory import PAGE_SIZE
    best = None
    for data_addr, rec in st["shadow"].items():
        lo, hi = data_addr, data_addr + max(rec["size"], 1)
        if lo <= addr < hi:
            kind = "use-after-free" if rec["freed"] else "in-bounds"
            dist = 0
        elif addr >= hi and addr < hi + PAGE_SIZE:
            kind = "heap-overflow"; dist = addr - hi
        elif addr < lo and addr >= lo - PAGE_SIZE:
            kind = "heap-underflow"; dist = lo - addr
        else:
            continue
        cand = {"kind": kind, "alloc": f"0x{data_addr:X}", "size": rec["size"],
                "alloc_rip": rec.get("alloc_rip"), "free_rip": rec.get("free_rip"),
                "offset": addr - data_addr, "overflow_by": dist, "freed": rec["freed"]}
        if best is None or abs(cand["offset"]) < abs(best["offset"]):
            best = cand
    return best


# ================================================================= read / triage helpers (P1)
def read_cstr(dp, ptr: int, max_len: int = 4096, encoding: str = "latin-1") -> Optional[str]:
    """Read a NUL-terminated byte string, stopping at max_len. None if the memory is not readable."""
    if not ptr:
        return None
    out = bytearray()
    try:
        while len(out) < max_len:
            chunk = bytes(dp.read(ptr + len(out), min(64, max_len - len(out))))
            nul = chunk.find(b"\x00")
            if nul >= 0:
                out += chunk[:nul]
                break
            out += chunk
    except Exception:
        if not out:
            return None
    return out.decode(encoding, "replace")


def read_wstr(dp, ptr: int, max_len: int = 4096) -> Optional[str]:
    """Read a NUL-terminated UTF-16LE (wide) string. None if the memory is not readable."""
    if not ptr:
        return None
    out = bytearray()
    try:
        while len(out) < max_len * 2:
            chunk = bytes(dp.read(ptr + len(out), 64))
            out += chunk
            end = out.find(b"\x00\x00", 0)
            # align the terminator to an even offset
            if end >= 0 and end % 2 == 1:
                end = out.find(b"\x00\x00", end + 1)
            if end >= 0:
                out = out[:end]
                break
    except Exception:
        if not out:
            return None
    if len(out) % 2:
        out = out[:-1]
    return out.decode("utf-16-le", "replace")


_GP_REGS_X64 = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip",
                "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "eflags")
_GP_REGS_X86 = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip", "eflags")


def regs_dict(dp) -> dict:
    """The general-purpose registers as a plain dict (for a crash log / result JSON)."""
    names = _GP_REGS_X64 if dp._x64 else _GP_REGS_X86
    out = {}
    for name in names:
        try:
            out[name] = getattr(dp.regs, name) & 0xFFFFFFFFFFFFFFFF
        except Exception:
            pass
    return out


def describe(dp, address: Optional[int] = None) -> dict:
    """Describe an address (default the current cip): the module and RVA, and -- when capstone is
    present and the bytes are readable -- the instruction there disassembled. For a crash log the
    caller can act on."""
    if address is None:
        address = dp.regs.cip & dp.addr_mask
    info = {"address": address, "hex": f"0x{address:X}"}
    module = None
    try:
        module = dp.modules.find(address)
    except Exception:
        module = None
    if module is not None:
        info["module"] = module.name
        info["rva"] = address - module.base
        info["location"] = f"{module.name}+0x{address - module.base:X}"
    raw = None
    try:
        raw = bytes(dp.read(address, 16))
        info["bytes"] = raw.hex()
    except Exception:
        pass
    if raw:
        try:
            from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_MODE_32
            md = Cs(CS_ARCH_X86, CS_MODE_64 if dp._x64 else CS_MODE_32)
            insn = next(md.disasm(raw, address, 1), None)
            if insn is not None:
                info["disasm"] = f"{insn.mnemonic} {insn.op_str}".strip()
                info["insn_len"] = insn.size
                info["bytes"] = raw[:insn.size].hex()
        except Exception:
            pass
    return info


# ================================================================= try_call: catch a callee fault (P0 #1)
def try_call(dp, addr, args=None, regs=None, count: int = 0, max_insns: int = 0, stack: int = 0,
             catch_exceptions: bool = False, guest_exceptions=None) -> dict:
    """Call `addr` like dp.call, but catch a memory fault inside the callee and bring it straight
    back here instead of dispatching it to the guest (a pre-handler, a VEH, KiUserExceptionDispatcher
    -- a protector's anti-debug path). Returns a dict:

      status : "returned" | "fault" | "guest_exception" | "error" | "limit"
      ret    : the return value (cax), present when status == "returned"
      rip    : the instruction pointer where it stopped (hex in "rip_hex")
      rva    : "module+0xRVA" of rip when it is inside a module
      insns  : instructions executed (best-effort; populated when counting is active)
      fault  : on a fault, {access: read|write|exec, address, size, insn (hex), disasm}

    A "fault" is a crash candidate for this input; "returned" means the input did not crash; "limit"
    means max_insns was hit without returning (a hang or a long path); "error" is an emulator-level
    problem (reported in "error"). max_insns caps the run (0 = no cap). stack, if given, runs the call
    on a fresh stack of that many bytes so a recursive/large-frame function does not corrupt the
    dumped thread's stack.

    catch_exceptions=True (or guest_exceptions=[codes]) catches a software exception the callee RAISES
    -- a C++ throw (0xE06D7363) by default -- instead of dispatching it to the program's VEH/SEH, and
    returns status="guest_exception" with {code, exception_address, information}. That tells a cleanly
    REJECTED input (the parser threw) apart from memory corruption (which still faults): the key to
    fuzzing a parser whose error path is a C++ exception. guest_exceptions overrides the set (ints
    and/or hex strings, or 'all'); add 0xC000001D to also catch illegal instructions."""
    from .dumpulator import ExceptionType
    dp._fathom_fault = None
    dp._fathom_guest_exc = None
    dp.kill_exception = None
    dp._last_exception = None
    prev_capture = dp.capture_faults
    dp.capture_faults = True
    prev_catch = getattr(dp, "_fathom_catch_exc", None)
    dp._fathom_catch_exc = _resolve_catch(catch_exceptions, guest_exceptions)
    ret = None
    caught_error = None
    try:
        ret = dp.call(addr, list(args or []), regs=regs, count=(max_insns or count), stack=stack)
    except Exception as e:
        if dp._fathom_fault is None and dp._fathom_guest_exc is None:
            caught_error = f"{type(e).__name__}: {str(e).splitlines()[0][:120]}"
    finally:
        dp.capture_faults = prev_capture
        dp._fathom_catch_exc = prev_catch
    insns = getattr(dp, "_fathom_total_insns", 0)
    rip = dp.regs.cip & dp.addr_mask
    # P0: a guest software exception caught before dispatch -- a cleanly-rejected input, NOT a crash
    if dp._fathom_guest_exc is not None:
        g = dp._fathom_guest_exc
        dp._fathom_guest_exc = None
        g_rip = g.get("rip", rip)
        gdesc = describe(dp, g_rip)
        result = {
            "status": "guest_exception",
            "code": g["code_hex"], "code_int": g["code"],
            "exception_address": g["address"], "exception_address_hex": f"0x{g['address']:X}",
            "information": g.get("information", []),
            "rip": g_rip, "rip_hex": f"0x{g_rip:X}", "insns": insns,
            "disasm": gdesc.get("disasm"), "location": gdesc.get("location"), "regs": g.get("regs"),
        }
        if "location" in gdesc:
            result["rva"] = gdesc["location"]
        return result
    if dp._fathom_fault is not None:
        f = dp._fathom_fault
        desc = describe(dp, f["rip"])
        result = {
            "status": "fault",
            "rip": f["rip"], "rip_hex": f"0x{f['rip']:X}",
            "insns": insns,
            "fault": {
                "access": f["access"], "address": f["address"],
                "address_hex": f"0x{f['address']:X}", "size": f["size"],
                "insn": desc.get("bytes"), "disasm": desc.get("disasm"),
                "location": desc.get("location"),
                "origin": f.get("origin", "memory"),   # P1: captured memory fault, not a guest exception
                "regs": f.get("regs"), "stack": f.get("stack"), "stack_ptr": f.get("stack_ptr"),
            },
        }
        if "location" in desc:
            result["rva"] = desc["location"]
        dp._fathom_fault = None
        return result
    # no captured memory fault: either returned, hit a different stop, or an error
    if caught_error is not None:
        return {"status": "error", "error": caught_error, "rip": rip, "rip_hex": f"0x{rip:X}",
                "insns": insns}
    returned = rip == 0x5000   # USER_CAVE
    out = {"rip": rip, "rip_hex": f"0x{rip:X}", "insns": insns}
    desc = describe(dp, rip)
    if "location" in desc:
        out["rva"] = desc["location"]
    if returned:
        out["status"] = "returned"
        out["ret"] = ret & dp.addr_mask if isinstance(ret, int) else ret
    elif max_insns and insns >= max_insns:
        out["status"] = "limit"
    else:
        # stopped without returning and without a captured fault: a guest exception that was
        # dispatched (a terminate, a non-memory fault), or a budget/hang
        le = getattr(dp, "_last_exception", None)
        if le is not None and getattr(le, "final", False) and le.type != ExceptionType.NoException:
            out["status"] = "fault"
            viol = getattr(getattr(le, "memory_violation", None), "name", None)
            _regs = None
            try:
                _regs = dp.regs_dict()
            except Exception:
                pass
            out["fault"] = {"access": "exec" if le.type == ExceptionType.Memory and viol and "Execute" in viol else "other",
                            "address": getattr(le, "memory_address", 0),
                            "address_hex": f"0x{getattr(le, 'memory_address', 0):X}",
                            "size": getattr(le, "memory_size", 0),
                            "insn": desc.get("bytes"), "disasm": desc.get("disasm"),
                            "location": desc.get("location"),
                            # P1: reached the guest's exception dispatch (not captured in _hook_mem) --
                            # a non-memory fault or one past capture; a distinct origin from "memory".
                            "origin": "guest-exception", "regs": _regs,
                            "type": le.type.name}
        else:
            out["status"] = "limit"
    return out


# ================================================================= coverage (P0 #5)
def coverage_begin(dp, begin: int = 1, end: int = 0, edges: bool = False):
    """Start recording basic-block coverage: coverage_stop() returns the set of block-start addresses
    reached in [begin, end] (begin > end: the whole address space). With edges=True it also records
    (prev_block, block) edge pairs, so coverage_stop() returns (blocks, edges). One unicorn block hook
    -- cheaper than a per-block Python callback you filter yourself, and enough to keep a fuzz input
    that reaches new code. Call coverage_stop() before starting again."""
    from unicorn import UC_HOOK_BLOCK
    if dp._fathom_cov_hook is not None:
        coverage_stop(dp)
    dp._fathom_cov = set()
    dp._fathom_cov_edges = set() if edges else None
    dp._fathom_cov_prev = 0

    def hook(uc, address, size, _user):
        dp._fathom_cov.add(address)
        if dp._fathom_cov_edges is not None:
            dp._fathom_cov_edges.add((dp._fathom_cov_prev, address))
            dp._fathom_cov_prev = address

    dp._fathom_cov_hook = dp._uc.hook_add(UC_HOOK_BLOCK, hook, None, begin, end)


def coverage_stop(dp):
    """Stop coverage recording and return the set of block addresses (or (blocks, edges) when
    coverage_begin(edges=True) was used)."""
    if dp._fathom_cov_hook is not None:
        try:
            dp._uc.hook_del(dp._fathom_cov_hook)
        except Exception:
            pass
        dp._fathom_cov_hook = None
    blocks = dp._fathom_cov if dp._fathom_cov is not None else set()
    edges = dp._fathom_cov_edges
    dp._fathom_cov = None
    dp._fathom_cov_edges = None
    if edges is not None:
        return blocks, edges
    return blocks


# ================================================================= sandbox context manager (P0 #4)
class _Sandbox:
    """with dp.sandbox(): ... -- snapshot on enter, restore+discard on exit, so the block runs in a
    throwaway copy of the state. regions is passed through to snapshot() to bound the write capture."""
    def __init__(self, dp, regions=None):
        self.dp = dp
        self.regions = regions
        self.snap = None

    def __enter__(self):
        self.snap = self.dp.snapshot(regions=self.regions)
        return self.dp

    def __exit__(self, exc_type, exc, tb):
        if self.snap is not None:
            self.dp.restore(self.snap)
            self.dp.discard_snapshot(self.snap)
            self.snap = None
        return False


def sandbox(dp, regions=None):
    """Return a context manager that snapshots on enter and restores on exit (see _Sandbox)."""
    return _Sandbox(dp, regions=regions)


# ================================================================= translation cache
def flush_tb(dp):
    """Flush unicorn's translation-block cache. dp.call does this and retries once on its own when a
    call raises UC_ERR_RESOURCE (the cache saturates after ~1000 probes of the same code); call it by
    hand before a long run if you have been probing in a loop. dp.auto_flush_tb = False turns the
    automatic retry off."""
    dp._uc.ctl_flush_tb()


# ================================================================= register override at an address
def at(dp, address: int, **regs) -> int:
    """Override registers every time execution reaches `address`, before the instruction there runs:
    dp.at(0x140001234, rsi=8, rax=0). A reproducible stand-in for editing dp.regs by hand in an
    on_block callback. Returns a hook handle (dp.remove_hook to stop)."""
    from unicorn import UC_HOOK_CODE

    def hook(uc, addr, size, _user):
        for name, value in regs.items():
            setattr(dp.regs, name, value)

    return dp._uc.hook_add(UC_HOOK_CODE, hook, None, address, address)


# ================================================================= compact block trace (diff)
_BLOCK_TRACE_MAGIC = b"FATHOMBLK1"


def trace_blocks(dp, path: str, begin: int = 1, end: int = 0, regs=()) -> int:
    """Record a compact trace of basic-block starts in [begin, end] (begin > end: the whole address
    space) to `path`: the block address and the named registers at each block. The file is a text
    header line (the register names) then packed little-endian uint64 records. Compare two runs with
    `fathom_emu.py diff A B` to see the first divergence. Returns a hook handle; close_block_traces(dp)
    (the CLI runs it when the emulation ends) closes the file."""
    from unicorn import UC_HOOK_BLOCK
    regs = tuple(regs)
    f = open(path, "wb")
    f.write(_BLOCK_TRACE_MAGIC + b" regs=" + ",".join(regs).encode("ascii") +
            b" x64=" + (b"1" if dp._x64 else b"0") + b"\n")
    record = struct.Struct("<" + "Q" * (1 + len(regs)))
    names = regs

    def hook(uc, address, size, _user):
        try:
            values = [getattr(dp.regs, n) & 0xFFFFFFFFFFFFFFFF for n in names]
            f.write(record.pack(address & 0xFFFFFFFFFFFFFFFF, *values))
        except Exception:
            pass

    handle = dp._uc.hook_add(UC_HOOK_BLOCK, hook, None, begin, end)
    dp._fathom_block_traces.append((handle, f))
    return handle


def close_block_traces(dp):
    """Close every file opened by trace_blocks (the CLI calls this when the emulation ends)."""
    for _handle, f in getattr(dp, "_fathom_block_traces", []):
        try:
            f.close()
        except Exception:
            pass
    dp._fathom_block_traces = []


# ================================================================= disk checkpoint (resume a batch)
def save_state(dp, path: str) -> dict:
    """Write the whole emulated state to disk so a fresh process can resume it with load_state: the
    CPU context, the virtual clock and the exception counters, and the current bytes + protection of
    every page committed so far (the working set -- untouched dump pages are reproduced by a fresh
    load, so only what changed is stored). gzip-compressed. Unlike snapshot()/restore() (in-process,
    copy-on-write), this survives the process, so a batch killed mid-run picks up without decrypting
    again. Re-arm alias_pages() and any snapshot after load_state: hooks are not serialized."""
    import gzip, pickle, os as _os
    from .memory import PAGE_SIZE
    scheduler = getattr(dp, "scheduler", None)
    lazy = getattr(dp, "_pages", None)
    mm = getattr(dp, "memory", None)
    seen = set()
    addrs = []
    if lazy is not None and getattr(lazy, "pages", None) is not None:
        addrs += [a for a, pg in lazy.pages.items() if getattr(pg, "committed", False)]
    if mm is not None and getattr(mm, "_committed", None) is not None:
        addrs += list(mm._committed.keys())
    pages = []
    for addr in addrs:
        page = addr & ~(PAGE_SIZE - 1)
        if page in seen:
            continue
        seen.add(page)
        try:
            data = bytes(dp._uc.mem_read(page, PAGE_SIZE))
        except Exception:
            continue   # not mapped (an untouched lazy page): a fresh load reproduces it
        prot = 0
        pg = lazy.pages.get(page) if lazy is not None else None
        if pg is not None and getattr(pg, "protect", None) is not None:
            prot = int(pg.protect.value)
        elif mm is not None:
            region = mm._committed.get(page)
            if region is not None and region.protect is not None:
                prot = int(region.protect.value)
        pages.append((page, prot, data))
    state = {
        "version": 1, "x64": dp._x64, "thread_id": dp.thread_id,
        "sequence_id": getattr(dp, "sequence_id", 0),
        "context": dp._uc.context_save(),
        "clock": None if scheduler is None else (
            getattr(scheduler, "interrupt_time", 0), getattr(scheduler, "system_time", 0),
            getattr(scheduler, "_clock_rest", 0), dp._fathom_tsc_seq,
            bool(getattr(scheduler, "_fathom_frozen", False))),
        "exc": (dp._fathom_exc_addr, dp._fathom_exc_repeat, dp._fathom_exc_total),
        "pages": pages,
    }
    with gzip.open(path, "wb") as f:
        pickle.dump(state, f, protocol=pickle.HIGHEST_PROTOCOL)
    return {"ok": True, "path": _os.path.abspath(path), "pages": len(pages),
            "bytes": sum(len(p[2]) for p in pages)}


def load_state(dp, path: str) -> dict:
    """Restore a checkpoint written by save_state into this Dumpulator (load the same dump first):
    the CPU context, the clock, the exception counters, and every saved page's bytes and protection.
    Re-arm alias_pages()/snapshots afterwards -- hooks are not serialized."""
    import gzip, pickle
    from unicorn import UcError
    from .memory import PAGE_SIZE, MemoryProtect
    with gzip.open(path, "rb") as f:
        state = pickle.load(f)
    lazy = getattr(dp, "_pages", None)
    child = getattr(lazy, "child", None)
    restored = 0
    for page, prot_value, data in state.get("pages", []):
        try:
            prot = MemoryProtect(prot_value) if prot_value else MemoryProtect.PAGE_EXECUTE_READWRITE
            pg = lazy.pages.get(page) if lazy is not None else None
            if pg is not None and not getattr(pg, "committed", False):
                lazy.handle_lazy_page(page, PAGE_SIZE)   # map it (with the dump bytes) first
            try:
                child.write(page, data)
            except UcError:
                child.commit(page, PAGE_SIZE, prot)      # a page the fresh load does not have
                child.write(page, data)
            pg = lazy.pages.get(page) if lazy is not None else None
            if pg is not None:
                pg.committed = True
                pg.data = None
                try:
                    pg.protect = prot
                except Exception:
                    pass
            try:
                child.protect(page, PAGE_SIZE, prot)
            except UcError:
                pass
            restored += 1
        except Exception as e:
            dp.error(f"load_state {hex(page)}: {type(e).__name__}: {e}")
    dp._uc.context_restore(state["context"])
    dp.sequence_id = state.get("sequence_id", getattr(dp, "sequence_id", 0))
    scheduler = getattr(dp, "scheduler", None)
    clock = state.get("clock")
    if scheduler is not None and clock is not None:
        it, st, rest, seq, frozen = clock
        scheduler.interrupt_time, scheduler.system_time = it, st
        if hasattr(scheduler, "_clock_rest"):
            scheduler._clock_rest = rest
        dp._fathom_tsc_seq = seq
        scheduler._fathom_frozen = frozen
        try:
            scheduler._write_ksystem_time(0x8, it)
            scheduler._write_ksystem_time(0x14, st)
        except Exception:
            pass
    exc = state.get("exc")
    if exc:
        dp._fathom_exc_addr, dp._fathom_exc_repeat, dp._fathom_exc_total = exc
    dp.stopped = False
    from .dumpulator import UnicornExceptionInfo
    dp._exception = UnicornExceptionInfo()
    return {"ok": True, "pages": restored}


# ================================================================= attach to Dumpulator
# ================================================================= fuzzing engine (P0 #2/#3, P1)
# The engine the CLI (fathom_emu fuzz/solve) and scripts (dp.fuzz/dp.solve) share. It owns the
# snapshot/restore loop, coverage, try_call, dedup, exploitability triage, minimisation and cmplog
# (input-to-state), so a script keeps full control of the corpus and of how the arguments are built
# for each mutated input (the `setup` hook) -- the integrated loop is no longer limited to a single
# (buffer, length) ABI.

_PAGE = 0x1000
_INTERESTING = [b"", b"\x00", b"\xff", b"\x7f", b"\x80", b"\n", b"\r\n", b"%s%s%n", b"../" * 8,
                b"A" * 256, b"\x00" * 64, b"\xff" * 64, b"'\"<>`", bytes(range(256))]


# ================================================================= structure-aware mutation (chunks/TLV)
# A byte-level mutator wrecks the length fields of a chunked format (a mesh, a TLV/box file, a
# protocol frame) and never explores the combinatorics of its sections. This models a format as a
# header + a run of [tag][len][payload] records and mutates at the STRUCTURE level: corrupt a length
# (the classic OOB trigger), truncate/extend/duplicate/delete/reorder/insert a chunk, or recompute all
# lengths to emit a VALID structure that gets past the parser's validation and reaches the deep code.
_TLV_DEFAULT = {
    "header": 0,            # fixed bytes before the first chunk
    "tag_size": 4,          # bytes of the type/tag field (0 = length-only records)
    "len_size": 4,          # bytes of the length field
    "len_endian": "little",
    "order": "tag_len",     # "tag_len" = [tag][len][payload] ; "len_tag" = [len][tag][payload]
    "len_includes": "payload",  # "payload" = len is payload size ; "chunk" = len covers tag+len+payload
    "max_chunks": 8192,
}


def _resolve_structure(structure):
    """Normalise the `structure` argument to a TLV spec dict (or None). Accepts "tlv" (defaults) or a
    partial spec dict (merged over the defaults)."""
    if structure is None:
        return None
    if isinstance(structure, str):
        if structure.lower() == "tlv":
            return dict(_TLV_DEFAULT)
        raise ValueError("structure: pass 'tlv' or a spec dict (header/tag_size/len_size/order/len_includes)")
    spec = dict(_TLV_DEFAULT)
    spec.update(structure)
    return spec


def _tlv_parse(data, spec):
    """Split `data` into (header, [chunk...], tail) per the TLV spec. chunk = {tag, len_raw, payload}."""
    data = bytes(data)
    n = len(data)
    ts, ls = int(spec["tag_size"]), int(spec["len_size"])
    end = spec["len_endian"]
    off = min(int(spec["header"]), n)
    head = data[:off]
    chunks = []
    hdr_sz = ts + ls
    while hdr_sz > 0 and off + hdr_sz <= n and len(chunks) < spec["max_chunks"]:
        if spec["order"] == "len_tag":
            length = int.from_bytes(data[off:off + ls], end) if ls else 0
            tag = data[off + ls:off + ls + ts]
        else:
            tag = data[off:off + ts]
            length = int.from_bytes(data[off + ts:off + ts + ls], end) if ls else 0
        payload_len = length - hdr_sz if spec["len_includes"] == "chunk" else length
        payload_len = max(0, payload_len)
        pstart = off + hdr_sz
        avail = n - pstart
        truncated = payload_len > avail
        plen = min(payload_len, avail)
        chunks.append({"tag": tag, "len_raw": length, "payload": data[pstart:pstart + plen]})
        off = pstart + plen
        if truncated:
            break
    return head, chunks, data[off:]


def _tlv_build(head, chunks, tail, spec, recompute=False):
    """Rebuild bytes from (header, chunks, tail). recompute=True rewrites every length to match its
    payload (a valid structure); otherwise len_raw is kept verbatim (so a corrupted length survives)."""
    ts, ls = int(spec["tag_size"]), int(spec["len_size"])
    end = spec["len_endian"]
    mask = (1 << (8 * ls)) - 1 if ls else 0
    out = bytearray(head)
    for c in chunks:
        payload = bytes(c["payload"])
        length = len(payload) + (ts + ls if spec["len_includes"] == "chunk" else 0) if recompute else int(c["len_raw"])
        tag = (bytes(c["tag"]) + b"\x00" * ts)[:ts] if ts else b""
        lb = (length & mask).to_bytes(ls, end) if ls else b""
        out += (lb + tag + payload) if spec["order"] == "len_tag" else (tag + lb + payload)
    out += bytes(tail)
    return bytes(out)


def _mutate_structured(data, rng, max_len, spec, dictionary=()):
    """One structure-level mutation. Returns None if `data` is not chunk-shaped (caller falls back)."""
    head, chunks, tail = _tlv_parse(data, spec)
    if not chunks:
        return None
    ts = int(spec["tag_size"])
    op = rng.randrange(9)
    recompute = False
    if op == 0:                                   # local byte mutation of one payload
        c = rng.choice(chunks); p = bytearray(c["payload"])
        if p:
            for _ in range(1 + rng.randrange(4)):
                p[rng.randrange(len(p))] = rng.randrange(256)
        else:
            p += bytes([rng.randrange(256)])
        c["payload"] = bytes(p)
    elif op == 1:                                 # corrupt a length field (classic OOB trigger)
        c = rng.choice(chunks)
        pl = len(c["payload"])
        c["len_raw"] = rng.choice([0, 1, 0xFFFFFFFF, 0x7FFFFFFF, pl * 2 + 1, pl + 1 + rng.randrange(4096)])
    elif op == 2 and any(c["payload"] for c in chunks):   # truncate a payload, leave length inconsistent
        c = rng.choice([c for c in chunks if c["payload"]])
        c["payload"] = c["payload"][:rng.randrange(len(c["payload"]))]
    elif op == 3:                                 # extend a payload (dict token / interesting bytes)
        c = rng.choice(chunks)
        add = rng.choice(dictionary) if (dictionary and rng.randrange(2)) else rng.choice(_INTERESTING)
        c["payload"] = c["payload"] + bytes(add)
    elif op == 4:                                 # duplicate a chunk
        i = rng.randrange(len(chunks)); chunks.insert(i, dict(chunks[i]))
    elif op == 5 and len(chunks) > 1:             # delete a chunk
        del chunks[rng.randrange(len(chunks))]
    elif op == 6 and len(chunks) > 1:             # swap two chunks (reorder)
        i = rng.randrange(len(chunks)); j = rng.randrange(len(chunks)); chunks[i], chunks[j] = chunks[j], chunks[i]
    elif op == 7:                                 # insert a new chunk (tag from the dict if any)
        payload = bytes(rng.choice(_INTERESTING))
        tag = bytes(rng.choice(dictionary)) if dictionary else bytes(rng.randrange(256) for _ in range(max(ts, 1)))
        tag = (tag + b"\x00" * ts)[:ts] if ts else b""
        chunks.insert(rng.randrange(len(chunks) + 1), {"tag": tag, "len_raw": len(payload), "payload": payload})
    else:                                         # recompute every length -> a VALID structure (past validation)
        recompute = True
    out = _tlv_build(head, chunks, tail, spec, recompute=recompute)
    return out[:max_len] if len(out) > max_len else out


def _mutate(seed: bytes, rng, max_len: int, dictionary=(), structure=None) -> bytes:
    """Cheap, deterministic mutations: bit/byte flips, splices, interesting values, length growth,
    dictionary tokens (when non-empty), and -- when `structure` (a TLV spec) is given -- structure-level
    chunk mutations (corrupt length, truncate/extend/dup/delete/reorder/insert a chunk)."""
    if structure is not None and rng.randrange(3) != 0:   # ~2/3 of the time, mutate the structure
        out = _mutate_structured(seed, rng, max_len, structure, dictionary)
        if out is not None:
            return out if out else bytes(seed[:max_len]) or b"A"
    strategy = rng.randrange(8 if dictionary else 7)
    data = bytearray(seed) if seed else bytearray(b"A")
    if strategy == 0 and data:
        i = rng.randrange(len(data)); data[i] ^= 1 << rng.randrange(8)
    elif strategy == 1 and data:
        i = rng.randrange(len(data)); data[i] = rng.randrange(256)
    elif strategy == 2:
        chunk = rng.choice(_INTERESTING)
        i = rng.randrange(len(data) + 1); data[i:i] = chunk
    elif strategy == 3 and len(data) > 1:
        i = rng.randrange(len(data)); j = min(len(data), i + 1 + rng.randrange(8)); del data[i:j]
    elif strategy == 4:
        data += bytes([rng.randrange(256)]) * (1 + rng.randrange(max(1, max_len)))
    elif strategy == 5:
        data = bytearray(rng.choice(_INTERESTING))
    elif strategy == 7 and dictionary:            # dictionary token: insert or overwrite in place
        tok = bytearray(rng.choice(dictionary))
        if rng.randrange(2) and data:
            i = rng.randrange(len(data)); data[i:i + len(tok)] = tok
        else:
            i = rng.randrange(len(data) + 1); data[i:i] = tok
    else:
        for _ in range(1 + rng.randrange(8)):
            if data: data[rng.randrange(len(data))] = rng.randrange(256)
    if len(data) > max_len:
        del data[max_len:]
    return bytes(data)


def _addr_is_executable(dp, v):
    """True if `v` points into committed executable memory (a plausible return address). MemoryProtect
    is a Flag enum (int() on it raises) -- read its .value and test the PAGE_EXECUTE* bits."""
    try:
        reg = dp.memory.find_region(v)
        if reg is None:
            return False
        p = reg.protect
        val = p.value if hasattr(p, "value") else int(p)
        return bool(val & 0xF0)   # any PAGE_EXECUTE* bit (0x10/0x20/0x40/0x80)
    except Exception:
        return False


def _stack_bucket(dp, fault, depth=4, window=8):
    """R-P1: a short fingerprint of the call chain at a fault, so two crashes that share a faulting
    instruction but were reached by different callers land in different buckets. Scans only the live
    top-of-stack window (the fresh frame -- deeper words are snapshot baseline or stale leftovers and are
    deliberately ignored, which keeps the bucket deterministic across fuzz runs), keeps the words that
    point into EXECUTABLE memory (a plausible return address -- not a data pointer that merely lands in a
    module's .data), renders each as module!RVA when in a module (ASLR-independent) else raw (JIT /
    shellcode / synthetic callers), and hashes the top `depth`. Returns "" when nothing resolves."""
    vals = ((fault or {}).get("stack") or [])[:window]
    rets = []
    for v in vals:
        if not _addr_is_executable(dp, v):
            continue
        try:
            m = dp.modules.find(v)
        except Exception:
            m = None
        if m is not None:
            try:
                rets.append(f"{m.name}+{int(v) - int(m.base):x}")
            except Exception:
                rets.append(f"{int(v):x}")
        else:
            rets.append(f"{int(v):x}")
        if len(rets) >= depth:
            break
    if not rets:
        return ""
    import hashlib
    return hashlib.sha1(",".join(rets).encode()).hexdigest()[:8]


def classify_fault(dp, fault, input_bytes) -> dict:
    """Heuristic exploitability triage of a captured fault (a light !exploitable). Not a proof: ranks
    a crash so a human looks at the write/control-flow ones with an input-controlled address first and
    skips the obvious null reads. input_bytes = the mutated input, to tell if it controls the address."""
    access = fault.get("access")
    addr = int(fault.get("address", 0) or 0)
    near_null = addr < 0x10000
    influenced = False
    if addr:
        for width in (8, 4, 2):
            if addr.to_bytes(8, "little")[:width] in input_bytes:
                influenced = True
                break
    if access == "exec":
        cls, sev = "control-flow (exec of a bad address)", ("likely-exploitable" if (influenced or not near_null) else "interesting")
    elif access == "write":
        cls, sev = "memory write", ("likely-exploitable" if (influenced or not near_null) else "interesting")
    else:
        cls, sev = "memory read", ("interesting" if (influenced and not near_null) else "probably-low")
    return {"severity": sev, "class": cls, "near_null": near_null, "address_input_controlled": influenced}


def _merge_regions(regions):
    """Sort (base, size) pairs and merge the overlapping/adjacent ones."""
    spans = sorted((b, b + s) for b, s in regions if s and s > 0)
    out = []
    for start, end in spans:
        if out and start <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], end))
        else:
            out.append((start, end))
    return [(b, e - b) for b, e in out]


def auto_regions(dp):
    """The memory a probed function is expected to dirty, for a bounded snapshot (P0 #3): the thread
    stacks (from each TEB's StackBase/StackLimit), the emulator's allocation zone (dp.alloc / fresh
    stacks / fuzz buffers), the main module's image (covers .data/.bss), and -- P1 #3 -- the
    KUSER_SHARED_DATA page, the TEBs and the PEB (the virtual clock, the guard-page handler and any
    code that reads the environment block touch these; without them "auto" misses state restore() has
    to revert, which used to force regions="whole"). A write OUTSIDE these is not reverted by
    restore(); pass regions=None (whole space) if a callee scribbles elsewhere."""
    from .memory import PAGE_SIZE
    out = []
    base = getattr(dp, "_allocate_base", None)
    size = getattr(dp, "_allocate_size", None)
    if base and size:
        out.append((base, size))
    try:
        main = dp.modules.find(dp.modules.main)
        if main is not None:
            out.append((main.base, main.size))
    except Exception:
        pass
    # P1 #3: the kernel/user shared data (the clock), the PEB, and -- below -- every TEB page
    out.append((_KUSER_SHARED_DATA, PAGE_SIZE))
    peb = getattr(dp, "peb", 0)
    if peb:
        out.append((peb & ~(PAGE_SIZE - 1), PAGE_SIZE))
    tebs = []
    sched = getattr(dp, "scheduler", None)
    if sched is not None:
        for t in sched.threads.values():
            teb = getattr(t, "teb", None)
            if teb:
                tebs.append(teb)
    if not tebs:
        tebs.append(getattr(dp, "teb", 0))
    for teb in tebs:
        if not teb:
            continue
        # the TEB page itself (~2 pages: the guard-page handler writes the deallocation stack too)
        out.append((teb & ~(PAGE_SIZE - 1), 2 * PAGE_SIZE))
        try:
            if dp._x64:
                stack_base = dp.read_ptr(teb + 0x8); stack_limit = dp.read_ptr(teb + 0x10)
            else:
                stack_base = dp.read_ptr(teb + 0x4); stack_limit = dp.read_ptr(teb + 0x8)
            if stack_base > stack_limit and 0 < stack_base - stack_limit < 0x4000000:
                out.append((stack_limit, stack_base - stack_limit))
        except Exception:
            pass
    return _merge_regions(out)


def _resolve_regions(dp, regions):
    """regions: "auto" -> auto_regions(dp); None / "none" / "whole" -> whole space; a list of
    (base, size) -> itself."""
    if regions == "auto":
        return auto_regions(dp)
    if regions in (None, "none", "whole", "all"):
        return None
    return list(regions)


def _fuzz_buffer(dp, max_len, guard):
    """Set up the input region once; return (place, guard_page). place(content) writes content and
    returns the pointer to pass as the buffer argument. guard='after': content ends flush against a
    PAGE_NOACCESS page (a one-byte overread/overwrite past the end faults, ASan style). 'before': a
    leading guard page. 'none': a plain fixed buffer."""
    span = ((max_len + 1 + _PAGE - 1) & ~(_PAGE - 1))
    base = dp.allocate(span + _PAGE, page_align=True)
    if guard == "after":
        guard_page = base + span
        dp.protect(guard_page, _PAGE, "noaccess")
        def place(content):
            addr = guard_page - len(content)
            dp.write(addr, content)
            return addr
        return place, guard_page
    if guard == "before":
        guard_page = base
        dp.protect(guard_page, _PAGE, "noaccess")
        start = base + _PAGE
        def place(content):
            dp.write(start, content)
            return start
        return place, guard_page
    def place(content):
        dp.write(base, content)
        return base
    return place, None


def _cmp_mnemonics():
    from capstone.x86 import X86_INS_CMP, X86_INS_SUB, X86_INS_TEST, X86_INS_CMPXCHG, X86_INS_SBB
    return {X86_INS_CMP, X86_INS_SUB, X86_INS_TEST, X86_INS_CMPXCHG, X86_INS_SBB}


def _operand_value(dp, insn, op):
    """Concrete value of a capstone x86 operand (reg/imm/mem), masked to its size; None if unreadable."""
    from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
    size = op.size or (8 if dp._x64 else 4)
    mask = (1 << (size * 8)) - 1
    try:
        if op.type == X86_OP_IMM:
            return op.imm & mask, size
        if op.type == X86_OP_REG:
            return (getattr(dp.regs, insn.reg_name(op.reg)) & mask), size
        if op.type == X86_OP_MEM:
            m = op.mem
            ea = m.disp
            if m.base != 0:
                bn = insn.reg_name(m.base)
                ea += (insn.address + insn.size) if bn in ("rip", "eip") else getattr(dp.regs, bn)
            if m.index != 0:
                ea += getattr(dp.regs, insn.reg_name(m.index)) * m.scale
            ea &= dp.addr_mask
            return int.from_bytes(bytes(dp.read(ea, size)), "little"), size
    except Exception:
        return None
    return None


def _cmplog_run(dp, fn, args, count, max_insns):
    """Run fn(args) once with an instruction hook recording every comparison's operand pair. Returns
    (pairs, try_call result, coverage set). The hook covers the whole call (setup built args already)."""
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_MODE_32
    from unicorn import UC_HOOK_CODE
    md = Cs(CS_ARCH_X86, CS_MODE_64 if dp._x64 else CS_MODE_32)
    md.detail = True
    cmp_ids = _cmp_mnemonics()
    pairs = []
    seen = set()

    def hook(uc, addr, size, _user):
        try:
            code = bytes(dp.read(addr, min(size, 16) or 16))
        except Exception:
            return
        insn = next(md.disasm(code, addr, 1), None)
        if insn is None or insn.id not in cmp_ids or len(insn.operands) < 2:
            return
        a = _operand_value(dp, insn, insn.operands[0])
        b = _operand_value(dp, insn, insn.operands[1])
        if a is None or b is None or a[0] == b[0]:
            return
        key = (a[0], a[1], b[0], b[1])
        if key not in seen:
            seen.add(key)
            pairs.append((a, b))

    h = dp._uc.hook_add(UC_HOOK_CODE, hook, None, 1, 0)
    dp.coverage_begin()
    try:
        r = dp.try_call(fn, args, count=count, max_insns=max_insns)
    finally:
        try:
            dp._uc.hook_del(h)
        except Exception:
            pass
    blocks = dp.coverage_stop()
    return pairs, r, blocks


def i2s_candidates(seed, pairs):
    """From comparison pairs, build candidate inputs: wherever one operand's little-endian bytes are
    in the seed, replace them with the other operand's bytes (same width)."""
    out = {}
    for (va, sa), (vb, sb) in pairs:
        for (src, sl), (dst, dl) in (((va, sa), (vb, sb)), ((vb, sb), (va, sa))):
            if sl != dl or sl < 1 or sl > 8:
                continue
            sb_bytes = src.to_bytes(sl, "little")
            db_bytes = dst.to_bytes(dl, "little")
            i = seed.find(sb_bytes)
            if i >= 0 and sb_bytes != db_bytes:
                out[seed[:i] + db_bytes + seed[i + sl:]] = f"{src:#x}->{dst:#x}@{i}"
    return out


def _coerce_setup(res, default_fn):
    """A setup() result -> (fn, args). Accept (fn, args) or just args (then fn = the resolved address)."""
    if isinstance(res, tuple) and len(res) == 2 and isinstance(res[0], int) and not isinstance(res[1], int):
        return res[0], list(res[1])
    if isinstance(res, (list, tuple)):
        return default_fn, list(res)
    raise ValueError("setup(dp, data) must return (fn, args) or args")


def _fuzz_prepare(dp, *, address, setup, snap, place, nul, max_len, arity, buf_arg, len_arg):
    """Return prepare(data) -> (fn, args): restore the snapshot, then either run the user setup hook
    (structured arguments) or place the input in the guarded buffer and build [.., ptr, .., len, ..]."""
    def prepare(data):
        dp.restore(snap)
        if setup is not None:
            return _coerce_setup(setup(dp, data), address)
        content = data + (b"\x00" if nul else b"")
        if len(content) > max_len + 1:
            content = content[:max_len + 1]
        ptr = place(content)
        values = [0] * arity
        values[buf_arg] = ptr
        if len_arg >= 0:
            values[len_arg] = len(content) - (1 if nul else 0)
        return address, values
    return prepare


def _ensure_alloc_zone(dp):
    if getattr(dp, "_allocate_base", None) is None:
        dp.allocate(1)


# ================================================================= fuzz state: coverage/corpus/dict (P1)
def _dict_from_pairs(pairs, min_len=2, max_len=16):
    """Comparison operands captured by cmplog make a good auto-dictionary (magic numbers, tags, lengths):
    the little-endian bytes of each non-trivial operand. Fed back into _mutate as token inserts."""
    toks = []
    for (va, sa), (vb, sb) in pairs:
        for v, s in ((va, sa), (vb, sb)):
            if min_len <= s <= max_len and v not in (0, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF):
                try:
                    toks.append(int(v).to_bytes(s, "little"))
                except (OverflowError, ValueError):
                    pass
    return toks


def _fuzz_state_load(state_dir, dict_tokens):
    """Resume a campaign: load the persisted coverage bitmap, corpus files and auto-dictionary from
    `state_dir`. Appends loaded tokens to `dict_tokens` in place. Returns (covered_set, corpus_list)."""
    import os
    cov = set()
    corpus = []
    cov_path = os.path.join(state_dir, "coverage.bin")
    if os.path.isfile(cov_path):
        try:
            raw = open(cov_path, "rb").read()
            if raw[:7] == b"FCOVE1\n":        # R-P1 edge frontier: records of two uint64 (prev, cur)
                body = raw[7:]
                for off in range(0, len(body) - 15, 16):
                    cov.add((int.from_bytes(body[off:off + 8], "little"),
                             int.from_bytes(body[off + 8:off + 16], "little")))
            else:                             # legacy / block frontier: stream of uint64 block addresses
                for off in range(0, len(raw) - 7, 8):
                    cov.add(int.from_bytes(raw[off:off + 8], "little"))
        except Exception:
            pass
    cdir = os.path.join(state_dir, "corpus")
    if os.path.isdir(cdir):
        for name in sorted(os.listdir(cdir)):
            p = os.path.join(cdir, name)
            try:
                if os.path.isfile(p):
                    corpus.append(open(p, "rb").read())
            except Exception:
                pass
    dpath = os.path.join(state_dir, "dict.txt")
    if os.path.isfile(dpath):
        try:
            for line in open(dpath, "r", encoding="utf-8", errors="replace"):
                line = line.strip()
                if line and not line.startswith("#"):
                    try:
                        tok = bytes.fromhex(line)
                        if tok:
                            dict_tokens.append(tok)
                    except ValueError:
                        pass
        except Exception:
            pass
    return cov, corpus


def _fuzz_state_save(state_dir, covered, corpus_inputs, dict_tokens):
    """Persist the campaign to `state_dir`: the coverage bitmap (packed uint64 block addresses), the
    distilled corpus (one file per kept input, named by content hash) and the auto-dictionary."""
    import os, hashlib
    try:
        os.makedirs(state_dir, exist_ok=True)
        is_edges = any(isinstance(b, tuple) for b in covered)
        with open(os.path.join(state_dir, "coverage.bin"), "wb") as f:
            if is_edges:
                f.write(b"FCOVE1\n")
                for prev, cur in sorted(covered):
                    f.write(int(prev).to_bytes(8, "little") + int(cur).to_bytes(8, "little"))
            else:
                for b in sorted(covered):
                    f.write(int(b).to_bytes(8, "little"))
        cdir = os.path.join(state_dir, "corpus")
        os.makedirs(cdir, exist_ok=True)
        for data in corpus_inputs:
            if not data:
                continue
            h = hashlib.sha1(data).hexdigest()[:16]
            p = os.path.join(cdir, h)
            if not os.path.exists(p):
                with open(p, "wb") as f:
                    f.write(data)
        seen = set()
        toks = []
        for t in dict_tokens:
            if t and t not in seen:
                seen.add(t)
                toks.append(t)
        with open(os.path.join(state_dir, "dict.txt"), "w", encoding="utf-8") as f:
            f.write("# fathom fuzz auto-dictionary: one token per line, hex-encoded\n")
            for t in toks:
                f.write(t.hex() + "\n")
        return {"corpus_files": len(corpus_inputs), "dict_tokens": len(toks),
                ("edges" if is_edges else "blocks"): len(covered)}
    except Exception as e:
        return {"error": f"{type(e).__name__}: {e}"}


def _fuzz_explain(dp, rec, run_once, asan_on, setup, address, buf_arg, len_arg, arity):
    """Item 3: auto-triage a unique crash. Re-run its input (ASan live) and attach provenance: the
    ASan classification of the faulting address (which allocation it overflows / the freed block it is
    a use-after-free of, with the allocation site) and -- for a (buffer,length) ABI -- a backward taint
    slice from the faulting address to the input bytes that reach it."""
    out = {}
    try:
        data = bytes.fromhex(rec.get("input_hex", ""))
    except ValueError:
        return out
    r, _ = run_once(data, cover=False)
    f = (r or {}).get("fault", {}) or {}
    fa = f.get("address") or 0
    if isinstance(fa, str):
        try:
            fa = int(fa, 16)
        except ValueError:
            fa = 0
    if asan_on and fa:
        prov = dp.asan_lookup(fa)
        if prov is not None:
            out["asan"] = prov
    if setup is None and fa:
        try:
            t = taint(dp, address, seed=data, buf_arg=buf_arg, len_arg=len_arg, arity=arity,
                      guard="none", nul=False, target=fa, slice=True)
            sinks = t.get("sinks", []) or []
            out["taint"] = {"marked_bytes": t.get("marked_bytes"),
                            "tainted_branches": len(t.get("tainted_branches", []) or []),
                            "input_controls_fault": bool(sinks),
                            "sinks": sinks[:3]}
        except Exception as e:
            out["taint"] = {"error": f"{type(e).__name__}: {e}"}
    return out


def find_allocator(dp, prefer=None) -> dict:
    """R-P1: locate the guest's heap allocator + deallocator so `fuzz(..., alloc_fn='auto')` can arm the
    emulated ASan without the user hunting for addresses. Scans loaded modules for well-known allocator
    exports, most informative (closest to the parser) first:
        operator new / delete  >  malloc / free  >  HeapAlloc / HeapFree  >  RtlAllocateHeap / RtlFreeHeap
    and returns the matched pair with the right argument indices for this architecture. Returns a dict
    {alloc_fn, free_fn, size_arg, ptr_arg, alloc_name, free_name, family} or {} if nothing resolves.
    prefer pins a family: 'new' | 'crt' (malloc) | 'heap' (HeapAlloc) | 'rtl' (RtlAllocateHeap).
    Only finds EXPORTED allocators (a CRT / kernel32 / ntdll DLL); a statically linked CRT whose operator
    new is inlined into the main module is not discoverable this way -- pass --alloc-fn explicitly."""
    x64 = bool(getattr(dp, "_x64", True))
    new_alloc = ["??2@YAPEAX_K@Z"] if x64 else ["??2@YAPAXI@Z"]            # operator new(size_t)
    new_free = (["??3@YAXPEAX_K@Z", "??3@YAXPEAX@Z"] if x64                # operator delete(void*[, size_t])
                else ["??3@YAXPAXI@Z", "??3@YAXPAX@Z"])
    families = [
        ("new",  new_alloc,          0, new_free,          0),
        ("crt",  ["malloc"],         0, ["free"],          0),
        ("heap", ["HeapAlloc"],      2, ["HeapFree"],      2),
        ("rtl",  ["RtlAllocateHeap"], 2, ["RtlFreeHeap"],   2),
    ]
    if prefer:
        families.sort(key=lambda f: 0 if f[0] == prefer else 1)

    def _scan(names):
        for mod in dp.modules:
            for nm in names:
                try:
                    exp = mod.find_export(nm)
                except Exception:
                    exp = None
                if exp is None:
                    continue
                if getattr(exp, "forward", None):
                    try:
                        exp = dp.modules.resolve_export(mod.name, nm)
                    except Exception:
                        exp = None
                    if exp is None:
                        continue
                addr = int(getattr(exp, "address", 0) or 0)
                if addr:
                    return addr, mod.name, nm
        return 0, None, None

    for family, an, sa, fns, pa in families:
        a_addr, a_mod, a_name = _scan(an)
        if not a_addr:
            continue
        f_addr, f_mod, f_name = _scan(fns)
        return {"alloc_fn": a_addr, "free_fn": f_addr or 0, "size_arg": sa, "ptr_arg": pa,
                "alloc_name": f"{a_mod}!{a_name}",
                "free_name": (f"{f_mod}!{f_name}" if f_addr else None), "family": family}
    return {}


def fuzz(dp, address=None, *, setup=None, seed=b"AAAABBBB", iterations=1000, buf_arg=0, len_arg=1,
         arity=0, max_len=0, guard="after", nul=True, stack=0, count=0, max_insns=0,
         coverage=False, cmplog=False, minimize=False, corpus=None, rng=0, regions="auto",
         save_noreturn=False, on_crash=None, determinism=True, catch_exceptions=False,
         guest_exceptions=None, max_seconds=0, on_iteration=None, quiet_breakpoints=None,
         alloc_fn=0, free_fn=0, asan_size_arg=0, asan_ptr_arg=0, asan_guard=None,
         state_dir=None, dictionary=None, explain=False, stats=False, plateau=0,
         structure=None, edges=True, stack_bucket=True) -> dict:
    """Fuzz a function in the emulator with snapshot/restore between runs. Scriptable twin of the CLI
    `fathom_emu fuzz`. Give either a plain (buffer, length) ABI (buf_arg/len_arg/arity) or a `setup`
    hook -- setup(dp, data) -> (fn, args) or args -- that builds the arguments from the mutated input
    (a reader struct, a C++ object, several buffers...). Returns a dict: counts, coverage, and the
    unique crash signatures ranked worst-first (each with exploitability, disasm, registers, input).
    regions bounds the snapshot write-capture ("auto" by default: stacks + alloc zone + main module).

    determinism=True (default, P0 #2) freezes the virtual clock before the snapshot (pin_clock), so a
    time-dependent branch of a handler takes the same path every run -- without it the clock drifts and
    a crash can be a snapshot artefact, not the input. catch_exceptions / guest_exceptions (P0 #1) count
    a RAISED C++ exception (a parser rejecting the input) as "guest_exception", NEVER a crash. max_seconds
    stops early even if `iterations` is not reached; on_iteration(i, result, counts) is called after each
    run (progress without parsing the log); quiet_breakpoints silences the int3 log lines.

    alloc_fn/free_fn (item 1) arm the emulated ASan: point them at the guest's allocator so every
    allocation gets PAGE_NOACCESS red-zones (a 1-byte heap over/underflow faults at once) and a freed
    block is poisoned (use-after-free faults) -- finds the bugs INSIDE a C++ parser, not just the one
    guarded input buffer. asan_size_arg/asan_ptr_arg index the size/pointer argument; asan_guard is
    'after'/'before'/'both' (defaults to `guard`). state_dir (item 2) persists the coverage bitmap,
    the distilled corpus and an auto-dictionary (learned from cmplog operands) to disk, so a campaign
    resumes and a corpus is shareable; dictionary=[tokens] seeds it. explain=True (item 3) auto-triages
    each unique crash: re-runs it under ASan and attaches the allocation provenance and a backward taint
    slice to the input bytes. stats=True prints a live progress line; plateau=SECONDS auto-stops when no
    new coverage or crash appears for that long."""
    import random, time as _time, sys as _sys
    if isinstance(seed, str):
        seed = seed.encode()
    seed = bytes(seed)
    address = None if address is None else int(address)
    if setup is None and address is None:
        raise ValueError("fuzz: give an address, or a setup hook that returns (fn, args)")
    max_len = max_len or max(len(seed) * 4, 64)
    arity = arity or (max(buf_arg, len_arg) + 1)
    rnd = random.Random(rng)
    count = count or 2_000_000
    place = guard_page = None
    if setup is None:
        place, guard_page = _fuzz_buffer(dp, max_len, guard)
    else:
        _ensure_alloc_zone(dp)
    # P0 #2: freeze the clock BEFORE the snapshot so every run reads the same KUSER_SHARED_DATA time
    _sched = getattr(dp, "scheduler", None)
    prev_frozen = bool(getattr(_sched, "_fathom_frozen", False)) if _sched is not None else False
    if determinism:
        try:
            dp.pin_clock(frozen=True)
        except Exception:
            pass
    prev_quiet = getattr(dp, "quiet_breakpoints", False)
    if quiet_breakpoints is not None:
        dp.quiet_breakpoints = bool(quiet_breakpoints)
    snap = dp.snapshot(regions=_resolve_regions(dp, regions))
    prepare = _fuzz_prepare(dp, address=address, setup=setup, snap=snap, place=place, nul=nul,
                            max_len=max_len, arity=arity, buf_arg=buf_arg, len_arg=len_arg)
    # item 1: arm the emulated ASan on the guest allocator (install AFTER the snapshot; the hooks
    # persist across restore, and asan_reset() un-poisons between runs so addresses reuse cleanly)
    asan_on = bool(alloc_fn)
    if asan_on:
        dp.asan_install(int(alloc_fn), int(free_fn or 0), size_arg=asan_size_arg,
                        ptr_arg=asan_ptr_arg, guard=(asan_guard or guard))
    # item 2: auto-dictionary + persisted coverage/corpus (resume a campaign, share a corpus)
    dict_tokens = [bytes(t) for t in (dictionary or []) if t]
    structure = _resolve_structure(structure)   # R-P0: TLV/chunk-aware mutation spec (or None)
    cov_edges = bool(edges)                      # R-P1: edge-coverage feedback (AFL-style), finer than blocks
    loaded_cov, loaded_corpus = (_fuzz_state_load(state_dir, dict_tokens) if state_dir else (set(), []))

    def run_once(data, cover=False):
        if asan_on:
            dp.asan_reset()          # un-poison the previous run (pages still mapped), clear the shadow,
        fn, args = prepare(data)     # THEN restore + run setup() (which may itself allocate tracked buffers)
        if cover:
            dp.coverage_begin(edges=cov_edges)
        r = dp.try_call(fn, args, count=count, max_insns=max_insns, stack=stack,
                        catch_exceptions=catch_exceptions, guest_exceptions=guest_exceptions)
        fb = None
        if cover:
            cov = dp.coverage_stop()
            fb = cov[1] if (cov_edges and isinstance(cov, tuple)) else cov   # edges (finer) when enabled, else blocks
        return r, fb

    def _crash_key(r):
        """Clé canonique d'un crash, SEULE source utilisée par fuzz() et _shrink pour qu'elles ne
        puissent plus diverger (R-P1 : inclut le #bucket de pile quand le regroupement est actif,
        sans lui avec --no-stack-bucket). Renvoie (clé, access, site, bucket)."""
        status = r["status"]
        f = r.get("fault", {})
        access = f.get("access", status)
        site = f.get("location") or r.get("rip_hex") or "?"
        bucket = _stack_bucket(dp, f) if stack_bucket else ""
        return f"{access}@{site}" + (f"#{bucket}" if bucket else ""), access, site, bucket

    def _shrink(data, key):
        cur = bytearray(data)
        rounds = 0
        step = max(1, len(cur) // 2)
        while step >= 1 and rounds < 32:
            i = 0
            changed = False
            while i < len(cur) and len(cur) > 1:
                rounds += 1
                trial = bytes(cur[:i] + cur[i + step:])
                if trial and _crash_key(run_once(trial)[0])[0] == key:
                    del cur[i:i + step]
                    changed = True
                    continue
                i += step
            if not changed:
                step //= 2
        return bytes(cur)

    pool = [seed] + [bytes(c) for c in (corpus or [])] + [bytes(c) for c in loaded_corpus]
    kept = []                          # inputs that each earned a place by adding new coverage (the distilled corpus)
    crashes = {}
    counts = {"returned": 0, "fault": 0, "guest_exception": 0, "limit": 0, "error": 0}
    covered = set(loaded_cov)          # resume from the persisted frontier
    new_cov_inputs = 0
    cmplog_added = 0
    want_cover = coverage or cmplog or bool(state_dir)
    started = _time.perf_counter()
    last_progress = started            # item 5: time of the last new edge or new crash (plateau)
    last_stats = started
    plateau_stopped = False
    ran = 0
    for i in range(iterations):
        now = _time.perf_counter()
        if max_seconds and (now - started) >= max_seconds:
            break
        if plateau and (now - last_progress) >= plateau:
            plateau_stopped = True
            break
        if stats and (now - last_stats) >= 1.0:
            eps = int(i / (now - started)) if now > started else 0
            cov_lbl = f"edges={len(covered)}" if cov_edges else f"blocks={len(covered)}"
            _sys.stderr.write(f"\r[fuzz] {i}/{iterations} execs  {eps}/s  {cov_lbl} "
                              f"corpus={len(pool)} crashes={len(crashes)}   ")
            _sys.stderr.flush()
            last_stats = now
        ran = i + 1
        base_input = rnd.choice(pool) if (want_cover or len(pool) > 1) else seed
        data = _mutate(base_input, rnd, max_len, dict_tokens, structure)
        r, fb = run_once(data, cover=want_cover)
        if want_cover and fb:
            new = fb - covered
            if new:
                covered |= new
                pool.append(data)
                kept.append(data)
                new_cov_inputs += 1
                last_progress = now
                if cmplog:
                    if asan_on:
                        dp.asan_reset()
                    fn, args = prepare(data)
                    pairs, _r2, _b = _cmplog_run(dp, fn, args, count, max_insns)
                    if len(dict_tokens) < 4096:
                        dict_tokens.extend(_dict_from_pairs(pairs))   # learn magic values as tokens
                    for cand in i2s_candidates(data, pairs):
                        if cand not in pool:
                            pool.append(cand)
                            cmplog_added += 1
        status = r["status"]
        counts[status] = counts.get(status, 0) + 1
        if on_iteration is not None:
            try:
                on_iteration(i, r, counts)
            except Exception:
                pass
        keep = status == "fault" or (status == "limit" and save_noreturn)
        if keep:
            f = r.get("fault", {})
            key, access, site, bucket = _crash_key(r)   # R-P1: clé partagée avec _shrink (même #bucket)
            if key not in crashes:
                last_progress = now
                final = data
                if minimize and status == "fault":
                    final = _shrink(data, key)
                rec = dict(signature=key, status=status, access=access,
                           fault_address=f.get("address_hex"), site=site, origin=f.get("origin"),
                           disasm=f.get("disasm"), rip=r.get("rip_hex"), insns=r.get("insns"),
                           regs=f.get("regs"), stack=f.get("stack"), stack_bucket=(bucket or None),
                           iteration=i, input_hex=final.hex(), input_len=len(final), count=1)
                if setup is None:
                    rec["replay"] = (f"fathom_emu call <dump> 0x{address:X} " +
                                     " ".join((f"bytes:{final.hex()}" if j == buf_arg else
                                               (str(len(final)) if j == len_arg else "0")) for j in range(arity)))
                else:
                    rec["replay"] = "(custom setup: replay this input_hex through your --setup script)"
                if status == "fault":
                    rec["exploitability"] = classify_fault(dp, f, final)
                crashes[key] = rec
                if on_crash is not None:
                    try:
                        on_crash(rec, final)
                    except Exception:
                        pass
            else:
                crashes[key]["count"] += 1

    _rank = {"likely-exploitable": 0, "interesting": 1, "probably-low": 2}
    ordered = sorted(crashes.values(),
                     key=lambda r: (_rank.get((r.get("exploitability") or {}).get("severity"), 3), r["iteration"]))
    # item 3: auto-triage each unique crash (re-run under ASan, attach provenance + taint slice)
    if explain and ordered:
        for rec in ordered:
            tri = _fuzz_explain(dp, rec, run_once, asan_on, setup, address, buf_arg, len_arg, arity)
            if tri:
                rec["triage"] = tri
    elapsed = _time.perf_counter() - started
    if stats:
        _sys.stderr.write("\n")
        _sys.stderr.flush()
    result = {"address": None if address is None else f"0x{address:X}", "iterations": iterations,
              "ran": ran or iterations, "counts": counts, "crashes": ordered,
              "unique_crashes": len(ordered),
              "seconds": round(elapsed, 2), "execs_per_sec": round((ran or 0) / elapsed, 1) if elapsed > 0 else 0,
              "guard": guard, "corpus": len(pool)}
    if plateau:
        result["plateau_stopped"] = plateau_stopped
    if want_cover:
        if cov_edges:
            block_set = {a for e in covered for a in e}   # every covered block is an endpoint of some edge
            result["coverage"] = {"edges": len(covered), "blocks": len(block_set),
                                  "new_cov_inputs": new_cov_inputs, "cmplog_added": cmplog_added}
        else:
            result["coverage"] = {"blocks": len(covered), "new_cov_inputs": new_cov_inputs,
                                  "cmplog_added": cmplog_added}
    if asan_on:
        st = getattr(dp, "_fathom_asan", None)
        result["asan"] = {"allocs": (st or {}).get("stats", {}).get("allocs", 0),
                          "frees": (st or {}).get("stats", {}).get("frees", 0)}
    if state_dir:
        # the distilled corpus = the inputs that each added coverage, plus the originals we started from
        to_save = ([seed] + [bytes(c) for c in (corpus or [])] + [bytes(c) for c in loaded_corpus] + kept)
        result["state"] = _fuzz_state_save(state_dir, covered, to_save, dict_tokens)
    dp.discard_snapshot(snap)
    # leave the dp as we found it: ASan hooks, the breakpoint-log level and the clock-frozen flag
    if asan_on:
        dp.asan_uninstall()
    if quiet_breakpoints is not None:
        dp.quiet_breakpoints = prev_quiet
    if determinism and _sched is not None:
        _sched._fathom_frozen = prev_frozen
    return result


def replay_corpus(dp, address=None, *, setup=None, inputs=None, buf_arg=0, len_arg=1, arity=0,
                  guard="after", nul=True, count=0, max_insns=0, stack=0, regions="auto",
                  coverage=False, alloc_fn=0, free_fn=0, asan_size_arg=0, asan_ptr_arg=0,
                  asan_guard=None, catch_exceptions=False, guest_exceptions=None, determinism=True,
                  edges=True, stack_bucket=True, explain=False, on_result=None) -> dict:
    """R-P1: replay a fixed set of inputs through a function ONCE each (no mutation) -- non-regression
    and triage of a saved corpus. Same ABI / setup / snapshot / emulated-ASan machinery as fuzz(), but
    it iterates exactly over `inputs` = [(name, bytes), ...]. Returns per-input results, the aggregate
    coverage and the unique crash signatures (ranked worst-first), so a corpus that used to crash can be
    re-checked against a patched build, or a pile of saved crashers triaged in one pass. coverage=True
    reports which inputs reach new code; alloc_fn arms the emulated ASan; explain=True triages crashes."""
    import time as _time
    inputs = list(inputs or [])
    address = None if address is None else int(address)
    if setup is None and address is None:
        raise ValueError("replay_corpus: give an address, or a setup hook that returns (fn, args)")
    max_len = max((len(bytes(d)) for _, d in inputs), default=64)
    max_len = max(max_len, 64)
    arity = arity or (max(buf_arg, len_arg) + 1)
    count = count or 2_000_000
    place = guard_page = None
    if setup is None:
        place, guard_page = _fuzz_buffer(dp, max_len, guard)
    else:
        _ensure_alloc_zone(dp)
    _sched = getattr(dp, "scheduler", None)
    prev_frozen = bool(getattr(_sched, "_fathom_frozen", False)) if _sched is not None else False
    if determinism:
        try:
            dp.pin_clock(frozen=True)
        except Exception:
            pass
    snap = dp.snapshot(regions=_resolve_regions(dp, regions))
    prepare = _fuzz_prepare(dp, address=address, setup=setup, snap=snap, place=place, nul=nul,
                            max_len=max_len, arity=arity, buf_arg=buf_arg, len_arg=len_arg)
    asan_on = bool(alloc_fn)
    if asan_on:
        dp.asan_install(int(alloc_fn), int(free_fn or 0), size_arg=asan_size_arg,
                        ptr_arg=asan_ptr_arg, guard=(asan_guard or guard))
    cov_edges = bool(edges)

    def run_once(data, cover=False):
        if asan_on:
            dp.asan_reset()
        fn, args = prepare(data)
        if cover:
            dp.coverage_begin(edges=cov_edges)
        r = dp.try_call(fn, args, count=count, max_insns=max_insns, stack=stack,
                        catch_exceptions=catch_exceptions, guest_exceptions=guest_exceptions)
        fb = None
        if cover:
            cv = dp.coverage_stop()
            fb = cv[1] if (cov_edges and isinstance(cv, tuple)) else cv
        return r, fb

    covered = set()
    counts = {"returned": 0, "fault": 0, "guest_exception": 0, "limit": 0, "error": 0}
    per_input = []
    crashes = {}
    for name, data in inputs:
        data = bytes(data)
        r, fb = run_once(data, cover=coverage)
        new_cov = 0
        if coverage and fb:
            new = fb - covered
            new_cov = len(new)
            covered |= new
        status = r["status"]
        counts[status] = counts.get(status, 0) + 1
        entry = {"name": name, "len": len(data), "status": status, "new_coverage": new_cov}
        if status in ("fault", "limit"):
            f = r.get("fault", {})
            access = f.get("access", status)
            site = f.get("location") or r.get("rip_hex") or "?"
            bucket = _stack_bucket(dp, f) if stack_bucket else ""
            key = f"{access}@{site}" + (f"#{bucket}" if bucket else "")
            entry.update(access=access, site=site, signature=key)
            if status == "fault":
                if key not in crashes:
                    crashes[key] = dict(signature=key, status=status, access=access,
                                        fault_address=f.get("address_hex"), site=site, origin=f.get("origin"),
                                        disasm=f.get("disasm"), rip=r.get("rip_hex"), insns=r.get("insns"),
                                        regs=f.get("regs"), stack=f.get("stack"), stack_bucket=(bucket or None),
                                        exploitability=classify_fault(dp, f, data),
                                        input_hex=data.hex(), input_len=len(data), from_input=name, count=1)
                else:
                    crashes[key]["count"] += 1
        per_input.append(entry)
        if on_result is not None:
            try:
                on_result(entry, data)
            except Exception:
                pass

    _rank = {"likely-exploitable": 0, "interesting": 1, "probably-low": 2}
    ordered = sorted(crashes.values(),
                     key=lambda r: (_rank.get((r.get("exploitability") or {}).get("severity"), 3),
                                    r.get("from_input", "")))
    if explain and ordered:
        for rec in ordered:
            tri = _fuzz_explain(dp, rec, run_once, asan_on, setup, address, buf_arg, len_arg, arity)
            if tri:
                rec["triage"] = tri
    result = {"address": None if address is None else f"0x{address:X}",
              "replayed": len(inputs), "counts": counts, "inputs": per_input,
              "unique_crashes": len(ordered), "crashes": ordered}
    if coverage:
        if cov_edges:
            result["coverage"] = {"edges": len(covered), "blocks": len({a for e in covered for a in e})}
        else:
            result["coverage"] = {"blocks": len(covered)}
    if asan_on:
        st = getattr(dp, "_fathom_asan", None)
        result["asan"] = {"allocs": (st or {}).get("stats", {}).get("allocs", 0),
                          "frees": (st or {}).get("stats", {}).get("frees", 0)}
    dp.discard_snapshot(snap)
    if asan_on:
        dp.asan_uninstall()
    if determinism and _sched is not None:
        _sched._fathom_frozen = prev_frozen
    return result


def solve(dp, address=None, *, setup=None, seed=b"AAAABBBB", buf_arg=0, len_arg=1, arity=0,
          guard="after", nul=True, count=0, max_insns=0, regions="auto",
          catch_exceptions=False, guest_exceptions=None) -> dict:
    """One input-to-state (cmplog) pass to defeat a hard gate (magic/length/checksum): capture the
    comparisons on `seed`, and for each emit a candidate that reaches new code or faults. Scriptable
    twin of the CLI `fathom_emu solve`. Feed the winners to fuzz(corpus=...). Returns comparisons,
    candidates and their results. catch_exceptions / guest_exceptions (P0 #1): a candidate that makes
    the parser RAISE (a C++ throw) is reported status="guest_exception", not "fault"."""
    if isinstance(seed, str):
        seed = seed.encode()
    seed = bytes(seed)
    address = None if address is None else int(address)
    arity = arity or (max(buf_arg, len_arg) + 1)
    count = count or 2_000_000
    max_len = max(len(seed) * 2, 64)
    place = None
    if setup is None:
        place, _ = _fuzz_buffer(dp, max_len, guard)
    else:
        _ensure_alloc_zone(dp)
    snap = dp.snapshot(regions=_resolve_regions(dp, regions))
    prepare = _fuzz_prepare(dp, address=address, setup=setup, snap=snap, place=place, nul=nul,
                            max_len=max_len, arity=arity, buf_arg=buf_arg, len_arg=len_arg)
    fn, args = prepare(seed)
    pairs, base_r, base_blocks = _cmplog_run(dp, fn, args, count, max_insns)
    cands = i2s_candidates(seed, pairs)
    results = []
    solved = 0
    for cand, how in cands.items():
        fn, args = prepare(cand)
        r = dp.try_call(fn, args, count=count, max_insns=max_insns,
                        catch_exceptions=catch_exceptions, guest_exceptions=guest_exceptions)
        fn, args = prepare(cand)
        dp.coverage_begin(); dp.try_call(fn, args, count=count, max_insns=max_insns)
        blocks = dp.coverage_stop()
        new = len(blocks - base_blocks)
        reached = new > 0 or r["status"] == "fault"
        if reached:
            solved += 1
        rec = dict(replacement=how, status=r["status"], new_blocks=new, input_hex=cand.hex())
        if r["status"] == "fault":
            rec["fault"] = r["fault"]
        results.append(rec)
    results.sort(key=lambda r: (r["status"] != "fault", -r["new_blocks"]))
    dp.discard_snapshot(snap)
    return {"address": None if address is None else f"0x{address:X}", "comparisons": len(pairs),
            "seed_status": base_r["status"], "seed_blocks": len(base_blocks),
            "candidates": len(cands), "solved": solved, "results": results}


# ================================================================= RTTI / vtables (P2)
def _module_data_regions(dp, module):
    """The committed, readable, non-code pages of a module (.rdata/.data): where MSVC RTTI lives."""
    from .memory import MemoryState, PAGE_SIZE
    regions = []
    page = module.base
    end = module.base + module.size
    run_start = None
    while page < end:
        try:
            info = dp.memory.query(page)
        except Exception:
            info = None
        ok = info is not None and info.state == MemoryState.MEM_COMMIT
        if ok and run_start is None:
            run_start = page
        elif not ok and run_start is not None:
            regions.append((run_start, page - run_start)); run_start = None
        page += PAGE_SIZE
    if run_start is not None:
        regions.append((run_start, end - run_start))
    return regions


def _demangle_rtti(name: str) -> str:
    """'.?AVDecoder@draco@@' -> 'draco::Decoder' (best effort, enough to search by)."""
    s = name
    if s.startswith(".?A"):
        s = s[3:]
        s = s[1:] if s[:1] in ("V", "U", "T") else s  # class/struct/union tag
    if s.endswith("@@"):
        s = s[:-2]
    parts = [p for p in s.split("@") if p]
    return "::".join(reversed(parts)) if parts else name


def rtti_classes(dp, module=None, refresh: bool = False) -> dict:
    """Scan a module (default: the main module) for MSVC RTTI and return {class_name: [vtable addrs]}.
    Finds each CompleteObjectLocator (its self-reference validates it), reads the type name, and locates
    the vtables that point at it. Cached on dp. Use it to build C++ objects to call: obj =
    dp.alloc(size); dp.write(obj, struct.pack('<Q', vtable)). See dp.find_vtable(name)."""
    import struct
    cache = getattr(dp, "_fathom_rtti", None)
    if cache is not None and not refresh and module is None:
        return cache
    mod = module
    if mod is None:
        mod = dp.modules.find(dp.modules.main)
    if mod is None:
        return {}
    image_base = mod.base
    x64 = dp._x64
    psize = 8 if x64 else 4
    regions = _module_data_regions(dp, mod)
    blobs = {}
    for start, size in regions:
        try:
            blobs[start] = bytes(dp.read(start, size))
        except Exception:
            pass

    def rd(addr, n):
        for start, data in blobs.items():
            if start <= addr and addr + n <= start + len(data):
                return data[addr - start:addr - start + n]
        try:
            return bytes(dp.read(addr, n))
        except Exception:
            return None

    # 1) find COLs: for x64, field pSelf (offset 0x14) is an RVA back to the COL; that self-reference
    #    is the reliable signature. For x86, pointers are absolute VAs and there is no pSelf -> skip.
    cols = {}   # col address -> type name
    if x64:
        for start, data in blobs.items():
            for off in range(0, len(data) - 24, 4):
                sig = int.from_bytes(data[off:off + 4], "little")
                if sig != 1:
                    continue
                col = start + off
                self_rva = int.from_bytes(data[off + 20:off + 24], "little")
                if image_base + self_rva != col:
                    continue
                td_rva = int.from_bytes(data[off + 12:off + 16], "little")
                td = image_base + td_rva
                raw = rd(td + 16, 256)
                if not raw:
                    continue
                end = raw.find(b"\x00")
                try:
                    name = raw[:end if end >= 0 else 0].decode("latin-1")
                except Exception:
                    continue
                if name.startswith(".?A"):
                    cols[col] = _demangle_rtti(name)
    # 2) vtables: a location holding a pointer to a COL; the vtable starts right after it
    classes = {}
    if cols:
        for start, data in blobs.items():
            for off in range(0, len(data) - psize, psize):
                ptr = int.from_bytes(data[off:off + psize], "little")
                if ptr in cols:
                    vtable = start + off + psize
                    classes.setdefault(cols[ptr], []).append(vtable)
    if module is None:
        dp._fathom_rtti = classes
    return classes


def find_vtable(dp, name: str, module=None):
    """The first vtable whose RTTI class name contains `name` (e.g. 'draco::Decoder' or 'Decoder').
    Returns an address or None. Build an object to call: obj = dp.alloc(0x100); dp.write(obj,
    struct.pack('<Q', dp.find_vtable('draco::Decoder')))."""
    classes = rtti_classes(dp, module)
    if name in classes and classes[name]:
        return classes[name][0]
    low = name.lower()
    best = None
    for cls, vts in classes.items():
        if low in cls.lower() and vts:
            if best is None or len(cls) < len(best[0]):
                best = (cls, vts[0])
    return best[1] if best else None


def taint(dp, address, *, seed=b"AAAABBBB", buf_arg=0, len_arg=1, arity=0, guard="none",
          nul=False, max_len=0, max_insns=200000, regions="auto", target=0, slice=False) -> dict:
    """Best-effort byte-level taint of a function's input (plain (buffer, length) ABI). Marks the seed
    bytes, steps the call, and reports which instructions read the input, which branches depend on it,
    and tainted sinks (attacker-controlled address / store). With slice=True, every branch/sink carries
    a backward dataflow slice (the chain of instructions, input -> point). Twin of CLI `fathom_emu taint`."""
    from . import fathom_taint
    if isinstance(seed, str):
        seed = seed.encode()
    arity = max(arity, buf_arg + 1, (len_arg + 1 if len_arg >= 0 else 0), 1)
    _ensure_alloc_zone(dp)
    ml = max_len or max(64, len(seed))
    snap = dp.snapshot(_resolve_regions(dp, regions))
    try:
        place, _g = _fuzz_buffer(dp, ml, guard)
        content = seed + (b"\x00" if nul else b"")
        ptr = place(content)
        values = [0] * arity
        values[buf_arg] = ptr
        if len_arg >= 0:
            values[len_arg] = len(seed)
        return fathom_taint.run_taint(dp, address, values, [(ptr, len(seed))], target=target,
                                      max_insns=max_insns, want_slice=slice)
    finally:
        dp.restore(snap); dp.discard_snapshot(snap)


def solve_sym(dp, address, *, seed=b"\x41\x41\x41\x41", buf_arg=0, len_arg=-1, arity=0, guard="none",
              nul=False, max_len=0, max_insns=20000, regions="auto", target=0, max_cands=32) -> dict:
    """Concolic execution (z3) over the input bytes of a function (plain (buffer, length) ABI): build
    path constraints and emit inputs that flip each symbolic branch -- gets past ARITHMETIC gates an
    input-to-state (cmplog) pass cannot. Twin of CLI `fathom_emu solvesym`. Needs z3 (pip install z3-solver)."""
    from . import fathom_dse
    if isinstance(seed, str):
        seed = seed.encode()
    arity = max(arity, buf_arg + 1, (len_arg + 1 if len_arg >= 0 else 0), 1)
    _ensure_alloc_zone(dp)
    ml = max_len or max(64, len(seed))
    snap = dp.snapshot(_resolve_regions(dp, regions))
    try:
        place, _g = _fuzz_buffer(dp, ml, guard)
        content = seed + (b"\x00" if nul else b"")
        ptr = place(content)
        values = [0] * arity
        values[buf_arg] = ptr
        if len_arg >= 0:
            values[len_arg] = len(seed)
        return fathom_dse.run_solve_sym(dp, address, values, ptr, len(seed), seed,
                                        target=target, max_insns=max_insns, max_cands=max_cands)
    finally:
        dp.restore(snap); dp.discard_snapshot(snap)


def annotate(dp, address, *, seed=b"AAAABBBB", buf_arg=0, len_arg=1, arity=0, guard="none",
             nul=False, max_len=0, max_insns=200000, regions="auto", max_rows=600) -> dict:
    """Run a function in the emulator and return an annotated trace: each executed instruction with
    the concrete values of its operands (an overlay for the decompiler/disassembly). (buffer,length)
    ABI; for a structured ABI drive run_trace_values from a script. Twin of CLI `fathom_emu annotate`."""
    from . import fathom_trace
    if isinstance(seed, str):
        seed = seed.encode()
    arity = max(arity, buf_arg + 1, (len_arg + 1 if len_arg >= 0 else 0), 1)
    _ensure_alloc_zone(dp)
    ml = max_len or max(64, len(seed))
    snap = dp.snapshot(_resolve_regions(dp, regions))
    try:
        place, _g = _fuzz_buffer(dp, ml, guard)
        ptr = place(seed + (b"\x00" if nul else b""))
        values = [0] * arity
        values[buf_arg] = ptr
        if len_arg >= 0:
            values[len_arg] = len(seed)
        return fathom_trace.run_trace_values(dp, address, values, max_insns=max_insns, max_rows=max_rows)
    finally:
        dp.restore(snap); dp.discard_snapshot(snap)


def protections(dp, address, *, seed=b"AAAABBBB", buf_arg=0, len_arg=1, arity=0, guard="none",
                nul=False, max_len=0, max_insns=2000000, regions="auto") -> dict:
    """Run a function and report the anti-analysis techniques it exercised: cpuid (VM/hypervisor),
    rdtsc (timing), debugger traps, self-integrity code reads, self-modifying writes, PEB anti-debug
    reads. (buffer,length) ABI. Twin of CLI `fathom_emu protections`."""
    from . import fathom_trace
    if isinstance(seed, str):
        seed = seed.encode()
    arity = max(arity, buf_arg + 1, (len_arg + 1 if len_arg >= 0 else 0), 1)
    _ensure_alloc_zone(dp)
    ml = max_len or max(64, len(seed))
    snap = dp.snapshot(_resolve_regions(dp, regions))
    try:
        place, _g = _fuzz_buffer(dp, ml, guard)
        ptr = place(seed + (b"\x00" if nul else b""))
        values = [0] * arity
        values[buf_arg] = ptr
        if len_arg >= 0:
            values[len_arg] = len(seed)
        return fathom_trace.run_protections(dp, address, values, max_insns=max_insns)
    finally:
        dp.restore(snap); dp.discard_snapshot(snap)


def observe_struct(dp, address, *, struct_arg=0, struct_size=0x100, seed=b"", buf_arg=-1, len_arg=-1,
                   arity=0, max_insns=200000, regions="auto") -> dict:
    """Allocate a zeroed struct, pass its pointer as argument `struct_arg`, call the function, and
    recover the struct's field layout from the offsets it reads/writes (e.g. a Draco-style reader
    {ptr,size,pos}). Optionally also place an input buffer at buf_arg. Twin of CLI `fathom_emu
    observe-struct`; for a pre-filled struct, drive run_observe_struct from a --setup-style script."""
    from . import fathom_trace
    if isinstance(seed, str):
        seed = seed.encode()
    arity = max(arity, struct_arg + 1, buf_arg + 1, (len_arg + 1 if len_arg >= 0 else 0), 1)
    _ensure_alloc_zone(dp)
    snap = dp.snapshot(_resolve_regions(dp, regions))
    try:
        base = dp.alloc(b"\x00" * struct_size)
        values = [0] * arity
        values[struct_arg] = base
        if buf_arg >= 0 and seed:
            place, _g = _fuzz_buffer(dp, max(64, len(seed)), "none")
            values[buf_arg] = place(seed)
            if len_arg >= 0:
                values[len_arg] = len(seed)
        return fathom_trace.run_observe_struct(dp, address, values, base, size=struct_size, max_insns=max_insns)
    finally:
        dp.restore(snap); dp.discard_snapshot(snap)


def attach(cls):
    cls.on_syscall = on_syscall
    cls.set_syscall_handler = set_syscall_handler
    cls.on_exception = on_exception
    cls.on_guest_exception = on_guest_exception
    cls.exception_pointers = exception_pointers
    cls.call_handler = call_handler
    cls.make_exception_pointers = make_exception_pointers
    cls.vectored_handlers = vectored_handlers
    cls.add_veh = add_veh
    cls.on_veh = on_veh
    cls.watch_write = watch_write
    cls.unwatch = unwatch
    cls.protect_trace = protect_trace
    cls.on_code = on_code
    cls.on_mem = on_mem
    cls.on_block = on_block
    cls.remove_hook = remove_hook
    cls.has_dump_data = has_dump_data
    cls.load_from_image = load_from_image
    cls.alloc = alloc
    cls.alloc_str = alloc_str
    cls.alloc_wstr = alloc_wstr
    cls.alloc_guarded = alloc_guarded
    cls.reset_alloc = reset_alloc
    cls.protect = protect
    cls.asan_install = asan_install
    cls.asan_reset = asan_reset
    cls.asan_uninstall = asan_uninstall
    cls.asan_lookup = asan_lookup
    cls.read_cstr = read_cstr
    cls.read_wstr = read_wstr
    cls.regs_dict = regs_dict
    cls.describe = describe
    cls.try_call = try_call
    cls.coverage_begin = coverage_begin
    cls.coverage_stop = coverage_stop
    cls.sandbox = sandbox
    cls.alias_pages = alias_pages
    cls.pin_clock = pin_clock
    cls.unpin_clock = unpin_clock
    cls.snapshot = snapshot
    cls.restore = restore
    cls.discard_snapshot = discard_snapshot
    cls.flush_tb = flush_tb
    cls.at = at
    cls.trace_blocks = trace_blocks
    cls.close_block_traces = close_block_traces
    cls.save_state = save_state
    cls.load_state = load_state
    cls.auto_regions = auto_regions
    cls.classify_fault = classify_fault
    cls.fuzz = fuzz
    cls.replay_corpus = replay_corpus
    cls.find_allocator = find_allocator
    cls.solve = solve
    cls.rtti_classes = rtti_classes
    cls.find_vtable = find_vtable
    cls.taint = taint
    cls.solve_sym = solve_sym
    cls.annotate = annotate
    cls.protections = protections
    cls.observe_struct = observe_struct
    cls.missing_report = missing_report
