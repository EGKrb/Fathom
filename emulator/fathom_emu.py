#!/usr/bin/env python3
"""fathom_emu: run code from a minidump in an emulator, with Windows behind it.

Built on dumpulator (https://github.com/mrexodia/dumpulator, vendored in this folder): the memory,
modules and thread of a minidump are loaded in Unicorn, and the system calls the code makes are
implemented in Python (memory, files, registry, events...), as are exceptions (SEH, VEH). A function
of the process can be called with arguments, or the dumped thread run on.

    python fathom_emu.py info   app.dmp
    python fathom_emu.py call   app.dmp 0x140001000 0x1234 str:hello buf:256
    python fathom_emu.py call   app.dmp kernel32!lstrlenA wstr:x --trace out.trace64
    python fathom_emu.py run    app.dmp --end 0x140001234 --count 100000
    python fathom_emu.py script app.dmp decrypt.py [script arguments]
    python fathom_emu.py missing app.dmp --count 2000000 --json missing.json   # what the emulator lacks
    python fathom_emu.py setup                     # pip install the requirements

Arguments of call: an integer (0x... or decimal), str:TEXT (an ANSI string allocated in the
emulator), wstr:TEXT (UTF-16), buf:SIZE (a zeroed buffer; its content is shown after the call),
bytes:HEX (a buffer with these bytes).

--trace FILE records the emulated instructions in x64dbg's trace format (.trace64 / .trace32): the
registers before each instruction and the memory it accessed. Fathom opens it in its Time Travel tab
and its trace view, and TraceExport converts it to JSON, CSV, Tenet or .ftt.

In a script, `dp` is the Dumpulator of the dump (dp.call, dp.read, dp.allocate, dp.regs,
@syscall...), `args` the script's arguments; see README.md.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

REQUIREMENTS = os.path.join(HERE, "requirements.txt")


def _missing_requirements() -> list[str]:
    missing = []
    for module in ("unicorn", "capstone", "pefile"):
        try:
            __import__(module)
        except ImportError:
            missing.append(module)
    return missing


def _load_dumpulator():
    missing = _missing_requirements()
    if missing:
        raise SystemExit(f"fathom_emu: missing Python packages: {', '.join(missing)}\n"
                         f"install them with: \"{sys.executable}\" -m pip install -r \"{REQUIREMENTS}\"\n"
                         f"(or the emu.setup command in Fathom)")
    import dumpulator
    return dumpulator


# ------------------------------------------------------------------------------ trace writer --

# REGDUMP of x64dbg (src/bridge/bridgemain.h): offsets of the members the emulator fills, and the
# number of pointer-sized words of a register block (the struct up to lastError.code)
_LAYOUTS = {
    True: dict(ptr=8, words=172, cip=128, segs=144, dr=160, mxcsr=316, xmm=320, ymm=576, flags=1088, mxcsr_fields=1328, nsse=16),
    False: dict(ptr=4, words=216, cip=32, segs=40, dr=52, mxcsr=184, xmm=192, ymm=320, flags=576, mxcsr_fields=816, nsse=8),
}

# Bits of EFLAGS in the FLAGS struct (c, p, a, z, s, t, i, d, o) and of MXCSR in MXCSRFIELDS
# (FZ, PM, UM, OM, ZM, IM, DM, DAZ, PE, UE, OE, ZE, DE, IE)
_EFLAGS_BITS = (0, 2, 4, 6, 7, 8, 9, 10, 11)
_MXCSR_BITS = (15, 12, 11, 10, 9, 7, 8, 6, 5, 4, 3, 2, 1, 0)

def _unicorn_library():
    """The ctypes library of unicorn (2.1: unicorn_py3.unicorn.uclib, 2.0: unicorn.unicorn._uc)."""
    for module, name in (("unicorn.unicorn_py3.unicorn", "uclib"), ("unicorn.unicorn", "_uc")):
        try:
            return getattr(__import__(module, fromlist=[name]), name)
        except (ImportError, AttributeError):
            continue
    return None


FULL_DUMP_INTERVAL = 512  # as x64dbg's recorder: all the registers every 512 instructions
MAX_MEMORY_ACCESSES = 32


class TraceWriter:
    """Records the instructions a Dumpulator executes to an x64dbg trace file (.trace64/.trace32).

    A block is written for each instruction when the next one starts: the registers before it
    (those that changed since the previous block, all of them every 512 instructions) and the
    memory it accessed, read before and after it ran, one pointer-sized word per entry. Instructions
    in the kernel half of the address space (dumpulator's exception return stub) and, for a 32-bit
    process, in 64-bit code are left out. System calls are implemented in Python: what they write to
    memory is not in the trace, only their result in the registers.
    """

    def __init__(self, dp, path: str, *, hash_value: int = 0, module_path: str = "", limit: int = 0):
        from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UcError
        from unicorn import x86_const as x86

        self._UcError = UcError
        self.dp = dp
        self.uc = dp._uc
        self.x64 = bool(dp._x64)
        self.layout = _LAYOUTS[self.x64]
        self.ptr = self.layout["ptr"]
        self.mask = (1 << (self.ptr * 8)) - 1
        self.user_limit = 0x800000000000 if self.x64 else 0x100000000
        self.limit = limit
        self.path = path
        self.count = 0
        # per thread: [address, opcode, registers, memory [[address, old], ...]], written when the
        # same thread starts its next instruction (as x64dbg's recorder does)
        self.pending = {}
        self.written = None  # the registers of the last block written
        self.written_thread = None  # the thread of the last block written
        self.closed = False

        gprs = ["RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI"]
        if self.x64:
            gprs += ["R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15"]
        names = gprs + ["RIP", "EFLAGS", "GS", "FS", "ES", "DS", "CS", "SS", "DR0", "DR1", "DR2", "DR3", "DR6", "DR7", "MXCSR"]
        self.ngpr = len(gprs)
        layout = self.layout
        nsse = layout["nsse"]
        p = "Q" if self.x64 else "I"
        self.size = layout["words"] * self.ptr
        self.gpr_format = struct.Struct(f"<{self.ngpr + 2}{p}")
        self.dr_format = struct.Struct(f"<6{p}")
        self.words_format = struct.Struct(f"<{layout['words']}{p}")
        self.word_format = struct.Struct("<" + p)
        # Words derived from EFLAGS (the FLAGS struct) are compared with the general registers
        flags = layout["flags"]
        self.flag_words = list(range(flags // self.ptr, (flags + 8) // self.ptr + 1))
        self.fast_words = list(range(self.ngpr + 2)) + self.flag_words
        self.flags_cache: dict = {}
        self.mxcsr_cache: dict = {}

        # The register image (REGDUMP up to lastError.code), read by one uc_reg_read_batch: the
        # scalar registers into 64-bit slots, the vector registers straight into the image
        self.state = ctypes.create_string_buffer(self.size)
        self.scalars = (ctypes.c_uint64 * len(names))()
        ids = [getattr(x86, "UC_X86_REG_" + name) for name in names]
        pointers = [ctypes.addressof(self.scalars) + 8 * i for i in range(len(names))]
        sizes = [8] * len(names)
        base = ctypes.addressof(self.state)
        ymm_ids = [getattr(x86, f"UC_X86_REG_YMM{i}", None) for i in range(nsse)]
        xmm_ids = [getattr(x86, f"UC_X86_REG_XMM{i}") for i in range(nsse)]
        try:
            if None in ymm_ids:
                raise ValueError("no YMM registers")
            self.uc.reg_read(ymm_ids[0])
            self.sse = "ymm"
        except (UcError, ValueError):
            self.sse = "xmm"
        for i in range(nsse):
            ids.append(xmm_ids[i])
            pointers.append(base + layout["xmm"] + 16 * i)
            sizes.append(16)
            if self.sse == "ymm":
                ids.append(ymm_ids[i])
                sizes.append(32)
            else:  # the low half of the YMM register
                ids.append(xmm_ids[i])
                sizes.append(16)
            pointers.append(base + layout["ymm"] + 32 * i)
        self.reg_count = len(ids)
        self.reg_ids = (ctypes.c_int * len(ids))(*ids)
        self.reg_pointers = (ctypes.c_void_p * len(ids))(*pointers)
        self.lib = _unicorn_library()
        self.handle = getattr(self.uc, "_uch", None)
        if self.lib is None or self.handle is None or not hasattr(self.lib, "uc_reg_read_batch"):
            self.lib = None
        self.slow_ids = list(zip(ids, pointers, sizes))

        self.file = open(path, "wb")
        header = json.dumps({
            "ver": 1,
            "arch": "x64" if self.x64 else "x86",
            "hashAlgorithm": "murmurhash",
            "hash": f"0x{hash_value:X}",
            "compression": "",
            "path": module_path,
            "emulator": "dumpulator",
        }, separators=(",", ":")).encode()
        self.file.write(b"TRAC" + struct.pack("<I", len(header)) + header)
        self.buffer = bytearray()

        self.hooks = [
            self.uc.hook_add(UC_HOOK_CODE, self._on_code),
            self.uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self._on_memory),
        ]

    # -- registers
    def _read_batch(self):
        if self.lib is not None:
            status = self.lib.uc_reg_read_batch(self.handle, self.reg_ids, self.reg_pointers, self.reg_count)
            if status != 0:
                raise self._UcError(status)
            return
        # without the unicorn library's handle: one register at a time
        for reg, pointer, size in self.slow_ids:
            value = self.uc.reg_read(reg)
            if isinstance(value, tuple):
                value = 0
            ctypes.memmove(pointer, (value & ((1 << (8 * size)) - 1)).to_bytes(size, "little"), size)

    def _registers(self) -> tuple:
        self._read_batch()
        layout = self.layout
        state = self.state
        values = self.scalars[:]
        n = self.ngpr
        if self.x64:
            self.gpr_format.pack_into(state, 0, *values[:n + 2])
            self.dr_format.pack_into(state, layout["dr"], *values[n + 8:n + 14])
        else:
            self.gpr_format.pack_into(state, 0, *[v & 0xFFFFFFFF for v in values[:n + 2]])
            self.dr_format.pack_into(state, layout["dr"], *[v & 0xFFFFFFFF for v in values[n + 8:n + 14]])
        struct.pack_into("<6H", state, layout["segs"], *[v & 0xFFFF for v in values[n + 2:n + 8]])
        eflags = values[n + 1] & 0xFFF
        flags = self.flags_cache.get(eflags)
        if flags is None:
            flags = self.flags_cache[eflags] = bytes((eflags >> bit) & 1 for bit in _EFLAGS_BITS)
        offset = layout["flags"]
        state[offset:offset + 9] = flags
        mxcsr = values[n + 14] & 0xFFFFFFFF
        fields = self.mxcsr_cache.get(mxcsr)
        if fields is None:
            fields = self.mxcsr_cache[mxcsr] = bytes((mxcsr >> bit) & 1 for bit in _MXCSR_BITS) + struct.pack("<H", (mxcsr >> 13) & 3)
        offset = layout["mxcsr_fields"]
        state[offset:offset + 16] = fields
        struct.pack_into("<I", state, layout["mxcsr"], mxcsr)
        return self.words_format.unpack_from(state)

    def _read_word(self, address: int):
        """The pointer-sized word at address (zero-padded past the end of readable memory), None
        when its first byte cannot be read."""
        try:
            return int.from_bytes(bytes(self.uc.mem_read(address, self.ptr)), "little")
        except self._UcError:
            pass
        data = bytearray()
        for i in range(self.ptr):
            try:
                data += self.uc.mem_read(address + i, 1)
            except self._UcError:
                try:
                    data += self.dp.read(address + i, 1)  # a page dumpulator has not committed yet
                except Exception:
                    break
        if not data:
            return None
        return int.from_bytes(bytes(data), "little")

    # -- hooks
    def _on_code(self, uc, address, size, _user_data):
        if self.closed or (self.limit and self.count >= self.limit):
            return
        thread = self.dp.thread_id
        registers = None
        pending = self.pending.get(thread)
        if pending is not None:
            registers = self._registers()
            if address == pending[0] and registers == pending[2]:
                # The same instruction again without having executed: dumpulator restarts the
                # instruction that raised an exception to find its exact state
                pending[3] = []
                return
            self._write(pending, registers, thread)
            del self.pending[thread]
        if address >= self.user_limit:
            return
        if registers is None:
            registers = self._registers()
        try:
            opcode = bytes(uc.mem_read(address, min(size, 15)))
        except self._UcError:
            return
        self.pending[thread] = [address, opcode, registers, []]

    def _on_memory(self, uc, access, address, size, value, _user_data):
        pending = self.pending.get(self.dp.thread_id)
        if pending is None:
            return
        accesses = pending[3]
        start = address - (address % self.ptr) if size > self.ptr else address
        for word in range(start, address + size, self.ptr):
            if len(accesses) >= MAX_MEMORY_ACCESSES:
                return
            word &= self.mask
            if any(entry[0] == word for entry in accesses):
                continue
            value = self._read_word(word)
            if value is not None:  # not an access that faults (the instruction does not execute)
                accesses.append([word, value])

    # -- blocks
    def _write(self, block, after: tuple, thread: int):
        address, opcode, registers, accesses = block
        full = self.written is None or self.count % FULL_DUMP_INTERVAL == 0
        written = self.written
        if full:
            changed = range(len(registers))
        else:
            # the general registers and the flags one by one, the rest (vector, debug, segment
            # registers) only when it differs as a whole
            changed = [i for i in self.fast_words if registers[i] != written[i] or registers[i] != after[i]]
            first, last = self.ngpr + 2, self.flag_words[0]
            after_flags = self.flag_words[-1] + 1
            if (registers[first:last] != written[first:last] or registers[first:last] != after[first:last]
                    or registers[after_flags:] != written[after_flags:] or registers[after_flags:] != after[after_flags:]):
                changed = sorted(set(changed) | {i for i in range(len(registers))
                                                 if registers[i] != written[i] or registers[i] != after[i]})
        write_thread = full or thread != self.written_thread
        out = self.buffer
        out += bytes((0, len(changed), len(accesses), (0x80 if write_thread else 0) | len(opcode)))
        if write_thread:
            out += struct.pack("<I", thread)
        out += opcode
        last = -1
        for i in changed:
            out.append(i - last - 1)
            last = i
        pack = self.word_format.pack
        for i in changed:
            out += pack(registers[i])
        news = []
        for word, old in accesses:
            new = self._read_word(word)
            news.append((word, old, old if new is None else new))
        out += bytes(1 if old == new else 0 for _, old, new in news)
        for word, _, _ in news:
            out += pack(word)
        for _, old, _ in news:
            out += pack(old)
        for _, old, new in news:
            if old != new:
                out += pack(new)
        self.written = registers
        self.written_thread = thread
        self.count += 1
        if len(out) >= 1 << 20:
            self.file.write(out)
            out.clear()

    def close(self) -> int:
        """Write the last instruction (its state after: the current registers) and close the file.
        Returns the number of instructions recorded."""
        if self.closed:
            return self.count
        # the last instruction of each thread: its state after is the current one for the running
        # thread; the other threads stopped in a system call, their registers did not change since
        for thread, pending in list(self.pending.items()):
            if self.limit and self.count >= self.limit:
                break
            after = self._registers() if thread == self.dp.thread_id else pending[2]
            self._write(pending, after, thread)
        self.pending = {}
        self.closed = True
        for hook in self.hooks:
            try:
                self.uc.hook_del(hook)
            except Exception:
                pass
        self.file.write(self.buffer)
        self.buffer.clear()
        self.file.close()
        return self.count


# ------------------------------------------------------------------------------ helpers --

def parse_int(text: str) -> int:
    text = text.strip()
    return int(text, 0) if not text.lower().startswith("0x") else int(text, 16)


def _find_module(dp, module_name):
    module = dp.modules.find(module_name)
    if module is None:
        for extension in (".dll", ".exe", ".sys"):
            module = dp.modules.find(module_name + extension)
            if module is not None:
                break
    return module


def resolve_address(dp, text: str) -> int:
    """0x..., decimal, module+0xRVA (relative to the module's load base, ASLR-independent), or
    module!export / module:export / module.export (module name with or without its extension)."""
    try:
        return parse_int(text)
    except ValueError:
        pass
    if "+" in text:   # module+0xRVA (e.g. target.exe+0x24B5380)
        module_name, _, offset_text = text.partition("+")
        try:
            offset = parse_int(offset_text)
        except ValueError:
            offset = None
        if offset is not None:
            module = _find_module(dp, module_name.strip())
            if module is not None:
                return module.base + offset
    for separator in ("!", ":", "."):
        if separator not in text:
            continue
        module_name, export = text.rsplit(separator, 1)
        module = dp.modules.find(module_name)
        if module is None:
            for extension in (".dll", ".exe", ".sys"):
                module = dp.modules.find(module_name + extension)
                if module is not None:
                    break
        if module is None:
            continue
        found = module.find_export(int(export, 0) if export.isdigit() else export)
        if found is not None:
            if getattr(found, "forward", None):  # kernel32!X forwarded to another DLL
                found = dp.modules.resolve_export(*found.forward)
            return found.address
    raise SystemExit(f"fathom_emu: cannot resolve \"{text}\" (an address, or module!export)")


def build_arguments(dp, texts: list[str]):
    """The integer values of call arguments, and the buffers allocated for them."""
    values, buffers = [], []
    for index, text in enumerate(texts):
        kind, _, rest = text.partition(":")
        kind = kind.lower()
        if kind in ("str", "wstr", "buf", "bytes") and _:
            if kind == "str":
                data = rest.encode("mbcs" if os.name == "nt" else "latin-1", "replace") + b"\0"
            elif kind == "wstr":
                data = rest.encode("utf-16-le") + b"\0\0"
            elif kind == "buf":
                data = bytes(parse_int(rest))
            else:
                data = bytes.fromhex(rest)
            address = dp.allocate(max(len(data), 1))
            dp.write(address, data)
            values.append(address)
            buffers.append(dict(index=index, kind=kind, address=address, size=len(data), before=data))
        else:
            values.append(parse_int(text) & dp.addr_mask)
    return values, buffers


def describe_buffer(dp, buffer: dict) -> dict:
    data = bytes(dp.read(buffer["address"], buffer["size"]))
    text = data.decode("utf-16-le", "replace") if buffer["kind"] == "wstr" else data.decode("latin-1")
    end = text.find("\0")
    return dict(index=buffer["index"], kind=buffer["kind"], address=f"0x{buffer['address']:X}", size=buffer["size"],
                changed=data != buffer["before"], hex=data.hex(), text=text if end < 0 else text[:end])


def _inject_target(dp, spec: str) -> tuple:
    """Parse FILE@ADDR. ADDR = a bare integer -> RVA from the main module base; otherwise resolved
    (module+0xRVA / module!export / 0xVA). Returns (path, address)."""
    path, sep, addr_text = spec.rpartition("@")
    if not sep:
        raise SystemExit(f"fathom_emu: --inject wants FILE@ADDR, got {spec!r}")
    addr_text = addr_text.strip()
    try:
        rva = parse_int(addr_text)
        main = dp.modules.find(dp.modules.main)
        if main is None:
            raise SystemExit("fathom_emu: --inject with a bare RVA needs a main module")
        address = main.base + rva
    except ValueError:
        address = resolve_address(dp, addr_text)
    return path, address


def apply_injections(dp, images, injections):
    """--image: hydrate whole modules from disk (force) and reprotect sections. --inject: write a blob
    at an address as RW then restore it to RX. Both run after the dump is loaded, so every action
    (call/run/fuzz/solve/script) sees the recovered bytes."""
    for pe_path in images or []:
        dp.load_from_image(pe_path, force=True, protect="pe")
        print(f"image: overwrote {os.path.basename(pe_path)} pages from disk (force, sections reprotected)")
    for spec in injections or []:
        path, address = _inject_target(dp, spec)
        with open(path, "rb") as f:
            data = f.read()
        # protect the whole pages the blob spans (memory.protect wants a page-aligned size), write,
        # then restore them to RX so recovered .text is present AND executable.
        page = address & ~0xFFF
        span = ((address + len(data) + 0xFFF) & ~0xFFF) - page
        dp.protect(page, span, "rw")
        dp.write(address, data)
        dp.protect(page, span, "rx")
        print(f"inject: wrote {len(data)} bytes of {os.path.basename(path)} at 0x{address:X} (pages 0x{page:X}+0x{span:X} now RX)")


def trace_path(path: str, x64: bool) -> str:
    root, extension = os.path.splitext(path)
    wanted = ".trace64" if x64 else ".trace32"
    if extension.lower() in (".trace64", ".trace32", ""):
        return root + wanted
    return path


class Session:
    """The dump loaded in dumpulator, with the options common to the actions."""

    def __init__(self, args):
        dumpulator = _load_dumpulator()
        self.args = args
        self.result: dict = dict(ok=False, dump=os.path.abspath(args.dump))
        started = time.perf_counter()
        thread_id = parse_int(args.thread) if args.thread else None
        self.dp = dumpulator.Dumpulator(args.dump, quiet=True, thread_id=thread_id, trace=bool(args.text_trace))
        self.dp._quiet = not args.syscalls  # the system calls and exceptions in the output, not the memory map
        self.dp.strict = bool(getattr(args, "strict", False))
        configure(self.dp, cpus=getattr(args, "cpus", None), seed=getattr(args, "seed", None),
                  network=getattr(args, "network", None), http_body=getattr(args, "http_body", None),
                  child_limit=getattr(args, "child_limit", None), screenshots=getattr(args, "screenshots", None))
        self.files_out = getattr(args, "files_out", None)
        apply_injections(self.dp, getattr(args, "image", None), getattr(args, "inject", None))
        self.result.update(arch="x64" if self.dp._x64 else "x86", thread=self.dp.thread_id,
                           load_seconds=round(time.perf_counter() - started, 3))
        self.writer = None
        if args.trace:
            path = trace_path(args.trace, self.dp._x64)
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
            self.writer = TraceWriter(self.dp, path, hash_value=parse_int(args.hash) if args.hash else 0,
                                      module_path=args.module_path or self._main_module_path(), limit=args.trace_limit)
            self.result["trace"] = os.path.abspath(path)

    def _main_module_path(self) -> str:
        module = self.dp.modules.find(self.dp.modules.main) if hasattr(self.dp.modules, "main") else None
        return module.path if module is not None else ""

    def finish(self, started: float):
        dp = self.dp
        close_traces = getattr(dp, "close_block_traces", None)
        if close_traces is not None:
            close_traces()   # flush the files opened by dp.trace_blocks()
        if self.writer is not None:
            self.result["instructions"] = self.writer.close()
        self.result.update(cip=f"0x{dp.regs.cip:X}", exit_code=dp.exit_code,
                           emulation_seconds=round(time.perf_counter() - started, 3))
        if dp.trace:
            dp.trace.close()
            self.result["text_trace"] = os.path.abspath(dp.trace.name)
        scheduler = getattr(dp, "scheduler", None)
        if scheduler is not None:
            self.result["threads"] = [dict(tid=t.tid, state=t.state, exit_code=t.exit_code)
                                      for t in scheduler.threads.values() if t.state != "frozen"]
            if scheduler.stop_reason:
                self.result["stop_reason"] = scheduler.stop_reason
        missing = getattr(dp, "_fathom_unimplemented", None)
        if missing:
            self.result["not_implemented"] = dict(missing)
        report = dp.missing_report() if hasattr(dp, "missing_report") else []
        if report:
            # the same, structured: category, call site, first arguments (the `missing` action prints it)
            self.result["missing"] = report
        console = getattr(dp, "_fathom_console", None)
        if console:
            self.result["console"] = "".join(console)
        self.result.update(world(dp, self.files_out))


def configure(dp, cpus=None, seed=None, network=None, http_body=None, child_limit=None, screenshots=None):
    """The options of the emulated machine: processors, interleaving seed, network, child processes,
    images of the windows."""
    import random
    scheduler = dp.scheduler
    if cpus:
        scheduler.cpus = max(1, int(cpus))
    if seed is not None:
        scheduler.rng = random.Random(int(seed))
        if getattr(dp, "world", None) is not None:
            dp.world.rng = random.Random(int(seed) + 1)
    net = getattr(dp, "network", None)
    if net is not None:
        if network:
            net.mode = network
        if http_body:
            with open(http_body, "rb") as f:
                net.body = f.read()
    processes = getattr(dp, "processes", None)
    if processes is not None and child_limit:
        processes.instruction_limit = int(child_limit)
    gui = getattr(dp, "gui", None)
    if gui is not None and screenshots:
        gui.drawing.directory = os.path.abspath(screenshots)


def world(dp, files_out=None) -> dict:
    """What the program did outside of its process: network, windows, child processes, registry,
    files, shared objects, COM / RPC / services."""
    result = {}
    net = getattr(dp, "network", None)
    if net is not None and net.events:
        result["network"] = list(net.events)
    shared_world = getattr(dp, "world", None)
    everyone = [dp] + [c.dp for c in (shared_world.children if shared_world is not None else []) if c.dp is not None]
    shots = []
    for process in everyone:
        gui = getattr(process, "gui", None)
        if gui is not None and gui.drawing.directory:
            try:
                shots += gui.save_screenshots()
            except Exception as e:
                print(f"images of the windows: {type(e).__name__}: {e}")
    gui = getattr(dp, "gui", None)
    if gui is not None and gui.events:
        result["gui"] = list(gui.events)
    if shots:
        result["screenshots"] = sorted(set(shots))
    processes = getattr(dp, "processes", None)
    if processes is not None and processes.children:
        result["processes"] = [child.summary() for child in processes.children]
    com = getattr(dp, "com", None)
    if com is not None and com.events:
        result["com"] = list(com.events)
    holder = shared_world if shared_world is not None else dp
    registry = getattr(holder, "registry", None)
    if registry is not None and registry.events:
        result["registry"] = list(registry.events)
    filesystem = getattr(holder, "filesystem", None)
    if filesystem is not None:
        changes = [e for e in filesystem.events if e["kind"] != "write"]
        written = filesystem.written_files()
        if changes or written:
            result["files"] = changes + [dict(kind="written", path=s.path, size=len(s.data)) for s in written]
        if files_out and written:
            os.makedirs(files_out, exist_ok=True)
            saved = []
            for state in written:
                name = state.path.replace(":", "").replace("\\", "_").replace("\\", "_").strip("_")
                target = os.path.join(files_out, name)
                with open(target, "wb") as f:
                    f.write(bytes(state.data))
                saved.append(target)
            result["files_saved"] = saved
    shared = getattr(holder, "shared", None)
    if shared is not None and shared.events:
        result["shared_objects"] = list(shared.events)
    return result


def _emulate(session: Session, function):
    """Run function() (the emulation); an exception stops it, but the trace is still closed and
    the result written. Returns (value of function or None, error message or None)."""
    started = time.perf_counter()
    value, error = None, None
    try:
        value = function()
    except NotImplementedError as e:
        import traceback
        frames = traceback.extract_tb(e.__traceback__)
        where = frames[-1] if frames else None
        if where is not None and where.name.startswith(("Zw", "Nt")):
            error = f"stopped by a system call dumpulator does not implement: {where.name} (see --syscalls)"
        else:
            traceback.print_exc()
            error = f"stopped: not implemented in the emulator ({e or 'see above'})"
    except Exception as e:  # an error of the emulated code or of the emulator
        import traceback
        traceback.print_exc()
        error = f"{type(e).__name__}: {e}"
    session.finish(started)
    if error:
        session.result["error"] = error
        print(f"the emulation {error}" if error.startswith("stopped") else f"the emulation failed: {error}")
    return value, error


def _print_result(result: dict):
    if result.get("return") is not None:
        print(f"return value: {result['return']}")
    for buffer in result.get("buffers", []):
        state = "changed" if buffer["changed"] else "unchanged"
        print(f"argument {buffer['index'] + 1} ({buffer['kind']} at {buffer['address']}, {buffer['size']} bytes, {state}): {buffer['text']!r}")
        if buffer["kind"] in ("buf", "bytes"):
            print(f"  hex: {buffer['hex'][:512]}{'...' if len(buffer['hex']) > 512 else ''}")
    threads = result.get("threads", [])
    if len(threads) > 1:
        print(f"threads: " + ", ".join(f"{t['tid']} {t['state']}" + (f" ({t['exit_code']:#x})" if t['exit_code'] is not None else "")
                                      for t in threads))
    missing = result.get("not_implemented")
    if missing:
        print("not in the emulator (failed in the program): " + ", ".join(f"{name} x{count}" for name, count in missing.items()))
    if result.get("stop_reason"):
        print(f"stopped: {result['stop_reason']}")
    network = result.get("network", [])
    if network:
        hosts = sorted({str(e.get("host") or e.get("url") or e.get("name")) for e in network
                        if e["kind"] in ("connect", "http_request", "dns")})
        print(f"network: {len(network)} operations" + (f" ({', '.join(hosts[:8])}{', ...' if len(hosts) > 8 else ''})" if hosts else ""))
    gui = result.get("gui", [])
    if gui:
        print(f"windows: {len(gui)} operations")
    for path in result.get("screenshots", []):
        print(f"image of a window: {path}")
    if result.get("registry"):
        changes = result["registry"]
        print(f"registry: {len(changes)} changes (in the emulator): " + ", ".join(
            sorted({e["key"].split("\\")[-1] for e in changes})[:6]))
    if result.get("files"):
        print(f"files: {len(result['files'])} changes (in the emulator)" + (
            f", saved in {os.path.dirname(result['files_saved'][0])}" if result.get("files_saved") else ""))
    if result.get("shared_objects"):
        print(f"objects shared between processes: {len(result['shared_objects'])}")
    for event in result.get("com", []):
        if event["kind"] in ("com_create", "com_out_of_process", "rpc_call", "create_service", "start_service"):
            detail = {k: v for k, v in event.items() if k not in ("kind",)}
            print(f"{event['kind']}: " + ", ".join(f"{k}={v}" for k, v in detail.items()))
    for child in result.get("processes", []):
        state = f"exit code {child['exit_code']:#x}" if child.get("exit_code") is not None else child["state"]
        print(f"child process {child['pid']}: {child['command_line']} ({state})" + (f", {child['note']}" if child.get("note") else ""))
    if result.get("exit_code") is not None:
        print(f"the process exited with code {result['exit_code']:#x}")
    if "trace" in result:
        print(f"trace: {result['trace']} ({result.get('instructions', 0)} instructions)")
    print(f"emulation: {result.get('emulation_seconds', 0)} s (dump loaded in {result.get('load_seconds', 0)} s), cip = {result.get('cip')}")


# ------------------------------------------------------------------------------ actions --

def action_info(args) -> dict:
    dumpulator = _load_dumpulator()
    dp = dumpulator.Dumpulator(args.dump, quiet=True)
    minidump = dp._minidump
    print(f"dump: {os.path.abspath(args.dump)}")
    print(f"architecture: {'x64' if dp._x64 else 'x86 (WoW64)'}, process {dp.process_id}, emulated thread {dp.thread_id}")
    print(f"registers: cip = 0x{dp.regs.cip:X}, csp = 0x{dp.regs.csp:X}")
    print("threads:")
    for thread in minidump.threads.threads:
        context = thread.ContextObject
        ip = getattr(context, "Rip", None)
        if ip is None:
            ip = getattr(context, "Eip", 0)
        marker = "*" if thread.ThreadId == dp.thread_id else " "
        print(f" {marker} {thread.ThreadId:6}  ip 0x{ip:X}")
    print("modules:")
    modules = sorted(dp.modules, key=lambda m: m.base)
    for module in modules:
        print(f"   0x{module.base:016X}  0x{module.size:08X}  {module.path}")
    return dict(ok=True, dump=os.path.abspath(args.dump), arch="x64" if dp._x64 else "x86", thread=dp.thread_id,
                cip=f"0x{dp.regs.cip:X}", modules=len(modules), threads=len(minidump.threads.threads))


def action_call(args) -> dict:
    session = Session(args)
    dp = session.dp
    address = resolve_address(dp, args.address)
    values, buffers = build_arguments(dp, args.arguments)
    print(f"call 0x{address:X}({', '.join(hex(v) for v in values)}) in thread {dp.thread_id}")
    value, error = _emulate(session, lambda: dp.call(address, values, count=args.count))
    result = session.result
    result.update(ok=error is None and dp.kill_exception is None, address=f"0x{address:X}",
                  arguments=[f"0x{v:X}" for v in values], buffers=[describe_buffer(dp, b) for b in buffers])
    if value is None:
        value = dp.regs.cax
    result["return"] = f"0x{value & dp.addr_mask:X}"
    returned = (dp.regs.cip & dp.addr_mask) == 0x5000  # USER_CAVE: the return address pushed by call()
    result["returned"] = returned
    if not returned and dp.exit_code is None:
        print(f"the function did not return (stopped at 0x{dp.regs.cip:X}{', instruction limit' if args.count else ''})")
    _print_result(result)
    return result


def action_run(args) -> dict:
    session = Session(args)
    dp = session.dp
    begin = resolve_address(dp, args.begin) if args.begin else dp.regs.cip
    end = resolve_address(dp, args.end) if args.end else 0xFFFFFFFFFFFFFFFF
    print(f"run from 0x{begin:X} in thread {dp.thread_id}" + (f" to 0x{end:X}" if args.end else "")
          + (f", {args.count} instructions at most" if args.count else ""))
    def run():
        dp.start(begin, end=end, count=args.count)
        world = getattr(dp, "world", None)
        if world is not None and dp.exit_code is not None and world.children:
            # the program exited: its child processes go on until they end too
            world.finish()
    _, error = _emulate(session, run)
    result = session.result
    result.update(ok=error is None and dp.kill_exception is None, begin=f"0x{begin:X}")
    if args.end:
        result["reached_end"] = (dp.regs.cip & dp.addr_mask) == (end & dp.addr_mask)
    _print_result(result)
    return result


def print_missing_report(report: list):
    """The inventory of dp.missing_report() for a human: one line per missing call, most hits first."""
    if not report:
        print("missing: nothing the emulator lacks was asked for")
        return
    categories = {}
    for entry in report:
        categories[entry["category"]] = categories.get(entry["category"], 0) + 1
    print(f"missing: {len(report)} system calls / APIs the emulator lacks, "
          f"{sum(e['count'] for e in report)} hits (" + ", ".join(f"{k} {v}" for k, v in sorted(categories.items())) + ")")
    print(f"  {'hits':>6}  {'category':<13}  {'name':<44}  {'seq':<13}  {'call site (return address)':<34}  args (first hit)")
    for e in report:
        seq = f"{e['first_seq']}..{e['last_seq']}" if e["first_seq"] is not None else "-"
        site = e["site"] or "-"
        if len(e["sites"]) > 1:
            site += f" (+{len(e['sites']) - 1})"
        name = e["name"] + (f" [{e['number']}]" if e.get("number") else "")
        print(f"  {e['count']:>6}  {e['category']:<13}  {name:<44}  {seq:<13}  {site:<34}  {', '.join(e['args']) or '-'}")


def action_missing(args) -> dict:
    """The dumped thread run on (or a script), then the inventory of what it asked for and the emulator
    lacks: printed, and written as JSON with --json."""
    if args.script:
        args.script_args = []
        result = action_script(args)
    else:
        result = action_run(args)
    report = result.get("missing") or []
    print_missing_report(report)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(dict(dump=result.get("dump"), arch=result.get("arch"), entries=len(report),
                           hits=sum(e["count"] for e in report), missing=report), f, indent=1)
        print(f"missing: JSON written to {os.path.abspath(args.json)}")
        result["missing_json"] = os.path.abspath(args.json)
    return result


def action_script(args) -> dict:
    session = Session(args)
    dp = session.dp
    import dumpulator
    from dumpulator import native
    script = os.path.abspath(args.script)
    namespace = {"__name__": "__main__", "__file__": script, "dp": dp, "args": args.script_args,
                 "Dumpulator": dumpulator.Dumpulator, "syscall": dumpulator.syscall, "native": native,
                 "result": session.result}
    with open(script, encoding="utf-8") as f:
        code = compile(f.read(), script, "exec")
    sys.path.insert(0, os.path.dirname(script))
    _, error = _emulate(session, lambda: exec(code, namespace))
    value = session.result.get("return")
    if isinstance(value, int):  # result["return"] = value: $result in Fathom
        session.result["return"] = f"0x{value & dp.addr_mask:X}"
    session.result["ok"] = error is None
    if "trace" in session.result:
        print(f"trace: {session.result['trace']} ({session.result.get('instructions', 0)} instructions)")
    return session.result


def action_setup(args) -> dict:
    import subprocess
    command = [sys.executable, "-m", "pip", "install", "-r", REQUIREMENTS]
    if not args.system and sys.prefix == sys.base_prefix:  # not in a virtual environment
        command.insert(4, "--user")
    print(" ".join(f'"{c}"' if " " in c else c for c in command))
    code = subprocess.call(command)
    missing = _missing_requirements() if code == 0 else []
    if code == 0 and not missing:
        print("the emulator is ready")
    return dict(ok=code == 0 and not missing, exit_code=code)


# ------------------------------------------------------------------------ resident worker --
# `serve` loads the dump once and runs jobs from a Windows named pipe, so a batch of probes over a
# self-decrypting image does not repay the load every time and the state (decrypted pages, clock,
# snapshots) survives between calls. `job` is the client. Transport: 4-byte LE length + JSON.

if sys.platform == "win32":
    import ctypes.wintypes as _wt

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _INVALID_HANDLE = ctypes.c_void_p(-1).value
    _PIPE_ACCESS_DUPLEX = 0x3
    _PIPE_TYPE_BYTE = 0x0
    _PIPE_WAIT = 0x0
    _PIPE_UNLIMITED_INSTANCES = 255
    _GENERIC_READ = 0x80000000
    _GENERIC_WRITE = 0x40000000
    _OPEN_EXISTING = 3
    _ERROR_PIPE_CONNECTED = 535
    _ERROR_MORE_DATA = 234

    _k32.CreateNamedPipeW.restype = _wt.HANDLE
    _k32.CreateNamedPipeW.argtypes = [_wt.LPCWSTR, _wt.DWORD, _wt.DWORD, _wt.DWORD, _wt.DWORD,
                                      _wt.DWORD, _wt.DWORD, ctypes.c_void_p]
    _k32.ConnectNamedPipe.restype = _wt.BOOL
    _k32.ConnectNamedPipe.argtypes = [_wt.HANDLE, ctypes.c_void_p]
    _k32.DisconnectNamedPipe.restype = _wt.BOOL
    _k32.DisconnectNamedPipe.argtypes = [_wt.HANDLE]
    _k32.CreateFileW.restype = _wt.HANDLE
    _k32.CreateFileW.argtypes = [_wt.LPCWSTR, _wt.DWORD, _wt.DWORD, ctypes.c_void_p, _wt.DWORD,
                                 _wt.DWORD, _wt.HANDLE]
    _k32.WaitNamedPipeW.restype = _wt.BOOL
    _k32.WaitNamedPipeW.argtypes = [_wt.LPCWSTR, _wt.DWORD]
    _k32.ReadFile.restype = _wt.BOOL
    _k32.ReadFile.argtypes = [_wt.HANDLE, ctypes.c_void_p, _wt.DWORD, ctypes.POINTER(_wt.DWORD),
                              ctypes.c_void_p]
    _k32.WriteFile.restype = _wt.BOOL
    _k32.WriteFile.argtypes = [_wt.HANDLE, ctypes.c_void_p, _wt.DWORD, ctypes.POINTER(_wt.DWORD),
                               ctypes.c_void_p]
    _k32.FlushFileBuffers.restype = _wt.BOOL
    _k32.FlushFileBuffers.argtypes = [_wt.HANDLE]
    _k32.CloseHandle.restype = _wt.BOOL
    _k32.CloseHandle.argtypes = [_wt.HANDLE]


def _pipe_write(handle, data: bytes):
    written = _wt.DWORD(0)
    view = memoryview(data)
    offset = 0
    while offset < len(view):
        chunk = bytes(view[offset:offset + 0x10000])
        if not _k32.WriteFile(handle, chunk, len(chunk), ctypes.byref(written), None):
            raise OSError(f"WriteFile failed: {ctypes.get_last_error()}")
        offset += written.value or len(chunk)


def _pipe_read(handle, n: int) -> bytes:
    buf = bytearray()
    chunk = (ctypes.c_char * 0x10000)()
    read = _wt.DWORD(0)
    while len(buf) < n:
        want = min(0x10000, n - len(buf))
        if not _k32.ReadFile(handle, chunk, want, ctypes.byref(read), None):
            err = ctypes.get_last_error()
            if err == _ERROR_MORE_DATA:
                buf += bytes(chunk[:read.value])
                continue
            raise OSError(f"ReadFile failed: {err}")
        if read.value == 0:
            raise EOFError("pipe closed")
        buf += bytes(chunk[:read.value])
    return bytes(buf)


def _send_msg(handle, obj: dict):
    data = json.dumps(obj, default=str).encode("utf-8")
    _pipe_write(handle, struct.pack("<I", len(data)))
    _pipe_write(handle, data)


def _recv_msg(handle) -> dict:
    (length,) = struct.unpack("<I", _pipe_read(handle, 4))
    return json.loads(_pipe_read(handle, length).decode("utf-8"))


def _exec_in_namespace(session, src: str, path, script_args, cancel_token=None):
    """Run a job's source in the persistent dp namespace, capturing stdout. Never raises: an error of
    the script goes in the result. Returns (result dict, captured stdout). A cancel_token (an object
    with a .cancelled attribute) is exposed to the script as `cancel` and `is_cancelled()` so a long
    campaign can bail out cooperatively when `job --cancel` is sent."""
    import io, traceback as _tb
    import dumpulator
    from dumpulator import native
    dp = session.dp
    result: dict = {"ok": False}
    session.result = result
    buf = io.StringIO()
    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout = sys.stderr = buf
    namespace = {"__name__": "__main__", "__file__": path or "<job>", "dp": dp,
                 "args": list(script_args), "Dumpulator": dumpulator.Dumpulator,
                 "syscall": dumpulator.syscall, "native": native, "result": result,
                 "cancel": cancel_token,
                 "is_cancelled": (lambda: bool(cancel_token and cancel_token.cancelled))}
    error = None
    started = time.perf_counter()
    try:
        if path:
            folder = os.path.dirname(path)
            if folder and folder not in sys.path:
                sys.path.insert(0, folder)
        exec(compile(src, path or "<job>", "exec"), namespace)
    except SystemExit:
        pass
    except BaseException as e:  # keep the worker alive whatever the job does
        error = f"{type(e).__name__}: {e}"
        _tb.print_exc(file=buf)
    finally:
        sys.stdout, sys.stderr = old_out, old_err
    close_traces = getattr(dp, "close_block_traces", None)
    if close_traces is not None:
        close_traces()
    value = result.get("return")
    if isinstance(value, int):
        result["return"] = f"0x{value & dp.addr_mask:X}"
    result["ok"] = error is None
    if error:
        result["error"] = error
    result["seconds"] = round(time.perf_counter() - started, 3)
    return result, buf.getvalue()


class _CancelToken:
    __slots__ = ("cancelled",)
    def __init__(self):
        self.cancelled = False


def _spawn_detached_serve(args) -> dict:
    """Launch a copy of `serve` as a detached process that outlives this terminal, and return at once.
    The child runs the same serve (without --detach); a pidfile records its pid so you can find it."""
    import subprocess
    DETACHED_PROCESS = 0x00000008
    CREATE_NEW_PROCESS_GROUP = 0x00000200
    CREATE_NO_WINDOW = 0x08000000
    cmd = [sys.executable, os.path.abspath(__file__), "serve", os.path.abspath(args.dump),
           "--pipe", args.pipe]
    # carry the emulation options forward so the detached worker loads the dump the same way
    for flag, value in (("--thread", getattr(args, "thread", None)),
                        ("--network", getattr(args, "network", None)),
                        ("--http-body", getattr(args, "http_body", None)),
                        ("--child-limit", getattr(args, "child_limit", None)),
                        ("--cpus", getattr(args, "cpus", None)),
                        ("--seed", getattr(args, "seed", None))):
        if value is not None:
            cmd += [flag, str(value)]
    if getattr(args, "syscalls", False):
        cmd.append("--syscalls")
    if getattr(args, "strict", False):
        cmd.append("--strict")
    log = None
    if getattr(args, "log", None):
        log = open(os.path.abspath(args.log), "ab")
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL,
                            stdout=(log or subprocess.DEVNULL), stderr=(log or subprocess.DEVNULL),
                            creationflags=DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW,
                            close_fds=True)
    pidfile = os.path.abspath(args.pidfile) if getattr(args, "pidfile", None) else \
        os.path.abspath(args.dump) + ".serve.pid"
    with open(pidfile, "w", encoding="utf-8") as f:
        f.write(f"{proc.pid}\n{args.pipe}\n")
    print(f"detached serve worker started: pid {proc.pid}, pipe {args.pipe}")
    print(f"pidfile {pidfile}" + (f", log {os.path.abspath(args.log)}" if log else ""))
    print(f"use it:  fathom_emu.py job {args.pipe} <script.py>   /   --ping   /   --async   /   --shutdown")
    return dict(ok=True, detached=True, pid=proc.pid, pipe=args.pipe, pidfile=pidfile)


def action_serve(args) -> dict:
    if sys.platform != "win32":
        print("serve needs Windows named pipes", file=sys.stderr)
        return dict(ok=False, error="serve is Windows-only")
    if getattr(args, "detach", False):
        return _spawn_detached_serve(args)
    import threading
    pipe = args.pipe
    session = Session(args)
    dp = session.dp
    print(f"loaded {os.path.abspath(args.dump)} ({'x64' if dp._x64 else 'x86'}, thread "
          f"{dp.thread_id}) in {session.result.get('load_seconds')} s")
    print(f"serving {pipe}  --  fathom_emu.py job {pipe} <script.py> [args]  (Ctrl+C to stop)")
    sys.stdout.flush()

    jobs = 0
    async_jobs: dict = {}          # id -> {status, result, stdout, label, token}
    state = {"running": None}      # id of the job the background thread is running, or None
    lock = threading.Lock()

    def run_async(job_id, src, path, script_args, token):
        label = os.path.basename(path or "<job>")
        print(f"async job {job_id}: {label} {' '.join(map(str, script_args))}".rstrip())
        sys.stdout.flush()
        result, stdout = _exec_in_namespace(session, src, path, script_args, cancel_token=token)
        with lock:
            rec = async_jobs[job_id]
            rec["status"] = "cancelled" if token.cancelled and not result.get("ok") else \
                            ("done" if result.get("ok") else "error")
            rec["result"] = result
            rec["stdout"] = stdout
            state["running"] = None
        print(f"async job {job_id}: {rec['status']}")
        sys.stdout.flush()

    def snapshot_jobs(job_id=None):
        with lock:
            if job_id is not None:
                rec = async_jobs.get(job_id)
                if rec is None:
                    return {"ok": False, "error": f"no async job {job_id}"}
                return {"ok": True, "job": {k: rec[k] for k in ("status", "label", "result", "stdout")
                                            if k in rec}, "id": job_id}
            return {"ok": True, "jobs": {jid: {"status": r["status"], "label": r["label"]}
                                         for jid, r in async_jobs.items()},
                    "running": state["running"]}

    try:
        while True:
            handle = _k32.CreateNamedPipeW(pipe, _PIPE_ACCESS_DUPLEX, _PIPE_TYPE_BYTE | _PIPE_WAIT,
                                           _PIPE_UNLIMITED_INSTANCES, 0x10000, 0x10000, 0, None)
            if not handle or handle == _INVALID_HANDLE:
                return dict(ok=False, error=f"CreateNamedPipe failed: {ctypes.get_last_error()}")
            connected = _k32.ConnectNamedPipe(handle, None)
            if not connected and ctypes.get_last_error() != _ERROR_PIPE_CONNECTED:
                _k32.CloseHandle(handle)
                continue
            try:
                request = _recv_msg(handle)
                if request.get("shutdown"):
                    _send_msg(handle, {"ok": True, "stdout": "", "result": {"ok": True, "shutdown": True}})
                    _k32.FlushFileBuffers(handle)
                    break
                elif request.get("ping"):
                    with lock:
                        running = state["running"]
                    cip = "(job running)" if running is not None else f"0x{dp.regs.cip:X}"
                    _send_msg(handle, {"ok": True, "stdout": "", "result": {
                        "ok": True, "jobs": jobs, "arch": "x64" if dp._x64 else "x86",
                        "cip": cip, "thread": dp.thread_id, "running": running,
                        "async": list(async_jobs.keys())}})
                elif request.get("status"):
                    _send_msg(handle, {"ok": True, "stdout": "", "result": snapshot_jobs(request.get("job_id"))})
                elif request.get("cancel"):
                    jid = request.get("job_id")
                    with lock:
                        rec = async_jobs.get(jid)
                        if rec is not None and rec["status"] == "running":
                            rec["token"].cancelled = True
                            try:
                                dp.stop()          # nudge a running emulation to break out
                            except Exception:
                                pass
                            msg = {"ok": True, "cancelling": jid}
                        else:
                            msg = {"ok": rec is not None, "error": None if rec else f"no async job {jid}",
                                   "status": rec["status"] if rec else None}
                    _send_msg(handle, {"ok": msg["ok"], "stdout": "", "result": msg})
                elif request.get("submit_async"):
                    with lock:
                        if state["running"] is not None:
                            _send_msg(handle, {"ok": False, "stdout": "", "result": {
                                "ok": False, "error": f"a job is already running ({state['running']}); "
                                "one async job at a time (dumpulator state is shared)"}})
                        else:
                            jobs += 1
                            job_id = jobs
                            token = _CancelToken()
                            async_jobs[job_id] = {"status": "running", "result": None, "stdout": "",
                                                  "label": os.path.basename(request.get("path") or "<job>"),
                                                  "token": token}
                            state["running"] = job_id
                            t = threading.Thread(target=run_async, daemon=True, args=(
                                job_id, request.get("src", ""), request.get("path"),
                                request.get("args") or [], token))
                            t.start()
                            _send_msg(handle, {"ok": True, "stdout": "", "result": {
                                "ok": True, "job_id": job_id, "async": True}})
                else:
                    jobs += 1
                    label = os.path.basename(request.get("path") or "<job>")
                    extra = " ".join(str(a) for a in (request.get("args") or []))
                    print(f"job {jobs}: {label} {extra}".rstrip())
                    sys.stdout.flush()
                    result, stdout = _exec_in_namespace(session, request.get("src", ""),
                                                        request.get("path"), request.get("args") or [])
                    _send_msg(handle, {"ok": bool(result.get("ok")), "stdout": stdout, "result": result})
                _k32.FlushFileBuffers(handle)
            except Exception as e:
                print(f"  job transport error: {type(e).__name__}: {e}")
            finally:
                _k32.DisconnectNamedPipe(handle)
                _k32.CloseHandle(handle)
    except KeyboardInterrupt:
        print("\nstopped")
    print(f"worker done ({jobs} jobs)")
    return dict(ok=True, jobs=jobs)


def action_job(args) -> dict:
    if sys.platform != "win32":
        return dict(ok=False, error="job is Windows-only")
    pipe = args.pipe
    if getattr(args, "shutdown", False):
        request = {"shutdown": True}
    elif getattr(args, "ping", False):
        request = {"ping": True}
    elif getattr(args, "status", False):
        request = {"status": True, "job_id": getattr(args, "job_id", None)}
    elif getattr(args, "cancel", None) is not None:
        request = {"cancel": True, "job_id": args.cancel}
    else:
        if not args.script:
            return dict(ok=False, error="job needs a SCRIPT (or --ping / --status / --cancel ID / --shutdown)")
        path = os.path.abspath(args.script)
        with open(path, encoding="utf-8") as f:
            src = f.read()
        request = {"src": src, "path": path, "args": args.script_args}
        if getattr(args, "async_", False):
            request["submit_async"] = True
    deadline = time.time() + max(1.0, args.timeout)
    handle = None
    while True:
        handle = _k32.CreateFileW(pipe, _GENERIC_READ | _GENERIC_WRITE, 0, None, _OPEN_EXISTING, 0, None)
        if handle and handle != _INVALID_HANDLE:
            break
        err = ctypes.get_last_error()
        if time.time() > deadline:
            msg = f"cannot reach {pipe} (last error {err}); is `serve` running?"
            print(msg, file=sys.stderr)
            return dict(ok=False, error=msg)
        _k32.WaitNamedPipeW(pipe, 500)
    try:
        _send_msg(handle, request)
        response = _recv_msg(handle)
    finally:
        _k32.CloseHandle(handle)
    stdout = response.get("stdout", "")
    if stdout:
        sys.stdout.write(stdout if stdout.endswith("\n") else stdout + "\n")
    result = response.get("result") or {}
    if not isinstance(result, dict):
        result = {"ok": bool(response.get("ok")), "return": result}
    if result.get("error"):
        print(f"job error: {result['error']}")
    elif result.get("shutdown"):
        print("worker: shutdown acknowledged")
    elif request.get("ping"):
        print(f"worker: {result.get('jobs')} jobs, {result.get('arch')}, cip {result.get('cip')}, "
              f"thread {result.get('thread')}"
              + (f", running job {result.get('running')}" if result.get("running") else "")
              + (f", async {result.get('async')}" if result.get('async') else ""))
    elif request.get("submit_async"):
        print(f"async job submitted: id {result.get('job_id')}  "
              f"(fathom_emu.py job {pipe} --status --job-id {result.get('job_id')} to check,"
              f" --cancel {result.get('job_id')} to stop)")
    elif request.get("status"):
        if result.get("job") is not None:
            job = result["job"]
            print(f"job {result.get('id')}: {job.get('status')} ({job.get('label')})")
            ret = (job.get("result") or {}).get("return")
            if ret is not None:
                print(f"  return: {ret}")
        else:
            running = result.get("running")
            print(f"async jobs: " + (", ".join(f"{jid}={r['status']}" for jid, r in
                                                (result.get("jobs") or {}).items()) or "(none)")
                  + (f"  [running {running}]" if running else ""))
    elif request.get("cancel"):
        if result.get("cancelling"):
            print(f"cancelling job {result['cancelling']}")
        else:
            print(f"job not cancelled (status {result.get('status')})")
    elif result.get("return") is not None:
        print(f"return: {result['return']}")
    return result


def _read_block_trace(path):
    with open(path, "rb") as f:
        header = f.readline()
        if not header.startswith(b"FATHOMBLK1"):
            raise SystemExit(f"{path}: not a fathom block trace (no FATHOMBLK1 header)")
        regs: list = []
        x64 = True
        for token in header.decode("ascii", "replace").split():
            if token.startswith("regs="):
                regs = [r for r in token[5:].split(",") if r]
            elif token.startswith("x64="):
                x64 = token[4:].strip() == "1"
        record = struct.Struct("<" + "Q" * (1 + len(regs)))
        data = f.read()
    count = len(data) // record.size
    records = [record.unpack_from(data, i * record.size) for i in range(count)]
    return regs, x64, records


def _disassemble_divergence(dump, a, b, index, result):
    dumpulator = _load_dumpulator()
    dp = dumpulator.Dumpulator(dump, quiet=True)
    try:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_MODE_32
    except Exception:
        print("\ncapstone not available for disassembly")
        return
    md = Cs(CS_ARCH_X86, CS_MODE_64 if dp._x64 else CS_MODE_32)

    def window(trace, i):
        addr = trace[i][0]
        nxt = trace[i + 1][0] if i + 1 < len(trace) else addr + 128
        length = nxt - addr
        return addr, (length if 0 < length <= 0x400 else 128)

    for tag, trace in (("A", a), ("B", b)):
        addr, length = window(trace, index)
        print(f"\n{tag} block 0x{addr:X}:")
        try:
            code = bytes(dp.read(addr, length))
        except Exception as e:
            print(f"   cannot read ({type(e).__name__}: {e})")
            continue
        for insn in md.disasm(code, addr):
            print(f"   0x{insn.address:X}  {insn.mnemonic} {insn.op_str}".rstrip())
    result["disassembled"] = True


def action_diff(args) -> dict:
    regs_a, _x64a, a = _read_block_trace(args.trace_a)
    regs_b, _x64b, b = _read_block_trace(args.trace_b)
    print(f"A: {len(a)} blocks, regs {','.join(regs_a) or '-'}")
    print(f"B: {len(b)} blocks, regs {','.join(regs_b) or '-'}")
    if regs_a != regs_b:
        print(f"note: the traces recorded different registers ({regs_a} vs {regs_b})")
    labels = ["block"] + regs_a
    diverge = None
    for i in range(min(len(a), len(b))):
        if a[i] != b[i]:
            diverge = i
            break
    if diverge is None:
        if len(a) == len(b):
            print("no divergence: the two runs are identical")
            return dict(ok=True, identical=True, blocks=len(a))
        shorter = "A" if len(a) < len(b) else "B"
        print(f"identical for {min(len(a), len(b))} blocks, then {shorter} stops")
        return dict(ok=True, identical=False, common=min(len(a), len(b)))
    ra, rb = a[diverge], b[diverge]
    print(f"\nfirst divergence at block #{diverge}:")
    for name, va, vb in zip(labels, ra, rb):
        mark = "  " if va == vb else "<>"
        print(f" {mark} {name:<6} A=0x{va:X}  B=0x{vb:X}")
    result = dict(ok=True, identical=False, diverged_at=diverge,
                  a=[f"0x{v:X}" for v in ra], b=[f"0x{v:X}" for v in rb])
    if args.dump:
        _disassemble_divergence(args.dump, a, b, diverge, result)
    else:
        print("\n(pass --dump DUMP to disassemble the diverging blocks)")
    return result


# ------------------------------------------------------------------------------ fuzz --
# Fuzz one function inside the emulator. The engine lives in dumpulator/fathom_diag.py as dp.fuzz, so
# a script keeps full control of the corpus and of how each mutated input becomes call arguments (the
# `setup` hook -- a reader struct, a C++ object, several buffers). The CLI builds the default
# (buffer, length) call, or loads a --setup script, runs dp.fuzz, and prints the ranked crashes.

def _load_setup(path):
    """Load a --setup script and return its setup(dp, data) -> (fn, args) | args callback. The script
    may also define arity/buf_arg defaults; only setup is required."""
    import runpy
    ns = runpy.run_path(os.path.abspath(path))
    fn = ns.get("setup")
    if not callable(fn):
        raise SystemExit(f"fathom_emu: --setup {path} must define setup(dp, data)")
    return fn

def _load_corpus_files(corpus_dir):
    inputs = []
    if corpus_dir and os.path.isdir(corpus_dir):
        for name in sorted(os.listdir(corpus_dir)):
            p = os.path.join(corpus_dir, name)
            if name.lower().endswith((".bin", ".seed")) and os.path.isfile(p):
                with open(p, "rb") as f:
                    inputs.append(f.read())
    return inputs

def _load_dict_file(path):
    """A mutation dictionary file: one hex-encoded token per line, '#' lines ignored."""
    toks = []
    if path and os.path.isfile(path):
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    try:
                        tok = bytes.fromhex(line)
                        if tok:
                            toks.append(tok)
                    except ValueError:
                        pass
    return toks

def _read_seed(args):
    if args.seed_file:
        with open(args.seed_file, "rb") as f:
            return f.read()
    if args.seed_bytes:
        return bytes.fromhex(args.seed_bytes)
    return b"AAAABBBB"

def _resolve_fuzz_address(dp, args, setup):
    # with --setup the function can come from the setup's (fn, args); allow "-"/"setup" as "none"
    if setup is not None and args.address in ("-", "setup"):
        return None
    return resolve_address(dp, args.address)

def action_fuzz(args) -> dict:
    import json as _json
    session = Session(args)
    dp = session.dp
    setup = _load_setup(args.setup) if getattr(args, "setup", None) else None
    address = _resolve_fuzz_address(dp, args, setup)
    seed = _read_seed(args)
    regions = getattr(args, "snapshot_regions", None) or "auto"
    corpus_files = _load_corpus_files(os.path.abspath(args.corpus)) if args.corpus else []
    out_dir = os.path.abspath(args.out) if args.out else None
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    where = ("setup " + os.path.basename(args.setup)) if setup else f"0x{address:X}"
    abi = "" if setup else (f"(arg{args.buf_arg}=buffer" + ("" if args.len_arg < 0 else f", arg{args.len_arg}=length") + ")")
    if not getattr(args, "replay_corpus", None):   # replay mode prints its own header
        print(f"fuzz {where}{abi}, {args.iterations} iterations, seed {len(seed)} bytes, "
              f"guard={args.guard}, regions={regions}{', coverage-guided' if args.coverage else ''}"
              f"{', cmplog' if args.cmplog else ''}{f', +{len(corpus_files)} corpus' if corpus_files else ''}")

    def on_crash(rec, data):
        if out_dir:
            key = rec["signature"].replace(":", "_").replace("!", "_")
            with open(os.path.join(out_dir, key + ".bin"), "wb") as fh:
                fh.write(data)

    ge = [t for t in (args.guest_exceptions.split(",") if getattr(args, "guest_exceptions", None) else [])] or None
    alloc_arg = getattr(args, "alloc_fn", None)
    free_arg = getattr(args, "free_fn", None)
    asan_size_arg = getattr(args, "asan_size_arg", 0)
    asan_ptr_arg = getattr(args, "asan_ptr_arg", 0)
    if (alloc_arg and alloc_arg.lower() == "auto") or (free_arg and free_arg.lower() == "auto"):
        info = dp.find_allocator()           # R-P1: locate the guest allocator so --alloc-fn auto just works
        if not info:
            raise SystemExit("--alloc-fn/--free-fn auto: no exported allocator (operator new / malloc / "
                             "HeapAlloc / RtlAllocateHeap) found in the dump; pass an explicit address")
    if alloc_arg and alloc_arg.lower() == "auto":
        alloc_fn = info["alloc_fn"]
        if not getattr(args, "asan_size_arg", 0):
            asan_size_arg = info["size_arg"]
        if (not free_arg) or free_arg.lower() == "auto":
            free_fn = info["free_fn"]
            if free_fn and not getattr(args, "asan_ptr_arg", 0):
                asan_ptr_arg = info["ptr_arg"]
        else:
            free_fn = resolve_address(dp, free_arg)
        print(f"--alloc-fn auto -> {info['alloc_name']} (size arg{info['size_arg']})"
              + (f", free {info['free_name']} (ptr arg{info['ptr_arg']})" if info.get("free_name") else ", no free hook")
              + f"  [family: {info['family']}]")
    else:
        alloc_fn = resolve_address(dp, alloc_arg) if alloc_arg else 0
        if free_arg and free_arg.lower() == "auto":
            free_fn = info.get("free_fn", 0)
            if free_fn and not getattr(args, "asan_ptr_arg", 0):
                asan_ptr_arg = info["ptr_arg"]
        else:
            free_fn = resolve_address(dp, free_arg) if free_arg else 0
    dictionary = _load_dict_file(os.path.abspath(args.dict_file)) if getattr(args, "dict_file", None) else None
    state_dir = os.path.abspath(args.state) if getattr(args, "state", None) else None
    structure = None
    if getattr(args, "structure", None):
        s = args.structure
        if os.path.isfile(s):
            with open(s, "r", encoding="utf-8") as fh:
                structure = _json.load(fh)
        elif s.lower() == "tlv":
            structure = "tlv"
        else:
            raise SystemExit(f"--structure: '{s}' is neither 'tlv' nor a readable JSON spec file")
    if alloc_fn:
        print(f"emulated ASan: alloc 0x{alloc_fn:X}" + (f", free 0x{free_fn:X}" if free_fn else " (no free hook)"))

    # R-P1: replay mode -- run a saved corpus through the function once each, no mutation.
    if getattr(args, "replay_corpus", None):
        rdir = os.path.abspath(args.replay_corpus)
        inputs = []
        if os.path.isdir(rdir):
            for nm in sorted(os.listdir(rdir)):
                p = os.path.join(rdir, nm)
                if os.path.isfile(p):
                    with open(p, "rb") as fh:
                        inputs.append((nm, fh.read()))
        elif os.path.isfile(rdir):
            with open(rdir, "rb") as fh:
                inputs.append((os.path.basename(rdir), fh.read()))
        for i, data in enumerate(corpus_files):
            inputs.append((f"corpus[{i}]", data))
        if not inputs:
            raise SystemExit(f"--replay-corpus: no files found in {rdir}")
        print(f"replay {len(inputs)} input(s) through {where}{abi}, regions={regions}"
              f"{', coverage' if args.coverage else ''}{', ASan' if alloc_fn else ''}")
        rr = dp.replay_corpus(address, setup=setup, inputs=inputs,
                              buf_arg=args.buf_arg, len_arg=args.len_arg, arity=args.arity,
                              guard=args.guard, nul=not args.no_nul, count=args.count or 0,
                              max_insns=args.max_insns or 0, stack=args.stack or 0, regions=regions,
                              coverage=args.coverage, alloc_fn=alloc_fn, free_fn=free_fn,
                              asan_size_arg=asan_size_arg, asan_ptr_arg=asan_ptr_arg,
                              asan_guard=getattr(args, "asan_guard", None),
                              catch_exceptions=getattr(args, "catch_exceptions", False),
                              guest_exceptions=ge, determinism=not getattr(args, "no_determinism", False),
                              edges=getattr(args, "edges", True), stack_bucket=getattr(args, "stack_bucket", True),
                              explain=getattr(args, "explain", False))
        cc = rr["counts"]
        print(f"\n{rr['replayed']} inputs: {cc['returned']} returned, {cc['fault']} faulted, "
              f"{cc['limit']} hit the budget, {cc['error']} errored"
              + (f", {cc['guest_exception']} rejected (guest exception)" if cc.get("guest_exception") else "") + ".")
        cov = rr.get("coverage")
        if cov:
            en = f"{cov['edges']} edges, " if "edges" in cov else ""
            print(f"coverage: {en}{cov['blocks']} unique blocks across all inputs.")
        notable = [e for e in rr["inputs"] if e["status"] != "returned" or e.get("new_coverage")]
        if notable:
            print(f"\n{len(notable)} notable input(s):")
            for e in notable:
                extra = (f" -> {e['status']}" + (f" [{e.get('access')}] at {e.get('site')}" if e.get("site") else "")) if e["status"] != "returned" else ""
                cov_extra = f"  (+{e['new_coverage']} new)" if e.get("new_coverage") else ""
                print(f"  {e['name']} ({e['len']} B){extra}{cov_extra}")
        ordered = rr["crashes"]
        if ordered:
            print(f"\n{len(ordered)} unique crash signature(s) (worst first):")
            for r in ordered:
                exp = r.get("exploitability") or {}
                sev = (f"  <{exp['severity']}: {exp['class']}>" if exp else "")
                print(f"  [{r['access']}] at {r['site']}  (from {r.get('from_input')}, {r['count']}x)  "
                      f"{r.get('disasm') or ''}  fault addr {r.get('fault_address')}{sev}")
            if out_dir:
                with open(os.path.join(out_dir, "replay.json"), "w", encoding="utf-8") as fh:
                    _json.dump(rr, fh, indent=1)
                print(f"\nreplay.json -> {out_dir}")
        asan = rr.get("asan")
        if asan:
            print(f"emulated ASan: {asan['allocs']} allocations red-zoned, {asan['frees']} frees poisoned/quarantined.")
        print("A crash in the emulator is a candidate: confirm it in a debugger. Do not run untrusted inputs outside the emulator.")
        session.result.update(ok=True, address=rr["address"], replayed=rr["replayed"],
                              returned=cc["returned"], crashed=cc["fault"], limit=cc["limit"],
                              errored=cc["error"], unique_crashes=rr["unique_crashes"],
                              crashes=ordered, inputs=rr["inputs"])
        if cov:
            session.result["coverage_blocks"] = cov["blocks"]
        if asan:
            session.result["asan"] = asan
        if out_dir:
            session.result["out"] = out_dir
        return session.result

    if state_dir:
        print(f"state dir {state_dir} (coverage + corpus + dict persisted and resumed)")
    res = dp.fuzz(address, setup=setup, seed=seed, iterations=args.iterations,
                  buf_arg=args.buf_arg, len_arg=args.len_arg, arity=args.arity,
                  max_len=args.max_len or 0, guard=args.guard, nul=not args.no_nul,
                  stack=args.stack or 0, count=args.count or 0, max_insns=args.max_insns or 0,
                  coverage=args.coverage, cmplog=args.cmplog, minimize=args.minimize,
                  corpus=corpus_files, rng=args.rng, regions=regions,
                  save_noreturn=args.save_noreturn, on_crash=on_crash,
                  determinism=not getattr(args, "no_determinism", False),
                  catch_exceptions=getattr(args, "catch_exceptions", False), guest_exceptions=ge,
                  max_seconds=getattr(args, "max_seconds", 0) or 0,
                  quiet_breakpoints=(True if getattr(args, "quiet_bp", False) else None),
                  alloc_fn=alloc_fn, free_fn=free_fn,
                  asan_size_arg=asan_size_arg, asan_ptr_arg=asan_ptr_arg,
                  asan_guard=getattr(args, "asan_guard", None),
                  state_dir=state_dir, dictionary=dictionary,
                  explain=getattr(args, "explain", False), stats=getattr(args, "stats", False),
                  plateau=getattr(args, "plateau", 0) or 0, structure=structure,
                  edges=getattr(args, "edges", True), stack_bucket=getattr(args, "stack_bucket", True))

    c = res["counts"]
    ge_n = c.get("guest_exception", 0)
    plateau_note = " (stopped early: coverage plateau)" if res.get("plateau_stopped") else ""
    print(f"\n{res.get('ran', args.iterations)} runs in {res['seconds']}s ({res.get('execs_per_sec', 0)}/s){plateau_note}: "
          f"{c['returned']} returned, {c['fault']} faulted, {c['limit']} hit the budget, {c['error']} errored"
          f"{f', {ge_n} rejected (guest exception)' if ge_n else ''}.")
    cov = res.get("coverage")
    if cov:
        edge_note = f"{cov['edges']} edges, " if "edges" in cov else ""
        print(f"coverage: {edge_note}{cov['blocks']} unique blocks, {cov['new_cov_inputs']} inputs kept for reaching "
              f"new code (corpus {res['corpus']}" + (f", {cov['cmplog_added']} from cmplog" if args.cmplog else "") + ").")
    asan = res.get("asan")
    if asan:
        print(f"emulated ASan: {asan['allocs']} allocations red-zoned, {asan['frees']} frees poisoned/quarantined.")
    st = res.get("state")
    if st and not st.get("error"):
        cov_n = st.get("edges", st.get("blocks", 0))
        cov_w = "edges" if "edges" in st else "blocks"
        print(f"state saved: {st['corpus_files']} corpus files, {st['dict_tokens']} dictionary tokens, "
              f"{cov_n} coverage {cov_w} -> {state_dir}")
    elif st and st.get("error"):
        print(f"state dir: could not save ({st['error']})")
    ordered = res["crashes"]
    if ordered:
        print(f"\n{len(ordered)} unique crash signature(s) (worst first):")
        for r in ordered:
            exp = r.get("exploitability") or {}
            sev = (f"  <{exp['severity']}: {exp['class']}{', addr input-controlled' if exp.get('address_input_controlled') else ''}>"
                   if exp else "")
            origin = f" [{r['origin']}]" if r.get("origin") and r["origin"] != "memory" else ""
            print(f"  [{r['access']}]{origin} at {r['site']}  (first @ iter {r['iteration']}, {r['count']}x)  "
                  f"{r.get('disasm') or ''}  fault addr {r.get('fault_address')}{sev}")
            print(f"      input ({r['input_len']} B): {r['input_hex'][:96]}{'...' if len(r['input_hex']) > 96 else ''}")
            tri = r.get("triage") or {}
            a = tri.get("asan")
            if a:
                extra = (f", alloc site {a['alloc_rip']:#x}" if isinstance(a.get("alloc_rip"), int) else "")
                print(f"      ASan: {a['kind']} of a {a['size']}-byte block (offset {a['offset']}{extra})"
                      f"{', freed' if a.get('freed') else ''}")
            t = tri.get("taint")
            if t and not t.get("error"):
                print(f"      taint: {t.get('tainted_branches', 0)} input-dependent branches, "
                      f"fault address {'IS' if t.get('input_controls_fault') else 'is not'} input-controlled")
        if out_dir:
            with open(os.path.join(out_dir, "crashes.json"), "w", encoding="utf-8") as fh:
                _json.dump(ordered, fh, indent=1)
            print(f"\ncorpus + crashes.json -> {out_dir}  (replay: fathom_emu call <dump> ... bytes:HEX; or hre verify)")
    else:
        print("\nno crashes - raise --iterations, widen --max-len, add --coverage/--cmplog, or give a seed closer to a valid input.")
    print("A crash in the emulator is a candidate: confirm it in a debugger. Do not run untrusted inputs outside the emulator.")

    session.result.update(ok=True, address=res["address"], iterations=args.iterations,
                          ran=res.get("ran", args.iterations),
                          returned=c["returned"], crashed=c["fault"], limit=c["limit"],
                          errored=c["error"], guest_exceptions=ge_n, unique_crashes=res["unique_crashes"],
                          crashes=ordered, seconds=res["seconds"], guard=args.guard,
                          execs_per_sec=res.get("execs_per_sec", 0))
    if cov:
        session.result.update(coverage_blocks=cov["blocks"], corpus=res["corpus"], cmplog_added=cov["cmplog_added"])
    if asan:
        session.result["asan"] = asan
    if st:
        session.result["state"] = st
    if "plateau_stopped" in res:
        session.result["plateau_stopped"] = res["plateau_stopped"]
    if out_dir:
        session.result["out"] = out_dir
    return session.result


# ------------------------------------------------------------------------------- gen-setup (harness) --
# Writing the --setup hook that builds a C++ object to fuzz a virtual method is the fiddly part: you
# need the object's vtable, the right slot, and a `this` whose first field is that vtable. gen-setup
# reads the class's vtable out of the dump's RTTI and emits a ready-to-edit setup(dp, data) scaffold
# that reconstructs the object at runtime (via find_vtable, so it survives a fresh dump / ASLR) and
# calls the chosen vtable method with the mutated input. You tune OBJ_SIZE / METHOD_SLOT / the ABI.

_GEN_SETUP_TEMPLATE = '''\
# fathom_emu --setup harness, generated for RTTI class: {cls}
# vtable in the source dump: {vt}  (resolved at runtime by name, so this works on a fresh dump too)
# vtable[{slot}] in the source dump: {method}
#
# Fuzz with:  fathom_emu fuzz <dump> - --setup {basename} --buf-arg 1 --len-arg 2 --coverage --cmplog
#   (the function comes from this hook, so pass '-' as the address)
# Tune OBJ_SIZE, METHOD_SLOT and the returned argument list to the real signature, then widen from there.
import struct

CLASS = {cls!r}
OBJ_SIZE = {obj_size}        # bytes for the reconstructed object (over-allocate; it is in a fresh page each run)
METHOD_SLOT = {slot}         # which vtable slot to call (index, NOT a byte offset)

_state = {{}}

def setup(dp, data):
    st = _state
    if "vtable" not in st:
        vt = dp.find_vtable(CLASS)
        if not vt:
            raise RuntimeError("vtable for %r not found in this dump" % CLASS)
        st["vtable"] = vt
        st["psize"] = dp.ptr_size()
    vt = st["vtable"]; psize = st["psize"]
    # 1) a fresh object whose first field is the vtable pointer (a minimal C++ `this`)
    obj = dp.alloc(OBJ_SIZE)
    dp.write(obj, int(vt).to_bytes(psize, "little"))
    # 2) the mutated input in its own guarded-by-fuzz buffer
    buf = dp.alloc(len(data) + 1)
    dp.write(buf, data + b"\\x00")
    # 3) the method to call = vtable[METHOD_SLOT]
    fn = int.from_bytes(bytes(dp.read(vt + METHOD_SLOT * psize, psize)), "little")
    # ABI: arg0 = this (rcx on x64 / thiscall ecx), then the buffer and its length.
    # --buf-arg/--len-arg above index into THIS list, so buffer is arg1 and length is arg2.
    return fn, [obj, buf, len(data)]
'''


def action_gensetup(args) -> dict:
    session = Session(args)
    dp = session.dp
    classes = dp.rtti_classes()
    vt = dp.find_vtable(args.klass)
    if not vt:
        # help the user: show the closest class names we did find
        low = args.klass.lower()
        near = [c for c in classes if low in c.lower()][:20] or sorted(classes)[:20]
        _main = dp.modules.find(dp.modules.main)
        print(f"no RTTI vtable matched {args.klass!r} in {_main.name if _main else dp.modules.main}.")
        if near:
            print("candidates (pass one of these, or a unique substring):")
            for c in near:
                print(f"  {c}  ({len(classes[c])} vtable(s))")
        else:
            print("no MSVC RTTI found in the main module (x86 dumps expose no pSelf -> COLs are not validated).")
        session.result.update(ok=False, error="class not found", candidates=near)
        return session.result

    # which class name actually matched (for the header), and the concrete method pointer in this dump
    matched = next((c for c, vts in classes.items() if vt in vts), args.klass)
    psize = dp.ptr_size()
    method = "?"
    try:
        mp = int.from_bytes(bytes(dp.read(vt + args.vtable_method * psize, psize)), "little")
        d = dp.describe(mp)
        method = d.get("location") or f"0x{mp:X}"
    except Exception:
        pass

    script = _GEN_SETUP_TEMPLATE.format(
        cls=matched, vt=f"0x{vt:X}", slot=args.vtable_method, method=method,
        obj_size=hex(args.obj_size), basename=(os.path.basename(args.out) if args.out else "harness.py"))
    if args.out:
        path = os.path.abspath(args.out)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(script)
        print(f"harness -> {path}")
        print(f"class {matched}  vtable 0x{vt:X}  slot {args.vtable_method} -> {method}")
        print(f"next: fathom_emu fuzz <dump> - --setup {path} --buf-arg 1 --len-arg 2 --coverage --cmplog")
    else:
        print(script)
    session.result.update(ok=True, klass=matched, vtable=f"0x{vt:X}", slot=args.vtable_method,
                          method=method, out=(os.path.abspath(args.out) if args.out else None))
    return session.result


# ----------------------------------------------------------------------------- solve (input-to-state) --
# Defeat hard input checks (magic numbers, length fields, checksums-compared-to-a-constant) a
# coverage-guided mutator never stumbles onto. Input-to-state / "cmplog" (AFL++ RedQueen), NOT
# symbolic execution (angr/Triton have no wheel for this Python): each comparison's two operand values
# are captured while the function runs, and wherever one value's bytes appear in the input a candidate
# is emitted with them replaced by the other. Engine: dp.solve. Candidates feed fuzz --corpus; --setup
# builds structured arguments the same way as fuzz. Grounded, deterministic, on the emulator we have.

def action_solve(args) -> dict:
    import json as _json
    session = Session(args)
    dp = session.dp
    setup = _load_setup(args.setup) if getattr(args, "setup", None) else None
    address = _resolve_fuzz_address(dp, args, setup)
    seed = _read_seed(args)
    regions = getattr(args, "snapshot_regions", None) or "auto"

    where = ("setup " + os.path.basename(args.setup)) if setup else f"0x{address:X}"
    print(f"solve {where} (input-to-state) from a {len(seed)}-byte seed")
    ge = [t for t in (args.guest_exceptions.split(",") if getattr(args, "guest_exceptions", None) else [])] or None
    res = dp.solve(address, setup=setup, seed=seed, buf_arg=args.buf_arg, len_arg=args.len_arg,
                   arity=args.arity, guard=args.guard, nul=not args.no_nul,
                   count=args.count or 0, max_insns=args.max_insns or 0, regions=regions,
                   catch_exceptions=getattr(args, "catch_exceptions", False), guest_exceptions=ge)
    print(f"{res['comparisons']} distinct comparison(s) captured; seed: {res['seed_status']}, {res['seed_blocks']} blocks")
    results = res["results"]
    out_dir = os.path.abspath(args.out) if args.out else None
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    print(f"\n{res['candidates']} candidate input(s), {res['solved']} reach new code or fault:")
    for r in results[:20]:
        tag = "FAULT" if r["status"] == "fault" else (f"+{r['new_blocks']} blocks" if r["new_blocks"] else "-")
        print(f"  {r['replacement']:<24} {tag:<14} {r['input_hex'][:48]}")
    if out_dir:
        for i, r in enumerate(results):
            if r["status"] == "fault" or r["new_blocks"] > 0:
                with open(os.path.join(out_dir, f"solve_{i}.bin"), "wb") as fh:
                    fh.write(bytes.fromhex(r["input_hex"]))
        with open(os.path.join(out_dir, "solve.json"), "w", encoding="utf-8") as fh:
            _json.dump(results, fh, indent=1)
        print(f"\nseeds that advance -> {out_dir}  (feed them to fuzz --corpus to dig past the gate)")
    session.result.update(ok=True, address=res["address"], comparisons=res["comparisons"],
                          candidates=res["candidates"], solved=res["solved"], results=results)
    if out_dir:
        session.result["out"] = out_dir
    return session.result


# ----------------------------------------------------------------------------- cover --
# Turn a block trace (dp.trace_blocks) into coverage: unique basic blocks, broken down by
# module and — with a function list (Sextant/Ghidra export) — by function. --vs TRACE gives
# differential coverage (blocks this run reached that a baseline did not), which pairs with the
# fuzz corpus to triage which input exercises new code. Exports addresses for Ghidra/Fathom.

def _load_functions(path):
    """A JSON list of functions. Each: name + a start (start|address|addr|base|ea) and
    optionally an end (end) or size. Returns [(name, start, end)] sorted by start."""
    import json as _json
    with open(path, encoding="utf-8") as f:
        raw = _json.load(f)
    items = raw.get("functions", raw) if isinstance(raw, dict) else raw
    out = []
    for it in items:
        if not isinstance(it, dict):
            continue
        start = next((it[k] for k in ("start", "address", "addr", "base", "ea") if k in it), None)
        if start is None:
            continue
        start = int(start, 0) if isinstance(start, str) else int(start)
        end = it.get("end")
        if end is None and it.get("size") is not None:
            end = start + (int(it["size"], 0) if isinstance(it["size"], str) else int(it["size"]))
        end = (int(end, 0) if isinstance(end, str) else int(end)) if end is not None else start + 1
        out.append((str(it.get("name", f"sub_{start:X}")), start, end))
    out.sort(key=lambda t: t[1])
    return out

def action_taint(args) -> dict:
    session = Session(args)
    dp = session.dp
    address = resolve_address(dp, args.address)
    seed = _read_seed(args)
    target = resolve_address(dp, args.target) if getattr(args, "target", None) else 0
    regions = getattr(args, "snapshot_regions", None) or "auto"
    print(f"taint 0x{address:X}: mark {len(seed)} input byte(s)" + (f", target 0x{target:X}" if target else ""))
    want_slice = bool(getattr(args, "slice", False))
    res = dp.taint(address, seed=seed, buf_arg=args.buf_arg, len_arg=args.len_arg, arity=args.arity,
                   guard=args.guard, nul=False, max_len=args.max_len if getattr(args, "max_len", 0) else 0,
                   max_insns=args.max_insns or 200000, regions=regions, target=target, slice=want_slice)
    print(f"stepped {res['insns_stepped']} insn(s); call {res['call_status']}" + (" - reached target" if res["reached_target"] else ""))
    print(f"{len(res['uses'])} instruction(s) read input, {len(res['tainted_branches'])} input-dependent branch(es), {len(res['sinks'])} sink(s).")

    def _show_slice(row):
        if not want_slice or "slice" not in row:
            return
        chain = row["slice"]
        if not chain:
            print("      slice: (direct, pas d'instruction intermediaire)")
            return
        more = f"  (+{row['slice_truncated']} en amont)" if row.get("slice_truncated") else ""
        print(f"      slice (entrée -> ce point, {len(chain)} instr.{more}) :")
        for n in chain:
            print(f"        #{n['step']:<6} {n['site']}  {n['disasm']}")

    for b in res["tainted_branches"][:25]:
        print(f"  branch  {b['site']}  {b['disasm']}   <- input bytes {b['offsets']}")
        _show_slice(b)
    for s in res["sinks"][:25]:
        print(f"  sink[{s['kind']}]  {s['site']}  {s['disasm']}   <- input bytes {s['offsets']}")
        _show_slice(s)
    if not res["tainted_branches"] and not res["sinks"]:
        print("  (no tainted branch or sink: the input may not reach this function's logic, or stepping stopped early)")
    if res.get("slice_partial"):
        print("  (note: dataflow graph hit its cap; some slices may be incomplete)")
    session.result.update(ok=True, address=address,
                          **{k: res[k] for k in ("insns_stepped", "reached_target", "uses", "tainted_branches", "sinks")})
    if want_slice:
        session.result["slice"] = True
    return session.result


def _probe_input(dp, address, data, buf_arg, len_arg, arity, target, max_insns):
    """Run one concrete input; return (try_call result, reached_target)."""
    from unicorn import UC_HOOK_CODE
    reached = {"v": False}
    snap = dp.snapshot(dp.auto_regions())
    try:
        ptr = dp.alloc(data)
        n = max(arity, buf_arg + 1, (len_arg + 1 if len_arg >= 0 else 0), 1)
        values = [0] * n
        values[buf_arg] = ptr
        if len_arg >= 0:
            values[len_arg] = len(data)
        h = None
        if target:
            def hk(uc, a, s, u):
                if a == target:
                    reached["v"] = True
            h = dp._uc.hook_add(UC_HOOK_CODE, hk, None, 1, 0)
        r = dp.try_call(address, values, max_insns=max_insns or 0)
        if h is not None:
            try: dp._uc.hook_del(h)
            except Exception: pass
        return r, reached["v"]
    finally:
        dp.restore(snap); dp.discard_snapshot(snap)


def action_solvesym(args) -> dict:
    import json as _json
    session = Session(args)
    dp = session.dp
    address = resolve_address(dp, args.address)
    seed = _read_seed(args)
    target = resolve_address(dp, args.target) if getattr(args, "target", None) else 0
    regions = getattr(args, "snapshot_regions", None) or "auto"
    print(f"solve-sym 0x{address:X} (concolic/z3) from a {len(seed)}-byte seed" + (f", target 0x{target:X}" if target else ""))
    res = dp.solve_sym(address, seed=seed, buf_arg=args.buf_arg, len_arg=args.len_arg, arity=args.arity,
                       guard=args.guard, max_insns=args.max_insns or 20000, regions=regions,
                       target=target, max_cands=args.max_cands or 32)
    print(f"stepped {res['insns_stepped']} insn(s); {res['symbolic_branches']}/{res['branches']} branch(es) symbolic; "
          f"{len(res['candidates'])} candidate input(s).")
    out_dir = os.path.abspath(args.out) if args.out else None
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    solved = []
    for i, raw in enumerate(res["_raw"]):
        status, reached = _probe_input(dp, address, raw, args.buf_arg, args.len_arg, args.arity, target, args.max_insns or 20000)
        hit = reached or status["status"] == "fault"
        tag = ("reaches target" if reached else
               (f"FAULT {status['fault'].get('disasm', '')}" if status["status"] == "fault" else status["status"]))
        if hit:
            solved.append({"input": raw.hex(), "status": status["status"], "reached": reached})
            if out_dir:
                with open(os.path.join(out_dir, f"solved-{i}.bin"), "wb") as fh:
                    fh.write(raw)
        print(f"  cand {i}: {raw.hex()[:64]}  -> {tag}{'  <= SOLVED' if hit else ''}")
    if not res["candidates"]:
        print("  no symbolic branch to flip (gate outside the modeled subset, or the seed already passes it).")
    elif not solved:
        print("  candidates generated but none reached the target/faulted; widen --max-insns or give a closer seed.")
    if out_dir:
        with open(os.path.join(out_dir, "solvesym.json"), "w", encoding="utf-8") as fh:
            _json.dump(res, fh, indent=1)
        print(f"\nsolved inputs + solvesym.json -> {out_dir}  (replay: fathom_emu call <dump> <addr> bytes:HEX; or feed fuzz --corpus)")
    session.result.update(ok=True, address=address, candidates=res["candidates"], solved=solved,
                          symbolic_branches=res["symbolic_branches"], reached_target=res["reached_target"])
    return session.result


def action_annotate(args) -> dict:
    session = Session(args)
    dp = session.dp
    address = resolve_address(dp, args.address)
    seed = _read_seed(args)
    regions = getattr(args, "snapshot_regions", None) or "auto"
    print(f"annotate 0x{address:X}: run from a {len(seed)}-byte input, record operand values")
    res = dp.annotate(address, seed=seed, buf_arg=args.buf_arg, len_arg=args.len_arg, arity=args.arity,
                      guard=args.guard, nul=False, max_insns=args.max_insns or 200000, regions=regions,
                      max_rows=args.max_rows or 600)
    print(f"call {res['call_status']}; {len(res['rows'])} distinct instruction(s) observed.\n")
    for r in res["rows"]:
        line = f"  {r['rva']:<28} {r['disasm']}"
        if r["comment"]:
            line = f"{line:<70} ; {r['comment']}"
        print(line)
    session.result.update(ok=True, address=address, rows=res["rows"], call_status=res["call_status"])
    return session.result


def action_protections(args) -> dict:
    session = Session(args)
    dp = session.dp
    address = resolve_address(dp, args.address)
    seed = _read_seed(args)
    regions = getattr(args, "snapshot_regions", None) or "auto"
    print(f"protections 0x{address:X}: run and tally anti-analysis techniques exercised")
    rep = dp.protections(address, seed=seed, buf_arg=args.buf_arg, len_arg=args.len_arg, arity=args.arity,
                         guard=args.guard, nul=False, max_insns=args.max_insns or 2000000, regions=regions)
    print(f"call {rep['call_status']}; {rep['insns']} insn(s).\n")
    found = False
    if rep["cpuid"]:
        found = True; print(f"  [VM/hypervisor probe] cpuid leaves: {', '.join(hex(x) for x in rep['cpuid'])}")
    if rep["rdtsc"] or rep["rdtscp"]:
        found = True; print(f"  [timing / anti-debug]  rdtsc x{rep['rdtsc']}, rdtscp x{rep['rdtscp']}")
    if rep.get("rdrand"):
        found = True; print(f"  [hardware RNG]         rdrand/rdseed x{rep['rdrand']}")
    if rep["traps"]:
        found = True; print(f"  [debugger trap]        {', '.join(rep['traps'])}")
    if rep["peb_antidebug"]:
        found = True; print(f"  [PEB anti-debug read]  {', '.join(p['field'] for p in rep['peb_antidebug'])}")
    if rep["self_integrity_reads"]:
        found = True; print(f"  [self-integrity]       {rep['self_integrity_reads']} read(s) of own code, e.g. {', '.join(rep['code_read_samples'][:4])}")
    if rep["self_modifying_writes"]:
        found = True; print(f"  [self-modifying code]  {rep['self_modifying_writes']} write(s) to own code, e.g. {', '.join(rep['code_write_samples'][:4])}")
    if rep.get("protect_changes"):
        found = True; print(f"  [page re-protection]   {rep['protect_changes']} VirtualProtect-style change(s)")
    if not found:
        print("  (no anti-analysis technique observed on this path)")
    session.result.update(ok=True, address=address, **{k: rep[k] for k in
        ("cpuid", "rdtsc", "rdtscp", "traps", "peb_antidebug", "self_integrity_reads", "self_modifying_writes")})
    return session.result


def action_observe_struct(args) -> dict:
    session = Session(args)
    dp = session.dp
    address = resolve_address(dp, args.address)
    seed = _read_seed(args) if (args.seed_file or args.seed_bytes) else b""
    regions = getattr(args, "snapshot_regions", None) or "auto"
    print(f"observe-struct 0x{address:X}: zeroed struct ({args.struct_size} bytes) as arg {args.struct_arg}")
    res = dp.observe_struct(address, struct_arg=args.struct_arg, struct_size=args.struct_size,
                            seed=seed, buf_arg=args.buf_arg, len_arg=args.len_arg, arity=args.arity,
                            max_insns=args.max_insns or 200000, regions=regions)
    print(f"call {res['call_status']}; {len(res['fields'])} field(s) touched in the struct.\n")
    for f in res["fields"]:
        kind = ("rw" if f["reads"] and f["writes"] else ("r" if f["reads"] else "w"))
        extra = f"  first_write=0x{f['first_write']:X}" if f.get("first_write") is not None else ""
        print(f"  +0x{f['offset']:<4X} size {f['size']}  [{kind}]  reads={f['reads']} writes={f['writes']}{extra}")
    if not res["fields"]:
        print("  (no access inside the struct window: check struct-arg / the function may not use it)")
    session.result.update(ok=True, address=address, fields=res["fields"], call_status=res["call_status"])
    return session.result


def action_cover(args) -> dict:
    import json as _json, bisect
    regs, x64, records = _read_block_trace(args.trace)
    blocks = [r[0] for r in records]
    unique = sorted(set(blocks))
    result = dict(ok=True, trace=os.path.abspath(args.trace), total_blocks=len(blocks),
                  unique_blocks=len(unique), x64=x64)
    print(f"coverage of {os.path.basename(args.trace)}: {len(blocks)} blocks executed, {len(unique)} unique")

    # differential: only the blocks not seen in a baseline trace
    if args.vs:
        _, _, base_records = _read_block_trace(args.vs)
        base = set(r[0] for r in base_records)
        new = [b for b in unique if b not in base]
        result["baseline"] = os.path.abspath(args.vs)
        result["new_blocks"] = len(new)
        print(f"vs {os.path.basename(args.vs)}: {len(new)} block(s) reached here but not in the baseline")
        unique = new   # the rest of the report focuses on what is new

    # per-module breakdown (needs the dump for the module map)
    modules = []
    if args.dump:
        dumpulator = _load_dumpulator()
        dp = dumpulator.Dumpulator(args.dump, quiet=True)
        modules = sorted(((m.base, m.base + m.size, os.path.basename(m.path)) for m in dp.modules), key=lambda t: t[0])
        starts = [m[0] for m in modules]
        per_mod = {}
        for b in unique:
            i = bisect.bisect_right(starts, b) - 1
            name = modules[i][2] if 0 <= i < len(modules) and modules[i][0] <= b < modules[i][1] else "(unmapped)"
            per_mod[name] = per_mod.get(name, 0) + 1
        result["modules"] = per_mod
        print("by module:")
        for name, n in sorted(per_mod.items(), key=lambda kv: -kv[1]):
            print(f"  {n:6}  {name}")

    # per-function breakdown (needs a function list)
    if args.functions:
        funcs = _load_functions(args.functions)
        starts = [f[1] for f in funcs]
        hit = {}
        for b in unique:
            i = bisect.bisect_right(starts, b) - 1
            if 0 <= i < len(funcs) and funcs[i][1] <= b < funcs[i][2]:
                hit[funcs[i][0]] = hit.get(funcs[i][0], 0) + 1
        result["functions_hit"] = len(hit)
        result["functions"] = hit
        print(f"functions touched: {len(hit)} of {len(funcs)}")
        for name, n in sorted(hit.items(), key=lambda kv: -kv[1])[:25]:
            print(f"  {n:4} blocks  {name}")
        if len(hit) > 25:
            print(f"  ... (+{len(hit) - 25} more)")

    if args.export:
        with open(args.export, "w", encoding="utf-8") as f:
            for b in unique:
                f.write(f"0x{b:X}\n")
        result["export"] = os.path.abspath(args.export)
        print(f"\naddresses -> {os.path.abspath(args.export)}  (one per line, for Ghidra/Fathom)")
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            _json.dump(result, f, indent=1)
    return result


# --------------------------------------------------------------------------- covdiff --
# R-P2: differential coverage between TWO runs/versions. `cover --vs` already subtracts a baseline
# by raw block address (same build only). covdiff normalises each trace to module+RVA through its own
# dump, so two different builds are comparable, and -- given a function list per side -- reports which
# FUNCTIONS gained coverage in B (version-robust, matched by name). The question it answers: "my new
# input / my patched build reached this code that the old run never did -- where?"

def _covdiff_module_keys(unique, dump_path):
    """Map absolute block addresses to normalised (module_name_lower, rva) keys via a dump's module map."""
    import bisect
    dumpulator = _load_dumpulator()
    dp = dumpulator.Dumpulator(dump_path, quiet=True)
    modules = sorted(((m.base, m.base + m.size, os.path.basename(m.path)) for m in dp.modules), key=lambda t: t[0])
    starts = [m[0] for m in modules]
    keys = set()
    for b in unique:
        i = bisect.bisect_right(starts, b) - 1
        if 0 <= i < len(modules) and modules[i][0] <= b < modules[i][1]:
            keys.add((modules[i][2].lower(), b - modules[i][0]))
        else:
            keys.add(("", b))
    return keys


def _covdiff_function_counts(unique, func_path):
    """Count how many covered blocks fall in each function (by name), from a Sextant/Ghidra function list."""
    import bisect
    funcs = _load_functions(func_path)
    starts = [f[1] for f in funcs]
    counts = {}
    for b in unique:
        i = bisect.bisect_right(starts, b) - 1
        if 0 <= i < len(funcs) and funcs[i][1] <= b < funcs[i][2]:
            counts[funcs[i][0]] = counts.get(funcs[i][0], 0) + 1
    return counts


def action_covdiff(args) -> dict:
    import json as _json
    from collections import Counter
    _, _, ra = _read_block_trace(args.trace_a)
    _, _, rb = _read_block_trace(args.trace_b)
    ua = sorted(set(r[0] for r in ra))
    ub = sorted(set(r[0] for r in rb))
    result = dict(ok=True, trace_a=os.path.abspath(args.trace_a), trace_b=os.path.abspath(args.trace_b),
                  unique_a=len(ua), unique_b=len(ub))
    print(f"covdiff: A={os.path.basename(args.trace_a)} ({len(ua)} blocks)  "
          f"B={os.path.basename(args.trace_b)} ({len(ub)} blocks)")

    ka = _covdiff_module_keys(ua, args.dump_a) if args.dump_a else set(("", b) for b in ua)
    kb = _covdiff_module_keys(ub, args.dump_b) if args.dump_b else set(("", b) for b in ub)
    b_only = kb - ka
    a_only = ka - kb
    common = ka & kb
    result.update(common=len(common), b_only=len(b_only), a_only=len(a_only),
                  normalized=bool(args.dump_a or args.dump_b))
    print(f"  common={len(common)}  B-only={len(b_only)}  A-only={len(a_only)}"
          + ("  (normalised to module+RVA)" if (args.dump_a or args.dump_b) else "  (raw addresses -- same build only)"))

    if args.dump_a or args.dump_b:
        bm = Counter((k[0] or "(unmapped)") for k in b_only)
        result["b_only_by_module"] = dict(bm)
        if bm:
            print("B-only blocks by module:")
            for name, n in bm.most_common():
                print(f"  {n:6}  {name}")

    if args.functions_a and args.functions_b:
        ca = _covdiff_function_counts(ua, args.functions_a)
        cb = _covdiff_function_counts(ub, args.functions_b)
        only_b = sorted(set(cb) - set(ca))
        only_a = sorted(set(ca) - set(cb))
        more_b = sorted((n for n in (set(ca) & set(cb)) if cb[n] > ca[n]), key=lambda n: cb[n] - ca[n], reverse=True)
        result["functions_only_b"] = only_b
        result["functions_only_a"] = only_a
        result["functions_more_b"] = {n: [ca[n], cb[n]] for n in more_b}
        print(f"functions reached only in B: {len(only_b)}; only in A: {len(only_a)}; "
              f"with more blocks in B: {len(more_b)}")
        for n in only_b[:25]:
            print(f"  NEW  {n}  ({cb[n]} blocks)")
        if len(only_b) > 25:
            print(f"  ... (+{len(only_b) - 25} more new functions)")
        for n in more_b[:25]:
            print(f"  +    {n}  ({ca[n]} -> {cb[n]} blocks)")

    if args.export:
        with open(args.export, "w", encoding="utf-8") as f:
            for k in sorted(b_only):
                f.write((f"{k[0]}+0x{k[1]:X}\n" if k[0] else f"0x{k[1]:X}\n"))
        result["export"] = os.path.abspath(args.export)
        print(f"\nB-only addresses -> {os.path.abspath(args.export)}  (module+RVA or raw, for Ghidra/Fathom)")
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            _json.dump(result, f, indent=1)
    return result


# ------------------------------------------------------------------------- predicates --
# Find opaque predicates and dead edges from a block trace: conditional-branch blocks that,
# over the whole run, only ever go ONE way. With --dump the branch is confirmed (capstone) and
# the never-taken target is reported as dead code — the heart of deobfuscating control-flow
# flattening and anti-analysis predicates. Pairs with hre emulate cover (reached vs. dead).

_JCC = {"je", "jz", "jne", "jnz", "jg", "jnle", "jge", "jnl", "jl", "jnge", "jle", "jng",
        "ja", "jnbe", "jae", "jnb", "jb", "jnae", "jbe", "jna", "js", "jns", "jo", "jno",
        "jp", "jpe", "jnp", "jpo", "jcxz", "jecxz", "jrcxz", "loop", "loope", "loopne", "loopz", "loopnz"}

def _block_terminator(md, dp, addr, maxbytes=80):
    """Disassemble from a block start and return the first control-flow instruction (the block's
    terminator), or None."""
    try:
        code = bytes(dp.read(addr, maxbytes))
    except Exception:
        return None
    for insn in md.disasm(code, addr):
        m = insn.mnemonic
        if m in _JCC or m == "jmp" or m.startswith("ret") or m == "call":
            return insn
    return None

def action_predicates(args) -> dict:
    import json as _json, bisect
    regs, x64, records = _read_block_trace(args.trace)
    blocks = [r[0] for r in records]
    succ = {}      # block -> {next_block: count}
    hits = {}
    for i in range(len(blocks) - 1):
        b, n = blocks[i], blocks[i + 1]
        hits[b] = hits.get(b, 0) + 1
        succ.setdefault(b, {})
        succ[b][n] = succ[b].get(n, 0) + 1
    biased = [(b, hits[b], next(iter(succ[b]))) for b in succ
              if len(succ[b]) == 1 and hits[b] >= args.min_hits]
    biased.sort(key=lambda t: -t[1])
    print(f"predicates in {os.path.basename(args.trace)}: {len(blocks)} blocks, "
          f"{len(succ)} branch sites, {len(biased)} always-one-way (>= {args.min_hits} hits)")
    result = dict(ok=True, trace=os.path.abspath(args.trace), blocks=len(blocks),
                  branch_sites=len(succ), biased=len(biased))

    if not args.dump:
        for b, n, s in biased[:30]:
            print(f"  0x{b:X}  x{n}  -> 0x{s:X} (only)")
        if len(biased) > 30:
            print(f"  ... (+{len(biased) - 30} more)")
        print("\n(pass --dump DUMP to confirm the conditional branch and name the dead edge)")
        result["candidates"] = [dict(block=f"0x{b:X}", hits=n, successor=f"0x{s:X}") for b, n, s in biased]
        if args.out:
            _json.dump(result, open(args.out, "w", encoding="utf-8"), indent=1)
        return result

    dumpulator = _load_dumpulator()
    dp = dumpulator.Dumpulator(args.dump, quiet=True)
    try:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_MODE_32
    except Exception:
        print("capstone not available: cannot confirm branches (install capstone).")
        result["error"] = "capstone missing"
        return result
    md = Cs(CS_ARCH_X86, CS_MODE_64 if dp._x64 else CS_MODE_32)
    opaque, dead_targets = [], []
    for b, n, s in biased:
        term = _block_terminator(md, dp, b)
        if term is None or term.mnemonic not in _JCC:
            continue   # not a conditional branch: a flattened dispatcher jmp or straight line, not opaque
        try:
            taken = int(term.op_str, 0)
        except ValueError:
            continue   # indirect conditional (rare) — skip
        fall = term.address + term.size
        if s == taken:
            dead = fall
        elif s == fall:
            dead = taken
        else:
            continue   # the one successor is neither edge (block had an interior jump): skip
        opaque.append(dict(block=f"0x{b:X}", hits=n, branch=f"{term.mnemonic} 0x{taken:X}",
                           at=f"0x{term.address:X}", always=f"0x{s:X}", dead=f"0x{dead:X}"))
        dead_targets.append(dead)
    print(f"\n{len(opaque)} opaque predicate(s) (a conditional branch taken only one way):")
    for o in opaque[:30]:
        print(f"  {o['at']}  {o['branch']}  always -> {o['always']}   dead -> {o['dead']}  (x{o['hits']})")
    if len(opaque) > 30:
        print(f"  ... (+{len(opaque) - 30} more)")
    result["opaque"] = opaque
    if args.export and dead_targets:
        with open(args.export, "w", encoding="utf-8") as f:
            for d in sorted(set(dead_targets)):
                f.write(f"0x{d:X}\n")
        result["export"] = os.path.abspath(args.export)
        print(f"\ndead edges -> {os.path.abspath(args.export)}  (never-taken targets; mark as dead in Ghidra/Fathom)")
    print("A one-way branch over one run can still be input-dependent: confirm with a second trace (emulate diff) before removing code.")
    if args.out:
        _json.dump(result, open(args.out, "w", encoding="utf-8"), indent=1)
    return result


# ------------------------------------------------------------------------------ main --

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="fathom_emu", description="Emulate code from a minidump (dumpulator).",
                                     formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__.split("\n\n", 1)[1])
    parser.add_argument("--result", metavar="FILE", help="write the result as JSON to this file")
    actions = parser.add_subparsers(dest="action", required=True)

    def result_option(sub):
        # accepted after the action too; SUPPRESS keeps the value given before it
        sub.add_argument("--result", metavar="FILE", default=argparse.SUPPRESS, help="write the result as JSON to this file")

    def emulation_options(sub):
        result_option(sub)
        sub.add_argument("dump", help="minidump (.dmp) with full memory, e.g. from Fathom's minidump command")
        sub.add_argument("--thread", help="thread to emulate (default: the thread of the dump's exception, else the first)")
        sub.add_argument("--count", type=lambda t: parse_int(t), default=0, help="stop after this many instructions (0: no limit)")
        sub.add_argument("--trace", metavar="FILE", help="record the instructions to an x64dbg trace (.trace64/.trace32)")
        sub.add_argument("--trace-limit", type=lambda t: parse_int(t), default=0, help="record at most this many instructions")
        sub.add_argument("--text-trace", action="store_true", help="also write dumpulator's text trace (<dump>.trace)")
        sub.add_argument("--syscalls", action="store_true", help="show the system calls and exceptions")
        sub.add_argument("--strict", action="store_true",
                         help="stop at a system call or an instruction the emulator lacks (default: it fails in the program)")
        sub.add_argument("--cpus", type=int, help="processors of the emulated machine (default: those of the dumped machine)")
        sub.add_argument("--seed", type=int, help="seed of the interleaving of the threads (default 1: the same run every time)")
        sub.add_argument("--network", choices=("simulated", "real"),
                         help="simulated (default): names resolve to 192.0.2.x, connections succeed, HTTP answers 200; "
                              "real: through the host's network (only for a program you trust)")
        sub.add_argument("--http-body", metavar="FILE", help="the body of the simulated HTTP responses")
        sub.add_argument("--child-limit", type=lambda t: parse_int(t),
                         help="instructions a child process runs at most (default 50000000)")
        sub.add_argument("--screenshots", metavar="DIR", help="save images (PNG) of the windows of the program in DIR")
        sub.add_argument("--files-out", metavar="DIR",
                         help="save the files the program wrote (they stay in the emulator otherwise) in DIR")
        sub.add_argument("--image", metavar="PE", action="append", default=[],
                         help="after loading, overwrite a module's pages from this PE file on disk "
                              "(force) and reprotect its sections; e.g. a decrypted target.exe "
                              "whose .text the dump still has encrypted. Repeat for several images.")
        sub.add_argument("--inject", metavar="FILE@ADDR", action="append", default=[],
                         help="after loading, write FILE at ADDR with RW then restore RX (so recovered "
                              ".text is present and executable). ADDR is a bare 0xRVA (relative to the "
                              "main module base) or module+0xRVA / module!export / 0xVA. Repeatable.")
        sub.add_argument("--hash", help=argparse.SUPPRESS)  # module hash of the debugged process (trace header)
        sub.add_argument("--module-path", help=argparse.SUPPRESS)  # main module path (trace header)

    sub = actions.add_parser("info", help="threads and modules of a dump")
    result_option(sub)
    sub.add_argument("dump")
    sub.set_defaults(handler=action_info)

    sub = actions.add_parser("call", help="call a function: call DUMP ADDRESS [ARG ...]")
    emulation_options(sub)
    sub.add_argument("address", help="0x..., or module!export")
    sub.add_argument("arguments", nargs="*", help="integers, str:TEXT, wstr:TEXT, buf:SIZE, bytes:HEX")
    sub.set_defaults(handler=action_call)

    sub = actions.add_parser("run", help="run the dumped thread on")
    emulation_options(sub)
    sub.add_argument("--begin", help="start address (default: the thread's instruction pointer)")
    sub.add_argument("--end", help="stop when this address is reached")
    sub.set_defaults(handler=action_run)

    sub = actions.add_parser("missing", help="run the dumped thread (or --script) and report the system calls / "
                                             "APIs it asked for that the emulator lacks: missing DUMP [--json FILE]")
    emulation_options(sub)
    sub.add_argument("--begin", help="start address (default: the thread's instruction pointer)")
    sub.add_argument("--end", help="stop when this address is reached")
    sub.add_argument("--script", metavar="PY", help="run this dp script instead of the thread")
    sub.add_argument("--json", metavar="FILE", help="also write the inventory as JSON to this file")
    sub.set_defaults(handler=action_missing)

    sub = actions.add_parser("script", help="run a Python script with dp (the Dumpulator of the dump)")
    emulation_options(sub)
    sub.add_argument("script")
    sub.add_argument("script_args", nargs=argparse.REMAINDER)
    sub.set_defaults(handler=action_script)

    sub = actions.add_parser("setup", help="install the Python packages the emulator needs (pip)")
    result_option(sub)
    sub.add_argument("--system", action="store_true", help="install for every user, not with --user")
    sub.set_defaults(handler=action_setup)

    sub = actions.add_parser("serve", help="load the dump once, run jobs from a named pipe (Windows)")
    emulation_options(sub)
    sub.add_argument("--pipe", default=r"\\.\pipe\fathom", help=r"named pipe (default \\.\pipe\fathom)")
    sub.add_argument("--detach", action="store_true",
                     help="start the worker as a detached process that outlives this terminal, write a "
                          "pidfile and return at once (for long campaigns)")
    sub.add_argument("--pidfile", metavar="FILE", help="where --detach writes the worker pid (default <dump>.serve.pid)")
    sub.add_argument("--log", metavar="FILE", help="redirect a detached worker's output to this file")
    sub.set_defaults(handler=action_serve)

    sub = actions.add_parser("job", help="send a script to a serve worker: job PIPE SCRIPT [ARG ...]")
    result_option(sub)
    sub.add_argument("pipe", help=r"the worker's pipe, e.g. \\.\pipe\fathom")
    sub.add_argument("script", nargs="?", help="Python script to run in the worker's live dp namespace")
    sub.add_argument("script_args", nargs="*", help="arguments for the script (use -- before option-like args)")
    sub.add_argument("--async", dest="async_", action="store_true",
                     help="submit the script and return a job id at once; collect it later with --status")
    sub.add_argument("--status", action="store_true", help="list async jobs, or one with --job-id")
    sub.add_argument("--job-id", type=int, help="the async job id for --status")
    sub.add_argument("--cancel", type=int, metavar="ID", help="ask the worker to cancel async job ID")
    sub.add_argument("--shutdown", action="store_true", help="tell the worker to exit")
    sub.add_argument("--ping", action="store_true", help="ask the worker for its state")
    sub.add_argument("--timeout", type=float, default=10, help="seconds to wait for the worker (default 10)")
    sub.set_defaults(handler=action_job)

    sub = actions.add_parser("fuzz", help="fuzz a function with a mutated buffer: fuzz DUMP ADDRESS [options]")
    emulation_options(sub)
    sub.add_argument("address", help="0x..., module!export, or module+0xRVA - the function to fuzz "
                                     "(pass '-' with --setup when the setup hook returns the function)")
    sub.add_argument("--buf-arg", type=int, default=0, help="0-based index of the buffer-pointer argument (default 0)")
    sub.add_argument("--len-arg", type=int, default=1, help="0-based index of the length argument (-1 = none; default 1)")
    sub.add_argument("--arity", type=int, default=0, help="total argument count (default: enough for buf/len; rest are 0)")
    sub.add_argument("--seed-file", metavar="FILE", help="seed input bytes (a file)")
    sub.add_argument("--seed-bytes", metavar="HEX", help="seed input as hex (instead of --seed-file)")
    sub.add_argument("--iterations", type=lambda t: parse_int(t), default=200, help="number of runs (default 200)")
    sub.add_argument("--max-len", type=lambda t: parse_int(t), default=0, help="cap mutated length (default: 4x seed, min 64)")
    sub.add_argument("--rng", type=int, default=0, help="RNG seed for reproducible mutations (default 0)")
    sub.add_argument("--guard", choices=("after", "before", "none"), default="after",
                     help="place the input against a PAGE_NOACCESS guard so an out-of-bounds access faults "
                          "at once: after (default, catches overflow past the end), before (underflow), none")
    sub.add_argument("--no-nul", action="store_true", help="do not append a NUL terminator inside the buffer")
    sub.add_argument("--stack", type=lambda t: parse_int(t), default=0,
                     help="run each call on a fresh stack of this many bytes (for recursive/large-frame functions)")
    sub.add_argument("--max-insns", type=lambda t: parse_int(t), default=0,
                     help="cap instructions per call; a call that does not return by then is a 'limit' (hang probe)")
    sub.add_argument("--coverage", action="store_true",
                     help="coverage-guided: keep an input that reaches a new basic block and mutate from the corpus")
    sub.add_argument("--save-noreturn", action="store_true", help="also save inputs that hit the budget without returning")
    sub.add_argument("--out", metavar="DIR", help="save each unique crash's input + crashes.json here")
    sub.add_argument("--corpus", metavar="DIR", help="load extra seeds (e.g. from `solve`) from this dir before fuzzing")
    sub.add_argument("--cmplog", action="store_true",
                     help="input-to-state: on a new-coverage input, solve its comparisons and add the candidates to the corpus (defeats magic numbers)")
    sub.add_argument("--minimize", action="store_true", help="shrink each unique crash's input (ddmin) before saving it")
    sub.add_argument("--setup", metavar="SCRIPT",
                     help="a Python script defining setup(dp, data) -> (fn, args) | args, called after "
                          "restore() each run to build the arguments from the mutated input (reader struct, "
                          "C++ object, several buffers). Lets you fuzz any ABI, not just (buffer, length).")
    sub.add_argument("--snapshot-regions", metavar="WHICH", default="auto",
                     help="bound the snapshot write-capture: auto (default: thread stacks + alloc zone + "
                          "main module + KUSER/TEB/PEB), none/whole (the whole address space -- safe but slower).")
    sub.add_argument("--catch-exceptions", action="store_true",
                     help="count a C++ exception the function RAISES (0xE06D7363) as a clean input "
                          "rejection (status 'guest_exception'), NOT a crash -- it is not dispatched to "
                          "the program's VEH/SEH. The key to fuzzing a parser whose error path throws.")
    sub.add_argument("--guest-exceptions", metavar="CODES",
                     help="comma-separated exception codes to catch like --catch-exceptions (e.g. "
                          "0xE06D7363,0xC000001D to also catch illegal instructions), or 'all'")
    sub.add_argument("--max-seconds", type=lambda t: parse_int(t), default=0,
                     help="stop fuzzing after this many seconds even if --iterations is not reached")
    sub.add_argument("--quiet-bp", action="store_true",
                     help="silence the 'interrupt 3 (#BP)' log lines (a program with int3 anti-debug tricks)")
    sub.add_argument("--no-determinism", action="store_true",
                     help="do NOT freeze the virtual clock before the snapshot (determinism is on by "
                          "default so a time-dependent handler takes the same path every run)")
    sub.add_argument("--alloc-fn", metavar="ADDR",
                     help="emulated ASan: detour the guest's allocator (0x..., module!export, module+0xRVA, "
                          "or 'auto' to locate operator new / malloc / HeapAlloc / RtlAllocateHeap in the "
                          "dump) so every allocation gets PAGE_NOACCESS red-zones -- a 1-byte heap over/"
                          "underflow faults at once, INSIDE the parser, not just the one guarded input buffer")
    sub.add_argument("--free-fn", metavar="ADDR",
                     help="with --alloc-fn: the matching deallocator ('auto' pairs it with the found allocator); "
                          "a freed block is poisoned (use-after-free faults) and quarantined (double-free detected)")
    sub.add_argument("--asan-size-arg", type=int, default=0, help="index of the size argument of --alloc-fn (default 0)")
    sub.add_argument("--asan-ptr-arg", type=int, default=0, help="index of the pointer argument of --free-fn (default 0)")
    sub.add_argument("--asan-guard", choices=("after", "before", "both"), default=None,
                     help="which red-zone to place: after (overflow), before (underflow), both (default: --guard)")
    sub.add_argument("--state", metavar="DIR",
                     help="persist coverage bitmap + distilled corpus + auto-dictionary here, and resume from "
                          "it: a campaign continues where it left off and the corpus is shareable")
    sub.add_argument("--dict", metavar="FILE", dest="dict_file",
                     help="seed the mutation dictionary from a file (one hex-encoded token per line)")
    sub.add_argument("--explain", action="store_true",
                     help="auto-triage each unique crash: re-run under ASan and attach the allocation "
                          "provenance (which buffer it overflows / freed block) and a backward taint slice")
    sub.add_argument("--stats", action="store_true", help="print a live progress line (execs/s, blocks, corpus, crashes)")
    sub.add_argument("--plateau", type=lambda t: parse_int(t), default=0,
                     help="auto-stop after this many seconds with no new coverage or crash")
    sub.add_argument("--structure", metavar="SPEC",
                     help="structure-aware mutation for chunked/TLV formats: 'tlv' (tag+length+payload "
                          "defaults) or a JSON spec file (header/tag_size/len_size/len_endian/order/"
                          "len_includes). Splits the seed into chunks and reorders/dups/truncates them and "
                          "corrupts OR recomputes their length fields -- far past what byte flips reach")
    sub.add_argument("--no-edges", dest="edges", action="store_false", default=True,
                     help="coverage feedback by basic block instead of by edge (branch); edge is the default "
                          "and finds more (distinguishes which way each branch went)")
    sub.add_argument("--no-stack-bucket", dest="stack_bucket", action="store_false", default=True,
                     help="bucket crashes by faulting site only; by default the caller chain (a hash of the "
                          "return addresses) also splits them, so the same crashing instruction reached two "
                          "ways is reported as two crashes")
    sub.add_argument("--replay-corpus", metavar="DIR",
                     help="do not fuzz: replay every file in DIR (and/or --corpus) through the function once, "
                          "report status + coverage per input and the aggregate. Non-regression / triage of a "
                          "saved corpus. Honours --coverage, --setup, ASan (--alloc-fn), --explain")
    sub.set_defaults(handler=action_fuzz)

    sub = actions.add_parser("gen-setup", aliases=["gensetup"],
                             help="generate a --setup harness for a C++ class from the dump's RTTI: gen-setup DUMP CLASS")
    emulation_options(sub)
    sub.add_argument("klass", metavar="CLASS", help="RTTI class name or a unique substring (e.g. 'Decoder' or 'draco::Mesh')")
    sub.add_argument("--vtable-method", type=int, default=0, help="vtable slot (index) to call (default 0)")
    sub.add_argument("--obj-size", type=lambda t: parse_int(t), default=0x100, help="object allocation size (default 0x100)")
    sub.add_argument("-o", "--out", metavar="FILE", help="write the harness here (default: print to stdout)")
    sub.set_defaults(handler=action_gensetup)

    sub = actions.add_parser("solve", help="input-to-state: generate inputs that get past hard checks (magic/length/checksum)")
    emulation_options(sub)
    sub.add_argument("address", help="0x..., module!export, or module+0xRVA - the function to solve "
                                     "(pass '-' with --setup when the setup hook returns the function)")
    sub.add_argument("--buf-arg", type=int, default=0, help="0-based index of the buffer-pointer argument (default 0)")
    sub.add_argument("--len-arg", type=int, default=1, help="0-based index of the length argument (-1 = none; default 1)")
    sub.add_argument("--arity", type=int, default=0, help="total argument count (default: enough for buf/len)")
    sub.add_argument("--seed-file", metavar="FILE", help="seed input bytes (a file)")
    sub.add_argument("--seed-bytes", metavar="HEX", help="seed input as hex")
    sub.add_argument("--guard", choices=("after", "before", "none"), default="after", help="input guard page (default after)")
    sub.add_argument("--no-nul", action="store_true", help="do not append a NUL terminator inside the buffer")
    sub.add_argument("--max-insns", type=lambda t: parse_int(t), default=0, help="cap instructions per call")
    sub.add_argument("--out", metavar="DIR", help="write the candidate seeds + solve.json here (feed to fuzz --corpus)")
    sub.add_argument("--setup", metavar="SCRIPT",
                     help="a Python script defining setup(dp, data) -> (fn, args) | args to build structured "
                          "arguments from the input (same as fuzz --setup); the cmplog hook covers the whole call")
    sub.add_argument("--snapshot-regions", metavar="WHICH", default="auto",
                     help="bound the snapshot write-capture: auto (default) or none/whole")
    sub.add_argument("--catch-exceptions", action="store_true",
                     help="a candidate that makes the parser RAISE (C++ throw 0xE06D7363) is reported "
                          "'guest_exception', not 'fault'")
    sub.add_argument("--guest-exceptions", metavar="CODES",
                     help="comma-separated exception codes to catch (e.g. 0xE06D7363,0xC000001D), or 'all'")
    sub.set_defaults(handler=action_solve)

    sub = actions.add_parser("cover", help="coverage from a block trace: cover TRACE [--dump D] [--functions f] [--vs BASE]")
    result_option(sub)
    sub.add_argument("trace", help="a trace from dp.trace_blocks()")
    sub.add_argument("--dump", help="dump, to break coverage down by module")
    sub.add_argument("--functions", metavar="JSON", help="function list (Sextant/Ghidra export) to break down by function")
    sub.add_argument("--vs", metavar="BASE", help="baseline block trace: report only the blocks new to this run")
    sub.add_argument("--export", metavar="FILE", help="write the covered addresses (one per line) for Ghidra/Fathom")
    sub.add_argument("-o", "--out", dest="out", metavar="JSON", help="write the coverage result as JSON")
    sub.set_defaults(handler=action_cover)

    sub = actions.add_parser("covdiff", help="differential coverage between two traces/versions: covdiff A B [--dump-a DA --dump-b DB] [--functions-a/-b F]")
    result_option(sub)
    sub.add_argument("trace_a", metavar="A", help="baseline block trace (dp.trace_blocks())")
    sub.add_argument("trace_b", metavar="B", help="new block trace to compare against A")
    sub.add_argument("--dump-a", dest="dump_a", help="dump for A: normalise its addresses to module+RVA (give both --dump-a and --dump-b to compare two versions)")
    sub.add_argument("--dump-b", dest="dump_b", help="dump for B: normalise its addresses to module+RVA")
    sub.add_argument("--functions-a", dest="functions_a", metavar="JSON", help="function list for A (Sextant/Ghidra) -- enables per-function diff, matched by name (version-robust)")
    sub.add_argument("--functions-b", dest="functions_b", metavar="JSON", help="function list for B")
    sub.add_argument("--export", metavar="FILE", help="write the B-only addresses (module+RVA, one per line) for Ghidra/Fathom")
    sub.add_argument("-o", "--out", dest="out", metavar="JSON", help="write the covdiff result as JSON")
    sub.set_defaults(handler=action_covdiff)

    sub = actions.add_parser("predicates", help="opaque predicates / dead edges from a block trace: predicates TRACE [--dump D]")
    result_option(sub)
    sub.add_argument("trace", help="a trace from dp.trace_blocks()")
    sub.add_argument("--dump", help="dump, to confirm each branch (capstone) and name the dead edge")
    sub.add_argument("--min-hits", type=int, default=2, help="only branch sites seen at least this many times (default 2)")
    sub.add_argument("--export", metavar="FILE", help="write the dead (never-taken) targets, one per line, for Ghidra/Fathom")
    sub.add_argument("-o", "--out", dest="out", metavar="JSON", help="write the result as JSON")
    sub.set_defaults(handler=action_predicates)

    sub = actions.add_parser("diff", help="first divergence between two block traces: diff A B [--dump D]")
    result_option(sub)
    sub.add_argument("trace_a", metavar="A", help="a trace from dp.trace_blocks()")
    sub.add_argument("trace_b", metavar="B", help="another trace from dp.trace_blocks()")
    sub.add_argument("--dump", help="dump to disassemble the diverging blocks from")
    sub.set_defaults(handler=action_diff)

    sub = actions.add_parser("taint", help="byte-level taint: which code/branches/sinks a function's input reaches")
    emulation_options(sub)
    sub.add_argument("address", help="0x..., module!export, or module+0xRVA - the function to taint")
    sub.add_argument("--buf-arg", type=int, default=0, help="0-based index of the buffer-pointer argument (default 0)")
    sub.add_argument("--len-arg", type=int, default=1, help="0-based index of the length argument (-1 = none; default 1)")
    sub.add_argument("--arity", type=int, default=0, help="total argument count (default: enough for buf/len)")
    sub.add_argument("--seed-file", metavar="FILE", help="input bytes to mark (a file)")
    sub.add_argument("--seed-bytes", metavar="HEX", help="input bytes to mark as hex")
    sub.add_argument("--max-len", type=lambda t: parse_int(t), default=0, help=argparse.SUPPRESS)
    sub.add_argument("--guard", choices=("after", "before", "none"), default="none", help="input guard page (default none)")
    sub.add_argument("--target", help="an address; report whether the tainted run reaches it")
    sub.add_argument("--max-insns", type=lambda t: parse_int(t), default=0, help="cap instructions stepped (default 200000)")
    sub.add_argument("--snapshot-regions", metavar="WHICH", default="auto", help="snapshot write-capture: auto (default) or none/whole")
    sub.add_argument("--slice", action="store_true", help="for each branch/sink, print the backward dataflow slice (input -> point)")
    sub.set_defaults(handler=action_taint)

    sub = actions.add_parser("solvesym", aliases=["solve-sym"],
                             help="concolic (z3): inputs that flip symbolic branches / get past arithmetic gates")
    emulation_options(sub)
    sub.add_argument("address", help="0x..., module!export, or module+0xRVA - the function to solve")
    sub.add_argument("--buf-arg", type=int, default=0, help="0-based index of the buffer-pointer argument (default 0)")
    sub.add_argument("--len-arg", type=int, default=-1, help="0-based index of the length argument (-1 = none; default -1)")
    sub.add_argument("--arity", type=int, default=0, help="total argument count (default: enough for buf/len)")
    sub.add_argument("--seed-file", metavar="FILE", help="seed input bytes (a file)")
    sub.add_argument("--seed-bytes", metavar="HEX", help="seed input as hex")
    sub.add_argument("--guard", choices=("after", "before", "none"), default="none", help="input guard page (default none)")
    sub.add_argument("--target", help="an address to try to reach; candidates are checked against it")
    sub.add_argument("--max-insns", type=lambda t: parse_int(t), default=0, help="cap instructions per run (default 20000)")
    sub.add_argument("--max-cands", type=int, default=32, help="max candidate inputs to emit (default 32)")
    sub.add_argument("--snapshot-regions", metavar="WHICH", default="auto", help="snapshot write-capture: auto (default) or none/whole")
    sub.add_argument("--out", metavar="DIR", help="write solved inputs + solvesym.json here")
    sub.set_defaults(handler=action_solvesym)

    sub = actions.add_parser("annotate", help="runtime-annotated trace: each instruction with its operands' concrete values")
    emulation_options(sub)
    sub.add_argument("address", help="0x..., module!export, or module+0xRVA - the function to run")
    sub.add_argument("--buf-arg", type=int, default=0, help="0-based index of the buffer-pointer argument (default 0)")
    sub.add_argument("--len-arg", type=int, default=1, help="0-based index of the length argument (-1 = none; default 1)")
    sub.add_argument("--arity", type=int, default=0, help="total argument count (default: enough for buf/len)")
    sub.add_argument("--seed-file", metavar="FILE", help="input bytes (a file)")
    sub.add_argument("--seed-bytes", metavar="HEX", help="input bytes as hex")
    sub.add_argument("--max-len", type=lambda t: parse_int(t), default=0, help=argparse.SUPPRESS)
    sub.add_argument("--guard", choices=("after", "before", "none"), default="none", help="input guard page (default none)")
    sub.add_argument("--max-insns", type=lambda t: parse_int(t), default=0, help="cap instructions (default 200000)")
    sub.add_argument("--max-rows", type=int, default=600, help="max distinct instructions to report (default 600)")
    sub.add_argument("--snapshot-regions", metavar="WHICH", default="auto", help="snapshot write-capture: auto (default) or none/whole")
    sub.set_defaults(handler=action_annotate)

    sub = actions.add_parser("protections", help="report anti-analysis techniques a run exercised (cpuid/rdtsc/traps/integrity/PEB)")
    emulation_options(sub)
    sub.add_argument("address", help="0x..., module!export, or module+0xRVA - the function to run")
    sub.add_argument("--buf-arg", type=int, default=0, help="0-based index of the buffer-pointer argument (default 0)")
    sub.add_argument("--len-arg", type=int, default=1, help="0-based index of the length argument (-1 = none; default 1)")
    sub.add_argument("--arity", type=int, default=0, help="total argument count (default: enough for buf/len)")
    sub.add_argument("--seed-file", metavar="FILE", help="input bytes (a file)")
    sub.add_argument("--seed-bytes", metavar="HEX", help="input bytes as hex")
    sub.add_argument("--max-len", type=lambda t: parse_int(t), default=0, help=argparse.SUPPRESS)
    sub.add_argument("--guard", choices=("after", "before", "none"), default="none", help="input guard page (default none)")
    sub.add_argument("--max-insns", type=lambda t: parse_int(t), default=0, help="cap instructions (default 2000000)")
    sub.add_argument("--snapshot-regions", metavar="WHICH", default="auto", help="snapshot write-capture: auto (default) or none/whole")
    sub.set_defaults(handler=action_protections)

    sub = actions.add_parser("observe-struct", aliases=["observe_struct"],
                             help="recover a struct's field layout from the offsets a function reads/writes")
    emulation_options(sub)
    sub.add_argument("address", help="0x..., module!export, or module+0xRVA - the function to run")
    sub.add_argument("--struct-arg", type=int, default=0, help="0-based index of the struct-pointer argument (default 0)")
    sub.add_argument("--struct-size", type=lambda t: parse_int(t), default=0x100, help="bytes of the struct window to watch (default 0x100)")
    sub.add_argument("--buf-arg", type=int, default=-1, help="0-based index of an input-buffer argument (-1 = none)")
    sub.add_argument("--len-arg", type=int, default=-1, help="0-based index of the length argument (-1 = none)")
    sub.add_argument("--arity", type=int, default=0, help="total argument count (default: enough for the given args)")
    sub.add_argument("--seed-file", metavar="FILE", help="input bytes for buf-arg (a file)")
    sub.add_argument("--seed-bytes", metavar="HEX", help="input bytes for buf-arg as hex")
    sub.add_argument("--max-insns", type=lambda t: parse_int(t), default=0, help="cap instructions (default 200000)")
    sub.add_argument("--snapshot-regions", metavar="WHICH", default="auto", help="snapshot write-capture: auto (default) or none/whole")
    sub.set_defaults(handler=action_observe_struct)

    args = parser.parse_args(argv)
    result: dict = dict(ok=False)
    code = 1
    try:
        result = args.handler(args)
        code = 0 if result.get("ok") else 1
    except SystemExit as e:
        if isinstance(e.code, str):
            print(e.code, file=sys.stderr)
            result = dict(ok=False, error=e.code)
        else:
            raise
    except Exception as e:
        if type(e).__name__ == "MinidumpFormatError":  # a dump the emulator cannot load: its message only
            print(f"error: {e}", file=sys.stderr)
        else:
            import traceback
            traceback.print_exc()
        result = dict(ok=False, error=f"{type(e).__name__}: {e}")
    finally:
        if args.result:
            try:
                # serialized first: a value json cannot write becomes text instead of a cut file
                text = json.dumps(result, indent=1, default=str)
            except Exception as e:
                print(f"the result could not be written as JSON: {type(e).__name__}: {e}")
                text = json.dumps(dict(ok=False, error=f"result not serializable: {e}"))
            with open(args.result, "w", encoding="utf-8") as f:
                f.write(text)
    sys.stdout.flush()
    return code


if __name__ == "__main__":
    sys.exit(main())
