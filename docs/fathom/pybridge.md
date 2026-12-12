> 🇫🇷 [Version française](pybridge.fr.md) · [← README](../../README.md) · [Documentation](../../README.md#documentation)

# pybridge: driving x64dbg from Python

```
 Python script                         x64dbg / headless.exe
 x64dbg_bridge.py   ── TCP 127.0.0.1:27041 ──►  pybridge.dp64 plugin
 (standard library        one JSON request       (server thread)
  only)                   per line                     │
                    ◄── one JSON response ──   x64dbg API: commands,
                                               expressions, memory...
```

The plugin opens a server **on the local interface only** (127.0.0.1) and translates each request into an x64dbg API call. The Python client has **no dependencies**.

## Getting started

- `Debugger.launch(x64dbg_dir)` starts `headless.exe` (or `x64dbg.exe` with `gui=True`) with the `X64DBG_PYBRIDGE_PORT` variable, which starts the server automatically, then connects to it. At the end of the `with` block, debugging is stopped and `headless.exe` closed.
- In an already-open x64dbg: command `pybridge.start` (optional decimal port, 27041 by default), then `Debugger()` in Python. Also: `pybridge.stop`, `pybridge.status`.

```python
import sys
sys.path.insert(0, r"C:\Tools\x64dbg\release\pybridge\python")
from x64dbg_bridge import Debugger

with Debugger.launch(r"C:\Tools\x64dbg\release") as dbg:
    dbg.init(r"C:\Windows\System32\whoami.exe")           # start and wait for the first pause

    # Breakpoint that logs without stopping
    dbg.set_breakpoint("kernelbase.CreateFileW", break_=False,
                       log="CreateFileW({utf16@arg.get(0)})")

    # Breakpoint that stops
    dbg.set_breakpoint("kernelbase.LoadLibraryExW")
    if dbg.run(wait=True, timeout=10):
        print("DLL:", dbg.read_string(dbg.eval("arg.get(0)"), wide=True))
        print(dbg.regs())
        for ins in dbg.disasm("cip", 5):
            print(hex(ins["address"]), ins["text"])
```

## Python API

| Category | Method | Description |
|---|---|---|
| Session | `Debugger.launch(dir, arch="x64", gui=False, port, log_file)` | start x64dbg and connect |
| | `init(path, arguments, cwd)` / `attach(pid)` | launch / attach, wait for the first pause |
| | `stop()`, `close()` | stop debugging / close the session |
| Execution | `run(wait=False, timeout=10, pass_exceptions=False)` | resume; with `wait=True`, returns `True` if the program stopped again |
| | `pause()`, `step_into()`, `step_over()`, `step_out()` | return `True` once paused |
| | `wait(timeout)`, `state()` | wait for a pause; state `{debugging, running, cip}` |
| Registers | `regs()`, `reg(name)`, `set_reg(name, value)` | general registers, IP, flags |
| Memory | `read(addr, size)`, `write(addr, bytes)`, `read_ptr(addr)`, `read_string(addr, wide)`, `is_valid(addr)` | read/write (up to 64 MB per call) |
| | `disasm(addr, n)` | `n` instructions: address, size, text, bytes |
| Breakpoints | `set_breakpoint(addr, condition, log, command, break_, singleshot)` | software, with condition, automatic log text and command |
| | `set_hardware_breakpoint(addr, kind="x"/"w"/"r", size)`, `delete_breakpoint(addr)` | hardware; delete (all if `addr` omitted) |
| Traces | `trace(file, condition, max_steps, step_over)` | trace (and record) until the condition |
| | `export_trace(trace, output, fmt, slide)` | `TraceExport` (`fmt`: `json`, `csv`, `tenet`, `frinet`, `ftt`); returns the number of instructions |
| Emulation | `emulate_call(addr, *args, trace=False)` | `emu.call`: the function called in the emulator; returns its return value (`args`: integers, expressions, `"str:..."`, `"wstr:..."`, `"buf:N"`, `"bytes:HEX"`) |
| | `emulate_run(end=0, count=0, trace=False)` | `emu.run`: the current thread run on in the emulator; returns where it stopped |
| | `minidump(path)`, `emulator(dump=None, **options)` | saves the debuggee to a minidump; `emulator()` returns a `dumpulator.Dumpulator` of it in the client process |
| Commands | `cmd("text")`, `command(name, *args)`, `eval(expr)`, `result` | any x64dbg command; `command()` escapes text arguments |

Addresses and values accept an **integer** or an **x64dbg expression** (string); results are Python integers. Errors (unreadable memory, invalid expression, refused command) raise `BridgeError` with the x64dbg message.

## Bundled examples ([`pybridge/examples/`](../../pybridge/examples))

| Script | What it does |
|---|---|
| `api_monitor.py target.exe` | logs calls to CreateFileW, CreateProcessW, LoadLibraryExW, VirtualAlloc, VirtualProtect, WriteProcessMemory... with their arguments, without stopping the program |
| `trace_to_json.py target.exe --steps 20000 --out dir` | traces from the entry point, exports to JSON/CSV, prints the most-executed instructions and the number of memory writes |
| `dump_memory.py --target target.exe --addr "mod.base(target.exe)" --size "mod.size(target.exe)" --out m.bin` | saves a memory region (or `--pid` for an existing process, `--at` to wait for an address) |
| `step_log.py target.exe --count 50` | single-steps, printing the registers each instruction changed |

The examples use the x64dbg given by `--x64dbg` or the `X64DBG_DIR` environment variable.

## Protocol (for other languages)

One JSON request per line, one JSON response per line:

```
→ {"id": 1, "method": "mem_read", "params": {"addr": "rsp", "size": 16}}
← {"id": 1, "result": "00000000000000009512A857F77F0000"}
→ {"id": 2, "method": "mem_read", "params": {"addr": 0, "size": 4}}
← {"id": 2, "error": "cannot read memory"}
```

Methods: `ping`, `cmd`, `eval`, `state`, `wait`, `run`, `pause`, `step_into`, `step_over`, `step_out`, `stop`, `regs`, `reg_get`, `reg_set`, `mem_read`, `mem_write`, `mem_valid`, `disasm` (parameters in [`pybridge/src/api.cpp`](../../pybridge/src/api.cpp)).

## Security and limits

- **Any local program that connects to the port controls the debugger** (read/write the debugged process memory, run commands). The server listens on 127.0.0.1 only and starts on demand only; don't leave it running needlessly.
- One client at a time; requests are handled in order.
- `run()` does not block by default: use `wait=True` or `wait()` with a timeout, then `pause()` if needed.
