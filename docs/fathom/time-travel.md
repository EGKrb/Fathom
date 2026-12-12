> 🇫🇷 [Version française](time-travel.fr.md) · [← README](../../README.md) · [Documentation](../../README.md#documentation)

# Time Travel: exploring a trace backward

A trace converted to the **`.ftt`** format (Fathom Time Travel, [`docs/developers/ftt.md`](../../docs/developers/ftt.md)) can be explored backward and forward **inside the debugger**, like a time-travel debugging session:

```
StartTraceRecording "C:\traces\target.trace64"
TraceIntoConditional 0, .100000
StopTraceRecording
TraceExport "C:\traces\target.trace64", "C:\traces\target.ftt", ftt, regs=all
tt.open "C:\traces\target.ftt"        // or open it from the Time Travel tab
```

What the format stores:

- **one timeline per thread**, synchronized by a global sequence number, so the state of every thread is known at any instant and you can jump from one thread to another at instant T;
- explicit **context-switch markers** (timestamped when the recorder wrote them);
- **strict deltas**: a full register keyframe per chunk, then only the registers that changed, and only the memory content not already known;
- **memory snapshots** at regular intervals (`snapshot=`), so the memory at any instant is rebuilt from the last snapshot plus a bounded replay;
- **LZ4-compressed chunks and an index** at the end of the file, for direct access to any instruction;
- the **registers at the verbosity you choose** (`regs=gpr`, `fpu`, `sse`, `avx`, `all`).

## Time Travel tab (GUI)

The 64-bit ExtraCmds plugin adds a **Time Travel** tab (in `ExtraCmdsGui.dll`, next to it, built with Qt):

- **Open a trace…** — a `.ftt`, or a `.trace64` / `.trace32` recorded by x64dbg (converted on the fly with every register);
- **per-thread timelines**: one lane per thread, the red line is the position; click a lane to see **that thread at that instant**;
- navigation: start / end, previous / next instruction **of all threads** (◀◀ ▶▶) or **of the viewed thread** (◀ ▶), go to instruction n;
- the **instructions around the position** (context switches highlighted, optionally the viewed thread only), double-click to go there;
- the viewed thread's **registers**, changes made by its previous instruction in red, general purpose / x87 / SSE / all;
- the **memory at that instant** (address or register, `csp` by default): `??` unknown, lowercase = value read later (inferred);
- **previous / next execution** of an address, **previous / next write** to an address (the "who wrote this?" question);
- **Show in CPU** when the process being debugged is the one the trace was recorded from.

Nothing touches the debugged process: the tab only reads the trace.

## Commands

The same navigation in scripts and `headless.exe` (ExtraCmds, x64 and x32: the plugin itself does not use Qt); the tab follows the commands. `$result` is set to the position (or to the value read).

| Command | Effect |
|---|---|
| `tt.open file` / `tt.close` / `tt.info` | open a `.ftt` (or convert a `.trace64`), close it, summary, threads and thread order |
| `tt.seek n` | go to instruction n (global sequence number) |
| `tt.next [n]` / `tt.prev [n]` | n instructions forward / backward, all threads |
| `tt.tnext [n]` / `tt.tprev [n]` | n instructions forward / backward in the viewed thread |
| `tt.thread tid` | view another thread at the same instant |
| `tt.regs [all]` | the viewed thread's registers (`*` = changed); `$result` = instruction pointer |
| `tt.mem address[, size]` | memory at that instant; `$result` = first pointer-sized value |
| `tt.find address` / `tt.findback address` | next / previous execution of an address |
| `tt.write address[, size]` / `tt.writenext ...` | previous / next write to memory |
| `tt.show` | bring the Time Travel tab to the front |

## Recording

Traces come from x64dbg's recorder (single-stepping, `StartTraceRecording`): the debugger stops the program at every instruction. It is about **2.5 times faster than in Fathom 1.2.0** (about 11,800 recorded instructions per second instead of 4,700 with `TraceIntoConditional` on the reference machine; 19,000 instead of 8,900 without recording). While a debug event is handled, every thread of the program is frozen: TitanEngine now reads a thread context once per event instead of once per register, uses the thread handles it already has and no longer suspends frozen threads, and the recorder writes its records in blocks instead of one write per instruction. Setting `Engine` / `ContextCache` to 0 restores the previous behavior. It is still single-stepping: suited to functions, code fragments and challenges rather than to whole programs.

Two options keep single-stepping on the code being studied:

- **`TraceSetSkip system`** (or `TraceSetSkip only, mymodule.dll`) runs the calls into the modules that are not traced at full speed: the call is stepped over and recorded as one instruction, marked in the trace and in the JSON export (`skip`). On a loop calling `wsprintfA`, `lstrlenA` and `GetTickCount64`, then `qsort`, recording the function goes from 255,571 to 69,711 instructions and from 20.3 s to 5.5 s; what remains is the program's own code. The code of a skipped call is not recorded, nor the callbacks it makes into the traced code.
- While trace recording is on, the registers (AVX included) are read in one system call per instruction: about 12% faster.

By default (`TraceSetThreads current`), the recorder steps one thread while the others run freely, so the order of the instructions of several threads in the trace is the order the debugger observed. To tell when it is exact, the recorder samples every thread (CPU time and user-mode registers) when the recording starts and stops, at each context switch and every 4096 instructions. An interval in which no other thread executed code has an **exact** order; otherwise the order is **approximate** and the threads that ran outside the trace are listed with their CPU cycles: `tt.info`, the tooltips of the context switches in the Time Travel tab, the `cpu` member of the JSON export, `$result1` / `$result2` of `TraceExport`. Threads that only woke up in the kernel (the suspensions of the debugger wake waiting threads) do not make it approximate.

**`TraceSetThreads all`** single-steps every thread, including those created during the trace: each instruction of each thread is recorded, in the order of the debug events, and written once it executed (its memory is read after it, whatever the other threads did in between). On a program whose four workers increment a shared counter with an interlocked instruction between a critical section and a spin loop, the 800 increments are all recorded and follow each other in the global order (0 → 1 → … → 800) in 64-bit; in 32-bit (WoW64), 792 to 800 of them depending on the run, a few calls of one thread escaping the trace. The threads still run in parallel: two threads that execute an instruction at the same time on two processors are only ordered by their debug events, and the value read after the first one can already include the write of the second (about a quarter of the increments when three workers do nothing else, test `trace_all_threads`). A thread that loses its trap flag without reporting it (`NtContinue` at the start of a thread or after an exception) is armed again within a few events. Use `tid()` in the break condition to stop on one thread. Dynamic binary instrumentation and Intel PT are not used: Intel PT needs an Intel processor and a kernel driver.
