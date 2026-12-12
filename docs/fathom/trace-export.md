> 🇫🇷 [Version française](trace-export.fr.md) · [← README](../../README.md) · [Documentation](../../README.md#documentation)

# TraceExport: exporting traces

```
TraceExport trace_file, output_file[, format[, slide]][, regs=...][, thread=...][, snapshot=...]
```

| Argument | Description |
|---|---|
| `trace_file` | trace to read: `.trace64` with x64dbg, `.trace32` with x32dbg, or a `.ftt` |
| `output_file` | created file (overwritten if it exists) |
| `format` | `json`, `csv`, `tenet`, `frinet` or `ftt`. Without this 3rd argument: `csv` if the name ends in `.csv`, `frinet` if it ends in `.tenet`, `ftt` if it ends in `.ftt`, otherwise `json` |
| `slide` | `frinet` only, optional: ASLR slide (runtime base of the traced module, e.g. `mod.main()`). Default: base of the debugged module if the trace belongs to it, otherwise none |
| `regs=` | registers written by `json`, `csv` and `ftt` (verbosity): `gpr` (default), `fpu` (x87), `sse` (xmm, mxcsr), `avx` (+ upper ymm halves), `all`, or `fpu+sse`… |
| `thread=` | export only that thread's timeline (e.g. `thread=tid()`) |
| `snapshot=` | `ftt`: instructions between two memory snapshots (default `.65536`) |

After the command, **`$result`** holds the number of exported instructions. The command **does not need a process being debugged**: it also works to convert old traces, and inside `headless.exe`.

## JSON format

```json
{
"version": 1,
"arch": "x64",
"path": "C:\\target.exe",
"hash": "0x5DD5453A5460CC36",
"instructions": [
{"index": 1, "thread": 21712, "address": "0x7FF757A81290", "module": "target.exe", "bytes": "E8 4B 02 00 00",
 "disasm": "call 0x00007FF757A814E0",
 "regs": {"rax": "0x7FF757A8128C", "rcx": "0x6254684000", "...": "...", "rip": "0x7FF757A81290", "rflags": "0x202"},
 "mem": [{"address": "0x625451F978", "old": "0x0", "new": "0x7FF757A81295"}]}
]
}
```

| Field | Content |
|---|---|
| `index` | instruction number in the trace (0, 1, 2...) |
| `thread` | thread id (decimal) |
| `address` | instruction address |
| `module` | module containing the address; present only if the trace belongs to the process being debugged |
| `bytes`, `disasm` | bytes and disassembly (Zydis) |
| `regs` | general registers, instruction pointer and flags **before** executing the instruction (`rax`…`r15`, `rip`, `rflags` on 64-bit; `eax`…`edi`, `eip`, `eflags` on 32-bit) |
| `mem` | the instruction's memory accesses: address, value before, value after (in pointer-sized blocks) |

Addresses and values are **hex strings**: a 64-bit integer does not fit in a standard JSON number. In Python: `int(value, 16)`. One instruction is written per line, so you can also `grep` the file.

## CSV format

One line per instruction, columns `index,thread,address,module,bytes,disasm,<registers>,memory`. The `memory` column lists accesses separated by `;`: `address:value` if memory was unchanged (read), `address:before->after` if it was modified. The file opens directly in Excel or with `pandas.read_csv`.

## Tenet and Frinet formats (IDA Pro trace explorers)

[Tenet](https://github.com/gaasedelen/tenet) (ret2) and [Frinet](https://github.com/synacktiv/frinet) (Synacktiv) are IDA Pro plugins to step **backwards and forwards** through an execution trace, set memory breakpoints across time and seek to the instruction that wrote a register. Both read the same human-readable text trace: one line per instruction, comma-separated `name=0xvalue` entries — the registers that changed since the previous line (all of them on the first line), the instruction pointer, and memory accesses as `mr=0xaddress:bytes` (read / unchanged) or `mw=0xaddress:bytes` (modified), `bytes` being the content after execution in memory order. Flags are not exported (neither tool reads them).

```
TraceExport C:\traces\sample.trace64, C:\traces\sample.log, tenet
TraceExport C:\traces\sample.trace64, C:\traces\sample.tenet, frinet, mod.main()
```

| | `tenet` | `frinet` |
|---|---|---|
| A line is | the state **before** its instruction, with the memory accessed by the previous one (Tenet's reference tracers) | the instruction, with the registers **after** it and the memory it accessed (Frinet tracer) |
| Order | changed registers, then `rip`/`eip` last | `rip` first, then changed registers, then memory |
| Header | — | `slide=0x…` (ASLR slide, used to rebase the trace on the IDA database) |
| Architectures | x86 and x64 | x64 only (the Frinet plugin only reads `rip`/`pc`) |
| Open with | IDA: *File > Load file > Tenet trace file* | `frinet index --format tenet sample.tenet sample.db`, then IDA: *File > Load file > Open Frinet DB* |

```
rax=0x7ff7fa51128c,rcx=0xcee8e5b000,…,r15=0x0,rip=0x7ff7fa51128c          ← tenet
rsp=0xcee90fff18,rip=0x7ff7fa5114e0,mr=0xcee90fff20:0000000000000000,mw=0xcee90fff18:951251faf77f0000

slide=0x7ff7fa510000                                                      ← frinet
rip=0x7ff7fa51128c,rax=0x7ff7fa51128c,…,rsp=0xcee90fff20,…
rip=0x7ff7fa511290,rsp=0xcee90fff18,mr=0xcee90fff20:0000000000000000,mw=0xcee90fff18:951251faf77f0000
```

Limits: x64dbg stores each memory access as one pointer-sized value, so an access may cover more bytes than the operand; a multi-thread trace is written as a single timeline in the text formats unless `thread=` selects one (the `.ftt` format keeps one timeline per thread); in `tenet`, the memory of the last instruction is lost (no following line), and in `frinet` the registers after the last instruction (or before a thread switch) are unknown.

## How it works internally

[`src/dbg/TraceExport.cpp`](../../src/dbg/TraceExport.cpp) streams the file (constant memory, whatever the trace size):

1. checks the `TRAC` header and its JSON (version 1, same architecture as the debugger), or opens a `.ftt` through its index;
2. for each instruction block, applies the changed registers to the current state (registers are delta-encoded), reads the memory accesses, then disassembles the bytes;
3. reads the context-switch markers (user block 0x81) and skips the other user blocks (type ≥ 0x80) allowed by the format;
4. writes the JSON, CSV, Tenet, Frinet or `.ftt` output as it goes (Tenet/Frinet keep the previous instruction to place memory accesses and post-execution registers on the right line; `.ftt` buffers one chunk per thread and writes the memory snapshots and the index).

Safety: an output file identical to the input file is refused (it would be overwritten); a trace **still being recorded** can be exported, its incomplete last block is skipped with a warning; a corrupt file gives a precise message stating after how many instructions.

Limits: Tenet and Frinet only get the general registers (the other registers need `json`, `csv` or `ftt` with `regs=`); a 32-bit trace must be exported with x32dbg and vice versa.

Command docs: [`docs/commands/tracing/TraceExport.md`](../../docs/commands/tracing/TraceExport.md). Automated test: [`src/tests/trace_export/`](../../src/tests/trace_export).
