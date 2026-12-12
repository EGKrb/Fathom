> 🇫🇷 [Version française](triton.fr.md) · [← README](../../README.md) · [Documentation](../../README.md#documentation)

# Symbolic execution: Triton

The **Triton plugin** ([`triton/`](../../triton/README.md)) brings [Triton](https://github.com/JonathanSalwan/Triton), the dynamic binary analysis library by Jonathan Salwan and Quarkslab, into Fathom: **symbolic execution**, **taint analysis** and **SMT solving** with Z3, through the `sym.*` and `taint.*` commands, on two sources:

- **the debuggee** (`sym.start`): Triton starts from the current thread's state, reads the process memory as it needs it and executes the code itself: the debuggee **does not move**;
- **a recorded trace** (`sym.trace`, `.ftt` or `.trace64` / `.trace32`): each recorded instruction is replayed with the values the trace holds, so a real execution (API calls and other threads included) is analyzed afterwards.

What for: find **the input that passes a check** (serial, password, magic value) and write it into the debuggee, take **the other side of a branch**, see **what a value is computed from**, **simplify obfuscated arithmetic** (MBA), **follow an input** through the code.

```
sym.start                       // at the entry of check(serial): a Triton session on the current state
sym.mem rcx, 8, serial          // the 8 bytes of the serial become variables serial_0..serial_7
sym.run                         // Triton runs check() to its return (the debuggee stays here)
sym.solve eax, 1                // Z3: the serial for which check() returns 1 (bytes and text in the log)
sym.apply                       // written into the debuggee: running check() natively now returns 1
sym.branches                    // the branches that depended on the serial; sym.flip n takes the other side
sym.synth eax                   // (x ^ y) + 2 * (x & y)  ->  (y + x) & 0xffffffff
```

| Command | Effect |
|---|---|
| `sym.start` / `sym.trace file[, seq[, thread]]` / `sym.stop` / `sym.info` | a session on the debuggee's current thread / on a trace from instruction `seq` / end / state |
| `sym.reg reg[, name]`, `sym.mem address, size[, name]`, `sym.memvar address, size[, name]` | makes a register, bytes (one variable each) or a 1 to 8-byte integer symbolic |
| `taint.reg`, `taint.mem`, `untaint.*`, `sym.concrete` | taints / untaints, drops symbolic data |
| `sym.step [count]`, `sym.run [end[, count]]` | executes; without `end`, until the current function returns (debuggee) or to the end of the thread's trace |
| `sym.expr`, `sym.smt`, `sym.synth`, `sym.slice` `reg \| address[, size]` | the expression (simplified by Z3), in SMT-LIB, synthesized, the instructions it comes from |
| `sym.vars`, `sym.branches`, `sym.list [count]`, `sym.mark` / `sym.unmark` | symbolic variables, symbolic branches, instructions on symbolic / tainted data (commented in the disassembly) |
| `sym.solve target, value[, size]`, `sym.flip n`, `sym.reach address`, `sym.apply` | the input for a value / the other side of a branch / an address; writes it into the debuggee |

Arguments are evaluated in the session's state (registers after `sym.run` or at the trace's position). Triton stops at system calls (it does not run the kernel: the emulator is the tool for whole programs) and runs one thread. Z3 4.16 ships as `libz3.dll` next to the plugin; Triton, Capstone 5.0.7 and Z3 are built and pinned by [`triton/build.ps1`](../../triton/build.ps1). Full documentation: [`triton/README.md`](../../triton/README.md).

The plugin also finds and simplifies **virtualized code** in traces (`vm.detect`, `vm.simplify`: the method of VMHunt), see the next section.

Automated test: [`triton/tests/test_triton.py`](../../triton/tests/test_triton.py) (headless, x64 and x32, 20 assertions: a serial solved, applied and accepted natively, a branch flipped, an MBA expression synthesized to `x + y`, taint, a recorded trace replayed and its serial solved).
