# NoVmp and VTIL in Fathom

- `NoVmp/`: [NoVmp](https://github.com/can1357/NoVmp) (branch `master`, taken on 2026-11-25), GPL-3.0, without its
  `assets/` and its git submodules (VTIL-Core and linux-pe come from below).
- `VTIL-Core/`: [VTIL-Core](https://github.com/vtil-project/VTIL-Core) (branch `master`, taken on 2026-11-25),
  BSD-3-Clause, without `Sample Routines/` (one of them is in `../tests/`).
- linux-pe: fetched by `../CMakeLists.txt` at the commit NoVmp's submodule pins (`30aae563`, no branch holds it
  any more: GitHub's archive of it, SHA-256 pinned).

NoVmp was written against an older VTIL (the commit `25861ca` of its submodule). **Changes** to NoVmp for the
VTIL of today, where a routine owns its blocks (`std::unique_ptr`) and `routine::clone()` returns a
`std::unique_ptr`:

- `NoVmp/demo_compiler.hpp`: `block.get() == rtn->entry_point`, `explored_blocks[...].get()` (twice),
  `backup = rtn->clone()`;
- `NoVmp/vmprotect/vtil_lifter.cpp`: `explored_blocks[ entry_vip ].get()`.


**Changes for x86** (Fathom's port: `NoVmp32.exe`, NoVmp built as a 32-bit program, where VTIL's native
architecture is x86):

- `NoVmp/vmprotect/native.hpp` (new): what depends on the native architecture (register size, native registers,
  `pushfd`/`pushfq`, PE32/PE32+ headers, TEB segment, self-references of the image, relocated loads, base of the
  virtual instruction pointer, which `-vipbase` sets);
- `NoVmp/vmprotect/architecture.cpp`, `subroutines.cpp`, `vtil_lifter.cpp`, `il2vtil.cpp`, `image_desc.hpp`,
  `deobfuscator.hpp`, `vm_state.hpp`: the 8-byte sizes, `rsp`/`rax`/... and `gs:` replaced by those of
  `native.hpp`; the context saved at the VM entry has 8 + 2 slots on x86;
- `NoVmp/emulator/emulator.cpp`: the native emulator in x86 assembly for the 32-bit build (the x64 shellcode is
  unchanged); `NoVmp/emulator/rwx_allocator.cpp`: `_WIN32` instead of `_WIN64`;
- `NoVmp/main.cpp`: the `-vipbase` option; the demo compiler (x64 code generation) is left out of the x86 build.

VTIL, for x86: `VTIL-Architecture/routine/basic_block.cpp` assembles `vemit` with the x86 assembler when the
routine's architecture is x86 (it only handled amd64).

**VMProtect version handling** (`NoVmp/vmprotect/subroutines.cpp`, `parse_vmenter`):

- on x86 the relocation load is `mov r32, imm32`, which also matches a junk `mov edi, 0`; it now requires the
  immediate to be an address inside the image (its real or preferred base). x64's `movabs` is unchanged;
- VMProtect 3.6 – 3.11 save the context at the VM entry by a mix of `push r` and `mov [rsp + off], r` and have no
  such reloc load in the push block: that is detected and reported (`vtil::logger::error`, caught per VM) instead
  of asserting on a wrong context. `NOVMP_DEBUG_VMENTER=1` dumps the deobfuscated VM-entry stream.

**Packed images** (fathom-novmp issue #1):

- `NoVmp/main.cpp`: the search for VM entries reads a jmp / call target through `rva_to_ptr`, so a section with no data in
  the file is skipped (unrelated bytes were read for it); says why when no VM entry is found;
- `NoVmp/vmprotect/deobfuscator.hpp`, `image_desc.hpp`, `vtil_lifter.cpp`: an address with no code in the file is an
  error, no longer a null pointer given to the disassembler.

**VMProtect 3.0.9 x86 lifted** (from [vmpeel](https://github.com/EGKrb/vmpeel), where these were found on the
devirtualizeme32 sample: its three VMs now lift and optimize, 1054 VTIL instructions to 247):

- `NoVmp/vmprotect/subroutines.cpp`: the x86 relocation load is also `mov r32, 0` whose immediate carries a base
  relocation (`HIGHLOW` fixup), which the image-address rule missed; the rolling key updated in place
  (`xor r, key` then `xor key, r`); the deobfuscator's liveness keyed by the extended register names (on x86 the
  writes to VSP looked dead and `lea ebp, [ebp + 4]` was dropped);
- `NoVmp/vmprotect/native.hpp`: the self-reference `lea r32, [own address]`;
- `NoVmp/vmprotect/architecture.cpp`: `lea vsp, [vsp ± n]` as a stack shift (and an access to the virtual stack
  this lifter does not handle is reported with its instruction instead of an assertion);
- `NoVmp/vmprotect/il2vtil.cpp`: the VM's registers as native-size context slots (4 bytes on x86, NoVmp cut the
  context in 8-byte slots); `NOVMP_TRACE=1` lists the virtual instructions as they are translated.

VTIL:

- `VTIL-Common/math/bitwise.hpp`: `bit_vector::resize` accepts up to 64 bits, not the host's pointer size (the
  64-bit products of the x86 VMs);
- `VTIL-Architecture/symex/pointer.cpp`: the distance between two pointers compares their x values modulo the
  pointer's size (32-bit pointers' x values are truncated, `x - 0x14` wrapped for small hashes, and as the hashes
  are random a 32-bit trace through memory failed in about one run in ten);
- `VTIL-SymEx/expressions/expression.cpp`: `resize` of a left shift when zero-extending keeps the bits shifted out
  of the original width discarded (VTIL-Core issue #84).
