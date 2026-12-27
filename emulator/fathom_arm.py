#!/usr/bin/env python3
"""fathom_arm: emulate an ARM64 (AArch64) function from a .so / raw blob, without running the app.

For the native code of Android apps (crypto, anti-tamper, signature checks) that `hre apk` can
decompile but not run. A minimal ELF loader (PT_LOAD segments + R_AARCH64_RELATIVE relocations +
.dynsym) maps the shared object into Unicorn's ARM64 CPU, sets x0..x7 from the arguments, runs the
function to its `ret`, and returns x0. Pure, self-contained routines work; a call into libc lands at
an unmapped stub and is reported as a fault (give it a real target or avoid that path).

    python fathom_arm.py <file.so> <symbol|0xVADDR> [arg ...] [--raw] [--base 0xADDR]
                         [--max-insns N] [--stack N] [--result out.json]
    args: integers (0x.. or decimal), str:TEXT, bytes:HEX, buf:SIZE (pointer to zeroed memory)
    --raw: map the file as raw code at --base and start at base + <0xoffset> (no ELF parsing)
"""
import json
import struct
import sys

PAGE = 0x1000
LOAD_BIAS = 0x400000          # where a PIE/ET_DYN object is placed
STACK_BASE = 0x7000000
RET_MAGIC = 0x6900000         # LR sentinel: emu stops when pc reaches it
SCRATCH = 0x9000000           # buffers built from arguments

R_AARCH64_RELATIVE = 0x403
R_AARCH64_GLOB_DAT = 0x401
R_AARCH64_JUMP_SLOT = 0x402
R_AARCH64_ABS64 = 0x101


def _rounddown(x):
    return x & ~(PAGE - 1)


def _roundup(x):
    return (x + PAGE - 1) & ~(PAGE - 1)


class ElfImage:
    """Just enough ELF64 AArch64 to map a shared object and resolve its exported symbols."""

    def __init__(self, data):
        self.data = data
        if data[:4] != b"\x7fELF" or data[4] != 2:
            raise ValueError("not a 64-bit ELF")
        (self.e_type, self.e_machine) = struct.unpack_from("<HH", data, 0x10)
        if self.e_machine != 0xB7:
            raise ValueError(f"not AArch64 (e_machine=0x{self.e_machine:x})")
        self.e_phoff, = struct.unpack_from("<Q", data, 0x20)
        self.e_shoff, = struct.unpack_from("<Q", data, 0x28)
        self.e_phentsize, self.e_phnum = struct.unpack_from("<HH", data, 0x36)
        self.e_shentsize, self.e_shnum, self.e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
        self.bias = LOAD_BIAS if self.e_type == 3 else 0   # ET_DYN -> relocate
        self._sections()

    def segments(self):
        for i in range(self.e_phnum):
            off = self.e_phoff + i * self.e_phentsize
            p_type, p_flags = struct.unpack_from("<II", self.data, off)
            p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz = struct.unpack_from("<QQQQQ", self.data, off + 8)
            if p_type == 1:  # PT_LOAD
                yield dict(flags=p_flags, offset=p_offset, vaddr=p_vaddr, filesz=p_filesz, memsz=p_memsz)

    def _sections(self):
        self.sections = {}
        if not self.e_shoff:
            return
        hdrs = []
        for i in range(self.e_shnum):
            off = self.e_shoff + i * self.e_shentsize
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, _a, sh_entsize = \
                struct.unpack_from("<IIQQQQIIQQ", self.data, off)
            hdrs.append(dict(name=sh_name, type=sh_type, addr=sh_addr, offset=sh_offset,
                             size=sh_size, link=sh_link, info=sh_info, entsize=sh_entsize))
        strtab_off = hdrs[self.e_shstrndx]["offset"] if self.e_shstrndx < len(hdrs) else 0
        for h in hdrs:
            end = self.data.find(b"\x00", strtab_off + h["name"])
            nm = self.data[strtab_off + h["name"]:end].decode("latin-1")
            self.sections[nm] = h
        self.hdrs = hdrs

    def symbols(self):
        """exported name -> vaddr (bias applied), from .dynsym (fallback .symtab)."""
        out = {}
        for symtab, strtab in ((".dynsym", ".dynstr"), (".symtab", ".strtab")):
            s = self.sections.get(symtab)
            st = self.sections.get(strtab)
            if not s or not st:
                continue
            n = s["size"] // 24
            for i in range(n):
                off = s["offset"] + i * 24
                st_name, st_info, _st_other, _st_shndx, st_value, _st_size = \
                    struct.unpack_from("<IBBHQQ", self.data, off)
                if st_value == 0:
                    continue
                end = self.data.find(b"\x00", st["offset"] + st_name)
                nm = self.data[st["offset"] + st_name:end].decode("latin-1")
                if nm:
                    out.setdefault(nm, self.bias + st_value)
        return out

    def relocations(self):
        for nm in (".rela.dyn", ".rela.plt"):
            s = self.sections.get(nm)
            if not s or not s["entsize"]:
                continue
            for i in range(s["size"] // s["entsize"]):
                off = s["offset"] + i * s["entsize"]
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", self.data, off)
                yield (r_offset, r_info & 0xFFFFFFFF, r_info >> 32, r_addend)


def _reg_consts():
    from unicorn import arm64_const as c
    xregs = [getattr(c, f"UC_ARM64_REG_X{i}") for i in range(31)]
    return xregs, c.UC_ARM64_REG_SP, c.UC_ARM64_REG_PC, c.UC_ARM64_REG_LR


def run(path, symbol, args, raw=False, base=LOAD_BIAS, max_insns=2_000_000, stack=0x100000):
    from unicorn import (Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_READ, UC_PROT_WRITE,
                         UC_PROT_EXEC, UC_PROT_ALL, UC_HOOK_MEM_UNMAPPED, UcError)
    data = open(path, "rb").read()
    xregs, SP, PC, LR = _reg_consts()
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    result = {"ok": False, "symbol": symbol}

    bias = base
    syms = {}
    if raw:
        span = _roundup(len(data))
        uc.mem_map(base, span, UC_PROT_ALL)
        uc.mem_write(base, data)
        entry = base + (int(symbol, 0))
    else:
        elf = ElfImage(data)
        bias = elf.bias or base if elf.e_type == 3 else 0
        # map PT_LOAD segments
        for seg in elf.segments():
            va = bias + seg["vaddr"]
            start = _rounddown(va)
            end = _roundup(va + seg["memsz"])
            try:
                uc.mem_map(start, end - start, UC_PROT_ALL)
            except UcError:
                pass  # overlapping page already mapped
            uc.mem_write(va, data[seg["offset"]:seg["offset"] + seg["filesz"]])
        # relocations (position-independent internal pointers)
        unresolved = 0
        syms = elf.symbols()
        for (r_off, r_type, r_sym, r_add) in elf.relocations():
            where = bias + r_off
            if r_type == R_AARCH64_RELATIVE:
                uc.mem_write(where, struct.pack("<Q", bias + r_add))
            elif r_type in (R_AARCH64_GLOB_DAT, R_AARCH64_JUMP_SLOT, R_AARCH64_ABS64):
                # internal symbol value if we have it, else 0 (external -> will fault if called)
                val = 0
                unresolved += 1
                uc.mem_write(where, struct.pack("<Q", val + (r_add if r_type == R_AARCH64_ABS64 else 0)))
        result["unresolved_relocs"] = unresolved
        if symbol.startswith("0x") or symbol.isdigit():
            entry = bias + int(symbol, 0)
        elif symbol in syms:
            entry = syms[symbol]
        else:
            raise ValueError(f"symbol '{symbol}' not found; exports: {', '.join(list(syms)[:20])}")

    # stack + return sentinel
    uc.mem_map(STACK_BASE, _roundup(stack), UC_PROT_READ | UC_PROT_WRITE)
    sp = STACK_BASE + stack - 0x100
    uc.reg_write(SP, sp)
    uc.mem_map(RET_MAGIC, PAGE, UC_PROT_READ | UC_PROT_EXEC)
    uc.reg_write(LR, RET_MAGIC)

    # arguments -> x0..x7, buffers in a scratch region
    uc.mem_map(SCRATCH, 0x100000, UC_PROT_READ | UC_PROT_WRITE)
    bump = [SCRATCH]
    def put(b):
        p = bump[0]
        uc.mem_write(p, b)
        bump[0] = (p + len(b) + 15) & ~15
        return p
    regs = []
    for a in args:
        if a.startswith("str:"):
            regs.append(put(a[4:].encode() + b"\x00"))
        elif a.startswith("bytes:"):
            regs.append(put(bytes.fromhex(a[6:])))
        elif a.startswith("buf:"):
            regs.append(put(b"\x00" * int(a[4:], 0)))
        else:
            regs.append(int(a, 0) & 0xFFFFFFFFFFFFFFFF)
    for i, v in enumerate(regs[:8]):
        uc.reg_write(xregs[i], v)

    fault = {"hit": False}
    def on_unmapped(u, access, address, size, value, _user):
        fault.update(hit=True, address=address, pc=u.reg_read(PC))
        return False
    uc.hook_add(UC_HOOK_MEM_UNMAPPED, on_unmapped)

    result["entry"] = entry
    try:
        uc.emu_start(entry, RET_MAGIC, count=max_insns)
        result["ok"] = not fault["hit"]
        result["x0"] = uc.reg_read(xregs[0])
        result["ret"] = result["x0"]
    except UcError as e:
        pc = uc.reg_read(PC)
        result["error"] = f"{e}"
        result["pc"] = pc
        if fault["hit"]:
            result["fault_address"] = fault.get("address")
            result["note"] = ("execution reached an unmapped address (likely an external/libc call "
                              "via GOT=0, or a bad pointer) at pc 0x%x" % pc)
    return result


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(prog="fathom_arm")
    ap.add_argument("file")
    ap.add_argument("symbol", help="exported name, or 0xVADDR (ELF) / 0xoffset (--raw)")
    ap.add_argument("args", nargs="*", help="ints, str:TEXT, bytes:HEX, buf:SIZE")
    ap.add_argument("--raw", action="store_true", help="map file as raw code at --base, start at base+<0xoffset>")
    ap.add_argument("--base", type=lambda t: int(t, 0), default=LOAD_BIAS)
    ap.add_argument("--max-insns", type=lambda t: int(t, 0), default=2_000_000)
    ap.add_argument("--stack", type=lambda t: int(t, 0), default=0x100000)
    ap.add_argument("--result", metavar="FILE")
    a = ap.parse_args(argv)
    try:
        r = run(a.file, a.symbol, a.args, raw=a.raw, base=a.base, max_insns=a.max_insns, stack=a.stack)
    except Exception as e:
        r = {"ok": False, "error": f"{type(e).__name__}: {e}"}
    if r.get("ok"):
        print(f"ARM64 {a.file} {a.symbol}({', '.join(a.args)}) -> x0 = 0x{r['ret']:X} ({r['ret']})")
        if r.get("exports"):
            pass
    else:
        print(f"ARM64 did not return cleanly: {r.get('error') or r.get('note') or 'unknown'}")
        if r.get("pc"):
            print(f"  pc = 0x{r['pc']:X}" + (f", fault @ 0x{r['fault_address']:X}" if r.get('fault_address') is not None else ""))
    if a.result:
        json.dump(r, open(a.result, "w"), indent=1)
    return 0 if r.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
