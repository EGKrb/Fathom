"""Runtime-observation engines for fathom_diag: annotate (concrete values per instruction),
protections (which anti-analysis techniques a run actually exercised), and observe_struct (recover
a struct's field layout from the offsets a function reads/writes). All drive one emulated call via
dp.try_call with a UC_HOOK_CODE / UC_HOOK_MEM hook, so they see the real behaviour, not a guess.

Imported lazily by fathom_diag wrappers (dp.annotate / dp.protections / dp.observe_struct)."""
from typing import Optional


def _cs(dp):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_MODE_32
    md = Cs(CS_ARCH_X86, CS_MODE_64 if dp._x64 else CS_MODE_32)
    md.detail = True
    return md


def _orig_code(dp, addr, want=16):
    """Bytes of the ORIGINAL instruction at addr. Fathom patches rdtsc/rdtscp/rdrand/rdseed to ud2
    so it can emulate them on the virtual clock; its VexPatcher remembers the original, so a trace or
    a protections scan sees the real instruction (rdtsc), not the ud2 trap. (orig_is_patch, code)."""
    vex = getattr(dp, "_fathom_vex", None)
    try:
        orig = vex.instruction(addr) if vex is not None else None
    except Exception:
        orig = None
    if orig:
        return True, bytes(orig)[:want]
    try:
        return False, bytes(dp.read(addr, want))
    except Exception:
        return False, b""


# ============================================================ annotate (runtime-annotated disasm)
def run_trace_values(dp, fn, args, max_insns=200000, max_rows=600, max_hits=1):
    """Call fn(args) with a per-instruction hook that records, the first time each address executes,
    the concrete value of its register/memory operands. Returns rows in first-seen order, each with
    the disassembly and a value comment -- an annotated trace to lay over the decompiler output."""
    from unicorn import UC_HOOK_CODE
    from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM
    from . import fathom_diag as F
    md = _cs(dp)
    rows = []
    seen = {}        # addr -> row index

    def comment_for(insn):
        parts = []
        for op in insn.operands:
            if op.type == X86_OP_IMM:
                continue
            v = F._operand_value(dp, insn, op)
            if v is None:
                continue
            val, size = v
            if op.type == X86_OP_REG:
                parts.append(f"{insn.reg_name(op.reg)}=0x{val:X}")
            elif op.type == X86_OP_MEM:
                s = f"[0x{val:X}]"
                txt = F.read_cstr(dp, val, 32) if size >= 8 else None
                if txt and txt.isprintable() and len(txt) >= 2:
                    s += f' "{txt}"'
                parts.append(s)
        return "  ".join(parts)

    def hook(uc, addr, size, _user):
        if addr in seen:
            return
        if len(rows) >= max_rows:
            return
        _patched, code = _orig_code(dp, addr, min(size, 16) or 16)
        if not code:
            return
        insn = next(md.disasm(code, addr, 1), None)
        if insn is None:
            return
        try:
            d = F.describe(dp, addr)
            loc = d.get("location", f"0x{addr:X}")
        except Exception:
            loc = f"0x{addr:X}"
        seen[addr] = len(rows)
        rows.append({"addr": addr, "addr_hex": f"0x{addr:X}", "rva": loc,
                     "disasm": f"{insn.mnemonic} {insn.op_str}".strip(),
                     "comment": comment_for(insn)})

    h = dp._uc.hook_add(UC_HOOK_CODE, hook, None, 1, 0)
    try:
        r = dp.try_call(fn, args, max_insns=max_insns or 200000)
    finally:
        try: dp._uc.hook_del(h)
        except Exception: pass
    return {"rows": rows, "call_status": r.get("status"), "ret": r.get("ret"),
            "insns": r.get("insns"), "fault": r.get("fault")}


# ============================================================ protections (anti-analysis report)
def _exec_cache(dp):
    from . import fathom_diag as F
    cache = {}
    def is_exec(addr):
        page = addr & ~0xFFF
        v = cache.get(page)
        if v is None:
            v = F._is_executable(dp, page)
            cache[page] = v
        return v
    return is_exec


def run_protections(dp, fn, args, max_insns=2000000):
    """Call fn(args) and tally the anti-analysis techniques it actually exercised: VM/hypervisor
    probes (cpuid), timing (rdtsc), debugger traps (int3/int1/ud2), self-integrity reads of its own
    code, self-modifying writes, and PEB anti-debug reads (BeingDebugged / NtGlobalFlag)."""
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
    from capstone.x86 import (X86_INS_CPUID, X86_INS_RDTSC, X86_INS_RDTSCP, X86_INS_RDRAND, X86_INS_RDSEED,
                              X86_INS_INT, X86_INS_INT3, X86_INS_INT1, X86_INS_UD2, X86_OP_IMM)
    md = _cs(dp)
    is_exec = _exec_cache(dp)
    rep = {"cpuid": [], "rdtsc": 0, "rdtscp": 0, "rdrand": 0, "traps": [], "self_integrity_reads": 0,
           "self_modifying_writes": 0, "peb_antidebug": [], "code_read_samples": [], "code_write_samples": []}
    peb = getattr(dp, "peb", 0) or 0
    # PEB anti-debug fields: BeingDebugged (+2), NtGlobalFlag (+0xBC x64 / +0x68 x86)
    peb_fields = {peb + 2: "PEB.BeingDebugged", peb + (0xBC if dp._x64 else 0x68): "PEB.NtGlobalFlag"} if peb else {}

    def code_hook(uc, addr, size, _user):
        patched, code = _orig_code(dp, addr, min(size, 16) or 16)
        if not code:
            return
        insn = next(md.disasm(code, addr, 1), None)
        if insn is None:
            return
        i = insn.id
        if i == X86_INS_CPUID:
            leaf = dp.regs.eax & 0xFFFFFFFF
            if leaf not in rep["cpuid"]:
                rep["cpuid"].append(leaf)
        elif i == X86_INS_RDTSC:
            rep["rdtsc"] += 1
        elif i == X86_INS_RDTSCP:
            rep["rdtscp"] += 1
        elif i in (X86_INS_RDRAND, X86_INS_RDSEED):
            rep["rdrand"] += 1
        elif not patched and i in (X86_INS_INT3, X86_INS_INT1, X86_INS_UD2):
            # a genuine target trap -- not Fathom's own ud2 patch (which _orig_code resolves away)
            tag = {X86_INS_INT3: "int3", X86_INS_INT1: "int1/icebp", X86_INS_UD2: "ud2"}[i]
            if tag not in rep["traps"]:
                rep["traps"].append(tag)
        elif not patched and i == X86_INS_INT and insn.operands and insn.operands[0].type == X86_OP_IMM:
            if insn.operands[0].imm == 0x2D and "int2d" not in rep["traps"]:
                rep["traps"].append("int2d")

    def read_hook(uc, access, addr, size, value, _user):
        f = peb_fields.get(addr)
        if f and f not in [p["field"] for p in rep["peb_antidebug"]]:
            rep["peb_antidebug"].append({"field": f, "rip_hex": f"0x{dp.regs.cip:X}"})
        elif is_exec(addr):
            rep["self_integrity_reads"] += 1
            if len(rep["code_read_samples"]) < 8:
                rep["code_read_samples"].append(f"0x{addr:X}")

    def write_hook(uc, access, addr, size, value, _user):
        if is_exec(addr):
            rep["self_modifying_writes"] += 1
            if len(rep["code_write_samples"]) < 8:
                rep["code_write_samples"].append(f"0x{addr:X}")

    hc = dp._uc.hook_add(UC_HOOK_CODE, code_hook, None, 1, 0)
    hr = dp._uc.hook_add(UC_HOOK_MEM_READ, read_hook, None, 1, 0)
    hw = dp._uc.hook_add(UC_HOOK_MEM_WRITE, write_hook, None, 1, 0)
    exc_before = len(dp.protect_trace()) if hasattr(dp, "protect_trace") else 0
    try:
        r = dp.try_call(fn, args, max_insns=max_insns or 2000000)
    finally:
        for h in (hc, hr, hw):
            try: dp._uc.hook_del(h)
            except Exception: pass
    rep["call_status"] = r.get("status")
    rep["insns"] = r.get("insns")
    rep["protect_changes"] = (len(dp.protect_trace()) - exc_before) if hasattr(dp, "protect_trace") else 0
    return rep


# ============================================================ observe_struct (field-layout recovery)
def run_observe_struct(dp, fn, args, base, size=0x100, max_insns=200000):
    """Call fn(args) and record every read/write whose address falls in [base, base+size): recovers
    the field layout of the struct at `base` (which offsets are touched, their access size, r/w)."""
    from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
    fields = {}   # offset -> {reads, writes, size, first_read, first_write}

    def rec(off, size, value, is_write):
        e = fields.get(off)
        if e is None:
            e = fields[off] = {"offset": off, "size": size, "reads": 0, "writes": 0}
        e["size"] = max(e["size"], size)
        if is_write:
            e["writes"] += 1
            e.setdefault("first_write", value)
        else:
            e["reads"] += 1

    def read_hook(uc, access, addr, sz, value, _user):
        if base <= addr < base + size:
            try: v = int.from_bytes(bytes(dp.read(addr, sz)), "little")
            except Exception: v = None
            rec(addr - base, sz, v, False)

    def write_hook(uc, access, addr, sz, value, _user):
        if base <= addr < base + size:
            rec(addr - base, sz, value, True)

    hr = dp._uc.hook_add(UC_HOOK_MEM_READ, read_hook, None, 1, 0)
    hw = dp._uc.hook_add(UC_HOOK_MEM_WRITE, write_hook, None, 1, 0)
    try:
        r = dp.try_call(fn, args, max_insns=max_insns or 200000)
    finally:
        for h in (hr, hw):
            try: dp._uc.hook_del(h)
            except Exception: pass
    layout = sorted(fields.values(), key=lambda e: e["offset"])
    return {"base": base, "base_hex": f"0x{base:X}", "fields": layout,
            "call_status": r.get("status"), "ret": r.get("ret"), "insns": r.get("insns")}
