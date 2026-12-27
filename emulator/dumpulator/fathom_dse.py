# fathom_dse : execution CONCOLIQUE (concrete + symbolique) dans l'emulateur, avec z3. On marque
# les octets d'une entree comme variables symboliques, on execute la fonction pas a pas en concret,
# et on construit en parallele des expressions z3 pour un sous-ensemble d'instructions x86-64
# (mov/movzx/movsx/lea/add/sub/xor/or/and/imul/inc/dec/neg/not/shl/shr/sar/cmp/test). A chaque
# branche conditionnelle dont la condition DEPEND de l'entree, on note la contrainte de chemin. Puis
# recherche generationnelle (SAGE-like) : pour chaque branche, on resout (prefixe du chemin) ET
# NON(condition) -> une entree qui FAIT BASCULER cette branche. C'est le cran au-dessus de l'input-
# to-state (cmplog) : il franchit une porte ARITHMETIQUE (x*31+7==K), pas seulement l'egalite d'octets.
#
# Robustesse : toute instruction non modelisee concretise ses destinations (lues au pas suivant) ;
# on ne plante jamais, on perd juste la symbolicite a cet endroit (comme tout executeur concolique).
#
# API : dp.solve_sym(fn, args, input_addr, input_len, seed, target=0, max_insns=20000, max_cands=32) -> dict.

def _need_z3():
    try:
        import z3  # noqa
        return z3
    except Exception as e:
        raise SystemExit("fathom_dse: z3 manquant. Installe-le : python -m pip install z3-solver") from e


_REG64 = {}
def _reg64(name):
    if not _REG64:
        g = {"rax": ["al","ah","ax","eax","rax"], "rbx": ["bl","bh","bx","ebx","rbx"],
             "rcx": ["cl","ch","cx","ecx","rcx"], "rdx": ["dl","dh","dx","edx","rdx"],
             "rsi": ["sil","si","esi","rsi"], "rdi": ["dil","di","edi","rdi"],
             "rbp": ["bpl","bp","ebp","rbp"], "rsp": ["spl","sp","esp","rsp"], "rip": ["ip","eip","rip"]}
        for n in range(8, 16):
            g[f"r{n}"] = [f"r{n}b", f"r{n}w", f"r{n}d", f"r{n}"]
        for root, subs in g.items():
            for s in subs:
                _REG64[s] = root
    return _REG64.get((name or "").lower(), (name or "").lower())


def run_solve_sym(dp, fn, args, input_addr, input_len, seed, target=0, max_insns=20000, max_cands=32):
    z3 = _need_z3()
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_MODE_32
    from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
    from unicorn import UC_HOOK_CODE

    md = Cs(CS_ARCH_X86, CS_MODE_64 if dp._x64 else CS_MODE_32)
    md.detail = True

    bvs = {i: z3.BitVec(f"b{i}", 8) for i in range(input_len)}  # octets d'entree symboliques
    smem = {input_addr + i: bvs[i] for i in range(input_len)}   # addr -> BitVec(8)
    sreg = {}                                                   # reg64 -> BitVec(64)

    def getreg(root):
        if root not in sreg:
            try:
                sreg[root] = z3.BitVecVal(getattr(dp.regs, root) & 0xFFFFFFFFFFFFFFFF, 64)
            except Exception:
                sreg[root] = z3.BitVecVal(0, 64)
        return sreg[root]

    def setreg(root, bits, val):
        val = z3.Extract(bits - 1, 0, val) if val.size() > bits else val
        if bits == 64:
            sreg[root] = val
        elif bits == 32:
            sreg[root] = z3.ZeroExt(32, val)          # x86-64 : ecriture 32 bits -> zero-extend
        else:
            hi = z3.Extract(63, bits, getreg(root))
            sreg[root] = z3.Concat(hi, val)

    def getmem(ea, size):
        parts = []
        for i in range(size):
            b = smem.get(ea + i)
            if b is None:
                try:
                    b = z3.BitVecVal(bytes(dp.read(ea + i, 1))[0], 8)
                except Exception:
                    b = z3.BitVecVal(0, 8)
            parts.append(b)
        return parts[0] if size == 1 else z3.Concat(list(reversed(parts)))  # little-endian

    def setmem(ea, size, val):
        for i in range(size):
            smem[ea + i] = z3.Extract(i * 8 + 7, i * 8, val)

    def ea_of(insn, m):
        ea = m.disp
        if m.base != 0:
            bn = insn.reg_name(m.base)
            ea += (insn.address + insn.size) if bn in ("rip", "eip") else getattr(dp.regs, bn)
        if m.index != 0:
            ea += getattr(dp.regs, insn.reg_name(m.index)) * m.scale
        return ea & dp.addr_mask

    def opval(insn, op):
        bits = (op.size or 8) * 8
        if op.type == X86_OP_IMM:
            return z3.BitVecVal(op.imm & ((1 << bits) - 1), bits)
        if op.type == X86_OP_REG:
            return z3.Extract(bits - 1, 0, getreg(_reg64(insn.reg_name(op.reg))))
        if op.type == X86_OP_MEM:
            return getmem(ea_of(insn, op.mem), op.size or (8 if dp._x64 else 4))
        return z3.BitVecVal(0, bits)

    def write_op(insn, op, val):
        bits = (op.size or 8) * 8
        if op.type == X86_OP_REG:
            setreg(_reg64(insn.reg_name(op.reg)), bits, val)
        elif op.type == X86_OP_MEM:
            setmem(ea_of(insn, op.mem), op.size or 8, z3.Extract(bits - 1, 0, val) if val.size() > bits else val)

    def fit(e, bits):
        if e.size() == bits:
            return e
        return z3.ZeroExt(bits - e.size(), e) if e.size() < bits else z3.Extract(bits - 1, 0, e)

    MODELED = {"mov","movzx","movsx","movsxd","lea","add","sub","xor","or","and",
               "imul","inc","dec","neg","not","shl","sal","shr","sar","cmp","test"}
    path = []          # (cond_bool_z3, taken_bool, symbolic?)
    pending = []       # (jcc_mnem, flagsrc, insn_addr, fallthrough, jmp_target)
    flag = {"src": None}
    concretize = []    # destinations d'instructions non modelisees -> concretiser au pas suivant
    state = {"n": 0, "stop": False, "reached": False}

    def resolve_branch(next_addr):
        # resout la direction de la jcc precedente une fois qu'on connait l'adresse suivante
        if not pending:
            return
        mnem, fsrc, ia, fall, tgt = pending.pop()
        if fsrc is None:
            return
        taken = (next_addr != fall)
        cond = branch_cond(mnem, fsrc)
        if cond is None:
            return
        sc = z3.simplify(cond)
        symbolic = not (z3.is_true(sc) or z3.is_false(sc))
        path.append((cond, taken, symbolic))

    def branch_cond(mnem, fsrc):
        kind = fsrc[0]
        if kind == "cmp":
            a, b = fsrc[1], fsrc[2]
            table = {
                "je": a == b, "jz": a == b, "jne": a != b, "jnz": a != b,
                "jb": z3.ULT(a, b), "jc": z3.ULT(a, b), "jnae": z3.ULT(a, b),
                "jae": z3.UGE(a, b), "jnb": z3.UGE(a, b), "jnc": z3.UGE(a, b),
                "jbe": z3.ULE(a, b), "jna": z3.ULE(a, b), "ja": z3.UGT(a, b), "jnbe": z3.UGT(a, b),
                "jl": a < b, "jnge": a < b, "jge": a >= b, "jnl": a >= b,
                "jle": a <= b, "jng": a <= b, "jg": a > b, "jnle": a > b,
                "js": (a - b) < 0, "jns": (a - b) >= 0,
            }
            return table.get(mnem)
        if kind == "logic":
            v = fsrc[1]
            z = z3.BitVecVal(0, v.size())
            return {"je": v == z, "jz": v == z, "jne": v != z, "jnz": v != z,
                    "js": v < 0, "jns": v >= 0}.get(mnem)
        return None

    def hook(uc, addr, size, _user):
        if state["stop"]:
            return
        # concretise les destinations laissees en suspens par une instruction non modelisee
        if concretize:
            for (kind, a, b) in concretize:
                try:
                    if kind == "reg":
                        sreg[a] = z3.BitVecVal(getattr(dp.regs, a) & 0xFFFFFFFFFFFFFFFF, 64)
                    else:
                        for i in range(b):
                            smem[a + i] = z3.BitVecVal(bytes(dp.read(a + i, 1))[0], 8)
                except Exception:
                    pass
            concretize.clear()
        resolve_branch(addr)
        state["n"] += 1
        if state["n"] > max_insns:
            state["stop"] = True
            try: uc.emu_stop()
            except Exception: pass
            return
        if target and addr == target:
            state["reached"] = True
        try:
            code = bytes(dp.read(addr, min(size, 16) or 16))
        except Exception:
            return
        insn = next(md.disasm(code, addr, 1), None)
        if insn is None:
            return
        mnem = insn.mnemonic
        ops = insn.operands

        try:
            if mnem in ("cmp", "sub") and len(ops) == 2:
                w = (ops[0].size or 8) * 8
                a, b = fit(opval(insn, ops[0]), w), fit(opval(insn, ops[1]), w)
                flag["src"] = ("cmp", a, b)
                if mnem == "sub":
                    write_op(insn, ops[0], a - b)
            elif mnem == "test" and len(ops) == 2:
                w = (ops[0].size or 8) * 8
                flag["src"] = ("logic", fit(opval(insn, ops[0]), w) & fit(opval(insn, ops[1]), w))
            elif mnem == "add" and len(ops) == 2:
                w = (ops[0].size or 8) * 8
                r = fit(opval(insn, ops[0]), w) + fit(opval(insn, ops[1]), w)
                write_op(insn, ops[0], r); flag["src"] = ("logic", r)
            elif mnem in ("xor", "or", "and") and len(ops) == 2:
                w = (ops[0].size or 8) * 8
                a, b = fit(opval(insn, ops[0]), w), fit(opval(insn, ops[1]), w)
                r = (a ^ b) if mnem == "xor" else (a | b) if mnem == "or" else (a & b)
                write_op(insn, ops[0], r); flag["src"] = ("logic", r)
            elif mnem == "imul":
                w = (ops[0].size or 8) * 8
                if len(ops) == 3:
                    r = fit(opval(insn, ops[1]), w) * fit(opval(insn, ops[2]), w)
                elif len(ops) == 2:
                    r = fit(opval(insn, ops[0]), w) * fit(opval(insn, ops[1]), w)
                else:
                    r = None
                if r is not None:
                    write_op(insn, ops[0], r); flag["src"] = ("logic", r)
            elif mnem in ("inc", "dec") and len(ops) == 1:
                w = (ops[0].size or 8) * 8
                one = z3.BitVecVal(1, w)
                r = (opval(insn, ops[0]) + one) if mnem == "inc" else (opval(insn, ops[0]) - one)
                write_op(insn, ops[0], r); flag["src"] = ("logic", r)
            elif mnem == "neg" and len(ops) == 1:
                r = -opval(insn, ops[0]); write_op(insn, ops[0], r); flag["src"] = ("logic", r)
            elif mnem == "not" and len(ops) == 1:
                write_op(insn, ops[0], ~opval(insn, ops[0]))
            elif mnem in ("shl", "sal", "shr", "sar") and len(ops) == 2:
                w = (ops[0].size or 8) * 8
                a, b = opval(insn, ops[0]), fit(opval(insn, ops[1]), w)
                r = (a << b) if mnem in ("shl", "sal") else (z3.LShR(a, b) if mnem == "shr" else (a >> b))
                write_op(insn, ops[0], r); flag["src"] = ("logic", r)
            elif mnem == "mov" and len(ops) == 2:
                write_op(insn, ops[0], opval(insn, ops[1]))
            elif mnem in ("movzx",) and len(ops) == 2:
                src = opval(insn, ops[1]); dbits = (ops[0].size or 8) * 8
                write_op(insn, ops[0], z3.ZeroExt(dbits - src.size(), src))
            elif mnem in ("movsx", "movsxd") and len(ops) == 2:
                src = opval(insn, ops[1]); dbits = (ops[0].size or 8) * 8
                write_op(insn, ops[0], z3.SignExt(dbits - src.size(), src))
            elif mnem == "lea" and len(ops) == 2:
                write_op(insn, ops[0], z3.BitVecVal(ea_of(insn, ops[1].mem), (ops[0].size or 8) * 8))
            else:
                # non modelisee : concretiser ses destinations au pas suivant
                try:
                    _, wr = insn.regs_access()
                    for r in wr:
                        rn = _reg64(insn.reg_name(r))
                        if rn not in ("rip", "eflags", "rflags"):
                            concretize.append(("reg", rn, 0))
                except Exception:
                    pass
                for op in ops:
                    if op.type == X86_OP_MEM and (getattr(op, "access", 0) & 2):  # CS_AC_WRITE
                        try: concretize.append(("mem", ea_of(insn, op.mem), op.size or 8))
                        except Exception: pass
                if mnem.startswith("j") and mnem != "jmp":
                    flag["src"] = flag["src"]  # garde le dernier flag connu
        except Exception:
            pass

        if mnem.startswith("j") and mnem != "jmp" and mnem != "jmpq":
            tgt = ops[0].imm if (ops and ops[0].type == X86_OP_IMM) else 0
            pending.append((mnem, flag["src"], addr, insn.address + insn.size, tgt))

    h = dp._uc.hook_add(UC_HOOK_CODE, hook, None, 1, 0)
    try:
        r = dp.try_call(fn, args, max_insns=max_insns)
    finally:
        try: dp._uc.hook_del(h)
        except Exception: pass
    resolve_branch(0)  # resout une derniere jcc eventuellement en attente

    # recherche generationnelle : flip de chaque branche symbolique
    candidates = {}
    prefix = []
    for i, (cond, taken, symbolic) in enumerate(path):
        this = cond if taken else z3.Not(cond)
        if symbolic and len(candidates) < max_cands:
            s = z3.Solver()
            s.set("timeout", 4000)
            for p in prefix:
                s.add(p)
            s.add(z3.Not(this))
            if s.check() == z3.sat:
                m = s.model()
                data = bytearray(seed[:input_len] if len(seed) >= input_len else seed + b"\x00" * (input_len - len(seed)))
                for j in range(input_len):
                    v = m.eval(bvs[j], model_completion=False)
                    if z3.is_bv_value(v):
                        data[j] = v.as_long() & 0xFF
                candidates[bytes(data)] = f"flip branch #{i}"
        prefix.append(this)

    return {
        "insns_stepped": state["n"],
        "call_status": r.get("status"),
        "reached_target": state["reached"],
        "branches": len(path),
        "symbolic_branches": sum(1 for _, _, s in path if s),
        "candidates": [{"input": c.hex(), "desc": d} for c, d in candidates.items()],
        "_raw": list(candidates.keys()),
    }
