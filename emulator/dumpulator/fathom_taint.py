# fathom_taint : suivi de teinte (dataflow) par octets dans l'emulateur. On marque les octets d'une
# entree (un buffer passe a une fonction), on execute la fonction pas a pas, et on propage la teinte
# a travers registres <-> memoire pour repondre a : quelles instructions LISENT l'entree, quelles
# BRANCHES en dependent (controle de flot pilote par l'entree), quelles ECRITURES/adresses sont
# controlees par l'entree (sinks : overflow, pointeur attaquant). Best-effort : propagation
# approchee (registre entier cote reg, octet cote memoire), les instructions non modelisees sont
# traitees par leurs acces de registres/memoire declares par capstone (regs_access + op.access),
# donc rien ne plante ; on perd juste un peu de precision. EFLAGS est traite comme un registre, donc
# un cmp teinte -> jcc teinte sort tout seul.
#
# API : dp.taint(fn, args, mark=[(addr,len)], target=None, max_insns=200000) -> dict.

_REG64 = {}
def _build_reg_map():
    if _REG64:
        return _REG64
    groups = {
        "rax": ["al", "ah", "ax", "eax", "rax"],
        "rbx": ["bl", "bh", "bx", "ebx", "rbx"],
        "rcx": ["cl", "ch", "cx", "ecx", "rcx"],
        "rdx": ["dl", "dh", "dx", "edx", "rdx"],
        "rsi": ["sil", "si", "esi", "rsi"],
        "rdi": ["dil", "di", "edi", "rdi"],
        "rbp": ["bpl", "bp", "ebp", "rbp"],
        "rsp": ["spl", "sp", "esp", "rsp"],
        "rip": ["ip", "eip", "rip"],
        "eflags": ["flags", "eflags", "rflags"],
    }
    for n in range(8, 16):
        groups[f"r{n}"] = [f"r{n}b", f"r{n}w", f"r{n}d", f"r{n}"]
    for root, subs in groups.items():
        for s in subs:
            _REG64[s] = root
    return _REG64

def _reg64(name):
    if not name:
        return None
    return _build_reg_map().get(name.lower(), name.lower())


def _mem_ea(dp, insn, m):
    """Effective address of a capstone x86 memory operand, + the base/index register names used."""
    ea = m.disp
    regs = []
    if m.base != 0:
        bn = insn.reg_name(m.base)
        regs.append(bn)
        ea += (insn.address + insn.size) if bn in ("rip", "eip") else getattr(dp.regs, bn)
    if m.index != 0:
        xn = insn.reg_name(m.index)
        regs.append(xn)
        ea += getattr(dp.regs, xn) * m.scale
    return (ea & dp.addr_mask), regs


def run_taint(dp, fn, args, mark, target=0, max_insns=200000, want_slice=False):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_MODE_32, CS_AC_READ, CS_AC_WRITE
    from capstone.x86 import X86_OP_REG, X86_OP_MEM
    from unicorn import UC_HOOK_CODE

    md = Cs(CS_ARCH_X86, CS_MODE_64 if dp._x64 else CS_MODE_32)
    md.detail = True

    tmem = {}   # addr -> set(offsets d'entree)
    treg = {}   # reg64 -> set(offsets)
    for (base, length) in mark:
        for i in range(length):
            tmem[base + i] = {i}

    uses = []            # instructions qui lisent de l'entree
    tainted_branches = []
    sinks = []           # ecriture teintee / adresse (pointeur) teintee
    touched_sites = set()
    state = {"n": 0, "stop": False, "reached": False}

    # --- backward slice (opt-in, want_slice) : graphe de dataflow teinte. Chaque instruction qui
    # PROPAGE de la teinte devient un noeud ; ses parents sont les noeuds qui ont defini les operandes
    # teintes qu'elle lit. nodes[0] = source (octets d'entree marques). Pour un sink/branche donne, le
    # slice = fermeture transitive de ses parents, triee par pas d'execution (source -> point).
    NODE_CAP = 20000
    nodes = [{"step": 0, "site": "(entrée marquée)", "disasm": "<octets d'entrée>", "parents": ()}]
    rdef = {}            # reg64 -> id du noeud qui a defini sa teinte
    mdef = {}            # addr  -> id du noeud qui a defini sa teinte
    node_overflow = [False]
    if want_slice:
        for (base, length) in mark:
            for i in range(length):
                mdef[base + i] = 0

    def site(addr):
        try:
            d = dp.describe(addr)
            return d.get("location") or hex(addr)
        except Exception:
            return hex(addr)

    def hook(uc, addr, size, _user):
        if state["stop"]:
            return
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
        try:
            regs_read, regs_write = insn.regs_access()
        except Exception:
            regs_read, regs_write = (), ()

        src = set()
        ptr_tainted = False
        parents = set()      # slice : ids des noeuds qui ont defini les operandes teintes lues ici
        # registres lus
        for r in regs_read:
            rn = _reg64(insn.reg_name(r))
            rt = treg.get(rn)
            if rt:
                src |= rt
                if want_slice and rn in rdef:
                    parents.add(rdef[rn])
        # operandes memoire : lecture d'octets teintes + pointeur teinte
        read_mem, write_mem = [], []
        for op in insn.operands:
            if op.type == X86_OP_MEM:
                try:
                    ea, used = _mem_ea(dp, insn, op.mem)
                except Exception:
                    continue
                for rn in used:
                    if treg.get(_reg64(rn)):
                        ptr_tainted = True
                        if want_slice and _reg64(rn) in rdef:
                            parents.add(rdef[_reg64(rn)])
                acc = getattr(op, "access", 0)
                if acc & CS_AC_READ or acc == 0:
                    read_mem.append((ea, op.size or 1))
                if acc & CS_AC_WRITE:
                    write_mem.append((ea, op.size or 1))
        for (ea, sz) in read_mem:
            for i in range(sz):
                mt = tmem.get(ea + i)
                if mt:
                    src |= mt
                    if want_slice and (ea + i) in mdef:
                        parents.add(mdef[ea + i])

        mnem = insn.mnemonic
        is_jcc = mnem.startswith("j") and mnem != "jmp"
        is_call = mnem == "call"
        pslice = tuple(sorted(parents)) if want_slice else ()

        # noeud de dataflow : cette instruction PRODUIT de la teinte (src) -> un noeud, parents = defs lues
        nid = None
        if want_slice and src:
            if node_overflow[0] or len(nodes) >= NODE_CAP:
                node_overflow[0] = True
                nid = max(parents) if parents else 0
            else:
                nid = len(nodes)
                nodes.append({"step": state["n"], "site": site(addr),
                              "disasm": f"{mnem} {insn.op_str}", "parents": pslice})

        if src or ptr_tainted:
            if site(addr) not in touched_sites:
                touched_sites.add(site(addr))
            if src and len(uses) < 4000:
                uses.append({"rip": addr, "site": site(addr), "disasm": f"{mnem} {insn.op_str}",
                             "offsets": sorted(src)[:16]})
            if ptr_tainted:
                s = {"kind": "adresse-controlee", "rip": addr, "site": site(addr),
                     "disasm": f"{mnem} {insn.op_str}", "offsets": sorted(src)[:16]}
                if want_slice: s["_parents"] = pslice
                sinks.append(s)
            if is_call and len(sinks) < 2000:
                s = {"kind": "appel-avec-donnee-teintee", "rip": addr, "site": site(addr),
                     "disasm": f"{mnem} {insn.op_str}", "offsets": sorted(src)[:16]}
                if want_slice: s["_parents"] = pslice
                sinks.append(s)

        # propagation vers les destinations
        for r in regs_write:
            rn = _reg64(insn.reg_name(r))
            if rn == "rip":
                continue
            if src:
                treg[rn] = set(src)
                if want_slice:
                    rdef[rn] = nid
            elif rn in treg and mnem in ("mov", "movzx", "movsx", "lea", "xor", "and"):
                # ecriture non teintee d'une valeur fixe -> nettoie le registre (mov reg, imm)
                treg.pop(rn, None)
                if want_slice:
                    rdef.pop(rn, None)
        for (ea, sz) in write_mem:
            for i in range(sz):
                if src:
                    tmem[ea + i] = set(src)
                    if want_slice:
                        mdef[ea + i] = nid
                else:
                    tmem.pop(ea + i, None)
                    if want_slice:
                        mdef.pop(ea + i, None)
            if src and sz:
                s = {"kind": "ecriture-teintee", "rip": addr, "site": site(addr),
                     "disasm": f"{mnem} {insn.op_str}", "offsets": sorted(src)[:16]}
                if want_slice: s["_parents"] = pslice
                sinks.append(s)

        if is_jcc and (src or treg.get("eflags")):
            off = sorted(src or treg.get("eflags", set()))[:16]
            b = {"rip": addr, "site": site(addr), "disasm": f"{mnem} {insn.op_str}", "offsets": off}
            if want_slice:
                bp = set(parents)
                if "eflags" in rdef:
                    bp.add(rdef["eflags"])
                b["_parents"] = tuple(sorted(bp))
            tainted_branches.append(b)

    h = dp._uc.hook_add(UC_HOOK_CODE, hook, None, 1, 0)
    try:
        r = dp.try_call(fn, args, max_insns=max_insns)
    finally:
        try: dp._uc.hook_del(h)
        except Exception: pass

    # dedup branches par site (garde le 1er)
    seen = set(); br = []
    for b in tainted_branches:
        if b["site"] in seen:
            continue
        seen.add(b["site"]); br.append(b)
    seen = set(); sk = []
    for s in sinks:
        key = (s["kind"], s["site"])
        if key in seen:
            continue
        seen.add(key); sk.append(s)

    # slice arriere : pour chaque point garde, remonte le graphe de dataflow (fermeture transitive des
    # parents) et renvoie la chaine source -> point, triee par pas d'execution. Tronque au plus proche.
    def _slice(parent_ids, cap=48):
        got = set(); stack = list(parent_ids)
        while stack:
            k = stack.pop()
            if k in got or k <= 0 or k >= len(nodes):
                continue
            got.add(k)
            stack.extend(nodes[k]["parents"])
            if len(got) > 6000:
                break
        chain = sorted(got, key=lambda i: nodes[i]["step"])
        trunc = max(0, len(chain) - cap)
        chain = chain[-cap:] if trunc else chain
        return ([{"step": nodes[i]["step"], "site": nodes[i]["site"], "disasm": nodes[i]["disasm"]}
                 for i in chain], trunc)
    if want_slice:
        for row in (sk + br):
            sl, trunc = _slice(row.pop("_parents", ()))
            row["slice"] = sl
            if trunc:
                row["slice_truncated"] = trunc

    out = {
        "marked_bytes": sum(l for _, l in mark),
        "insns_stepped": state["n"],
        "call_status": r.get("status"),
        "reached_target": state["reached"],
        "uses": uses,
        "tainted_branches": br,
        "sinks": sk,
    }
    if want_slice:
        out["slice"] = True
        if node_overflow[0]:
            out["slice_partial"] = True   # graphe plafonne (NODE_CAP) : slices possibles incomplets
    return out
