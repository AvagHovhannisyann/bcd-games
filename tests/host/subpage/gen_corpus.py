#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""ml2331: the instruction corpus of tests/host/subpage/emu_diff.c.

Random but valid assembly text for every load/store class that build/ntdll-unix/ios_subpage_emu.h handles (and for some it
must refuse), with the spx_kind each one must decode to. The compiler's assembler encodes the text, so the decoder is checked
against real encodings rather than against its own reading of the bit layouts. Deterministic (fixed seeds).

gen() is the random part; edges() appends the register corners: XZR (31) as Rt/Rt2/Rs/Rm wherever the encoding means XZR,
SP as the base of pre/post-index and register-offset forms, Rt/Rs/Rm equal to Rn without writeback, LD1/ST1 lists that wrap
past v31, and the W-pair and XZR forms of the exclusives. Exclusives also carry the length and direction (load/store) their
mnemonic implies; emu_diff.c checks them against spx_decode() and the bit-22 rule of ios_subpage_sig.h.
"""
import random

NONE, LOAD, STORE, RMW, CAS, CASP, ZVA, EXCL = range(8)
READ, WRITE = 1, 2                               # direction of an exclusive (0: not checked)
GP = [i for i in range(31) if i != 18]          # x18 is reserved on Darwin: never a test register
VR = list(range(31))                             # gen(): v0-v30 (emu_diff.c can use any V register; edges() adds v31)


def gen(seed=2331, per_form=3):
    R = random.Random(seed)
    out = []

    def add(text, kind, length=0, direction=0):
        out.append((text, kind, length, direction))

    def pick(n, exclude=()):
        return R.sample([r for r in GP if r not in exclude], n)

    def rx(r, w64=True):
        return ('x%d' if w64 else 'w%d') % r

    def base(r):
        return 'sp' if r == 31 else 'x%d' % r

    def simm9():
        return R.randint(-256, 255)

    # ---- single GPR register forms -------------------------------------------------------------------------------
    gpr_ops = [  # mnemonic, size, kind, 64-bit data register
        ('strb', 1, STORE, False), ('strh', 2, STORE, False), ('str', 4, STORE, False), ('str', 8, STORE, True),
        ('ldrb', 1, LOAD, False), ('ldrh', 2, LOAD, False), ('ldr', 4, LOAD, False), ('ldr', 8, LOAD, True),
        ('ldrsb', 1, LOAD, False), ('ldrsb', 1, LOAD, True), ('ldrsh', 2, LOAD, False), ('ldrsh', 2, LOAD, True),
        ('ldrsw', 4, LOAD, True),
    ]
    unscaled = {'strb': 'sturb', 'strh': 'sturh', 'str': 'stur', 'ldrb': 'ldurb', 'ldrh': 'ldurh', 'ldr': 'ldur',
                'ldrsb': 'ldursb', 'ldrsh': 'ldursh', 'ldrsw': 'ldursw'}
    unpriv = {'strb': 'sttrb', 'strh': 'sttrh', 'str': 'sttr', 'ldrb': 'ldtrb', 'ldrh': 'ldtrh', 'ldr': 'ldtr',
              'ldrsb': 'ldtrsb', 'ldrsh': 'ldtrsh', 'ldrsw': 'ldtrsw'}
    shifts = {1: 0, 2: 1, 4: 2, 8: 3}
    for mn, size, kind, w64 in gpr_ops:
        for _ in range(per_form):
            rt, rn, rm = pick(3)
            if R.random() < 0.2 and size == 8:
                rn = 31
            add('%s %s, [%s, #%d]' % (mn, rx(rt, w64), base(rn), R.randint(0, 255) * size * (2 if rn == 31 else 1)), kind)
            add('%s %s, [%s, #%d]' % (unscaled[mn], rx(rt, w64), base(rn), simm9() if rn != 31 else 16 * R.randint(-8, 8)), kind)
            add('%s %s, [%s, #%d]' % (unpriv[mn], rx(rt, w64), base(rn), simm9() if rn != 31 else 16 * R.randint(-8, 8)), kind)
            rt, rn, rm = pick(3)
            add('%s %s, [%s, #%d]!' % (mn, rx(rt, w64), base(rn), simm9()), kind)
            add('%s %s, [%s], #%d' % (mn, rx(rt, w64), base(rn), simm9()), kind)
            s = shifts[size]
            add('%s %s, [%s, x%d]' % (mn, rx(rt, w64), base(rn), rm), kind)
            add('%s %s, [%s, x%d, lsl #%d]' % (mn, rx(rt, w64), base(rn), rm, s), kind)
            add('%s %s, [%s, w%d, uxtw #%d]' % (mn, rx(rt, w64), base(rn), rm, R.choice([0, s])), kind)
            add('%s %s, [%s, w%d, sxtw #%d]' % (mn, rx(rt, w64), base(rn), rm, R.choice([0, s])), kind)
            add('%s %s, [%s, x%d, sxtx #%d]' % (mn, rx(rt, w64), base(rn), rm, R.choice([0, s])), kind)

    # ---- SIMD&FP single register forms ---------------------------------------------------------------------------
    for size, letter in ((1, 'b'), (2, 'h'), (4, 's'), (8, 'd'), (16, 'q')):
        for mn, kind in (('str', STORE), ('ldr', LOAD)):
            for _ in range(per_form):
                vt = R.choice(VR)
                rn, rm = pick(2)
                s = {1: 0, 2: 1, 4: 2, 8: 3, 16: 4}[size]
                add('%s %s%d, [%s, #%d]' % (mn, letter, vt, base(rn), R.randint(0, 255) * size), kind)
                add('%s %s%d, [%s, #%d]' % ('stur' if kind == STORE else 'ldur', letter, vt, base(rn), simm9()), kind)
                add('%s %s%d, [%s, #%d]!' % (mn, letter, vt, base(rn), simm9()), kind)
                add('%s %s%d, [%s], #%d' % (mn, letter, vt, base(rn), simm9()), kind)
                add('%s %s%d, [%s, x%d, lsl #%d]' % (mn, letter, vt, base(rn), rm, s), kind)
                add('%s %s%d, [%s, w%d, sxtw]' % (mn, letter, vt, base(rn), rm), kind)

    # ---- pairs ---------------------------------------------------------------------------------------------------
    pair_ops = [('stp', 'w', 4, STORE), ('stp', 'x', 8, STORE), ('ldp', 'w', 4, LOAD), ('ldp', 'x', 8, LOAD),
                ('ldpsw', 'x', 4, LOAD), ('stp', 's', 4, STORE), ('stp', 'd', 8, STORE), ('stp', 'q', 16, STORE),
                ('ldp', 's', 4, LOAD), ('ldp', 'd', 8, LOAD), ('ldp', 'q', 16, LOAD)]
    for mn, letter, size, kind in pair_ops:
        for _ in range(per_form):
            if letter in 'wx':
                t1, t2, rn = pick(3)
            else:
                t1, t2 = R.sample(VR, 2)
                rn = pick(1)[0]
            if R.random() < 0.2:
                rn = 31
            imm = R.randint(-64, 63) * size
            spimm = 16 * R.randint(-8, 8)
            im = spimm if rn == 31 and size <= 16 and spimm % size == 0 else imm
            add('%s %s%d, %s%d, [%s, #%d]' % (mn, letter, t1, letter, t2, base(rn), im), kind)
            add('%s %s%d, %s%d, [%s, #%d]!' % (mn, letter, t1, letter, t2, base(rn), im), kind)
            add('%s %s%d, %s%d, [%s], #%d' % (mn, letter, t1, letter, t2, base(rn), im), kind)
            if mn != 'ldpsw':
                add('%snp %s%d, %s%d, [%s, #%d]' % (mn[:2], letter, t1, letter, t2, base(rn), im), kind)

    # ---- ordered / RCPC / RCPC2 ----------------------------------------------------------------------------------
    for mn, kind, sizes in (('stlr', STORE, 'bhwx'), ('ldar', LOAD, 'bhwx'), ('stllr', STORE, 'bhwx'),
                            ('ldlar', LOAD, 'bhwx'), ('ldapr', LOAD, 'bhwx')):
        for sz in sizes:
            for _ in range(per_form):
                rt, rn = pick(2)
                suffix = sz if sz in 'bh' else ''
                add('%s%s %s, [%s]' % (mn, suffix, rx(rt, sz == 'x'), base(rn)), kind)
    for mn, kind, regs in (('stlurb', STORE, 'w'), ('stlurh', STORE, 'w'), ('stlur', STORE, 'wx'),
                           ('ldapurb', LOAD, 'w'), ('ldapurh', LOAD, 'w'), ('ldapur', LOAD, 'wx'),
                           ('ldapursb', LOAD, 'wx'), ('ldapursh', LOAD, 'wx'), ('ldapursw', LOAD, 'x')):
        for r in regs:
            for _ in range(per_form):
                rt, rn = pick(2)
                add('%s %s, [%s, #%d]' % (mn, rx(rt, r == 'x'), base(rn), simm9()), kind)

    # ---- LSE atomics -------------------------------------------------------------------------------------------------
    for op in ('add', 'clr', 'eor', 'set', 'smax', 'smin', 'umax', 'umin'):
        for order in ('', 'a', 'al', 'l'):
            for sz in ('b', 'h', 'w', 'x'):
                rs, rt, rn = pick(3)
                suffix = sz if sz in 'bh' else ''
                add('ld%s%s%s %s, %s, [%s]' % (op, order, suffix, rx(rs, sz == 'x'), rx(rt, sz == 'x'), base(rn)), RMW)
                if order in ('', 'l'):
                    add('st%s%s%s %s, [%s]' % (op, order, suffix, rx(rs, sz == 'x'), base(rn)), RMW)
    for order in ('', 'a', 'al', 'l'):
        for sz in ('b', 'h', 'w', 'x'):
            rs, rt, rn = pick(3)
            suffix = sz if sz in 'bh' else ''
            add('swp%s%s %s, %s, [%s]' % (order, suffix, rx(rs, sz == 'x'), rx(rt, sz == 'x'), base(rn)), RMW)
            add('cas%s%s %s, %s, [%s]' % (order, suffix, rx(rs, sz == 'x'), rx(rt, sz == 'x'), base(rn)), CAS)
    evens = [i for i in range(0, 30, 2) if i not in (18,) and i + 1 != 18]
    for order in ('', 'a', 'al', 'l'):
        for sz in ('w', 'x'):
            rs, rt = R.sample(evens, 2)
            rn = pick(1, exclude=(rs, rs + 1, rt, rt + 1))[0]
            add('casp%s %s, %s, %s, %s, [%s]' % (order, rx(rs, sz == 'x'), rx(rs + 1, sz == 'x'),
                                                 rx(rt, sz == 'x'), rx(rt + 1, sz == 'x'), base(rn)), CASP)

    # ---- AdvSIMD LD1/ST1 -----------------------------------------------------------------------------------------
    for mn, kind in (('st1', STORE), ('ld1', LOAD)):
        for n in (1, 2, 3, 4):
            for arr, vb in (('8b', 8), ('16b', 16), ('4h', 8), ('8h', 16), ('2s', 8), ('4s', 16), ('1d', 8), ('2d', 16)):
                v0 = R.randint(0, 31 - n)
                regs = ', '.join('v%d.%s' % (v0 + i, arr) for i in range(n))
                rn, rm = pick(2)
                form = R.choice(('none', 'imm', 'reg'))
                if form == 'none':
                    add('%s {%s}, [%s]' % (mn, regs, base(rn)), kind)
                elif form == 'imm':
                    add('%s {%s}, [%s], #%d' % (mn, regs, base(rn), n * vb), kind)
                else:
                    add('%s {%s}, [%s], x%d' % (mn, regs, base(rn), rm), kind)
        for t, nlanes, sz in (('b', 16, 1), ('h', 8, 2), ('s', 4, 4), ('d', 2, 8)):
            for _ in range(per_form):
                vt = R.choice(VR)
                rn, rm = pick(2)
                lane = R.randrange(nlanes)
                add('%s {v%d.%s}[%d], [%s]' % (mn, vt, t, lane, base(rn)), kind)
                add('%s {v%d.%s}[%d], [%s], #%d' % (mn, vt, t, lane, base(rn), sz), kind)
                add('%s {v%d.%s}[%d], [%s], x%d' % (mn, vt, t, lane, base(rn), rm), kind)
    for arr in ('8b', '16b', '4h', '8h', '2s', '4s', '1d', '2d'):
        vt = R.choice(VR)
        rn = pick(1)[0]
        add('ld1r {v%d.%s}, [%s]' % (vt, arr, base(rn)), LOAD)

    # ---- DC ZVA --------------------------------------------------------------------------------------------------
    for _ in range(per_form * 2):
        add('dc zva, x%d' % pick(1)[0], ZVA)

    # ---- exclusives: recognised, never emulated (length and direction checked) ----------------------------------------
    xsize = {'b': 1, 'h': 2, 'w': 4, 'x': 8}
    for mn in ('ldxr', 'ldaxr'):
        for sz in ('b', 'h', 'w', 'x'):
            rt, rn = pick(2)
            add('%s%s %s, [%s]' % (mn, sz if sz in 'bh' else '', rx(rt, sz == 'x'), base(rn)), EXCL, xsize[sz], READ)
    for mn in ('stxr', 'stlxr'):
        for sz in ('b', 'h', 'w', 'x'):
            rs, rt, rn = pick(3)
            add('%s%s w%d, %s, [%s]' % (mn, sz if sz in 'bh' else '', rs, rx(rt, sz == 'x'), base(rn)), EXCL, xsize[sz], WRITE)
    for mn in ('ldxp', 'ldaxp'):
        t1, t2, rn = pick(3)
        add('%s x%d, x%d, [%s]' % (mn, t1, t2, base(rn)), EXCL, 16, READ)
    for mn in ('stxp', 'stlxp'):
        rs, t1, t2, rn = pick(4)
        add('%s w%d, x%d, x%d, [%s]' % (mn, rs, t1, t2, base(rn)), EXCL, 16, WRITE)

    # ---- not handled: the caller leaves these faults alone ---------------------------------------------------------
    rn, rm = pick(2)
    for text in ('prfm pldl1keep, [x%d]' % rn, 'prfm pstl2strm, [x%d, #64]' % rn, 'prfum pldl1keep, [x%d, #-3]' % rn,
                 'ld2 {v1.4s, v2.4s}, [x%d]' % rn, 'st2 {v1.4s, v2.4s}, [x%d]' % rn, 'st4 {v1.8b, v2.8b, v3.8b, v4.8b}, [x%d]' % rn,
                 'ld2 {v1.s, v2.s}[1], [x%d]' % rn, 'add x1, x2, x3', 'nop', 'dc civac, x%d' % rn, 'ldr x1, .',
                 'mov x1, x2'):
        add(text, NONE)
    return out


def edges(seed=2332):
    """The register corners gen() leaves out (see the module docstring)."""
    R = random.Random(seed)
    out = []

    def add(text, kind, length=0, direction=0):
        out.append((text, kind, length, direction))

    def pick(n, exclude=()):
        return R.sample([r for r in GP if r not in exclude], n)

    def rz(r, w64=True):                          # register 31 is XZR/WZR here
        return ('xzr' if w64 else 'wzr') if r == 31 else ('x%d' if w64 else 'w%d') % r

    def simm9():
        return R.randint(-256, 255)

    gpr_ops = [('strb', 1, STORE, False), ('strh', 2, STORE, False), ('str', 4, STORE, False), ('str', 8, STORE, True),
               ('ldrb', 1, LOAD, False), ('ldrh', 2, LOAD, False), ('ldr', 4, LOAD, False), ('ldr', 8, LOAD, True),
               ('ldrsb', 1, LOAD, False), ('ldrsb', 1, LOAD, True), ('ldrsh', 2, LOAD, False), ('ldrsh', 2, LOAD, True),
               ('ldrsw', 4, LOAD, True)]
    unscaled = {'strb': 'sturb', 'strh': 'sturh', 'str': 'stur', 'ldrb': 'ldurb', 'ldrh': 'ldurh', 'ldr': 'ldur',
                'ldrsb': 'ldursb', 'ldrsh': 'ldursh', 'ldrsw': 'ldursw'}
    shifts = {1: 0, 2: 1, 4: 2, 8: 3}

    # ---- XZR as the data register (Rt/Rt2), the index (Rm) and the LSE operand (Rs) ----------------------------------
    for mn, size, kind, w64 in gpr_ops:
        rn, rm, rt = pick(3)
        s = shifts[size]
        add('%s %s, [x%d, #%d]' % (mn, rz(31, w64), rn, R.randint(0, 255) * size), kind)
        add('%s %s, [x%d], #%d' % (mn, rz(31, w64), rn, simm9()), kind)
        add('%s %s, [x%d, #%d]!' % (mn, rz(31, w64), rn, simm9()), kind)
        add('%s %s, [x%d, #%d]' % (unscaled[mn], rz(31, w64), rn, simm9()), kind)
        add('%s %s, [x%d, %s]' % (mn, rz(rt, w64), rn, R.choice(['xzr', 'xzr, lsl #%d' % s, 'wzr, uxtw #%d' % s,
                                                                    'wzr, sxtw', 'xzr, sxtx #%d' % s])), kind)
    for letter, size in (('b', 1), ('h', 2), ('s', 4), ('d', 8), ('q', 16)):
        rn = pick(1)[0]
        s = {1: 0, 2: 1, 4: 2, 8: 3, 16: 4}[size]
        add('ldr %s%d, [x%d, xzr, lsl #%d]' % (letter, R.randrange(32), rn, s), LOAD)
        add('str %s%d, [x%d, wzr, sxtw]' % (letter, R.randrange(32), rn), STORE)
    for _ in range(2):
        t, rn = pick(2)
        add('stp xzr, xzr, [x%d, #%d]' % (rn, 8 * R.randint(-64, 63)), STORE)
        add('stp wzr, w%d, [x%d], #%d' % (t, rn, 4 * R.randint(-64, 63)), STORE)
        add('stp x%d, xzr, [x%d, #%d]!' % (t, rn, 8 * R.randint(-64, 63)), STORE)
        add('ldp xzr, x%d, [x%d, #%d]' % (t, rn, 8 * R.randint(-64, 63)), LOAD)
        add('ldp w%d, wzr, [x%d], #%d' % (t, rn, 4 * R.randint(-64, 63)), LOAD)
        add('ldpsw xzr, x%d, [x%d, #%d]' % (t, rn, 4 * R.randint(-64, 63)), LOAD)
        add('stnp xzr, x%d, [x%d, #%d]' % (t, rn, 8 * R.randint(-64, 63)), STORE)
        add('ldnp x%d, xzr, [x%d]' % (t, rn), LOAD)
    for text, kind in (('stlr xzr', STORE), ('stlr wzr', STORE), ('stlrb wzr', STORE), ('stlrh wzr', STORE),
                       ('stllr xzr', STORE), ('ldar xzr', LOAD), ('ldarb wzr', LOAD), ('ldlar wzr', LOAD),
                       ('ldapr xzr', LOAD), ('ldaprh wzr', LOAD)):
        add('%s, [x%d]' % (text, pick(1)[0]), kind)
    for text, kind in (('stlur xzr', STORE), ('stlurb wzr', STORE), ('ldapur xzr', LOAD), ('ldapursw xzr', LOAD)):
        add('%s, [x%d, #%d]' % (text, pick(1)[0], simm9()), kind)
    for op in ('add', 'clr', 'eor', 'set', 'smax', 'smin', 'umax', 'umin', 'swp'):
        for sz in ('b', 'h', 'w', 'x'):
            suffix = sz if sz in 'bh' else ''
            w64 = sz == 'x'
            order = R.choice(('', 'a', 'al', 'l'))
            rs, rt, rn = pick(3)
            name = 'swp' if op == 'swp' else 'ld' + op
            add('%s%s%s %s, %s, [x%d]' % (name, order, suffix, rz(31, w64), rz(rt, w64), rn), RMW)    # Rs = XZR
            add('%s%s%s %s, %s, [x%d]' % (name, order, suffix, rz(rs, w64), rz(31, w64), rn), RMW)    # Rt = XZR
    for sz in ('b', 'h', 'w', 'x'):
        suffix = sz if sz in 'bh' else ''
        w64 = sz == 'x'
        rs, rt, rn = pick(3)
        add('cas%s%s %s, %s, [x%d]' % (R.choice(('', 'a', 'al', 'l')), suffix, rz(31, w64), rz(rt, w64), rn), CAS)
        add('cas%s%s %s, %s, [x%d]' % (R.choice(('', 'a', 'al', 'l')), suffix, rz(rs, w64), rz(31, w64), rn), CAS)
        add('cas%s%s %s, %s, [x%d]' % (R.choice(('', 'a', 'al', 'l')), suffix, rz(31, w64), rz(31, w64), rn), CAS)
    for w64 in (False, True):
        r = 'x' if w64 else 'w'
        z = rz(31, w64)
        pair = R.choice([i for i in range(0, 30, 2) if i not in (18, 16)])
        rn = pick(1, exclude=(30, pair, pair + 1))[0]
        add('casp %s30, %s, %s%d, %s%d, [x%d]' % (r, z, r, pair, r, pair + 1, rn), CASP)              # Rs pair = (x30, XZR)
        add('caspal %s%d, %s%d, %s30, %s, [x%d]' % (r, pair, r, pair + 1, r, z, rn), CASP)            # Rt pair = (x30, XZR)
        add('caspa %s30, %s, %s30, %s, [x%d]' % (r, z, r, z, rn), CASP)

    # ---- SP as the base: pre/post-index and register offset (single register), pairs ---------------------------------
    for mn, size, kind, w64 in gpr_ops:
        rt, rm = pick(2)
        s = shifts[size]
        add('%s %s, [sp, #%d]!' % (mn, rz(rt, w64), 16 * R.randint(-8, 8)), kind)
        add('%s %s, [sp], #%d' % (mn, rz(rt, w64), R.choice([16 * R.randint(-8, 8), simm9()])), kind)
        add('%s %s, [sp, #%d]' % (unscaled[mn], rz(rt, w64), simm9()), kind)
        add('%s %s, [sp, %s]' % (mn, rz(rt, w64), R.choice(['x%d' % rm, 'x%d, lsl #%d' % (rm, s), 'w%d, uxtw #%d' % (rm, s),
                                                           'w%d, sxtw' % rm])), kind)
    for letter, size in (('b', 1), ('h', 2), ('s', 4), ('d', 8), ('q', 16)):
        rm = pick(1)[0]
        add('str %s%d, [sp, #%d]!' % (letter, R.randrange(32), 16 * R.randint(-8, 8)), STORE)
        add('ldr %s%d, [sp], #%d' % (letter, R.randrange(32), R.choice([16 * R.randint(-8, 8), simm9()])), LOAD)
        add('ldr %s%d, [sp, x%d]' % (letter, R.randrange(32), rm), LOAD)
    for _ in range(2):
        rm = pick(1)[0]
        add('stp x29, x30, [sp, #%d]!' % (16 * R.randint(-4, -1)), STORE)
        add('ldp x29, x30, [sp], #%d' % (16 * R.randint(1, 4)), LOAD)
        add('stp q%d, q%d, [sp, #%d]!' % (R.randrange(31), 31, 32 * R.randint(-4, -1)), STORE)
        add('st1 {v%d.16b, v%d.16b}, [sp], #32' % ((lambda v: (v, (v + 1) % 32))(R.randrange(32))), STORE)
        add('ld1 {v%d.2d}, [sp], x%d' % (R.randrange(32), rm), LOAD)
        add('ld1 {v%d.s}[%d], [sp], #4' % (R.randrange(32), R.randrange(4)), LOAD)
        add('ld1r {v%d.4s}, [sp]' % R.randrange(32), LOAD)

    # ---- the base register is also Rt, Rt2, Rs or the index Rm (forms without writeback) -------------------------------
    for _ in range(2):
        n, m = pick(2)
        add('ldr x%d, [x%d, #%d]' % (n, n, 8 * R.randint(0, 255)), LOAD)
        add('ldrb w%d, [x%d, #%d]' % (n, n, R.randint(0, 255)), LOAD)
        add('ldursh x%d, [x%d, #%d]' % (n, n, simm9()), LOAD)
        add('ldtr w%d, [x%d, #%d]' % (n, n, simm9()), LOAD)
        add('ldrsw x%d, [x%d]' % (n, n), LOAD)
        add('str x%d, [x%d, #%d]' % (n, n, 8 * R.randint(0, 255)), STORE)
        add('sturh w%d, [x%d, #%d]' % (n, n, simm9()), STORE)
        add('ldp x%d, x%d, [x%d, #%d]' % (n, m, n, 8 * R.randint(-64, 63)), LOAD)
        add('ldp w%d, w%d, [x%d]' % (m, n, n), LOAD)
        add('ldpsw x%d, x%d, [x%d]' % (n, m, n), LOAD)
        add('ldnp x%d, x%d, [x%d]' % (m, n, n), LOAD)
        add('stp x%d, x%d, [x%d, #%d]' % (n, m, n, 8 * R.randint(-64, 63)), STORE)
        add('ldr x%d, [x%d, x%d]' % (n, n, m), LOAD)                                   # Rt == Rn
        add('ldr x%d, [x%d, x%d, lsl #3]' % (m, n, m), LOAD)                          # Rt == Rm
        add('str w%d, [x%d, w%d, uxtw #2]' % (m, n, m), STORE)                        # Rt == Rm
        add('ldr x%d, [x%d, x%d]' % (m, n, n), LOAD)                                   # Rm == Rn
        add('ldr w%d, [x%d, w%d, uxtw #2]' % (m, n, n), LOAD)
        add('ldrb w%d, [x%d, w%d, sxtw]' % (m, n, n), LOAD)
        add('ldrh w%d, [x%d, x%d, sxtx #1]' % (n, n, n), LOAD)
        add('ldr q%d, [x%d, x%d, lsl #4]' % (R.randrange(32), n, n), LOAD)
        add('str x%d, [x%d, x%d, lsl #3]' % (n, n, n), STORE)
        add('strb w%d, [x%d, w%d, uxtw]' % (m, n, n), STORE)
        add('ldar x%d, [x%d]' % (n, n), LOAD)
        add('ldapr w%d, [x%d]' % (n, n), LOAD)
        add('ldapur x%d, [x%d, #%d]' % (n, n, R.randint(-32, 31) * 8), LOAD)
        add('stlr x%d, [x%d]' % (n, n), STORE)
        add('ldaddal x%d, x%d, [x%d]' % (m, n, n), RMW)                              # Rt == Rn
        add('ldadd x%d, x%d, [x%d]' % (n, m, n), RMW)                                # Rs == Rn
        add('swpal x%d, x%d, [x%d]' % (m, m, n), RMW)                                # Rs == Rt
        add('ldsetl w%d, w%d, [x%d]' % (m, m, n), RMW)
        add('casal x%d, x%d, [x%d]' % (m, m, n), CAS)                                # Rs == Rt
        add('casa x%d, x%d, [x%d]' % (n, m, n), CAS)                                 # Rs == Rn
        add('cas w%d, w%d, [x%d]' % (m, n, n), CAS)                                  # Rt == Rn
        add('st1 {v%d.16b}, [x%d], x%d' % (R.randrange(32), n, n), STORE)           # post-index by Rm == Rn
        add('ld1 {v%d.4s, v%d.4s}, [x%d], x%d' % ((lambda v: (v, (v + 1) % 32))(R.randrange(32)) + (n, n)), LOAD)
        add('ld1 {v%d.s}[%d], [x%d], x%d' % (R.randrange(32), R.randrange(4), n, n), LOAD)

    # ---- v31, and LD1/ST1 lists that wrap past v31 ----------------------------------------------------------------------
    for mn, kind in (('st1', STORE), ('ld1', LOAD)):
        for n in (2, 3, 4):
            for arr, vb in (('16b', 16), ('8b', 8), ('4s', 16), ('1d', 8)):
                v0 = R.randint(33 - n, 31)                         # the list ends at v0 + n - 1 - 32
                regs = ', '.join('v%d.%s' % ((v0 + i) % 32, arr) for i in range(n))
                rn, rm = pick(2)
                form = R.choice(('none', 'imm', 'reg'))
                tail = {'none': '', 'imm': ', #%d' % (n * vb), 'reg': ', x%d' % rm}[form]
                add('%s {%s}, [x%d]%s' % (mn, regs, rn, tail), kind)
    for text, kind in (('ldr q31', LOAD), ('str s31', STORE), ('ldur d31', LOAD), ('ld1 {v31.b}[%d]' % R.randrange(16), LOAD),
                       ('st1 {v31.d}[1]', STORE), ('ld1r {v31.8h}', LOAD), ('ld1 {v31.2s}', LOAD)):
        add('%s, [x%d]' % (text, pick(1)[0]), kind)
    for text, kind in (('stp q31, q0', STORE), ('ldp d30, d31', LOAD), ('ldp s31, s0', LOAD), ('stp d31, d30', STORE)):
        add('%s, [x%d, #%d]' % (text, pick(1)[0], 16 * R.randint(-8, 8)), kind)

    # ---- exclusives: W pairs, XZR, SP base --------------------------------------------------------------------------
    for mn, ln, d in (('ldxp', 8, READ), ('ldaxp', 8, READ)):
        t1, t2, rn = pick(3)
        add('%s w%d, w%d, [x%d]' % (mn, t1, t2, rn), EXCL, ln, d)
    for mn, ln, d in (('stxp', 8, WRITE), ('stlxp', 8, WRITE)):
        rs, t1, t2, rn = pick(4)
        add('%s w%d, w%d, w%d, [x%d]' % (mn, rs, t1, t2, rn), EXCL, ln, d)
    rs, t, rn = pick(3)
    add('ldxr xzr, [x%d]' % rn, EXCL, 8, READ)
    add('ldaxrb wzr, [sp]', EXCL, 1, READ)
    add('ldxp xzr, x%d, [x%d]' % (t, rn), EXCL, 16, READ)
    add('ldaxp w%d, w%d, [sp]' % (t, rs), EXCL, 8, READ)
    add('stxr w%d, xzr, [x%d]' % (rs, rn), EXCL, 8, WRITE)
    add('stlxrh w%d, wzr, [sp]' % rs, EXCL, 2, WRITE)
    add('stlxp w%d, xzr, xzr, [x%d]' % (rs, rn), EXCL, 16, WRITE)
    add('stxr wzr, x%d, [x%d]' % (t, rn), EXCL, 8, WRITE)
    return out


def corpus_inc(entries):
    entries = [tuple(e) + (0, 0)[:4 - len(e)] for e in entries]
    lines = []
    asm = ''.join('"  %s\\n"\n' % e[0] for e in entries)
    lines.append('#define CORPUS_N %d' % len(entries))
    lines.append('#define CORPUS_ASM \\\n' + asm.replace('\n', ' \\\n') + '""')
    lines.append('static const int corpus_kind[CORPUS_N] = { %s };' % ', '.join(str(e[1]) for e in entries))
    lines.append('/* exclusives: the length and direction (1 load, 2 store) the mnemonic implies; 0 = not checked */')
    lines.append('static const unsigned char corpus_len[CORPUS_N] = { %s };' % ', '.join(str(e[2]) for e in entries))
    lines.append('static const unsigned char corpus_dir[CORPUS_N] = { %s };' % ', '.join(str(e[3]) for e in entries))
    lines.append('static const char *const corpus_text[CORPUS_N] = {\n%s\n};' % ',\n'.join('  "%s"' % e[0] for e in entries))
    return '\n'.join(lines) + '\n'


if __name__ == '__main__':
    import sys
    sys.stdout.write(corpus_inc(gen() + edges()))
