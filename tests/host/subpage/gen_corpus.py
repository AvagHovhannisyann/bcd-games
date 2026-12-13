#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""ml2331: the instruction corpus of tests/host/subpage/emu_diff.c.

Random but valid assembly text for every load/store class that build/ntdll-unix/ios_subpage_emu.h handles (and for some it
must refuse), with the spx_kind each one must decode to. The compiler's assembler encodes the text, so the decoder is checked
against real encodings rather than against its own reading of the bit layouts. Deterministic (fixed seed).
"""
import random

NONE, LOAD, STORE, RMW, CAS, CASP, ZVA, EXCL = range(8)
GP = [i for i in range(31) if i != 18]          # x18 is reserved on Darwin: never a test register
VR = list(range(31))                             # v31 holds the harness's state pointer


def gen(seed=2331, per_form=3):
    R = random.Random(seed)
    out = []

    def add(text, kind):
        out.append((text, kind))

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

    # ---- exclusives: recognised, never emulated --------------------------------------------------------------------
    for mn in ('ldxr', 'ldaxr'):
        for sz in ('b', 'h', 'w', 'x'):
            rt, rn = pick(2)
            add('%s%s %s, [%s]' % (mn, sz if sz in 'bh' else '', rx(rt, sz == 'x'), base(rn)), EXCL)
    for mn in ('stxr', 'stlxr'):
        for sz in ('b', 'h', 'w', 'x'):
            rs, rt, rn = pick(3)
            add('%s%s w%d, %s, [%s]' % (mn, sz if sz in 'bh' else '', rs, rx(rt, sz == 'x'), base(rn)), EXCL)
    for mn in ('ldxp', 'ldaxp'):
        t1, t2, rn = pick(3)
        add('%s x%d, x%d, [%s]' % (mn, t1, t2, base(rn)), EXCL)
    for mn in ('stxp', 'stlxp'):
        rs, t1, t2, rn = pick(4)
        add('%s w%d, x%d, x%d, [%s]' % (mn, rs, t1, t2, base(rn)), EXCL)

    # ---- not handled: the caller leaves these faults alone ---------------------------------------------------------
    rn, rm = pick(2)
    for text in ('prfm pldl1keep, [x%d]' % rn, 'prfm pstl2strm, [x%d, #64]' % rn, 'prfum pldl1keep, [x%d, #-3]' % rn,
                 'ld2 {v1.4s, v2.4s}, [x%d]' % rn, 'st2 {v1.4s, v2.4s}, [x%d]' % rn, 'st4 {v1.8b, v2.8b, v3.8b, v4.8b}, [x%d]' % rn,
                 'ld2 {v1.s, v2.s}[1], [x%d]' % rn, 'add x1, x2, x3', 'nop', 'dc civac, x%d' % rn, 'ldr x1, .',
                 'mov x1, x2'):
        add(text, NONE)
    return out


def corpus_inc(entries):
    lines = []
    asm = ''.join('"  %s\\n"\n' % t for t, _ in entries)
    lines.append('#define CORPUS_N %d' % len(entries))
    lines.append('#define CORPUS_ASM \\\n' + asm.replace('\n', ' \\\n') + '""')
    lines.append('static const int corpus_kind[CORPUS_N] = { %s };' % ', '.join(str(k) for _, k in entries))
    lines.append('static const char *const corpus_text[CORPUS_N] = {\n%s\n};' % ',\n'.join('  "%s"' % t for t, _ in entries))
    return '\n'.join(lines) + '\n'


if __name__ == '__main__':
    import sys
    e = gen()
    sys.stdout.write(corpus_inc(e))
