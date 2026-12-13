/* ml2331: decode and perform ONE ARM64 load/store whose host page refused it (sub-page fault fix, strategy E).
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Part of the ml2331 sub-page fault fix. See ios_subpage_fix.h for the whole picture.
 *
 * WHY THIS EXISTS
 * ---------------
 * Windows protects memory per 4 KB page, iOS per 16 KB page. When one 4 KB page of a 16 KB host page is genuinely
 * read-only (or no-access) for the guest and its siblings are writable, the host page has to stay read-only, so every
 * store into a sibling faults although Windows would allow it. ios_subpage_fix.h decides that such a fault is "false";
 * when the page cannot simply be relaxed (a sibling is genuinely restricted) it performs that ONE access here and the
 * thread resumes at the next instruction, so the genuine restriction of the sibling stays in force.
 *
 * The faulting instruction is FEX JIT output (or ARM64EC code). This header decodes the load/store classes FEX emits:
 *   STR/LDR (B/H/W/X, signed loads) unsigned offset, pre/post-index, unscaled (STUR/LDUR), unprivileged, register offset
 *   STP/LDP/STNP/LDNP/LDPSW (W/X), pre/post/offset
 *   SIMD&FP STR/LDR/STUR/LDUR B/H/S/D/Q (all addressing modes above), STP/LDP S/D/Q
 *   ST1/LD1 (multiple structures, 1-4 registers, no interleave; single structure one lane; LD1R), with post-index
 *   STLR/LDAR/STLLR/LDLAR, STLUR/LDAPUR(S) (RCPC2), LDAPR (RCPC)
 *   LSE: CAS/CASA/CASL/CASAL (B/H/W/X), CASP* (W/X pairs), SWP*, LDADD/LDCLR/LDEOR/LDSET/LDSMAX/LDSMIN/LDUMAX/LDUMIN*
 *        and their ST* aliases (Rt = XZR)
 *   DC ZVA
 * Exclusives (LDXR/STXR/LDAXR/STLXR and the pairs) are recognised and reported as SPX_EXCL: they are never emulated
 * (an exclusive monitor cannot be carried across an emulated access); the caller relaxes the page instead.
 * Everything else is SPX_NONE and the caller leaves the fault alone.
 *
 * The access itself goes through `mem`, a pointer the caller chose: a temporary second mapping of the same physical
 * pages (mach_vm_remap, not a copy) with the protection the access needs, so the guest address keeps its protection
 * and no other thread ever sees the sibling pages opened up. Aligned accesses of 1/2/4/8 bytes are single-copy atomic (one host access
 * of that size); the LSE read-modify-write forms use host atomics on `mem`, so they stay atomic against other threads.
 *
 * No Wine type, no Mach type, no libc call: async-signal-safe, and tests/host/check-subpage-fix.py compiles it on its own.
 */
#ifndef IOS_SUBPAGE_EMU_H
#define IOS_SUBPAGE_EMU_H

#include <stdint.h>
#include <stddef.h>

/* The register file of the faulting thread, as pointers into whatever holds it (a ucontext, a Mach thread state). */
typedef struct spx_regs
{
    uint64_t    *x;   /* x0..x28 (29 entries) */
    uint64_t    *fp;  /* x29 */
    uint64_t    *lr;  /* x30 */
    uint64_t    *sp;
    uint64_t    *pc;
    __uint128_t *v;   /* v0..v31, NULL when the SIMD&FP state is not at hand (SIMD forms are then declined) */
} spx_regs;

enum spx_kind
{
    SPX_NONE = 0,  /* not a load/store this header handles */
    SPX_LOAD,      /* plain/ordered load(s) */
    SPX_STORE,     /* plain/ordered store(s) */
    SPX_RMW,       /* LSE atomic read-modify-write (and SWP) */
    SPX_CAS,       /* CAS* */
    SPX_CASP,      /* CASP* */
    SPX_ZVA,       /* DC ZVA */
    SPX_EXCL,      /* an exclusive load/store: recognised, never emulated */
};

enum spx_rmw_op { SPX_OP_ADD, SPX_OP_CLR, SPX_OP_EOR, SPX_OP_SET, SPX_OP_SMAX, SPX_OP_SMIN, SPX_OP_UMAX, SPX_OP_UMIN, SPX_OP_SWP };

typedef struct spx_insn
{
    uint8_t  kind;     /* enum spx_kind */
    uint8_t  esize;    /* bytes per element: 1, 2, 4, 8 or 16 */
    uint8_t  nregs;    /* transfer registers: 1, 2 (pair) or 1-4 (ST1/LD1 multiple) */
    uint8_t  simd;     /* transfer registers are V registers */
    uint8_t  rt, rt2, rn, rs, rm;
    uint8_t  sext;     /* load: sign-extend the element */
    uint8_t  dst64;    /* load: the (sign-extended) result is 64 bits wide (else 32, upper half zero) */
    uint8_t  wb;       /* base register writeback */
    uint8_t  post;     /* post-index: the access uses the old base */
    uint8_t  regoff;   /* register offset: base + extend(Rm) << shift */
    uint8_t  ext;      /* extend option of the register offset (2 UXTW, 3 LSL, 6 SXTW, 7 SXTX) */
    uint8_t  shift;    /* register offset shift */
    uint8_t  op;       /* enum spx_rmw_op */
    uint8_t  acq, rel; /* ordering semantics (performed with a full barrier) */
    uint8_t  lane;     /* LD1/ST1 single structure: lane index (-1 = whole registers) */
    uint8_t  single;   /* LD1/ST1 single structure */
    uint8_t  repl;     /* LD1R */
    uint8_t  vbytes;   /* LD1/ST1: register width in bytes (8 or 16) */
    uint8_t  postreg;  /* post-index by register Rm (ST1/LD1) */
    int64_t  imm;      /* immediate offset (pre-index/offset) or post-index increment */
    uint32_t len;      /* total bytes accessed */
} spx_insn;

static inline int64_t spx_sext(uint64_t v, unsigned bits)
{
    return (int64_t)(v << (64 - bits)) >> (64 - bits);
}

/* ---------------------------------------------------------------- decoder ---------------------------------------- */

/* Returns d->kind (SPX_NONE when the instruction is not one this header performs). */
static int spx_decode( uint32_t insn, spx_insn *d )
{
    unsigned size = insn >> 30, v = (insn >> 26) & 1, opc = (insn >> 22) & 3;

    for (unsigned i = 0; i < sizeof(*d); i++) ((uint8_t *)d)[i] = 0;
    d->rt = insn & 31;
    d->rn = (insn >> 5) & 31;
    d->nregs = 1;
    d->lane = 0xff;

    /* ---- load/store register: unsigned immediate, imm9 forms, register offset ---- */
    if ((insn & 0x3B000000) == 0x39000000 || (insn & 0x3B200000) == 0x38000000 || (insn & 0x3B200C00) == 0x38200800)
    {
        unsigned scale = size;
        int is_load;

        if (v)
        {
            if (opc & 2) { if (size) return SPX_NONE; scale = 4; }   /* Q */
            is_load = opc & 1;
            d->simd = 1;
        }
        else
        {
            switch (opc)
            {
            case 0: is_load = 0; break;
            case 1: is_load = 1; break;
            case 2: if (size == 3) return SPX_NONE; /* PRFM */ is_load = 1; d->sext = 1; d->dst64 = 1; break;
            default: if (size >= 2) return SPX_NONE; is_load = 1; d->sext = 1; d->dst64 = 0; break;
            }
        }
        d->esize = 1u << scale;
        d->kind = is_load ? SPX_LOAD : SPX_STORE;
        if ((insn & 0x3B000000) == 0x39000000)
            d->imm = (int64_t)(((insn >> 10) & 0xfff) << scale);
        else if ((insn & 0x3B200C00) == 0x38200800)
        {
            unsigned option = (insn >> 13) & 7;
            if (!(option & 2)) return d->kind = SPX_NONE;
            d->regoff = 1;
            d->rm = (insn >> 16) & 31;
            d->ext = option;
            d->shift = ((insn >> 12) & 1) ? scale : 0;
        }
        else
        {
            unsigned idx = (insn >> 10) & 3;
            d->imm = spx_sext( (insn >> 12) & 0x1ff, 9 );
            if (idx == 2 && v) return d->kind = SPX_NONE;      /* unprivileged forms have no SIMD encoding */
            if (idx == 1) { d->wb = 1; d->post = 1; }
            if (idx == 3) d->wb = 1;
        }
        if (d->wb && is_load && !v && d->rt == d->rn && d->rn != 31) return d->kind = SPX_NONE; /* unpredictable */
        d->len = d->esize;
        return d->kind;
    }

    /* ---- load/store pair ---- */
    if ((insn & 0x3A000000) == 0x28000000)
    {
        unsigned type = (insn >> 23) & 3, L = (insn >> 22) & 1;
        unsigned scale;
        if (v)
        {
            if (size == 3) return SPX_NONE;
            scale = 2 + size;
            d->simd = 1;
        }
        else
        {
            if (size == 3) return SPX_NONE;
            if (size == 1)
            {
                if (!L || type == 0) return SPX_NONE;       /* STGP (MTE), unallocated LDNPSW */
                d->sext = 1; d->dst64 = 1;                    /* LDPSW */
                scale = 2;
            }
            else scale = size ? 3 : 2;
        }
        d->kind = L ? SPX_LOAD : SPX_STORE;
        d->esize = 1u << scale;
        d->nregs = 2;
        d->rt2 = (insn >> 10) & 31;
        d->imm = spx_sext( (insn >> 15) & 0x7f, 7 ) * (int64_t)d->esize;
        if (type == 1) { d->wb = 1; d->post = 1; }
        if (type == 3) d->wb = 1;
        if (L && d->rt == d->rt2) return d->kind = SPX_NONE;  /* unpredictable */
        if (d->wb && !v && d->rn != 31 && (d->rt == d->rn || d->rt2 == d->rn)) return d->kind = SPX_NONE;
        d->len = 2u * d->esize;
        return d->kind;
    }

    /* ---- RCPC2: STLUR / LDAPUR / LDAPURS ---- */
    if ((insn & 0x3F200C00) == 0x19000000)
    {
        d->esize = 1u << size;
        d->imm = spx_sext( (insn >> 12) & 0x1ff, 9 );
        switch (opc)
        {
        case 0: d->kind = SPX_STORE; d->rel = 1; break;
        case 1: d->kind = SPX_LOAD; d->acq = 1; break;
        case 2: if (size == 3) return SPX_NONE; d->kind = SPX_LOAD; d->acq = 1; d->sext = 1; d->dst64 = 1; break;
        default: if (size >= 2) return SPX_NONE; d->kind = SPX_LOAD; d->acq = 1; d->sext = 1; break;
        }
        d->len = d->esize;
        return d->kind;
    }

    /* ---- LSE atomic memory operations (and LDAPR) ---- */
    if ((insn & 0x3F200C00) == 0x38200000)
    {
        unsigned o3 = (insn >> 15) & 1, op = (insn >> 12) & 7;
        d->rs = (insn >> 16) & 31;
        d->acq = (insn >> 23) & 1;
        d->rel = (insn >> 22) & 1;
        d->esize = 1u << size;
        d->len = d->esize;
        if (!o3) { d->kind = SPX_RMW; d->op = op; return d->kind; }
        if (op == 0) { d->kind = SPX_RMW; d->op = SPX_OP_SWP; return d->kind; }
        if (op == 4 && d->rs == 31 && d->acq && !d->rel) { d->kind = SPX_LOAD; return d->kind; }  /* LDAPR */
        return SPX_NONE;
    }

    /* ---- exclusives, ordered, CAS, CASP ---- */
    if ((insn & 0x3F000000) == 0x08000000)
    {
        unsigned o2 = (insn >> 23) & 1, L = (insn >> 22) & 1, o1 = (insn >> 21) & 1, o0 = (insn >> 15) & 1;
        unsigned rt2 = (insn >> 10) & 31;
        d->rs = (insn >> 16) & 31;
        /* exclusives: kind, base and length only (the caller judges the pages, then relaxes instead of emulating) */
        if (!o2 && !o1) { d->esize = d->len = 1u << size; d->kind = SPX_EXCL; return d->kind; }   /* LDXR/STXR family */
        if (!o2 && o1 && (size & 2))                                                               /* LDXP/STXP family */
        {
            d->esize = (size & 1) ? 8 : 4;
            d->len = 2u * d->esize;
            d->kind = SPX_EXCL;
            return d->kind;
        }
        if (rt2 != 31) return SPX_NONE;
        if (o2 && !o1)                                                                  /* LDAR/STLR/LDLAR/STLLR */
        {
            d->esize = 1u << size;
            d->len = d->esize;
            d->kind = L ? SPX_LOAD : SPX_STORE;
            if (L) d->acq = 1; else d->rel = 1;
            return d->kind;
        }
        d->acq = L;
        d->rel = o0;
        if (o2)                                                                         /* CAS */
        {
            d->kind = SPX_CAS;
            d->esize = 1u << size;
            d->len = d->esize;
            return d->kind;
        }
        /* CASP: size = 0 sz */
        if ((d->rs & 1) || (d->rt & 1)) return SPX_NONE;
        d->kind = SPX_CASP;
        d->esize = (size & 1) ? 8 : 4;
        d->nregs = 2;
        d->len = 2u * d->esize;
        return d->kind;
    }

    /* ---- SIMD load/store multiple structures: LD1/ST1 only ---- */
    if ((insn & 0xBFBF0000) == 0x0C000000 || (insn & 0xBFA00000) == 0x0C800000)
    {
        unsigned opcode = (insn >> 12) & 15, n;
        switch (opcode)
        {
        case 7: n = 1; break;
        case 10: n = 2; break;
        case 6: n = 3; break;
        case 2: n = 4; break;
        default: return SPX_NONE;   /* LD2/LD3/LD4 interleave */
        }
        d->simd = 1;
        d->kind = ((insn >> 22) & 1) ? SPX_LOAD : SPX_STORE;
        d->nregs = n;
        d->vbytes = ((insn >> 30) & 1) ? 16 : 8;
        d->esize = d->vbytes;
        d->len = n * d->vbytes;
        if (insn & 0x00800000)
        {
            d->wb = 1; d->post = 1;
            d->rm = (insn >> 16) & 31;
            if (d->rm == 31) d->imm = d->len; else d->postreg = 1;
        }
        return d->kind;
    }

    /* ---- SIMD load/store single structure: LD1/ST1 one lane, LD1R ---- */
    if ((insn & 0xBF9F0000) == 0x0D000000 || (insn & 0xBF800000) == 0x0D800000)
    {
        unsigned q = (insn >> 30) & 1, L = (insn >> 22) & 1, R = (insn >> 21) & 1;
        unsigned opcode = (insn >> 13) & 7, S = (insn >> 12) & 1, sz = (insn >> 10) & 3;
        if (R) return SPX_NONE;                                     /* LD2/LD4/ST2/ST4 single */
        d->simd = 1;
        d->single = 1;
        d->vbytes = q ? 16 : 8;
        switch (opcode)
        {
        case 0: d->esize = 1; d->lane = (q << 3) | (S << 2) | sz; break;
        case 2: if (sz & 1) return SPX_NONE; d->esize = 2; d->lane = (q << 2) | (S << 1) | (sz >> 1); break;
        case 4:
            if (sz == 0) { d->esize = 4; d->lane = (q << 1) | S; }
            else if (sz == 1 && !S) { d->esize = 8; d->lane = q; }
            else return SPX_NONE;
            break;
        case 6:
            if (!L || S) return SPX_NONE;
            d->repl = 1; d->single = 0; d->esize = 1u << sz; d->lane = 0xff;
            break;
        default: return SPX_NONE;
        }
        d->kind = L ? SPX_LOAD : SPX_STORE;
        d->len = d->esize;
        if (insn & 0x00800000)
        {
            d->wb = 1; d->post = 1;
            d->rm = (insn >> 16) & 31;
            if (d->rm == 31) d->imm = d->len; else d->postreg = 1;
        }
        return d->kind;
    }

    /* ---- DC ZVA ---- */
    if ((insn & 0xFFFFFFE0) == 0xD50B7420)
    {
        d->kind = SPX_ZVA;
        d->rn = d->rt;
        return d->kind;
    }
    return SPX_NONE;
}

/* --------------------------------------------------------------- registers --------------------------------------- */

static inline uint64_t spx_xget( const spx_regs *r, unsigned n )         /* n == 31 reads XZR */
{
    if (n < 29) return r->x[n];
    if (n == 29) return *r->fp;
    if (n == 30) return *r->lr;
    return 0;
}

static inline void spx_xset( spx_regs *r, unsigned n, uint64_t val )     /* n == 31 writes nowhere */
{
    if (n < 29) r->x[n] = val;
    else if (n == 29) *r->fp = val;
    else if (n == 30) *r->lr = val;
}

static inline uint64_t spx_base( const spx_regs *r, unsigned n )          /* n == 31 reads SP */
{
    return n == 31 ? *r->sp : spx_xget( r, n );
}

static inline void spx_set_base( spx_regs *r, unsigned n, uint64_t val )
{
    if (n == 31) *r->sp = val; else spx_xset( r, n, val );
}

/* Effective address of the first byte accessed (DC ZVA: of the zeroed block, given its size). */
static uint64_t spx_address( const spx_insn *d, const spx_regs *r, unsigned zva_bytes )
{
    uint64_t base = spx_base( r, d->rn );
    if (d->kind == SPX_ZVA) return base & ~(uint64_t)(zva_bytes - 1);
    if (d->regoff)
    {
        uint64_t m = spx_xget( r, d->rm );
        switch (d->ext)
        {
        case 2: m = (uint32_t)m; break;
        case 6: m = (uint64_t)(int64_t)(int32_t)m; break;
        default: break;
        }
        return base + (m << d->shift);
    }
    if (d->post) return base;
    return base + (uint64_t)d->imm;
}

/* Bytes the instruction touches (for DC ZVA the block size the caller passes). */
static inline uint32_t spx_length( const spx_insn *d, unsigned zva_bytes )
{
    return d->kind == SPX_ZVA ? zva_bytes : d->len;
}

/* Whether the instruction needs write permission (stores, atomics, CAS even when it compares unequal, DC ZVA). */
static inline int spx_writes( const spx_insn *d )
{
    return d->kind == SPX_STORE || d->kind == SPX_RMW || d->kind == SPX_CAS || d->kind == SPX_CASP || d->kind == SPX_ZVA;
}

/* ----------------------------------------------------------------- memory ---------------------------------------- */

static inline void spx_copy( uint8_t *dst, const uint8_t *src, unsigned n )
{
    for (unsigned i = 0; i < n; i++) dst[i] = src[i];
}

/* One access of n bytes at p: a single host access when aligned (single-copy atomic), bytewise otherwise. */
static inline uint64_t spx_ld_n( const uint8_t *p, unsigned n )
{
    uint64_t v = 0;
    if (!((uintptr_t)p & (n - 1)))
    {
        switch (n)
        {
        case 1: return __atomic_load_n( (const uint8_t *)p, __ATOMIC_RELAXED );
        case 2: return __atomic_load_n( (const uint16_t *)p, __ATOMIC_RELAXED );
        case 4: return __atomic_load_n( (const uint32_t *)p, __ATOMIC_RELAXED );
        case 8: return __atomic_load_n( (const uint64_t *)p, __ATOMIC_RELAXED );
        }
    }
    spx_copy( (uint8_t *)&v, p, n );
    return v;
}

static inline void spx_st_n( uint8_t *p, unsigned n, uint64_t v )
{
    if (!((uintptr_t)p & (n - 1)))
    {
        switch (n)
        {
        case 1: __atomic_store_n( (uint8_t *)p, (uint8_t)v, __ATOMIC_RELAXED ); return;
        case 2: __atomic_store_n( (uint16_t *)p, (uint16_t)v, __ATOMIC_RELAXED ); return;
        case 4: __atomic_store_n( (uint32_t *)p, (uint32_t)v, __ATOMIC_RELAXED ); return;
        case 8: __atomic_store_n( (uint64_t *)p, v, __ATOMIC_RELAXED ); return;
        }
    }
    spx_copy( p, (const uint8_t *)&v, n );
}

/* An element of up to 16 bytes (16: two 8-byte halves). */
static inline __uint128_t spx_ld_e( const uint8_t *p, unsigned n )
{
    if (n <= 8) return spx_ld_n( p, n );
    return (__uint128_t)spx_ld_n( p, 8 ) | ((__uint128_t)spx_ld_n( p + 8, 8 ) << 64);
}

static inline void spx_st_e( uint8_t *p, unsigned n, __uint128_t v )
{
    if (n <= 8) { spx_st_n( p, n, (uint64_t)v ); return; }
    spx_st_n( p, 8, (uint64_t)v );
    spx_st_n( p + 8, 8, (uint64_t)(v >> 64) );
}

static inline __uint128_t spx_mask128( unsigned bytes )
{
    return bytes >= 16 ? ~(__uint128_t)0 : (((__uint128_t)1 << (bytes * 8)) - 1);
}

/* Read-modify-write of n bytes (aligned): returns the old value. */
static uint64_t spx_rmw_n( uint8_t *p, unsigned n, unsigned op, uint64_t operand )
{
#define SPX_RMW_CASE(T) \
    { \
        T *a = (T *)p, o = (T)operand, old = __atomic_load_n( a, __ATOMIC_RELAXED ), nv; \
        switch (op) \
        { \
        case SPX_OP_ADD: return (uint64_t)__atomic_fetch_add( a, o, __ATOMIC_SEQ_CST ); \
        case SPX_OP_CLR: return (uint64_t)__atomic_fetch_and( a, (T)~o, __ATOMIC_SEQ_CST ); \
        case SPX_OP_EOR: return (uint64_t)__atomic_fetch_xor( a, o, __ATOMIC_SEQ_CST ); \
        case SPX_OP_SET: return (uint64_t)__atomic_fetch_or( a, o, __ATOMIC_SEQ_CST ); \
        case SPX_OP_SWP: return (uint64_t)__atomic_exchange_n( a, o, __ATOMIC_SEQ_CST ); \
        default: break; \
        } \
        do \
        { \
            int64_t so = spx_sext( (uint64_t)o, sizeof(T) * 8 ), sd = spx_sext( (uint64_t)old, sizeof(T) * 8 ); \
            switch (op) \
            { \
            case SPX_OP_SMAX: nv = sd > so ? old : o; break; \
            case SPX_OP_SMIN: nv = sd < so ? old : o; break; \
            case SPX_OP_UMAX: nv = old > o ? old : o; break; \
            default:          nv = old < o ? old : o; break; \
            } \
        } while (!__atomic_compare_exchange_n( a, &old, nv, 0, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED )); \
        return (uint64_t)old; \
    }
    switch (n)
    {
    case 1: SPX_RMW_CASE(uint8_t)
    case 2: SPX_RMW_CASE(uint16_t)
    case 4: SPX_RMW_CASE(uint32_t)
    default: SPX_RMW_CASE(uint64_t)
    }
#undef SPX_RMW_CASE
}

static uint64_t spx_cas_n( uint8_t *p, unsigned n, uint64_t expected, uint64_t desired )
{
    switch (n)
    {
    case 1: { uint8_t e = (uint8_t)expected; __atomic_compare_exchange_n( (uint8_t *)p, &e, (uint8_t)desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST ); return e; }
    case 2: { uint16_t e = (uint16_t)expected; __atomic_compare_exchange_n( (uint16_t *)p, &e, (uint16_t)desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST ); return e; }
    case 4: { uint32_t e = (uint32_t)expected; __atomic_compare_exchange_n( (uint32_t *)p, &e, (uint32_t)desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST ); return e; }
    default: { uint64_t e = expected; __atomic_compare_exchange_n( (uint64_t *)p, &e, desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST ); return e; }
    }
}

/* 16-byte compare-and-swap (CASP X): an exclusive pair loop, which every ARMv8 host has. */
static __uint128_t spx_cas16( uint8_t *p, __uint128_t expected, __uint128_t desired )
{
#if defined(__aarch64__) || defined(__arm64__)
    uint64_t lo, hi, elo = (uint64_t)expected, ehi = (uint64_t)(expected >> 64);
    uint64_t dlo = (uint64_t)desired, dhi = (uint64_t)(desired >> 64);
    uint32_t fail;
    __asm__ __volatile__(
        "1: ldaxp %[lo], %[hi], [%[p]]\n"
        "   cmp %[lo], %[elo]\n"
        "   ccmp %[hi], %[ehi], #0, eq\n"
        "   b.ne 2f\n"
        "   stlxp %w[fail], %[dlo], %[dhi], [%[p]]\n"
        "   cbnz %w[fail], 1b\n"
        "   b 3f\n"
        "2: stlxp %w[fail], %[lo], %[hi], [%[p]]\n"   /* write back what was read: clears the monitor, stores nothing new */
        "   cbnz %w[fail], 1b\n"
        "3:\n"
        : [lo] "=&r"(lo), [hi] "=&r"(hi), [fail] "=&r"(fail)
        : [p] "r"(p), [elo] "r"(elo), [ehi] "r"(ehi), [dlo] "r"(dlo), [dhi] "r"(dhi)
        : "cc", "memory" );
    return (__uint128_t)lo | ((__uint128_t)hi << 64);
#else
    __uint128_t old;
    spx_copy( (uint8_t *)&old, p, 16 );
    if (old == expected) spx_copy( p, (const uint8_t *)&desired, 16 );
    return old;
#endif
}

static inline void spx_barrier(void)
{
    __atomic_thread_fence( __ATOMIC_SEQ_CST );
}

/* Load a GPR result of `esize` bytes with the instruction's extension rules. */
static inline uint64_t spx_extend_load( const spx_insn *d, uint64_t raw )
{
    if (d->sext)
    {
        int64_t s = spx_sext( raw, d->esize * 8 );
        return d->dst64 ? (uint64_t)s : (uint64_t)(uint32_t)s;
    }
    return raw;  /* zero-extended (W destinations: esize <= 4 leaves the upper half zero) */
}

/* -------------------------------------------------------------- execution ---------------------------------------- */

/* Perform the decoded access at `mem` (the host pointer for the guest address `addr`) and update the registers (loaded
 * values, base writeback). The PC is NOT advanced: the caller adds 4 once it decided to resume. Returns 1 on success,
 * 0 when the access cannot be performed here (SIMD state missing, misaligned atomic, unsupported kind): nothing was then
 * written to memory or to the registers. */
static int spx_execute( const spx_insn *d, spx_regs *r, uint64_t addr, uint8_t *mem, unsigned zva_bytes )
{
    unsigned i;

    if (d->simd && !r->v) return 0;
    switch (d->kind)
    {
    case SPX_STORE:
        if (d->rel) spx_barrier();
        if (d->simd && (d->single))
        {
            __uint128_t reg = r->v[d->rt];
            spx_st_e( mem, d->esize, (reg >> (d->lane * d->esize * 8)) & spx_mask128( d->esize ) );
        }
        else if (d->simd && d->vbytes)   /* ST1 multiple */
        {
            for (i = 0; i < d->nregs; i++)
                spx_st_e( mem + i * d->vbytes, d->vbytes, r->v[(d->rt + i) & 31] );
        }
        else if (d->simd)
        {
            spx_st_e( mem, d->esize, r->v[d->rt] & spx_mask128( d->esize ) );
            if (d->nregs == 2) spx_st_e( mem + d->esize, d->esize, r->v[d->rt2] & spx_mask128( d->esize ) );
        }
        else
        {
            spx_st_n( mem, d->esize, spx_xget( r, d->rt ) );
            if (d->nregs == 2) spx_st_n( mem + d->esize, d->esize, spx_xget( r, d->rt2 ) );
        }
        if (d->rel) spx_barrier();
        break;

    case SPX_LOAD:
        if (d->simd && d->single)
        {
            __uint128_t reg = r->v[d->rt], m = spx_mask128( d->esize ) << (d->lane * d->esize * 8);
            __uint128_t val = spx_ld_e( mem, d->esize ) << (d->lane * d->esize * 8);
            /* LD1 (single structure) leaves every other bit of the register
             * unchanged, including the upper half when Q=0. */
            reg = (reg & ~m) | (val & m);
            r->v[d->rt] = reg;
        }
        else if (d->simd && d->repl)
        {
            __uint128_t e = spx_ld_e( mem, d->esize ), reg = 0;
            for (i = 0; i < d->vbytes / d->esize; i++) reg |= e << (i * d->esize * 8);
            r->v[d->rt] = reg;
        }
        else if (d->simd && d->vbytes)   /* LD1 multiple */
        {
            __uint128_t vals[4];
            for (i = 0; i < d->nregs; i++) vals[i] = spx_ld_e( mem + i * d->vbytes, d->vbytes );
            for (i = 0; i < d->nregs; i++) r->v[(d->rt + i) & 31] = vals[i];
        }
        else if (d->simd)
        {
            __uint128_t a = spx_ld_e( mem, d->esize ), b = 0;
            if (d->nregs == 2) b = spx_ld_e( mem + d->esize, d->esize );
            r->v[d->rt] = a;
            if (d->nregs == 2) r->v[d->rt2] = b;
        }
        else
        {
            uint64_t a = spx_extend_load( d, spx_ld_n( mem, d->esize ) ), b = 0;
            if (d->nregs == 2) b = spx_extend_load( d, spx_ld_n( mem + d->esize, d->esize ) );
            if (d->acq) spx_barrier();
            spx_xset( r, d->rt, a );
            if (d->nregs == 2) spx_xset( r, d->rt2, b );
        }
        break;

    case SPX_RMW:
    {
        uint64_t old;
        if (addr & (d->esize - 1)) return 0;
        old = spx_rmw_n( mem, d->esize, d->op, spx_xget( r, d->rs ) );
        spx_xset( r, d->rt, old );   /* ST* aliases have Rt = XZR */
        break;
    }

    case SPX_CAS:
    {
        uint64_t mask = d->esize == 8 ? ~0ull : ((1ull << (d->esize * 8)) - 1), old;
        if (addr & (d->esize - 1)) return 0;
        old = spx_cas_n( mem, d->esize, spx_xget( r, d->rs ) & mask, spx_xget( r, d->rt ) & mask );
        spx_xset( r, d->rs, old );
        break;
    }

    case SPX_CASP:
    {
        if (addr & (2 * d->esize - 1)) return 0;
        if (d->esize == 4)
        {
            uint64_t exp = (uint32_t)spx_xget( r, d->rs ) | ((uint64_t)(uint32_t)spx_xget( r, d->rs + 1 ) << 32);
            uint64_t des = (uint32_t)spx_xget( r, d->rt ) | ((uint64_t)(uint32_t)spx_xget( r, d->rt + 1 ) << 32);
            uint64_t old = spx_cas_n( mem, 8, exp, des );
            spx_xset( r, d->rs, (uint32_t)old );
            spx_xset( r, d->rs + 1, old >> 32 );
        }
        else
        {
            __uint128_t exp = (__uint128_t)spx_xget( r, d->rs ) | ((__uint128_t)spx_xget( r, d->rs + 1 ) << 64);
            __uint128_t des = (__uint128_t)spx_xget( r, d->rt ) | ((__uint128_t)spx_xget( r, d->rt + 1 ) << 64);
            __uint128_t old = spx_cas16( mem, exp, des );
            spx_xset( r, d->rs, (uint64_t)old );
            spx_xset( r, d->rs + 1, (uint64_t)(old >> 64) );
        }
        break;
    }

    case SPX_ZVA:
        for (i = 0; i < zva_bytes; i += 8) spx_st_n( mem + i, 8, 0 );
        return 1;   /* no writeback */

    default:
        return 0;
    }

    if (d->wb)
    {
        uint64_t base = spx_base( r, d->rn );
        if (d->postreg) base += spx_xget( r, d->rm );
        else base += (uint64_t)d->imm;
        spx_set_base( r, d->rn, base );
    }
    return 1;
}

/* Short name of the decoded class, for logs. */
static inline const char *spx_kind_name( const spx_insn *d )
{
    static const char *names[] = { "none", "load", "store", "rmw", "cas", "casp", "zva", "exclusive" };
    return d->kind < sizeof(names) / sizeof(names[0]) ? names[d->kind] : "?";
}

#endif /* IOS_SUBPAGE_EMU_H */
