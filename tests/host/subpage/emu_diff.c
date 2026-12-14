/* ml2331: differential test of build/ntdll-unix/ios_subpage_emu.h against the CPU itself.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * Every instruction of the corpus (assembled by the compiler from text that tests/host/check-subpage-fix.py generates) is
 * run twice with the same registers and the same memory:
 *   1. natively, on a writable view of a shared memory window: the reference result;
 *   2. against the same window protected the way a refused 16 KB host page is (PROT_READ for writers, PROT_NONE for
 *      readers): the instruction faults, the SIGSEGV/SIGBUS handler decodes it with spx_decode(), checks that the fault
 *      address lies inside [EA, EA+len), performs it with spx_execute() through a writable alias of the window (a second
 *      mapping of the same memory) and resumes at pc+4.
 * Registers (x0-x30, sp, v0-v31 but the holder below) and every byte of the window must then be identical. A third run
 * protects only the page AFTER the first byte (an access that straddles two host pages: FAR != EA) and must give the
 * same answer too.
 * Plain loads/stores are also placed on purpose: at a 16-byte aligned address, misaligned within one 16-byte window,
 * across a 16-byte boundary inside the page, and across the page boundary. The emulator reports its host accesses
 * (SPX_NOTE_HOST_ACCESS): an access whose bytes lie within one 16-byte window must be one host instruction (one per
 * register for LD1/ST1 multiple), never a bytewise copy, as FEAT_LSE2 makes it single-copy atomic on the hardware.
 * Exclusives are never emulated: their length and the load/store direction ios_subpage_sig.h derives from bit 22 are
 * checked against the mnemonic, and exclusive loads are run natively against an inaccessible window (the fault address
 * must lie in the decoded range) and a read-only one (no fault). Misaligned atomics must be declined by spx_execute()
 * with nothing written. Unsupported forms only check spx_decode()'s kind.
 *
 * Runs on any AArch64 host: Linux natively or under qemu-aarch64, and macOS (the window is then a real 16 KB page).
 * The register load/store stub keeps &cpu in the low lane of a "holder" V register that the instruction under test does
 * not use (v31 unless the instruction does; the stub's four holder instructions are patched per instruction), so no
 * general register, no TLS and no memory is borrowed. x18 (reserved on Darwin) is never used.
 */
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <fcntl.h>
#ifdef __APPLE__
#include <libkern/OSCacheControl.h>
#include <pthread.h>
#include <sys/ucontext.h>
#else
#include <sys/syscall.h>
#include <ucontext.h>
#include <asm/sigcontext.h>
#endif

/* The emulator's host accesses during one emulated run (one host instruction, or a bytewise copy). */
static volatile unsigned acc_single, acc_bytewise;
#define SPX_NOTE_HOST_ACCESS(bytes, single) ((void)(bytes), (single) ? (void)acc_single++ : (void)acc_bytewise++)

#include "ios_subpage_emu.h"

#ifdef __APPLE__
#define SYM(x) "_" #x
#else
#define SYM(x) #x
#endif

#include "corpus.inc"   /* CORPUS_ASM (instruction text), corpus_kind[] (expected spx_kind), CORPUS_N */

/* ---------------------------------------------------------------- CPU state + stub ------------------------------- */

struct cpu
{
    uint64_t saved[12];    /* 0: x19..x30 of the caller */
    uint64_t saved_d[8];   /* 96: d8..d15 of the caller */
    uint64_t host_sp;      /* 160 */
    uint64_t pad;          /* 168 */
    uint64_t x[31];        /* 176 */
    uint64_t sp;           /* 424 */
    __uint128_t v[32];     /* 432 .. 944 */
} __attribute__((aligned(16)));

_Static_assert(__builtin_offsetof(struct cpu, host_sp) == 160, "layout");
_Static_assert(__builtin_offsetof(struct cpu, x) == 176, "layout");
_Static_assert(__builtin_offsetof(struct cpu, sp) == 424, "layout");
_Static_assert(__builtin_offsetof(struct cpu, v) == 432, "layout");

/* x0 = &cpu. Saves the caller's callee-saved registers, loads the test state, runs the slot, stores the state back.
 * &cpu travels in the holder's low lane across the slot (stub_hold0..3 name v31 here; set_insn patches them). */
__asm__(
    ".text\n.p2align 4\n"
    ".globl " SYM(stub_begin) "\n" SYM(stub_begin) ":\n"
    "  stp x19, x20, [x0, #0]\n"
    "  stp x21, x22, [x0, #16]\n"
    "  stp x23, x24, [x0, #32]\n"
    "  stp x25, x26, [x0, #48]\n"
    "  stp x27, x28, [x0, #64]\n"
    "  stp x29, x30, [x0, #80]\n"
    "  stp d8, d9, [x0, #96]\n"
    "  stp d10, d11, [x0, #112]\n"
    "  stp d12, d13, [x0, #128]\n"
    "  stp d14, d15, [x0, #144]\n"
    "  mov x1, sp\n"
    "  str x1, [x0, #160]\n"
    "  ldr x1, [x0, #424]\n"
    "  mov sp, x1\n"
    "  ldp q0, q1, [x0, #432]\n"
    "  ldp q2, q3, [x0, #464]\n"
    "  ldp q4, q5, [x0, #496]\n"
    "  ldp q6, q7, [x0, #528]\n"
    "  ldp q8, q9, [x0, #560]\n"
    "  ldp q10, q11, [x0, #592]\n"
    "  ldp q12, q13, [x0, #624]\n"
    "  ldp q14, q15, [x0, #656]\n"
    "  ldp q16, q17, [x0, #688]\n"
    "  ldp q18, q19, [x0, #720]\n"
    "  ldp q20, q21, [x0, #752]\n"
    "  ldp q22, q23, [x0, #784]\n"
    "  ldp q24, q25, [x0, #816]\n"
    "  ldp q26, q27, [x0, #848]\n"
    "  ldp q28, q29, [x0, #880]\n"
    "  ldp q30, q31, [x0, #912]\n"
    ".globl " SYM(stub_hold0) "\n" SYM(stub_hold0) ":\n"
    "  fmov d31, x0\n"
    "  ldp x2, x3, [x0, #192]\n"
    "  ldp x4, x5, [x0, #208]\n"
    "  ldp x6, x7, [x0, #224]\n"
    "  ldp x8, x9, [x0, #240]\n"
    "  ldp x10, x11, [x0, #256]\n"
    "  ldp x12, x13, [x0, #272]\n"
    "  ldp x14, x15, [x0, #288]\n"
    "  ldp x16, x17, [x0, #304]\n"
    "  ldp x19, x20, [x0, #328]\n"
    "  ldp x21, x22, [x0, #344]\n"
    "  ldp x23, x24, [x0, #360]\n"
    "  ldp x25, x26, [x0, #376]\n"
    "  ldp x27, x28, [x0, #392]\n"
    "  ldp x29, x30, [x0, #408]\n"
    "  ldr x1, [x0, #184]\n"
    "  ldr x0, [x0, #176]\n"
    ".globl " SYM(stub_slot) "\n" SYM(stub_slot) ":\n"
    "  nop\n"
    ".globl " SYM(stub_hold1) "\n" SYM(stub_hold1) ":\n"
    "  mov v31.d[1], x0\n"
    ".globl " SYM(stub_hold2) "\n" SYM(stub_hold2) ":\n"
    "  fmov x0, d31\n"
    "  str x1, [x0, #184]\n"
    "  stp x2, x3, [x0, #192]\n"
    "  stp x4, x5, [x0, #208]\n"
    "  stp x6, x7, [x0, #224]\n"
    "  stp x8, x9, [x0, #240]\n"
    "  stp x10, x11, [x0, #256]\n"
    "  stp x12, x13, [x0, #272]\n"
    "  stp x14, x15, [x0, #288]\n"
    "  stp x16, x17, [x0, #304]\n"
    "  stp x19, x20, [x0, #328]\n"
    "  stp x21, x22, [x0, #344]\n"
    "  stp x23, x24, [x0, #360]\n"
    "  stp x25, x26, [x0, #376]\n"
    "  stp x27, x28, [x0, #392]\n"
    "  stp x29, x30, [x0, #408]\n"
    "  mov x1, sp\n"
    "  str x1, [x0, #424]\n"
    ".globl " SYM(stub_hold3) "\n" SYM(stub_hold3) ":\n"
    "  mov x1, v31.d[1]\n"
    "  str x1, [x0, #176]\n"
    "  stp q0, q1, [x0, #432]\n"
    "  stp q2, q3, [x0, #464]\n"
    "  stp q4, q5, [x0, #496]\n"
    "  stp q6, q7, [x0, #528]\n"
    "  stp q8, q9, [x0, #560]\n"
    "  stp q10, q11, [x0, #592]\n"
    "  stp q12, q13, [x0, #624]\n"
    "  stp q14, q15, [x0, #656]\n"
    "  stp q16, q17, [x0, #688]\n"
    "  stp q18, q19, [x0, #720]\n"
    "  stp q20, q21, [x0, #752]\n"
    "  stp q22, q23, [x0, #784]\n"
    "  stp q24, q25, [x0, #816]\n"
    "  stp q26, q27, [x0, #848]\n"
    "  stp q28, q29, [x0, #880]\n"
    "  stp q30, q31, [x0, #912]\n"
    "  ldr x1, [x0, #160]\n"
    "  mov sp, x1\n"
    "  ldp x19, x20, [x0, #0]\n"
    "  ldp x21, x22, [x0, #16]\n"
    "  ldp x23, x24, [x0, #32]\n"
    "  ldp x25, x26, [x0, #48]\n"
    "  ldp x27, x28, [x0, #64]\n"
    "  ldp x29, x30, [x0, #80]\n"
    "  ldp d8, d9, [x0, #96]\n"
    "  ldp d10, d11, [x0, #112]\n"
    "  ldp d12, d13, [x0, #128]\n"
    "  ldp d14, d15, [x0, #144]\n"
    "  ret\n"
    ".globl " SYM(stub_end) "\n" SYM(stub_end) ":\n"
    ".globl " SYM(corpus_begin) "\n.p2align 2\n" SYM(corpus_begin) ":\n"
    CORPUS_ASM
    ".globl " SYM(corpus_end) "\n" SYM(corpus_end) ":\n");

extern const uint32_t stub_begin[], stub_slot[], stub_end[], corpus_begin[], corpus_end[];
extern const uint32_t stub_hold0[], stub_hold1[], stub_hold2[], stub_hold3[];

/* ---------------------------------------------------------------- memory window ---------------------------------- */

#define HP      0x4000u          /* host page size the fix reasons about */
#define WIN     (4 * HP)         /* 64 KB window: pages 0..3; accesses land in page 1, may straddle into page 2 */

static uint8_t *view;            /* the "guest" view, protected per run */
static uint8_t *alias;           /* always writable second mapping of the same memory */
static uint32_t *code;           /* executable copy of the stub */
static size_t stub_words, slot_index, hold_index[4];
static unsigned zva_bytes;

static void (*run_stub)(struct cpu *);

/* Handler state: plain globals, the handler runs on the faulting (only) thread on its own stack. */
static volatile int mode;        /* 0 native: any fault is an error; 1 emulate; 2 observe (count, skip the instruction) */
static volatile int faults, native_faults, handler_errors;
static volatile uint64_t last_far, last_ea;

#ifdef __APPLE__
static void code_write_begin(void) { pthread_jit_write_protect_np(0); }
static void code_write_end(void) { pthread_jit_write_protect_np(1); sys_icache_invalidate(code, stub_words * 4); }
#else
static void code_write_begin(void) {}
static void code_write_end(void) { __builtin___clear_cache((char *)code, (char *)(code + stub_words)); }
#endif

static void map_window(void)
{
    int fd;
    uint8_t *raw;
#ifdef __APPLE__
    char name[64];
    snprintf(name, sizeof(name), "/spx-%d", (int)getpid());
    fd = shm_open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
    shm_unlink(name);
#else
    fd = (int)syscall(SYS_memfd_create, "spx", 0);
#endif
    if (fd < 0 || ftruncate(fd, WIN)) { perror("window"); exit(2); }
    /* 16 KB-aligned guest view: reserve, then map the shared object over an aligned spot. */
    raw = mmap(NULL, WIN + HP, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    view = (uint8_t *)(((uintptr_t)raw + HP - 1) & ~(uintptr_t)(HP - 1));
    if (mmap(view, WIN, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, 0) == MAP_FAILED) { perror("view"); exit(2); }
    alias = mmap(NULL, WIN, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (alias == MAP_FAILED) { perror("alias"); exit(2); }
}

static void map_code(void)
{
    stub_words = (size_t)(stub_end - stub_begin);
    slot_index = (size_t)(stub_slot - stub_begin);
    hold_index[0] = (size_t)(stub_hold0 - stub_begin);
    hold_index[1] = (size_t)(stub_hold1 - stub_begin);
    hold_index[2] = (size_t)(stub_hold2 - stub_begin);
    hold_index[3] = (size_t)(stub_hold3 - stub_begin);
#ifdef __APPLE__
    code = mmap(NULL, 0x4000, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS | MAP_JIT, -1, 0);
#else
    code = mmap(NULL, 0x4000, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
#endif
    if (code == MAP_FAILED) { perror("code"); exit(2); }
    code_write_begin();
    memcpy(code, stub_begin, stub_words * 4);
    code_write_end();
    run_stub = (void (*)(struct cpu *))code;
}

/* ------------------------------------------------------------------ handler -------------------------------------- */

static int handler_emulate(uint64_t *x, uint64_t *fp, uint64_t *lr, uint64_t *sp, uint64_t *pc, __uint128_t *v, uint64_t far)
{
    spx_regs r = { x, fp, lr, sp, pc, v };
    spx_insn d;
    uint32_t insn = *(const uint32_t *)(uintptr_t)*pc;
    uint64_t ea;
    uint32_t len;

    if (spx_decode(insn, &d) == SPX_NONE || d.kind == SPX_EXCL) return 0;
    ea = spx_address(&d, &r, zva_bytes);
    len = spx_length(&d, zva_bytes);
    /* The fault address may be reported aligned down (QEMU does, for unaligned and page-crossing accesses), even into
     * the accessible page before: the fix accepts [EA & ~63, EA + len) and so does this check. */
    if (far < (ea & ~(uint64_t)63) || far >= ea + len) return 0;
    if (ea < (uintptr_t)view || ea + len > (uintptr_t)view + WIN) return 0;
    last_ea = ea;
    acc_single = acc_bytewise = 0;
    if (!spx_execute(&d, &r, ea, alias + (ea - (uintptr_t)view), zva_bytes)) return 0;
    *pc += 4;
    return 1;
}

#ifdef __APPLE__
static void on_fault(int sig, siginfo_t *si, void *ucv)
{
    ucontext_t *uc = ucv;
    uint64_t far = (uint64_t)(uintptr_t)si->si_addr;
    uint64_t *pc = (uint64_t *)&uc->uc_mcontext->__ss.__pc;
    (void)sig;
    last_far = far;
    if (!mode) { native_faults++; *pc += 4; return; }
    faults++;
    if (mode == 2) { *pc += 4; return; }
    if (faults > 1 || !handler_emulate(uc->uc_mcontext->__ss.__x, (uint64_t *)&uc->uc_mcontext->__ss.__fp,
                                       (uint64_t *)&uc->uc_mcontext->__ss.__lr, (uint64_t *)&uc->uc_mcontext->__ss.__sp,
                                       pc, uc->uc_mcontext->__ns.__v, far))
    {
        handler_errors++;
        *pc += 4;   /* skip: the comparison then fails */
    }
}
#else
static __uint128_t *linux_vregs(ucontext_t *uc)
{
    struct _aarch64_ctx *h = (struct _aarch64_ctx *)uc->uc_mcontext.__reserved;
    while (h->magic)
    {
        if (h->magic == FPSIMD_MAGIC) return ((struct fpsimd_context *)h)->vregs;
        h = (struct _aarch64_ctx *)((char *)h + h->size);
    }
    return NULL;
}

static void on_fault(int sig, siginfo_t *si, void *ucv)
{
    ucontext_t *uc = ucv;
    uint64_t far = (uint64_t)(uintptr_t)si->si_addr;
    uint64_t *g = (uint64_t *)uc->uc_mcontext.regs;
    (void)sig;
    last_far = far;
    if (!mode) { native_faults++; uc->uc_mcontext.pc += 4; return; }
    faults++;
    if (mode == 2) { uc->uc_mcontext.pc += 4; return; }
    if (faults > 1 || !handler_emulate(g, &g[29], &g[30], (uint64_t *)&uc->uc_mcontext.sp,
                                       (uint64_t *)&uc->uc_mcontext.pc, linux_vregs(uc), far))
    {
        handler_errors++;
        uc->uc_mcontext.pc += 4;
    }
}
#endif

static void on_ill(int sig, siginfo_t *si, void *ucv)
{
    (void)sig; (void)si;
    native_faults += 1000;   /* marks the entry as not executable here */
#ifdef __APPLE__
    ((ucontext_t *)ucv)->uc_mcontext->__ss.__pc += 4;
#else
    ((ucontext_t *)ucv)->uc_mcontext.pc += 4;
#endif
}

/* ------------------------------------------------------------------ driver --------------------------------------- */

static uint64_t rng = 0x9e3779b97f4a7c15ull;
static uint64_t rnd(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; }

static uint8_t snapshot[WIN];
static unsigned holder = 31;     /* the V register that carries &cpu across the slot */

enum { DIR_READ = 1, DIR_WRITE = 2 };   /* corpus_dir[] */

/* Put the instruction in the slot, with `hold` as the holder register (patched into the four holder instructions). */
static void set_insn(uint32_t insn, unsigned hold)
{
    holder = hold;
    code_write_begin();
    code[slot_index] = insn;
    code[hold_index[0]] = (code[hold_index[0]] & ~31u) | hold;                   /* fmov d<h>, x0 */
    code[hold_index[1]] = (code[hold_index[1]] & ~31u) | hold;                   /* mov v<h>.d[1], x0 */
    code[hold_index[2]] = (code[hold_index[2]] & ~(31u << 5)) | (hold << 5);     /* fmov x0, d<h> */
    code[hold_index[3]] = (code[hold_index[3]] & ~(31u << 5)) | (hold << 5);     /* mov x1, v<h>.d[1] */
    code_write_end();
}

/* The highest V register the instruction leaves alone. */
static unsigned pick_holder(const spx_insn *d)
{
    uint32_t used = 0;
    unsigned h, i;
    if (d->simd)
    {
        if (d->nregs == 2 && !d->vbytes) used = (1u << d->rt) | (1u << d->rt2);   /* LDP/STP S/D/Q */
        else for (i = 0; i < d->nregs; i++) used |= 1u << ((d->rt + i) & 31);       /* LD1/ST1 lists wrap past v31 */
    }
    for (h = 31; used & (1u << h); h--) ;
    return h;
}

static uint64_t xval(const struct cpu *c, unsigned n) { return n == 31 ? 0 : c->x[n]; }   /* register 31 as XZR */

/* The inverse of an odd k modulo 2^64. */
static uint64_t inv_odd(uint64_t k)
{
    uint64_t x = k;
    for (int i = 0; i < 6; i++) x *= 2 - k * x;
    return x;
}

/* Register offset with Rm == Rn: the x with x + (extend(x) << s) == target (mod 2^64). 0 when there is none (no shift
 * and an odd target: the sum is then even). */
static int solve_same_index(unsigned ext, unsigned s, uint64_t target, uint64_t *x)
{
    uint64_t k = 1 + (1ull << s), hi;
    uint32_t lo;
    if (ext == 3 || ext == 7)   /* LSL, SXTX: x * k == target */
    {
        if (!s) { if (target & 1) return 0; *x = target >> 1; return 1; }
        *x = target * inv_odd(k);
        return 1;
    }
    /* UXTW, SXTW: x = hi + lo with hi a multiple of 2^32; x + (ext(lo) << s) = hi + lo * k (- 2^(32+s) for SXTW lo < 0) */
    if (!s) { if (target & 1) return 0; lo = (uint32_t)target >> 1; }
    else lo = (uint32_t)target * (uint32_t)inv_odd(k);
    hi = target - (uint64_t)lo * k;
    if (ext == 6 && (lo & 0x80000000u)) hi += 1ull << (32 + s);
    *x = hi + lo;
    return 1;
}

/* Put the base (and index) registers where the access lands on `target`. 0 when that is impossible (choose_off()
 * avoids it, see off_ok()). */
static int place(const spx_insn *d, struct cpu *c, uint64_t target)
{
    uint64_t base;
    if (d->kind == SPX_ZVA)
    {
        if (d->rn == 31) return 0;   /* DC ZVA, XZR: address 0 */
        c->x[d->rn] = target;
        return 1;
    }
    if (d->regoff && d->rm == d->rn && d->rn != 31)
    {
        uint64_t x;
        if (!solve_same_index(d->ext, d->shift, target, &x)) return 0;
        c->x[d->rn] = x;
        return 1;
    }
    if (d->regoff)
    {
        uint64_t e = rnd() & 0xff, m;
        if (d->rn == 31)   /* SP base: the index keeps SP 16-byte aligned */
        {
            unsigned s = d->shift < 4 ? d->shift : 4;
            e = ((target & 15) >> s) + ((rnd() & 15) << (4 - s));
        }
        else if ((d->ext == 6 || d->ext == 7) && (rnd() & 1)) e = (uint64_t)-(int64_t)e;   /* negative SXTW/SXTX index */
        if (d->rm == 31) e = 0;
        m = e;
        if (d->ext == 2 || d->ext == 6)   /* the upper 32 bits of Wm must be ignored */
        {
            e = d->ext == 2 ? (uint64_t)(uint32_t)m : (uint64_t)(int64_t)(int32_t)m;
            m = (m & 0xffffffffull) | (rnd() << 32);
        }
        if (d->rm != 31) c->x[d->rm] = m;
        base = target - (e << d->shift);
    }
    else if (d->post) base = target;
    else base = target - (uint64_t)d->imm;
    if (d->rn == 31)
    {
        if (base & 15) return 0;   /* SP must stay 16-byte aligned */
        c->sp = base;
    }
    else c->x[d->rn] = base;
    if (d->postreg && d->rm != 31 && d->rm != d->rn) c->x[d->rm] = (rnd() & 0x3f0);
    return 1;
}

/* May the access start at `off` into page 1? Alignment, a 16-byte aligned SP base, an even sum for Rm == Rn. */
static int off_ok(const spx_insn *d, uint64_t off, unsigned align)
{
    if (off & (align - 1)) return 0;
    if (d->rn == 31 && d->kind != SPX_ZVA)
    {
        if (d->regoff)
        {
            unsigned s = d->shift < 4 ? d->shift : 4;
            if (d->rm == 31 ? (off & 15) : (off & ((1u << s) - 1))) return 0;
        }
        else if ((off - (d->post ? 0 : (uint64_t)d->imm)) & 15) return 0;
    }
    if (d->regoff && d->rm == d->rn && d->rn != 31 && !d->shift && (off & 1)) return 0;
    return 1;
}

/* Placement variants of one instruction. Only the first applies to accesses that must be aligned (atomics, ordered). */
enum { V_RANDOM, V_STRADDLE, V_ALIGN16, V_IN16, V_CROSS16, V_COUNT };

/* The offset into page 1 for placement `variant`; 0 when the variant does not apply to the instruction. */
static int choose_off(const spx_insn *d, int variant, uint32_t len, unsigned align, uint64_t *off)
{
    uint64_t cand[64], k;
    unsigned nc = 0, r, lo, hi, pass;

    if (variant == V_RANDOM)
    {
        for (int t = 0; t < 256; t++)
        {
            uint64_t o = (64 + rnd() % (HP - 192)) & ~(uint64_t)(align - 1);
            if (off_ok(d, o, align)) { *off = o; return 1; }
        }
        return 0;
    }
    if (align > 1 || len < 2) return 0;
    if (variant == V_STRADDLE)   /* starts in page 1, ends in page 2 */
    {
        for (uint64_t o = HP - len + 1; o < HP; o++)
            if (nc < 64 && off_ok(d, o, 1)) cand[nc++] = o;
    }
    else
    {
        k = 16 * (4 + rnd() % (HP / 16 - 12));   /* a 16-byte window well inside page 1 */
        if (variant == V_ALIGN16) lo = hi = 0;
        else if (variant == V_IN16) { if (len >= 16) return 0; lo = 1; hi = 16 - len; }
        else { lo = len > 16 ? 1 : 17 - len; hi = 15; }
        /* within a window: misaligned to the element size if possible */
        for (pass = (variant == V_IN16 ? 0 : 1); pass < 2 && !nc; pass++)
            for (r = lo; r <= hi; r++)
                if (off_ok(d, k + r, 1) && (pass || r % d->esize)) cand[nc++] = k + r;
    }
    if (!nc) return 0;
    *off = cand[rnd() % nc];
    return 1;
}

/* The emulator's host accesses for a plain load/store at `ea`: an access within one 16-byte window is one host
 * instruction (one per register for LD1/ST1 multiple), never a bytewise copy; nor is any element that lies within a
 * 16-byte window copied bytewise. */
static int accesses_ok(const spx_insn *d, uint64_t ea)
{
    int multi = d->simd && d->vbytes && !d->single && !d->repl;
    unsigned esz = multi ? d->vbytes : d->esize, i;
    if ((ea & 15) + d->len <= 16) return acc_bytewise == 0 && acc_single == (multi ? d->nregs : 1u);
    for (i = 0; i < d->nregs; i++)
        if (((ea + i * esz) & 15) + esz > 16) return 1;   /* an element crosses a 16-byte boundary: no claim */
    return acc_bytewise == 0;
}

static int compare(const struct cpu *a, const struct cpu *b, const char *what, size_t idx, uint32_t insn)
{
    int bad = 0;
    for (int i = 0; i < 31; i++)
        if (i != 18 && a->x[i] != b->x[i]) { printf("  x%d %016llx != %016llx\n", i, (unsigned long long)a->x[i], (unsigned long long)b->x[i]); bad = 1; }
    if (a->sp != b->sp) { printf("  sp %llx != %llx\n", (unsigned long long)a->sp, (unsigned long long)b->sp); bad = 1; }
    for (int i = 0; i < 32; i++)
        if (i != (int)holder && a->v[i] != b->v[i])
        {
            printf("  v%d %016llx%016llx != %016llx%016llx\n", i, (unsigned long long)(a->v[i] >> 64), (unsigned long long)a->v[i],
                   (unsigned long long)(b->v[i] >> 64), (unsigned long long)b->v[i]);
            bad = 1;
        }
    if (bad) printf("FAIL %s #%zu insn=%08x registers differ\n", what, idx, insn);
    return !bad;
}

static void random_state(struct cpu *c)
{
    for (int j = 0; j < 31; j++) c->x[j] = rnd();
    for (int j = 0; j < 32; j++) c->v[j] = ((__uint128_t)rnd() << 64) | rnd();
    c->x[18] = 0;
    c->sp = ((uintptr_t)view - 0x100) & ~(uint64_t)15;   /* any aligned value; never dereferenced unless rn == 31 */
}

/* An exclusive is never emulated (ios_subpage_sig.h relaxes the page instead). Its length, the direction
 * ios_subpage_sig.h takes from bit 22 (L = 1: load) and spx_writes() must match the mnemonic; an exclusive load must
 * fault inside the decoded range [EA & ~63, EA + len) on an inaccessible window and must not fault on a read-only one.
 * Returns failures. */
static int check_exclusive(size_t i, uint32_t insn, const spx_insn *d, size_t *runs)
{
    static struct cpu in, o;
    uint64_t off, target, ea, pc = 0;
    int bad = 0, need_write = !((insn >> 22) & 1);
    spx_regs r;

    if (corpus_len[i] && d->len != corpus_len[i])
    {
        printf("FAIL exclusive #%zu insn=%08x length %u, expected %u (%s)\n", i, insn, d->len, corpus_len[i], corpus_text[i]);
        bad++;
    }
    if (corpus_dir[i] && need_write != (corpus_dir[i] == DIR_WRITE))
    {
        printf("FAIL exclusive #%zu insn=%08x bit 22 says %s (%s)\n", i, insn, need_write ? "store" : "load", corpus_text[i]);
        bad++;
    }
    if (corpus_dir[i] && !spx_writes(d) != (corpus_dir[i] == DIR_READ))
    {
        printf("FAIL exclusive #%zu insn=%08x spx_writes() says %s (%s)\n", i, insn, spx_writes(d) ? "store" : "load",
               corpus_text[i]);
        bad++;
    }
    if (corpus_dir[i] != DIR_READ) return bad;   /* a store-exclusive without a monitor need not access memory at all */

    off = (64 + rnd() % (HP - 192)) & ~(uint64_t)15;
    target = (uintptr_t)view + HP + off;
    random_state(&in);
    if (d->rn == 31) in.sp = target; else in.x[d->rn] = target;
    r = (spx_regs){ in.x, &in.x[29], &in.x[30], &in.sp, &pc, in.v };
    ea = spx_address(d, &r, zva_bytes);
    if (ea != target)
    {
        printf("FAIL exclusive #%zu insn=%08x decoded address %llx, expected %llx (%s)\n", i, insn, (unsigned long long)ea,
               (unsigned long long)target, corpus_text[i]);
        return bad + 1;
    }
    set_insn(insn, 31);
    for (int p = 0; p < 2; p++)
    {
        o = in; mode = 2; faults = 0; last_far = 0;
        mprotect(view + HP, 2 * HP, p ? PROT_READ : PROT_NONE);
        run_stub(&o);
        mprotect(view, WIN, PROT_READ | PROT_WRITE);
        mode = 0;
        if (p == 0 && (faults != 1 || last_far < (ea & ~(uint64_t)63) || last_far >= ea + d->len))
        {
            printf("FAIL exclusive #%zu insn=%08x on an inaccessible window: faults=%d far=%llx ea=%llx len=%u (%s)\n", i, insn,
                   faults, (unsigned long long)last_far, (unsigned long long)ea, d->len, corpus_text[i]);
            bad++;
        }
        if (p == 1 && faults)
        {
            printf("FAIL exclusive #%zu insn=%08x faulted on a read-only window (%s)\n", i, insn, corpus_text[i]);
            bad++;
        }
        (*runs)++;
    }
    return bad;
}

/* A misaligned atomic (LD<op>/ST<op>/SWP, CAS, CASP) must be declined by spx_execute() with nothing written, even
 * within a 16-byte window (see ios_subpage_emu.h). Returns failures. */
static int check_declined(size_t i, uint32_t insn, const spx_insn *d, size_t *runs)
{
    static struct cpu c, before;
    unsigned unit = d->kind == SPX_CASP ? 2u * d->esize : d->esize, r;
    uint64_t off, pc = 0;
    spx_regs regs;

    if (unit < 2) return 0;
    do r = 1 + (unsigned)(rnd() % 15); while (!(r % unit));
    off = 16 * (4 + rnd() % (HP / 16 - 12)) + r;
    random_state(&c);
    before = c;
    for (size_t k = 0; k < WIN; k += 8) { uint64_t v = rnd(); memcpy(alias + k, &v, 8); }
    memcpy(snapshot, alias, WIN);
    regs = (spx_regs){ c.x, &c.x[29], &c.x[30], &c.sp, &pc, c.v };
    (*runs)++;
    if (spx_execute(d, &regs, (uintptr_t)view + HP + off, alias + HP + off, zva_bytes) || memcmp(&before, &c, sizeof(c)) ||
        memcmp(snapshot, alias, WIN) || pc)
    {
        printf("FAIL declined #%zu insn=%08x a misaligned atomic at +%llx was performed or changed state (%s)\n", i, insn,
               (unsigned long long)(HP + off), corpus_text[i]);
        return 1;
    }
    return 0;
}

int main(void)
{
    static const char *const variant_name[V_COUNT] = { "random", "across the page", "16-byte aligned",
                                                       "misaligned within 16 bytes", "across 16 bytes" };
    struct sigaction sa;
    stack_t ss;
    size_t n = (size_t)(corpus_end - corpus_begin), executed = 0, classified = 0, skipped = 0, failures = 0;
    size_t by_variant[V_COUNT] = { 0 }, excl_checked = 0, excl_runs = 0, declined = 0;
    uint64_t dczid;

    int trace = getenv("EMU_DIFF_TRACE") != NULL;
    /* QEMU user-mode (8.2) bugs, not emulator bugs: it adds the RCPC2 imm9
     * (STLUR/LDAPUR) unsigned, and its DC ZVA helper crashes QEMU itself on a
     * read-only page.  Under EMU_DIFF_QEMU=1 those runs are skipped and
     * counted; run on real AArch64 hardware for full coverage. */
    int qemu = getenv("EMU_DIFF_QEMU") != NULL;
    size_t qemu_skipped = 0;

    setvbuf(stdout, NULL, _IOLBF, 0);
    if (n != CORPUS_N) { printf("FAIL corpus has %zu words, expected %d\n", n, CORPUS_N); return 1; }
    __asm__ volatile("mrs %0, dczid_el0" : "=r"(dczid));
    zva_bytes = 4u << (dczid & 15);

    ss.ss_sp = malloc(1 << 16); ss.ss_size = 1 << 16; ss.ss_flags = 0;
    sigaltstack(&ss, NULL);
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_fault;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    sa.sa_sigaction = on_ill;
    sigaction(SIGILL, &sa, NULL);

    map_window();
    map_code();

    /* DC ZVA's Xt is a general register: 31 is XZR (address 0), not SP. */
    {
        static struct cpu c;
        uint64_t pc = 0;
        spx_regs r = { c.x, &c.x[29], &c.x[30], &c.sp, &pc, c.v };
        spx_insn d;
        c.sp = 0x7fff0000ull;
        if (spx_decode(0xd50b743f, &d) != SPX_ZVA || spx_address(&d, &r, zva_bytes) != 0)
        {
            printf("FAIL dc zva, xzr: address %llx, expected 0\n", (unsigned long long)spx_address(&d, &r, zva_bytes));
            failures++;
        }
    }

    for (size_t i = 0; i < n; i++)
    {
        uint32_t insn = corpus_begin[i];
        spx_insn d;
        int kind = spx_decode(insn, &d);

        if (kind != corpus_kind[i])
        {
            printf("FAIL decode #%zu insn=%08x kind %d, expected %d (%s)\n", i, insn, kind, corpus_kind[i], corpus_text[i]);
            failures++;
            continue;
        }
        if (kind == SPX_NONE) { classified++; continue; }
        if (kind == SPX_EXCL) { failures += check_exclusive(i, insn, &d, &excl_runs); excl_checked++; continue; }
        if (kind == SPX_RMW || kind == SPX_CAS || kind == SPX_CASP) failures += check_declined(i, insn, &d, &declined);
        if (qemu && (kind == SPX_ZVA || ((insn & 0x3F200C00) == 0x19000000 && (insn & (1u << 20)))))
        {
            qemu_skipped++;
            continue;
        }

        for (int variant = 0; variant < V_COUNT; variant++)
        {
            static struct cpu in, a, b;
            uint64_t target, off, toff;
            uint32_t len = spx_length(&d, zva_bytes);
            unsigned align = 1;

            if (d.kind == SPX_RMW || d.kind == SPX_CAS || d.acq || d.rel) align = d.esize;
            if (d.kind == SPX_CASP) align = 2 * d.esize;
            if (d.kind == SPX_ZVA) align = zva_bytes;
            if (!choose_off(&d, variant, len, align, &off))
            {
                if (variant == V_RANDOM) skipped++;
                continue;
            }
            target = (uintptr_t)view + HP + off;
            toff = target - (uintptr_t)view;

            random_state(&in);
            if (!place(&d, &in, target)) { skipped++; continue; }
            for (size_t k = 0; k < WIN; k += 8) { uint64_t r = rnd(); memcpy(alias + k, &r, 8); }
            /* make half of the CAS/CASP compare equal (register 31 is XZR: compares with zero) */
            if (d.kind == SPX_CAS && (rnd() & 1)) { uint64_t e = xval(&in, d.rs); memcpy(alias + toff, &e, d.esize); }
            if (d.kind == SPX_CASP && (rnd() & 1))
            {
                uint64_t e0 = xval(&in, d.rs), e1 = xval(&in, d.rs + 1);
                memcpy(alias + toff, &e0, d.esize);
                memcpy(alias + toff + d.esize, &e1, d.esize);
            }
            memcpy(snapshot, alias, WIN);
            set_insn(insn, pick_holder(&d));

            /* 1. native, writable */
            a = in; mode = 0; native_faults = 0;
            mprotect(view, WIN, PROT_READ | PROT_WRITE);
            run_stub(&a);
            if (native_faults)
            {
                if (native_faults >= 1000) { skipped++; break; }   /* not implemented by this CPU/emulator */
                printf("FAIL native #%zu insn=%08x faulted at %llx (decoder placed it wrong?) %s\n", i, insn,
                       (unsigned long long)last_far, corpus_text[i]);
                failures++;
                break;
            }
            uint8_t ref[WIN];
            memcpy(ref, alias, WIN);

            /* 2. refused host page(s): fault, emulate */
            for (int prot_case = 0; prot_case < (variant == V_STRADDLE ? 2 : 1); prot_case++)
            {
                int pr = spx_writes(&d) ? PROT_READ : PROT_NONE;
                if (trace) fprintf(stderr, "#%zu %s p%d +%llx %s\n", i, variant_name[variant], prot_case,
                                   (unsigned long long)toff, corpus_text[i]);
                memcpy(alias, snapshot, WIN);
                b = in; mode = 1; faults = 0; handler_errors = 0;
                if (prot_case == 0) mprotect(view + HP, 2 * HP, pr);
                else mprotect(view + 2 * HP, HP, pr);              /* only the second page: FAR != EA */
                run_stub(&b);
                mprotect(view, WIN, PROT_READ | PROT_WRITE);
                mode = 0;
                if (faults != 1 || handler_errors)
                {
                    printf("FAIL emulate #%zu insn=%08x faults=%d errors=%d far=%llx target=%llx (%s)\n", i, insn, faults,
                           handler_errors, (unsigned long long)last_far, (unsigned long long)target, corpus_text[i]);
                    failures++;
                    continue;
                }
                if (!compare(&a, &b, "emulate", i, insn)) { printf("     (%s, %s)\n", corpus_text[i], variant_name[variant]); failures++; }
                if (memcmp(ref, alias, WIN))
                {
                    size_t k = 0;
                    while (ref[k] == alias[k]) k++;
                    printf("FAIL memory #%zu insn=%08x first difference at +%zx (%s, %s)\n", i, insn, k, corpus_text[i],
                           variant_name[variant]);
                    failures++;
                }
                if ((d.kind == SPX_LOAD || d.kind == SPX_STORE) && !accesses_ok(&d, last_ea))
                {
                    printf("FAIL access #%zu insn=%08x at +%llx, %u bytes: %u host instruction(s), %u bytewise copies (%s)\n", i,
                           insn, (unsigned long long)(last_ea - (uintptr_t)view), d.len, acc_single, acc_bytewise, corpus_text[i]);
                    failures++;
                }
                executed++;
                by_variant[variant]++;
            }
        }
    }
    printf("emu-diff: runs by placement:");
    for (int v = 0; v < V_COUNT; v++) printf(" %s %zu%s", variant_name[v], by_variant[v], v + 1 < V_COUNT ? "," : "\n");
    printf("emu-diff: %zu corpus words, %zu emulated runs compared, %zu exclusives checked (%zu native runs), %zu misaligned atomics "
           "declined, %zu classification-only, %zu skipped, %zu skipped for QEMU, %zu failures\n",
           n, executed, excl_checked, excl_runs, declined, classified, skipped, qemu_skipped, failures);
    return failures ? 1 : 0;
}
