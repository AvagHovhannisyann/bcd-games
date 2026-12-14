/* SPDX-License-Identifier: GPL-3.0-only
 *
 * The ml2331 fault-path glue (build/ntdll-unix/ios_subpage_virt.h + ios_subpage_sig.h) against a simulated host:
 * glue_stubs.h stands in for Wine and Mach, with REAL page protection on a 64 KB memfd buffer (four 16 KB host pages)
 * and a real second mapping for mach_vm_remap. Each case sets the sixteen 4 KB vprot bytes and the host protection,
 * hands one faulting instruction to ios_subpage_signal (bus/segv) or ios_subpage_mach (Mach), and checks the verdict,
 * the memory, the registers, the host protection afterwards and the exception record the guest would get.
 * Runs on AArch64 (natively or under qemu-aarch64). Prints "ok - ..." / "FAIL - ..." and ends with PASS or FAILED.
 */
#include "glue_stubs.h"

uint8_t *sim_mem;
int sim_fd;
int sim_host_cur[SIM_HOST], sim_host_max[SIM_HOST];
int sim_protects, sim_remaps, sim_neon_sets, sim_remap_refuse;

/* A test hook on virtual_mutex's trylock: runs once, right after the next successful trylock (the relax's), to play a
 * NtProtectVirtualMemory that lands between the judgement of a fault and its relax. */
static void (*sim_trylock_hook)( void );
static int sim_trylock( pthread_mutex_t *mx )
{
    int ret = pthread_mutex_trylock( mx );
    if (!ret && sim_trylock_hook) { void (*h)( void ) = sim_trylock_hook; sim_trylock_hook = NULL; h(); }
    return ret;
}
#define pthread_mutex_trylock sim_trylock

#include "ios_subpage_virt.h"
#include "ios_subpage_sig.h"

static int failures, checks;
#define CHECK( cond, ... ) do { checks++; if (cond) { printf( "ok - " __VA_ARGS__ ); printf( "\n" ); } \
                                else { failures++; printf( "FAIL - " __VA_ARGS__ ); printf( "  [%s:%d]\n", __FILE__, __LINE__ ); } } while (0)

#define C_RW  (VPROT_COMMITTED | VPROT_READ | VPROT_WRITE)
#define C_R   (VPROT_COMMITTED | VPROT_READ)
#define C_RX  (VPROT_COMMITTED | VPROT_READ | VPROT_EXEC)
#define C_NA  (VPROT_COMMITTED)
#define HR    VM_PROT_READ
#define HRW   (VM_PROT_READ | VM_PROT_WRITE)

static uint32_t *code;   /* one page of "host code": the faulting instruction is code[0] */
static struct __darwin_mcontext64 mc;
static sim_ucontext_t uc = { &mc };
static EXCEPTION_RECORD rec;

static void sim_init( void )
{
    uint8_t *r;
    size_t top, i;

    sim_fd = memfd_create( "subpage-sim", 0 );
    if (sim_fd < 0 || ftruncate( sim_fd, SIM_SIZE )) { perror( "memfd" ); exit( 2 ); }
    r = mmap( NULL, SIM_SIZE + 0x4000, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0 );
    sim_mem = (uint8_t *)(((uintptr_t)r + 0x3fff) & ~(uintptr_t)0x3fff);
    if (mmap( sim_mem, SIM_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, sim_fd, 0 ) != sim_mem) { perror( "mmap" ); exit( 2 ); }
    top = ((uintptr_t)sim_mem + SIM_SIZE) >> 32;
    pages_vprot_size = top + 1;
    pages_vprot = calloc( pages_vprot_size, sizeof(*pages_vprot) );
    for (i = (uintptr_t)sim_mem >> 32; i <= top; i++) pages_vprot[i] = calloc( 1u << 20, 1 );
    for (i = 0; i < SIM_HOST; i++) sim_host_max[i] = HRW;
    code = mmap( NULL, 0x4000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0 );
    host_page_size = 0x4000; host_page_mask = 0x3fff;
    mach_timebase_info( &ios_subpage_tb );
    ios_subpage_diag_on = 1;
}

/* Sixteen 4 KB bytes, then Wine's union composition; `host` overrides (>= 0) a host page afterwards. */
static void setup( const BYTE v[16], const int host[SIM_HOST] )
{
    int i;
    for (i = 0; i < SIM_HOST; i++) mprotect( sim_mem + i * 0x4000, 0x4000, PROT_READ | PROT_WRITE );
    memset( sim_mem, 0xEE, SIM_SIZE );
    for (i = 0; i < 16; i++) *sim_vprot_ptr( (uintptr_t)sim_mem + i * 0x1000 ) = v[i];
    mprotect_range( sim_mem, SIM_SIZE, 0, 0 );
    for (i = 0; i < SIM_HOST; i++) if (host && host[i] >= 0) sim_set_host( i, host[i] );
}

static void prep( uint32_t insn, uintptr_t x0, uint64_t x1, int write, uintptr_t far )
{
    memset( &mc, 0, sizeof(mc) );
    code[0] = insn;
    mc.__ss.__pc = (uintptr_t)code;
    mc.__ss.__sp = 0x7000;
    mc.__ss.__x[0] = x0;
    mc.__ss.__x[1] = x1;
    mc.__ss.__x[3] = 0x3333;
    memset( &rec, 0, sizeof(rec) );
    rec.ExceptionCode = STATUS_ACCESS_VIOLATION;
    rec.NumberParameters = 2;
    rec.ExceptionInformation[0] = write ? EXCEPTION_WRITE_FAULT : EXCEPTION_READ_FAULT;
    rec.ExceptionInformation[1] = far;
}

static int sig( void ) { return ios_subpage_signal( &uc, &rec, "bus" ); }
/* read guest memory through the memfd: works whatever the host protection of the page is */
static uint64_t rd64( uintptr_t a ) { uint64_t v = 0; if (pread( sim_fd, &v, 8, a - (uintptr_t)sim_mem ) != 8) v = ~0ull; return v; }
static struct spf_slot *slot_of( uintptr_t a ) { return spf_slot_get( &ios_subpage_table, a & ~(uintptr_t)0x3fff ); }

/* another thread holds virtual_mutex until told to let go */
static int holder_has, holder_release;
static void *holder( void *arg )
{
    (void)arg;
    pthread_mutex_lock( &virtual_mutex );
    __atomic_store_n( &holder_has, 1, __ATOMIC_RELEASE );
    while (!__atomic_load_n( &holder_release, __ATOMIC_ACQUIRE )) usleep( 100 );
    pthread_mutex_unlock( &virtual_mutex );
    return NULL;
}
static void protect_sibling_now( void )   /* NtProtectVirtualMemory(PAGE_READONLY) on 4 KB page 5 */
{
    set_page_vprot_bits( sim_mem + 0x5000, 0x1000, 0, VPROT_WRITE );
}

int main( void )
{
    /* host page 0: [RW, R, RW, RW]; host page 1: all RW; host page 2: [RW, RW, RW|GUARD, RW]; host page 3: all RW */
    static const BYTE base[16] = { C_RW, C_R, C_RW, C_RW,  C_RW, C_RW, C_RW, C_RW,
                                   C_RW, C_RW, C_RW | VPROT_GUARD, C_RW,  C_RW, C_RW, C_RW, C_RW };
    const int narrow0[SIM_HOST] = { HR, HR, -1, -1 };   /* host pages 0 and 1 made read-only behind Wine's back */
    uintptr_t m;
    uint64_t pc0;
    int r, i, prot_before;
    unsigned long long g0;

    setvbuf( stdout, NULL, _IOLBF, 0 );
    sim_init();
    m = (uintptr_t)sim_mem;
    pc0 = (uintptr_t)code;

    /* 1. fix off: a false fault is left alone, reported, and nothing changes (the record included: build 1009's) */
    ios_subpage_fix_on = 0;
    setup( base, narrow0 );
    prot_before = sim_protects;
    g0 = slot_of( m )->raised;
    prep( 0xF9000001 /* str x1,[x0] */, m + 0x10, 0x1122334455667788ull, 0, m + 0x10 );
    r = sig();
    CHECK( r == IOS_SPF_DECLINE, "fix off: false fault declined" );
    CHECK( rd64( m + 0x10 ) == 0xEEEEEEEEEEEEEEEEull && mc.__ss.__pc == pc0, "fix off: memory and pc untouched" );
    CHECK( sim_protects == prot_before && sim_host_cur[0] == HR, "fix off: host protection untouched" );
    CHECK( rec.ExceptionCode == STATUS_ACCESS_VIOLATION && rec.ExceptionInformation[0] == EXCEPTION_READ_FAULT &&
           rec.ExceptionInformation[1] == m + 0x10, "fix off: the record is not changed (the bus path's READ stays)" );
    CHECK( slot_of( m )->raised == g0 + 1 && slot_of( m )->raised_false >= 1, "fix off: counted as raised, and as false" );
    prep( 0xF9000001, m + 0x1000 - 4, 7, 0, m + 0x1000 - 4 );
    CHECK( sig() == IOS_SPF_DECLINE && rec.ExceptionInformation[0] == EXCEPTION_READ_FAULT &&
           rec.ExceptionInformation[1] == m + 0x1000 - 4, "fix off: a straddle's record is not changed either" );

    ios_subpage_fix_on = 1;

    /* 2. a stricter sibling (sub-page 1 read-only): the store is emulated, the host page stays read-only */
    setup( base, narrow0 );
    i = sim_remaps;
    prep( 0xF9000001, m + 0x10, 0x1122334455667788ull, 1, m + 0x10 );
    r = sig();
    CHECK( r == IOS_SPF_EMULATED, "intersect: write beside a read-only 4 KB page is emulated" );
    CHECK( rd64( m + 0x10 ) == 0x1122334455667788ull, "intersect: the store landed (through the second mapping)" );
    CHECK( mc.__ss.__pc == pc0 + 4, "intersect: pc advanced past the store" );
    CHECK( sim_host_cur[0] == HR && sim_remaps == i + 1, "intersect: host page 0 still read-only, one remap" );

    /* 3. no stricter sibling: relaxed and retried */
    setup( base, narrow0 );
    prep( 0xB9000001 /* str w1,[x0] */, m + 0x4000 + 0x2004, 0xAABBCCDD, 1, m + 0x4000 + 0x2004 );
    r = sig();
    CHECK( r == IOS_SPF_RETRY && sim_host_cur[1] == HRW, "relax: all four 4 KB pages writable -> host page 1 made RW, retry" );
    CHECK( mc.__ss.__pc == pc0, "relax: pc unchanged (the instruction runs again)" );
    *(volatile uint32_t *)(m + 0x4000 + 0x2004) = 0xAABBCCDD;   /* would SIGSEGV if the relax had not happened */
    CHECK( 1, "relax: the retried store goes through" );

    /* 4. genuine: a write to the read-only 4 KB page itself */
    setup( base, narrow0 );
    prep( 0xF9000001, m + 0x1008, 7, 1, m + 0x1008 );
    r = sig();
    CHECK( r == IOS_SPF_DECLINE && rd64( m + 0x1008 ) == 0xEEEEEEEEEEEEEEEEull, "genuine: write to the read-only page declined, nothing written" );
    CHECK( rec.ExceptionInformation[1] == m + 0x1008 && rec.ExceptionInformation[0] == EXCEPTION_WRITE_FAULT, "genuine: record unchanged" );

    /* 5. a store that starts in a writable 4 KB page and ends in the read-only one: genuine, at the first refused byte */
    setup( base, narrow0 );
    prep( 0xF9000001, m + 0x1000 - 4, 7, 1, m + 0x1000 - 4 );
    r = sig();
    CHECK( r == IOS_SPF_DECLINE && rec.ExceptionInformation[1] == m + 0x1000,
           "straddle into a read-only page: genuine, ExceptionInformation[1] = first byte of the read-only page" );

    /* 6. PAGE_GUARD per 4 KB page (host page 2: sub-page 2 is the guard; the union makes the host page no-access) */
    setup( base, NULL );
    CHECK( sim_host_cur[2] == 0, "guard: host page 2 is no-access under the union" );
    CHECK( ios_subpage_guard_fault( (void *)(m + 0xB010), (char *)(m + 0x8000) ) == STATUS_ACCESS_VIOLATION,
           "guard: an access to the guard's sibling does not fire the guard" );
    prep( 0xF9000001, m + 0xB010, 0x5A5A, 1, m + 0xB010 );
    r = sig();
    CHECK( r == IOS_SPF_EMULATED && rd64( m + 0xB010 ) == 0x5A5A, "guard: the sibling's store is emulated" );
    CHECK( get_page_vprot( (void *)(m + 0xA000) ) & VPROT_GUARD, "guard: the guard stays armed" );
    CHECK( ios_subpage_guard_fault( (void *)(m + 0xA100), (char *)(m + 0x8000) ) == STATUS_GUARD_PAGE_VIOLATION,
           "guard: an access to the guard page fires it" );
    CHECK( !(get_page_vprot( (void *)(m + 0xA000) ) & VPROT_GUARD) && sim_host_cur[2] == HRW,
           "guard: only its bit is cleared, the host page is RW again" );
    CHECK( ios_subpage_guard_fault( (void *)(m + 0xA100), (char *)(m + 0x8000) ) == STATUS_ACCESS_VIOLATION,
           "guard: it fires exactly once" );
    *(volatile uint64_t *)(m + 0xB010) = 1;
    CHECK( 1, "guard: siblings are accessible directly afterwards" );

    /* 7. thrash guard: host page 3 re-protected after every relax; past 64 in a second it turns volatile -> emulated */
    setup( base, NULL );
    for (i = 0, r = 0; i < 70; i++)
    {
        sim_set_host( 3, HR );
        prep( 0xF9000001, m + 0xC000 + 8 * i, i, 1, m + 0xC000 + 8 * i );
        r = sig();
        if (r != IOS_SPF_RETRY) break;
    }
    CHECK( i == SPF_VOLATILE_RELAXES + 1 && r == IOS_SPF_EMULATED, "thrash: relaxed %u times, then emulated (i=%d r=%d)",
           SPF_VOLATILE_RELAXES + 1, i, r );
    CHECK( spf_is_volatile( slot_of( m + 0xC000 ) ) && sim_host_cur[3] == HR, "thrash: page volatile, host page left read-only" );

    /* 8. emulation off beside a guard page: left alone (relaxing would disarm the guard) */
    ios_subpage_emulate_on = 0;
    setup( base, NULL );
    prep( 0xF9000001, m + 0xB010, 1, 1, m + 0xB010 );
    CHECK( sig() == IOS_SPF_DECLINE && sim_host_cur[2] == 0, "emulate off: a guard sibling is never relaxed" );
    setup( base, narrow0 );
    prep( 0xF9000001, m + 0x10, 1, 1, m + 0x10 );
    CHECK( sig() == IOS_SPF_RETRY && sim_host_cur[0] == HRW, "emulate off: a read-only sibling is relaxed instead (logged)" );
    ios_subpage_emulate_on = 1;

    /* 9. Mach path: a genuine fault is counted only when the server really dispatches it */
    setup( base, narrow0 );
    g0 = slot_of( m )->raised;
    prep( 0xF9000001, m + 0x1008, 7, 1, m + 0x1008 );
    CHECK( ios_subpage_mach( 1, &mc, 1, &rec, 0 ) == IOS_SPF_DECLINE && slot_of( m )->raised == g0,
           "mach: a genuine fault is not counted before dispatch" );
    ios_subpage_mach_raised( 1, pc0, &rec );
    ios_subpage_mach_raised( 1, pc0, &rec );
    CHECK( slot_of( m )->raised == g0 + 1, "mach: counted once at dispatch" );

    /* 10. exclusive store: never emulated, the host page is relaxed (the sibling's read-only state is then not enforced) */
    setup( base, narrow0 );
    prep( 0xC8027C01 /* stxr w2,x1,[x0] */, m + 0x20, 9, 1, m + 0x20 );
    CHECK( sig() == IOS_SPF_RETRY && sim_host_cur[0] == HRW, "exclusive: relaxed and retried, not emulated" );

    /* 11. SIMD through the Mach path: Q load beside a no-access sibling sets the NEON state; Q store lands */
    {
        static const BYTE na[16] = { C_RW, C_NA, C_RW, C_RW,  C_RW, C_RW, C_RW, C_RW,  C_RW, C_RW, C_RW, C_RW,  C_RW, C_RW, C_RW, C_RW };
        const int none0[SIM_HOST] = { 0, -1, -1, -1 };
        setup( na, none0 );
        mprotect( sim_mem, 0x4000, PROT_READ | PROT_WRITE );
        for (i = 0; i < 16; i++) sim_mem[0x40 + i] = (uint8_t)(i + 1);
        mprotect( sim_mem, 0x4000, PROT_NONE );
        prep( 0x3DC00000 /* ldr q0,[x0] */, m + 0x40, 0, 0, m + 0x40 );
        i = sim_neon_sets;
        r = ios_subpage_mach( 1, &mc, 1, &rec, 0 );
        CHECK( r == IOS_SPF_EMULATED && (uint8_t)mc.__ns.__v[0] == 1 && (uint8_t)(mc.__ns.__v[0] >> 120) == 16 &&
               sim_neon_sets == i + 1, "mach SIMD: ldr q0 emulated, V0 loaded, NEON state written back" );
        prep( 0x3D800000 /* str q0,[x0] */, m + 0x80, 0, 1, m + 0x80 );
        mc.__ns.__v[0] = ((__uint128_t)0x0102030405060708ull << 64) | 0x1112131415161718ull;
        i = sim_neon_sets;
        r = ios_subpage_mach( 1, &mc, 1, &rec, 0 );
        mprotect( sim_mem, 0x4000, PROT_READ );
        CHECK( r == IOS_SPF_EMULATED && rd64( m + 0x80 ) == 0x1112131415161718ull && rd64( m + 0x88 ) == 0x0102030405060708ull &&
               sim_neon_sets == i, "mach SIMD: str q0 emulated, no NEON write-back needed" );
        prep( 0x3DC00000, m + 0x40, 0, 0, m + 0x40 );
        CHECK( ios_subpage_mach( 1, &mc, 0, &rec, 0 ) == IOS_SPF_DECLINE, "mach SIMD: declined without the NEON state" );
    }

    /* 12. union policy: a read-only sibling does not stop a relax */
    ios_subpage_policy = SPF_POLICY_UNION;
    setup( base, narrow0 );
    prep( 0xF9000001, m + 0x10, 1, 1, m + 0x10 );
    CHECK( sig() == IOS_SPF_RETRY && sim_host_cur[0] == HRW, "union: relaxed beside a read-only page" );
    setup( base, NULL );
    prep( 0xF9000001, m + 0xB010, 0x77, 1, m + 0xB010 );
    CHECK( sig() == IOS_SPF_EMULATED && sim_host_cur[2] == 0, "union: still emulated beside a guard page" );
    ios_subpage_policy = SPF_POLICY_INTERSECT;

    /* 13. a JIT-pool pc on the signal path is only reported (the x18 trampoline would clobber x17) */
    ios_jit_rx_base_global = code;
    ios_jit_pool_size_global = 0x4000;
    setup( base, narrow0 );
    prep( 0xF9000001, m + 0x10, 1, 1, m + 0x10 );
    CHECK( sig() == IOS_SPF_DECLINE && rd64( m + 0x10 ) == 0xEEEEEEEEEEEEEEEEull, "signal path: pool pc declined" );
    prep( 0xF9000001, m + 0x10, 0x99, 1, m + 0x10 );
    CHECK( ios_subpage_mach( 2, &mc, 1, &rec, 0 ) == IOS_SPF_EMULATED && rd64( m + 0x10 ) == 0x99, "mach path: pool pc emulated" );
    ios_jit_rx_base_global = NULL;
    ios_jit_pool_size_global = 0;

    /* 14. LSE atomic beside a read-only page: emulated as one atomic, the record had said READ */
    setup( base, narrow0 );
    mprotect( sim_mem, 0x4000, PROT_READ | PROT_WRITE ); *(uint64_t *)(m + 0x30) = 40; mprotect( sim_mem, 0x4000, PROT_READ );
    prep( 0xF8E10002 /* ldaddal x1,x2,[x0] */, m + 0x30, 2, 0, m + 0x30 );
    r = sig();
    CHECK( r == IOS_SPF_EMULATED && rd64( m + 0x30 ) == 42 && mc.__ss.__x[2] == 40, "ldaddal: emulated atomically (42, x2 = 40)" );

    /* 15. a false fault on a store that spans two host pages */
    {
        static const BYTE sp[16] = { C_RW, C_R, C_RW, C_RW,  C_RW, C_RW, C_RW, C_RW,  C_RW, C_RW, C_RW, C_RW,  C_RW, C_RW, C_RW, C_RW };
        setup( sp, narrow0 );
        prep( 0xA9000C01 /* stp x1,x3,[x0] */, m + 0x4000 - 8, 0x1111, 1, m + 0x4000 - 8 );
        r = sig();
        CHECK( r == IOS_SPF_EMULATED && rd64( m + 0x4000 - 8 ) == 0x1111 && rd64( m + 0x4000 ) == 0x3333,
               "spanning: stp across host pages 0/1 emulated through one 32 KB remap" );
    }

    /* 16. undecodable instruction, an execute fault, a non-AV record: left alone */
    setup( base, narrow0 );
    prep( 0xD503201F /* nop */, m + 0x10, 0, 1, m + 0x10 );
    CHECK( sig() == IOS_SPF_DECLINE, "a non-memory instruction is declined" );
    prep( 0xF9000001, m + 0x10, 0, 1, m + 0x10 );
    rec.ExceptionInformation[0] = EXCEPTION_EXECUTE_FAULT;
    CHECK( sig() == IOS_SPF_DECLINE, "an execute fault is declined" );
    prep( 0xF9000001, m + 0x10, 0, 1, m + 0x10 );
    rec.ExceptionCode = STATUS_GUARD_PAGE_VIOLATION;
    CHECK( sig() == IOS_SPF_DECLINE, "a guard-page record is declined" );
    prep( 0xF9000001, m + 0x2000, 0, 1, m + 0x10 );
    CHECK( sig() == IOS_SPF_DECLINE, "a decode that does not contain the fault address is declined" );

    /* 17. the storm signature: 1000 raised faults on one host page give exactly one [subpage-storm] line */
    ios_subpage_fix_on = 0;
    setup( base, NULL );
    sim_set_host( 3, HR );
    for (i = 0; i < 1001; i++)
    {
        prep( 0xF9000001, m + 0xC000, 1, 1, m + 0xC000 );
        sig();
    }
    CHECK( slot_of( m + 0xC000 )->raised >= 1000 && slot_of( m + 0xC000 )->raised_false >= 1000,
           "storm: 1000 raised faults counted on host page 3, all of them false" );
    ios_subpage_fix_on = 1;

    /* 18. NtContinueEx after a raised fault: logged, no crash */
    ios_subpage_exc_continue( 0x2a, 0x140001000 );
    CHECK( 1, "exc_continue: no crash" );

    /* 19. only page faults are judged (ESR): an alignment fault is left alone, a permission fault is judged */
    setup( base, narrow0 );
    prep( 0xF9000001, m + 0x10, 0x4242, 1, m + 0x10 );
    mc.__es.__esr = 0x92000061;   /* data abort, DFSC 0x21 alignment */
    CHECK( sig() == IOS_SPF_DECLINE && rd64( m + 0x10 ) == 0xEEEEEEEEEEEEEEEEull && sim_host_cur[0] == HR,
           "esr: an alignment fault is left alone" );
    prep( 0xF9000001, m + 0x10, 0x4242, 1, m + 0x10 );
    mc.__es.__esr = 0x9200004F;   /* data abort, write, DFSC 0x0F permission */
    CHECK( sig() == IOS_SPF_EMULATED && rd64( m + 0x10 ) == 0x4242, "esr: a permission fault is judged (emulated)" );
    prep( 0xF9000001, m + 0x10, 0x4343, 1, m + 0x10 );
    mc.__es.__esr = 0x92000061;
    CHECK( ios_subpage_mach( 5, &mc, 1, &rec, 0 ) == IOS_SPF_DECLINE && rd64( m + 0x10 ) == 0x4242,
           "esr: the Mach path leaves an alignment fault alone too" );

    /* 20. the retry limit: a fault the host already allows, coming back at the same instruction and address */
    setup( base, NULL );
    for (i = 0, r = IOS_SPF_RETRY; i < 40 && r == IOS_SPF_RETRY; i++)
    {
        prep( 0xF9000001, m + 0x4100, 1, 1, m + 0x4100 );
        r = sig();
    }
    CHECK( r == IOS_SPF_DECLINE && i == SPF_RETRY_LIMIT + 1, "retry limit: retried %u times, then left alone (i=%d r=%d)",
           SPF_RETRY_LIMIT, i, r );
    /* a relax that does not stick (the host page is narrowed again before every retry): emulated after the limit */
    setup( base, NULL );
    for (i = 0, r = IOS_SPF_RETRY; i < 40 && r == IOS_SPF_RETRY; i++)
    {
        sim_set_host( 1, HR );
        prep( 0xF9000001, m + 0x4200, 0x31, 1, m + 0x4200 );
        r = sig();
    }
    CHECK( r == IOS_SPF_EMULATED && i == SPF_RETRY_LIMIT + 1 && rd64( m + 0x4200 ) == 0x31,
           "retry limit: a relax that does not stick is emulated after %u retries (i=%d r=%d)", SPF_RETRY_LIMIT, i, r );
    ios_subpage_emulate_on = 0;
    for (i = 0, r = IOS_SPF_RETRY; i < 40 && r == IOS_SPF_RETRY; i++)
    {
        sim_set_host( 1, HR );
        prep( 0xF9000001, m + 0x4300, 0x32, 1, m + 0x4300 );
        r = sig();
    }
    CHECK( r == IOS_SPF_DECLINE && i == SPF_RETRY_LIMIT + 1, "retry limit, emulation off: left alone after %u retries (i=%d r=%d)",
           SPF_RETRY_LIMIT, i, r );
    ios_subpage_emulate_on = 1;

    /* 21. exclusives and union never open a host page across a guard page or FEX-protected code */
    setup( base, NULL );
    prep( 0xC8027C01 /* stxr w2,x1,[x0] */, m + 0xB010, 9, 1, m + 0xB010 );
    CHECK( sig() == IOS_SPF_DECLINE && sim_host_cur[2] == 0 && (get_page_vprot( (void *)(m + 0xA000) ) & VPROT_GUARD),
           "exclusive beside a guard page: left alone, the host page stays no-access, the guard armed" );
    {
        static const BYTE tr[16] = { C_RW, C_RX, C_RW, C_RW,  C_RW, C_RW, C_RW, C_RW,  C_RW, C_RW, C_RW, C_RW,  C_RW, C_RW, C_RW, C_RW };
        const int r0[SIM_HOST] = { HR, -1, -1, -1 };   /* the EXEC sibling narrows the host page to read-only (H1) */
        setup( tr, r0 );
        prep( 0xC8027C01, m + 0x20, 9, 1, m + 0x20 );
        CHECK( sig() == IOS_SPF_DECLINE && sim_host_cur[0] == HR, "exclusive beside FEX-protected code: left alone, still read-only" );
        ios_subpage_policy = SPF_POLICY_UNION;
        prep( 0xF9000001, m + 0x20, 0x66, 1, m + 0x20 );
        CHECK( sig() == IOS_SPF_EMULATED && sim_host_cur[0] == HR && rd64( m + 0x20 ) == 0x66,
               "union beside FEX-protected code: emulated, the host page stays read-only" );
        ios_subpage_policy = SPF_POLICY_INTERSECT;
        ios_subpage_emulate_on = 0;
        prep( 0xF9000001, m + 0x20, 0x67, 1, m + 0x20 );
        CHECK( sig() == IOS_SPF_DECLINE && sim_host_cur[0] == HR && rd64( m + 0x20 ) == 0x66,
               "emulation off beside FEX-protected code: left alone" );
        ios_subpage_emulate_on = 1;
    }

    /* 22. an access that runs from an accessible 4 KB page into a guard page fires the guard, once */
    ios_subpage_fix_on = 0;
    setup( base, NULL );
    prep( 0xF9000001, m + 0xA000 - 4, 0x77, 1, m + 0xA000 - 4 );
    CHECK( sig() == IOS_SPF_DECLINE && rec.ExceptionCode == STATUS_ACCESS_VIOLATION && rec.ExceptionInformation[1] == m + 0xA000 - 4 &&
           (get_page_vprot( (void *)(m + 0xA000) ) & VPROT_GUARD), "fix off: a store into a guard page is left as in build 1009" );
    ios_subpage_fix_on = 1;
    prep( 0xF9000001, m + 0xA000 - 4, 0x77, 1, m + 0xA000 - 4 );
    r = sig();
    CHECK( r == IOS_SPF_RAISE && rec.ExceptionCode == STATUS_GUARD_PAGE_VIOLATION && rec.ExceptionInformation[1] == m + 0xA000 &&
           rec.ExceptionInformation[0] == EXCEPTION_WRITE_FAULT,
           "straddle into a guard page: STATUS_GUARD_PAGE_VIOLATION, write, at the guard page's first byte" );
    CHECK( !(get_page_vprot( (void *)(m + 0xA000) ) & VPROT_GUARD) && sim_host_cur[2] == HRW &&
           rd64( m + 0xA000 - 4 ) == 0xEEEEEEEEEEEEEEEEull, "straddle: the guard bit is cleared, nothing was written" );
    prep( 0xF9000001, m + 0xA000 - 4, 0x77, 1, m + 0xA000 - 4 );
    CHECK( sig() == IOS_SPF_RETRY, "straddle: it fired once; the store runs again and goes through" );
    {
        uintptr_t c = (uintptr_t)code;
        int guest_like = c < 0x100000000ull || (c >= 0x7000000000ull && c < 0x7400000000ull);
        setup( base, NULL );
        prep( 0xF9000001, m + 0xA000 - 4, 0x77, 1, m + 0xA000 - 4 );
        r = ios_subpage_mach( 3, &mc, 1, &rec, 0 );
        if (!guest_like)
            CHECK( r == IOS_SPF_DECLINE && rec.ExceptionCode == STATUS_ACCESS_VIOLATION &&
                   (get_page_vprot( (void *)(m + 0xA000) ) & VPROT_GUARD),
                   "mach, unix-side pc: the guard is left for the signal path to fire" );
        ios_jit_rx_base_global = code;
        ios_jit_pool_size_global = 0x4000;
        setup( base, NULL );
        prep( 0xF9000001, m + 0xA000 - 4, 0x77, 1, m + 0xA000 - 4 );
        r = ios_subpage_mach( 3, &mc, 1, &rec, 0 );
        CHECK( r == IOS_SPF_RAISE && rec.ExceptionCode == STATUS_GUARD_PAGE_VIOLATION &&
               !(get_page_vprot( (void *)(m + 0xA000) ) & VPROT_GUARD), "mach, JIT-pool pc: the guard fires and is dispatched at once" );
        ios_jit_rx_base_global = NULL;
        ios_jit_pool_size_global = 0;
    }

    /* 23. Mach path: a straddle's corrected record is still counted at dispatch */
    setup( base, narrow0 );
    g0 = slot_of( m )->raised;
    prep( 0xF9000001, m + 0x1000 - 4, 7, 1, m + 0x1000 - 4 );
    CHECK( ios_subpage_mach( 4, &mc, 1, &rec, 0 ) == IOS_SPF_DECLINE && rec.ExceptionInformation[1] == m + 0x1000,
           "mach straddle: the record names the first refused byte" );
    ios_subpage_mach_raised( 4, pc0, &rec );
    CHECK( slot_of( m )->raised == g0 + 1, "mach straddle: counted once at dispatch" );

    /* 24. host page 0 has no slot; a null-page fault is declined without one */
    CHECK( spf_slot_get( &ios_subpage_table, 0 ) == NULL, "host page 0 gets no slot (0 marks a free slot)" );
    prep( 0xF9000001, 0x10, 1, 1, 0x10 );
    CHECK( sig() == IOS_SPF_DECLINE && spf_slot_get( &ios_subpage_table, 0 ) == NULL, "a null-page fault: declined, no slot" );

    /* 25. the relax is ordered against Wine's memory calls (virtual_mutex) */
    {
        pthread_t th;
        holder_has = holder_release = 0;
        pthread_create( &th, NULL, holder, NULL );
        while (!__atomic_load_n( &holder_has, __ATOMIC_ACQUIRE )) usleep( 100 );
        setup( base, narrow0 );
        prep( 0xB9000001, m + 0x4000 + 0x2004, 0x51, 1, m + 0x4000 + 0x2004 );
        CHECK( sig() == IOS_SPF_EMULATED && sim_host_cur[1] == HR && rd64( m + 0x6004 ) == 0xEEEEEEEE00000051ull,
               "relax while virtual_mutex is busy: not relaxed, emulated instead" );
        ios_subpage_emulate_on = 0;
        prep( 0xB9000001, m + 0x4000 + 0x2008, 0x52, 1, m + 0x4000 + 0x2008 );
        CHECK( sig() == IOS_SPF_RETRY && sim_host_cur[1] == HR, "... and with emulation off: retried later, not relaxed" );
        ios_subpage_emulate_on = 1;
        __atomic_store_n( &holder_release, 1, __ATOMIC_RELEASE );
        pthread_join( th, NULL );
    }
    setup( base, narrow0 );
    sim_trylock_hook = protect_sibling_now;
    prep( 0xB9000001, m + 0x4000 + 0x2010, 0x53, 1, m + 0x4000 + 0x2010 );
    CHECK( sig() == IOS_SPF_EMULATED && sim_host_cur[1] == HR && rd64( m + 0x6010 ) == 0xEEEEEEEE00000053ull,
           "a protection change between judgement and relax: not undone (host page 1 stays read-only), emulated" );
    sim_trylock_hook = NULL;

    /* 26. every alias slot in use for a moment: retried, not raised */
    setup( base, narrow0 );
    for (i = 0; i < IOS_SPF_SLOTS; i++) ios_spf_slot_busy[i] = 1;
    prep( 0xF9000001, m + 0x18, 0x55, 1, m + 0x18 );
    CHECK( sig() == IOS_SPF_RETRY && rd64( m + 0x18 ) == 0xEEEEEEEEEEEEEEEEull, "no free alias slot: retried, not raised" );
    for (i = 0; i < IOS_SPF_SLOTS; i++) ios_spf_slot_busy[i] = 0;
    prep( 0xF9000001, m + 0x18, 0x55, 1, m + 0x18 );
    CHECK( sig() == IOS_SPF_EMULATED && rd64( m + 0x18 ) == 0x55, "... and emulated once a slot is free" );

    printf( "%d checks, %d failed\n%s\n", checks, failures, failures ? "FAILED" : "PASS" );
    return failures ? 1 : 0;
}
