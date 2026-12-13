/* ml2331: the sub-page fault fix, virtual-memory side (included once by virtual_ios.c, before virtual_handle_fault).
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * What lives here, and why here: everything that needs Wine's own state (pages_vprot, views, virtual_mutex) or that
 * runs inside the memory system calls. The fault-path half (instruction decode, emulation, register write-back) is
 * in ios_subpage_sig.h; the decision itself is ios_subpage_fix.h.
 *
 *   switches        read once in virtual_init, before any guest thread: the fault path never calls getenv
 *   ios_subpage_peek / ios_subpage_host_region
 *                   the four 4 KB vprot bytes of a host page (lock-free, like ios_page_expected_prot) and the host's
 *                   own view of it (mach_vm_region_recurse: cur/max protection, share mode)
 *   ios_subpage_relax
 *                   strategy R: add READ (or READ|WRITE) to the host protection of the touched host pages, never EXEC,
 *                   never beyond max_protection, never on a JIT-pool page or an anonymous JIT alias (those are R-X by
 *                   design, ml638/ml640). Under virtual_mutex, taken by trylock only (never waits, so safe on the Mach
 *                   exception thread), after checking that the 4 KB pages are still as they were judged.
 *   ios_subpage_guard_fault / ios_subpage_guard_fire
 *                   PAGE_GUARD per 4 KB page: with the fix on, a guard page fires once for an access to ITSELF and
 *                   only its own GUARD bit is cleared; an access to a sibling leaves the guard armed (the fault path
 *                   then emulates that access); an access that runs into it from the page below fires it
 *                   (ios_subpage_guard_fire). Without the fix, the legacy branch clears the bit on all four.
 *   ios_subpage_note_write
 *                   an emulated store clears VPROT_WRITEWATCH of the 4 KB pages it wrote, as a real fault would
 *   history ring    the last NtProtectVirtualMemory / NtAllocateVirtualMemory(Ex) / NtFreeVirtualMemory calls, so a
 *                   [subpage-diag] can name who last changed the page
 *   [subpage-prot]  every NtProtectVirtualMemory whose range does not cover whole 16 KB host pages: caller RIP, the
 *                   4 KB vprot bytes before and after, the resulting host protection (rate-limited)
 *   [subpage-diag]  the per-fault report and the 5-second per-page summary; [subpage-storm] the one-line signature
 *
 * Logging is dprintf(2, ...) only: several callers run on the Mach exception thread, which has no TEB.
 */

#include <mach/mach_time.h>
#include "ios_subpage_fix.h"

C_ASSERT( SPF_VPROT_READ == VPROT_READ );
C_ASSERT( SPF_VPROT_WRITE == VPROT_WRITE );
C_ASSERT( SPF_VPROT_EXEC == VPROT_EXEC );
C_ASSERT( SPF_VPROT_WRITECOPY == VPROT_WRITECOPY );
C_ASSERT( SPF_VPROT_GUARD == VPROT_GUARD );
C_ASSERT( SPF_VPROT_COMMITTED == VPROT_COMMITTED );
C_ASSERT( SPF_VPROT_WRITEWATCH == VPROT_WRITEWATCH );
C_ASSERT( SPF_PROT_READ == VM_PROT_READ && SPF_PROT_WRITE == VM_PROT_WRITE && SPF_PROT_EXEC == VM_PROT_EXECUTE );

/* ---- switches (read once, before any guest thread runs) ------------------------------------------------------- */

int ios_subpage_fix_on = 0;                        /* MADEIRA_SUBPAGE_FIX */
int ios_subpage_emulate_on = 1;                    /* MADEIRA_SUBPAGE_EMULATE */
int ios_subpage_policy = SPF_POLICY_INTERSECT;     /* MADEIRA_SUBPAGE_POLICY */
int ios_subpage_diag_on = 1;                       /* MADEIRA_SUBPAGE_DIAG */
int ios_subpage_selftest_on = 0;                   /* MADEIRA_SUBPAGE_SELFTEST */
struct spf_table ios_subpage_table;
static mach_timebase_info_data_t ios_subpage_tb;

static void ios_subpage_read_switches( void )
{
    /* ml2331: resolve false sub-page access faults (a 4 KB page allows the access, its 16 KB host page refused it) instead
     * of raising them to the guest. 0 (default) keeps build 1009's behaviour; the diagnostics below still run. */
    ios_subpage_fix_on = spf_parse_bool( getenv( "MADEIRA_SUBPAGE_FIX" ), 0 );
    /* ml2331: with the fix on, perform the single access (strategy E) when a sibling 4 KB page is stricter; 0 relaxes
     * the host page instead (the sibling's restriction is then not enforced; a guard page is never relaxed). */
    ios_subpage_emulate_on = spf_parse_bool( getenv( "MADEIRA_SUBPAGE_EMULATE" ), 1 );
    /* ml2331: intersect (default) never weakens a stricter sibling; union lets the host page grant what any of its four
     * 4 KB pages grants, as the host composition always did, and emulates only beside a guard page. */
    ios_subpage_policy = spf_parse_policy( getenv( "MADEIRA_SUBPAGE_POLICY" ) );
    /* ml2331: [subpage-diag] / [subpage-prot] / [subpage-exc] reports (rate-limited); 0 silences them. */
    ios_subpage_diag_on = spf_parse_bool( getenv( "MADEIRA_SUBPAGE_DIAG" ), 1 );
    /* ml2331: the app starts the sub-page self-test (bcd-subpage-test-x64.exe, WineProcessBridge.m) instead of the program;
     * read here only to show it in the switches line. */
    ios_subpage_selftest_on = spf_parse_bool( getenv( "MADEIRA_SUBPAGE_SELFTEST" ), 0 );
    /* ml2331: MADEIRA_FEX_SMC = mtrack | full, a checked spelling of FEX's own FEX_SMCCHECKS (which FEX reads from the
     * Windows environment, built from this one after virtual_init). Only when FEX_SMCCHECKS itself is not set; FEX takes
     * any other word, "2" included, as none. Note: on ARM64EC, full still write-protects code pages; it is not a remedy
     * for false sub-page faults (MADEIRA_SUBPAGE_FIX is). */
    {
        const char *raw = getenv( "MADEIRA_FEX_SMC" ), *smc = spf_parse_fex_smc( raw ), *have = getenv( "FEX_SMCCHECKS" );
        if (smc && !(have && *have)) setenv( "FEX_SMCCHECKS", smc, 1 );
        if (raw && *raw)
            dprintf( 2, "[subpage-fix] ml2331 MADEIRA_FEX_SMC=%s -> %s\n", raw,
                     !smc ? "ignored (mtrack or full)" : (have && *have) ? "ignored, FEX_SMCCHECKS is set" : smc );
    }
    mach_timebase_info( &ios_subpage_tb );
    dprintf( 2, "[subpage-fix] ml2331 fix=%d emulate=%d policy=%s diag=%d selftest=%d host-page=%#lx guest-page=%#lx\n",
             ios_subpage_fix_on, ios_subpage_emulate_on, ios_subpage_policy == SPF_POLICY_UNION ? "union" : "intersect",
             ios_subpage_diag_on, ios_subpage_selftest_on, (unsigned long)host_page_size, (unsigned long)page_size );
}

/* A millisecond clock that is safe in a signal handler and on the Mach thread (mach_absolute_time reads the commpage). */
uint32_t ios_subpage_now_ms( void )
{
    uint64_t t = mach_absolute_time();
    if (!ios_subpage_tb.denom) return (uint32_t)(t / 24000);   /* Apple silicon's 24 MHz timebase */
    return (uint32_t)(t / 1000000 * ios_subpage_tb.numer / ios_subpage_tb.denom);
}

/* Is the 16 KB host / 4 KB guest layout this fix is written for in force? (Not on a 4 KB-page host.) */
int ios_subpage_layout_ok( void )
{
    return host_page_size == SPF_HOST_PAGE && page_size == SPF_GUEST_PAGE;
}

/* ---- the host's view of a page --------------------------------------------------------------------------------- */

/* cur/max protection (VM_PROT_*) and share mode of the host page holding `addr`. 0 on success. */
int ios_subpage_host_region( uintptr_t addr, int *cur, int *max, int *share )
{
    mach_vm_address_t want = (mach_vm_address_t)(addr & ~(uintptr_t)host_page_mask), raddr = want;
    mach_vm_size_t rsize = 0;
    vm_region_submap_info_data_64_t info;
    mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
    natural_t depth = 16;

    /* every argument is a pointer or 32 bits wide, so the shim's missing prototype is harmless here */
    if (mach_vm_region_recurse( mach_task_self(), &raddr, &rsize, &depth, (vm_region_recurse_info_t)&info,
                                &count ) != KERN_SUCCESS) return -1;
    if (raddr > want) return -1;   /* a hole: the next region starts above the page */
    if (cur) *cur = info.protection & 7;
    if (max) *max = info.max_protection & 7;
    if (share) *share = info.share_mode;
    return 0;
}

static const char *ios_subpage_share_name( int share )
{
    switch (share)
    {
    case SM_COW: return "cow";
    case SM_PRIVATE: return "private";
    case SM_EMPTY: return "empty";
    case SM_SHARED: return "shared";
    case SM_TRUESHARED: return "trueshared";
    case SM_PRIVATE_ALIASED: return "private-aliased";
    case SM_SHARED_ALIASED: return "shared-aliased";
    }
    return "?";
}

/* The vprot bytes of the host page(s) covering [ea, ea + len) and their host protection. Lock-free: a stale byte only
 * mis-judges one fault, which the next fault judges again. 0 on success. */
int ios_subpage_peek( uintptr_t ea, uint32_t len, struct spf_pages *pg )
{
    uintptr_t lo, hi;
    unsigned i;

    if (!ios_subpage_layout_ok() || !len || len > SPF_HOST_PAGE) return -1;
    lo = ea & ~(uintptr_t)host_page_mask;
    hi = (ea + len - 1) & ~(uintptr_t)host_page_mask;
    pg->base = lo;
    pg->nhost = hi == lo ? 1 : 2;
    for (i = 0; i < pg->nhost * SPF_SUBS; i++) pg->vprot[i] = get_page_vprot( (const void *)(lo + i * page_size) );
    for (i = 0; i < pg->nhost; i++)
    {
        int cur;
        pg->host_prot[i] = ios_subpage_host_region( lo + i * SPF_HOST_PAGE, &cur, NULL, NULL ) ? -1 : cur;
    }
    return 0;
}

/* Is this host page backed by the JIT pool or an anonymous JIT alias (R-X by design; writes go through the RW alias)? */
static int ios_subpage_is_pool_page( uintptr_t hp )
{
    extern void *ios_jit_rx_base_global;
    extern size_t ios_jit_pool_size_global;
    uintptr_t rx = (uintptr_t)ios_jit_rx_base_global;

    if (rx && hp >= rx && hp < rx + ios_jit_pool_size_global) return 1;
    return ios_jit_anon_alias_lookup( hp ) || ios_jit_anon_alias_lookup( hp + SPF_HOST_PAGE - 1 );
}

/* Strategy R. `pg` is what the fault was judged on (ios_subpage_peek of the same access). Returns 0 when every touched
 * host page now allows the access, else a negative reason:
 *   -1 the page is not mapped, -2 JIT pool / anonymous alias page, -3 the host page is executable (pool memory),
 *   -4 max_protection forbids it, -5 mach_vm_protect failed, -6 virtual_mutex is busy, -7 a 4 KB page changed since it
 *   was judged.
 * Holding virtual_mutex (trylock: never waits) orders the relax against NtProtectVirtualMemory / NtFreeVirtualMemory:
 * a protection or a free that lands between the judgement and the relax is seen (-7) instead of being undone. */
int ios_subpage_relax( uintptr_t ea, uint32_t len, int need, const struct spf_pages *pg )
{
    uintptr_t hp = ea & ~(uintptr_t)host_page_mask, last = (ea + len - 1) & ~(uintptr_t)host_page_mask;
    int want = need == SPF_NEED_WRITE ? (VM_PROT_READ | VM_PROT_WRITE) : VM_PROT_READ, ret = 0;
    unsigned i;

    if (pthread_mutex_trylock( &virtual_mutex )) return -6;
    for (i = 0; i < pg->nhost * SPF_SUBS; i++)
        if (get_page_vprot( (const void *)(pg->base + i * page_size) ) != pg->vprot[i]) { ret = -7; goto done; }
    for (;; hp += host_page_size)
    {
        int cur, max;
        if (ios_subpage_is_pool_page( hp )) { ret = -2; break; }
        if (ios_subpage_host_region( hp, &cur, &max, NULL )) { ret = -1; break; }
        if (cur & VM_PROT_EXECUTE) { ret = -3; break; }
        if (((cur | want) & max) != (cur | want)) { ret = -4; break; }
        if ((cur | want) != cur &&
            mach_vm_protect( mach_task_self(), (mach_vm_address_t)hp, (mach_vm_size_t)host_page_size, FALSE,
                             cur | want ) != KERN_SUCCESS)
        { ret = -5; break; }
        if (hp == last) break;
    }
done:
    pthread_mutex_unlock( &virtual_mutex );
    return ret;
}

/* The pages_vprot byte of `addr`, for the lock-free WRITEWATCH clear below; NULL when it has none. */
static BYTE *ios_subpage_vprot_ptr( const void *addr )
{
    size_t idx = (size_t)addr >> page_shift;
#ifdef _WIN64
    if ((idx >> pages_vprot_shift) >= pages_vprot_size) return NULL;
    if (!pages_vprot[idx >> pages_vprot_shift]) return NULL;
    return &pages_vprot[idx >> pages_vprot_shift][idx & pages_vprot_mask];
#else
    return pages_vprot + idx;
#endif
}

/* An emulated store wrote [ea, ea + len): record it for GetWriteWatch the way virtual_handle_fault does for a real
 * fault (clear VPROT_WRITEWATCH). Atomic byte update, no lock: a concurrent set_page_vprot rewrites the byte anyway. */
void ios_subpage_note_write( uintptr_t ea, uint32_t len )
{
    uintptr_t a = ea & ~(uintptr_t)page_mask, last = (ea + len - 1) & ~(uintptr_t)page_mask;
    for (;; a += page_size)
    {
        BYTE *p = ios_subpage_vprot_ptr( (const void *)a );
        if (p && (__atomic_load_n( p, __ATOMIC_RELAXED ) & VPROT_WRITEWATCH))
            __atomic_fetch_and( p, (BYTE)~VPROT_WRITEWATCH, __ATOMIC_RELAXED );
        if (a == last) break;
    }
}

/* ---- PAGE_GUARD per 4 KB page ---------------------------------------------------------------------------------- */

/* Called by both virtual_handle_fault variants, under virtual_mutex, for a fault on a host page whose union carries
 * VPROT_GUARD outside a thread stack, when the fix is on. An access to the guard page itself fires the guard once and
 * clears only that page's bit (siblings keep theirs); an access to a sibling leaves every guard armed and returns
 * STATUS_ACCESS_VIOLATION, which the fault path then judges (and, the sibling allowing it, emulates). */
static NTSTATUS ios_subpage_guard_fault( void *addr, char *host_page )
{
    static unsigned said;
    BYTE own = get_page_vprot( addr );

    if (own & VPROT_GUARD)
    {
        set_page_vprot_bits( ROUND_ADDR( addr, page_mask ), page_size, 0, VPROT_GUARD );
        mprotect_range( host_page, host_page_size, 0, 0 );
        if (ios_subpage_diag_on && __atomic_add_fetch( &said, 1, __ATOMIC_RELAXED ) <= 16)
            dprintf( 2, "[subpage-fix] ml2331 guard page %p fired for %p; its siblings in host page %p keep their guard bits\n",
                     ROUND_ADDR( addr, page_mask ), addr, host_page );
        return STATUS_GUARD_PAGE_VIOLATION;
    }
    return STATUS_ACCESS_VIOLATION;
}

/* An access runs from an accessible 4 KB page into the guard page holding `addr` (ios_subpage_fix_fault found it so;
 * the fault address lies in the page below, so virtual_handle_fault did not fire it): fire it as Windows does, once.
 * Waits for virtual_mutex like the guard-page service this fault already went through (ios_vm_fault_lock on the Mach
 * thread, which the faulting thread cannot hold by now; virtual_handle_fault on the signal path, where the mutex is
 * recursive). The Mach thread has ios_in_mach_exc raised, so mprotect_range logs nothing there. Returns 1 when the
 * guard bit was set and is now clear (the caller raises STATUS_GUARD_PAGE_VIOLATION), 0 when it is already gone. */
int ios_subpage_guard_fire( uintptr_t addr )
{
    static unsigned said;
    char *page = ROUND_ADDR( (void *)addr, page_mask );
    int fired = 0;

    mutex_lock( &virtual_mutex );
    if (get_page_vprot( page ) & VPROT_GUARD)
    {
        set_page_vprot_bits( page, page_size, 0, VPROT_GUARD );
        mprotect_range( ROUND_ADDR( page, host_page_mask ), host_page_size, 0, 0 );
        fired = 1;
    }
    mutex_unlock( &virtual_mutex );
    if (fired && ios_subpage_diag_on && __atomic_add_fetch( &said, 1, __ATOMIC_RELAXED ) <= 16)
        dprintf( 2, "[subpage-fix] ml2331 guard page %p fired: an access ran into it from the 4 KB page below\n", page );
    return fired;
}

/* ---- history of the memory calls ------------------------------------------------------------------------------ */

#define IOS_SP_HIST 256
struct ios_sp_hist
{
    uint64_t  seq;          /* 0 while being written */
    uintptr_t base;
    size_t    size;
    uint32_t  arg1, arg2;   /* P: new, old protection; A: type, protect; F: type, 0 */
    uint64_t  rip;          /* guest CONTEXT.Rip at the call (ios_guest_ctx_rip) */
    uint32_t  tid;
    char      kind;         /* 'P', 'A', 'F' */
};
static struct ios_sp_hist ios_sp_hist[IOS_SP_HIST];
static uint64_t ios_sp_hist_seq;

static void ios_subpage_hist_note( char kind, const void *base, size_t size, uint32_t arg1, uint32_t arg2 )
{
    uint64_t s;
    struct ios_sp_hist *h;

    if (!ios_subpage_diag_on && !ios_subpage_fix_on) return;
    s = __atomic_add_fetch( &ios_sp_hist_seq, 1, __ATOMIC_RELAXED );
    h = &ios_sp_hist[s % IOS_SP_HIST];
    __atomic_store_n( &h->seq, 0, __ATOMIC_RELAXED );
    h->base = (uintptr_t)base;
    h->size = size;
    h->arg1 = arg1;
    h->arg2 = arg2;
    h->rip = ios_guest_ctx_rip();
    h->tid = NtCurrentTeb() ? (uint32_t)(ULONG_PTR)NtCurrentTeb()->ClientId.UniqueThread : 0;
    h->kind = kind;
    __atomic_store_n( &h->seq, s, __ATOMIC_RELEASE );
}

/* Append the last `max` calls touching [lo, hi) to buf, newest first. Lock-free; torn entries are skipped. */
static void ios_subpage_hist_text( uintptr_t lo, uintptr_t hi, int max, char *buf, size_t cap )
{
    uint64_t top = __atomic_load_n( &ios_sp_hist_seq, __ATOMIC_ACQUIRE ), s;
    size_t len = strlen( buf );
    int found = 0;

    for (s = top; s && top - s < IOS_SP_HIST && found < max; s--)
    {
        struct ios_sp_hist h = ios_sp_hist[s % IOS_SP_HIST];
        int n;
        if (h.seq != s || __atomic_load_n( &ios_sp_hist[s % IOS_SP_HIST].seq, __ATOMIC_ACQUIRE ) != s) continue;
        if (h.base >= hi || h.base + (h.size ? h.size : 1) <= lo) continue;
        found++;
        if (h.kind == 'P')
            n = snprintf( buf + len, cap - len, " | protect tid=%04x rip=%#llx %#lx+%#lx %#x->%#x", h.tid,
                          (unsigned long long)h.rip, (unsigned long)h.base, (unsigned long)h.size, h.arg2, h.arg1 );
        else if (h.kind == 'A')
            n = snprintf( buf + len, cap - len, " | alloc tid=%04x rip=%#llx %#lx+%#lx type=%#x prot=%#x", h.tid,
                          (unsigned long long)h.rip, (unsigned long)h.base, (unsigned long)h.size, h.arg1, h.arg2 );
        else
            n = snprintf( buf + len, cap - len, " | free tid=%04x rip=%#llx %#lx+%#lx type=%#x", h.tid,
                          (unsigned long long)h.rip, (unsigned long)h.base, (unsigned long)h.size, h.arg1 );
        if (n < 0 || (size_t)n >= cap - len) break;
        len += n;
    }
    if (!found && len + 8 < cap) strcpy( buf + len, " | none" );
}

/* Was the last protect call touching this 4 KB page FEX-shaped (one 4 KB page, PAGE_EXECUTE_READ or PAGE_READONLY)?
 * FEX's InvalidationTracker write-protects translated code pages exactly so; the guest rarely protects single pages
 * that way. An inference for the log, never used for a decision. */
static int ios_subpage_hist_trap( uintptr_t page4k )
{
    uint64_t top = __atomic_load_n( &ios_sp_hist_seq, __ATOMIC_ACQUIRE ), s;

    for (s = top; s && top - s < IOS_SP_HIST; s--)
    {
        struct ios_sp_hist h = ios_sp_hist[s % IOS_SP_HIST];
        if (h.seq != s || h.kind != 'P') continue;
        if (h.base >= page4k + page_size || h.base + h.size <= page4k) continue;
        return h.size == page_size && (h.arg1 == PAGE_EXECUTE_READ || h.arg1 == PAGE_READONLY);
    }
    return 0;
}

/* ---- [subpage-prot] -------------------------------------------------------------------------------------------- */

struct ios_subpage_prot_snap
{
    int       armed;
    uintptr_t hp[2];
    BYTE      before[2][SPF_SUBS];
};

/* Under virtual_mutex, before set_protection: remember the 4 KB bytes of the first and last host page of a range that
 * does not cover whole host pages. */
static void ios_subpage_prot_before( const char *base, size_t size, struct ios_subpage_prot_snap *sn )
{
    unsigned i, j;

    sn->armed = 0;
    if (!ios_subpage_diag_on || !ios_subpage_layout_ok() || !size) return;
    if (!(((uintptr_t)base | size) & host_page_mask)) return;   /* whole host pages: nothing sub-page about it */
    sn->armed = 1;
    sn->hp[0] = (uintptr_t)base & ~(uintptr_t)host_page_mask;
    sn->hp[1] = ((uintptr_t)base + size - 1) & ~(uintptr_t)host_page_mask;
    for (j = 0; j < 2; j++)
        for (i = 0; i < SPF_SUBS; i++) sn->before[j][i] = get_page_vprot( (const void *)(sn->hp[j] + i * page_size) );
}

static unsigned long ios_subpage_prot_n;

/* After a successful set_protection (still under virtual_mutex). */
static void ios_subpage_prot_after( const char *base, size_t size, ULONG new_prot, ULONG old_prot,
                                    const struct ios_subpage_prot_snap *sn )
{
    char line[640];
    size_t len;
    unsigned i, j, nh;

    if (!sn->armed || !ios_storm_gate( &ios_subpage_prot_n )) return;
    nh = sn->hp[1] != sn->hp[0] ? 2 : 1;
    len = snprintf( line, sizeof(line), "[subpage-prot] ml2331 #%lu tid=%04x rip=%#llx state-rip=%#llx %p+%#lx %#x->%#x%s",
                    ios_subpage_prot_n, NtCurrentTeb() ? (unsigned)(ULONG_PTR)NtCurrentTeb()->ClientId.UniqueThread : 0u,
                    (unsigned long long)ios_guest_ctx_rip(), (unsigned long long)ios_guest_rip_now(), base,
                    (unsigned long)size, (unsigned)old_prot, (unsigned)new_prot,
                    size == page_size && (new_prot == PAGE_EXECUTE_READ || new_prot == PAGE_READONLY ||
                                          new_prot == PAGE_EXECUTE_READWRITE || new_prot == PAGE_READWRITE)
                    ? " (one 4 KB page: FEX trap/untrap shape)" : "" );
    for (j = 0; j < nh && len < sizeof(line); j++)
    {
        int cur = -1, max = -1, share = 0;
        char t1[8], t2[8], p1[4], p2[4];
        ios_subpage_host_region( sn->hp[j], &cur, &max, &share );
        len += snprintf( line + len, sizeof(line) - len, " | host %#lx:", (unsigned long)sn->hp[j] );
        for (i = 0; i < SPF_SUBS && len < sizeof(line); i++)
        {
            BYTE after = get_page_vprot( (const void *)(sn->hp[j] + i * page_size) );
            len += snprintf( line + len, sizeof(line) - len, " %s%s%s", spf_vprot_text( sn->before[j][i], t1 ),
                             after != sn->before[j][i] ? ">" : "", after != sn->before[j][i] ? spf_vprot_text( after, t2 ) : "" );
        }
        if (len < sizeof(line))
            len += snprintf( line + len, sizeof(line) - len, " -> host cur=%s max=%s %s", spf_prot_text( cur, p1 ),
                             spf_prot_text( max, p2 ), ios_subpage_share_name( share ) );
    }
    dprintf( 2, "%s\n", line );
}

/* ---- [subpage-diag] -------------------------------------------------------------------------------------------- */

static unsigned long ios_subpage_diag_total;

/* Describe the view holding `addr` into buf. Takes virtual_mutex only if it is free: never waits (the Mach thread must
 * not block on a mutex the suspended faulting thread may hold). */
static void ios_subpage_view_text( uintptr_t addr, char *buf, size_t cap )
{
    struct file_view *view;
    int i, copied = 0;

    if (pthread_mutex_trylock( &virtual_mutex )) { snprintf( buf, cap, "view=? (virtual_mutex busy)" ); return; }
    if (!(view = find_view( (const void *)addr, 0 )))
    {
        pthread_mutex_unlock( &virtual_mutex );
        snprintf( buf, cap, "view=none" );
        return;
    }
    for (i = 0; i < ios_jit_mapping_count; i++)
        if (!ios_jit_mappings[i].unmapped && (char *)ios_jit_mappings[i].pe_base == (char *)view->base)
            copied = 1;
    snprintf( buf, cap, "view=%p+%#lx protect=%#x %s%s%s%s", view->base, (unsigned long)view->size, view->protect,
              (view->protect & SEC_IMAGE) ? "image" : (view->protect & (SEC_FILE | SEC_RESERVE | SEC_COMMIT)) ? "section" : "anon",
              (view->protect & VPROT_X64DATA) ? " x64data(nocopy)" : "", copied ? " pool-copy" : "",
              (view->protect & VPROT_WRITEWATCH) ? " write-watch" : "" );
    pthread_mutex_unlock( &virtual_mutex );
}

void ios_subpage_diag( const struct ios_subpage_event *ev, const struct spf_pages *pg, const struct spf_result *res,
                       struct spf_slot *slot )
{
    char line[900], vbuf[200];
    size_t len;
    unsigned i;
    unsigned long n;

    if (!ios_subpage_diag_on || !spf_diag_admit( slot )) return;
    n = __atomic_add_fetch( &ios_subpage_diag_total, 1, __ATOMIC_RELAXED );
    if (n > 4000 && (n % 10000)) return;   /* global ceiling */

    dprintf( 2, "[subpage-diag] ml2331 #%lu %s %s far=%#lx ea=%#lx len=%u pc=%#llx rip=%#llx insn=%08x(%s) tid=%04x -> %s "
                "[verdict %s%s%s] host-page=%#lx faults=%llu\n",
             n, ev->path, ev->need == SPF_NEED_WRITE ? "W" : ev->need == SPF_NEED_READ ? "R" : "?",
             (unsigned long)ev->fault_addr, (unsigned long)ev->ea, ev->len, (unsigned long long)ev->host_pc,
             (unsigned long long)ev->guest_rip, ev->insn, ev->insn_kind, ev->tid, ev->action,
             res ? spf_verdict_name( res->verdict ) : "undecoded", res && res->verdict == SPF_GENUINE ? " " : "",
             res && res->verdict == SPF_GENUINE ? spf_refuse_name( res->refuse ) : "",
             (unsigned long)(ev->fault_addr & ~(uintptr_t)host_page_mask),
             slot ? (unsigned long long)(slot->faults + slot->raised) : 0ULL );

    if (!pg) return;
    for (i = 0; i < pg->nhost; i++)
    {
        uintptr_t hp = pg->base + i * SPF_HOST_PAGE;
        int cur = -1, max = -1, share = 0;
        unsigned j;
        char p1[4], p2[4];

        ios_subpage_host_region( hp, &cur, &max, &share );
        len = snprintf( line, sizeof(line), "[subpage-diag] ml2331   host %#lx cur=%s max=%s %s:", (unsigned long)hp,
                        spf_prot_text( cur, p1 ), spf_prot_text( max, p2 ), ios_subpage_share_name( share ) );
        for (j = 0; j < SPF_SUBS && len < sizeof(line); j++)
        {
            unsigned k = i * SPF_SUBS + j;
            BYTE v = pg->vprot[k];
            char t[8];
            len += snprintf( line + len, sizeof(line) - len, " [%u]%s%s%s%s", j, spf_vprot_text( v, t ),
                             res && (res->touched & (1u << k)) ? "*" : "",
                             res && (res->stricter & (1u << k)) ? "!" : "",
                             (v & VPROT_EXEC) ? (ios_subpage_hist_trap( hp + j * page_size ) ? "(fex-trap?)" : "(exec)") : "" );
        }
        dprintf( 2, "%s\n", line );
    }
    ios_subpage_view_text( ev->fault_addr, vbuf, sizeof(vbuf) );
    line[0] = 0;
    ios_subpage_hist_text( pg->base, pg->base + pg->nhost * SPF_HOST_PAGE, 4, line, sizeof(line) );
    dprintf( 2, "[subpage-diag] ml2331   %s; last calls:%s\n", vbuf, line );
}

/* Every 5 s, from whichever fault path gets there first: the host pages that took faults since the last summary. */
void ios_subpage_summary( uint32_t now_ms )
{
    unsigned i, shown = 0, active = 0;
    unsigned long long total = 0;

    if (!ios_subpage_diag_on || !spf_summary_due( &ios_subpage_table, now_ms, 5000 )) return;
    for (i = 0; i < SPF_TABLE; i++)
    {
        struct spf_slot *s = &ios_subpage_table.slot[i];
        unsigned long long all, said;
        if (!__atomic_load_n( &s->page, __ATOMIC_ACQUIRE )) continue;
        all = __atomic_load_n( &s->faults, __ATOMIC_RELAXED ) + __atomic_load_n( &s->raised, __ATOMIC_RELAXED );
        said = s->faults_said;
        total += all;
        if (all == said) continue;
        s->faults_said = all;
        active++;
        if (shown++ < 12)
            dprintf( 2, "[subpage-diag] ml2331 summary host-page=%#llx +%llu (total %llu: emulated %llu relaxed %llu raised %llu, "
                        "%llu of them false)%s\n",
                     (unsigned long long)s->page, all - said, all, (unsigned long long)s->emulated,
                     (unsigned long long)s->relaxed, (unsigned long long)s->raised, (unsigned long long)s->raised_false,
                     spf_is_volatile( s ) ? " volatile" : "" );
    }
    if (active)
        dprintf( 2, "[subpage-diag] ml2331 summary %u host page(s) active in the last 5 s, %llu fault(s) on record, table-full=%u\n",
                 active, total, ios_subpage_table.pages_full );
}

/* Count an access violation raised to the guest on its host page: a genuine one, or a false one the fix did not
 * resolve (fix off, or not resolvable). At 1000 on one host page, one line that every session prints whatever
 * MADEIRA_SUBPAGE_DIAG says: the storm's signature for the log readers, with how many of the 1000 were false (their
 * 4 KB page allows the access), and "most were false" when more than half were. */
void ios_subpage_note_delivered( struct spf_slot *slot, uintptr_t host_page, int was_false )
{
    static unsigned said;
    uint64_t n, nf;

    if (!slot) return;
    nf = was_false ? __atomic_add_fetch( &slot->raised_false, 1, __ATOMIC_RELAXED )
                   : __atomic_load_n( &slot->raised_false, __ATOMIC_RELAXED );
    n = __atomic_add_fetch( &slot->raised, 1, __ATOMIC_RELAXED );
    if (n == 1000 && __atomic_add_fetch( &said, 1, __ATOMIC_RELAXED ) <= 8)
        dprintf( 2, "[subpage-storm] ml2331 host page %#lx: 1000 access violations raised to the guest, %llu of them false "
                    "(their 4 KB page allows the access): most were %s (MADEIRA_SUBPAGE_FIX=%d)\n", (unsigned long)host_page,
                 (unsigned long long)nf, nf * 2 > n ? "false" : "genuine", ios_subpage_fix_on );
}
