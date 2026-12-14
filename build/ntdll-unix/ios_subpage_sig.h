/* ml2331: the sub-page fault fix, fault-path side (included once by signal_arm64_ios.c).
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * ONE function decides every host access fault that is about to become a guest access violation:
 * ios_subpage_fix_fault(). It is called after all existing resolvers have declined and Wine's own page service
 * (guard pages, write watches) has answered STATUS_ACCESS_VIOLATION, from
 *   - the Mach exception server (ios_mach_deliver_guest_exception_inner), which sees guest-thread faults first and
 *     resumes JIT-pool code exactly (thread_set_state keeps x17/x18);
 *   - bus_handler and segv_handler, for the faults Mach passes on (unix-side code, threads without the Mach port).
 * It reads the faulting instruction, decodes it (ios_subpage_emu.h), judges the touched 4 KB pages and their
 * siblings (ios_subpage_fix.h) and then, with MADEIRA_SUBPAGE_FIX on:
 *   SPF_RETRY    resume at the same instruction (the host allows it now);
 *   SPF_RELAX    ios_subpage_relax() opens the host page for this access, resume at the same instruction;
 *   SPF_EMULATE  perform the access through a temporary second mapping of the same pages (mach_vm_remap of the
 *                host page(s) into a private slot, protected for the access), write back the registers, resume at
 *                the next instruction. The guest address and its siblings keep their protection throughout.
 * Exclusive loads/stores (LDXR/STXR...) are never emulated, because an exclusive monitor cannot survive an emulated
 * access: the host page is relaxed for them (logged), unless a sibling 4 KB page is a guard page or a code page FEX
 * write-protects; that fault is then left as it was.
 * Only data aborts with a translation, access-flag or permission fault status (ESR) are judged; an alignment fault
 * or anything else is left alone. Resuming at the same instruction is limited (spf_retry_note): a fault that keeps
 * coming back is emulated or left to the existing handling, never retried for ever.
 * An access that runs from an accessible 4 KB page into a guard page fires that guard page once
 * (STATUS_GUARD_PAGE_VIOLATION, IOS_SPF_RAISE), as Windows does.
 * With the fix on, the record the guest gets for a fault it is given is corrected: ExceptionInformation[0] from the
 * decoded instruction (the bus path's opcode test reads CASAL/LDADDAL as loads), ExceptionInformation[1] = the first
 * byte Windows would refuse. With the fix off it only reports ([subpage-diag], [subpage-exc], [subpage-storm]) and
 * changes nothing.
 *
 * Async-signal-safe: no allocation, Mach traps and dprintf only. Locks: the diagnostics and the relax take Wine's
 * virtual_mutex only by trylock; firing a guard page waits for it, as the guard-page service the fault already went
 * through does (ios_vm_fault_lock on the Mach thread, virtual_handle_fault on the signal paths). On the Mach thread
 * nothing here dereferences guest memory directly: the instruction is read with mach_vm_read_overwrite and the
 * access goes through the remapped slot.
 */

#include "ios_subpage_fix.h"
#include "ios_subpage_emu.h"

/* ios_subpage_virt.h (virtual_ios.c) */
extern int ios_subpage_fix_on, ios_subpage_emulate_on, ios_subpage_policy, ios_subpage_diag_on;
extern struct spf_table ios_subpage_table;
extern uint32_t ios_subpage_now_ms( void );
extern int ios_subpage_layout_ok( void );
extern int ios_subpage_peek( uintptr_t ea, uint32_t len, struct spf_pages *pg );
extern int ios_subpage_relax( uintptr_t ea, uint32_t len, int need, const struct spf_pages *pg );
extern int ios_subpage_guard_fire( uintptr_t addr );
extern void ios_subpage_note_write( uintptr_t ea, uint32_t len );
extern void ios_subpage_diag( const struct ios_subpage_event *ev, const struct spf_pages *pg, const struct spf_result *res,
                              struct spf_slot *slot );
extern void ios_subpage_summary( uint32_t now_ms );
extern void ios_subpage_note_delivered( struct spf_slot *slot, uintptr_t host_page, int was_false );
extern uintptr_t ios_jit_anon_alias_lookup( uintptr_t fault_addr );
extern uint64_t ios_native_rip_from_hostpc( uint64_t block_begin, uint64_t host_pc, const char **why );

/* DECLINE: leave the fault to the existing handling (the record may have been corrected). EMULATED: resume at pc + 4.
 * RETRY: resume at the same instruction. RAISE: raise the record as it is now (a guard page fired) without the
 * existing handling's checks. */
enum { IOS_SPF_DECLINE = 0, IOS_SPF_EMULATED = 1, IOS_SPF_RETRY = 2, IOS_SPF_RAISE = 3 };

static struct spf_retry ios_spf_retry[SPF_RETRY_TRACK];

/* DC ZVA block size, from DCZID_EL0 (readable at EL0). */
static unsigned ios_subpage_zva_bytes( void )
{
    static unsigned zva;
    if (!zva)
    {
        uint64_t dczid;
        __asm__ volatile( "mrs %0, dczid_el0" : "=r"(dczid) );
        zva = (dczid & 0x10) ? 64 : 4u << (dczid & 15);   /* DZP set: DC ZVA prohibited; the size is then unused */
    }
    return zva;
}

static int ios_subpage_pc_in_pool( uint64_t pc )
{
    extern void *ios_jit_rx_base_global;
    extern size_t ios_jit_pool_size_global;
    uintptr_t rx = (uintptr_t)ios_jit_rx_base_global;
    return rx && pc >= rx && pc < rx + ios_jit_pool_size_global;
}

/* The guest RIP of a fault in translated code: FEX keeps the CPU state pointer in x28, its first word is the current
 * block's header, and the block tail maps host PCs to guest RIPs (the same walk FEX does to rebuild the context).
 * Falls back to the block-entry RIP (state + 0x18). 0 when the PC is not translated code. */
static uint64_t ios_subpage_guest_rip( uint64_t pc, uint64_t x28 )
{
    uint64_t bb = 0, rip = 0;
    mach_vm_size_t got = 0;

    if ((!ios_subpage_pc_in_pool( pc ) && !ios_jit_low_contains( (uintptr_t)pc )) || x28 < 0x10000) return 0;
    if (mach_vm_read_overwrite( mach_task_self(), (mach_vm_address_t)x28, 8, (mach_vm_address_t)&bb, &got ) != KERN_SUCCESS ||
        got != 8 || !bb) return 0;
    rip = ios_native_rip_from_hostpc( bb, pc, NULL );
    if (!rip)
    {
        got = 0;
        if (mach_vm_read_overwrite( mach_task_self(), (mach_vm_address_t)(x28 + 0x18), 8, (mach_vm_address_t)&rip,
                                    &got ) != KERN_SUCCESS || got != 8) rip = 0;
    }
    return rip;
}

/* ---- the alias slots ------------------------------------------------------------------------------------------
 * A slot is a private 32 KB stretch of address space reserved once. For one emulated access the touched host page(s)
 * are remapped into it (VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, copy = FALSE: the same physical pages, so host atomics
 * on the slot are atomic against the guest's own accesses), the slot gets the protection the access needs, and the
 * slot is then overwritten again with fresh, inaccessible memory so it holds no reference to guest pages. Using
 * reserved slots keeps the remap out of address ranges Wine may be about to hand to the guest. Slots are claimed
 * with an atomic flag; the Mach server is one thread, signal handlers may run concurrently. */
#define IOS_SPF_SLOTS     8
#define IOS_SPF_SLOT_SIZE (2 * SPF_HOST_PAGE)
static mach_vm_address_t ios_spf_slot_base;
static int ios_spf_slot_busy[IOS_SPF_SLOTS];
static int ios_spf_slot_state;   /* 0 not tried, 1 ready, -1 failed */

static mach_vm_address_t ios_subpage_slot_claim( int *idx )
{
    int i, st = __atomic_load_n( &ios_spf_slot_state, __ATOMIC_ACQUIRE );

    if (!st)
    {
        mach_vm_address_t base = 0;
        int expect = 0;
        if (mach_vm_allocate( mach_task_self(), &base, (mach_vm_size_t)IOS_SPF_SLOTS * IOS_SPF_SLOT_SIZE,
                              VM_FLAGS_ANYWHERE ) == KERN_SUCCESS)
        {
            mach_vm_protect( mach_task_self(), base, (mach_vm_size_t)IOS_SPF_SLOTS * IOS_SPF_SLOT_SIZE, FALSE, VM_PROT_NONE );
            if (__atomic_compare_exchange_n( &ios_spf_slot_state, &expect, 2, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE ))
            {
                ios_spf_slot_base = base;
                __atomic_store_n( &ios_spf_slot_state, 1, __ATOMIC_RELEASE );
            }
            else mach_vm_deallocate( mach_task_self(), base, (mach_vm_size_t)IOS_SPF_SLOTS * IOS_SPF_SLOT_SIZE );
        }
        else __atomic_store_n( &ios_spf_slot_state, -1, __ATOMIC_RELEASE );
        st = __atomic_load_n( &ios_spf_slot_state, __ATOMIC_ACQUIRE );
    }
    if (st != 1) return 0;   /* failed, or another thread is still publishing it: emulate next time */
    for (i = 0; i < IOS_SPF_SLOTS; i++)
        if (!__atomic_exchange_n( &ios_spf_slot_busy[i], 1, __ATOMIC_ACQUIRE ))
        {
            *idx = i;
            return ios_spf_slot_base + (mach_vm_address_t)i * IOS_SPF_SLOT_SIZE;
        }
    return 0;
}

static void ios_subpage_slot_release( int idx, mach_vm_address_t slot, mach_vm_size_t mapped )
{
    mach_vm_address_t a = slot;
    /* drop the alias: fresh anonymous memory over the same range, inaccessible */
    if (mapped &&
        mach_vm_allocate( mach_task_self(), &a, (mach_vm_size_t)mapped, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE ) == KERN_SUCCESS)
        mach_vm_protect( mach_task_self(), a, mapped, FALSE, VM_PROT_NONE );
    __atomic_store_n( &ios_spf_slot_busy[idx], 0, __ATOMIC_RELEASE );
}

/* Perform the decoded access at `ea` through a second mapping. 1 on success, 0 on failure, -1 when every alias slot
 * is in use right now (a transient condition: the caller retries the instruction). */
static int ios_subpage_emulate( const spx_insn *d, spx_regs *regs, uintptr_t ea, uint32_t len, int need, const char **why )
{
    uintptr_t lo = ea & ~(uintptr_t)(SPF_HOST_PAGE - 1), hi = (ea + len - 1) & ~(uintptr_t)(SPF_HOST_PAGE - 1);
    mach_vm_size_t size = hi - lo + SPF_HOST_PAGE;
    vm_prot_t want = need == SPF_NEED_WRITE ? (VM_PROT_READ | VM_PROT_WRITE) : VM_PROT_READ, cur = 0, max = 0;
    mach_vm_address_t slot, a;
    uintptr_t anon;
    int idx = -1, ok;

    /* an anonymous JIT alias already has a writable view: use it, as the alias store emulator does */
    anon = ios_jit_anon_alias_lookup( ea );
    if (anon && ios_jit_anon_alias_lookup( ea + len - 1 ) == anon + len - 1)
    {
        ok = spx_execute( d, regs, ea, (uint8_t *)anon, ios_subpage_zva_bytes() );
        if (!ok) *why = "the instruction could not be performed (SIMD state missing or misaligned atomic)";
        return ok;
    }
    if (size > IOS_SPF_SLOT_SIZE) { *why = "access spans more than two host pages"; return 0; }
    if (!(slot = ios_subpage_slot_claim( &idx )))
    {
        if (__atomic_load_n( &ios_spf_slot_state, __ATOMIC_ACQUIRE ) == -1) { *why = "no alias slots (reservation failed)"; return 0; }
        *why = "every alias slot is in use";
        return -1;
    }
    a = slot;
    if (mach_vm_remap( mach_task_self(), &a, (mach_vm_size_t)size, (mach_vm_offset_t)0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, mach_task_self(),
                       (mach_vm_address_t)lo, FALSE, &cur, &max, VM_INHERIT_NONE ) != KERN_SUCCESS || a != slot)
    {
        ios_subpage_slot_release( idx, slot, size );
        *why = "mach_vm_remap refused";
        return 0;
    }
    if ((max & want) != want ||
        ((cur & want) != want && mach_vm_protect( mach_task_self(), slot, size, FALSE, want ) != KERN_SUCCESS))
    {
        ios_subpage_slot_release( idx, slot, size );
        *why = "the mapping's max protection does not allow the access";
        return 0;
    }
    ok = spx_execute( d, regs, ea, (uint8_t *)(uintptr_t)(slot + (ea - lo)), ios_subpage_zva_bytes() );
    ios_subpage_slot_release( idx, slot, size );
    if (!ok) *why = "the instruction could not be performed (SIMD state missing or misaligned atomic)";
    return ok;
}

/* ---- [subpage-exc]: what the guest is given, and what its handler does --------------------------------------- */

#define IOS_SPF_EXC_TRACK 16
static struct { uint32_t tid, ms; uint64_t rip, addr; } ios_spf_exc[IOS_SPF_EXC_TRACK];
static unsigned ios_spf_exc_n;

static void ios_subpage_exc_raise( unsigned tid, uint64_t host_pc, uint64_t rip, const EXCEPTION_RECORD *rec,
                                   const char *verdict )
{
    unsigned n;
    if (!ios_subpage_diag_on) return;
    n = __atomic_add_fetch( &ios_spf_exc_n, 1, __ATOMIC_RELAXED );
    if (n > 10) return;
    dprintf( 2, "[subpage-exc] ml2331 #%u tid=%04x raising %08x flags=%#x params=%u [0]=%llu(%s) [1]=%#llx to the guest; "
                "ExceptionAddress=%p host pc=%#llx, guest RIP=%#llx (FEX rebuilds ExceptionAddress and CONTEXT.Rip from "
                "it) verdict=%s\n",
             n, tid, (unsigned)rec->ExceptionCode, (unsigned)rec->ExceptionFlags, (unsigned)rec->NumberParameters,
             (unsigned long long)rec->ExceptionInformation[0],
             rec->ExceptionInformation[0] == EXCEPTION_WRITE_FAULT ? "write" :
             rec->ExceptionInformation[0] == EXCEPTION_EXECUTE_FAULT ? "execute" : "read",
             (unsigned long long)rec->ExceptionInformation[1], rec->ExceptionAddress, (unsigned long long)host_pc,
             (unsigned long long)rip, verdict );
    ios_spf_exc[n % IOS_SPF_EXC_TRACK].tid = tid;
    ios_spf_exc[n % IOS_SPF_EXC_TRACK].rip = rip;
    ios_spf_exc[n % IOS_SPF_EXC_TRACK].addr = rec->ExceptionInformation[1];
    ios_spf_exc[n % IOS_SPF_EXC_TRACK].ms = ios_subpage_now_ms();
}

/* NtContinueEx (server_ios.c): a thread that was just given one of those access violations continues. Report where:
 * the same RIP means the handler retries the faulting instruction (usually after changing the protection, which
 * [subpage-prot] shows), another RIP means it skipped or redirected. Log only, first 10. */
void ios_subpage_exc_continue( unsigned tid, uint64_t pc )
{
    static unsigned said;
    uint32_t now;
    int i;

    if (!ios_subpage_diag_on || !__atomic_load_n( &ios_spf_exc_n, __ATOMIC_RELAXED ) ||
        __atomic_load_n( &said, __ATOMIC_RELAXED ) >= 10) return;
    now = ios_subpage_now_ms();
    for (i = 0; i < IOS_SPF_EXC_TRACK; i++)
    {
        if (ios_spf_exc[i].tid != tid || now - ios_spf_exc[i].ms > 2000) continue;
        ios_spf_exc[i].tid = 0;
        if (__atomic_add_fetch( &said, 1, __ATOMIC_RELAXED ) > 10) return;
        dprintf( 2, "[subpage-exc] ml2331 tid=%04x handler continues at %#llx after the access violation at RIP %#llx "
                    "(addr %#llx): %s\n", tid, (unsigned long long)pc, (unsigned long long)ios_spf_exc[i].rip,
                 (unsigned long long)ios_spf_exc[i].addr,
                 pc == ios_spf_exc[i].rip ? "retries the same instruction" : "resumes elsewhere" );
        return;
    }
}

/* ---- the decision ---------------------------------------------------------------------------------------------- */

struct ios_spf_ctx
{
    const char *path;          /* "mach", "bus", "segv" */
    spx_regs    regs;          /* pointers into the thread state being resumed */
    uintptr_t   fault_addr;    /* (not "far": Wine's minwindef.h defines that name as a macro) */
    uint32_t    esr;           /* the fault's ESR; 0 when not known */
    unsigned    tid;
    uint64_t    who;           /* the faulting thread, for the retry limit (Mach thread port, or pthread_self) */
    int         allow_resume;  /* 0: report only (a JIT-pool pc on the signal path cannot be resumed safely) */
    int         allow_raise;   /* the caller can raise a fired guard page itself (IOS_SPF_RAISE) */
    EXCEPTION_RECORD *rec;     /* corrected in place when the fault goes to the guest */
    int         quiet;         /* a repeat of the fault just judged (the Mach path's debounce): no [subpage-diag] */
    int         defer;         /* count the fault as raised only when the caller dispatches it (ios_subpage_mach_raised) */
    int         simd_changed;  /* out: a V register was written (the Mach path must set the NEON state) */
    /* out, with defer: what to report if the fault is raised */
    struct spf_slot *r_slot;
    int         r_false, r_set;
    uint64_t    r_rip, r_info1;   /* r_info1: ExceptionInformation[1] of the record as corrected here */
    const char *r_verdict;
};

/* The fault goes to the guest: count it on its host page ([subpage-storm]) and show the record ([subpage-exc]). */
static void ios_subpage_raised( struct ios_spf_ctx *c, struct spf_slot *slot, int was_false, uint64_t rip,
                                const char *verdict )
{
    if (c->defer)
    {
        c->r_slot = slot; c->r_false = was_false; c->r_rip = rip; c->r_verdict = verdict; c->r_set = 1;
        c->r_info1 = c->rec->ExceptionInformation[1];
        return;
    }
    ios_subpage_note_delivered( slot, c->fault_addr & ~(uintptr_t)(SPF_HOST_PAGE - 1), was_false );
    ios_subpage_exc_raise( c->tid, *c->regs.pc, rip, c->rec, verdict );
}

#define IOS_SPF_DIAG( ev, pg, res, slot ) do { if (!c->quiet) ios_subpage_diag( ev, pg, res, slot ); } while (0)

/* May this fault be resumed at the same instruction once more? 0 when it keeps coming back (spf_retry_note). */
static int ios_subpage_may_retry( const struct ios_spf_ctx *c, uint64_t pc, uint32_t now )
{
    return spf_retry_note( ios_spf_retry, spf_retry_key( c->who, pc, c->fault_addr ), now ) <= SPF_RETRY_LIMIT;
}

static int ios_subpage_fix_fault( struct ios_spf_ctx *c )
{
    struct ios_subpage_event ev;
    struct spf_pages pg;
    struct spf_result res;
    struct spf_slot *slot;
    spx_insn d;
    uint32_t insn = 0, now;
    uint64_t pc = *c->regs.pc;
    uintptr_t host_page = c->fault_addr & ~(uintptr_t)(SPF_HOST_PAGE - 1);
    int kind, strategy, verdict_false, r;
    const char *why = "";
    char action[160];

    if (!ios_subpage_layout_ok() || !c->rec) return IOS_SPF_DECLINE;
    if (c->rec->ExceptionInformation[0] == EXCEPTION_EXECUTE_FAULT) return IOS_SPF_DECLINE;   /* guest pages never need host EXEC */
    if (!spf_esr_page_fault( c->esr )) return IOS_SPF_DECLINE;   /* alignment fault, external abort...: not a page fault */

    memset( &ev, 0, sizeof(ev) );
    ev.path = c->path;
    ev.fault_addr = c->fault_addr;
    ev.host_pc = pc;
    ev.tid = c->tid;
    ev.guest_rip = ios_subpage_guest_rip( pc, c->regs.x[28] );
    now = ios_subpage_now_ms();
    ios_subpage_summary( now );

    if (!ios_fault_read_insn( pc, &insn )) return IOS_SPF_DECLINE;
    ev.insn = insn;
    kind = spx_decode( insn, &d );
    ev.insn_kind = spx_kind_name( &d );
    if (kind == SPX_NONE)
    {
        ev.action = "left alone: not a load/store this fix decodes";
        IOS_SPF_DIAG( &ev, NULL, NULL, spf_slot_get( &ios_subpage_table, host_page ) );
        return IOS_SPF_DECLINE;
    }
    if (d.simd && !c->regs.v)
    {
        ev.action = "left alone: SIMD state not available";
        IOS_SPF_DIAG( &ev, NULL, NULL, spf_slot_get( &ios_subpage_table, host_page ) );
        return IOS_SPF_DECLINE;
    }
    ev.ea = (uintptr_t)spx_address( &d, &c->regs, ios_subpage_zva_bytes() );
    ev.len = kind == SPX_EXCL ? d.len : spx_length( &d, ios_subpage_zva_bytes() );
    ev.need = (kind == SPX_EXCL ? !((insn >> 22) & 1) : spx_writes( &d )) ? SPF_NEED_WRITE : SPF_NEED_READ;

    /* the decode must agree with the fault: FAR inside the access (some cores report it 64-byte aligned down) */
    if (!ev.len || ev.len > SPF_HOST_PAGE || c->fault_addr < (ev.ea & ~(uintptr_t)63) || c->fault_addr >= ev.ea + ev.len ||
        ios_subpage_peek( ev.ea, ev.len, &pg ))
    {
        ev.action = "left alone: the decoded address does not contain the fault address";
        IOS_SPF_DIAG( &ev, NULL, NULL, spf_slot_get( &ios_subpage_table, host_page ) );
        return IOS_SPF_DECLINE;
    }

    spf_classify( &pg, ev.ea, ev.len, ev.need, ios_subpage_policy, &res );
    slot = spf_slot_get( &ios_subpage_table, host_page );
    verdict_false = res.verdict == SPF_RELAX || res.verdict == SPF_EMULATE;

    if (ios_subpage_fix_on)
    {
        /* the record the guest gets if this goes on: the access kind from the instruction, the first byte Windows
         * would refuse (a straddling access whose first page is fine faults at the second page's first byte) */
        c->rec->ExceptionInformation[0] = ev.need == SPF_NEED_WRITE ? EXCEPTION_WRITE_FAULT : EXCEPTION_READ_FAULT;
        if (res.verdict == SPF_GENUINE && res.bad_addr > c->fault_addr) c->rec->ExceptionInformation[1] = res.bad_addr;

        /* the access runs from an accessible 4 KB page into a guard page: Windows fires that guard page, once */
        if (res.verdict == SPF_GENUINE && res.refuse == SPF_REFUSE_GUARD && c->allow_raise &&
            ios_subpage_guard_fire( res.bad_addr ))
        {
            c->rec->ExceptionCode = STATUS_GUARD_PAGE_VIOLATION;
            c->rec->ExceptionInformation[1] = res.bad_addr;
            ev.action = "raised STATUS_GUARD_PAGE_VIOLATION: the access runs into a guard page, which fired";
            IOS_SPF_DIAG( &ev, &pg, &res, slot );
            return IOS_SPF_RAISE;
        }
    }

    if (res.verdict == SPF_GENUINE || !ios_subpage_fix_on || !c->allow_resume)
    {
        snprintf( action, sizeof(action), "%s", res.verdict == SPF_GENUINE ? "raised (Windows faults too)" :
                  !ios_subpage_fix_on ? "raised: FALSE FAULT, fix off (MADEIRA_SUBPAGE_FIX=0)" :
                  "raised: FALSE FAULT, JIT-pool pc cannot be resumed from a signal" );
        ev.action = action;
        IOS_SPF_DIAG( &ev, &pg, &res, slot );
        if (res.verdict != SPF_RETRY)
            ios_subpage_raised( c, slot, verdict_false, ev.guest_rip, res.verdict == SPF_GENUINE ? "genuine" :
                                !ios_subpage_fix_on ? "FALSE (fix off)" : "FALSE (JIT-pool pc on the signal path)" );
        return IOS_SPF_DECLINE;
    }

    if (res.verdict == SPF_RETRY)
    {
        if (ios_subpage_may_retry( c, pc, now ))
        {
            ev.action = "retried: the host allows it now";
            IOS_SPF_DIAG( &ev, &pg, &res, slot );
            return IOS_SPF_RETRY;
        }
        ev.action = "left alone: the host allows the access, yet it keeps faulting (retry limit)";
        IOS_SPF_DIAG( &ev, &pg, &res, slot );
        ios_subpage_raised( c, slot, 1, ev.guest_rip, "FALSE (retry limit)" );
        return IOS_SPF_DECLINE;
    }

    strategy = spf_strategy( &res, ios_subpage_emulate_on, spf_is_volatile( slot ) );
    /* an exclusive monitor cannot be emulated: relax, unless that would disarm a guard page or hide a code write */
    if (kind == SPX_EXCL) strategy = (res.why & SPF_WHY_NEVER_RELAX) ? -1 : SPF_RELAX;

    if (strategy == SPF_RELAX)
    {
        r = ios_subpage_relax( ev.ea, ev.len, ev.need, &pg );
        if (!r)
        {
            if (ios_subpage_may_retry( c, pc, now ))
            {
                int became = spf_note_relax( slot, now );
                snprintf( action, sizeof(action), "relaxed the host page%s%s", kind == SPX_EXCL ? " (exclusive access)" : "",
                          res.stricter ? " (a stricter sibling is no longer enforced by the host)" : "" );
                ev.action = action;
                IOS_SPF_DIAG( &ev, &pg, &res, slot );
                if (became)
                    dprintf( 2, "[subpage-fix] ml2331 volatile page %#lx: more than %u relax/re-protect cycles in one second; "
                                "%s from now on\n", (unsigned long)host_page, SPF_VOLATILE_RELAXES,
                             ios_subpage_emulate_on ? "its false faults are emulated" : "relaxing anyway (MADEIRA_SUBPAGE_EMULATE=0)" );
                return IOS_SPF_RETRY;
            }
            r = -8;   /* relaxed, yet the fault keeps coming back */
        }
        if (kind == SPX_EXCL || !ios_subpage_emulate_on)
        {
            /* -6 virtual_mutex busy, -7 the page changed since it was judged: transient, judge it again */
            if ((r == -6 || r == -7) && ios_subpage_may_retry( c, pc, now ))
            {
                snprintf( action, sizeof(action), "retried: relax deferred (%s)", r == -6 ? "virtual_mutex busy" : "the page changed" );
                ev.action = action;
                IOS_SPF_DIAG( &ev, &pg, &res, slot );
                return IOS_SPF_RETRY;
            }
            snprintf( action, sizeof(action), "raised: FALSE FAULT, relax refused (%d)", r );
            ev.action = action;
            IOS_SPF_DIAG( &ev, &pg, &res, slot );
            ios_subpage_raised( c, slot, 1, ev.guest_rip, "FALSE (relax refused)" );
            return IOS_SPF_DECLINE;
        }
        strategy = SPF_EMULATE;   /* the host page cannot be opened (pool page, max protection, busy): emulate instead */
    }

    if (strategy == SPF_EMULATE && kind != SPX_EXCL)
    {
        r = ios_subpage_emulate( &d, &c->regs, ev.ea, ev.len, ev.need, &why );
        if (r > 0)
        {
            static unsigned long fixed_n;
            spf_note_emulated( slot );
            if (ev.need == SPF_NEED_WRITE) ios_subpage_note_write( ev.ea, ev.len );
            *c->regs.pc = pc + 4;
            c->simd_changed = d.simd && !spx_writes( &d );
            ev.action = "emulated";
            IOS_SPF_DIAG( &ev, &pg, &res, slot );
            if (ios_subpage_diag_on && ios_sig_storm_gate( &fixed_n ))
                dprintf( 2, "[subpage-fix] ml2331 #%lu emulated a %u-byte %s at %#lx (host page %#lx, stricter sibling: %s) "
                            "pc=%#llx rip=%#llx\n", fixed_n, ev.len, ev.insn_kind,
                         (unsigned long)ev.ea, (unsigned long)(ev.ea & ~(uintptr_t)(SPF_HOST_PAGE - 1)),
                         (res.why & SPF_WHY_GUARD) ? "guard" : (res.why & SPF_WHY_TRAP) ? "exec/trap" :
                         (res.why & SPF_WHY_NOACCESS) ? "no-access" : (res.why & SPF_WHY_WATCH) ? "write-watch" :
                         (res.why & SPF_WHY_READONLY) ? "read-only" : "none", (unsigned long long)pc,
                         (unsigned long long)ev.guest_rip );
            return IOS_SPF_EMULATED;
        }
        if (r < 0 && ios_subpage_may_retry( c, pc, now ))
        {
            ev.action = "retried: every alias slot was in use";
            IOS_SPF_DIAG( &ev, &pg, &res, slot );
            return IOS_SPF_RETRY;
        }
    }
    else if (!why[0])
        why = kind == SPX_EXCL ? "exclusive access beside a guard page or FEX-protected code" :
                                 "a guard page or FEX-protected code beside it, and emulation off";

    snprintf( action, sizeof(action), "raised: FALSE FAULT, not resolved (%s)", why );
    ev.action = action;
    IOS_SPF_DIAG( &ev, &pg, &res, slot );
    ios_subpage_raised( c, slot, 1, ev.guest_rip, "FALSE (not resolved)" );
    return IOS_SPF_DECLINE;
}

/* ---- the three callers ----------------------------------------------------------------------------------------- */

/* Mach exception server. `mc` is the fabricated machine context of the suspended thread (mc->__ss mirrors *state,
 * mc->__ns the NEON state when have_neon, mc->__es the exception state). Returns IOS_SPF_EMULATED with mc->__ss
 * advanced (the caller copies it to *state; this sets the NEON state itself when a V register changed),
 * IOS_SPF_RETRY, IOS_SPF_RAISE (the caller dispatches `rec` at once) or IOS_SPF_DECLINE. */
static struct ios_spf_ctx ios_spf_mach_last;   /* the Mach server is one thread */

static int ios_subpage_mach( thread_t thread, struct __darwin_mcontext64 *mc, int have_neon, EXCEPTION_RECORD *rec,
                             uintptr_t thread_teb )
{
    static uint64_t last_key;
    struct ios_spf_ctx c;
    uint64_t pc = mc->__ss.__pc;
    uint64_t key = ((uint64_t)thread << 48) ^ pc ^ ((uint64_t)rec->ExceptionInformation[1] << 1);
    int r;

    memset( &c, 0, sizeof(c) );
    c.quiet = key == last_key;
    c.defer = 1;
    last_key = key;
    c.path = "mach";
    c.regs.x = mc->__ss.__x;
    c.regs.fp = &mc->__ss.__fp;
    c.regs.lr = &mc->__ss.__lr;
    c.regs.sp = &mc->__ss.__sp;
    c.regs.pc = &mc->__ss.__pc;
    c.regs.v = have_neon ? mc->__ns.__v : NULL;
    c.fault_addr = (uintptr_t)rec->ExceptionInformation[1];
    c.esr = (uint32_t)mc->__es.__esr;
    c.tid = thread_teb ? *(volatile unsigned int *)((char *)thread_teb + 0x48) : 0;
    c.who = (uint64_t)thread;
    c.allow_resume = 1;
    /* a fired guard page is dispatched by the caller only where it dispatches guest exceptions at all (its guest-pc
     * gate); elsewhere the signal path sees the fault and fires the guard itself */
    c.allow_raise = ios_subpage_pc_in_pool( pc ) || ios_jit_low_contains( (uintptr_t)pc ) || pc < 0x100000000ULL ||
                    (pc >= 0x7000000000ULL && pc < 0x7400000000ULL);
    c.rec = rec;
    r = ios_subpage_fix_fault( &c );
    if (r == IOS_SPF_EMULATED && c.simd_changed)
        thread_set_state( thread, ARM_NEON_STATE64, (thread_state_t)&mc->__ns, ARM_NEON_STATE64_COUNT );
    if (r != IOS_SPF_DECLINE) last_key = 0;   /* resolved: the next fault here is a new one */
    ios_spf_mach_last = c;
    ios_spf_mach_last.regs.pc = NULL;      /* points into the caller's frame */
    ios_spf_mach_last.rec = NULL;
    return r;
}

/* The Mach path is about to hand this access violation to the guest (after its gate and debounce): report it once.
 * The record must be the one judged: same code, same (corrected) address. */
static void ios_subpage_mach_raised( thread_t thread, uint64_t pc, EXCEPTION_RECORD *rec )
{
    struct ios_spf_ctx *c = &ios_spf_mach_last;
    if (!c->r_set || rec->ExceptionCode != STATUS_ACCESS_VIOLATION || c->r_info1 != (uint64_t)rec->ExceptionInformation[1])
        return;
    c->r_set = 0;
    ios_subpage_note_delivered( c->r_slot, c->fault_addr & ~(uintptr_t)(SPF_HOST_PAGE - 1), c->r_false );
    ios_subpage_exc_raise( c->tid, pc, c->r_rip, rec, c->r_verdict );
    (void)thread;
}

/* bus_handler / segv_handler, on the faulting thread. Returns IOS_SPF_EMULATED (PC advanced in the context),
 * IOS_SPF_RETRY, IOS_SPF_RAISE (a guard page fired: rec now says STATUS_GUARD_PAGE_VIOLATION) or IOS_SPF_DECLINE.
 * A JIT-pool pc is only reported: resuming it from a signal goes through the x18 trampoline, which clobbers x17
 * (FEX's call-return stack pointer); the Mach path resolves those. */
static int ios_subpage_signal( ucontext_t *uc, EXCEPTION_RECORD *rec, const char *path )
{
    struct ios_spf_ctx c;
    TEB *teb = NtCurrentTeb();

    if (rec->ExceptionCode != STATUS_ACCESS_VIOLATION || rec->NumberParameters < 2) return IOS_SPF_DECLINE;
    memset( &c, 0, sizeof(c) );
    c.path = path;
    c.regs.x = uc->uc_mcontext->__ss.__x;
    c.regs.fp = &uc->uc_mcontext->__ss.__fp;
    c.regs.lr = &uc->uc_mcontext->__ss.__lr;
    c.regs.sp = &uc->uc_mcontext->__ss.__sp;
    c.regs.pc = &uc->uc_mcontext->__ss.__pc;
    c.regs.v = uc->uc_mcontext->__ns.__v;   /* the kernel restores the NEON state from here on return */
    c.fault_addr = (uintptr_t)rec->ExceptionInformation[1];
    c.esr = (uint32_t)uc->uc_mcontext->__es.__esr;
    c.tid = teb ? (unsigned)(ULONG_PTR)teb->ClientId.UniqueThread : 0;
    c.who = (uint64_t)(uintptr_t)pthread_self();
    c.allow_resume = !ios_subpage_pc_in_pool( uc->uc_mcontext->__ss.__pc ) && !ios_jit_low_contains( uc->uc_mcontext->__ss.__pc );
    c.allow_raise = 1;   /* both handlers raise `rec` themselves */
    c.rec = rec;
    return ios_subpage_fix_fault( &c );
}
