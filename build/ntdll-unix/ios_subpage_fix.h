/* ml2331: false guest access faults from 4 KB Windows pages on 16 KB iOS host pages -- the decision layer.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * THE PROBLEM
 * -----------
 * Windows protects memory per 4 KB page; the iOS host per 16 KB page. Wine keeps one vprot byte per 4 KB page
 * (pages_vprot) and gives the host page a protection computed from its four bytes (get_host_page_vprot ORs them,
 * get_unix_prot turns the result into PROT_*; mprotect_exec then narrows it further for executable content: on TXM a
 * page that carries EXEC anywhere ends up R-X behind a JIT-pool alias or R-- as an already-copied image). So the host
 * page can refuse an access that the guest's OWN 4 KB page allows:
 *   - a sibling 4 KB page carries PAGE_GUARD (the whole host page is PROT_NONE);
 *   - a sibling became executable (FEX write-protects each 4 KB code page it translates with PAGE_EXECUTE_READ /
 *     PAGE_READONLY; an EXEC bit in the union narrows the whole host page to R-X or R--);
 *   - something changed the host protection behind Wine's back.
 * Under Windows that access succeeds. Here the fault reaches the guest as STATUS_ACCESS_VIOLATION; FEX does not own the
 * sibling (InvalidationTracker::HandleRWXAccessViolation only claims addresses inside its own 4 KB RWX intervals), so
 * it rethrows. A program that writes its .data next to code FEX is tracking then sees thousands of access violations a
 * second (the 237,000-fault storm of the report this fix answers) and its writes are lost.
 *
 * WHAT THIS HEADER DECIDES
 * ------------------------
 * spf_classify() looks at the vprot bytes of every 4 KB page the access touches and of their siblings in the same
 * host page(s), at the access kind (read or write, from the decoded instruction, never from the fault's WnR bit which
 * misreports release atomics) and at the observed host protection, and says:
 *   SPF_GENUINE   a touched 4 KB page does not allow the access (or is uncommitted, or a guard page): Windows faults
 *                 too, deliver it unchanged. `bad_addr` is the first guest-inaccessible byte, which is what Windows
 *                 reports in ExceptionInformation[1].
 *   SPF_RETRY     the host allows it now (another thread fixed the page between the fault and this check): resume.
 *   SPF_RELAX     a false fault and no sibling would lose a protection the host enforces today: let the host page
 *                 grant the access (strategy R) and resume at the same instruction.
 *   SPF_EMULATE   a false fault, but a sibling is stricter (guard page, read-only, no-access, write-watched, FEX's
 *                 write protection): keep the host page as it is and perform this one access (strategy E,
 *                 ios_subpage_emu.h), then resume at the next instruction.
 *
 * MADEIRA_SUBPAGE_POLICY selects what "stricter" may cost:
 *   intersect (default)  a sibling's protection is never weakened: any stricter sibling means SPF_EMULATE.
 *   union                the host page may grant what any of its 4 KB pages grants (get_host_page_vprot's union, as
 *                        on every host page without EXEC), so read-only, no-access and write-watched siblings are
 *                        relaxed with the rest. A sibling GUARD page or a code page FEX write-protects (EXEC without
 *                        WRITE) still forces SPF_EMULATE: relaxing would disarm the guard or hide the code write FEX
 *                        must see, and before this fix such host pages were never opened either.
 * Neither policy changes what NtQueryVirtualMemory reports: only the host protection and the faulting thread's
 * registers are touched, never pages_vprot (the guard sub-page clears its own GUARD bit, as Windows does).
 *
 * THRASH GUARD
 * ------------
 * A relax that is undone again (FEX re-protects the page after every translation, the guest flips it) would fault,
 * relax, fault, relax. spf_note() counts relaxes per host page in one-second windows; more than SPF_VOLATILE_RELAXES in
 * one window marks the page volatile: it is not relaxed again, every later false fault on it is emulated, and
 * [subpage-fix] says so once. (A FEX-side remedy, host-page-aware SMC tracking, is specified in
 * docs/subpage-fix/FEX-SPEC.md; this tree does not change FEX.)
 *
 * No Wine type, no Mach type, no libc call except what the caller passes in: async-signal-safe, lock-free, and
 * tests/host/check-subpage-fix.py compiles it on its own.
 */
#ifndef IOS_SUBPAGE_FIX_H
#define IOS_SUBPAGE_FIX_H

#include <stdint.h>
#include <stddef.h>

/* Wine's vprot bits (virtual_ios.c; it static-asserts that they match). */
#define SPF_VPROT_READ       0x01
#define SPF_VPROT_WRITE      0x02
#define SPF_VPROT_EXEC       0x04
#define SPF_VPROT_WRITECOPY  0x08
#define SPF_VPROT_GUARD      0x10
#define SPF_VPROT_COMMITTED  0x20
#define SPF_VPROT_WRITEWATCH 0x40

/* Host protection bits as PROT_* (the caller converts VM_PROT_*; both are R=1 W=2 X=4 on Darwin). */
#define SPF_PROT_READ  1
#define SPF_PROT_WRITE 2
#define SPF_PROT_EXEC  4

#define SPF_GUEST_PAGE      0x1000u
#define SPF_HOST_PAGE       0x4000u
#define SPF_SUBS            (SPF_HOST_PAGE / SPF_GUEST_PAGE)
#define SPF_MAX_HOST_PAGES  2            /* an access of at most 64 bytes spans at most two host pages */
#define SPF_MAX_SUBS        (SPF_SUBS * SPF_MAX_HOST_PAGES)

enum spf_need   { SPF_NEED_READ = 1, SPF_NEED_WRITE = 2 };
enum spf_policy { SPF_POLICY_INTERSECT = 0, SPF_POLICY_UNION = 1 };
enum spf_verdict { SPF_GENUINE = 0, SPF_RETRY, SPF_RELAX, SPF_EMULATE };

/* why a sibling counts as stricter (bit mask, for the log) */
#define SPF_WHY_GUARD      0x01
#define SPF_WHY_NOACCESS   0x02
#define SPF_WHY_READONLY   0x04
#define SPF_WHY_WATCH      0x08
#define SPF_WHY_TRAP       0x10   /* EXEC without WRITE: looks like FEX's SMC write protection (or plain code) */
#define SPF_WHY_NEVER_RELAX (SPF_WHY_GUARD | SPF_WHY_TRAP)   /* siblings the host page is never opened across */

/* why a touched page refuses (SPF_GENUINE) */
enum spf_refuse { SPF_REFUSE_NONE = 0, SPF_REFUSE_UNCOMMITTED, SPF_REFUSE_GUARD, SPF_REFUSE_NOACCESS, SPF_REFUSE_READONLY };

/* What the caller knows about the memory around the fault. */
struct spf_pages
{
    uintptr_t base;                  /* first host page (16 KB aligned) */
    unsigned  nhost;                 /* 1 or 2 host pages */
    uint8_t   vprot[SPF_MAX_SUBS];   /* the 4 KB vprot bytes of those host pages, in address order */
    int       host_prot[SPF_MAX_HOST_PAGES];   /* observed host cur protection per host page, -1 if unknown */
};

struct spf_result
{
    int       verdict;
    int       refuse;                /* SPF_GENUINE: why */
    uintptr_t bad_addr;              /* SPF_GENUINE: first guest-inaccessible byte of the access */
    unsigned  stricter;              /* bit i: 4 KB page i of `pages` is a stricter sibling */
    unsigned  why;                   /* SPF_WHY_* of all stricter siblings */
    unsigned  touched;               /* bit i: 4 KB page i is touched by the access */
};

/* Does one 4 KB vprot byte allow this access under Windows semantics?  PAGE_EXECUTE is readable on x86-64 Windows
 * (the hardware has no execute-only pages), and Wine's get_unix_prot maps EXEC to R|X, so EXEC counts as readable. */
static inline int spf_sub_refuses( uint8_t v, int need )
{
    if (!(v & SPF_VPROT_COMMITTED)) return SPF_REFUSE_UNCOMMITTED;
    if (v & SPF_VPROT_GUARD) return SPF_REFUSE_GUARD;
    if (need == SPF_NEED_WRITE)
    {
        if (v & (SPF_VPROT_WRITE | SPF_VPROT_WRITECOPY)) return SPF_REFUSE_NONE;
        return (v & (SPF_VPROT_READ | SPF_VPROT_EXEC)) ? SPF_REFUSE_READONLY : SPF_REFUSE_NOACCESS;
    }
    if (v & (SPF_VPROT_READ | SPF_VPROT_WRITE | SPF_VPROT_WRITECOPY | SPF_VPROT_EXEC)) return SPF_REFUSE_NONE;
    return SPF_REFUSE_NOACCESS;
}

/* Is an untouched sibling stricter than what relaxing the host page for this access would give it?
 * Uncommitted siblings are not: the host page already exposes them whenever any sibling is committed (union). */
static inline unsigned spf_sibling_why( uint8_t v, int need )
{
    unsigned why = 0;
    if (!(v & SPF_VPROT_COMMITTED)) return 0;
    if (v & SPF_VPROT_GUARD) why |= SPF_WHY_GUARD;
    if (need == SPF_NEED_WRITE)
    {
        if (v & SPF_VPROT_WRITEWATCH) why |= SPF_WHY_WATCH;
        if (!(v & (SPF_VPROT_WRITE | SPF_VPROT_WRITECOPY)))
        {
            if (!(v & (SPF_VPROT_READ | SPF_VPROT_EXEC))) why |= SPF_WHY_NOACCESS;
            else if (v & SPF_VPROT_EXEC) why |= SPF_WHY_TRAP;
            else why |= SPF_WHY_READONLY;
        }
    }
    else if (!(v & (SPF_VPROT_READ | SPF_VPROT_WRITE | SPF_VPROT_WRITECOPY | SPF_VPROT_EXEC))) why |= SPF_WHY_NOACCESS;
    return why;
}

/* Classify an access of `len` bytes at `ea` (the effective address the decoder computed; the fault address may lie
 * anywhere inside it).  `len` is at least 1 and at most SPF_HOST_PAGE; `pages` must cover [ea, ea + len). */
static inline void spf_classify( const struct spf_pages *pages, uintptr_t ea, uint32_t len, int need, int policy,
                                 struct spf_result *res )
{
    uintptr_t first, last, a;
    unsigned i, nsub = pages->nhost * SPF_SUBS, host_ok = 1;

    res->verdict = SPF_GENUINE;
    res->refuse = SPF_REFUSE_NONE;
    res->bad_addr = ea;
    res->stricter = res->why = res->touched = 0;
    if (!len || pages->nhost < 1 || pages->nhost > SPF_MAX_HOST_PAGES) { res->refuse = SPF_REFUSE_UNCOMMITTED; return; }
    first = ea & ~(uintptr_t)(SPF_GUEST_PAGE - 1);
    last = (ea + len - 1) & ~(uintptr_t)(SPF_GUEST_PAGE - 1);
    if (first < pages->base || last >= pages->base + (uintptr_t)pages->nhost * SPF_HOST_PAGE)
    {
        res->refuse = SPF_REFUSE_UNCOMMITTED;
        return;
    }

    /* 1. every touched 4 KB page must allow the access, in address order (the first refusing one is reported) */
    for (a = first; ; a += SPF_GUEST_PAGE)
    {
        unsigned idx = (unsigned)((a - pages->base) / SPF_GUEST_PAGE);
        int r = spf_sub_refuses( pages->vprot[idx], need );
        res->touched |= 1u << idx;
        if (r)
        {
            res->refuse = r;
            res->bad_addr = a > ea ? a : ea;
            return;
        }
        if (a == last) break;
    }

    /* 2. the host already allows it everywhere the access goes: a race, retry */
    for (i = 0; i < pages->nhost; i++)
    {
        uintptr_t hp = pages->base + (uintptr_t)i * SPF_HOST_PAGE;
        int want = need == SPF_NEED_WRITE ? SPF_PROT_WRITE : SPF_PROT_READ;
        if (hp + SPF_HOST_PAGE <= first || hp > last) continue;   /* host page not touched */
        if (pages->host_prot[i] < 0 || !(pages->host_prot[i] & want)) host_ok = 0;
    }
    if (host_ok) { res->verdict = SPF_RETRY; return; }

    /* 3. siblings of the touched pages inside the touched host pages */
    for (i = 0; i < nsub; i++)
    {
        uintptr_t hp = pages->base + (uintptr_t)(i / SPF_SUBS) * SPF_HOST_PAGE;
        unsigned why;
        if (res->touched & (1u << i)) continue;
        if (hp + SPF_HOST_PAGE <= first || hp > last) continue;
        why = spf_sibling_why( pages->vprot[i], need );
        if (!why) continue;
        res->stricter |= 1u << i;
        res->why |= why;
    }

    if (!res->stricter) res->verdict = SPF_RELAX;
    else if (policy == SPF_POLICY_UNION && !(res->why & SPF_WHY_NEVER_RELAX)) res->verdict = SPF_RELAX;
    else res->verdict = SPF_EMULATE;
}

static inline const char *spf_verdict_name( int v )
{
    switch (v)
    {
    case SPF_GENUINE: return "genuine";
    case SPF_RETRY:   return "retry";
    case SPF_RELAX:   return "relax";
    case SPF_EMULATE: return "emulate";
    }
    return "?";
}

static inline const char *spf_refuse_name( int r )
{
    switch (r)
    {
    case SPF_REFUSE_NONE:        return "allowed";
    case SPF_REFUSE_UNCOMMITTED: return "uncommitted";
    case SPF_REFUSE_GUARD:       return "guard";
    case SPF_REFUSE_NOACCESS:    return "no-access";
    case SPF_REFUSE_READONLY:    return "read-only";
    }
    return "?";
}

/* "RW-" style text for a PROT_* value, into a 4-byte buffer; "???" for -1. */
static inline const char *spf_prot_text( int prot, char buf[4] )
{
    if (prot < 0) { buf[0] = buf[1] = buf[2] = '?'; buf[3] = 0; return buf; }
    buf[0] = (prot & SPF_PROT_READ) ? 'R' : '-';
    buf[1] = (prot & SPF_PROT_WRITE) ? 'W' : '-';
    buf[2] = (prot & SPF_PROT_EXEC) ? 'X' : '-';
    buf[3] = 0;
    return buf;
}

/* Decode one vprot byte for the log: "C.RW.." -> committed, read, write. Letters: C committed, R read, W write,
 * X exec, c write-copy, G guard, w write-watch; '.' for a clear bit. Buffer of 8. */
static inline const char *spf_vprot_text( uint8_t v, char buf[8] )
{
    buf[0] = (v & SPF_VPROT_COMMITTED) ? 'C' : '.';
    buf[1] = (v & SPF_VPROT_READ) ? 'R' : '.';
    buf[2] = (v & SPF_VPROT_WRITE) ? 'W' : '.';
    buf[3] = (v & SPF_VPROT_EXEC) ? 'X' : '.';
    buf[4] = (v & SPF_VPROT_WRITECOPY) ? 'c' : '.';
    buf[5] = (v & SPF_VPROT_GUARD) ? 'G' : '.';
    buf[6] = (v & SPF_VPROT_WRITEWATCH) ? 'w' : '.';
    buf[7] = 0;
    return buf;
}

/* One fault, as the fault path saw and handled it. */
struct ios_subpage_event
{
    const char *path;        /* "mach", "bus", "segv" */
    uintptr_t   fault_addr, ea;  /* (not "far": Wine's minwindef.h defines that name as a macro) */
    uint32_t    len;
    int         need;        /* SPF_NEED_*; 0 when the instruction was not decoded */
    uint64_t    host_pc, guest_rip;
    uint32_t    insn;
    unsigned    tid;
    const char *insn_kind;
    const char *action;      /* what was done: "emulated", "relaxed", "delivered", ... */
};

/* ---- toggles --------------------------------------------------------------------------------------------------- */

/* Boolean switch: unset -> dflt; "0", "off", "false", "no" -> 0; anything else non-empty -> 1. */
static inline int spf_parse_bool( const char *s, int dflt )
{
    if (!s || !*s) return dflt;
    if ((s[0] == '0' && !s[1]) ||
        ((s[0] == 'o' || s[0] == 'O') && (s[1] == 'f' || s[1] == 'F') && (s[2] == 'f' || s[2] == 'F') && !s[3]) ||
        ((s[0] == 'n' || s[0] == 'N') && (s[1] == 'o' || s[1] == 'O') && !s[2]) ||
        ((s[0] == 'f' || s[0] == 'F') && (s[1] == 'a' || s[1] == 'A') && (s[2] == 'l' || s[2] == 'L') &&
         (s[3] == 's' || s[3] == 'S') && (s[4] == 'e' || s[4] == 'E') && !s[5]))
        return 0;
    return 1;
}

/* MADEIRA_SUBPAGE_POLICY: "union" (any case) -> union; unset or anything else -> intersect. */
static inline int spf_parse_policy( const char *s )
{
    static const char u[] = "union";
    int i;
    if (!s) return SPF_POLICY_INTERSECT;
    for (i = 0; u[i]; i++) if ((s[i] | 0x20) != u[i]) return SPF_POLICY_INTERSECT;
    return s[i] ? SPF_POLICY_INTERSECT : SPF_POLICY_UNION;
}

/* MADEIRA_FEX_SMC: "mtrack" or "full" (any case) -> the value for FEX's own FEX_SMCCHECKS; anything else -> NULL.
 * "none" is not accepted here (it turns SMC detection off); FEX itself reads only the words none/mtrack/full, and any
 * other string, "1" and "2" included, means none to it. */
static inline const char *spf_parse_fex_smc( const char *s )
{
    static const char *const words[2] = { "mtrack", "full" };
    unsigned w, i;

    if (!s) return NULL;
    for (w = 0; w < 2; w++)
    {
        for (i = 0; words[w][i] && (s[i] | 0x20) == words[w][i]; i++) ;
        if (!words[w][i] && !s[i]) return words[w];
    }
    return NULL;
}

/* ---- per-host-page bookkeeping (thrash guard, per-page log cap, counters for the summary) ------------------------ */

#define SPF_TABLE           512                 /* host pages tracked at once; a full table loses the statistics, the
                                                   [subpage-storm] line and the thrash guard of further pages */
#define SPF_WINDOW_MS       1000u
#define SPF_VOLATILE_RELAXES 64u                /* more relaxes than this in one window: the page is volatile */
#define SPF_DIAG_PER_PAGE   20u                 /* [subpage-diag] lines per host page */

#define SPF_F_VOLATILE      0x1u
#define SPF_F_VOLATILE_SAID 0x2u

struct spf_slot
{
    uint64_t page;            /* host page address; 0 = free. Claimed once with a CAS, never released. */
    uint32_t window_ms;       /* start of the current one-second window (low 32 bits of a millisecond clock) */
    uint32_t window_relax;    /* relaxes in that window */
    uint32_t flags;           /* SPF_F_* */
    uint32_t diag_lines;      /* [subpage-diag] lines printed for this page */
    uint64_t faults;          /* false faults (relax + emulate) */
    uint64_t emulated;
    uint64_t relaxed;
    uint64_t raised;          /* access violations raised to the guest: genuine ones, and false ones not resolved */
    uint64_t raised_false;    /* of those, the false ones (their 4 KB page allows the access) */
    uint64_t faults_said;     /* `faults` at the last summary */
};

struct spf_table
{
    struct spf_slot slot[SPF_TABLE];
    uint32_t last_summary_ms;
    uint32_t pages_full;      /* lookups that found no free slot */
};

/* Find or claim the slot of host page `page`. NULL when the table is full, and for host page 0 (0 marks a free slot;
 * null-pointer faults land there all the time and must not share a slot with a real page). Lock-free (linear
 * probing, CAS claim). */
static inline struct spf_slot *spf_slot_get( struct spf_table *t, uint64_t page )
{
    unsigned h = (unsigned)((page >> 14) * 2654435761u) % SPF_TABLE, i;

    if (!page) return NULL;
    for (i = 0; i < SPF_TABLE; i++)
    {
        struct spf_slot *s = &t->slot[(h + i) % SPF_TABLE];
        uint64_t cur = __atomic_load_n( &s->page, __ATOMIC_ACQUIRE ), zero = 0;
        if (cur == page) return s;
        if (cur) continue;
        if (__atomic_compare_exchange_n( &s->page, &zero, page, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE )) return s;
        if (zero == page) return s;   /* another thread claimed it for the same page */
    }
    __atomic_add_fetch( &t->pages_full, 1, __ATOMIC_RELAXED );
    return NULL;
}

static inline int spf_is_volatile( const struct spf_slot *s )
{
    return s && (__atomic_load_n( &s->flags, __ATOMIC_RELAXED ) & SPF_F_VOLATILE);
}

/* Count one relax at time `now_ms`. Returns 1 exactly once: when this relax makes the page volatile. */
static inline int spf_note_relax( struct spf_slot *s, uint32_t now_ms )
{
    uint32_t start, n;

    if (!s) return 0;
    __atomic_add_fetch( &s->relaxed, 1, __ATOMIC_RELAXED );
    __atomic_add_fetch( &s->faults, 1, __ATOMIC_RELAXED );
    start = __atomic_load_n( &s->window_ms, __ATOMIC_RELAXED );
    if (now_ms - start >= SPF_WINDOW_MS)
    {
        /* new window: whoever swaps the start resets the count; a lost race only blurs one window's edge */
        if (__atomic_compare_exchange_n( &s->window_ms, &start, now_ms, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED ))
            __atomic_store_n( &s->window_relax, 0, __ATOMIC_RELAXED );
    }
    n = __atomic_add_fetch( &s->window_relax, 1, __ATOMIC_RELAXED );
    if (n <= SPF_VOLATILE_RELAXES) return 0;
    return !(__atomic_fetch_or( &s->flags, SPF_F_VOLATILE, __ATOMIC_RELAXED ) & SPF_F_VOLATILE);
}

static inline void spf_note_emulated( struct spf_slot *s )
{
    if (!s) return;
    __atomic_add_fetch( &s->emulated, 1, __ATOMIC_RELAXED );
    __atomic_add_fetch( &s->faults, 1, __ATOMIC_RELAXED );
}

/* May this page print another [subpage-diag] line? (first SPF_DIAG_PER_PAGE per host page) */
static inline int spf_diag_admit( struct spf_slot *s )
{
    if (!s) return 0;
    return __atomic_add_fetch( &s->diag_lines, 1, __ATOMIC_RELAXED ) <= SPF_DIAG_PER_PAGE;
}

/* Is a summary due (every `period_ms`)? Exactly one caller per period gets 1. */
static inline int spf_summary_due( struct spf_table *t, uint32_t now_ms, uint32_t period_ms )
{
    uint32_t last = __atomic_load_n( &t->last_summary_ms, __ATOMIC_RELAXED );
    if (now_ms - last < period_ms) return 0;
    return __atomic_compare_exchange_n( &t->last_summary_ms, &last, now_ms, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED );
}

/* Effective strategy after the thrash guard and the switches.
 *   emulate_on: MADEIRA_SUBPAGE_EMULATE. With it off, SPF_EMULATE degrades to SPF_RELAX (the sibling's restriction is
 *   dropped, which is the pre-fix behaviour of every page without EXEC) unless a sibling is a guard page or a code page
 *   FEX write-protects, in which case the fault is left alone (-1): a guard page must fire and a code write must reach
 *   FEX, and relaxing would silently disarm both.
 *   A volatile page is never relaxed: SPF_RELAX becomes SPF_EMULATE (when emulation is on). */
static inline int spf_strategy( const struct spf_result *res, int emulate_on, int is_volatile )
{
    int v = res->verdict;
    if (v == SPF_RELAX && is_volatile && emulate_on) return SPF_EMULATE;
    if (v == SPF_EMULATE && !emulate_on) return (res->why & SPF_WHY_NEVER_RELAX) ? -1 : SPF_RELAX;
    return v;
}

/* Is this fault a page fault the host page's protection can explain? The ESR of a data abort (EC 0x24/0x25) with a
 * translation (DFSC 0x04-0x07), access-flag (0x08-0x0B) or permission (0x0C-0x0F) fault status. An alignment fault
 * (0x21), an external abort or anything else keeps its existing handling. 0 (the ESR is not known) is accepted; the
 * retry limit below still bounds what follows. */
static inline int spf_esr_page_fault( uint32_t esr )
{
    unsigned ec = (esr >> 26) & 0x3f, dfsc = esr & 0x3f;
    if (!esr) return 1;
    return (ec == 0x24 || ec == 0x25) && dfsc >= 0x04 && dfsc <= 0x0f;
}

/* ---- retry limit ------------------------------------------------------------------------------------------------
 * Resuming at the same instruction (SPF_RETRY, or after a relax) must end. A fault that comes back at the same
 * thread, instruction and address more than SPF_RETRY_LIMIT times within SPF_RETRY_WINDOW_MS is not one the host
 * page's protection explains (or a relax that does not stick): it is then emulated or left to the existing handling.
 * A livelock refaults within microseconds, so it reaches the limit at once; a loop that meets the same false fault
 * again after the guest re-protected the page does not. Lock-free. When the probe range is full, the entry to reuse
 * is a stale one, else the one with the fewest resumes (a one-off), so a key that keeps coming back keeps its count.
 * Races only miscount. */
#define SPF_RETRY_TRACK     64
#define SPF_RETRY_PROBE     8
#define SPF_RETRY_LIMIT     8u
#define SPF_RETRY_WINDOW_MS 100u

struct spf_retry
{
    uint64_t key;             /* 0 = free */
    uint32_t n, ms, last;     /* resumes in the window, start of the window, last resume */
};

static inline uint64_t spf_retry_key( uint64_t who, uint64_t pc, uint64_t addr )
{
    uint64_t k = (who * 0x9e3779b97f4a7c15ull) ^ (pc * 0xc2b2ae3d27d4eb4full) ^ (addr * 0x165667b19e3779f9ull);
    return k ? k : 1;
}

/* Count one resume of `key` at `now_ms`; returns how many resumes of it the current window holds. */
static inline unsigned spf_retry_note( struct spf_retry *t, uint64_t key, uint32_t now_ms )
{
    unsigned h = (unsigned)(key >> 40) % SPF_RETRY_TRACK, i;
    struct spf_retry *victim = NULL;
    uint32_t victim_n = 0, victim_age = 0;
    uint64_t cur;

    for (i = 0; i < SPF_RETRY_PROBE; i++)
    {
        struct spf_retry *r = &t[(h + i) % SPF_RETRY_TRACK];
        uint32_t age, n;
        cur = __atomic_load_n( &r->key, __ATOMIC_ACQUIRE );
        if (cur == key)
        {
            __atomic_store_n( &r->last, now_ms, __ATOMIC_RELAXED );
            if (now_ms - __atomic_load_n( &r->ms, __ATOMIC_RELAXED ) >= SPF_RETRY_WINDOW_MS)
            {
                __atomic_store_n( &r->ms, now_ms, __ATOMIC_RELAXED );
                __atomic_store_n( &r->n, 1, __ATOMIC_RELAXED );
                return 1;
            }
            return __atomic_add_fetch( &r->n, 1, __ATOMIC_RELAXED );
        }
        age = now_ms - __atomic_load_n( &r->last, __ATOMIC_RELAXED );
        n = (!cur || age >= SPF_RETRY_WINDOW_MS) ? 0 : __atomic_load_n( &r->n, __ATOMIC_RELAXED );
        if (!victim || n < victim_n || (n == victim_n && age > victim_age)) { victim = r; victim_n = n; victim_age = age; }
    }
    cur = __atomic_load_n( &victim->key, __ATOMIC_ACQUIRE );
    if (__atomic_compare_exchange_n( &victim->key, &cur, key, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE ))
    {
        __atomic_store_n( &victim->ms, now_ms, __ATOMIC_RELAXED );
        __atomic_store_n( &victim->last, now_ms, __ATOMIC_RELAXED );
        __atomic_store_n( &victim->n, 1, __ATOMIC_RELAXED );
    }
    return 1;
}

#endif /* IOS_SUBPAGE_FIX_H */
