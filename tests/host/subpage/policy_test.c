/* SPDX-License-Identifier: GPL-3.0-only
 *
 * The ml2331 decision layer (build/ntdll-unix/ios_subpage_fix.h) on its own: which faults are false under Windows
 * semantics, which verdict each policy gives, the first refused byte of a straddling access, the toggles' syntax, the
 * thrash guard and the per-page log cap. Pure C, no Wine, no Mach: runs on any host (CI included).
 * Prints "ok - ..." / "FAIL - ..." and ends with PASS or FAILED.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "ios_subpage_fix.h"

static int failures, checks;
#define CHECK( cond, ... ) do { checks++; if (cond) { printf( "ok - " __VA_ARGS__ ); printf( "\n" ); } \
                                else { failures++; printf( "FAIL - " __VA_ARGS__ ); printf( "  [line %d]\n", __LINE__ ); } } while (0)

#define C   SPF_VPROT_COMMITTED
#define RW  (C | SPF_VPROT_READ | SPF_VPROT_WRITE)
#define RO  (C | SPF_VPROT_READ)
#define RX  (C | SPF_VPROT_READ | SPF_VPROT_EXEC)
#define RWX (C | SPF_VPROT_READ | SPF_VPROT_WRITE | SPF_VPROT_EXEC)
#define WC  (C | SPF_VPROT_READ | SPF_VPROT_WRITECOPY)
#define NA  (C)
#define GRD (RW | SPF_VPROT_GUARD)
#define WW  (RW | SPF_VPROT_WRITEWATCH)
#define X   (C | SPF_VPROT_EXEC)
#define FREE 0
#define HR  SPF_PROT_READ
#define HRW (SPF_PROT_READ | SPF_PROT_WRITE)

#define BASE ((uintptr_t)0x13a204000)   /* the affected program's host page */

static struct spf_result run( const uint8_t v[8], unsigned nhost, int h0, int h1, uintptr_t ea, uint32_t len, int need, int policy )
{
    struct spf_pages p;
    struct spf_result r;
    memset( &p, 0, sizeof(p) );
    p.base = BASE;
    p.nhost = nhost;
    memcpy( p.vprot, v, SPF_SUBS * nhost );
    p.host_prot[0] = h0;
    p.host_prot[1] = h1;
    spf_classify( &p, ea, len, need, policy, &r );
    return r;
}

int main( void )
{
    struct spf_result r;
    struct spf_table *t;
    struct spf_slot *s;
    unsigned i, n;
    static struct spf_table table;

    setvbuf( stdout, NULL, _IOLBF, 0 );

    /* --- the affected program's geometry: FEX traps one 4 KB code page (RX), the host page is narrowed to R --- */
    {
        const uint8_t v[8] = { RW, RW, RX, RW };
        r = run( v, 1, HR, -1, BASE + 0x30BD, 1, SPF_NEED_WRITE, SPF_POLICY_INTERSECT );
        CHECK( r.verdict == SPF_EMULATE && r.stricter == 0x4 && (r.why & SPF_WHY_TRAP),
               "write to an RW page beside a trapped code page: false, emulate (sibling 2 stricter, trap)" );
        r = run( v, 1, HR, -1, BASE + 0x30BD, 1, SPF_NEED_WRITE, SPF_POLICY_UNION );
        CHECK( r.verdict == SPF_EMULATE && (r.why & SPF_WHY_TRAP),
               "same under union: still emulate (relaxing would make FEX's write-protected code page writable)" );
        r = run( v, 1, HR, -1, BASE + 0x2010, 8, SPF_NEED_WRITE, SPF_POLICY_INTERSECT );
        CHECK( r.verdict == SPF_GENUINE && r.refuse == SPF_REFUSE_READONLY && r.bad_addr == BASE + 0x2010,
               "write to the trapped page itself: genuine (FEX's own SMC fault, not ours)" );
        r = run( v, 1, HR, -1, BASE + 0x2010, 8, SPF_NEED_READ, SPF_POLICY_INTERSECT );
        CHECK( r.verdict == SPF_RETRY, "read of the trapped page with the host readable: retry" );
    }

    /* --- Windows semantics per 4 KB page --- */
    {
        const uint8_t v[8] = { RW, RO, WC, NA };
        r = run( v, 1, 0, -1, BASE + 0x2000, 4, SPF_NEED_WRITE, SPF_POLICY_INTERSECT );
        CHECK( r.verdict == SPF_EMULATE, "WRITECOPY allows a write" );
        r = run( v, 1, 0, -1, BASE + 0x3000, 4, SPF_NEED_READ, SPF_POLICY_INTERSECT );
        CHECK( r.verdict == SPF_GENUINE && r.refuse == SPF_REFUSE_NOACCESS, "PAGE_NOACCESS refuses a read" );
        r = run( v, 1, 0, -1, BASE + 0x1000, 4, SPF_NEED_READ, SPF_POLICY_INTERSECT );
        CHECK( r.verdict == SPF_EMULATE && (r.why & SPF_WHY_NOACCESS) && !(r.why & SPF_WHY_READONLY),
               "read of a read-only page beside a no-access one: emulate (a read-only sibling is not stricter for a read)" );
    }
    {
        const uint8_t v[8] = { X, RW, RW, RW };
        r = run( v, 1, 0, -1, BASE, 4, SPF_NEED_READ, SPF_POLICY_INTERSECT );
        CHECK( r.verdict == SPF_RELAX, "PAGE_EXECUTE is readable on x86-64 Windows" );
        r = run( v, 1, 0, -1, BASE, 4, SPF_NEED_WRITE, SPF_POLICY_INTERSECT );
        CHECK( r.verdict == SPF_GENUINE && r.refuse == SPF_REFUSE_READONLY, "PAGE_EXECUTE refuses a write" );
    }
    {
        const uint8_t v[8] = { FREE, RW, RW, RW };
        r = run( v, 1, 0, -1, BASE + 0x10, 4, SPF_NEED_READ, SPF_POLICY_INTERSECT );
        CHECK( r.verdict == SPF_GENUINE && r.refuse == SPF_REFUSE_UNCOMMITTED, "an uncommitted 4 KB page is genuine" );
        r = run( v, 1, HR, -1, BASE + 0x1010, 4, SPF_NEED_WRITE, SPF_POLICY_INTERSECT );
        CHECK( r.verdict == SPF_RELAX && !r.stricter, "an uncommitted sibling is not stricter" );
    }
    {
        const uint8_t v[8] = { RW, GRD, RW, RW };
        r = run( v, 1, 0, -1, BASE + 0x1000, 1, SPF_NEED_READ, SPF_POLICY_INTERSECT );
        CHECK( r.verdict == SPF_GENUINE && r.refuse == SPF_REFUSE_GUARD, "the guard page itself is genuine (it fires)" );
        r = run( v, 1, 0, -1, BASE + 0x3000, 1, SPF_NEED_READ, SPF_POLICY_UNION );
        CHECK( r.verdict == SPF_EMULATE && (r.why & SPF_WHY_GUARD), "beside a guard: emulate, even under union" );
    }
    {
        const uint8_t v[8] = { RW, WW, RW, RW };
        r = run( v, 1, HR, -1, BASE, 8, SPF_NEED_WRITE, SPF_POLICY_INTERSECT );
        CHECK( r.verdict == SPF_EMULATE && (r.why & SPF_WHY_WATCH), "a write-watched sibling is stricter for a write" );
        r = run( v, 1, 0, -1, BASE, 8, SPF_NEED_READ, SPF_POLICY_INTERSECT );
        CHECK( r.verdict == SPF_RELAX, "... but not for a read" );
    }

    /* --- races and spans --- */
    {
        const uint8_t v[8] = { RW, RO, RW, RW };
        r = run( v, 1, HRW, -1, BASE, 8, SPF_NEED_WRITE, SPF_POLICY_INTERSECT );
        CHECK( r.verdict == SPF_RETRY, "the host allows it now: retry" );
        r = run( v, 1, -1, -1, BASE, 8, SPF_NEED_WRITE, SPF_POLICY_INTERSECT );
        CHECK( r.verdict == SPF_EMULATE, "host protection unknown: judged as refused" );
        r = run( v, 1, HR, -1, BASE + 0x1000 - 4, 8, SPF_NEED_WRITE, SPF_POLICY_INTERSECT );
        CHECK( r.verdict == SPF_GENUINE && r.bad_addr == BASE + 0x1000 && r.touched == 0x3,
               "a store straddling into a read-only page: genuine at that page's first byte" );
        r = run( v, 1, HR, -1, BASE + 0x2000 - 4, 8, SPF_NEED_WRITE, SPF_POLICY_INTERSECT );
        CHECK( r.verdict == SPF_GENUINE && r.bad_addr == BASE + 0x1FFC, "a store starting in the read-only page: genuine at its start" );
    }
    {
        const uint8_t v[8] = { RW, RO, RW, RW,  RW, RW, RW, RW };
        r = run( v, 2, HR, HR, BASE + 0x4000 - 8, 16, SPF_NEED_WRITE, SPF_POLICY_INTERSECT );
        CHECK( r.verdict == SPF_EMULATE && r.touched == ((1u << 3) | (1u << 4)) && r.stricter == 0x2,
               "a store across two host pages: both judged, sibling 1 stricter" );
        r = run( v, 2, HR, HRW, BASE + 0x4000 - 8, 16, SPF_NEED_WRITE, SPF_POLICY_INTERSECT );
        CHECK( r.verdict == SPF_EMULATE, "... the second host page allowing it does not make it a retry" );
        r = run( v, 2, HRW, HRW, BASE + 0x4000 - 8, 16, SPF_NEED_WRITE, SPF_POLICY_INTERSECT );
        CHECK( r.verdict == SPF_RETRY, "... both allowing it: retry" );
        r = run( v, 2, HR, HR, BASE + 0x5000, 8, SPF_NEED_WRITE, SPF_POLICY_INTERSECT );
        CHECK( r.verdict == SPF_RELAX && !r.stricter, "a sibling in an untouched host page is not considered" );
        r = run( v, 1, HR, -1, BASE + 0x4000 - 8, 16, SPF_NEED_WRITE, SPF_POLICY_INTERSECT );
        CHECK( r.verdict == SPF_GENUINE && r.refuse == SPF_REFUSE_UNCOMMITTED, "pages not covering the access: genuine" );
    }

    /* --- strategy after the switches and the thrash guard --- */
    {
        struct spf_result e = { SPF_EMULATE, 0, 0, 1, SPF_WHY_READONLY, 1 }, g = { SPF_EMULATE, 0, 0, 1, SPF_WHY_GUARD, 1 },
                          x = { SPF_RELAX, 0, 0, 0, 0, 1 }, tr = { SPF_EMULATE, 0, 0, 1, SPF_WHY_TRAP | SPF_WHY_READONLY, 1 };
        CHECK( spf_strategy( &e, 1, 0 ) == SPF_EMULATE && spf_strategy( &e, 0, 0 ) == SPF_RELAX, "emulate off: emulate -> relax" );
        CHECK( spf_strategy( &g, 0, 0 ) == -1, "emulate off beside a guard: left alone" );
        CHECK( spf_strategy( &tr, 0, 0 ) == -1 && spf_strategy( &tr, 1, 0 ) == SPF_EMULATE,
               "emulate off beside FEX-protected code: left alone (relaxing would hide code writes from FEX)" );
        CHECK( spf_strategy( &x, 1, 1 ) == SPF_EMULATE && spf_strategy( &x, 1, 0 ) == SPF_RELAX && spf_strategy( &x, 0, 1 ) == SPF_RELAX,
               "volatile page: relax -> emulate (when emulation is on)" );
    }

    /* --- which faults are page faults (ESR) --- */
    CHECK( spf_esr_page_fault( 0 ), "esr: unknown (0) is judged" );
    CHECK( spf_esr_page_fault( 0x9200004F ) && spf_esr_page_fault( 0x92000007 ) && spf_esr_page_fault( 0x9000000B ) &&
           spf_esr_page_fault( 0x9600004C ),
           "esr: data abort with a permission, translation or access-flag status is judged" );
    CHECK( !spf_esr_page_fault( 0x92000061 ) && !spf_esr_page_fault( 0x92000050 ) && !spf_esr_page_fault( 0x8200000F ) &&
           !spf_esr_page_fault( 0x92000003 ),
           "esr: alignment (0x21), external abort, instruction abort, address-size fault: left alone" );

    /* --- retry limit --- */
    {
        static struct spf_retry rt[SPF_RETRY_TRACK];
        uint64_t k = spf_retry_key( 7, 0x1000, BASE ), k2 = spf_retry_key( 8, 0x1000, BASE );
        for (i = 0, n = 0; i < SPF_RETRY_LIMIT + 3; i++) n = spf_retry_note( rt, k, 5000 );
        CHECK( n == SPF_RETRY_LIMIT + 3, "retry: %u resumes counted within the window", SPF_RETRY_LIMIT + 3 );
        CHECK( spf_retry_note( rt, k2, 5000 ) == 1, "retry: another thread at the same pc and address counts apart" );
        CHECK( spf_retry_note( rt, k, 5000 + SPF_RETRY_WINDOW_MS ) == 1, "retry: a new window starts over" );
        /* a storm of one-off retries (64 new keys between two refaults of a livelock) does not hide the livelock */
        for (i = 0, n = 0; i < 3 * SPF_RETRY_LIMIT && n <= SPF_RETRY_LIMIT; i++)
        {
            unsigned j;
            n = spf_retry_note( rt, k, 6000 );
            n = spf_retry_note( rt, k, 6000 );
            for (j = 0; j < SPF_RETRY_TRACK; j++) spf_retry_note( rt, spf_retry_key( 1000 * i + j, 0x2000, BASE ), 6000 );
        }
        CHECK( n > SPF_RETRY_LIMIT && i <= SPF_RETRY_LIMIT / 2 + 1,
               "retry: a livelock reaches the limit while one-off retries fill the table (n=%u after %u rounds)", n, i );
    }

    /* --- toggles --- */
    CHECK( spf_parse_bool( NULL, 0 ) == 0 && spf_parse_bool( NULL, 1 ) == 1 && spf_parse_bool( "", 1 ) == 1, "bool: unset/empty keep the default" );
    CHECK( spf_parse_bool( "1", 0 ) && spf_parse_bool( "yes", 0 ) && spf_parse_bool( "on", 0 ) && spf_parse_bool( "true", 0 ),
           "bool: 1/yes/on/true" );
    CHECK( !spf_parse_bool( "0", 1 ) && !spf_parse_bool( "off", 1 ) && !spf_parse_bool( "no", 1 ) && !spf_parse_bool( "false", 1 ) &&
           !spf_parse_bool( "FALSE", 1 ), "bool: 0/off/no/false (any case)" );
    CHECK( spf_parse_policy( "union" ) == SPF_POLICY_UNION && spf_parse_policy( "Union" ) == SPF_POLICY_UNION &&
           spf_parse_policy( "intersect" ) == SPF_POLICY_INTERSECT && spf_parse_policy( NULL ) == SPF_POLICY_INTERSECT &&
           spf_parse_policy( "unionx" ) == SPF_POLICY_INTERSECT, "policy: union / intersect (default)" );

    CHECK( spf_parse_fex_smc( "full" ) && !strcmp( spf_parse_fex_smc( "FULL" ), "full" ) && !strcmp( spf_parse_fex_smc( "mtrack" ), "mtrack" ),
           "MADEIRA_FEX_SMC: mtrack / full (any case) give FEX's own words" );
    CHECK( !spf_parse_fex_smc( "2" ) && !spf_parse_fex_smc( "none" ) && !spf_parse_fex_smc( "fullx" ) && !spf_parse_fex_smc( "" ) &&
           !spf_parse_fex_smc( NULL ), "MADEIRA_FEX_SMC: 2 / none / other words ignored" );

    /* --- thrash guard, log cap, table --- */
    t = &table;
    s = spf_slot_get( t, BASE );
    CHECK( s && spf_slot_get( t, BASE ) == s && spf_slot_get( t, BASE + 0x4000 ) != s, "slot: one per host page" );
    for (i = 0, n = 0; i < SPF_VOLATILE_RELAXES + 5; i++) n += spf_note_relax( s, 1000 + i );
    CHECK( n == 1 && spf_is_volatile( s ), "thrash: %u relaxes in a second make the page volatile, reported once", SPF_VOLATILE_RELAXES + 1 );
    s = spf_slot_get( t, BASE + 0x8000 );
    for (i = 0, n = 0; i < 200; i++) n += spf_note_relax( s, 1000 + i * 20 );   /* 50 per second */
    CHECK( n == 0 && !spf_is_volatile( s ), "thrash: 50 relaxes a second for 4 s stay non-volatile" );
    for (i = 0, n = 0; i < 30; i++) n += spf_diag_admit( s );
    CHECK( n == SPF_DIAG_PER_PAGE, "log cap: %u [subpage-diag] lines per host page", SPF_DIAG_PER_PAGE );
    CHECK( spf_summary_due( t, 10000, 5000 ) && !spf_summary_due( t, 12000, 5000 ) && spf_summary_due( t, 15001, 5000 ),
           "summary: once per 5 s" );
    CHECK( spf_slot_get( t, 0 ) == NULL, "slot: host page 0 gets none (0 marks a free slot)" );
    for (i = 0; i < SPF_TABLE; i++) spf_slot_get( t, 0x100000000ull + (uint64_t)i * 0x4000 );
    CHECK( spf_slot_get( t, 0x900000000ull ) == NULL && t->pages_full >= 1, "table full: no slot (statistics only), no crash" );

    printf( "%d checks, %d failed\n%s\n", checks, failures, failures ? "FAILED" : "PASS" );
    return failures ? 1 : 0;
}
