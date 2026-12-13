/* SPDX-License-Identifier: GPL-3.0-only
 *
 * bcd-subpage-test-x64.exe: the ml2331 sub-page self-test, an x64 Windows program run by FEX like a game.
 * Started instead of the game by bcd.cfg `env.MADEIRA_SUBPAGE_SELFTEST = 1` (or directly: env.MADEIRA_EXE = this name).
 * Every line goes to the session log (bcd-log.txt) through ntdll's __wine_dbg_write:
 *     [subpage-test] rev=ml2331 pid=... <case> PASS|FAIL|GAP <detail>
 *     [subpage-test] RESULT PASS|FAIL <passed>/<checks> ...
 * GAP marks a Windows behaviour that a 16 KB host page cannot give with this design (a lone read-only 4 KB page beside
 * writable ones is not enforced: the host page gets what any of its four 4 KB pages allows). It is reported, not failed.
 *
 * The accesses under test are x64 instructions (the probe_* stubs below), so they run translated by FEX exactly like a
 * game's. A vectored handler records each exception (code, address, ExceptionInformation, CONTEXT.Rip) and either
 * resumes the probe at its recover label (the probe then returns 1) or, for case b, makes the page writable and lets
 * the instruction run again. Exceptions outside the probes are not touched.
 *
 * Freestanding: no C runtime, kernel32 imports only, no stack frame above 4 KB.
 * Build: tools/build-subpage-selftest.sh (llvm-mingw: x86_64-w64-mingw32-clang).
 */

typedef unsigned long long u64;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;
typedef long long s64;
typedef void *HANDLE;
#define WINAPI __stdcall
#define NULL ((void *)0)

typedef struct
{
    void *BaseAddress, *AllocationBase;
    u32 AllocationProtect;
    u16 PartitionId;
    u64 RegionSize;
    u32 State, Protect, Type;
} MEMORY_BASIC_INFORMATION;

__declspec(dllimport) void *WINAPI VirtualAlloc( void *, u64, u32, u32 );
__declspec(dllimport) int WINAPI VirtualProtect( void *, u64, u32, u32 * );
__declspec(dllimport) u64 WINAPI VirtualQuery( const void *, MEMORY_BASIC_INFORMATION *, u64 );
__declspec(dllimport) int WINAPI VirtualFree( void *, u64, u32 );
__declspec(dllimport) void *WINAPI AddVectoredExceptionHandler( u32, long (WINAPI *)( void * ) );
__declspec(dllimport) u32 WINAPI RemoveVectoredExceptionHandler( void * );
__declspec(dllimport) void *WINAPI GetModuleHandleA( const char * );
__declspec(dllimport) void *WINAPI GetProcAddress( void *, const char * );
__declspec(dllimport) u32 WINAPI GetCurrentProcessId( void );
__declspec(dllimport) HANDLE WINAPI GetCurrentProcess( void );
__declspec(dllimport) int WINAPI FlushInstructionCache( HANDLE, const void *, u64 );
__declspec(dllimport) HANDLE WINAPI GetStdHandle( u32 );
__declspec(dllimport) int WINAPI WriteFile( HANDLE, const void *, u32, u32 *, void * );
__declspec(dllimport) int WINAPI QueryPerformanceCounter( s64 * );
__declspec(dllimport) int WINAPI QueryPerformanceFrequency( s64 * );
__declspec(dllimport) u32 WINAPI GetEnvironmentVariableA( const char *, char *, u32 );
__declspec(dllimport) void WINAPI ExitProcess( u32 );

#define MEM_COMMIT  0x1000
#define MEM_RESERVE 0x2000
#define MEM_RELEASE 0x8000
#define PAGE_NOACCESS          0x01
#define PAGE_READONLY          0x02
#define PAGE_READWRITE         0x04
#define PAGE_WRITECOPY         0x08
#define PAGE_EXECUTE_READ      0x20
#define PAGE_EXECUTE_READWRITE 0x40
#define PAGE_GUARD             0x100
#define STATUS_ACCESS_VIOLATION     0xC0000005u
#define STATUS_GUARD_PAGE_VIOLATION 0x80000001u

#ifndef SUBPAGE_SRC_SHA256
#define SUBPAGE_SRC_SHA256 "unknown"
#endif
/* the build stamps the source's sha256 here; tests/host/check-subpage-fix.py compares it with this file */
__attribute__((used)) static const char src_stamp[] = "subpage-selftest-src-sha256=" SUBPAGE_SRC_SHA256;

/* the C compiler may emit these for struct copies even with -fno-builtin */
void *memset( void *d, int c, u64 n ) { u8 *p = d; while (n--) *p++ = (u8)c; return d; }
void *memcpy( void *d, const void *s, u64 n ) { u8 *p = d; const u8 *q = s; while (n--) *p++ = *q++; return d; }

/* ---- the x64 probes (MS x64 ABI: rcx, rdx, r8) --------------------------------------------------------------------
 * int probe_st8( void *p, u64 v )          8-byte store; 0, or 1 when it faulted
 * int probe_ld8( const void *p, u64 *out ) 8-byte load
 * int probe_copy( void *d, const void *s, u64 n )   8 bytes at a time, n a multiple of 8 (a memcpy loop)
 * u32 call_code( void *code )              call generated code (returns its eax) */
__asm__(
    ".text\n"
    ".globl probe_begin\nprobe_begin:\n"
    ".globl probe_st8\nprobe_st8:\n"
    ".globl probe_st8_insn\nprobe_st8_insn:\n"
    "    movq %rdx, (%rcx)\n"
    "    xorl %eax, %eax\n"
    "    ret\n"
    ".globl probe_st8_recover\nprobe_st8_recover:\n"
    "    movl $1, %eax\n"
    "    ret\n"
    ".globl probe_ld8\nprobe_ld8:\n"
    ".globl probe_ld8_insn\nprobe_ld8_insn:\n"
    "    movq (%rcx), %rax\n"
    "    movq %rax, (%rdx)\n"
    "    xorl %eax, %eax\n"
    "    ret\n"
    ".globl probe_ld8_recover\nprobe_ld8_recover:\n"
    "    movl $1, %eax\n"
    "    ret\n"
    ".globl probe_copy\nprobe_copy:\n"
    ".globl probe_copy_begin\nprobe_copy_begin:\n"
    "    xorl %r9d, %r9d\n"
    "1:  cmpq %r8, %r9\n"
    "    jae 2f\n"
    "    movq (%rdx,%r9), %rax\n"
    ".globl probe_copy_insn\nprobe_copy_insn:\n"
    "    movq %rax, (%rcx,%r9)\n"
    "    addq $8, %r9\n"
    "    jmp 1b\n"
    "2:  xorl %eax, %eax\n"
    "    ret\n"
    ".globl probe_copy_recover\nprobe_copy_recover:\n"
    "    movl $1, %eax\n"
    "    ret\n"
    ".globl probe_end\nprobe_end:\n"
    ".globl call_code\ncall_code:\n"
    "    subq $40, %rsp\n"
    "    callq *%rcx\n"
    "    addq $40, %rsp\n"
    "    ret\n" );

extern int probe_st8( void *p, u64 v );
extern int probe_ld8( const void *p, u64 *out );
extern int probe_copy( void *d, const void *s, u64 n );
extern u32 call_code( void *code );
extern char probe_begin[], probe_end[], probe_st8_insn[], probe_st8_recover[], probe_ld8_insn[], probe_ld8_recover[],
            probe_copy_begin[], probe_copy_insn[], probe_copy_recover[];

/* ---- output --------------------------------------------------------------------------------------------------- */

typedef int (WINAPI *dbg_write_fn)( const char *, u32 );
static dbg_write_fn dbg_write;
static char line[600];
static u32 line_len;

static void put( const char *s ) { while (*s && line_len < sizeof(line) - 2) line[line_len++] = *s++; }
static void put_u( u64 v )
{
    char b[24]; int n = 0;
    do b[n++] = (char)('0' + v % 10); while ((v /= 10));
    while (n && line_len < sizeof(line) - 2) line[line_len++] = b[--n];
}
static void put_x( u64 v )
{
    char b[20]; int n = 0;
    do b[n++] = "0123456789abcdef"[v & 15]; while ((v >>= 4));
    put( "0x" );
    while (n && line_len < sizeof(line) - 2) line[line_len++] = b[--n];
}
static void flush( void )
{
    u32 w;
    line[line_len++] = '\n';
    if (dbg_write) dbg_write( line, line_len );
    else WriteFile( GetStdHandle( (u32)-12 ), line, line_len, &w, NULL );
    line_len = 0;
}
static void head( void ) { put( "[subpage-test] rev=ml2331 pid=" ); put_u( GetCurrentProcessId() ); put( " " ); }

static int checks, passed, gaps;

/* one result line: case name, PASS/FAIL/GAP, then whatever detail the caller appends before end_check() */
static void begin_check2( const char *name, const char *sub, int ok )
{
    head(); put( name ); put( sub ); put( ok ? " PASS" : " FAIL" ); checks++; if (ok) passed++;
}
static void begin_check( const char *name, int ok ) { begin_check2( name, "", ok ); }
static void begin_gap( const char *name ) { head(); put( name ); put( " GAP" ); gaps++; }

/* ---- the exception recorder ----------------------------------------------------------------------------------- */

enum { MODE_RECOVER, MODE_MAKE_RW };
static volatile int mode;
static volatile u32 n_exc, last_code, last_params;
static volatile u64 last_addr, last_info0, last_info1, last_rip;

static void reset_exc( void ) { n_exc = 0; last_code = 0; last_addr = last_info0 = last_info1 = last_rip = 0; }

/* EXCEPTION_POINTERS -> EXCEPTION_RECORD (x64 layout) and CONTEXT (Rip at 0xF8) */
static long WINAPI recorder( void *ep )
{
    u8 *rec = ((u8 **)ep)[0], *ctx = ((u8 **)ep)[1];
    u32 code = *(u32 *)rec;
    u64 *rip = (u64 *)(ctx + 0xF8);
    char *pc = (char *)*rip;

    if (pc < probe_begin || pc >= probe_end) return 0;   /* not ours: keep searching */
    if (code != STATUS_ACCESS_VIOLATION && code != STATUS_GUARD_PAGE_VIOLATION) return 0;
    n_exc++;
    last_code = code;
    last_addr = *(u64 *)(rec + 0x10);
    last_params = *(u32 *)(rec + 0x18);
    last_info0 = *(u64 *)(rec + 0x20);
    last_info1 = *(u64 *)(rec + 0x28);
    last_rip = *rip;
    if (code == STATUS_GUARD_PAGE_VIOLATION) return -1;   /* the guard is gone now: run the access again */
    if (mode == MODE_MAKE_RW)
    {
        u32 old;
        VirtualProtect( (void *)(last_info1 & ~0xfffull), 0x1000, PAGE_READWRITE, &old );
        return -1;   /* EXCEPTION_CONTINUE_EXECUTION at the same instruction */
    }
    if (pc < probe_ld8_insn) *rip = (u64)probe_st8_recover;
    else if (pc < probe_copy_begin) *rip = (u64)probe_ld8_recover;
    else *rip = (u64)probe_copy_recover;
    return -1;
}

static void put_exc( void )
{
    put( " exceptions=" ); put_u( n_exc );
    if (!n_exc) return;
    put( " code=" ); put_x( last_code ); put( " params=" ); put_u( last_params ); put( " info0=" ); put_u( last_info0 );
    put( " info1=" ); put_x( last_info1 ); put( " addr=" ); put_x( last_addr ); put( " rip=" ); put_x( last_rip );
}

static u32 prot_of( const void *p )
{
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery( p, &mbi, sizeof(mbi) )) return 0xffffffff;
    return mbi.Protect;
}

static s64 now_us( void )
{
    static s64 freq;
    s64 t;
    if (!freq) QueryPerformanceFrequency( &freq );
    QueryPerformanceCounter( &t );
    return freq ? t / (freq / 1000000 ? freq / 1000000 : 1) : 0;
}

/* "mov eax, imm32; ret" as one 8-byte store (padded with nops) */
static u64 code_word( u32 imm ) { return 0xb8ull | ((u64)imm << 8) | (0xc3ull << 40) | (0x90ull << 48) | (0x90ull << 56); }

/* a writable image section, zero-filled (uninitialised): Windows maps it PAGE_WRITECOPY */
static u8 bss_area[0x14000];

/* ---- the cases ------------------------------------------------------------------------------------------------ */

/* the 8-byte slot of write i (0 to 999) in smc_case: ascending, each slot once, spread over 4 KB pages 1 to 3 */
static u8 *smc_slot( u8 *hp, u32 i ) { return hp + 0x1000 + ((i * 0x3000u / 1000) & ~7u); }

/* code in 4 KB page 0 of a host page, data in pages 1-3: the data writes must not fault, the code must change */
static void smc_case( const char *name, u8 *hp )
{
    u32 old, v1, v2, i, bad = 0, lost = 0, data_before = prot_of( hp + 0x1000 ), data_after;
    u64 v;
    s64 t0, t1;

    reset_exc();
    if (!VirtualProtect( hp, 0x1000, PAGE_EXECUTE_READWRITE, &old ))
    {
        begin_check2( name, ".setup", 0 ); put( " VirtualProtect(PAGE_EXECUTE_READWRITE) failed" ); flush();
        return;
    }
    probe_st8( hp, code_word( 0x1111 ) );
    FlushInstructionCache( GetCurrentProcess(), hp, 16 );
    v1 = call_code( hp );   /* FEX translates it now and write-protects its 4 KB page */

    reset_exc();
    t0 = now_us();
    for (i = 0; i < 1000; i++)
        bad |= (u32)probe_st8( smc_slot( hp, i ), 0x5a5a000000000000ull | i );
    t1 = now_us();
    /* every value is read back: a store that raises nothing but lands in a copy of the page or at the wrong address
     * is seen only here */
    for (i = 0; i < 1000; i++)
    {
        v = 0;
        bad |= (u32)probe_ld8( smc_slot( hp, i ), &v );
        if (v != (0x5a5a000000000000ull | i)) lost++;
    }
    begin_check2( name, ".data-writes-beside-code", v1 == 0x1111 && !bad && !n_exc && !lost );
    put( " 1000 writes to the three sibling 4 KB pages, each read back" ); put_exc(); put( " wrong_on_read_back=" ); put_u( lost );
    put( " us_per_write=" ); put_u( (u64)(t1 - t0) / 1000 ); put( "." ); put_u( ((u64)(t1 - t0) % 1000) / 100 );
    put( " first_call=" ); put_x( v1 );
    flush();

    /* the data pages must report what build 1009 reports for them, which is the protection the program gave them.
     * Windows reports a written PAGE_WRITECOPY page as PAGE_READWRITE; this Wine tree never makes that change, so a
     * WRITECOPY page that still reports PAGE_WRITECOPY after the writes passes (and so does PAGE_READWRITE).
     * The code page is shown, not judged: FEX write-protects it to see code changes. */
    data_after = prot_of( hp + 0x1000 );
    begin_check2( name, ".guest-view", data_after == data_before || (data_before == PAGE_WRITECOPY && data_after == PAGE_READWRITE) );
    put( " VirtualQuery of a data page: " ); put_x( data_after ); put( " (before the test " ); put_x( data_before );
    put( "); code page " ); put_x( prot_of( hp ) ); put( " (set to 0x40, was " ); put_x( old ); put( ")" );
    flush();

    reset_exc();
    bad = (u32)probe_st8( hp, code_word( 0x2222 ) );
    FlushInstructionCache( GetCurrentProcess(), hp, 16 );
    v2 = call_code( hp );
    begin_check2( name, ".code-rewrite", !bad && v2 == 0x2222 );
    put( " the new code runs: " ); put_x( v2 ); put( " (expected 0x2222)" ); put_exc();
    flush();
}

static void run( void )
{
    u8 *base, *base2, *hp;
    u32 old, i, bad;
    u64 v, v0, v3;
    char fix[16] = "unset", emu[16] = "unset", pol[16] = "unset";

    dbg_write = (dbg_write_fn)GetProcAddress( GetModuleHandleA( "ntdll.dll" ), "__wine_dbg_write" );
    GetEnvironmentVariableA( "MADEIRA_SUBPAGE_FIX", fix, sizeof(fix) );
    GetEnvironmentVariableA( "MADEIRA_SUBPAGE_EMULATE", emu, sizeof(emu) );
    GetEnvironmentVariableA( "MADEIRA_SUBPAGE_POLICY", pol, sizeof(pol) );
    head(); put( "start MADEIRA_SUBPAGE_FIX=" ); put( fix ); put( " MADEIRA_SUBPAGE_EMULATE=" ); put( emu );
    put( " MADEIRA_SUBPAGE_POLICY=" ); put( pol ); put( " (16 KB host pages assumed: a 64 KB allocation holds four)" ); flush();

    base = VirtualAlloc( NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE );
    base2 = VirtualAlloc( NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE );
    if (!base || !base2) { begin_check( "setup", 0 ); put( " VirtualAlloc failed" ); flush(); return; }

    /* a: host page 0, 4 KB page 1 read-only. Siblings stay writable, the guest still sees its own protections. */
    reset_exc();
    VirtualProtect( base + 0x1000, 0x1000, PAGE_READONLY, &old );
    bad = 0;
    for (i = 0; i < 3; i++) bad |= (u32)probe_st8( base + (i == 0 ? 0 : i == 1 ? 0x2000 : 0x3000) + 0x18, 0x1234 + i );
    probe_ld8( base + 0x2018, &v );
    begin_check( "a.siblings-writable", !bad && !n_exc && v == 0x1235 );
    put( " stores to 4 KB pages 0, 2, 3 beside a read-only page 1" ); put_exc(); flush();
    begin_check( "a.guest-view", prot_of( base ) == PAGE_READWRITE && prot_of( base + 0x1000 ) == PAGE_READONLY &&
                                 prot_of( base + 0x2000 ) == PAGE_READWRITE );
    put( " VirtualQuery per 4 KB page: " ); put_x( prot_of( base ) ); put( " " ); put_x( prot_of( base + 0x1000 ) ); put( " " );
    put_x( prot_of( base + 0x2000 ) ); put( " " ); put_x( prot_of( base + 0x3000 ) ); flush();
    reset_exc();
    bad = (u32)probe_st8( base + 0x1010, 0x99 );
    if (n_exc)
    {
        begin_check( "a.readonly-enforced", n_exc == 1 && last_info0 == 1 && last_info1 == (u64)(base + 0x1010) &&
                                            last_rip == (u64)probe_st8_insn && last_addr == last_rip );
        put( " store to the read-only 4 KB page" ); put_exc(); put( " expected rip=" ); put_x( (u64)probe_st8_insn );
    }
    else
    {
        begin_gap( "a.readonly-enforced" );
        put( " a store to the read-only 4 KB page went through: its 16 KB host page is writable because its siblings are "
             "(a lone read-only 4 KB page is not enforced on 16 KB pages)" );
    }
    flush();

    /* b: a whole host page read-only (host page 1); the handler makes the faulting 4 KB page writable and continues */
    VirtualProtect( base + 0x4000, 0x4000, PAGE_READONLY, &old );
    reset_exc();
    mode = MODE_MAKE_RW;
    bad = (u32)probe_st8( base + 0x5008, 0x77 );
    mode = MODE_RECOVER;
    probe_ld8( base + 0x5008, &v );
    begin_check( "b.handler-continue", !bad && v == 0x77 && n_exc == 1 && last_code == STATUS_ACCESS_VIOLATION &&
                                       last_info0 == 1 && last_info1 == (u64)(base + 0x5008) &&
                                       last_rip == (u64)probe_st8_insn && last_addr == last_rip );
    put( " one access violation, handler sets PAGE_READWRITE and continues, the store lands" ); put_exc();
    put( " expected rip=" ); put_x( (u64)probe_st8_insn ); flush();
    begin_check( "b.guest-view", prot_of( base + 0x5000 ) == PAGE_READWRITE && prot_of( base + 0x4000 ) == PAGE_READONLY &&
                                 prot_of( base + 0x6000 ) == PAGE_READONLY );
    put( " VirtualQuery: page 1 " ); put_x( prot_of( base + 0x5000 ) ); put( ", siblings " ); put_x( prot_of( base + 0x4000 ) );
    put( " " ); put_x( prot_of( base + 0x6000 ) ); flush();

    /* c: PAGE_GUARD on 4 KB page 2 of host page 3 */
    VirtualProtect( base + 0xE000, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old );
    reset_exc();
    bad = (u32)probe_st8( base + 0xC020, 0x31 ) | (u32)probe_st8( base + 0xF020, 0x32 );
    /* both read back (on a 16 KB host the guard page leaves its whole host page without access: the loads go through the
     * fix like the stores) */
    v0 = v3 = 0;
    bad |= (u32)probe_ld8( base + 0xC020, &v0 ) | (u32)probe_ld8( base + 0xF020, &v3 );
    begin_check( "c.siblings-of-guard", !bad && !n_exc && v0 == 0x31 && v3 == 0x32 && (prot_of( base + 0xE000 ) & PAGE_GUARD) );
    put( " stores to 4 KB pages 0 and 3 beside a guard page, read back: no exception, the guard stays armed" ); put_exc();
    put( " read_back=" ); put_x( v0 ); put( " " ); put_x( v3 ); put( " (expected 0x31 0x32)" );
    put( " guard-page-prot=" ); put_x( prot_of( base + 0xE000 ) ); flush();
    reset_exc();
    bad = (u32)probe_ld8( base + 0xE040, &v );
    begin_check( "c.guard-fires-once", !bad && n_exc == 1 && last_code == STATUS_GUARD_PAGE_VIOLATION && last_info0 == 0 &&
                                       last_info1 == (u64)(base + 0xE040) );
    put( " read of the guard page: one STATUS_GUARD_PAGE_VIOLATION, then the read completes" ); put_exc(); flush();
    reset_exc();
    bad = (u32)probe_ld8( base + 0xE048, &v ) | (u32)probe_st8( base + 0xE048, 1 );
    begin_check( "c.after-guard", !bad && !n_exc && prot_of( base + 0xE000 ) == PAGE_READWRITE &&
                                  prot_of( base + 0xC000 ) == PAGE_READWRITE );
    put( " the page is plain PAGE_READWRITE afterwards, siblings unchanged" ); put_exc(); flush();

    /* c (straddle): an 8-byte read that starts in a plain PAGE_READWRITE 4 KB page and ends in a PAGE_GUARD 4 KB page of the
     * same 16 KB host page (host page 1 of base2, the guard on its 4 KB page 2). As on Windows: one
     * STATUS_GUARD_PAGE_VIOLATION for the guard page (ExceptionInformation[0] = 0, [1] = the guard page's first byte), the
     * guard is cleared, the read run again returns the bytes of both pages, and a second read raises nothing. */
    {
        u8 *g = base2 + 0x6000;
        u64 lo = 0x8877665544332211ull, hi = 0xffeeddccbbaa9988ull, want = (lo >> 32) | (hi << 32), again = 0;
        u32 guard_before, guard_after;

        probe_st8( g - 8, lo );
        probe_st8( g, hi );
        VirtualProtect( g, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old );
        guard_before = prot_of( g );
        reset_exc();
        v = 0;
        bad = (u32)probe_ld8( g - 4, &v );
        guard_after = prot_of( g );
        bad |= (u32)probe_ld8( g - 4, &again ) << 1;   /* not reset: a second exception shows as exceptions=2 */
        begin_check( "c.straddle-into-guard", !bad && n_exc == 1 && last_code == STATUS_GUARD_PAGE_VIOLATION &&
                                              last_info0 == 0 && last_info1 == (u64)g && v == want && again == want &&
                                              guard_after == PAGE_READWRITE && prot_of( g - 0x1000 ) == PAGE_READWRITE );
        put( " 8-byte read at 4 bytes before a guard page, in its host page: one STATUS_GUARD_PAGE_VIOLATION at the guard "
             "page, then the read completes" ); put_exc();
        put( " expected info1=" ); put_x( (u64)g ); put( " read=" ); put_x( v ); put( " again=" ); put_x( again );
        put( " expected=" ); put_x( want ); put( " probes_failed=" ); put_u( bad );
        put( " guard-page-prot before=" ); put_x( guard_before ); put( " after=" ); put_x( guard_after );
        put( " sibling=" ); put_x( prot_of( g - 0x1000 ) ); flush();
    }

    /* d: self-modifying code in 4 KB page 0 of host page 2, data in its siblings */
    smc_case( "d.smc-anon", base + 0x8000 );

    /* e: a zero-filled writable image section (PAGE_WRITECOPY) */
    hp = (u8 *)(((u64)bss_area + 0x3fff) & ~0x3fffull);
    reset_exc();
    bad = 0;
    for (i = 0; i < 4; i++) bad |= (u32)probe_st8( hp + i * 0x1000 + 0x40, 0xE0 + i );
    probe_ld8( hp + 0x2040, &v );
    begin_check( "e.writecopy-write", !bad && !n_exc && v == 0xE2 );
    put( " stores to a zero-fill image section, initial protection " ); put_x( prot_of( hp + 0x3000 ) ); put_exc(); flush();
    VirtualProtect( hp + 0x1000, 0x1000, PAGE_READONLY, &old );
    reset_exc();
    bad = (u32)probe_st8( hp + 0x48, 1 ) | (u32)probe_st8( hp + 0x2048, 2 ) | (u32)probe_st8( hp + 0x3048, 3 );
    begin_check( "e.writecopy-siblings", !bad && !n_exc && prot_of( hp + 0x1000 ) == PAGE_READONLY );
    put( " stores beside a read-only 4 KB page of the section" ); put_exc(); put( " was=" ); put_x( old ); flush();
    VirtualProtect( hp + 0x1000, 0x1000, old, &old );

    /* g: self-modifying code inside that image section (the affected program's shape: code next to data in .data) */
    smc_case( "g.smc-image", hp + 0x4000 );

    /* f: a 16 KB copy over a host page whose 4 KB page 2 is read-only */
    for (i = 0; i < 0x4000; i += 8) probe_st8( base2 + 0x8000 + i, 0xF0F0000000000000ull | i );
    VirtualProtect( base2 + 0x2000, 0x1000, PAGE_READONLY, &old );
    reset_exc();
    bad = (u32)probe_copy( base2, base2 + 0x8000, 0x4000 );
    if (bad) probe_copy( base2 + 0x3000, base2 + 0xB000, 0x1000 );   /* the rest after the read-only page */
    {
        u32 lost = 0, ro_written = 0;
        for (i = 0; i < 0x4000; i += 8)
        {
            probe_ld8( base2 + i, &v );
            if (i >= 0x2000 && i < 0x3000) ro_written |= v != 0;
            else lost |= v != (0xF0F0000000000000ull | i);
        }
        begin_check( "f.copy-siblings-land", !lost );
        put( " every byte outside the read-only 4 KB page arrived" ); put_exc(); flush();
        if (bad || n_exc)
        {
            begin_check( "f.copy-readonly-faults", n_exc == 1 && last_info1 == (u64)(base2 + 0x2000) && !ro_written );
            put( " the copy faulted once at the read-only page's first byte" ); put_exc();
        }
        else
        {
            begin_gap( "f.copy-readonly-faults" );
            put( " the copy went through the read-only 4 KB page too (lone read-only 4 KB page, see a.readonly-enforced)" );
        }
        flush();
    }

    VirtualFree( base, 0, MEM_RELEASE );
    VirtualFree( base2, 0, MEM_RELEASE );
}

void WINAPI entry( void )
{
    void *h = AddVectoredExceptionHandler( 1, recorder );
    run();
    if (h) RemoveVectoredExceptionHandler( h );
    head(); put( "RESULT " ); put( passed == checks ? "PASS " : "FAIL " ); put_u( passed ); put( "/" ); put_u( checks );
    if (gaps) { put( " (" ); put_u( gaps ); put( " GAP: known 16 KB host page limit, not a failure)" ); }
    flush();
    ExitProcess( passed == checks ? 0 : 1 );
}
