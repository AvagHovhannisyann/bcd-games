/* SPDX-License-Identifier: GPL-3.0-only
 *
 * Stand-ins for the Wine and Mach declarations that build/ntdll-unix/ios_subpage_virt.h and ios_subpage_sig.h use, so
 * that both glue headers can be compiled (and their fault path run against a simulated host) on a Linux/AArch64 host.
 * Nothing here is production code. The simulated host is deliberately small:
 *   - "guest memory" is one 64 KB memfd mapping `sim_mem` at a 16 KB-aligned address: four 16 KB host pages whose
 *     current protection (sim_host_cur) is REAL (mprotect), so a store the glue lets through directly would fault;
 *     max protection (sim_host_max) is recorded and enforced by the mach_vm_protect stand-in;
 *   - mach_vm_remap makes a real second mapping of the same memfd pages, as the Mach call does;
 *   - pages_vprot is Wine's two-level byte array;
 *   - counters record what the glue did (protects, remaps, NEON state writes).
 */
#ifndef SUBPAGE_GLUE_STUBS_H
#define SUBPAGE_GLUE_STUBS_H
#define _GNU_SOURCE 1
#define _WIN64 1

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <time.h>
#include <sys/mman.h>
#include <unistd.h>

typedef unsigned char BYTE;
typedef unsigned int UINT, ULONG, DWORD, NTSTATUS;
typedef uintptr_t UINT_PTR, ULONG_PTR, SIZE_T;
typedef void *HANDLE, *PVOID;
#define C_ASSERT(e) _Static_assert(e, #e)
#define HandleToULong(h) ((ULONG)(ULONG_PTR)(h))

#define STATUS_SUCCESS              0x00000000u
#define STATUS_ACCESS_VIOLATION     0xC0000005u
#define STATUS_GUARD_PAGE_VIOLATION 0x80000001u
#define EXCEPTION_ACCESS_VIOLATION  STATUS_ACCESS_VIOLATION
#define EXCEPTION_READ_FAULT    0
#define EXCEPTION_WRITE_FAULT   1
#define EXCEPTION_EXECUTE_FAULT 8
#define PAGE_READONLY          0x02
#define PAGE_READWRITE         0x04
#define PAGE_EXECUTE_READ      0x20
#define PAGE_EXECUTE_READWRITE 0x40
#define SEC_FILE    0x00800000
#define SEC_IMAGE   0x01000000
#define SEC_RESERVE 0x04000000
#define SEC_COMMIT  0x08000000

#define VPROT_READ       0x01
#define VPROT_WRITE      0x02
#define VPROT_EXEC       0x04
#define VPROT_WRITECOPY  0x08
#define VPROT_GUARD      0x10
#define VPROT_COMMITTED  0x20
#define VPROT_WRITEWATCH 0x40
#define VPROT_X64DATA    0x1000

typedef struct
{
    ULONG ExceptionCode, ExceptionFlags;
    void *ExceptionRecord, *ExceptionAddress;
    ULONG NumberParameters;
    ULONG_PTR ExceptionInformation[15];
} EXCEPTION_RECORD;

typedef struct { struct { HANDLE UniqueProcess, UniqueThread; } ClientId; } TEB;
static TEB sim_teb = { { (HANDLE)0x10, (HANDLE)0x2a } };
static TEB *NtCurrentTeb( void ) { return &sim_teb; }

/* ---- Mach ---- */
typedef int kern_return_t, vm_prot_t, vm_inherit_t, boolean_t;
typedef unsigned int natural_t, mach_msg_type_number_t, thread_t, mach_port_t;
typedef uint64_t mach_vm_address_t, mach_vm_size_t, mach_vm_offset_t;
typedef int *vm_region_recurse_info_t;
typedef unsigned int *thread_state_t;
#define KERN_SUCCESS 0
#define KERN_FAILURE 5
#define VM_PROT_NONE    0
#define VM_PROT_READ    1
#define VM_PROT_WRITE   2
#define VM_PROT_EXECUTE 4
#define VM_FLAGS_FIXED     0x0
#define VM_FLAGS_ANYWHERE  0x1
#define VM_FLAGS_OVERWRITE 0x4000
#define VM_INHERIT_NONE 2
#define FALSE 0
#define TRUE 1
#define SM_COW 1
#define SM_PRIVATE 2
#define SM_EMPTY 3
#define SM_SHARED 4
#define SM_TRUESHARED 5
#define SM_PRIVATE_ALIASED 6
#define SM_SHARED_ALIASED 7
#define VM_REGION_SUBMAP_INFO_COUNT_64 1
#define ARM_NEON_STATE64 17
#define ARM_NEON_STATE64_COUNT 130
typedef struct { int protection, max_protection; unsigned char share_mode; } vm_region_submap_info_data_64_t;
typedef struct { uint32_t numer, denom; } mach_timebase_info_data_t;

struct __darwin_arm_thread_state64 { uint64_t __x[29], __fp, __lr, __sp, __pc; uint32_t __cpsr, __pad; };
struct __darwin_arm_neon_state64 { __uint128_t __v[32]; uint32_t __fpsr, __fpcr; };
struct __darwin_mcontext64 { struct { uint64_t __far; uint32_t __esr, __exception; } __es;
                             struct __darwin_arm_thread_state64 __ss; struct __darwin_arm_neon_state64 __ns; };
typedef struct { struct __darwin_mcontext64 *uc_mcontext; } sim_ucontext_t;
#define ucontext_t sim_ucontext_t

#define SIM_SIZE 0x10000u
#define SIM_HOST 4
extern uint8_t *sim_mem;
extern int sim_fd;
extern int sim_host_cur[SIM_HOST], sim_host_max[SIM_HOST];
extern int sim_protects, sim_remaps, sim_neon_sets, sim_remap_refuse;

static int sim_hp( uint64_t a ) { return (a >= (uint64_t)(uintptr_t)sim_mem && a < (uint64_t)(uintptr_t)sim_mem + SIM_SIZE) ? (int)((a - (uintptr_t)sim_mem) >> 14) : -1; }
static int sim_unix_prot( int p ) { return ((p & VM_PROT_READ) ? PROT_READ : 0) | ((p & VM_PROT_WRITE) ? PROT_WRITE : 0); }
static void sim_set_host( int i, int prot )
{
    sim_host_cur[i] = prot;
    if (mprotect( sim_mem + i * 0x4000, 0x4000, sim_unix_prot( prot ) )) { perror( "mprotect" ); exit( 2 ); }
}
static mach_port_t mach_task_self( void ) { return 1; }
static uint64_t mach_absolute_time( void ) { struct timespec t; clock_gettime( CLOCK_MONOTONIC, &t ); return (uint64_t)t.tv_sec * 24000000ull + t.tv_nsec / 42; }
static kern_return_t mach_timebase_info( mach_timebase_info_data_t *i ) { i->numer = 125; i->denom = 3; return 0; }
static kern_return_t mach_vm_read_overwrite( mach_port_t t, mach_vm_address_t a, mach_vm_size_t n, mach_vm_address_t d, mach_vm_size_t *got )
{ (void)t; memcpy( (void *)(uintptr_t)d, (void *)(uintptr_t)a, n ); *got = n; return 0; }
static kern_return_t mach_vm_protect( mach_port_t t, mach_vm_address_t a, mach_vm_size_t n, boolean_t m, vm_prot_t p )
{
    int i = sim_hp( a ); (void)t; (void)m;
    if (i < 0) return mprotect( (void *)(uintptr_t)a, n, sim_unix_prot( p ) ) ? KERN_FAILURE : KERN_SUCCESS;   /* a slot */
    for (; n; n -= 0x4000, i++) { if ((p & sim_host_max[i]) != p) return KERN_FAILURE; sim_set_host( i, p ); sim_protects++; }
    return 0;
}
static kern_return_t mach_vm_allocate( mach_port_t t, mach_vm_address_t *a, mach_vm_size_t n, int f )
{
    void *r = mmap( (f & VM_FLAGS_ANYWHERE) ? NULL : (void *)(uintptr_t)*a, n, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS |
                    ((f & VM_FLAGS_ANYWHERE) ? 0 : MAP_FIXED), -1, 0 );
    (void)t;
    if (r == MAP_FAILED) return KERN_FAILURE;
    *a = (uintptr_t)r;
    return 0;
}
static kern_return_t mach_vm_deallocate( mach_port_t t, mach_vm_address_t a, mach_vm_size_t n )
{ (void)t; munmap( (void *)(uintptr_t)a, n ); return 0; }
/* A real second mapping of the same pages (memfd), at the caller's fixed address, with the source's protection. */
static kern_return_t mach_vm_remap( mach_port_t t, mach_vm_address_t *a, mach_vm_size_t n, mach_vm_address_t mask, int f,
                                    mach_port_t st, mach_vm_address_t src, boolean_t copy, vm_prot_t *cur, vm_prot_t *max, int inh )
{
    int i = sim_hp( src ), j; (void)t; (void)mask; (void)f; (void)st; (void)copy; (void)inh;
    if (sim_remap_refuse || i < 0 || sim_hp( src + n - 1 ) < 0) return KERN_FAILURE;
    *cur = 7; *max = 7;
    for (j = i; j <= sim_hp( src + n - 1 ); j++) { *cur &= sim_host_cur[j]; *max &= sim_host_max[j]; }
    if (mmap( (void *)(uintptr_t)*a, n, sim_unix_prot( *cur ), MAP_SHARED | MAP_FIXED, sim_fd, src - (uintptr_t)sim_mem ) == MAP_FAILED)
        return KERN_FAILURE;
    sim_remaps++;
    return 0;
}
static kern_return_t mach_vm_region_recurse( mach_port_t t, mach_vm_address_t *a, mach_vm_size_t *n, natural_t *depth,
                                             vm_region_recurse_info_t info, mach_msg_type_number_t *cnt )
{
    vm_region_submap_info_data_64_t *ri = (vm_region_submap_info_data_64_t *)info;
    int i = sim_hp( *a ); (void)t; (void)depth; (void)cnt;
    if (i < 0) return KERN_FAILURE;
    *n = 0x4000; ri->protection = sim_host_cur[i]; ri->max_protection = sim_host_max[i]; ri->share_mode = SM_PRIVATE;
    return 0;
}
static kern_return_t thread_set_state( thread_t th, int flavor, thread_state_t s, mach_msg_type_number_t n )
{ (void)th; (void)flavor; (void)s; (void)n; sim_neon_sets++; return 0; }

/* ---- Wine's virtual memory, simulated ---- */
static const UINT page_shift = 12;
static const UINT_PTR page_mask = 0xfff;
static const SIZE_T page_size = 0x1000;
static UINT_PTR host_page_size = 0x4000, host_page_mask = 0x3fff;
#define ROUND_ADDR(addr,mask) ((void *)((UINT_PTR)(addr) & ~(UINT_PTR)(mask)))
static BYTE **pages_vprot;   /* Wine's two-level array, set up by sim_init */
static const size_t pages_vprot_shift = 20, pages_vprot_mask = (1 << 20) - 1;
static size_t pages_vprot_size;
static BYTE *sim_vprot_ptr( uintptr_t a )
{
    size_t idx = a >> page_shift;
    if ((idx >> pages_vprot_shift) >= pages_vprot_size || !pages_vprot[idx >> pages_vprot_shift]) return NULL;
    return &pages_vprot[idx >> pages_vprot_shift][idx & pages_vprot_mask];
}
static BYTE get_page_vprot( const void *addr ) { BYTE *p = sim_vprot_ptr( (uintptr_t)addr ); return p ? *p : 0; }
static void set_page_vprot_bits( const void *addr, size_t size, BYTE set, BYTE clear )
{
    uintptr_t a = (uintptr_t)addr;
    for (; size; size -= 0x1000, a += 0x1000) { BYTE *p = sim_vprot_ptr( a ); if (p) *p = (*p & ~clear) | set; }
}
/* Wine's composition: the host page gets the union of its four 4 KB bytes; a guard bit or nothing committed: no access.
 * (The EXEC narrowing of the real port is what the tests set by hand with sim_set_host.) */
static int sim_union_prot( int i )
{
    int j, prot = 0;
    BYTE u = 0;
    for (j = 0; j < 4; j++) u |= get_page_vprot( sim_mem + i * 0x4000 + j * 0x1000 );
    if (!(u & VPROT_GUARD) && (u & VPROT_COMMITTED))
    {
        if (u & (VPROT_READ | VPROT_EXEC)) prot |= VM_PROT_READ;
        if (u & (VPROT_WRITE | VPROT_WRITECOPY)) prot |= VM_PROT_WRITE | VM_PROT_READ;
    }
    return prot;
}
static int mprotect_range( void *base, size_t size, BYTE set, BYTE clear )
{
    int i = sim_hp( (uintptr_t)base ), last = sim_hp( (uintptr_t)base + size - 1 );
    (void)set; (void)clear;
    for (; i >= 0 && i <= last; i++) sim_set_host( i, sim_union_prot( i ) );
    return 0;
}
#ifdef PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP
static pthread_mutex_t virtual_mutex = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;   /* recursive, as Wine's */
#else
static pthread_mutex_t virtual_mutex = PTHREAD_MUTEX_INITIALIZER;
#endif
static int process_exiting;
static void mutex_lock( pthread_mutex_t *m ) { if (!process_exiting) pthread_mutex_lock( m ); }
static void mutex_unlock( pthread_mutex_t *m ) { if (!process_exiting) pthread_mutex_unlock( m ); }
struct file_view { void *base; size_t size; unsigned int protect; };
static struct file_view sim_view;
static struct file_view *find_view( const void *addr, size_t size )
{ (void)size; return (uintptr_t)addr >= (uintptr_t)sim_mem && (uintptr_t)addr < (uintptr_t)sim_mem + SIM_SIZE ? &sim_view : NULL; }
struct ios_jit_mapping { void *pe_base; int unmapped; };
static struct ios_jit_mapping ios_jit_mappings[1];
static int ios_jit_mapping_count;
static int ios_storm_gate( unsigned long *n ) { return ++*n <= 20; }
static int ios_sig_storm_gate( unsigned long *n ) { return ++*n <= 20; }
static uint64_t ios_guest_ctx_rip( void ) { return 0x140001000; }
static uint64_t ios_guest_rip_now( void ) { return 0x140001000; }
uintptr_t ios_jit_anon_alias_lookup( uintptr_t a ) { (void)a; return 0; }
void *ios_jit_rx_base_global;
size_t ios_jit_pool_size_global;
int ios_jit_low_contains( uintptr_t a ) { (void)a; return 0; }
uint64_t ios_native_rip_from_hostpc( uint64_t b, uint64_t pc, const char **why ) { (void)b; (void)pc; if (why) *why = "stub"; return 0; }
static int ios_fault_read_insn( uint64_t pc, uint32_t *out ) { memcpy( out, (void *)(uintptr_t)pc, 4 ); return 1; }

#endif
