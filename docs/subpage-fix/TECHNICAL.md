# ml2331: false guest access faults from 4 KB Windows pages on 16 KB iOS host pages

## Summary

Wine keeps one vprot byte per 4 KB guest page. iOS protects 16 KB host pages, and Wine composes each host page from its four vprot
bytes. A fault where the guest's own 4 KB page allows the access but the host page refused it is wrong under Windows semantics. Build
1009 raised such faults to the guest as `STATUS_ACCESS_VIOLATION`. In the reported case (iPad13,16, a 64-bit D3D11 game, its `.data`
zero-fill WRITECOPY tail) that was about 237k AVs on host page `0x13a204000`, lost writes and a hang.

ml2331 adds:

- **Diagnostics**, on by default (`MADEIRA_SUBPAGE_DIAG`) and rate-limited: `[subpage-diag]`, `[subpage-prot]`, `[subpage-exc]`, plus
  `[subpage-storm]`, which is always printed.
- **One fix function** for every path that can raise such a fault: the Mach exception server, `bus_handler` and `segv_handler`. It runs
  once Wine's own fault handling (`virtual_handle_fault`) has refused the access. On the signal paths that is before their system-call,
  re-heal and alignment handling, which still see every fault the fix leaves alone. It is on by default; `MADEIRA_SUBPAGE_FIX=0` turns it off.
- **A self-test program** (`bcd-subpage-test-x64.exe`, started by `MADEIRA_SUBPAGE_SELFTEST`).
- **An auto-tune rule** keyed on `[subpage-storm]`.
- **A FEX-side claim** for writes beside SMC-trapped code in the same 16 KB host page (task 7.5), with a thrash guard, as a BCD
  build overlay (`tools/patch-fex-ios-hostpage-track.py`, `[fex-hostpage]`, `MADEIRA_FEX_TRACK_HOSTPAGE`, `MADEIRA_FEX_SMC_AUTO_FULL`).
- **Host tests** (`tests/host/check-subpage-fix.py`), run in CI.

Every new log tag carries `ml2331`.

## Files

| File | Role |
|---|---|
| `build/ntdll-unix/ios_subpage_fix.h` | Pure decision layer: classification, strategy, per-host-page bookkeeping, toggle parsers. No Wine or Mach calls. |
| `build/ntdll-unix/ios_subpage_emu.h` | ARM64 load/store decoder and emulator (`spx_decode`, `spx_execute`). |
| `build/ntdll-unix/ios_subpage_virt.h` | Included by `virtual_ios.c`: switches, host-page relax, per-4 KB PAGE_GUARD, history ring of NtProtect/NtAllocate/NtFree, `[subpage-prot]`, `[subpage-diag]`, summary, `[subpage-storm]`. |
| `build/ntdll-unix/ios_subpage_sig.h` | Included by `signal_arm64_ios.c`: `ios_subpage_fix_fault`, the Mach and signal wrappers, the alias slots for emulation, `[subpage-exc]`. |
| `virtual_ios.c`, `signal_arm64_ios.c`, `server_ios.c` | The hooks: switches in `virtual_init`; NtProtect, NtAllocate(Ex) and NtFree feed the history; both guard branches; the Mach path after `st != STATUS_ACCESS_VIOLATION` and after the frame is built; bus and segv handlers; NtContinueEx for `[subpage-exc]`. |
| `app/Madeira/WineProcessBridge.m` | `MADEIRA_SUBPAGE_SELFTEST` starts `bcd-subpage-test-x64.exe` instead of `MADEIRA_EXE` and drops `MADEIRA_ARGS`. |
| `tests/subpage/subpage_selftest.c`, `tools/build-subpage-selftest.sh` | The self-test (freestanding x64, kernel32 only) and its deterministic build. |
| `build/tools/autotune_rules.py` (+ generated Swift, fixture), `build/tools/gen-config-catalog.py` (+ the six catalog rows) | Auto-tune and Settings. |

## The decision

A fault is **false** when all of these hold:

- the address is in a committed view;
- the 4 KB page's vprot allows the access (READ for a load; WRITE or WRITECOPY for a store; the access is decoded from the instruction,
  not from the ESR);
- the page has no guard bit;
- the host refused the access.

Only page faults are judged. When the ESR is available (it is on both paths unless `thread_get_state` failed), it must be a data abort
with a translation, access-flag or permission fault status. Alignment faults, external aborts and the like go on exactly as before.
Execute faults are never touched.

With the fix off (`MADEIRA_SUBPAGE_FIX=0`) every fault goes on exactly as in build 1009, its exception record included. The fault is
only classified, for the diagnostics and the `[subpage-storm]` line. A genuine fault with the fix on is raised as before, with the
record corrected (see ExceptionInformation below). For a false fault:

- **No stricter sibling** (the other 4 KB pages of the host page grant at least what is needed): **R**. Relax the host page within its
  max protection and retry the same instruction. Nothing is weakened that a sibling needs.
- **A stricter sibling** (read-only, no access, write-watch, a guard page, or FEX's code-write trap, i.e. EXEC without WRITE): **E**.
  Perform the single access through a second mapping of the host page (`mach_vm_remap(copy=FALSE)` into one of eight pre-reserved
  32 KB slots, protected for the access within max; an existing anonymous JIT alias is used directly), then pc += 4. The sibling
  stays protected.
- **`MADEIRA_SUBPAGE_POLICY = union`** relaxes instead of emulating when the stricter siblings are only read-only, no-access or
  write-watch pages. Beside a guard page or FEX-protected code it emulates, as `intersect` does.
- **`MADEIRA_SUBPAGE_EMULATE = 0`** relaxes in the same cases. Beside a guard page or FEX-protected code it raises the fault as build
  1009 did: the host page is never opened across either.
- **Exclusives** (`LDXR`/`STXR` families) cannot be emulated without breaking the monitor. They are relaxed, logged, unless a sibling is
  a guard page or FEX-protected code; then they are raised as in build 1009.
- **Retry limit:** a fault resumed at the same instruction (relax, "the host allows it now", or a transient refusal) is counted per
  thread, pc and address. More than 8 resumes within 100 ms means resuming does not help: the relax is followed by emulation where
  emulation is allowed, otherwise the fault goes on as in build 1009. No fault can make a thread spin.
- **Thrash guard:** more than 64 relaxes of one host page in one second marks it volatile (`[subpage-fix] ml2331 volatile page ...`).
  After that it is only ever emulated.
- **An access spanning two host pages** (STP across a 16 KB boundary): handled in one go; the alias slot covers both pages.
- **An access running into a guard page** (it starts in an accessible 4 KB page and ends in a PAGE_GUARD one): Windows raises
  STATUS_GUARD_PAGE_VIOLATION for the guard page once, clears the guard, and the instruction runs again when the handler continues.
  With the fix on, the fix does the same: the guard is cleared under `virtual_mutex`, and the record becomes
  STATUS_GUARD_PAGE_VIOLATION with `[1]` at the guard page's first byte. On the Mach path that happens only where the Mach path
  dispatches guest exceptions at all (its guest-pc gate); elsewhere the signal path handles the fault.
- **ExceptionInformation:** with the fix on, for a raised fault, `[0]` is corrected from the decoded instruction and `[1]` is set to the
  first refused byte when it lies past the FAR (section 7.7). With the fix off the record is left as build 1009 built it.
- **The signal path with a JIT-pool pc** only reports: resuming there clobbers x17 (`ios_fixup_x18_for_return`). Under StikDebug these
  faults arrive on the Mach path, which handles them.

The emulator covers:

- `STR*`, `STUR*`, `STP`/`STNP`, `STLR*`, `STLUR*` and the matching loads;
- SIMD `STR`/`STUR`/`STP` for B/H/S/D/Q and `ST1`/`LD1` (multiple structures without interleave, single structure, `LD1R`);
- LSE `CAS*`, `CASP*`, `SWP*`, `LDADD`/`LDCLR`/`LDEOR`/`LDSET`/`LDSMAX`/`LDSMIN`/`LDUMAX`/`LDUMIN` and their `ST*` aliases;
- `DC ZVA`.

An access whose bytes lie within one 16-byte aligned window is performed as one host access of the same width (inline assembly), so it
keeps the single-copy atomicity FEAT_LSE2 gives the original instruction; so does a 16-byte LDP/STP at a 16-byte aligned address. Only
an access that crosses a 16-byte boundary, which the hardware does not make atomic either, is split. The LSE read-modify-write forms use
host atomics on the same physical memory. A misaligned `CAS`/`CASP`/`SWP`/`LD<op>` is declined and goes on as a fault, because the
host atomics need natural alignment. Ordered loads and stores are performed with a full barrier, at any alignment.

It was compared with the CPU on 1607 generated encodings (5447 runs, 0 differences, `tests/host/subpage/emu_diff.c` under qemu),
which also checks that an access within a 16-byte window is never split and that misaligned atomics are declined untouched. CI repeats
that comparison on the Mac runner's own CPU.

**Not done, on purpose: the host page as the intersection of its four pages.** The host page stays the union, as before. An AND
composition would make every kernel write into a guest buffer whose host page has a stricter sibling (`read`, `recv`, `pread`) fail
with EFAULT, which cannot be emulated. It would also make every PE section boundary inside a 16 KB page fault on every write. Hence the
self-test's GAP lines: a lone read-only 4 KB page beside writable ones is not enforced on 16 KB pages. That was true before ml2331 as
well.

**Guest-visible protections do not change.** `NtQueryVirtualMemory` reads the same vprot bytes as before. The fix changes host
protection only. There are two vprot changes, both of which a real access makes on Windows. An emulated store clears WRITEWATCH on the
4 KB pages it wrote. An access running into a guard page clears that page's guard bit.

This tree never converts WRITECOPY to WRITE on a write. `get_unix_prot` maps WRITECOPY to host RW, and neither `virtual_handle_fault`
nor the fix changes the bit. An emulated store into a WRITECOPY page therefore leaves VirtualQuery reporting PAGE_WRITECOPY, exactly as
every store that did not fault did in build 1009. Windows would report PAGE_READWRITE. This is a known deviation inherited from Wine,
not introduced here. `ios_wc_old_prot.h` covers one VirtualProtect case of it, opt-in.

**Locks.** The fix never waits for a lock on the path that resolves a false fault:
- vprot bytes are read lock-free, with plain byte loads (single-copy atomic on arm64);
- the relax takes Wine's `virtual_mutex` with a trylock. Under it, the relax checks that the vprot bytes it judged are unchanged, then
  calls `mach_vm_protect`. If the mutex is busy or a byte changed, the fault is emulated instead, or retried (judged afresh) where
  emulation is not allowed;
- the emulation is a remap into a slot claimed with an atomic exchange. If all eight slots are busy the fault is retried;
- the diagnostics touch `virtual_mutex` only with a trylock, to name the view. If it is busy they print `view=? (virtual_mutex busy)`.

The one exception is firing a guard page that an access ran into. That takes `virtual_mutex` and waits for it, as Wine's own guard-page
handling in `virtual_handle_fault` does just before on the same path. It runs only when that access hits a PAGE_GUARD page.

Logging is `dprintf` with fixed buffers and is async-signal-safe. Its rate-limit counters are atomic. A false fault taken while a thread
holds `fexlock` is therefore resolved without waiting for anything.

**The race accepted by E.** Classification reads the 4 KB vprot, then the access is performed through the alias. A concurrent
`NtProtectVirtualMemory` from another thread that lands between the two can see the one access complete under the protection that was
read. On Windows that access would have been ordered before or after the protect. The relax does not have this race: it rechecks the
vprot bytes under `virtual_mutex`, which `NtProtectVirtualMemory` holds while it changes them. The alias shares the memory object
(`copy=FALSE`; XNU resolves a pending copy-on-write before sharing), so the store is visible through the original mapping. An emulated
LSE atomic is a real atomic instruction on the same physical memory.

**Off the fault path**, the cost is:
- one entry in a 256-entry ring per NtProtect/NtAllocate/NtFree call (when the diagnostics or the fix are on);
- a `[subpage-prot]` check for protects smaller than 16 KB;
- two variable reads per NtContinueEx, for `[subpage-exc]`.

Nothing is added to the JIT's normal execution.

**On the fault path, with the fix off**, every access violation that reaches the hook is still classified, whatever
`MADEIRA_SUBPAGE_DIAG` says, because `[subpage-storm]` (and so auto-tune) needs to know whether the faults were false. The
classification reads the instruction (`mach_vm_read_overwrite`), the host protection (`mach_vm_region_recurse`) and the vprot bytes, and
takes a slot in a 512-entry per-host-page table. Once that table is full, new host pages get no statistics, no storm line and no thrash
guard; the fix itself works without a slot. The fault then goes on unchanged.

## Toggles

All toggles are read from the environment, which is where bcd.cfg's `env.NAME = value` lines end up, and are listed in Settings › All
settings.

| Toggle | Default | bcd.cfg line (non-default value) | Meaning |
|---|---|---|---|
| `MADEIRA_SUBPAGE_FIX` | 1 | `env.MADEIRA_SUBPAGE_FIX = 0` | Master switch for 7.2–7.4. 0 behaves exactly as build 1009, apart from the log lines. |
| `MADEIRA_SUBPAGE_EMULATE` | 1 | `env.MADEIRA_SUBPAGE_EMULATE = 0` | Strategy E beside a stricter sibling. 0 relaxes instead; beside a guard page or FEX-protected code it then raises the fault as build 1009 did. |
| `MADEIRA_SUBPAGE_POLICY` | intersect | `env.MADEIRA_SUBPAGE_POLICY = union` | `intersect`: never weaken a stricter sibling. `union`: relax across read-only, no-access and write-watch siblings; beside a guard page or FEX-protected code, emulate as `intersect` does. |
| `MADEIRA_SUBPAGE_DIAG` | 1 | `env.MADEIRA_SUBPAGE_DIAG = 0` | `[subpage-diag]`/`[subpage-prot]`/`[subpage-exc]`. `[subpage-storm]` is printed regardless. |
| `MADEIRA_SUBPAGE_SELFTEST` | 0 | `env.MADEIRA_SUBPAGE_SELFTEST = 1` | The app starts `bcd-subpage-test-x64.exe` instead of the program. |
| `MADEIRA_FEX_TRACK_HOSTPAGE` | 1 | `env.MADEIRA_FEX_TRACK_HOSTPAGE = 0` | 7.5, in FEX: a write to a guest-writable 4 KB page beside SMC-trapped code in the same 16 KB host page is claimed by FEX's tracker (invalidate + untrap the trapped siblings, retry). `[fex-hostpage]`. |
| `MADEIRA_FEX_SMC_AUTO_FULL` | 0 | `env.MADEIRA_FEX_SMC_AUTO_FULL = 1` | 7.3 step 5, in FEX: a host page with more than 64 such claims in a second stops being write-protected and its blocks validate their code per instruction (full SMC checks for those pages only). |
| `MADEIRA_FEX_SMC` | unset | `env.MADEIRA_FEX_SMC = full` (or `mtrack`) | Sets `FEX_SMCCHECKS` when that is unset; process-wide, from the start. Any other word is ignored and logged; FEX itself silently takes unknown words as `none`. |

`MADEIRA_SUBPAGE_FIX` defaults to 1, as the task asked. Auto-tune still turns it on for a game whose session ran with the fix off
(`env.MADEIRA_SUBPAGE_FIX = 0`) and printed a `[subpage-storm]` line saying most of its 1000 faults were false. A self-test session is
not scored.

`MADEIRA_FEX_TRACK_HOSTPAGE` and `MADEIRA_FEX_SMC_AUTO_FULL` are implemented in BCD's own FEX build by
`tools/patch-fex-ios-hostpage-track.py`, an overlay that `tools/build-xtajit64.sh` applies to the temporary build copy like BCD's other
47 FEX overlays. The pinned submodule is not changed and nothing is sent to FEX upstream. (FEX's `CLAUDE.md` forbids AI-written code in
contributions to FEX; the owner decided this private copy is not contributed.) What it does:

- `HandleRWXAccessViolation` also claims a **write** (`ExceptionInformation[0] == 1`) when the faulting 4 KB page is committed and
  writable for the guest (VirtualQuery: no guard, no no-access) and another 4 KB page of the same 16 KB host page is an RWX interval
  that is trapped right now. It invalidates the code from those trapped pages, restores their write access and retries. FEX traps them
  again on the next compile, so SMC detection stays correct. The guest's protections are never changed; only FEX's own trap is removed.
- If no sibling is trapped, it declines: removing the trap could not help, and this also ends a retry that keeps faulting.
- Thrash guard: more than 64 claims within a second on one host page make it volatile. With `MADEIRA_FEX_SMC_AUTO_FULL=1` (or hot
  pages on via `MADEIRA_SMC_HOT_PAGE`) its code pages become FEX hot SMC pages: never write-protected again, and FEXCore compiles their
  blocks with per-instruction code validation. Otherwise the page keeps being handled write by write, which is correct but slower.
  FEX cannot switch a running process to `SMCChecks=full`, so AUTO_FULL works per page. For process-wide checks from the start, use
  `MADEIRA_FEX_SMC=full`.
- **Order:** the unix-side fix runs first, in Wine's fault path. With `MADEIRA_SUBPAGE_FIX=1` a write beside FEX-trapped code is
  emulated there and never reaches FEX. The FEX claim covers what reaches FEX: the fix switched off, or a fault the unix side declines.
  A `[fex-hostpage]` line in a log therefore means such a fault got past the unix side.
- Checked by `tests/host/check-fex-hostpage-track.py`. It confirms the overlay applies to the pinned sources after all other overlays,
  is idempotent and refuses a changed anchor. It also compiles the new function natively against stubs and tests claim, decline,
  write-copy, guard, toggle and thrash cases. Both patched files pass an ARM64EC syntax check with llvm-mingw. It has not run on a device.

## Hypotheses: what the logs will show

| | How it shows in the ml2331 log | Self-test evidence |
|---|---|---|
| **H1** FEX's 4 KB SMC trap makes the whole host page stricter (EXEC on a sibling narrows the host page, and FEX does not claim sibling faults) | `[subpage-diag]` lists the four vprots: a sibling with EXEC marked `(fex-trap?)` (the last protect of that 4 KB page was FEX-shaped: one page, PAGE_EXECUTE_READ or PAGE_READONLY), the faulting page RW/WRITECOPY, host `cur=r--`. `[subpage-prot]` shows the single-page protects with the caller's RIP. | With FIX=0, `d.smc-anon.data-writes-beside-code` and `g.smc-image.data-writes-beside-code` FAIL with exceptions>0. With FIX=1 they PASS. |
| **H2** the guest protects 4 KB sub-pages itself | `[subpage-prot]` lines whose caller RIP is in the game's image, for 4 KB ranges inside the affected host page; the history in `[subpage-diag]` names them. As stated, H2 assumes the host page is the intersection of its four pages. In this tree it is the union, so a guest read-only 4 KB page alone does not make its siblings fault. If H2 shows up, it does so together with a guard bit or EXEC. | `a.*` and `e.writecopy-siblings` PASS either way; `a.readonly-enforced` is a GAP. |
| **H3** WRITECOPY conversion fails for the zero-fill tail | In this tree a WRITECOPY page is host-writable from the start (`get_unix_prot` maps it to RW; no conversion step exists), so a store to it can only fault when something else narrowed the host page. `[subpage-diag]` then shows the faulting 4 KB page as WRITECOPY, host `cur=r--` with `max` including write. If no sibling is stricter (no EXEC, guard or read-only page), H3 in that sense is confirmed; if one is, it is H1 or H2. | With FIX=0, `e.writecopy-write` FAILs. |
| **H4** the guest gets the host JIT pc instead of the guest RIP | `[subpage-exc]` prints, for the first ten AVs, ExceptionAddress, `ExceptionInformation[0..1]`, the guest RIP the fix computed from FEX's state, and where the handler continued (NtContinue). Wine's own `Exception: Code: ... Address:` line is printed before FEX converts the context, so its host pc does not prove H4. | `b.handler-continue` compares the exception's address and `CONTEXT.Rip` with the probe instruction's real address. |

### Which log line confirms which hypothesis

| Log line | What it confirms |
|---|---|
| `[subpage-diag]` with a sibling marked `(fex-trap?)`, faulting page RW/WRITECOPY, host `cur=r--` | **H1** |
| `[fex-hostpage] #N write at ... beside N SMC-tracked 4 KB page(s)` | **H1**, and that FEX handled it (the fault got past the unix side) |
| `[fex-hostpage] volatile host page ...` | H1 with heavy traffic: the thrash guard acted |
| `[subpage-prot]` with the caller RIP in the game image, 4 KB ranges inside the affected host page | **H2** |
| `[subpage-diag]` with the faulting page WRITECOPY, host `cur=r--`, no stricter sibling | **H3** |
| `[subpage-exc]` (ExceptionAddress, `[0]/[1]`, guest RIP, NtContinue target) and self-test `b.handler-continue` | **H4** (expected to show it is already correct) |
| `[subpage-storm]` | The storm signature (more than 1000 faults on one host page) and how many were false; auto-tune reads it |
| `[subpage-fix] ... relax/emulate/retry/volatile page` | The fix acted (no hypothesis by itself) |
| `[subpage-test] ... RESULT` | Self-test outcome |

My expectation from the code is **H1**. The JIT-pool pcs in the storm and FEX's `InvalidationTracker`, which protects single 4 KB pages
with PAGE_EXECUTE_READ and claims only addresses inside its RWX intervals, fit it. The diagnostics will confirm or refute it. H1 to H3
all end in the same class (the host refuses what Windows allows), and the fix handles that class whatever the origin.

## Self-test

`bcd-subpage-test-x64.exe` (`tests/subpage/subpage_selftest.c`) runs as an ordinary x64 program under FEX. Its accesses are x64 probe
instructions with recovery labels. A vectored handler records each exception's code, address, `ExceptionInformation` and `CONTEXT.Rip`.
It uses a 64 KB region, i.e. four host pages:

| Case | Checks |
|---|---|
| a | One read-only 4 KB page. Its siblings stay writable, and VirtualQuery reports each page's own protection. A store to the read-only page raising one AV with the right address and RIP is a **GAP** on 16 KB pages (see above). |
| b | A whole host page read-only. One AV with info0=1, info1=address and Rip=address of the store; the handler makes that page RW and continues; the store lands. VirtualQuery reports RW for that page and RO for its siblings. |
| c | PAGE_GUARD on page 2 of a host page. Stores to its siblings raise nothing and the guard stays armed. A read of the guard page raises exactly one STATUS_GUARD_PAGE_VIOLATION (info0=0, info1=the address read), then completes. Afterwards the page is plain RW. **c.straddle-into-guard:** an 8-byte read starting 4 bytes before a guard page in the same host page raises exactly one STATUS_GUARD_PAGE_VIOLATION with info1 = the guard page's first byte; the read then returns the bytes of both pages, a second read raises nothing, and the guard page reads back as PAGE_READWRITE. |
| d | SMC in an anonymous region: code in 4 KB page 0 is run (FEX traps the page). 1000 writes, each to its own 8-byte slot spread over pages 1 to 3, raise nothing, with time per write, and every slot reads back the value written. The data pages' VirtualQuery is unchanged. The code is rewritten and the new code runs. |
| e | Stores into the exe's zero-fill WRITECOPY section, then into it beside a read-only 4 KB page. |
| g | Case d inside that WRITECOPY image section, the affected program's shape. |
| f | A 16 KB copy over a host page with one read-only 4 KB page: everything outside it arrives. The copy faulting exactly at that page is a **GAP** on 16 KB pages. |

Under desktop Wine x86-64 (4 KB host pages) the program passes 19/19 (the two GAP checks are then real checks). That checks the test
against Wine's semantics, which match Windows for everything tested here except one: Wine reports PAGE_WRITECOPY after a write where
Windows reports PAGE_READWRITE, so the WRITECOPY cases accept either. On the iPad the expected result with the fix on is
`RESULT PASS 17/17 (2 GAP ...)`.

## Verification done here

- `tests/host/subpage/policy_test.c`: 48 checks of the decision layer, including the ESR filter, the retry limiter (a livelock among
  one-off faults included) and a full slot table. PASS.
- `tests/host/subpage/glue_test.c`: the real fault-path glue (`ios_subpage_sig.h` + `ios_subpage_virt.h`) on AArch64 Linux under qemu,
  against real mappings: memfd aliases, real `mprotect`, two-level vprot as in Wine, and a recursive `virtual_mutex` that a second
  thread can hold. 26 scenarios, 71 checks, PASS. Covered:
  - fix off (record unchanged, straddle included); intersect emulate; relax; genuine; straddle; per-4 KB guard; thrash leading to
    volatile; emulate off;
  - the deferred Mach report; `stxr` relax; Mach SIMD q-register; union; pool pc on signal vs Mach; `ldaddal`;
  - `stp` across two host pages; decline cases; the storm line; `exc_continue`;
  - the ESR filter (alignment faults declined on both paths); the retry limit (including a relax that does not stick); exclusives and
    union beside a guard page or FEX-protected code; an access running into a guard page (fires once, then retried; Mach with a
    non-guest pc declines); a Mach straddle counted at dispatch; host page 0; the relax with `virtual_mutex` held by another thread and
    with a vprot change between judgement and relax; all alias slots busy.
- `tests/host/subpage/emu_diff.c`: the emulator against the CPU under qemu: 1607 encodings, 5447 runs, 32 exclusives, 259 misaligned
  atomics declined, 0 differences.
- The self-test under desktop Wine (Ubuntu's wine64 9.0): 19/19.
- `tests/host/check-subpage-fix.py` runs all of the above where the host allows it, and checks every hook's place, the literal getenv
  names and defaults, the ml2331 markers, the self-test binary (stamped with its source's sha256, rebuilt identically) and the CI wiring.
- The 494 other host checks in `tests/host` that read a changed file were run on build 1009 and on this change, and their ok/FAIL
  lines were compared:
  - 481 are identical;
  - `check-autotune`, `check-bcd-settings` and `check-bcd-file-names` differ only by counting the new rule, fixture, catalog rows and
    source files;
  - `check-subpage-fix` is new;
  - three differ only in temporary paths or timing counts;
  - five fail identically on both, because this Linux host lacks Apple headers;
  - `check-wow-stack-storm` caught a third `ios_bus_syscall_fault` call in `bus_handler`. It now passes as on 1009: the fired guard
    page is raised after the existing call.

**Not verified here:**

- The iOS compile of `virtual_ios.c` and `signal_arm64_ios.c`. That needs the iPhoneOS SDK; CI's existing syntax checks and the IPA
  build do it.
- Any run on a device.

## Appendix items

- **A.1** (FEX AppConfig path): **skipped**, not cheap to do safely without a device. Cause: on Windows, FEX's
  `GetHomeDirectory()` (`Source/Common/Config.cpp`) takes `WINEHOMEDIR` (`\??\unix/var/mobile/.../Documents/wine`) and drops the
  first four characters, which leaves the relative path `unix/var/mobile/...`. That path resolves inside the game's working directory
  (the stray `unix\` folder). The global directory `/usr/local/share/fex-emu/` is a unix path used as a DOS path (`C:\usr\...`). The
  fix needs a path form that Wine's NT layer resolves with mixed slashes, and that can only be checked on the device. Until then, per-app
  FEX files under `Documents/wine/.config/fex-emu/AppConfig/` are not read. The spec is in `FEX-SPEC.md`.
- **A.3** (`Failed to mprotect last page of code buffer.`): skipped, specified in `FEX-SPEC.md`.
- **A.2** (`[ec-bind] ... POOL STALE`): skipped. It concerns the pool copy of an IAT slot at bind time, a separate mechanism.
- **A.4** (runtime code patching by the guest): informational. It is exactly the traffic that makes FEX trap pages next to data. With
  the fix on, writes beside such pages complete without reaching the game; `(fex-trap?)` in `[subpage-diag]` and `[fex-hostpage]`
  show where it happens.
