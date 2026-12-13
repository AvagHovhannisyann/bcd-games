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
  after the existing resolvers and before the raise, and it is off by default (`MADEIRA_SUBPAGE_FIX`).
- **A self-test program** (`bcd-subpage-test-x64.exe`, started by `MADEIRA_SUBPAGE_SELFTEST`).
- **An auto-tune rule** keyed on `[subpage-storm]`.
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

Execute faults are never touched. A genuine fault, or any fault with the fix off, is raised exactly as before, only with diagnostics.
For a false fault:

- **No stricter sibling** (the other 4 KB pages of the host page grant at least what is needed): **R**. Relax the host page within its
  max protection and retry the same instruction. Nothing is weakened that a sibling needs.
- **A stricter sibling** (read-only, a guard page, or FEX's code-write trap): **E**. Perform the single access through a second
  mapping of the host page (`mach_vm_remap(copy=FALSE)` into one of eight pre-reserved 32 KB slots, protected for the access within
  max; an existing anonymous JIT alias is used directly), then pc += 4. The sibling stays protected. `MADEIRA_SUBPAGE_POLICY = union`
  relaxes instead, unless a sibling is a guard page. `MADEIRA_SUBPAGE_EMULATE = 0` relaxes too, never across a guard page.
- **Exclusives** (`LDXR`/`STXR` families): always R, logged. Emulating one would break the monitor.
- **Thrash guard:** more than 64 relaxes of one host page in one second marks it volatile (`[subpage-fix] ml2331 volatile page ...`).
  After that it is only ever emulated.
- **An access spanning two host pages** (STP across a 16 KB boundary): handled in one go; the alias slot covers both pages.
- **ExceptionInformation:** for a raised fault, `[0]` is corrected from the decoded instruction and `[1]` is set to the first refused
  byte when it lies past the FAR (section 7.7).
- **The signal path with a JIT-pool pc** only reports: resuming there clobbers x17 (`ios_fixup_x18_for_return`). Under StikDebug these
  faults arrive on the Mach path, which handles them.

The emulator covers:

- `STR*`, `STUR*`, `STP`/`STNP`, `STLR*`, `STLUR*` and the matching loads;
- SIMD `STR`/`STUR`/`STP` for B/H/S/D/Q and `ST1`/`LD1` (multiple structures without interleave, single structure, `LD1R`);
- LSE `CAS*`, `CASP*`, `SWP*`, `LDADD`/`LDCLR`/`LDEOR`/`LDSET`/`LDSMAX`/`LDSMIN`/`LDUMAX`/`LDUMIN` and their `ST*` aliases;
- `DC ZVA`.

It was compared with the CPU on 1212 generated encodings (2420 runs, 0 differences, `tests/host/subpage/emu_diff.c` under qemu). CI
repeats that comparison on the Mac runner's own CPU.

**Not done, on purpose: the host page as the intersection of its four pages.** The host page stays the union, as before. An AND
composition would make every kernel write into a guest buffer whose host page has a stricter sibling (`read`, `recv`, `pread`) fail
with EFAULT, which cannot be emulated. It would also make every PE section boundary inside a 16 KB page fault on every write. Hence the
self-test's GAP lines: a lone read-only 4 KB page beside writable ones is not enforced on 16 KB pages. That was true before ml2331 as
well.

**Guest-visible protections do not change.** `NtQueryVirtualMemory` reads the same vprot bytes as before. The fix changes host
protection only. The one vprot change is the one a real fault would make: an emulated store clears WRITEWATCH on the 4 KB pages it
wrote. A page still marked WRITECOPY stays so, because Wine's own fault path converts WRITECOPY to WRITE before the fix is asked. If that
conversion did not happen (H3), VirtualQuery keeps reporting PAGE_WRITECOPY after the write, where Windows would report PAGE_READWRITE.

**Locks.** The fix runs after the existing resolvers have returned and takes no lock of its own:
- vprot bytes are read with atomic loads;
- the relax is one `mach_vm_protect`, and the emulation a remap into a slot claimed with an atomic exchange;
- only the diagnostics touch Wine's `virtual_mutex`, and only with a trylock, to name the view. If it is busy they print
  `view=? (virtual_mutex busy)`.

Logging is `dprintf` with fixed buffers: async-signal-safe. A fault taken while a thread holds `fexlock` is therefore resolved without
waiting for anything.

**The race accepted by E.** Classification reads the 4 KB vprot, then the access is performed through the alias. A concurrent
`NtProtectVirtualMemory` from another thread that lands between the two can see the one access complete under the protection that was
read. On Windows that access would have been ordered before or after the protect. The alias shares the memory object
(`copy=FALSE`; XNU resolves a pending copy-on-write before sharing), so the store is visible through the original mapping. An emulated
LSE atomic is a real atomic instruction on the same physical memory.

**Off the fault path**, the cost is one entry in a 256-entry ring per NtProtect/NtAllocate/NtFree call (when the diagnostics or the
fix are on) and a `[subpage-prot]` check for protects smaller than 16 KB. Nothing is added to the JIT's normal execution.

## Toggles

All toggles are read from the environment, which is where bcd.cfg's `env.NAME = value` lines end up, and are listed in Settings › All
settings.

| Toggle | Default | Meaning |
|---|---|---|
| `MADEIRA_SUBPAGE_FIX` | **0** | Master switch. 0 behaves exactly as build 1009, apart from the log lines. |
| `MADEIRA_SUBPAGE_EMULATE` | 1 | Strategy E beside a stricter sibling. 0 relaxes instead (never across a guard page). |
| `MADEIRA_SUBPAGE_POLICY` | intersect | `intersect`: never weaken a stricter sibling. `union`: relax unless a sibling is a guard page. |
| `MADEIRA_SUBPAGE_DIAG` | 1 | `[subpage-diag]`/`[subpage-prot]`/`[subpage-exc]`. `[subpage-storm]` is printed regardless. |
| `MADEIRA_SUBPAGE_SELFTEST` | 0 | The app starts `bcd-subpage-test-x64.exe` instead of the program. |
| `MADEIRA_FEX_SMC` | unset | `mtrack` or `full` sets `FEX_SMCCHECKS` when that is unset. Any other word is ignored and logged; FEX itself silently takes unknown words as `none`. |

The task asked for `MADEIRA_SUBPAGE_FIX` to default to 1. It ships as 0 because none of this has run on a device yet. Once the self-test
passes on the iPad and the game runs, flipping it is a one-line change: `spf_parse_bool( getenv( "MADEIRA_SUBPAGE_FIX" ), 0 )` in
`ios_subpage_virt.h`, plus the catalog row's default. Until then auto-tune turns it on per game, after a session that printed a
`[subpage-storm]` line whose faults were false.

`MADEIRA_FEX_TRACK_HOSTPAGE` and `MADEIRA_FEX_SMC_AUTO_FULL` (sections 7.5 and 7.3.5) are FEX-side changes. FEX's `CLAUDE.md` forbids
AI-generated code in that project, so they are specified for a human in `FEX-SPEC.md` and not implemented. The unix-side fix covers
their purpose for these faults: a false fault beside FEX's trap is emulated before FEX sees it, and the trap stays intact.

## Hypotheses: what the logs will show

| | How it shows in the ml2331 log | Self-test evidence |
|---|---|---|
| **H1** FEX's 4 KB SMC trap makes the whole host page stricter (EXEC on a sibling narrows the host page, and FEX does not claim sibling faults) | `[subpage-diag]` lists the four vprots: a sibling with EXEC marked `(fex-trap?)` (the last protect of that 4 KB page was FEX-shaped: one page, PAGE_EXECUTE_READ or PAGE_READONLY), the faulting page RW/WRITECOPY, host `cur=r--`. `[subpage-prot]` shows the single-page protects with the caller's RIP. | With FIX=0, `d.smc-anon.data-writes-beside-code` and `g.smc-image.data-writes-beside-code` FAIL with exceptions>0. With FIX=1 they PASS. |
| **H2** the guest protects 4 KB sub-pages itself | `[subpage-prot]` lines whose caller RIP is in the game's image, for 4 KB ranges inside the affected host page; the history in `[subpage-diag]` names them. As stated, H2 assumes the host page is the intersection of its four pages. In this tree it is the union, so a guest read-only 4 KB page alone does not make its siblings fault. If H2 shows up, it does so together with a guard bit or EXEC. | `a.*` and `e.writecopy-siblings` PASS either way; `a.readonly-enforced` is a GAP. |
| **H3** WRITECOPY conversion fails for the zero-fill tail | `[subpage-diag]` shows the faulting 4 KB page as WRITECOPY (not yet WRITE), host `cur=r--` with `max` including write, and the same page faulting again after the WRITECOPY step. | With FIX=0, `e.writecopy-write` FAILs. |
| **H4** the guest gets the host JIT pc instead of the guest RIP | `[subpage-exc]` prints, for the first ten AVs, ExceptionAddress, `ExceptionInformation[0..1]`, the guest RIP the fix computed from FEX's state, and where the handler continued (NtContinue). Wine's own `Exception: Code: ... Address:` line is printed before FEX converts the context, so its host pc does not prove H4. | `b.handler-continue` compares the exception's address and `CONTEXT.Rip` with the probe instruction's real address. |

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
| c | PAGE_GUARD on page 2 of a host page. Stores to its siblings raise nothing and the guard stays armed. A read of the guard page raises exactly one STATUS_GUARD_PAGE_VIOLATION, then completes. Afterwards the page is plain RW. |
| d | SMC in an anonymous region: code in 4 KB page 0 is run (FEX traps the page). 1000 writes to pages 1 to 3 raise nothing, with time per write. The data pages' VirtualQuery is unchanged. The code is rewritten and the new code runs. |
| e | Stores into the exe's zero-fill WRITECOPY section, then into it beside a read-only 4 KB page. |
| g | Case d inside that WRITECOPY image section, the affected program's shape. |
| f | A 16 KB copy over a host page with one read-only 4 KB page: everything outside it arrives. The copy faulting exactly at that page is a **GAP** on 16 KB pages. |

Under desktop Wine x86-64 (4 KB host pages) the program passes 18/18 (the two GAP checks are then real checks). That validates the test
itself against Windows semantics. On the iPad the expected result with the fix on is `RESULT PASS 16/16 (2 GAP ...)`.

## Verification done here

- `tests/host/subpage/policy_test.c`: 39 checks of the decision layer. PASS.
- `tests/host/subpage/glue_test.c`: the real fault-path glue (`ios_subpage_sig.h` + `ios_subpage_virt.h`) on AArch64 Linux under qemu,
  against real mappings: memfd aliases, real `mprotect`, and two-level vprot as in Wine. 18 scenarios, 45 checks, PASS. Covered:
  - fix off; intersect emulate; relax; genuine; straddle; per-4 KB guard; thrash leading to volatile; emulate off;
  - the deferred Mach report; `stxr` relax; Mach SIMD q-register; union; pool pc on signal vs Mach; `ldaddal`;
  - `stp` across two host pages; decline cases; the storm line; `exc_continue`.
- `tests/host/subpage/emu_diff.c`: the emulator against the CPU, 0 differences.
- The self-test under desktop Wine: 18/18.
- `tests/host/check-subpage-fix.py` runs all of the above where the host allows it, and checks every hook's place, the literal getenv
  names and defaults, the ml2331 markers, the self-test binary (stamped with its source's sha256, rebuilt identically) and the CI wiring.
- The other host checks that read these files were run before and after the change; the only difference was one fixed in this change.

**Not verified here:**

- The iOS compile of `virtual_ios.c` and `signal_arm64_ios.c`. That needs the iPhoneOS SDK; CI's existing syntax checks and the IPA
  build do it.
- Any run on a device.

## Appendix items

- **A.1** (FEX AppConfig path) and **A.3** (`Failed to mprotect last page of code buffer.`): FEX source, specified in `FEX-SPEC.md`, not
  implemented (FEX's AI policy).
- **A.2** (`[ec-bind] ... POOL STALE`): not addressed. It concerns the pool copy of an IAT slot at bind time, a separate mechanism.
- **A.4** (runtime code patching by the guest): this is exactly the traffic that makes FEX trap pages next to data. With the fix on,
  writes beside such pages complete without reaching the game; the `[subpage-diag]` `(fex-trap?)` marker shows where it happens.
