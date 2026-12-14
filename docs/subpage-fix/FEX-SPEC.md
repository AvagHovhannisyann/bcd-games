# FEX-side changes for ml2331, specified for a human contributor

Sections 1 and 2 are now implemented in BCD's own FEX build by `tools/patch-fex-ios-hostpage-track.py` (see `TECHNICAL.md`, Toggles).
It is a build overlay for BCD's private copy and is not contributed to FEX. It differs from the text below in three ways:
`MADEIRA_FEX_TRACK_HOSTPAGE` defaults to 1; the claim is made on the write fault itself, not by trapping all four pages up front; and
AUTO_FULL works per page through FEX's hot SMC pages. Sections 4 (A.1) and the A.3 note remain specifications only.

## 1. Host-page-aware SMC trap (`MADEIRA_FEX_TRACK_HOSTPAGE`, task section 7.5)

**Where:** `FEX/Source/Windows/Common/InvalidationTracker.cpp`: `ProtectRWXIntervalsInternal`, `HandleRWXAccessViolation`,
`GetTrapProt`/`GetUntrapProt`, `ReprotectRWXIntervals`.

**Today:**

- FEX traps a 4 KB page it translated code from with `NtProtectVirtualMemory(PAGE_EXECUTE_READ)` (or `PAGE_READONLY`).
- On a 16 KB host page Wine cannot enforce that for one quarter only. If the trap takes the whole host page, stores to its three
  siblings fault too.
- `HandleRWXAccessViolation` claims a fault only when the address lies inside `RWXIntervals`, so sibling faults go on to the guest as
  access violations (H1).

**Wanted, behind `MADEIRA_FEX_TRACK_HOSTPAGE` (default 0 until measured):**

1. Know the host page size. Windows APIs report 4 KB, so use 16 KB under BCD's iOS build define, or a value the unix side exports.
2. In `HandleRWXAccessViolation`, also claim a write fault whose address is not in `RWXIntervals` but whose host page holds a trapped
   RWX interval:
   - untrap that host page's trapped pages (`GetUntrapProt`);
   - invalidate their code;
   - return "handled, retry".
   - Count it in the hot-page logic, so a page written this way is not re-trapped at once (see item 3).
3. Optionally, do not trap a 4 KB page at all when a writable non-RWX sibling exists in its host page. Treat it as hot instead
   (block-entry validation, as for `FEX_SMCCHECKS=full` on that page only).
4. `NtQueryVirtualMemory`/`VirtualQuery` must keep reporting the guest's own 4 KB protections. Wine already reports the vprot FEX
   set, so FEX's trap is visible to the guest today. A guest that checks its code page's protection (anti-tamper) sees
   PAGE_EXECUTE_READ where it set PAGE_EXECUTE_READWRITE. Hiding that needs a guest-protection shadow in FEX or a "protect for the
   emulator" call in Wine that does not touch the reported vprot.

**With ml2331's fix on** (and `MADEIRA_SUBPAGE_EMULATE` at its default 1), item 2 is not needed for correctness: the unix side
emulates the sibling's access before FEX sees the fault, and the trap on the code page stays. The unix side never relaxes a host page
across a trapped page, whatever the policy. With `MADEIRA_SUBPAGE_EMULATE=0` such a fault goes to FEX and the guest as before. Item 2
would still save the emulation cost on pages that are written very often.

## 2. Thrash fallback (`MADEIRA_FEX_SMC_AUTO_FULL`, task section 7.3.5)

**Wanted, default 0:** when one host page has been untrapped and re-trapped more than 64 times in one second, stop trapping it and
validate its blocks at entry instead. If FEX cannot do that per page, switch the process to `SMCChecks=full`, once, with a log line.

**The unix side already does its half** for the host pages it relaxes: `[subpage-fix] ml2331 volatile page ...` after 64 relax cycles,
and then only emulates on that page. Host pages beside a trapped page are never relaxed, only emulated, so FEX's own re-trap cycles are
not covered by this.

## 3. `MADEIRA_FEX_SMC`

This needs no FEX change. FEX reads `FEX_SMCCHECKS` from the Windows environment; the unix side sets it from `MADEIRA_FEX_SMC`
(`mtrack` or `full`) when it is unset. FEX's own parser takes any other word, "2" included, as `none`.

## 4. A.1: the AppConfig path resolves relative to the game's folder

**Where:** `FEX/Source/Common/Config.cpp`, `GetHomeDirectory()` (the `_WIN32` branch) and `GetConfigDirectory()`.

**Cause:**

- `GetHomeDirectory()` takes `WINEHOMEDIR` and skips its first four characters (`\??\`) to get a DOS path.
- Wine sets `WINEHOMEDIR` with `unix_to_nt_file_name`. On iOS no drive letter covers the app container, so the value is
  `\??\unix\var\mobile\Containers\Data\Application\<UUID>\...`.
- Skipping `\??\` leaves `unix\var\...`, a relative path. Every later lookup (`<home>\.config\fex-emu\AppConfig\<exe>.json`) then
  resolves against the game's working directory, and creating the folder leaves a stray `unix\` directory inside the game's folder.

**Wanted:**

- When the value after `\??\` does not start with a drive letter and a colon, keep an absolute form instead: `\\?\unix\...`, the
  Win32 spelling of the same NT path.
- Document that per-app FEX options then live in `Documents/wine/.config/fex-emu/AppConfig/<exe>.json`.
- The global lookup `\??\C:\usr\local\share\fex-emu\Config.json` (`GLOBAL_DATA_DIRECTORY` on a drive) should be skipped on Windows,
  or pointed at the same folder. It only costs a failed open.

## 5. A.3: `Failed to mprotect last page of code buffer.`

**Where:** `FEX/FEXCore/include/FEXCore/Utils/AllocatorHooks.h`, the `_WIN32` `VirtualProtect` wrapper, used by
`FEXCore/Source/Interface/Core/CPUBackend.cpp` (around line 536) and `ThreadPoolAllocator.h` (line 423).

**Cause: an inverted return value.**

- The wrapper returns `::VirtualProtect(Ptr, Size, prot, nullptr) == 0`, i.e. **true on failure**. Its callers log the error when it
  returns false.
- BCD's `NtProtectVirtualMemory` accepts a NULL old-protection pointer (`ios_old_prot_sink`), so the call succeeds.
- The message is therefore printed every time the guard page **was** set. It is noise, not a failure.

**Wanted:**

- Return `!= 0`.
- Pass a real `DWORD` for the old protection: Windows itself fails the call when that pointer is NULL.

**Note:** on 16 KB host pages the 4 KB `PAGE_NOACCESS` guard at the buffer's end is not enforced unless the whole host page is the
guard. Wine composes the host page from its four 4 KB pages, and the JIT pool's own protections are not changed by Wine at all. A real
guard needs a 16 KB-aligned spare page at the end of each code buffer, or none (FEX has other overrun checks).

## 6. Not FEX, for the record

- **A.2** `[ec-bind] ... POOL STALE`: the JIT-pool copy of an import slot is not refreshed at bind time. This is BCD's pool-copy
  mechanism, separate from ml2331.
- **A.4** runtime code patching by the guest: this is the traffic that makes FEX trap pages next to data. ml2331's diagnostics mark
  such siblings `(fex-trap?)` in `[subpage-diag]`.
