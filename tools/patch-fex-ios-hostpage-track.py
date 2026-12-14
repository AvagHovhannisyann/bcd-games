#!/usr/bin/env python3
"""Let FEX's SMC write tracker handle writes anywhere in a 16 KB host page.

Task 7.5 (ml2331, "FEX tracker granularity"). FEX write-protects guest code
for self-modifying-code detection one 4 KB page at a time (RWX intervals,
GetTrapProt). iOS protects 16 KB host pages, so a write to a guest-writable
4 KB sibling of a trapped page can fault even though Windows allows it. Before
this overlay FEX only claimed faults inside its own RWX intervals, so such a
write reached the guest as a false access violation (build 1009) unless the
unix-side sub-page fix (MADEIRA_SUBPAGE_FIX, which runs first) handled it.

With this overlay, HandleRWXAccessViolation also claims a WRITE fault when:
  - the faulting 4 KB page is committed and writable for the guest
    (VirtualQuery: no guard, no no-access, a writable protection), and
  - another 4 KB page of the same 16 KB host page is an RWX interval that is
    trapped right now (its protection is GetTrapProt).
It then does what FEX does for a write into tracked code: invalidates the code
compiled from those trapped pages, restores their write access (GetUntrapProt)
and retries. FEX traps them again when it next compiles from them, so SMC
detection stays correct. Nothing is added to the protections a guest sees:
the overlay only takes FEX's own trap away.

Thrash guard: more than 64 claims within a second on one host page make it
volatile. With MADEIRA_FEX_SMC_AUTO_FULL=1 (or hot pages already on through
MADEIRA_SMC_HOT_PAGE) its code pages become hot SMC pages: never write
protected again, and FEXCore compiles their blocks with per-instruction code
validation (full SMC checks for those pages only). Without it the host page
keeps being handled as above (correct, just slower), and one line says so.

Toggles (environment or bcd.cfg "env.NAME = value"):
  MADEIRA_FEX_TRACK_HOSTPAGE  default 1; 0 restores FEX's 4 KB-only claim.
  MADEIRA_FEX_SMC_AUTO_FULL   default 0; 1 turns on the per-page full-SMC
                              fallback for volatile host pages.

Applied to the temporary ARM64EC build copy like the other overlays; the
pinned submodule is never updated. A changed anchor refuses the patch.
"""
from pathlib import Path
import sys

MARK = "fex-hostpage-track-v1 madeira-bcd"
HEADER = "Source/Windows/Common/InvalidationTracker.h"
TRACKER = "Source/Windows/Common/InvalidationTracker.cpp"
MODULE = "Source/Windows/ARM64EC/Module.cpp"

H_DECL_OLD = ("  bool HandleRWXAccessViolation(FEXCore::Core::InternalThreadState* Thread, uint64_t HostPC, uint64_t FaultAddress, "
              "bool* HotPage = nullptr);\n")
H_DECL_NEW = ("  // madeira-bcd: AccessKind is ExceptionInformation[0] of the access violation (1: write), -1 if unknown\n"
              "  // (" + MARK + ": only a write may be claimed for a sibling in the same 16 KB host page).\n"
              "  bool HandleRWXAccessViolation(FEXCore::Core::InternalThreadState* Thread, uint64_t HostPC, uint64_t FaultAddress, "
              "bool* HotPage = nullptr,\n"
              "                                int AccessKind = -1);\n")

H_PRIV_OLD = "  bool CountSMCWriteFault(uint64_t Page);\n"
H_PRIV_NEW = H_PRIV_OLD + """  // """ + MARK + """: a write fault beside trapped code in the same 16 KB host page (task 7.5).
  // Takes IntervalsLock (shared), then HotPagesLock, then CodeInvalidationMutex, never two at once.
  bool HandleHostPageSiblingWrite(uint64_t FaultAddress);
  // Makes a page hot directly (the host-page thrash guard). NOTE: HotPagesLock must not be held.
  bool MarkHotSMCPage(uint64_t Page);
  static constexpr size_t HostPageSlots = 32;
  struct HostPageSlot {
    uint64_t HostPage;
    uint64_t WindowStart; // CNTVCT_EL0 ticks
    uint32_t Count;
    bool Volatile;
  };
  HostPageSlot HostPageFaults[HostPageSlots] {}; // Protected by HotPagesLock
"""

T_SIG_OLD = ("bool InvalidationTracker::HandleRWXAccessViolation(FEXCore::Core::InternalThreadState* Thread, uint64_t HostPc, "
             "uint64_t FaultAddress,\n"
             "                                                   bool* HotPage) {\n")
T_LAMBDA = """  const auto [NeedsInvalidate, UntrapProt] = [&](uint64_t Address) -> std::pair<bool, ULONG> {
    std::shared_lock Lock(IntervalsLock);
    if (!RWXIntervals.Query(Address).Enclosed) {
      return {false, 0};
    }
    return {true, GetUntrapProt(Address)};
  }(FaultAddress);
"""
T_SIG_NEW = ("bool InvalidationTracker::HandleRWXAccessViolation(FEXCore::Core::InternalThreadState* Thread, uint64_t HostPc, "
             "uint64_t FaultAddress,\n"
             "                                                   bool* HotPage, int AccessKind) {\n")
T_CLAIM = """#if defined(FEX_IOS_HOST) && defined(ARCHITECTURE_arm64ec)
  // """ + MARK + """: a write the guest may make, refused only because its 16 KB host page holds trapped code.
  if (!NeedsInvalidate && AccessKind == 1 && HandleHostPageSiblingWrite(FaultAddress)) {
    return true;
  }
#endif
"""

T_HOT_OLD = """void InvalidationTracker::EnableHotSMCPages(uint32_t Threshold) {
  std::scoped_lock Lock(HotPagesLock);
  HotPageThreshold = Threshold;
}
"""
T_HOT_NEW = """void InvalidationTracker::EnableHotSMCPages(uint32_t Threshold) {
#if defined(FEX_IOS_HOST) && defined(ARCHITECTURE_arm64ec)
  IosTrackHostPage = IosEnvFlag("MADEIRA_FEX_TRACK_HOSTPAGE", true);
  IosSmcAutoFull = IosEnvFlag("MADEIRA_FEX_SMC_AUTO_FULL", false);
  if (!Threshold && IosTrackHostPage && IosSmcAutoFull) {
    // Hot pages on for the host-page thrash guard only: no write-fault count ever reaches this threshold.
    Threshold = UINT32_MAX;
  }
  LogMan::Msg::IFmt("[fex-hostpage] {} track={} auto-full={} (MADEIRA_FEX_TRACK_HOSTPAGE, MADEIRA_FEX_SMC_AUTO_FULL)", "v1",
                    IosTrackHostPage ? 1 : 0, IosSmcAutoFull ? 1 : 0);
#endif
  std::scoped_lock Lock(HotPagesLock);
  HotPageThreshold = Threshold;
}
"""

T_FUNCS_ANCHOR = "bool InvalidationTracker::BeginUntrackedWriteLocked(uint64_t Address, uint64_t Size) {\n"
T_FUNCS = """#if defined(FEX_IOS_HOST) && defined(ARCHITECTURE_arm64ec)
// """ + MARK + """: read once, in EnableHotSMCPages, before any guest code runs.
static bool IosTrackHostPage = true;
static bool IosSmcAutoFull = false;
static constexpr uint64_t IosHostPageSize = 0x4000;
static constexpr uint32_t IosHostPageThrash = 64; // claims per second that make a host page volatile

static bool IosEnvFlag(const char* Name, bool Default) {
  const char* Value = std::getenv(Name);
  if (!Value || !*Value) {
    return Default;
  }
  return !(Value[0] == '0' && Value[1] == '\\0');
}

bool InvalidationTracker::MarkHotSMCPage(uint64_t Page) {
  std::scoped_lock Lock(HotPagesLock);
  if (!HotPageThreshold || !Page) {
    return false;
  }
  const auto Used = HotPagesUsed.load(std::memory_order_relaxed);
  for (uint32_t i = 0; i < Used; ++i) {
    if (HotPages[i].load(std::memory_order_relaxed) == Page) {
      return true;
    }
  }
  for (uint32_t i = 0; i < Used; ++i) {
    if (!HotPages[i].load(std::memory_order_relaxed)) {
      HotPages[i].store(Page, std::memory_order_release);
      return true;
    }
  }
  if (Used == MaxHotPages) {
    return false; // table full: the page keeps its write trap
  }
  HotPages[Used].store(Page, std::memory_order_release);
  HotPagesUsed.store(Used + 1, std::memory_order_release);
  return true;
}

// """ + MARK + """ (task 7.5): FEX write-protects code per 4 KB page, iOS per 16 KB host page. A guest write to a
// writable 4 KB page that shares its host page with trapped code is legal under Windows; claim it as if it hit
// the code: invalidate the trapped siblings, restore their write access, retry. FEX traps them again when it
// next compiles from them. The guest's own protections are never changed (only FEX's trap is taken away).
bool InvalidationTracker::HandleHostPageSiblingWrite(uint64_t FaultAddress) {
  if (!IosTrackHostPage) {
    return false;
  }
  constexpr uint64_t GuestPage = 0x1000;
  constexpr size_t Subs = IosHostPageSize / GuestPage;
  const uint64_t HostPage = FaultAddress & ~(IosHostPageSize - 1);
  const uint64_t FaultPage = FaultAddress & ~(GuestPage - 1);
  uint64_t Pages[Subs];
  ULONG Trap[Subs], Untrap[Subs];
  size_t Count = 0;
  {
    std::shared_lock Lock(IntervalsLock);
    if (SMCDetectionDisabled) {
      return false;
    }
    for (uint64_t Page = HostPage; Page < HostPage + IosHostPageSize; Page += GuestPage) {
      if (Page != FaultPage && RWXIntervals.Query(Page).Enclosed) {
        Pages[Count] = Page;
        Trap[Count] = GetTrapProt(Page);
        Untrap[Count] = GetUntrapProt(Page);
        ++Count;
      }
    }
  }
  if (!Count) {
    return false;
  }

  // The write must be one Windows allows on the faulting 4 KB page.
  MEMORY_BASIC_INFORMATION Info {};
  if (VirtualQuery(reinterpret_cast<LPCVOID>(FaultAddress), &Info, sizeof(Info)) != sizeof(Info) || Info.State != MEM_COMMIT ||
      (Info.Protect & (PAGE_GUARD | PAGE_NOACCESS)) || !ProtIsWritable(Info.Protect)) {
    return false;
  }
  // Keep only the siblings that are trapped now. None trapped: untrapping cannot help (the host refuses the
  // write for another reason), so decline; this is also what ends a retry that keeps faulting.
  size_t Trapped = 0;
  for (size_t i = 0; i < Count; ++i) {
    MEMORY_BASIC_INFORMATION Sub {};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(Pages[i]), &Sub, sizeof(Sub)) == sizeof(Sub) && Sub.State == MEM_COMMIT &&
        (Sub.Protect & 0xff) == Trap[i]) {
      Pages[Trapped] = Pages[i];
      Untrap[Trapped] = Untrap[i];
      ++Trapped;
    }
  }
  if (!Trapped) {
    return false;
  }

  // Thrash guard: claims per host page within a second.
  bool TurnedVolatile = false, IsVolatile = false;
  {
    uint64_t Now, Frequency;
    __asm volatile("mrs %0, cntvct_el0" : "=r"(Now));
    __asm volatile("mrs %0, cntfrq_el0" : "=r"(Frequency));
    std::scoped_lock Lock(HotPagesLock);
    auto& Slot = HostPageFaults[(HostPage / IosHostPageSize) % HostPageSlots];
    if (Slot.HostPage != HostPage || Now - Slot.WindowStart > Frequency) {
      Slot = {HostPage, Now, 0, false};
    }
    if (++Slot.Count > IosHostPageThrash && !Slot.Volatile) {
      Slot.Volatile = TurnedVolatile = true;
    }
    IsVolatile = Slot.Volatile;
  }
  if (TurnedVolatile) {
    static std::atomic<uint32_t> VolatileLogs {0};
    size_t Hot = 0;
    if (HotSMCPagesEnabled()) {
      for (size_t i = 0; i < Trapped; ++i) {
        Hot += MarkHotSMCPage(Pages[i]) ? 1 : 0;
      }
    }
    if (VolatileLogs.fetch_add(1, std::memory_order_relaxed) < 16) {
      if (Hot) {
        LogMan::Msg::EFmt("[fex-hostpage] volatile host page {:#x}: more than {} sibling writes in a second; {} code page(s) no longer "
                          "write-protected, their blocks validate their code per instruction",
                          HostPage, IosHostPageThrash, Hot);
      } else {
        LogMan::Msg::EFmt("[fex-hostpage] volatile host page {:#x}: more than {} sibling writes in a second; still handled one by one "
                          "(MADEIRA_FEX_SMC_AUTO_FULL=1 stops write-protecting its code instead)",
                          HostPage, IosHostPageThrash);
      }
    }
  }

  {
    std::scoped_lock Lock(CTX.GetCodeInvalidationMutex());
    for (size_t i = 0; i < Trapped; ++i) {
      InvalidateIntervalInternalLocked(Pages[i], GuestPage);
      ULONG TmpProt;
      void* TmpAddress = reinterpret_cast<void*>(Pages[i]);
      SIZE_T TmpSize = GuestPage;
      NtProtectVirtualMemory(NtCurrentProcess(), &TmpAddress, &TmpSize, Untrap[i], &TmpProt);
    }
  }

  static std::atomic<uint64_t> Claims {0};
  const uint64_t N = Claims.fetch_add(1, std::memory_order_relaxed) + 1;
  if (N <= 16 || (N % 4096) == 0) {
    LogMan::Msg::EFmt("[fex-hostpage] #{} write at {:#x} beside {} SMC-tracked 4 KB page(s) of host page {:#x} (first {:#x}): "
                      "invalidated and unprotected them, retrying{}",
                      N, FaultAddress, Trapped, HostPage, Pages[0], IsVolatile ? " (volatile)" : "");
  }
  return true;
}
#endif

"""

M_CALL_OLD = "InvalidationTracker->HandleRWXAccessViolation(Thread, NativeContext->Pc, FaultAddress, &SmcHotPage)"
M_CALL_NEW = ("InvalidationTracker->HandleRWXAccessViolation(Thread, NativeContext->Pc, FaultAddress, &SmcHotPage,\n"
              "                                                                                 "
              "static_cast<int>(Exception->ExceptionInformation[0]) /* " + MARK + " */)")


def replace_once(source, old, new, what):
    if source.count(old) != 1:
        raise ValueError(f"expected one anchor for {what}, found {source.count(old)}")
    return source.replace(old, new, 1)


def patch_header(source):
    source = replace_once(source, H_DECL_OLD, H_DECL_NEW, "the HandleRWXAccessViolation declaration")
    return replace_once(source, H_PRIV_OLD, H_PRIV_NEW, "CountSMCWriteFault")


def patch_tracker(source):
    source = replace_once(source, T_SIG_OLD + T_LAMBDA, T_SIG_NEW + T_LAMBDA + T_CLAIM, "HandleRWXAccessViolation")
    source = replace_once(source, T_HOT_OLD, T_HOT_NEW, "EnableHotSMCPages")
    return replace_once(source, T_FUNCS_ANCHOR, T_FUNCS + T_FUNCS_ANCHOR, "BeginUntrackedWriteLocked")


def patch_module(source):
    return replace_once(source, M_CALL_OLD, M_CALL_NEW, "the ARM64EC HandleRWXAccessViolation call")


FILES = ((HEADER, patch_header), (TRACKER, patch_tracker), (MODULE, patch_module))


def main(root):
    root = Path(root)
    texts = {rel: (root / rel).read_text() for rel, _ in FILES}
    marked = [rel for rel, text in texts.items() if MARK in text]
    if len(marked) == len(FILES):
        print(f"{MARK}: already applied")
        return 0
    if marked:
        raise SystemExit(f"{MARK}: partly applied ({', '.join(marked)}); refusing")
    out = {rel: fn(texts[rel]) for rel, fn in FILES}  # all anchors checked before anything is written
    for rel, text in out.items():
        (root / rel).write_text(text)
    print(f"{MARK}: applied to {len(out)} files")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: patch-fex-ios-hostpage-track.py <FEX checkout>")
    try:
        sys.exit(main(sys.argv[1]))
    except ValueError as error:
        raise SystemExit(f"{MARK}: {error}")
