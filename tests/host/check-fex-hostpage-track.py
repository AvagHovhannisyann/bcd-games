#!/usr/bin/env python3
"""Check the FEX host-page SMC tracking overlay (ml2331, task 7.5).

1. tools/build-xtajit64.sh applies it, before the overlays that must run last.
2. On the pinned FEX sources it applies once, is idempotent, and refuses a missing anchor.
3. The new tracker function, compiled natively against stubs, claims exactly the writes it should:
   a guest-writable 4 KB page beside a trapped RWX sibling in the same 16 KB host page.
"""
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
overlay = root / "tools/patch-fex-ios-hostpage-track.py"
build = (root / "tools/build-xtajit64.sh").read_text()
line = f'python3 "$R/tools/{overlay.name}" "$R/FEX"'
assert build.count(line) == 1, "build-xtajit64.sh must apply the overlay once"
assert build.index(line) < build.index("patch-fex-ios-callret-lean.py") < build.index("patch-fex-ios-ec-exit-pool.py")
restored = build.split("\ngit -C FEX checkout --", 1)[1].splitlines()[0].split()
for rel in ("Source/Windows/ARM64EC/Module.cpp", "Source/Windows/Common/InvalidationTracker.h",
            "Source/Windows/Common/InvalidationTracker.cpp"):
    assert rel in restored, rel + " is not restored after the build"

patch = runpy.run_path(str(overlay))
pin = Path(os.environ.get("FEX_ROOT") or root / "FEX")
if not (pin / patch["TRACKER"]).is_file():
    print("Source wiring PASS. Set FEX_ROOT to run the pinned-source and native tests.")
    raise SystemExit(0)

def pinned(rel):
    return subprocess.check_output(["git", "-C", str(pin), "show", f"HEAD:{rel}"], text=True)

with tempfile.TemporaryDirectory(prefix="bcd-hostpage-") as tmp:
    tree = Path(tmp) / "FEX"
    for rel, _ in patch["FILES"]:
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        (tree / rel).write_text(pinned(rel))
    assert patch["main"](tree) == 0
    once = {rel: (tree / rel).read_text() for rel, _ in patch["FILES"]}
    assert patch["main"](tree) == 0
    assert once == {rel: (tree / rel).read_text() for rel, _ in patch["FILES"]}, "not idempotent"
    for rel, fn in patch["FILES"]:
        assert once[rel] != pinned(rel) and patch["MARK"] in once[rel]
    try:
        patch["patch_tracker"](pinned(patch["TRACKER"]).replace("bool InvalidationTracker::BeginUntrackedWriteLocked", "bool X"))
    except ValueError:
        pass
    else:
        raise AssertionError("a missing anchor was accepted")
    # a half-patched tree is refused and left alone
    (tree / patch["HEADER"]).write_text(pinned(patch["HEADER"]))
    try:
        patch["main"](tree)
    except SystemExit as error:
        assert "partly applied" in str(error)
    else:
        raise AssertionError("a partly patched tree was accepted")
    tracker = once[patch["TRACKER"]]
    module = once[patch["MODULE"]]
    assert "static_cast<int>(Exception->ExceptionInformation[0])" in module
    assert "AccessKind == 1 && HandleHostPageSiblingWrite(FaultAddress)" in tracker

# Native behaviour of HandleHostPageSiblingWrite and MarkHotSMCPage against stubs.
start = tracker.index("// " + patch["MARK"] + ": read once")
end = tracker.index("#endif\n\nbool InvalidationTracker::BeginUntrackedWriteLocked")
body = tracker[start:end]
body = body.replace('__asm volatile("mrs %0, cntvct_el0" : "=r"(Now));', "Now = FakeNow;")
body = body.replace('__asm volatile("mrs %0, cntfrq_el0" : "=r"(Frequency));', "Frequency = 1000;")
fixture = r'''
#include <atomic>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <vector>
using ULONG = uint32_t; using SIZE_T = size_t; using LPCVOID = const void*;
enum { MEM_COMMIT = 0x1000, MEM_FREE = 0x10000, PAGE_NOACCESS = 1, PAGE_READONLY = 2, PAGE_READWRITE = 4, PAGE_WRITECOPY = 8,
       PAGE_EXECUTE = 0x10, PAGE_EXECUTE_READ = 0x20, PAGE_EXECUTE_READWRITE = 0x40, PAGE_EXECUTE_WRITECOPY = 0x80, PAGE_GUARD = 0x100 };
struct MEMORY_BASIC_INFORMATION { LPCVOID BaseAddress; SIZE_T RegionSize; ULONG State, Protect; };
static std::map<uint64_t, ULONG> Prot;          // guest protection per 4 KB page (absent: free)
static std::vector<uint64_t> Invalidated, Untrapped;
static uint64_t FakeNow = 0;
static int Logs = 0;
static SIZE_T VirtualQuery(LPCVOID A, MEMORY_BASIC_INFORMATION* I, SIZE_T) {
  auto It = Prot.find(reinterpret_cast<uint64_t>(A) & ~0xfffULL);
  I->State = It == Prot.end() ? MEM_FREE : MEM_COMMIT; I->Protect = It == Prot.end() ? 0 : It->second;
  return sizeof(*I);
}
static void* NtCurrentProcess() { return nullptr; }
static long NtProtectVirtualMemory(void*, void** A, SIZE_T* S, ULONG P, ULONG* Old) {
  assert(*S == 0x1000); *Old = Prot[reinterpret_cast<uint64_t>(*A)]; Prot[reinterpret_cast<uint64_t>(*A)] = P;
  Untrapped.push_back(reinterpret_cast<uint64_t>(*A)); return 0;
}
static bool ProtIsWritable(ULONG P) { return (P & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0; }
namespace LogMan::Msg { template<class... A> void EFmt(const char*, A&&...) { ++Logs; } template<class... A> void IFmt(const char*, A&&...) {} }
struct Ctx { std::mutex M; std::mutex& GetCodeInvalidationMutex() { return M; } };
struct QueryResult { bool Enclosed; };
struct Intervals { std::vector<uint64_t> Pages; QueryResult Query(uint64_t A) const {
  for (auto P : Pages) if ((A & ~0xfffULL) == P) return {true}; return {false}; } };
class InvalidationTracker {
public:
  Ctx CTX; Intervals RWXIntervals; std::shared_mutex IntervalsLock; bool SMCDetectionDisabled {false};
  uint32_t HotPageThreshold {0}; std::mutex HotPagesLock;
  static constexpr size_t MaxHotPages = 64;
  std::atomic<uint64_t> HotPages[MaxHotPages] {}; std::atomic<uint32_t> HotPagesUsed {0};
  static constexpr size_t HostPageSlots = 32;
  struct HostPageSlot { uint64_t HostPage; uint64_t WindowStart; uint32_t Count; bool Volatile; };
  HostPageSlot HostPageFaults[HostPageSlots] {};
  bool HotSMCPagesEnabled() const { return HotPageThreshold != 0; }
  ULONG GetTrapProt(uint64_t) const { return PAGE_EXECUTE_READ; }
  ULONG GetUntrapProt(uint64_t) const { return PAGE_EXECUTE_READWRITE; }
  void InvalidateIntervalInternalLocked(uint64_t A, uint64_t S) { assert(S == 0x1000); Invalidated.push_back(A); }
  bool HandleHostPageSiblingWrite(uint64_t FaultAddress);
  bool MarkHotSMCPage(uint64_t Page);
  bool IsHot(uint64_t P) { for (uint32_t i = 0; i < HotPagesUsed; ++i) if (HotPages[i] == P) return true; return false; }
};
@BODY@
static void Reset() { Prot.clear(); Invalidated.clear(); Untrapped.clear(); }
int main() {
  const uint64_t H = 0x13a204000;
  {
    InvalidationTracker T; Reset();
    T.RWXIntervals.Pages = {H + 0x1000, H + 0x3000};
    Prot[H] = PAGE_READWRITE; Prot[H + 0x1000] = PAGE_EXECUTE_READ; Prot[H + 0x2000] = PAGE_READWRITE; Prot[H + 0x3000] = PAGE_EXECUTE_READWRITE;
    // write beside one trapped sibling: claimed, only the trapped sibling is invalidated and untrapped
    assert(T.HandleHostPageSiblingWrite(H + 0x10));
    assert(Invalidated == std::vector<uint64_t>({H + 0x1000}) && Untrapped == Invalidated);
    assert(Prot[H + 0x1000] == PAGE_EXECUTE_READWRITE && Prot[H] == PAGE_READWRITE);
    // nothing trapped any more: the retry is declined (no loop)
    Invalidated.clear(); Untrapped.clear();
    assert(!T.HandleHostPageSiblingWrite(H + 0x10) && Invalidated.empty());
    // the toggle off: declined
    Prot[H + 0x1000] = PAGE_EXECUTE_READ; IosTrackHostPage = false;
    assert(!T.HandleHostPageSiblingWrite(H + 0x10)); IosTrackHostPage = true;
    // not writable for the guest: read-only, guard, no-access, free -> declined (a genuine fault)
    for (ULONG P : {ULONG(PAGE_READONLY), ULONG(PAGE_READWRITE | PAGE_GUARD), ULONG(PAGE_NOACCESS), ULONG(PAGE_EXECUTE_READ)}) {
      Prot[H + 0x2000] = P; assert(!T.HandleHostPageSiblingWrite(H + 0x2008));
    }
    Prot.erase(H + 0x2000); assert(!T.HandleHostPageSiblingWrite(H + 0x2008));
    // write-copy data is writable for the guest
    Prot[H + 0x2000] = PAGE_WRITECOPY; assert(T.HandleHostPageSiblingWrite(H + 0x2008));
    // SMC detection off: declined
    Prot[H + 0x1000] = PAGE_EXECUTE_READ; T.SMCDetectionDisabled = true;
    assert(!T.HandleHostPageSiblingWrite(H + 0x10)); T.SMCDetectionDisabled = false;
    // a host page with no RWX interval: declined
    Prot[H + 0x4000] = PAGE_READWRITE; Prot[H + 0x5000] = PAGE_EXECUTE_READ;
    assert(!T.HandleHostPageSiblingWrite(H + 0x4010));
  }
  {
    // thrash guard without hot pages: keeps claiming, says so once, marks nothing hot
    InvalidationTracker T; Reset(); Logs = 0;
    T.RWXIntervals.Pages = {H + 0x1000};
    Prot[H] = PAGE_READWRITE;
    for (int i = 0; i < 100; ++i) { Prot[H + 0x1000] = PAGE_EXECUTE_READ; assert(T.HandleHostPageSiblingWrite(H)); }
    assert(T.HotPagesUsed == 0 && Logs <= 17);
  }
  {
    // thrash guard with hot pages (MADEIRA_FEX_SMC_AUTO_FULL=1): the 65th claim within a second makes the code page hot
    InvalidationTracker T; Reset(); T.HotPageThreshold = UINT32_MAX;
    T.RWXIntervals.Pages = {H + 0x1000};
    Prot[H] = PAGE_READWRITE;
    for (int i = 0; i < 64; ++i) { Prot[H + 0x1000] = PAGE_EXECUTE_READ; assert(T.HandleHostPageSiblingWrite(H)); }
    assert(!T.IsHot(H + 0x1000));
    Prot[H + 0x1000] = PAGE_EXECUTE_READ; assert(T.HandleHostPageSiblingWrite(H)); assert(T.IsHot(H + 0x1000));
    // a new one-second window starts the count again for another page
    FakeNow = 5000; T.RWXIntervals.Pages.push_back(H + 0x13000); Prot[H + 0x10000] = PAGE_READWRITE; Prot[H + 0x13000] = PAGE_EXECUTE_READ;
    assert(T.HandleHostPageSiblingWrite(H + 0x10000)); assert(!T.IsHot(H + 0x13000));
  }
  {
    // the environment toggles
    InvalidationTracker T;
    setenv("MADEIRA_FEX_TRACK_HOSTPAGE", "0", 1); IosTrackHostPage = IosEnvFlag("MADEIRA_FEX_TRACK_HOSTPAGE", true); assert(!IosTrackHostPage);
    setenv("MADEIRA_FEX_TRACK_HOSTPAGE", "", 1); IosTrackHostPage = IosEnvFlag("MADEIRA_FEX_TRACK_HOSTPAGE", true); assert(IosTrackHostPage);
    unsetenv("MADEIRA_FEX_SMC_AUTO_FULL"); assert(!IosEnvFlag("MADEIRA_FEX_SMC_AUTO_FULL", false));
    setenv("MADEIRA_FEX_SMC_AUTO_FULL", "1", 1); assert(IosEnvFlag("MADEIRA_FEX_SMC_AUTO_FULL", false));
  }
  puts("native PASS");
  return 0;
}
'''.replace("@BODY@", body)
cxx = shutil.which("c++") or shutil.which("clang++") or shutil.which("g++")
if not cxx:
    print("Pinned-source PASS (no C++ compiler for the native test)")
    raise SystemExit(0)
with tempfile.TemporaryDirectory(prefix="bcd-hostpage-native-") as tmp:
    src = Path(tmp) / "t.cpp"
    src.write_text("#define FEX_IOS_HOST 1\n#define ARCHITECTURE_arm64ec 1\n" + fixture)
    subprocess.run([cxx, "-std=c++20", "-O1", "-o", str(Path(tmp) / "t"), str(src)], check=True)
    subprocess.run([str(Path(tmp) / "t")], check=True)
print("check-fex-hostpage-track PASS")
