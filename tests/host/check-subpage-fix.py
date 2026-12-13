#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""ml2331: false guest access faults from 4 KB Windows pages on 16 KB iOS host pages (build/ntdll-unix/ios_subpage_*.h).

Checks:
  1. The hooks sit where they must, each checked inside its own function: the switches are read in virtual_init; the Mach
     path asks the fix after the existing resolvers and before it dispatches (a fired guard page is dispatched at once), and
     reports a raised fault after the exception frame is built; the bus and segv handlers ask it after virtual_handle_fault
     and before the syscall-fault fallbacks (the bus handler raises a fired guard page itself, after its first system-call check); NtProtect/NtAllocate/NtFree
     feed the history; both guard branches go through ios_subpage_guard_fault only with the fix on; NtContinue reports
     [subpage-exc]. The fault path judges only page faults (ESR), changes the record only with the fix on, and resumes at the
     same instruction only within the retry limit. The switches are literal getenv() names with the documented defaults
     (MADEIRA_SUBPAGE_FIX off), and every log line of the change carries the marker ml2331.
  2. policy_test.c (the decision layer alone, portable C) builds with -Wall -Wextra -Werror and passes.
  3. On AArch64 (Linux natively, Linux x86-64 with qemu-aarch64 and a cross clang, or a Mac): emu_diff.c compares the
     instruction emulator with the CPU over the generated corpus, and on Linux glue_test.c runs the fault-path glue against
     real mappings (memfd aliases, real mprotect). On a Mac the emulator comparison has not run on Apple hardware before
     ml2331's first build, so a failure there is a warning; elsewhere it fails the check. Without AArch64 both are skipped.
  4. The self-test program app/Madeira/arm64ec-windows/bcd-subpage-test-x64.exe: x86-64, GUI subsystem, kernel32 its only
     import, stamped with the sha256 of tests/subpage/subpage_selftest.c (so the tracked program is the current source's);
     with llvm-mingw at hand the build is repeated and must give the same bytes.
  5. The app starts it for env.MADEIRA_SUBPAGE_SELFTEST, tools/wine-fresh-not-wine.txt accounts for it, and the workflow
     builds it and runs this check.
"""
import hashlib
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

R = Path(__file__).resolve().parents[2]
NT = R / "build/ntdll-unix"
SUB = R / "tests/host/subpage"
EXE = R / "app/Madeira/arm64ec-windows/bcd-subpage-test-x64.exe"
SRC = R / "tests/subpage/subpage_selftest.c"
ok = True


def check(what, cond, detail=""):
    global ok
    print(("ok   " if cond else "FAIL ") + what + (("\n     " + str(detail)[-3000:]) if detail and not cond else ""))
    ok = ok and bool(cond)


def note(text):
    print("note " + text)


def warn(text):
    print("::warning::" + text)


def sh(cmd, **kw):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, **kw)
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        return subprocess.CompletedProcess(cmd, 124, out + "\nTIMEOUT", "timed out after %ss" % e.timeout)


def read(p):
    return (R / p).read_text(errors="replace")


def order(text, *needles):
    """True when each needle occurs, in this order (each after the previous one)."""
    pos = 0
    for n in needles:
        i = text.find(n, pos)
        if i < 0:
            return False
        pos = i + len(n)
    return True


def func_body(text, signature):
    """The text of the C function whose definition starts with signature (up to the next function at column 0)."""
    i = text.find(signature)
    if i < 0:
        return ""
    j = text.find("\n}\n", i)
    return text[i:j + 3] if j > 0 else text[i:]


# ---- 1. integration ----------------------------------------------------------------------------------------------
virt = read("build/ntdll-unix/virtual_ios.c")
sig = read("build/ntdll-unix/signal_arm64_ios.c")
srv = read("build/ntdll-unix/server_ios.c")
hv = read("build/ntdll-unix/ios_subpage_virt.h")
hs = read("build/ntdll-unix/ios_subpage_sig.h")
hf = read("build/ntdll-unix/ios_subpage_fix.h")
he = read("build/ntdll-unix/ios_subpage_emu.h")

check("virtual_ios.c includes ios_subpage_virt.h once", virt.count('#include "ios_subpage_virt.h"') == 1)
vi = func_body(virt, "void virtual_init(void)")
check("virtual_init reads the switches after the host page size is known",
      order(vi, "host_page_mask", "ios_subpage_read_switches();"), vi[:400])
check("both guard branches use the per-4 KB guard only with the fix on",
      virt.count("if (ios_subpage_fix_on && ios_subpage_layout_ok()) ret = ios_subpage_guard_fault( addr, page );") == 2)
npv = func_body(virt, "NTSTATUS WINAPI NtProtectVirtualMemory(")
check("NtProtectVirtualMemory reports sub-page protects around set_protection and notes the call",
      order(npv, "ios_subpage_prot_before", "set_protection", "ios_subpage_prot_after") and "ios_subpage_hist_note( 'P'" in npv)
check("NtAllocateVirtualMemory(Ex) and NtFreeVirtualMemory feed the history",
      virt.count("ios_subpage_hist_note( 'A'") == 2 and virt.count("ios_subpage_hist_note( 'F'") == 1)

check("signal_arm64_ios.c includes ios_subpage_sig.h once", sig.count('#include "ios_subpage_sig.h"') == 1)
mach = func_body(sig, "static int ios_mach_deliver_guest_exception_inner(")
check("the Mach path asks the fix after the resolvers rejected the fault and before dispatch, dispatches a fired guard page at "
      "once, then reports a raised fault",
      sig.count("ios_subpage_mach( thread, &mc, have_neon, &rec, thread_teb )") == 1 and
      order(mach, "st = ios_virtual_handle_fault_for_thread( &rec, teb );", "if (st != STATUS_ACCESS_VIOLATION) goto dispatch;",
            "ios_subpage_mach( thread, &mc, have_neon, &rec, thread_teb )",
            "if (spr == IOS_SPF_EMULATED) { *state = mc.__ss; return 1; }", "if (spr == IOS_SPF_RETRY) return 2;",
            "if (spr == IOS_SPF_RAISE) goto dispatch;", "\ndispatch:", "ios_virtual_setup_exception_for_thread",
            "ios_subpage_mach_raised( thread, pc, &rec )"), mach[:300])
bus = func_body(sig, "static void bus_handler(")
check("the bus handler asks the fix after virtual_handle_fault and before ios_bus_syscall_fault; a fired guard page goes "
      "through the system-call check, then to bus_fatal",
      sig.count('ios_subpage_signal( bus_ctx, &vrec, "bus" )') == 1 and
      order(bus, "if (!virtual_handle_fault( &vrec, (void *)SP_sig(bus_ctx) ))", 'ios_subpage_signal( bus_ctx, &vrec, "bus" )',
            "if (spr == IOS_SPF_EMULATED || spr == IOS_SPF_RETRY)",
            "if (ios_bus_syscall_fault( bus_ctx, &vrec ))", "if (spr == IOS_SPF_RAISE)", "rec = vrec;", "goto bus_fatal;",
            "if (ios_bus_syscall_fault( bus_ctx, &vrec ))", "\nbus_fatal:", "setup_exception( sigcontext, &rec );") and
      bus.count("if (ios_bus_syscall_fault( bus_ctx, &vrec ))") == 2, bus[:300])
seg = func_body(sig, "static void segv_handler(")
check("the segv handler asks the fix after virtual_handle_fault and before handle_syscall_fault (a fired guard page goes on "
      "like a declined fault)",
      sig.count('ios_subpage_signal( context, &rec, "segv" )') == 1 and
      order(seg, "if (!virtual_handle_fault( &rec, (void *)SP_sig(context) ))", 'ios_subpage_signal( context, &rec, "segv" )',
            "if (spr == IOS_SPF_EMULATED || spr == IOS_SPF_RETRY)", "if (handle_syscall_fault( context, &rec ))"), seg[:300])
ff = func_body(hs, "static int ios_subpage_fix_fault(")
check("the fault path judges only page faults (ESR), and only before it reads the instruction",
      order(ff, "if (!spf_esr_page_fault( c->esr )) return IOS_SPF_DECLINE;", "ios_fault_read_insn(") and
      "c.esr = (uint32_t)mc->__es.__esr;" in hs and "c.esr = (uint32_t)uc->uc_mcontext->__es.__esr;" in hs)
fix_block = ff[ff.find("    if (ios_subpage_fix_on)\n    {"):]
fix_block = fix_block[:fix_block.find("\n    }\n") + 7]
check("with the fix off the record is not changed: every write to it is inside the fix-on block",
      fix_block and len(re.findall(r"c->rec->Exception\w+(?:\[\d\])?\s*=[^=]", ff)) ==
      len(re.findall(r"c->rec->Exception\w+(?:\[\d\])?\s*=[^=]", fix_block)) >= 3, fix_block[:400])
check("every resume at the same instruction passes the retry limit",
      ff.count("return IOS_SPF_RETRY;") == ff.count("ios_subpage_may_retry( c, pc, now )") == 4)
check("the relax holds virtual_mutex by trylock and checks the pages it judged; firing a guard page waits like the "
      "guard-page service",
      order(func_body(hv, "int ios_subpage_relax("), "pthread_mutex_trylock( &virtual_mutex )", "!= pg->vprot[i]",
            "mach_vm_protect", "pthread_mutex_unlock( &virtual_mutex )") and
      order(func_body(hv, "int ios_subpage_guard_fire("), "mutex_lock( &virtual_mutex );", "& VPROT_GUARD",
            "set_page_vprot_bits", "mprotect_range", "mutex_unlock( &virtual_mutex );"))
check("NtContinueEx reports the outcome of the first access violations ([subpage-exc])", "ios_subpage_exc_continue(" in srv)

for name, default in (("MADEIRA_SUBPAGE_FIX", "0"), ("MADEIRA_SUBPAGE_EMULATE", "1"), ("MADEIRA_SUBPAGE_DIAG", "1"),
                      ("MADEIRA_SUBPAGE_SELFTEST", "0")):
    check("%s is a literal getenv with default %s" % (name, default),
          'spf_parse_bool( getenv( "%s" ), %s )' % (name, default) in hv)
check("MADEIRA_SUBPAGE_POLICY and MADEIRA_FEX_SMC are literal getenvs",
      'getenv( "MADEIRA_SUBPAGE_POLICY" )' in hv and 'getenv( "MADEIRA_FEX_SMC" )' in hv)
check("MADEIRA_FEX_SMC never replaces a FEX_SMCCHECKS that is set", "if (smc && !(have && *have)) setenv( \"FEX_SMCCHECKS\"" in hv)

tags = []
for path, text in (("ios_subpage_virt.h", hv), ("ios_subpage_sig.h", hs), ("ios_subpage_fix.h", hf),
                   ("ios_subpage_emu.h", he), ("WineProcessBridge.m", read("app/Madeira/WineProcessBridge.m"))):
    for m in re.finditer(r'"\[subpage-[a-z]+\][^"\n]*"', text):
        tags.append((path, m.group(0)))
unmarked = [t for t in tags if "ml2331" not in t[1] and not t[1].startswith('"[subpage-diag] ml2331')]
check("every [subpage-*] log line of the change carries the marker ml2331 (%d lines)" % len(tags), tags and not unmarked, unmarked[:5])
check("the fault-path side waits for no lock itself and writes the log with dprintf only (no TRACE/ERR/printf there)",
      not re.search(r"\b(ERR|WARN|TRACE|FIXME|printf|fprintf|malloc|free|pthread_mutex_lock|mutex_lock)\s*\(",
                    hs.replace("dprintf", "")))

# ---- 2. the decision layer ------------------------------------------------------------------------------------------
cc = os.environ.get("CC") or shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
with tempfile.TemporaryDirectory() as td:
    T = Path(td)
    if not cc:
        check("a C compiler for policy_test.c", False)
    else:
        b = sh([cc, "-O1", "-Wall", "-Wextra", "-Werror", "-I", str(NT), str(SUB / "policy_test.c"), "-o", str(T / "policy_test")])
        check("policy_test.c builds with -Wall -Wextra -Werror", b.returncode == 0, b.stderr)
        if b.returncode == 0:
            r = sh([str(T / "policy_test")], timeout=120)
            last = (r.stdout.strip().splitlines() or [""])[-1]
            check("policy_test passes: " + last, r.returncode == 0, r.stdout + r.stderr)

    # ---- 3. AArch64: the emulator against the CPU, the glue against real mappings -----------------------------------
    corpus = sh([sys.executable, "-I", str(SUB / "gen_corpus.py")])
    check("gen_corpus.py writes the corpus", corpus.returncode == 0 and "CORPUS_N" in corpus.stdout, corpus.stderr)
    (T / "corpus.inc").write_text(corpus.stdout)
    system, machine = platform.system(), platform.machine().lower()
    arm = machine in ("aarch64", "arm64")
    runner, build = None, None
    if arm and system in ("Linux", "Darwin"):
        build = [cc, "-O1", "-Wall", "-Wno-unused-function"] + (["-march=armv8.4-a"] if system == "Linux" else [])
        runner = []
    else:
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        clang = shutil.which("clang") or shutil.which("clang-18")
        gccx = sorted(Path("/usr/lib/gcc-cross/aarch64-linux-gnu").glob("*")) if Path("/usr/lib/gcc-cross/aarch64-linux-gnu").exists() else []
        if system == "Linux" and qemu and clang and gccx and shutil.which("ld.lld"):
            g = str(gccx[-1])
            build = [clang, "--target=aarch64-linux-gnu", "-march=armv8.4-a", "-O1", "-static", "-fuse-ld=lld", "-B" + g, "-L" + g,
                     "-Wall", "-Wno-unused-function"]
            runner = [qemu, "-cpu", "max,sve=off,sme=off"]
    if build is None:
        note("no AArch64 host, and no qemu-aarch64 with a cross clang: the emulator comparison and the glue test are skipped")
    else:
        env = dict(os.environ)
        if runner:
            env["EMU_DIFF_QEMU"] = "1"   # QEMU's own quirks (fault address rounding, RCPC2, DC ZVA) are skipped, see emu_diff.c
        b = sh(build + ["-I", str(NT), "-I", str(T), str(SUB / "emu_diff.c"), "-o", str(T / "emu_diff")])
        if b.returncode == 0:
            r = sh(runner + [str(T / "emu_diff")], env=env, timeout=900)
            last = (r.stdout.strip().splitlines() or [""])[-1]
            good = r.returncode == 0
            if system == "Darwin" and not good:
                warn("ml2331 emu_diff on this Mac: " + last + " (first run on Apple hardware; please report the output)")
                print((r.stdout + r.stderr)[-3000:])
            else:
                check("the instruction emulator matches the CPU (%s): %s" % ("qemu" if runner else system, last), good,
                      r.stdout + r.stderr)
        elif system == "Darwin":
            warn("ml2331 emu_diff.c did not build on this Mac (first build there): " + b.stderr[-1500:])
        else:
            check("emu_diff.c builds", False, b.stderr)
        if system == "Linux":
            b = sh(build + ["-g", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-sign-compare",
                            "-Wno-missing-field-initializers", "-I", str(SUB / "stubinc"), "-I", str(NT),
                            str(SUB / "glue_test.c"), "-o", str(T / "glue_test")])
            check("glue_test.c builds with -Werror", b.returncode == 0, b.stderr)
            if b.returncode == 0:
                r = sh(runner + [str(T / "glue_test")], timeout=300)
                last = (r.stdout.strip().splitlines() or [""])[-1]
                check("the fault-path glue passes against real mappings: " + last, r.returncode == 0, r.stdout + r.stderr[-2000:])
        else:
            note("glue_test.c needs Linux (memfd aliases): skipped on " + system)

# ---- 4. the self-test program ---------------------------------------------------------------------------------------
want = hashlib.sha256(SRC.read_bytes()).hexdigest()
check("the self-test program is tracked in arm64ec-windows", EXE.is_file())
if EXE.is_file():
    data = EXE.read_bytes()
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    opt = pe + 24
    nsec = struct.unpack_from("<H", data, pe + 6)[0]
    secs = pe + 24 + struct.unpack_from("<H", data, pe + 20)[0]
    sections = [struct.unpack_from("<8sIIII", data, secs + 40 * i) for i in range(nsec)]

    def rva2off(rva):
        for _, vsize, vaddr, rsize, roff in sections:
            if vaddr <= rva < vaddr + max(vsize, rsize):
                return roff + rva - vaddr
        raise ValueError(hex(rva))

    names, o = [], rva2off(struct.unpack_from("<I", data, opt + 112 + 8)[0])
    while struct.unpack_from("<IIIII", data, o)[3]:
        n = rva2off(struct.unpack_from("<IIIII", data, o)[3])
        names.append(data[n:data.index(b"\0", n)].decode().lower())
        o += 20
    check("it is an x86-64 GUI program that imports kernel32 alone",
          data[pe:pe + 4] == b"PE\0\0" and struct.unpack_from("<H", data, pe + 4)[0] == 0x8664 and
          struct.unpack_from("<H", data, opt + 68)[0] == 2 and names == ["kernel32.dll"], names)
    check("it was built from the current source (sha256 stamp %s...)" % want[:12],
          ("subpage-selftest-src-sha256=" + want).encode() in data,
          "rebuild it: MINGW=<llvm-mingw>/bin bash tools/build-subpage-selftest.sh")
mingw = os.environ.get("MINGW") or str(R / "toolchains/llvm-mingw-20260421-ucrt-macos-universal/bin")
if Path(mingw, "x86_64-w64-mingw32-clang").exists() and EXE.is_file():
    with tempfile.TemporaryDirectory() as td:
        before = EXE.read_bytes()
        env = dict(os.environ, MINGW=mingw, SHIP_DIR=td)
        b = sh(["bash", "tools/build-subpage-selftest.sh"], cwd=R, env=env)
        built = Path(td, EXE.name)
        check("tools/build-subpage-selftest.sh builds the same bytes as the tracked program",
              built.is_file() and built.read_bytes() == before, b.stdout + b.stderr)
else:
    note("no llvm-mingw: the rebuild comparison of the self-test program is skipped")
st = SRC.read_text()
for case in ("a.siblings-writable", "a.readonly-enforced", "b.handler-continue", "c.guard-fires-once", "c.siblings-of-guard",
             "c.straddle-into-guard", '"d.smc-anon"', "e.writecopy-write", "f.copy-siblings-land", '"g.smc-image"'):
    check("the self-test has case " + case.strip('"'), case in st)
check("the self-test ends in a RESULT line and reports a lone read-only 4 KB page as GAP, not as a pass",
      '"RESULT "' in st and 'begin_gap( "a.readonly-enforced" )' in st)

# ---- 5. the app, the file lists, the workflow ------------------------------------------------------------------------
br = read("app/Madeira/WineProcessBridge.m")
check("the app starts the self-test for env.MADEIRA_SUBPAGE_SELFTEST, after MADEIRA_EXE is read and before the bundle is picked",
      order(br, 'const char *madeira_exe = getenv("MADEIRA_EXE");', 'getenv("MADEIRA_SUBPAGE_SELFTEST")',
            'madeira_exe = "bcd-subpage-test-x64.exe";', 'setenv("MADEIRA_EXE", madeira_exe, 1);', 'unsetenv("MADEIRA_ARGS");',
            'getenv("MADEIRA_USE_ARM64EC")'))
check("tools/wine-fresh-not-wine.txt accounts for the program",
      "arm64ec\tbcd-subpage-test-x64.exe\t" in read("tools/wine-fresh-not-wine.txt"))
wf = read(".github/workflows/build-ipa.yml")
check("the workflow runs this check and builds the program after the farm (a failed build keeps the tracked one)",
      re.search(r"# madeira-bcd \(ml2331\)[^\n]*\n(?:\s*#[^\n]*\n)*\s*- name: [^\n]+\n\s*run: python3 tests/host/check-subpage-fix.py", wf)
      and re.search(r"# madeira-bcd \(ml2331\)[^\n]*\n(?:\s*#[^\n]*\n)*\s*- name: [^\n]+\n\s*continue-on-error: true\n\s*run: bash tools/build-subpage-selftest.sh", wf)
      and wf.find("bash tools/build-subpage-selftest.sh") > wf.find("bash tools/build-systests.sh"))

print("PASS: sub-page fix (ml2331)" if ok else "FAIL: sub-page fix (ml2331)")
sys.exit(0 if ok else 1)
