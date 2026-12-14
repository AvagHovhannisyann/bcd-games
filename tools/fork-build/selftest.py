#!/usr/bin/env python3
"""Self-test of the fork build mode (tools/fork-build/): what private_skip.py lets through and what it
does not. Runs in the fork's first build step; also by hand: python3 tools/fork-build/selftest.py"""
import importlib.util
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
os.environ.setdefault("BCD_FORK_ROOT", str(ROOT))
spec = importlib.util.spec_from_file_location("private_skip", HERE / "private_skip.py")
ps = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ps)

fails = []


def expect(name, got, want):
    if got != want:
        fails.append(f"{name}: got {got!r}, want {want!r}")


# The rules are tools/export-public.py's own.
expect("PRIVATE holds the log service", "bcd-logs" in ps.PRIVATE, True)
expect("KEEP holds BUILD-NUMBER", "docs/local-build/BUILD-NUMBER" in ps.KEEP, True)
expect("private: worker", ps.is_private("bcd-logs/worker/worker.js"), True)
expect("private: a doc", ps.is_private("docs/VULKAN.md"), True)
expect("private: other Markdown", ps.is_private("app/Madeira/gl/README.md"), True)
expect("private: converter", ps.is_private("app/Madeira/d3d12/libmetalirconverter.dylib"), True)
expect("not private: KEEP", ps.is_private("docs/local-build/BUILD-NUMBER"), False)
expect("not private: KEEP dir", ps.is_private("research/remote-metal/include/x.h"), False)
expect("not private: public licence", ps.is_private("LICENSE-BCD.md"), False)
expect("not private: submodule", ps.is_private("FEX/docs/whatever.md"), False)
expect("not private: source", ps.is_private("app/Madeira/LogUpload.swift"), False)

ws = str(ROOT)
cases = [
    # (name, stdout, stderr, argv, skipped?)
    ("missing worker named in the failure", "",
     f"FileNotFoundError: [Errno 2] No such file or directory: '{ws}/bcd-logs/worker/worker.js'",
     ["tests/host/check-log-upload.py", "--require-swift"], True),
    ("missing log tool named in the failure", "",
     f"python3: can't open file '{ws}/tools/pull-logs.py': [Errno 2] No such file or directory",
     ["tests/host/check-bcd-help.py"], True),
    ("an ordinary failure is not skipped", "FAIL: the menu has 3 rows, want 4", "",
     ["tests/host/check-fex-hostpage-track.py"], False),
    ("the word docs is not a path", "see the docs: FAIL", "", ["tests/host/check-fex-hostpage-track.py"], False),
    ("a file that is there is not missing", "", f"AssertionError in {ws}/LICENSE-BCD.md",
     ["tests/host/check-fex-hostpage-track.py"], False),
    ("an absent non-private file is not skipped", "",
     f"FileNotFoundError: [Errno 2] No such file or directory: '{ws}/build/out/thing.o'",
     ["tests/host/check-fex-hostpage-track.py"], False),
    ("a private path only mentioned is not enough", "PASS: docs/VULKAN.md names the key", "AssertionError: 2 != 3",
     ["tests/host/check-log-upload.py"], False),
    ("a missing compiler is not a private file", "ok   reads docs/VULKAN.md",
     "FileNotFoundError: [Errno 2] No such file or directory: 'swiftc'", ["tests/host/check-kk-lsfg.py"], False),
    ("a listed check failing some other way is not skipped", "",
     "FileNotFoundError: [Errno 2] No such file or directory: 'swiftc'", ["tests/host/check-vulkan-bcd.py"], False),
    ("a check's own missing-file message counts", "FAIL: docs/EA.md is missing", "", ["tests/host/check-ea.py"], True),
    ("a missing check is not skipped", "",
     f"python3: can't open file '{ws}/tests/host/check-nope.py': [Errno 2] No such file or directory",
     ["tests/host/check-nope.py"], False),
]
cases += [
    ("another FAIL line blocks the skip", "FAIL the block compiles on the host",
     f"FileNotFoundError: [Errno 2] No such file or directory: '{ws}/docs/BINARIES-WOW64.md'",
     ["tests/host/check-system32-x86-tools.py"], False),
    ("a FAIL line naming the absent file is its own", "FAIL docs/STEAM_DESKTOP.md describes it\nFAILED: 1", "",
     ["tests/host/check-steam-desktop.py"], True),
    ("a listed FAIL line is explained", "FAIL the DLL folder is ignored, the folder's README is tracked, and the app bundles the vulkan folder", "",
     ["tests/host/check-vulkan-bcd.py"], True),
    ("a listed check with another FAIL line is not skipped",
     "FAIL the DLL folder is ignored, the folder's README is tracked, and the app bundles the vulkan folder\nFAIL: the frame counter", "",
     ["tests/host/check-vulkan-bcd.py"], False),
    ("a check not listed and naming nothing is not skipped", "FAIL docs are fine", "", ["tests/host/check-steam-dlc.py"], False),
]
for name, out, err, argv, want in cases:
    missing, _ = ps.decide(1, out, err, argv)
    expect(name, bool(missing), want)

# The wrapper itself, in a bash that reads it the way the job's steps do (BASH_ENV).
if (ROOT / "tests/host/check-log-upload.py").exists() and not (ROOT / "bcd-logs/worker/worker.js").exists():
    with tempfile.TemporaryDirectory() as t:
        script = Path(t) / "t.sh"
        script.write_text(
            "python3 -c 'import sys; sys.exit(3)'; echo plain=$?\n"
            "python3 tests/host/check-nope.py 2>/dev/null; echo nope=$?\n"
            "python3 tests/host/check-log-upload.py --require-swift >/dev/null 2>&1; echo private=$?\n"
            "BCD_FORK_KEEP_GOING=1 BCD_FORK_DEFERRED=" + str(Path(t) / "deferred.txt") +
            " bash -c 'python3 tests/host/check-nope.py >/dev/null 2>&1; echo kept=$?'\n"
            "python3 tools/check-opengl-shipped.py >/dev/null 2>&1; echo glplain=$?\n"
            "BCD_FORK_KEEP_GOING=1 BCD_FORK_DEFERRED=" + str(Path(t) / "deferred-gl.txt") +
            " bash -c 'python3 tools/check-opengl-shipped.py >/dev/null 2>&1; echo glkept=$?'\n")
        env = dict(os.environ, BCD_FORK_BUILD="1", GITHUB_WORKSPACE=str(ROOT), RUNNER_TEMP=t,
                   BASH_ENV=str(HERE / "bash-env.sh"), BCD_FORK_SKIPPED=str(Path(t) / "skipped.txt"),
                   GITHUB_STEP_SUMMARY="")
        r = subprocess.run(["bash", str(script)], cwd=ROOT, env=env, capture_output=True, text=True)
        expect("wrapper: other python3 untouched", "plain=3" in r.stdout, True)
        expect("wrapper: a real failure keeps its exit code", "nope=2" in r.stdout, True)
        expect("wrapper: private-file failure skipped", "private=0" in r.stdout, True)
        expect("wrapper: keep going turns a failure into 0", "kept=0" in r.stdout, True)
        deferred = (Path(t) / "deferred.txt").read_text() if (Path(t) / "deferred.txt").exists() else ""
        expect("wrapper: keep going records the failure", deferred.startswith("tests/host/check-nope.py (exit 2)"), True)
        if not (ROOT / "app/Madeira/gl/libOSMesa.dylib").exists():   # check-opengl-shipped.py fails here (no built OpenGL)
            expect("wrapper: a package verify tool keeps its failure", "glplain=1" in r.stdout, True)
            expect("wrapper: ... and keeps going with BCD_FORK_KEEP_GOING", "glkept=0" in r.stdout, True)
            dgl = (Path(t) / "deferred-gl.txt").read_text() if (Path(t) / "deferred-gl.txt").exists() else ""
            expect("wrapper: ... recording it", dgl.startswith("tools/check-opengl-shipped.py (exit 1)"), True)
        listed = (Path(t) / "skipped.txt").read_text() if (Path(t) / "skipped.txt").exists() else ""
        expect("wrapper: skip recorded", listed.startswith("SKIPPED (private file missing in fork): tests/host/check-log-upload.py"), True)

if fails:
    print("fork-build selftest FAILED:\n  " + "\n  ".join(fails))
    sys.exit(1)
print("fork-build selftest PASS")
