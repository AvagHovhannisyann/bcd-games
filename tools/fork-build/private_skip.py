#!/usr/bin/env python3
"""Fork builds only (AvagHovhannisyann/bcd-games, BCD_FORK_BUILD=1): did a host check fail because a
file the public copy of BCD leaves out is absent?

This repository is the owner's public export: tools/export-public.py removes its PRIVATE paths (the
log intake bcd-logs/, docs/, research/, three log tools, the agents' notes, Apple's converter dylib)
and every Markdown file but MARKDOWN_PUBLIC, keeping KEEP. A check that reads one of those cannot
pass here, whatever the code it checks. The python3 wrapper in tools/fork-build/bash-env.sh runs every
`python3 tests/host/check-*.py ...` of the workflow as it is and calls this only after the check
FAILED:

    private_skip.py <exit code> <stdout file> <stderr file> <check> [its arguments...]

It exits 0 after printing "SKIPPED (private file missing in fork): <check> ..." only when both hold:
  - a private file is reported missing: a line of the failure reports a missing file and names an absent
    private path (FileNotFoundError, "can't open file", "... is missing", ...), or the check is listed in
    tools/fork-build/private-checks.txt with an absent private path and the FAIL line that absence causes
    is there (for a check whose failure does not name the file);
  - every FAIL line the check printed comes from such a file: it names one, or private-checks.txt gives it.
A check that merely mentions a private file, or fails for any other reason (a compiler, a tool, a wrong
result, any other FAIL line), is not skipped: it exits 1 and the failure stands. It never runs for a
check that passed, and never in the owner's repository (the wrapper is only installed when BCD_FORK_BUILD=1).
"""
import ast
import os
import re
import sys
from pathlib import Path

ROOT = Path(os.environ.get("BCD_FORK_ROOT") or os.environ.get("GITHUB_WORKSPACE") or Path(__file__).resolve().parents[2])

MISSING_WORDS = re.compile(r"No such file|FileNotFoundError|ENOENT|can't open file|cannot open|does not exist|not found|"
                           r"is missing|missing:|IsADirectoryError|NotADirectoryError", re.I)
SEG = r"[A-Za-z0-9_.@+-]+"
LEFT = r"(?<![A-Za-z0-9_.@+/-])"


def export_rules():
    """PRIVATE, KEEP and MARKDOWN_PUBLIC exactly as tools/export-public.py states them (read, never run)."""
    tree = ast.parse((ROOT / "tools" / "export-public.py").read_text(encoding="utf-8"))
    found = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in ("PRIVATE", "KEEP", "MARKDOWN_PUBLIC"):
                found[name] = ast.literal_eval(node.value)
    missing = {"PRIVATE", "KEEP", "MARKDOWN_PUBLIC"} - set(found)
    if missing:
        raise SystemExit(f"private_skip: tools/export-public.py no longer defines {sorted(missing)}")
    return list(found["PRIVATE"]), list(found["KEEP"]), set(found["MARKDOWN_PUBLIC"])


def submodule_paths():
    gm = ROOT / ".gitmodules"
    if not gm.exists():
        return []
    return [m.group(1).strip() for m in re.finditer(r"^\s*path\s*=\s*(.+)$", gm.read_text(encoding="utf-8"), re.M)]


PRIVATE, KEEP, MARKDOWN_PUBLIC = export_rules()
SUBMODULES = submodule_paths()


def under(rel, prefixes):
    return any(rel == p or rel.startswith(p + "/") for p in prefixes)


def is_private(rel):
    """Whether the export leaves `rel` (relative to the repository root) out of the public copy."""
    if under(rel, SUBMODULES) or under(rel, KEEP):
        return False          # submodules are exported whole; KEEP stays
    if under(rel, PRIVATE):
        return True
    return rel.endswith(".md") and rel not in MARKDOWN_PUBLIC


def candidates(text):
    """Repository paths named in `text` that the export could have removed."""
    text = text.replace(str(ROOT) + "/", "")
    # pathlib joins ("bcd-logs" / "worker" / "worker.js") read as one path.
    text = re.sub(r"[\"']\s*/\s*[\"']", "/", text)
    out = set()
    for p in PRIVATE:
        is_dir_root = "." not in p.rsplit("/", 1)[-1]
        # A directory root counts only with something under it: "docs" in a sentence is not a path.
        pat = LEFT + re.escape(p) + (rf"(?:/{SEG})+" if is_dir_root else r"(?![A-Za-z0-9_.@+/-])")
        out.update(m.group(0) for m in re.finditer(pat, text))
    out.update(m.group(0) for m in re.finditer(LEFT + rf"(?:{SEG}/)*{SEG}\.md(?![A-Za-z0-9_])", text))
    return {c[2:] if c.startswith("./") else c for c in out if "*" not in c}


def absent_private(paths):
    return sorted({p.rstrip("/.") for p in paths if is_private(p.rstrip("/.")) and not (ROOT / p).exists()})


def listed(check):
    """tools/fork-build/private-checks.txt, for a check whose failure does not name the file it lacks:
    `<check> <private path> | <the start of the FAIL line its absence causes>` per line."""
    f = ROOT / "tools" / "fork-build" / "private-checks.txt"
    out = []
    if f.exists():
        for line in f.read_text(encoding="utf-8").splitlines():
            line = line.split("#", 1)[0].strip()
            if not line or "|" not in line:
                continue
            head, fail_text = (x.strip() for x in line.split("|", 1))
            parts = head.split()
            if len(parts) == 2 and parts[0] == check:
                out.append((parts[1], fail_text))
    return out


FAIL_LINE = re.compile(r"^\s*FAIL\b[:\s]*(.*)$")


def decide(rc, out, err, argv):
    """(absent private paths, why) when the failure is theirs alone, else ([], why not)."""
    check = argv[0][2:] if argv[0].startswith("./") else argv[0]
    check = check.replace(str(ROOT) + "/", "")
    lines = (out + "\n" + err).splitlines()
    fails = [m.group(1) for m in map(FAIL_LINE.match, lines) if m]
    # A listed entry counts only when its path is absent AND its FAIL line is there.
    entries = [(p, txt) for p, txt in listed(check)
               if is_private(p) and not (ROOT / p).exists() and any(f.startswith(txt) for f in fails)]
    # What counts as the file being missing: a line that reports a missing file and names it (a PASS line, or a
    # message that merely mentions a doc, does not), or an entry of private-checks.txt whose path is absent.
    named = absent_private(set().union(set(), *[candidates(l) for l in lines if MISSING_WORDS.search(l)]))
    missing = sorted(set(named) | {p for p, _ in entries})
    if not missing:
        return [], "no absent private file is reported"
    # Every FAIL line must come from those files: it names one, or private-checks.txt gives its text.
    for l in lines:
        m = FAIL_LINE.match(l)
        if not m:
            continue
        if absent_private(candidates(l)) or any(m.group(1).startswith(txt) for _, txt in entries):
            continue
        return [], f"another failure: {l.strip()[:200]}"
    why = "its failure reports the file missing" if named else "listed in tools/fork-build/private-checks.txt"
    return missing, why


def main():
    if len(sys.argv) < 5:
        raise SystemExit("usage: private_skip.py <exit code> <stdout file> <stderr file> <check> [args...]")
    rc = sys.argv[1]
    read = lambda p: Path(p).read_text(encoding="utf-8", errors="replace") if Path(p).exists() else ""
    out, err = read(sys.argv[2]), read(sys.argv[3])
    argv = sys.argv[4:]
    missing, why = decide(rc, out, err, argv)
    if not missing:
        if why.startswith("another failure"):
            print(f"fork build: {' '.join(argv)} is NOT skipped although a private file is missing ({why})", flush=True)
        # One short annotation naming the check (the step's own report is long and gets cut).
        tail = [l for l in (out + "\n" + err).splitlines() if l.strip()][-20:]
        load = " ".join(f"{x:.2f}" for x in os.getloadavg()) if hasattr(os, "getloadavg") else "?"
        probe = Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "fork-timer-probe"
        timing = ""
        if probe.exists():   # how late this machine wakes a thread right now (tools/fork-build/timer-probe.c)
            import subprocess
            try:
                timing = subprocess.run([str(probe)], capture_output=True, text=True, timeout=30).stdout.strip()
            except (OSError, subprocess.SubprocessError):
                pass
        head = [f"{' '.join(argv)} (exit {rc}; {why}; load average {load})"] + ([timing] if timing else [])
        body = "\n".join([*head, "--- last lines ---", *tail])
        print("::error title=check FAILED (not a private file)::"
              + body.replace("%", "%25").replace("\r", "").replace("\n", "%0A"), flush=True)
        return 1
    shown = " ".join(argv)
    line = f"SKIPPED (private file missing in fork): {shown} -- missing: {', '.join(missing)} ({why}; exit {rc})"
    print(line, flush=True)
    tail = [l for l in (out + "\n" + err).splitlines() if l.strip()][-8:]
    for l in tail:
        print(f"    | {l}")
    # No ::warning per check: GitHub keeps 50 annotations per job, and 20-odd of these crowded out the one error that stopped
    # the build (run 49321158486). The step "Fork build: list the checks SKIPPED for private files" posts them all in one notice.
    for name in ("BCD_FORK_SKIPPED", "GITHUB_STEP_SUMMARY"):
        dest = os.environ.get(name)
        if dest:
            with open(dest, "a", encoding="utf-8") as f:
                f.write(line + ("\n" if name == "BCD_FORK_SKIPPED" else "\n\n"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
