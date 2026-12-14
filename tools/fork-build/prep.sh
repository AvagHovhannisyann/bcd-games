#!/bin/bash
# Fork builds only (AvagHovhannisyann/bcd-games; build-ipa.yml runs this with BCD_FORK_BUILD=1). It changes
# this checkout on the build machine, never the repository, so the owner's build is untouched.
#
#   prep.sh early   right after the checkout:
#     - third-party/*/SHA256SUMS name Markdown files the public copy leaves out (tools/export-public.py keeps
#       only the licences' and notices' .md files); those lines are dropped, every other file is still checked.
#     - Apple's Metal Shader Converter library (app/Madeira/d3d12/libmetalirconverter.dylib) is not in the
#       public copy and cannot be fetched (Apple's agreement, a developer account's download). The conversion
#       service is still built from its public headers (vendored, hash-checked); on the device it finds no
#       library and every D3D12 pipeline fails with MADEIRA_IR_NO_DYLIB. D3D11, D3D9 and older are untouched.
#     - tests/host/dxmt_base.py and fexpatch_eval.py evaluate the patch overlays on the commits they were written
#       against (their OVERLAY_BASE), fetched from the submodule's origin when the shallow checkout lacks them.
#       The owner's public mirrors (thebcd69/bcd-dxmt, bcd-fex) do not hold those two commits; their public
#       upstreams do (willfaust/dxmt, willfaust/FEX). They are fetched from there, so those checks run in full.
#   prep.sh app     just before Xcode archives the app (after every source check has read the source as it is):
#     - Send Log and Send Feedback post to the owner's log service (bcd-logs/, not in the public copy). Their
#       address becomes https://log-upload-off.invalid/ (".invalid" never resolves), so a send fails at once
#       with "server not found" through the existing error path; nothing goes to a service this fork does not
#       run. Logs are still written to Documents (bcd-log.txt, logs/), which the Files app shows.
set -euo pipefail
R="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
[ "${BCD_FORK_BUILD:-}" = 1 ] || { echo "prep.sh: for fork builds only (BCD_FORK_BUILD=1)" >&2; exit 1; }

# skipped LINE: print it and keep it for the run's list (BCD_FORK_SKIPPED, the last step of the job).
skipped() {
  echo "$1"
  if [ -n "${BCD_FORK_SKIPPED:-}" ]; then echo "$1" >>"$BCD_FORK_SKIPPED"; fi
}

# replace FILE OLD NEW COUNT: OLD must occur exactly COUNT times, else stop (a changed source needs a look).
replace() {
  command python3 -I - "$@" <<'PY'
import sys
from pathlib import Path
path, old, new, want = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
text = Path(path).read_text(encoding="utf-8")
have = text.count(old)
if have != want:
    sys.exit(f"prep.sh: {path}: expected {want} x {old!r}, found {have}")
Path(path).write_text(text.replace(old, new), encoding="utf-8")
PY
}

early() {
  local sums d line rel tmp
  for sums in third-party/d3d8to9/SHA256SUMS third-party/cnc-ddraw/SHA256SUMS; do
    d=$(dirname "$sums")
    local dropped=()
    tmp=$(mktemp)
    while IFS= read -r line; do
      rel=${line#*  }
      rel=${rel#./}
      if [[ "$rel" == *.md && ! -e "$R/$d/$rel" ]]; then
        dropped+=("$rel")
        continue
      fi
      printf '%s\n' "$line" >>"$tmp"
    done <"$R/$sums"
    mv "$tmp" "$R/$sums"
    if [ ${#dropped[@]} -gt 0 ]; then
      skipped "SKIPPED (private file missing in fork): $sums lines for ${dropped[*]} (Markdown the public copy leaves out; not a build input). Every other file in $d is still checked."
    fi
  done

  # The overlay base commits the host checks start from, from the public upstream when the mirror lacks them.
  local sub helper url sha
  for spec in "dxmt tests/host/dxmt_base.py https://github.com/willfaust/dxmt.git" \
              "FEX tests/host/fexpatch_eval.py https://github.com/willfaust/FEX.git"; do
    read -r sub helper url <<<"$spec"
    sha=$(sed -nE "s/^OVERLAY_BASE = '([0-9a-f]{40})'.*/\1/p" "$R/$helper")
    [ -n "$sha" ] || { echo "prep.sh: no OVERLAY_BASE in $helper" >&2; exit 1; }
    if git -C "$R/$sub" cat-file -e "$sha^{commit}" 2>/dev/null; then continue; fi
    if git -C "$R/$sub" fetch -q --depth=1 origin "$sha" 2>/dev/null; then continue; fi
    git -C "$R/$sub" fetch -q --depth=1 "$url" "$sha"
    git -C "$R/$sub" cat-file -e "$sha^{commit}"
    echo "Fork build: $sub ${sha:0:7} ($helper OVERLAY_BASE) is not in the public mirror; fetched from $url"
  done

  # How late this machine wakes a waiting thread (evidence for timing-based host checks; never fails).
  # Kept as $RUNNER_TEMP/fork-timer-probe: private_skip.py runs it again when a check fails.
  local probe="${RUNNER_TEMP:-/tmp}/fork-timer-probe"
  if cc -O1 -o "$probe" "$R/tools/fork-build/timer-probe.c" -pthread 2>/dev/null; then
    echo "::notice title=Fork build: timer probe::$("$probe"); load $(sysctl -n vm.loadavg 2>/dev/null || cat /proc/loadavg 2>/dev/null)"
  fi

  local lib=app/Madeira/d3d12/libmetalirconverter.dylib
  if [ ! -e "$R/$lib" ]; then
    replace "$R/build/madeira-d3d12/deps.sh" \
      '    [[ -f "$ios_lib" ]] || { _msc_fail "missing $ios_lib"; return 1; }' \
      '    [[ -f "$ios_lib" ]] || { echo "deps: fork build: $ios_lib is not in the public copy; built without it, D3D12 games cannot convert shaders" >&2; MSC_LIB_IOS=""; MSC_HAVE_PKG=0 MSC_ROOT="" MSC_PAYLOAD="" MSC_LIB_MACOS=""; return 0; }' 1
    skipped "SKIPPED (private file missing in fork): $lib (Apple's Metal Shader Converter; cannot be replaced). The app is built without it: D3D12 games cannot draw, D3D11 and older are not affected."
    echo "::warning title=Fork build: no D3D12::$lib (Apple's Metal Shader Converter) is not in the public copy and cannot be replaced; D3D12 games will not draw in this build. D3D11, D3D9 and older are not affected."
  fi
}

app() {
  replace "$R/app/Madeira/LogUpload.swift" 'https://bcd.bcd-logs.workers.dev/' 'https://log-upload-off.invalid/' 2
  replace "$R/app/Madeira/FeedbackUpload.swift" 'https://bcd.bcd-logs.workers.dev/' 'https://log-upload-off.invalid/' 1
  echo "Fork build: Send Log and Send Feedback are off (the owner's log service is not part of the public copy). A send fails at once with 'server not found'; logs are still in Documents (Files app: On My iPad > BCD)."
}

case "${1:-}" in
  early) early ;;
  app) app ;;
  *) echo "usage: prep.sh early|app" >&2; exit 2 ;;
esac
