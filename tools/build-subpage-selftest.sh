#!/bin/bash
# ml2331: builds the sub-page self-test (tests/subpage/subpage_selftest.c) with llvm-mingw:
#   bcd-subpage-test-x64.exe  x86-64  -> app/Madeira/arm64ec-windows (a session's C:\windows\system32)
# bcd.cfg `env.MADEIRA_SUBPAGE_SELFTEST = 1` starts it instead of the game at every launch while the line is there
# (WineProcessBridge.m); it writes `[subpage-test] ...` lines into the session log. The program is freestanding (no C runtime)
# and imports kernel32 only; the source's sha256 is stamped into it, so tests/host/check-subpage-fix.py can tell when the tracked
# binary is older than the source.
# A build that fails keeps the tracked program (a warning, not a failure). Run from the repository root.
set -u
R="$(pwd)"
MINGW="${MINGW:-$R/toolchains/llvm-mingw-20260421-ucrt-macos-universal/bin}"
SRC="$R/tests/subpage/subpage_selftest.c"
OUT="$R/build/subpage-selftest"
SHIP="${SHIP_DIR:-$R/app/Madeira/arm64ec-windows}"
NAME=bcd-subpage-test-x64.exe
mkdir -p "$OUT"

[ -x "$MINGW/x86_64-w64-mingw32-clang" ] || { echo "::warning::build-subpage-selftest: no llvm-mingw at $MINGW -- keeping the tracked program"; exit 0; }

SUM=$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$SRC")

# check_pe <file>: x86-64, GUI subsystem, kernel32 the only import, the stamp of this source inside
check_pe() {
    python3 - "$1" "$SUM" <<'PY'
import struct, sys
path, want = sys.argv[1], sys.argv[2]
data = open(path, "rb").read()
pe = struct.unpack_from("<I", data, 0x3C)[0]
assert data[pe:pe + 4] == b"PE\0\0", "not a PE image"
assert struct.unpack_from("<H", data, pe + 4)[0] == 0x8664, "not x86-64"
opt = pe + 24
assert struct.unpack_from("<H", data, opt)[0] == 0x20B, "not PE32+"
assert struct.unpack_from("<H", data, opt + 68)[0] == 2, "not a Windows GUI program"
nsec = struct.unpack_from("<H", data, pe + 6)[0]
secs = pe + 24 + struct.unpack_from("<H", data, pe + 20)[0]
sections = [struct.unpack_from("<8sIIII", data, secs + 40 * i) for i in range(nsec)]
def rva2off(rva):
    for name, vsize, vaddr, rsize, roff in sections:
        if vaddr <= rva < vaddr + max(vsize, rsize):
            return roff + rva - vaddr
    raise AssertionError("rva %#x not in a section" % rva)
imp_rva = struct.unpack_from("<I", data, opt + 112 + 8)[0]
names, o = [], rva2off(imp_rva)
while True:
    f = struct.unpack_from("<IIIII", data, o)
    if f[3] == 0:
        break
    n = rva2off(f[3])
    names.append(data[n:data.index(b"\0", n)].decode().lower())
    o += 20
assert names == ["kernel32.dll"], "imports %s, not kernel32.dll alone" % names
assert ("subpage-selftest-src-sha256=" + want).encode() in data, "source stamp missing"
PY
}

echo "=== $NAME ==="
if "$MINGW/x86_64-w64-mingw32-clang" -O1 -Wall -Wextra -ffreestanding -fno-builtin -fno-stack-protector -nostdlib -mwindows \
       -DSUBPAGE_SRC_SHA256="\"$SUM\"" -Wl,--entry=entry -Wl,--no-insert-timestamp -Wl,--strip-all -Wl,--image-base=0x140000000 \
       -o "$OUT/$NAME" "$SRC" -lkernel32 2> "$OUT/$NAME.err" &&
   check_pe "$OUT/$NAME" 2>> "$OUT/$NAME.err"; then
    mkdir -p "$SHIP"
    cp "$OUT/$NAME" "$SHIP/$NAME"
    echo "::notice::$NAME rebuilt ($(wc -c < "$OUT/$NAME" | tr -d ' ') bytes) and shipped"
else
    grep -m 20 "error\|Error\|assert" "$OUT/$NAME.err"
    echo "::warning::$NAME did not build -- keeping the tracked program"
fi
exit 0
