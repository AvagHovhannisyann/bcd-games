# Fork builds only (AvagHovhannisyann/bcd-games). Appended to the job's BASH_ENV file by the workflow step
# "Fork build: prepare for the files this public copy leaves out", which also sets BCD_FORK_BUILD=1; never
# sourced in the owner's repository.
#
# Every bash step of build-ipa.yml then runs `python3 tests/host/check-*.py ...` through this function, and the six
# verify tools the steps before packaging run (tools/check-optin-dlls-shipped.py, check-opengl-shipped.py,
# check-vulkan-shipped.py, check-weak-libsystem.py, check-ios-runtime-symbols.py, check-availability-warnings.py). The
# check runs exactly as before, with the same arguments. Only when it FAILS is
# tools/fork-build/private_skip.py asked whether the failure comes from a file the public copy leaves out
# (tools/export-public.py). If so the function prints "SKIPPED (private file missing in fork): ..." and
# returns 0; otherwise it returns the check's own exit code. Any other python3 command is untouched.
#
# BCD_FORK_KEEP_GOING=1 (the fork owner's choice, 2026-12-14): a check that fails for any other reason is still
# reported (an ::error annotation naming it) and written to BCD_FORK_DEFERRED, but the step goes on, so the build
# reaches the IPA; the job's last step then fails the run and lists every such check. Nothing is skipped.
if [ "${BCD_FORK_BUILD:-}" = 1 ] && [ -n "${GITHUB_WORKSPACE:-}" ]; then
  python3() {
    case "${1:-}" in
      tests/host/check-*.py | ./tests/host/check-*.py | "$GITHUB_WORKSPACE"/tests/host/check-*.py) ;;
      # the package's verify steps, as the workflow runs them (relative path only; no build script calls these)
      tools/check-optin-dlls-shipped.py | tools/check-opengl-shipped.py | tools/check-vulkan-shipped.py | \
      tools/check-weak-libsystem.py | tools/check-ios-runtime-symbols.py | tools/check-availability-warnings.py) ;;
      *) command python3 "$@"; return ;;
    esac
    local bcd_d bcd_rc=0
    bcd_d=$(mktemp -d "${RUNNER_TEMP:-/tmp}/fork-check.XXXXXX")
    command python3 "$@" >"$bcd_d/out" 2>"$bcd_d/err" || bcd_rc=$?
    cat "$bcd_d/out"
    cat "$bcd_d/err" >&2
    if [ "$bcd_rc" -ne 0 ] &&
       command python3 -I "$GITHUB_WORKSPACE/tools/fork-build/private_skip.py" "$bcd_rc" "$bcd_d/out" "$bcd_d/err" "$@"; then
      bcd_rc=0
    fi
    rm -rf "${bcd_d:?}"
    if [ "$bcd_rc" -ne 0 ] && [ "${BCD_FORK_KEEP_GOING:-}" = 1 ] && [ -n "${BCD_FORK_DEFERRED:-}" ]; then
      echo "FAILED, build keeps going (fails at the end): $* (exit $bcd_rc)"
      echo "$* (exit $bcd_rc)" >>"$BCD_FORK_DEFERRED"
      bcd_rc=0
    fi
    return "$bcd_rc"
  }
fi
