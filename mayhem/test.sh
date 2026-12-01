#!/usr/bin/env bash
#
# mayhem/test.sh — known-answer tests of cxmon, the machine-code monitor/disassembler in cxmon/.
# macemu ships no test suite; the emulators need a Mac ROM to run. This drives the real cxmon CLI
# (built by mayhem/build.sh with normal flags into mayhem/out/cxmon) with fixed commands and
# asserts its exact output: expression evaluation, file load, and each disassembler (PowerPC,
# 680x0 incl. MacOS A-trap names, 6502, Z80, x86-32, x86-64) on known instruction bytes.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

CXMON="$SRC/mayhem/out/cxmon"
[ -x "$CXMON" ] || { echo "missing $CXMON — mayhem/build.sh must build it" >&2; emit_ctrf cxmon-known-answer 0 1; exit 1; }
WORK="$(mktemp -d "${TMPDIR:-/tmp}/cxmon-test.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"
printf '\x7c\x08\x02\xa6\x4e\x80\x00\x20' > ppc.bin
printf '\x4e\x56\x00\x00\xa9\xf0\x4e\x75' > m68k.bin
printf '\xa9\x00\x60' > m6502.bin
printf '\x3e\x01\xc9' > z80.bin
printf '\x48\x89\xe5\xc3' > x86.bin

passed=0 failed=0
# check <name> <expected line (exact, whitespace-squeezed)> <cxmon args...>
check() {
  local name="$1" want="$2"; shift 2
  local out
  out="$("$CXMON" "$@" 2>&1 | tr -s ' \t' ' ' | sed 's/ $//')"
  if printf '%s\n' "$out" | grep -qxF -- "$want"; then
    passed=$((passed + 1)); echo "PASS $name"
  else
    failed=$((failed + 1)); echo "FAIL $name: expected line [$want] in:"; printf '%s\n' "$out" | sed 's/^/    /'
  fi
}

check expr-add      'Dec : 3'                                 '? 1+2'
check expr-hex-mul  'Hex : $00000100'                         '? $10*$10'
check expr-shift    'Dec : 40'                                '? (5<<3)'
check load-file     '00000008 bytes read from 0000000000000000 to 0000000000000007' '[ 0 "ppc.bin"'
check ppc-mflr      '0000000000000000: 7c0802a6 mflr r0'      '[ 0 "ppc.bin"' 'd 0 7'
check ppc-blr       '0000000000000004: 4e800020 blr'          '[ 0 "ppc.bin"' 'd 0 7'
check m68k-link     '0000000000000000: 4e56 0000 link.w a6,#$0000' '[ 0 "m68k.bin"' 'd68 0 7'
check m68k-rts      '0000000000000006: 4e75 rts'              '[ 0 "m68k.bin"' 'd68 0 7'
check m68k-atrap    '0000000000000004: a9f0 LoadSeg'          -m '[ 0 "m68k.bin"' 'd68 0 7'
check m6502-lda     '0000000000000000: a9 00 lda #$00'        '[ 0 "m6502.bin"' 'd65 0 2'
check z80-ld        '0000000000000000: 3e 01 ld a,$01'        '[ 0 "z80.bin"' 'd80 0 2'
check z80-ret       '0000000000000002: c9 ret'                '[ 0 "z80.bin"' 'd80 0 2'
check x86_64-mov    '0000000000000000: 48 89 e5 mov %rsp,%rbp' '[ 0 "x86.bin"' 'd8664 0 3'
check x86-dec       '0000000000000000: 48 dec %eax'           '[ 0 "x86.bin"' 'd86 0 3'
check hexdump       "0000000000000000: 4e560000 a9f04e75 00000000 00000000 'NV....Nu........'" '[ 0 "m68k.bin"' 'm 0 7'

cd "$SRC"
emit_ctrf cxmon-known-answer "$passed" "$failed"
