#!/usr/bin/env bash
#
# mayhem/build.sh — build macemu's fuzz targets and the cxmon functional-test binary.
#
# macemu's emulators (BasiliskII, SheepShaver) need SDL/X11/GTK, a CPU core and a Mac ROM to build
# or run, so the harnesses compile the parsers they reach straight from the upstream sources,
# each with a hand-written autoconf header under mayhem/<component>/config.h:
#   slirp_input_fuzz, slirp_tcp_emu_fuzz  BasiliskII/src/slirp/*.c            (AFL, file input)
#   cxmon_disass_fuzz                     cxmon/src/*.cpp + disass/*.c          (libFuzzer)
#   bincue_fuzz                           BasiliskII/src/Unix/bincue_unix.cpp   (AFL, file input)
#   prefs_fuzz                            BasiliskII/src/prefs*.cpp             (libFuzzer)
#   decoderom_fuzz                        SheepShaver/src/rom_patches.cpp DecodeROM (libFuzzer)
#   sparsebundle_fuzz                     BasiliskII/src/Unix/disk_sparsebundle.cpp + tinyxml2.cpp (libFuzzer)
# Everything lands in mayhem/out/ (gitignored by mayhem/.gitignore); re-running rebuilds it.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
OUT="$SRC/mayhem/out"
OBJ="$OUT/obj"
rm -rf "$OBJ"
mkdir -p "$OUT" "$OBJ"/{slirp,cxmon,cxmon-sa,cxmon-test,bincue,prefs,prefs-sa,sparse,sparse-sa,rom,rom-sa}
# libFuzzer coverage needs the fuzzed objects compiled with -fsanitize=fuzzer-no-link; the
# -standalone reproducers link a second, uninstrumented-for-coverage copy (*-sa) so they also
# link with an empty SANITIZER_FLAGS.
FNL="-fsanitize=fuzzer-no-link"

B="$SRC/BasiliskII/src"
CXM="$SRC/cxmon/src"

# Compile every source given after "--" into dir $1 with compiler $2 and flags $3.
compile() {
  local dir="$1" cc="$2" flags="$3"; shift 4
  local f
  for f in "$@"; do
    printf '%s\0' "$f"
  done | xargs -0 -P "$MAYHEM_JOBS" -I{} sh -c '
    f="$1"; o="$2/$(basename "${f%.*}").o"; shift 2
    exec "$@" -c "$f" -o "$o"' _ {} "$dir" $cc $flags
}

# The C++ harnesses link the run-once driver as a C object (clang++ would mangle its reference).
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OBJ/standalone_main.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OBJ/lsan_off.o"

# --- SLiRP (AFL). slirp keeps 32-bit pointers in its IP/TCP reassembly queues and tcpcb on
# 64-bit hosts (ip.h ipqp_32, tcp_var.h tcpiphdrp_32), so every object it touches must live
# below 4 GB: link non-PIE (globals) and use glibc's brk heap. ASan's allocator maps its heap at
# 0x6000_0000_0000, which slirp truncates on the first TCP segment or the first slow timer tick,
# so these two targets keep UBSan (halting) and drop only -fsanitize=address.
SLIRP_SAN="$(printf '%s' "$SANITIZER_FLAGS" | sed -E 's/address,//; s/,address//; s/-fsanitize=address( |$)/\1/')"
SLIRP_FLAGS="$SLIRP_SAN $DEBUG_FLAGS -w -fno-strict-aliasing -I$SRC/mayhem/slirp -I$B/slirp"
compile "$OBJ/slirp" afl-clang-fast "$SLIRP_FLAGS" -- "$B"/slirp/*.c
for h in slirp_input_fuzz slirp_tcp_emu_fuzz; do
  afl-clang-fast $SLIRP_FLAGS -no-pie "$SRC/mayhem/slirp/$h.c" "$OBJ"/slirp/*.o -o "$OUT/$h"
done

# --- cxmon disassemblers (libFuzzer). disass/*.c are C (binutils' opcode tables).
# UBSan relaxations, cxmon only: -fsanitize=function (every disassembler is called through
# binutils' generic fprintf_func pointer type, flagged on every instruction) and shift-base on the
# binutils disassemblers (NEXTLONG builds 32-bit immediates with signed int << 8, flagged on most
# 68k long operands). ASan and the rest of UBSan stay on and halting.
CXM_INC="-fno-sanitize=function -DHAVE_CONFIG_H -I$SRC/mayhem/cxmon -I$CXM -I$CXM/disass"
CXM_SRCS=("$CXM"/mon.cpp "$CXM"/mon_6502.cpp "$CXM"/mon_cmd.cpp "$CXM"/mon_disass.cpp \
          "$CXM"/mon_lowmem.cpp "$CXM"/mon_ppc.cpp "$CXM"/mon_z80.cpp)
for v in cxmon cxmon-sa; do
  fl="$SANITIZER_FLAGS $DEBUG_FLAGS -w $CXM_INC"; [ $v = cxmon ] && fl="$fl $FNL"
  compile "$OBJ/$v" "$CXX" "$fl" -- "${CXM_SRCS[@]}" "$SRC/mayhem/cxmon/cxmon_disass_fuzz.cpp"
  compile "$OBJ/$v" "$CC" "$fl -fno-sanitize=shift-base" -- "$CXM"/disass/*.c
done
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OBJ"/cxmon/*.o "$OBJ/lsan_off.o" -o "$OUT/cxmon_disass_fuzz"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OBJ/standalone_main.o" "$OBJ"/cxmon-sa/*.o "$OBJ/lsan_off.o" -o "$OUT/cxmon_disass_fuzz-standalone"

# --- BasiliskII bincue (AFL, file input) and prefs (libFuzzer).
BAS_INC="-I$SRC/mayhem/basilisk -I$B/Unix -I$B/include -I$B"
compile "$OBJ/bincue" afl-clang-fast++ "$SANITIZER_FLAGS $DEBUG_FLAGS -w $BAS_INC" -- \
  "$B/Unix/bincue_unix.cpp" "$SRC/mayhem/bincue/bincue_fuzz.cpp"
afl-clang-fast++ $SANITIZER_FLAGS $DEBUG_FLAGS "$OBJ"/bincue/*.o "$OBJ/lsan_off.o" -o "$OUT/bincue_fuzz"
PREFS_SRCS=("$B/prefs.cpp" "$B/prefs_items.cpp" "$B/dummy/prefs_dummy.cpp" "$SRC/mayhem/prefs/prefs_fuzz.cpp")
compile "$OBJ/prefs" "$CXX" "$SANITIZER_FLAGS $DEBUG_FLAGS $FNL -w $BAS_INC" -- "${PREFS_SRCS[@]}"
compile "$OBJ/prefs-sa" "$CXX" "$SANITIZER_FLAGS $DEBUG_FLAGS -w $BAS_INC" -- "${PREFS_SRCS[@]}"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OBJ"/prefs/*.o "$OBJ/lsan_off.o" -o "$OUT/prefs_fuzz"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OBJ/standalone_main.o" "$OBJ"/prefs-sa/*.o "$OBJ/lsan_off.o" -o "$OUT/prefs_fuzz-standalone"

SPARSE_SRCS=("$B/Unix/disk_sparsebundle.cpp" "$B/Unix/tinyxml2.cpp" "$SRC/mayhem/sparsebundle/sparsebundle_fuzz.cpp")
compile "$OBJ/sparse" "$CXX" "$SANITIZER_FLAGS $DEBUG_FLAGS $FNL -w $BAS_INC" -- "${SPARSE_SRCS[@]}"
compile "$OBJ/sparse-sa" "$CXX" "$SANITIZER_FLAGS $DEBUG_FLAGS -w $BAS_INC" -- "${SPARSE_SRCS[@]}"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OBJ"/sparse/*.o "$OBJ/lsan_off.o" -o "$OUT/sparsebundle_fuzz"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OBJ/standalone_main.o" "$OBJ"/sparse-sa/*.o "$OBJ/lsan_off.o" -o "$OUT/sparsebundle_fuzz-standalone"

# --- SheepShaver DecodeROM (libFuzzer). rom_patches.cpp also holds PatchROM() and friends, which
# reference the whole emulator; mayhem/sheepshaver/rom_stubs.cpp defines that state (unused by
# DecodeROM) so the file links without the CPU core. UBSan relaxation, this target only:
# -fno-sanitize=alignment (decode_parcels reads big-endian words through uint32* at whatever
# offset the image header names; misaligned loads are benign on x86 and fire on most inputs).
S="$SRC/SheepShaver/src"
ROM_INC="-fno-sanitize=alignment -I$SRC/mayhem/sheepshaver -I$S/Unix -I$S/include -I$S/kpx_cpu/include -I$S/kpx_cpu/src -I$S"
ROM_SRCS=("$S/rom_patches.cpp" "$SRC/mayhem/sheepshaver/decoderom_fuzz.cpp" "$SRC/mayhem/sheepshaver/rom_stubs.cpp")
compile "$OBJ/rom" "$CXX" "$SANITIZER_FLAGS $DEBUG_FLAGS $FNL -w $ROM_INC" -- "${ROM_SRCS[@]}"
compile "$OBJ/rom-sa" "$CXX" "$SANITIZER_FLAGS $DEBUG_FLAGS -w $ROM_INC" -- "${ROM_SRCS[@]}"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OBJ"/rom/*.o "$OBJ/lsan_off.o" -o "$OUT/decoderom_fuzz"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OBJ/standalone_main.o" "$OBJ"/rom-sa/*.o "$OBJ/lsan_off.o" -o "$OUT/decoderom_fuzz-standalone"

# --- Functional-test build: the real cxmon CLI (cxmon/src/main.cpp), normal flags, no sanitizers.
compile "$OBJ/cxmon-test" "$CXX" "-O1 -w $COVERAGE_FLAGS $CXM_INC" -- "${CXM_SRCS[@]}" "$CXM/main.cpp"
compile "$OBJ/cxmon-test" "$CC" "-O1 -w $COVERAGE_FLAGS $CXM_INC" -- "$CXM"/disass/*.c
$CXX $COVERAGE_FLAGS "$OBJ"/cxmon-test/*.o -o "$OUT/cxmon"

ls -l "$OUT"
