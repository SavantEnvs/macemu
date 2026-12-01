// cxmon_disass_fuzz — arbitrary bytes through every cxmon disassembler.
//
// Drives cxmon through its own public entry, mon(argc, argv) (mon.h), with a FIXED command list,
// exactly as `cxmon '[ 0 "file"' 'd68 0 N' ... ` does on the command line:
//   [ 0 "<input>"        load the input file into the monitor buffer at 0
//   d / d65 / d68 / d80 / d86 / d8086 / d8664 0 <len-1>
//                        disassemble it as PowerPC, 6502, 680x0, Z80, x86-32, x86-16, x86-64
// The fuzz bytes are only ever DATA (the loaded file), never commands: cxmon's command language
// can run shell commands (\, ls, rm, cp, mv), so it is not a fuzz surface.
// Byte 0 of the input selects MacOS mode (-m: A-trap / lowmem names in the 68k disassembler).
//
// State: mon_init()/mon()/mon_exit() set up and free the command table, the 1 MB buffer and the
// scanner strings on every call; nothing carries over between inputs.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "sysdeps.h"
#include "mon.h"

static char g_path[4096];

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv) {
  // mon() prints every disassembled line to stdout; discard it (libFuzzer reports on stderr).
  if (!freopen("/dev/null", "w", stdout)) return 0;
  const char *tmp = getenv("TMPDIR");
  snprintf(g_path, sizeof g_path, "%s/cxmon_fuzz_XXXXXX", tmp && *tmp ? tmp : "/tmp");
  int fd = mkstemp(g_path);
  if (fd < 0) { perror("mkstemp"); abort(); }
  close(fd);
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 2 || size > 0x10000) return -1;  // the buffer is 1 MB; keep runs short
  FILE *f = fopen(g_path, "wb");
  if (!f) abort();
  fwrite(data + 1, 1, size - 1, f);
  fclose(f);

  char load[4200], range[64];
  snprintf(load, sizeof load, "[ 0 \"%s\"", g_path);
  snprintf(range, sizeof range, " 0 %lx", (unsigned long)(size - 2));
  static const char *dis[] = {"d", "d65", "d68", "d80", "d86", "d8086", "d8664"};
  char cmds[7][80];
  const char *argv[12];
  int argc = 0;
  argv[argc++] = "cxmon";
  if (data[0] & 1) argv[argc++] = "-m";
  argv[argc++] = load;
  for (int i = 0; i < 7; i++) {
    snprintf(cmds[i], sizeof cmds[i], "%s%s", dis[i], range);
    argv[argc++] = cmds[i];
  }
  mon_init();
  mon(argc, argv);
  mon_exit();
  return 0;
}
