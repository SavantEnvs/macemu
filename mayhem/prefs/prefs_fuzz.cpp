// prefs_fuzz — BasiliskII preferences files.
//
// Entry: LoadPrefsFromStream(FILE *) (include/prefs.h), what the Unix front end calls on
// ~/.basilisk_ii_prefs. The input is read through fmemopen; the parsed list is then written
// back with SavePrefsToStream (to /dev/null) and freed with PrefsExit(), which resets the
// global list to empty, so nothing carries over between inputs.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "sysdeps.h"
#include "prefs.h"

static FILE *g_null;

// PrefsInit() and AddPrefsDefaults() (never called here) reference these platform hooks, which
// live in the Unix front end (prefs_unix.cpp / sys_unix.cpp) along with the whole emulator.
void LoadPrefs(const char *vmdir) { (void)vmdir; }
void SysAddSerialPrefs(void) {}

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv) {
  // LoadPrefsFromStream prints a warning per unknown keyword to stdout.
  if (!freopen("/dev/null", "w", stdout)) return 0;
  g_null = fopen("/dev/null", "w");
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;
  FILE *f = fmemopen((void *)data, size, "r");
  if (!f) return 0;
  LoadPrefsFromStream(f);
  fclose(f);
  if (g_null) SavePrefsToStream(g_null);
  PrefsExit();
  return 0;
}
