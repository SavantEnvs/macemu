// sparsebundle_fuzz — Info.plist of a Mac OS X .sparsebundle disk image.
//
// Entry: disk_sparsebundle_factory(path, read_only, &disk) (Unix/disk_unix.h), which the Unix
// disk driver (sys_unix.cpp) tries on every configured disk path. The harness keeps one bundle
// directory (created once): an empty "token" lock file and bands/0, a 4 KiB band of known bytes.
// Each input becomes <bundle>/Info.plist (parsed by the bundled tinyxml2); if the factory accepts
// it, the harness reads the first, a middle and the last sectors through disk->read() and
// deletes the disk, which closes the band and releases the token lock. The image is opened
// read-only, so nothing in the bundle changes between inputs.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "disk_unix.h"

static char g_dir[4096], g_plist[4200];

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv) {
  const char *tmp = getenv("TMPDIR");
  snprintf(g_dir, sizeof g_dir, "%s/sparsebundle_fuzz_XXXXXX", tmp && *tmp ? tmp : "/tmp");
  if (!mkdtemp(g_dir)) { perror("mkdtemp"); abort(); }
  char p[4300];
  snprintf(p, sizeof p, "%s/token", g_dir);
  FILE *f = fopen(p, "wb");
  if (!f) abort();
  fclose(f);
  snprintf(p, sizeof p, "%s/bands", g_dir);
  if (mkdir(p, 0755) != 0) abort();
  snprintf(p, sizeof p, "%s/bands/0", g_dir);
  f = fopen(p, "wb");
  if (!f) abort();
  for (int i = 0; i < 4096; i++) fputc(i & 0xff, f);
  fclose(f);
  snprintf(g_plist, sizeof g_plist, "%s/Info.plist", g_dir);
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FILE *f = fopen(g_plist, "wb");
  if (!f) abort();
  fwrite(data, 1, size, f);
  fclose(f);

  disk_generic *disk = NULL;
  if (disk_sparsebundle_factory(g_dir, true, &disk) != disk_generic::DISK_VALID || !disk)
    return 0;
  static uint8_t buf[4096];
  loff_t sz = disk->size();
  disk->read(buf, 0, 512);
  if (sz > 1024) disk->read(buf, sz / 2, 1024);
  if (sz > 512) disk->read(buf, sz - 512, 512);
  disk->is_read_only();
  delete disk;
  return 0;
}
