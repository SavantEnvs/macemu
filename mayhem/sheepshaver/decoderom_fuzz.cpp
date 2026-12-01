// decoderom_fuzz — SheepShaver Mac ROM image files (plain 4 MB, CHRP-BOOT LZSS, parcels).
//
// Entry: DecodeROM(data, size) (include/rom_patches.h), exactly as Unix/main_unix.cpp calls it on
// the configured ROM file: the file is read into a ROM_SIZE (4 MB) buffer, then DecodeROM()
// writes the decoded image to ROMBaseHost, the emulator's 4 MB ROM area. Here both buffers are
// heap blocks of ROM_SIZE, so a decoder write past the ROM area is an ASan report. The input
// buffer is zeroed past the input each run (main_unix.cpp hands over a fresh new uint8[ROM_SIZE]).
//
// The rest of rom_patches.cpp (PatchROM etc.) references the whole emulator; rom_stubs.cpp
// defines that state so the file links. DecodeROM() uses none of it.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "sysdeps.h"
#include "cpu_emulation.h"
#include "rom_patches.h"

uint8 *ROMBaseHost;
static uint8 *g_rom_file;

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv) {
  ROMBaseHost = (uint8 *)malloc(ROM_SIZE);
  g_rom_file = (uint8 *)malloc(ROM_SIZE);
  if (!ROMBaseHost || !g_rom_file) abort();
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > ROM_SIZE) size = ROM_SIZE;  // main_unix.cpp reads at most ROM_SIZE bytes
  memcpy(g_rom_file, data, size);
  memset(g_rom_file + size, 0, ROM_SIZE - size);
  DecodeROM(g_rom_file, (uint32)size);
  return 0;
}
