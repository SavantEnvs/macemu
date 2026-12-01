// rom_stubs.cpp — definitions for the emulator state that rom_patches.cpp's OTHER functions
// (PatchROM, InstallDrivers, the nanokernel/68k patchers) reference, so the file links without
// the CPU core and the rest of the emulator. DecodeROM() reads none of them; the functions abort
// if anything ever calls them.
#include <stdlib.h>
#include "sysdeps.h"
#include "cpu_emulation.h"
#include "main.h"
#include "thunks.h"
#include "prefs.h"
#include "sony.h"
#include "disk.h"
#include "cdrom.h"

uint32 RAMBase, RAMSize, ROMBase;
uint32 KernelDataAddr, PVR;
int64 CPUClockSpeed, BusClockSpeed;
uintptr SheepMem::data, SheepMem::proc;
uint32 SonyDiskIconAddr, SonyDriveIconAddr, DiskIconAddr, CDROMIconAddr;
const uint8 SonyDiskIcon[258] = {0}, SonyDriveIcon[258] = {0}, DiskIcon[258] = {0}, CDROMIcon[258] = {0};

void Execute68kTrap(uint16, M68kRegisters *) { abort(); }
uint32 NativeTVECT(int) { abort(); }
bool PrefsFindBool(const char *) { abort(); }
