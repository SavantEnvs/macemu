/* mayhem/sheepshaver/config.h — hand-written autoconf results for compiling SheepShaver's
 * rom_patches.cpp standalone on Linux x86_64 (emulated PPC, no JIT). SheepShaver's configure
 * needs SDL/GTK/X11 and builds the whole PPC CPU core, which DecodeROM does not use. */
#define STDC_HEADERS 1
#define HAVE_UNISTD_H 1
#define HAVE_FCNTL_H 1
#define HAVE_PTHREADS 1
#define TIME_WITH_SYS_TIME 1
#define HAVE_SYS_TIME_H 1
#define HAVE_BYTESWAP_H 1
#define HAVE_LOFF_T 1
#define HAVE_CADDR_T 1
#define SIZEOF_SHORT 2
#define SIZEOF_INT 4
#define SIZEOF_LONG 8
#define SIZEOF_LONG_LONG 8
#define SIZEOF_VOID_P 8
#define SIZEOF_FLOAT 4
#define SIZEOF_DOUBLE 8
#define EMULATED_PPC 1
#define REAL_ADDRESSING 0
#define DIRECT_ADDRESSING 1
#define ENABLE_DYNGEN 0
#define VERSION "2.5"
#define PACKAGE "SheepShaver"
