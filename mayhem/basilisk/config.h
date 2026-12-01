/* mayhem/basilisk/config.h — hand-written autoconf results for compiling individual BasiliskII
 * Unix sources (prefs, bincue) standalone on Linux x86_64. The emulator's own configure wants
 * SDL/X11/GTK and builds the whole CPU core, which the harnesses do not need. */
#define STDC_HEADERS 1
#define HAVE_UNISTD_H 1
#define HAVE_FCNTL_H 1
#define HAVE_PTHREADS 1
#define TIME_WITH_SYS_TIME 1
#define HAVE_SYS_TIME_H 1
#define HAVE_LOFF_T 1
#define HAVE_CADDR_T 1
#define SIZEOF_SHORT 2
#define SIZEOF_INT 4
#define SIZEOF_LONG 8
#define SIZEOF_LONG_LONG 8
#define SIZEOF_VOID_P 8
#define SIZEOF_FLOAT 4
#define SIZEOF_DOUBLE 8
#define REAL_ADDRESSING 0
#define DIRECT_ADDRESSING 1
#define EMULATED_68K 1
#define FPU_IEEE 1
#define VERSION "1.0"
#define PACKAGE "BasiliskII"
