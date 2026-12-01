/* mayhem/slirp/config.h — hand-written autoconf results for building BasiliskII's bundled
 * SLiRP stack standalone on Linux x86_64 (the emulator's own configure needs SDL/GTK). */
#define HAVE_UNISTD_H 1
#define HAVE_STDLIB_H 1
#define HAVE_STRING_H 1
#define HAVE_SYS_TIME_H 1
#define TIME_WITH_SYS_TIME 1
#define HAVE_ARPA_INET_H 1
#define HAVE_SYS_SELECT_H 1
#define HAVE_SYS_IOCTL_H 1
#define HAVE_SYS_WAIT_H 1
#define HAVE_INET_ATON 1
#define HAVE_STRDUP 1
#define HAVE_STRERROR 1
#define HAVE_RANDOM 1
#define HAVE_SRANDOM 1
#define HAVE_INDEX 1
#define HAVE_BCMP 1
#define HAVE_GETHOSTID 1
#define SIZEOF_CHAR 1
#define SIZEOF_SHORT 2
#define SIZEOF_INT 4
#define SIZEOF_CHAR_P 8
/* slirp_config.h derives SIZEOF_CHAR_P from SIZEOF_VOID_P; without it insque_32 is unresolved. */
#define SIZEOF_VOID_P 8
