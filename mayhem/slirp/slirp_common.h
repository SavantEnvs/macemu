/* Shared helpers for the SLiRP harnesses: the two callbacks libslirp.h requires the host to
 * provide, and one poll round of slirp's own select loop. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/time.h>
typedef uint8_t uint8;
#include "libslirp.h"

/* Optional observer for frames slirp sends back to the guest. */
static void (*harness_on_output)(const uint8 *pkt, int len);

int slirp_can_output(void) { return 1; }

void slirp_output(const uint8 *pkt, int pkt_len) {
  if (harness_on_output) harness_on_output(pkt, pkt_len);
}

/* One iteration of the emulator's network thread: fill fd sets, select, poll. */
static void harness_poll(long usec) {
  fd_set r, w, x;
  int nfds = -1;
  struct timeval tv;
  FD_ZERO(&r); FD_ZERO(&w); FD_ZERO(&x);
  slirp_select_fill(&nfds, &r, &w, &x);
  tv.tv_sec = 0; tv.tv_usec = usec;
  if (select(nfds + 1, &r, &w, &x, &tv) < 0) { FD_ZERO(&r); FD_ZERO(&w); FD_ZERO(&x); }
  slirp_select_poll(&r, &w, &x);
}

static uint8_t *harness_read_file(const char *path, size_t *len) {
  FILE *f = fopen(path, "rb");
  uint8_t *buf;
  long n;
  if (!f) { perror(path); exit(1); }
  fseek(f, 0, SEEK_END); n = ftell(f); fseek(f, 0, SEEK_SET);
  buf = (uint8_t *)malloc(n > 0 ? n : 1);
  if (n > 0 && fread(buf, 1, n, f) != (size_t)n) { perror("fread"); exit(1); }
  fclose(f);
  *len = (size_t)n;
  return buf;
}
