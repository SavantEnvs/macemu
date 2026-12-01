/* slirp_input_fuzz — guest Ethernet frames into BasiliskII's SLiRP user-mode TCP/IP stack.
 *
 * Entry: slirp_input() (libslirp.h), the function the emulator's ether driver calls with every
 * frame the guest Mac OS transmits. The input file is a sequence of frames, each prefixed with a
 * 2-byte big-endian length. After each frame the harness runs one round of slirp's own
 * select_fill/select/select_poll loop, so ARP, IP reassembly, ICMP, UDP (BOOTP, TFTP, DNS
 * forwarding, udp_emu) and TCP (tcp_input/tcp_output/tcp_emu) are all reached.
 *
 * slirp keeps global state (socket lists, mbuf pools, reassembly queues) and has no teardown,
 * so this is a file-input AFL target: one fresh process per input, nothing carried over.
 */
#include "slirp_common.h"

static uint8_t frame[1514] __attribute__((aligned(16)));

int main(int argc, char **argv) {
  size_t len, off = 0;
  uint8_t *data;
  if (argc != 2) { fprintf(stderr, "usage: %s <frames-file>\n", argv[0]); return 2; }
  data = harness_read_file(argv[1], &len);
  tftp_prefix = "/nonexistent-tftp/";  /* lets TFTP requests reach the file lookup (read-only) */
  slirp_init();                          /* -1 only means no DNS server found; stack still works */
  while (off + 2 <= len) {
    size_t flen = ((size_t)data[off] << 8) | data[off + 1];
    off += 2;
    size_t use;
    if (flen > len - off) flen = len - off;
    /* The emulator's ether driver never hands slirp more than one Ethernet frame (1514 bytes). */
    use = flen > 1514 ? 1514 : flen;
    /* ...in its own (aligned) packet buffer, not at an arbitrary offset into ours. */
    memcpy(frame, data + off, use);
    slirp_input(frame, (int)use);
    off += flen;
    harness_poll(0);
  }
  harness_poll(0);
  free(data);
  return 0;
}
