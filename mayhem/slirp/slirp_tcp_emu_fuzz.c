/* slirp_tcp_emu_fuzz — guest TCP payload on an established connection that slirp emulates.
 *
 * slirp rewrites the payload of some application protocols as it forwards guest TCP data
 * (tcp_emu() in tcp_subr.c: FTP PORT/227 replies, IRC DCC CHAT/SEND/MOVE, RealAudio, ...). That
 * code only runs on an ESTABLISHED connection, so the harness drives one through slirp_input():
 *   1. listen on 127.0.0.1:<port> (slirp maps the host alias 10.0.2.2 to loopback),
 *   2. send the guest SYN to 10.0.2.2:<port>, run slirp's poll loop until its SYN-ACK comes out
 *      of slirp_output(), ACK it,
 *   3. send the rest of the input as TCP payload (correct seq/checksums), in segments of up to
 *      1400 bytes, then poll so slirp forwards it to the host socket.
 * Input byte 0 picks the emulation: 0 FTP (guest port 21), 1 IRC (6667), 2 IRC (6668),
 * 3 RealAudio (7070). The emulations that need a privileged host port (ident 113, kshell 544)
 * or fork rlogin/rsh (513/514) are not reachable as a non-root user.
 *
 * File-input AFL target: slirp's state is global with no teardown, so one process per input.
 */
#include "slirp_common.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#define GUEST_IP "10.0.2.15"
#define HOST_IP  "10.0.2.2"

static const uint8_t guest_mac[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};
static const uint8_t slirp_mac[6] = {0x52, 0x54, 0x00, 0x12, 0x35, 0x02};

static uint16_t g_sport;
static int g_synack;
static uint32_t g_srv_seq;

static uint32_t csum_add(uint32_t s, const uint8_t *p, size_t n) {
  size_t i;
  for (i = 0; i + 1 < n; i += 2) s += (uint32_t)(p[i] << 8 | p[i + 1]);
  if (n & 1) s += (uint32_t)p[n - 1] << 8;
  return s;
}
static uint16_t csum_fold(uint32_t s) {
  while (s >> 16) s = (s & 0xffff) + (s >> 16);
  return (uint16_t)~s;
}

static void on_output(const uint8 *pkt, int len) {
  const uint8_t *ip, *tcp;
  int ihl;
  if (len < 14 + 20 || pkt[12] != 0x08 || pkt[13] != 0x00) return;
  ip = pkt + 14;
  ihl = (ip[0] & 0x0f) * 4;
  if (ip[9] != 6 || len < 14 + ihl + 20) return;
  tcp = ip + ihl;
  if (((tcp[2] << 8) | tcp[3]) != g_sport) return;
  if ((tcp[13] & 0x12) == 0x12 && !g_synack) {
    g_synack = 1;
    g_srv_seq = (uint32_t)tcp[4] << 24 | tcp[5] << 16 | tcp[6] << 8 | tcp[7];
  }
}

static void send_tcp(uint16_t dport, uint32_t seq, uint32_t ack, uint8_t flags,
                     const uint8_t *payload, size_t plen) {
  uint8_t f[14 + 20 + 20 + 1400];
  uint8_t *ip = f + 14, *tcp = ip + 20, pseudo[12];
  struct in_addr src, dst;
  size_t tlen = 20 + plen;
  uint32_t s;
  uint16_t c;
  static uint16_t ipid = 1;
  memset(f, 0, sizeof f);
  memcpy(f, slirp_mac, 6); memcpy(f + 6, guest_mac, 6); f[12] = 0x08; f[13] = 0x00;
  inet_aton(GUEST_IP, &src); inet_aton(HOST_IP, &dst);
  ip[0] = 0x45; ip[2] = (uint8_t)((20 + tlen) >> 8); ip[3] = (uint8_t)(20 + tlen);
  ip[4] = (uint8_t)(ipid >> 8); ip[5] = (uint8_t)ipid; ipid++;
  ip[8] = 64; ip[9] = 6;
  memcpy(ip + 12, &src, 4); memcpy(ip + 16, &dst, 4);
  c = csum_fold(csum_add(0, ip, 20)); ip[10] = c >> 8; ip[11] = c & 0xff;
  tcp[0] = g_sport >> 8; tcp[1] = g_sport & 0xff; tcp[2] = dport >> 8; tcp[3] = dport & 0xff;
  tcp[4] = seq >> 24; tcp[5] = seq >> 16; tcp[6] = seq >> 8; tcp[7] = seq;
  tcp[8] = ack >> 24; tcp[9] = ack >> 16; tcp[10] = ack >> 8; tcp[11] = ack;
  tcp[12] = 5 << 4; tcp[13] = flags; tcp[14] = 0xff; tcp[15] = 0xff;
  if (plen) memcpy(tcp + 20, payload, plen);
  memcpy(pseudo, ip + 12, 8); pseudo[8] = 0; pseudo[9] = 6;
  pseudo[10] = (uint8_t)(tlen >> 8); pseudo[11] = (uint8_t)tlen;
  s = csum_add(0, pseudo, 12);
  s = csum_add(s, tcp, tlen);
  c = csum_fold(s); tcp[16] = c >> 8; tcp[17] = c & 0xff;
  slirp_input(f, (int)(14 + 20 + tlen));
}

int main(int argc, char **argv) {
  static const struct { uint16_t sport, dport; } modes[] = {
    {21, 6667},     /* FTP: tcptos matches the guest-side port 21 */
    {40001, 6667},  /* IRC */
    {40001, 6668},  /* IRC (undernet) */
    {40001, 7070},  /* RealAudio */
  };
  size_t len, off;
  uint8_t *data;
  int lfd, one = 1, i, m;
  struct sockaddr_in sa;
  uint32_t seq = 1000, ack;

  if (argc != 2) { fprintf(stderr, "usage: %s <input>\n", argv[0]); return 2; }
  data = harness_read_file(argv[1], &len);
  if (len < 1) { free(data); return 0; }
  m = data[0] % 4;
  g_sport = modes[m].sport;

  lfd = socket(AF_INET, SOCK_STREAM, 0);
  setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  /* Parallel fuzzer instances share the port; any of their listeners completes the handshake. */
  setsockopt(lfd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
  memset(&sa, 0, sizeof sa);
  sa.sin_family = AF_INET; sa.sin_port = htons(modes[m].dport);
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (bind(lfd, (struct sockaddr *)&sa, sizeof sa) < 0 || listen(lfd, 4) < 0) {
    perror("listen"); return 1;
  }

  harness_on_output = on_output;
  slirp_init();
  send_tcp(modes[m].dport, seq, 0, 0x02 /* SYN */, NULL, 0);
  for (i = 0; i < 200 && !g_synack; i++) harness_poll(1000);
  if (!g_synack) { fprintf(stderr, "no SYN-ACK from slirp\n"); return 1; }
  seq++;
  ack = g_srv_seq + 1;
  send_tcp(modes[m].dport, seq, ack, 0x10 /* ACK */, NULL, 0);
  harness_poll(0);

  for (off = 1; off < len;) {
    size_t n = len - off > 1400 ? 1400 : len - off;
    send_tcp(modes[m].dport, seq, ack, 0x18 /* PSH|ACK */, data + off, n);
    seq += (uint32_t)n; off += n;
    harness_poll(0);
  }
  harness_poll(0);
  close(lfd);
  free(data);
  return 0;
}
