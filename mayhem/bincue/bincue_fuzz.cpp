// bincue_fuzz — CUE sheets through BasiliskII's BIN/CUE CD-ROM image reader.
//
// Entry: open_bincue(path) (Unix/bincue_unix.h), what the emulator's sys_unix.cpp calls when a
// CD-ROM image named *.cue is configured. The harness copies the input to <tmpdir>/image.cue
// next to a <tmpdir>/track.bin, a sparse file of 45000 zero raw sectors (10 minutes at 75
// frames/s, 2352 bytes each), so a cue sheet whose FILE line names "track.bin" gets past the BIN
// open (ParseCueSheet resolves it against the cue's directory) and INDEX/PREGAP times up to
// 10:00:00 fit in the image. On success it drives the image the way cdrom.cpp does for the guest:
// reads the TOC and the size, then for every TOC entry (each track and the lead-out) reads the
// sector at its start, plays audio from it to the next entry (CDPlay_bincue), queries the play
// position, pauses, resumes and stops; finally it closes the image and removes the directory.
//
// bincue_unix.cpp keeps the open image in a file-static player that close_bincue() never
// clears, so a second open_bincue() in the same process always fails: this is a file-input AFL
// target, one fresh process per input.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "sysdeps.h"
#include "bincue_unix.h"

int main(int argc, char **argv) {
  if (argc != 2) { fprintf(stderr, "usage: %s <file.cue>\n", argv[0]); return 2; }
  FILE *in = fopen(argv[1], "rb");
  if (!in) { perror(argv[1]); return 1; }

  char dir[4096], cue[4200], bin[4200];
  const char *tmp = getenv("TMPDIR");
  snprintf(dir, sizeof dir, "%s/bincue_fuzz_XXXXXX", tmp && *tmp ? tmp : "/tmp");
  if (!mkdtemp(dir)) { perror("mkdtemp"); return 1; }
  snprintf(cue, sizeof cue, "%s/image.cue", dir);
  snprintf(bin, sizeof bin, "%s/track.bin", dir);

  FILE *f = fopen(bin, "wb");
  if (!f) { perror(bin); return 1; }
  if (ftruncate(fileno(f), (off_t)45000 * 2352) != 0) { perror("ftruncate"); return 1; }
  fclose(f);

  f = fopen(cue, "wb");
  if (!f) { perror(cue); return 1; }
  char buf[4096];
  size_t n;
  while ((n = fread(buf, 1, sizeof buf, in)) > 0) fwrite(buf, 1, n, f);
  fclose(f);
  fclose(in);

  void *h = open_bincue(cue);
  if (h) {
    static uint8 toc[804];  // cdrom.cpp's TOC buffer size
    readtoc_bincue(h, toc);
    loff_t sz = size_bincue(h);
    static uint8_t data[4096];
    read_bincue(h, data, 0, 2048);
    if (sz > 4096) read_bincue(h, data, sz - 4096, 4096);
    // TOC: 2 length bytes, first/last track, then 8-byte entries {0, ctl, number, 0, 0, m, s, f}
    // for each track and the lead-out (cdrom.cpp's READ TOC layout).
    int toc_len = (toc[0] << 8) | toc[1];
    int entries = (toc_len - 4) / 8;
    if (entries > (int)((sizeof toc - 4) / 8)) entries = (sizeof toc - 4) / 8;
    for (int i = 0; i < entries; i++) {
      const uint8 *e = toc + 4 + 8 * i;
      const uint8 *n = i + 1 < entries ? e + 8 : e;
      loff_t frame = (loff_t)e[5] * 60 * 75 + e[6] * 75 + e[7];
      read_bincue(h, data, frame * 2048, 2048);
      CDPlay_bincue(h, e[5], e[6], e[7], n[5], n[6], n[7]);
      static uint8 pos[16];
      GetPosition_bincue(h, pos);
      CDPause_bincue(h);
      CDResume_bincue(h);
      CDStop_bincue(h);
    }
    close_bincue(h);
  }
  unlink(cue);
  unlink(bin);
  rmdir(dir);
  return 0;
}
