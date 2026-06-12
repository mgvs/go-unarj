// Package gounarj is a native (pure-Go) reader for ARJ archives: header parsing
// and decompression, with no external tools. Supported:
//   - all compression methods: 0 (stored), 1..3 (LZ77 + dynamic Huffman), 4 ("fastest");
//   - multi-volume archives (NAME.arj + NAME.a01 + NAME.a02 …), including files
//     split across a volume boundary (VOLUME_FLAG/EXTFILE_FLAG);
//   - legacy password encryption (encryption_version 0/1, garble XOR);
//   - UNIX symbolic links (ARJT_UXSPECIAL, target stored in the 'U' extended header).
//
// Not supported: creating archives; strong GOST encryption (encryption_version
// 2/4, the -hg key); UNIX special files other than symlinks (fifo/devices) are
// skipped.
//
// This is a clean-room reimplementation of the ARJ format; see the NOTICE file.
// Decompression only — it cannot create ARJ archives.
package gounarj
