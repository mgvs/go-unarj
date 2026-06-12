package gounarj

import (
	"bytes"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"time"
)

// Entry-level errors.
var (
	ErrEncrypted   = errors.New("gounarj: entry is encrypted — a password is required")
	ErrUnsupported = errors.New("gounarj: unsupported compression method")
	ErrCRC         = errors.New("gounarj: checksum mismatch")
	ErrSize        = errors.New("gounarj: decompressed size mismatch")
)

// piece is one chunk of an entry. A single-volume, non-split file has one piece;
// a file split across volumes (VOLUME_FLAG) has several (one per volume). Each
// piece is compressed independently: it is decoded into origSize bytes and
// verified against its own crc.
type piece struct {
	vol        int   // volume index in r.vols
	dataOffset int   // offset of the compressed data within the volume
	compSize   int   // size of the piece's compressed data
	origSize   int64 // decompressed size of the piece
	crc32      uint32
	method     int
	modifier   byte // password_modifier for garble
}

// File is a logical archive entry (metadata + list of pieces).
type File struct {
	Name       string
	Size       int64
	Mode       os.FileMode
	ModTime    time.Time
	IsDir      bool
	LinkTarget string // symlink target (when Mode&ModeSymlink != 0)

	garbled bool
	pieces  []piece
}

// IsSymlink reports whether the entry is a symbolic link.
func (f *File) IsSymlink() bool { return f.Mode&os.ModeSymlink != 0 }

// Garbled reports whether the entry is password-encrypted.
func (f *File) Garbled() bool { return f.garbled }

// Reader is an opened ARJ archive (single- or multi-volume, volumes held wholly
// in memory).
type Reader struct {
	vols     [][]byte
	name     string // archive name from the main header of the first volume
	files    []File
	password string
}

// NewReader opens a single-volume archive from data.
func NewReader(data []byte) (*Reader, error) {
	return NewMultiReader([][]byte{data})
}

// IsMultiVolume reports whether the archive's main header is flagged VOLUME_FLAG,
// i.e. it is one volume of a multi-volume set (the neighbouring volumes must be
// gathered).
func IsMultiVolume(data []byte) bool {
	s := &scanner{data: data}
	body, err := s.readHeaderBlock()
	if err != nil || body == nil {
		return false
	}
	mh, err := parseMainHeader(body)
	if err != nil {
		return false
	}
	return mh.isVolume()
}

// NewMultiReader opens a multi-volume archive: vols are the volumes in order
// (NAME.arj, NAME.a01, NAME.a02, …). Files split across volumes (VOLUME_FLAG)
// are stitched into a single logical entry.
func NewMultiReader(vols [][]byte) (*Reader, error) {
	if len(vols) == 0 {
		return nil, errTruncated
	}
	r := &Reader{vols: vols}

	var pending *File // file awaiting continuation in the next volume
	for v := range vols {
		s := &scanner{data: vols[v]}
		mhBody, err := s.readHeaderBlock()
		if err != nil {
			return nil, err
		}
		if mhBody == nil {
			return nil, errTruncated
		}
		mh, err := parseMainHeader(mhBody)
		if err != nil {
			return nil, err
		}
		if v == 0 {
			r.name = mh.name
		}
		if err := s.skipExtendedHeaders(); err != nil {
			return nil, err
		}

		for {
			body, err := s.readHeaderBlock()
			if err != nil {
				return nil, err
			}
			if body == nil {
				break // end of volume
			}
			fh, err := parseFileHeader(body)
			if err != nil {
				return nil, err
			}
			ehs, err := s.collectExtendedHeaders()
			if err != nil {
				return nil, err
			}

			off := s.pos
			if off+int(fh.compressedSize) > len(vols[v]) {
				return nil, errTruncated
			}
			s.pos += int(fh.compressedSize)

			// UNIX special file: symlinks/hardlinks are returned as symbolic
			// links, everything else (fifo/devices) is skipped.
			if fh.fileType == ftUxSpecial {
				if lk, ok := parseUxspecial(ehs); ok {
					r.files = append(r.files, File{
						Name: fh.name, Size: int64(len(lk.target)),
						Mode: os.ModeSymlink | 0o777, ModTime: fh.modTime,
						LinkTarget: lk.target,
					})
				}
				continue
			}

			// Comments, labels and volume labels are skipped.
			switch fh.fileType {
			case ftBinary, ftText7Bit, ftDirectory:
			default:
				continue
			}

			pc := piece{
				vol: v, dataOffset: off, compSize: int(fh.compressedSize),
				origSize: int64(fh.originalSize), crc32: fh.crc32,
				method: fh.method, modifier: fh.passwordModifier,
			}
			isExt := fh.arjFlags&flagExtFile != 0
			isVol := fh.isVolume()

			if isExt && pending != nil && pending.Name == fh.name {
				// continuation of a split file from the previous volume
				pending.pieces = append(pending.pieces, pc)
				pending.Size += pc.origSize
				if !isVol { // last piece
					r.files = append(r.files, *pending)
					pending = nil
				}
				continue
			}

			f := File{
				Name: fh.name, Size: int64(fh.originalSize), Mode: toMode(&fh),
				ModTime: fh.modTime, IsDir: fh.isDir(),
				garbled: fh.isGarbled(), pieces: []piece{pc},
			}
			if isVol && !f.IsDir { // the file continues in the next volume
				pending = &f
			} else {
				r.files = append(r.files, f)
			}
		}
	}
	if pending != nil { // volume was truncated, but return what we have
		r.files = append(r.files, *pending)
	}
	return r, nil
}

// toMode derives an os.FileMode from the header.
func toMode(fh *fileHeader) os.FileMode {
	if fh.isDir() {
		return os.ModeDir | 0o755
	}
	if fh.hostOS == 2 && fh.mode&0o777 != 0 { // a unix host stores permissions in file_access_mode
		return os.FileMode(fh.mode & 0o777)
	}
	return os.FileMode(0o644)
}

// SetPassword sets the password used to decrypt garbled entries.
func (r *Reader) SetPassword(pw string) { r.password = pw }

// Name returns the archive name from the main header (informational).
func (r *Reader) Name() string { return r.name }

// Files returns the list of logical archive entries.
func (r *Reader) Files() []File { return r.files }

// HasEncrypted reports whether the archive contains any encrypted entries.
func (r *Reader) HasEncrypted() bool {
	for i := range r.files {
		if r.files[i].garbled {
			return true
		}
	}
	return false
}

// crcCountWriter computes a CRC32 (IEEE) and counts bytes written, forwarding
// the data to w.
type crcCountWriter struct {
	w   io.Writer
	crc uint32
	n   int64
}

func (c *crcCountWriter) Write(p []byte) (int, error) {
	c.crc = crc32.Update(c.crc, crc32.IEEETable, p)
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// Extract decompresses entry f into w, verifying the CRC32 and size of each
// piece. Directories write zero bytes.
func (r *Reader) Extract(f File, w io.Writer) error {
	if f.IsDir {
		return nil
	}
	if f.garbled && r.password == "" {
		return ErrEncrypted
	}
	for _, pc := range f.pieces {
		if err := r.extractPiece(pc, f.garbled, w); err != nil {
			return err
		}
	}
	return nil
}

// extractPiece decodes a single piece into w (verifying the piece's crc/size).
func (r *Reader) extractPiece(pc piece, garbled bool, w io.Writer) error {
	if pc.vol >= len(r.vols) {
		return errTruncated
	}
	data := r.vols[pc.vol]
	if pc.dataOffset+pc.compSize > len(data) {
		return errTruncated
	}
	comp := data[pc.dataOffset : pc.dataOffset+pc.compSize]

	if garbled {
		dec := make([]byte, len(comp)) // do not clobber the volume's source buffer
		copy(dec, comp)
		garbleDecrypt(dec, r.password, pc.modifier)
		comp = dec
	}

	cw := &crcCountWriter{w: w}
	switch pc.method {
	case mStored:
		if _, err := cw.Write(comp); err != nil {
			return err
		}
	case mMost, mNormal, mFaster:
		if err := newDecoder(newBitReader(comp)).decode(cw, pc.origSize); err != nil {
			return err
		}
	case mFastest:
		if err := newDecoder(newBitReader(comp)).decodeF(cw, pc.origSize); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%w: %d", ErrUnsupported, pc.method)
	}

	if cw.n != pc.origSize {
		return ErrSize
	}
	if cw.crc != pc.crc32 {
		return ErrCRC
	}
	return nil
}

// ExtractBytes decompresses an entry wholly into memory.
func (r *Reader) ExtractBytes(f File) ([]byte, error) {
	var buf bytes.Buffer
	buf.Grow(int(f.Size))
	if err := r.Extract(f, &buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
