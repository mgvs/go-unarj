package gounarj

import (
	"encoding/binary"
	"errors"
	"hash/crc32"
	"time"
)

// ARJ format constants.
const (
	magic1        = 0x60
	magic2        = 0xEA
	maxHeaderSize = 2600

	firstHdrSizeV = 34 // main header with arj_protection_factor/flags2
	stdHdrSize    = 30 // base local file header
	r9HdrSize     = 46 // local file header with DTA/DTC fields
)

// File types (file_type in the local file header).
const (
	ftBinary    = 0
	ftText7Bit  = 1
	ftComment   = 2
	ftDirectory = 3
	ftLabel     = 4
	ftChapter   = 5
	ftUxSpecial = 6 // UNIX special file (symlink/hardlink/fifo/device)
)

// Compression methods (compression_method).
const (
	mStored      = 0 // no compression
	mMost        = 1 // LZ77 + dynamic Huffman
	mNormal      = 2
	mFaster      = 3
	mFastest     = 4 // simplified LZSS
	mNoDataNoCRC = 8
	mNoData      = 9
)

// arj_flags bits (local file header).
const (
	flagGarbled = 0x01 // entry is password-encrypted (garble)
	flagVolume  = 0x04 // file continues in the next volume
	flagExtFile = 0x08 // file is continued from the previous volume
)

var (
	errBadMagic   = errors.New("gounarj: archive signature not found")
	errHeaderCRC  = errors.New("gounarj: bad header checksum")
	errHeaderSize = errors.New("gounarj: header size out of range")
	errTruncated  = errors.New("gounarj: archive truncated in the middle of a header")
)

// fileHeader is a parsed local file header plus the offset of the compressed
// data within the archive.
type fileHeader struct {
	method   int
	fileType int
	arjFlags byte

	passwordModifier byte // byte at offset 7: the garble password modifier

	compressedSize uint32
	originalSize   uint32
	crc32          uint32

	hostOS  byte
	mode    uint16 // file_access_mode (permissions for a unix host)
	modTime time.Time

	name string

	dataOffset int // offset of the compressed data within the archive
}

func (h *fileHeader) isDir() bool     { return h.fileType == ftDirectory }
func (h *fileHeader) isGarbled() bool { return h.arjFlags&flagGarbled != 0 }
func (h *fileHeader) isVolume() bool  { return h.arjFlags&flagVolume != 0 }

// mainHeader: from the main header we only need the archive name (for debugging)
// and the multi-volume flag; everything else is skipped.
type mainHeader struct {
	name  string
	flags byte
}

func (m *mainHeader) isVolume() bool { return m.flags&0x04 != 0 }

// scanner reads the archive from a []byte sequentially, tracking the position.
type scanner struct {
	data []byte
	pos  int
}

// readBlock reads one ARJ "block": a 2-byte size (LE) + body + a 4-byte CRC32
// (LE) of the body. A size of 0 marks the end of the sequence (returns nil, nil).
// Used for both basic and extended headers.
func (s *scanner) readBlock() ([]byte, error) {
	if s.pos+2 > len(s.data) {
		return nil, errTruncated
	}
	size := int(binary.LittleEndian.Uint16(s.data[s.pos:]))
	s.pos += 2
	if size == 0 {
		return nil, nil
	}
	if size > maxHeaderSize {
		return nil, errHeaderSize
	}
	if s.pos+size+4 > len(s.data) {
		return nil, errTruncated
	}
	body := s.data[s.pos : s.pos+size]
	s.pos += size
	want := binary.LittleEndian.Uint32(s.data[s.pos:])
	s.pos += 4
	if crc32.ChecksumIEEE(body) != want {
		return nil, errHeaderCRC
	}
	return body, nil
}

// findMagic advances the position to the magic1,magic2 bytes and stops right
// after them.
func (s *scanner) findMagic() error {
	for s.pos+1 < len(s.data) {
		if s.data[s.pos] == magic1 && s.data[s.pos+1] == magic2 {
			s.pos += 2
			return nil
		}
		s.pos++
	}
	return errBadMagic
}

// readHeaderBlock = findMagic + readBlock (the main header is preceded by the
// signature; extended headers are not).
func (s *scanner) readHeaderBlock() ([]byte, error) {
	if err := s.findMagic(); err != nil {
		return nil, err
	}
	return s.readBlock()
}

// skipExtendedHeaders skips the chain of extended headers (each with its own
// CRC) until a zero-size block is reached.
func (s *scanner) skipExtendedHeaders() error {
	_, err := s.collectExtendedHeaders()
	return err
}

// collectExtendedHeaders reads the chain of extended headers up to a zero-size
// block and returns their bodies (needed for UXSPECIAL — symlink targets).
func (s *scanner) collectExtendedHeaders() ([][]byte, error) {
	var ehs [][]byte
	for {
		b, err := s.readBlock()
		if err != nil {
			return nil, err
		}
		if b == nil {
			return ehs, nil
		}
		ehs = append(ehs, b)
	}
}

// parseMainHeader parses the body of the main header.
func parseMainHeader(b []byte) (mainHeader, error) {
	if len(b) < 2 {
		return mainHeader{}, errTruncated
	}
	headerSize := b[0]
	r := newFieldReader(b)
	r.u8() // header_size
	r.u8() // archiver_version_number
	r.u8() // min_version_to_extract
	r.u8() // host_os
	flags := r.u8()
	r.u8() // security_version
	r.u8() // file_type
	r.skip(1)
	r.u32() // creation_date_time
	r.u32() // compr_size
	r.u32() // archive_size
	r.u32() // security_envelope position
	r.u16() // file_spec_position
	r.u16() // security_envelope_length
	r.u8()  // encryption_version
	r.u8()  // last_chapter
	if headerSize >= firstHdrSizeV {
		r.skip(4) // arj_protection_factor, flags2, reserved×2
	}
	name := r.cstr()
	if r.err {
		return mainHeader{}, errTruncated
	}
	return mainHeader{name: name, flags: flags}, nil
}

// parseFileHeader parses the body of a local entry header.
func parseFileHeader(b []byte) (fileHeader, error) {
	if len(b) < 2 {
		return fileHeader{}, errTruncated
	}
	headerSize := b[0]
	r := newFieldReader(b)
	r.u8() // header_size
	r.u8() // archiver_version_number
	r.u8() // min_version_to_extract
	hostOS := r.u8()
	arjFlags := r.u8()
	method := r.u8()
	fileType := r.u8()
	pwdModifier := r.u8() // password_modifier (offset 7)
	dtModified := r.u32()
	compressedSize := r.u32()
	originalSize := r.u32()
	crc := r.u32()
	r.u16() // file_spec_position
	mode := r.u16()
	r.u8() // first_chapter
	r.u8() // last_chapter
	if headerSize > stdHdrSize {
		r.u32() // extended_file_position
		if headerSize >= r9HdrSize {
			r.u32() // date_time_accessed
			r.u32() // date_time_created
			r.u32() // original_size_even_for_volumes
		}
	}
	name := r.cstr()
	if r.err {
		return fileHeader{}, errTruncated
	}
	return fileHeader{
		method:           int(method),
		fileType:         int(fileType),
		arjFlags:         arjFlags,
		passwordModifier: pwdModifier,
		compressedSize:   compressedSize,
		originalSize:     originalSize,
		crc32:            crc,
		hostOS:           hostOS,
		mode:             mode,
		modTime:          dosDateTime(dtModified),
		name:             name,
	}, nil
}

// fieldReader reads header fields sequentially (little-endian); on running past
// the end it sets err and returns zeros.
type fieldReader struct {
	b   []byte
	pos int
	err bool
}

func newFieldReader(b []byte) *fieldReader { return &fieldReader{b: b} }

func (r *fieldReader) ensure(n int) bool {
	if r.err || r.pos+n > len(r.b) {
		r.err = true
		return false
	}
	return true
}

func (r *fieldReader) u8() byte {
	if !r.ensure(1) {
		return 0
	}
	v := r.b[r.pos]
	r.pos++
	return v
}

func (r *fieldReader) u16() uint16 {
	if !r.ensure(2) {
		return 0
	}
	v := binary.LittleEndian.Uint16(r.b[r.pos:])
	r.pos += 2
	return v
}

func (r *fieldReader) u32() uint32 {
	if !r.ensure(4) {
		return 0
	}
	v := binary.LittleEndian.Uint32(r.b[r.pos:])
	r.pos += 4
	return v
}

func (r *fieldReader) skip(n int) {
	if r.ensure(n) {
		r.pos += n
	}
}

// cstr reads a string up to a NUL byte (names/comments in ARJ are ASCIIZ).
func (r *fieldReader) cstr() string {
	start := r.pos
	for r.pos < len(r.b) && r.b[r.pos] != 0 {
		r.pos++
	}
	if r.pos >= len(r.b) {
		r.err = true
		return ""
	}
	s := string(r.b[start:r.pos])
	r.pos++ // NUL terminator
	return s
}
