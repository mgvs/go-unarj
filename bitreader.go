package gounarj

// bitReader provides bit-level reading of the compressed stream. bitbuf is a
// 16-bit window, subbitbuf is the byte currently being consumed. Bits are emitted
// from the high end.
//
// CODE_BIT = 16, CHAR_BIT = 8.
type bitReader struct {
	src      []byte
	srcPos   int
	compsize int // number of compressed bytes still available to read

	bitbuf    uint16
	subbitbuf byte
	bitcount  int

	// Upper layer for decode_f (method 4): getbuf/getlen.
	getbuf uint16
	getlen int
}

func newBitReader(src []byte) *bitReader {
	return &bitReader{src: src, compsize: len(src)}
}

// getc returns the next compressed byte, or 0 once they are exhausted (the
// stream is padded with zeros).
func (b *bitReader) getc() byte {
	if b.srcPos < len(b.src) {
		v := b.src[b.srcPos]
		b.srcPos++
		return v
	}
	return 0
}

// fillbuf shifts bitbuf left by n bits and reads n more bits in.
func (b *bitReader) fillbuf(n int) {
	b.bitbuf = uint16(uint32(b.bitbuf) << uint(n)) // & 0xFFFF via uint16
	for n > b.bitcount {
		n -= b.bitcount
		b.bitbuf |= uint16(uint32(b.subbitbuf) << uint(n))
		if b.compsize != 0 {
			b.compsize--
			b.subbitbuf = b.getc()
		} else {
			b.subbitbuf = 0
		}
		b.bitcount = 8
	}
	b.bitcount -= n
	b.bitbuf |= uint16(b.subbitbuf >> uint(b.bitcount))
}

// initGetbits initializes the reader: clears state and fills the window with 16 bits.
func (b *bitReader) initGetbits() {
	b.bitbuf = 0
	b.subbitbuf = 0
	b.bitcount = 0
	b.fillbuf(16)
}

// getbits returns the top n bits of bitbuf and advances the stream by n bits.
func (b *bitReader) getbits(n int) uint16 {
	x := b.bitbuf >> uint(16-n)
	b.fillbuf(n)
	return x
}

// --- Upper layer for method 4: a separate getbuf/getlen accumulator. ---

// bfil tops getbuf up with bits from bitbuf to a full 16.
func (b *bitReader) bfil() {
	b.getbuf |= b.bitbuf >> uint(b.getlen)
	b.fillbuf(16 - b.getlen)
	b.getlen = 16
}

// getbit returns a single bit (0/1) from the high end of getbuf.
func (b *bitReader) getbit() int {
	if b.getlen <= 0 {
		b.bfil()
	}
	c := 0
	if b.getbuf&0x8000 != 0 {
		c = 1
	}
	b.getbuf <<= 1
	b.getlen--
	return c
}

// getbitsF returns l bits from the high end of getbuf (for method 4).
func (b *bitReader) getbitsF(l int) uint16 {
	if b.getlen < l {
		b.bfil()
	}
	c := b.getbuf >> uint(16-l)
	b.getbuf <<= uint(l)
	b.getlen -= l
	return c
}
