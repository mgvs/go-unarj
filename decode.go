package gounarj

import (
	"errors"
	"io"
)

// Constants of the decompression algorithm for methods 1..3.
const (
	threshold = 3
	ddicsiz   = 26624 // sliding window size
	maxdicbit = 16
	maxmatch  = 256
	ucharMax  = 255

	nc      = ucharMax + maxmatch + 2 - threshold // 510
	np      = maxdicbit + 1                       // 17
	cbit    = 9
	codeBit = 16
	nt      = codeBit + 3 // 19
	pbit    = 5
	tbit    = 5

	ctablesize = 4096
	ptablesize = 256
)

// npt = max(nt, np).
const npt = nt

var errBadTable = errors.New("gounarj: corrupt Huffman table")
var errCorrupt = errors.New("gounarj: corrupt compressed data")

// decoder holds the state of the methods 1..3 decompressor.
type decoder struct {
	br   *bitReader
	text []byte // sliding window (DDICSIZ)

	left    []uint16 // 2*NC-1
	right   []uint16
	cLen    []byte   // NC
	ptLen   []byte   // NPT
	cTable  []uint16 // CTABLESIZE
	ptTable []uint16 // PTABLESIZE

	blocksize uint16
}

func newDecoder(br *bitReader) *decoder {
	return &decoder{
		br:      br,
		text:    make([]byte, ddicsiz),
		left:    make([]uint16, 2*nc-1),
		right:   make([]uint16, 2*nc-1),
		cLen:    make([]byte, nc),
		ptLen:   make([]byte, npt),
		cTable:  make([]uint16, ctablesize),
		ptTable: make([]uint16, ptablesize),
	}
}

// slot emulates the C pointer "p" that walks over table/left/right.
type slot struct {
	arr []uint16
	idx int
}

// makeTable builds a fast Huffman-decoding table from the code lengths. On
// corrupt data it panics with errBadTable (recovered in decode/decodeF).
func (d *decoder) makeTable(nchar int, bitlen []byte, tablebits int, table []uint16, tablesize int) {
	var count [17]uint16
	var weight [17]uint16
	var start [18]uint16

	for i := 0; i < nchar; i++ {
		count[bitlen[i]]++
	}

	start[1] = 0
	for i := 1; i <= 16; i++ {
		start[i+1] = start[i] + uint16(uint32(count[i])<<uint(16-i))
	}
	if start[17] != 0 { // (ushort)(1<<16) == 0
		panic(errBadTable)
	}

	jutbits := 16 - tablebits
	i := 1
	for ; i <= tablebits; i++ {
		start[i] >>= uint(jutbits)
		weight[i] = 1 << uint(tablebits-i)
	}
	for ; i <= 16; i++ {
		weight[i] = 1 << uint(16-i)
	}

	if idx := start[tablebits+1] >> uint(jutbits); idx != 0 {
		k := uint16(1) << uint(tablebits)
		for idx != k {
			table[idx] = 0
			idx++
		}
	}

	avail := nchar
	mask := uint16(1) << uint(15-tablebits)
	for ch := 0; ch < nchar; ch++ {
		length := int(bitlen[ch])
		if length == 0 {
			continue
		}
		k := uint(start[length])
		nextcode := k + uint(weight[length])
		if length <= tablebits {
			if nextcode > uint(tablesize) {
				panic(errBadTable)
			}
			for n := uint(start[length]); n < nextcode; n++ {
				table[n] = uint16(ch)
			}
		} else {
			p := slot{arr: table, idx: int(k >> uint(jutbits))}
			i := length - tablebits
			for i != 0 {
				if p.arr[p.idx] == 0 {
					d.right[avail] = 0
					d.left[avail] = 0
					p.arr[p.idx] = uint16(avail)
					avail++
				}
				node := p.arr[p.idx]
				if uint16(k)&mask != 0 {
					p = slot{arr: d.right, idx: int(node)}
				} else {
					p = slot{arr: d.left, idx: int(node)}
				}
				k <<= 1
				i--
			}
			p.arr[p.idx] = uint16(ch)
		}
		start[length] = uint16(nextcode)
	}
}

// readPtLen reads the code lengths for the pt table (offsets/service codes).
func (d *decoder) readPtLen(nn, nbit, iSpecial int) {
	n := int(d.br.getbits(nbit))
	if n == 0 {
		c := d.br.getbits(nbit)
		for i := 0; i < nn; i++ {
			d.ptLen[i] = 0
		}
		for i := 0; i < ptablesize; i++ {
			d.ptTable[i] = c
		}
		return
	}
	i := 0
	for i < n {
		c := int(d.br.bitbuf >> 13)
		if c == 7 {
			mask := uint16(1) << 12
			for mask&d.br.bitbuf != 0 {
				mask >>= 1
				c++
			}
		}
		if c < 7 {
			d.br.fillbuf(3)
		} else {
			d.br.fillbuf(c - 3)
		}
		d.ptLen[i] = byte(c)
		i++
		if i == iSpecial {
			cc := int(d.br.getbits(2))
			for ; cc > 0; cc-- {
				d.ptLen[i] = 0
				i++
			}
		}
	}
	for i < nn {
		d.ptLen[i] = 0
		i++
	}
	d.makeTable(nn, d.ptLen, 8, d.ptTable, ptablesize)
}

// readCLen reads the code lengths for the main c table (literals/lengths).
func (d *decoder) readCLen() {
	n := int(d.br.getbits(cbit))
	if n == 0 {
		c := d.br.getbits(cbit)
		for i := 0; i < nc; i++ {
			d.cLen[i] = 0
		}
		for i := 0; i < ctablesize; i++ {
			d.cTable[i] = c
		}
		return
	}
	i := 0
	for i < n {
		c := int(d.ptTable[d.br.bitbuf>>8])
		if c >= nt {
			mask := uint16(1) << 7
			for {
				if d.br.bitbuf&mask != 0 {
					c = int(d.right[c])
				} else {
					c = int(d.left[c])
				}
				mask >>= 1
				if c < nt {
					break
				}
			}
		}
		d.br.fillbuf(int(d.ptLen[c]))
		if c <= 2 {
			switch c {
			case 0:
				c = 1
			case 1:
				c = int(d.br.getbits(4)) + 3
			default:
				c = int(d.br.getbits(cbit)) + 20
			}
			for ; c > 0; c-- {
				d.cLen[i] = 0
				i++
			}
		} else {
			d.cLen[i] = byte(c - 2)
			i++
		}
	}
	for i < nc {
		d.cLen[i] = 0
		i++
	}
	d.makeTable(nc, d.cLen, 12, d.cTable, ctablesize)
}

// decodeC decodes the next code: a literal (<=255) or a match length.
func (d *decoder) decodeC() uint16 {
	if d.blocksize == 0 {
		d.blocksize = d.br.getbits(16)
		d.readPtLen(nt, tbit, 3)
		d.readCLen()
		d.readPtLen(np, pbit, -1)
	}
	d.blocksize--
	j := d.cTable[d.br.bitbuf>>4]
	if j >= nc {
		mask := uint16(1) << 3
		for {
			if d.br.bitbuf&mask != 0 {
				j = d.right[j]
			} else {
				j = d.left[j]
			}
			mask >>= 1
			if j < nc {
				break
			}
		}
	}
	d.br.fillbuf(int(d.cLen[j]))
	return j
}

// decodeP decodes the back-reference offset for a match.
func (d *decoder) decodeP() uint16 {
	j := d.ptTable[d.br.bitbuf>>8]
	if j >= np {
		mask := uint16(1) << 7
		for {
			if d.br.bitbuf&mask != 0 {
				j = d.right[j]
			} else {
				j = d.left[j]
			}
			mask >>= 1
			if j < np {
				break
			}
		}
	}
	d.br.fillbuf(int(d.ptLen[j]))
	if j != 0 {
		j--
		j = (1 << j) + d.br.getbits(int(j))
	}
	return j
}

// decode decompresses methods 1..3 into w. origsize is the expected size of the
// decompressed data.
func (d *decoder) decode(w io.Writer, origsize int64) (err error) {
	defer func() {
		if r := recover(); r != nil {
			if e, ok := r.(error); ok {
				err = e
			} else {
				err = errCorrupt
			}
		}
	}()

	d.blocksize = 0
	d.br.initGetbits()
	var count int64
	r := 0

	flush := func(n int) error { _, e := w.Write(d.text[:n]); return e }

	for count < origsize {
		c := d.decodeC()
		if c <= ucharMax {
			d.text[r] = byte(c)
			count++
			r++
			if r >= ddicsiz {
				r = 0
				if err := flush(ddicsiz); err != nil {
					return err
				}
			}
		} else {
			j := int(c) - (ucharMax + 1 - threshold)
			count += int64(j)
			i := int(d.decodeP())
			if i = r - i - 1; i < 0 {
				i += ddicsiz
			}
			if r > i && r < ddicsiz-maxmatch-1 {
				for ; j > 0; j-- {
					d.text[r] = d.text[i]
					r++
					i++
				}
			} else {
				for ; j > 0; j-- {
					d.text[r] = d.text[i]
					r++
					if r >= ddicsiz {
						r = 0
						if err := flush(ddicsiz); err != nil {
							return err
						}
					}
					i++
					if i >= ddicsiz {
						i = 0
					}
				}
			}
		}
	}
	if r != 0 {
		if err := flush(r); err != nil {
			return err
		}
	}
	return nil
}
