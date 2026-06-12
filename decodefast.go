package gounarj

import "io"

// Constants of method 4 (simplified LZSS).
const (
	strtp = 9
	stopp = 13
	strtl = 0
	stopl = 7
)

// decodePtr decodes the back-reference offset (method 4).
func (d *decoder) decodePtr() int {
	plus := 0
	pwr := 1 << strtp
	width := strtp
	for ; width < stopp; width++ {
		if d.br.getbit() == 0 {
			break
		}
		plus += pwr
		pwr <<= 1
	}
	c := 0
	if width != 0 {
		c = int(d.br.getbitsF(width))
	}
	return c + plus
}

// decodeLen decodes the match length (0 signals a literal, method 4).
func (d *decoder) decodeLen() int {
	plus := 0
	pwr := 1 << strtl
	width := strtl
	for ; width < stopl; width++ {
		if d.br.getbit() == 0 {
			break
		}
		plus += pwr
		pwr <<= 1
	}
	c := 0
	if width != 0 {
		c = int(d.br.getbitsF(width))
	}
	return c + plus
}

// decodeF decompresses method 4 into w.
func (d *decoder) decodeF(w io.Writer, origsize int64) (err error) {
	defer func() {
		if r := recover(); r != nil {
			if e, ok := r.(error); ok {
				err = e
			} else {
				err = errCorrupt
			}
		}
	}()

	d.br.initGetbits()
	d.br.getlen = 0
	d.br.getbuf = 0
	var count int64
	r := 0

	flush := func(n int) error { _, e := w.Write(d.text[:n]); return e }

	for count < origsize {
		c := d.decodeLen()
		if c == 0 {
			d.text[r] = byte(d.br.getbitsF(8))
			count++
			r++
			if r >= ddicsiz {
				r = 0
				if err := flush(ddicsiz); err != nil {
					return err
				}
			}
		} else {
			j := c - 1 + threshold
			count += int64(j)
			pos := d.decodePtr()
			i := r - pos - 1
			if i < 0 {
				i += ddicsiz
			}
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
	if r != 0 {
		if err := flush(r); err != nil {
			return err
		}
	}
	return nil
}
