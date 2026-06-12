package gounarj

import "encoding/binary"

// UNIX special-file extended header (ARJT_UXSPECIAL). The ext-header body layout:
//
//	[tag:2 LE = 'U' (0x0055)][raw...]
//
// where raw is a "UXSB block":
//
//	raw[0] = control byte: id = raw[0]>>5, size = raw[0]&0x1F;
//	         if size == 0x1F, the real size is the word raw[1:3] (LE), data from raw[3];
//	         otherwise data from raw[1], length size.
//	data   = the target string (for a symlink/hardlink) or raw device payload.
const (
	uxspecialTag = 0x0055 // 'U'

	uxsbFIFO = 0
	uxsbHLNK = 1 // hard link → target = path
	uxsbLNK  = 2 // symbolic link → target = path
	uxsbBLK  = 3
	uxsbCHR  = 4

	uxsbSizeBits      = 5
	uxsbSizeThreshold = (1 << uxsbSizeBits) - 1 // 0x1F
)

// uxLink is a link parsed out of a UXSPECIAL block.
type uxLink struct {
	target string
	isLink bool // symlink or hardlink (target is a path)
	hard   bool
}

// parseUxspecial scans the ext-headers for a UXSPECIAL ('U') block and parses it.
// Returns ok=false if there is no such block or it is not a link (fifo/device).
func parseUxspecial(ehs [][]byte) (uxLink, bool) {
	for _, b := range ehs {
		if len(b) < 3 || binary.LittleEndian.Uint16(b) != uxspecialTag {
			continue
		}
		raw := b[2:]
		ctrl := raw[0]
		id := int(ctrl >> uxsbSizeBits)
		size := int(ctrl & uxsbSizeThreshold)
		data := raw[1:]
		if size == uxsbSizeThreshold {
			if len(raw) < 3 {
				return uxLink{}, false
			}
			size = int(binary.LittleEndian.Uint16(raw[1:]))
			data = raw[3:]
		}
		if size > len(data) {
			size = len(data)
		}
		switch id {
		case uxsbLNK, uxsbHLNK:
			return uxLink{target: string(data[:size]), isLink: true, hard: id == uxsbHLNK}, true
		default:
			return uxLink{}, false // fifo/char/block — not a link
		}
	}
	return uxLink{}, false
}
