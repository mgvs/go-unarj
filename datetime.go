package gounarj

import "time"

// dosDateTime unpacks a packed DOS date/time (as in the ARJ header) into a
// time.Time (the archive's local time — as in DOS, without a timezone).
// A zero value yields the zero time.Time.
func dosDateTime(v uint32) time.Time {
	if v == 0 {
		return time.Time{}
	}
	year := int((v>>25)&0x7F) + 1980
	month := int((v >> 21) & 0xF)
	day := int((v >> 16) & 0x1F)
	hour := int((v >> 11) & 0x1F)
	minute := int((v >> 5) & 0x3F)
	second := int(v&0x1F) * 2
	if month < 1 || month > 12 || day < 1 || day > 31 {
		return time.Time{}
	}
	return time.Date(year, time.Month(month), day, hour, minute, second, 0, time.Local)
}
