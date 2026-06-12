package gounarj

// garbleDecrypt decrypts the legacy ARJ encryption (encryption_version 0/1) in
// place: every byte is XORed with (modifier + password[i % len]), where modifier
// is the password_modifier byte from the entry header and the password repeats
// cyclically. It is applied to the COMPRESSED entry stream before decompression;
// the password position resets to the start for each entry. Arithmetic is modulo
// 256 (byte).
//
// GOST (encryption_version 2/4) is NOT implemented here.
func garbleDecrypt(data []byte, password string, modifier byte) {
	if len(password) == 0 {
		return
	}
	for i := range data {
		data[i] ^= modifier + password[i%len(password)]
	}
}
