package generator

import "strings"

// The character classes a generated password can draw from.
const (
	// Lowercase is the lowercase ASCII letter class.
	Lowercase = "abcdefghijklmnopqrstuvwxyz"
	// Uppercase is the uppercase ASCII letter class.
	Uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	// Digits is the decimal digit class.
	Digits = "0123456789"
	// Symbols is the punctuation class, chosen to be broadly accepted by
	// password policies that restrict special characters.
	Symbols = "!@#$%^&*()-_=+[]{}:,.?"

	// AmbiguousCharacters contains characters that are commonly confused in
	// many fonts: uppercase I and O, lowercase l, and digits one and zero.
	AmbiguousCharacters = "Il1O0"
)

func withoutAmbiguous(alphabet string) string {
	var filtered strings.Builder
	filtered.Grow(len(alphabet))

	for i := range len(alphabet) {
		if !strings.ContainsRune(AmbiguousCharacters, rune(alphabet[i])) {
			filtered.WriteByte(alphabet[i])
		}
	}

	return filtered.String()
}
