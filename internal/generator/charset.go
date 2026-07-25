package generator

import "strings"

const (
	Lowercase = "abcdefghijklmnopqrstuvwxyz"
	Uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	Digits    = "0123456789"
	Symbols   = "!@#$%^&*()-_=+[]{}:,.?"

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
