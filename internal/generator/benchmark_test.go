package generator

import (
	"testing"
)

// BenchmarkGenerate measures password generation across realistic lengths.
//
// The generator uses rejection sampling to avoid modulo bias, so its cost is
// probabilistic rather than fixed: it draws again whenever a random byte falls
// in the biased tail. These numbers confirm that the unbiased approach stays
// far below any latency a user could perceive, which removes the usual excuse
// for reaching for a cheaper, biased modulo reduction.
func BenchmarkGenerate(b *testing.B) {
	lengths := []int{16, 32, 64, 128}
	options := PasswordOptions{
		Lowercase:        true,
		Uppercase:        true,
		Digits:           true,
		Symbols:          true,
		RequireEachClass: true,
	}
	generator := NewGenerator()

	for _, length := range lengths {
		current := options
		current.Length = length
		b.Run(lengthName(length), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := generator.Generate(current); err != nil {
					b.Fatalf("Generate: %v", err)
				}
			}
		})
	}
}

// BenchmarkGenerateAlphanumeric measures the smaller-alphabet case, where
// rejection sampling discards a different fraction of draws.
func BenchmarkGenerateAlphanumeric(b *testing.B) {
	generator := NewGenerator()
	options := PasswordOptions{
		Length:           32,
		Lowercase:        true,
		Uppercase:        true,
		Digits:           true,
		RequireEachClass: true,
	}

	b.ReportAllocs()
	for b.Loop() {
		if _, err := generator.Generate(options); err != nil {
			b.Fatalf("Generate: %v", err)
		}
	}
}

func lengthName(length int) string {
	switch length {
	case 16:
		return "len16"
	case 32:
		return "len32"
	case 64:
		return "len64"
	default:
		return "len128"
	}
}
