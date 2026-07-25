package generator

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

const (
	testLowercase = "abcdefghijklmnopqrstuvwxyz"
	testUppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	testDigits    = "0123456789"
	testSymbols   = "!@#$%^&*()-_=+[]{}:,.?"

	testLowercaseWithoutAmbiguous = "abcdefghijkmnopqrstuvwxyz"
	testUppercaseWithoutAmbiguous = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	testDigitsWithoutAmbiguous    = "23456789"
	testAmbiguousCharacters       = "Il1O0"
)

func TestGenerate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name             string
		options          PasswordOptions
		expectedClasses  []string
		expectedAlphabet string
	}{
		{
			name: "lowercase only",
			options: PasswordOptions{
				Length:           32,
				Lowercase:        true,
				RequireEachClass: true,
			},
			expectedClasses:  []string{testLowercase},
			expectedAlphabet: testLowercase,
		},
		{
			name: "uppercase only",
			options: PasswordOptions{
				Length:           32,
				Uppercase:        true,
				RequireEachClass: true,
			},
			expectedClasses:  []string{testUppercase},
			expectedAlphabet: testUppercase,
		},
		{
			name: "digits only",
			options: PasswordOptions{
				Length:           32,
				Digits:           true,
				RequireEachClass: true,
			},
			expectedClasses:  []string{testDigits},
			expectedAlphabet: testDigits,
		},
		{
			name: "all classes",
			options: PasswordOptions{
				Length:           64,
				Lowercase:        true,
				Uppercase:        true,
				Digits:           true,
				Symbols:          true,
				RequireEachClass: true,
			},
			expectedClasses: []string{
				testLowercase,
				testUppercase,
				testDigits,
				testSymbols,
			},
			expectedAlphabet: testLowercase + testUppercase + testDigits + testSymbols,
		},
		{
			name: "all classes without ambiguous characters",
			options: PasswordOptions{
				Length:           64,
				Lowercase:        true,
				Uppercase:        true,
				Digits:           true,
				Symbols:          true,
				ExcludeAmbiguous: true,
				RequireEachClass: true,
			},
			expectedClasses: []string{
				testLowercaseWithoutAmbiguous,
				testUppercaseWithoutAmbiguous,
				testDigitsWithoutAmbiguous,
				testSymbols,
			},
			expectedAlphabet: testLowercaseWithoutAmbiguous +
				testUppercaseWithoutAmbiguous +
				testDigitsWithoutAmbiguous +
				testSymbols,
		},
		{
			name: "single character without per-class requirement",
			options: PasswordOptions{
				Length:    1,
				Lowercase: true,
				Uppercase: true,
				Digits:    true,
				Symbols:   true,
			},
			expectedClasses: []string{
				testLowercase,
				testUppercase,
				testDigits,
				testSymbols,
			},
			expectedAlphabet: testLowercase + testUppercase + testDigits + testSymbols,
		},
		{
			name: "symbols only",
			options: PasswordOptions{
				Length:           24,
				Symbols:          true,
				RequireEachClass: true,
			},
			expectedClasses:  []string{testSymbols},
			expectedAlphabet: testSymbols,
		},
		{
			name: "minimum length for four required classes",
			options: PasswordOptions{
				Length:           4,
				Lowercase:        true,
				Uppercase:        true,
				Digits:           true,
				Symbols:          true,
				RequireEachClass: true,
			},
			expectedClasses: []string{
				testLowercase,
				testUppercase,
				testDigits,
				testSymbols,
			},
			expectedAlphabet: testLowercase + testUppercase + testDigits + testSymbols,
		},
		{
			name: "maximum supported length",
			options: PasswordOptions{
				Length:    MaxPasswordLength,
				Lowercase: true,
			},
			expectedClasses:  []string{testLowercase},
			expectedAlphabet: testLowercase,
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			password, err := NewGenerator().Generate(test.options)
			if err != nil {
				t.Fatalf("Generate() error = %v", err)
			}
			if len(password) != test.options.Length {
				t.Fatalf("Generate() length = %d, want %d", len(password), test.options.Length)
			}

			for _, character := range password {
				if !strings.ContainsRune(test.expectedAlphabet, character) {
					t.Errorf("Generate() returned character %q outside enabled classes", character)
				}
			}
			if test.options.RequireEachClass {
				for _, class := range test.expectedClasses {
					if !strings.ContainsAny(password, class) {
						t.Errorf("Generate() does not contain a character from %q", class)
					}
				}
			}
			if test.options.ExcludeAmbiguous && strings.ContainsAny(password, testAmbiguousCharacters) {
				t.Errorf("Generate() returned an ambiguous character")
			}
		})
	}
}

func TestGeneratorZeroValue(t *testing.T) {
	t.Parallel()

	var generator Generator
	password, err := generator.Generate(PasswordOptions{
		Length:    32,
		Lowercase: true,
	})
	if err != nil {
		t.Fatalf("zero-value Generator.Generate() error = %v", err)
	}
	if len(password) != 32 {
		t.Fatalf("zero-value Generator.Generate() length = %d, want 32", len(password))
	}
	for _, character := range password {
		if !strings.ContainsRune(testLowercase, character) {
			t.Errorf("zero-value Generator.Generate() returned character %q outside lowercase alphabet", character)
		}
	}
}

func TestMaxPasswordLengthValue(t *testing.T) {
	t.Parallel()

	if MaxPasswordLength != 4096 {
		t.Fatalf("MaxPasswordLength = %d, want 4096", MaxPasswordLength)
	}
}

func TestGenerateValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		options PasswordOptions
		wantErr error
	}{
		{
			name:    "zero length",
			options: PasswordOptions{Length: 0, Lowercase: true},
			wantErr: ErrInvalidLength,
		},
		{
			name:    "negative length",
			options: PasswordOptions{Length: -1, Lowercase: true},
			wantErr: ErrInvalidLength,
		},
		{
			name:    "length exceeds limit",
			options: PasswordOptions{Length: MaxPasswordLength + 1, Lowercase: true},
			wantErr: ErrInvalidLength,
		},
		{
			name:    "no character class",
			options: PasswordOptions{Length: 12},
			wantErr: ErrNoCharacterClass,
		},
		{
			name: "too short for required classes",
			options: PasswordOptions{
				Length:           3,
				Lowercase:        true,
				Uppercase:        true,
				Digits:           true,
				Symbols:          true,
				RequireEachClass: true,
			},
			wantErr: ErrInsufficientSpace,
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			password, err := NewGenerator().Generate(test.options)
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("Generate() error = %v, want %v", err, test.wantErr)
			}
			if password != "" {
				t.Fatalf("Generate() password = %q after validation error, want empty", password)
			}
		})
	}
}

func TestGeneratePropagatesRandomSourceError(t *testing.T) {
	t.Parallel()

	wantErr := errors.New("random source failed")
	generator := &Generator{random: errorReader{err: wantErr}}

	password, err := generator.Generate(PasswordOptions{
		Length:    12,
		Lowercase: true,
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("Generate() error = %v, want wrapped %v", err, wantErr)
	}
	if password != "" {
		t.Fatalf("Generate() password = %q after random source error, want empty", password)
	}
}

func TestRandomIndexRejectsIncompleteRange(t *testing.T) {
	t.Parallel()

	// 65535 lies in the incomplete tail for an upper bound of 10 and must be
	// rejected. The following value, 7, is accepted.
	source := bytes.NewReader([]byte{0xff, 0xff, 0x00, 0x07})
	index, err := randomIndex(source, 10)
	if err != nil {
		t.Fatalf("randomIndex() error = %v", err)
	}
	if index != 7 {
		t.Fatalf("randomIndex() = %d, want 7", index)
	}
	if source.Len() != 0 {
		t.Fatalf("randomIndex() left %d unread bytes, want 0", source.Len())
	}
}

type errorReader struct {
	err error
}

func (reader errorReader) Read([]byte) (int, error) {
	return 0, reader.err
}
