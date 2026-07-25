package cryptography

import (
	"bytes"
	"errors"
	"testing"
)

func minimumTestParameters() Argon2Parameters {
	return Argon2Parameters{
		MemoryKiB:   MinArgon2MemoryKiB,
		Iterations:  MinArgon2Iterations,
		Parallelism: MinArgon2Parallelism,
		SaltLength:  MinArgon2SaltLength,
		KeyLength:   DefaultArgon2KeyLength,
	}
}

func TestArgon2idVersionContract(t *testing.T) {
	t.Parallel()

	if Argon2idVersion != 0x13 {
		t.Fatalf("Argon2idVersion = %#x, want Argon2 v1.3 (0x13)", Argon2idVersion)
	}
}

func TestDefaultArgon2ParametersValidate(t *testing.T) {
	t.Parallel()

	parameters := DefaultArgon2Parameters()
	if err := parameters.Validate(); err != nil {
		t.Fatalf("default parameters should validate: %v", err)
	}
}

func TestArgon2ParametersValidate(t *testing.T) {
	t.Parallel()

	valid := minimumTestParameters()
	tests := []struct {
		name       string
		parameters Argon2Parameters
	}{
		{
			name: "memory below minimum",
			parameters: func() Argon2Parameters {
				value := valid
				value.MemoryKiB = MinArgon2MemoryKiB - 1
				return value
			}(),
		},
		{
			name: "memory above maximum",
			parameters: func() Argon2Parameters {
				value := valid
				value.MemoryKiB = MaxArgon2MemoryKiB + 1
				return value
			}(),
		},
		{
			name: "iterations below minimum",
			parameters: func() Argon2Parameters {
				value := valid
				value.Iterations = MinArgon2Iterations - 1
				return value
			}(),
		},
		{
			name: "iterations above maximum",
			parameters: func() Argon2Parameters {
				value := valid
				value.Iterations = MaxArgon2Iterations + 1
				return value
			}(),
		},
		{
			name: "parallelism below minimum",
			parameters: func() Argon2Parameters {
				value := valid
				value.Parallelism = MinArgon2Parallelism - 1
				return value
			}(),
		},
		{
			name: "parallelism above maximum",
			parameters: func() Argon2Parameters {
				value := valid
				value.Parallelism = MaxArgon2Parallelism + 1
				return value
			}(),
		},
		{
			name: "salt below minimum",
			parameters: func() Argon2Parameters {
				value := valid
				value.SaltLength = MinArgon2SaltLength - 1
				return value
			}(),
		},
		{
			name: "salt above maximum",
			parameters: func() Argon2Parameters {
				value := valid
				value.SaltLength = MaxArgon2SaltLength + 1
				return value
			}(),
		},
		{
			name: "key below minimum",
			parameters: func() Argon2Parameters {
				value := valid
				value.KeyLength = MinArgon2KeyLength - 1
				return value
			}(),
		},
		{
			name: "key above maximum",
			parameters: func() Argon2Parameters {
				value := valid
				value.KeyLength = MaxArgon2KeyLength + 1
				return value
			}(),
		},
		{
			name: "combined work above maximum",
			parameters: Argon2Parameters{
				MemoryKiB:   MaxArgon2MemoryKiB,
				Iterations:  MaxArgon2Iterations,
				Parallelism: MinArgon2Parallelism,
				SaltLength:  MinArgon2SaltLength,
				KeyLength:   MinArgon2KeyLength,
			},
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			err := test.parameters.Validate()
			if !errors.Is(err, ErrInvalidArgon2Parameters) {
				t.Fatalf("Validate() error = %v, want ErrInvalidArgon2Parameters", err)
			}
		})
	}
}

func TestGenerateSaltUsesFreshRandomness(t *testing.T) {
	t.Parallel()

	parameters := minimumTestParameters()
	first, err := GenerateSalt(parameters)
	if err != nil {
		t.Fatalf("GenerateSalt(first): %v", err)
	}
	second, err := GenerateSalt(parameters)
	if err != nil {
		t.Fatalf("GenerateSalt(second): %v", err)
	}

	if len(first) != int(parameters.SaltLength) {
		t.Fatalf("salt length = %d, want %d", len(first), parameters.SaltLength)
	}
	if bytes.Equal(first, second) {
		t.Fatal("two generated salts unexpectedly match")
	}
}

func TestDeriveKeyIsDeterministic(t *testing.T) {
	parameters := minimumTestParameters()
	salt := bytes.Repeat([]byte{0x5a}, int(parameters.SaltLength))

	first, err := DeriveKey([]byte("correct horse battery staple"), salt, parameters)
	if err != nil {
		t.Fatalf("DeriveKey(first): %v", err)
	}
	second, err := DeriveKey([]byte("correct horse battery staple"), salt, parameters)
	if err != nil {
		t.Fatalf("DeriveKey(second): %v", err)
	}

	if len(first) != int(parameters.KeyLength) {
		t.Fatalf("key length = %d, want %d", len(first), parameters.KeyLength)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("same password, salt, and parameters produced different keys")
	}
}

func TestDeriveKeyRejectsWrongSaltLength(t *testing.T) {
	t.Parallel()

	parameters := minimumTestParameters()
	_, err := DeriveKey(
		[]byte("password"),
		make([]byte, parameters.SaltLength-1),
		parameters,
	)
	if !errors.Is(err, ErrInvalidSalt) {
		t.Fatalf("DeriveKey() error = %v, want ErrInvalidSalt", err)
	}
}
