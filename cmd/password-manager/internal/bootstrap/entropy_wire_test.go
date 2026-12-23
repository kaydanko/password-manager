package bootstrap

import (
	"testing"

	"passwordmanager/internal/generator"
)

// The production generator must work the moment it is composed, before the
// background collector has polled anything, and after the collector stops.
func TestEntropyBackedGeneratorWorksWithoutWaitingForSources(t *testing.T) {
	t.Parallel()

	passwordGenerator, collector := newEntropyBackedGenerator()
	if collector == nil {
		t.Fatal("no entropy collector was composed")
	}
	options := generator.PasswordOptions{
		Length:           24,
		Lowercase:        true,
		Uppercase:        true,
		Digits:           true,
		Symbols:          true,
		RequireEachClass: true,
	}

	generate := func(stage string) string {
		password, err := passwordGenerator.Generate(options)
		if err != nil {
			t.Fatalf("Generate() %s error = %v", stage, err)
		}
		if len(password) != options.Length {
			t.Fatalf("Generate() %s length = %d, want %d", stage, len(password), options.Length)
		}
		return password
	}

	before := generate("before Start")
	collector.Start()
	collector.AddInteraction(1, 10, 20)
	during := generate("while collecting")
	collector.Stop()
	after := generate("after Stop")

	if before == during || during == after || before == after {
		t.Fatal("the generator repeated a password")
	}
}
