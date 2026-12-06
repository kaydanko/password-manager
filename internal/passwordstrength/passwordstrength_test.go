package passwordstrength

import (
	"strings"
	"testing"
	"time"
)

func TestAssessRefusesPasswordsAttackersTryFirst(t *testing.T) {
	t.Parallel()
	for _, password := range []string{
		"Password1234",
		"Password1234!",
		"qwertyuiop12",
		"iloveyou2024",
		"abcdefghijkl",
		"p@ssw0rdp@ssw0rd",
		"zaq12wsxcde3",
		"passwordmanager1",
		"replacement password",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	} {
		if got := Assess(password); got.Verdict != Refused {
			t.Errorf("Assess(%q) = %+v, want Refused", password, got)
		}
	}
}

func TestAssessWarnsAboutGuessablePhrases(t *testing.T) {
	t.Parallel()
	if got := Assess("calm alternate password"); got.Verdict != Weak {
		t.Fatalf("Assess(three common words) = %+v, want Weak", got)
	}
}

func TestAssessAcceptsPasswordsWithoutCommonPatterns(t *testing.T) {
	t.Parallel()
	for _, password := range []string{
		"tR7#qL9!vX2$",
		"correct horse battery staple",
		"lantern-quarry-velvet-oboe-91",
		"Щедрик-кінь-сонях-річка",
	} {
		if got := Assess(password); got.Verdict != Strong {
			t.Errorf("Assess(%q) = %+v, want Strong", password, got)
		}
	}
}

func TestAssessEmpty(t *testing.T) {
	t.Parallel()
	if got := Assess(""); got.Verdict != Empty {
		t.Fatalf("Assess(\"\") = %+v, want Empty", got)
	}
}

// TestAssessStaysFastOnLongInput guards the keystroke path: without the cap
// an 800-character paste took about two seconds.
func TestAssessStaysFastOnLongInput(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("tR7#qL9!vX2$kP4@mN8^bV1&cX5*zA3(", 25)
	start := time.Now()
	got := Assess(long)
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("Assess took %v on %d characters", elapsed, len(long))
	}
	if got.Verdict != Strong {
		t.Fatalf("Assess(long random) = %+v, want Strong", got)
	}
}

func TestTruncateRunesKeepsWholeCharacters(t *testing.T) {
	t.Parallel()
	value := strings.Repeat("ї", 40)
	truncated := truncateRunes(value, MaxAssessedRunes)
	if truncated != strings.Repeat("ї", MaxAssessedRunes) {
		t.Fatalf("truncateRunes cut %q", truncated)
	}
	if truncateRunes("short", MaxAssessedRunes) != "short" {
		t.Fatal("truncateRunes changed a short value")
	}
}
