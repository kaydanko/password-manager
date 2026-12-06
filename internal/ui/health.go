package ui

import (
	"math"
	"time"
	"unicode"

	"passwordmanager/internal/domain"
)

// Vault health, computed entirely from what is already in memory.
//
// The design's security screen shows four health rows and a score. Three of
// those rows — weak, reused, and old — are answerable from the decrypted vault
// alone, so they are computed here from the real credentials rather than
// displayed as decoration. The fourth, "compromised", is not: knowing whether a
// password appears in a breach corpus means asking someone, and this
// application makes no network connections at all. It is therefore reported as
// unchecked rather than as zero, because a green zero would be a claim the app
// cannot support.

// PasswordStrength is an offline estimate of one password's resistance to
// guessing.
type PasswordStrength struct {
	// Level is 0 (absent) to 4 (very strong), matching the design's
	// four-segment meter.
	Level int
	// Label is the verdict the design prints beside the meter.
	Label string
	// Bits is the estimated entropy the level was derived from.
	Bits float64
}

// Entropy thresholds, in bits, separating the design's four verdicts.
//
// They are set so that the passwords the design itself illustrates land on the
// labels it prints: a 12-character mixed password reads "Strong", and the
// 16-character generated one reads "Very Strong".
const (
	bitsWeak   = 36
	bitsFair   = 60
	bitsStrong = 90
)

// EstimateStrength classifies a password without leaving the device.
//
// The estimate is a character-space calculation, not a dictionary check: it
// knows that "aaaaaaaaaaaa" is weaker than its length suggests, because repeats
// earn only half credit, but it cannot know that "correcthorse" is a phrase. It
// is therefore an upper bound on strength, which is the safe direction for a
// warning to err in — it never calls a weak password strong for a reason the
// user could have guessed.
func EstimateStrength(password string) PasswordStrength {
	runes := []rune(password)
	if len(runes) == 0 {
		return PasswordStrength{Level: 0, Label: "No password"}
	}

	pool := characterSpace(runes)
	unique := make(map[rune]struct{}, len(runes))
	for _, value := range runes {
		unique[value] = struct{}{}
	}
	// Repeated characters add length without adding much guesswork, so they
	// count half. This is what stops a long single-character password from
	// scoring as well as a long varied one.
	effective := float64(len(unique)) +
		float64(len(runes)-len(unique))*0.5
	bits := effective * math.Log2(float64(pool))

	switch {
	case bits < bitsWeak:
		return PasswordStrength{Level: 1, Label: "Weak", Bits: bits}
	case bits < bitsFair:
		return PasswordStrength{Level: 2, Label: "Fair", Bits: bits}
	case bits < bitsStrong:
		return PasswordStrength{Level: 3, Label: "Strong", Bits: bits}
	default:
		return PasswordStrength{Level: 4, Label: "Very Strong", Bits: bits}
	}
}

// characterSpace returns the size of the alphabet a password appears to be
// drawn from.
func characterSpace(runes []rune) int {
	var lower, upper, digit, symbol, wide bool
	for _, value := range runes {
		switch {
		case value > unicode.MaxASCII:
			wide = true
		case unicode.IsLower(value):
			lower = true
		case unicode.IsUpper(value):
			upper = true
		case unicode.IsDigit(value):
			digit = true
		default:
			symbol = true
		}
	}
	pool := 0
	if lower {
		pool += 26
	}
	if upper {
		pool += 26
	}
	if digit {
		pool += 10
	}
	if symbol {
		// Printable ASCII punctuation, the conventional figure for a password
		// containing "some symbol".
		pool += 33
	}
	if wide {
		// Non-ASCII input is credited conservatively: one Latin-1 supplement's
		// worth rather than the whole of Unicode, which no attacker would
		// search exhaustively anyway.
		pool += 128
	}
	if pool < 2 {
		pool = 2
	}
	return pool
}

// VaultHealth is the aggregate the design's security screen is built from.
type VaultHealth struct {
	Total  int
	Weak   int
	Reused int
	Aging  int
	Score  int
}

// agingAfter is when a password starts counting as old. The design labels the
// row "Old passwords (1yr+)".
const agingAfter = 365 * 24 * time.Hour

// Score weights, as a share of the vault rather than a flat count.
//
// Absolute counts would score a three-item vault with two weak passwords the
// same as a five-hundred-item vault with two, though the first is in far worse
// shape. The weights are calibrated so that the design's own illustrated vault
// — 24 items with 2 weak, 3 reused, and 4 old — scores the 82 the design draws.
const (
	weakWeight   = 0.90
	reusedWeight = 0.50
	agingWeight  = 0.25
)

// ComputeVaultHealth summarises the credentials as of now.
func ComputeVaultHealth(credentials []domain.Credential) VaultHealth {
	return ComputeVaultHealthAt(credentials, time.Now())
}

// ComputeVaultHealthAt summarises the credentials as of the given instant. The
// clock is a parameter so the aging rule is testable without waiting a year.
func ComputeVaultHealthAt(
	credentials []domain.Credential,
	now time.Time,
) VaultHealth {
	health := VaultHealth{Total: len(credentials), Score: 100}
	if len(credentials) == 0 {
		return health
	}

	occurrences := make(map[string]int, len(credentials))
	for index := range credentials {
		if credentials[index].Password == "" {
			continue
		}
		occurrences[credentials[index].Password]++
	}

	for index := range credentials {
		credential := credentials[index]
		if EstimateStrength(credential.Password).Level <= 1 {
			health.Weak++
		}
		if credential.Password != "" &&
			occurrences[credential.Password] > 1 {
			health.Reused++
		}
		// A record with no recorded update time cannot be judged old; treating
		// a zero timestamp as 1970 would flag every such entry.
		if !credential.UpdatedAt.IsZero() &&
			now.Sub(credential.UpdatedAt) > agingAfter {
			health.Aging++
		}
	}

	total := float64(len(credentials))
	penalty := weakWeight*float64(health.Weak)/total +
		reusedWeight*float64(health.Reused)/total +
		agingWeight*float64(health.Aging)/total
	health.Score = int(math.Round(100 * (1 - penalty)))
	if health.Score < 0 {
		health.Score = 0
	}
	return health
}

// scoreVerdict returns the design's headline and supporting line for a score.
// The bands match scoreColor, so the gauge's colour and its wording cannot
// contradict each other.
func scoreVerdict(health VaultHealth) (string, string) {
	switch {
	case health.Total == 0:
		return "Nothing to protect yet",
			"Add your first credential and this score will start tracking " +
				"the strength, reuse, and age of what is in the vault."
	case health.Score >= 80:
		return "Excellent protection",
			"Your vault is well protected. Fix the issues below to reach a " +
				"perfect score."
	case health.Score >= 60:
		return "Good protection",
			"Nothing here is urgent, but a handful of records are pulling " +
				"the score down. The rows below say which."
	case health.Score >= 40:
		return "Needs attention",
			"Enough records are weak, reused, or old that a single breach " +
				"elsewhere would reach this vault. Start with the weak ones."
	default:
		return "At risk",
			"Most of this vault would not survive a credential-stuffing " +
				"attempt. Replace the weak and reused passwords first."
	}
}
