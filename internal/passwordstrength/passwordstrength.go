// Package passwordstrength judges a new master or duress password by how
// guessable it is, not by how many character classes it has.
//
// A vault file that leaves the device can be attacked offline for as long as
// the attacker likes. Argon2id makes each guess expensive, but guessing tools,
// including ones trained on leaked passwords, try the likely passwords first:
// words, names, dates, keyboard runs, l33t spellings and their combinations.
// This package asks zxcvbn (github.com/ccojocar/zxcvbn-go, a Go port of
// Dropbox's estimator) how early such a password would come up.
//
// Its dictionaries are English (common passwords, words, names, surnames) and
// its keyboard graphs are QWERTY, Dvorak and keypads. It does not know
// Ukrainian words, the Ukrainian keyboard layout, place names or personal
// facts, so a password built from those can be rated better than it is:
// "йцукенгшщзхї", one row of that keyboard, scores 4. The verdict is
// therefore a floor check, not a guarantee.
package passwordstrength

import (
	"unicode/utf8"

	zxcvbn "github.com/ccojocar/zxcvbn-go"
)

// MaxAssessedRunes bounds the estimator's work. Its matching grows quickly
// with length (a 64-character random string takes about 150 ms on a laptop,
// 800 characters about two seconds), and the check runs on every keystroke.
// Only the first 32 characters are judged: a password whose first 32 are hard
// to guess stays hard to guess, and one whose first 32 are a common pattern is
// refused even if it goes on.
const MaxAssessedRunes = 32

// Verdict is the policy outcome of an assessment.
type Verdict int

const (
	// Empty means there is nothing to judge yet.
	Empty Verdict = iota
	// Refused means the password is among the first an attacker would try
	// (zxcvbn score 0 or 1). A new master or duress password must not be one.
	Refused
	// Weak means the password is allowed but would fall to a determined
	// offline attack sooner than it should (zxcvbn score 2 or 3).
	Weak
	// Strong means zxcvbn found no common pattern that makes it guessable
	// (score 4).
	Strong
)

// Assessment is a verdict with the estimator's score for tests and logs. It
// never holds the password.
type Assessment struct {
	Verdict Verdict
	Score   int
}

// contextWords are guesses specific to this app, which an attacker who knows
// what they are attacking would try early.
var contextWords = []string{
	"password", "manager", "passwordmanager", "vault", "master", "duress",
	"syntrope",
}

// Assess judges password. It never fails; an empty password is Empty.
func Assess(password string) Assessment {
	if password == "" {
		return Assessment{Verdict: Empty}
	}
	result := zxcvbn.PasswordStrength(truncateRunes(password, MaxAssessedRunes), contextWords)
	score := result.Score
	switch {
	case score <= 1:
		return Assessment{Verdict: Refused, Score: score}
	case score <= 3:
		return Assessment{Verdict: Weak, Score: score}
	default:
		return Assessment{Verdict: Strong, Score: score}
	}
}

func truncateRunes(value string, limit int) string {
	if utf8.RuneCountInString(value) <= limit {
		return value
	}
	count := 0
	for index := range value {
		if count == limit {
			return value[:index]
		}
		count++
	}
	return value
}
