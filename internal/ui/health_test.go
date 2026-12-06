package ui

import (
	"fmt"
	"testing"
	"time"

	"passwordmanager/internal/domain"
)

// strongPassword returns a distinct password that no check should flag.
func strongPassword(index int) string {
	return fmt.Sprintf("Un1que!Passw0rd#%02dxyz", index)
}

// TestEstimateStrengthMatchesTheDesignsOwnLabels pins the entropy thresholds to
// the examples the design file draws.
//
// The design prints "Strong" beside a twelve-character password and "Very
// Strong" beside its sixteen-character generated one. Those two labels are the
// only calibration the design gives, so they are the calibration the classifier
// is held to: a threshold change that relabels either of them is a change to
// the design, not a refactor.
func TestEstimateStrengthMatchesTheDesignsOwnLabels(t *testing.T) {
	tests := []struct {
		name     string
		password string
		want     string
		level    int
	}{
		{
			name:     "design's generated password",
			password: "qT8#mK2$vLp9!xR4",
			want:     "Very Strong",
			level:    4,
		},
		{
			name:     "design's twelve-character record",
			password: "Ab3$xY7!mNp2",
			want:     "Strong",
			level:    3,
		},
		{
			name:     "short and single class",
			password: "abc123",
			want:     "Weak",
			level:    1,
		},
		{
			name:     "absent",
			password: "",
			want:     "No password",
			level:    0,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			strength := EstimateStrength(test.password)
			if strength.Label != test.want {
				t.Errorf(
					"label = %q (%.0f bits), want %q",
					strength.Label, strength.Bits, test.want,
				)
			}
			if strength.Level != test.level {
				t.Errorf(
					"level = %d, want %d", strength.Level, test.level,
				)
			}
		})
	}
}

// TestRepeatsEarnHalfCredit covers the reason the estimate is not just length
// times alphabet size: a long password made of one character is not strong, and
// a meter that says it is teaches the user the wrong lesson.
func TestRepeatsEarnHalfCredit(t *testing.T) {
	repeated := EstimateStrength("aaaaaaaaaaaaaaaaaaaa")
	varied := EstimateStrength("kdmqvzrtbwxsfgnhjpcl")
	if repeated.Bits >= varied.Bits {
		t.Fatalf(
			"twenty repeats scored %.0f bits against %.0f for twenty "+
				"distinct characters of the same alphabet",
			repeated.Bits, varied.Bits,
		)
	}
}

// TestScoreReproducesTheDesignsVault is the calibration test for the score
// weights.
//
// The design's security screen shows a specific vault — 24 items, 2 weak, 3
// reused, 0 compromised, 4 old — scoring 82 out of 100. The weights in health.go
// were chosen to produce exactly that, so reconstructing the same vault here is
// what stops someone retuning them by feel and quietly disagreeing with the
// artwork.
func TestScoreReproducesTheDesignsVault(t *testing.T) {
	now := time.Now()
	recent := now.Add(-30 * 24 * time.Hour)
	old := now.Add(-400 * 24 * time.Hour)
	shared := "Sh4red!Passw0rd#acme"

	credentials := make([]domain.Credential, 0, 24)
	add := func(id, password string, updated time.Time) {
		credentials = append(credentials, domain.Credential{
			ID:        id,
			Title:     id,
			Password:  password,
			UpdatedAt: updated,
		})
	}

	// Two weak passwords, each unique so they count only as weak.
	add("weak-1", "abc123", recent)
	add("weak-2", "letmein", recent)
	// Three records sharing one strong password.
	for index := range 3 {
		add(fmt.Sprintf("reused-%d", index), shared, recent)
	}
	// Four strong, unique, but untouched for over a year.
	for index := range 4 {
		add(fmt.Sprintf("old-%d", index), strongPassword(index), old)
	}
	// Fifteen with nothing wrong.
	for index := range 15 {
		add(
			fmt.Sprintf("healthy-%d", index),
			strongPassword(100+index),
			recent,
		)
	}

	health := ComputeVaultHealthAt(credentials, now)
	if health.Total != 24 {
		t.Fatalf("total = %d, want 24", health.Total)
	}
	if health.Weak != 2 {
		t.Errorf("weak = %d, want 2", health.Weak)
	}
	if health.Reused != 3 {
		t.Errorf("reused = %d, want 3", health.Reused)
	}
	if health.Aging != 4 {
		t.Errorf("aging = %d, want 4", health.Aging)
	}
	if health.Score != 82 {
		t.Errorf(
			"score = %d, want 82 — the value the design draws for this vault",
			health.Score,
		)
	}
	if headline, _ := scoreVerdict(health); headline != "Excellent protection" {
		t.Errorf(
			"verdict = %q, want the design's %q",
			headline, "Excellent protection",
		)
	}
}

// TestAgingIgnoresRecordsWithoutATimestamp guards the obvious way to get this
// wrong: a zero time is not 1970, it is "unknown", and treating it as a date
// would report a fresh vault as entirely out of date.
func TestAgingIgnoresRecordsWithoutATimestamp(t *testing.T) {
	now := time.Now()
	health := ComputeVaultHealthAt([]domain.Credential{
		{ID: "no-timestamp", Password: strongPassword(1)},
		{
			ID:        "recent",
			Password:  strongPassword(2),
			UpdatedAt: now.Add(-24 * time.Hour),
		},
	}, now)
	if health.Aging != 0 {
		t.Fatalf("aging = %d, want 0", health.Aging)
	}
}

// TestReuseCountsEveryRecordSharingAPassword records that reuse is a property
// of all the records involved, not of the duplicates after the first: telling
// the user two of three are reused would leave them thinking one copy is safe.
func TestReuseCountsEveryRecordSharingAPassword(t *testing.T) {
	now := time.Now()
	shared := "Sh4red!Passw0rd#acme"
	credentials := []domain.Credential{
		{ID: "one", Password: shared, UpdatedAt: now},
		{ID: "two", Password: shared, UpdatedAt: now},
		{ID: "three", Password: shared, UpdatedAt: now},
		{ID: "alone", Password: strongPassword(9), UpdatedAt: now},
	}
	health := ComputeVaultHealthAt(credentials, now)
	if health.Reused != 3 {
		t.Fatalf("reused = %d, want 3", health.Reused)
	}

	reused := reusedCredentialIDs(credentials)
	for _, id := range []string{"one", "two", "three"} {
		if !reused[id] {
			t.Errorf("%q was not marked as reused", id)
		}
	}
	if reused["alone"] {
		t.Error("a uniquely-passworded record was marked as reused")
	}
}

// TestEmptyPasswordsAreNotReuse stops the absent password from becoming the
// most-shared value in the vault.
func TestEmptyPasswordsAreNotReuse(t *testing.T) {
	now := time.Now()
	credentials := []domain.Credential{
		{ID: "one", UpdatedAt: now},
		{ID: "two", UpdatedAt: now},
	}
	if health := ComputeVaultHealthAt(credentials, now); health.Reused != 0 {
		t.Fatalf("reused = %d, want 0", health.Reused)
	}
	if reused := reusedCredentialIDs(credentials); len(reused) != 0 {
		t.Fatalf("reused ids = %v, want none", reused)
	}
}

// TestEmptyVaultScoresWithoutDividingByZero covers the first-run state.
func TestEmptyVaultScoresWithoutDividingByZero(t *testing.T) {
	health := ComputeVaultHealthAt(nil, time.Now())
	if health.Score != 100 {
		t.Fatalf("score = %d, want 100", health.Score)
	}
	headline, _ := scoreVerdict(health)
	if headline != "Nothing to protect yet" {
		t.Fatalf("verdict = %q", headline)
	}
}

// TestCountTagsOrdersByUse checks the rail's ordering: the categories a vault
// actually leans on come first.
func TestCountTagsOrdersByUse(t *testing.T) {
	categories := countTags([]domain.Credential{
		{Tags: []string{"Work", "Dev Tools"}},
		{Tags: []string{"Work"}},
		{Tags: []string{"Work", "Finance"}},
		{Tags: []string{"Dev Tools"}},
		{Tags: []string{" "}},
	})
	want := []tagCount{
		{label: "Work", count: 3},
		{label: "Dev Tools", count: 2},
		{label: "Finance", count: 1},
	}
	if len(categories) != len(want) {
		t.Fatalf("categories = %v, want %v", categories, want)
	}
	for index := range want {
		if categories[index] != want[index] {
			t.Errorf(
				"category %d = %v, want %v",
				index, categories[index], want[index],
			)
		}
	}
}

// TestFilterByTagIsCaseInsensitive keeps the rail working when the same
// category was typed with different capitalisation in two records.
func TestFilterByTagIsCaseInsensitive(t *testing.T) {
	credentials := []domain.Credential{
		{ID: "one", Tags: []string{"Work"}},
		{ID: "two", Tags: []string{"work"}},
		{ID: "three", Tags: []string{"Personal"}},
	}
	if got := len(filterByTag(credentials, "Work")); got != 2 {
		t.Fatalf("matched %d records, want 2", got)
	}
	if got := len(filterByTag(credentials, "")); got != 3 {
		t.Fatalf("unfiltered list has %d records, want 3", got)
	}
}

// TestInitialsSkipSeparators covers the design's own sample titles, which
// contain an em dash between the product and the workspace.
func TestInitialsSkipSeparators(t *testing.T) {
	tests := map[string]string{
		"GitHub":          "G",
		"Chase Bank":      "CB",
		"Slack — Acme Co": "SA",
		"":                "?",
	}
	for title, want := range tests {
		if got := initials(title); got != want {
			t.Errorf("initials(%q) = %q, want %q", title, got, want)
		}
	}
}

// TestAvatarColourIsStablePerTitle matters because the tile colour is how a
// user finds a record in the list at a glance; a colour that changed between
// refreshes would be worse than no colour.
func TestAvatarColourIsStablePerTitle(t *testing.T) {
	if avatarColor("GitHub") != avatarColor("github") {
		t.Error("avatar colour changed with capitalisation")
	}
	if avatarColor("GitHub") == avatarColor("Google") {
		t.Error("two different titles produced the same avatar colour")
	}
}
