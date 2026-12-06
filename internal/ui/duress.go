package ui

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"passwordmanager/internal/application"
	"passwordmanager/internal/domain"
	"passwordmanager/internal/generator"
	"passwordmanager/internal/passwordstrength"
)

var (
	// ErrDuressPasswordConfirmation means the two duress-password entries
	// differed.
	ErrDuressPasswordConfirmation = errors.New(
		"duress password confirmation does not match",
	)
	// ErrDuressPasswordTooShort keeps the same 12-character floor as the
	// master password.
	ErrDuressPasswordTooShort = errors.New(
		"duress password must be at least 12 characters",
	)
	// ErrDuressPasswordTooGuessable keeps the same guessability floor as the
	// master password, so every password that opens a vault meets one rule.
	ErrDuressPasswordTooGuessable = errors.New(
		"duress password is too easy to guess",
	)
)

type duressTemplate struct {
	title        string
	usernameKind string
	url          string
	notes        string
	tags         []string
	passwordLen  int
}

var duressTemplates = []duressTemplate{
	{"Google", "email", "https://accounts.google.com", "Recovery codes printed and stored at home.", []string{"personal", "email"}, 20},
	{"Microsoft", "outlook", "https://account.microsoft.com", "", []string{"personal"}, 18},
	{"Amazon", "email", "https://www.amazon.com", "Default delivery address saved.", []string{"shopping"}, 18},
	{"Netflix", "email", "https://www.netflix.com", "Family plan", []string{"streaming"}, 0},
	{"Spotify", "handle", "https://www.spotify.com", "", []string{"streaming"}, 16},
	{"GitHub", "handle", "https://github.com", "Two-factor authentication enabled.", []string{"work", "development"}, 22},
	{"Dropbox", "email", "https://www.dropbox.com", "", []string{"files"}, 18},
	{"Reddit", "handle", "https://www.reddit.com", "", []string{"social"}, 16},
	{"Steam", "steam", "https://store.steampowered.com", "Main gaming account", []string{"games"}, 18},
	{"Home Wi-Fi", "wifi", "", "Router in the living room.", []string{"home"}, 0},
}

// ConfigureDuressPassword validates the two secret fields, generates one
// coherent set of believable credentials, and asks the application service to
// seal them into a separate vault transaction.
func (controller *Controller) ConfigureDuressPassword(
	masterPassword, confirmation string,
) error {
	if masterPassword != confirmation {
		return ErrDuressPasswordConfirmation
	}
	if utf8.RuneCountInString(masterPassword) < MinMasterPasswordRunes {
		return ErrDuressPasswordTooShort
	}
	if passwordstrength.Assess(masterPassword).Verdict == passwordstrength.Refused {
		return ErrDuressPasswordTooGuessable
	}

	credentials, err := controller.duressCredentialSeed()
	if err != nil {
		return err
	}
	defer clearCredentialValues(credentials)

	password := []byte(masterPassword)
	defer wipe(password)
	return controller.service.ConfigureDuressVault(password, credentials)
}

func (controller *Controller) duressCredentialSeed() (
	[]domain.Credential,
	error,
) {
	token, err := controller.generator.Generate(generator.PasswordOptions{
		Length:    3,
		Digits:    true,
		Lowercase: false,
		Uppercase: false,
		Symbols:   false,
	})
	if err != nil {
		return nil, err
	}
	if token == "" {
		return nil, application.ErrInvalidDuressSeed
	}

	firstNames := []string{
		"alex", "jamie", "morgan", "taylor",
		"casey", "jordan", "riley", "sam",
	}
	lastNames := []string{
		"miller", "parker", "reed", "carter",
		"bennett", "hayes", "brooks", "foster",
	}
	tokenBytes := []byte(token)
	first := firstNames[int(tokenBytes[0])%len(firstNames)]
	last := lastNames[int(tokenBytes[len(tokenBytes)-1])%len(lastNames)]
	handle := first + "_" + last + token
	email := fmt.Sprintf("%s.%s%s@gmail.com", first, last, token)
	outlook := fmt.Sprintf("%s.%s%s@outlook.com", first, last, token)

	credentials := make([]domain.Credential, 0, len(duressTemplates))
	for _, template := range duressTemplates {
		password := ""
		if template.passwordLen == 0 {
			switch template.usernameKind {
			case "wifi":
				password = "CedarHome!" + token
			default:
				password = "Maple!24" + token
			}
		} else {
			password, err = controller.generator.Generate(
				generator.PasswordOptions{
					Length:           template.passwordLen,
					Lowercase:        true,
					Uppercase:        true,
					Digits:           true,
					Symbols:          true,
					ExcludeAmbiguous: true,
					RequireEachClass: true,
				},
			)
			if err != nil {
				clearCredentialValues(credentials)
				return nil, err
			}
		}

		username := email
		switch template.usernameKind {
		case "outlook":
			username = outlook
		case "handle":
			username = handle
		case "steam":
			username = strings.ReplaceAll(handle, "_", "")
		case "wifi":
			username = "Home_5G"
		}
		credentials = append(credentials, domain.Credential{
			Title:    template.title,
			Username: username,
			Password: password,
			URL:      template.url,
			Notes:    template.notes,
			Tags:     append([]string(nil), template.tags...),
		})

		// Do not keep an extra reference to a generated password longer than
		// the seed construction needs it.
		password = ""
	}
	return credentials, nil
}

func clearCredentialValues(credentials []domain.Credential) {
	for index := range credentials {
		credentials[index].Title = ""
		credentials[index].Username = ""
		credentials[index].Password = ""
		credentials[index].URL = ""
		credentials[index].Notes = ""
		for tagIndex := range credentials[index].Tags {
			credentials[index].Tags[tagIndex] = ""
		}
		credentials[index].Tags = nil
	}
}
