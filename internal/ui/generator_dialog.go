package ui

import (
	"fmt"
	"strconv"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"passwordmanager/internal/generator"
)

func (application *Application) showGenerator(
	apply func(string),
) {
	length := widget.NewEntry()
	length.SetText("20")
	lowercase := widget.NewCheck("Lowercase", nil)
	lowercase.SetChecked(true)
	uppercase := widget.NewCheck("Uppercase", nil)
	uppercase.SetChecked(true)
	digits := widget.NewCheck("Digits", nil)
	digits.SetChecked(true)
	symbols := widget.NewCheck("Symbols", nil)
	symbols.SetChecked(true)
	ambiguous := widget.NewCheck(
		"Exclude ambiguous characters (I, l, 1, O, 0)",
		nil,
	)
	ambiguous.SetChecked(true)
	require := widget.NewCheck(
		"Require at least one from every enabled class",
		nil,
	)
	require.SetChecked(true)
	result := widget.NewPasswordEntry()
	result.SetPlaceHolder("Generated password")
	status := mutedLabel("Generated locally with crypto/rand.")
	for _, entry := range []*widget.Entry{length, result} {
		entry.OnChanged = func(string) { application.touch() }
	}
	for _, check := range []*widget.Check{
		lowercase,
		uppercase,
		digits,
		symbols,
		ambiguous,
		require,
	} {
		check.OnChanged = func(bool) { application.touch() }
	}
	generate := func() {
		application.touch()
		value, err := strconv.Atoi(strings.TrimSpace(length.Text))
		if err != nil {
			status.SetText(
				PresentError(generator.ErrInvalidLength).Message,
			)
			return
		}
		generated, err := application.controller.GeneratePassword(
			generator.PasswordOptions{
				Length:           value,
				Lowercase:        lowercase.Checked,
				Uppercase:        uppercase.Checked,
				Digits:           digits.Checked,
				Symbols:          symbols.Checked,
				ExcludeAmbiguous: ambiguous.Checked,
				RequireEachClass: require.Checked,
			},
		)
		if err != nil {
			status.SetText(PresentError(err).Message)
			return
		}
		result.SetText(generated)
		status.SetText(
			fmt.Sprintf("%d-character password ready.", len(generated)),
		)
	}
	generateButton := widget.NewButtonWithIcon(
		"Generate",
		theme.ViewRefreshIcon(),
		generate,
	)
	generateButton.Importance = widget.HighImportance
	copyButton := widget.NewButtonWithIcon(
		"Copy",
		theme.ContentCopyIcon(),
		func() {
			application.copySecret(
				result.Text,
				"Generated password copied",
			)
		},
	)
	content := container.NewVBox(
		fieldLabel("LENGTH (1–4096)"),
		length,
		container.NewGridWithColumns(
			2,
			lowercase,
			uppercase,
			digits,
			symbols,
		),
		ambiguous,
		require,
		widget.NewSeparator(),
		result,
		status,
		container.NewHBox(generateButton, copyButton),
	)
	generatorDialog := dialog.NewCustomWithoutButtons(
		"Password generator",
		container.NewPadded(content),
		application.window,
	)
	closeButton := widget.NewButton("Close", func() {
		result.SetText("")
		generatorDialog.Hide()
	})
	buttons := []fyne.CanvasObject{closeButton}
	if apply != nil {
		applyButton := widget.NewButtonWithIcon(
			"Apply to credential",
			theme.ConfirmIcon(),
			func() {
				if result.Text == "" {
					generate()
				}
				if result.Text == "" {
					return
				}
				apply(result.Text)
				result.SetText("")
				generatorDialog.Hide()
			},
		)
		applyButton.Importance = widget.HighImportance
		buttons = append(buttons, applyButton)
	}
	generatorDialog.SetButtons(buttons)
	application.showOwnedOverlay(
		generatorDialog,
		fyne.NewSize(590, 500),
		[]*widget.Entry{length, result},
		nil,
		nil,
	)
	application.window.Canvas().Focus(length)
}
