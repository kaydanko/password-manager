package ui

import (
	"fmt"
	"strconv"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"passwordmanager/internal/generator"
)

// Frame 04 of the redesign: the password generator.
//
// The design replaces the old numeric field with a slider, which means the
// length now has bounds where before it had none. They are set to the range a
// login form will actually accept: below eight characters nothing generated is
// worth offering, and above 128 the constraint is the website's, not the
// generator's. The underlying generator still accepts anything up to 4096.
const (
	generatorMinLength     = 8
	generatorMaxLength     = 128
	generatorDefaultLength = 20
)

func (application *Application) showGenerator(
	apply func(string),
) {
	palette := application.palette

	// current holds the generated secret outside any widget, so the dialog can
	// display it unmasked — which is the whole point of a generator — while
	// still having one place to wipe when the overlay is released.
	current := ""

	// The generated password re-flows onto as many lines as the card is wide
	// enough for. At the top of the length range it is 128 characters, which no
	// single line of this dialog can hold: drawn as one, it ran off the side of
	// the modal and the user could not read the very thing they had asked for.
	display := wrapText(
		"",
		sizeNameLeadText,
		theme.ColorNameForeground,
		fyne.TextStyle{Monospace: true},
	)

	// meterHost is refreshed whenever the meter is swapped. The meter starts
	// empty, so its stack reports a zero minimum size, and the box above sizes
	// it to nothing; without re-measuring the host, the strength bars are
	// rectangles resized to zero and simply never appear.
	meter := container.NewStack()
	var meterHost *fyne.Container
	// The scroller is refreshed alongside the card, because a password that
	// re-flowed from one line to four changes the card's height, and only the
	// container that measures the card can act on that. Refreshing the card
	// alone left the taller text drawn over the controls beneath it.
	var scroll *container.Scroll
	status := paragraph("Generated locally with crypto/rand.")

	lengthValue := canvas.NewText(
		strconv.Itoa(generatorDefaultLength), palette.Text,
	)
	lengthValue.TextSize = textSizeSmall + 1
	lengthValue.TextStyle = fyne.TextStyle{Monospace: true}

	lengthSlider := widget.NewSlider(
		generatorMinLength, generatorMaxLength,
	)
	lengthSlider.Step = 1
	lengthSlider.SetValue(generatorDefaultLength)

	uppercase := newToggleSwitch(palette, true, nil)
	lowercase := newToggleSwitch(palette, true, nil)
	digits := newToggleSwitch(palette, true, nil)
	symbols := newToggleSwitch(palette, true, nil)
	ambiguous := newToggleSwitch(palette, true, nil)
	require := newToggleSwitch(palette, true, nil)

	options := func() generator.PasswordOptions {
		return generator.PasswordOptions{
			Length:           int(lengthSlider.Value),
			Lowercase:        lowercase.Checked(),
			Uppercase:        uppercase.Checked(),
			Digits:           digits.Checked(),
			Symbols:          symbols.Checked(),
			ExcludeAmbiguous: ambiguous.Checked(),
			RequireEachClass: require.Checked(),
		}
	}

	generate := func() {
		application.touch()
		generated, err := application.controller.GeneratePassword(options())
		if err != nil {
			status.SetText(PresentError(err).Message)
			return
		}
		current = generated
		meter.RemoveAll()
		meter.Add(strengthMeter(
			palette, EstimateStrength(generated), 22,
		))
		refreshFlow(meterHost, display, generated)
		if scroll != nil {
			scroll.Refresh()
		}
		status.SetText(
			fmt.Sprintf("%d-character password ready.", len(generated)),
		)
	}

	lengthSlider.OnChanged = func(value float64) {
		lengthValue.Text = strconv.Itoa(int(value))
		lengthValue.Refresh()
		application.touch()
	}
	lengthSlider.OnChangeEnded = func(float64) { generate() }
	for _, toggle := range []*toggleSwitch{
		uppercase, lowercase, digits, symbols, ambiguous, require,
	} {
		toggle.OnChanged = func(bool) { generate() }
	}

	regenerate := widget.NewButtonWithIcon(
		"",
		theme.NewColoredResource(
			theme.ViewRefreshIcon(), theme.ColorNamePrimary,
		),
		generate,
	)
	copyButton := widget.NewButtonWithIcon(
		"",
		theme.ContentCopyIcon(),
		func() {
			application.copySecret(current, "Generated password copied")
		},
	)

	// The design's display card: the password on the left, its two actions on
	// the right, and the strength meter directly beneath.
	//
	// The password is the border's centre rather than a box of its own, because
	// the centre slot is the one that is handed whatever width is left over —
	// which is the width the text has to wrap against.
	meterHost = container.New(
		layout.NewCustomPaddedVBoxLayout(10),
		container.NewBorder(
			nil, nil, nil,
			container.NewHBox(regenerate, copyButton),
			unpadFlow(display),
		),
		meter,
	)
	displayCard := cardSurface(palette, radiusRow, meterHost)

	lengthRow := container.New(
		layout.NewCustomPaddedLayout(0, 0, 2, 4),
		container.NewBorder(
			nil, nil,
			container.NewCenter(subtleText(palette, "Length")),
			container.NewCenter(lengthValue),
			nil,
		),
	)

	classes := container.New(
		layout.NewCustomPaddedVBoxLayout(0),
		generatorToggleRow(palette, "Uppercase letters", "ABC", uppercase),
		hairlineRule(),
		generatorToggleRow(palette, "Lowercase letters", "abc", lowercase),
		hairlineRule(),
		generatorToggleRow(palette, "Numbers", "123", digits),
		hairlineRule(),
		generatorToggleRow(palette, "Symbols", "#$&!", symbols),
		hairlineRule(),
		generatorToggleRow(
			palette, "Exclude look-alikes", "Il1O0", ambiguous,
		),
		hairlineRule(),
		generatorToggleRow(
			palette, "One of each enabled class", "", require,
		),
	)

	content := container.New(
		layout.NewCustomPaddedVBoxLayout(14),
		displayCard,
		container.New(
			layout.NewCustomPaddedVBoxLayout(4),
			lengthRow,
			lengthSlider,
		),
		cardSurface(palette, radiusCard, classes),
	)
	scroll = container.NewVScroll(content)
	if !application.deviceMode.Mobile {
		scroll.SetMinSize(fyne.NewSize(360, 260))
	}

	// The status line sits outside the scroller. It is the only feedback on a
	// rejected combination of options — every class switched off, or a length
	// too short to hold one of each — and feedback that can scroll out of view
	// is feedback the user will not see.
	generatorDialog := dialog.NewCustomWithoutButtons(
		"",
		application.modalBody("Password Generator", container.NewBorder(
			nil,
			container.New(
				layout.NewCustomPaddedLayout(6, 0, 2, 2),
				status,
			),
			nil, nil,
			scroll,
		)),
		application.window,
	)

	closeButton := widget.NewButton("Close", generatorDialog.Hide)
	buttons := []fyne.CanvasObject{closeButton}
	if apply != nil {
		useLabel := "Use This Password"
		if application.deviceMode.Mobile {
			// Dialog actions use equal-width cells, so this concise mobile label
			// keeps both actions inside a 320dp viewport.
			useLabel = "Use"
		}
		useIt := newGradientButton(
			palette, useLabel, nil, nil,
		).tall(heightGeneratorCTA, radiusRow)
		useIt.onTapped = func() {
			if current == "" {
				generate()
			}
			if current == "" {
				return
			}
			apply(current)
			generatorDialog.Hide()
		}
		buttons = append(buttons, useIt)
	}
	generatorDialog.SetButtons(buttons)

	application.showOwnedOverlay(
		generatorDialog,
		fyne.NewSize(560, 620),
		nil,
		nil,
		// The generated password lives in a plain string and a re-flowing text
		// rather than in an entry, so releasing the overlay has to wipe both.
		// This is the extension point showOwnedOverlay documents for exactly
		// this case.
		func() {
			current = ""
			meter.RemoveAll()
			refreshFlow(meterHost, display, "")
		},
	)
	generate()
}

// generatorToggleRow is the design's character-class line: a name, a sample of
// what it contributes, and the switch.
func generatorToggleRow(
	palette Palette,
	label, sample string,
	toggle *toggleSwitch,
) fyne.CanvasObject {
	name := canvas.NewText(label, palette.Text)
	name.TextSize = textSizeBody

	trailing := container.NewHBox()
	if sample != "" {
		example := canvas.NewText(sample, palette.textMuted())
		example.TextSize = textSizeCaption
		example.TextStyle = fyne.TextStyle{Monospace: true}
		trailing.Add(container.NewCenter(example))
	}
	trailing.Add(container.NewCenter(toggle))

	return container.New(
		layout.NewCustomPaddedLayout(9, 9, 0, 0),
		container.NewBorder(
			nil, nil, nil, trailing, centerVertically(name),
		),
	)
}
