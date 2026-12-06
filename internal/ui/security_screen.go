package ui

import (
	"fmt"
	"image/color"
	"path/filepath"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"passwordmanager/internal/domain"
)

// Frame 05 of the redesign: the security dashboard.
//
// Every number on this screen is measured from the open vault. Where the design
// shows something this app cannot know or does not do, the slot says so rather
// than being filled with a plausible value — a security screen that guesses is
// worse than one that admits a gap.
//
// Two substitutions are deliberate:
//
//   - "Require 2FA to Unlock" becomes Touch ID. There is no TOTP in this
//     product; the second factor it really has is the biometric key, and
//     labelling that "2FA" would overstate it.
//   - "Compromised: 0" becomes "Not checked". Answering it means sending
//     password material to a breach corpus, and this application makes no
//     network connections at all.

// healthFilter values, used to route the design's "Review" links back into the
// vault list.
const (
	filterNone   = ""
	filterWeak   = "weak"
	filterReused = "reused"
	filterAging  = "aging"
)

// showSecuritySection swaps the content area over to the dashboard.
func (application *Application) showSecuritySection() {
	if application.contentArea == nil {
		return
	}
	application.section = sectionSecurity

	scroll := container.NewVScroll(application.securityContent())
	application.contentArea.RemoveAll()
	application.contentArea.Add(panelSurface(
		application.palette.surfacePanel(), scroll,
	))
	application.contentArea.Refresh()
	application.rebuildRail()
}

func (application *Application) securityContent() fyne.CanvasObject {
	palette := application.palette
	mobile := application.deviceMode.Mobile

	heading := titleText(palette, "Security & Backup")
	subheading := subtleText(
		palette, "Your vault health and protection settings",
	)
	healthCards := []fyne.CanvasObject{
		application.scoreCard(),
		application.passwordHealthCard(),
	}
	settingsCards := []fyne.CanvasObject{application.unlockCard()}
	if !application.controller.IsDuressSession() {
		// Biometric enrollment belongs to the vault file, not to the session:
		// inside the decoy vault this card would show, and switch, the
		// primary vault's biometric unlock. Like the duress cards, it is left
		// out there instead.
		healthCards = append(healthCards, application.biometricCard())
		settingsCards = append(
			settingsCards,
			application.duressCard(),
			application.duressAcousticAlertCard(),
		)
	}
	settingsCards = append(
		settingsCards,
		application.captureCard(),
		application.backupCard(),
		application.dangerCard(),
	)
	trailingWidth := float32(settingsColumnWidth)
	if mobile {
		// The mobile column always consumes the viewport it is given. Keeping
		// the desktop 400px preference here would be a latent width demand even
		// though folding currently wins first.
		trailingWidth = 0
	}

	// The design's columns are flex:1.6 and flex:1 — a wide reading column and
	// a narrower one of controls. Held to that literally they need about 770px
	// between them, which the content area does not have until the window is
	// well past its minimum size, so below that the pair folds into one column
	// instead of running off the right edge.
	columns := container.New(
		&foldingColumns{
			trailing: trailingWidth,
			gap:      20,
			stacked:  mobile,
		},
		container.New(
			layout.NewCustomPaddedVBoxLayout(18),
			healthCards...,
		),
		container.New(
			layout.NewCustomPaddedVBoxLayout(18),
			settingsCards...,
		),
	)

	top, bottom, left, right := float32(28), float32(32), float32(32), float32(32)
	if mobile {
		top, bottom, left, right = 20, 24, 16, 16
	}

	return container.New(
		layout.NewCustomPaddedLayout(top, bottom, left, right),
		container.NewBorder(
			container.New(
				layout.NewCustomPaddedVBoxLayout(4),
				heading,
				container.New(
					layout.NewCustomPaddedLayout(0, 18, 0, 0),
					subheading,
				),
			),
			nil, nil, nil,
			columns,
		),
	)
}

// settingsColumnWidth is the design's narrower right-hand column, which holds
// controls rather than prose and so does not need to grow with the window.
const settingsColumnWidth = 400

// foldingColumns lays two columns side by side while both of them fit, and
// stacks them when they do not.
//
// Fyne has no layout that gives up on a row. Border, which this replaces, keeps
// the arrangement whatever the width: handed less than the two columns need it
// hands the surplus deficit to the trailing one, which walks off the edge of
// the window carrying the auto-lock, screen-capture and backup controls with
// it. Since the window can be resized to its minimum on any display, "the
// controls are off-screen" is a state the user can reach, and a layout is the
// only thing that can answer for it.
//
// The mode is chosen from the width of the last layout rather than from the
// width MinSize is being asked about, because MinSize is not told one. The
// width it reports, though, is always the folded one — see MinSize. Reporting
// the side-by-side width while side by side was a trap: Fyne turns the content
// minimum into the window's own size limit, so the arrangement that needed 769px
// made 769px the narrowest the window could be, and the fold it was supposed to
// give way to could never be reached.
type foldingColumns struct {
	// trailing is the width the second column takes when the two sit side by
	// side. It carries controls, so it neither grows nor shrinks.
	trailing float32
	// gap separates the columns, in whichever direction they are separated.
	gap float32
	// stacked keeps the narrow mobile presentation in one vertical reading
	// order regardless of landscape width. The desktop layout still decides
	// from its available width exactly as before.
	stacked bool

	width float32
}

var _ fyne.Layout = (*foldingColumns)(nil)

// side reports whether the columns fit beside each other at this width.
func (columns *foldingColumns) side(
	objects []fyne.CanvasObject,
	width float32,
) bool {
	return !columns.stacked &&
		width >= objects[0].MinSize().Width+columns.gap+columns.trailing
}

func (columns *foldingColumns) Layout(
	objects []fyne.CanvasObject,
	size fyne.Size,
) {
	if len(objects) != 2 {
		return
	}
	columns.width = size.Width
	leading, trailing := objects[0], objects[1]

	if columns.side(objects, size.Width) {
		leadingWidth := size.Width - columns.trailing - columns.gap
		leading.Resize(fyne.NewSize(leadingWidth, size.Height))
		leading.Move(fyne.NewPos(0, 0))
		trailing.Resize(fyne.NewSize(columns.trailing, size.Height))
		trailing.Move(fyne.NewPos(leadingWidth+columns.gap, 0))
		return
	}

	leadingHeight := leading.MinSize().Height
	leading.Resize(fyne.NewSize(size.Width, leadingHeight))
	leading.Move(fyne.NewPos(0, 0))
	trailing.Resize(fyne.NewSize(size.Width, trailing.MinSize().Height))
	trailing.Move(fyne.NewPos(0, leadingHeight+columns.gap))
}

func (columns *foldingColumns) MinSize(
	objects []fyne.CanvasObject,
) fyne.Size {
	if len(objects) != 2 {
		return fyne.Size{}
	}
	leading := objects[0].MinSize()
	trailing := objects[1].MinSize()

	// The width is the folded one whichever way the columns are currently laid
	// out: a minimum is what the window can be shrunk to, and folded is the
	// arrangement that has to work there. Sitting side by side is what the extra
	// width buys, not something to demand.
	//
	// The height still follows the live arrangement, because the scroll
	// container above sizes its content from this and a folded height while side
	// by side would hang a page of empty space under the cards.
	width := fyne.Max(leading.Width, trailing.Width)
	if columns.side(objects, columns.width) {
		return fyne.NewSize(width, fyne.Max(leading.Height, trailing.Height))
	}
	return fyne.NewSize(
		width,
		leading.Height+columns.gap+trailing.Height,
	)
}

// scoreCard is the gauge and its verdict.
func (application *Application) scoreCard() fyne.CanvasObject {
	palette := application.palette
	health := application.health
	headline, detail := scoreVerdict(health)

	title := canvas.NewText(headline, palette.Text)
	title.TextSize = 16
	title.TextStyle = fyne.TextStyle{Bold: true}

	body := paragraph(detail)

	detailContent := centerVertically(container.New(
		layout.NewCustomPaddedVBoxLayout(6),
		title,
		body,
	))
	if application.deviceMode.Mobile {
		return cardSurface(palette, radiusCard, container.New(
			layout.NewCustomPaddedVBoxLayout(12),
			container.NewCenter(scoreRing(palette, health.Score, 120)),
			detailContent,
		))
	}

	return cardSurface(palette, radiusCard, container.NewBorder(
		nil, nil,
		container.NewCenter(container.New(
			layout.NewCustomPaddedLayout(0, 0, 0, 22),
			scoreRing(palette, health.Score, 120),
		)),
		nil,
		detailContent,
	))
}

// passwordHealthCard lists the three answerable checks and the one that is not.
func (application *Application) passwordHealthCard() fyne.CanvasObject {
	palette := application.palette
	health := application.health

	rows := container.New(layout.NewCustomPaddedVBoxLayout(0))
	rows.Add(application.healthRow(
		"Weak passwords", health.Weak, dangerColor, filterWeak,
	))
	rows.Add(hairlineRule())
	rows.Add(application.healthRow(
		"Reused passwords", health.Reused, warningColor, filterReused,
	))
	rows.Add(hairlineRule())
	rows.Add(application.healthRow(
		"Old passwords (1yr+)", health.Aging, warningColor, filterAging,
	))
	rows.Add(hairlineRule())
	rows.Add(application.unavailableRow(
		"Compromised elsewhere",
		"Not checked",
		"Answering this means sending password data to a breach service. "+
			"This app makes no network connections, so it cannot and will "+
			"not check.",
	))

	title := canvas.NewText("Password Health", palette.Text)
	title.TextSize = 15
	title.TextStyle = fyne.TextStyle{Bold: true}

	return cardSurface(palette, radiusCard, container.New(
		layout.NewCustomPaddedVBoxLayout(10),
		title,
		rows,
	))
}

// healthRow is one measured check: a count pill, and a link that filters the
// vault list down to exactly the records it counted.
func (application *Application) healthRow(
	label string,
	count int,
	hue color.NRGBA,
	filter string,
) fyne.CanvasObject {
	palette := application.palette

	// Zero is the good outcome for every one of these, so a zero row goes
	// green rather than keeping the warning colour of the problem it counts.
	if count == 0 {
		hue = successColor
	}
	pill := pillLabel(
		fmt.Sprint(count),
		hue,
		softly(hue, 30),
		softly(hue, 76),
		true,
	)

	name := canvas.NewText(label, palette.Text)
	name.TextSize = textSizeBody

	trailing := container.NewHBox(container.NewCenter(pill))
	if count > 0 {
		review := widget.NewButton("Review", func() {
			application.touch()
			application.reviewHealthFilter(filter)
		})
		review.Importance = widget.LowImportance
		trailing.Add(container.NewCenter(review))
	}

	return container.New(
		layout.NewCustomPaddedLayout(9, 9, 0, 0),
		container.NewBorder(
			nil, nil, nil, trailing, centerVertically(name),
		),
	)
}

// unavailableRow states a check the product will not perform, and why.
func (application *Application) unavailableRow(
	label, value, explanation string,
) fyne.CanvasObject {
	palette := application.palette

	name := canvas.NewText(label, palette.Text)
	name.TextSize = textSizeBody

	pill := pillLabel(
		value,
		palette.textMuted(),
		palette.surfaceChip(),
		hairlineStrong(),
		true,
	)

	return container.New(
		layout.NewCustomPaddedLayout(9, 9, 0, 0),
		container.New(
			layout.NewCustomPaddedVBoxLayout(4),
			container.NewBorder(
				nil, nil, nil,
				container.NewCenter(pill),
				centerVertically(name),
			),
			paragraph(explanation),
		),
	)
}

// reviewHealthFilter sends the user back to the list, narrowed to the records
// behind a health count.
func (application *Application) reviewHealthFilter(filter string) {
	application.healthFilter = filter
	application.activeTag = ""
	application.selectedID = ""
	application.showVaultSection()
	application.refreshCredentials()
}

// --- protection cards -------------------------------------------------------

// biometricCard is the design's wide biometric toggle row rather than the 2FA
// the mockup names.
func (application *Application) biometricCard() fyne.CanvasObject {
	if application.controller.BiometricsExplainAvailability() {
		return application.explainedBiometricCard()
	}
	palette := application.palette
	copy := currentBiometricCopy()
	if application.deviceMode.Mobile {
		copy = unsupportedMobileBiometricCopy()
	}

	if !application.controller.BiometricsAvailable() {
		reason := copy.unavailableReason
		if application.controller.BiometricsHardwarePresent() {
			reason = copy.hardwareUnavailableReason
		}
		return cardSurface(palette, radiusCard, container.New(
			layout.NewCustomPaddedVBoxLayout(6),
			boldText(palette, copy.name),
			paragraph(reason),
		))
	}

	detail := paragraph("")
	var toggle *toggleSwitch
	describe := func() {
		if application.controller.BiometricsEnrolled() {
			detail.SetText(biometricStrengthText(
				application.controller.BiometricsTier(),
			))
			return
		}
		detail.SetText(
			"Your master password is never stored. Enabling this saves only " +
				"this vault's encryption key, protected by " + copy.name + ".",
		)
	}
	toggle = newToggleSwitch(
		palette,
		application.controller.BiometricsEnrolled(),
		func(enabled bool) {
			application.touch()
			var err error
			if enabled {
				err = application.controller.EnrollBiometrics()
			} else {
				err = application.controller.DisableBiometrics()
			}
			if err != nil {
				toggle.SetChecked(
					application.controller.BiometricsEnrolled(),
				)
				detail.SetText(PresentError(err).Message)
				return
			}
			describe()
		},
	)
	describe()

	return cardSurface(palette, radiusCard, container.New(
		layout.NewCustomPaddedVBoxLayout(8),
		toggleRow(
			palette,
			"Unlock with "+copy.name,
			"The second factor this vault actually has",
			toggle,
		),
		detail,
	))
}

// unlockCard collects the inactivity rules.
func (application *Application) unlockCard() fyne.CanvasObject {
	palette := application.palette

	autoSelect := widget.NewSelect(autoLockOptions, nil)
	autoSelect.SetSelected(optionForSeconds(
		autoLockValues,
		int(application.autoLockTimeout()/time.Second),
		"5 minutes",
	))
	autoSelect.OnChanged = func(selected string) {
		application.applyAutoLock(autoLockValues[selected])
	}

	focusSelect := widget.NewSelect(focusLockOptions, nil)
	focusSelect.SetSelected(optionForSeconds(
		focusLockValues,
		focusLockCurrentSeconds(application),
		"After 1 minute",
	))
	focusSelect.OnChanged = func(selected string) {
		application.SetFocusLockDelay(focusLockValues[selected])
		application.touch()
		application.setStatus("Focus-loss lock updated")
	}

	clipboardSelect := widget.NewSelect(clipboardOptions, nil)
	clipboardSelect.SetSelected(optionForSeconds(
		clipboardValues,
		int(application.clipboardTTL()/time.Second),
		"30 seconds",
	))
	clipboardSelect.OnChanged = func(selected string) {
		application.preferences.SetInt(
			preferenceClipboardSeconds, clipboardValues[selected],
		)
		application.touch()
		application.setStatus("Clipboard preference updated")
	}

	return cardSurface(palette, radiusCard, container.New(
		layout.NewCustomPaddedVBoxLayout(10),
		boldText(palette, "Unlock"),
		captionText(palette, "Auto-lock after"),
		autoSelect,
		captionText(palette, "Lock when the window loses focus"),
		focusSelect,
		captionText(palette, "Clear copied secrets after"),
		clipboardSelect,
	))
}

// captureCard carries the screen-exclusion toggle.
func (application *Application) captureCard() fyne.CanvasObject {
	palette := application.palette

	if !application.ScreenGuardAvailable() {
		reason := "This platform offers no way to exclude a window from screen " +
			"capture. Lock the vault before sharing your screen."
		if application.deviceMode.Mobile {
			reason = "Screen-capture exclusion is unavailable in this mobile " +
				"build because secure-window integration is not implemented yet. " +
				"Lock the vault before sharing or recording your screen."
		}
		return cardSurface(palette, radiusCard, container.New(
			layout.NewCustomPaddedVBoxLayout(6),
			boldText(palette, "Screen capture"),
			paragraph(reason),
		))
	}

	detail := paragraph("")
	var toggle *toggleSwitch
	describe := func() {
		enabled := application.ScreenGuardEnabled()
		active := application.ScreenGuardActive()
		if enabled && active {
			detail.SetText(
				"The operating system is keeping this window out of " +
					"screenshots, recordings, and screen shares.",
			)
			return
		}
		if !enabled && !active {
			detail.SetText(
				"The window is visible to screen capture. Turn this on unless " +
					"you are deliberately demonstrating the app.",
			)
			return
		}
		if enabled {
			detail.SetText(
				"Screen capture protection is enabled in settings, but it is " +
					"not active for this window yet. The app will retry; lock " +
					"the vault before sharing your screen.",
			)
			return
		}
		detail.SetText(
			"Screen capture protection is saved as off, but this window is " +
				"still excluded. Restart the app if the current window remains " +
				"hidden from capture.",
		)
	}
	toggle = newToggleSwitch(
		palette,
		application.ScreenGuardEnabled(),
		func(enabled bool) {
			application.touch()
			_ = application.SetScreenGuard(enabled)
			toggle.SetChecked(enabled)
			describe()
		},
	)
	describe()

	return cardSurface(palette, radiusCard, container.New(
		layout.NewCustomPaddedVBoxLayout(8),
		toggleRow(
			palette,
			"Hide from screen capture",
			"Excludes this window from shares and recordings",
			toggle,
		),
		detail,
	))
}

// backupCard describes the encrypted backup the vault already keeps.
//
// The design offers "Export Encrypted Backup" and "Import Backup" buttons.
// Neither operation exists in this application, and a redesign is not the place
// to invent them, so the card reports the backup that saving already writes and
// offers the one action that is real: retrying a save that did not land.
func (application *Application) backupCard() fyne.CanvasObject {
	palette := application.palette

	path := widget.NewLabel(filepath.Join(
		application.vaultDirectory, VaultFilename+".backup",
	))
	path.Wrapping = fyne.TextWrapBreak
	path.Selectable = true

	retry := widget.NewButtonWithIcon(
		"Retry pending save",
		theme.DocumentSaveIcon(),
		func() {
			application.touch()
			err := application.controller.Save()
			application.showOperationResult(err, "Pending changes saved")
			if err == nil || PresentError(err).Warning {
				application.refreshCredentials()
			}
		},
	)
	if !application.controller.IsDirty() {
		retry.Disable()
	}

	return cardSurface(palette, radiusCard, container.New(
		layout.NewCustomPaddedVBoxLayout(8),
		boldText(palette, "Backup"),
		paragraph(
			"Every successful save keeps the previous encrypted ciphertext "+
				"beside the vault. It is not a recovery file: it opens with "+
				"the master password that protected that revision.",
		),
		path,
		retry,
	))
}

// dangerCard is the design's Delete Vault panel, wired to the existing reset
// flow so the consequences are still stated before anything is erased.
func (application *Application) dangerCard() fyne.CanvasObject {
	surface := canvas.NewRectangle(softly(dangerColor, 14))
	surface.CornerRadius = radiusCard
	surface.StrokeColor = softly(dangerColor, 64)
	surface.StrokeWidth = 1

	title := canvas.NewText("Delete vault", dangerColor)
	title.TextSize = textSizeBody
	title.TextStyle = fyne.TextStyle{Bold: true}

	erase := widget.NewButton("Erase and start over", func() {
		application.touch()
		application.confirmVaultReset()
	})
	erase.Importance = widget.DangerImportance

	return container.NewStack(
		surface,
		container.New(
			layout.NewCustomPaddedLayout(18, 18, 20, 20),
			container.New(
				layout.NewCustomPaddedVBoxLayout(8),
				title,
				paragraph(
					"Permanently erases the encrypted vault, its backup, and "+
						"every credential in them. This cannot be undone.",
				),
				erase,
			),
		),
	)
}

func boldText(palette Palette, value string) *canvas.Text {
	text := canvas.NewText(value, palette.Text)
	text.TextSize = 15
	text.TextStyle = fyne.TextStyle{Bold: true}
	return text
}

// --- health filtering -------------------------------------------------------

// matchesHealthFilter reports whether a record belongs to the set a health
// count described.
func matchesHealthFilter(
	credential domain.Credential,
	filter string,
	reused map[string]bool,
	now time.Time,
) bool {
	switch filter {
	case filterWeak:
		return EstimateStrength(credential.Password).Level <= 1
	case filterReused:
		return reused[credential.ID]
	case filterAging:
		return !credential.UpdatedAt.IsZero() &&
			now.Sub(credential.UpdatedAt) > agingAfter
	default:
		return true
	}
}

// healthFilterLabel names the active filter for the list heading.
func healthFilterLabel(filter string) string {
	switch filter {
	case filterWeak:
		return "Weak passwords"
	case filterReused:
		return "Reused passwords"
	case filterAging:
		return "Old passwords"
	default:
		return ""
	}
}
