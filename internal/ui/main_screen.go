package ui

import (
	"fmt"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"passwordmanager/internal/domain"
)

func (application *Application) showMain() {
	application.clearScreenSecrets()
	application.unlocked = true
	application.status = mutedLabel("Vault unlocked")
	application.search = widget.NewEntry()
	application.search.SetPlaceHolder("Search title, username, URL, or tag")
	application.search.Icon = theme.SearchIcon()
	application.ownScreenSecrets(
		[]*widget.Entry{application.search},
		nil,
	)
	application.search.OnChanged = func(string) {
		application.touch()
		application.refreshCredentials()
	}

	application.list = widget.NewList(
		func() int { return len(application.credentials) },
		func() fyne.CanvasObject {
			label := widget.NewLabel("")
			label.Wrapping = fyne.TextWrapOff
			label.Truncation = fyne.TextTruncateEllipsis
			application.ownScreenSecrets(nil, []*widget.Label{label})
			return label
		},
		func(id widget.ListItemID, object fyne.CanvasObject) {
			if id < 0 || id >= len(application.credentials) {
				return
			}
			credential := application.credentials[id]
			subtitle := credential.Username
			if strings.TrimSpace(subtitle) == "" {
				subtitle = credential.URL
			}
			if strings.TrimSpace(subtitle) == "" {
				subtitle = "No username or URL"
			}
			object.(*widget.Label).SetText(
				credential.Title + "\n" + subtitle,
			)
		},
	)
	application.list.OnSelected = func(id widget.ListItemID) {
		if id < 0 || id >= len(application.credentials) {
			return
		}
		application.touch()
		application.selectedID = application.credentials[id].ID
		application.renderDetail(&application.credentials[id])
	}
	application.detail = container.NewMax(
		application.emptyDetail(
			"Select a credential",
			"Choose an item from the list to see its details.",
			"",
			nil,
		),
	)

	add := widget.NewButtonWithIcon(
		"Add",
		theme.ContentAddIcon(),
		func() {
			application.touch()
			application.showCredentialForm(nil)
		},
	)
	add.Importance = widget.HighImportance
	generate := widget.NewButtonWithIcon(
		"Generator",
		theme.HistoryIcon(),
		func() {
			application.touch()
			application.showGenerator(nil)
		},
	)
	settings := widget.NewButtonWithIcon(
		"Security",
		theme.SettingsIcon(),
		func() {
			application.touch()
			application.showSettings()
		},
	)
	lock := widget.NewButtonWithIcon(
		"Lock",
		theme.LogoutIcon(),
		application.manualLock,
	)

	title := widget.NewLabelWithStyle(
		"EMBER VAULT",
		fyne.TextAlignLeading,
		fyne.TextStyle{Bold: true, Monospace: true},
	)
	title.SizeName = theme.SizeNameSubHeadingText
	header := container.NewBorder(
		nil,
		nil,
		container.NewVBox(
			title,
			mutedLabel("Local encrypted credentials"),
		),
		container.NewHBox(add, generate, settings, lock),
	)

	listPane := container.NewBorder(
		container.NewVBox(
			application.search,
			widget.NewSeparator(),
		),
		nil,
		nil,
		nil,
		application.list,
	)
	split := container.NewHSplit(
		container.NewPadded(listPane),
		container.NewPadded(
			container.NewScroll(application.detail),
		),
	)
	split.SetOffset(0.34)
	statusBar := container.NewBorder(
		nil,
		nil,
		application.status,
		mutedLabel("⌘/Ctrl N add  ·  ⌘/Ctrl F search  ·  ⌘/Ctrl L lock"),
	)
	application.setWindowContent(
		container.NewBorder(
			container.NewPadded(header),
			container.NewPadded(statusBar),
			nil,
			nil,
			split,
		),
	)
	application.refreshCredentials()
}

func (application *Application) refreshCredentials() {
	if !application.unlocked || application.list == nil {
		return
	}
	query := ""
	if application.search != nil {
		query = application.search.Text
	}
	credentials, err := application.controller.Credentials(query)
	if err != nil {
		application.showError(err)
		return
	}
	application.credentials = credentials
	application.list.Refresh()
	for id := range credentials {
		application.list.SetItemHeight(widget.ListItemID(id), 58)
	}

	selectedIndex := -1
	for index := range credentials {
		if credentials[index].ID == application.selectedID {
			selectedIndex = index
			break
		}
	}
	switch {
	case selectedIndex >= 0:
		application.list.Select(widget.ListItemID(selectedIndex))
		application.renderDetail(&application.credentials[selectedIndex])
	case len(credentials) == 0:
		application.selectedID = ""
		application.list.UnselectAll()
		title := "No credentials yet"
		message := "Add your first credential to this encrypted vault."
		actionLabel := "Add credential"
		if strings.TrimSpace(query) != "" {
			title = "No matches"
			message = "Try a different title, username, URL, or tag."
			actionLabel = "Clear search"
		}
		application.replaceDetail(
			application.emptyDetail(
				title,
				message,
				actionLabel,
				func() {
					if strings.TrimSpace(query) != "" {
						application.search.SetText("")
						application.window.Canvas().Focus(
							application.search,
						)
						return
					}
					application.showCredentialForm(nil)
				},
			),
		)
	default:
		application.selectedID = credentials[0].ID
		application.list.Select(0)
		application.renderDetail(&application.credentials[0])
	}
	application.setStatus(
		fmt.Sprintf("%d credential(s) · encrypted locally", len(credentials)),
	)
}

func (application *Application) emptyDetail(
	title, message, actionLabel string,
	action func(),
) fyne.CanvasObject {
	heading := widget.NewLabelWithStyle(
		title,
		fyne.TextAlignCenter,
		fyne.TextStyle{Bold: true},
	)
	heading.SizeName = theme.SizeNameSubHeadingText
	copy := mutedLabel(message)
	copy.Alignment = fyne.TextAlignCenter
	copy.Wrapping = fyne.TextWrapWord
	objects := []fyne.CanvasObject{
		themeIcon(theme.StorageIcon()),
		heading,
		copy,
	}
	if action != nil {
		button := widget.NewButton(actionLabel, func() {
			application.touch()
			action()
		})
		button.Importance = widget.HighImportance
		objects = append(objects, container.NewCenter(button))
	}
	return container.NewCenter(container.NewVBox(objects...))
}

func (application *Application) renderDetail(
	credential *domain.Credential,
) {
	if credential == nil {
		return
	}
	title := widget.NewLabelWithStyle(
		credential.Title,
		fyne.TextAlignLeading,
		fyne.TextStyle{Bold: true},
	)
	title.SizeName = theme.SizeNameHeadingText
	meta := mutedLabel(
		"Updated " + credential.UpdatedAt.Local().Format(
			"2 Jan 2006, 15:04",
		),
	)

	username := selectableValue(credential.Username)
	copyUsername := widget.NewButtonWithIcon(
		"Copy username",
		theme.ContentCopyIcon(),
		func() {
			application.copySecret(
				credential.Username,
				"Username copied",
			)
		},
	)
	password := selectableValue(maskPassword(credential.Password))
	application.ownScreenSecrets(
		nil,
		[]*widget.Label{title, username, password},
	)
	revealed := false
	var reveal *widget.Button
	reveal = widget.NewButtonWithIcon(
		"Reveal",
		theme.VisibilityIcon(),
		func() {
			application.touch()
			revealed = !revealed
			if revealed {
				password.SetText(credential.Password)
				reveal.SetText("Hide")
				reveal.SetIcon(theme.VisibilityOffIcon())
				return
			}
			password.SetText(maskPassword(credential.Password))
			reveal.SetText("Reveal")
			reveal.SetIcon(theme.VisibilityIcon())
		},
	)
	copyPassword := widget.NewButtonWithIcon(
		"Copy password",
		theme.ContentCopyIcon(),
		func() {
			application.copySecret(
				credential.Password,
				"Password copied",
			)
		},
	)

	url := selectableValue(valueOrDash(credential.URL))
	notes := selectableValue(valueOrDash(credential.Notes))
	notes.Wrapping = fyne.TextWrapWord
	tags := selectableValue(valueOrDash(strings.Join(
		credential.Tags,
		", ",
	)))
	application.ownScreenSecrets(
		nil,
		[]*widget.Label{url, notes, tags},
	)

	edit := widget.NewButtonWithIcon(
		"Edit",
		theme.DocumentCreateIcon(),
		func() {
			application.touch()
			copy := *credential
			copy.Tags = append([]string(nil), credential.Tags...)
			application.showCredentialForm(&copy)
		},
	)
	remove := widget.NewButtonWithIcon(
		"Delete",
		theme.DeleteIcon(),
		func() {
			application.touch()
			application.confirmDelete(*credential)
		},
	)
	remove.Importance = widget.DangerImportance

	content := container.NewVBox(
		container.NewBorder(
			nil,
			nil,
			container.NewVBox(title, meta),
			container.NewHBox(edit, remove),
		),
		widget.NewSeparator(),
		detailSection(
			"USERNAME",
			container.NewBorder(
				nil,
				nil,
				nil,
				copyUsername,
				username,
			),
		),
		detailSection(
			"PASSWORD",
			container.NewBorder(
				nil,
				nil,
				nil,
				container.NewHBox(reveal, copyPassword),
				password,
			),
		),
		detailSection("WEBSITE", url),
		detailSection("TAGS", tags),
		detailSection("NOTES", notes),
	)
	application.replaceDetail(
		widget.NewCard("", "", container.NewPadded(content)),
	)
}

func (application *Application) replaceDetail(
	content fyne.CanvasObject,
) {
	if application.detail == nil {
		return
	}
	application.detail.RemoveAll()
	application.detail.Add(content)
	application.detail.Refresh()
}

func (application *Application) copySecret(
	value, status string,
) {
	application.touch()
	if value == "" {
		application.setStatus("Nothing to copy")
		return
	}
	application.clipboard.WriteSecret(
		value,
		application.clipboardTTL(),
	)
	application.setStatus(
		fmt.Sprintf(
			"%s · clears in %s",
			status,
			application.clipboardTTL().Round(time.Second),
		),
	)
}
