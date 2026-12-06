package ui

import (
	"fmt"
	"image/color"
	"sort"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"passwordmanager/internal/domain"
)

// The unlocked vault, built to frame 02 of the redesign: a dark rail on the
// left, a list column, and a detail pane that fills the rest.
//
// The design's rail groups records under "Categories" — Logins, Payment Cards,
// Secure Notes and so on. This vault has no category field; it has tags, which
// are the same idea already in the data model and already searchable. The rail
// is therefore driven by the tags actually present in the vault, with counts
// read off the real records, rather than by a category taxonomy invented to
// match a mockup.

// The two destinations the rail can select.
const (
	sectionVault    = "vault"
	sectionSecurity = "security"
)

// Fixed column widths from the design.
const (
	railWidth  = 252
	splitRatio = 0.30 // design: a 340px list column beside a flexible detail
)

// allItemsLabel is the rail's unfiltered entry. Design: "All Items".
const allItemsLabel = "All Items"

// emptyStateColumn is the width the empty detail's explanation is wrapped to.
const emptyStateColumn = 260

func (application *Application) showMain() {
	// Whatever field the previous screen focused (the master password, as a
	// rule) is about to go. Fyne hides a phone's soft keyboard only when focus
	// is released, not when the focused field leaves the window, so without
	// this the keyboard stays over the vault after unlocking with Enter.
	application.window.Canvas().Unfocus()
	application.clearScreenSecrets()
	application.unlocked = true
	application.section = sectionVault
	application.status = mutedLabel("Vault unlocked")

	application.buildSearch()
	application.buildList()
	application.buildDetail()
	if application.deviceMode.Mobile {
		application.showMobileMain()
		application.refreshCredentials()
		return
	}

	application.sidebarArea = container.NewStack()
	application.contentArea = container.NewStack()

	application.shell = container.NewBorder(
		nil,
		application.statusBar(),
		application.railColumn(),
		nil,
		application.contentArea,
	)
	// The unlocked vault covers the window in opaque surfaces, so it is
	// installed without the gradient backdrop underneath; and it is wrapped in
	// the probe that tells the rail how wide the window currently is.
	application.setOpaqueWindowContent(container.New(
		&railProbe{onWidth: application.railWidthObserved},
		application.shell,
	))
	application.rebuildRail()
	application.showVaultSection()
	application.refreshCredentials()
}

// buildSearch creates the rail's search field.
//
// The placeholder names what the field actually filters. There is one vault and
// it is already open, so "Search vault" invited the reading that this picked
// between vaults. What it narrows is the list of items beside it: a record
// matches on the title it is saved under, and on its username, website and tags
// too, which is what the no-matches screen tells the user to try.
func (application *Application) buildSearch() {
	application.search = newShortcutEntry(application.handleShortcut)
	application.search.SetPlaceHolder("Search items")
	application.search.Icon = theme.SearchIcon()
	application.ownScreenSecrets(
		[]*widget.Entry{&application.search.Entry},
		nil,
	)
	application.search.OnChanged = func(query string) {
		application.touch()
		if query != "" && application.section != sectionVault {
			application.activeTag = ""
			application.healthFilter = filterNone
			application.selectedID = ""
			application.showVaultSection()
		}
		application.refreshCredentials()
	}
}

// buildList creates the design's 60px rows: a colour-coded tile, the record
// title, and one line of context under it.
func (application *Application) buildList() {
	palette := application.palette
	application.list = widget.NewList(
		func() int { return len(application.credentials) },
		func() fyne.CanvasObject {
			return application.newListRow(palette)
		},
		func(id widget.ListItemID, object fyne.CanvasObject) {
			if id < 0 || id >= len(application.credentials) {
				return
			}
			row, ok := object.(*vaultListRow)
			if !ok {
				return
			}
			row.set(application.credentials[id])
		},
	)
	application.list.OnSelected = func(id widget.ListItemID) {
		if id < 0 || id >= len(application.credentials) {
			return
		}
		application.touch()
		application.selectedID = application.credentials[id].ID
		application.renderDetail(&application.credentials[id])
		if application.deviceMode.Mobile && !application.mobileSelecting {
			application.showMobileVaultDetail()
		}
	}
}

func (application *Application) buildDetail() {
	if application.detailScroll != nil {
		application.detailScroll.stop()
	}
	application.detail = container.NewStack(
		application.emptyDetail(
			"Select a credential",
			"Choose an item from the list to see its details.",
			"",
			nil,
		),
	)
	application.detailScroll = newSmoothScroll(
		application.detail,
		application.dispatch,
	)
}

// --- list rows --------------------------------------------------------------

// vaultListRow is one row of the list column.
//
// The title and subtitle are canvas text rather than labels so they can carry
// the design's exact sizes and tiers, and they are registered as screen secrets
// on creation so locking the vault still wipes them. That registration is the
// reason this type exists at all: a plain container of canvas objects would
// leave a record title rendered on screen after a lock.
//
// It is a widget rather than a struct embedding its container. Fyne's paint
// walker type-switches on *fyne.Container and fyne.Widget, and a type that
// merely embeds a container is neither — it is walked, matches no case, and
// draws nothing at all.
type vaultListRow struct {
	widget.BaseWidget

	content  *fyne.Container
	tile     *canvas.Rectangle
	initial  *canvas.Text
	title    *widget.RichText
	subtitle *widget.RichText
}

func (row *vaultListRow) CreateRenderer() fyne.WidgetRenderer {
	return widget.NewSimpleRenderer(row.content)
}

func (application *Application) newListRow(palette Palette) *vaultListRow {
	tile := canvas.NewRectangle(palette.surfaceChip())
	tile.CornerRadius = radiusAvatar

	initial := canvas.NewText("", color.NRGBA{R: 255, G: 255, B: 255, A: 255})
	initial.TextSize = 13
	initial.TextStyle = fyne.TextStyle{Bold: true, Monospace: true}
	initial.Alignment = fyne.TextAlignCenter

	// Both lines are cut with an ellipsis rather than wrapped: the design fixes
	// the row at 60px, so a title long enough to need a second line would push
	// the row out of the shape every other row in the column is drawn to.
	title := clipText(
		"",
		theme.SizeNameText,
		theme.ColorNameForeground,
		fyne.TextStyle{Bold: true},
	)
	subtitle := clipText(
		"", sizeNameSmallText, colorNameMuted, fyne.TextStyle{},
	)

	sizer := canvas.NewRectangle(color.Transparent)
	sizer.SetMinSize(fyne.NewSize(38, 38))
	avatar := container.New(
		layout.NewStackLayout(),
		sizer,
		tile,
		container.NewCenter(initial),
	)
	avatarWithInset := container.New(
		layout.NewCustomPaddedLayout(0, 0, 12, 0),
		container.NewCenter(avatar),
	)

	row := &vaultListRow{
		content: container.NewBorder(
			nil,
			nil,
			avatarWithInset,
			nil,
			centerVertically(container.New(
				layout.NewCustomPaddedVBoxLayout(2),
				unpadFlow(title),
				unpadFlow(subtitle),
			)),
		),
		tile:     tile,
		initial:  initial,
		title:    title,
		subtitle: subtitle,
	}
	row.ExtendBaseWidget(row)
	application.ownScreenTexts(initial)
	application.ownScreenFlows(title, subtitle)
	return row
}

// set writes a credential into the row.
//
// Every text is assigned before the single container refresh at the end: the
// row is recycled across scroll positions, so the width each label needs
// changes with the record, and only re-laying out the row picks that up.
func (row *vaultListRow) set(credential domain.Credential) {
	row.tile.FillColor = avatarColor(credential.Title)
	row.tile.Refresh()
	row.initial.Text = initials(credential.Title)
	setFlowText(row.title, credential.Title)
	setFlowText(row.subtitle, listSubtitle(credential))
	row.content.Refresh()
}

func listSubtitle(credential domain.Credential) string {
	if subtitle := strings.TrimSpace(credential.Username); subtitle != "" {
		return subtitle
	}
	if subtitle := strings.TrimSpace(credential.URL); subtitle != "" {
		return subtitle
	}
	return "No username or URL"
}

// --- rail -----------------------------------------------------------------

// rebuildRail redraws the sidebar. The rows carry active state, and active
// state changes when the user switches section or category, so the column is
// rebuilt rather than mutated in place.
func (application *Application) rebuildRail() {
	if application.sidebarArea == nil {
		return
	}
	application.sidebarArea.RemoveAll()
	if application.railCollapsed {
		application.sidebarArea.Add(application.collapsedRail())
	} else {
		application.sidebarArea.Add(application.expandedRail())
	}
	application.sidebarArea.Refresh()
}

// expandedRail is the design's full sidebar.
func (application *Application) expandedRail() fyne.CanvasObject {
	palette := application.palette

	brand := container.NewBorder(
		nil, nil,
		railBrandMark(),
		container.NewCenter(newSidebarIcon(
			palette,
			theme.NavigateBackIcon(),
			false,
			application.ToggleRail,
		)),
		centerVertically(vaultIdentityText(palette)),
	)

	onVault := application.section == sectionVault &&
		application.healthFilter == filterNone
	categories := container.New(layout.NewCustomPaddedVBoxLayout(1))
	categories.Add(newSidebarRow(
		palette,
		allItemsLabel,
		fmt.Sprint(application.totalCount),
		onVault && application.activeTag == "",
		func() { application.selectCategory("") },
	))
	for _, category := range application.tagCounts {
		label := category.label
		categories.Add(newSidebarRow(
			palette,
			label,
			fmt.Sprint(category.count),
			onVault && application.activeTag == label,
			func() { application.selectCategory(label) },
		))
	}

	navigation := container.New(
		layout.NewCustomPaddedVBoxLayout(1),
		newSidebarRow(
			palette, "Preferences", "", false,
			func() {
				application.touch()
				application.showSettings()
			},
		),
		newSidebarRow(
			palette,
			"Security & Backup",
			"",
			application.section == sectionSecurity,
			func() {
				application.touch()
				application.showSecuritySection()
			},
		),
	)

	newItem := newGradientButton(
		palette,
		"New Item",
		theme.ContentAddIcon(),
		func() {
			application.touch()
			application.showCredentialForm(nil)
		},
	)

	top := container.New(
		layout.NewCustomPaddedVBoxLayout(6),
		container.New(
			layout.NewCustomPaddedLayout(0, 8, insetRailBrand, 8),
			brand,
		),
		container.New(
			layout.NewCustomPaddedLayout(0, 6, 4, 4),
			application.search,
		),
		categories,
		container.New(
			layout.NewCustomPaddedLayout(8, 6, 10, 10),
			hairlineRule(),
		),
		container.New(
			layout.NewCustomPaddedLayout(0, 0, 10, 10),
			eyebrowText(palette, "Settings"),
		),
		navigation,
	)

	// The way out, stated rather than only bound to a key. Locking is the one
	// action a password manager should never make anyone hunt for: it is what
	// you reach for when you stand up, and ⌘L is no use to someone who does not
	// already know it exists.
	lock := widget.NewButtonWithIcon(
		"Lock vault",
		theme.LogoutIcon(),
		application.manualLock,
	)
	lock.Importance = widget.LowImportance

	bottom := container.New(
		layout.NewCustomPaddedVBoxLayout(10),
		newItem,
		lock,
	)

	return container.New(
		layout.NewCustomPaddedLayout(16, 14, 10, 10),
		container.NewBorder(top, bottom, nil, nil),
	)
}

// vaultIdentityText keeps the local-only promise beside the mark, where the
// product wordmark used to sit. It is informational rather than interactive,
// so it belongs in the header instead of looking like an account control below
// the Lock vault button.
func vaultIdentityText(palette Palette) fyne.CanvasObject {
	name := canvas.NewText("Local vault", palette.Text)
	name.TextSize = textSizeSmall + 1
	name.TextStyle = fyne.TextStyle{Bold: true}

	return container.New(
		layout.NewCustomPaddedVBoxLayout(1),
		name,
		subtleText(palette, "Offline · this device only"),
	)
}

func hairlineRule() fyne.CanvasObject {
	rule := canvas.NewRectangle(hairline())
	rule.SetMinSize(fyne.NewSize(1, 1))
	return rule
}

func (application *Application) selectCategory(label string) {
	application.touch()
	application.activeTag = label
	// Picking a category is how the user leaves a health review, so the two
	// filters cannot both be live.
	application.healthFilter = filterNone
	application.selectedID = ""
	if application.section != sectionVault {
		application.showVaultSection()
		return
	}
	application.rebuildRail()
	application.refreshCredentials()
}

// --- sections ---------------------------------------------------------------

// showVaultSection installs the list-and-detail pair in the content area.
func (application *Application) showVaultSection() {
	if application.deviceMode.Mobile {
		application.showMobileVaultList()
		return
	}
	if application.contentArea == nil {
		return
	}
	application.section = sectionVault
	palette := application.palette

	application.listHeading = titleText(palette, allItemsLabel)
	application.listHeading.TextSize = textSizeLead
	application.listCount = subtleText(palette, "")
	application.listHeader = container.NewBorder(
		nil, nil, nil,
		container.NewCenter(application.listCount),
		centerVertically(application.listHeading),
	)

	listPane := panelSurface(
		palette.surfacePanel(),
		container.NewBorder(
			container.New(
				layout.NewCustomPaddedLayout(18, 10, 18, 18),
				application.listHeader,
			),
			nil, nil, nil,
			container.New(
				layout.NewCustomPaddedLayout(0, 8, 8, 8),
				application.list,
			),
		),
	)
	detailPane := panelSurface(
		palette.surfacePanel(),
		application.detailScroll,
	)

	split := container.NewHSplit(listPane, detailPane)
	split.SetOffset(splitRatio)

	application.contentArea.RemoveAll()
	application.contentArea.Add(split)
	application.contentArea.Refresh()
	application.rebuildRail()
	application.refreshListHeading()
}

// statusBarShortcutFloor is the width the status message keeps for itself
// before the keyboard hint gives up its place.
const statusBarShortcutFloor = 210

func (application *Application) statusBar() fyne.CanvasObject {
	shortcuts := mutedLabel(
		"⌘/Ctrl N add  ·  ⌘/Ctrl F search  ·  ⌘/Ctrl L lock",
	)
	// Only the status message truncates. Fyne derives a truncating label's
	// minimum width from nothing at all, so a hint set to ellipsize reports a
	// few pixels, is laid out at a few pixels, and renders as a lone "…" — the
	// hint is shown whole or not at all instead.
	application.status.Truncation = fyne.TextTruncateEllipsis

	return container.New(
		layout.NewStackLayout(),
		canvas.NewRectangle(application.palette.surfaceRail()),
		container.New(
			layout.NewCustomPaddedLayout(2, 2, 14, 14),
			container.NewBorder(
				hairlineRule(),
				nil, nil, nil,
				container.New(
					&statusBarRow{floor: statusBarShortcutFloor},
					application.status,
					shortcuts,
				),
			),
		),
	)
}

// statusBarRow puts the vault's status on the left and the keyboard hints on
// the right, and drops the hints entirely when the window is too narrow to
// carry both.
//
// The two labels together asked for 671px, which — because Fyne turns the
// content's minimum size into the window's minimum size — made a strip of
// reference text the widest thing in the application. The status message is the
// half that reports what just happened, so it is the half that stays; the
// shortcuts are a reminder of keys that keep working whether or not they are
// printed.
type statusBarRow struct {
	floor float32
}

var _ fyne.Layout = (*statusBarRow)(nil)

func (row *statusBarRow) Layout(
	objects []fyne.CanvasObject,
	size fyne.Size,
) {
	if len(objects) != 2 {
		return
	}
	status, shortcuts := objects[0], objects[1]
	hint := shortcuts.MinSize().Width

	if size.Width < row.floor+hint {
		shortcuts.Hide()
		status.Resize(size)
		status.Move(fyne.NewPos(0, 0))
		return
	}
	shortcuts.Show()
	status.Resize(fyne.NewSize(size.Width-hint, size.Height))
	status.Move(fyne.NewPos(0, 0))
	shortcuts.Resize(fyne.NewSize(hint, size.Height))
	shortcuts.Move(fyne.NewPos(size.Width-hint, 0))
}

func (row *statusBarRow) MinSize(
	objects []fyne.CanvasObject,
) fyne.Size {
	if len(objects) != 2 {
		return fyne.Size{}
	}
	status := objects[0].MinSize()
	shortcuts := objects[1].MinSize()
	// Only the status is demanded, and only up to the floor: below that the
	// hints are gone and the message truncates rather than widening the window.
	return fyne.NewSize(
		fyne.Min(status.Width, row.floor),
		fyne.Max(status.Height, shortcuts.Height),
	)
}

// --- refresh ----------------------------------------------------------------

// tagCount is one rail category and how many records carry it.
type tagCount struct {
	label string
	count int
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

	// Derive everything the rail and the security screen need from the whole
	// result before narrowing it: a category count that only counted the
	// visible category would always read as the total.
	application.totalCount = len(credentials)
	application.tagCounts = countTags(credentials)
	application.health = ComputeVaultHealth(credentials)
	application.reusedIDs = reusedCredentialIDs(credentials)

	// A category that disappears — its last record retagged or deleted — must
	// not leave the list permanently empty with no way back.
	if application.activeTag != "" &&
		!hasCategory(application.tagCounts, application.activeTag) {
		application.activeTag = ""
	}
	application.credentials = application.applyFilters(credentials)

	application.rebuildRail()
	application.refreshMobileCategories()
	application.list.Refresh()
	for id := range application.credentials {
		application.list.SetItemHeight(id, heightListRow)
	}
	application.refreshListHeading()

	selectedIndex := -1
	for index := range application.credentials {
		if application.credentials[index].ID == application.selectedID {
			selectedIndex = index
			break
		}
	}
	if application.deviceMode.Mobile {
		application.refreshMobileSelection(selectedIndex)
		application.setStatus(
			fmt.Sprintf(
				"%d credential(s) · encrypted on this device only",
				application.totalCount,
			),
		)
		return
	}
	switch {
	case selectedIndex >= 0:
		application.list.Select(selectedIndex)
		application.renderDetail(&application.credentials[selectedIndex])
	case len(application.credentials) == 0:
		application.selectedID = ""
		application.list.UnselectAll()
		application.renderEmptyDetail(query)
	default:
		application.selectedID = application.credentials[0].ID
		application.list.Select(0)
		application.renderDetail(&application.credentials[0])
	}
	application.setStatus(
		fmt.Sprintf(
			"%d credential(s) · encrypted on this device only",
			application.totalCount,
		),
	)
}

func (application *Application) renderEmptyDetail(query string) {
	title := "No credentials yet"
	message := "Add your first credential to this encrypted vault."
	actionLabel := "Add credential"
	switch {
	case strings.TrimSpace(query) != "":
		title = "No matches"
		message = "Try a different title, username, URL, or tag."
		actionLabel = "Clear search"
	case application.healthFilter != filterNone:
		title = "Nothing to review"
		message = "No record in this vault matches " +
			healthFilterLabel(application.healthFilter) + " any more."
		actionLabel = "Show all items"
	case application.activeTag != "":
		title = "Nothing tagged " + application.activeTag
		message = "This category is empty. Pick another, or add a record " +
			"with this tag."
		actionLabel = "Show all items"
	}
	application.replaceDetail(
		application.emptyDetail(
			title,
			message,
			actionLabel,
			func() {
				if strings.TrimSpace(query) != "" {
					application.search.SetText("")
					application.window.Canvas().Focus(application.search)
					return
				}
				if application.activeTag != "" ||
					application.healthFilter != filterNone {
					application.selectCategory("")
					return
				}
				application.showCredentialForm(nil)
			},
		),
	)
}

func (application *Application) refreshListHeading() {
	if application.listHeading == nil || application.listCount == nil {
		return
	}
	heading := allItemsLabel
	switch {
	case application.healthFilter != filterNone:
		heading = healthFilterLabel(application.healthFilter)
	case application.activeTag != "":
		heading = application.activeTag
	}
	refreshText(application.listHeader, application.listHeading, heading)
	refreshText(
		application.listHeader,
		application.listCount,
		fmt.Sprintf("%d item(s)", len(application.credentials)),
	)
}

// countTags collects the tags present in the vault, most-used first, so the
// rail's ordering reflects how the vault is actually organised.
func countTags(credentials []domain.Credential) []tagCount {
	counts := make(map[string]int)
	for index := range credentials {
		for _, tag := range credentials[index].Tags {
			tag = strings.TrimSpace(tag)
			if tag == "" {
				continue
			}
			counts[tag]++
		}
	}
	categories := make([]tagCount, 0, len(counts))
	for label, count := range counts {
		categories = append(categories, tagCount{label: label, count: count})
	}
	sort.SliceStable(categories, func(first, second int) bool {
		if categories[first].count != categories[second].count {
			return categories[first].count > categories[second].count
		}
		return strings.ToLower(categories[first].label) <
			strings.ToLower(categories[second].label)
	})
	return categories
}

func hasCategory(categories []tagCount, label string) bool {
	for _, category := range categories {
		if category.label == label {
			return true
		}
	}
	return false
}

// applyFilters narrows the search result to the rail's category or to the
// health set the user asked to review. The two are alternatives, not layers: a
// category and a health filter together would produce an empty list far more
// often than the user meant, with no visible reason.
func (application *Application) applyFilters(
	credentials []domain.Credential,
) []domain.Credential {
	if application.healthFilter != filterNone {
		now := time.Now()
		filtered := make([]domain.Credential, 0, len(credentials))
		for index := range credentials {
			if matchesHealthFilter(
				credentials[index],
				application.healthFilter,
				application.reusedIDs,
				now,
			) {
				filtered = append(filtered, credentials[index])
			}
		}
		return filtered
	}
	return filterByTag(credentials, application.activeTag)
}

func filterByTag(
	credentials []domain.Credential,
	tag string,
) []domain.Credential {
	if tag == "" {
		return credentials
	}
	filtered := make([]domain.Credential, 0, len(credentials))
	for index := range credentials {
		for _, candidate := range credentials[index].Tags {
			if strings.EqualFold(strings.TrimSpace(candidate), tag) {
				filtered = append(filtered, credentials[index])
				break
			}
		}
	}
	return filtered
}

// reusedCredentialIDs returns the records sharing a password with another
// record, keyed by ID.
//
// Keying by ID rather than by password is the point: the result is retained on
// the Application between refreshes, and a map of passwords would be a second
// copy of the vault's secrets sitting outside everything that wipes them.
func reusedCredentialIDs(credentials []domain.Credential) map[string]bool {
	occurrences := make(map[string]int, len(credentials))
	for index := range credentials {
		if credentials[index].Password == "" {
			continue
		}
		occurrences[credentials[index].Password]++
	}
	reused := make(map[string]bool)
	for index := range credentials {
		password := credentials[index].Password
		if password != "" && occurrences[password] > 1 {
			reused[credentials[index].ID] = true
		}
	}
	return reused
}

// --- detail -----------------------------------------------------------------

func (application *Application) emptyDetail(
	title, message, actionLabel string,
	action func(),
) fyne.CanvasObject {
	palette := application.palette

	heading := canvas.NewText(title, palette.Text)
	heading.TextSize = 17
	heading.TextStyle = fyne.TextStyle{Bold: true}
	heading.Alignment = fyne.TextAlignCenter

	body := paragraph(message)
	body.Alignment = fyne.TextAlignCenter

	// The reading column a wrapped label needs before it can report an honest
	// height. It is deliberately narrower than the design's 320: this is a
	// minimum the detail pane, the split and finally the window all inherit, and
	// an empty vault must not be the thing that decides how small the app can be.
	width := canvas.NewRectangle(color.Transparent)
	width.SetMinSize(fyne.NewSize(emptyStateColumn, 1))

	objects := []fyne.CanvasObject{
		container.NewCenter(brandMark(64)),
		container.NewCenter(heading),
		container.NewStack(width, body),
	}
	if action != nil {
		button := newGradientButton(palette, actionLabel, nil, func() {
			application.touch()
			action()
		})
		objects = append(objects, container.NewCenter(button))
	}
	return container.NewCenter(container.New(
		layout.NewCustomPaddedVBoxLayout(12),
		objects...,
	))
}

func (application *Application) renderDetail(
	credential *domain.Credential,
) {
	if credential == nil {
		return
	}
	if application.deviceMode.Mobile {
		application.clearMobileDetailActions()
	}
	palette := application.palette

	header := application.detailHeader(credential)

	username := application.detailValue(credential.Username, false)
	copyUsername := widget.NewButtonWithIcon(
		"", theme.ContentCopyIcon(),
		func() {
			application.copySecret(credential.Username, "Username copied")
		},
	)

	password := application.detailValue(maskPassword(credential.Password), true)
	// The row is captured so revealing can re-lay it out: a revealed password
	// is wider than its mask, and the field would otherwise clip it.
	var passwordRow *fyne.Container
	revealed := false
	var reveal *widget.Button
	reveal = widget.NewButtonWithIcon(
		"", theme.VisibilityIcon(),
		func() {
			application.touch()
			revealed = !revealed
			if revealed {
				refreshFlow(passwordRow, password, credential.Password)
				application.reflowDetail()
				reveal.SetIcon(theme.VisibilityOffIcon())
				return
			}
			refreshFlow(
				passwordRow, password, maskPassword(credential.Password),
			)
			application.reflowDetail()
			reveal.SetIcon(theme.VisibilityIcon())
		},
	)
	copyPassword := widget.NewButtonWithIcon(
		"", theme.ContentCopyIcon(),
		func() {
			application.copySecret(credential.Password, "Password copied")
		},
	)

	website := application.detailValue(valueOrDash(credential.URL), false)
	copyWebsite := widget.NewButtonWithIcon(
		"", theme.ContentCopyIcon(),
		func() {
			application.copySecret(credential.URL, "Website copied")
		},
	)

	notes := application.detailNotes(credential.Notes)
	strength := EstimateStrength(credential.Password)

	passwordRow = container.NewBorder(
		nil, nil, nil,
		container.NewHBox(
			application.mobileDetailButtonTarget(reveal),
			application.mobileDetailButtonTarget(copyPassword),
		),
		centerVertically(unpadFlow(password)),
	)

	sections := []*fyne.Container{
		labelledField(
			palette, "Website",
			container.NewBorder(
				nil, nil, nil,
				application.mobileDetailButtonTarget(copyWebsite),
				centerVertically(unpadFlow(website)),
			),
		),
		labelledField(
			palette, "Username",
			container.NewBorder(
				nil, nil, nil,
				application.mobileDetailButtonTarget(copyUsername),
				centerVertically(unpadFlow(username)),
			),
		),
		container.NewVBox(
			captionText(palette, "Password"),
			fieldCard(palette, passwordRow),
			container.New(
				layout.NewCustomPaddedLayout(2, 0, 2, 0),
				strengthMeter(palette, strength, strengthBarWidth),
			),
		),
		labelledField(palette, "Notes", notes),
	}

	content := container.New(layout.NewCustomPaddedVBoxLayout(16))
	content.Add(header)
	content.Add(hairlineRule())
	for _, section := range sections {
		content.Add(section)
	}
	if pills := application.tagPills(credential); pills != nil {
		content.Add(pills)
	}
	content.Add(unpadFlow(wrapProse(credentialTimeline(*credential))))
	content.Add(application.recordVerdict(*credential, strength))

	application.replaceDetail(container.New(
		layout.NewCustomPaddedLayout(24, 28, 28, 28),
		content,
	))
	application.publishDetailAnchors(sections)
}

// detailHeader is the design's record header: the tile, the title, the category
// badge, and the record's own actions.
func (application *Application) detailHeader(
	credential *domain.Credential,
) fyne.CanvasObject {
	palette := application.palette

	avatar, initial := avatarTile(credential.Title, 56, 14)
	// The record title wraps between words. Nothing bounds how long a user
	// names a record, and the header sits between a tile and two buttons, so on
	// one line a long name is simply cut off at the edge of the pane.
	title := wrapWords(
		credential.Title,
		theme.SizeNameHeadingText,
		theme.ColorNameForeground,
		fyne.TextStyle{Bold: true},
	)
	application.ownScreenTexts(initial)
	application.ownScreenFlows(title)

	badgeLabel := "Credential"
	if len(credential.Tags) > 0 {
		badgeLabel = credential.Tags[0]
	}
	badge := pillLabel(
		strings.ToUpper(badgeLabel),
		palette.Accent,
		palette.accentWash(30),
		palette.accentWash(76),
		true,
	)

	edit := widget.NewButtonWithIcon(
		"", theme.DocumentCreateIcon(),
		func() {
			application.touch()
			draft := *credential
			draft.Tags = append([]string(nil), credential.Tags...)
			application.showCredentialForm(&draft)
		},
	)
	remove := widget.NewButtonWithIcon(
		"", theme.DeleteIcon(),
		func() {
			application.touch()
			application.confirmDelete(*credential)
		},
	)
	remove.Importance = widget.DangerImportance

	return container.New(
		&headerActions{gap: 10, floor: headerTitleFloor},
		container.NewBorder(
			nil, nil,
			container.NewCenter(avatar),
			nil,
			centerVertically(container.New(
				layout.NewCustomPaddedVBoxLayout(6),
				unpadFlow(title),
				container.NewHBox(badge, layout.NewSpacer()),
			)),
		),
		// The spacer holds the pair against the right edge once the row folds
		// and the slot is the full width of the pane; the vertical centring
		// keeps each button at its own height rather than stretched to the
		// header's.
		container.NewHBox(
			layout.NewSpacer(),
			centerVertically(application.mobileDetailButtonTarget(edit)),
			centerVertically(application.mobileDetailButtonTarget(remove)),
		),
	)
}

// headerTitleFloor is the width the record's title, tile and badge are
// guaranteed before the actions stop sharing their row.
const headerTitleFloor = 190

// headerActions keeps a record's edit and delete buttons on the title's row
// while there is room for both, and drops them onto a row of their own when
// there is not.
//
// This is the layout answer to the buttons disappearing off the right of the
// window. The detail pane scrolls vertically only, so anything wider than the
// pane is not reachable by scrolling — it is simply cut away, and the two
// controls that edit and delete the record were the first things to go, because
// they sit at the far right of the widest row on the screen. Rather than
// shrinking them or hiding them, the row folds: the same two buttons, still
// full size, one line lower.
type headerActions struct {
	// gap separates the title from the actions, in whichever direction they
	// end up separated.
	gap float32
	// floor is the width the title block keeps before the row folds.
	floor float32
}

var _ fyne.Layout = (*headerActions)(nil)

func (header *headerActions) inline(
	objects []fyne.CanvasObject,
	width float32,
) bool {
	return width >= header.floor+header.gap+objects[1].MinSize().Width
}

func (header *headerActions) Layout(
	objects []fyne.CanvasObject,
	size fyne.Size,
) {
	if len(objects) != 2 {
		return
	}
	title, actions := objects[0], objects[1]
	actionsWidth := actions.MinSize().Width

	if header.inline(objects, size.Width) {
		title.Resize(fyne.NewSize(
			size.Width-actionsWidth-header.gap, size.Height,
		))
		title.Move(fyne.NewPos(0, 0))
		actions.Resize(fyne.NewSize(actionsWidth, size.Height))
		actions.Move(fyne.NewPos(size.Width-actionsWidth, 0))
		return
	}

	titleHeight := title.MinSize().Height
	title.Resize(fyne.NewSize(size.Width, titleHeight))
	title.Move(fyne.NewPos(0, 0))
	actions.Resize(fyne.NewSize(size.Width, actions.MinSize().Height))
	actions.Move(fyne.NewPos(0, titleHeight+header.gap))
}

func (header *headerActions) MinSize(
	objects []fyne.CanvasObject,
) fyne.Size {
	if len(objects) != 2 {
		return fyne.Size{}
	}
	title := objects[0].MinSize()
	actions := objects[1].MinSize()
	// Stated for the folded arrangement, always. A minimum is what the window
	// can be shrunk to, and the folded arrangement is the one that has to work
	// there; the inline arrangement is what the extra width buys.
	return fyne.NewSize(
		fyne.Max(title.Width, actions.Width),
		title.Height+header.gap+actions.Height,
	)
}

// detailValue is a value inside a field card.
//
// It re-flows rather than sitting on one line: a URL, an email address, or a
// revealed 128-character password is routinely wider than the detail pane, and
// on one line the overflow is simply cut off by the scroller. It is registered
// as a screen secret so a lock wipes it.
func (application *Application) detailValue(
	value string,
	monospace bool,
) *widget.RichText {
	size := theme.SizeNameText
	style := fyne.TextStyle{}
	if monospace {
		size = sizeNameSecretText
		style = fyne.TextStyle{Monospace: true}
	}
	text := wrapText(value, size, theme.ColorNameForeground, style)
	application.ownScreenFlows(text)
	return text
}

// detailNotes keeps notes in a wrapping label: notes are the one field that can
// run to paragraphs, and canvas text does not wrap.
func (application *Application) detailNotes(value string) fyne.CanvasObject {
	notes := widget.NewLabel(valueOrDash(value))
	notes.Wrapping = fyne.TextWrapWord
	notes.Selectable = true
	application.ownScreenSecrets(nil, []*widget.Label{notes})
	return notes
}

func (application *Application) tagPills(
	credential *domain.Credential,
) fyne.CanvasObject {
	if len(credential.Tags) == 0 {
		return nil
	}
	palette := application.palette
	pills := container.New(layout.NewCustomPaddedHBoxLayout(6))
	for _, tag := range credential.Tags {
		pills.Add(pillLabel(
			"#"+tag,
			palette.textSecondary(),
			palette.surfaceChip(),
			hairlineStrong(),
			false,
		))
	}
	return container.NewHBox(pills, layout.NewSpacer())
}

func credentialTimeline(credential domain.Credential) string {
	modified := "Modified " + credential.UpdatedAt.Local().Format(
		"2 Jan 2006, 15:04",
	)
	if credential.CreatedAt.IsZero() {
		return modified
	}
	return "Created " +
		credential.CreatedAt.Local().Format("2 Jan 2006") +
		" · " + modified
}

// recordVerdict is the design's green reassurance panel, told the truth.
//
// The design states "Strong and not reused / Last checked today". Strength and
// reuse are both computable here, so they are stated as computed. Whether the
// password has appeared in a breach is not: that answer lives in someone else's
// database, and this application never contacts one. The panel therefore never
// implies it was checked.
func (application *Application) recordVerdict(
	credential domain.Credential,
	strength PasswordStrength,
) fyne.CanvasObject {
	reused := application.reusedIDs[credential.ID]

	switch {
	case strength.Level == 0:
		return noticeCard(
			warningColor, theme.WarningIcon(),
			"No password stored",
			"This record has no password to protect.",
		)
	case strength.Level <= 1 && reused:
		return noticeCard(
			dangerColor, theme.ErrorIcon(),
			"Weak, and reused elsewhere",
			"Replace it here and in every other record sharing it.",
		)
	case strength.Level <= 1:
		return noticeCard(
			dangerColor, theme.ErrorIcon(),
			"Weak password",
			"Generating a replacement takes one click from the edit form.",
		)
	case reused:
		return noticeCard(
			warningColor, theme.WarningIcon(),
			strength.Label+", but reused",
			"Another record in this vault shares this password, so one "+
				"breach exposes both.",
		)
	default:
		return noticeCard(
			successColor, theme.ConfirmIcon(),
			strength.Label+" and not reused",
			"Breach checking is not offered: it would require sending this "+
				"vault's data to someone else.",
		)
	}
}

// reflowDetail re-measures the detail pane after one of its values changed
// shape.
//
// Revealing a password swaps a fixed row of bullets for the real thing, which
// can be four times as tall once it wraps. Refreshing the row it sits in tells
// the row, and nothing else: the pane that decides how much room the row gets
// has to be asked separately, or the taller value is drawn over whatever comes
// after it.
func (application *Application) reflowDetail() {
	if application.detail != nil {
		application.detail.Refresh()
	}
	if application.detailScroll != nil {
		application.detailScroll.Refresh()
	}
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

// publishDetailAnchors registers each section's position as a scroll snap
// point.
//
// Positions are only meaningful after layout has run. replaceDetail performs
// that layout synchronously before calling here, so capture the positions on
// the UI path. Only publishing the immutable values is deferred: reading a
// CanvasObject from the timer goroutine would race a concurrent layout.
func (application *Application) publishDetailAnchors(
	sections []*fyne.Container,
) {
	if application.detailScroll == nil {
		return
	}
	scroll := application.detailScroll
	anchors := make([]float32, 0, len(sections)+1)
	// The top of the record is always a valid resting place.
	anchors = append(anchors, 0)
	for _, section := range sections {
		if section == nil {
			continue
		}
		anchors = append(anchors, section.Position().Y)
	}

	time.AfterFunc(50*time.Millisecond, func() {
		application.dispatch(func() {
			scroll.SetAnchors(anchors)
		})
	})
}
