package ui

// Mobile vault presentation lives in this file so the desktop shell can keep
// its existing split-pane navigation unchanged.

import (
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

const mobileMinimumTouchTarget = 48

// mobileNavAction keeps the icon and caption inside one tappable widget. A
// transparent 48dp sizer makes the complete visual item—not just its icon—a
// reliable touch target in both phone orientations.
type mobileNavAction struct {
	widget.BaseWidget

	content  *fyne.Container
	onTapped func()
}

var _ fyne.Tappable = (*mobileNavAction)(nil)

func newMobileNavAction(
	palette Palette,
	label string,
	icon fyne.Resource,
	onTapped func(),
) *mobileNavAction {
	target := canvas.NewRectangle(color.Transparent)
	target.SetMinSize(fyne.NewSize(
		mobileMinimumTouchTarget,
		mobileMinimumTouchTarget,
	))
	background := canvas.NewRectangle(palette.surfaceChip())
	background.CornerRadius = radiusRow
	caption := captionText(palette, label)
	caption.Alignment = fyne.TextAlignCenter
	body := container.New(
		layout.NewCustomPaddedVBoxLayout(2),
		container.NewCenter(widget.NewIcon(icon)),
		container.NewCenter(caption),
	)
	action := &mobileNavAction{
		content: container.NewStack(
			target,
			background,
			container.New(
				layout.NewCustomPaddedLayout(4, 4, 4, 4),
				body,
			),
		),
		onTapped: onTapped,
	}
	action.ExtendBaseWidget(action)
	return action
}

func (action *mobileNavAction) CreateRenderer() fyne.WidgetRenderer {
	return widget.NewSimpleRenderer(action.content)
}

func (action *mobileNavAction) Tapped(event *fyne.PointEvent) {
	stirPointer(interactionTap, event)
	if action.onTapped != nil {
		action.onTapped()
	}
}

func (action *mobileNavAction) clear() {
	action.onTapped = nil
}

func (application *Application) showMobileMain() {
	application.sidebarArea = nil
	application.contentArea = container.NewStack()
	application.mobileContent = application.contentArea
	application.mobileShowingDetail = false

	application.shell = container.NewBorder(
		application.mobileHeader(),
		application.mobileBottomNavigation(),
		nil,
		nil,
		application.contentArea,
	)
	application.setOpaqueWindowContent(application.shell)
	application.showMobileVaultList()
}

func (application *Application) mobileHeader() fyne.CanvasObject {
	title := widget.NewLabelWithStyle(
		"Password Manager",
		fyne.TextAlignLeading,
		fyne.TextStyle{Bold: true},
	)
	subtitle := mutedLabel("Encrypted on this device")
	return container.New(
		layout.NewCustomPaddedLayout(6, 6, 12, 12),
		container.NewBorder(nil, nil, nil, subtitle, title),
	)
}

func (application *Application) mobileBottomNavigation() fyne.CanvasObject {
	vault := newMobileNavAction(
		application.palette, "Vault", theme.StorageIcon(), func() {
			application.touch()
			application.showMobileVaultList()
			application.refreshCredentials()
		})
	security := newMobileNavAction(
		application.palette, "Security", theme.WarningIcon(), func() {
			application.touch()
			application.clearMobileDetailPresentation()
			application.mobileShowingDetail = false
			application.showSecuritySection()
		})
	preferences := newMobileNavAction(
		application.palette, "Preferences", theme.SettingsIcon(), func() {
			application.touch()
			application.showSettings()
		})
	application.mobileLock = newMobileNavAction(
		application.palette, "Lock", theme.LogoutIcon(), application.manualLock,
	)
	application.mobileNavActions = []*mobileNavAction{
		vault, security, preferences, application.mobileLock,
	}

	return container.New(
		layout.NewCustomPaddedLayout(4, 6, 4, 4),
		container.NewGridWithColumns(
			4,
			vault,
			security,
			preferences,
			application.mobileLock,
		),
	)
}

func (application *Application) showMobileVaultList() {
	if application.mobileContent == nil {
		return
	}
	if application.mobileShowingDetail {
		application.clearMobileDetailPresentation()
	}
	application.section = sectionVault
	application.mobileShowingDetail = false

	application.listHeading = titleText(application.palette, allItemsLabel)
	application.listHeading.TextSize = textSizeLead
	application.listCount = subtleText(application.palette, "")
	application.listHeader = container.NewBorder(
		nil,
		nil,
		nil,
		container.NewCenter(application.listCount),
		centerVertically(application.listHeading),
	)

	if application.mobileCategory == nil {
		application.mobileCategory = widget.NewSelect(
			[]string{allItemsLabel},
			func(selected string) {
				if application.mobileCategoryUpdating {
					return
				}
				if selected == allItemsLabel {
					application.selectCategory("")
					return
				}
				application.selectCategory(selected)
			},
		)
		application.mobileCategory.PlaceHolder = "Categories"
	}

	add := widget.NewButtonWithIcon("Add", theme.ContentAddIcon(), func() {
		application.touch()
		application.showCredentialForm(nil)
	})
	generator := widget.NewButtonWithIcon(
		"Generator", theme.ViewRefreshIcon(), func() {
			application.touch()
			application.showGenerator(nil)
		},
	)
	controls := container.New(
		layout.NewCustomPaddedVBoxLayout(6),
		application.search,
		container.NewGridWithColumns(2, add, generator),
		application.mobileCategory,
		application.listHeader,
	)
	application.mobileListView = panelSurface(
		application.palette.surfacePanel(),
		container.NewBorder(
			container.New(
				layout.NewCustomPaddedLayout(10, 6, 10, 10),
				controls,
			),
			nil,
			nil,
			nil,
			container.New(
				layout.NewCustomPaddedLayout(0, 6, 6, 6),
				application.list,
			),
		),
	)
	application.mobileContent.RemoveAll()
	application.mobileContent.Add(application.mobileListView)
	application.mobileContent.Refresh()
	application.refreshMobileCategories()
	application.refreshListHeading()
}

func (application *Application) showMobileVaultDetail() {
	if application.mobileContent == nil || application.detailScroll == nil {
		return
	}
	application.section = sectionVault
	application.mobileShowingDetail = true
	application.mobileBack = widget.NewButtonWithIcon(
		"Back to vault",
		theme.NavigateBackIcon(),
		func() {
			application.touch()
			application.showMobileVaultList()
		},
	)
	application.mobileBack.Importance = widget.LowImportance
	backTarget := application.mobileButtonTarget(application.mobileBack)
	detail := panelSurface(
		application.palette.surfacePanel(),
		container.NewBorder(
			container.New(
				layout.NewCustomPaddedLayout(6, 2, 8, 8),
				container.NewHBox(backTarget, layout.NewSpacer()),
			),
			nil,
			nil,
			nil,
			application.detailScroll,
		),
	)
	application.mobileContent.RemoveAll()
	application.mobileContent.Add(detail)
	application.mobileContent.Refresh()
}

// mobileButtonTarget preserves the desktop widget exactly and adds only the
// mobile layout contract: the actual tappable Button is stretched across a
// transparent 48dp square, so its whole visible action meets Android guidance.
func (application *Application) mobileButtonTarget(
	button *widget.Button,
) fyne.CanvasObject {
	if !application.deviceMode.Mobile {
		return button
	}
	target := canvas.NewRectangle(color.Transparent)
	target.SetMinSize(fyne.NewSquareSize(mobileMinimumTouchTarget))
	return container.NewStack(target, button)
}

func (application *Application) mobileDetailButtonTarget(
	button *widget.Button,
) fyne.CanvasObject {
	if !application.deviceMode.Mobile {
		return button
	}
	application.mobileDetailButtons = append(
		application.mobileDetailButtons,
		button,
	)
	return application.mobileButtonTarget(button)
}

func (application *Application) clearMobileDetailActions() {
	for _, button := range application.mobileDetailButtons {
		button.OnTapped = nil
	}
	application.mobileDetailButtons = nil
}

func (application *Application) clearMobileDetailPresentation() {
	application.clearMobileDetailActions()
	if application.mobileBack != nil {
		application.mobileBack.OnTapped = nil
		application.mobileBack = nil
	}
	if application.list != nil {
		application.mobileSelecting = true
		application.list.UnselectAll()
		application.mobileSelecting = false
	}
	if application.detail != nil {
		application.replaceDetail(application.emptyDetail(
			"Select a credential",
			"Choose an item from the list to see its details.",
			"",
			nil,
		))
	}
}

func (application *Application) refreshMobileCategories() {
	if !application.deviceMode.Mobile || application.mobileCategory == nil {
		return
	}
	options := make([]string, 1, len(application.tagCounts)+1)
	options[0] = allItemsLabel
	for _, category := range application.tagCounts {
		options = append(options, category.label)
	}
	selected := allItemsLabel
	if application.activeTag != "" {
		selected = application.activeTag
	}
	application.mobileCategoryUpdating = true
	application.mobileCategory.SetOptions(options)
	application.mobileCategory.SetSelected(selected)
	application.mobileCategoryUpdating = false
}

func (application *Application) refreshMobileSelection(
	selectedIndex int,
) {
	application.mobileSelecting = true
	defer func() { application.mobileSelecting = false }()

	switch {
	case selectedIndex >= 0:
		if application.mobileShowingDetail {
			application.list.Select(selectedIndex)
			application.renderDetail(&application.credentials[selectedIndex])
		} else {
			application.list.UnselectAll()
		}
	case len(application.credentials) == 0:
		application.selectedID = ""
		application.list.UnselectAll()
		application.clearMobileDetailPresentation()
		if application.mobileShowingDetail {
			application.showMobileVaultList()
		}
	default:
		application.selectedID = ""
		application.list.UnselectAll()
		application.clearMobileDetailPresentation()
		if application.mobileShowingDetail {
			application.showMobileVaultList()
		}
	}
}
