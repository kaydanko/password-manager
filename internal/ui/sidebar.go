package ui

import (
	"fmt"
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

// The rail in its two widths.
//
// Expanded, it is the design's sidebar: a search field, every category spelled
// out with its count, the two settings destinations, and the primary call to
// action. Collapsed, it is a single column of icons — the same destinations, the
// same actions, one icon wide — and the width it gives up goes to the list and
// the record, which are what the user came for.
//
// A new installation starts collapsed and stays under user control. The
// automatic width mode remains for preferences created by older builds, while
// the first launch no longer opens the rail merely because the window is wide.
const (
	// railWidthExpanded is the design's fixed sidebar column.
	railWidthExpanded = 252
	// railWidthCollapsed is one icon plus the rail's own padding.
	railWidthCollapsed = 64
	// railAutoBreakpoint is the window width at or above which the rail opens
	// by itself. Half of a laptop display falls below it; the whole display
	// clears it, which is the arrangement the automatic mode exists to serve.
	railAutoBreakpoint = 1040
)

// Icon tile geometry, sized so a tile and the rail's padding add up to
// railWidthCollapsed.
const (
	widthRailIcon     = 44
	heightRailIcon    = 38
	sizeRailGlyph     = 18
	sizeRailBrandMark = 30
	insetRailBrand    = (widthRailIcon - sizeRailBrandMark) / 2
)

// ToggleRail collapses or expands the sidebar and retires the automatic
// behaviour.
//
// The retirement is the point. Someone who has just told the app how wide they
// want the rail does not want it re-deciding two seconds later because they
// nudged the window; from here on the only thing that moves the rail is this
// method.
func (application *Application) ToggleRail() {
	application.touch()
	application.setRailCollapsed(!application.railCollapsed, true)
}

// RailCollapsed reports the rail's current width mode.
func (application *Application) RailCollapsed() bool {
	return application.railCollapsed
}

// RailAutomatic reports whether the rail still follows the window width.
func (application *Application) RailAutomatic() bool {
	return !application.railManual
}

func (application *Application) loadRailPreferences() {
	if application.preferences == nil {
		return
	}
	application.railManual = application.preferences.BoolWithFallback(
		preferenceRailManual, true,
	)
	application.railCollapsed = application.preferences.BoolWithFallback(
		preferenceRailCollapsed, true,
	)
}

func (application *Application) setRailCollapsed(collapsed, manual bool) {
	if manual && !application.railManual {
		application.railManual = true
		if application.preferences != nil {
			application.preferences.SetBool(preferenceRailManual, true)
		}
	}
	if application.railCollapsed == collapsed {
		return
	}
	application.railCollapsed = collapsed
	if application.preferences != nil {
		application.preferences.SetBool(preferenceRailCollapsed, collapsed)
	}
	application.dismissRailMenu()
	application.applyRailWidth()
	application.rebuildRail()
}

// railWidthObserved is handed the width the shell was last laid out at.
//
// It is called from inside a layout pass, so the mode change is deferred rather
// than applied on the spot: rebuilding the rail rewrites the very tree the pass
// is walking. Under the real driver fyne.Do queues onto the main loop and the
// rebuild lands on the next frame; under the test driver it runs inline, which
// is what railApplying guards against re-entering.
func (application *Application) railWidthObserved(width float32) {
	if application.railManual || application.railApplying {
		return
	}
	collapsed := width < railAutoBreakpoint
	if collapsed == application.railCollapsed {
		return
	}

	application.railApplying = true
	application.dispatch(func() {
		application.railApplying = false
		if application.railManual || !application.unlocked {
			return
		}
		application.setRailCollapsed(collapsed, false)
	})
}

func (application *Application) railWidth() float32 {
	if application.railCollapsed {
		return railWidthCollapsed
	}
	return railWidthExpanded
}

// applyRailWidth restates the column's width and re-lays out the shell.
//
// Refreshing the spacer alone is not enough: Border reads its side slot's
// minimum size during layout, and nothing re-runs that layout just because a
// child was marked dirty.
func (application *Application) applyRailWidth() {
	if application.railSizer == nil {
		return
	}
	application.railSizer.SetMinSize(
		fyne.NewSize(application.railWidth(), 1),
	)
	if application.shell != nil {
		application.shell.Refresh()
	}
}

// railColumn pins the sidebar to whichever width its mode calls for. Border
// gives its side slots whatever they ask for, so the width is requested with an
// invisible spacer rather than hard-coded into a layout.
func (application *Application) railColumn() fyne.CanvasObject {
	sizer := canvas.NewRectangle(color.Transparent)
	sizer.SetMinSize(fyne.NewSize(application.railWidth(), 1))
	application.railSizer = sizer
	return container.New(
		layout.NewStackLayout(),
		canvas.NewRectangle(application.palette.surfaceRail()),
		sizer,
		application.sidebarArea,
	)
}

// --- collapsed rail ---------------------------------------------------------

// collapsedRail is the icon column.
//
// Every destination the expanded rail spells out is here, in the same order, as
// a tile. The two that carry state the user has set — an active search, a
// chosen category — light up, because the alternative is a filtered list with
// nothing on screen saying why.
func (application *Application) collapsedRail() fyne.CanvasObject {
	palette := application.palette

	searching := application.search != nil && application.search.Text != ""
	filtered := application.activeTag != "" ||
		application.healthFilter != filterNone

	top := container.New(
		layout.NewCustomPaddedVBoxLayout(4),
		railBrandMark(),
		container.NewCenter(newSidebarIcon(
			palette,
			theme.NavigateNextIcon(),
			false,
			application.ToggleRail,
		)),
		container.New(
			layout.NewCustomPaddedLayout(6, 6, 6, 6), hairlineRule(),
		),
		container.NewCenter(newSidebarIcon(
			palette,
			theme.SearchIcon(),
			searching,
			application.expandRailAndSearch,
		)),
		container.NewCenter(newSidebarIcon(
			palette,
			theme.ListIcon(),
			filtered || application.section == sectionVault,
			func() {
				application.selectCategory("")
			},
		)),
		// A save glyph rather than storage: storage reads as a stack of lines
		// beside the category tile, which is also a stack of lines, and two
		// destinations that look the same are one destination the user cannot
		// find. Saving is also what the screen's own action does.
		container.NewCenter(newSidebarIcon(
			palette,
			theme.DocumentSaveIcon(),
			application.section == sectionSecurity,
			func() {
				application.touch()
				application.showSecuritySection()
			},
		)),
		container.NewCenter(newSidebarIcon(
			palette,
			theme.SettingsIcon(),
			false,
			func() {
				application.touch()
				application.showSettings()
			},
		)),
	)

	newItem := newGradientButton(
		palette,
		"",
		railPlusIcon,
		func() {
			application.touch()
			application.showCredentialForm(nil)
		},
	).square(heightRailIcon)

	bottom := container.New(
		layout.NewCustomPaddedVBoxLayout(8),
		container.NewCenter(newItem),
		container.NewCenter(newSidebarIcon(
			palette,
			theme.LogoutIcon(),
			false,
			application.manualLock,
		)),
	)

	return container.New(
		layout.NewCustomPaddedLayout(16, 14, 10, 10),
		container.NewBorder(top, bottom, nil, nil),
	)
}

// railBrandMark keeps the mark pinned to the top of its row. The expanded
// header is taller than the mark because it also contains a navigation tile;
// vertically centring the mark in that row made it move when the rail toggled.
func railBrandMark() fyne.CanvasObject {
	return container.NewBorder(
		container.NewCenter(brandMark(sizeRailBrandMark)),
		nil,
		nil,
		nil,
	)
}

// expandRailAndSearch opens the rail and puts the caret in the search field.
//
// The field does not exist on screen while the rail is collapsed, so the icon
// standing in for it has to restore the thing it represents before it can hand
// over focus.
//
// This does not count as working the toggle. The user asked to search, not to
// settle how wide the rail should be, and retiring the automatic behaviour on
// the strength of that would leave the rail open for good on a window that is
// too narrow for it.
func (application *Application) expandRailAndSearch() {
	application.touch()
	application.setRailCollapsed(false, false)
	if application.search != nil {
		application.window.Canvas().Focus(application.search)
	}
}

// showCategoryMenu is what the collapsed rail's category tile opens: the same
// list the expanded rail spells out, with the same counts, as a flyout.
func (application *Application) showCategoryMenu(anchor fyne.CanvasObject) {
	application.touch()
	application.dismissRailMenu()

	onVault := application.section == sectionVault &&
		application.healthFilter == filterNone
	items := []*fyne.MenuItem{
		application.categoryMenuItem(
			allItemsLabel,
			application.totalCount,
			onVault && application.activeTag == "",
			"",
		),
	}
	for _, category := range application.tagCounts {
		items = append(items, application.categoryMenuItem(
			category.label,
			category.count,
			onVault && application.activeTag == category.label,
			category.label,
		))
	}

	menu := widget.NewPopUpMenu(
		fyne.NewMenu("", items...), application.window.Canvas(),
	)
	application.railMenu = menu
	position := fyne.CurrentApp().Driver().AbsolutePositionForObject(anchor)
	menu.ShowAtPosition(fyne.NewPos(
		position.X+widthRailIcon+6, position.Y,
	))
}

func (application *Application) categoryMenuItem(
	label string,
	count int,
	active bool,
	tag string,
) *fyne.MenuItem {
	item := fyne.NewMenuItem(
		fmt.Sprintf("%s  (%d)", label, count),
		func() {
			application.dismissRailMenu()
			application.selectCategory(tag)
		},
	)
	item.Checked = active
	return item
}

// dismissRailMenu closes the category flyout.
//
// It is called on every lock path as well as on every mode change, because the
// flyout's labels are the user's own tags — vault content, held in an overlay
// that the dialog bookkeeping in lifecycle.go knows nothing about. Left open, it
// would go on naming the categories of a vault that had just been locked.
func (application *Application) dismissRailMenu() {
	if application.railMenu == nil {
		return
	}
	application.railMenu.Hide()
	application.railMenu = nil
}

// --- icon tile --------------------------------------------------------------

// sidebarIcon is one tile of the collapsed rail.
//
// It is sidebarRow's counterpart and shares its three states — resting, hovered,
// active — so that collapsing the rail changes what a destination looks like but
// not how it behaves. The tap handler is passed the tile itself, which is what
// lets the category flyout open beside the icon that summoned it.
type sidebarIcon struct {
	widget.BaseWidget

	resource fyne.Resource
	palette  Palette
	active   bool
	hovered  bool
	onTap    func(fyne.CanvasObject)
}

var (
	_ fyne.Tappable      = (*sidebarIcon)(nil)
	_ desktop.Hoverable  = (*sidebarIcon)(nil)
	_ desktop.Cursorable = (*sidebarIcon)(nil)
)

// newSidebarIcon builds a tile whose handler does not care where it was tapped.
func newSidebarIcon(
	palette Palette,
	resource fyne.Resource,
	active bool,
	tapped func(),
) *sidebarIcon {
	return newAnchoredSidebarIcon(
		palette,
		resource,
		active,
		func(fyne.CanvasObject) {
			if tapped != nil {
				tapped()
			}
		},
	)
}

func newAnchoredSidebarIcon(
	palette Palette,
	resource fyne.Resource,
	active bool,
	tapped func(fyne.CanvasObject),
) *sidebarIcon {
	icon := &sidebarIcon{
		palette:  palette,
		resource: resource,
		active:   active,
		onTap:    tapped,
	}
	icon.ExtendBaseWidget(icon)
	return icon
}

func (icon *sidebarIcon) Tapped(event *fyne.PointEvent) {
	stirPointer(interactionTap, event)
	if icon.onTap != nil {
		icon.onTap(icon)
	}
}

func (icon *sidebarIcon) MouseIn(*desktop.MouseEvent) {
	icon.hovered = true
	icon.Refresh()
}

func (icon *sidebarIcon) MouseMoved(event *desktop.MouseEvent) {
	stirMouse(event)
}

func (icon *sidebarIcon) MouseOut() {
	icon.hovered = false
	icon.Refresh()
}

func (icon *sidebarIcon) Cursor() desktop.Cursor {
	return desktop.PointerCursor
}

func (icon *sidebarIcon) CreateRenderer() fyne.WidgetRenderer {
	background := canvas.NewRectangle(color.Transparent)
	background.CornerRadius = radiusChip

	glyph := canvas.NewImageFromResource(icon.resource)
	glyph.FillMode = canvas.ImageFillContain

	renderer := &sidebarIconRenderer{
		icon:       icon,
		background: background,
		glyph:      glyph,
	}
	renderer.applyState()
	return renderer
}

type sidebarIconRenderer struct {
	icon       *sidebarIcon
	background *canvas.Rectangle
	glyph      *canvas.Image
}

func (renderer *sidebarIconRenderer) applyState() {
	icon := renderer.icon
	tone := colorNameSecondary
	switch {
	case icon.active:
		renderer.background.FillColor = icon.palette.accentWash(36)
		tone = theme.ColorNamePrimary
	case icon.hovered:
		renderer.background.FillColor = glass(14)
		tone = theme.ColorNameForeground
	default:
		renderer.background.FillColor = color.Transparent
	}
	renderer.glyph.Resource = theme.NewColoredResource(icon.resource, tone)
}

func (renderer *sidebarIconRenderer) Layout(size fyne.Size) {
	renderer.background.Resize(size)
	renderer.glyph.Resize(fyne.NewSize(sizeRailGlyph, sizeRailGlyph))
	renderer.glyph.Move(fyne.NewPos(
		(size.Width-sizeRailGlyph)/2,
		(size.Height-sizeRailGlyph)/2,
	))
}

func (renderer *sidebarIconRenderer) MinSize() fyne.Size {
	return fyne.NewSize(widthRailIcon, heightRailIcon)
}

func (renderer *sidebarIconRenderer) Refresh() {
	renderer.applyState()
	renderer.Layout(renderer.icon.Size())
	canvas.Refresh(renderer.icon)
}

func (renderer *sidebarIconRenderer) Objects() []fyne.CanvasObject {
	return []fyne.CanvasObject{renderer.background, renderer.glyph}
}

func (renderer *sidebarIconRenderer) Destroy() {}

// --- shell width probe ------------------------------------------------------

// railProbe passes its content the whole area it is given and reports the width
// it was given.
//
// Fyne's Window exposes no resize callback, so a layout is the only place the
// shell can learn how wide it currently is. This one adds nothing to the
// arrangement — it is a stack of one — and exists purely to answer that
// question.
type railProbe struct {
	onWidth func(float32)
	width   float32
}

var _ fyne.Layout = (*railProbe)(nil)

func (probe *railProbe) Layout(
	objects []fyne.CanvasObject,
	size fyne.Size,
) {
	for _, object := range objects {
		object.Resize(size)
		object.Move(fyne.NewPos(0, 0))
	}
	if size.Width == probe.width {
		return
	}
	probe.width = size.Width
	if probe.onWidth != nil {
		probe.onWidth(size.Width)
	}
}

func (probe *railProbe) MinSize(
	objects []fyne.CanvasObject,
) fyne.Size {
	minimum := fyne.Size{}
	for _, object := range objects {
		minimum = minimum.Max(object.MinSize())
	}
	return minimum
}
