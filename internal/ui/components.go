package ui

import (
	_ "embed"
	"hash/fnv"
	"image"
	"image/color"
	"math"
	"strings"
	"sync"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

// The primitives the redesign is assembled from.
//
// Fyne draws rectangles, not CSS boxes, so the three things the design leans on
// hardest — a diagonal gradient, a rounded corner on that gradient, and a
// coloured glow beneath it — have no widget to reach for. They are built here
// once: a raster rasterises the gradient with an antialiased rounded mask, and
// a canvas.Rectangle underneath contributes the shadow, which the toolkit can
// draw but a raster cannot.

// transparentPixel is what a raster generator returns for a pixel outside the
// shape it is drawing.
//
// It is emphatically not color.Transparent. Fyne picks the backing image type
// for a pixel raster from the colour returned for pixel (0, 0), and
// color.Transparent is a color.Alpha16 — so a generator that starts on an empty
// corner gets an alpha-only mask, and every colour it returns afterwards is
// discarded and painted white. Returning NRGBA everywhere, including for
// nothing, is what keeps the raster in colour.
var transparentPixel = color.NRGBA{}

// roundedCoverage returns how much of the pixel at (x, y) falls inside a
// rounded rectangle, which is what turns a hard-edged raster into a smooth one.
//
// The value is the signed distance to the shape's edge clamped to a one-pixel
// band. Without it a rasterised corner is a staircase, and against the
// design's 12–20px radii the staircase is the first thing the eye finds.
func roundedCoverage(x, y, width, height int, radius float64) float64 {
	if width <= 0 || height <= 0 {
		return 0
	}
	halfWidth, halfHeight := float64(width)/2, float64(height)/2
	radius = math.Min(radius, math.Min(halfWidth, halfHeight))
	if radius <= 0 {
		return 1
	}
	offsetX := math.Abs(float64(x)+0.5-halfWidth) - (halfWidth - radius)
	offsetY := math.Abs(float64(y)+0.5-halfHeight) - (halfHeight - radius)
	offsetX = math.Max(offsetX, 0)
	offsetY = math.Max(offsetY, 0)
	distance := math.Hypot(offsetX, offsetY) - radius
	switch {
	case distance <= -0.5:
		return 1
	case distance >= 0.5:
		return 0
	default:
		return 0.5 - distance
	}
}

// gradientFill draws the design's 135° accent fill inside a rounded rectangle.
//
// canvas.LinearGradient carries no corner radius and canvas.Rectangle carries
// no gradient, so neither alone can render the app's primary button. Rasterising
// gives both, and the raster resolves at device pixels, so the corner stays
// crisp on a Retina display instead of being scaled up from logical units.
//
// The stops live on the fill rather than inside a closure so that a hover, a
// press or a focus change restates them on the object already on screen. The
// alternative — building a replacement raster per state — handed the GL painter
// a new object every time the pointer crossed a button, forcing it to discard
// and re-upload the texture, and it did so during a window drag as well, when
// every button in the tree is re-laid out.
type gradientFill struct {
	*canvas.Raster

	from, to color.NRGBA
	radius   float32

	mu       sync.Mutex
	cached   *image.NRGBA
	cachedAt gradientKey
}

// gradientKey identifies a rendered fill, so an unchanged one is not redrawn.
type gradientKey struct {
	width, height int
	from, to      color.NRGBA
	radius        float32
}

func newGradientFill(from, to color.NRGBA, radius float32) *gradientFill {
	fill := &gradientFill{from: from, to: to, radius: radius}
	fill.Raster = canvas.NewRaster(fill.generate)
	return fill
}

// setStops restates the fill's colours, redrawing only when they moved.
func (fill *gradientFill) setStops(from, to color.NRGBA, radius float32) {
	if fill.from == from && fill.to == to && fill.radius == radius {
		return
	}
	fill.from, fill.to, fill.radius = from, to, radius
	fill.Refresh()
}

func (fill *gradientFill) generate(width, height int) image.Image {
	if width <= 0 || height <= 0 {
		return image.NewNRGBA(image.Rect(0, 0, 1, 1))
	}

	// The raster is handed pixel counts while the radius is in logical units,
	// so scale one into the other.
	scale := 1.0
	if size := fill.Size(); size.Width > 0 {
		scale = float64(width) / float64(size.Width)
	}
	radius := float64(fill.radius) * scale

	key := gradientKey{
		width:  width,
		height: height,
		from:   fill.from,
		to:     fill.to,
		radius: fill.radius,
	}
	fill.mu.Lock()
	defer fill.mu.Unlock()
	if fill.cached != nil && fill.cachedAt == key {
		return fill.cached
	}

	rendered := image.NewNRGBA(image.Rect(0, 0, width, height))
	// The gradient runs along x/width + y/height, so the horizontal half of
	// every pixel's position is the same on every row. Deriving it once turns
	// the inner loop into three multiply-adds.
	horizontal := make([]float64, width)
	for x := 0; x < width; x++ {
		horizontal[x] = float64(x) / float64(width) / 2
	}
	// Corners are the only place coverage is not 1, so the expensive distance
	// test is confined to a band one radius deep on each edge.
	band := int(radius) + 1

	for y := 0; y < height; y++ {
		vertical := float64(y) / float64(height) / 2
		inset := y >= band && y < height-band
		row := rendered.Pix[y*rendered.Stride : y*rendered.Stride+width*4]
		for x := 0; x < width; x++ {
			position := horizontal[x] + vertical
			mix := func(first, second uint8) uint8 {
				return uint8(float64(first) +
					(float64(second)-float64(first))*position + 0.5)
			}
			alpha := uint8(255)
			if !inset || x < band || x >= width-band {
				alpha = uint8(255*roundedCoverage(
					x, y, width, height, radius,
				) + 0.5)
			}
			row[x*4] = mix(fill.from.R, fill.to.R)
			row[x*4+1] = mix(fill.from.G, fill.to.G)
			row[x*4+2] = mix(fill.from.B, fill.to.B)
			row[x*4+3] = alpha
		}
	}

	fill.cached = rendered
	fill.cachedAt = key
	return rendered
}

// lighten moves a colour toward white, used for hover states.
func lighten(value color.NRGBA, amount float64) color.NRGBA {
	shift := func(component uint8) uint8 {
		return uint8(float64(component) +
			(255-float64(component))*amount + 0.5)
	}
	return color.NRGBA{
		R: shift(value.R), G: shift(value.G), B: shift(value.B), A: value.A,
	}
}

// darken moves a colour toward black, used for pressed states.
func darken(value color.NRGBA, amount float64) color.NRGBA {
	shift := func(component uint8) uint8 {
		return uint8(float64(component) * (1 - amount))
	}
	return color.NRGBA{
		R: shift(value.R), G: shift(value.G), B: shift(value.B), A: value.A,
	}
}

// --- layout helpers ---------------------------------------------------------

// centerVertically keeps content against the left edge of its slot while
// centring it against the slot's height.
//
// container.NewCenter centres on both axes, which is wrong for nearly every row
// in this design: a title beside an avatar, a label beside a switch, a heading
// beside a count. Fyne has no vertical-only centring layout, so two spacers do
// it.
func centerVertically(content fyne.CanvasObject) fyne.CanvasObject {
	return container.NewVBox(
		layout.NewSpacer(), content, layout.NewSpacer(),
	)
}

// refreshText replaces canvas text and re-lays out the container holding it.
//
// canvas.Text derives its minimum size from its content, but assigning that
// content only marks the object dirty — nothing tells the container above it to
// measure again, so the text keeps whatever width it was last laid out at. Text
// that started empty therefore stays invisible, and text that grew renders
// clipped. Every deferred write to canvas text goes through here.
func refreshText(host *fyne.Container, text *canvas.Text, value string) {
	if text == nil {
		return
	}
	text.Text = value
	text.Refresh()
	if host != nil {
		host.Refresh()
	}
}

// ellipsize shortens a value until it fits the width it is given, marking the
// cut with an ellipsis.
//
// This is the manual form of what clipText gets from the toolkit, for the one
// place that cannot use it: a custom renderer positioning canvas text itself.
func ellipsize(
	value string,
	style fyne.TextStyle,
	size, available float32,
) string {
	if available <= 0 {
		return ""
	}
	if fyne.MeasureText(value, size, style).Width <= available {
		return value
	}
	runes := []rune(value)
	for count := len(runes) - 1; count > 0; count-- {
		candidate := string(runes[:count]) + "…"
		if fyne.MeasureText(candidate, size, style).Width <= available {
			return candidate
		}
	}
	return "…"
}

// --- text -------------------------------------------------------------------

// captionText is the design's tracked monospace field label.
//
// Fyne exposes no letter-spacing, so the design's 1.2px tracking is dropped and
// the label leans on case and weight instead. That is a deliberate
// approximation: faking tracking by interleaving spaces would break selection
// and copy, and the label is furniture, not content.
func captionText(palette Palette, value string) *canvas.Text {
	text := canvas.NewText(strings.ToUpper(value), palette.textMuted())
	text.TextSize = textSizeCaption
	text.TextStyle = fyne.TextStyle{Bold: true, Monospace: true}
	return text
}

// eyebrowText is the quietest label tier, used for sidebar section headings.
func eyebrowText(palette Palette, value string) *canvas.Text {
	text := captionText(palette, value)
	text.Color = palette.textFaint()
	text.TextSize = 10
	return text
}

// titleText is a screen or record heading.
func titleText(palette Palette, value string) *canvas.Text {
	text := canvas.NewText(value, palette.Text)
	text.TextSize = textSizeTitle
	text.TextStyle = fyne.TextStyle{Bold: true}
	return text
}

// subtleText is supporting prose beneath a heading or a row.
func subtleText(palette Palette, value string) *canvas.Text {
	text := canvas.NewText(value, palette.textMuted())
	text.TextSize = textSizeSmall
	return text
}

// --- surfaces ---------------------------------------------------------------

// panelSurface is a plain filled region with no border, used for the sidebar
// and the list column.
func panelSurface(fill color.NRGBA, content fyne.CanvasObject) *fyne.Container {
	return container.NewStack(canvas.NewRectangle(fill), content)
}

// cardSurface is the design's bordered card: a lifted fill, a hairline edge,
// and generous internal padding.
func cardSurface(
	palette Palette,
	radius float32,
	content fyne.CanvasObject,
) *fyne.Container {
	surface := canvas.NewRectangle(palette.surfaceCard())
	surface.CornerRadius = radius
	surface.StrokeColor = hairline()
	surface.StrokeWidth = 1
	return container.NewStack(
		surface,
		container.New(
			layout.NewCustomPaddedLayout(18, 18, 20, 20),
			content,
		),
	)
}

// fieldCard is the read-only value box in the record detail: same surface as a
// card, but sized and padded like an input so a value and its copy button sit
// on one line.
func fieldCard(
	palette Palette,
	content fyne.CanvasObject,
) fyne.CanvasObject {
	surface := canvas.NewRectangle(palette.surfaceCard())
	surface.CornerRadius = radiusRow
	surface.StrokeColor = hairline()
	surface.StrokeWidth = 1
	return container.NewStack(
		surface,
		container.New(
			layout.NewCustomPaddedLayout(6, 6, 14, 10),
			content,
		),
	)
}

// labelledField pairs the design's monospace caption with the value box under
// it.
func labelledField(
	palette Palette,
	label string,
	content fyne.CanvasObject,
) *fyne.Container {
	return container.NewVBox(
		captionText(palette, label),
		fieldCard(palette, content),
	)
}

// noticeCard is the tinted callout the design uses for a health verdict: a
// wash of one semantic hue, a matching border, an icon, and two lines.
//
// Both lines re-flow. They are the longest prose in the detail pane — the
// verdict explaining why breach checking is not offered runs to ninety
// characters — and drawn as canvas.Text they set a minimum width the whole
// window inherited, which is what stopped the app fitting beside anything else
// on screen.
func noticeCard(
	hue color.NRGBA,
	icon fyne.Resource,
	heading, detail string,
) fyne.CanvasObject {
	surface := canvas.NewRectangle(softly(hue, 20))
	surface.CornerRadius = radiusRow
	surface.StrokeColor = softly(hue, 64)
	surface.StrokeWidth = 1

	glyph := canvas.NewImageFromResource(icon)
	glyph.FillMode = canvas.ImageFillContain
	glyph.SetMinSize(fyne.NewSize(20, 20))

	title := wrapWords(
		heading,
		sizeNameNoticeText,
		semanticColorName(hue),
		fyne.TextStyle{Bold: true},
	)

	lines := container.New(
		layout.NewCustomPaddedVBoxLayout(2), unpadFlow(title),
	)
	if strings.TrimSpace(detail) != "" {
		lines.Add(unpadFlow(wrapProse(detail)))
	}

	return container.NewStack(
		surface,
		container.New(
			layout.NewCustomPaddedLayout(14, 14, 16, 16),
			container.NewBorder(
				nil, nil,
				container.NewCenter(glyph),
				nil,
				centerVertically(lines),
			),
		),
	)
}

// semanticColorName maps one of the three design hues onto the theme name that
// resolves to it.
//
// Re-flowing text takes a colour by name rather than by value, so text carrying
// a semantic hue needs the name the theme answers with that hue; see
// AtelierTheme.Color, which returns exactly these three constants.
func semanticColorName(hue color.NRGBA) fyne.ThemeColorName {
	switch hue {
	case successColor:
		return theme.ColorNameSuccess
	case warningColor:
		return theme.ColorNameWarning
	default:
		return theme.ColorNameError
	}
}

// pillLabel is a rounded chip: tags, the category badge, and the health counts
// all use it.
func pillLabel(
	value string,
	foreground, fill, border color.NRGBA,
	mono bool,
) fyne.CanvasObject {
	surface := canvas.NewRectangle(fill)
	surface.CornerRadius = radiusPill
	if border.A > 0 {
		surface.StrokeColor = border
		surface.StrokeWidth = 1
	}
	text := canvas.NewText(value, foreground)
	text.TextSize = textSizeCaption
	text.TextStyle = fyne.TextStyle{Bold: true, Monospace: mono}
	return container.NewStack(
		surface,
		container.New(
			layout.NewCustomPaddedLayout(5, 5, 11, 11),
			text,
		),
	)
}

// --- brand ------------------------------------------------------------------

// logoMarkPNG is the transparent in-app artwork derived from logo-app.png,
// resized from assets/logo-mark-transparent.png by build/icongen, and
// regenerated by `make icon`. It is embedded rather than read from disk so the
// running application never depends on a file beside it.
//
//go:embed logo_mark.png
var logoMarkPNG []byte

var logoMark = fyne.NewStaticResource("vaultic-mark.png", logoMarkPNG)

// windowsAppIconPNG is the rounded application tile used by the live Windows
// window. Fyne applies this resource after the executable's PE icon is loaded,
// so it must match the rounded installer and Explorer artwork.
//
//go:embed windows_app_icon.png
var windowsAppIconPNG []byte

var windowsAppIcon = fyne.NewStaticResource(
	"windows-app-icon.png",
	windowsAppIconPNG,
)

// brandMark is the product mark, the one element that appears on every screen.
//
// The artwork is the glowing copper mark on transparency, so the UI displays
// it without adding the application icon's dark plate or recolouring it.
func brandMark(size float32) fyne.CanvasObject {
	mark := canvas.NewImageFromResource(logoMark)
	mark.FillMode = canvas.ImageFillContain
	mark.ScaleMode = canvas.ImageScaleSmooth

	sizer := canvas.NewRectangle(color.Transparent)
	sizer.SetMinSize(fyne.NewSize(size, size))
	return container.New(layout.NewStackLayout(), sizer, mark)
}

// avatarTile is the coloured square standing in for a site icon.
//
// The design uses real brand colours for its sample data, which a vault of
// arbitrary titles cannot. Hashing the title into a fixed-saturation hue gives
// every record a stable, distinguishable colour that is guaranteed to carry
// white text, which is what the brand colours were doing visually.
func avatarTile(
	title string,
	size, radius float32,
) (fyne.CanvasObject, *canvas.Text) {
	surface := canvas.NewRectangle(avatarColor(title))
	surface.CornerRadius = radius

	glyph := canvas.NewText(
		initials(title),
		color.NRGBA{R: 255, G: 255, B: 255, A: 255},
	)
	glyph.TextSize = size * 0.36
	glyph.TextStyle = fyne.TextStyle{Bold: true, Monospace: true}
	glyph.Alignment = fyne.TextAlignCenter

	sizer := canvas.NewRectangle(color.Transparent)
	sizer.SetMinSize(fyne.NewSize(size, size))

	return container.New(
		layout.NewStackLayout(),
		sizer,
		surface,
		container.NewCenter(glyph),
	), glyph
}

// avatarColor derives a stable hue from a title.
func avatarColor(title string) color.NRGBA {
	digest := fnv.New32a()
	_, _ = digest.Write([]byte(strings.ToLower(strings.TrimSpace(title))))
	hue := float64(digest.Sum32()%360) / 360
	// Fixed saturation and lightness keep every generated tile in the same
	// register as the design's hand-picked brand colours, and dark enough that
	// the white initial on top always clears contrast.
	return hslColor(hue, 0.58, 0.42)
}

// hslColor converts HSL to RGB. Hue is 0..1.
func hslColor(hue, saturation, lightness float64) color.NRGBA {
	if saturation == 0 {
		value := uint8(lightness*255 + 0.5)
		return color.NRGBA{R: value, G: value, B: value, A: 255}
	}
	second := lightness + saturation - lightness*saturation
	if lightness < 0.5 {
		second = lightness * (1 + saturation)
	}
	first := 2*lightness - second

	channel := func(offset float64) uint8 {
		value := hue + offset
		if value < 0 {
			value++
		}
		if value > 1 {
			value--
		}
		switch {
		case value < 1.0/6:
			value = first + (second-first)*6*value
		case value < 1.0/2:
			value = second
		case value < 2.0/3:
			value = first + (second-first)*(2.0/3-value)*6
		default:
			value = first
		}
		return uint8(value*255 + 0.5)
	}
	return color.NRGBA{
		R: channel(1.0 / 3), G: channel(0), B: channel(-1.0 / 3), A: 255,
	}
}

// initials returns the one or two letters shown on an avatar tile.
func initials(title string) string {
	words := strings.Fields(title)
	if len(words) == 0 {
		return "?"
	}
	first := []rune(words[0])
	letters := strings.ToUpper(string(first[0]))
	for _, word := range words[1:] {
		runes := []rune(word)
		// Skip separators the design's own sample titles contain
		// ("Slack — Acme Co"), which would otherwise become the initial.
		if len(runes) == 0 || !isLetterOrDigit(runes[0]) {
			continue
		}
		return letters + strings.ToUpper(string(runes[0]))
	}
	return letters
}

func isLetterOrDigit(value rune) bool {
	switch {
	case value >= 'a' && value <= 'z',
		value >= 'A' && value <= 'Z',
		value >= '0' && value <= '9':
		return true
	default:
		return false
	}
}

// --- gradient button --------------------------------------------------------

// gradientButton is the design's primary call to action.
//
// It is a custom widget rather than a restyled widget.Button because Fyne
// exposes no hook for a button's background, and the gradient plus its coloured
// glow is the single strongest element of the redesign. Everything else a
// button owes the user is reimplemented here: hover and pressed feedback, a
// disabled state, keyboard focus, and activation on space or return.
type gradientButton struct {
	widget.BaseWidget

	text     string
	icon     fyne.Resource
	onTapped func()

	palette Palette
	height  float32
	radius  float32

	hovered  bool
	pressed  bool
	focused  bool
	disabled bool
	// iconOnly drops the room reserved for a label, for the tile form the
	// collapsed rail uses.
	iconOnly bool
}

var (
	_ fyne.Widget        = (*gradientButton)(nil)
	_ fyne.Tappable      = (*gradientButton)(nil)
	_ fyne.Focusable     = (*gradientButton)(nil)
	_ desktop.Hoverable  = (*gradientButton)(nil)
	_ desktop.Cursorable = (*gradientButton)(nil)
)

func newGradientButton(
	palette Palette,
	text string,
	icon fyne.Resource,
	tapped func(),
) *gradientButton {
	button := &gradientButton{
		palette:  palette,
		text:     text,
		icon:     icon,
		onTapped: tapped,
		height:   heightCompactCTA,
		radius:   radiusInput,
	}
	button.ExtendBaseWidget(button)
	return button
}

// tall returns the button sized as the design's full-width call to action.
func (button *gradientButton) tall(height, radius float32) *gradientButton {
	button.height = height
	button.radius = radius
	button.Refresh()
	return button
}

// square returns the button as an icon tile of the given side.
//
// The label padding is what has to go: the collapsed rail is one icon wide, and
// the horizontal room a labelled button reserves is wider than the whole column.
func (button *gradientButton) square(side float32) *gradientButton {
	button.height = side
	button.iconOnly = true
	button.Refresh()
	return button
}

// SetText replaces the label, matching widget.Button's contract so call sites
// that swap wording mid-flow read the same as before.
func (button *gradientButton) SetText(text string) {
	button.text = text
	button.Refresh()
}

// SetIcon replaces the leading icon.
func (button *gradientButton) SetIcon(icon fyne.Resource) {
	button.icon = icon
	button.Refresh()
}

// Disable stops the button responding and drops it to a flat muted surface.
func (button *gradientButton) Disable() {
	button.disabled = true
	button.Refresh()
}

// Enable restores the button.
func (button *gradientButton) Enable() {
	button.disabled = false
	button.Refresh()
}

// Disabled reports whether the button currently rejects activation.
func (button *gradientButton) Disabled() bool { return button.disabled }

func (button *gradientButton) Tapped(*fyne.PointEvent) {
	if button.disabled || button.onTapped == nil {
		return
	}
	button.onTapped()
}

func (button *gradientButton) MouseIn(*desktop.MouseEvent) {
	button.hovered = true
	button.Refresh()
}

func (button *gradientButton) MouseMoved(event *desktop.MouseEvent) {
	stirMouse(event)
}

func (button *gradientButton) MouseOut() {
	button.hovered = false
	button.Refresh()
}

func (button *gradientButton) MouseDown(*desktop.MouseEvent) {
	button.pressed = true
	button.Refresh()
}

func (button *gradientButton) MouseUp(*desktop.MouseEvent) {
	button.pressed = false
	button.Refresh()
}

func (button *gradientButton) Cursor() desktop.Cursor {
	if button.disabled {
		return desktop.DefaultCursor
	}
	return desktop.PointerCursor
}

func (button *gradientButton) FocusGained() {
	button.focused = true
	button.Refresh()
}

func (button *gradientButton) FocusLost() {
	button.focused = false
	button.Refresh()
}

func (button *gradientButton) TypedRune(value rune) {
	if value == ' ' {
		button.Tapped(nil)
	}
}

func (button *gradientButton) TypedKey(event *fyne.KeyEvent) {
	if event != nil && (event.Name == fyne.KeyReturn ||
		event.Name == fyne.KeyEnter ||
		event.Name == fyne.KeySpace) {
		button.Tapped(nil)
	}
}

func (button *gradientButton) CreateRenderer() fyne.WidgetRenderer {
	from, to := button.palette.accentGradient()
	backing := canvas.NewRectangle(to)
	backing.CornerRadius = button.radius

	label := canvas.NewText(button.text, button.palette.OnAccent)
	label.TextSize = textSizeBody
	label.TextStyle = fyne.TextStyle{Bold: true}

	renderer := &gradientButtonRenderer{
		button:  button,
		backing: backing,
		fill:    newGradientFill(from, to, button.radius),
		label:   label,
	}
	renderer.image = canvas.NewImageFromResource(button.themedIcon())
	renderer.image.FillMode = canvas.ImageFillContain
	renderer.applyState()
	return renderer
}

// themedIcon recolours the icon to the palette's on-accent tone so a glyph on
// the gradient reads as part of the label rather than as a pasted-in asset.
func (button *gradientButton) themedIcon() fyne.Resource {
	if button.icon == nil {
		return nil
	}
	return theme.NewColoredResource(
		button.icon, theme.ColorNameForegroundOnPrimary,
	)
}

type gradientButtonRenderer struct {
	button  *gradientButton
	backing *canvas.Rectangle
	fill    *gradientFill
	label   *canvas.Text
	image   *canvas.Image
}

const (
	gradientButtonPadding = 22
	gradientButtonIconGap = 8
	gradientButtonIcon    = 15
	// gradientButtonTileIcon is the glyph size on a button carrying no label.
	// A tile has the whole square to spend, and the toolkit's 15px icon sitting
	// in the middle of it reads as an accident rather than as a control.
	gradientButtonTileIcon = 20
)

// railPlusSVG is a heavier plus than theme.ContentAddIcon.
//
// The toolkit's add icon is drawn for a labelled button, where the wording
// carries the meaning and the glyph only decorates it. On the collapsed rail
// the glyph is the entire control, and Material's hairline stroke reads as thin
// and tentative against the accent tile it sits on. Two rounded bars at roughly
// 15% of the box give it the weight the button has in the design.
//
// The fill is stated so theme.NewColoredResource has something to rewrite; see
// internal/svg.replaceRectsFill, which recolours rect elements by their fill
// attribute.
var railPlusSVG = []byte(`<svg xmlns="http://www.w3.org/2000/svg" ` +
	`viewBox="0 0 24 24">` +
	`<rect x="10.2" y="3.6" width="3.6" height="16.8" rx="1.8" ` +
	`fill="#ffffff"/>` +
	`<rect x="3.6" y="10.2" width="16.8" height="3.6" rx="1.8" ` +
	`fill="#ffffff"/>` +
	`</svg>`)

// railPlusIcon is the bold add glyph used by the collapsed rail.
var railPlusIcon = fyne.NewStaticResource("plus-bold.svg", railPlusSVG)

func (renderer *gradientButtonRenderer) applyState() {
	button := renderer.button
	from, to := button.palette.accentGradient()

	switch {
	case button.disabled:
		// A disabled call to action must not keep the accent, or it still
		// reads as the thing to press.
		renderer.backing.FillColor = button.palette.lift(0.10, 150)
		renderer.backing.Shadow = canvas.Shadow{}
		renderer.fill.Hide()
		renderer.label.Color = button.palette.textMuted()
	default:
		if button.pressed {
			from, to = darken(from, 0.14), darken(to, 0.14)
		} else if button.hovered {
			from, to = lighten(from, 0.10), lighten(to, 0.10)
		}
		renderer.backing.FillColor = to
		renderer.backing.Shadow = canvas.Shadow{
			Color:      button.palette.accentGlow(shadowAlpha(button)),
			BlurRadius: 24,
			Offset:     fyne.NewPos(0, 9),
			Variant:    canvas.BoxShadow,
		}
		renderer.fill.Show()
		renderer.label.Color = button.palette.OnAccent
	}

	renderer.backing.CornerRadius = button.radius
	renderer.backing.StrokeWidth = 0
	if button.focused && !button.disabled {
		// Focus has to be visible without the accent ring the rest of the app
		// uses, because the button is already the accent.
		renderer.backing.StrokeColor = button.palette.Text
		renderer.backing.StrokeWidth = 2
	}

	renderer.fill.setStops(from, to, button.radius)
	renderer.label.Text = button.text
	renderer.label.TextSize = textSizeBody

	if button.icon == nil {
		renderer.image.Hide()
	} else {
		renderer.image.Resource = button.themedIcon()
		renderer.image.Show()
	}
}

// shadowAlpha keeps the glow proportional to the button's prominence: a hovered
// button lifts, a pressed one settles.
func shadowAlpha(button *gradientButton) uint8 {
	switch {
	case button.pressed:
		return 40
	case button.hovered:
		return 110
	default:
		return 78
	}
}

func (renderer *gradientButtonRenderer) Layout(size fyne.Size) {
	renderer.backing.Resize(size)
	renderer.fill.Resize(size)

	// A tile has no label, so the glyph is centred on the tile itself. The
	// shared path below cannot do this: it centres label-plus-icon-plus-gap as
	// one block, and with an empty label the gap is still counted — which left
	// the glyph sitting half a gap left of centre.
	if renderer.button.iconOnly {
		glyph := float32(gradientButtonTileIcon)
		renderer.image.Resize(fyne.NewSize(glyph, glyph))
		renderer.image.Move(fyne.NewPos(
			(size.Width-glyph)/2, (size.Height-glyph)/2,
		))
		renderer.label.Resize(fyne.Size{})
		return
	}

	labelSize := renderer.label.MinSize()
	contentWidth := labelSize.Width
	if renderer.image.Visible() {
		contentWidth += gradientButtonIcon + gradientButtonIconGap
	}
	left := (size.Width - contentWidth) / 2
	if left < 0 {
		left = 0
	}
	if renderer.image.Visible() {
		renderer.image.Resize(
			fyne.NewSize(gradientButtonIcon, gradientButtonIcon),
		)
		renderer.image.Move(fyne.NewPos(
			left, (size.Height-gradientButtonIcon)/2,
		))
		left += gradientButtonIcon + gradientButtonIconGap
	}
	renderer.label.Resize(labelSize)
	renderer.label.Move(fyne.NewPos(left, (size.Height-labelSize.Height)/2))
}

func (renderer *gradientButtonRenderer) MinSize() fyne.Size {
	if renderer.button.iconOnly {
		return fyne.NewSize(renderer.button.height, renderer.button.height)
	}
	width := renderer.label.MinSize().Width + 2*gradientButtonPadding
	if renderer.button.icon != nil {
		width += gradientButtonIcon + gradientButtonIconGap
	}
	return fyne.NewSize(width, renderer.button.height)
}

func (renderer *gradientButtonRenderer) Refresh() {
	renderer.applyState()
	renderer.Layout(renderer.button.Size())
	canvas.Refresh(renderer.button)
}

func (renderer *gradientButtonRenderer) Objects() []fyne.CanvasObject {
	return []fyne.CanvasObject{
		renderer.backing, renderer.fill, renderer.image, renderer.label,
	}
}

func (renderer *gradientButtonRenderer) Destroy() {}

// --- toggle switch ----------------------------------------------------------

// toggleSwitch is the design's sliding switch.
//
// widget.Check would carry the same state, but the design uses a switch in
// every settings row and a tick box reads as a different control — one that
// stages a change until something is submitted, which none of these do.
type toggleSwitch struct {
	widget.BaseWidget

	checked   bool
	disabled  bool
	hovered   bool
	focused   bool
	palette   Palette
	OnChanged func(bool)
}

var (
	_ fyne.Tappable      = (*toggleSwitch)(nil)
	_ fyne.Focusable     = (*toggleSwitch)(nil)
	_ desktop.Hoverable  = (*toggleSwitch)(nil)
	_ desktop.Cursorable = (*toggleSwitch)(nil)
)

const (
	toggleWidth  = 44
	toggleHeight = 26
	toggleKnob   = 20
	toggleInset  = 3
)

func newToggleSwitch(
	palette Palette,
	checked bool,
	changed func(bool),
) *toggleSwitch {
	toggle := &toggleSwitch{
		palette:   palette,
		checked:   checked,
		OnChanged: changed,
	}
	toggle.ExtendBaseWidget(toggle)
	return toggle
}

// Checked reports the switch position.
func (toggle *toggleSwitch) Checked() bool { return toggle.checked }

// SetChecked moves the switch without firing OnChanged, so a handler can
// correct the position after a failed operation without recursing.
func (toggle *toggleSwitch) SetChecked(checked bool) {
	if toggle.checked == checked {
		return
	}
	toggle.checked = checked
	toggle.Refresh()
}

// Disable stops the switch responding.
func (toggle *toggleSwitch) Disable() {
	toggle.disabled = true
	toggle.Refresh()
}

// Enable lets the switch respond again after Disable.
func (toggle *toggleSwitch) Enable() {
	toggle.disabled = false
	toggle.Refresh()
}

// Disabled reports whether the switch ignores taps.
func (toggle *toggleSwitch) Disabled() bool { return toggle.disabled }

func (toggle *toggleSwitch) Tapped(*fyne.PointEvent) {
	if toggle.disabled {
		return
	}
	toggle.checked = !toggle.checked
	toggle.Refresh()
	if toggle.OnChanged != nil {
		toggle.OnChanged(toggle.checked)
	}
}

func (toggle *toggleSwitch) MouseIn(*desktop.MouseEvent) {
	toggle.hovered = true
	toggle.Refresh()
}

func (toggle *toggleSwitch) MouseMoved(event *desktop.MouseEvent) {
	stirMouse(event)
}

func (toggle *toggleSwitch) MouseOut() {
	toggle.hovered = false
	toggle.Refresh()
}

func (toggle *toggleSwitch) Cursor() desktop.Cursor {
	if toggle.disabled {
		return desktop.DefaultCursor
	}
	return desktop.PointerCursor
}

func (toggle *toggleSwitch) FocusGained() {
	toggle.focused = true
	toggle.Refresh()
}

func (toggle *toggleSwitch) FocusLost() {
	toggle.focused = false
	toggle.Refresh()
}

func (toggle *toggleSwitch) TypedRune(value rune) {
	if value == ' ' {
		toggle.Tapped(nil)
	}
}

func (toggle *toggleSwitch) TypedKey(event *fyne.KeyEvent) {
	if event != nil && (event.Name == fyne.KeyReturn ||
		event.Name == fyne.KeyEnter ||
		event.Name == fyne.KeySpace) {
		toggle.Tapped(nil)
	}
}

func (toggle *toggleSwitch) CreateRenderer() fyne.WidgetRenderer {
	from, to := toggle.palette.accentGradient()
	renderer := &toggleSwitchRenderer{
		toggle: toggle,
		track:  canvas.NewRectangle(toggle.palette.surfaceChip()),
		fill:   newGradientFill(from, to, toggleHeight/2),
		knob:   canvas.NewCircle(color.NRGBA{R: 255, G: 255, B: 255, A: 255}),
	}
	renderer.track.CornerRadius = toggleHeight / 2
	renderer.applyState()
	return renderer
}

type toggleSwitchRenderer struct {
	toggle *toggleSwitch
	track  *canvas.Rectangle
	fill   *gradientFill
	knob   *canvas.Circle
}

func (renderer *toggleSwitchRenderer) applyState() {
	toggle := renderer.toggle
	from, to := toggle.palette.accentGradient()
	if toggle.hovered && !toggle.disabled {
		from, to = lighten(from, 0.10), lighten(to, 0.10)
	}

	renderer.track.FillColor = toggle.palette.surfaceChip()
	renderer.track.StrokeWidth = 0
	if toggle.focused {
		renderer.track.StrokeColor = toggle.palette.Accent
		renderer.track.StrokeWidth = 2
	}

	if toggle.checked {
		renderer.fill.setStops(from, to, toggleHeight/2)
		renderer.fill.Show()
		renderer.knob.FillColor = color.NRGBA{
			R: 255, G: 255, B: 255, A: 255,
		}
	} else {
		renderer.fill.Hide()
		// An off knob stays visible against the track without pretending to be
		// the lit state.
		renderer.knob.FillColor = toggle.palette.lift(0.34, 255)
	}
	if toggle.disabled {
		renderer.knob.FillColor = toggle.palette.lift(0.22, 255)
	}
}

func (renderer *toggleSwitchRenderer) Layout(size fyne.Size) {
	renderer.track.Resize(size)
	renderer.fill.Resize(size)

	top := (size.Height - toggleKnob) / 2
	left := float32(toggleInset)
	if renderer.toggle.checked {
		left = size.Width - toggleKnob - toggleInset
	}
	renderer.knob.Position1 = fyne.NewPos(left, top)
	renderer.knob.Position2 = fyne.NewPos(left+toggleKnob, top+toggleKnob)
	renderer.knob.Refresh()
}

func (renderer *toggleSwitchRenderer) MinSize() fyne.Size {
	return fyne.NewSize(toggleWidth, toggleHeight)
}

func (renderer *toggleSwitchRenderer) Refresh() {
	renderer.applyState()
	renderer.Layout(renderer.toggle.Size())
	canvas.Refresh(renderer.toggle)
}

func (renderer *toggleSwitchRenderer) Objects() []fyne.CanvasObject {
	return []fyne.CanvasObject{
		renderer.track, renderer.fill, renderer.knob,
	}
}

func (renderer *toggleSwitchRenderer) Destroy() {}

// toggleRow is the design's settings line: a title, optional supporting text,
// and the switch pushed to the right edge.
//
// The whole row is the target, not just the switch. A 44x26 control at the far
// right of a card several hundred pixels wide is a small thing to hit and an
// obvious thing to miss, and the natural place to click a setting is its name —
// which, until the row became tappable, did nothing at all. Every native
// settings list on both desktop platforms works this way.
func toggleRow(
	palette Palette,
	title, detail string,
	toggle *toggleSwitch,
) fyne.CanvasObject {
	heading := canvas.NewText(title, palette.Text)
	heading.TextSize = textSizeBody
	heading.TextStyle = fyne.TextStyle{Bold: true}

	lines := container.NewVBox(heading)
	if strings.TrimSpace(detail) != "" {
		lines.Add(unpadFlow(wrapProse(detail)))
	}
	return newSwitchRow(toggle, container.NewBorder(
		nil, nil, nil,
		container.NewCenter(toggle),
		centerVertically(lines),
	))
}

// switchRow makes a settings line flip the switch it carries.
//
// The switch itself stays tappable: Fyne delivers a tap to the innermost
// matching object, so a click that lands on the control is handled there and
// this never sees it. What this adds is every other pixel of the row.
type switchRow struct {
	widget.BaseWidget

	toggle  *toggleSwitch
	content fyne.CanvasObject
}

var (
	_ fyne.Tappable      = (*switchRow)(nil)
	_ desktop.Cursorable = (*switchRow)(nil)
)

func newSwitchRow(
	toggle *toggleSwitch,
	content fyne.CanvasObject,
) *switchRow {
	row := &switchRow{toggle: toggle, content: content}
	row.ExtendBaseWidget(row)
	return row
}

func (row *switchRow) Tapped(event *fyne.PointEvent) {
	if row.toggle == nil {
		return
	}
	row.toggle.Tapped(event)
}

func (row *switchRow) Cursor() desktop.Cursor {
	if row.toggle != nil && row.toggle.disabled {
		return desktop.DefaultCursor
	}
	return desktop.PointerCursor
}

func (row *switchRow) CreateRenderer() fyne.WidgetRenderer {
	return widget.NewSimpleRenderer(row.content)
}

// --- sidebar ----------------------------------------------------------------

// sidebarRow is a category or navigation entry in the rail.
type sidebarRow struct {
	widget.BaseWidget

	label   string
	count   string
	active  bool
	hovered bool
	palette Palette
	onTap   func()
}

var (
	_ fyne.Tappable      = (*sidebarRow)(nil)
	_ desktop.Hoverable  = (*sidebarRow)(nil)
	_ desktop.Cursorable = (*sidebarRow)(nil)
)

func newSidebarRow(
	palette Palette,
	label, count string,
	active bool,
	tapped func(),
) *sidebarRow {
	row := &sidebarRow{
		palette: palette,
		label:   label,
		count:   count,
		active:  active,
		onTap:   tapped,
	}
	row.ExtendBaseWidget(row)
	return row
}

func (row *sidebarRow) Tapped(*fyne.PointEvent) {
	if row.onTap != nil {
		row.onTap()
	}
}

func (row *sidebarRow) MouseIn(*desktop.MouseEvent) {
	row.hovered = true
	row.Refresh()
}

func (row *sidebarRow) MouseMoved(event *desktop.MouseEvent) {
	stirMouse(event)
}

func (row *sidebarRow) MouseOut() {
	row.hovered = false
	row.Refresh()
}

func (row *sidebarRow) Cursor() desktop.Cursor { return desktop.PointerCursor }

func (row *sidebarRow) CreateRenderer() fyne.WidgetRenderer {
	label := canvas.NewText(row.label, row.palette.textSecondary())
	label.TextSize = textSizeSmall + 1

	count := canvas.NewText(row.count, row.palette.textMuted())
	count.TextSize = textSizeCaption
	count.TextStyle = fyne.TextStyle{Monospace: true}

	renderer := &sidebarRowRenderer{
		row:        row,
		background: canvas.NewRectangle(color.Transparent),
		label:      label,
		count:      count,
	}
	renderer.background.CornerRadius = 8
	renderer.applyState()
	return renderer
}

type sidebarRowRenderer struct {
	row        *sidebarRow
	background *canvas.Rectangle
	label      *canvas.Text
	count      *canvas.Text
}

func (renderer *sidebarRowRenderer) applyState() {
	row := renderer.row
	switch {
	case row.active:
		renderer.background.FillColor = row.palette.accentWash(36)
		renderer.label.Color = row.palette.Accent
		renderer.label.TextStyle = fyne.TextStyle{Bold: true}
		renderer.count.Color = lighten(row.palette.Accent, 0.30)
	case row.hovered:
		renderer.background.FillColor = glass(14)
		renderer.label.Color = row.palette.Text
		renderer.label.TextStyle = fyne.TextStyle{}
		renderer.count.Color = row.palette.textMuted()
	default:
		renderer.background.FillColor = color.Transparent
		renderer.label.Color = row.palette.textSecondary()
		renderer.label.TextStyle = fyne.TextStyle{}
		renderer.count.Color = row.palette.textMuted()
	}
	renderer.label.Text = row.label
	renderer.count.Text = row.count
}

const (
	sidebarRowPadding = 10
	// sidebarLabelFloor is the width a category name is guaranteed, and the
	// only width it contributes to the row's minimum.
	//
	// A rail category is one of the user's own tags, so its length is not
	// something the design gets to choose. Asking for the full width of the
	// longest one would widen the rail past the fixed column the design draws —
	// pushing the list and the detail pane off the right of the window on any
	// window narrow enough to matter. The name is cut to fit instead.
	sidebarLabelFloor = 60
)

func (renderer *sidebarRowRenderer) Layout(size fyne.Size) {
	renderer.background.Resize(size)

	countSize := renderer.count.MinSize()
	available := size.Width - countSize.Width - 3*sidebarRowPadding
	renderer.label.Text = ellipsize(
		renderer.row.label,
		renderer.label.TextStyle,
		renderer.label.TextSize,
		available,
	)

	labelSize := renderer.label.MinSize()
	renderer.label.Resize(labelSize)
	renderer.label.Move(fyne.NewPos(
		sidebarRowPadding, (size.Height-labelSize.Height)/2,
	))

	renderer.count.Resize(countSize)
	renderer.count.Move(fyne.NewPos(
		size.Width-countSize.Width-sidebarRowPadding,
		(size.Height-countSize.Height)/2,
	))
}

func (renderer *sidebarRowRenderer) MinSize() fyne.Size {
	width := sidebarLabelFloor +
		renderer.count.MinSize().Width +
		3*sidebarRowPadding
	return fyne.NewSize(width, heightSidebarRow)
}

func (renderer *sidebarRowRenderer) Refresh() {
	renderer.applyState()
	renderer.Layout(renderer.row.Size())
	canvas.Refresh(renderer.row)
}

func (renderer *sidebarRowRenderer) Objects() []fyne.CanvasObject {
	return []fyne.CanvasObject{
		renderer.background, renderer.label, renderer.count,
	}
}

func (renderer *sidebarRowRenderer) Destroy() {}
