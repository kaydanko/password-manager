// Command icongen derives the application icons from logo-app.png.
//
// It does not redraw or recolour the icon. The source PNG is the authoritative
// application artwork, and this tool resamples it into the sizes each platform
// wants:
//
//   - assets/Icon.png  - square master consumed by `fyne package`
//   - assets/app.ico   - multi-resolution Windows icon for the NSIS installer
//   - winres/icons     - the same resolutions as PNGs, for go-winres
//   - the smaller copy embedded in the application interface
//
// Downscaling uses a box filter over the exact source rectangle covering each
// destination pixel. For the large reductions involved here (1254px down to
// 16px) that is the right choice: it averages every contributing source pixel,
// where a naive nearest-neighbour sample would alias the thin chrome edges of
// the mark into noise.
//
// Keeping this as a build step rather than committing derived files means the
// icons cannot silently drift from the brand asset.
package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
)

// icoSizes are the resolutions Windows selects between for the taskbar, the
// Start menu, Explorer, and the installer.
var icoSizes = []int{16, 32, 48, 64, 128, 256}

func main() {
	source := flag.String(
		"source",
		"logo-app.png",
		"path of the brand artwork to derive icons from",
	)
	output := flag.String(
		"output",
		filepath.Join("assets", "Icon.png"),
		"path of the square PNG master to write",
	)
	size := flag.Int("size", 1024, "square edge length of the PNG master")
	icoOutput := flag.String(
		"ico",
		"",
		"also write a multi-resolution Windows .ico to this path",
	)
	pngSetDirectory := flag.String(
		"png-set",
		"",
		"also write icon_<size>.png for each ICO resolution into this "+
			"directory, for tools that embed resources from PNG sources",
	)
	windowsRuntimeIcon := flag.String(
		"windows-runtime-icon",
		"",
		"also write the rounded Windows window/taskbar icon to this path",
	)
	uiMark := flag.String(
		"ui-mark",
		"",
		"also write a smaller interface copy to this path",
	)
	uiMarkSource := flag.String(
		"ui-mark-source",
		"",
		"optional transparent artwork source for the interface copy",
	)
	uiMarkSize := flag.Int(
		"ui-mark-size", 256, "square edge length of the interface mark",
	)
	flag.Parse()

	if *size <= 0 {
		fmt.Fprintln(os.Stderr, "icongen: size must be positive")
		os.Exit(1)
	}
	if *uiMarkSize <= 0 {
		fmt.Fprintln(os.Stderr, "icongen: ui-mark-size must be positive")
		os.Exit(1)
	}
	if err := run(
		*source, *output, *size,
		*icoOutput, *pngSetDirectory, *windowsRuntimeIcon,
		*uiMark, *uiMarkSource, *uiMarkSize,
	); err != nil {
		fmt.Fprintf(os.Stderr, "icongen: %v\n", err)
		os.Exit(1)
	}
}

func run(
	source, output string,
	size int,
	icoOutput, pngSetDirectory, windowsRuntimeIcon, uiMark, uiMarkSource string,
	uiMarkSize int,
) error {
	artwork, err := loadSquare(source)
	if err != nil {
		return err
	}
	// The supplied square is already the finished application icon. Preserve
	// its texture, lighting, and colour instead of reconstructing a new field.
	tile := artwork
	windowsTile := roundedWindowsIcon(tile)

	master := resample(tile, size)
	if err := writePNG(output, master); err != nil {
		return err
	}
	fmt.Printf("wrote %s (%dx%d) from %s\n", output, size, size, source)

	if icoOutput != "" {
		if err := writeICO(icoOutput, windowsTile); err != nil {
			return err
		}
		fmt.Printf("wrote %s (%d resolutions)\n", icoOutput, len(icoSizes))
	}

	if pngSetDirectory != "" {
		if err := writePNGSet(pngSetDirectory, windowsTile); err != nil {
			return err
		}
		fmt.Printf(
			"wrote %d PNGs into %s\n", len(icoSizes), pngSetDirectory,
		)
	}
	if windowsRuntimeIcon != "" {
		const runtimeIconSize = 256
		if err := writePNG(
			windowsRuntimeIcon,
			resample(windowsTile, runtimeIconSize),
		); err != nil {
			return err
		}
		fmt.Printf(
			"wrote %s (%dx%d Windows runtime icon)\n",
			windowsRuntimeIcon,
			runtimeIconSize,
			runtimeIconSize,
		)
	}

	if uiMark != "" {
		uiArtwork := artwork
		if uiMarkSource != "" {
			uiArtwork, err = loadSquare(uiMarkSource)
			if err != nil {
				return err
			}
		}
		if err := writeUIMark(uiMark, uiArtwork, uiMarkSize); err != nil {
			return err
		}
		fmt.Printf(
			"wrote %s (%dx%d)\n",
			uiMark, uiMarkSize, uiMarkSize,
		)
	}
	return nil
}

// writeUIMark emits an exact smaller copy for the application's own chrome.
func writeUIMark(path string, artwork *image.NRGBA, edge int) error {
	return writePNG(path, resample(artwork, edge))
}

// windowsCornerRadius gives the Windows tile visibly softer corners in
// Explorer, the installer, and the taskbar while keeping the logo clear.
const windowsCornerRadius = 0.25

// roundedWindowsIcon applies the same transparent corner mask to every Windows
// derivative. Masking before resampling gives the small ICO entries naturally
// antialiased edges rather than a jagged per-size cutout.
func roundedWindowsIcon(source *image.NRGBA) *image.NRGBA {
	bounds := source.Bounds()
	rounded := image.NewNRGBA(bounds)
	copy(rounded.Pix, source.Pix)

	edge := bounds.Dx()
	if edge == 0 {
		return rounded
	}
	radius := float64(edge) * windowsCornerRadius
	minimum := float64(bounds.Min.X) + radius
	maximum := float64(bounds.Max.X) - radius

	clamp := func(value float64) float64 {
		if value < minimum {
			return minimum
		}
		if value > maximum {
			return maximum
		}
		return value
	}

	for y := bounds.Min.Y; y < bounds.Max.Y; y++ {
		for x := bounds.Min.X; x < bounds.Max.X; x++ {
			centerX := float64(x) + 0.5
			centerY := float64(y-bounds.Min.Y) + 0.5
			nearestX := clamp(centerX)
			nearestY := clamp(centerY)
			distance := math.Hypot(
				centerX-nearestX,
				centerY-nearestY,
			)
			coverage := radius + 0.5 - distance
			switch {
			case coverage <= 0:
				coverage = 0
			case coverage >= 1:
				coverage = 1
			}
			offset := rounded.PixOffset(x, y)
			rounded.Pix[offset+3] = uint8(
				float64(rounded.Pix[offset+3])*coverage + 0.5,
			)
		}
	}
	return rounded
}

// writePNGSet emits one PNG per ICO resolution.
//
// go-winres builds the Windows icon group from decodable images and rejects a
// .ico input, so the same resolutions are written as separate PNGs. They come
// from the identical resampling path as the .ico, so the two cannot drift.
func writePNGSet(directory string, artwork *image.NRGBA) error {
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", directory, err)
	}
	for _, size := range icoSizes {
		name := filepath.Join(
			directory, fmt.Sprintf("icon_%d.png", size),
		)
		if err := writePNG(name, resample(artwork, size)); err != nil {
			return err
		}
	}
	return nil
}

// loadSquare decodes the artwork and centre-crops it to a square, so a source
// that is not exactly 1:1 cannot end up stretched in the icon.
func loadSquare(path string) (*image.NRGBA, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer func() { _ = file.Close() }()

	decoded, err := png.Decode(file)
	if err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}

	bounds := decoded.Bounds()
	edge := bounds.Dx()
	if bounds.Dy() < edge {
		edge = bounds.Dy()
	}
	offsetX := bounds.Min.X + (bounds.Dx()-edge)/2
	offsetY := bounds.Min.Y + (bounds.Dy()-edge)/2

	square := image.NewNRGBA(image.Rect(0, 0, edge, edge))
	for y := 0; y < edge; y++ {
		for x := 0; x < edge; x++ {
			square.Set(x, y, decoded.At(offsetX+x, offsetY+y))
		}
	}
	return square, nil
}

// resample box-filters the source down (or nearest-samples it up) to an
// edge x edge image.
func resample(source *image.NRGBA, edge int) *image.NRGBA {
	sourceEdge := source.Bounds().Dx()
	destination := image.NewNRGBA(image.Rect(0, 0, edge, edge))
	ratio := float64(sourceEdge) / float64(edge)

	for y := 0; y < edge; y++ {
		startY := int(float64(y) * ratio)
		endY := int(float64(y+1) * ratio)
		if endY <= startY {
			endY = startY + 1
		}
		for x := 0; x < edge; x++ {
			startX := int(float64(x) * ratio)
			endX := int(float64(x+1) * ratio)
			if endX <= startX {
				endX = startX + 1
			}

			var red, green, blue, alpha, samples uint64
			for sampleY := startY; sampleY < endY && sampleY < sourceEdge; sampleY++ {
				for sampleX := startX; sampleX < endX && sampleX < sourceEdge; sampleX++ {
					offset := source.PixOffset(sampleX, sampleY)
					pixel := source.Pix[offset : offset+4 : offset+4]
					red += uint64(pixel[0])
					green += uint64(pixel[1])
					blue += uint64(pixel[2])
					alpha += uint64(pixel[3])
					samples++
				}
			}
			if samples == 0 {
				continue
			}
			destination.SetNRGBA(x, y, color.NRGBA{
				R: uint8(red / samples),
				G: uint8(green / samples),
				B: uint8(blue / samples),
				A: uint8(alpha / samples),
			})
		}
	}
	return destination
}

func writePNG(path string, artwork image.Image) error {
	if directory := filepath.Dir(path); directory != "" {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			return fmt.Errorf("create output directory: %w", err)
		}
	}
	file, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	encoder := png.Encoder{CompressionLevel: png.BestCompression}
	if err := encoder.Encode(file, artwork); err != nil {
		_ = file.Close()
		return fmt.Errorf("encode %s: %w", path, err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close %s: %w", path, err)
	}
	return nil
}

// writeICO emits a Windows icon containing PNG-compressed images at each
// resolution. Vista and later accept PNG payloads inside ICO, which keeps the
// file small and avoids hand-rolling a BMP encoder with an AND mask.
func writeICO(path string, artwork *image.NRGBA) error {
	type entry struct {
		size    int
		encoded []byte
	}

	entries := make([]entry, 0, len(icoSizes))
	for _, size := range icoSizes {
		var buffer bytes.Buffer
		encoder := png.Encoder{CompressionLevel: png.BestCompression}
		if err := encoder.Encode(&buffer, resample(artwork, size)); err != nil {
			return fmt.Errorf("encode %dpx icon: %w", size, err)
		}
		entries = append(entries, entry{size: size, encoded: buffer.Bytes()})
	}

	var out bytes.Buffer
	// ICONDIR: reserved, type 1 (icon), image count.
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(entries)))

	offset := 6 + 16*len(entries)
	for _, item := range entries {
		dimension := byte(item.size)
		if item.size >= 256 {
			// 256 is encoded as 0 in the single-byte width/height fields.
			dimension = 0
		}
		out.WriteByte(dimension)                                // width
		out.WriteByte(dimension)                                // height
		out.WriteByte(0)                                        // palette
		out.WriteByte(0)                                        // reserved
		_ = binary.Write(&out, binary.LittleEndian, uint16(1))  // planes
		_ = binary.Write(&out, binary.LittleEndian, uint16(32)) // bpp
		_ = binary.Write(&out, binary.LittleEndian, uint32(len(item.encoded)))
		_ = binary.Write(&out, binary.LittleEndian, uint32(offset))
		offset += len(item.encoded)
	}
	for _, item := range entries {
		out.Write(item.encoded)
	}

	if err := os.WriteFile(path, out.Bytes(), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}
