package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"testing"
)

func TestRunRoundsWindowsPNGAndICOAssets(t *testing.T) {
	directory := t.TempDir()
	sourcePath := filepath.Join(directory, "source.png")
	source := image.NewNRGBA(image.Rect(0, 0, 256, 256))
	for offset := 0; offset < len(source.Pix); offset += 4 {
		copy(source.Pix[offset:offset+4], []byte{25, 20, 18, 255})
	}
	if err := writePNG(sourcePath, source); err != nil {
		t.Fatalf("write source: %v", err)
	}

	masterPath := filepath.Join(directory, "Icon.png")
	icoPath := filepath.Join(directory, "app.ico")
	pngSetPath := filepath.Join(directory, "icons")
	runtimeIconPath := filepath.Join(directory, "windows_app_icon.png")
	if err := run(
		sourcePath,
		masterPath,
		256,
		icoPath,
		pngSetPath,
		runtimeIconPath,
		"",
		"",
		64,
	); err != nil {
		t.Fatalf("run() error = %v", err)
	}

	pngFile, err := os.Open(filepath.Join(pngSetPath, "icon_256.png"))
	if err != nil {
		t.Fatalf("open Windows PNG: %v", err)
	}
	pngIcon, err := png.Decode(pngFile)
	_ = pngFile.Close()
	if err != nil {
		t.Fatalf("decode Windows PNG: %v", err)
	}
	assertRoundedIcon(t, pngIcon)

	runtimeFile, err := os.Open(runtimeIconPath)
	if err != nil {
		t.Fatalf("open Windows runtime icon: %v", err)
	}
	runtimeIcon, err := png.Decode(runtimeFile)
	_ = runtimeFile.Close()
	if err != nil {
		t.Fatalf("decode Windows runtime icon: %v", err)
	}
	assertRoundedIcon(t, runtimeIcon)

	icoData, err := os.ReadFile(icoPath)
	if err != nil {
		t.Fatalf("read ICO: %v", err)
	}
	if len(icoData) < 22 {
		t.Fatalf("ICO is too short: %d bytes", len(icoData))
	}
	firstImageOffset := binary.LittleEndian.Uint32(icoData[18:22])
	if int(firstImageOffset) >= len(icoData) {
		t.Fatalf("ICO image offset %d is outside file", firstImageOffset)
	}
	icoIcon, err := png.Decode(bytes.NewReader(icoData[firstImageOffset:]))
	if err != nil {
		t.Fatalf("decode ICO payload: %v", err)
	}
	assertRoundedIcon(t, icoIcon)
}

func TestRoundedWindowsIconUsesPronouncedCornerRadius(t *testing.T) {
	source := image.NewNRGBA(image.Rect(0, 0, 256, 256))
	for offset := 0; offset < len(source.Pix); offset += 4 {
		copy(source.Pix[offset:offset+4], []byte{25, 20, 18, 255})
	}

	icon := roundedWindowsIcon(source)
	_, _, _, shoulderAlpha := icon.At(48, 0).RGBA()
	if shoulderAlpha > 0x2000 {
		t.Fatalf(
			"top shoulder alpha = %d, want transparent for pronounced corners",
			shoulderAlpha,
		)
	}
	_, _, _, topCenterAlpha := icon.At(128, 0).RGBA()
	if topCenterAlpha != uint32(color.Alpha{A: 255}.A)*0x101 {
		t.Fatalf("top center alpha = %d, want opaque", topCenterAlpha)
	}
}

func assertRoundedIcon(t *testing.T, icon image.Image) {
	t.Helper()
	bounds := icon.Bounds()
	_, _, _, cornerAlpha := icon.At(bounds.Min.X, bounds.Min.Y).RGBA()
	if cornerAlpha > 0x2000 {
		t.Fatalf("corner alpha = %d, want mostly transparent", cornerAlpha)
	}
	_, _, _, centerAlpha := icon.At(
		bounds.Min.X+bounds.Dx()/2,
		bounds.Min.Y+bounds.Dy()/2,
	).RGBA()
	if centerAlpha != uint32(color.Alpha{A: 255}.A)*0x101 {
		t.Fatalf("center alpha = %d, want opaque", centerAlpha)
	}
}
