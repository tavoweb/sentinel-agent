//go:build !windows
// +build !windows

package desktop

import (
	"bytes"
	"image"
	"image/color"
	"image/draw"
	"image/jpeg"
)

func GetScreenSize() (int, int) {
	return 1280, 720
}

func GetMonitors() []MonitorInfo {
	return []MonitorInfo{
		{
			Index:     1,
			Name:      "Display 1 (Primary)",
			X:         0,
			Y:         0,
			Width:     1280,
			Height:    720,
			IsPrimary: true,
		},
	}
}

func CaptureScreenJPEG(quality int, displayIndex int, maxWidth int) ([]byte, int, int, []MonitorInfo, error) {
	w, h := 1280, 720
	if maxWidth > 0 && w > maxWidth {
		h = (h * maxWidth) / w
		w = maxWidth
	}
	img := image.NewRGBA(image.Rect(0, 0, w, h))

	// Fill with a dark slate background
	draw.Draw(img, img.Bounds(), &image.Uniform{color.RGBA{15, 23, 42, 255}}, image.Point{}, draw.Src)

	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 70}); err != nil {
		return nil, 0, 0, nil, err
	}
	return buf.Bytes(), w, h, GetMonitors(), nil
}

func CaptureScreenBinary(quality int, displayIndex int, maxWidth int, forceFull bool) ([]byte, int, int, []MonitorInfo, error) {
	jpegBytes, w, h, monitors, err := CaptureScreenJPEG(quality, displayIndex, maxWidth)
	if err != nil {
		return nil, w, h, monitors, err
	}
	if len(jpegBytes) == 0 || string(jpegBytes) == "NO_CHANGE" {
		return nil, w, h, monitors, nil
	}
	return PackFullJPEG(jpegBytes, w, h), w, h, monitors, nil
}

func InjectInput(ev InputEvent) error {
	return nil
}

func RunWorker(port int) {}


