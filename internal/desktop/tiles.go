package desktop

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/jpeg"
	"runtime"
	"sync"
)

const (
	BinaryMagic     byte = 0x53 // 'S' for Sentinel
	FrameTypeFull   byte = 0x01
	FrameTypeTiles  byte = 0x02
	DefaultTileSize int  = 128
)

type dirtyTile struct {
	x, y, w, h int
	data       []byte
}

// TileDiffer tracks the previous RGBA frame and encodes only changed 128x128 tiles
// into a compact binary packet (zero Base64, zero JSON overhead).
type TileDiffer struct {
	mu      sync.Mutex
	prevPix []byte
	width   int
	height  int
}

func (d *TileDiffer) Reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.prevPix = nil
	d.width = 0
	d.height = 0
}

// PackFullJPEG wraps a single full-frame JPEG into the Sentinel binary wire format.
func PackFullJPEG(jpegBytes []byte, width, height int) []byte {
	out := make([]byte, 8+12+len(jpegBytes))
	out[0] = BinaryMagic
	out[1] = FrameTypeFull
	binary.BigEndian.PutUint16(out[2:4], uint16(width))
	binary.BigEndian.PutUint16(out[4:6], uint16(height))
	binary.BigEndian.PutUint16(out[6:8], 1)

	binary.BigEndian.PutUint16(out[8:10], 0)
	binary.BigEndian.PutUint16(out[10:12], 0)
	binary.BigEndian.PutUint16(out[12:14], uint16(width))
	binary.BigEndian.PutUint16(out[14:16], uint16(height))
	binary.BigEndian.PutUint32(out[16:20], uint32(len(jpegBytes)))
	copy(out[20:], jpegBytes)
	return out
}

// EncodeRGBA diffs img against the previous frame and produces either:
//   - (nil, true, nil) when nothing changed,
//   - a single Full JPEG binary frame if >55% of tiles changed or forceFull is true,
//   - a compact Dirty-Tile binary frame containing only modified 128x128 regions.
func (d *TileDiffer) EncodeRGBA(img *image.RGBA, quality int, forceFull bool) ([]byte, bool, error) {
	if img == nil {
		return nil, true, nil
	}
	w := img.Bounds().Dx()
	h := img.Bounds().Dy()
	if w <= 0 || h <= 0 {
		return nil, true, nil
	}
	if quality < 20 {
		quality = 20
	}
	if quality > 95 {
		quality = 95
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	bufSize := w * h * 4
	if forceFull || d.prevPix == nil || d.width != w || d.height != h || len(d.prevPix) != bufSize {
		if len(d.prevPix) != bufSize {
			d.prevPix = make([]byte, bufSize)
		}
		copy(d.prevPix, img.Pix[:bufSize])
		d.width = w
		d.height = h

		var buf bytes.Buffer
		buf.Grow(bufSize / 10)
		if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: quality}); err != nil {
			return nil, false, err
		}
		return PackFullJPEG(buf.Bytes(), w, h), false, nil
	}

	tileSize := DefaultTileSize
	cols := (w + tileSize - 1) / tileSize
	rows := (h + tileSize - 1) / tileSize
	totalTiles := cols * rows

	type rectBox struct{ x, y, w, h int }
	dirtyRects := make([]rectBox, 0, 16)
	stride := img.Stride

	for ty := 0; ty < h; ty += tileSize {
		th := tileSize
		if ty+th > h {
			th = h - ty
		}
		for tx := 0; tx < w; tx += tileSize {
			tw := tileSize
			if tx+tw > w {
				tw = w - tx
			}

			changed := false
			rowBytes := tw * 4
			for ry := 0; ry < th; ry++ {
				off := (ty+ry)*stride + tx*4
				if !bytes.Equal(img.Pix[off:off+rowBytes], d.prevPix[off:off+rowBytes]) {
					changed = true
					break
				}
			}

			if changed {
				dirtyRects = append(dirtyRects, rectBox{x: tx, y: ty, w: tw, h: th})
				// Update prevPix for this tile
				for ry := 0; ry < th; ry++ {
					off := (ty+ry)*stride + tx*4
					copy(d.prevPix[off:off+rowBytes], img.Pix[off:off+rowBytes])
				}
			}
		}
	}

	if len(dirtyRects) == 0 {
		return nil, true, nil
	}

	// If more than 55% of the screen changed, a single full JPEG is smaller and faster to decode
	if len(dirtyRects)*100 > totalTiles*55 {
		var buf bytes.Buffer
		buf.Grow(bufSize / 10)
		if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: quality}); err != nil {
			return nil, false, err
		}
		return PackFullJPEG(buf.Bytes(), w, h), false, nil
	}

	// Encode only the dirty tiles — parallelize across CPU cores when >= 4 tiles changed
	encoded := make([]dirtyTile, len(dirtyRects))
	if len(dirtyRects) >= 4 {
		workers := runtime.NumCPU()
		if workers > 6 {
			workers = 6
		}
		if workers < 2 {
			workers = 2
		}
		jobs := make(chan int, len(dirtyRects))
		for i := range dirtyRects {
			jobs <- i
		}
		close(jobs)

		var wg sync.WaitGroup
		wg.Add(workers)
		for wIdx := 0; wIdx < workers; wIdx++ {
			go func() {
				defer wg.Done()
				var tileBuf bytes.Buffer
				for i := range jobs {
					r := dirtyRects[i]
					tileBuf.Reset()
					sub := img.SubImage(image.Rect(r.x, r.y, r.x+r.w, r.y+r.h))
					if err := jpeg.Encode(&tileBuf, sub, &jpeg.Options{Quality: quality}); err != nil {
						continue
					}
					b := make([]byte, tileBuf.Len())
					copy(b, tileBuf.Bytes())
					encoded[i] = dirtyTile{x: r.x, y: r.y, w: r.w, h: r.h, data: b}
				}
			}()
		}
		wg.Wait()
	} else {
		var tileBuf bytes.Buffer
		for i, r := range dirtyRects {
			tileBuf.Reset()
			sub := img.SubImage(image.Rect(r.x, r.y, r.x+r.w, r.y+r.h))
			if err := jpeg.Encode(&tileBuf, sub, &jpeg.Options{Quality: quality}); err != nil {
				continue
			}
			b := make([]byte, tileBuf.Len())
			copy(b, tileBuf.Bytes())
			encoded[i] = dirtyTile{x: r.x, y: r.y, w: r.w, h: r.h, data: b}
		}
	}

	valid := encoded[:0]
	totalPayload := 8
	for _, t := range encoded {
		if len(t.data) > 0 {
			valid = append(valid, t)
			totalPayload += 12 + len(t.data)
		}
	}
	encoded = valid

	if len(encoded) == 0 {
		return nil, true, nil
	}

	out := make([]byte, totalPayload)
	out[0] = BinaryMagic
	out[1] = FrameTypeTiles
	binary.BigEndian.PutUint16(out[2:4], uint16(w))
	binary.BigEndian.PutUint16(out[4:6], uint16(h))
	binary.BigEndian.PutUint16(out[6:8], uint16(len(encoded)))

	offset := 8
	for _, t := range encoded {
		binary.BigEndian.PutUint16(out[offset:offset+2], uint16(t.x))
		binary.BigEndian.PutUint16(out[offset+2:offset+4], uint16(t.y))
		binary.BigEndian.PutUint16(out[offset+4:offset+6], uint16(t.w))
		binary.BigEndian.PutUint16(out[offset+6:offset+8], uint16(t.h))
		binary.BigEndian.PutUint32(out[offset+8:offset+12], uint32(len(t.data)))
		copy(out[offset+12:offset+12+len(t.data)], t.data)
		offset += 12 + len(t.data)
	}

	return out, false, nil
}
