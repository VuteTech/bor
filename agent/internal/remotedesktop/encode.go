// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package remotedesktop shows the screen of a logged-in user to an
// operator of the web console. A helper process running as that user
// asks the desktop for a screen cast through the desktop portal, reads
// the frames from PipeWire and sends the parts of the screen that
// changed as JPEG images; the agent relays them to the server.
package remotedesktop

import (
	"bytes"
	"image"
	"image/jpeg"
	"runtime"
	"sync"
)

const (
	// tileSize is the edge of the squares a frame is compared in.
	tileSize = 64
	// maxRectTiles bounds the height of one rectangle, which bounds the
	// size of one image.
	maxRectTiles = 4
	// maxImageBytes is the most one encoded rectangle may take; a larger
	// one is encoded again at a lower quality.
	maxImageBytes = 768 << 10
	// refineQuality is the JPEG quality of the second pass over areas
	// that stopped changing.
	refineQuality = 90
)

// Rect is one changed part of the screen as a JPEG image.
type Rect struct {
	X, Y, W, H int
	JPEG       []byte
}

// Encoder turns successive frames of a screen into the rectangles that
// changed. It remembers the picture the receiver has. Frames are packed
// 4 bytes per pixel without padding; the fourth byte is ignored.
type Encoder struct {
	w, h   int
	tw, th int
	// sent is the picture the receiver has.
	sent []byte
	// lossy marks the tiles the receiver has at normal quality only.
	lossy []bool
	dirty []bool
}

// span is a run of tiles in tile coordinates.
type span struct{ x0, x1, y0, y1 int }

// Encode compares frame (w x h pixels, blue first when bgr) with the
// picture the receiver has and returns what changed. A frame of another
// size than the last one is sent whole.
func (e *Encoder) Encode(frame []byte, w, h int, bgr bool, quality int) []Rect {
	if w <= 0 || h <= 0 || len(frame) < w*h*4 {
		return nil
	}
	fresh := e.w != w || e.h != h || e.sent == nil
	if fresh {
		e.w, e.h = w, h
		e.tw, e.th = (w+tileSize-1)/tileSize, (h+tileSize-1)/tileSize
		e.sent = make([]byte, w*h*4)
		e.lossy = make([]bool, e.tw*e.th)
		e.dirty = make([]bool, e.tw*e.th)
	}
	for ty := 0; ty < e.th; ty++ {
		for tx := 0; tx < e.tw; tx++ {
			e.dirty[ty*e.tw+tx] = fresh || e.tileDiffers(frame, tx, ty)
		}
	}
	spans := e.spans(e.dirty)
	for _, s := range spans {
		e.remember(frame, s)
		for ty := s.y0; ty < s.y1; ty++ {
			for tx := s.x0; tx < s.x1; tx++ {
				e.lossy[ty*e.tw+tx] = true
			}
		}
	}
	return e.encode(spans, bgr, quality)
}

// Refine returns the areas the receiver has at normal quality only, at a
// high quality. It is called when the screen has stopped changing.
func (e *Encoder) Refine(bgr bool) []Rect {
	if e.sent == nil {
		return nil
	}
	spans := e.spans(e.lossy)
	for i := range e.lossy {
		e.lossy[i] = false
	}
	return e.encode(spans, bgr, refineQuality)
}

// Pending reports whether Refine has anything to send.
func (e *Encoder) Pending() bool {
	for _, l := range e.lossy {
		if l {
			return true
		}
	}
	return false
}

// Reset forgets the picture of the receiver; the next frame is sent
// whole.
func (e *Encoder) Reset() { e.sent = nil }

func (e *Encoder) tileBounds(tx, ty int) (x0, y0, x1, y1 int) {
	x0, y0 = tx*tileSize, ty*tileSize
	x1, y1 = min(x0+tileSize, e.w), min(y0+tileSize, e.h)
	return
}

func (e *Encoder) tileDiffers(frame []byte, tx, ty int) bool {
	x0, y0, x1, y1 := e.tileBounds(tx, ty)
	for y := y0; y < y1; y++ {
		a, b := (y*e.w+x0)*4, (y*e.w+x1)*4
		if !bytes.Equal(frame[a:b], e.sent[a:b]) {
			return true
		}
	}
	return false
}

// spans merges marked tiles into rectangles: runs along a row, joined
// with the same run in the rows below up to maxRectTiles.
func (e *Encoder) spans(marked []bool) []span {
	var out []span
	open := map[[2]int]int{} // run -> index in out
	for ty := 0; ty < e.th; ty++ {
		next := map[[2]int]int{}
		for tx := 0; tx < e.tw; {
			if !marked[ty*e.tw+tx] {
				tx++
				continue
			}
			x0 := tx
			for tx < e.tw && marked[ty*e.tw+tx] {
				tx++
			}
			key := [2]int{x0, tx}
			if i, ok := open[key]; ok && out[i].y1-out[i].y0 < maxRectTiles {
				out[i].y1 = ty + 1
				next[key] = i
				continue
			}
			out = append(out, span{x0: x0, x1: tx, y0: ty, y1: ty + 1})
			next[key] = len(out) - 1
		}
		open = next
	}
	return out
}

func (e *Encoder) pixels(s span) (x0, y0, x1, y1 int) {
	x0, y0 = s.x0*tileSize, s.y0*tileSize
	x1, y1 = min(s.x1*tileSize, e.w), min(s.y1*tileSize, e.h)
	return
}

func (e *Encoder) remember(frame []byte, s span) {
	x0, y0, x1, y1 := e.pixels(s)
	for y := y0; y < y1; y++ {
		a, b := (y*e.w+x0)*4, (y*e.w+x1)*4
		copy(e.sent[a:b], frame[a:b])
	}
}

// encode makes the images of spans from the remembered picture, several
// at a time.
func (e *Encoder) encode(spans []span, bgr bool, quality int) []Rect {
	if len(spans) == 0 {
		return nil
	}
	out := make([]Rect, len(spans))
	workers := min(max(runtime.NumCPU()/2, 1), 4, len(spans))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var buf bytes.Buffer
			var img image.RGBA
			for i := range jobs {
				out[i] = e.image(spans[i], bgr, quality, &img, &buf)
			}
		}()
	}
	for i := range spans {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return out
}

func (e *Encoder) image(s span, bgr bool, quality int, img *image.RGBA, buf *bytes.Buffer) Rect {
	x0, y0, x1, y1 := e.pixels(s)
	w, h := x1-x0, y1-y0
	if cap(img.Pix) < w*h*4 {
		img.Pix = make([]byte, w*h*4)
	}
	img.Pix, img.Stride, img.Rect = img.Pix[:w*h*4], w*4, image.Rect(0, 0, w, h)
	for y := range h {
		src := e.sent[((y0+y)*e.w+x0)*4 : ((y0+y)*e.w+x1)*4]
		dst := img.Pix[y*w*4 : (y+1)*w*4]
		if bgr {
			for i := 0; i < len(src); i += 4 {
				dst[i], dst[i+1], dst[i+2], dst[i+3] = src[i+2], src[i+1], src[i], 0xff
			}
		} else {
			for i := 0; i < len(src); i += 4 {
				dst[i], dst[i+1], dst[i+2], dst[i+3] = src[i], src[i+1], src[i+2], 0xff
			}
		}
	}
	for q := quality; ; q /= 2 {
		buf.Reset()
		// The encoder fails only when the writer does, and this one
		// cannot.
		_ = jpeg.Encode(buf, img, &jpeg.Options{Quality: max(q, 1)})
		if buf.Len() <= maxImageBytes || q <= 5 {
			break
		}
	}
	return Rect{X: x0, Y: y0, W: w, H: h, JPEG: append([]byte(nil), buf.Bytes()...)}
}

// Shrink copies a frame of w x h pixels with the given stride into dst
// as a packed frame, scaled down by a whole factor (1 keeps the size),
// and returns it with its size. Pixels are averaged.
func Shrink(dst, src []byte, stride, w, h, factor int) (out []byte, ow, oh int) {
	if factor < 1 {
		factor = 1
	}
	ow, oh = w/factor, h/factor
	if cap(dst) < ow*oh*4 {
		dst = make([]byte, ow*oh*4)
	}
	dst = dst[:ow*oh*4]
	if factor == 1 {
		for y := range h {
			copy(dst[y*w*4:(y+1)*w*4], src[y*stride:y*stride+w*4])
		}
		return dst, ow, oh
	}
	area := uint32(factor * factor) //nolint:gosec // a small scale factor
	for y := range oh {
		for x := range ow {
			var c0, c1, c2 uint32
			for dy := range factor {
				row := src[(y*factor+dy)*stride+x*factor*4:]
				for dx := range factor {
					p := row[dx*4 : dx*4+3 : dx*4+3]
					c0, c1, c2 = c0+uint32(p[0]), c1+uint32(p[1]), c2+uint32(p[2])
				}
			}
			o := (y*ow + x) * 4
			dst[o], dst[o+1], dst[o+2], dst[o+3] = byte(c0/area), byte(c1/area), byte(c2/area), 0xff //nolint:gosec // averages of bytes
		}
	}
	return dst, ow, oh
}

// ShrinkFactor is the whole factor that brings the longer side of a
// screen to at most maxSide; 0 for maxSide means no limit.
func ShrinkFactor(w, h, maxSide int) int {
	if maxSide <= 0 {
		return 1
	}
	return max((max(w, h)+maxSide-1)/maxSide, 1)
}
