// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package remotedesktop

import (
	"bytes"
	"image"
	"image/jpeg"
	"testing"
)

// solid makes a packed frame of one color (blue first).
func solid(w, h int, b, g, r byte) []byte {
	f := make([]byte, w*h*4)
	for i := 0; i < len(f); i += 4 {
		f[i], f[i+1], f[i+2] = b, g, r
	}
	return f
}

func fill(f []byte, w, x0, y0, x1, y1 int, b, g, r byte) {
	for y := y0; y < y1; y++ {
		for x := x0; x < x1; x++ {
			o := (y*w + x) * 4
			f[o], f[o+1], f[o+2] = b, g, r
		}
	}
}

func decode(t *testing.T, r Rect) image.Image {
	t.Helper()
	img, err := jpeg.Decode(bytes.NewReader(r.JPEG))
	if err != nil {
		t.Fatalf("rect %+v is not a JPEG: %v", r, err)
	}
	if b := img.Bounds(); b.Dx() != r.W || b.Dy() != r.H {
		t.Fatalf("image is %dx%d, rect says %dx%d", b.Dx(), b.Dy(), r.W, r.H)
	}
	return img
}

func area(rects []Rect) int {
	n := 0
	for _, r := range rects {
		n += r.W * r.H
	}
	return n
}

func TestEncoderSendsOnlyWhatChanged(t *testing.T) {
	const w, h = 300, 200 // not a multiple of the tile size
	var e Encoder
	frame := solid(w, h, 10, 20, 200)

	first := e.Encode(frame, w, h, true, 75)
	if area(first) != w*h {
		t.Fatalf("the first frame covers %d pixels, want all %d", area(first), w*h)
	}
	// Blue first in the frame: the image must come out red.
	r, g, b, _ := decode(t, first[0]).At(5, 5).RGBA()
	if r>>8 < 180 || g>>8 > 60 || b>>8 > 60 {
		t.Fatalf("pixel = %d,%d,%d, want mostly red: the channels are swapped", r>>8, g>>8, b>>8)
	}

	if again := e.Encode(frame, w, h, true, 75); len(again) != 0 {
		t.Fatalf("an unchanged frame produced %d rectangles", len(again))
	}

	// A change inside one tile, at the right edge where the tile is cut.
	fill(frame, w, 290, 70, 295, 75, 255, 255, 255)
	changed := e.Encode(frame, w, h, true, 75)
	if len(changed) != 1 {
		t.Fatalf("one changed tile produced %d rectangles", len(changed))
	}
	if c := changed[0]; c.X != 256 || c.Y != 64 || c.W != 44 || c.H != 64 {
		t.Fatalf("rect = %+v, want the cut tile at 256,64 44x64", c)
	}
	decode(t, changed[0])

	// A resize sends everything again.
	small := solid(128, 64, 0, 0, 0)
	if all := e.Encode(small, 128, 64, true, 75); area(all) != 128*64 {
		t.Fatalf("after a resize %d pixels were sent, want all", area(all))
	}
}

func TestEncoderMergesAndBoundsRectangles(t *testing.T) {
	const w, h = 640, 640
	var e Encoder
	frame := solid(w, h, 0, 0, 0)
	e.Encode(frame, w, h, false, 75)

	// Two tiles wide, six tiles tall: one run per row, joined downwards
	// up to the limit.
	fill(frame, w, 64, 64, 192, 448, 9, 9, 9)
	rects := e.Encode(frame, w, h, false, 75)
	if len(rects) != 2 {
		t.Fatalf("got %d rectangles, want 2: %+v", len(rects), rects)
	}
	for _, r := range rects {
		if r.W != 128 || r.H > maxRectTiles*tileSize {
			t.Fatalf("rect %+v, want 128 wide and at most %d tall", r, maxRectTiles*tileSize)
		}
	}
	if area(rects) != 128*384 {
		t.Fatalf("rectangles cover %d pixels, want %d", area(rects), 128*384)
	}
}

func TestEncoderRefinesOnce(t *testing.T) {
	const w, h = 128, 128
	var e Encoder
	frame := solid(w, h, 1, 2, 3)
	e.Encode(frame, w, h, true, 40)
	if !e.Pending() {
		t.Fatal("nothing to refine after a frame at normal quality")
	}
	if got := e.Refine(true); area(got) != w*h {
		t.Fatalf("refine covers %d pixels, want all", area(got))
	}
	if e.Pending() || len(e.Refine(true)) != 0 {
		t.Fatal("refined twice")
	}
	fill(frame, w, 0, 0, 4, 4, 200, 200, 200)
	e.Encode(frame, w, h, true, 40)
	if got := e.Refine(true); area(got) != 64*64 {
		t.Fatalf("refine after one changed tile covers %d pixels, want one tile", area(got))
	}
}

func TestEncoderRejectsShortFrame(t *testing.T) {
	var e Encoder
	if got := e.Encode(make([]byte, 10), 100, 100, true, 75); got != nil {
		t.Fatalf("a short frame produced %d rectangles", len(got))
	}
}

func TestShrink(t *testing.T) {
	// 4x2 pixels with a stride longer than the row.
	const w, h, stride = 4, 2, 20
	src := make([]byte, stride*h)
	for y := range h {
		for x := range w {
			src[y*stride+x*4] = byte(x * 10)
		}
	}
	same, ow, oh := Shrink(nil, src, stride, w, h, 1)
	if ow != 4 || oh != 2 || same[4] != 10 || same[4*4+8] != 20 {
		t.Fatalf("factor 1: %dx%d %v", ow, oh, same)
	}
	half, ow, oh := Shrink(nil, src, stride, w, h, 2)
	if ow != 2 || oh != 1 || half[0] != 5 || half[4] != 25 {
		t.Fatalf("factor 2: %dx%d %v, want the averages 5 and 25", ow, oh, half)
	}
	for _, tt := range []struct{ w, h, max, want int }{
		{1280, 800, 1920, 1}, {1920, 1080, 1920, 1}, {2560, 1440, 1920, 2}, {3840, 2160, 1920, 2}, {5120, 1440, 1920, 3}, {800, 600, 0, 1},
	} {
		if got := ShrinkFactor(tt.w, tt.h, tt.max); got != tt.want {
			t.Errorf("ShrinkFactor(%d, %d, %d) = %d, want %d", tt.w, tt.h, tt.max, got, tt.want)
		}
	}
}

func BenchmarkEncodeFullFrame(b *testing.B) {
	const w, h = 1920, 1080
	frame := make([]byte, w*h*4)
	for i := range frame {
		frame[i] = byte(i * 7 >> 3)
	}
	var e Encoder
	b.SetBytes(int64(len(frame)))
	for b.Loop() {
		e.Reset()
		e.Encode(frame, w, h, true, 75)
	}
}

func BenchmarkCompareUnchanged(b *testing.B) {
	const w, h = 1920, 1080
	frame := make([]byte, w*h*4)
	var e Encoder
	e.Encode(frame, w, h, true, 75)
	b.SetBytes(int64(len(frame)))
	for b.Loop() {
		e.Encode(frame, w, h, true, 75)
	}
}
