// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package services

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"testing"
)

func TestRenderTOTPQR(t *testing.T) {
	const secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

	tests := []struct {
		name     string
		username string
		alg      string
	}{
		{name: "plain username", username: "alice", alg: "SHA256"},
		{name: "email username", username: "alice@example.com", alg: "SHA512"},
		{name: "username with reserved characters", username: "a b?c#d&e", alg: "SHA1"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := renderTOTPQR(tt.username, tt.alg, secret)
			if err != nil {
				t.Fatalf("renderTOTPQR: %v", err)
			}

			img, err := png.Decode(bytes.NewReader(data))
			if err != nil {
				t.Fatalf("decode png: %v", err)
			}

			want := qrImageSize + 2*qrQuietZone
			if b := img.Bounds(); b.Dx() != want || b.Dy() != want {
				t.Fatalf("image size = %dx%d, want %dx%d", b.Dx(), b.Dy(), want, want)
			}

			// The quiet zone must be white on every edge.
			for _, p := range []image.Point{
				{0, 0}, {want - 1, 0}, {0, want - 1}, {want - 1, want - 1},
				{qrQuietZone - 1, want / 2}, {want / 2, qrQuietZone - 1},
			} {
				if g := color.GrayModel.Convert(img.At(p.X, p.Y)).(color.Gray); g.Y != 0xff {
					t.Errorf("pixel %v = %d, want white", p, g.Y)
				}
			}

		})
	}
}

func TestRenderTextQR(t *testing.T) {
	decode := func(text string) image.Image {
		t.Helper()
		data, err := RenderTextQR(text)
		if err != nil {
			t.Fatalf("RenderTextQR(%q): %v", text, err)
		}
		img, err := png.Decode(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("decode PNG: %v", err)
		}
		return img
	}
	const key = "cbhdijkf-hglrlbfv-jtcduvtn-grhnnvil-gkdkecrl-ivnbhrcd-ucfjkkeb-ghtuhjcj"
	img := decode(key)
	want := qrImageSize + 2*qrQuietZone
	if b := img.Bounds(); b.Dx() != want || b.Dy() != want {
		t.Errorf("size = %dx%d, want %dx%d", b.Dx(), b.Dy(), want, want)
	}
	// The quiet zone is white, the code inside it has dark modules.
	if r, g, b, _ := img.At(qrQuietZone/2, qrQuietZone/2).RGBA(); r != 0xffff || g != 0xffff || b != 0xffff {
		t.Error("quiet zone is not white")
	}
	dark := false
	other := decode("another-key")
	differs := false
	for y := 0; y < want; y += 4 {
		for x := 0; x < want; x += 4 {
			if color.GrayModel.Convert(img.At(x, y)).(color.Gray).Y == 0 {
				dark = true
			}
			if img.At(x, y) != other.At(x, y) {
				differs = true
			}
		}
	}
	if !dark {
		t.Error("the code has no dark modules")
	}
	if !differs {
		t.Error("two different texts rendered the same code")
	}
}
