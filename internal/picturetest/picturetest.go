// SPDX-License-Identifier: Apache-2.0

// Package picturetest makes pictures for the tests of the fort icon.
package picturetest

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"testing"
)

// Secret is in the metadata that WithText and WithExif add.
const Secret = "GPS 51.5N 0.1W"

// The colors of the pictures: Side left and right of the largest square in the
// middle, and in the square Left and Right of its center.
var (
	Side  = color.NRGBA{R: 255, A: 255}
	Left  = color.NRGBA{G: 200, A: 255}
	Right = color.NRGBA{B: 220, A: 255}
)

// Picture returns a picture with the colors above.
func Picture(w, h int) *image.NRGBA {
	m := image.NewNRGBA(image.Rect(0, 0, w, h))
	side := min(w, h)
	left := (w - side) / 2
	for y := range h {
		for x := range w {
			c := Side
			switch {
			case x >= left && x < left+side/2:
				c = Left
			case x >= left+side/2 && x < left+side:
				c = Right
			}
			m.SetNRGBA(x, y, c)
		}
	}
	return m
}

// PNG returns Picture as a PNG.
func PNG(t testing.TB, w, h int) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := png.Encode(&out, Picture(w, h)); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// JPEG returns Picture as a JPEG.
func JPEG(t testing.TB, w, h int) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := jpeg.Encode(&out, Picture(w, h), &jpeg.Options{Quality: 95}); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// WebP returns a lossless WebP of this size that is Left in its left half and
// Right in the other.
func WebP(w, h int) []byte { return RIFF(Chunk("VP8L", VP8L(w, h))) }

// PNGChunk returns one chunk of a PNG.
func PNGChunk(kind string, data []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(data)))
	out = append(append(out, kind...), data...)
	return binary.BigEndian.AppendUint32(out, crc32.ChecksumIEEE(out[4:]))
}

// AfterIHDR inserts chunks into a PNG, after its first one.
func AfterIHDR(picture []byte, chunks ...[]byte) []byte {
	const end = 8 + 12 + 13
	return bytes.Join([][]byte{picture[:end], bytes.Join(chunks, nil), picture[end:]}, nil)
}

// WithText adds a tEXt chunk with Secret to a PNG.
func WithText(picture []byte) []byte {
	return AfterIHDR(picture, PNGChunk("tEXt", []byte("Comment\x00"+Secret)))
}

// WithExif adds an APP1 segment with Secret to a JPEG.
func WithExif(picture []byte) []byte {
	data := "Exif\x00\x00" + Secret
	segment := binary.BigEndian.AppendUint16([]byte{0xff, 0xe1}, uint16(len(data)+2))
	return bytes.Join([][]byte{picture[:2], segment, []byte(data), picture[2:]}, nil)
}

// EmptyPNG returns a PNG whose header claims this size, without pixels.
func EmptyPNG(w, h int) []byte {
	header := binary.BigEndian.AppendUint32(nil, uint32(w))
	header = append(binary.BigEndian.AppendUint32(header, uint32(h)), 8, 6, 0, 0, 0)
	return bytes.Join([][]byte{[]byte("\x89PNG\r\n\x1a\n"), PNGChunk("IHDR", header), PNGChunk("IDAT", nil), PNGChunk("IEND", nil)}, nil)
}

// RIFF returns the WebP with these chunks.
func RIFF(chunks ...[]byte) []byte {
	body := append([]byte("WEBP"), bytes.Join(chunks, nil)...)
	return append(binary.LittleEndian.AppendUint32([]byte("RIFF"), uint32(len(body))), body...)
}

// Chunk returns one chunk of a WebP.
func Chunk(kind string, data []byte) []byte {
	out := append(binary.LittleEndian.AppendUint32([]byte(kind), uint32(len(data))), data...)
	if len(data)%2 == 1 {
		out = append(out, 0)
	}
	return out
}

// VP8X returns the chunk that gives a WebP a canvas of this size and these flags.
func VP8X(flags byte, w, h int) []byte {
	w, h = w-1, h-1
	return Chunk("VP8X", []byte{flags, 0, 0, 0, byte(w), byte(w >> 8), byte(w >> 16), byte(h), byte(h >> 8), byte(h >> 16)})
}

// VP8L returns the bitstream of WebP: each channel has a prefix code of one or two
// values, so that a pixel takes one bit for each channel where the colors differ.
func VP8L(w, h int) []byte {
	var out []byte
	used := 0 // bits
	put := func(v uint32, bits int) {
		for i := range bits {
			if used%8 == 0 {
				out = append(out, 0)
			}
			out[used/8] |= byte(v>>i&1) << (used % 8)
			used++
		}
	}
	put(0x2f, 8)
	put(uint32(w-1), 14)
	put(uint32(h-1), 14)
	put(1, 1) // has alpha
	put(0, 3) // version
	put(0, 3) // no transform, no color cache, one group of codes

	channels := [][2]uint8{{Left.G, Right.G}, {Left.R, Right.R}, {Left.B, Right.B}, {Left.A, Right.A}}
	for _, c := range channels {
		low, high := min(c[0], c[1]), max(c[0], c[1])
		put(1, 1) // a simple code
		if low == high {
			put(0, 1) // one value
		} else {
			put(1, 1) // two
		}
		put(1, 1) // values of 8 bits
		put(uint32(low), 8)
		if low != high {
			put(uint32(high), 8)
		}
	}
	put(1, 4) // distances, which aren't used: a simple code of the one value 0

	for range h {
		for x := range w {
			half := 0
			if x >= w/2 {
				half = 1
			}
			for _, c := range channels {
				if c[0] != c[1] && c[half] == max(c[0], c[1]) {
					put(1, 1)
				} else if c[0] != c[1] {
					put(0, 1)
				}
			}
		}
	}
	return out
}
