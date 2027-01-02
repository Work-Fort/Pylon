// SPDX-License-Identifier: Apache-2.0
package forticon_test

import (
	"bytes"
	"image"
	"image/color"
	"image/gif"
	"image/png"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/forticon"
	"github.com/Work-Fort/Pylon/internal/picturetest"
)

// near reports whether two colors look alike, as after a lossy encoding.
func near(a, b color.Color) bool {
	r1, g1, b1, a1 := a.RGBA()
	r2, g2, b2, a2 := b.RGBA()
	for _, d := range []int{int(r1) - int(r2), int(g1) - int(g2), int(b1) - int(b2), int(a1) - int(a2)} {
		if max(d, -d) > 12<<8 {
			return false
		}
	}
	return true
}

func TestNormalize(t *testing.T) {
	hashes := map[string]string{}
	for name, data := range map[string][]byte{
		"PNG":             picturetest.WithText(picturetest.PNG(t, 900, 600)),
		"wide PNG":        picturetest.PNG(t, 300, 40),
		"smallest PNG":    picturetest.PNG(t, 16, 16),
		"largest side":    picturetest.PNG(t, 4096, 20),
		"JPEG":            picturetest.WithExif(picturetest.JPEG(t, 640, 480)),
		"WebP":            picturetest.WebP(200, 200),
		"extended WebP":   picturetest.RIFF(picturetest.VP8X(1<<3, 200, 200), picturetest.Chunk("VP8L", picturetest.VP8L(200, 200)), picturetest.Chunk("EXIF", []byte(picturetest.Secret))),
		"JPEG with zeros": bytes.Replace(picturetest.JPEG(t, 64, 64), []byte{0xff, 0xdb}, []byte{0xff, 0xff, 0xdb}, 1),
	} {
		t.Run(name, func(t *testing.T) {
			images, hash, err := forticon.Normalize(data)
			if err != nil {
				t.Fatal(err)
			}
			if len(images) != len(domain.FortIconSizes()) || len(hash) != 64 || strings.ToLower(hash) != hash {
				t.Errorf("%d sizes, hash %q", len(images), hash)
			}
			for _, size := range domain.FortIconSizes() {
				if bytes.Contains(images[size], []byte(picturetest.Secret)) || bytes.Contains(images[size], []byte("tEXt")) {
					t.Errorf("size %d kept the metadata", size)
				}
				m, err := png.Decode(bytes.NewReader(images[size]))
				if err != nil || m.Bounds() != image.Rect(0, 0, size, size) {
					t.Fatalf("size %d: %v, error %v", size, m, err)
				}
				// The sides are cropped off, and both halves are where they were.
				for x, want := range map[int]color.Color{0: picturetest.Left, size / 4: picturetest.Left, size - 1: picturetest.Right} {
					if got := m.At(x, size/2); !near(got, want) {
						t.Errorf("size %d: %v at %d, want %v", size, got, x, want)
					}
				}
			}
			if again, hash2, err := forticon.Normalize(data); err != nil || hash2 != hash || !bytes.Equal(again[16], images[16]) {
				t.Errorf("the result differs the second time (error %v)", err)
			}
			hashes[name] = hash
		})
	}
	if hashes["PNG"] == hashes["JPEG"] {
		t.Error("two pictures have the same hash")
	}
	if hashes["WebP"] != hashes["extended WebP"] {
		t.Error("metadata changes the hash")
	}
}

func TestNormalizeKeepsTransparency(t *testing.T) {
	var in bytes.Buffer
	if err := png.Encode(&in, image.NewNRGBA(image.Rect(0, 0, 40, 40))); err != nil {
		t.Fatal(err)
	}
	images, _, err := forticon.Normalize(in.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	m, err := png.Decode(bytes.NewReader(images[32]))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, a := m.At(16, 16).RGBA(); a != 0 {
		t.Errorf("alpha = %d, want 0", a)
	}
}

func TestNormalizeRefuses(t *testing.T) {
	good, photo, webp := picturetest.PNG(t, 64, 64), picturetest.JPEG(t, 64, 64), picturetest.WebP(64, 64)
	var animation bytes.Buffer
	frame := image.NewPaletted(image.Rect(0, 0, 32, 32), color.Palette{color.Black})
	if err := gif.EncodeAll(&animation, &gif.GIF{Image: []*image.Paletted{frame, frame}, Delay: []int{1, 1}}); err != nil {
		t.Fatal(err)
	}
	flip := func(data []byte, at int) []byte {
		out := bytes.Clone(data)
		out[at] ^= 0xff
		return out
	}
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	const html = "<html><script>alert(1)</script></html>"
	frameOf := func(w, h int) []byte { return picturetest.Chunk("VP8L", picturetest.VP8L(w, h)) }

	for name, tc := range map[string]struct {
		data []byte
		want string
	}{
		"empty":      {nil, "must be a PNG, JPEG or WebP"},
		"SVG":        {[]byte(`<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64"/>`), "must be a PNG, JPEG or WebP"},
		"HTML":       {[]byte(html), "must be a PNG, JPEG or WebP"},
		"GIF":        {animation.Bytes(), "must be a PNG, JPEG or WebP"},
		"other RIFF": {[]byte("RIFF\x04\x00\x00\x00WAVE"), "must be a PNG, JPEG or WebP"},

		"animated PNG":       {picturetest.AfterIHDR(good, picturetest.PNGChunk("acTL", make([]byte, 8))), "animated"},
		"animated WebP":      {picturetest.RIFF(picturetest.VP8X(1<<1, 64, 64), frameOf(64, 64)), "animated"},
		"WebP with frames":   {picturetest.RIFF(picturetest.VP8X(0, 64, 64), picturetest.Chunk("ANMF", make([]byte, 16)), frameOf(64, 64)), "animated"},
		"PNG and HTML":       {join(good, []byte(html)), "more data after"},
		"JPEG and HTML":      {join(photo, []byte(html)), "more data after"},
		"JPEG and a ZIP":     {join(photo, []byte("PK\x03\x04")), "more data after"},
		"two JPEGs":          {join(photo, photo), "more data after"},
		"WebP and HTML":      {join(webp, []byte(html)), "more data after"},
		"HTML before a PNG":  {join([]byte(html), good), "must be a PNG, JPEG or WebP"},
		"too small":          {picturetest.PNG(t, 15, 64), "at least 16"},
		"too small JPEG":     {picturetest.JPEG(t, 64, 15), "at least 16"},
		"too small WebP":     {picturetest.WebP(8, 8), "at least 16"},
		"too wide":           {picturetest.EmptyPNG(4097, 16), "at most 4096"},
		"too high":           {picturetest.EmptyPNG(16, 4097), "at most 4096"},
		"too many pixels":    {picturetest.EmptyPNG(4001, 4000), "at most 4096"},
		"PNG bomb":           {picturetest.EmptyPNG(1<<30, 1<<30), ""},
		"WebP bomb":          {picturetest.RIFF(picturetest.Chunk("VP8L", picturetest.VP8L(5000, 20))), "at most 4096"},
		"WebP canvas bomb":   {picturetest.RIFF(picturetest.VP8X(0, 16384, 16384), frameOf(64, 64)), "at most 4096"},
		"hidden WebP bomb":   {picturetest.RIFF(picturetest.VP8X(0, 64, 64), frameOf(5000, 20)), "not a valid WebP"},
		"no pixels":          {picturetest.EmptyPNG(64, 64), "not a valid PNG"},
		"only a PNG header":  {good[:8], "damaged"},
		"cut PNG":            {good[:len(good)-14], "damaged"},
		"cut JPEG":           {photo[:len(photo)-2], "damaged"},
		"cut JPEG segment":   {photo[:30], "damaged"},
		"cut WebP":           {webp[:len(webp)-2], "damaged"},
		"corrupt PNG":        {flip(good, len(good)-30), "not a valid PNG"},
		"corrupt PNG header": {flip(good, 30), "not a valid PNG"},
		"corrupt JPEG":       {flip(photo, bytes.Index(photo, []byte("\xff\xc0"))+4), "not a valid JPEG"},
		"WebP without frame": {picturetest.RIFF(picturetest.VP8X(0, 64, 64)), "not a valid WebP"},
		"huge PNG chunk":     {join(good[:8], []byte("\xff\xff\xff\xffIHDR"), good[16:]), "damaged"},
		"huge WebP chunk":    {picturetest.RIFF([]byte("VP8L\xff\xff\xff\xff/")), "damaged"},
	} {
		t.Run(name, func(t *testing.T) {
			images, hash, err := forticon.Normalize(tc.data)
			if err == nil || !strings.Contains(err.Error(), tc.want) || images != nil || hash != "" {
				t.Errorf("%d images, hash %q, error %v; want an error with %q", len(images), hash, err, tc.want)
			}
		})
	}
}

// Whatever the bytes are, the structure checks end and nothing panics.
func FuzzNormalize(f *testing.F) {
	f.Add(picturetest.PNG(f, 20, 20))
	f.Add(picturetest.JPEG(f, 20, 20))
	f.Add(picturetest.WebP(20, 20))
	f.Add(picturetest.RIFF(picturetest.VP8X(0, 20, 20), picturetest.Chunk("VP8L", picturetest.VP8L(20, 20))))
	f.Fuzz(func(t *testing.T, data []byte) {
		images, hash, err := forticon.Normalize(data)
		if (err == nil) != (len(images) == len(domain.FortIconSizes())) || (err == nil) != (hash != "") {
			t.Errorf("%d images, hash %q, error %v", len(images), hash, err)
		}
	})
}
