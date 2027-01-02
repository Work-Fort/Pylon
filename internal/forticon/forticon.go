// SPDX-License-Identifier: Apache-2.0

// Package forticon turns an uploaded picture into the pictures of a fort icon.
package forticon

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"io"

	"golang.org/x/image/draw"
	"golang.org/x/image/webp"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// Limits of the uploaded picture.
const (
	minSide   = 16
	maxSide   = 4096
	maxPixels = 16_000_000
)

var (
	errUnsupported = errors.New("the picture must be a PNG, JPEG or WebP")
	errDamaged     = errors.New("the picture is damaged")
	errAnimated    = errors.New("the picture must not be animated")
	errTrailing    = errors.New("the file has more data after the picture")
)

// format is one accepted kind of picture.
type format struct {
	name string
	// check reports animations, and data after the end of the picture. It reads
	// only the structure of the file.
	check        func([]byte) error
	decodeConfig func(io.Reader) (image.Config, error)
	decode       func(io.Reader) (image.Image, error)
}

// sniff goes by the bytes alone. It doesn't use the formats registered with the
// image package, to which any other package can add.
func sniff(data []byte) (format, bool) {
	switch {
	case bytes.HasPrefix(data, []byte(pngSignature)):
		return format{"PNG", checkPNG, png.DecodeConfig, png.Decode}, true
	case bytes.HasPrefix(data, []byte("\xff\xd8\xff")):
		return format{"JPEG", checkJPEG, jpeg.DecodeConfig, jpeg.Decode}, true
	case len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP":
		return format{"WebP", checkWebP, webp.DecodeConfig, webp.Decode}, true
	}
	return format{}, false
}

// Normalize checks the picture in data, crops it to a square around its center and
// encodes it again in every size, so that nothing else from data is kept. It also
// returns the SHA-256 of the result in hex. Its errors are for the caller who sent
// the picture.
func Normalize(data []byte) (domain.FortIconImages, string, error) {
	f, ok := sniff(data)
	if !ok {
		return nil, "", errUnsupported
	}
	if err := f.check(data); err != nil {
		return nil, "", err
	}
	// Before the pixels are decoded, which takes memory for all of them.
	cfg, err := f.decodeConfig(bytes.NewReader(data))
	if err != nil {
		return nil, "", fmt.Errorf("not a valid %s: %w", f.name, err)
	}
	if cfg.Width < minSide || cfg.Height < minSide {
		return nil, "", fmt.Errorf("the picture must be at least %d pixels wide and high", minSide)
	}
	if cfg.Width > maxSide || cfg.Height > maxSide || cfg.Width*cfg.Height > maxPixels {
		return nil, "", fmt.Errorf("the picture must be at most %d pixels wide and high, and have at most %d pixels", maxSide, maxPixels)
	}
	src, err := f.decode(bytes.NewReader(data))
	if err != nil {
		return nil, "", fmt.Errorf("not a valid %s: %w", f.name, err)
	}
	b := src.Bounds()
	if b.Dx() != cfg.Width || b.Dy() != cfg.Height {
		return nil, "", errDamaged
	}
	return render(src)
}

func render(src image.Image) (domain.FortIconImages, string, error) {
	sizes := domain.FortIconSizes()
	square := centerSquare(src.Bounds())
	// Scaling takes time for every pixel of the source, so do that only once.
	if largest := sizes[len(sizes)-1]; square.Dx() > largest {
		src = scale(src, square, largest)
		square = src.Bounds()
	}
	images, hash := domain.FortIconImages{}, sha256.New()
	for _, size := range sizes {
		var out bytes.Buffer
		if err := png.Encode(&out, scale(src, square, size)); err != nil {
			return nil, "", fmt.Errorf("encode the picture: %w", err)
		}
		images[size] = out.Bytes()
		hash.Write(out.Bytes()) //nolint:errcheck // never fails
	}
	return images, hex.EncodeToString(hash.Sum(nil)), nil
}

// centerSquare returns the largest square in the middle of r.
func centerSquare(r image.Rectangle) image.Rectangle {
	side := min(r.Dx(), r.Dy())
	at := r.Min.Add(image.Pt((r.Dx()-side)/2, (r.Dy()-side)/2))
	return image.Rectangle{Min: at, Max: at.Add(image.Pt(side, side))}
}

func scale(src image.Image, from image.Rectangle, size int) image.Image {
	dst := image.NewRGBA(image.Rect(0, 0, size, size))
	draw.CatmullRom.Scale(dst, dst.Bounds(), src, from, draw.Src, nil)
	return dst
}

const pngSignature = "\x89PNG\r\n\x1a\n"

// checkPNG walks the chunks up to IEND, which must be the end of data.
func checkPNG(data []byte) error {
	const overhead = 12 // length, type and checksum
	rest := data[len(pngSignature):]
	for len(rest) >= overhead {
		size := uint64(binary.BigEndian.Uint32(rest))
		if size > uint64(len(rest)-overhead) {
			return errDamaged
		}
		kind := string(rest[4:8])
		rest = rest[overhead+size:]
		switch kind {
		case "acTL", "fcTL", "fdAT":
			return errAnimated
		case "IEND":
			if len(rest) > 0 {
				return errTrailing
			}
			return nil
		}
	}
	return errDamaged
}

// checkJPEG walks the segments up to the first end of image marker, which must be
// the end of data. Like the decoder it skips stray bytes between segments.
func checkJPEG(data []byte) error {
	rest := data[2:]
	for {
		at := bytes.IndexByte(rest, 0xff)
		if at < 0 || at+1 >= len(rest) {
			return errDamaged
		}
		marker := rest[at+1]
		switch {
		case marker == 0xff: // padding
			rest = rest[at+1:]
			continue
		case marker == 0xd9:
			if len(rest) > at+2 {
				return errTrailing
			}
			return nil
		case marker == 0x00 || marker == 0x01 || 0xd0 <= marker && marker <= 0xd7:
			// An escaped 0xff in the pixels, or a marker without a length.
			rest = rest[at+2:]
			continue
		}
		rest = rest[at+2:]
		if len(rest) < 2 {
			return errDamaged
		}
		size := int(binary.BigEndian.Uint16(rest))
		if size < 2 || size > len(rest) {
			return errDamaged
		}
		rest = rest[size:]
	}
}

// checkWebP walks the chunks of the RIFF container, which must be all of data.
func checkWebP(data []byte) error {
	const header = 8 // type and length
	size := uint64(binary.LittleEndian.Uint32(data[4:]))
	if have := uint64(len(data) - header); size < have {
		return errTrailing
	} else if size > have {
		return errDamaged
	}
	rest := data[12:]
	for len(rest) > 0 {
		if len(rest) < header {
			return errDamaged
		}
		kind, size := string(rest[:4]), uint64(binary.LittleEndian.Uint32(rest[4:]))
		rest = rest[header:]
		if padded := size + size%2; padded > uint64(len(rest)) {
			return errDamaged
		}
		const animated = 1 << 1
		if kind == "ANIM" || kind == "ANMF" || kind == "VP8X" && size > 0 && rest[0]&animated != 0 {
			return errAnimated
		}
		rest = rest[size+size%2:]
	}
	return nil
}
