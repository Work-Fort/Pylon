// SPDX-License-Identifier: Apache-2.0
package client

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"
)

const fortIconPath = "/api/fort-icon"

// FortIcon describes the custom icon of the fort, and whether the caller may
// change it. Without an icon it has no sha256. It is nil for a Pylon that doesn't
// support fort icons.
func (c *Client) FortIcon(ctx context.Context) (*pylonv1.FortIconInfo, error) {
	var out pylonv1.ServiceList
	if err := c.doProto(ctx, http.MethodGet, "/api/services", nil, &out); err != nil {
		return nil, err
	}
	return out.GetFortIcon(), nil
}

// FortIconImage returns the icon as a PNG. size is its width and height in pixels,
// one of FortIconInfo.sizes, or else the error is ErrInvalid. It is ErrNotFound
// when no icon is set.
func (c *Client) FortIconImage(ctx context.Context, size int) ([]byte, error) {
	resp, err := c.send(ctx, http.MethodGet, fortIconPath+"?size="+strconv.Itoa(size), "image/png", "", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	picture, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	return picture, nil
}

// SetFortIcon replaces the icon with a PNG, JPEG or WebP picture of at most 2 MiB,
// which Pylon crops to a square. It needs the role fort_icon, operator or
// super_admin. A refused picture is ErrInvalid or ErrTooLarge and changes nothing.
func (c *Client) SetFortIcon(ctx context.Context, picture []byte) (*pylonv1.FortIconInfo, error) {
	if picture == nil {
		picture = []byte{}
	}
	resp, err := c.send(ctx, http.MethodPut, fortIconPath, "application/json", "application/octet-stream", picture)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var raw json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	out := new(pylonv1.FortIconInfo)
	if err := wire.Unmarshal(raw, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// DeleteFortIcon removes the icon, with the same roles as SetFortIcon. Removing an
// unset icon succeeds.
func (c *Client) DeleteFortIcon(ctx context.Context) error {
	return c.do(ctx, http.MethodDelete, fortIconPath, nil, nil)
}
