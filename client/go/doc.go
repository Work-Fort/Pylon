// SPDX-License-Identifier: Apache-2.0

// Package client provides a typed Go client for the Pylon service registry.
// It connects to Pylon's HTTP API to discover public OIDC sign-in settings
// and WorkFort services at runtime.
//
// Usage:
//
//	c := client.New("https://fort.example.com", bearerToken)
//	disc, err := c.Discovery(ctx)
//	if err != nil { log.Fatal(err) }
//	svc, err := c.ServiceByName(ctx, "hive")
//	if err != nil { log.Fatal(err) }
//	_ = disc
//	_ = svc
package client
