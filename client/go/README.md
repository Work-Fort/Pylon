# Pylon Go Client

Go client library for the Pylon service registry.

```bash
go get github.com/Work-Fort/Pylon/client/go
```

Besides discovery and the service list, the client wraps the management API
(service CRUD, settings, the fort theme, the fort icon, the certificate renewal descriptor, policy grants and groups). Authenticate with a bearer
JWT, or pass an empty token and a client-certificate transport:

```go
hc := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConfig}}
c := client.New("https://fort.example.com:16444", "", client.WithHTTPClient(hc))
rec, err := c.CreateService(ctx, client.ServiceSpec{Name: "api", URL: "https://api.example.com"})
```

`GetSettings` and `PatchSettings` use the generated `pylon.v1` types of
`github.com/Work-Fort/Proto`. An absent field is left unchanged, and an address
list without addresses empties it:

```go
s, err := c.PatchSettings(ctx, &pylonv1.PatchSettingsRequest{
	AppDomain:             proto.String("apps.example"),
	RoutePrivateAddresses: &pylonv1.RoutePrivateAddresses{}, // loopback only
})
```

`Settings` and `UpdateSettings` are deprecated: they don't have
`route_private_addresses`, `app_domain` and `public_url`.

See [HTTP Status Code Contract](../../docs/http-status-codes.md) and [requirements](../../docs/2026-04-05-go-client-requirements.md) for API details.
