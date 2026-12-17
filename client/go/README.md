# Pylon Go Client

Go client library for the Pylon service registry.

```bash
go get github.com/Work-Fort/Pylon/client/go
```

Besides discovery and the service list, the client wraps the management API
(service CRUD, settings, the fort theme, policy grants and groups). Authenticate with a bearer
JWT, or pass an empty token and a client-certificate transport:

```go
hc := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConfig}}
c := client.New("https://fort.example.com:16444", "", client.WithHTTPClient(hc))
rec, err := c.CreateService(ctx, client.ServiceSpec{Name: "api", URL: "https://api.example.com"})
```

See [HTTP Status Code Contract](../../docs/http-status-codes.md) and [requirements](../../docs/2026-04-05-go-client-requirements.md) for API details.
