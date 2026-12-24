// SPDX-License-Identifier: Apache-2.0

// Package route53 answers dns-01 challenges in Amazon Route 53, signed in with
// the instance role of the host.
package route53

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/ec2rolecreds"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"
)

const (
	// region signs the requests: Route 53 is one global service.
	region = "us-east-1"
	// ttl is in seconds. A DELETE must repeat it.
	ttl          = 60
	namePrefix   = "_acme-challenge."
	pollInterval = 3 * time.Second
	// maxWait is for a change to reach every name server, which usually takes
	// less than a minute.
	maxWait = 3 * time.Minute
)

// Config configures a Client. The zero value is for production.
type Config struct {
	// Endpoint is the URL of the Route 53 API. Empty: Amazon's.
	Endpoint string
	// MetadataEndpoint is the URL of the instance metadata service. Empty:
	// Amazon's.
	MetadataEndpoint string
	// HTTPClient makes the requests to both. Nil: the SDK's.
	HTTPClient *http.Client
	// PollInterval is how often to ask whether a change is done. Zero: 3s.
	PollInterval time.Duration
}

// Client talks to Route 53.
type Client struct {
	api  *route53.Client
	poll time.Duration
}

// New returns a Client. It makes no request yet, so it works on any host. The
// instance role is its only source of credentials: it reads no keys from the
// environment or from files.
func New(cfg Config) *Client {
	meta := imds.Options{Endpoint: cfg.MetadataEndpoint, EnableFallback: aws.FalseTernary} // IMDSv2 only
	opts := route53.Options{Region: region}
	if cfg.HTTPClient != nil {
		meta.HTTPClient, opts.HTTPClient = cfg.HTTPClient, cfg.HTTPClient
	}
	if cfg.Endpoint != "" {
		opts.BaseEndpoint = aws.String(cfg.Endpoint)
	}
	opts.Credentials = aws.NewCredentialsCache(ec2rolecreds.New(func(o *ec2rolecreds.Options) {
		o.Client = imds.New(meta)
	}))
	if cfg.PollInterval == 0 {
		cfg.PollInterval = pollInterval
	}
	return &Client{api: route53.New(opts), poll: cfg.PollInterval}
}

// Zone returns the DNS provider of the hosted zone with that ID.
func (c *Client) Zone(id string) *Zone { return &Zone{client: c, id: id} }

// Zone writes challenge records in one hosted zone. It implements
// certs.DNSProvider.
type Zone struct {
	client *Client
	id     string
}

// SetTXT makes value the TXT record of name, and returns once every name
// server of the zone has it.
func (z *Zone) SetTXT(ctx context.Context, name, value string) error {
	id, err := z.change(ctx, types.ChangeActionUpsert, name, value)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, maxWait)
	defer cancel()
	for {
		out, err := z.client.api.GetChange(ctx, &route53.GetChangeInput{Id: aws.String(id)})
		if err != nil {
			return fmt.Errorf("get the state of the Route 53 change: %w", err)
		}
		if out.ChangeInfo != nil && out.ChangeInfo.Status == types.ChangeStatusInsync {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for the Route 53 name servers: %w", ctx.Err())
		case <-time.After(z.client.poll):
		}
	}
}

// DeleteTXT removes the record that SetTXT wrote. One that is gone already, or
// has another value by now, is no error.
func (z *Zone) DeleteTXT(ctx context.Context, name, value string) error {
	_, err := z.change(ctx, types.ChangeActionDelete, name, value)
	var invalid *types.InvalidChangeBatch
	if errors.As(err, &invalid) && missing(invalid) {
		return nil
	}
	return err
}

// missing reports whether a DELETE failed because there is no such record.
// Route 53 has no error code of its own for that.
func missing(e *types.InvalidChangeBatch) bool {
	for _, m := range append(e.Messages, e.ErrorMessage()) {
		if strings.Contains(m, "but it was not found") || strings.Contains(m, "do not match the current values") {
			return true
		}
	}
	return false
}

// change asks for one change of a challenge record and returns its ID.
func (z *Zone) change(ctx context.Context, action types.ChangeAction, name, value string) (string, error) {
	// The instance role should allow nothing else either.
	if !strings.HasPrefix(name, namePrefix) || len(name) == len(namePrefix) {
		return "", fmt.Errorf("%q is not the name of a challenge record", name)
	}
	if value == "" || strings.ContainsAny(value, "\"\\") {
		return "", errors.New("not the value of a challenge record")
	}
	out, err := z.client.api.ChangeResourceRecordSets(ctx, &route53.ChangeResourceRecordSetsInput{
		HostedZoneId: aws.String(z.id),
		ChangeBatch: &types.ChangeBatch{Changes: []types.Change{{
			Action: action,
			ResourceRecordSet: &types.ResourceRecordSet{
				Name: aws.String(name + "."), Type: types.RRTypeTxt, TTL: aws.Int64(ttl),
				ResourceRecords: []types.ResourceRecord{{Value: aws.String(`"` + value + `"`)}},
			},
		}}},
	})
	if err != nil {
		return "", fmt.Errorf("%s the Route 53 record: %w", strings.ToLower(string(action)), err)
	}
	if out.ChangeInfo == nil || aws.ToString(out.ChangeInfo.Id) == "" {
		return "", errors.New("the Route 53 answer has no change ID")
	}
	return aws.ToString(out.ChangeInfo.Id), nil
}
