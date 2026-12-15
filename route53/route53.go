// Package route53 publishes opki's DNS records to Amazon Route 53. It
// implements opki.TXTBackend.
package route53

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"
	opki "github.com/platform-engineering-labs/opki-go"
)

const (
	// Route 53 counts a value as submitted: 255-byte strings, each quoted,
	// separated by spaces. 3,953 characters of content is the most that stays
	// within its 4,000.
	maxValueLen = 3953
	// A record set may hold 32,000 characters; seven full values fit.
	maxRRsetLen = 7 * maxValueLen
	// Route 53 accepts at most this many changes in one request.
	maxBatch = 500
	// DefaultRegion is used when nothing configures a region. Route 53 is
	// global, so this affects only the SDK's own configuration.
	DefaultRegion = "us-west-2"
	// DefaultSyncTimeout is how long Apply waits for Route 53 to report a change in sync.
	DefaultSyncTimeout = 5 * time.Minute
)

// Backend is the Route 53 backend.
//
// The hosted zone is found by longest-suffix match on the name being changed
// among the account's public zones, unless a zone id is given.
type Backend struct {
	client      *route53.Client
	zoneID      string
	syncTimeout time.Duration

	zonesOnce sync.Once
	zones     []hostedZone
	zonesErr  error
}

type hostedZone struct{ name, id string }

// Option configures a [Backend].
type Option func(*Backend)

// WithZoneID makes the backend use this hosted zone instead of finding one by name.
func WithZoneID(id string) Option {
	return func(b *Backend) { b.zoneID = strings.TrimPrefix(id, "/hostedzone/") }
}

// WithSyncTimeout sets how long Apply waits for Route 53 to report a change in sync.
func WithSyncTimeout(timeout time.Duration) Option {
	return func(b *Backend) { b.syncTimeout = timeout }
}

// New returns a backend using the given AWS configuration.
func New(cfg aws.Config, options ...Option) *Backend {
	b := &Backend{client: route53.NewFromConfig(cfg), syncTimeout: DefaultSyncTimeout}
	for _, option := range options {
		option(b)
	}
	return b
}

// NewFromEnvironment returns a backend configured from the usual AWS sources
// (environment, profile, role), with DefaultRegion when none is set.
func NewFromEnvironment(ctx context.Context, options ...Option) (*Backend, error) {
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, backendError(err)
	}
	if cfg.Region == "" {
		cfg.Region = DefaultRegion
	}
	return New(cfg, options...), nil
}

func backendError(err error) error {
	return &opki.Error{Code: opki.CodeBackend, Message: "Route 53: " + err.Error(), Err: err}
}

func (b *Backend) MaxValueLen() int { return maxValueLen }

func (b *Backend) MaxRRsetLen() int { return maxRRsetLen }

// unquote joins the quoted strings of a presentation-form TXT value.
func unquote(value string) string {
	var out []byte
	inside := false
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case c == '"':
			inside = !inside
		case c == '\\' && inside:
			if i+3 < len(value) && isDigits(value[i+1:i+4]) {
				n, _ := strconv.ParseUint(value[i+1:i+4], 8, 8)
				out = append(out, byte(n))
				i += 3
			} else if i+1 < len(value) {
				out = append(out, value[i+1])
				i++
			}
		case inside:
			out = append(out, c)
		}
	}
	return string(out)
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// plainName turns a name as Route 53 writes it (trailing dot, unusual
// characters as octal escapes) into opki's form.
func plainName(name string) string {
	name = strings.TrimSuffix(name, ".")
	var out strings.Builder
	for i := 0; i < len(name); i++ {
		if name[i] == '\\' && i+3 < len(name) && isDigits(name[i+1:i+4]) {
			n, _ := strconv.ParseUint(name[i+1:i+4], 8, 8)
			out.WriteByte(byte(n))
			i += 3
			continue
		}
		out.WriteByte(name[i])
	}
	return strings.ToLower(out.String())
}

func toSDK(set opki.TXTRRset) types.ResourceRecordSet {
	records := make([]types.ResourceRecord, 0, len(set.Values))
	for _, value := range set.Values {
		records = append(records, types.ResourceRecord{Value: aws.String(opki.TXTPresentation(value))})
	}
	return types.ResourceRecordSet{
		Name:            aws.String(set.Name + "."),
		Type:            types.RRTypeTxt,
		TTL:             aws.Int64(int64(set.TTL)),
		ResourceRecords: records,
	}
}

// publicZones lists the account's public hosted zones, once.
func (b *Backend) publicZones(ctx context.Context) ([]hostedZone, error) {
	b.zonesOnce.Do(func() {
		pages := route53.NewListHostedZonesPaginator(b.client, &route53.ListHostedZonesInput{})
		for pages.HasMorePages() {
			page, err := pages.NextPage(ctx)
			if err != nil {
				b.zonesErr = backendError(err)
				return
			}
			for _, zone := range page.HostedZones {
				if zone.Config != nil && zone.Config.PrivateZone {
					continue
				}
				b.zones = append(b.zones, hostedZone{plainName(aws.ToString(zone.Name)), strings.TrimPrefix(aws.ToString(zone.Id), "/hostedzone/")})
			}
		}
	})
	return b.zones, b.zonesErr
}

// zoneFor returns the hosted zone a name belongs to: the given one, or the
// longest matching suffix.
func (b *Backend) zoneFor(ctx context.Context, name string) (string, error) {
	if b.zoneID != "" {
		return b.zoneID, nil
	}
	zones, err := b.publicZones(ctx)
	if err != nil {
		return "", err
	}
	best := hostedZone{}
	for _, zone := range zones {
		if (name == zone.name || strings.HasSuffix(name, "."+zone.name)) && len(zone.name) > len(best.name) {
			best = zone
		}
	}
	if best.id == "" {
		return "", &opki.Error{Code: opki.CodeBackend, Message: "Route 53: no public hosted zone holds " + name}
	}
	return best.id, nil
}

func (b *Backend) listIn(ctx context.Context, zone, under string) ([]opki.TXTRRset, error) {
	suffix := "." + under
	var out []opki.TXTRRset
	// Route 53 orders names by reversed labels, so everything at or below under
	// is contiguous, starting at under itself
	input := &route53.ListResourceRecordSetsInput{HostedZoneId: aws.String(zone), StartRecordName: aws.String(under + ".")}
	for {
		page, err := b.client.ListResourceRecordSets(ctx, input)
		if err != nil {
			return nil, backendError(err)
		}
		for _, set := range page.ResourceRecordSets {
			name := plainName(aws.ToString(set.Name))
			if name != under && !strings.HasSuffix(name, suffix) {
				return out, nil
			}
			if set.Type != types.RRTypeTxt {
				continue
			}
			values := make([]string, 0, len(set.ResourceRecords))
			for _, record := range set.ResourceRecords {
				values = append(values, unquote(aws.ToString(record.Value)))
			}
			out = append(out, opki.TXTRRset{Name: name, TTL: uint32(aws.ToInt64(set.TTL)), Values: values})
		}
		if !page.IsTruncated {
			return out, nil
		}
		input.StartRecordName, input.StartRecordType, input.StartRecordIdentifier = page.NextRecordName, page.NextRecordType, page.NextRecordIdentifier
	}
}

// List returns every TXT record set at under and at names below it.
func (b *Backend) List(ctx context.Context, under string) ([]opki.TXTRRset, error) {
	zone, err := b.zoneFor(ctx, under)
	if err != nil {
		return nil, err
	}
	return b.listIn(ctx, zone, under)
}

// Apply applies the changes and waits for Route 53 to report them in sync.
func (b *Backend) Apply(ctx context.Context, changes []opki.Change) error {
	// group by hosted zone; a delete has to name the record set exactly as it is now
	byZone := map[string][]types.Change{}
	var order []string
	for _, change := range changes {
		zone, err := b.zoneFor(ctx, change.Name)
		if err != nil {
			return err
		}
		var sdk types.Change
		if change.IsDelete() {
			current, err := b.listIn(ctx, zone, change.Name)
			if err != nil {
				return err
			}
			found := false
			for _, set := range current {
				if set.Name == change.Name {
					sdk, found = types.Change{Action: types.ChangeActionDelete, ResourceRecordSet: ptr(toSDK(set))}, true
				}
			}
			if !found {
				continue // already gone
			}
		} else {
			sdk = types.Change{Action: types.ChangeActionUpsert, ResourceRecordSet: ptr(toSDK(*change.Upsert))}
		}
		if _, seen := byZone[zone]; !seen {
			order = append(order, zone)
		}
		byZone[zone] = append(byZone[zone], sdk)
	}

	var pending []string
	for _, zone := range order {
		batch := byZone[zone]
		for start := 0; start < len(batch); start += maxBatch {
			out, err := b.client.ChangeResourceRecordSets(ctx, &route53.ChangeResourceRecordSetsInput{
				HostedZoneId: aws.String(zone),
				ChangeBatch:  &types.ChangeBatch{Changes: batch[start:min(start+maxBatch, len(batch))]},
			})
			if err != nil {
				return backendError(err)
			}
			pending = append(pending, aws.ToString(out.ChangeInfo.Id))
		}
	}
	for _, id := range pending {
		if err := b.waitInSync(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

func ptr[T any](v T) *T { return &v }

func (b *Backend) waitInSync(ctx context.Context, changeID string) error {
	deadline := time.Now().Add(b.syncTimeout)
	for {
		out, err := b.client.GetChange(ctx, &route53.GetChangeInput{Id: aws.String(changeID)})
		if err != nil {
			return backendError(err)
		}
		if out.ChangeInfo.Status == types.ChangeStatusInsync {
			return nil
		}
		if time.Now().After(deadline) {
			return &opki.Error{Code: opki.CodeBackend, Message: fmt.Sprintf("Route 53 accepted the change but did not report it in sync within %v", b.syncTimeout)}
		}
		select {
		case <-ctx.Done():
			return backendError(ctx.Err())
		case <-time.After(2 * time.Second):
		}
	}
}
