package resolver_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	opki "github.com/platform-engineering-labs/opki-go"
	"github.com/platform-engineering-labs/opki-go/resolver"
)

// Tests against real DNS. They run only when OPKI_LIVE is set:
//
//	OPKI_LIVE=1 go test ./resolver/
//
// They use test.opki.platform.engineering, a DNSSEC-signed zone kept for this.
const liveZone = "test.opki.platform.engineering"

func live(t *testing.T) context.Context {
	t.Helper()
	if os.Getenv("OPKI_LIVE") == "" {
		t.Skip("OPKI_LIVE is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	return ctx
}

func TestLiveValidation(t *testing.T) {
	ctx := live(t)
	r, err := resolver.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("upstream in use: %s", r.Upstream(ctx))

	type want struct {
		records, absent bool
		code            opki.Code
	}
	for _, c := range []struct {
		name, what string
		want       want
	}{
		{"cloudflare.com", "signed zone, record exists", want{records: true}},
		{"does-not-exist._opki." + liveZone, "signed zone, NSEC, name absent", want{absent: true}},
		{liveZone, "signed zone, name exists without TXT", want{absent: true}},
		{"_opki.cloudflare.com", "signed zone, compact denial", want{absent: true}},
		{"_opki.nic.cz", "signed zone, NSEC3, name absent", want{absent: true}},
		{"_opki.ietf.org", "signed zone, name absent", want{absent: true}},
		{"google.com", "unsigned zone, record exists", want{code: opki.CodeUnsigned}},
		{"_opki.google.com", "unsigned zone, name absent", want{code: opki.CodeUnsigned}},
		{"dnssec-failed.org", "deliberately bogus zone", want{code: opki.CodeBogus}},
	} {
		start := time.Now()
		answer, err := r.LookupTXT(ctx, c.name)
		t.Logf("%-52s %-40s -> values=%d absent=%v ttl=%d err=%v (%v)", c.name, c.what, len(answer.Values), answer.Absent, answer.TTL, err, time.Since(start).Round(time.Millisecond))
		switch {
		case c.want.code != "":
			if !errors.Is(err, c.want.code) {
				t.Errorf("%s: got %v, want code %s", c.name, err, c.want.code)
			}
		case err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.want.records && (len(answer.Values) == 0 || answer.Absent || answer.TTL == 0):
			t.Errorf("%s: expected records, got %+v", c.name, answer)
		case c.want.absent && (!answer.Absent || answer.TTL == 0):
			t.Errorf("%s: expected a proven absence, got %+v", c.name, answer)
		}
	}
	t.Logf("upstream after the lookups: %s", r.Upstream(ctx))
}

func TestLiveTrustLookups(t *testing.T) {
	ctx := live(t)
	r, err := resolver.New()
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.ResolveRoots(ctx, opki.MustParseDomain("nothing-here."+liveZone))
	if !errors.Is(err, opki.CodeNoOpkiRecords) {
		t.Errorf("a domain without records: %v", err)
	}
	_, err = r.ResolveRoots(ctx, opki.MustParseDomain("google.com"))
	if !errors.Is(err, opki.CodeUnsigned) {
		t.Errorf("an unsigned domain: %v", err)
	}
}

func TestLiveExplicitUpstreams(t *testing.T) {
	ctx := live(t)
	explicit, err := resolver.New(resolver.WithUpstreams("8.8.8.8"))
	if err != nil {
		t.Fatal(err)
	}
	if explicit.Upstream(ctx) != resolver.UpstreamExplicit {
		t.Errorf("upstream is %s", explicit.Upstream(ctx))
	}
	if answer, err := explicit.LookupTXT(ctx, "cloudflare.com"); err != nil || len(answer.Values) == 0 {
		t.Errorf("lookup through 8.8.8.8: %v", err)
	}
	// an upstream that answers nothing is a lookup failure, not an absence
	dead, _ := resolver.New(resolver.WithUpstreams("192.0.2.1"), resolver.WithTimeout(500*time.Millisecond))
	if _, err := dead.LookupTXT(ctx, "cloudflare.com"); !errors.Is(err, opki.CodeLookup) {
		t.Errorf("a dead upstream: %v", err)
	}
}
