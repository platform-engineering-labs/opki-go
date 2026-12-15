package resolver

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/miekg/dns"
	opki "github.com/platform-engineering-labs/opki-go"
)

// broken is an upstream that strips what validation needs, the way many home
// routers and corporate forwarders do.
type broken struct {
	inner exchanger
	// largeOnly: pass small answers through and time out on large ones, as a
	// resolver without working TCP does.
	largeOnly bool
	count     int
}

func (b *broken) exchange(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
	b.count++
	msg, err := b.inner.exchange(ctx, name, qtype)
	if err != nil {
		return nil, err
	}
	if b.largeOnly {
		if qtype == dns.TypeTXT && name == "big._opki.example." {
			return nil, lookupFailed(name, "request timed out")
		}
		return msg, nil
	}
	msg.Answer = without(msg.Answer, dns.TypeRRSIG)
	msg.Ns = without(msg.Ns, dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3)
	return msg, nil
}

func resolverOver(t *testing.T, system, fallback exchanger) (*Resolver, *world) {
	t.Helper()
	w, good := standard(t)
	r := &Resolver{now: func() time.Time { return testNow }, probeName: "."}
	build := func(ex exchanger) *validator {
		if ex == nil {
			return nil
		}
		if b, ok := ex.(*broken); ok && b.inner == nil {
			b.inner = w
		}
		return newValidator(ex, good.anchors, r.now)
	}
	r.system, r.fallback = build(system), build(fallback)
	return r, w
}

func TestAWorkingSystemResolverIsUsed(t *testing.T) {
	w, good := standard(t)
	r := &Resolver{now: func() time.Time { return testNow }, probeName: ".", system: good}
	r.fallback = newValidator(&broken{inner: w}, good.anchors, r.now)
	if r.Upstream(bg) != UpstreamSystem {
		t.Errorf("upstream is %s", r.Upstream(bg))
	}
	if answer, err := r.LookupTXT(bg, "_opki.example"); err != nil || len(answer.Values) != 1 {
		t.Errorf("lookup: %+v, %v", answer, err)
	}
}

func TestABrokenSystemResolverFallsBack(t *testing.T) {
	system := &broken{}
	r, w := resolverOver(t, system, nil)
	r.fallback = newValidator(w, r.system.anchors, r.now)
	if r.Upstream(bg) != UpstreamFallback {
		t.Errorf("upstream is %s, want fallback: the probe should have failed", r.Upstream(bg))
	}
	probes := system.count
	for _, name := range []string{"_opki.example", "missing.example"} {
		if _, err := r.LookupTXT(bg, name); err != nil {
			t.Errorf("%s through the fallback: %v", name, err)
		}
	}
	if system.count != probes {
		t.Errorf("the broken system resolver was asked again after failing the probe")
	}
}

func TestWithoutAFallbackABrokenResolverIsAnError(t *testing.T) {
	r, _ := resolverOver(t, &broken{}, nil)
	_, err := r.LookupTXT(bg, "_opki.example")
	if !errors.Is(err, opki.CodeResolverNoDNSSEC) {
		t.Errorf("got %v, want resolver-no-dnssec", err)
	}
}

func TestASystemResolverThatFailsALookupIsDemoted(t *testing.T) {
	system := &broken{largeOnly: true}
	r, w := resolverOver(t, system, nil)
	r.fallback = newValidator(w, r.system.anchors, r.now)

	// small answers work through it, so it passes the probe and is used
	if r.Upstream(bg) != UpstreamSystem {
		t.Fatalf("upstream is %s, want system", r.Upstream(bg))
	}
	if _, err := r.LookupTXT(bg, "_opki.example"); err != nil {
		t.Fatal(err)
	}
	// a lookup it cannot do is retried through the fallback, which answers
	if answer, err := r.LookupTXT(bg, "big._opki.example"); err != nil || len(answer.Values) != 1 {
		t.Fatalf("retry through the fallback: %+v, %v", answer, err)
	}
	if r.Upstream(bg) != UpstreamFallback {
		t.Errorf("upstream is %s, want fallback after the failure", r.Upstream(bg))
	}
	// and from then on the fallback goes first: the system resolver is not asked
	asked := system.count
	if _, err := r.LookupTXT(bg, "_opki.sub.example"); err != nil {
		t.Fatal(err)
	}
	if system.count != asked {
		t.Error("the demoted system resolver was asked first again")
	}
}

func TestValidatedResultsAreNotRetried(t *testing.T) {
	// an unsigned zone and a proven absence are answers, not failures: no second upstream is asked
	w, good := standard(t)
	second := &broken{inner: w}
	r := &Resolver{now: func() time.Time { return testNow }, probeName: ".", system: good}
	r.fallback = newValidator(second, good.anchors, r.now)
	if _, err := r.LookupTXT(bg, "_opki.plain.example"); !errors.Is(err, opki.CodeUnsigned) {
		t.Errorf("got %v, want unsigned", err)
	}
	if answer, err := r.LookupTXT(bg, "missing.example"); err != nil || !answer.Absent {
		t.Errorf("got %+v, %v; want a proven absence", answer, err)
	}
	if second.count != 0 || r.Upstream(bg) != UpstreamSystem {
		t.Errorf("a validated result was retried (%d queries to the fallback)", second.count)
	}
}

func TestWhenBothFailThePreferredFailureIsReported(t *testing.T) {
	w, good := standard(t)
	r := &Resolver{now: func() time.Time { return testNow }, probeName: ".", system: good}
	r.fallback = newValidator(&broken{inner: w}, good.anchors, r.now)
	if r.Upstream(bg) != UpstreamSystem {
		t.Fatal("the probe should pass")
	}
	w.tamper = only("_opki.example.", dns.TypeTXT, func(m *dns.Msg) { m.Answer = without(m.Answer, dns.TypeRRSIG) })
	if _, err := r.LookupTXT(bg, "_opki.example"); !errors.Is(err, opki.CodeBogus) {
		t.Errorf("got %v, want bogus", err)
	}
	if r.Upstream(bg) != UpstreamSystem {
		t.Error("the system resolver was demoted although the fallback did no better")
	}
}

func TestOptions(t *testing.T) {
	r, err := New(WithUpstreams("192.0.2.1", "[2001:db8::1]:5353"))
	if err != nil || r.explicit == nil || r.system != nil || r.fallback != nil {
		t.Fatalf("explicit upstreams: %+v, %v", r, err)
	}
	if got := r.explicit.ex.(*servers).addrs; got[0] != "192.0.2.1:53" || got[1] != "[2001:db8::1]:5353" {
		t.Errorf("addresses: %v", got)
	}
	if r.Upstream(bg) != UpstreamExplicit {
		t.Errorf("upstream is %s", r.Upstream(bg))
	}
	none := func(c *config) { c.systemHosts = func() []string { return nil } }
	if _, err := New(none, WithoutFallback()); !errors.Is(err, opki.CodeResolverNoDNSSEC) {
		t.Errorf("no system resolver and no fallback: %v", err)
	}
	r, err = New(none, WithFallback("192.0.2.9"), WithTimeout(time.Second))
	if err != nil || r.system != nil || r.fallback.ex.(*servers).timeout != time.Second {
		t.Errorf("custom fallback: %+v, %v", r, err)
	}
	if len(rootAnchors) != 2 || rootAnchors[0].KeyTag != 20326 || rootAnchors[1].KeyTag != 38696 {
		t.Error("unexpected root trust anchors")
	}
}
