// Package resolver is opki's DNSSEC-validating resolver.
//
// Validation always happens here, against the IANA root trust anchors. The
// upstream resolvers it queries are only a transport: their AD bit is never
// consulted.
//
// By default it uses the system's resolvers if they pass DNSSEC data through
// (checked once, by validating the root key set), and public resolvers
// otherwise. A lookup that fails through one is retried once through the
// other, and once the system's resolvers have failed a lookup the fallback
// answered, the fallback is asked first.
package resolver

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	opki "github.com/platform-engineering-labs/opki-go"
)

// DefaultTimeout is how long one attempt at a query may take. A healthy
// validated lookup, cold, takes well under two seconds; a longer wait only
// delays moving on to another upstream.
const DefaultTimeout = 2 * time.Second

// attempts is how many times a query is tried against one upstream before it counts as failed.
const attempts = 2

// The root zone's trust anchors, from https://data.iana.org/root-anchors/root-anchors.xml:
// KSK-2017 and KSK-2024.
var rootAnchors = []*dns.DS{
	{KeyTag: 20326, Algorithm: dns.RSASHA256, DigestType: dns.SHA256, Digest: "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"},
	{KeyTag: 38696, Algorithm: dns.RSASHA256, DigestType: dns.SHA256, Digest: "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"},
}

// PublicResolvers are the resolvers fallen back to by default: Cloudflare's
// and Google's, which pass DNSSEC records through.
var PublicResolvers = []string{
	"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4",
	"2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844",
}

// Upstream says which upstream is asked first.
type Upstream string

const (
	// UpstreamSystem is the resolvers the system is configured with.
	UpstreamSystem Upstream = "system"
	// UpstreamFallback is the public fallback resolvers.
	UpstreamFallback Upstream = "fallback"
	// UpstreamExplicit is resolvers given with WithUpstreams.
	UpstreamExplicit Upstream = "explicit"
)

// servers is a set of upstream resolvers queried in order.
type servers struct {
	addrs   []string // host:port
	timeout time.Duration
}

func newServers(hosts []string, timeout time.Duration) *servers {
	s := &servers{timeout: timeout}
	for _, host := range hosts {
		if _, _, err := net.SplitHostPort(host); err == nil {
			s.addrs = append(s.addrs, host)
		} else {
			s.addrs = append(s.addrs, net.JoinHostPort(host, "53"))
		}
	}
	return s
}

func (s *servers) exchange(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
	query := new(dns.Msg)
	query.SetQuestion(dns.Fqdn(name), qtype)
	query.RecursionDesired = true
	// ask for the DNSSEC records, and for the upstream not to judge them: that is done here
	query.CheckingDisabled = true
	query.SetEdns0(1232, true)

	var last error
	for range attempts {
		for _, addr := range s.addrs {
			if err := ctx.Err(); err != nil {
				return nil, lookupFailed(name, "%v", err)
			}
			msg, err := s.exchangeOne(ctx, query, addr)
			if err == nil {
				return msg, nil
			}
			last = err
		}
	}
	return nil, lookupFailed(name, "%v", last)
}

func (s *servers) exchangeOne(ctx context.Context, query *dns.Msg, addr string) (*dns.Msg, error) {
	udp := &dns.Client{Net: "udp", Timeout: s.timeout}
	msg, _, err := udp.ExchangeContext(ctx, query, addr)
	if err == nil && !msg.Truncated {
		return msg, nil
	}
	// too large for a datagram, or UDP failed: DNSSEC answers often need TCP
	tcp := &dns.Client{Net: "tcp", Timeout: s.timeout}
	msg, _, err = tcp.ExchangeContext(ctx, query, addr)
	if err != nil {
		return nil, err
	}
	if msg.Truncated {
		return nil, errors.New("the answer was truncated even over TCP")
	}
	return msg, nil
}

// Option configures a [Resolver].
type Option func(*config)

type config struct {
	upstreams   []string
	fallback    []string
	timeout     time.Duration
	anchors     []*dns.DS
	systemHosts func() []string
	now         func() time.Time
}

// WithUpstreams makes the resolver use exactly these resolvers: no probe and
// no fallback. Each is an IP address, optionally with a port.
func WithUpstreams(addrs ...string) Option {
	return func(c *config) { c.upstreams = addrs }
}

// WithFallback replaces the resolvers fallen back to when the system's cannot do DNSSEC.
func WithFallback(addrs ...string) Option {
	return func(c *config) { c.fallback = addrs }
}

// WithoutFallback makes the resolver use the system's resolvers or fail:
// lookup names are never sent to a public resolver.
func WithoutFallback() Option {
	return func(c *config) { c.fallback = nil }
}

// WithTimeout sets how long one attempt at a query may take before it counts
// as failed. The default is DefaultTimeout.
func WithTimeout(timeout time.Duration) Option {
	return func(c *config) { c.timeout = timeout }
}

// systemResolvers reads the resolvers the system is configured with.
func systemResolvers() []string {
	conf, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	hosts := make([]string, 0, len(conf.Servers))
	for _, server := range conf.Servers {
		hosts = append(hosts, net.JoinHostPort(server, conf.Port))
	}
	return hosts
}

// Resolver resolves opki records with local DNSSEC validation. It implements
// opki.Lookup and is safe for concurrent use.
type Resolver struct {
	system, fallback, explicit *validator

	probe     sync.Once
	systemOK  bool
	demoted   atomic.Bool
	now       func() time.Time
	probeName string
}

// New returns a resolver: the system's resolvers, probed, with the public
// fallback, unless options say otherwise.
func New(options ...Option) (*Resolver, error) {
	c := config{fallback: PublicResolvers, timeout: DefaultTimeout, anchors: rootAnchors, systemHosts: systemResolvers, now: time.Now}
	for _, option := range options {
		option(&c)
	}
	r := &Resolver{now: c.now, probeName: "."}
	build := func(hosts []string) *validator {
		return newValidator(newServers(hosts, c.timeout), c.anchors, c.now)
	}
	if len(c.upstreams) > 0 {
		r.explicit = build(c.upstreams)
		return r, nil
	}
	// an unreadable system configuration is treated like a resolver that failed the probe
	if hosts := c.systemHosts(); len(hosts) > 0 {
		r.system = build(hosts)
	}
	if len(c.fallback) > 0 {
		r.fallback = build(c.fallback)
	}
	if r.system == nil && r.fallback == nil {
		return nil, &opki.Error{Code: opki.CodeResolverNoDNSSEC, Message: "the local resolver does not support DNSSEC and the fallback is turned off"}
	}
	return r, nil
}

// systemWorks reports whether the system's resolvers pass enough DNSSEC data
// to validate through them: the root key set must validate. It is checked once.
func (r *Resolver) systemWorks(ctx context.Context) bool {
	r.probe.Do(func() {
		if r.system == nil {
			return
		}
		state, err := r.system.zone(ctx, r.probeName)
		r.systemOK = err == nil && !state.insecure
	})
	return r.systemOK
}

// Upstream reports which upstream lookups currently go to first. It changes
// from the system's resolvers to the fallback if the system's fail a lookup
// that the fallback then answers.
func (r *Resolver) Upstream(ctx context.Context) Upstream {
	switch {
	case r.explicit != nil:
		return UpstreamExplicit
	case r.systemWorks(ctx) && !r.demoted.Load():
		return UpstreamSystem
	}
	return UpstreamFallback
}

// final reports whether a result is a validated one that no other upstream
// will change: an answer, a proven absence, or a provably unsigned zone.
func final(err error) bool {
	return err == nil || errors.Is(err, opki.CodeUnsigned)
}

// LookupTXT answers a TXT query with a validated result. See opki.Lookup.
func (r *Resolver) LookupTXT(ctx context.Context, name string) (opki.TXTAnswer, error) {
	if r.explicit != nil {
		return r.explicit.lookupTXT(ctx, name)
	}
	noDNSSEC := &opki.Error{Code: opki.CodeResolverNoDNSSEC, Message: "the local resolver does not support DNSSEC and the fallback is turned off"}
	if !r.systemWorks(ctx) {
		if r.fallback == nil {
			return opki.TXTAnswer{}, noDNSSEC
		}
		return r.fallback.lookupTXT(ctx, name)
	}
	if r.fallback == nil {
		return r.system.lookupTXT(ctx, name)
	}
	// Both are usable. A lookup that fails through one is retried once through the
	// other before the failure is reported. The system resolvers go first until
	// they fail a lookup the fallback then answers; after that the fallback goes
	// first, so the timeout is paid once and not on every such lookup.
	demoted := r.demoted.Load()
	first, second := r.system, r.fallback
	if demoted {
		first, second = r.fallback, r.system
	}
	answer, firstErr := first.lookupTXT(ctx, name)
	if final(firstErr) {
		return answer, firstErr
	}
	answer, err := second.lookupTXT(ctx, name)
	if !final(err) {
		// report the failure of the upstream that was preferred
		return opki.TXTAnswer{}, firstErr
	}
	if !demoted {
		r.demoted.Store(true)
	}
	return answer, err
}

// ResolveRoots looks up where domain publishes, its root list and the listed roots.
func (r *Resolver) ResolveRoots(ctx context.Context, domain opki.Domain) (*opki.DomainTrust, error) {
	return opki.ResolveRoots(ctx, r, domain, r.now())
}

// ResolveChain looks up the chain for one signer of domain.
func (r *Resolver) ResolveChain(ctx context.Context, domain opki.Domain, signer opki.KeyID) (*opki.DomainTrust, error) {
	return opki.ResolveChain(ctx, r, domain, signer, r.now())
}

// Refresh looks everything in trust up again.
func (r *Resolver) Refresh(ctx context.Context, trust *opki.DomainTrust) (*opki.DomainTrust, error) {
	return opki.Refresh(ctx, r, trust, r.now())
}

// ResolveRepos looks up the repositories domain publishes, by name.
func (r *Resolver) ResolveRepos(ctx context.Context, domain opki.Domain) (*opki.Found[opki.Repo], error) {
	return opki.ResolveRepos(ctx, r, domain, r.now())
}

// ResolveSigned looks up the signatures domain publishes over the builds of
// the file called name.
func (r *Resolver) ResolveSigned(ctx context.Context, domain opki.Domain, name string) (*opki.Found[opki.Signed], error) {
	return opki.ResolveSigned(ctx, r, domain, name, r.now())
}
