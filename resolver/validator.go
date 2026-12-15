package resolver

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	opki "github.com/platform-engineering-labs/opki-go"
)

// exchanger sends one query to an upstream resolver and returns its response,
// unvalidated. Queries ask for DNSSEC records and for checking to be disabled,
// so that the upstream only carries the data.
type exchanger interface {
	exchange(ctx context.Context, name string, qtype uint16) (*dns.Msg, error)
}

// maxNSEC3Iterations bounds the work an NSEC3 proof may ask for (RFC 9276
// recommends zero; anything this high is treated as a failed proof).
const maxNSEC3Iterations = 150

// validator checks DNSSEC itself, from the root trust anchor down. The
// upstream it queries is only a transport: its AD bit is never consulted.
type validator struct {
	ex      exchanger
	anchors []*dns.DS
	now     func() time.Time

	mu    sync.Mutex
	zones map[string]zoneState
}

// zoneState is what is known about a zone: its validated keys, or that it is
// provably unsigned.
type zoneState struct {
	keys     []*dns.DNSKEY
	insecure bool
	expires  time.Time
}

func newValidator(ex exchanger, anchors []*dns.DS, now func() time.Time) *validator {
	return &validator{ex: ex, anchors: anchors, now: now, zones: map[string]zoneState{}}
}

func bogus(name, format string, args ...any) error {
	return &opki.Error{Code: opki.CodeBogus, Message: fmt.Sprintf("DNSSEC validation failed for %s: %s", strings.TrimSuffix(name, "."), fmt.Sprintf(format, args...))}
}

func unsigned(name string) error {
	return &opki.Error{Code: opki.CodeUnsigned, Message: strings.TrimSuffix(name, ".") + " is not in a DNSSEC-signed zone"}
}

func lookupFailed(name, format string, args ...any) error {
	return &opki.Error{Code: opki.CodeLookup, Message: fmt.Sprintf("DNS lookup failed: %s: %s", strings.TrimSuffix(name, "."), fmt.Sprintf(format, args...))}
}

func supportedAlgorithm(alg uint8) bool {
	switch alg {
	case dns.RSASHA256, dns.RSASHA512, dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED25519:
		return true
	}
	return false
}

// rrset is the records of one type at one name, with the signatures over them.
type rrset struct {
	rrs  []dns.RR
	sigs []*dns.RRSIG
}

// collect groups a message section into record sets keyed by canonical owner name and type.
func collect(section []dns.RR) map[string]map[uint16]*rrset {
	out := map[string]map[uint16]*rrset{}
	get := func(name string, t uint16) *rrset {
		name = dns.CanonicalName(name)
		if out[name] == nil {
			out[name] = map[uint16]*rrset{}
		}
		if out[name][t] == nil {
			out[name][t] = &rrset{}
		}
		return out[name][t]
	}
	for _, rr := range section {
		if sig, ok := rr.(*dns.RRSIG); ok {
			set := get(sig.Hdr.Name, sig.TypeCovered)
			set.sigs = append(set.sigs, sig)
			continue
		}
		set := get(rr.Header().Name, rr.Header().Rrtype)
		set.rrs = append(set.rrs, rr)
	}
	return out
}

// query sends a query and rejects responses that are not answers at all.
func (v *validator) query(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
	msg, err := v.ex.exchange(ctx, name, qtype)
	if err != nil {
		return nil, err
	}
	if msg.Rcode != dns.RcodeSuccess && msg.Rcode != dns.RcodeNameError {
		return nil, lookupFailed(name, "the resolver answered %s", dns.RcodeToString[msg.Rcode])
	}
	return msg, nil
}

// minTTL returns the smallest TTL the validated set may be kept for: no
// longer than any record's TTL, the signature's original TTL, or the time
// until the signature expires.
func (v *validator) minTTL(set *rrset, sig *dns.RRSIG) uint32 {
	ttl := sig.OrigTtl
	for _, rr := range set.rrs {
		ttl = min(ttl, rr.Header().Ttl)
	}
	if left := int64(sig.Expiration) - v.now().Unix(); left < int64(ttl) {
		ttl = uint32(max(left, 0))
	}
	return ttl
}

// verifyWithKeys checks one record set against a zone's validated keys. It
// returns the signature that verified.
func (v *validator) verifyWithKeys(owner string, set *rrset, keys []*dns.DNSKEY) (*dns.RRSIG, error) {
	if len(set.rrs) == 0 {
		return nil, bogus(owner, "empty record set")
	}
	labels := dns.CountLabel(owner)
	why := "no signature"
	for _, sig := range set.sigs {
		switch {
		case !supportedAlgorithm(sig.Algorithm):
			why = "signature algorithm not supported"
			continue
		case !sig.ValidityPeriod(v.now()):
			why = "signature expired or not yet valid"
			continue
		case int(sig.Labels) > labels:
			why = "signature label count exceeds the name"
			continue
		case int(sig.Labels) < labels && !(int(sig.Labels) == labels-1 && strings.HasPrefix(owner, "*.")):
			// the record was synthesised from a wildcard. Accepting that needs a proof
			// that no closer name exists; opki's names are never wildcards, so refuse.
			why = "wildcard-synthesised answers are not accepted"
			continue
		}
		for _, key := range keys {
			if key.KeyTag() != sig.KeyTag || key.Algorithm != sig.Algorithm {
				continue
			}
			if err := sig.Verify(key, set.rrs); err == nil {
				return sig, nil
			}
			why = "signature does not verify"
		}
	}
	return nil, bogus(owner, "%s", why)
}

// verifyRRset validates a record set whose signer may be any zone enclosing
// its owner. mustBeAbove, when set, requires the signer to be a proper
// ancestor of that name (as for DS, which belongs to the parent).
// insecure is true when the signing zone is provably unsigned.
func (v *validator) verifyRRset(ctx context.Context, owner string, set *rrset, properAncestorOf string) (ttl uint32, signer string, insecure bool, err error) {
	if len(set.sigs) == 0 {
		return 0, "", false, bogus(owner, "record set is not signed")
	}
	signer = dns.CanonicalName(set.sigs[0].SignerName)
	for _, sig := range set.sigs {
		if dns.CanonicalName(sig.SignerName) != signer {
			return 0, "", false, bogus(owner, "signatures name different zones")
		}
	}
	if !dns.IsSubDomain(signer, owner) {
		return 0, "", false, bogus(owner, "signed by %s, which does not contain it", signer)
	}
	if properAncestorOf != "" && (signer == properAncestorOf || !dns.IsSubDomain(signer, properAncestorOf)) {
		return 0, "", false, bogus(owner, "signed by %s, not by a parent zone", signer)
	}
	state, err := v.zone(ctx, signer)
	if err != nil {
		return 0, "", false, err
	}
	if state.insecure {
		return 0, signer, true, nil
	}
	sig, err := v.verifyWithKeys(owner, set, state.keys)
	if err != nil {
		return 0, "", false, err
	}
	return v.minTTL(set, sig), signer, false, nil
}

// zone returns the validated keys of a zone, or that it is provably unsigned.
func (v *validator) zone(ctx context.Context, name string) (zoneState, error) {
	v.mu.Lock()
	cached, ok := v.zones[name]
	v.mu.Unlock()
	if ok && v.now().Before(cached.expires) {
		return cached, nil
	}
	state, err := v.validateZone(ctx, name)
	if err != nil {
		return zoneState{}, err
	}
	v.mu.Lock()
	v.zones[name] = state
	v.mu.Unlock()
	return state, nil
}

func (v *validator) validateZone(ctx context.Context, name string) (zoneState, error) {
	ds, dsTTL := v.anchors, uint32(3600)
	if name != "." {
		result, err := v.delegation(ctx, name)
		if err != nil {
			return zoneState{}, err
		}
		switch result.kind {
		case delegationInsecure:
			return zoneState{insecure: true, expires: v.now().Add(time.Duration(result.ttl) * time.Second)}, nil
		case delegationNone:
			return zoneState{}, bogus(name, "signatures name it as a zone, but its parent says it is not one")
		}
		ds, dsTTL = result.ds, result.ttl
	}

	msg, err := v.query(ctx, name, dns.TypeDNSKEY)
	if err != nil {
		return zoneState{}, err
	}
	set := collect(msg.Answer)[name][dns.TypeDNSKEY]
	if set == nil || len(set.rrs) == 0 {
		return zoneState{}, bogus(name, "the zone has a DS record but no DNSKEY records")
	}
	var keys []*dns.DNSKEY
	for _, rr := range set.rrs {
		if key, ok := rr.(*dns.DNSKEY); ok && key.Protocol == 3 && key.Flags&dns.ZONE != 0 {
			keys = append(keys, key)
		}
	}
	// a key the parent vouches for must sign the whole key set
	var anchored []*dns.DNSKEY
	for _, d := range ds {
		if !supportedAlgorithm(d.Algorithm) || (d.DigestType != dns.SHA256 && d.DigestType != dns.SHA384) {
			continue
		}
		for _, key := range keys {
			if key.KeyTag() != d.KeyTag || key.Algorithm != d.Algorithm {
				continue
			}
			if computed := key.ToDS(d.DigestType); computed != nil && strings.EqualFold(computed.Digest, d.Digest) {
				anchored = append(anchored, key)
			}
		}
	}
	if len(anchored) == 0 {
		return zoneState{}, bogus(name, "no DNSKEY matches the DS records its parent publishes")
	}
	sig, err := v.verifyWithKeys(name, set, anchored)
	if err != nil {
		return zoneState{}, err
	}
	ttl := min(v.minTTL(set, sig), dsTTL)
	return zoneState{keys: keys, expires: v.now().Add(time.Duration(ttl) * time.Second)}, nil
}

type delegationKind int

const (
	// delegationSecure: the parent publishes DS records for the name.
	delegationSecure delegationKind = iota
	// delegationInsecure: the name is delegated without DS records, or may be
	// (an NSEC3 opt-out span): everything at and below it is unsigned.
	delegationInsecure
	// delegationNone: the name is not a zone cut, or does not exist.
	delegationNone
)

type delegationResult struct {
	kind delegationKind
	ds   []*dns.DS
	ttl  uint32
}

// delegation asks the parent side about a name: is it delegated, and with DS records?
func (v *validator) delegation(ctx context.Context, name string) (delegationResult, error) {
	msg, err := v.query(ctx, name, dns.TypeDS)
	if err != nil {
		return delegationResult{}, err
	}
	if set := collect(msg.Answer)[name][dns.TypeDS]; set != nil && len(set.rrs) > 0 {
		ttl, _, insecure, err := v.verifyRRset(ctx, name, set, name)
		if err != nil {
			return delegationResult{}, err
		}
		if insecure {
			return delegationResult{kind: delegationInsecure, ttl: 300}, nil
		}
		var ds []*dns.DS
		for _, rr := range set.rrs {
			if d, ok := rr.(*dns.DS); ok {
				ds = append(ds, d)
			}
		}
		return delegationResult{kind: delegationSecure, ds: ds, ttl: ttl}, nil
	}
	denial, err := v.denial(ctx, msg, name, dns.TypeDS)
	if err != nil {
		return delegationResult{}, err
	}
	switch {
	case denial.unsigned, denial.optOut, denial.delegation:
		return delegationResult{kind: delegationInsecure, ttl: denial.ttl}, nil
	}
	return delegationResult{kind: delegationNone, ttl: denial.ttl}, nil
}

// provablyInsecure reports whether name lies below an unsigned delegation, or
// (when inclusive) is one itself, walking down from the root. Each step is
// itself validated, so an attacker cannot make a signed zone look unsigned by
// stripping signatures.
//
// A question about the delegation of a name asks only about its ancestors
// (inclusive false): asking about the name itself would be the same question
// again.
func (v *validator) provablyInsecure(ctx context.Context, name string, inclusive bool) (bool, error) {
	labels := dns.SplitDomainName(name)
	lowest := 0
	if !inclusive {
		lowest = 1
	}
	for i := len(labels) - 1; i >= lowest; i-- {
		ancestor := dns.Fqdn(strings.Join(labels[i:], "."))
		v.mu.Lock()
		cached, ok := v.zones[ancestor]
		v.mu.Unlock()
		if ok && v.now().Before(cached.expires) {
			if cached.insecure {
				return true, nil
			}
			continue
		}
		result, err := v.delegation(ctx, ancestor)
		if err != nil {
			return false, err
		}
		if result.kind == delegationInsecure {
			v.mu.Lock()
			v.zones[ancestor] = zoneState{insecure: true, expires: v.now().Add(time.Duration(result.ttl) * time.Second)}
			v.mu.Unlock()
			return true, nil
		}
	}
	return false, nil
}

// lookupTXT answers a TXT query with a validated result.
func (v *validator) lookupTXT(ctx context.Context, name string) (opki.TXTAnswer, error) {
	name = dns.CanonicalName(name)
	msg, err := v.query(ctx, name, dns.TypeTXT)
	if err != nil {
		return opki.TXTAnswer{}, err
	}
	answer := collect(msg.Answer)
	if set := answer[name][dns.TypeCNAME]; set != nil && len(set.rrs) > 0 {
		return opki.TXTAnswer{}, lookupFailed(name, "the name is an alias (CNAME), which opki does not follow")
	}

	set := answer[name][dns.TypeTXT]
	if set == nil || len(set.rrs) == 0 {
		denial, err := v.denial(ctx, msg, name, dns.TypeTXT)
		if err != nil {
			return opki.TXTAnswer{}, err
		}
		if denial.unsigned || denial.optOut || denial.delegation {
			return opki.TXTAnswer{}, unsigned(name)
		}
		return opki.TXTAnswer{Absent: true, TTL: denial.ttl}, nil
	}

	if len(set.sigs) == 0 {
		// an unsigned answer is acceptable evidence of nothing; either the zone is
		// provably unsigned, or the signatures were stripped
		insecure, err := v.provablyInsecure(ctx, name, true)
		if err != nil {
			return opki.TXTAnswer{}, err
		}
		if insecure {
			return opki.TXTAnswer{}, unsigned(name)
		}
		return opki.TXTAnswer{}, bogus(name, "the answer is not signed, but the zone is")
	}
	ttl, _, insecure, err := v.verifyRRset(ctx, name, set, "")
	if err != nil {
		return opki.TXTAnswer{}, err
	}
	if insecure {
		return opki.TXTAnswer{}, unsigned(name)
	}
	values := make([]string, 0, len(set.rrs))
	for _, rr := range set.rrs {
		if txt, ok := rr.(*dns.TXT); ok {
			values = append(values, strings.Join(txt.Txt, ""))
		}
	}
	return opki.TXTAnswer{Values: values, TTL: ttl}, nil
}
