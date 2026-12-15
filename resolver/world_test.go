package resolver

import (
	"context"
	"crypto"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// A small signed DNS hierarchy held in memory, answering queries the way a
// DNSSEC-aware recursive resolver would. Tests tamper with its answers to play
// the attacker.

var testNow = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

type testZone struct {
	name     string
	signed   bool
	nsec3    bool
	optOut   bool
	key      *dns.DNSKEY
	priv     crypto.Signer
	records  map[string]map[uint16][]dns.RR
	sigStart time.Time
	sigEnd   time.Time
}

type world struct {
	t      testing.TB
	zones  map[string]*testZone
	tamper func(name string, qtype uint16, msg *dns.Msg)
	down   bool
	count  int
}

func newWorld(t testing.TB) *world {
	return &world{t: t, zones: map[string]*testZone{}}
}

func rr(t testing.TB, text string) dns.RR {
	t.Helper()
	parsed, err := dns.NewRR(text)
	if err != nil {
		t.Fatalf("bad test record %q: %v", text, err)
	}
	return parsed
}

// under returns label.zone, coping with the root.
func under(label, zone string) string {
	if zone == "." {
		return label + "."
	}
	return label + "." + zone
}

// zone adds a zone. Options: "unsigned", "nsec3", "optout".
func (w *world) zone(name string, options ...string) *testZone {
	z := &testZone{
		name: name, signed: !slices.Contains(options, "unsigned"),
		nsec3: slices.Contains(options, "nsec3") || slices.Contains(options, "optout"), optOut: slices.Contains(options, "optout"),
		records: map[string]map[uint16][]dns.RR{}, sigStart: testNow.Add(-time.Hour), sigEnd: testNow.Add(24 * time.Hour),
	}
	w.zones[name] = z
	z.add(rr(w.t, name+" 3600 IN SOA "+under("ns", name)+" "+under("admin", name)+" 1 7200 3600 1209600 300"))
	z.add(rr(w.t, name+" 3600 IN NS "+under("ns", name)))
	if z.signed {
		z.key = &dns.DNSKEY{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600}, Flags: 257, Protocol: 3, Algorithm: dns.ED25519}
		priv, err := z.key.Generate(256)
		if err != nil {
			w.t.Fatal(err)
		}
		z.priv = priv.(crypto.Signer)
		z.add(z.key)
	}
	return z
}

// delegate records child as a delegation in parent, with a DS if the child is signed.
func (w *world) delegate(parent, child *testZone) {
	parent.add(rr(w.t, child.name+" 3600 IN NS "+under("ns", child.name)))
	if child.signed {
		parent.add(child.key.ToDS(dns.SHA256))
	}
}

func (z *testZone) add(records ...dns.RR) {
	for _, r := range records {
		name := dns.CanonicalName(r.Header().Name)
		if z.records[name] == nil {
			z.records[name] = map[uint16][]dns.RR{}
		}
		z.records[name][r.Header().Rrtype] = append(z.records[name][r.Header().Rrtype], r)
	}
}

// isDelegation reports whether name is a zone cut inside this zone.
func (z *testZone) isDelegation(name string) bool {
	return name != z.name && len(z.records[name][dns.TypeNS]) > 0
}

func (z *testZone) sign(t testing.TB, set []dns.RR) *dns.RRSIG {
	t.Helper()
	owner := set[0].Header().Name
	labels := dns.CountLabel(owner)
	if strings.HasPrefix(owner, "*.") {
		labels--
	}
	sig := &dns.RRSIG{
		Hdr:         dns.RR_Header{Name: owner, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: set[0].Header().Ttl},
		TypeCovered: set[0].Header().Rrtype, Algorithm: z.key.Algorithm, Labels: uint8(labels), OrigTtl: set[0].Header().Ttl,
		Expiration: uint32(z.sigEnd.Unix()), Inception: uint32(z.sigStart.Unix()), KeyTag: z.key.KeyTag(), SignerName: z.name,
	}
	if err := sig.Sign(z.priv, set); err != nil {
		t.Fatal(err)
	}
	return sig
}

// with returns a record set followed by its signature, if the zone signs.
func (z *testZone) with(t testing.TB, set []dns.RR) []dns.RR {
	out := slices.Clone(set)
	// parent-side NS records at a delegation are not signed
	delegationNS := set[0].Header().Rrtype == dns.TypeNS && z.isDelegation(dns.CanonicalName(set[0].Header().Name))
	if z.signed && !delegationNS {
		out = append(out, z.sign(t, set))
	}
	return out
}

func (z *testZone) bitmap(name string) []uint16 {
	var types []uint16
	for t := range z.records[name] {
		types = append(types, t)
	}
	// a delegation without DS has nothing signed at it
	if !z.isDelegation(name) || len(z.records[name][dns.TypeDS]) > 0 {
		types = append(types, dns.TypeRRSIG)
	}
	return types
}

// names returns the zone's owner names in canonical order.
func (z *testZone) names() []string {
	var names []string
	for name := range z.records {
		names = append(names, name)
	}
	slices.SortFunc(names, compareCanonical)
	return names
}

func (z *testZone) nsecFor(index int) *dns.NSEC {
	names := z.names()
	name := names[index]
	types := append(z.bitmap(name), dns.TypeNSEC)
	slices.Sort(types)
	return &dns.NSEC{
		Hdr:        dns.RR_Header{Name: name, Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
		NextDomain: names[(index+1)%len(names)], TypeBitMap: slices.Compact(types),
	}
}

// nsecCovering returns the NSEC record that matches name, or the one that covers it.
func (z *testZone) nsecCovering(name string) *dns.NSEC {
	names := z.names()
	for i := range names {
		nsec := z.nsecFor(i)
		if names[i] == name || nsecCovers(nsec, name) {
			return nsec
		}
	}
	return nil
}

const (
	testSalt       = "ABCD"
	testIterations = 2
)

func (z *testZone) hash(name string) string {
	return dns.HashName(name, dns.SHA1, testIterations, testSalt)
}

// nsec3Chain returns the zone's NSEC3 records in hash order. With opt-out,
// unsigned delegations are left out.
func (z *testZone) nsec3Chain() []*dns.NSEC3 {
	type entry struct{ hash, name string }
	var entries []entry
	for _, name := range z.names() {
		if z.optOut && z.isDelegation(name) && len(z.records[name][dns.TypeDS]) == 0 {
			continue
		}
		entries = append(entries, entry{z.hash(name), name})
	}
	slices.SortFunc(entries, func(a, b entry) int { return strings.Compare(a.hash, b.hash) })
	var chain []*dns.NSEC3
	for i, e := range entries {
		types := z.bitmap(e.name)
		slices.Sort(types)
		flags := uint8(0)
		if z.optOut {
			flags = 1
		}
		chain = append(chain, &dns.NSEC3{
			Hdr:  dns.RR_Header{Name: strings.ToLower(e.hash) + "." + z.name, Rrtype: dns.TypeNSEC3, Class: dns.ClassINET, Ttl: 300},
			Hash: dns.SHA1, Flags: flags, Iterations: testIterations, SaltLength: uint8(len(testSalt) / 2), Salt: testSalt,
			NextDomain: entries[(i+1)%len(entries)].hash, HashLength: 20, TypeBitMap: slices.Compact(types),
		})
	}
	return chain
}

func (z *testZone) nsec3Matching(name string) *dns.NSEC3 {
	for _, n := range z.nsec3Chain() {
		if n.Match(name) {
			return n
		}
	}
	return nil
}

func (z *testZone) nsec3Covering(name string) *dns.NSEC3 {
	for _, n := range z.nsec3Chain() {
		if n.Cover(name) {
			return n
		}
	}
	return nil
}

// zoneFor returns the zone that answers a query: the deepest enclosing zone,
// or its parent for a DS query at a zone apex.
func (w *world) zoneFor(name string, qtype uint16) *testZone {
	var best *testZone
	for _, z := range w.zones {
		if !dns.IsSubDomain(z.name, name) {
			continue
		}
		if qtype == dns.TypeDS && z.name == name && name != "." {
			continue
		}
		if best == nil || len(z.name) > len(best.name) {
			best = z
		}
	}
	return best
}

// denial builds the authority section proving that (name, qtype) does not exist in z.
func (z *testZone) denial(t testing.TB, name string, exists bool) []dns.RR {
	out := z.with(t, z.records[z.name][dns.TypeSOA])
	if !z.signed {
		return out
	}
	add := func(r dns.RR) {
		for _, have := range out {
			if have.String() == r.String() {
				return
			}
		}
		out = append(out, z.with(t, []dns.RR{r})...)
	}
	if !z.nsec3 {
		add(z.nsecCovering(name))
		if !exists {
			// the wildcard at the closest encloser does not exist either
			cover := z.nsecCovering(name)
			encloser := commonAncestor(name, cover.Hdr.Name)
			if other := commonAncestor(name, cover.NextDomain); dns.CountLabel(other) > dns.CountLabel(encloser) {
				encloser = other
			}
			add(z.nsecCovering(under("*", encloser)))
		}
		return out
	}
	if match := z.nsec3Matching(name); match != nil {
		add(match)
		return out
	}
	// closest encloser, next closer name, wildcard
	labels := dns.SplitDomainName(name)
	for i := 1; i <= len(labels); i++ {
		encloser := dns.Fqdn(strings.Join(labels[i:], "."))
		if match := z.nsec3Matching(encloser); match != nil {
			add(match)
			add(z.nsec3Covering(dns.Fqdn(strings.Join(labels[i-1:], "."))))
			if w := z.nsec3Covering(under("*", encloser)); w != nil {
				add(w)
			}
			break
		}
	}
	return out
}

func (w *world) exchange(_ context.Context, name string, qtype uint16) (*dns.Msg, error) {
	w.count++
	if w.down {
		return nil, lookupFailed(name, "timed out")
	}
	name = dns.CanonicalName(name)
	msg := new(dns.Msg)
	msg.SetQuestion(name, qtype)
	msg.Response = true
	z := w.zoneFor(name, qtype)
	switch set := z.records[name][qtype]; {
	case len(set) > 0:
		msg.Answer = z.with(w.t, set)
	case len(z.records[name][dns.TypeCNAME]) > 0:
		msg.Answer = z.with(w.t, z.records[name][dns.TypeCNAME])
	default:
		_, exists := z.records[name]
		if !exists {
			msg.Rcode = dns.RcodeNameError
		}
		msg.Ns = z.denial(w.t, name, exists)
	}
	if w.tamper != nil {
		w.tamper(name, qtype, msg)
	}
	return msg, nil
}

// standard builds the hierarchy most tests use:
//
//	.                 signed, NSEC
//	  example.        signed, NSEC      holds the records under test
//	    sub.example.  signed, NSEC
//	    plain.example. unsigned
//	  three.          signed, NSEC3
//	  optout.         signed, NSEC3 with opt-out
//	    loose.optout. unsigned
func standard(t testing.TB) (*world, *validator) {
	w := newWorld(t)
	root := w.zone(".")
	example, three, optout := w.zone("example."), w.zone("three.", "nsec3"), w.zone("optout.", "optout")
	sub, plain, loose := w.zone("sub.example."), w.zone("plain.example.", "unsigned"), w.zone("loose.optout.", "unsigned")
	for _, z := range []*testZone{example, three, optout} {
		w.delegate(root, z)
	}
	w.delegate(example, sub)
	w.delegate(example, plain)
	w.delegate(optout, loose)

	example.add(rr(t, `_opki.example. 300 IN TXT "v=opki1; k=root; id=abc"`))
	example.add(rr(t, `big._opki.example. 300 IN TXT "first part " "second part"`))
	example.add(rr(t, `www.example. 300 IN A 192.0.2.1`))
	example.add(rr(t, `alias.example. 300 IN CNAME www.example.`))
	example.add(rr(t, `*.wild.example. 300 IN TXT "from a wildcard"`))
	sub.add(rr(t, `_opki.sub.example. 60 IN TXT "in the child zone"`))
	plain.add(rr(t, `_opki.plain.example. 300 IN TXT "unsigned"`))
	three.add(rr(t, `_opki.three. 300 IN TXT "in an NSEC3 zone"`))
	three.add(rr(t, `www.three. 300 IN A 192.0.2.3`))
	optout.add(rr(t, `www.optout. 300 IN A 192.0.2.4`))
	loose.add(rr(t, `_opki.loose.optout. 300 IN TXT "unsigned"`))

	anchors := []*dns.DS{root.key.ToDS(dns.SHA256)}
	return w, newValidator(w, anchors, func() time.Time { return testNow })
}

func codeOf(err error) string {
	if err == nil {
		return "ok"
	}
	for _, code := range []string{"bogus", "unsigned", "lookup"} {
		if errorHasCode(err, code) {
			return code
		}
	}
	return "other: " + err.Error()
}
