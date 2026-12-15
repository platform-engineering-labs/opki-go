package resolver

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	opki "github.com/platform-engineering-labs/opki-go"
)

func errorHasCode(err error, code string) bool { return errors.Is(err, opki.Code(code)) }

var bg = context.Background()

func TestValidatedAnswers(t *testing.T) {
	_, v := standard(t)
	for _, c := range []struct {
		name   string
		values []string
		ttl    uint32
	}{
		{"_opki.example", []string{"v=opki1; k=root; id=abc"}, 300},
		{"big._opki.example", []string{"first part second part"}, 300}, // strings of one record are joined
		{"_opki.sub.example", []string{"in the child zone"}, 60},       // two delegations deep
		{"_opki.three", []string{"in an NSEC3 zone"}, 300},
		{"_OPKI.Example.", []string{"v=opki1; k=root; id=abc"}, 300}, // names are case-insensitive
	} {
		answer, err := v.lookupTXT(bg, c.name)
		if err != nil || answer.Absent || !slices.Equal(answer.Values, c.values) || answer.TTL != c.ttl {
			t.Errorf("%s: got %+v, %v", c.name, answer, err)
		}
	}
}

func TestProvenAbsence(t *testing.T) {
	_, v := standard(t)
	for _, name := range []string{
		"missing._opki.example", // NSEC, the name does not exist
		"nothing.example",       // NSEC, the name does not exist
		"www.example",           // NSEC, the name exists without TXT
		"example",               // NSEC, the apex has no TXT
		"missing.sub.example",   // in the child zone
		"missing.three",         // NSEC3, the name does not exist
		"deep.missing.three",    // NSEC3, closest encloser two labels up
		"www.three",             // NSEC3, the name exists without TXT
	} {
		answer, err := v.lookupTXT(bg, name)
		if err != nil || !answer.Absent || len(answer.Values) != 0 || answer.TTL != 300 {
			t.Errorf("%s: got %+v, %v; want a proven absence", name, answer, err)
		}
	}
}

func TestUnsignedZonesAreReportedAsSuch(t *testing.T) {
	_, v := standard(t)
	for _, name := range []string{
		"_opki.plain.example",   // an unsigned delegation, record exists
		"missing.plain.example", // an unsigned delegation, record does not
		"_opki.loose.optout",    // under an NSEC3 opt-out span, record exists
		"missing.loose.optout",  // under an NSEC3 opt-out span, record does not
	} {
		if _, err := v.lookupTXT(bg, name); codeOf(err) != "unsigned" {
			t.Errorf("%s: got %v, want unsigned", name, err)
		}
	}
}

func TestUnsupportedAnswerForms(t *testing.T) {
	_, v := standard(t)
	if _, err := v.lookupTXT(bg, "alias.example"); codeOf(err) != "lookup" || !strings.Contains(err.Error(), "CNAME") {
		t.Errorf("a CNAME: got %v", err)
	}
	// a wildcard-synthesised answer carries a signature for fewer labels than the name
	w, v := standard(t)
	w.tamper = func(name string, qtype uint16, msg *dns.Msg) {
		if name == "x.wild.example." && qtype == dns.TypeTXT {
			zone := w.zones["example."]
			wildcard := zone.records["*.wild.example."][dns.TypeTXT]
			expanded := dns.Copy(wildcard[0])
			expanded.Header().Name = name
			sig := dns.Copy(zone.sign(t, wildcard)).(*dns.RRSIG)
			sig.Hdr.Name = name
			msg.Rcode, msg.Ns, msg.Answer = dns.RcodeSuccess, nil, []dns.RR{expanded, sig}
		}
	}
	if _, err := v.lookupTXT(bg, "x.wild.example"); codeOf(err) != "bogus" || !strings.Contains(err.Error(), "wildcard") {
		t.Errorf("a wildcard answer: got %v", err)
	}
}

// attack runs one lookup with the world's answers altered, and reports the outcome.
func attack(t *testing.T, name string, tamper func(w *world) func(string, uint16, *dns.Msg)) string {
	t.Helper()
	w, v := standard(t)
	w.tamper = tamper(w)
	_, err := v.lookupTXT(bg, name)
	return codeOf(err)
}

func only(name string, qtype uint16, f func(msg *dns.Msg)) func(string, uint16, *dns.Msg) {
	return func(n string, q uint16, msg *dns.Msg) {
		if n == name && q == qtype {
			f(msg)
		}
	}
}

func without(section []dns.RR, types ...uint16) []dns.RR {
	return slices.DeleteFunc(slices.Clone(section), func(r dns.RR) bool { return slices.Contains(types, r.Header().Rrtype) })
}

func TestForgedPositiveAnswersAreRejected(t *testing.T) {
	const name = "_opki.example."
	for what, tamper := range map[string]func(w *world) func(string, uint16, *dns.Msg){
		"signatures stripped": func(*world) func(string, uint16, *dns.Msg) {
			return only(name, dns.TypeTXT, func(m *dns.Msg) { m.Answer = without(m.Answer, dns.TypeRRSIG) })
		},
		"content changed": func(*world) func(string, uint16, *dns.Msg) {
			return only(name, dns.TypeTXT, func(m *dns.Msg) { m.Answer[0].(*dns.TXT).Txt = []string{"v=opki1; k=root; id=evil"} })
		},
		"a record added": func(w *world) func(string, uint16, *dns.Msg) {
			return only(name, dns.TypeTXT, func(m *dns.Msg) {
				m.Answer = append(m.Answer, rr(t, `_opki.example. 300 IN TXT "v=opki1; k=root; id=evil"`))
			})
		},
		"signed by an attacker's key": func(w *world) func(string, uint16, *dns.Msg) {
			evil := newWorld(t).zone("example.")
			return only(name, dns.TypeTXT, func(m *dns.Msg) {
				forged := []dns.RR{rr(t, `_opki.example. 300 IN TXT "v=opki1; k=root; id=evil"`)}
				m.Answer = append(forged, evil.sign(t, forged))
			})
		},
		"key set replaced with the attacker's": func(w *world) func(string, uint16, *dns.Msg) {
			evil := newWorld(t).zone("example.")
			return func(n string, q uint16, m *dns.Msg) {
				forged := []dns.RR{rr(t, `_opki.example. 300 IN TXT "v=opki1; k=root; id=evil"`)}
				switch {
				case n == name && q == dns.TypeTXT:
					m.Answer = append(forged, evil.sign(t, forged))
				case n == "example." && q == dns.TypeDNSKEY:
					m.Answer = []dns.RR{evil.key, evil.sign(t, []dns.RR{evil.key})}
				}
			}
		},
		"signed by another zone that is really signed": func(w *world) func(string, uint16, *dns.Msg) {
			// sub.example is a legitimate zone, but it does not contain _opki.example
			return only(name, dns.TypeTXT, func(m *dns.Msg) {
				forged := []dns.RR{rr(t, `_opki.example. 300 IN TXT "v=opki1; k=root; id=evil"`)}
				m.Answer = append(forged, w.zones["sub.example."].sign(t, forged))
			})
		},
		"signature expired": func(w *world) func(string, uint16, *dns.Msg) {
			w.zones["example."].sigEnd = testNow.Add(-time.Minute)
			return nil
		},
		"signature not yet valid": func(w *world) func(string, uint16, *dns.Msg) {
			w.zones["example."].sigStart = testNow.Add(time.Minute)
			return nil
		},
		"zone made to look unsigned by dropping its DS": func(w *world) func(string, uint16, *dns.Msg) {
			return func(n string, q uint16, m *dns.Msg) {
				switch {
				case n == name && q == dns.TypeTXT:
					m.Answer = []dns.RR{rr(t, `_opki.example. 300 IN TXT "v=opki1; k=root; id=evil"`)}
				case n == "example." && q == dns.TypeDS:
					m.Answer, m.Ns = nil, nil // "no DS", with nothing to prove it
				}
			}
		},
		"zone made to look unsigned with a borrowed denial": func(w *world) func(string, uint16, *dns.Msg) {
			return func(n string, q uint16, m *dns.Msg) {
				switch {
				case n == name && q == dns.TypeTXT:
					m.Answer = []dns.RR{rr(t, `_opki.example. 300 IN TXT "v=opki1; k=root; id=evil"`)}
				case n == "example." && q == dns.TypeDS:
					// the root's genuine proof that plain. does not exist, replayed
					m.Answer, m.Ns = nil, w.zones["."].denial(t, "plain.", false)
				}
			}
		},
	} {
		if got := attack(t, name, tamper); got != "bogus" {
			t.Errorf("%s: got %s, want bogus", what, got)
		}
	}
}

func TestForgedDenialsAreRejected(t *testing.T) {
	// the attacker wants a published record to look absent: that would read as a revocation
	const name = "_opki.example."
	deny := func(build func(w *world) []dns.RR) func(w *world) func(string, uint16, *dns.Msg) {
		return func(w *world) func(string, uint16, *dns.Msg) {
			return only(name, dns.TypeTXT, func(m *dns.Msg) { m.Answer, m.Ns = nil, build(w) })
		}
	}
	for what, tamper := range map[string]func(w *world) func(string, uint16, *dns.Msg){
		"an empty answer": deny(func(*world) []dns.RR { return nil }),
		"only an SOA": deny(func(w *world) []dns.RR {
			z := w.zones["example."]
			return z.with(t, z.records["example."][dns.TypeSOA])
		}),
		"a genuine denial of another name": deny(func(w *world) []dns.RR {
			return w.zones["example."].denial(t, "zzz.example.", false)
		}),
		"a genuine denial from another zone": deny(func(w *world) []dns.RR {
			return w.zones["sub.example."].denial(t, "missing.sub.example.", false)
		}),
		"an unsigned NSEC": deny(func(w *world) []dns.RR {
			return []dns.RR{&dns.NSEC{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300}, NextDomain: "a." + name, TypeBitMap: []uint16{dns.TypeNSEC, dns.TypeRRSIG}}}
		}),
		"an NSEC signed by the attacker": deny(func(w *world) []dns.RR {
			evil := newWorld(t).zone("example.")
			nsec := []dns.RR{&dns.NSEC{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300}, NextDomain: "a." + name, TypeBitMap: []uint16{dns.TypeNSEC, dns.TypeRRSIG}}}
			return append(nsec, evil.sign(t, nsec))
		}),
		"the real NSEC for the name, which lists TXT": deny(func(w *world) []dns.RR {
			z := w.zones["example."]
			return z.with(t, []dns.RR{z.nsecCovering(name)})
		}),
		"the parent's NSEC for a delegation, as if it covered the child": func(w *world) func(string, uint16, *dns.Msg) {
			return only("_opki.sub.example.", dns.TypeTXT, func(m *dns.Msg) {
				z := w.zones["example."]
				m.Answer, m.Ns = nil, z.with(t, []dns.RR{z.nsecCovering("sub.example.")})
			})
		},
	} {
		target := name
		if strings.Contains(what, "delegation") {
			target = "_opki.sub.example."
		}
		if got := attack(t, target, tamper); got != "bogus" {
			t.Errorf("%s: got %s, want bogus", what, got)
		}
	}

	// the same in an NSEC3 zone
	for what, build := range map[string]func(w *world) []dns.RR{
		"an empty answer":                  func(*world) []dns.RR { return nil },
		"a genuine denial of another name": func(w *world) []dns.RR { return w.zones["three."].denial(t, "zzz.three.", false) },
		"records with too many iterations": func(w *world) []dns.RR {
			z := w.zones["three."]
			var out []dns.RR
			for _, n := range z.nsec3Chain() {
				n.Iterations = maxNSEC3Iterations + 1
				out = append(out, z.with(t, []dns.RR{n})...)
			}
			return out
		},
	} {
		got := attack(t, "_opki.three.", func(w *world) func(string, uint16, *dns.Msg) {
			return only("_opki.three.", dns.TypeTXT, func(m *dns.Msg) { m.Answer, m.Ns = nil, build(w) })
		})
		if got != "bogus" {
			t.Errorf("NSEC3: %s: got %s, want bogus", what, got)
		}
	}
}

func TestStrippingProofsFromAGenuineDenial(t *testing.T) {
	for _, name := range []string{"missing._opki.example.", "www.example.", "missing.three.", "www.three."} {
		for what, strip := range map[string]func(m *dns.Msg){
			"no NSEC records": func(m *dns.Msg) { m.Ns = without(m.Ns, dns.TypeNSEC, dns.TypeNSEC3) },
			"no signatures":   func(m *dns.Msg) { m.Ns = without(m.Ns, dns.TypeRRSIG) },
			"nothing at all":  func(m *dns.Msg) { m.Ns = nil },
		} {
			got := attack(t, name, func(*world) func(string, uint16, *dns.Msg) { return only(name, dns.TypeTXT, strip) })
			if got != "bogus" {
				t.Errorf("%s, %s: got %s, want bogus", name, what, got)
			}
		}
	}
}

func TestTheTrustAnchorIsWhatIsTrusted(t *testing.T) {
	w, _ := standard(t)
	// a validator anchored to some other root key trusts nothing here
	other := newWorld(t).zone(".")
	v := newValidator(w, []*dns.DS{other.key.ToDS(dns.SHA256)}, func() time.Time { return testNow })
	for _, name := range []string{"_opki.example", "missing.example", "_opki.plain.example"} {
		if _, err := v.lookupTXT(bg, name); codeOf(err) != "bogus" {
			t.Errorf("%s under the wrong anchor: got %v, want bogus", name, err)
		}
	}
}

func TestTransportFailuresAreLookupErrors(t *testing.T) {
	w, v := standard(t)
	w.down = true
	if _, err := v.lookupTXT(bg, "_opki.example"); codeOf(err) != "lookup" {
		t.Errorf("an unreachable upstream: got %v", err)
	}
	w.down = false
	w.tamper = func(_ string, _ uint16, m *dns.Msg) { m.Rcode = dns.RcodeServerFailure }
	if _, err := v.lookupTXT(bg, "_opki.example"); codeOf(err) != "lookup" {
		t.Errorf("SERVFAIL: got %v", err)
	}
}

func TestZoneKeysAreCached(t *testing.T) {
	w, v := standard(t)
	if _, err := v.lookupTXT(bg, "_opki.example"); err != nil {
		t.Fatal(err)
	}
	cold := w.count
	if _, err := v.lookupTXT(bg, "big._opki.example"); err != nil {
		t.Fatal(err)
	}
	if warm := w.count - cold; warm != 1 {
		t.Errorf("a second lookup in the same zone made %d queries, want 1", warm)
	}
	// the record, the DS for its zone, that zone's keys, and the root's keys
	if cold != 4 {
		t.Errorf("the first lookup made %d queries, want 4", cold)
	}
}

func TestCanonicalOrdering(t *testing.T) {
	// the example ordering from RFC 4034 section 6.1
	ordered := []string{"example.", "a.example.", "yljkjljk.a.example.", "Z.a.example.", "zABC.a.EXAMPLE.", "z.example.", `\001.z.example.`, "*.z.example.", `\200.z.example.`}
	for i := range ordered {
		for j := range ordered {
			got := compareCanonical(ordered[i], ordered[j])
			if (i < j && got >= 0) || (i > j && got <= 0) || (i == j && got != 0) {
				t.Errorf("compareCanonical(%q, %q) = %d", ordered[i], ordered[j], got)
			}
		}
	}
}
