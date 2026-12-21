package opki_test

import (
	"encoding/json"
	"reflect"
	"testing"

	opki "github.com/platform-engineering-labs/opki-go"
	pelz "github.com/platform-engineering-labs/pelz-go"
	"github.com/platform-engineering-labs/pelz-go/vectortest"
)

type recordCase struct {
	Name    string   `json:"name"`
	Kind    string   `json:"kind"`
	Subject string   `json:"subject"`
	Values  []string `json:"values"`
	Expect  string   `json:"expect"`
	Result  *struct {
		Roots    []opki.KeyID      `json:"roots"`
		Delegate string            `json:"delegate"`
		Cert     *opki.Certificate `json:"cert"`
		Repos    json.RawMessage   `json:"repos"`
		Signed   json.RawMessage   `json:"signed"`
	} `json:"result"`
}

func TestRecordVectors(t *testing.T) {
	vectortest.Run(t, "testdata/vectors/records.json", 90,
		func(c recordCase) string { return c.Kind + "/" + c.Name },
		func(t *testing.T, c recordCase) {
			switch c.Kind {
			case "published":
				got, err := opki.ParsePublished(opki.MustParseDomain(c.Subject), c.Values)
				if code := pelz.Outcome(err); code != c.Expect {
					t.Fatalf("got %q, want %q (error: %v)", code, c.Expect, err)
				}
				if err != nil {
					return
				}
				if c.Result.Delegate != got.Delegate.String() {
					t.Errorf("delegate: got %q, want %q", got.Delegate, c.Result.Delegate)
				}
				if !reflect.DeepEqual(got.Roots, c.Result.Roots) && (len(got.Roots) != 0 || len(c.Result.Roots) != 0) {
					t.Errorf("roots: got %v, want %v", got.Roots, c.Result.Roots)
				}
			case "cert":
				id, err := opki.ParseKeyID(c.Subject)
				if err != nil {
					t.Fatal(err)
				}
				got, err := opki.ParseCert(id, c.Values)
				if code := pelz.Outcome(err); code != c.Expect {
					t.Fatalf("got %q, want %q (error: %v)", code, c.Expect, err)
				}
				if err == nil && !got.Equal(c.Result.Cert) {
					t.Errorf("reassembled a different certificate")
				}
			case "repos":
				got, err := opki.ParseRepos(c.Values)
				if code := pelz.Outcome(err); code != c.Expect {
					t.Fatalf("got %q, want %q (error: %v)", code, c.Expect, err)
				}
				if err == nil {
					sameJSON(t, got, c.Result.Repos)
				}
			case "signed":
				got, err := opki.ParseSigned(c.Values)
				if code := pelz.Outcome(err); code != c.Expect {
					t.Fatalf("got %q, want %q (error: %v)", code, c.Expect, err)
				}
				if err == nil {
					sameJSON(t, got, c.Result.Signed)
				}
			default:
				t.Fatalf("unknown kind %q", c.Kind)
			}
		})
}

// sameJSON checks that a value is written as the JSON a vector expects,
// whatever the order of its fields.
func sameJSON(t *testing.T, got any, want json.RawMessage) {
	t.Helper()
	normal := func(data []byte) string {
		var value any
		if err := json.Unmarshal(data, &value); err != nil {
			t.Fatal(err)
		}
		out, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	written, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if g, w := normal(written), normal(want); g != w {
		t.Errorf("got  %s\nwant %s", g, w)
	}
}
