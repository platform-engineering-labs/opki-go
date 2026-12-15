package opki_test

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"

	opki "github.com/platform-engineering-labs/opki-go"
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
	} `json:"result"`
}

func TestRecordVectors(t *testing.T) {
	data, err := os.ReadFile("testdata/vectors/records.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []recordCase
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 40 {
		t.Fatalf("only %d cases: the vector file looks truncated", len(cases))
	}
	for _, c := range cases {
		t.Run(c.Kind+"/"+c.Name, func(t *testing.T) {
			switch c.Kind {
			case "published":
				got, err := opki.ParsePublished(opki.MustParseDomain(c.Subject), c.Values)
				if code := outcome(err); code != c.Expect {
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
				if code := outcome(err); code != c.Expect {
					t.Fatalf("got %q, want %q (error: %v)", code, c.Expect, err)
				}
				if err == nil && !got.Equal(c.Result.Cert) {
					t.Errorf("reassembled a different certificate")
				}
			default:
				t.Fatalf("unknown kind %q", c.Kind)
			}
		})
	}
}

func outcome(err error) string {
	if err == nil {
		return "ok"
	}
	return string(opki.CodeOf(err))
}
