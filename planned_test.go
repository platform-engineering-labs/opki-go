package opki_test

import (
	"context"
	"reflect"
	"sort"
	"strings"
	"testing"

	opki "github.com/platform-engineering-labs/opki-go"
)

// Signatures and repositories are published apart from a PKI: what the Rust
// implementation's tests of the same names hold it to.

const (
	linuxBuild  = "https://hub.example/get/binaries/linux-arm64/ops"
	darwinBuild = "https://hub.example/get/binaries/darwin-arm64/ops"
	opsSigName  = "ops._sig._opki.formae.io"
)

// applied plans with plan, applies what it gives, and returns it.
func applied(t *testing.T, zone *opki.MemoryBackend, plan func() ([]opki.Change, error)) []opki.Change {
	t.Helper()
	changes := must[[]opki.Change](t)(plan())
	if err := zone.Apply(context.Background(), changes); err != nil {
		t.Fatal(err)
	}
	return changes
}

func TestAPipelinePublishesTheBuildsItSignedAndTouchesNothingElse(t *testing.T) {
	ctx := context.Background()
	authority := opki.MustParseDomain("formae.io")
	signer := opki.NewSigner(newKey(t, opki.Ed25519))
	// each build that is published, as where it is and its version
	uris := func(zone *opki.MemoryBackend) []string {
		set, _ := zone.Get(opsSigName)
		var found []string
		for _, one := range must[[]opki.Signed](t)(opki.ParseSigned(set.Values)) {
			found = append(found, one.URI+" "+one.Tags["ver"])
		}
		sort.Strings(found)
		return found
	}

	// what the zone has otherwise: a certificate's record, and at the name
	// a value that is not opki's
	backend := opki.NewMemoryBackend()
	other := opki.TXTRRset{Name: "aaaa._opki.formae.io", TTL: 300, Values: []string{"v=opki1; k=cert; p=1/1; c=AAAA"}}
	backend.Insert(other)
	publish := func(signed ...opki.Signed) []opki.Change {
		t.Helper()
		return applied(t, backend, func() ([]opki.Change, error) {
			return opki.PlanSigned(ctx, backend, authority, "ops", signed, 300)
		})
	}
	published := func(what string, want ...string) {
		t.Helper()
		if got := uris(backend); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %v, want %v", what, got, want)
		}
	}

	// the first build: the record set is made, with the one record
	changes := publish(build(t, signer, linuxBuild, []byte("ops 1.4.0 linux"), map[string]string{"ver": "1.4.0"}))
	if len(changes) != 1 || changes[0].IsDelete() || changes[0].Name != opsSigName {
		t.Fatalf("got %+v", changes)
	}
	published("the first", linuxBuild+" 1.4.0")

	// a build at another place is added beside it
	publish(build(t, signer, darwinBuild, []byte("ops 1.4.0 darwin"), map[string]string{"ver": "1.4.0"}))
	published("a second", darwinBuild+" 1.4.0", linuxBuild+" 1.4.0")

	// a newer build at the place of an older one takes its place: what is
	// at a place is one file
	newer := build(t, signer, linuxBuild, []byte("ops 1.5.0 linux"), map[string]string{"ver": "1.5.0"})
	publish(newer)
	published("a newer", darwinBuild+" 1.4.0", linuxBuild+" 1.5.0")
	// and published again, there is nothing to do
	if again := publish(newer); len(again) != 0 {
		t.Errorf("nothing changed, but %+v is planned", again)
	}
	// nothing else in the zone was read to be changed, or changed
	if got, _ := backend.Get(other.Name); !reflect.DeepEqual(got, other) {
		t.Errorf("the certificate's record is %+v", got)
	}
	if all := backend.All(); len(all) != 2 {
		t.Errorf("the zone has %d record sets", len(all))
	}

	// a value at the name that is not opki's stays, through a publish and a
	// withdrawal
	set, _ := backend.Get(opsSigName)
	set.Values = append(set.Values, "somebody's own")
	backend.Insert(set)
	publish(build(t, signer, darwinBuild, []byte("ops 1.5.0 darwin"), map[string]string{"ver": "1.5.0"}))
	applied(t, backend, func() ([]opki.Change, error) {
		return opki.PlanWithdrawn(ctx, backend, authority, "ops", []string{linuxBuild, darwinBuild})
	})
	if left, there := backend.Get(opsSigName); !there || !reflect.DeepEqual(left.Values, []string{"somebody's own"}) {
		t.Errorf("left %+v", left)
	}

	// none to publish, and a name no record can have, are errors
	_, err := opki.PlanSigned(ctx, backend, authority, "ops", nil, 300)
	wantCode(t, err, opki.CodeRecord, "none to publish")
	_, err = opki.PlanSigned(ctx, backend, authority, "Not A Label", []opki.Signed{newer}, 300)
	wantCode(t, err, opki.CodeInvalidName, "a name that is no label")
	// and a record set that the provider would not take is refused
	small := opki.NewMemoryBackendWithLimits(3953, 40)
	_, err = opki.PlanSigned(ctx, small, authority, "ops", []opki.Signed{newer}, 300)
	wantCode(t, err, opki.CodeRecordTooLarge, "a record set too large")
}

func TestSignaturesAndRepositoriesAreNoPartOfWhatAPKIIsPublishedWith(t *testing.T) {
	ctx := context.Background()
	authority := opki.MustParseDomain("formae.io")
	signer := opki.NewSigner(newKey(t, opki.Ed25519))
	const repoName = "_repo._opki.formae.io"

	// a pipeline published two builds
	backend := opki.NewMemoryBackend()
	applied(t, backend, func() ([]opki.Change, error) {
		return opki.PlanSigned(ctx, backend, authority, "ops", []opki.Signed{
			build(t, signer, linuxBuild, []byte("linux"), map[string]string{"ver": "1.4.0"}),
			build(t, signer, darwinBuild, []byte("darwin"), map[string]string{"ver": "1.4.0"}),
		}, 300)
	})
	// and somebody said where a repository is
	pel := must[opki.Repo](t)(opki.NewRepo("pel", "https://hub.example/formae.io/pel"))
	applied(t, backend, func() ([]opki.Change, error) {
		return opki.PlanRepos(ctx, backend, authority, []opki.Repo{pel}, nil, 300)
	})

	// making the zone match a PKI that knows nothing of them would delete
	// them, and with signatures and repositories left out of that it does
	// not
	roots := opki.TXTRRset{Name: "_opki.formae.io", TTL: 300, Values: []string{"v=opki1; k=root; id=" + strings.Repeat("a", 64)}}
	planned := must[[]opki.Change](t)(opki.Plan(ctx, backend, authority, []opki.TXTRRset{roots}))
	names := func(changes []opki.Change) []string {
		var all []string
		for _, change := range changes {
			all = append(all, change.Name)
		}
		sort.Strings(all)
		return all
	}
	if got := names(planned); !reflect.DeepEqual(got, []string{"_opki.formae.io", repoName, opsSigName}) {
		t.Errorf("planned %v", got)
	}
	left := opki.OnlyCertificates(planned, authority)
	if got := names(left); !reflect.DeepEqual(got, []string{"_opki.formae.io"}) {
		t.Errorf("left %v", got)
	}
	if err := backend.Apply(ctx, left); err != nil {
		t.Fatal(err)
	}
	if _, there := backend.Get(repoName); !there {
		t.Error("the repository records are gone")
	}
	signatures := func() []opki.Signed {
		set, _ := backend.Get(opsSigName)
		return must[[]opki.Signed](t)(opki.ParseSigned(set.Values))
	}
	if got := signatures(); len(got) != 2 {
		t.Errorf("%d signatures", len(got))
	}

	// a build is withdrawn by where it is, and the other stays
	withdraw := func(uri string) []opki.Change {
		t.Helper()
		return applied(t, backend, func() ([]opki.Change, error) {
			return opki.PlanWithdrawn(ctx, backend, authority, "ops", []string{uri})
		})
	}
	withdraw(linuxBuild)
	if kept := signatures(); len(kept) != 1 || kept[0].URI != darwinBuild {
		t.Errorf("kept %+v", kept)
	}
	// one that is not there is nothing to do
	if again := withdraw(linuxBuild); len(again) != 0 {
		t.Errorf("planned %+v", again)
	}
	// and with the last withdrawn, the record set goes
	if changes := withdraw(darwinBuild); len(changes) != 1 || !changes[0].IsDelete() || changes[0].Name != opsSigName {
		t.Errorf("planned %+v", changes)
	}
	if _, there := backend.Get(opsSigName); there {
		t.Error("the record set is there still")
	}
	if _, there := backend.Get("_opki.formae.io"); !there {
		t.Error("the roots are gone")
	}
	// where there is no record set at all there is nothing to withdraw
	if again := withdraw(darwinBuild); len(again) != 0 {
		t.Errorf("planned %+v", again)
	}
}

func TestRepositoriesAreAddedReplacedAndRemovedOnTheirOwn(t *testing.T) {
	ctx := context.Background()
	authority := opki.MustParseDomain("formae.io")
	const name = "_repo._opki.formae.io"
	backend := opki.NewMemoryBackend()
	listed := func() []string {
		set, _ := backend.Get(name)
		var all []string
		for _, repo := range must[[]opki.Repo](t)(opki.ParseRepos(set.Values)) {
			all = append(all, repo.Name+" "+repo.URI)
		}
		return all
	}
	repo := func(name, uri string) []opki.Repo {
		return []opki.Repo{must[opki.Repo](t)(opki.NewRepo(name, uri))}
	}
	publish := func(ttl uint32, add []opki.Repo, remove ...string) []opki.Change {
		t.Helper()
		return applied(t, backend, func() ([]opki.Change, error) {
			return opki.PlanRepos(ctx, backend, authority, add, remove, ttl)
		})
	}

	publish(300, repo("pel", "https://hub.example/formae.io/pel"))
	publish(300, repo("tools", "https://hub.example/formae.io/tools"))
	if got := listed(); len(got) != 2 {
		t.Errorf("listed %v", got)
	}
	// one of a name that is there takes its place, and the other stays
	publish(300, repo("pel", "s3://bucket/formae.io/pel"))
	want := []string{"pel s3://bucket/formae.io/pel", "tools https://hub.example/formae.io/tools"}
	if got := listed(); !reflect.DeepEqual(got, want) {
		t.Errorf("listed %v, want %v", got, want)
	}
	// said again, there is nothing to do
	if again := publish(300, repo("pel", "s3://bucket/formae.io/pel")); len(again) != 0 {
		t.Errorf("planned %+v", again)
	}
	// one is taken out, and what is only taken from keeps how long it is
	// kept for, whatever is said: and one that is not there is nothing to do
	publish(60, nil, "tools")
	if got := listed(); len(got) != 1 {
		t.Errorf("listed %v", got)
	}
	if set, _ := backend.Get(name); set.TTL != 300 {
		t.Errorf("the TTL is %d", set.TTL)
	}
	if again := publish(60, nil, "tools"); len(again) != 0 {
		t.Errorf("planned %+v", again)
	}
	// with the last taken out, the record set goes
	if changes := publish(300, nil, "pel"); len(changes) != 1 || !changes[0].IsDelete() || changes[0].Name != name {
		t.Errorf("planned %+v", changes)
	}
	if _, there := backend.Get(name); there {
		t.Error("the record set is there still")
	}
	// and with none there and none to add, there is nothing to do
	if again := publish(300, nil, "pel"); len(again) != 0 {
		t.Errorf("planned %+v", again)
	}
}
