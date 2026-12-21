package opki_test

import (
	"context"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	opki "github.com/platform-engineering-labs/opki-go"
)

// Repositories and file signatures: writing, looking up and publishing. The
// forms that are read are held to the Rust implementation by the vectors.

func build(t testing.TB, signer *opki.Signer, uri string, file []byte, tags map[string]string) opki.Signed {
	t.Helper()
	return opki.Signed{URI: uri, Envelope: must[*opki.Envelope](t)(signer.Sign(file)), Tags: tags}
}

func TestRecordNames(t *testing.T) {
	formae := opki.MustParseDomain("formae.io")
	if got := opki.RepoName(formae); got != "_repo._opki.formae.io" {
		t.Errorf("got %q", got)
	}
	if got, err := opki.SigName(formae, "ops"); got != "ops._sig._opki.formae.io" || err != nil {
		t.Errorf("got %q, %v", got, err)
	}
	for _, bad := range []string{"", "Ops", "ops.bin", "ops_bin", "-ops", "ops-", strings.Repeat("a", 64)} {
		_, err := opki.SigName(formae, bad)
		wantCode(t, err, opki.CodeInvalidName, bad)
	}
}

func TestRepositoriesAreWrittenAndReadBackByName(t *testing.T) {
	authority := opki.MustParseDomain("formae.io")
	repos := []opki.Repo{
		must[opki.Repo](t)(opki.NewRepo("tools", "s3://bucket/formae.io/tools")),
		must[opki.Repo](t)(opki.NewRepo("pel", "https://hub.example/repos/formae.io/pel")),
	}
	set := must[opki.TXTRRset](t)(opki.RepoRecords(authority, repos, 300))
	want := []string{
		"v=opki1; k=repo; n=tools; u=s3://bucket/formae.io/tools",
		"v=opki1; k=repo; n=pel; u=https://hub.example/repos/formae.io/pel",
	}
	if set.Name != "_repo._opki.formae.io" || !reflect.DeepEqual(set.Values, want) {
		t.Errorf("got %+v", set)
	}
	read := must[[]opki.Repo](t)(opki.ParseRepos(set.Values))
	if !reflect.DeepEqual(read, []opki.Repo{repos[1], repos[0]}) {
		t.Errorf("not by name: %v", read)
	}

	// what cannot be read back cannot be written
	_, err := opki.RepoRecords(authority, nil, 300)
	wantCode(t, err, opki.CodeRecord, "no repositories")
	_, err = opki.RepoRecords(authority, []opki.Repo{repos[0], {Name: "tools", URI: "x:y"}}, 300)
	wantCode(t, err, opki.CodeRecord, "one name twice")
	_, err = opki.NewRepo("Tools", "x:y")
	wantCode(t, err, opki.CodeInvalidName, "a name in upper case")
	_, err = opki.NewRepo("tools", "no scheme")
	wantCode(t, err, opki.CodeRecord, "a URI without a scheme")
	_, err = opki.RepoRecords(authority, []opki.Repo{{Name: "tools", URI: "https://a;b"}}, 300)
	wantCode(t, err, opki.CodeRecord, "a URI with a semicolon")
}

func TestSignaturesAreWrittenAndReadBack(t *testing.T) {
	authority := opki.MustParseDomain("formae.io")
	signer := opki.NewSigner(newKey(t, opki.Ed25519))
	linux, darwin := []byte("the linux build"), []byte("the darwin build")
	builds := []opki.Signed{
		build(t, signer, "https://hub.example/bin/ops-1.4.0-linux-arm64", linux, map[string]string{"ver": "1.4.0", "os": "linux", "arch": "arm64"}),
		build(t, signer, "https://hub.example/bin/ops-1.4.0-darwin-arm64", darwin, map[string]string{"ver": "1.4.0", "os": "darwin", "arch": "arm64"}),
	}
	set := must[opki.TXTRRset](t)(opki.SignedRecords(authority, "ops", builds, 300))
	if set.Name != "ops._sig._opki.formae.io" || len(set.Values) != 2 {
		t.Fatalf("got %+v", set)
	}
	for _, value := range set.Values {
		if !strings.HasPrefix(value, "v=opki1; k=sig; u=https://hub.example/bin/ops-1.4.0-") ||
			!(strings.HasSuffix(value, "; os=linux; ver=1.4.0") || strings.HasSuffix(value, "; os=darwin; ver=1.4.0")) {
			t.Errorf("written as %s", value)
		}
		if len(value) >= 500 {
			t.Errorf("one build takes %d characters", len(value))
		}
	}

	read := must[[]opki.Signed](t)(opki.ParseSigned(set.Values))
	if len(read) != 2 {
		t.Fatalf("read %d builds", len(read))
	}
	// a build is picked by its tags, and its envelope is over that build's bytes
	for _, one := range read {
		file := linux
		if one.Tags["os"] == "darwin" {
			file = darwin
		}
		if one.Envelope.Digest != opki.DigestOf(file) || one.Tags["ver"] != "1.4.0" {
			t.Errorf("the %s build reads back wrong: %+v", one.Tags["os"], one)
		}
	}

	// the same build twice is published once
	twice := must[opki.TXTRRset](t)(opki.SignedRecords(authority, "ops", []opki.Signed{builds[0], builds[0]}, 300))
	if len(twice.Values) != 1 {
		t.Errorf("published %d times", len(twice.Values))
	}

	_, err := opki.SignedRecords(authority, "ops", nil, 300)
	wantCode(t, err, opki.CodeRecord, "no signatures")
	_, err = opki.SignedRecords(authority, "Ops", builds, 300)
	wantCode(t, err, opki.CodeInvalidName, "a name in upper case")
	for _, tag := range [][2]string{{"alg", "x"}, {"u", "x"}, {"Ver", "1"}, {"1st", "x"}, {"", "x"}, {"ver", ""}, {"ver", "1 4"}, {"ver", "1;4"}, {"ver", "café"}} {
		bad := builds[0]
		bad.Tags = map[string]string{tag[0]: tag[1]}
		_, err := opki.SignedRecords(authority, "ops", []opki.Signed{bad}, 300)
		wantCode(t, err, opki.CodeRecord, tag[0]+"="+tag[1])
	}
	bad := builds[0]
	bad.URI = "no scheme"
	_, err = opki.SignedRecords(authority, "ops", []opki.Signed{bad}, 300)
	wantCode(t, err, opki.CodeRecord, "a URI without a scheme")
	_, err = opki.SignedRecords(authority, "ops", []opki.Signed{{URI: "x:y"}}, 300)
	wantCode(t, err, opki.CodeRecord, "no envelope")
}

func TestLookupsFollowDelegationAndProveAbsence(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	p := newPKI(t, "formae.io", opki.Ed25519)
	formae := p.domain
	signer := opki.NewSigner(newKey(t, opki.Ed25519))
	repos := []opki.Repo{must[opki.Repo](t)(opki.NewRepo("pel", "https://hub.example/repos/formae.io/pel"))}
	builds := []opki.Signed{build(t, signer, "https://hub.example/bin/ops", []byte("ops"), map[string]string{"ver": "1.4.0"})}

	z := newZone()
	z.publish(p.records(t, formae)...)
	repoSet := must[opki.TXTRRset](t)(opki.RepoRecords(formae, repos, 120))
	repoSet.Values = append(repoSet.Values, "v=spf1 -all")
	z.publish(repoSet, must[opki.TXTRRset](t)(opki.SignedRecords(formae, "ops", builds, 90)))

	found := must[*opki.Found[opki.Repo]](t)(opki.ResolveRepos(ctx, z, formae, now))
	if found.Domain != formae || found.Authority != formae || !reflect.DeepEqual(found.Records, repos) {
		t.Errorf("got %+v", found)
	}
	// the answer is good for the smallest TTL on the way to it
	if !found.FetchedAt.Equal(now) || !found.ExpiresAt.Equal(now.Add(120*time.Second)) {
		t.Errorf("fetched %v, expires %v", found.FetchedAt, found.ExpiresAt)
	}

	signed := must[*opki.Found[opki.Signed]](t)(opki.ResolveSigned(ctx, z, formae, "ops", now))
	if len(signed.Records) != 1 || signed.Records[0].URI != builds[0].URI || signed.Records[0].Envelope.Digest != builds[0].Envelope.Digest {
		t.Errorf("got %+v", signed.Records)
	}
	if !signed.ExpiresAt.Equal(now.Add(90 * time.Second)) {
		t.Errorf("expires %v", signed.ExpiresAt)
	}

	// nothing published at the name: proven absent, so an empty answer and not an error
	signed = must[*opki.Found[opki.Signed]](t)(opki.ResolveSigned(ctx, z, formae, "formae", now))
	if signed.Records == nil || len(signed.Records) != 0 || !signed.ExpiresAt.Equal(now.Add(60*time.Second)) {
		t.Errorf("got %+v", signed)
	}
	_, err := opki.ResolveSigned(ctx, z, formae, "Ops", now)
	wantCode(t, err, opki.CodeInvalidName, "a name in upper case")

	// a hosted publisher: its records are under the authority it delegates to
	acme, hosted := opki.MustParseDomain("acme.com"), opki.MustParseDomain("acme-com.hosted.example")
	acmeRepos := []opki.Repo{must[opki.Repo](t)(opki.NewRepo("tools", "https://hub.example/repos/acme.com/tools"))}
	z.publish(opki.DelegateRecord(acme, hosted, 300))
	z.publish(p.records(t, hosted)...)
	z.publish(must[opki.TXTRRset](t)(opki.RepoRecords(hosted, acmeRepos, 300)))
	// what sits under the delegating domain's own name is not consulted
	z.publish(must[opki.TXTRRset](t)(opki.RepoRecords(acme, repos, 300)))
	found = must[*opki.Found[opki.Repo]](t)(opki.ResolveRepos(ctx, z, acme, now))
	if found.Domain != acme || found.Authority != hosted || !reflect.DeepEqual(found.Records, acmeRepos) {
		t.Errorf("got %+v", found)
	}

	// a domain with no opki records at all has no repositories to find
	_, err = opki.ResolveRepos(ctx, z, opki.MustParseDomain("nobody.example"), now)
	wantCode(t, err, opki.CodeNoOpkiRecords, "no opki records")
	// a lookup that fails is a failure, not an absence
	z.failing["_repo._opki.formae.io"] = true
	_, err = opki.ResolveRepos(ctx, z, formae, now)
	wantCode(t, err, opki.CodeLookup, "a failed lookup")
	// and a malformed record fails the lookup
	delete(z.failing, "_repo._opki.formae.io")
	z.publish(opki.TXTRRset{Name: "_repo._opki.formae.io", TTL: 300, Values: []string{"v=opki1; k=repo; n=pel"}})
	_, err = opki.ResolveRepos(ctx, z, formae, now)
	wantCode(t, err, opki.CodeRecord, "a malformed record")
}

func TestRepositoriesAndSignaturesArePublishedAndPruned(t *testing.T) {
	ctx := context.Background()
	p := newPKI(t, "formae.io", opki.Ed25519)
	authority := p.domain
	signer := opki.NewSigner(newKey(t, opki.Ed25519))
	repos := []opki.Repo{must[opki.Repo](t)(opki.NewRepo("pel", "https://hub.example/repos/formae.io/pel"))}
	old := build(t, signer, "https://hub.example/bin/ops-1.3.2", []byte("1.3.2"), map[string]string{"ver": "1.3.2"})
	latest := build(t, signer, "https://hub.example/bin/ops-1.4.0", []byte("1.4.0"), map[string]string{"ver": "1.4.0"})

	certs := p.records(t, authority)
	with := func(builds ...opki.Signed) []opki.TXTRRset {
		desired := append([]opki.TXTRRset{}, certs...)
		desired = append(desired, must[opki.TXTRRset](t)(opki.RepoRecords(authority, repos, 300)))
		return append(desired, must[opki.TXTRRset](t)(opki.SignedRecords(authority, "ops", builds, 300)))
	}

	backend := opki.NewMemoryBackend()
	changes := must[[]opki.Change](t)(opki.Plan(ctx, backend, authority, with(old)))
	if len(changes) != len(certs)+2 {
		t.Fatalf("%d changes, want the certificates, the repositories and the signatures", len(changes))
	}
	if err := backend.Apply(ctx, changes); err != nil {
		t.Fatal(err)
	}
	if again := must[[]opki.Change](t)(opki.Plan(ctx, backend, authority, with(old))); len(again) != 0 {
		t.Errorf("nothing changed, but %d changes are planned", len(again))
	}

	// a release adds a build to the set, and pruning the old one rewrites it without
	for _, step := range []struct {
		builds []opki.Signed
		want   int
	}{{[]opki.Signed{old, latest}, 2}, {[]opki.Signed{latest}, 1}} {
		changes = must[[]opki.Change](t)(opki.Plan(ctx, backend, authority, with(step.builds...)))
		if len(changes) != 1 || changes[0].IsDelete() || changes[0].Name != "ops._sig._opki.formae.io" || len(changes[0].Upsert.Values) != step.want {
			t.Fatalf("got %+v", changes)
		}
		if err := backend.Apply(ctx, changes); err != nil {
			t.Fatal(err)
		}
	}
	set, _ := backend.Get("ops._sig._opki.formae.io")
	published := must[[]opki.Signed](t)(opki.ParseSigned(set.Values))
	if len(published) != 1 || published[0].Tags["ver"] != "1.4.0" {
		t.Errorf("published %+v", published)
	}

	// and what is no longer wanted at all is deleted, like a revoked certificate
	changes = must[[]opki.Change](t)(opki.Plan(ctx, backend, authority, certs))
	var deleted []string
	for _, change := range changes {
		if !change.IsDelete() {
			t.Errorf("an upsert of %s", change.Name)
		}
		deleted = append(deleted, change.Name)
	}
	sort.Strings(deleted)
	if !reflect.DeepEqual(deleted, []string{"_repo._opki.formae.io", "ops._sig._opki.formae.io"}) {
		t.Errorf("deleted %v", deleted)
	}
}
