package appattest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/Imposter/gatehouse/internal/appattest/attesttest"
)

//go:embed testdata/apple_sample.b64
var appleSample string

func refused(t *testing.T, name string, err error, reason string) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || !strings.Contains(e.Reason, reason) {
		t.Errorf("%s: %v, want %q", name, err, reason)
	}
}

func TestRoots(t *testing.T) {
	if a, g := AppleRoots(), AndroidRoots(); len(a) != 1 || len(g) != 2 || a[0].Subject.CommonName != "Apple App Attestation Root CA" ||
		!isRSA(g[0]) || isRSA(g[1]) {
		t.Errorf("roots: %d, %d", len(a), len(g))
	}
}

// The sample of Apple's Attestation Object Validation Guide, against Apple's real root. Its
// app is part of the system (category 1), so the last check refuses it: every one before
// passed.
func TestAppleSample(t *testing.T) {
	object, err := base64.StdEncoding.DecodeString(strings.TrimSpace(appleSample))
	if err != nil {
		t.Fatal(err)
	}
	keyID, _ := base64.StdEncoding.DecodeString("zgSY9YSD+7TaDXssY6WlOPVS1K3Lmk+pFhlcSWE+ZV0=")
	day := time.Date(2026, 4, 21, 12, 0, 0, 0, time.UTC)
	a := &Apple{AppIDs: []string{"1234567890.com.example.myapp"}, Roots: AppleRoots(), Now: func() time.Time { return day }}
	challenge := []byte("example_server_challenge")
	_, err = a.Attest(object, challenge, keyID)
	refused(t, "sample", err, "validation category 1")
	_, err = a.Attest(object, []byte("another"), keyID)
	refused(t, "another challenge", err, "another challenge")
	_, err = a.Attest(object, challenge, make([]byte, 32))
	refused(t, "another key", err, "key ID")
	other := *a
	other.AppIDs = []string{"1234567890.com.example.other"}
	_, err = other.Attest(object, challenge, keyID)
	refused(t, "another app", err, "client's apps")
	later := *a
	later.Now = nil
	_, err = later.Attest(object, challenge, keyID)
	refused(t, "expired", err, "certificate chain")
	untrusted := *a
	untrusted.Roots = attesttest.NewApple(t).Roots()
	_, err = untrusted.Attest(object, challenge, keyID)
	refused(t, "another root", err, "certificate chain")
}

func TestApple(t *testing.T) {
	const id = "TEAM123456.com.example.app"
	service := attesttest.NewApple(t)
	a := &Apple{AppIDs: []string{"TEAM123456.com.example.other", id}, Roots: service.Roots()}
	hash := sha256.Sum256([]byte("challenge"))
	macBlob, _ := base64.StdEncoding.DecodeString(macACL)
	phoneBlob, _ := base64.StdEncoding.DecodeString(iosACL)
	for name, c := range map[string]struct {
		edit   func(*attesttest.AppleApp)
		reason string
	}{
		"App Store":           {func(*attesttest.AppleApp) {}, ""},
		"TestFlight":          {func(p *attesttest.AppleApp) { p.Category = 2 }, ""},
		"older system":        {func(p *attesttest.AppleApp) { p.Category, p.OS = 0, "" }, ""},
		"Mac":                 {func(p *attesttest.AppleApp) { p.OS, p.ACL = "macosx", macBlob }, ""},
		"Mac, lax":            {func(p *attesttest.AppleApp) { p.OS, p.ACL = "macosx", []byte("0C") }, "Mac"},
		"unnamed iPhone":      {func(p *attesttest.AppleApp) { p.OS, p.ACL = "", phoneBlob }, ""},
		"unnamed, lax":        {func(p *attesttest.AppleApp) { p.OS, p.ACL = "", []byte("0C") }, "Mac"},
		"Mac, phone policy":   {func(p *attesttest.AppleApp) { p.OS, p.ACL = "macosx", phoneBlob }, "Mac"},
		"Mac, no policy":      {func(p *attesttest.AppleApp) { p.OS = "macosx" }, "Mac"},
		"development build":   {func(p *attesttest.AppleApp) { p.Category = 3 }, "development build"},
		"development key":     {func(p *attesttest.AppleApp) { p.Environment = "appattestdevelop" }, "development key"},
		"unknown environment": {func(p *attesttest.AppleApp) { p.Environment = "something" }, "environment"},
		"ad hoc signature":    {func(p *attesttest.AppleApp) { p.Category = 10 }, "validation category 10"},
		"used before":         {func(p *attesttest.AppleApp) { p.Counter = 1 }, "before it was attested"},
		"another app":         {func(p *attesttest.AppleApp) { p.AppID = "TEAM123456.com.example.copy" }, "client's apps"},
	} {
		p := service.App(id)
		c.edit(p)
		k, err := a.Attest(p.Attest(hash[:]), hash[:], p.KeyID())
		if c.reason != "" {
			refused(t, name, err, c.reason)
		} else if err != nil || k.AppID != id {
			t.Errorf("%s: %+v %v", name, k, err)
		}
	}
	for _, junk := range [][]byte{nil, []byte("x"), {0xa0}, bytes.Repeat([]byte{0x9f}, 100)} {
		_, err := a.Attest(junk, hash[:], hash[:])
		refused(t, "junk", err, "")
		_, err = a.Assert(junk, hash[:], &AppleKey{}, 0)
		refused(t, "junk", err, "")
	}
	// With development on, Xcode's builds pass.
	p := service.App(id)
	p.Environment, p.Category = "appattestdevelop", 3
	dev := *a
	dev.Development = true
	devKey, err := dev.Attest(p.Attest(hash[:]), hash[:], p.KeyID())
	if err != nil || !devKey.Development {
		t.Fatalf("development: %+v %v", devKey, err)
	}
	// Its key stops working when development goes off, even on a system that doesn't say how
	// the app was distributed.
	p.Category = 0
	if _, err := dev.Assert(p.Assert(hash[:]), hash[:], devKey, 0); err != nil {
		t.Errorf("development assertion: %v", err)
	}
	_, err = a.Assert(p.Assert(hash[:]), hash[:], devKey, 0)
	refused(t, "development key", err, "development key")

	// Assertions.
	p = service.App(id)
	key, err := a.Attest(p.Attest(hash[:]), hash[:], p.KeyID())
	if err != nil {
		t.Fatal(err)
	}
	first := p.Assert(hash[:])
	if n, err := a.Assert(first, hash[:], key, 0); err != nil || n != 1 {
		t.Errorf("assertion: %d %v", n, err)
	}
	_, err = a.Assert(first, hash[:], key, 1)
	refused(t, "replayed", err, "counter")
	other := sha256.Sum256([]byte("other"))
	_, err = a.Assert(p.Assert(hash[:]), other[:], key, 1)
	refused(t, "another challenge", err, "signature")
	thief := service.App(id)
	_, err = a.Assert(thief.Assert(hash[:]), hash[:], key, 0)
	refused(t, "another key", err, "signature")
	p.AppID = "TEAM123456.com.example.other"
	_, err = a.Assert(p.Assert(hash[:]), hash[:], key, 1)
	refused(t, "another app of the client's", err, "another app")
	p.AppID, p.Category = id, 3
	_, err = a.Assert(p.Assert(hash[:]), hash[:], key, 1)
	refused(t, "development build", err, "development")
}

func TestAndroid(t *testing.T) {
	const pkg = "com.example.app"
	cert, copyCert := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	google := attesttest.NewAndroid(t)
	revoked := map[string]bool{}
	var down error
	a := &Android{Packages: []string{pkg}, Certificates: []string{cert}, Roots: google.Roots(), Revoked: func(_ context.Context, s []string) (bool, error) {
		for _, x := range s {
			if revoked[x] {
				return true, nil
			}
		}
		return false, down
	}}
	ctx, challenge := context.Background(), []byte("challenge")
	for name, c := range map[string]struct {
		edit   func(*attesttest.AndroidDevice)
		reason string
	}{
		"genuine":             {func(*attesttest.AndroidDevice) {}, ""},
		"StrongBox":           {func(d *attesttest.AndroidDevice) { d.Security = 2 }, ""},
		"software key":        {func(d *attesttest.AndroidDevice) { d.Security = 0 }, "secure hardware"},
		"unlocked":            {func(d *attesttest.AndroidDevice) { d.Locked = false }, "bootloader"},
		"custom system":       {func(d *attesttest.AndroidDevice) { d.BootState = 1 }, "bootloader"},
		"unverified":          {func(d *attesttest.AndroidDevice) { d.BootState = 2 }, "bootloader"},
		"imported key":        {func(d *attesttest.AndroidDevice) { d.Origin = 2 }, "made in the hardware"},
		"encryption key":      {func(d *attesttest.AndroidDevice) { d.Purposes = []int{0, 2} }, "signing key"},
		"any app's key":       {func(d *attesttest.AndroidDevice) { d.AllApps = true }, "any app"},
		"another package":     {func(d *attesttest.AndroidDevice) { d.Packages = []string{"com.example.copy"} }, "client's apps"},
		"shared with another": {func(d *attesttest.AndroidDevice) { d.Packages = append(d.Packages, "com.example.copy") }, "client's apps"},
		"repackaged":          {func(d *attesttest.AndroidDevice) { d.Certificates = []string{copyCert} }, "another certificate"},
		"signed twice":        {func(d *attesttest.AndroidDevice) { d.Certificates = append(d.Certificates, copyCert) }, "another certificate"},
	} {
		d, key := google.Device(pkg, cert, false), attesttest.NewKey(t)
		c.edit(d)
		k, err := a.Attest(ctx, d.Attest(&key.PublicKey, challenge), challenge)
		if c.reason != "" {
			refused(t, name, err, c.reason)
		} else if err != nil || k.Package != pkg || !key.PublicKey.Equal(k.PublicKey) || len(k.Serials) != 3 {
			t.Errorf("%s: %+v %v", name, k, err)
		}
	}
	key := attesttest.NewKey(t)
	d := google.Device(pkg, cert, false)
	chain := d.Attest(&key.PublicKey, challenge)
	_, err := a.Attest(ctx, chain, []byte("other"))
	refused(t, "another challenge", err, "another challenge")
	if _, err := a.Attest(ctx, chain[:2], challenge); err != nil {
		t.Errorf("without the root itself: %v", err)
	}
	_, err = a.Attest(ctx, chain[:1], challenge)
	refused(t, "leaf only", err, "whole")
	foreign := attesttest.NewAndroid(t).Device(pkg, cert, false)
	_, err = a.Attest(ctx, foreign.Attest(&key.PublicKey, challenge), challenge)
	refused(t, "another root", err, "Google's root")
	mixed := foreign.Attest(&key.PublicKey, challenge)
	mixed = append(mixed[:1], chain[1:]...)
	_, err = a.Attest(ctx, mixed, challenge)
	refused(t, "leaf of another chain", err, "certificate chain")

	// Expiry ends provisioned attestation keys, but not factory ones.
	_, err = a.Attest(ctx, google.Device(pkg, cert, true).Attest(&key.PublicKey, challenge), challenge)
	refused(t, "expired", err, "expired")
	if _, err := a.Attest(ctx, google.FactoryDevice(pkg, cert, true).Attest(&key.PublicKey, challenge), challenge); err != nil {
		t.Errorf("expired factory key: %v", err)
	}

	// One provisioned before certificates said so isn't taken for a factory key.
	if _, err := a.Attest(ctx, google.EarlyDevice(pkg, cert, false).Attest(&key.PublicKey, challenge), challenge); err != nil {
		t.Errorf("early provisioned key: %v", err)
	}
	_, err = a.Attest(ctx, google.EarlyDevice(pkg, cert, true).Attest(&key.PublicKey, challenge), challenge)
	refused(t, "expired early provisioned key", err, "expired")

	// Someone with an attested key of their own app signs an attestation of ours: the one
	// nearest the root counts.
	attacker := google.Device("com.example.copy", copyCert, false)
	own := attesttest.NewKey(t)
	_, err = a.Attest(ctx, attacker.Extend(d, own, &key.PublicKey, challenge), challenge)
	refused(t, "extended chain", err, "client's apps")
	// Even with our own app at the top, the key it vouches for is that one, not the forged.
	k, err := a.Attest(ctx, d.Extend(d, own, &key.PublicKey, challenge), challenge)
	if err != nil || key.PublicKey.Equal(k.PublicKey) || !own.PublicKey.Equal(k.PublicKey) {
		t.Errorf("extended chain: %+v %v", k, err)
	}

	down = errors.New("down")
	var e *Error
	if _, err := a.Attest(ctx, chain, challenge); err == nil || errors.As(err, &e) {
		t.Errorf("without the status list: %v", err)
	}
	revoked[d.BatchSerial()] = true
	_, err = a.Attest(ctx, chain, challenge)
	refused(t, "revoked", err, "revoked")
	_, err = a.Attest(ctx, [][]byte{[]byte("x"), []byte("y")}, challenge)
	refused(t, "junk", err, "unreadable")
}

// Made-up issuers with huge RSA keys are refused without a signature check with those keys,
// each of which would take most of a second.
func TestHugeIssuer(t *testing.T) {
	apple, google := attesttest.NewApple(t), attesttest.NewAndroid(t)
	key := attesttest.NewKey(t)
	huge := attesttest.HugeIssuer(t)
	hash := sha256.Sum256([]byte("challenge"))
	start := time.Now()
	for range 10 {
		d := google.Device("com.example.app", strings.Repeat("ab", 32), false)
		chain := d.Attest(&key.PublicKey, []byte("challenge"))
		and := &Android{Roots: google.Roots()}
		_, err := and.Attest(context.Background(), [][]byte{chain[0], huge, chain[2]}, []byte("challenge"))
		refused(t, "Android", err, "certificate chain")

		p := apple.App("TEAM123456.com.example.app")
		var o map[string]any
		if err := cbor.Unmarshal(p.Attest(hash[:]), &o); err != nil {
			t.Fatal(err)
		}
		stmt := o["attStmt"].(map[any]any)
		stmt["x5c"] = []any{stmt["x5c"].([]any)[0], huge}
		object, err := cbor.Marshal(o)
		if err != nil {
			t.Fatal(err)
		}
		_, err = (&Apple{Roots: apple.Roots()}).Attest(object, hash[:], p.KeyID())
		refused(t, "Apple", err, "elliptic curve")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("took %v", d)
	}
}

// While a new list is slow to come, a usable copy answers, and nobody waits past their own
// request.
func TestStatusListSlow(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		io.WriteString(w, `{"entries": {"b": {}}}`)
	}))
	defer srv.Close()
	l := &StatusList{URL: srv.URL, HTTP: srv.Client()}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := l.Revoked(ctx, []string{"a"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("nothing to go by: %v", err)
	}
	l.mu.Lock()
	l.entries, l.fetchedAt = map[string]bool{"a": true}, time.Now().Add(-48*time.Hour)
	l.mu.Unlock()
	start := time.Now()
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			if got, err := l.Revoked(context.Background(), []string{"a"}); err != nil || !got {
				t.Errorf("old copy: %v %v", got, err)
			}
		})
	}
	wg.Wait()
	if d := time.Since(start); d > 2*statusPatience {
		t.Errorf("waited %v", d)
	}
	close(release)
	for range 100 { // the fetch that was under way still counts
		if got, _ := l.Revoked(context.Background(), []string{"b"}); got {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("the new list never came")
}

func TestStatusList(t *testing.T) {
	body, status, hits := `{"entries": {"6681152659205225093": {"status": "REVOKED"}, "c35747a0": {"status": "SUSPENDED"}}}`, 200, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	defer srv.Close()
	l := &StatusList{URL: srv.URL, HTTP: srv.Client()}
	ask := func(want bool, serials ...string) {
		t.Helper()
		if got, err := l.Revoked(context.Background(), serials); err != nil || got != want {
			t.Errorf("%v: %v %v", serials, got, err)
		}
	}
	ask(true, "1", "6681152659205225093")
	ask(true, "c35747a0")
	ask(false, "1", "2")
	if hits != 1 {
		t.Errorf("%d fetches", hits)
	}
	// A list some days old still serves while Google can't be reached; one too old doesn't.
	status = 500
	l.fetchedAt, l.triedAt = time.Now().Add(-48*time.Hour), time.Time{}
	ask(true, "c35747a0")
	l.fetchedAt, l.triedAt = time.Now().Add(-8*24*time.Hour), time.Time{}
	if _, err := l.Revoked(context.Background(), []string{"1"}); err == nil {
		t.Error("an old list was used")
	}
	if _, err := l.Revoked(context.Background(), []string{"1"}); err == nil || hits != 3 {
		t.Errorf("asked again at once: %d fetches, %v", hits, err)
	}
	for _, bad := range []string{"{}", "nope"} {
		status, body = 200, bad
		if _, err := (&StatusList{URL: srv.URL, HTTP: srv.Client()}).Revoked(context.Background(), nil); err == nil {
			t.Errorf("%q taken as a list", bad)
		}
	}
}

//go:embed testdata/android_sample.cbor
var androidSample []byte

// A real device's chain (from go-webauthn's tests: a passkey made in a browser on Android 14),
// against Google's real root. Its attestation key was provisioned over the air, so it counts
// only while its certificates are current.
func TestAndroidSample(t *testing.T) {
	var o struct {
		AttStmt struct {
			X5C [][]byte `cbor:"x5c"`
		} `cbor:"attStmt"`
	}
	if err := cbor.Unmarshal(androidSample, &o); err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(o.AttStmt.X5C[0])
	if err != nil {
		t.Fatal(err)
	}
	var k keyDescription
	if err := unmarshal(extension(leaf, oidAndroidKey), &k); err != nil {
		t.Fatal(err)
	}
	day := time.Date(2025, 2, 1, 0, 0, 0, 0, time.UTC)
	a := &Android{Packages: []string{"com.example.app"}, Roots: AndroidRoots(), Now: func() time.Time { return day },
		Revoked: func(context.Context, []string) (bool, error) { return false, nil }}
	_, err = a.Attest(context.Background(), o.AttStmt.X5C, k.Challenge)
	refused(t, "sample", err, "client's apps") // the chain, the hardware and the boot are good
	a.Now = nil
	_, err = a.Attest(context.Background(), o.AttStmt.X5C, k.Challenge)
	refused(t, "sample today", err, "expired")
}
