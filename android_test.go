package auroprint

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

// attest issues a chain for dev under a fresh trusted root.
func attest(t *testing.T, dev *androidDevice, a attestation) []string {
	t.Helper()
	root := newCA(t, "root", nil)
	inter := newCA(t, "intermediate", root)
	useRoots(t, root)
	return []string{newLeaf(t, &dev.key.PublicKey, inter, nil, a.extension(t)), inter.pem, root.pem}
}

func TestAttestationPolicy(t *testing.T) {
	otherDigest := make([]byte, 32)

	tests := []struct {
		name    string
		change  func(a *attestation)
		wantErr string
	}{
		{name: "good", change: func(a *attestation) {}},
		{name: "shared user ID", change: func(a *attestation) { a.packages = []string{"com.example.sibling", testPackage} }},
		{name: "other package", change: func(a *attestation) { a.packages = []string{"com.evil.app"} }, wantErr: "different app"},
		{name: "repackaged app", change: func(a *attestation) { a.certDigest = otherDigest }, wantErr: "different app"},
		{name: "no app identity", change: func(a *attestation) { a.noApp = true }, wantErr: "different app"},
		{name: "unlocked bootloader", change: func(a *attestation) { a.locked = false }, wantErr: "unlocked bootloader"},
		{name: "custom system", change: func(a *attestation) { a.bootState = 1 }, wantErr: "unlocked bootloader"},
		{name: "unverified system", change: func(a *attestation) { a.bootState = 2 }, wantErr: "unlocked bootloader"},
		{name: "no root of trust", change: func(a *attestation) { a.noRootOfTrust = true }, wantErr: "unlocked bootloader"},
		{name: "root of trust claimed by software", change: func(a *attestation) { a.softRootOfTrust = true }, wantErr: "unlocked bootloader"},
		{name: "imported key", change: func(a *attestation) { a.origin = 2 }, wantErr: "not generated in secure hardware"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dev := newAndroidDevice(t)
			a := goodAttestation()
			tc.change(&a)
			r := Verify(context.Background(), dev.request(t, attest(t, dev, a)...), testOptions())
			if tc.wantErr != "" {
				wantError(t, r, tc.wantErr)
			} else if !r.Valid {
				t.Fatalf("rejected: %v", r.Error)
			}
		})
	}
}

func TestPackageAndCertificateMustMatchTheSameApp(t *testing.T) {
	dev := newAndroidDevice(t)
	chain := attest(t, dev, goodAttestation())
	opts := testOptions()
	zeros := strings.Repeat("00", 32)
	opts.AndroidApps = []AndroidApp{
		{PackageName: testPackage, SigningCertSHA256: []string{zeros}},
		{PackageName: "com.example.second", SigningCertSHA256: []string{hex.EncodeToString(testCertDigest[:])}},
	}
	wantError(t, Verify(context.Background(), dev.request(t, chain...), opts), "different app")
}

func TestAllowUnverifiedBoot(t *testing.T) {
	dev := newAndroidDevice(t)
	a := goodAttestation()
	a.locked = false
	chain := attest(t, dev, a)
	opts := testOptions()
	opts.AllowUnverifiedBoot = true

	r := Verify(context.Background(), dev.request(t, chain...), opts)
	if !r.Valid {
		t.Fatalf("rejected: %v", r.Error)
	}
	if !r.Attested || r.BootVerified {
		t.Errorf("Attested = %v, BootVerified = %v, want true, false", r.Attested, r.BootVerified)
	}
}

func TestAndroidAppsConfiguration(t *testing.T) {
	dev := newAndroidDevice(t)
	chain := attest(t, dev, goodAttestation())
	digest := hex.EncodeToString(testCertDigest[:])

	var colons []string
	for i := 0; i < len(digest); i += 2 {
		colons = append(colons, strings.ToUpper(digest[i:i+2]))
	}
	opts := testOptions()
	opts.AndroidApps[0].SigningCertSHA256 = []string{strings.Join(colons, ":")}
	if r := Verify(context.Background(), dev.request(t, chain...), opts); !r.Valid {
		t.Errorf("colon-separated digest rejected: %v", r.Error)
	}

	for name, apps := range map[string][]AndroidApp{
		"missing":      nil,
		"no package":   {{SigningCertSHA256: []string{digest}}},
		"no digest":    {{PackageName: testPackage}},
		"short digest": {{PackageName: testPackage, SigningCertSHA256: []string{"abcd"}}},
	} {
		t.Run(name, func(t *testing.T) {
			opts := testOptions()
			opts.AndroidApps = apps
			if r := Verify(context.Background(), dev.request(t, chain...), opts); r.Valid || !errors.Is(r.Error, ErrConfig) {
				t.Errorf("Valid = %v, error = %v, want ErrConfig", r.Valid, r.Error)
			}
		})
	}
}

// issueWithKey signs a certificate with an arbitrary key, the way an attacker
// who controls that key could.
func issueWithKey(t *testing.T, dev *androidDevice, issuerPEM string, issuer *androidDevice, exts ...pkix.Extension) string {
	t.Helper()
	parents, err := parseChain([]string{issuerPEM})
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber:    nextSerial(),
		NotBefore:       time.Now().Add(-time.Hour),
		NotAfter:        time.Now().Add(time.Hour),
		ExtraExtensions: exts,
	}, parents[0], &dev.key.PublicKey, issuer.key)
	if err != nil {
		t.Fatal(err)
	}
	return certPEM(der)
}

func TestLeafForgedWithAnAppKeyRejected(t *testing.T) {
	// An app creates a genuine attested key, then uses it to sign a leaf that
	// claims to be from another app.
	evil := goodAttestation()
	evil.packages = []string{"com.evil.app"}
	evilKey := newAndroidDevice(t)
	chain := attest(t, evilKey, evil)

	software := newAndroidDevice(t)
	forged := issueWithKey(t, software, chain[0], evilKey, goodAttestation().extension(t))

	r := Verify(context.Background(), software.request(t, append([]string{forged}, chain...)...), testOptions())
	wantError(t, r, "issued by an app key")
}

func TestAttestationCertificateWithoutCAFlagAccepted(t *testing.T) {
	// Some genuine devices ship an attestation certificate marked CA:FALSE.
	root := newCA(t, "root", nil)
	inter := newCA(t, "intermediate", root)
	useRoots(t, root)
	batch := newAndroidDevice(t)
	batchCert := newLeaf(t, &batch.key.PublicKey, inter, nil)

	dev := newAndroidDevice(t)
	leaf := issueWithKey(t, dev, batchCert, batch, goodAttestation().extension(t))
	if r := Verify(context.Background(), dev.request(t, leaf, batchCert, inter.pem, root.pem), testOptions()); !r.Valid {
		t.Fatalf("rejected: %v", r.Error)
	}

	// Further up the chain, only CA certificates may issue.
	second := newAndroidDevice(t)
	secondCert := issueWithKey(t, second, batchCert, batch)
	leaf = issueWithKey(t, dev, secondCert, second, goodAttestation().extension(t))
	r := Verify(context.Background(), dev.request(t, leaf, secondCert, batchCert, inter.pem, root.pem), testOptions())
	wantError(t, r, "certificate 1 not signed by certificate 2")
}
