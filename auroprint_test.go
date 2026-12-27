package auroprint

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"google.golang.org/api/playintegrity/v1"
)

const testPayload = `{"typ":"request","did":"device123","ts":1700000000,"nonce":"abc123"}`

const testPackage = "com.example.app"

var testCertDigest = sha256.Sum256([]byte("app signing certificate"))

// noneRevoked keeps tests off the network.
type noneRevoked struct{}

func (noneRevoked) IsRevoked(context.Context, string) (bool, error) { return false, nil }

// testOptions accepts keys created by the test app.
func testOptions() *VerifyOptions {
	return &VerifyOptions{
		AndroidApps: []AndroidApp{{PackageName: testPackage, SigningCertSHA256: []string{hex.EncodeToString(testCertDigest[:])}}},
		AppleApps:   []AppleApp{{TeamID: "TEAM123456", BundleID: testPackage}},
		Revocation:  noneRevoked{},
	}
}

// attestation describes the KeyDescription a device puts in its certificate.
// Tests start from goodAttestation and change one thing.
type attestation struct {
	attestationLevel asn1.Enumerated
	keyLevel         asn1.Enumerated
	challenge        []byte
	origin           int
	noRootOfTrust    bool
	softRootOfTrust  bool // report the root of trust as software-enforced
	locked           bool
	bootState        asn1.Enumerated
	noApp            bool
	packages         []string
	certDigest       []byte
}

func goodAttestation() attestation {
	return attestation{
		attestationLevel: securityLevelTrustedEnvironment,
		keyLevel:         securityLevelTrustedEnvironment,
		challenge:        []byte("challenge"),
		locked:           true,
		bootState:        bootStateVerified,
		packages:         []string{testPackage},
		certDigest:       testCertDigest[:],
	}
}

func marshal(t *testing.T, v any) []byte {
	t.Helper()
	der, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// tagged wraps DER in an explicit context-specific tag.
func tagged(t *testing.T, tag int, der []byte) asn1.RawValue {
	t.Helper()
	return asn1.RawValue{FullBytes: marshal(t, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: true, Bytes: der})}
}

func (a attestation) extension(t *testing.T) pkix.Extension {
	t.Helper()
	type packageInfo struct {
		Name    []byte
		Version int
	}
	var infos []packageInfo
	for _, p := range a.packages {
		infos = append(infos, packageInfo{[]byte(p), 1})
	}
	appID := marshal(t, struct {
		Packages []packageInfo `asn1:"set"`
		Digests  [][]byte      `asn1:"set"`
	}{infos, [][]byte{a.certDigest}})

	root := tagged(t, tagRootOfTrust, marshal(t, struct {
		BootKey  []byte
		Locked   bool
		State    asn1.Enumerated
		BootHash []byte
	}{make([]byte, 32), a.locked, a.bootState, make([]byte, 32)}))

	software := []asn1.RawValue{tagged(t, 701, marshal(t, 1700000000000))}
	hardware := []asn1.RawValue{tagged(t, 2, marshal(t, 1)), tagged(t, tagOrigin, marshal(t, a.origin))}
	switch {
	case a.noRootOfTrust:
	case a.softRootOfTrust:
		software = append(software, root)
	default:
		hardware = append(hardware, root)
	}
	if !a.noApp {
		software = append(software, tagged(t, tagAttestationApplicationID, marshal(t, appID)))
	}

	return pkix.Extension{Id: oidKeyDescription, Value: marshal(t, struct {
		AttestationVersion int
		AttestationLevel   asn1.Enumerated
		KeyMintVersion     int
		KeyLevel           asn1.Enumerated
		Challenge          []byte
		UniqueID           []byte
		Software           []asn1.RawValue
		Hardware           []asn1.RawValue
	}{300, a.attestationLevel, 300, a.keyLevel, a.challenge, []byte{}, software, hardware})}
}

func attestationExtension(t *testing.T, attestationLevel, keyLevel asn1.Enumerated) pkix.Extension {
	t.Helper()
	a := goodAttestation()
	a.attestationLevel, a.keyLevel = attestationLevel, keyLevel
	return a.extension(t)
}

func certPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

var serial int64

func nextSerial() *big.Int {
	serial++
	return big.NewInt(serial)
}

func newCA(t *testing.T, name string, parent *testCA) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          nextSerial(),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	signerCert, signerKey := tmpl, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key, pem: certPEM(der)}
}

// newLeaf issues a certificate for pub. With issuer nil it is self-signed by
// selfKey.
func newLeaf(t *testing.T, pub crypto.PublicKey, issuer *testCA, selfKey crypto.Signer, exts ...pkix.Extension) string {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:    nextSerial(),
		Subject:         pkix.Name{CommonName: "Android Keystore Key"},
		NotBefore:       time.Now().Add(-time.Hour),
		NotAfter:        time.Now().Add(24 * time.Hour),
		ExtraExtensions: exts,
	}
	var der []byte
	var err error
	if issuer != nil {
		der, err = x509.CreateCertificate(rand.Reader, tmpl, issuer.cert, pub, issuer.key)
	} else {
		der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, selfKey)
	}
	if err != nil {
		t.Fatal(err)
	}
	return certPEM(der)
}

func useRoots(t *testing.T, roots ...*testCA) {
	t.Helper()
	old := trustedRoots
	trustedRoots = func() ([]*x509.Certificate, error) {
		var certs []*x509.Certificate
		for _, r := range roots {
			certs = append(certs, r.cert)
		}
		return certs, nil
	}
	t.Cleanup(func() { trustedRoots = old })
}

// androidDevice models what the Android plugin sends: an RSA key whose
// certificate doubles as the public key, plus an attestation chain.
type androidDevice struct {
	key *rsa.PrivateKey
}

func newAndroidDevice(t *testing.T) *androidDevice {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &androidDevice{key: key}
}

func (d *androidDevice) sign(t *testing.T, payload string) string {
	t.Helper()
	h := sha256.Sum256([]byte(payload))
	sig, err := rsa.SignPKCS1v15(rand.Reader, d.key, crypto.SHA256, h[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

func (d *androidDevice) request(t *testing.T, chain ...string) Request {
	t.Helper()
	req := Request{Payload: testPayload, Signature: d.sign(t, testPayload), AttestationChain: chain}
	if len(chain) > 0 {
		req.PublicKey = chain[0]
	}
	return req
}

func wantError(t *testing.T, r Result, contains string) {
	t.Helper()
	if r.Valid {
		t.Fatalf("request accepted, want error containing %q", contains)
	}
	if r.Error == nil || !strings.Contains(r.Error.Error(), contains) {
		t.Fatalf("error = %v, want it to contain %q", r.Error, contains)
	}
}

func TestAttestedAndroidRequest(t *testing.T) {
	root := newCA(t, "root", nil)
	inter := newCA(t, "intermediate", root)
	useRoots(t, root)

	for name, levels := range map[string][2]asn1.Enumerated{
		"tee":       {securityLevelTrustedEnvironment, securityLevelTrustedEnvironment},
		"strongbox": {securityLevelStrongBox, securityLevelStrongBox},
	} {
		t.Run(name, func(t *testing.T) {
			dev := newAndroidDevice(t)
			leaf := newLeaf(t, &dev.key.PublicKey, inter, nil, attestationExtension(t, levels[0], levels[1]))
			r := Verify(context.Background(), dev.request(t, leaf, inter.pem, root.pem), testOptions())
			if !r.Valid {
				t.Fatalf("rejected: %v", r.Error)
			}
			if !r.Attested {
				t.Error("Attested = false, want true")
			}
			if !r.BootVerified {
				t.Error("BootVerified = false, want true")
			}
			if r.IntegrityVerified {
				t.Error("IntegrityVerified = true without a token")
			}
			if r.Payload.DeviceID != "device123" || r.Payload.Nonce != "abc123" || r.Payload.Timestamp != 1700000000 {
				t.Errorf("payload = %+v", r.Payload)
			}
		})
	}
}

func TestSelfSignedSingleCertificateRejected(t *testing.T) {
	root := newCA(t, "root", nil)
	useRoots(t, root)

	// An attacker's own key with a self-signed certificate that carries the
	// attestation extension and no chain behind it.
	dev := newAndroidDevice(t)
	leaf := newLeaf(t, &dev.key.PublicKey, nil, dev.key,
		attestationExtension(t, securityLevelTrustedEnvironment, securityLevelTrustedEnvironment))

	wantError(t, Verify(context.Background(), dev.request(t, leaf), testOptions()), "not signed by a trusted Google root")
}

func TestChainToUntrustedRootRejected(t *testing.T) {
	trusted := newCA(t, "trusted", nil)
	other := newCA(t, "other", nil)
	inter := newCA(t, "intermediate", other)
	useRoots(t, trusted)

	dev := newAndroidDevice(t)
	leaf := newLeaf(t, &dev.key.PublicKey, inter, nil,
		attestationExtension(t, securityLevelTrustedEnvironment, securityLevelTrustedEnvironment))

	wantError(t, Verify(context.Background(), dev.request(t, leaf, inter.pem, other.pem), testOptions()), "not signed by a trusted Google root")
}

func TestBrokenChainRejected(t *testing.T) {
	root := newCA(t, "root", nil)
	inter := newCA(t, "intermediate", root)
	unrelated := newCA(t, "unrelated", root)
	useRoots(t, root)

	dev := newAndroidDevice(t)
	leaf := newLeaf(t, &dev.key.PublicKey, inter, nil,
		attestationExtension(t, securityLevelTrustedEnvironment, securityLevelTrustedEnvironment))

	wantError(t, Verify(context.Background(), dev.request(t, leaf, unrelated.pem, root.pem), testOptions()), "certificate 0 not signed by certificate 1")
}

func TestSoftwareSecurityLevelRejected(t *testing.T) {
	root := newCA(t, "root", nil)
	inter := newCA(t, "intermediate", root)
	useRoots(t, root)

	for name, levels := range map[string][2]asn1.Enumerated{
		"software attestation": {securityLevelSoftware, securityLevelTrustedEnvironment},
		"software key":         {securityLevelTrustedEnvironment, securityLevelSoftware},
	} {
		t.Run(name, func(t *testing.T) {
			dev := newAndroidDevice(t)
			leaf := newLeaf(t, &dev.key.PublicKey, inter, nil, attestationExtension(t, levels[0], levels[1]))
			wantError(t, Verify(context.Background(), dev.request(t, leaf, inter.pem, root.pem), testOptions()), "not hardware-backed")
		})
	}
}

func TestMissingAttestationExtensionRejected(t *testing.T) {
	root := newCA(t, "root", nil)
	inter := newCA(t, "intermediate", root)
	useRoots(t, root)

	dev := newAndroidDevice(t)
	leaf := newLeaf(t, &dev.key.PublicKey, inter, nil)

	wantError(t, Verify(context.Background(), dev.request(t, leaf, inter.pem, root.pem), testOptions()), "attestation extension not found")
}

func TestMalformedAttestationExtensionRejected(t *testing.T) {
	root := newCA(t, "root", nil)
	inter := newCA(t, "intermediate", root)
	useRoots(t, root)

	dev := newAndroidDevice(t)
	leaf := newLeaf(t, &dev.key.PublicKey, inter, nil, pkix.Extension{Id: oidKeyDescription, Value: []byte{0x04, 0x01, 0x00}})

	wantError(t, Verify(context.Background(), dev.request(t, leaf, inter.pem, root.pem), testOptions()), "invalid attestation extension")
}

func TestPublicKeyMustMatchAttestedKey(t *testing.T) {
	root := newCA(t, "root", nil)
	inter := newCA(t, "intermediate", root)
	useRoots(t, root)

	// A genuine chain for one key, presented alongside a different signing key.
	attested := newAndroidDevice(t)
	chainLeaf := newLeaf(t, &attested.key.PublicKey, inter, nil,
		attestationExtension(t, securityLevelTrustedEnvironment, securityLevelTrustedEnvironment))

	attacker := newAndroidDevice(t)
	attackerCert := newLeaf(t, &attacker.key.PublicKey, nil, attacker.key)

	req := Request{
		Payload:          testPayload,
		Signature:        attacker.sign(t, testPayload),
		PublicKey:        attackerCert,
		AttestationChain: []string{chainLeaf, inter.pem, root.pem},
	}
	wantError(t, Verify(context.Background(), req, testOptions()), "does not match provided public key")
}

func TestMissingChain(t *testing.T) {
	dev := newAndroidDevice(t)
	selfCert := newLeaf(t, &dev.key.PublicKey, nil, dev.key)
	req := Request{Payload: testPayload, Signature: dev.sign(t, testPayload), PublicKey: selfCert}

	t.Run("rejected by default", func(t *testing.T) {
		wantError(t, Verify(context.Background(), req, testOptions()), "attestation chain missing")
	})
	t.Run("accepted with AllowUnattested", func(t *testing.T) {
		r := Verify(context.Background(), req, &VerifyOptions{AllowUnattested: true})
		if !r.Valid {
			t.Fatalf("rejected: %v", r.Error)
		}
		if r.Attested {
			t.Error("Attested = true for a request with no chain")
		}
	})
	t.Run("accepted with SkipAttestationVerification", func(t *testing.T) {
		r := Verify(context.Background(), req, &VerifyOptions{SkipAttestationVerification: true})
		if !r.Valid {
			t.Fatalf("rejected: %v", r.Error)
		}
		if r.Attested {
			t.Error("Attested = true when verification was skipped")
		}
	})
}

func TestAllowUnattestedStillVerifiesAChain(t *testing.T) {
	root := newCA(t, "root", nil)
	useRoots(t, root)

	dev := newAndroidDevice(t)
	leaf := newLeaf(t, &dev.key.PublicKey, nil, dev.key,
		attestationExtension(t, securityLevelTrustedEnvironment, securityLevelTrustedEnvironment))

	r := Verify(context.Background(), dev.request(t, leaf), func() *VerifyOptions { o := testOptions(); o.AllowUnattested = true; return o }())
	wantError(t, r, "attestation verification failed")
}

// iosRequest models what the iOS plugin sends: a P-256 key as a
// SubjectPublicKeyInfo PEM, a DER ECDSA signature, and no chain.
func iosRequest(t *testing.T) Request {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256([]byte(testPayload))
	sig, err := ecdsa.SignASN1(rand.Reader, key, h[:])
	if err != nil {
		t.Fatal(err)
	}
	return Request{
		Payload:   testPayload,
		Signature: base64.StdEncoding.EncodeToString(sig),
		PublicKey: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})),
	}
}

func TestIOSRequest(t *testing.T) {
	req := iosRequest(t)

	wantError(t, Verify(context.Background(), req, testOptions()), "attestation chain missing")

	r := Verify(context.Background(), req, &VerifyOptions{AllowUnattested: true})
	if !r.Valid {
		t.Fatalf("rejected: %v", r.Error)
	}
	if r.Attested {
		t.Error("Attested = true for an iOS request")
	}
}

func TestTamperedPayloadRejected(t *testing.T) {
	req := iosRequest(t)
	req.Payload = strings.Replace(req.Payload, "device123", "device999", 1)
	wantError(t, Verify(context.Background(), req, &VerifyOptions{AllowUnattested: true}), "signature verification failed")
}

func TestRequirePlayIntegrity(t *testing.T) {
	req := iosRequest(t)
	r := Verify(context.Background(), req, &VerifyOptions{AllowUnattested: true, RequirePlayIntegrity: true})
	wantError(t, r, "play integrity token missing")
}

func TestBundledGoogleRootsLoad(t *testing.T) {
	roots, err := loadGoogleRootCerts()
	if err != nil {
		t.Fatal(err)
	}
	if len(roots) == 0 {
		t.Fatal("no bundled roots")
	}
	for i, r := range roots {
		if !r.IsCA {
			t.Errorf("bundled root %d is not a CA", i)
		}
	}
}

func goodVerdict(now time.Time) *playintegrity.TokenPayloadExternal {
	return &playintegrity.TokenPayloadExternal{
		RequestDetails: &playintegrity.RequestDetails{
			RequestPackageName: "com.example.app",
			Nonce:              "nonce-1",
			TimestampMillis:    now.Add(-5 * time.Second).UnixMilli(),
		},
		DeviceIntegrity: &playintegrity.DeviceIntegrity{
			DeviceRecognitionVerdict: []string{"MEETS_DEVICE_INTEGRITY"},
		},
		AppIntegrity: &playintegrity.AppIntegrity{AppRecognitionVerdict: "PLAY_RECOGNIZED"},
	}
}

func TestCheckIntegrityVerdict(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	plain := &VerifyOptions{PlayIntegrityPackageName: testPackage}
	strict := &VerifyOptions{PlayIntegrityPackageName: testPackage, PlayIntegrityMaxAgeSeconds: 60}

	tests := []struct {
		name    string
		mutate  func(v *playintegrity.TokenPayloadExternal)
		opts    *VerifyOptions
		wantErr string
	}{
		{name: "good", opts: strict},
		{name: "good without optional checks", opts: plain},
		{
			name:   "padded nonce",
			mutate: func(v *playintegrity.TokenPayloadExternal) { v.RequestDetails.Nonce = "nonce-1=" },
			opts:   plain,
		},
		{
			name:    "different app",
			mutate:  func(v *playintegrity.TokenPayloadExternal) { v.RequestDetails.RequestPackageName = "com.other.app" },
			opts:    plain,
			wantErr: "different app",
		},
		{
			name:    "no request details",
			mutate:  func(v *playintegrity.TokenPayloadExternal) { v.RequestDetails = nil },
			opts:    plain,
			wantErr: "missing request details",
		},
		{
			name:    "no device verdict",
			mutate:  func(v *playintegrity.TokenPayloadExternal) { v.DeviceIntegrity.DeviceRecognitionVerdict = nil },
			opts:    plain,
			wantErr: "no device integrity verdict",
		},
		{
			name: "basic integrity only",
			mutate: func(v *playintegrity.TokenPayloadExternal) {
				v.DeviceIntegrity.DeviceRecognitionVerdict = []string{"MEETS_BASIC_INTEGRITY"}
			},
			opts:    plain,
			wantErr: "device integrity check failed",
		},
		{
			name: "unrecognized app",
			mutate: func(v *playintegrity.TokenPayloadExternal) {
				v.AppIntegrity.AppRecognitionVerdict = "UNRECOGNIZED_VERSION"
			},
			opts:    plain,
			wantErr: "app not recognized",
		},
		{
			name:    "nonce mismatch",
			mutate:  func(v *playintegrity.TokenPayloadExternal) { v.RequestDetails.Nonce = "nonce-2" },
			opts:    plain,
			wantErr: "nonce does not match",
		},
		{
			name: "too old",
			mutate: func(v *playintegrity.TokenPayloadExternal) {
				v.RequestDetails.TimestampMillis = now.Add(-2 * time.Minute).UnixMilli()
			},
			opts:    strict,
			wantErr: "too old",
		},
		{
			name: "from the future",
			mutate: func(v *playintegrity.TokenPayloadExternal) {
				v.RequestDetails.TimestampMillis = now.Add(2 * time.Minute).UnixMilli()
			},
			opts:    strict,
			wantErr: "in the future",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v := goodVerdict(now)
			if tc.mutate != nil {
				tc.mutate(v)
			}
			err := checkIntegrityVerdict(v, "nonce-1", tc.opts, now)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("error = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}

	if err := checkIntegrityVerdict(nil, "nonce-1", plain, now); err == nil {
		t.Error("nil verdict accepted")
	}
}
