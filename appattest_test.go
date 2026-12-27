package auroprint

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// appAttestation describes an App Attest attestation. Tests start from
// goodAppAttestation and change one thing.
type appAttestation struct {
	format     string
	appID      string
	counter    uint32
	aaguid     []byte
	data       []byte // what the certificate is issued for
	otherKeyID bool
	otherCred  bool
	noNonce    bool
	expired    bool
	untrusted  bool
}

func goodAppAttestation(clientDataHash []byte) appAttestation {
	return appAttestation{
		format: "apple-appattest",
		appID:  "TEAM123456." + testPackage,
		aaguid: aaguidProduction,
		data:   clientDataHash,
	}
}

// build returns the key ID and attestation object, both base64.
func (a appAttestation) build(t *testing.T) (keyID, object string) {
	t.Helper()
	root := newCA(t, "Apple root", nil)
	inter := newCA(t, "Apple intermediate", root)
	trusted := root
	if a.untrusted {
		trusted = newCA(t, "another root", nil)
	}
	old := appleRoots
	appleRoots = func() (*x509.CertPool, error) {
		pool := x509.NewCertPool()
		pool.AddCert(trusted.cert)
		return pool, nil
	}
	t.Cleanup(func() { appleRoots = old })

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := key.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	id := sha256.Sum256(pub.Bytes())
	credential := id
	if a.otherCred {
		credential[0] ^= 1
	}

	appIDHash := sha256.Sum256([]byte(a.appID))
	auth := append([]byte{}, appIDHash[:]...)
	auth = append(auth, 0x40)
	auth = binary.BigEndian.AppendUint32(auth, a.counter)
	auth = append(auth, a.aaguid...)
	auth = binary.BigEndian.AppendUint16(auth, uint16(len(credential)))
	auth = append(auth, credential[:]...)

	nonce := sha256.Sum256(append(append([]byte{}, auth...), a.data...))
	tmpl := &x509.Certificate{
		SerialNumber: nextSerial(),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	if a.expired {
		tmpl.NotAfter = time.Now().Add(-time.Minute)
	}
	if !a.noNonce {
		tmpl.ExtraExtensions = []pkix.Extension{{Id: oidAppAttestNonce, Value: marshal(t, struct {
			Nonce []byte `asn1:"tag:1,explicit"`
		}{nonce[:]})}}
	}
	leaf, err := x509.CreateCertificate(rand.Reader, tmpl, inter.cert, &key.PublicKey, inter.key)
	if err != nil {
		t.Fatal(err)
	}

	raw, err := cbor.Marshal(map[string]any{
		"fmt":      a.format,
		"attStmt":  map[string]any{"x5c": [][]byte{leaf, inter.cert.Raw}, "receipt": []byte("receipt")},
		"authData": auth,
	})
	if err != nil {
		t.Fatal(err)
	}
	if a.otherKeyID {
		id[0] ^= 1
	}
	return base64.StdEncoding.EncodeToString(id[:]), base64.StdEncoding.EncodeToString(raw)
}

func TestVerifyAppAttest(t *testing.T) {
	data := sha256.Sum256([]byte("payload"))
	other := sha256.Sum256([]byte("another payload"))

	tests := []struct {
		name    string
		change  func(a *appAttestation)
		wantErr string
	}{
		{name: "good", change: func(a *appAttestation) {}},
		{name: "other app", change: func(a *appAttestation) { a.appID = "TEAM123456.com.evil.app" }, wantErr: "different app"},
		{name: "other team", change: func(a *appAttestation) { a.appID = "EVIL123456." + testPackage }, wantErr: "different app"},
		{name: "other data", change: func(a *appAttestation) { a.data = other[:] }, wantErr: "different data"},
		{name: "used key", change: func(a *appAttestation) { a.counter = 1 }, wantErr: "used before"},
		{name: "development", change: func(a *appAttestation) { a.aaguid = aaguidDevelopment }, wantErr: "development environment"},
		{name: "unknown environment", change: func(a *appAttestation) { a.aaguid = make([]byte, 16) }, wantErr: "unknown App Attest environment"},
		{name: "wrong key ID", change: func(a *appAttestation) { a.otherKeyID = true }, wantErr: "key ID does not match"},
		{name: "wrong credential ID", change: func(a *appAttestation) { a.otherCred = true }, wantErr: "credential ID does not match"},
		{name: "no nonce", change: func(a *appAttestation) { a.noNonce = true }, wantErr: "no nonce extension"},
		{name: "expired", change: func(a *appAttestation) { a.expired = true }, wantErr: "expired"},
		{name: "untrusted root", change: func(a *appAttestation) { a.untrusted = true }, wantErr: "chain verification failed"},
		{name: "other format", change: func(a *appAttestation) { a.format = "packed" }, wantErr: "unexpected attestation format"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := goodAppAttestation(data[:])
			tc.change(&a)
			keyID, object := a.build(t)
			err := verifyAppAttest(keyID, object, data[:], testOptions())
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("rejected: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("error = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}

	t.Run("development allowed", func(t *testing.T) {
		a := goodAppAttestation(data[:])
		a.aaguid = aaguidDevelopment
		keyID, object := a.build(t)
		opts := testOptions()
		opts.AllowAppAttestDevelopment = true
		if err := verifyAppAttest(keyID, object, data[:], opts); err != nil {
			t.Fatalf("rejected: %v", err)
		}
	})
	t.Run("no apps configured", func(t *testing.T) {
		keyID, object := goodAppAttestation(data[:]).build(t)
		for _, apps := range [][]AppleApp{nil, {{TeamID: "TEAM123456"}}, {{BundleID: testPackage}}} {
			opts := testOptions()
			opts.AppleApps = apps
			if err := verifyAppAttest(keyID, object, data[:], opts); !errors.Is(err, ErrConfig) {
				t.Errorf("error = %v, want ErrConfig", err)
			}
		}
	})
}

func TestMalformedAppAttestInput(t *testing.T) {
	data := sha256.Sum256([]byte("payload"))
	keyID, object := goodAppAttestation(data[:]).build(t)
	raw, _ := base64.StdEncoding.DecodeString(object)

	encode := func(v any) string {
		b, err := cbor.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(b)
	}
	for name, in := range map[string][2]string{
		"key ID not base64":  {"%", object},
		"object not base64":  {keyID, "%"},
		"empty object":       {keyID, ""},
		"truncated object":   {keyID, base64.StdEncoding.EncodeToString(raw[:len(raw)/2])},
		"trailing data":      {keyID, base64.StdEncoding.EncodeToString(append(raw, 0))},
		"no certificates":    {keyID, encode(map[string]any{"fmt": "apple-appattest", "attStmt": map[string]any{}, "authData": []byte{}})},
		"broken certificate": {keyID, encode(map[string]any{"fmt": "apple-appattest", "attStmt": map[string]any{"x5c": [][]byte{{1}}}})},
	} {
		if err := verifyAppAttest(in[0], in[1], data[:], testOptions()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	good := make([]byte, 55+32)
	good[54] = 32
	if _, err := parseAuthData(good); err != nil {
		t.Errorf("complete authenticator data rejected: %v", err)
	}
	for _, n := range []int{0, 54, 55, 86} {
		if _, err := parseAuthData(good[:n]); err == nil {
			t.Errorf("authenticator data of %d bytes accepted", n)
		}
	}
}

func TestBundledAppleRootLoads(t *testing.T) {
	if _, err := appleRoots(); err != nil {
		t.Fatal(err)
	}
}
