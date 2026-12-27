package auroprint

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"testing"
	"time"
)

const testChallenge = "server-challenge"

var ctx = context.Background()

func signAny(t *testing.T, key crypto.Signer, payload string) string {
	t.Helper()
	h := sha256.Sum256([]byte(payload))
	sig, err := key.Sign(rand.Reader, h[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

func spkiPEM(t *testing.T, key crypto.Signer) (string, []byte) {
	t.Helper()
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})), spki
}

func registerPayload(t *testing.T, key crypto.Signer, change func(p *Payload)) string {
	t.Helper()
	_, spki := spkiPEM(t, key)
	hash := sha256.Sum256(spki)
	p := Payload{
		Type: typeRegister, DeviceID: "device123", Timestamp: 1700000000, Nonce: "abc123",
		Challenge: testChallenge, KeyHash: base64.StdEncoding.EncodeToString(hash[:]),
	}
	if change != nil {
		change(&p)
	}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// challengedAttestation is a good attestation for a key made for testChallenge.
func challengedAttestation() attestation {
	a := goodAttestation()
	h := sha256.Sum256([]byte(testChallenge))
	a.challenge = h[:]
	return a
}

func androidRegistration(t *testing.T, dev *androidDevice, a attestation, change func(p *Payload)) Request {
	t.Helper()
	chain := attest(t, dev, a)
	payload := registerPayload(t, dev.key, change)
	return Request{Payload: payload, Signature: dev.sign(t, payload), PublicKey: chain[0], AttestationChain: chain}
}

func newECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func iosRegistration(t *testing.T, key *ecdsa.PrivateKey, change func(p *Payload)) Request {
	t.Helper()
	payload := registerPayload(t, key, change)
	hash := sha256.Sum256([]byte(payload))
	pub, _ := spkiPEM(t, key)
	req := Request{Payload: payload, Signature: signAny(t, key, payload), PublicKey: pub}
	req.AppAttestKeyID, req.AppAttestObject = goodAppAttestation(hash[:]).build(t)
	return req
}

func TestNewChallenge(t *testing.T) {
	a, err := NewChallenge()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewChallenge()
	if a == b || len(a) != 43 {
		t.Errorf("challenges = %q, %q", a, b)
	}
}

// TestRegisterThenRequest follows both platforms through the full flow.
func TestRegisterThenRequest(t *testing.T) {
	android := newAndroidDevice(t)
	iphone := newECKey(t)

	for _, tc := range []struct {
		platform Platform
		key      crypto.Signer
		req      Request
	}{
		{PlatformAndroid, android.key, androidRegistration(t, android, challengedAttestation(), nil)},
		{PlatformIOS, iphone, iosRegistration(t, iphone, nil)},
	} {
		t.Run(string(tc.platform), func(t *testing.T) {
			reg := VerifyRegistration(ctx, tc.req, testChallenge, testOptions())
			if !reg.Valid {
				t.Fatalf("registration rejected: %v", reg.Error)
			}
			if !reg.Attested || reg.Device == nil || reg.Device.ID != "device123" || reg.Device.Platform != tc.platform || !reg.Device.Attested {
				t.Fatalf("result = %+v, device = %+v", reg, reg.Device)
			}
			if reg.BootVerified != (tc.platform == PlatformAndroid) {
				t.Errorf("BootVerified = %v", reg.BootVerified)
			}

			// The stored device survives a round trip through JSON.
			stored, err := json.Marshal(reg.Device)
			if err != nil {
				t.Fatal(err)
			}
			lookup := func(_ context.Context, id string) (*Device, error) {
				if id != "device123" {
					return nil, nil
				}
				var d Device
				return &d, json.Unmarshal(stored, &d)
			}

			req := Request{Payload: testPayload, Signature: signAny(t, tc.key, testPayload)}
			for _, sent := range []string{"", tc.req.PublicKey} {
				req.PublicKey = sent
				r := VerifyRegistered(ctx, req, lookup, nil)
				if !r.Valid {
					t.Fatalf("request rejected: %v", r.Error)
				}
				if !r.Attested || r.Payload.DeviceID != "device123" || r.Device.Platform != tc.platform {
					t.Errorf("result = %+v", r)
				}
			}
		})
	}
}

func TestRegistrationRejected(t *testing.T) {
	dev := newAndroidDevice(t)
	clientMade := goodAttestation()
	unlocked := challengedAttestation()
	unlocked.locked = false

	for _, tc := range []struct {
		name      string
		req       Request
		challenge string
		wantErr   string
	}{
		{"other challenge", androidRegistration(t, dev, challengedAttestation(), nil), "another", "different challenge"},
		{"key made for another challenge", androidRegistration(t, dev, clientMade, nil), testChallenge, "not created for this challenge"},
		{"unlocked bootloader", androidRegistration(t, dev, unlocked, nil), testChallenge, "unlocked bootloader"},
		{"request payload", androidRegistration(t, dev, challengedAttestation(), func(p *Payload) { p.Type = typeRequest }), testChallenge, "payload type"},
		{"no device ID", androidRegistration(t, dev, challengedAttestation(), func(p *Payload) { p.DeviceID = "" }), testChallenge, "no device ID"},
		{"payload names another key", androidRegistration(t, dev, challengedAttestation(), func(p *Payload) { p.KeyHash = "x" }), testChallenge, "different key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// attest installs the roots of the last chain built; trust all of them.
			chain, err := parseChain(tc.req.AttestationChain)
			if err != nil {
				t.Fatal(err)
			}
			useRoots(t, &testCA{cert: chain[len(chain)-1]})
			wantError(t, VerifyRegistration(ctx, tc.req, tc.challenge, testOptions()), tc.wantErr)
		})
	}

	t.Run("empty challenge", func(t *testing.T) {
		if r := VerifyRegistration(ctx, Request{}, "", testOptions()); r.Valid || !errors.Is(r.Error, ErrConfig) {
			t.Errorf("error = %v, want ErrConfig", r.Error)
		}
	})
}

func TestIOSRegistrationCannotSwapKeyOrDevice(t *testing.T) {
	genuine := newECKey(t)
	req := iosRegistration(t, genuine, nil)

	// Reuse a genuine attestation for the attacker's own key.
	attacker := newECKey(t)
	payload := registerPayload(t, attacker, nil)
	swapped := req
	swapped.Payload, swapped.Signature = payload, signAny(t, attacker, payload)
	swapped.PublicKey, _ = spkiPEM(t, attacker)
	wantError(t, VerifyRegistration(ctx, swapped, testChallenge, testOptions()), "different data")

	// Same key, another device ID.
	payload = registerPayload(t, genuine, func(p *Payload) { p.DeviceID = "victim" })
	swapped = req
	swapped.Payload, swapped.Signature = payload, signAny(t, genuine, payload)
	wantError(t, VerifyRegistration(ctx, swapped, testChallenge, testOptions()), "different data")
}

func TestUnattestedRegistration(t *testing.T) {
	key := newECKey(t)
	payload := registerPayload(t, key, nil)
	pub, _ := spkiPEM(t, key)
	req := Request{Payload: payload, Signature: signAny(t, key, payload), PublicKey: pub}

	wantError(t, VerifyRegistration(ctx, req, testChallenge, testOptions()), "attestation missing")

	opts := testOptions()
	opts.AllowUnattested = true
	r := VerifyRegistration(ctx, req, testChallenge, opts)
	if !r.Valid {
		t.Fatalf("rejected: %v", r.Error)
	}
	if r.Attested || r.Device.Attested || r.Device.Platform != "" {
		t.Errorf("unattested registration reported as attested: %+v", r.Device)
	}
}

func TestRemoteProvisioningExpiry(t *testing.T) {
	root := newCA(t, "root", nil)
	inter := newCA(t, "intermediate", root)
	useRoots(t, root)

	build := func(exts ...pkix.Extension) Request {
		batch := newAndroidDevice(t)
		batchCert := newLeaf(t, &batch.key.PublicKey, inter, nil, exts...)
		dev := newAndroidDevice(t)
		leaf := issueWithKey(t, dev, batchCert, batch, challengedAttestation().extension(t))
		payload := registerPayload(t, dev.key, nil)
		return Request{Payload: payload, Signature: dev.sign(t, payload), PublicKey: leaf, AttestationChain: []string{leaf, batchCert, inter.pem, root.pem}}
	}
	remote := build(pkix.Extension{Id: oidProvisioningInfo, Value: []byte{0xa0}})
	factory := build()

	if r := VerifyRegistration(ctx, remote, testChallenge, testOptions()); !r.Valid {
		t.Fatalf("current remote chain rejected: %v", r.Error)
	}
	fixTime(t, time.Now().Add(48*time.Hour))
	wantError(t, VerifyRegistration(ctx, remote, testChallenge, testOptions()), "outside its validity period")
	if r := VerifyRegistration(ctx, factory, testChallenge, testOptions()); !r.Valid {
		t.Errorf("expired factory chain rejected: %v", r.Error)
	}
}

func TestVerifyRegisteredRejects(t *testing.T) {
	owner, thief := newECKey(t), newECKey(t)
	ownerPub, _ := spkiPEM(t, owner)
	thiefPub, _ := spkiPEM(t, thief)
	device := &Device{ID: "device123", PublicKey: ownerPub, Platform: PlatformIOS, Attested: true}
	found := func(context.Context, string) (*Device, error) { return device, nil }
	registration := registerPayload(t, owner, nil)

	for _, tc := range []struct {
		name    string
		req     Request
		lookup  LookupDevice
		wantErr error
		text    string
	}{
		{name: "unknown device", req: Request{Payload: testPayload}, lookup: func(context.Context, string) (*Device, error) { return nil, nil }, wantErr: ErrNotRegistered},
		{name: "changed key", req: Request{Payload: testPayload, Signature: signAny(t, thief, testPayload), PublicKey: thiefPub}, lookup: found, wantErr: ErrNotRegistered},
		{name: "stolen device ID", req: Request{Payload: testPayload, Signature: signAny(t, thief, testPayload)}, lookup: found, text: "signature verification failed"},
		{name: "stolen device ID and public key", req: Request{Payload: testPayload, Signature: signAny(t, thief, testPayload), PublicKey: ownerPub}, lookup: found, text: "signature verification failed"},
		{name: "replayed registration", req: Request{Payload: registration, Signature: signAny(t, owner, registration)}, lookup: found, text: "payload type"},
		{name: "lookup error", req: Request{Payload: testPayload}, lookup: func(context.Context, string) (*Device, error) { return nil, errors.New("db down") }, text: "db down"},
		{name: "no lookup", req: Request{Payload: testPayload}, wantErr: ErrConfig},
		{name: "not JSON", req: Request{Payload: "x"}, lookup: found, text: "invalid payload format"},
		{name: "lookup mix-up", req: Request{Payload: testPayload, Signature: signAny(t, owner, testPayload)}, lookup: func(context.Context, string) (*Device, error) {
			return &Device{ID: "someone-else", PublicKey: ownerPub}, nil
		}, text: "different device"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := VerifyRegistered(ctx, tc.req, tc.lookup, nil)
			wantError(t, r, tc.text)
			if tc.wantErr != nil && !errors.Is(r.Error, tc.wantErr) {
				t.Errorf("error = %v, want %v", r.Error, tc.wantErr)
			}
		})
	}
}

func TestVerifyRejectsRegistrationPayload(t *testing.T) {
	dev := newAndroidDevice(t)
	req := androidRegistration(t, dev, challengedAttestation(), nil)
	wantError(t, Verify(ctx, req, testOptions()), "payload type")
}

func TestRequirePlayIntegrityExemptsOnlyProvenIOS(t *testing.T) {
	opts := testOptions()
	opts.RequirePlayIntegrity = true

	if r := VerifyRegistration(ctx, iosRegistration(t, newECKey(t), nil), testChallenge, opts); !r.Valid {
		t.Errorf("attested iOS rejected: %v", r.Error)
	}

	dev := newAndroidDevice(t)
	wantError(t, VerifyRegistration(ctx, androidRegistration(t, dev, challengedAttestation(), nil), testChallenge, opts), "token missing")

	// Leaving the attestation out must not get around the requirement.
	opts.AllowUnattested = true
	req := iosRegistration(t, newECKey(t), nil)
	req.AppAttestObject = ""
	wantError(t, VerifyRegistration(ctx, req, testChallenge, opts), "token missing")
}

func TestIntegrityNonce(t *testing.T) {
	// The same value is checked in the Flutter plugin's tests.
	const want = "Dzh20fZZW2uU3cSG490Q_Nts8THWUFCGkHQGckhzJVI"
	if got := integrityNonce(testPayload); got != want {
		t.Errorf("integrityNonce = %s, want %s", got, want)
	}
}
