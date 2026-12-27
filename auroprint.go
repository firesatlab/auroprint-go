// Package auroprint provides server-side verification for auroprint device fingerprints.
//
// The recommended flow registers each device once and checks every later
// request against the registered key:
//
//  1. NewChallenge creates a one-time challenge for the client.
//  2. VerifyRegistration proves the client's key was created for that
//     challenge, by your app, on a genuine device. Store the returned Device.
//  3. VerifyRegistered checks each later request against the stored Device.
//
// Verify is the stateless alternative: it checks a single Android request on
// its own, without a stored key.
//
// Anti-replay protection (nonce/timestamp checking) is left to the application.
package auroprint

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

var (
	// ErrConfig means VerifyOptions is incomplete or invalid. The request
	// was not judged.
	ErrConfig = errors.New("invalid auroprint configuration")

	// ErrRevocationUnavailable means Google's revocation list could not be
	// loaded. The request was not judged; the client can try again.
	ErrRevocationUnavailable = errors.New("attestation revocation list unavailable")

	// ErrNotRegistered means the device is unknown, or now uses a different
	// key than the registered one (for example after a reinstall). The client
	// has to register again.
	ErrNotRegistered = errors.New("device not registered with this key")
)

// Payload types. A payload made for one purpose is never accepted for the other.
const (
	typeRequest  = "request"
	typeRegister = "register"
)

// now is a variable so tests can fix the time.
var now = time.Now

// Request contains the auroprint data sent from the client. The JSON names
// match AuroprintResult.toMap() in the Flutter plugin.
type Request struct {
	Payload          string   `json:"payload"`
	Signature        string   `json:"signature"`
	PublicKey        string   `json:"publicKey"`
	AttestationChain []string `json:"attestationChain,omitempty"`
	IntegrityToken   string   `json:"integrityToken,omitempty"`

	// AppAttestKeyID and AppAttestObject are sent by iOS on registration.
	AppAttestKeyID  string `json:"appAttestKeyId,omitempty"`
	AppAttestObject string `json:"appAttestObject,omitempty"`
}

// Payload contains the parsed device fingerprint data.
type Payload struct {
	Type      string `json:"typ"`
	DeviceID  string `json:"did"`
	Timestamp int64  `json:"ts"`
	Nonce     string `json:"nonce"`

	// Challenge and KeyHash are only present on registration. KeyHash is the
	// base64 SHA-256 of the signing key's SubjectPublicKeyInfo.
	Challenge string `json:"challenge,omitempty"`
	KeyHash   string `json:"pk,omitempty"`
}

// Platform is the operating system an attestation proved.
type Platform string

const (
	PlatformAndroid Platform = "android"
	PlatformIOS     Platform = "ios"
)

// Device is a registered device. Store it under ID and return it from the
// lookup given to VerifyRegistered.
type Device struct {
	ID        string `json:"id"`
	PublicKey string `json:"publicKey"` // PEM SubjectPublicKeyInfo

	// Platform is empty when the registration was not attested.
	Platform Platform `json:"platform,omitempty"`
	Attested bool     `json:"attested"`
}

// Result contains the verification outcome.
type Result struct {
	Valid   bool
	Payload *Payload
	Error   error

	// Device is set by VerifyRegistration (store it) and by VerifyRegistered
	// (the stored device the request was checked against).
	Device *Device

	// Attested is true when an attestation was verified: by this call for
	// Verify and VerifyRegistration, at registration for VerifyRegistered.
	// It is false for requests accepted through AllowUnattested or
	// SkipAttestationVerification.
	Attested bool

	// BootVerified is true when Android attestation proved a locked bootloader
	// and an unmodified operating system. It can only be false on an attested
	// Android request when AllowUnverifiedBoot is set. VerifyRegistered never
	// sets it.
	BootVerified bool

	// IntegrityVerified is true when a Play Integrity token was present and
	// its verdict passed.
	IntegrityVerified bool
}

// AndroidApp identifies an Android app allowed to create keys.
type AndroidApp struct {
	PackageName string

	// SigningCertSHA256 lists the SHA-256 digests of the certificates the app
	// is signed with, as hex, with or without colons. For apps distributed
	// through Google Play this is the app signing key certificate shown in
	// Play Console, not the upload key. Add the debug certificate only in
	// development.
	SigningCertSHA256 []string
}

// AppleApp identifies an iOS app allowed to register.
type AppleApp struct {
	TeamID   string
	BundleID string
}

// VerifyOptions configures the verification behavior.
type VerifyOptions struct {
	// AndroidApps lists the apps whose keys are accepted. Required to verify
	// an Android attestation: without it, any app on a genuine device could
	// create an acceptable key.
	AndroidApps []AndroidApp

	// AppleApps lists the iOS apps whose registrations are accepted. Required
	// to verify an App Attest attestation.
	AppleApps []AppleApp

	// AllowUnattested accepts requests that carry no attestation. Without
	// attestation there is no proof that the request came from a phone at
	// all; check Result.Attested. An attestation that is present is still
	// verified.
	AllowUnattested bool

	// AllowUnverifiedBoot accepts Android devices with an unlocked bootloader
	// or a custom operating system. Such a system can lie about which app
	// created the key; check Result.BootVerified.
	AllowUnverifiedBoot bool

	// AllowAppAttestDevelopment accepts App Attest attestations from Apple's
	// development environment. Intended for development only.
	AllowAppAttestDevelopment bool

	// SkipAttestationVerification turns attestation checking off entirely,
	// even when an attestation is present. Intended for development only.
	SkipAttestationVerification bool

	// Revocation reports revoked Android attestation certificates. If nil,
	// Google's published list is downloaded and cached.
	Revocation RevocationChecker

	// RequirePlayIntegrity rejects requests that carry no Play Integrity
	// token. Without it, a token is verified only when one is sent. Devices
	// proven to be iOS by App Attest are exempt.
	RequirePlayIntegrity bool

	// PlayIntegrityPackageName is required if IntegrityToken is provided.
	// This is your Android app's package name.
	PlayIntegrityPackageName string

	// GoogleCredentialsJSON is the service account JSON for Play Integrity API.
	// If empty, uses default credentials.
	GoogleCredentialsJSON []byte

	// PlayIntegrityMaxAgeSeconds is the maximum age (in seconds) for a Play Integrity token.
	// If > 0, validates that the token timestamp is within this time window.
	// Optional - the token is always bound to the payload, so checking the
	// payload timestamp already limits its age.
	PlayIntegrityMaxAgeSeconds int64
}

// NewChallenge returns a random challenge for one registration. Store it, give
// it to the client, and delete it once it has been used or has expired.
func NewChallenge() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("failed to create challenge: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Verify validates a single request on its own and returns the payload if
// valid. It verifies the signature, the Android attestation chain and, when a
// token is sent or required, the Play Integrity verdict.
//
// It cannot attest iOS, cannot prove that the key is fresh, and does not
// enforce the expiry of remotely provisioned certificates, because the chain
// legitimately outlives them. Use VerifyRegistration and VerifyRegistered to
// close those gaps. Anti-replay checks on the payload are NOT performed.
func Verify(ctx context.Context, req Request, opts *VerifyOptions) Result {
	if opts == nil {
		opts = &VerifyOptions{}
	}

	key, err := parsePublicKey(req.PublicKey)
	if err != nil {
		return failure(fmt.Errorf("signature verification failed: %w", err))
	}
	payload, err := verifyPayload(req, key, typeRequest)
	if err != nil {
		return failure(err)
	}

	res := Result{Payload: payload}
	switch {
	case opts.SkipAttestationVerification:
	case len(req.AttestationChain) > 0:
		att, err := verifyAndroidAttestation(ctx, req.AttestationChain, key, opts)
		if err != nil {
			return failure(fmt.Errorf("attestation verification failed: %w", err))
		}
		res.Attested, res.BootVerified = true, att.bootVerified
	case !opts.AllowUnattested:
		return failure(errors.New("attestation chain missing (iOS devices must register, see VerifyRegistration)"))
	}

	if res.IntegrityVerified, err = verifyIntegrityToken(ctx, req, "", opts); err != nil {
		return failure(err)
	}
	res.Valid = true
	return res
}

// VerifyRegistration validates a registration made for challenge, which must
// be the exact value the server issued to this client. On success,
// Result.Device holds the device to store. Registering a known device ID again
// is normal after a reinstall and replaces its key.
//
// The caller must make sure that a challenge is accepted only once.
func VerifyRegistration(ctx context.Context, req Request, challenge string, opts *VerifyOptions) Result {
	if opts == nil {
		opts = &VerifyOptions{}
	}
	if challenge == "" {
		return failure(fmt.Errorf("%w: challenge is empty", ErrConfig))
	}

	key, err := parsePublicKey(req.PublicKey)
	if err != nil {
		return failure(fmt.Errorf("signature verification failed: %w", err))
	}
	payload, err := verifyPayload(req, key, typeRegister)
	if err != nil {
		return failure(err)
	}
	if !equal([]byte(payload.Challenge), []byte(challenge)) {
		return failure(errors.New("registration was made for a different challenge"))
	}
	keyHash := sha256.Sum256(key.spki)
	if payload.KeyHash != base64.StdEncoding.EncodeToString(keyHash[:]) {
		return failure(errors.New("registration payload names a different key"))
	}

	res := Result{Payload: payload}
	var platform Platform
	switch {
	case opts.SkipAttestationVerification:
	case len(req.AttestationChain) > 0:
		att, err := verifyAndroidAttestation(ctx, req.AttestationChain, key, opts)
		if err != nil {
			return failure(fmt.Errorf("attestation verification failed: %w", err))
		}
		// The key must have been created for this challenge, and with
		// certificates that are valid now.
		want := sha256.Sum256([]byte(challenge))
		if !equal(att.challenge, want[:]) {
			return failure(errors.New("attestation verification failed: key was not created for this challenge"))
		}
		if err := att.checkExpiry(now()); err != nil {
			return failure(fmt.Errorf("attestation verification failed: %w", err))
		}
		platform = PlatformAndroid
		res.Attested, res.BootVerified = true, att.bootVerified
	case req.AppAttestObject != "":
		// App Attest covers the payload, which names the signing key, the
		// device ID and the challenge.
		clientDataHash := sha256.Sum256([]byte(req.Payload))
		if err := verifyAppAttest(req.AppAttestKeyID, req.AppAttestObject, clientDataHash[:], opts); err != nil {
			return failure(fmt.Errorf("app attest verification failed: %w", err))
		}
		platform = PlatformIOS
		res.Attested = true
	case !opts.AllowUnattested:
		return failure(errors.New("attestation missing"))
	}

	if res.IntegrityVerified, err = verifyIntegrityToken(ctx, req, platform, opts); err != nil {
		return failure(err)
	}
	res.Device = &Device{ID: payload.DeviceID, PublicKey: key.pem(), Platform: platform, Attested: res.Attested}
	res.Valid = true
	return res
}

// LookupDevice returns the stored device for an ID, or nil if there is none.
type LookupDevice func(ctx context.Context, deviceID string) (*Device, error)

// VerifyRegistered validates a request from a device registered earlier. The
// signature is checked against the stored key only, so a device ID cannot be
// claimed by anyone who does not hold its key. Of opts, only the Play Integrity
// settings are used. Anti-replay checks on the payload are NOT performed.
//
// The error matches ErrNotRegistered when the client has to register again.
func VerifyRegistered(ctx context.Context, req Request, lookup LookupDevice, opts *VerifyOptions) Result {
	if opts == nil {
		opts = &VerifyOptions{}
	}
	if lookup == nil {
		return failure(fmt.Errorf("%w: lookup is nil", ErrConfig))
	}

	// The device ID is only a claim until the signature has been checked.
	var claimed Payload
	if err := json.Unmarshal([]byte(req.Payload), &claimed); err != nil {
		return failure(fmt.Errorf("invalid payload format: %w", err))
	}
	device, err := lookup(ctx, claimed.DeviceID)
	if err != nil {
		return failure(fmt.Errorf("device lookup failed: %w", err))
	}
	if device == nil {
		return failure(ErrNotRegistered)
	}
	key, err := parsePublicKey(device.PublicKey)
	if err != nil {
		return failure(fmt.Errorf("stored device key: %w", err))
	}
	if req.PublicKey != "" {
		sent, err := parsePublicKey(req.PublicKey)
		if err != nil {
			return failure(fmt.Errorf("signature verification failed: %w", err))
		}
		if !equal(sent.spki, key.spki) {
			return failure(ErrNotRegistered)
		}
	}

	payload, err := verifyPayload(req, key, typeRequest)
	if err != nil {
		return failure(err)
	}
	if payload.DeviceID != device.ID {
		return failure(errors.New("lookup returned a different device"))
	}

	res := Result{Payload: payload, Device: device, Attested: device.Attested}
	if res.IntegrityVerified, err = verifyIntegrityToken(ctx, req, device.Platform, opts); err != nil {
		return failure(err)
	}
	res.Valid = true
	return res
}

func failure(err error) Result {
	return Result{Valid: false, Error: err}
}

func equal(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}

// verifyPayload checks the signature over the payload, then parses it.
func verifyPayload(req Request, key *publicKey, wantType string) (*Payload, error) {
	if err := key.verify(req.Payload, req.Signature); err != nil {
		return nil, fmt.Errorf("signature verification failed: %w", err)
	}
	var p Payload
	if err := json.Unmarshal([]byte(req.Payload), &p); err != nil {
		return nil, fmt.Errorf("invalid payload format: %w", err)
	}
	if p.Type != wantType {
		return nil, fmt.Errorf("payload type is %q, want %q", p.Type, wantType)
	}
	if p.DeviceID == "" {
		return nil, errors.New("payload has no device ID")
	}
	return &p, nil
}

// publicKey is a parsed signing key with its canonical encoding.
type publicKey struct {
	key  crypto.PublicKey
	spki []byte // DER SubjectPublicKeyInfo
}

// parsePublicKey accepts a certificate (what Android sends) or a bare public
// key (what iOS sends), both PEM-encoded.
func parsePublicKey(text string) (*publicKey, error) {
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return nil, errors.New("invalid public key PEM")
	}

	var pub crypto.PublicKey
	if block.Type == "CERTIFICATE" {
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse certificate: %w", err)
		}
		pub = cert.PublicKey
	} else {
		var err error
		if pub, err = x509.ParsePKIXPublicKey(block.Bytes); err != nil {
			return nil, fmt.Errorf("failed to parse public key: %w", err)
		}
	}

	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("failed to encode public key: %w", err)
	}
	return &publicKey{key: pub, spki: spki}, nil
}

func (k *publicKey) pem() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: k.spki}))
}

// verify checks that payload was signed by the corresponding private key.
func (k *publicKey) verify(payload, signatureB64 string) error {
	sig, err := base64.StdEncoding.DecodeString(signatureB64)
	if err != nil {
		return errors.New("invalid signature encoding")
	}
	hash := sha256.Sum256([]byte(payload))

	switch key := k.key.(type) {
	case *rsa.PublicKey:
		// Android uses RSA
		if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, hash[:], sig); err != nil {
			return errors.New("RSA signature verification failed")
		}
	case *ecdsa.PublicKey:
		// iOS uses ECDSA
		if !ecdsa.VerifyASN1(key, hash[:], sig) {
			return errors.New("ECDSA signature verification failed")
		}
	default:
		return fmt.Errorf("unsupported key type: %T", key)
	}
	return nil
}
