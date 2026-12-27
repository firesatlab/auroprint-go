package auroprint

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

// oidAppAttestNonce marks the extension that binds an App Attest certificate to
// the data it was requested for.
var oidAppAttestNonce = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 2}

// AAGUIDs that tell the App Attest environments apart.
var (
	aaguidProduction  = []byte("appattest\x00\x00\x00\x00\x00\x00\x00")
	aaguidDevelopment = []byte("appattestdevelop")
)

// Apple App Attestation Root CA, from
// https://www.apple.com/certificateauthority/private/
const appleAppAttestRoot = `-----BEGIN CERTIFICATE-----
MIICITCCAaegAwIBAgIQC/O+DvHN0uD7jG5yH2IXmDAKBggqhkjOPQQDAzBSMSYw
JAYDVQQDDB1BcHBsZSBBcHAgQXR0ZXN0YXRpb24gUm9vdCBDQTETMBEGA1UECgwK
QXBwbGUgSW5jLjETMBEGA1UECAwKQ2FsaWZvcm5pYTAeFw0yMDAzMTgxODMyNTNa
Fw00NTAzMTUwMDAwMDBaMFIxJjAkBgNVBAMMHUFwcGxlIEFwcCBBdHRlc3RhdGlv
biBSb290IENBMRMwEQYDVQQKDApBcHBsZSBJbmMuMRMwEQYDVQQIDApDYWxpZm9y
bmlhMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAERTHhmLW07ATaFQIEVwTtT4dyctdh
NbJhFs/Ii2FdCgAHGbpphY3+d8qjuDngIN3WVhQUBHAoMeQ/cLiP1sOUtgjqK9au
Yen1mMEvRq9Sk3Jm5X8U62H+xTD3FE9TgS41o0IwQDAPBgNVHRMBAf8EBTADAQH/
MB0GA1UdDgQWBBSskRBTM72+aEH/pwyp5frq5eWKoTAOBgNVHQ8BAf8EBAMCAQYw
CgYIKoZIzj0EAwMDaAAwZQIwQgFGnByvsiVbpTKwSga0kP0e8EeDS4+sQmTvb7vn
53O5+FRXgeLhpJ06ysC5PrOyAjEAp5U4xDgEgllF7En3VcE3iexZZtKeYnpqtijV
oyFraWVIyd/dganmrduC1bmTBGwD
-----END CERTIFICATE-----
`

// appleRoots returns the roots an App Attest certificate must chain to.
// It is a variable so tests can substitute their own root.
var appleRoots = func() (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(appleAppAttestRoot)) {
		return nil, errors.New("failed to load the App Attest root certificate")
	}
	return pool, nil
}

// appAttestObject is the CBOR attestation object returned by attestKey.
type appAttestObject struct {
	Format    string `cbor:"fmt"`
	Statement struct {
		Certificates [][]byte `cbor:"x5c"`
	} `cbor:"attStmt"`
	AuthData []byte `cbor:"authData"`
}

// verifyAppAttest proves that clientDataHash was attested by a genuine instance
// of one of the configured apps. It follows Apple's "Validating apps that
// connect to your server".
func verifyAppAttest(keyIDB64, objectB64 string, clientDataHash []byte, opts *VerifyOptions) error {
	if len(opts.AppleApps) == 0 {
		return fmt.Errorf("%w: AppleApps is required to verify an App Attest attestation", ErrConfig)
	}
	for _, app := range opts.AppleApps {
		if app.TeamID == "" || app.BundleID == "" {
			return fmt.Errorf("%w: AppleApps needs a team ID and a bundle ID", ErrConfig)
		}
	}

	keyID, err := base64.StdEncoding.DecodeString(keyIDB64)
	if err != nil {
		return errors.New("invalid key ID encoding")
	}
	raw, err := base64.StdEncoding.DecodeString(objectB64)
	if err != nil {
		return errors.New("invalid attestation object encoding")
	}
	var object appAttestObject
	if err := cbor.Unmarshal(raw, &object); err != nil {
		return fmt.Errorf("invalid attestation object: %w", err)
	}
	if object.Format != "apple-appattest" {
		return fmt.Errorf("unexpected attestation format %q", object.Format)
	}

	leaf, err := verifyAppleChain(object.Statement.Certificates)
	if err != nil {
		return err
	}

	// The certificate must have been issued for exactly this data.
	want := sha256.Sum256(append(bytes.Clone(object.AuthData), clientDataHash...))
	var ext struct {
		Nonce []byte `asn1:"tag:1,explicit"`
	}
	der := findExtension(leaf, oidAppAttestNonce)
	if der == nil {
		return errors.New("certificate has no nonce extension")
	}
	if err := unmarshalAll(der, &ext); err != nil {
		return fmt.Errorf("invalid nonce extension: %w", err)
	}
	if !equal(ext.Nonce, want[:]) {
		return errors.New("attestation was made for different data")
	}

	// The key ID is the hash of the attested key.
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return fmt.Errorf("unexpected attested key type %T", leaf.PublicKey)
	}
	point, err := pub.ECDH()
	if err != nil {
		return fmt.Errorf("invalid attested key: %w", err)
	}
	pointHash := sha256.Sum256(point.Bytes())
	if !equal(keyID, pointHash[:]) {
		return errors.New("key ID does not match the attested key")
	}

	auth, err := parseAuthData(object.AuthData)
	if err != nil {
		return err
	}
	if !auth.isForAny(opts.AppleApps) {
		return errors.New("attestation was made by a different app")
	}
	if auth.counter != 0 {
		return errors.New("attested key has been used before")
	}
	switch {
	case bytes.Equal(auth.aaguid, aaguidProduction):
	case bytes.Equal(auth.aaguid, aaguidDevelopment):
		if !opts.AllowAppAttestDevelopment {
			return errors.New("attestation is from the development environment")
		}
	default:
		return errors.New("unknown App Attest environment")
	}
	if !equal(auth.credentialID, keyID) {
		return errors.New("credential ID does not match the key ID")
	}
	return nil
}

// verifyAppleChain checks the certificates up to Apple's root and returns the
// first one, which certifies the attested key.
func verifyAppleChain(chain [][]byte) (*x509.Certificate, error) {
	if len(chain) == 0 {
		return nil, errors.New("attestation has no certificates")
	}
	var leaf *x509.Certificate
	intermediates := x509.NewCertPool()
	for i, der := range chain {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("failed to parse certificate at index %d: %w", i, err)
		}
		if i == 0 {
			leaf = cert
		} else {
			intermediates.AddCert(cert)
		}
	}
	roots, err := appleRoots()
	if err != nil {
		return nil, err
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, fmt.Errorf("certificate chain verification failed: %w", err)
	}
	return leaf, nil
}

// authData holds the leading fields of the WebAuthn authenticator data.
type authData struct {
	appIDHash    []byte
	counter      uint32
	aaguid       []byte
	credentialID []byte
}

// parseAuthData reads: app ID hash (32 bytes), flags (1), counter (4),
// AAGUID (16), credential ID length (2), credential ID. The credential key and
// extensions that follow are not needed.
func parseAuthData(b []byte) (*authData, error) {
	const fixed = 32 + 1 + 4 + 16 + 2
	if len(b) < fixed {
		return nil, errors.New("authenticator data is too short")
	}
	idLen := int(binary.BigEndian.Uint16(b[53:55]))
	if len(b) < fixed+idLen {
		return nil, errors.New("authenticator data is too short")
	}
	return &authData{
		appIDHash:    b[:32],
		counter:      binary.BigEndian.Uint32(b[33:37]),
		aaguid:       b[37:53],
		credentialID: b[fixed : fixed+idLen],
	}, nil
}

func (a *authData) isForAny(apps []AppleApp) bool {
	for _, app := range apps {
		hash := sha256.Sum256([]byte(app.TeamID + "." + app.BundleID))
		if equal(a.appIDHash, hash[:]) {
			return true
		}
	}
	return false
}
