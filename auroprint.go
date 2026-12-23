// Package auroprint provides server-side verification for auroprint device fingerprints.
// It validates cryptographic signatures and attestation chains to prove authenticity.
// Anti-replay protection (nonce/timestamp checking) is left to the application.
package auroprint

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"google.golang.org/api/option"
	"google.golang.org/api/playintegrity/v1"
)

// Request contains the auroprint data sent from the Flutter client.
type Request struct {
	Payload          string   `json:"payload"`
	Signature        string   `json:"signature"`
	PublicKey        string   `json:"publicKey"`
	AttestationChain []string `json:"attestationChain,omitempty"`
	IntegrityToken   string   `json:"integrityToken,omitempty"`
}

// Payload contains the parsed device fingerprint data.
type Payload struct {
	DeviceID  string `json:"did"`
	Timestamp int64  `json:"ts"`
	Nonce     string `json:"nonce"`
}

// Result contains the verification outcome.
type Result struct {
	Valid   bool
	Payload *Payload
	Error   error

	// Attested is true when an attestation chain was present and verified:
	// the signing key is proven to live in secure hardware. It is false for
	// requests accepted through AllowUnattested or SkipAttestationVerification.
	Attested bool

	// IntegrityVerified is true when a Play Integrity token was present and
	// its verdict passed.
	IntegrityVerified bool
}

// VerifyOptions configures the verification behavior.
type VerifyOptions struct {
	// AllowUnattested accepts requests that carry no attestation chain.
	// iOS clients never send one, so set this to accept iOS requests.
	// A chain that is present is still verified. Without attestation there
	// is no proof the key is hardware-backed; check Result.Attested.
	AllowUnattested bool

	// SkipAttestationVerification turns attestation checking off entirely,
	// even when a chain is present. Intended for development only.
	SkipAttestationVerification bool

	// RequirePlayIntegrity rejects requests that carry no Play Integrity
	// token. Without it, a token is verified only when one is sent.
	RequirePlayIntegrity bool

	// PlayIntegrityPackageName is required if IntegrityToken is provided.
	// This is your Android app's package name.
	PlayIntegrityPackageName string

	// GoogleCredentialsJSON is the service account JSON for Play Integrity API.
	// If empty, uses default credentials.
	GoogleCredentialsJSON []byte

	// PlayIntegrityExpectedNonce is the nonce expected in the Play Integrity token.
	// If set, validates that the token's nonce matches this value to prevent replay attacks.
	// Optional - if empty, nonce validation is skipped (backward compatible).
	PlayIntegrityExpectedNonce string

	// PlayIntegrityMaxAgeSeconds is the maximum age (in seconds) for a Play Integrity token.
	// If > 0, validates that the token timestamp is within this time window.
	// Optional - if 0, timestamp validation is skipped (backward compatible).
	// Recommended value: 60 seconds.
	PlayIntegrityMaxAgeSeconds int64
}

// Verify validates an auroprint request and returns the payload if valid.
// It verifies the cryptographic signature, the attestation chain and, when a
// token is sent or required, the Play Integrity verdict. A request without an
// attestation chain is rejected unless AllowUnattested is set. Anti-replay
// checks on the payload are NOT performed.
func Verify(ctx context.Context, req Request, opts *VerifyOptions) Result {
	if opts == nil {
		opts = &VerifyOptions{}
	}

	// 1. Verify signature
	if err := verifySignature(req.Payload, req.Signature, req.PublicKey); err != nil {
		return Result{Valid: false, Error: fmt.Errorf("signature verification failed: %w", err)}
	}

	// 2. Verify attestation chain. A missing chain is an error unless the
	// caller opted in to unattested requests: otherwise an attacker could
	// simply leave the chain out.
	attested := false
	if !opts.SkipAttestationVerification {
		if len(req.AttestationChain) == 0 {
			if !opts.AllowUnattested {
				return Result{Valid: false, Error: errors.New("attestation chain missing (set AllowUnattested to accept unattested requests such as iOS)")}
			}
		} else {
			if err := verifyAttestationChain(req.AttestationChain, req.PublicKey); err != nil {
				return Result{Valid: false, Error: fmt.Errorf("attestation verification failed: %w", err)}
			}
			attested = true
		}
	}

	// 3. Verify Play Integrity token
	integrityVerified := false
	if req.IntegrityToken == "" {
		if opts.RequirePlayIntegrity {
			return Result{Valid: false, Error: errors.New("play integrity token missing")}
		}
	} else {
		if opts.PlayIntegrityPackageName == "" {
			return Result{Valid: false, Error: errors.New("PlayIntegrityPackageName required when IntegrityToken is provided")}
		}
		if err := verifyPlayIntegrity(ctx, req.IntegrityToken, opts.PlayIntegrityPackageName, opts.GoogleCredentialsJSON, opts); err != nil {
			return Result{Valid: false, Error: fmt.Errorf("play integrity verification failed: %w", err)}
		}
		integrityVerified = true
	}

	// 4. Parse payload
	var payload Payload
	if err := json.Unmarshal([]byte(req.Payload), &payload); err != nil {
		return Result{Valid: false, Error: fmt.Errorf("invalid payload format: %w", err)}
	}

	return Result{
		Valid:             true,
		Payload:           &payload,
		Attested:          attested,
		IntegrityVerified: integrityVerified,
	}
}

// verifySignature checks that payload was signed by the corresponding private key.
func verifySignature(payload, signatureB64, publicKeyPEM string) error {
	block, _ := pem.Decode([]byte(publicKeyPEM))
	if block == nil {
		return errors.New("invalid public key PEM")
	}

	var pub interface{}
	var err error

	// Handle both certificate and raw public key formats
	if block.Type == "CERTIFICATE" {
		// Parse as certificate and extract public key (Android key attestation format)
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("failed to parse certificate: %w", err)
		}
		pub = cert.PublicKey
	} else {
		// Parse as raw public key
		pub, err = x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return fmt.Errorf("failed to parse public key: %w", err)
		}
	}

	hash := sha256.Sum256([]byte(payload))
	sigBytes, err := base64.StdEncoding.DecodeString(signatureB64)
	if err != nil {
		return errors.New("invalid signature encoding")
	}

	switch key := pub.(type) {
	case *rsa.PublicKey:
		// Android uses RSA
		if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, hash[:], sigBytes); err != nil {
			return errors.New("RSA signature verification failed")
		}
	case *ecdsa.PublicKey:
		// iOS uses ECDSA
		if !ecdsa.VerifyASN1(key, hash[:], sigBytes) {
			return errors.New("ECDSA signature verification failed")
		}
	default:
		return fmt.Errorf("unsupported key type: %T", pub)
	}

	return nil
}

// verifyAttestationChain proves the signing key is hardware-backed (TEE).
func verifyAttestationChain(chain []string, publicKeyPEM string) error {
	if len(chain) == 0 {
		return errors.New("empty attestation chain")
	}

	// Parse leaf certificate
	block, _ := pem.Decode([]byte(chain[0]))
	if block == nil {
		return errors.New("invalid certificate PEM")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("failed to parse certificate: %w", err)
	}

	// Verify the certificate's public key matches the provided public key
	certPubKeyBytes, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return fmt.Errorf("failed to marshal cert public key: %w", err)
	}

	providedBlock, _ := pem.Decode([]byte(publicKeyPEM))
	if providedBlock == nil {
		return errors.New("invalid provided public key PEM")
	}

	// Extract public key bytes - handle both certificate and raw public key formats
	var providedPubKeyBytes []byte
	if providedBlock.Type == "CERTIFICATE" {
		providedCert, err := x509.ParseCertificate(providedBlock.Bytes)
		if err != nil {
			return fmt.Errorf("failed to parse provided certificate: %w", err)
		}
		providedPubKeyBytes, err = x509.MarshalPKIXPublicKey(providedCert.PublicKey)
		if err != nil {
			return fmt.Errorf("failed to marshal provided public key: %w", err)
		}
	} else {
		providedPubKeyBytes = providedBlock.Bytes
	}

	if string(certPubKeyBytes) != string(providedPubKeyBytes) {
		return errors.New("certificate public key does not match provided public key")
	}

	// Check for Android Key Attestation extension
	// OID: 1.3.6.1.4.1.11129.2.1.17
	keyDescOID := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 17}

	var keyDesc []byte
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(keyDescOID) {
			keyDesc = ext.Value
			break
		}
	}

	if keyDesc == nil {
		return errors.New("attestation extension not found - key may not be hardware-backed")
	}

	// Verify the chain up to a Google root. This runs for every chain length:
	// a lone self-signed certificate must not pass.
	if err := verifyCertificateChain(chain); err != nil {
		return fmt.Errorf("certificate chain verification failed: %w", err)
	}

	// The chain is genuine, so the extension can be trusted. Require that
	// both the attestation and the key itself come from secure hardware.
	attestationLevel, keyLevel, err := parseKeyDescription(keyDesc)
	if err != nil {
		return fmt.Errorf("invalid attestation extension: %w", err)
	}
	if attestationLevel == securityLevelSoftware || keyLevel == securityLevelSoftware {
		return errors.New("key is not hardware-backed (software security level)")
	}

	return nil
}

// Security levels from the Android Key Attestation KeyDescription.
const (
	securityLevelSoftware           asn1.Enumerated = 0
	securityLevelTrustedEnvironment asn1.Enumerated = 1
	securityLevelStrongBox          asn1.Enumerated = 2
)

// parseKeyDescription reads the leading fields of the KeyDescription sequence:
//
//	attestationVersion        INTEGER
//	attestationSecurityLevel  ENUMERATED
//	keyMintVersion            INTEGER
//	keyMintSecurityLevel      ENUMERATED
//
// Later fields (challenge, unique ID, authorization lists) are not read.
func parseKeyDescription(der []byte) (attestationLevel, keyLevel asn1.Enumerated, err error) {
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(der, &seq)
	if err != nil {
		return 0, 0, err
	}
	if len(rest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return 0, 0, errors.New("key description is not a single ASN.1 sequence")
	}

	body := seq.Bytes
	var attestationVersion, keyMintVersion int
	if body, err = asn1.Unmarshal(body, &attestationVersion); err != nil {
		return 0, 0, fmt.Errorf("attestation version: %w", err)
	}
	if body, err = asn1.Unmarshal(body, &attestationLevel); err != nil {
		return 0, 0, fmt.Errorf("attestation security level: %w", err)
	}
	if body, err = asn1.Unmarshal(body, &keyMintVersion); err != nil {
		return 0, 0, fmt.Errorf("key version: %w", err)
	}
	if _, err = asn1.Unmarshal(body, &keyLevel); err != nil {
		return 0, 0, fmt.Errorf("key security level: %w", err)
	}

	for _, level := range []asn1.Enumerated{attestationLevel, keyLevel} {
		if level < securityLevelSoftware || level > securityLevelStrongBox {
			return 0, 0, fmt.Errorf("unknown security level %d", level)
		}
	}
	return attestationLevel, keyLevel, nil
}

// trustedRoots returns the roots an attestation chain must end in.
// It is a variable so tests can substitute their own root.
var trustedRoots = loadGoogleRootCerts

// verifyCertificateChain verifies each certificate is signed by the next
// and that the root is a trusted Google Hardware Attestation root certificate.
func verifyCertificateChain(chain []string) error {
	var certs []*x509.Certificate

	for i, certPEM := range chain {
		block, _ := pem.Decode([]byte(certPEM))
		if block == nil {
			return fmt.Errorf("invalid certificate PEM at index %d", i)
		}

		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("failed to parse certificate at index %d: %w", i, err)
		}

		certs = append(certs, cert)
	}

	// Verify each certificate is signed by the next in chain
	for i := 0; i < len(certs)-1; i++ {
		if err := certs[i].CheckSignatureFrom(certs[i+1]); err != nil {
			return fmt.Errorf("certificate %d not signed by certificate %d: %w", i, i+1, err)
		}
	}

	// Verify the root certificate is a trusted Google root
	rootCert := certs[len(certs)-1]

	googleRoots, err := trustedRoots()
	if err != nil {
		return fmt.Errorf("failed to load Google root certificates: %w", err)
	}

	// Check if the root matches any trusted Google root
	var rootTrusted bool
	for _, trustedRoot := range googleRoots {
		if rootCert.Equal(trustedRoot) {
			rootTrusted = true
			break
		}

		// Also check if the root is signed by a Google root (intermediate CA case)
		if err := rootCert.CheckSignatureFrom(trustedRoot); err == nil {
			rootTrusted = true
			break
		}
	}

	if !rootTrusted {
		return errors.New("attestation chain root is not signed by a trusted Google root certificate")
	}

	return nil
}

// verifyPlayIntegrity checks device and app integrity with Google Play Integrity API.
func verifyPlayIntegrity(ctx context.Context, token, packageName string, credentialsJSON []byte, opts *VerifyOptions) error {
	var clientOpts []option.ClientOption
	if len(credentialsJSON) > 0 {
		clientOpts = append(clientOpts, option.WithCredentialsJSON(credentialsJSON))
	}

	service, err := playintegrity.NewService(ctx, clientOpts...)
	if err != nil {
		return fmt.Errorf("failed to create integrity service: %w", err)
	}

	response, err := service.V1.DecodeIntegrityToken(
		packageName,
		&playintegrity.DecodeIntegrityTokenRequest{IntegrityToken: token},
	).Do()
	if err != nil {
		return fmt.Errorf("failed to decode integrity token: %w", err)
	}

	return checkIntegrityVerdict(response.TokenPayloadExternal, packageName, opts, time.Now())
}

// checkIntegrityVerdict applies the integrity policy to a decoded token.
func checkIntegrityVerdict(verdict *playintegrity.TokenPayloadExternal, packageName string, opts *VerifyOptions, now time.Time) error {
	if verdict == nil {
		return errors.New("empty integrity verdict")
	}

	// The token must have been requested by this app. A Cloud project linked
	// to several apps can decode tokens from any of them.
	if verdict.RequestDetails == nil {
		return errors.New("play integrity token missing request details")
	}
	if verdict.RequestDetails.RequestPackageName != packageName {
		return errors.New("play integrity token was requested by a different app")
	}

	// Check device integrity
	if verdict.DeviceIntegrity == nil || len(verdict.DeviceIntegrity.DeviceRecognitionVerdict) == 0 {
		return errors.New("no device integrity verdict")
	}

	// Accept MEETS_DEVICE_INTEGRITY or MEETS_STRONG_INTEGRITY
	deviceOK := false
	for _, v := range verdict.DeviceIntegrity.DeviceRecognitionVerdict {
		if v == "MEETS_DEVICE_INTEGRITY" || v == "MEETS_STRONG_INTEGRITY" {
			deviceOK = true
			break
		}
	}
	if !deviceOK {
		return errors.New("device integrity check failed - possibly rooted or emulator")
	}

	// Check app integrity
	if verdict.AppIntegrity == nil {
		return errors.New("no app integrity verdict")
	}
	if verdict.AppIntegrity.AppRecognitionVerdict != "PLAY_RECOGNIZED" {
		return errors.New("app not recognized - possibly modified or sideloaded")
	}

	// Optional: Verify nonce to prevent replay attacks
	if opts.PlayIntegrityExpectedNonce != "" {
		if verdict.RequestDetails.Nonce != opts.PlayIntegrityExpectedNonce {
			return errors.New("play integrity nonce mismatch - possible replay attack")
		}
	}

	// Optional: Verify timestamp freshness to prevent old token replay
	if opts.PlayIntegrityMaxAgeSeconds > 0 {
		if verdict.RequestDetails.TimestampMillis == 0 {
			return errors.New("play integrity token missing timestamp")
		}

		tokenTimeSeconds := verdict.RequestDetails.TimestampMillis / 1000
		currentTimeSeconds := now.Unix()
		tokenAge := currentTimeSeconds - tokenTimeSeconds

		if tokenAge > opts.PlayIntegrityMaxAgeSeconds {
			return fmt.Errorf("play integrity token too old (%d seconds, max allowed: %d)", tokenAge, opts.PlayIntegrityMaxAgeSeconds)
		}

		// Also check for future timestamps (clock skew protection)
		if tokenAge < -30 {
			return fmt.Errorf("play integrity token timestamp is in the future (%d seconds ahead)", -tokenAge)
		}
	}

	return nil
}
