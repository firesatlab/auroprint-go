package auroprint

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	// oidKeyDescription marks the Android Key Attestation extension.
	oidKeyDescription = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 17}

	// oidProvisioningInfo marks a certificate issued by remote key
	// provisioning. Those are short-lived, unlike factory certificates.
	oidProvisioningInfo = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 30}
)

// Security levels from the Android Key Attestation KeyDescription.
const (
	securityLevelSoftware           asn1.Enumerated = 0
	securityLevelTrustedEnvironment asn1.Enumerated = 1
	securityLevelStrongBox          asn1.Enumerated = 2
)

// AuthorizationList tags and values used here.
const (
	tagOrigin                   = 702
	tagRootOfTrust              = 704
	tagAttestationApplicationID = 709

	originGenerated = 0

	bootStateVerified asn1.Enumerated = 0
)

// androidAttestation is what a verified chain proves about its key.
type androidAttestation struct {
	challenge    []byte
	bootVerified bool
	certs        []*x509.Certificate
}

// verifyAndroidAttestation proves that key was generated in secure hardware, by
// one of the configured apps, on a device running an unmodified system.
func verifyAndroidAttestation(ctx context.Context, chain []string, key *publicKey, opts *VerifyOptions) (*androidAttestation, error) {
	apps, err := parseAndroidApps(opts.AndroidApps)
	if err != nil {
		return nil, err
	}

	certs, err := parseChain(chain)
	if err != nil {
		return nil, err
	}

	leafKey, err := x509.MarshalPKIXPublicKey(certs[0].PublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to encode certificate public key: %w", err)
	}
	if !equal(leafKey, key.spki) {
		return nil, errors.New("certificate public key does not match provided public key")
	}

	der := findExtension(certs[0], oidKeyDescription)
	if der == nil {
		return nil, errors.New("attestation extension not found - key may not be hardware-backed")
	}

	// Verify the chain up to a Google root. This runs for every chain length:
	// a lone self-signed certificate must not pass.
	if err := verifyCertificateChain(certs); err != nil {
		return nil, fmt.Errorf("certificate chain verification failed: %w", err)
	}

	// Only the extension nearest the root can be trusted. An issuer that has
	// one is itself an app's key, which could have signed a forged leaf.
	for _, cert := range certs[1:] {
		if findExtension(cert, oidKeyDescription) != nil {
			return nil, errors.New("certificate was issued by an app key")
		}
	}

	// Leaked attestation keys chain up to a Google root like any other.
	if err := checkRevocation(ctx, certs, opts.Revocation); err != nil {
		return nil, err
	}

	// The chain is genuine, so the extension can be trusted.
	desc, err := parseKeyDescription(der)
	if err != nil {
		return nil, fmt.Errorf("invalid attestation extension: %w", err)
	}
	if desc.attestationLevel == securityLevelSoftware || desc.keyLevel == securityLevelSoftware {
		return nil, errors.New("key is not hardware-backed (software security level)")
	}
	if !desc.generated {
		return nil, errors.New("key was not generated in secure hardware")
	}

	// The app identity below is reported by the operating system, so it is
	// only as trustworthy as the system itself.
	bootVerified := desc.rootOfTrust != nil && desc.rootOfTrust.locked && desc.rootOfTrust.state == bootStateVerified
	if !bootVerified && !opts.AllowUnverifiedBoot {
		return nil, errors.New("device has an unlocked bootloader or a modified system")
	}
	if !desc.app.matchesAny(apps) {
		return nil, errors.New("key was created by a different app")
	}

	return &androidAttestation{challenge: desc.challenge, bootVerified: bootVerified, certs: certs}, nil
}

// checkExpiry enforces the validity period of remotely provisioned
// certificates. Factory certificates are exempt: they are never renewed and
// stay trustworthy unless revoked. The leaf is skipped because its dates are
// set on the device.
func (a *androidAttestation) checkExpiry(at time.Time) error {
	remote := false
	for _, cert := range a.certs {
		if findExtension(cert, oidProvisioningInfo) != nil {
			remote = true
			break
		}
	}
	if !remote {
		return nil
	}
	for i, cert := range a.certs[1:] {
		if at.Before(cert.NotBefore) || at.After(cert.NotAfter) {
			return fmt.Errorf("certificate %d is outside its validity period", i+1)
		}
	}
	return nil
}

func parseChain(chain []string) ([]*x509.Certificate, error) {
	certs := make([]*x509.Certificate, 0, len(chain))
	for i, text := range chain {
		block, _ := pem.Decode([]byte(text))
		if block == nil {
			return nil, fmt.Errorf("invalid certificate PEM at index %d", i)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse certificate at index %d: %w", i, err)
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

func findExtension(cert *x509.Certificate, oid asn1.ObjectIdentifier) []byte {
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oid) {
			return ext.Value
		}
	}
	return nil
}

// trustedRoots returns the roots an attestation chain must end in.
// It is a variable so tests can substitute their own root.
var trustedRoots = loadGoogleRootCerts

// verifyCertificateChain verifies each certificate is signed by the next
// and that the root is a trusted Google Hardware Attestation root certificate.
func verifyCertificateChain(certs []*x509.Certificate) error {
	for i := 0; i < len(certs)-1; i++ {
		child, issuer := certs[i], certs[i+1]
		var err error
		if i == 0 {
			// The device's attestation certificate issues the leaf. On some
			// genuine devices it is not marked as a CA, so only the signature
			// is checked. The caller makes sure it is not an app key.
			err = issuer.CheckSignature(child.SignatureAlgorithm, child.RawTBSCertificate, child.Signature)
		} else {
			err = child.CheckSignatureFrom(issuer)
		}
		if err != nil {
			return fmt.Errorf("certificate %d not signed by certificate %d: %w", i, i+1, err)
		}
	}

	googleRoots, err := trustedRoots()
	if err != nil {
		return fmt.Errorf("failed to load Google root certificates: %w", err)
	}

	rootCert := certs[len(certs)-1]
	for _, trustedRoot := range googleRoots {
		if rootCert.Equal(trustedRoot) {
			return nil
		}
		// Also accept a certificate signed by a Google root. This covers
		// chains that leave the root out and older issues of the same root.
		if rootCert.CheckSignatureFrom(trustedRoot) == nil {
			return nil
		}
	}
	return errors.New("attestation chain root is not signed by a trusted Google root certificate")
}

// keyDescription holds the parts of the attestation extension that are checked.
type keyDescription struct {
	attestationLevel asn1.Enumerated
	keyLevel         asn1.Enumerated
	challenge        []byte
	generated        bool
	rootOfTrust      *rootOfTrust
	app              appIdentity
}

type rootOfTrust struct {
	locked bool
	state  asn1.Enumerated
}

// parseKeyDescription reads the KeyDescription sequence:
//
//	attestationVersion        INTEGER
//	attestationSecurityLevel  ENUMERATED
//	keyMintVersion            INTEGER
//	keyMintSecurityLevel      ENUMERATED
//	attestationChallenge      OCTET STRING
//	uniqueId                  OCTET STRING
//	softwareEnforced          AuthorizationList
//	hardwareEnforced          AuthorizationList
//
// Origin and root of trust are taken from the hardware-enforced list only. The
// application ID is always software-enforced.
func parseKeyDescription(der []byte) (*keyDescription, error) {
	body, err := parseSequence(der)
	if err != nil {
		return nil, fmt.Errorf("key description: %w", err)
	}

	var d keyDescription
	var attestationVersion, keyMintVersion int
	var uniqueID []byte
	var software, hardware asn1.RawValue
	for _, field := range []struct {
		name string
		dst  any
	}{
		{"attestation version", &attestationVersion},
		{"attestation security level", &d.attestationLevel},
		{"key version", &keyMintVersion},
		{"key security level", &d.keyLevel},
		{"challenge", &d.challenge},
		{"unique ID", &uniqueID},
		{"software-enforced list", &software},
		{"hardware-enforced list", &hardware},
	} {
		if body, err = asn1.Unmarshal(body, field.dst); err != nil {
			return nil, fmt.Errorf("%s: %w", field.name, err)
		}
	}

	for _, level := range []asn1.Enumerated{d.attestationLevel, d.keyLevel} {
		if level < securityLevelSoftware || level > securityLevelStrongBox {
			return nil, fmt.Errorf("unknown security level %d", level)
		}
	}

	value, err := findAuthorization(hardware.FullBytes, tagOrigin)
	if err != nil {
		return nil, fmt.Errorf("hardware-enforced list: %w", err)
	}
	if value != nil {
		var origin int
		if err := unmarshalAll(value, &origin); err != nil {
			return nil, fmt.Errorf("origin: %w", err)
		}
		d.generated = origin == originGenerated
	}

	if value, err = findAuthorization(hardware.FullBytes, tagRootOfTrust); err != nil {
		return nil, fmt.Errorf("hardware-enforced list: %w", err)
	}
	if value != nil {
		if d.rootOfTrust, err = parseRootOfTrust(value); err != nil {
			return nil, fmt.Errorf("root of trust: %w", err)
		}
	}

	if value, err = findAuthorization(software.FullBytes, tagAttestationApplicationID); err != nil {
		return nil, fmt.Errorf("software-enforced list: %w", err)
	}
	if value != nil {
		if d.app, err = parseAppIdentity(value); err != nil {
			return nil, fmt.Errorf("application ID: %w", err)
		}
	}
	return &d, nil
}

// parseSequence returns the contents of der, which must be exactly one SEQUENCE.
func parseSequence(der []byte) ([]byte, error) {
	var seq asn1.RawValue
	if err := unmarshalAll(der, &seq); err != nil {
		return nil, err
	}
	if seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return nil, errors.New("not an ASN.1 sequence")
	}
	return seq.Bytes, nil
}

func unmarshalAll(der []byte, dst any) error {
	rest, err := asn1.Unmarshal(der, dst)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return errors.New("trailing data")
	}
	return nil
}

// findAuthorization returns the DER value stored under tag in an
// AuthorizationList, or nil if it is absent. A repeated tag is an error.
func findAuthorization(list []byte, tag int) ([]byte, error) {
	body, err := parseSequence(list)
	if err != nil {
		return nil, err
	}
	var found []byte
	for len(body) > 0 {
		var entry asn1.RawValue
		if body, err = asn1.Unmarshal(body, &entry); err != nil {
			return nil, err
		}
		if entry.Class != asn1.ClassContextSpecific || entry.Tag != tag {
			continue
		}
		if found != nil || len(entry.Bytes) == 0 {
			return nil, fmt.Errorf("malformed entry %d", tag)
		}
		found = entry.Bytes
	}
	return found, nil
}

// parseRootOfTrust reads the leading fields of the RootOfTrust sequence:
// verifiedBootKey, deviceLocked and verifiedBootState. verifiedBootHash follows
// from attestation version 3 on.
func parseRootOfTrust(der []byte) (*rootOfTrust, error) {
	body, err := parseSequence(der)
	if err != nil {
		return nil, err
	}
	var bootKey []byte
	var r rootOfTrust
	if body, err = asn1.Unmarshal(body, &bootKey); err != nil {
		return nil, fmt.Errorf("boot key: %w", err)
	}
	if body, err = asn1.Unmarshal(body, &r.locked); err != nil {
		return nil, fmt.Errorf("lock state: %w", err)
	}
	if _, err = asn1.Unmarshal(body, &r.state); err != nil {
		return nil, fmt.Errorf("boot state: %w", err)
	}
	return &r, nil
}

// appIdentity names the app that created a key. It lists several packages only
// when they share a user ID, which requires them to share a signing key.
type appIdentity struct {
	packages []string
	digests  []string // raw SHA-256 of each signing certificate
}

// parseAppIdentity reads the AttestationApplicationId, a sequence wrapped in an
// OCTET STRING:
//
//	package_infos      SET OF SEQUENCE { package_name OCTET STRING, version INTEGER }
//	signature_digests  SET OF OCTET STRING
func parseAppIdentity(der []byte) (appIdentity, error) {
	var wrapped []byte
	if err := unmarshalAll(der, &wrapped); err != nil {
		return appIdentity{}, err
	}
	var id struct {
		Packages []struct {
			Name    []byte
			Version int64
		} `asn1:"set"`
		Digests [][]byte `asn1:"set"`
	}
	if err := unmarshalAll(wrapped, &id); err != nil {
		return appIdentity{}, err
	}

	var app appIdentity
	for _, p := range id.Packages {
		app.packages = append(app.packages, string(p.Name))
	}
	for _, d := range id.Digests {
		app.digests = append(app.digests, string(d))
	}
	return app, nil
}

// matchesAny reports whether the key belongs to one of apps: both the package
// name and a signing certificate have to match the same entry.
func (id appIdentity) matchesAny(apps []appIdentity) bool {
	for _, app := range apps {
		if intersects(id.packages, app.packages) && intersects(id.digests, app.digests) {
			return true
		}
	}
	return false
}

func intersects(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}

func parseAndroidApps(apps []AndroidApp) ([]appIdentity, error) {
	if len(apps) == 0 {
		return nil, fmt.Errorf("%w: AndroidApps is required to verify an Android attestation", ErrConfig)
	}
	var out []appIdentity
	for _, app := range apps {
		if app.PackageName == "" || len(app.SigningCertSHA256) == 0 {
			return nil, fmt.Errorf("%w: AndroidApps needs a package name and a signing certificate digest", ErrConfig)
		}
		id := appIdentity{packages: []string{app.PackageName}}
		for _, text := range app.SigningCertSHA256 {
			digest, err := hex.DecodeString(strings.ReplaceAll(text, ":", ""))
			if err != nil || len(digest) != 32 {
				return nil, fmt.Errorf("%w: %q is not a SHA-256 digest in hex", ErrConfig, text)
			}
			id.digests = append(id.digests, string(digest))
		}
		out = append(out, id)
	}
	return out, nil
}
