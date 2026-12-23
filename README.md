# auroprint-go

Go library for server-side verification of [auroprint](https://github.com/firesatlab/auroprint-flutter) device fingerprints.

## Installation

```bash
go get github.com/firesatlab/auroprint-go
```

## Usage

```go
package main

import (
    "context"
    "log"
    "time"

    "github.com/firesatlab/auroprint-go"
)

func main() {
    ctx := context.Background()

    // Request from Flutter client
    req := auroprint.Request{
        Payload:          `{"did":"device123","ts":1700000000,"nonce":"abc123"}`,
        Signature:        "base64signature...",
        PublicKey:        "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----",
        AttestationChain: []string{"-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----"},
        IntegrityToken:   "optional-play-integrity-token",
    }

    // Verify the request
    result := auroprint.Verify(ctx, req, &auroprint.VerifyOptions{
        PlayIntegrityPackageName: "com.yourapp.package",
        // iOS sends no attestation chain. Set this to accept iOS requests,
        // then check result.Attested to tell the two apart.
        AllowUnattested: true,
    })

    if !result.Valid {
        log.Fatal("Verification failed:", result.Error)
    }

    if !result.Attested {
        // No hardware proof for this key (iOS, or a client that sent no chain).
        // Apply whatever lower-trust policy fits your application.
    }

    // Use the verified payload
    deviceID := result.Payload.DeviceID
    nonce := result.Payload.Nonce
    timestamp := result.Payload.Timestamp

    // Application-specific anti-replay checks. Reject timestamps from the
    // future as well: a future-dated request would otherwise stay valid long
    // after its nonce has been forgotten.
    age := time.Now().Unix() - timestamp
    if age > 30 || age < -30 {
        log.Fatal("Request expired or clock out of range")
    }

    // Check nonce against your store (Redis, database, etc.)
    // ...

    log.Printf("Verified device: %s, nonce: %s", deviceID, nonce)
}
```

## What It Verifies

1. **Signature** - Proves the payload was signed by the private key holder
2. **Attestation Chain** (Android) - Proves the key is hardware-backed and signed by Google
   - The attested key must be the key that signed the payload
   - Every certificate must be signed by the next, ending in a Google hardware attestation root
   - The attestation and the key must both be at TEE or StrongBox security level
   - A request with no chain is rejected unless `AllowUnattested` is set
3. **Play Integrity** (when a token is sent, or required with `RequirePlayIntegrity`) - Proves real device, unmodified app from Play Store
   - The token was requested by your app's package
   - Device integrity (not rooted/emulator)
   - App integrity (Play Store recognized)
   - Optional: Nonce validation (prevents replay attacks)
   - Optional: Timestamp validation (ensures token freshness)

## What It Does Not Verify

- **iOS hardware backing.** iOS requests carry no attestation, so the library can only confirm the signature. `Result.Attested` is `false` for them.
- **Certificate revocation.** Chains are not checked against Google's attestation revocation list.
- **Attestation challenge and app identity.** The challenge and the attested application ID inside the certificate are not read.
- **Payload replay.** See below.

## What It Returns

- `Valid`, `Error` - Whether the request passed, and why not
- `Payload.DeviceID` - Unique device identifier
- `Payload.Nonce` - Random value for anti-replay protection
- `Payload.Timestamp` - When the fingerprint was generated
- `Attested` - `true` when an attestation chain was verified
- `IntegrityVerified` - `true` when a Play Integrity token was verified

## What You Must Implement

### For Auroprint Payload Anti-Replay

You must implement these checks on the auroprint payload:

1. Check the timestamp is within acceptable window in both directions (e.g., 30 seconds old at most, and not from the future)
2. Store and check nonces to prevent replay attacks
3. Implement rate limiting per device ID

### For Play Integrity Anti-Replay (Optional but Recommended)

The library now supports optional Play Integrity anti-replay protection:

- **Nonce validation**: Set `PlayIntegrityExpectedNonce` to verify the token was generated for your specific request
- **Timestamp validation**: Set `PlayIntegrityMaxAgeSeconds` to ensure token freshness (recommended: 60 seconds)
- **Duplicate prevention**: Optionally track used tokens in your application (Redis, database, etc.)

## Options

```go
opts := &auroprint.VerifyOptions{
    // Accept requests with no attestation chain (needed for iOS).
    // A chain that is present is still verified.
    AllowUnattested: false,

    // Turn attestation checking off entirely, even when a chain is present.
    // Development only.
    SkipAttestationVerification: false,

    // Reject requests that carry no Play Integrity token
    RequirePlayIntegrity: false,

    // Required if using Play Integrity
    PlayIntegrityPackageName: "com.yourapp.package",

    // Service account credentials for Play Integrity API
    // If empty, uses default credentials
    GoogleCredentialsJSON: []byte(`{...}`),

    // Optional: Expected nonce for Play Integrity token
    // If set, validates token nonce matches (prevents replay attacks)
    PlayIntegrityExpectedNonce: "server-generated-nonce-123",

    // Optional: Maximum age in seconds for Play Integrity token
    // If > 0, validates token timestamp is within this window
    // Recommended: 60 seconds
    PlayIntegrityMaxAgeSeconds: 60,
}
```

## Play Integrity Anti-Replay Example

For maximum security with Play Integrity, use nonce and timestamp validation:

```go
import (
    "context"
    "crypto/rand"
    "encoding/base64"
)

// 1. Generate a unique nonce for this request
func generateNonce() string {
    b := make([]byte, 32)
    rand.Read(b)
    return base64.URLEncoding.EncodeToString(b)
}

func handleRequest(ctx context.Context, req auroprint.Request) {
    // 2. Generate nonce (you should have sent this to client earlier)
    expectedNonce := generateNonce()
    // In practice, send this to client first, client includes it in Play Integrity request

    // 3. Verify with anti-replay protection
    result := auroprint.Verify(ctx, req, &auroprint.VerifyOptions{
        PlayIntegrityPackageName:   "com.yourapp.package",
        PlayIntegrityExpectedNonce: expectedNonce,
        PlayIntegrityMaxAgeSeconds: 60, // Token must be < 60 seconds old
    })

    if !result.Valid {
        log.Printf("Verification failed: %v", result.Error)
        return
    }

    // 4. Optional: Track used tokens to prevent duplicate use
    // trackUsedToken(req.IntegrityToken)

    log.Printf("Verified device: %s", result.Payload.DeviceID)
}
```

## License

MIT
