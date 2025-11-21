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
    })

    if !result.Valid {
        log.Fatal("Verification failed:", result.Error)
    }

    // Use the verified payload
    deviceID := result.Payload.DeviceID
    nonce := result.Payload.Nonce
    timestamp := result.Payload.Timestamp

    // Application-specific anti-replay checks
    if time.Now().Unix()-timestamp > 30 {
        log.Fatal("Request expired")
    }

    // Check nonce against your store (Redis, database, etc.)
    // ...

    log.Printf("Verified device: %s, nonce: %s", deviceID, nonce)
}
```

## What It Verifies

1. **Signature** - Proves the payload was signed by the private key holder
2. **Attestation Chain** (Android) - Proves the key is hardware-backed (TEE)
3. **Play Integrity** (optional) - Proves real device, unmodified app from Play Store

## What It Returns

- `DeviceID` - Unique device identifier
- `Nonce` - Random value for anti-replay protection
- `Timestamp` - When the fingerprint was generated

## What You Must Implement

Anti-replay protection is **not** handled by this library. You must:

1. Check the timestamp is within acceptable window (e.g., 30 seconds)
2. Store and check nonces to prevent replay attacks
3. Implement rate limiting per device ID

## Options

```go
opts := &auroprint.VerifyOptions{
    // Skip attestation chain verification
    SkipAttestationVerification: false,

    // Required if using Play Integrity
    PlayIntegrityPackageName: "com.yourapp.package",

    // Service account credentials for Play Integrity API
    GoogleCredentialsJSON: []byte(`{...}`),
}
```

## License

MIT
